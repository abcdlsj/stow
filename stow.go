package stow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultConcurrency        = 16
	maxCASAttempts            = 64
	maxConflictSuffixAttempts = 64
)

// --- Vault & Options ---

// Vault is a shared encrypted sync vault unlocked once and shared across Scopes.
type Vault struct {
	profile  *VaultProfile
	deviceID string
	driver   StorageDriver
	cipher   *cipherBox
}

type vaultConfig struct {
	passphrase  string
	profilePath string
	deviceID    string
	driver      StorageDriver
	layers      []Layer
}

// VaultOption configures Open / OpenWithProfile.
type VaultOption func(*vaultConfig)

func WithPassphrase(passphrase string) VaultOption {
	return func(c *vaultConfig) { c.passphrase = passphrase }
}

func WithProfilePath(path string) VaultOption {
	return func(c *vaultConfig) { c.profilePath = path }
}

func WithDeviceID(deviceID string) VaultOption {
	return func(c *vaultConfig) { c.deviceID = deviceID }
}

func WithDriver(driver StorageDriver) VaultOption {
	return func(c *vaultConfig) { c.driver = driver }
}

func WithLayer(layer Layer) VaultOption {
	return func(c *vaultConfig) { c.layers = append(c.layers, layer) }
}

// Open discovers and unlocks the shared Vault at ~/.config/stow/vault.json
// (or STOW_VAULT_PATH / WithProfilePath).
func Open(opts ...VaultOption) (*Vault, error) {
	var cfg vaultConfig
	for _, opt := range opts {
		opt(&cfg)
	}
	var (
		prof *VaultProfile
		err  error
	)
	if cfg.profilePath != "" {
		prof, err = LoadProfileFrom(cfg.profilePath)
	} else {
		prof, err = LoadDefaultProfile()
	}
	if err != nil {
		return nil, err
	}
	return openVaultWithConfig(prof, cfg)
}

// OpenWithProfile opens a Vault using an explicit VaultProfile.
func OpenWithProfile(profile *VaultProfile, opts ...VaultOption) (*Vault, error) {
	var cfg vaultConfig
	for _, opt := range opts {
		opt(&cfg)
	}
	return openVaultWithConfig(profile, cfg)
}

func openVaultWithConfig(profile *VaultProfile, cfg vaultConfig) (*Vault, error) {
	if profile == nil {
		return nil, fmt.Errorf("%w: nil profile", ErrInvalidArgument)
	}
	c, err := profile.Encryption.unlock(cfg.passphrase)
	if err != nil {
		return nil, err
	}
	drv := cfg.driver
	if drv == nil {
		drv, err = buildDriver(profile.Backend)
		if err != nil {
			return nil, err
		}
	}
	for _, layer := range cfg.layers {
		drv = layer(drv)
	}
	devID := cfg.deviceID
	if devID == "" {
		devID = profile.DeviceID
	}
	return &Vault{
		profile:  profile,
		deviceID: devID,
		driver:   drv,
		cipher:   c,
	}, nil
}

func (v *Vault) VaultID() string        { return v.profile.VaultID }
func (v *Vault) DeviceID() string       { return v.deviceID }
func (v *Vault) Profile() *VaultProfile { return v.profile }

// Scope opens a top-level namespace scope (e.g. vault.Scope("zoet") -> "apps/zoet").
func (v *Vault) Scope(name string) *Scope {
	return &Scope{vault: v, segments: []string{name}}
}

// --- Scope ---

// Scope is a composable namespace inside a Vault, mapped to apps/<seg1>/<seg2>/...
type Scope struct {
	vault    *Vault
	segments []string
}

// Scope returns a nested child scope under this scope.
func (s *Scope) Scope(name string) *Scope {
	segs := make([]string, len(s.segments)+1)
	copy(segs, s.segments)
	segs[len(s.segments)] = name
	return &Scope{vault: s.vault, segments: segs}
}

// Path returns the validated logical storage prefix (e.g. "apps/zoet/playlists").
func (s *Scope) Path() (string, error) {
	return validateScopeSegments(s.segments)
}

// Blobs opens the content-addressed deduplicated binary store for this scope.
func (s *Scope) Blobs() *Blobs {
	segs := make([]string, len(s.segments))
	copy(segs, s.segments)
	return &Blobs{vault: s.vault, scopeSegments: segs}
}

func validateSegment(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return "", fmt.Errorf("%w: %q", ErrInvalidScope, raw)
	}
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.'
		if !ok {
			return "", fmt.Errorf("%w: %q", ErrInvalidScope, raw)
		}
	}
	return trimmed, nil
}

func validateScopeSegments(segments []string) (string, error) {
	if len(segments) == 0 {
		return "", fmt.Errorf("%w: empty scope", ErrInvalidScope)
	}
	parts := make([]string, 0, len(segments)+1)
	parts = append(parts, "apps")
	for _, seg := range segments {
		clean, err := validateSegment(seg)
		if err != nil {
			return "", err
		}
		parts = append(parts, clean)
	}
	return strings.Join(parts, "/"), nil
}

func cleanKey(key string) (string, error) {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" || strings.HasPrefix(trimmed, "/") || strings.HasSuffix(trimmed, "/") ||
		strings.ContainsRune(trimmed, 0) || strings.Contains(trimmed, ".tmp.") {
		return "", fmt.Errorf("%w: invalid key %q", ErrInvalidArgument, key)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 {
			return "", fmt.Errorf("%w: invalid key %q", ErrInvalidArgument, key)
		}
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: invalid key %q", ErrInvalidArgument, key)
		}
	}
	return trimmed, nil
}

// --- Policy & Entry ---

type PolicyKind int

const (
	PolicyLww PolicyKind = iota
	PolicyKeepBoth
	PolicyFail
	PolicyCustom
)

type MergeFunc[T any] func(local, remote Entry[T]) T

type Policy[T any] struct {
	Kind  PolicyKind
	Merge MergeFunc[T]
}

func Lww[T any]() Policy[T]      { return Policy[T]{Kind: PolicyLww} }
func KeepBoth[T any]() Policy[T] { return Policy[T]{Kind: PolicyKeepBoth} }
func Fail[T any]() Policy[T]     { return Policy[T]{Kind: PolicyFail} }
func Custom[T any](fn MergeFunc[T]) Policy[T] {
	return Policy[T]{Kind: PolicyCustom, Merge: fn}
}

// Entry is a typed record stored in a Collection[T] with revision and LWW metadata.
type Entry[T any] struct {
	Key         string `json:"key"`
	Value       T      `json:"value"`
	Rev         uint64 `json:"rev"`
	UpdatedAtMs uint64 `json:"updated_at_ms"`
	DeviceID    string `json:"device_id"`
	Deleted     bool   `json:"deleted"`
}

func NewEntry[T any](key string, value T, deviceID string) Entry[T] {
	return Entry[T]{
		Key:         key,
		Value:       value,
		Rev:         0,
		UpdatedAtMs: nowMs(),
		DeviceID:    deviceID,
		Deleted:     false,
	}
}

func (e Entry[T]) WinsOver(other Entry[T]) bool {
	if e.UpdatedAtMs != other.UpdatedAtMs {
		return e.UpdatedAtMs > other.UpdatedAtMs
	}
	return e.DeviceID > other.DeviceID
}

type PutOutcomeKind int

const (
	OutcomeSaved PutOutcomeKind = iota
	OutcomeSkipped
	OutcomeConflict
)

type PutOutcome[T any] struct {
	Kind          PutOutcomeKind
	Entry         Entry[T]
	Remote        Entry[T]
	ConflictEntry Entry[T]
}

// SyncReport summarizes a Collection.Sync call.
type SyncReport struct {
	Pushed    int `json:"pushed"`
	Pulled    int `json:"pulled"`
	Merged    int `json:"merged"`
	Conflicts int `json:"conflicts"`
	Skipped   int `json:"skipped"`
}

// --- LocalStore Adapters ---

type LocalStore[T any] interface {
	Get(key string) (*Entry[T], error)
	Put(entry Entry[T]) error
	Remove(key string) error
	List() ([]Entry[T], error)
	Cursor() (string, error)
	SetCursor(cursor string) error
	BeginBatch() error
	CommitBatch() error
}

// MemoryStore is an in-memory LocalStore[T].
type MemoryStore[T any] struct {
	mu      sync.RWMutex
	entries map[string]Entry[T]
	cursor  string
}

func NewMemoryStore[T any]() *MemoryStore[T] {
	return &MemoryStore[T]{entries: make(map[string]Entry[T])}
}

func (m *MemoryStore[T]) Get(key string) (*Entry[T], error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	e, ok := m.entries[key]
	if !ok {
		return nil, nil
	}
	return &e, nil
}

func (m *MemoryStore[T]) Put(entry Entry[T]) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[entry.Key] = entry
	return nil
}

func (m *MemoryStore[T]) Remove(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, key)
	return nil
}

func (m *MemoryStore[T]) List() ([]Entry[T], error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Entry[T], 0, len(m.entries))
	for _, e := range m.entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (m *MemoryStore[T]) Cursor() (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cursor, nil
}

func (m *MemoryStore[T]) SetCursor(cursor string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cursor = cursor
	return nil
}

func (m *MemoryStore[T]) BeginBatch() error  { return nil }
func (m *MemoryStore[T]) CommitBatch() error { return nil }

type jsonStoreSnapshot[T any] struct {
	Cursor  string              `json:"cursor,omitempty"`
	Entries map[string]Entry[T] `json:"entries"`
}

// JsonFileStore is a durable JSON-file-backed LocalStore[T] with cross-process
// flock, fsync atomic rename, and batched flush during Sync.
type JsonFileStore[T any] struct {
	path    string
	entries map[string]Entry[T]
	cursor  string
	inBatch bool
	dirty   bool
}

func OpenJsonFileStore[T any](path string) (*JsonFileStore[T], error) {
	store := &JsonFileStore[T]{
		path:    path,
		entries: make(map[string]Entry[T]),
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return nil, err
	}
	var snap jsonStoreSnapshot[T]
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, err
	}
	store.cursor = snap.Cursor
	if snap.Entries != nil {
		store.entries = snap.Entries
	}
	return store, nil
}

func (s *JsonFileStore[T]) flushNow() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	lockFile, err := os.OpenFile(s.path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		_ = lockFile.Close()
		return err
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
	}()

	body, err := json.Marshal(jsonStoreSnapshot[T]{
		Cursor:  s.cursor,
		Entries: s.entries,
	})
	if err != nil {
		return err
	}
	if err := atomicWriteDurable(s.path, body, 0o600); err != nil {
		return err
	}
	s.dirty = false
	return nil
}

func (s *JsonFileStore[T]) markDirty() error {
	if s.inBatch {
		s.dirty = true
		return nil
	}
	return s.flushNow()
}

func (s *JsonFileStore[T]) Get(key string) (*Entry[T], error) {
	e, ok := s.entries[key]
	if !ok {
		return nil, nil
	}
	return &e, nil
}

func (s *JsonFileStore[T]) Put(entry Entry[T]) error {
	s.entries[entry.Key] = entry
	return s.markDirty()
}

func (s *JsonFileStore[T]) Remove(key string) error {
	delete(s.entries, key)
	return s.markDirty()
}

func (s *JsonFileStore[T]) List() ([]Entry[T], error) {
	out := make([]Entry[T], 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (s *JsonFileStore[T]) Cursor() (string, error) { return s.cursor, nil }

func (s *JsonFileStore[T]) SetCursor(cursor string) error {
	s.cursor = cursor
	return s.markDirty()
}

func (s *JsonFileStore[T]) BeginBatch() error {
	s.inBatch = true
	return nil
}

func (s *JsonFileStore[T]) CommitBatch() error {
	s.inBatch = false
	if s.dirty {
		return s.flushNow()
	}
	return nil
}

// --- Collection[T] ---

type Collection[T any] struct {
	vault         *Vault
	scopeSegments []string
	name          string
	policy        Policy[T]
	concurrency   int
}

type CollectionOption[T any] func(*Collection[T])

func WithPolicy[T any](p Policy[T]) CollectionOption[T] {
	return func(c *Collection[T]) { c.policy = p }
}

func WithConcurrency[T any](n int) CollectionOption[T] {
	return func(c *Collection[T]) {
		if n > 0 {
			c.concurrency = n
		}
	}
}

// NewCollection opens a typed Collection[T] inside scope (default policy: Lww).
func NewCollection[T any](scope *Scope, name string, opts ...CollectionOption[T]) *Collection[T] {
	segs := make([]string, len(scope.segments))
	copy(segs, scope.segments)
	col := &Collection[T]{
		vault:         scope.vault,
		scopeSegments: segs,
		name:          name,
		policy:        Lww[T](),
		concurrency:   defaultConcurrency,
	}
	for _, opt := range opts {
		opt(col)
	}
	return col
}

func (c *Collection[T]) prefix() (string, error) {
	sp, err := validateScopeSegments(c.scopeSegments)
	if err != nil {
		return "", err
	}
	col, err := validateSegment(c.name)
	if err != nil {
		return "", err
	}
	return sp + "/" + col + "/", nil
}

func (c *Collection[T]) keyPath(key string) (string, error) {
	clean, err := cleanKey(key)
	if err != nil {
		return "", err
	}
	pref, err := c.prefix()
	if err != nil {
		return "", err
	}
	return pref + clean + ".json", nil
}

type rawRecord struct {
	Key         string          `json:"key"`
	Value       json.RawMessage `json:"value"`
	Rev         uint64          `json:"rev"`
	UpdatedAtMs uint64          `json:"updated_at_ms"`
	DeviceID    string          `json:"device_id"`
	Deleted     bool            `json:"deleted"`
}

func (r rawRecord) winsOverTS(ts uint64, dev string) bool {
	if r.UpdatedAtMs != ts {
		return r.UpdatedAtMs > ts
	}
	return r.DeviceID > dev
}

func decodeEntry[T any](r rawRecord) (Entry[T], error) {
	var val T
	if !r.Deleted && len(r.Value) > 0 {
		if err := json.Unmarshal(r.Value, &val); err != nil {
			return Entry[T]{}, err
		}
	}
	return Entry[T]{
		Key:         r.Key,
		Value:       val,
		Rev:         r.Rev,
		UpdatedAtMs: r.UpdatedAtMs,
		DeviceID:    r.DeviceID,
		Deleted:     r.Deleted,
	}, nil
}

func (c *Collection[T]) readRawAt(ctx context.Context, path string) (*StoredObject, *rawRecord, error) {
	obj, err := c.vault.driver.Get(ctx, path)
	if err != nil || obj == nil {
		return nil, nil, err
	}
	plain, err := c.vault.cipher.open(path, obj.Data)
	if err != nil {
		return nil, nil, err
	}
	var rec rawRecord
	if err := json.Unmarshal(plain, &rec); err != nil {
		return nil, nil, err
	}
	return obj, &rec, nil
}

func (c *Collection[T]) writeEntryRaw(ctx context.Context, path, key string, value T, rev, ts uint64, devID string, cond PutCondition) (Entry[T], string, error) {
	entry := Entry[T]{
		Key:         key,
		Value:       value,
		Rev:         rev,
		UpdatedAtMs: ts,
		DeviceID:    devID,
		Deleted:     false,
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return Entry[T]{}, "", err
	}
	sealed, err := c.vault.cipher.seal(path, raw)
	if err != nil {
		return Entry[T]{}, "", err
	}
	ver, err := c.vault.driver.Put(ctx, path, sealed, cond)
	if err != nil {
		return Entry[T]{}, "", err
	}
	return entry, ver, nil
}

func (c *Collection[T]) writeConflictCopy(ctx context.Context, baseKey string, value T) (Entry[T], error) {
	ts := nowMs()
	for suffix := 0; suffix < maxConflictSuffixAttempts; suffix++ {
		var conflictKey string
		if suffix == 0 {
			conflictKey = fmt.Sprintf("%s.conflict.%s.%d", baseKey, c.vault.deviceID, ts)
		} else {
			conflictKey = fmt.Sprintf("%s.conflict.%s.%d.%d", baseKey, c.vault.deviceID, ts, suffix)
		}
		path, err := c.keyPath(conflictKey)
		if err != nil {
			return Entry[T]{}, err
		}
		entry, _, err := c.writeEntryRaw(ctx, path, conflictKey, value, 1, ts, c.vault.deviceID, PutCondition{Kind: PutIfAbsent})
		if errors.Is(err, ErrPreconditionFailed) {
			continue
		}
		return entry, err
	}
	return Entry[T]{}, fmt.Errorf("%w: failed to allocate unique conflict key for %s", ErrPreconditionFailed, baseKey)
}

// Get reads and deserializes the entry for key. Returns (nil, nil) if absent or deleted.
func (c *Collection[T]) Get(ctx context.Context, key string) (*Entry[T], error) {
	clean, err := cleanKey(key)
	if err != nil {
		return nil, err
	}
	path, err := c.keyPath(clean)
	if err != nil {
		return nil, err
	}
	_, rec, err := c.readRawAt(ctx, path)
	if err != nil || rec == nil {
		return nil, err
	}
	if rec.Key != clean {
		return nil, fmt.Errorf("%w: record key mismatch at %s: expected %s, got %s", ErrCrypto, path, clean, rec.Key)
	}
	if rec.Deleted {
		return nil, nil
	}
	entry, err := decodeEntry[T](*rec)
	if err != nil {
		return nil, err
	}
	return &entry, nil
}

type putConfig[T any] struct {
	expectedRev *uint64
	updatedAtMs *uint64
	policy      *Policy[T]
}

type PutOption[T any] func(*putConfig[T])

func WithIfRev[T any](rev uint64) PutOption[T] {
	return func(p *putConfig[T]) { p.expectedRev = &rev }
}

func WithTimestamp[T any](tsMs uint64) PutOption[T] {
	return func(p *putConfig[T]) { p.updatedAtMs = &tsMs }
}

func WithPutPolicy[T any](pol Policy[T]) PutOption[T] {
	return func(p *putConfig[T]) { p.policy = &pol }
}

func casBackoff(attempt int) {
	if attempt == 0 {
		time.Sleep(50 * time.Microsecond)
		return
	}
	jitter := (nowMs() * 6364136223846793005 >> 56) & 0x3f
	us := uint64(min(attempt, 16))*150 + jitter*10
	time.Sleep(time.Duration(us) * time.Microsecond)
}

// Put writes value under key according to the collection's Policy and optional CAS precondition.
func (c *Collection[T]) Put(ctx context.Context, key string, value T, opts ...PutOption[T]) (PutOutcome[T], error) {
	var cfg putConfig[T]
	for _, opt := range opts {
		opt(&cfg)
	}
	ts := nowMs()
	if cfg.updatedAtMs != nil {
		ts = *cfg.updatedAtMs
	}
	pol := c.policy
	if cfg.policy != nil {
		pol = *cfg.policy
	}
	return c.executePut(ctx, key, value, cfg.expectedRev, ts, pol)
}

func (c *Collection[T]) executePut(ctx context.Context, key string, value T, expectedRev *uint64, ts uint64, pol Policy[T]) (PutOutcome[T], error) {
	clean, err := cleanKey(key)
	if err != nil {
		return PutOutcome[T]{}, err
	}
	path, err := c.keyPath(clean)
	if err != nil {
		return PutOutcome[T]{}, err
	}

	for attempt := 0; attempt < maxCASAttempts; attempt++ {
		obj, rec, err := c.readRawAt(ctx, path)
		if err != nil {
			return PutOutcome[T]{}, err
		}

		// 1. Explicit if_rev CAS precondition.
		if expectedRev != nil {
			baseRev := *expectedRev
			if rec == nil {
				if baseRev != 0 {
					return PutOutcome[T]{}, fmt.Errorf("%w: expected rev %d on absent key %s", ErrPreconditionFailed, baseRev, clean)
				}
				entry, _, err := c.writeEntryRaw(ctx, path, clean, value, 1, ts, c.vault.deviceID, PutCondition{Kind: PutIfAbsent})
				if errors.Is(err, ErrPreconditionFailed) && pol.Kind != PolicyFail {
					casBackoff(attempt)
					continue
				}
				if err != nil {
					return PutOutcome[T]{}, err
				}
				return PutOutcome[T]{Kind: OutcomeSaved, Entry: entry}, nil
			}

			effectiveRev := rec.Rev
			if rec.Deleted {
				effectiveRev = 0
			}
			if effectiveRev != baseRev {
				return c.resolveDiverged(ctx, path, obj, *rec, clean, value, ts, pol, true)
			}
			entry, _, err := c.writeEntryRaw(ctx, path, clean, value, rec.Rev+1, ts, c.vault.deviceID, PutCondition{Kind: PutIfMatch, Version: obj.Version})
			if errors.Is(err, ErrPreconditionFailed) && pol.Kind != PolicyFail {
				casBackoff(attempt)
				continue
			}
			if err != nil {
				return PutOutcome[T]{}, err
			}
			return PutOutcome[T]{Kind: OutcomeSaved, Entry: entry}, nil
		}

		// 2. Unchecked write — always conditional CAS.
		if rec == nil {
			entry, _, err := c.writeEntryRaw(ctx, path, clean, value, 1, ts, c.vault.deviceID, PutCondition{Kind: PutIfAbsent})
			if errors.Is(err, ErrPreconditionFailed) && pol.Kind != PolicyFail {
				casBackoff(attempt)
				continue
			}
			if err != nil {
				return PutOutcome[T]{}, err
			}
			return PutOutcome[T]{Kind: OutcomeSaved, Entry: entry}, nil
		}

		switch pol.Kind {
		case PolicyLww:
			if rec.winsOverTS(ts, c.vault.deviceID) {
				if rec.Deleted {
					return PutOutcome[T]{}, fmt.Errorf("%w: remote tombstone is newer for %s", ErrPreconditionFailed, clean)
				}
				remote, err := decodeEntry[T](*rec)
				if err != nil {
					return PutOutcome[T]{}, err
				}
				return PutOutcome[T]{Kind: OutcomeSkipped, Remote: remote}, nil
			}
			entry, _, err := c.writeEntryRaw(ctx, path, clean, value, rec.Rev+1, ts, c.vault.deviceID, PutCondition{Kind: PutIfMatch, Version: obj.Version})
			if errors.Is(err, ErrPreconditionFailed) {
				casBackoff(attempt)
				continue
			}
			if err != nil {
				return PutOutcome[T]{}, err
			}
			return PutOutcome[T]{Kind: OutcomeSaved, Entry: entry}, nil

		case PolicyKeepBoth:
			entry, _, err := c.writeEntryRaw(ctx, path, clean, value, rec.Rev+1, ts, c.vault.deviceID, PutCondition{Kind: PutIfMatch, Version: obj.Version})
			if errors.Is(err, ErrPreconditionFailed) {
				_, latestRec, rErr := c.readRawAt(ctx, path)
				if rErr != nil {
					return PutOutcome[T]{}, rErr
				}
				conflictEntry, cErr := c.writeConflictCopy(ctx, clean, value)
				if cErr != nil {
					return PutOutcome[T]{}, cErr
				}
				if latestRec != nil && !latestRec.Deleted {
					remote, dErr := decodeEntry[T](*latestRec)
					if dErr != nil {
						return PutOutcome[T]{}, dErr
					}
					return PutOutcome[T]{Kind: OutcomeConflict, Remote: remote, ConflictEntry: conflictEntry}, nil
				}
				return PutOutcome[T]{Kind: OutcomeSaved, Entry: conflictEntry}, nil
			}
			if err != nil {
				return PutOutcome[T]{}, err
			}
			return PutOutcome[T]{Kind: OutcomeSaved, Entry: entry}, nil

		case PolicyFail:
			entry, _, err := c.writeEntryRaw(ctx, path, clean, value, rec.Rev+1, ts, c.vault.deviceID, PutCondition{Kind: PutIfMatch, Version: obj.Version})
			if err != nil {
				return PutOutcome[T]{}, err
			}
			return PutOutcome[T]{Kind: OutcomeSaved, Entry: entry}, nil

		case PolicyCustom:
			out, err := c.resolveDiverged(ctx, path, obj, *rec, clean, value, ts, pol, false)
			if errors.Is(err, ErrPreconditionFailed) {
				casBackoff(attempt)
				continue
			}
			return out, err
		}
	}
	return PutOutcome[T]{}, fmt.Errorf("%w: exceeded CAS retry limit for %s", ErrPreconditionFailed, clean)
}

func (c *Collection[T]) resolveDiverged(ctx context.Context, path string, obj *StoredObject, rec rawRecord, clean string, value T, ts uint64, pol Policy[T], fromIfRev bool) (PutOutcome[T], error) {
	switch pol.Kind {
	case PolicyFail:
		return PutOutcome[T]{}, fmt.Errorf("%w: rev mismatch on %s (remote rev %d)", ErrPreconditionFailed, clean, rec.Rev)
	case PolicyKeepBoth:
		conflictEntry, err := c.writeConflictCopy(ctx, clean, value)
		if err != nil {
			return PutOutcome[T]{}, err
		}
		if !rec.Deleted {
			remote, err := decodeEntry[T](rec)
			if err != nil {
				return PutOutcome[T]{}, err
			}
			return PutOutcome[T]{Kind: OutcomeConflict, Remote: remote, ConflictEntry: conflictEntry}, nil
		}
		return PutOutcome[T]{Kind: OutcomeSaved, Entry: conflictEntry}, nil
	case PolicyLww:
		if fromIfRev {
			return PutOutcome[T]{}, fmt.Errorf("%w: rev mismatch on %s (remote rev %d)", ErrPreconditionFailed, clean, rec.Rev)
		}
		if rec.winsOverTS(ts, c.vault.deviceID) {
			if rec.Deleted {
				return PutOutcome[T]{}, fmt.Errorf("%w: remote tombstone is newer for %s", ErrPreconditionFailed, clean)
			}
			remote, err := decodeEntry[T](rec)
			if err != nil {
				return PutOutcome[T]{}, err
			}
			return PutOutcome[T]{Kind: OutcomeSkipped, Remote: remote}, nil
		}
		entry, _, err := c.writeEntryRaw(ctx, path, clean, value, rec.Rev+1, ts, c.vault.deviceID, PutCondition{Kind: PutIfMatch, Version: obj.Version})
		if err != nil {
			return PutOutcome[T]{}, err
		}
		return PutOutcome[T]{Kind: OutcomeSaved, Entry: entry}, nil
	case PolicyCustom:
		mergedVal := value
		if !rec.Deleted && pol.Merge != nil {
			remote, err := decodeEntry[T](rec)
			if err != nil {
				return PutOutcome[T]{}, err
			}
			localEntry := Entry[T]{
				Key:         clean,
				Value:       value,
				Rev:         remote.Rev,
				UpdatedAtMs: ts,
				DeviceID:    c.vault.deviceID,
			}
			mergedVal = pol.Merge(localEntry, remote)
		}
		entry, _, err := c.writeEntryRaw(ctx, path, clean, mergedVal, rec.Rev+1, ts, c.vault.deviceID, PutCondition{Kind: PutIfMatch, Version: obj.Version})
		if err != nil {
			return PutOutcome[T]{}, err
		}
		return PutOutcome[T]{Kind: OutcomeSaved, Entry: entry}, nil
	}
	return PutOutcome[T]{}, fmt.Errorf("%w: unknown policy", ErrInvalidArgument)
}

// Delete marks key deleted via an LWW tombstone.
func (c *Collection[T]) Delete(ctx context.Context, key string) error {
	return c.DeleteAt(ctx, key, nowMs())
}

// DeleteAt marks key deleted with an explicit millisecond timestamp using CAS retries.
func (c *Collection[T]) DeleteAt(ctx context.Context, key string, updatedAtMs uint64) error {
	clean, err := cleanKey(key)
	if err != nil {
		return err
	}
	path, err := c.keyPath(clean)
	if err != nil {
		return err
	}
	for attempt := 0; attempt < maxCASAttempts; attempt++ {
		obj, rec, err := c.readRawAt(ctx, path)
		if err != nil {
			return err
		}
		nextRev := uint64(1)
		cond := PutCondition{Kind: PutIfAbsent}
		if rec != nil {
			if rec.winsOverTS(updatedAtMs, c.vault.deviceID) {
				return nil
			}
			nextRev = rec.Rev + 1
			cond = PutCondition{Kind: PutIfMatch, Version: obj.Version}
		}
		tomb := map[string]any{
			"key":           clean,
			"value":         nil,
			"rev":           nextRev,
			"updated_at_ms": updatedAtMs,
			"device_id":     c.vault.deviceID,
			"deleted":       true,
		}
		raw, err := json.Marshal(tomb)
		if err != nil {
			return err
		}
		sealed, err := c.vault.cipher.seal(path, raw)
		if err != nil {
			return err
		}
		_, err = c.vault.driver.Put(ctx, path, sealed, cond)
		if errors.Is(err, ErrPreconditionFailed) {
			casBackoff(attempt)
			continue
		}
		return err
	}
	return fmt.Errorf("%w: exceeded CAS retry limit deleting %s", ErrPreconditionFailed, clean)
}

// List fetches and decrypts all live entries in parallel, sorted by key.
func (c *Collection[T]) List(ctx context.Context) ([]Entry[T], error) {
	pref, err := c.prefix()
	if err != nil {
		return nil, err
	}
	allPaths, err := c.vault.driver.List(ctx, pref)
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(allPaths))
	for _, p := range allPaths {
		if strings.HasSuffix(p, ".json") {
			paths = append(paths, p)
		}
	}
	entriesOpt, err := parallelMap(ctx, paths, c.concurrency, func(ctx context.Context, path string) (*Entry[T], error) {
		_, rec, err := c.readRawAt(ctx, path)
		if err != nil || rec == nil || rec.Deleted {
			return nil, err
		}
		e, err := decodeEntry[T](*rec)
		if err != nil {
			return nil, err
		}
		return &e, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]Entry[T], 0, len(entriesOpt))
	for _, e := range entriesOpt {
		if e != nil {
			out = append(out, *e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

type syncCursorState struct {
	V        int                     `json:"v"`
	Versions map[string]keySyncState `json:"versions"`
}

type keySyncState struct {
	RemoteVer   string `json:"remote_ver"`
	Rev         uint64 `json:"rev"`
	UpdatedAtMs uint64 `json:"updated_at_ms"`
	DeviceID    string `json:"device_id"`
	Deleted     bool   `json:"deleted"`
}

func (k keySyncState) matchesLocal(rev, ts uint64, dev string, deleted bool) bool {
	return k.Rev == rev && k.UpdatedAtMs == ts && k.DeviceID == dev && k.Deleted == deleted
}

// Sync performs bidirectional incremental sync between local and this remote collection.
func (c *Collection[T]) Sync(ctx context.Context, local LocalStore[T]) (SyncReport, error) {
	pref, err := c.prefix()
	if err != nil {
		return SyncReport{}, err
	}
	var report SyncReport

	// 1. Parse previous cursor.
	prevCursor := syncCursorState{V: 1, Versions: make(map[string]keySyncState)}
	if rawCur, err := local.Cursor(); err == nil && rawCur != "" {
		var parsed syncCursorState
		if json.Unmarshal([]byte(rawCur), &parsed) == nil && parsed.V == 1 && parsed.Versions != nil {
			prevCursor = parsed
		}
	}

	// 2. Snapshot local entries.
	localList, err := local.List()
	if err != nil {
		return SyncReport{}, err
	}
	localMap := make(map[string]Entry[T], len(localList))
	for _, e := range localList {
		localMap[e.Key] = e
	}

	// 3. Single-trip remote metadata listing.
	metas, err := c.vault.driver.ListMeta(ctx, pref)
	if err != nil {
		return SyncReport{}, err
	}

	nextCursor := syncCursorState{V: 1, Versions: make(map[string]keySyncState)}
	skipped := make(map[string]struct{})
	type fetchJob struct {
		key  string
		path string
	}
	var toFetch []fetchJob

	for _, m := range metas {
		rest, ok := strings.CutPrefix(m.Path, pref)
		if !ok {
			continue
		}
		key, ok := strings.CutSuffix(rest, ".json")
		if !ok || key == "" {
			continue
		}
		canSkip := false
		if m.Version != "" {
			if prev, exists := prevCursor.Versions[key]; exists && prev.RemoteVer == m.Version {
				if loc, hasLoc := localMap[key]; hasLoc {
					canSkip = prev.matchesLocal(loc.Rev, loc.UpdatedAtMs, loc.DeviceID, loc.Deleted)
				} else {
					canSkip = prev.Deleted
				}
			}
		}
		if canSkip {
			nextCursor.Versions[key] = prevCursor.Versions[key]
			skipped[key] = struct{}{}
			report.Skipped++
		} else {
			toFetch = append(toFetch, fetchJob{key: key, path: m.Path})
		}
	}

	// 4. Fetch & decrypt only changed/new remote objects in parallel.
	type fetchedRemote struct {
		key  string
		path string
		obj  *StoredObject
		rec  *rawRecord
	}
	fetched, err := parallelMap(ctx, toFetch, c.concurrency, func(ctx context.Context, job fetchJob) (fetchedRemote, error) {
		obj, rec, err := c.readRawAt(ctx, job.path)
		if err != nil {
			return fetchedRemote{}, err
		}
		return fetchedRemote{key: job.key, path: job.path, obj: obj, rec: rec}, nil
	})
	if err != nil {
		return SyncReport{}, err
	}

	remoteMap := make(map[string]fetchedRemote, len(fetched))
	for _, f := range fetched {
		if f.rec != nil {
			remoteMap[f.key] = f
		}
	}

	// 5. Collect work items.
	keySet := make(map[string]struct{})
	for k := range remoteMap {
		keySet[k] = struct{}{}
	}
	for k := range localMap {
		if _, isSkip := skipped[k]; !isSkip {
			keySet[k] = struct{}{}
		}
	}
	workKeys := make([]string, 0, len(keySet))
	for k := range keySet {
		workKeys = append(workKeys, k)
	}
	sort.Strings(workKeys)

	type keyOutcome struct {
		key       string
		putLocal  *Entry[T]
		removeKey bool
		cursor    *keySyncState
		pushed    int
		pulled    int
		merged    int
		conflicts int
	}

	outcomes, err := parallelMap(ctx, workKeys, c.concurrency, func(ctx context.Context, key string) (keyOutcome, error) {
		loc, hasLoc := localMap[key]
		rem, hasRem := remoteMap[key]

		// Only remote.
		if !hasLoc && hasRem {
			cs := &keySyncState{
				RemoteVer:   rem.obj.Version,
				Rev:         rem.rec.Rev,
				UpdatedAtMs: rem.rec.UpdatedAtMs,
				DeviceID:    rem.rec.DeviceID,
				Deleted:     rem.rec.Deleted,
			}
			if rem.rec.Deleted {
				return keyOutcome{key: key, cursor: cs}, nil
			}
			e, err := decodeEntry[T](*rem.rec)
			if err != nil {
				return keyOutcome{}, err
			}
			return keyOutcome{key: key, putLocal: &e, cursor: cs, pulled: 1}, nil
		}

		// Only local.
		if hasLoc && !hasRem {
			if loc.Deleted {
				if err := c.DeleteAt(ctx, loc.Key, loc.UpdatedAtMs); err != nil {
					return keyOutcome{}, err
				}
				p, _ := c.keyPath(loc.Key)
				ver, _, _ := c.vault.driver.Head(ctx, p)
				return keyOutcome{
					key:    key,
					pushed: 1,
					cursor: &keySyncState{RemoteVer: ver, Rev: max(loc.Rev, 1), UpdatedAtMs: loc.UpdatedAtMs, DeviceID: c.vault.deviceID, Deleted: true},
				}, nil
			}
			p, err := c.keyPath(loc.Key)
			if err != nil {
				return keyOutcome{}, err
			}
			saved, ver, err := c.writeEntryRaw(ctx, p, loc.Key, loc.Value, max(loc.Rev, 1), loc.UpdatedAtMs, loc.DeviceID, PutCondition{Kind: PutIfAbsent})
			if errors.Is(err, ErrPreconditionFailed) {
				out, pErr := c.executePut(ctx, loc.Key, loc.Value, nil, loc.UpdatedAtMs, c.policy)
				if pErr != nil {
					return keyOutcome{}, pErr
				}
				ver, _, _ = c.vault.driver.Head(ctx, p)
				chosen := out.Entry
				if out.Kind != OutcomeSaved {
					chosen = out.Remote
				}
				ko := keyOutcome{
					key:      key,
					putLocal: &chosen,
					cursor:   &keySyncState{RemoteVer: ver, Rev: chosen.Rev, UpdatedAtMs: chosen.UpdatedAtMs, DeviceID: chosen.DeviceID, Deleted: chosen.Deleted},
				}
				switch out.Kind {
				case OutcomeSaved:
					ko.pushed = 1
				case OutcomeSkipped:
					ko.pulled = 1
				case OutcomeConflict:
					ko.pulled = 1
					ko.conflicts = 1
				}
				return ko, nil
			}
			if err != nil {
				return keyOutcome{}, err
			}
			return keyOutcome{
				key:      key,
				putLocal: &saved,
				pushed:   1,
				cursor:   &keySyncState{RemoteVer: ver, Rev: saved.Rev, UpdatedAtMs: saved.UpdatedAtMs, DeviceID: saved.DeviceID, Deleted: false},
			}, nil
		}

		// Both sides present.
		if loc.Rev == rem.rec.Rev && loc.UpdatedAtMs == rem.rec.UpdatedAtMs && loc.DeviceID == rem.rec.DeviceID && loc.Deleted == rem.rec.Deleted {
			return keyOutcome{
				key: key,
				cursor: &keySyncState{
					RemoteVer: rem.obj.Version, Rev: rem.rec.Rev, UpdatedAtMs: rem.rec.UpdatedAtMs,
					DeviceID: rem.rec.DeviceID, Deleted: rem.rec.Deleted,
				},
			}, nil
		}

		switch c.policy.Kind {
		case PolicyLww:
			if rem.rec.winsOverTS(loc.UpdatedAtMs, loc.DeviceID) {
				cs := &keySyncState{RemoteVer: rem.obj.Version, Rev: rem.rec.Rev, UpdatedAtMs: rem.rec.UpdatedAtMs, DeviceID: rem.rec.DeviceID, Deleted: rem.rec.Deleted}
				if rem.rec.Deleted {
					return keyOutcome{key: key, removeKey: true, cursor: cs, pulled: 1, merged: 1}, nil
				}
				e, err := decodeEntry[T](*rem.rec)
				if err != nil {
					return keyOutcome{}, err
				}
				return keyOutcome{key: key, putLocal: &e, cursor: cs, pulled: 1, merged: 1}, nil
			}
			if loc.UpdatedAtMs > rem.rec.UpdatedAtMs || (loc.UpdatedAtMs == rem.rec.UpdatedAtMs && loc.DeviceID > rem.rec.DeviceID) {
				if loc.Deleted {
					if err := c.DeleteAt(ctx, loc.Key, loc.UpdatedAtMs); err != nil {
						return keyOutcome{}, err
					}
					ver, _, _ := c.vault.driver.Head(ctx, rem.path)
					return keyOutcome{
						key: key, pushed: 1,
						cursor: &keySyncState{RemoteVer: ver, Rev: rem.rec.Rev + 1, UpdatedAtMs: loc.UpdatedAtMs, DeviceID: c.vault.deviceID, Deleted: true},
					}, nil
				}
				saved, ver, err := c.writeEntryRaw(ctx, rem.path, loc.Key, loc.Value, rem.rec.Rev+1, loc.UpdatedAtMs, loc.DeviceID, PutCondition{Kind: PutIfMatch, Version: rem.obj.Version})
				if errors.Is(err, ErrPreconditionFailed) {
					out, pErr := c.executePut(ctx, loc.Key, loc.Value, nil, loc.UpdatedAtMs, Lww[T]())
					if pErr != nil {
						return keyOutcome{}, pErr
					}
					ver, _, _ = c.vault.driver.Head(ctx, rem.path)
					if out.Kind == OutcomeSaved {
						saved = out.Entry
					} else {
						saved = out.Remote
					}
				} else if err != nil {
					return keyOutcome{}, err
				}
				return keyOutcome{
					key: key, putLocal: &saved, pushed: 1,
					cursor: &keySyncState{RemoteVer: ver, Rev: saved.Rev, UpdatedAtMs: saved.UpdatedAtMs, DeviceID: saved.DeviceID, Deleted: false},
				}, nil
			}
			return keyOutcome{
				key:    key,
				cursor: &keySyncState{RemoteVer: rem.obj.Version, Rev: rem.rec.Rev, UpdatedAtMs: rem.rec.UpdatedAtMs, DeviceID: rem.rec.DeviceID, Deleted: rem.rec.Deleted},
			}, nil

		case PolicyKeepBoth:
			if rem.rec.Deleted {
				cs := &keySyncState{RemoteVer: rem.obj.Version, Rev: rem.rec.Rev, UpdatedAtMs: rem.rec.UpdatedAtMs, DeviceID: rem.rec.DeviceID, Deleted: true}
				if !loc.Deleted && loc.UpdatedAtMs > rem.rec.UpdatedAtMs {
					if _, err := c.writeConflictCopy(ctx, key, loc.Value); err != nil {
						return keyOutcome{}, err
					}
					return keyOutcome{key: key, removeKey: true, cursor: cs, pulled: 1, conflicts: 1}, nil
				}
				return keyOutcome{key: key, removeKey: true, cursor: cs, pulled: 1}, nil
			}
			remEntry, err := decodeEntry[T](*rem.rec)
			if err != nil {
				return keyOutcome{}, err
			}
			if remEntry.Rev > loc.Rev && loc.UpdatedAtMs <= remEntry.UpdatedAtMs {
				return keyOutcome{
					key: key, putLocal: &remEntry, pulled: 1,
					cursor: &keySyncState{RemoteVer: rem.obj.Version, Rev: remEntry.Rev, UpdatedAtMs: remEntry.UpdatedAtMs, DeviceID: remEntry.DeviceID},
				}, nil
			}
			if loc.Rev >= remEntry.Rev && loc.DeviceID == remEntry.DeviceID && loc.UpdatedAtMs > remEntry.UpdatedAtMs {
				saved, ver, err := c.writeEntryRaw(ctx, rem.path, loc.Key, loc.Value, remEntry.Rev+1, loc.UpdatedAtMs, loc.DeviceID, PutCondition{Kind: PutIfMatch, Version: rem.obj.Version})
				if err != nil {
					return keyOutcome{}, err
				}
				return keyOutcome{
					key: key, putLocal: &saved, pushed: 1,
					cursor: &keySyncState{RemoteVer: ver, Rev: saved.Rev, UpdatedAtMs: saved.UpdatedAtMs, DeviceID: saved.DeviceID},
				}, nil
			}
			if _, err := c.writeConflictCopy(ctx, key, loc.Value); err != nil {
				return keyOutcome{}, err
			}
			return keyOutcome{
				key: key, putLocal: &remEntry, pulled: 1, conflicts: 1,
				cursor: &keySyncState{RemoteVer: rem.obj.Version, Rev: remEntry.Rev, UpdatedAtMs: remEntry.UpdatedAtMs, DeviceID: remEntry.DeviceID},
			}, nil

		case PolicyFail:
			return keyOutcome{}, fmt.Errorf("%w: sync conflict on key %s", ErrPreconditionFailed, key)

		case PolicyCustom:
			if rem.rec.Deleted || loc.Deleted {
				if rem.rec.winsOverTS(loc.UpdatedAtMs, loc.DeviceID) {
					cs := &keySyncState{RemoteVer: rem.obj.Version, Rev: rem.rec.Rev, UpdatedAtMs: rem.rec.UpdatedAtMs, DeviceID: rem.rec.DeviceID, Deleted: rem.rec.Deleted}
					if rem.rec.Deleted {
						return keyOutcome{key: key, removeKey: true, cursor: cs, pulled: 1}, nil
					}
					e, err := decodeEntry[T](*rem.rec)
					if err != nil {
						return keyOutcome{}, err
					}
					return keyOutcome{key: key, putLocal: &e, cursor: cs, pulled: 1}, nil
				}
				if loc.Deleted {
					if err := c.DeleteAt(ctx, loc.Key, loc.UpdatedAtMs); err != nil {
						return keyOutcome{}, err
					}
					ver, _, _ := c.vault.driver.Head(ctx, rem.path)
					return keyOutcome{
						key: key, pushed: 1,
						cursor: &keySyncState{RemoteVer: ver, Rev: rem.rec.Rev + 1, UpdatedAtMs: loc.UpdatedAtMs, DeviceID: c.vault.deviceID, Deleted: true},
					}, nil
				}
				saved, ver, err := c.writeEntryRaw(ctx, rem.path, loc.Key, loc.Value, rem.rec.Rev+1, loc.UpdatedAtMs, loc.DeviceID, PutCondition{Kind: PutIfMatch, Version: rem.obj.Version})
				if err != nil {
					return keyOutcome{}, err
				}
				return keyOutcome{
					key: key, putLocal: &saved, pushed: 1,
					cursor: &keySyncState{RemoteVer: ver, Rev: saved.Rev, UpdatedAtMs: saved.UpdatedAtMs, DeviceID: saved.DeviceID},
				}, nil
			}
			remEntry, err := decodeEntry[T](*rem.rec)
			if err != nil {
				return keyOutcome{}, err
			}
			mergedVal := c.policy.Merge(loc, remEntry)
			ts := max(max(loc.UpdatedAtMs, remEntry.UpdatedAtMs), nowMs())
			nextRev := max(loc.Rev, remEntry.Rev) + 1
			saved, ver, err := c.writeEntryRaw(ctx, rem.path, key, mergedVal, nextRev, ts, c.vault.deviceID, PutCondition{Kind: PutIfMatch, Version: rem.obj.Version})
			if err != nil {
				return keyOutcome{}, err
			}
			return keyOutcome{
				key: key, putLocal: &saved, pushed: 1, merged: 1,
				cursor: &keySyncState{RemoteVer: ver, Rev: saved.Rev, UpdatedAtMs: saved.UpdatedAtMs, DeviceID: saved.DeviceID},
			}, nil
		}
		return keyOutcome{key: key}, nil
	})
	if err != nil {
		return SyncReport{}, err
	}

	// 6. Commit all local mutations and cursor atomically in a single batch.
	if err := local.BeginBatch(); err != nil {
		return SyncReport{}, err
	}
	for _, o := range outcomes {
		report.Pushed += o.pushed
		report.Pulled += o.pulled
		report.Merged += o.merged
		report.Conflicts += o.conflicts
		if o.putLocal != nil {
			if err := local.Put(*o.putLocal); err != nil {
				return SyncReport{}, err
			}
		} else if o.removeKey {
			if err := local.Remove(o.key); err != nil {
				return SyncReport{}, err
			}
		}
		if o.cursor != nil {
			nextCursor.Versions[o.key] = *o.cursor
		}
	}
	curBytes, err := json.Marshal(nextCursor)
	if err != nil {
		return SyncReport{}, err
	}
	if err := local.SetCursor(string(curBytes)); err != nil {
		return SyncReport{}, err
	}
	if err := local.CommitBatch(); err != nil {
		return SyncReport{}, err
	}
	return report, nil
}

// --- Blobs (Content-Addressed Deduplicated Binary Store) ---

type Blobs struct {
	vault         *Vault
	scopeSegments []string
}

func (b *Blobs) prefix() (string, error) {
	sp, err := validateScopeSegments(b.scopeSegments)
	if err != nil {
		return "", err
	}
	return sp + "/blobs/", nil
}

func normalizeBlobHash(hash string) (string, error) {
	if len(hash) != 64 {
		return "", fmt.Errorf("%w: invalid sha256 blob hash %q", ErrInvalidArgument, hash)
	}
	for i := 0; i < len(hash); i++ {
		c := hash[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return "", fmt.Errorf("%w: invalid sha256 blob hash %q", ErrInvalidArgument, hash)
		}
	}
	return strings.ToLower(hash), nil
}

func (b *Blobs) blobPath(normalizedHash string) (string, error) {
	pref, err := b.prefix()
	if err != nil {
		return "", err
	}
	return pref + normalizedHash, nil
}

// Put uploads data addressed by its plaintext SHA-256 hash.
// Skips encryption & upload if Head() confirms the blob already exists.
func (b *Blobs) Put(ctx context.Context, data []byte) (string, error) {
	hash := sha256Hex(data)
	path, err := b.blobPath(hash)
	if err != nil {
		return "", err
	}
	_, exists, err := b.vault.driver.Head(ctx, path)
	if err != nil {
		return "", err
	}
	if exists {
		return hash, nil
	}
	sealed, err := b.vault.cipher.seal(path, data)
	if err != nil {
		return "", err
	}
	_, err = b.vault.driver.Put(ctx, path, sealed, PutCondition{Kind: PutIfAbsent})
	if err != nil && !errors.Is(err, ErrPreconditionFailed) {
		return "", err
	}
	return hash, nil
}

// Get fetches, decrypts, and verifies the SHA-256 integrity of the blob.
func (b *Blobs) Get(ctx context.Context, hash string) ([]byte, error) {
	expected, err := normalizeBlobHash(hash)
	if err != nil {
		return nil, err
	}
	path, err := b.blobPath(expected)
	if err != nil {
		return nil, err
	}
	obj, err := b.vault.driver.Get(ctx, path)
	if err != nil || obj == nil {
		return nil, err
	}
	plain, err := b.vault.cipher.open(path, obj.Data)
	if err != nil {
		return nil, err
	}
	if actual := sha256Hex(plain); actual != expected {
		return nil, fmt.Errorf("%w: blob integrity mismatch for %s: got %s", ErrCrypto, expected, actual)
	}
	return plain, nil
}

func (b *Blobs) Exists(ctx context.Context, hash string) (bool, error) {
	expected, err := normalizeBlobHash(hash)
	if err != nil {
		return false, err
	}
	path, err := b.blobPath(expected)
	if err != nil {
		return false, err
	}
	_, exists, err := b.vault.driver.Head(ctx, path)
	return exists, err
}

func (b *Blobs) Delete(ctx context.Context, hash string) error {
	expected, err := normalizeBlobHash(hash)
	if err != nil {
		return err
	}
	path, err := b.blobPath(expected)
	if err != nil {
		return err
	}
	return b.vault.driver.Delete(ctx, path)
}

func (b *Blobs) List(ctx context.Context) ([]string, error) {
	pref, err := b.prefix()
	if err != nil {
		return nil, err
	}
	paths, err := b.vault.driver.List(ctx, pref)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if h, ok := strings.CutPrefix(p, pref); ok {
			if norm, err := normalizeBlobHash(h); err == nil {
				out = append(out, norm)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// --- Parallel helper ---

func parallelMap[I, O any](ctx context.Context, items []I, concurrency int, fn func(context.Context, I) (O, error)) ([]O, error) {
	n := len(items)
	if n == 0 {
		return nil, nil
	}
	if n == 1 || concurrency <= 1 {
		out := make([]O, n)
		for i, item := range items {
			v, err := fn(ctx, item)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	workers := min(n, concurrency)
	out := make([]O, n)
	var next atomic.Int64
	var errOnce sync.Once
	var firstErr error
	var wg sync.WaitGroup
	wg.Add(workers)

	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for {
				if ctx.Err() != nil {
					return
				}
				idx := int(next.Add(1) - 1)
				if idx >= n {
					return
				}
				v, err := fn(ctx, items[idx])
				if err != nil {
					errOnce.Do(func() {
						firstErr = err
						cancel()
					})
					return
				}
				out[idx] = v
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

func nowMs() uint64 {
	return uint64(time.Now().UnixMilli())
}
