package stow

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Client is a namespace-isolated Stow sync client for a single app (e.g. "zoet", "beck", "quiet").
type Client struct {
	appID   string
	profile *VaultProfile
	driver  StorageDriver
	cipher  *cipherBox
}

// Open discovers and opens an unencrypted shared Vault at ~/.config/stow/vault.json (or STOW_VAULT_PATH).
func Open(appID string) (*Client, error) {
	prof, err := LoadDefaultProfile()
	if err != nil {
		return nil, err
	}
	return OpenWithProfile(appID, prof, "")
}

// OpenEncrypted discovers and unlocks an encrypted shared Vault with the user's passphrase.
func OpenEncrypted(appID, passphrase string) (*Client, error) {
	prof, err := LoadDefaultProfile()
	if err != nil {
		return nil, err
	}
	return OpenWithProfile(appID, prof, passphrase)
}

// OpenWithProfile opens a Stow client using an explicit VaultProfile.
func OpenWithProfile(appID string, profile *VaultProfile, passphrase string) (*Client, error) {
	id, err := validateAppID(appID)
	if err != nil {
		return nil, err
	}
	if profile == nil {
		return nil, fmt.Errorf("%w: nil profile", ErrInvalidArgument)
	}
	c, err := profile.Encryption.unlock(passphrase)
	if err != nil {
		return nil, err
	}
	drv, err := buildDriver(profile.Backend)
	if err != nil {
		return nil, err
	}
	return &Client{
		appID:   id,
		profile: profile,
		driver:  drv,
		cipher:  c,
	}, nil
}

func (c *Client) AppID() string          { return c.appID }
func (c *Client) DeviceID() string       { return c.profile.DeviceID }
func (c *Client) Profile() *VaultProfile { return c.profile }
func (c *Client) KV() *KVStore           { return &KVStore{c: c} }
func (c *Client) Docs() *DocStore        { return &DocStore{c: c} }
func (c *Client) Blobs() *BlobStore      { return &BlobStore{c: c} }

func validateAppID(appID string) (string, error) {
	trimmed := strings.TrimSpace(appID)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty app id", ErrInvalidAppID)
	}
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.'
		if !ok {
			return "", fmt.Errorf("%w: %q", ErrInvalidAppID, appID)
		}
	}
	return trimmed, nil
}

// --- KVStore (Per-Key LWW) ---

type KVRecord struct {
	Key         string          `json:"key"`
	Value       json.RawMessage `json:"value"`
	UpdatedAtMs uint64          `json:"updated_at_ms"`
	DeviceID    string          `json:"device_id"`
	Deleted     bool            `json:"deleted"`
}

func (r KVRecord) WinsOver(other KVRecord) bool {
	if r.UpdatedAtMs != other.UpdatedAtMs {
		return r.UpdatedAtMs > other.UpdatedAtMs
	}
	return r.DeviceID > other.DeviceID
}

type KVSyncReport struct {
	Pushed int
	Pulled int
	Merged int
}

type KVStore struct {
	c *Client
}

func (s *KVStore) keyPath(key string) (string, error) {
	if strings.TrimSpace(key) == "" {
		return "", fmt.Errorf("%w: empty kv key", ErrInvalidArgument)
	}
	return fmt.Sprintf("apps/%s/kv/%s.json", s.c.appID, sha256Hex([]byte(key))), nil
}

func (s *KVStore) prefix() string {
	return fmt.Sprintf("apps/%s/kv/", s.c.appID)
}

func (s *KVStore) Set(ctx context.Context, key string, value any) (KVRecord, error) {
	return s.SetWithTimestamp(ctx, key, value, uint64(time.Now().UnixMilli()))
}

func (s *KVStore) SetWithTimestamp(ctx context.Context, key string, value any, updatedAtMs uint64) (KVRecord, error) {
	rawVal, err := json.Marshal(value)
	if err != nil {
		return KVRecord{}, err
	}
	rec := KVRecord{
		Key:         key,
		Value:       rawVal,
		UpdatedAtMs: updatedAtMs,
		DeviceID:    s.c.profile.DeviceID,
		Deleted:     false,
	}
	return s.putRecord(ctx, rec)
}

func (s *KVStore) Get(ctx context.Context, key string, dest any) (bool, error) {
	rec, found, err := s.GetRecord(ctx, key)
	if err != nil || !found || rec.Deleted {
		return false, err
	}
	if err := json.Unmarshal(rec.Value, dest); err != nil {
		return false, err
	}
	return true, nil
}

func (s *KVStore) GetRecord(ctx context.Context, key string) (KVRecord, bool, error) {
	path, err := s.keyPath(key)
	if err != nil {
		return KVRecord{}, false, err
	}
	return s.readRecordAt(ctx, path)
}

func (s *KVStore) Delete(ctx context.Context, key string) (KVRecord, error) {
	rec := KVRecord{
		Key:         key,
		Value:       json.RawMessage("null"),
		UpdatedAtMs: uint64(time.Now().UnixMilli()),
		DeviceID:    s.c.profile.DeviceID,
		Deleted:     true,
	}
	return s.putRecord(ctx, rec)
}

func (s *KVStore) List(ctx context.Context) ([]KVRecord, error) {
	paths, err := s.c.driver.List(ctx, s.prefix())
	if err != nil {
		return nil, err
	}
	var out []KVRecord
	for _, p := range paths {
		rec, found, err := s.readRecordAt(ctx, p)
		if err != nil {
			return nil, err
		}
		if found && !rec.Deleted {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// SyncMap performs bidirectional LWW sync between `local` and the remote vault.
func (s *KVStore) SyncMap(ctx context.Context, local map[string]KVRecord) (KVSyncReport, error) {
	var report KVSyncReport
	paths, err := s.c.driver.List(ctx, s.prefix())
	if err != nil {
		return report, err
	}
	remote := make(map[string]KVRecord, len(paths))
	for _, p := range paths {
		rec, found, err := s.readRecordAt(ctx, p)
		if err != nil {
			return report, err
		}
		if found {
			remote[rec.Key] = rec
		}
	}

	for k, rem := range remote {
		loc, exists := local[k]
		if !exists {
			local[k] = rem
			report.Pulled++
		} else if rem.WinsOver(loc) {
			local[k] = rem
			report.Pulled++
			report.Merged++
		}
	}

	for k, loc := range local {
		rem, exists := remote[k]
		if !exists || loc.WinsOver(rem) {
			if _, err := s.putRecord(ctx, loc); err != nil {
				return report, err
			}
			report.Pushed++
		}
	}
	return report, nil
}

func (s *KVStore) readRecordAt(ctx context.Context, path string) (KVRecord, bool, error) {
	obj, err := s.c.driver.Get(ctx, path)
	if err != nil || obj == nil {
		return KVRecord{}, false, err
	}
	plain, err := s.c.cipher.open(path, obj.Data)
	if err != nil {
		return KVRecord{}, false, err
	}
	var rec KVRecord
	if err := json.Unmarshal(plain, &rec); err != nil {
		return KVRecord{}, false, err
	}
	return rec, true, nil
}

func (s *KVStore) putRecord(ctx context.Context, rec KVRecord) (KVRecord, error) {
	path, err := s.keyPath(rec.Key)
	if err != nil {
		return KVRecord{}, err
	}
	existing, err := s.c.driver.Get(ctx, path)
	if err != nil {
		return KVRecord{}, err
	}
	cond := PutCondition{Kind: PutAlways}
	if existing != nil {
		plain, err := s.c.cipher.open(path, existing.Data)
		if err != nil {
			return KVRecord{}, err
		}
		var remote KVRecord
		if err := json.Unmarshal(plain, &remote); err != nil {
			return KVRecord{}, err
		}
		if remote.WinsOver(rec) {
			return remote, nil
		}
		cond = PutCondition{Kind: PutIfMatch, Version: existing.Version}
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return KVRecord{}, err
	}
	sealed, err := s.c.cipher.seal(path, raw)
	if err != nil {
		return KVRecord{}, err
	}
	if _, err := s.c.driver.Put(ctx, path, sealed, cond); err != nil {
		return KVRecord{}, err
	}
	return rec, nil
}

// --- DocStore (Versioned Documents + Conflict Copies) ---

type Document struct {
	ID          string `json:"id"`
	Rev         uint64 `json:"rev"`
	UpdatedAtMs uint64 `json:"updated_at_ms"`
	DeviceID    string `json:"device_id"`
	ContentType string `json:"content_type"`
	ContentB64  string `json:"content_b64"`
}

func (d Document) ContentBytes() ([]byte, error) {
	return base64.StdEncoding.DecodeString(d.ContentB64)
}

type DocPutResult struct {
	Conflict    bool
	Saved       *Document
	Remote      *Document
	ConflictDoc *Document
}

type DocStore struct {
	c *Client
}

func (s *DocStore) docPath(id string) (string, error) {
	clean := strings.Trim(strings.TrimSpace(id), "/")
	if clean == "" {
		return "", fmt.Errorf("%w: empty doc id", ErrInvalidArgument)
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == ".." || seg == "." {
			return "", fmt.Errorf("%w: invalid doc id %q", ErrInvalidArgument, id)
		}
	}
	return fmt.Sprintf("apps/%s/docs/%s.json", s.c.appID, clean), nil
}

func (s *DocStore) prefix() string {
	return fmt.Sprintf("apps/%s/docs/", s.c.appID)
}

func (s *DocStore) Get(ctx context.Context, id string) (*Document, error) {
	path, err := s.docPath(id)
	if err != nil {
		return nil, err
	}
	obj, err := s.c.driver.Get(ctx, path)
	if err != nil || obj == nil {
		return nil, err
	}
	plain, err := s.c.cipher.open(path, obj.Data)
	if err != nil {
		return nil, err
	}
	var doc Document
	if err := json.Unmarshal(plain, &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

func (s *DocStore) Put(ctx context.Context, id string, content []byte, contentType string) (*Document, error) {
	existing, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	nextRev := uint64(1)
	if existing != nil {
		nextRev = existing.Rev + 1
	}
	doc := Document{
		ID:          id,
		Rev:         nextRev,
		UpdatedAtMs: uint64(time.Now().UnixMilli()),
		DeviceID:    s.c.profile.DeviceID,
		ContentType: contentType,
		ContentB64:  base64.StdEncoding.EncodeToString(content),
	}
	path, err := s.docPath(id)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	sealed, err := s.c.cipher.seal(path, raw)
	if err != nil {
		return nil, err
	}
	if _, err := s.c.driver.Put(ctx, path, sealed, PutCondition{Kind: PutAlways}); err != nil {
		return nil, err
	}
	return &doc, nil
}

// PutChecked writes a new revision expecting `baseRev`. If another device already pushed
// a newer revision, the local edit is preserved in `<id>.conflict.<device_id>.<ts>`.
func (s *DocStore) PutChecked(ctx context.Context, id string, baseRev uint64, content []byte, contentType string) (*DocPutResult, error) {
	path, err := s.docPath(id)
	if err != nil {
		return nil, err
	}
	existing, err := s.c.driver.Get(ctx, path)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		plain, err := s.c.cipher.open(path, existing.Data)
		if err != nil {
			return nil, err
		}
		var remote Document
		if err := json.Unmarshal(plain, &remote); err != nil {
			return nil, err
		}
		if remote.Rev > baseRev && remote.DeviceID != s.c.profile.DeviceID {
			conflictID := fmt.Sprintf("%s.conflict.%s.%d", id, s.c.profile.DeviceID, time.Now().UnixMilli())
			conflictDoc, err := s.Put(ctx, conflictID, content, contentType)
			if err != nil {
				return nil, err
			}
			return &DocPutResult{
				Conflict:    true,
				Remote:      &remote,
				ConflictDoc: conflictDoc,
			}, nil
		}
		doc := Document{
			ID:          id,
			Rev:         remote.Rev + 1,
			UpdatedAtMs: uint64(time.Now().UnixMilli()),
			DeviceID:    s.c.profile.DeviceID,
			ContentType: contentType,
			ContentB64:  base64.StdEncoding.EncodeToString(content),
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			return nil, err
		}
		sealed, err := s.c.cipher.seal(path, raw)
		if err != nil {
			return nil, err
		}
		if _, err := s.c.driver.Put(ctx, path, sealed, PutCondition{Kind: PutIfMatch, Version: existing.Version}); err != nil {
			return nil, err
		}
		return &DocPutResult{Saved: &doc}, nil
	}

	doc := Document{
		ID:          id,
		Rev:         1,
		UpdatedAtMs: uint64(time.Now().UnixMilli()),
		DeviceID:    s.c.profile.DeviceID,
		ContentType: contentType,
		ContentB64:  base64.StdEncoding.EncodeToString(content),
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	sealed, err := s.c.cipher.seal(path, raw)
	if err != nil {
		return nil, err
	}
	if _, err := s.c.driver.Put(ctx, path, sealed, PutCondition{Kind: PutIfAbsent}); err != nil {
		return nil, err
	}
	return &DocPutResult{Saved: &doc}, nil
}

func (s *DocStore) Delete(ctx context.Context, id string) error {
	path, err := s.docPath(id)
	if err != nil {
		return err
	}
	return s.c.driver.Delete(ctx, path)
}

func (s *DocStore) ListIDs(ctx context.Context) ([]string, error) {
	prefix := s.prefix()
	paths, err := s.c.driver.List(ctx, prefix)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, p := range paths {
		if strings.HasPrefix(p, prefix) && strings.HasSuffix(p, ".json") {
			ids = append(ids, strings.TrimSuffix(strings.TrimPrefix(p, prefix), ".json"))
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// --- BlobStore (Content-Addressed Deduplicated Blobs) ---

type BlobStore struct {
	c *Client
}

func (s *BlobStore) blobPath(hash string) (string, error) {
	if len(hash) != 64 {
		return "", fmt.Errorf("%w: invalid sha256 blob hash %q", ErrInvalidArgument, hash)
	}
	return fmt.Sprintf("apps/%s/blobs/%s", s.c.appID, strings.ToLower(hash)), nil
}

func (s *BlobStore) Put(ctx context.Context, data []byte) (string, error) {
	hash := sha256Hex(data)
	path, err := s.blobPath(hash)
	if err != nil {
		return "", err
	}
	sealed, err := s.c.cipher.seal(path, data)
	if err != nil {
		return "", err
	}
	_, err = s.c.driver.Put(ctx, path, sealed, PutCondition{Kind: PutIfAbsent})
	if err != nil && !errors.Is(err, ErrPreconditionFailed) {
		return "", err
	}
	return hash, nil
}

func (s *BlobStore) Get(ctx context.Context, hash string) ([]byte, error) {
	path, err := s.blobPath(hash)
	if err != nil {
		return nil, err
	}
	obj, err := s.c.driver.Get(ctx, path)
	if err != nil || obj == nil {
		return nil, err
	}
	return s.c.cipher.open(path, obj.Data)
}

func (s *BlobStore) Delete(ctx context.Context, hash string) error {
	path, err := s.blobPath(hash)
	if err != nil {
		return err
	}
	return s.c.driver.Delete(ctx, path)
}
