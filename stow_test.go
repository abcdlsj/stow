package stow

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type metricsDriver struct {
	inner    StorageDriver
	gets     atomic.Int64
	heads    atomic.Int64
	puts     atomic.Int64
	getDelay time.Duration
}

func (m *metricsDriver) Get(ctx context.Context, path string) (*StoredObject, error) {
	m.gets.Add(1)
	if m.getDelay > 0 {
		time.Sleep(m.getDelay)
	}
	return m.inner.Get(ctx, path)
}

func (m *metricsDriver) Head(ctx context.Context, path string) (string, bool, error) {
	m.heads.Add(1)
	return m.inner.Head(ctx, path)
}

func (m *metricsDriver) Put(ctx context.Context, path string, data []byte, cond PutCondition) (string, error) {
	m.puts.Add(1)
	return m.inner.Put(ctx, path, data, cond)
}

func (m *metricsDriver) Delete(ctx context.Context, path string) error {
	return m.inner.Delete(ctx, path)
}

func (m *metricsDriver) List(ctx context.Context, prefix string) ([]string, error) {
	return m.inner.List(ctx, prefix)
}

func (m *metricsDriver) ListMeta(ctx context.Context, prefix string) ([]ObjectMeta, error) {
	return m.inner.ListMeta(ctx, prefix)
}

func TestV2NestedScopesPoliciesAndConflictUniqueness(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	enc, _, err := EncryptionFromPassphrase("go-v2-pass")
	if err != nil {
		t.Fatal(err)
	}
	prof := NewVaultProfile(BackendConfig{Type: "local", Root: dir}, enc)
	vault, err := OpenWithProfile(prof, WithPassphrase("go-v2-pass"))
	if err != nil {
		t.Fatal(err)
	}

	notes := NewCollection[string](vault.Scope("quiet").Scope("workspace"), "notes", WithPolicy(KeepBoth[string]()))
	out, err := notes.Put(ctx, "doc1", "v1", WithIfRev[string](0))
	if err != nil || out.Kind != OutcomeSaved || out.Entry.Rev != 1 {
		t.Fatalf("unexpected put1: %+v, err=%v", out, err)
	}
	if _, err := notes.Put(ctx, "doc1", "v2", WithIfRev[string](1)); err != nil {
		t.Fatal(err)
	}

	seen := make(map[string]bool)
	for i := 0; i < 10; i++ {
		cOut, err := notes.Put(ctx, "doc1", "stale", WithIfRev[string](1))
		if err != nil || cOut.Kind != OutcomeConflict {
			t.Fatalf("expected conflict, got %+v, err=%v", cOut, err)
		}
		if seen[cOut.ConflictEntry.Key] {
			t.Fatalf("duplicate conflict key: %s", cOut.ConflictEntry.Key)
		}
		seen[cOut.ConflictEntry.Key] = true
	}
	all, err := notes.List(ctx)
	if err != nil || len(all) != 11 {
		t.Fatalf("expected 11 entries, got %d (err=%v)", len(all), err)
	}
}

func TestV2IncrementalSyncZeroDownloadsAndJsonFileStore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	enc, _, err := EncryptionFromPassphrase("sync-pass")
	if err != nil {
		t.Fatal(err)
	}
	prof := NewVaultProfile(BackendConfig{Type: "local", Root: filepath.Join(dir, "remote")}, enc)
	md := &metricsDriver{}
	vault, err := OpenWithProfile(prof, WithPassphrase("sync-pass"), WithLayer(func(next StorageDriver) StorageDriver {
		md.inner = next
		return md
	}))
	if err != nil {
		t.Fatal(err)
	}

	col := NewCollection[int](vault.Scope("zoet"), "items")
	storePath := filepath.Join(dir, "local.json")
	store, err := OpenJsonFileStore[int](storePath)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.BeginBatch()
	for i := 0; i < 80; i++ {
		_ = store.Put(Entry[int]{Key: "k" + strings.Repeat("0", 3-len(itoa(i))) + itoa(i), Value: i, UpdatedAtMs: 1000, DeviceID: "dev_a"})
	}
	if err := store.CommitBatch(); err != nil {
		t.Fatal(err)
	}

	r1, err := col.Sync(ctx, store)
	if err != nil || r1.Pushed != 80 {
		t.Fatalf("r1=%+v err=%v", r1, err)
	}

	// Reopen from disk -> 2nd sync MUST do 0 GETs and skip all 80!
	reopened, err := OpenJsonFileStore[int](storePath)
	if err != nil {
		t.Fatal(err)
	}
	md.gets.Store(0)
	md.puts.Store(0)
	r2, err := col.Sync(ctx, reopened)
	if err != nil || r2.Skipped != 80 || md.gets.Load() != 0 || md.puts.Load() != 0 {
		t.Fatalf("expected 0 gets / 80 skipped, got r2=%+v gets=%d puts=%d err=%v", r2, md.gets.Load(), md.puts.Load(), err)
	}
}

func TestV2ConcurrentCustomMergeZeroLostUpdates(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	prof := NewVaultProfile(BackendConfig{Type: "local", Root: dir}, EncryptionNone())
	vault, err := OpenWithProfile(prof)
	if err != nil {
		t.Fatal(err)
	}

	col := NewCollection[map[string]bool](vault.Scope("race"), "tags", WithPolicy(Custom(func(local, remote Entry[map[string]bool]) map[string]bool {
		merged := make(map[string]bool, len(local.Value)+len(remote.Value))
		for k := range remote.Value {
			merged[k] = true
		}
		for k := range local.Value {
			merged[k] = true
		}
		return merged
	})))

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				key := "g" + itoa(gid) + "-" + itoa(i)
				if _, err := col.Put(ctx, "shared", map[string]bool{key: true}); err != nil {
					t.Errorf("concurrent put failed: %v", err)
				}
			}
		}(g)
	}
	wg.Wait()

	final, err := col.Get(ctx, "shared")
	if err != nil || final == nil || len(final.Value) != 60 {
		t.Fatalf("expected 60 merged items, got %v (err=%v)", final, err)
	}
}

func TestV2BlobsDedupAndCorruptionDetection(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	prof := NewVaultProfile(BackendConfig{Type: "local", Root: dir}, EncryptionNone())
	md := &metricsDriver{}
	vault, err := OpenWithProfile(prof, WithLayer(func(next StorageDriver) StorageDriver {
		md.inner = next
		return md
	}))
	if err != nil {
		t.Fatal(err)
	}

	blobs := vault.Scope("zoet").Blobs()
	h1, err := blobs.Put(ctx, []byte("hello-go-blob"))
	if err != nil {
		t.Fatal(err)
	}
	h2, err := blobs.Put(ctx, []byte("hello-go-blob"))
	if err != nil || h1 != h2 || md.puts.Load() != 1 {
		t.Fatalf("expected dedup skip via Head: h1=%s h2=%s puts=%d err=%v", h1, h2, md.puts.Load(), err)
	}

	// Tamper on disk -> SHA-256 check MUST fail with ErrCrypto!
	if err := os.WriteFile(filepath.Join(dir, "apps", "zoet", "blobs", h1), []byte("corrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := blobs.Get(ctx, h1); !errors.Is(err, ErrCrypto) {
		t.Fatalf("expected ErrCrypto on tampered blob, got %v", err)
	}
}

// TestRustGoCrossLanguageInterop verifies bidirectional encrypted STOW1 v0.2
// interoperability between Rust and Go SDKs.
func TestRustGoCrossLanguageInterop(t *testing.T) {
	if _, err := exec.LookPath("cargo"); err != nil {
		t.Skip("cargo not found in PATH")
	}
	ctx := context.Background()
	dir := t.TempDir()
	passphrase := "cross-lang-v2-secret"

	enc, _, err := EncryptionFromPassphrase(passphrase)
	if err != nil {
		t.Fatal(err)
	}
	prof := NewVaultProfile(BackendConfig{Type: "local", Root: filepath.Join(dir, "vault")}, enc)
	profPath := filepath.Join(dir, "vault.json")
	if err := prof.SaveTo(profPath); err != nil {
		t.Fatal(err)
	}

	// 1. Rust writes encrypted collection, nested scope collection, and blob.
	cmdWrite := exec.Command("cargo", "run", "--quiet", "-p", "stow", "--example", "interop_helper", "--", "write", profPath, passphrase)
	outWrite, err := cmdWrite.CombinedOutput()
	if err != nil {
		t.Fatalf("rust interop write failed: %v\n%s", err, string(outWrite))
	}
	var rustBlobHash string
	for _, line := range strings.Split(string(outWrite), "\n") {
		if h, ok := strings.CutPrefix(strings.TrimSpace(line), "RUST_BLOB_HASH="); ok {
			rustBlobHash = h
		}
	}
	if rustBlobHash == "" {
		t.Fatalf("missing RUST_BLOB_HASH in output:\n%s", string(outWrite))
	}

	// 2. Go unlocks the same vault, verifies Rust's encrypted data, and writes Go's data.
	vault, err := Open(WithProfilePath(profPath), WithPassphrase(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	zoet := vault.Scope("zoet")
	settings := NewCollection[map[string]any](zoet, "settings")
	notes := NewCollection[string](zoet.Scope("workspace"), "notes", WithPolicy(KeepBoth[string]()))
	blobs := zoet.Blobs()

	rustKV, err := settings.Get(ctx, "rust_key")
	if err != nil || rustKV == nil || rustKV.Value["from"] != "rust" {
		t.Fatalf("go failed to read rust_key: %+v err=%v", rustKV, err)
	}
	rustNote, err := notes.Get(ctx, "hello")
	if err != nil || rustNote == nil || rustNote.Value != "hello from rust v0.2" {
		t.Fatalf("go failed to read rust note: %+v err=%v", rustNote, err)
	}
	rustBlob, err := blobs.Get(ctx, rustBlobHash)
	if err != nil || string(rustBlob) != "binary-from-rust-v0.2" {
		t.Fatalf("go failed to read rust blob: %q err=%v", string(rustBlob), err)
	}

	if _, err := settings.Put(ctx, "go_key", map[string]any{"from": "go", "ok": true}); err != nil {
		t.Fatal(err)
	}
	if _, err := notes.Put(ctx, "go-note", "hello from go v0.2"); err != nil {
		t.Fatal(err)
	}
	goBlobHash, err := blobs.Put(ctx, []byte("binary-from-go-v0.2"))
	if err != nil {
		t.Fatal(err)
	}

	// 3. Rust verifies Go's encrypted writes.
	cmdVerify := exec.Command("cargo", "run", "--quiet", "-p", "stow", "--example", "interop_helper", "--", "verify", profPath, passphrase, goBlobHash)
	outVerify, err := cmdVerify.CombinedOutput()
	if err != nil {
		t.Fatalf("rust interop verify failed: %v\n%s", err, string(outVerify))
	}
	if !strings.Contains(string(outVerify), "RUST_VERIFY_OK") {
		t.Fatalf("unexpected rust verify output:\n%s", string(outVerify))
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
