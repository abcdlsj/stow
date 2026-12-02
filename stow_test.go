package stow

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSharedVaultIsolationAndE2EE(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	vaultData := filepath.Join(tmp, "vault-data")
	vaultFile := filepath.Join(tmp, "vault.json")

	t.Setenv(EnvVaultPath, vaultFile)

	prof, err := InitLocalVault(vaultData, "my-secret-pass", true)
	if err != nil {
		t.Fatalf("InitLocalVault: %v", err)
	}
	if prof.Encryption.Mode != "xchacha20poly1305" {
		t.Fatalf("unexpected encryption mode: %s", prof.Encryption.Mode)
	}

	discovered, err := DiscoverVault()
	if err != nil || discovered == nil || discovered.VaultID != prof.VaultID {
		t.Fatalf("DiscoverVault failed: prof=%v err=%v", discovered, err)
	}

	zoet, err := OpenEncrypted("zoet", "my-secret-pass")
	if err != nil {
		t.Fatalf("OpenEncrypted zoet: %v", err)
	}
	beck, err := OpenEncrypted("beck", "my-secret-pass")
	if err != nil {
		t.Fatalf("OpenEncrypted beck: %v", err)
	}

	if _, err := zoet.KV().Set(ctx, "volume", 0.85); err != nil {
		t.Fatalf("zoet set: %v", err)
	}
	if _, err := beck.KV().Set(ctx, "volume", 0.25); err != nil {
		t.Fatalf("beck set: %v", err)
	}

	var zVol, bVol float64
	if ok, err := zoet.KV().Get(ctx, "volume", &zVol); err != nil || !ok || zVol != 0.85 {
		t.Fatalf("zoet get: ok=%v val=%v err=%v", ok, zVol, err)
	}
	if ok, err := beck.KV().Get(ctx, "volume", &bVol); err != nil || !ok || bVol != 0.25 {
		t.Fatalf("beck get: ok=%v val=%v err=%v", ok, bVol, err)
	}

	// Verify ciphertext on disk starts with STOW1 magic.
	entries, err := os.ReadDir(filepath.Join(vaultData, "apps", "zoet", "kv"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 kv file, got %d err=%v", len(entries), err)
	}
	raw, err := os.ReadFile(filepath.Join(vaultData, "apps", "zoet", "kv", entries[0].Name()))
	if err != nil || !bytes.HasPrefix(raw, []byte("STOW1")) {
		t.Fatalf("expected STOW1 encrypted envelope on disk")
	}

	// Wrong passphrase must be rejected.
	if _, err := OpenEncrypted("zoet", "wrong-pass"); err == nil {
		t.Fatalf("expected wrong passphrase to fail")
	}
}

func TestMultiDeviceKVSyncDocConflictAndBlobDedup(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	vaultData := filepath.Join(tmp, "vault-data")

	pA, err := InitLocalVault(vaultData, "pass", false)
	if err != nil {
		t.Fatalf("InitLocalVault: %v", err)
	}
	pA.DeviceID = "dev_a"
	pB := *pA
	pB.DeviceID = "dev_b"

	devA, err := OpenWithProfile("quiet", pA, "pass")
	if err != nil {
		t.Fatalf("open devA: %v", err)
	}
	devB, err := OpenWithProfile("quiet", &pB, "pass")
	if err != nil {
		t.Fatalf("open devB: %v", err)
	}

	// Bidirectional KV LWW merge.
	if _, err := devA.KV().SetWithTimestamp(ctx, "theme", "dark", 1000); err != nil {
		t.Fatalf("devA set: %v", err)
	}
	localB := map[string]KVRecord{
		"theme": {
			Key:         "theme",
			Value:       json.RawMessage(`"light"`),
			UpdatedAtMs: 2000,
			DeviceID:    "dev_b",
		},
	}
	rep, err := devB.KV().SyncMap(ctx, localB)
	if err != nil || rep.Pushed != 1 {
		t.Fatalf("SyncMap: rep=%+v err=%v", rep, err)
	}
	var theme string
	if ok, err := devA.KV().Get(ctx, "theme", &theme); err != nil || !ok || theme != "light" {
		t.Fatalf("expected theme=light, got ok=%v val=%q err=%v", ok, theme, err)
	}

	// Document conflict creates conflict copy without losing edits.
	doc1, err := devA.Docs().Put(ctx, "notes/hello", []byte("v1"), "text/markdown")
	if err != nil || doc1.Rev != 1 {
		t.Fatalf("put doc1: %+v err=%v", doc1, err)
	}
	res2, err := devA.Docs().PutChecked(ctx, "notes/hello", 1, []byte("v2 from A"), "text/markdown")
	if err != nil || res2.Conflict || res2.Saved.Rev != 2 {
		t.Fatalf("putChecked A: %+v err=%v", res2, err)
	}
	conflict, err := devB.Docs().PutChecked(ctx, "notes/hello", 1, []byte("v2 from B"), "text/markdown")
	if err != nil || !conflict.Conflict {
		t.Fatalf("expected conflict for devB, got %+v err=%v", conflict, err)
	}
	if !strings.HasPrefix(conflict.ConflictDoc.ID, "notes/hello.conflict.dev_b.") {
		t.Fatalf("unexpected conflict id: %s", conflict.ConflictDoc.ID)
	}

	// Blob deduplication.
	h1, err := devA.Blobs().Put(ctx, []byte("hello-blob"))
	if err != nil {
		t.Fatalf("blob put A: %v", err)
	}
	h2, err := devB.Blobs().Put(ctx, []byte("hello-blob"))
	if err != nil || h1 != h2 {
		t.Fatalf("blob dedup mismatch: h1=%s h2=%s err=%v", h1, h2, err)
	}
	got, err := devB.Blobs().Get(ctx, h1)
	if err != nil || string(got) != "hello-blob" {
		t.Fatalf("blob get: got=%q err=%v", string(got), err)
	}
}

func TestRustGoCrossLanguageInterop(t *testing.T) {
	if _, err := exec.LookPath("cargo"); err != nil {
		t.Skip("cargo not available; skipping Rust<->Go interop test")
	}

	ctx := context.Background()
	tmp := t.TempDir()
	vaultData := filepath.Join(tmp, "vault-data")
	vaultFile := filepath.Join(tmp, "vault.json")
	pass := "cross-lang-secret-2026"

	prof, err := InitLocalVault(vaultData, pass, false)
	if err != nil {
		t.Fatalf("InitLocalVault: %v", err)
	}
	if err := prof.SaveTo(vaultFile); err != nil {
		t.Fatalf("SaveTo: %v", err)
	}

	goClient, err := OpenWithProfile("interop", prof, pass)
	if err != nil {
		t.Fatalf("OpenWithProfile: %v", err)
	}
	if _, err := goClient.KV().Set(ctx, "greeting", "from-go"); err != nil {
		t.Fatalf("go kv set: %v", err)
	}
	if _, err := goClient.Docs().Put(ctx, "hello", []byte("doc-from-go"), "text/plain"); err != nil {
		t.Fatalf("go doc put: %v", err)
	}
	goBlobHash, err := goClient.Blobs().Put(ctx, []byte("blob-from-go"))
	if err != nil {
		t.Fatalf("go blob put: %v", err)
	}

	cmd := exec.Command("cargo", "run", "--quiet", "--example", "interop_helper", "--", vaultFile, pass, goBlobHash)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("rust interop_helper failed: %v\n%s", err, string(out))
	}
	rustBlobHash := strings.TrimSpace(string(out))

	// Verify Rust -> Go decryption across KV, Docs, and Blobs.
	var reply string
	if ok, err := goClient.KV().Get(ctx, "reply", &reply); err != nil || !ok || reply != "from-rust" {
		t.Fatalf("go read rust kv: ok=%v val=%q err=%v", ok, reply, err)
	}
	doc, err := goClient.Docs().Get(ctx, "hello-rust")
	if err != nil || doc == nil {
		t.Fatalf("go read rust doc: doc=%v err=%v", doc, err)
	}
	docBytes, err := doc.ContentBytes()
	if err != nil || string(docBytes) != "doc-from-rust" {
		t.Fatalf("go read rust doc bytes: got=%q err=%v", string(docBytes), err)
	}
	blobBytes, err := goClient.Blobs().Get(ctx, rustBlobHash)
	if err != nil || string(blobBytes) != "blob-from-rust" {
		t.Fatalf("go read rust blob: got=%q err=%v", string(blobBytes), err)
	}
}
