package stow

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	ProfileVersion = 1
	EnvVaultPath   = "STOW_VAULT_PATH"
)

type VaultProfile struct {
	Version    uint32           `json:"version"`
	VaultID    string           `json:"vault_id"`
	DeviceID   string           `json:"device_id"`
	Backend    BackendConfig    `json:"backend"`
	Encryption EncryptionConfig `json:"encryption"`
}

type BackendConfig struct {
	Type string `json:"type"` // "s3", "github", "local"

	// S3 / Cloudflare R2 fields
	Endpoint        string `json:"endpoint,omitempty"`
	Region          string `json:"region,omitempty"`
	Bucket          string `json:"bucket,omitempty"`
	AccessKeyID     string `json:"access_key_id,omitempty"`
	SecretAccessKey string `json:"secret_access_key,omitempty"`
	PathStyle       *bool  `json:"path_style,omitempty"`

	// GitHub fields
	Owner  string `json:"owner,omitempty"`
	Repo   string `json:"repo,omitempty"`
	Branch string `json:"branch,omitempty"`
	Token  string `json:"token,omitempty"`

	// Shared optional prefix (S3 & GitHub)
	Prefix string `json:"prefix,omitempty"`

	// LocalDir fields
	Root string `json:"root,omitempty"`
}

type EncryptionConfig struct {
	Mode     string `json:"mode"` // "none" or "xchacha20poly1305"
	Salt     string `json:"salt,omitempty"`
	KeyCheck string `json:"key_check,omitempty"`
}

func EncryptionNone() EncryptionConfig {
	return EncryptionConfig{Mode: "none"}
}

func EncryptionFromPassphrase(passphrase string) (EncryptionConfig, *cipherBox, error) {
	salt, err := randomSalt()
	if err != nil {
		return EncryptionConfig{}, nil, err
	}
	c := newCipherFromPassphrase(passphrase, salt)
	check, err := c.makeKeyCheck()
	if err != nil {
		return EncryptionConfig{}, nil, err
	}
	return EncryptionConfig{
		Mode:     "xchacha20poly1305",
		Salt:     base64.StdEncoding.EncodeToString(salt),
		KeyCheck: check,
	}, c, nil
}

func (e EncryptionConfig) unlock(passphrase string) (*cipherBox, error) {
	switch e.Mode {
	case "", "none":
		return newPlainCipher(), nil
	case "xchacha20poly1305":
		if passphrase == "" {
			return nil, ErrKeyRequired
		}
		salt, err := base64.StdEncoding.DecodeString(e.Salt)
		if err != nil {
			return nil, fmt.Errorf("stow: invalid salt base64: %w", err)
		}
		c := newCipherFromPassphrase(passphrase, salt)
		if e.KeyCheck != "" {
			if err := c.verifyKeyCheck(e.KeyCheck); err != nil {
				return nil, err
			}
		}
		return c, nil
	default:
		return nil, fmt.Errorf("stow: unsupported encryption mode %q", e.Mode)
	}
}

func NewVaultProfile(backend BackendConfig, enc EncryptionConfig) *VaultProfile {
	return &VaultProfile{
		Version:    ProfileVersion,
		VaultID:    generateID("vlt"),
		DeviceID:   generateID("dev"),
		Backend:    backend,
		Encryption: enc,
	}
}

func DefaultVaultPath() string {
	if override := strings.TrimSpace(os.Getenv(EnvVaultPath)); override != "" {
		return override
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", "stow", "vault.json")
	}
	return ".stow-vault.json"
}

// DiscoverVault returns the shared VaultProfile on this machine, or (nil, nil) if none exists.
func DiscoverVault() (*VaultProfile, error) {
	p := DefaultVaultPath()
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return LoadProfileFrom(p)
}

func LoadDefaultProfile() (*VaultProfile, error) {
	p := DefaultVaultPath()
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w (%s)", ErrVaultNotConfigured, p)
	}
	return LoadProfileFrom(p)
}

func LoadProfileFrom(path string) (*VaultProfile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var prof VaultProfile
	if err := json.Unmarshal(raw, &prof); err != nil {
		return nil, err
	}
	return &prof, nil
}

func (p *VaultProfile) SaveDefault() (string, error) {
	path := DefaultVaultPath()
	return path, p.SaveTo(path)
}

func (p *VaultProfile) SaveTo(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteDurable(path, raw, 0o600)
}
