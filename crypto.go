package stow

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	envelopeMagic   = "STOW1"
	nonceLen        = chacha20poly1305.NonceSizeX // 24
	saltLen         = 16
	keyLen          = chacha20poly1305.KeySize // 32
	keyCheckPlain   = "stow-key-check-v1"
	keyCheckAAD     = "_stow/key_check"
	argon2TimeCost  = 2
	argon2MemoryKiB = 19456
	argon2Parallel  = 1
)

var (
	ErrVaultNotConfigured = errors.New("stow: no vault configured")
	ErrInvalidAppID       = errors.New("stow: invalid app id")
	ErrInvalidArgument    = errors.New("stow: invalid argument")
	ErrPreconditionFailed = errors.New("stow: precondition failed (concurrent write)")
	ErrKeyRequired        = errors.New("stow: encryption key required")
	ErrInvalidKey         = errors.New("stow: invalid passphrase or recovery key")
)

type cipherBox struct {
	encrypted bool
	key       [keyLen]byte
}

func newPlainCipher() *cipherBox {
	return &cipherBox{encrypted: false}
}

func newCipherFromPassphrase(passphrase string, salt []byte) *cipherBox {
	derived := argon2.IDKey([]byte(passphrase), salt, argon2TimeCost, argon2MemoryKiB, argon2Parallel, keyLen)
	var key [keyLen]byte
	copy(key[:], derived)
	return &cipherBox{encrypted: true, key: key}
}

func (c *cipherBox) seal(aadPath string, plaintext []byte) ([]byte, error) {
	if !c.encrypted {
		out := make([]byte, len(plaintext))
		copy(out, plaintext)
		return out, nil
	}
	aead, err := chacha20poly1305.NewX(c.key[:])
	if err != nil {
		return nil, fmt.Errorf("stow: init xchacha20poly1305: %w", err)
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("stow: rand nonce: %w", err)
	}
	ct := aead.Seal(nil, nonce, plaintext, []byte(aadPath))
	out := make([]byte, 0, len(envelopeMagic)+nonceLen+len(ct))
	out = append(out, envelopeMagic...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

func (c *cipherBox) open(aadPath string, data []byte) ([]byte, error) {
	if !c.encrypted {
		if bytes.HasPrefix(data, []byte(envelopeMagic)) {
			return nil, ErrKeyRequired
		}
		out := make([]byte, len(data))
		copy(out, data)
		return out, nil
	}
	if len(data) < len(envelopeMagic)+nonceLen+chacha20poly1305.Overhead || !bytes.HasPrefix(data, []byte(envelopeMagic)) {
		return nil, errors.New("stow: invalid STOW1 envelope header")
	}
	nonce := data[len(envelopeMagic) : len(envelopeMagic)+nonceLen]
	ct := data[len(envelopeMagic)+nonceLen:]
	aead, err := chacha20poly1305.NewX(c.key[:])
	if err != nil {
		return nil, fmt.Errorf("stow: init xchacha20poly1305: %w", err)
	}
	plain, err := aead.Open(nil, nonce, ct, []byte(aadPath))
	if err != nil {
		return nil, ErrInvalidKey
	}
	return plain, nil
}

func (c *cipherBox) makeKeyCheck() (string, error) {
	sealed, err := c.seal(keyCheckAAD, []byte(keyCheckPlain))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func (c *cipherBox) verifyKeyCheck(keyCheckB64 string) error {
	raw, err := base64.StdEncoding.DecodeString(keyCheckB64)
	if err != nil {
		return fmt.Errorf("stow: invalid key_check base64: %w", err)
	}
	plain, err := c.open(keyCheckAAD, raw)
	if err != nil {
		return err
	}
	if string(plain) != keyCheckPlain {
		return ErrInvalidKey
	}
	return nil
}

func randomSalt() ([]byte, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return salt, nil
}

func generateID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}
