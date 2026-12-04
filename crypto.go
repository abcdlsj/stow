package stow

import (
	"bytes"
	"crypto/cipher"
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
	headerLen       = len(envelopeMagic) + nonceLen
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
	ErrInvalidScope       = errors.New("stow: invalid scope or collection name")
	ErrInvalidArgument    = errors.New("stow: invalid argument")
	ErrPreconditionFailed = errors.New("stow: precondition failed (concurrent write)")
	ErrKeyRequired        = errors.New("stow: encryption key required")
	ErrInvalidKey         = errors.New("stow: invalid passphrase or recovery key")
	ErrCrypto             = errors.New("stow: crypto or integrity error")
)

type cipherBox struct {
	encrypted bool
	aead      cipher.AEAD
}

func newPlainCipher() *cipherBox {
	return &cipherBox{encrypted: false}
}

func newCipherFromPassphrase(passphrase string, salt []byte) *cipherBox {
	derived := argon2.IDKey([]byte(passphrase), salt, argon2TimeCost, argon2MemoryKiB, argon2Parallel, keyLen)
	aead, err := chacha20poly1305.NewX(derived)
	if err != nil {
		panic(fmt.Sprintf("stow: init xchacha20poly1305: %v", err))
	}
	return &cipherBox{encrypted: true, aead: aead}
}

func (c *cipherBox) seal(aadPath string, plaintext []byte) ([]byte, error) {
	if !c.encrypted {
		out := make([]byte, len(plaintext))
		copy(out, plaintext)
		return out, nil
	}
	out := make([]byte, headerLen, headerLen+len(plaintext)+chacha20poly1305.Overhead)
	copy(out[:len(envelopeMagic)], envelopeMagic)
	nonce := out[len(envelopeMagic):headerLen]
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("stow: rand nonce: %w", err)
	}
	out = c.aead.Seal(out, nonce, plaintext, []byte(aadPath))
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
	if len(data) < headerLen+chacha20poly1305.Overhead || !bytes.HasPrefix(data, []byte(envelopeMagic)) {
		return nil, fmt.Errorf("%w: invalid STOW1 envelope header", ErrCrypto)
	}
	nonce := data[len(envelopeMagic):headerLen]
	ct := data[headerLen:]
	plain, err := c.aead.Open(nil, nonce, ct, []byte(aadPath))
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

func (c *cipherBox) verifyKeyCheck(b64 string) error {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return fmt.Errorf("%w: invalid key_check base64: %v", ErrCrypto, err)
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
	b := make([]byte, saltLen)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func generateID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}
