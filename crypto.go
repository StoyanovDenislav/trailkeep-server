package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Sealer encrypts location data at rest with AES-256-GCM. The key lives in its own file, outside
// the database, so a copied database or backup is unreadable without it. Who/when (user, device,
// timestamp) stay in clear columns because the database needs them to find records.
type Sealer struct{ aead cipher.AEAD }

// LoadOrCreateKey reads a base64 32-byte key, creating one (mode 0600) when the file is missing.
func LoadOrCreateKey(path string) (*Sealer, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("create key file: %w", err)
		}
		return NewSealer(key)
	}
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%s must hold a base64 32-byte key", path)
	}
	return NewSealer(key)
}

func NewSealer(key []byte) (*Sealer, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

// Seal returns nonce||ciphertext. owner (e.g. "alice/phone") is bound in as associated data, so a
// record copied onto another person's row fails to open.
func (s *Sealer) Seal(plain []byte, owner string) []byte {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err) // the OS random source failing is not recoverable
	}
	return s.aead.Seal(nonce, nonce, plain, []byte(owner))
}

func (s *Sealer) Open(blob []byte, owner string) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(blob) < n {
		return nil, errors.New("sealed record too short")
	}
	return s.aead.Open(nil, blob[:n], blob[n:], []byte(owner))
}
