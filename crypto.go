package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Sealer encrypts data at rest with AES-256-GCM: locations, display names, group names, alert
// topics and two-step secrets. The key lives in its own file, outside the database, so a copied
// database or backup is unreadable without it. Usernames, device names and the day of each
// location stay in clear because the database needs them to find records.
type Sealer struct {
	aead   cipher.AEAD
	macKey []byte // for Lookup; derived from the key, never the key itself
}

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
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("trailkeep lookup v1"))
	return &Sealer{aead: aead, macKey: mac.Sum(nil)}, nil
}

// Lookup is a keyed hash for values the database must match exactly (group names) without
// holding them in clear: equal inputs give equal outputs, but it can't be reversed or guessed
// without the key file.
func (s *Sealer) Lookup(value string) string {
	mac := hmac.New(sha256.New, s.macKey)
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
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
