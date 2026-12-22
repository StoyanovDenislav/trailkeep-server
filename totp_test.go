package main

import (
	"encoding/base32"
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA-1 secret "12345678901234567890", truncated to 6 digits.
func TestTOTPMatchesRFC6238(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		got, err := totpCode(secret, unix/30)
		if err != nil || got != want {
			t.Errorf("t=%d: got %s, want %s (%v)", unix, got, want, err)
		}
	}
}

func TestTOTPWindowAndReplay(t *testing.T) {
	secret := newTOTPSecret()
	now := time.Unix(1_800_000_000, 0)
	code, _ := totpCode(secret, now.Unix()/30)
	step, ok := verifyTOTP(secret, code, now, 0)
	if !ok {
		t.Fatal("current code rejected")
	}
	if _, ok := verifyTOTP(secret, code, now, step); ok {
		t.Fatal("same code accepted twice")
	}
	if _, ok := verifyTOTP(secret, code, now.Add(29*time.Second), 0); !ok {
		t.Fatal("code from 30 s ago rejected (clock drift)")
	}
	if _, ok := verifyTOTP(secret, code, now.Add(2*time.Minute), 0); ok {
		t.Fatal("2-minute-old code accepted")
	}
	if _, ok := verifyTOTP(secret, "12345", now, 0); ok {
		t.Fatal("short code accepted")
	}
}
