package snapshot

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

const sampleConfig = "ACL:\n  default: block\n  permit:\n    - \"*.example.com\"\n"

func newKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pubText, privText, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublicKey(pubText)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParsePrivateKey(privText)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

var issued = time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv := newKeys(t)
	s, err := Sign(priv, 42, issued, sampleConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(pub); err != nil {
		t.Fatalf("valid snapshot rejected: %v", err)
	}
}

func TestVerifyAfterEncodeDecode(t *testing.T) {
	pub, priv := newKeys(t)
	s, _ := Sign(priv, 7, issued, sampleConfig)
	data, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Verify(pub); err != nil {
		t.Fatalf("snapshot rejected after JSON round trip: %v", err)
	}
}

func TestVerifyIgnoresTimeZone(t *testing.T) {
	pub, priv := newKeys(t)
	local := issued.In(time.FixedZone("UTC-5", -5*3600))
	s, _ := Sign(priv, 1, local, sampleConfig)
	if err := s.Verify(pub); err != nil {
		t.Fatalf("same instant in another zone rejected: %v", err)
	}
}

func TestVerifyRejectsTampering(t *testing.T) {
	pub, priv := newKeys(t)
	base, _ := Sign(priv, 5, issued, sampleConfig)

	cases := map[string]func(s *Snapshot){
		"config changed":    func(s *Snapshot) { s.Config = strings.Replace(s.Config, "block", "permit", 1) },
		"config appended":   func(s *Snapshot) { s.Config += "  block:\n    - evil.example\n" },
		"version bumped":    func(s *Snapshot) { s.Version++ },
		"version lowered":   func(s *Snapshot) { s.Version = 4 },
		"issue time moved":  func(s *Snapshot) { s.IssuedAt = s.IssuedAt.Add(time.Second) },
		"signature changed": func(s *Snapshot) { s.Signature = flipFirstByte(t, s.Signature) },
		"signature empty":   func(s *Snapshot) { s.Signature = "" },
		"signature garbage": func(s *Snapshot) { s.Signature = "not base64 !!" },
		"signature short":   func(s *Snapshot) { s.Signature = base64.StdEncoding.EncodeToString([]byte("short")) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := base
			mutate(&s)
			if err := s.Verify(pub); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("expected ErrInvalidSignature, got %v", err)
			}
		})
	}
}

func TestVerifyRejectsOtherKey(t *testing.T) {
	_, priv := newKeys(t)
	otherPub, _ := newKeys(t)
	s, _ := Sign(priv, 1, issued, sampleConfig)
	if err := s.Verify(otherPub); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("snapshot from another key accepted: %v", err)
	}
}

func TestVerifyRejectsBadPublicKeySize(t *testing.T) {
	_, priv := newKeys(t)
	s, _ := Sign(priv, 1, issued, sampleConfig)
	if err := s.Verify(ed25519.PublicKey([]byte("short"))); err == nil {
		t.Fatal("short public key accepted")
	}
}

func TestSignRejectsBadPrivateKeySize(t *testing.T) {
	if _, err := Sign(ed25519.PrivateKey([]byte("short")), 1, issued, sampleConfig); err == nil {
		t.Fatal("short private key accepted")
	}
}

func TestParseKeys(t *testing.T) {
	pubText, privText, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublicKey("  " + pubText + "\n")
	if err != nil {
		t.Fatalf("public key with whitespace rejected: %v", err)
	}
	priv, err := ParsePrivateKey(privText)
	if err != nil {
		t.Fatal(err)
	}
	if !priv.Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatal("parsed private key does not match parsed public key")
	}

	if _, err := ParsePublicKey("not base64 !!"); err == nil {
		t.Error("invalid base64 public key accepted")
	}
	if _, err := ParsePublicKey(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Error("short public key accepted")
	}
	// A public key and a seed have the same length, so ParsePrivateKey cannot
	// tell them apart. A wrong key is caught when a snapshot fails to verify.
}

func TestDecodeRejectsGarbage(t *testing.T) {
	if _, err := Decode([]byte("{not json")); err == nil {
		t.Fatal("invalid JSON accepted")
	}
}

// flipFirstByte returns the base64 signature with its first decoded byte changed.
func flipFirstByte(t *testing.T, sig string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || len(raw) == 0 {
		t.Fatal("test setup: signature not decodable")
	}
	raw[0] ^= 0xff
	return base64.StdEncoding.EncodeToString(raw)
}
