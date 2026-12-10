// Package snapshot implements signed copies of the shared Doppler configuration.
//
// The master signs each snapshot with an Ed25519 private key. A replica verifies
// the signature with the master's public key, which is pinned in its local
// configuration. Because the signature is checked, a snapshot is trusted no
// matter which server it was downloaded from.
//
// The signature covers the version, the issue time and a SHA-256 digest of the
// configuration text. Any change to one of them invalidates the signature.
//
// Key rotation: a snapshot may name the master's next public key in key_next.
// It is signed with the current key, so a replica that accepts it moves to the
// new key from the next snapshot on. Snapshots without key_next keep the
// original signed bytes, so they do not change.
package snapshot

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// domain separates these signatures from any other use of the same key. domainNext
// is used when the snapshot carries key_next; it binds the new key to the
// signature.
const (
	domain     = "doppler-config-snapshot-v1"
	domainNext = "doppler-config-snapshot-v2"
)

// ErrInvalidSignature means the snapshot was not signed by the expected key, or
// it was changed after signing.
var ErrInvalidSignature = errors.New("invalid snapshot signature")

// Snapshot is a signed copy of the shared configuration as it is sent over the
// wire and stored on disk.
type Snapshot struct {
	Version  uint64    `json:"version"`
	IssuedAt time.Time `json:"issued_at"`
	Config   string    `json:"config"`
	// KeyNext is the base64 public key that replicas switch to after this
	// snapshot. Empty when the key does not change.
	KeyNext   string `json:"key_next,omitempty"`
	Signature string `json:"signature"`
	// Rotations are the earlier key rotations, oldest first. Each is a snapshot
	// that announced a key (key_next) and was signed by the key before it. A
	// replica that missed a rotation walks this list from the key it pins, so it
	// can follow the master without being re-pinned. Signature does not cover
	// the list: each link is checked in turn, and it moves the key only when the
	// key in use signed it. Links from before the replica's pinned key are
	// skipped. Links carry no Rotations of their own.
	Rotations []Snapshot `json:"rotations,omitempty"`
}

// message is the byte string that is signed.
func message(version uint64, issuedAt time.Time, config, keyNext string) []byte {
	digest := sha256.Sum256([]byte(config))
	if keyNext == "" {
		return []byte(fmt.Sprintf("%s\n%d\n%s\n%s",
			domain,
			version,
			issuedAt.UTC().Format(time.RFC3339Nano),
			hex.EncodeToString(digest[:]),
		))
	}
	return []byte(fmt.Sprintf("%s\n%d\n%s\n%s\n%s",
		domainNext,
		version,
		issuedAt.UTC().Format(time.RFC3339Nano),
		hex.EncodeToString(digest[:]),
		keyNext,
	))
}

// Sign creates a snapshot of config with the given version, signed with key.
func Sign(key ed25519.PrivateKey, version uint64, issuedAt time.Time, config string) (Snapshot, error) {
	return sign(key, version, issuedAt, config, "")
}

// SignRotation is Sign for a snapshot that announces next as the master's new
// public key. The signature is made with key, the current key. Replicas switch to
// next from the following snapshot on.
func SignRotation(key ed25519.PrivateKey, next ed25519.PublicKey, version uint64, issuedAt time.Time, config string) (Snapshot, error) {
	if len(next) != ed25519.PublicKeySize {
		return Snapshot{}, errors.New("invalid next public key size")
	}
	return sign(key, version, issuedAt, config, base64.StdEncoding.EncodeToString(next))
}

func sign(key ed25519.PrivateKey, version uint64, issuedAt time.Time, config, keyNext string) (Snapshot, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Snapshot{}, errors.New("invalid private key size")
	}
	sig := ed25519.Sign(key, message(version, issuedAt, config, keyNext))
	return Snapshot{
		Version:   version,
		IssuedAt:  issuedAt.UTC(),
		Config:    config,
		KeyNext:   keyNext,
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// NextKey returns the key announced by key_next, or nil if the snapshot does not
// rotate the key. It returns an error if key_next is not a valid public key.
func (s Snapshot) NextKey() (ed25519.PublicKey, error) {
	if s.KeyNext == "" {
		return nil, nil
	}
	return ParsePublicKey(s.KeyNext)
}

// Verify reports whether the snapshot was signed by the private key matching pub
// and has not been changed since. It does not check the version or the content.
func (s Snapshot) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid public key size")
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	if !ed25519.Verify(pub, message(s.Version, s.IssuedAt, s.Config, s.KeyNext), sig) {
		return ErrInvalidSignature
	}
	return nil
}

// Encode returns the JSON form of the snapshot.
func (s Snapshot) Encode() ([]byte, error) {
	return json.MarshalIndent(s, "", "  ")
}

// Decode parses a snapshot from JSON. It does not verify the signature; call
// Verify before using the snapshot.
func Decode(data []byte) (Snapshot, error) {
	var s Snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return Snapshot{}, fmt.Errorf("decode snapshot: %w", err)
	}
	return s, nil
}

// GenerateKeys creates a new signing key pair. Both keys are returned in the
// base64 text form used by ParsePublicKey and ParsePrivateKey.
func GenerateKeys() (publicKey, privateKey string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	// Store the 32-byte seed; the public key is derived from it.
	seed := priv.Seed()
	return base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(seed), nil
}

// ParsePublicKey decodes a base64 Ed25519 public key.
func ParsePublicKey(text string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil {
		return nil, fmt.Errorf("public key is not base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// ParsePrivateKey decodes a base64 Ed25519 seed into a private key.
func ParsePrivateKey(text string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil {
		return nil, fmt.Errorf("private key is not base64: %w", err)
	}
	if len(raw) != ed25519.SeedSize {
		return nil, fmt.Errorf("private key seed must be %d bytes, got %d", ed25519.SeedSize, len(raw))
	}
	return ed25519.NewKeyFromSeed(raw), nil
}
