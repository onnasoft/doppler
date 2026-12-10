// snapshot creates and checks the signed configuration snapshots that the master
// publishes and replicas verify.
//
//	go run ./cmd/snapshot keygen -dir /etc/doppler/master
//	go run ./cmd/snapshot publish -key /etc/doppler/master/master.key -config config.yml -out /etc/doppler/snapshot.json
//	go run ./cmd/snapshot sign -key /etc/doppler/master/master.key -config config.yml -version 42 -out snapshot.json
//	go run ./cmd/snapshot sign -key old/master.key -next new/master.pub -config config.yml -version 43 -out snapshot.json   (key rotation)
//	go run ./cmd/snapshot verify -pub /etc/doppler/master/master.pub -in snapshot.json
//	go run ./cmd/snapshot token -name replica-a
//
// keygen writes master.pub (public, pin it in each replica) and master.key
// (private, mode 0600, keep it on the master only).
package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/onnasoft/doppler/internal/replica"
	"github.com/onnasoft/doppler/internal/snapshot"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "sign":
		err = sign(os.Args[2:])
	case "publish":
		err = publish(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	case "token":
		err = token(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: snapshot keygen -dir DIR | publish -key FILE -config FILE -out FILE [-version N] [-next PUBFILE] [-force] | sign -key FILE -config FILE -version N [-next PUBFILE] [-out FILE] | verify -pub FILE -in FILE | token -name NAME")
	os.Exit(2)
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	dir := fs.String("dir", "", "directory for master.pub and master.key")
	fs.Parse(args)
	if *dir == "" {
		return errors.New("-dir is required")
	}

	pubPath := filepath.Join(*dir, "master.pub")
	keyPath := filepath.Join(*dir, "master.key")
	for _, p := range []string{pubPath, keyPath} {
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("%s already exists; refusing to overwrite a signing key", p)
		}
	}

	pub, priv, err := snapshot.GenerateKeys()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(pubPath, []byte(pub+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, []byte(priv+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Println("public key: ", pubPath)
	fmt.Println("private key:", keyPath, "(keep it on the master, and back it up)")
	return nil
}

func sign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyFile := fs.String("key", "", "private key file (master.key)")
	configFile := fs.String("config", "", "shared configuration file")
	version := fs.Uint64("version", 0, "snapshot version; must be higher than the previous one")
	out := fs.String("out", "", "output file (default: stdout)")
	next := fs.String("next", "", "public key file of the new master key; signs a key rotation with -key")
	fs.Parse(args)
	if *keyFile == "" || *configFile == "" || *version == 0 {
		return errors.New("-key, -config and -version (greater than 0) are required")
	}

	keyText, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	priv, err := snapshot.ParsePrivateKey(string(keyText))
	if err != nil {
		return err
	}
	config, err := os.ReadFile(*configFile)
	if err != nil {
		return err
	}

	var s snapshot.Snapshot
	if *next == "" {
		s, err = snapshot.Sign(priv, *version, time.Now(), string(config))
	} else {
		// The rotation is signed with the current key and names the next one.
		// Replicas switch to the next key from the following snapshot on, so
		// sign later snapshots with the new key only after replicas have synced.
		nextText, rerr := os.ReadFile(*next)
		if rerr != nil {
			return rerr
		}
		nextKey, rerr := snapshot.ParsePublicKey(string(nextText))
		if rerr != nil {
			return rerr
		}
		s, err = snapshot.SignRotation(priv, nextKey, *version, time.Now(), string(config))
	}
	if err != nil {
		return err
	}
	data, err := s.Encode()
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if *out == "" {
		_, err = os.Stdout.Write(data)
		return err
	}
	return os.WriteFile(*out, data, 0o644)
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pubFile := fs.String("pub", "", "public key file (master.pub)")
	in := fs.String("in", "", "snapshot file")
	fs.Parse(args)
	if *pubFile == "" || *in == "" {
		return errors.New("-pub and -in are required")
	}

	pubText, err := os.ReadFile(*pubFile)
	if err != nil {
		return err
	}
	pub, err := snapshot.ParsePublicKey(string(pubText))
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	s, err := snapshot.Decode(data)
	if err != nil {
		return err
	}
	if err := s.Verify(pub); err != nil {
		return err
	}
	fmt.Printf("valid: version %d, issued %s, %d bytes of configuration\n",
		s.Version, s.IssuedAt.Format(time.RFC3339), len(strings.TrimSpace(s.Config)))
	return nil
}

// token creates a random access token for one replica. The token goes into the
// replica's sync.token; only its hash goes into the master's sync.replicas.
func token(args []string) error {
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	name := fs.String("name", "", "replica name, as it appears in sync.replicas")
	fs.Parse(args)
	if *name == "" {
		return errors.New("-name is required")
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	tok := base64.RawURLEncoding.EncodeToString(raw)
	fmt.Fprintf(os.Stderr, "Put this token in the replica's config as sync.token (shown once):\n")
	fmt.Println(tok)
	fmt.Fprintf(os.Stderr, "Put this line under sync.replicas in the master's config:\n")
	fmt.Printf("  %s: %q\n", *name, replica.TokenHash(tok))
	return nil
}
