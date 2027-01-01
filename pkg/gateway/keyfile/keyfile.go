// Package keyfile opens an agent's signing key in the encrypted key store of
// sage-crypto. Plain key files (JWK or PEM) are not read: `sage-crypto import`
// puts such a key into the store.
package keyfile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/secret"
)

// maxPassphraseBytes is the limit of sage-crypto.
const maxPassphraseBytes = 1024

// Source says where the key is. Only KeyID is optional.
type Source struct {
	StorageDir     string  // directory of the key store (sage-crypto --keys)
	DID            did.DID // agent whose signing key it is
	KeyID          string  // name of the key, if the DID has several (sage-crypto --name)
	PassphraseFile string  // file whose first line is the passphrase of the key
}

// Load returns the signing key described by src. The store refuses a directory
// or a file that other users can read.
func Load(src Source) (crypto.Signer, error) {
	if src.StorageDir == "" || src.PassphraseFile == "" || src.DID.IsZero() {
		return nil, errors.New("no key source: set StorageDir, DID and PassphraseFile")
	}
	if _, err := os.Stat(src.StorageDir); err != nil { // file.Open would make the directory
		return nil, fmt.Errorf("open key storage: %w", err)
	}
	store, err := file.Open(src.StorageDir)
	if err != nil {
		return nil, fmt.Errorf("open key storage %s: %w", src.StorageDir, err)
	}
	passphrase, err := readPassphrase(src.PassphraseFile)
	if err != nil {
		return nil, fmt.Errorf("passphrase file %s: %w", src.PassphraseFile, err)
	}
	defer passphrase.Destroy()
	signer, err := store.Signer(file.ID{DID: src.DID, Role: file.RoleSigning, Name: src.KeyID}, passphrase)
	if errors.Is(err, file.ErrNotFound) {
		return nil, fmt.Errorf("signing key %q of %s in %s: %w; make one with `sage-crypto generate`, or convert a JWK or PEM file with `sage-crypto import %s --in FILE --format jwk`",
			src.KeyID, src.DID, src.StorageDir, err, src.DID)
	}
	if err != nil {
		return nil, fmt.Errorf("signing key %q of %s in %s: %w", src.KeyID, src.DID, src.StorageDir, err)
	}
	return signer, nil
}

// readPassphrase returns the first line of the file path.
func readPassphrase(path string) (secret.Bytes, error) {
	f, err := os.Open(path) // #nosec G304 -- path supplied by the operator
	if err != nil {
		return secret.Bytes{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return secret.Bytes{}, err
	}
	// The mode says nothing about access to a pipe, nor on Windows.
	if info.Mode().IsRegular() && info.Mode().Perm()&0o077 != 0 && runtime.GOOS != "windows" {
		return secret.Bytes{}, errors.New("other users can read it; use chmod 600")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxPassphraseBytes+2))
	defer clear(raw)
	if err != nil {
		return secret.Bytes{}, err
	}
	line, _, _ := bytes.Cut(raw, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	if len(line) > maxPassphraseBytes {
		return secret.Bytes{}, fmt.Errorf("the passphrase is longer than %d bytes", maxPassphraseBytes)
	}
	return secret.From(line), nil // the store refuses an empty one
}
