package keyfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/secret"

	"github.com/sage-x-project/sage-gateway/internal/gatewaytest"
)

const passphrase = "correct horse"

func write(t *testing.T, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// storage returns a store with two signing keys of Alice: 1 without a name and
// 2, which is secp256k1, with the name "next".
func storage(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	s, err := file.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []struct {
		name string
		kind file.KeyType
		fill byte
	}{{"", file.KeyTypeEd25519, 1}, {"next", file.KeyTypeSecp256k1, 2}} {
		id := file.ID{DID: gatewaytest.DID(t, gatewaytest.Alice), Role: file.RoleSigning, Name: k.name}
		if err := s.Import(id, k.kind, secret.From(bytes.Repeat([]byte{k.fill}, 32)), secret.From([]byte(passphrase)), file.WriteOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLoad(t *testing.T) {
	src := Source{StorageDir: storage(t), DID: gatewaytest.DID(t, gatewaytest.Alice), PassphraseFile: write(t, "p", passphrase+"\r\nsecond line\n", 0o600)}
	for name, want := range map[string]crypto.Signer{"": gatewaytest.Key(t, 1), "next": gatewaytest.Secp256k1Key(t, 2)} {
		src.KeyID = name
		got, err := Load(src)
		if err != nil || !got.Public().Equal(want.Public()) {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func TestLoadRefuses(t *testing.T) {
	good := Source{StorageDir: storage(t), DID: gatewaytest.DID(t, gatewaytest.Alice), PassphraseFile: write(t, "p", passphrase, 0o600)}
	missing := filepath.Join(t.TempDir(), "keys")
	open := storage(t)
	if err := os.Chmod(open, 0o755); err != nil { //nolint:gosec // the store has to refuse it
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		change func(*Source)
		want   error
		text   string
	}{
		"no directory given":               {change: func(s *Source) { s.StorageDir = "" }, text: "StorageDir"},
		"no passphrase given":              {change: func(s *Source) { s.PassphraseFile = "" }, text: "PassphraseFile"},
		"no such directory":                {change: func(s *Source) { s.StorageDir = missing }, want: os.ErrNotExist},
		"a directory that others can read": {change: func(s *Source) { s.StorageDir = open }, want: file.ErrAccess},
		"no such key":                      {change: func(s *Source) { s.KeyID = "other" }, want: file.ErrNotFound, text: "sage-crypto import " + gatewaytest.Alice},
		"another agent":                    {change: func(s *Source) { s.DID = gatewaytest.DID(t, gatewaytest.Bob) }, want: file.ErrNotFound},
		"a wrong passphrase":               {change: func(s *Source) { s.PassphraseFile = write(t, "p", "wrong", 0o600) }, want: file.ErrDecrypt},
		"an empty passphrase":              {change: func(s *Source) { s.PassphraseFile = write(t, "p", "\n"+passphrase, 0o600) }, want: file.ErrPassphrase},
		"a passphrase for everybody":       {change: func(s *Source) { s.PassphraseFile = write(t, "p", passphrase, 0o644) }, text: "chmod 600"},
		"a long passphrase":                {change: func(s *Source) { s.PassphraseFile = write(t, "p", strings.Repeat("a", 1025), 0o600) }, text: "longer"},
	} {
		src := good
		c.change(&src)
		_, err := Load(src)
		if err == nil || c.want != nil && !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.text) || strings.Contains(err.Error(), passphrase) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Error("Load made the directory")
	}
}
