package sessionjar

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/mdpsec/huntdeck/internal/secretbox"
)

// OAuthFile stores one opaque grant for the service that owns its refresh
// cycle. It is deliberately separate from the browser jar and cookie exports.
type OAuthFile struct {
	file    string
	keyPath string
	binding string
	owner   string
}

// NewOAuthFile never creates an encryption key. A changed account or explicit
// token invalidates the previous grant before trying to load it.
func NewOAuthFile(dataDir, provider, account, configuredToken string) (*OAuthFile, error) {
	dir := filepath.Join(dataDir, "sessions")
	path := filepath.Join(dir, provider+"-oauth.enc")
	marker := filepath.Join(dir, provider+"-oauth-owner")
	identity := strings.ToLower(strings.TrimSpace(account)) + "\x00" + strings.TrimSpace(configuredToken)
	digest := sha256.Sum256([]byte(identity))
	owner := hex.EncodeToString(digest[:])
	if _, err := Claim(marker, owner, path); err != nil {
		return nil, err
	}
	return &OAuthFile{file: path, keyPath: filepath.Join(dataDir, secretbox.KeyFile), binding: "oauth:" + provider + ":" + owner, owner: marker}, nil
}

func (f *OAuthFile) Read() (string, error) {
	b, err := os.ReadFile(f.file) //nolint:gosec // a fixed session file under the data directory
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	box, err := secretbox.Load(f.keyPath)
	if err != nil {
		return "", err
	}
	return box.Open(f.binding, string(b))
}

func (f *OAuthFile) Save(data string) error {
	if err := f.checkOwner(); err != nil {
		return err
	}
	if data == "" {
		err := os.Remove(f.file)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	box, err := secretbox.Load(f.keyPath)
	if err != nil {
		return err
	}
	sealed, err := box.Seal(f.binding, data)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.file), ".oauth-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err = tmp.WriteString(sealed); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = f.checkOwner(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.file)
}

func (f *OAuthFile) checkOwner() error {
	got, err := os.ReadFile(f.owner) //nolint:gosec // fixed companion to the session file
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(f.binding[strings.LastIndex(f.binding, ":")+1:]))
	if strings.TrimSpace(string(got)) != hex.EncodeToString(digest[:]) {
		return errors.New("session owner changed")
	}
	return nil
}

// ClearOAuth invalidates both the sealed session and any still-running
// writer's owner check when a saved connection is removed.
func ClearOAuth(dataDir, provider string) error {
	for _, suffix := range []string{"-oauth-owner", "-oauth.enc"} {
		if err := os.Remove(filepath.Join(dataDir, "sessions", provider+suffix)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
