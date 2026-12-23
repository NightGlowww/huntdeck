// Package onepassword integrates 1Password Service Accounts (official Go SDK)
// and self-hosted 1Password Connect servers (REST API v1) so HuntDeck can bind
// platform credentials by immutable op:// secret references without storing
// raw platform secrets in SQLite.
package onepassword

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const (
	// ProviderServiceAccount uses the official 1Password Go SDK with a
	// Service Account token (ops_…).
	ProviderServiceAccount = "service_account"
	// ProviderConnect uses a self-hosted 1Password Connect server over REST v1.
	ProviderConnect = "connect"
)

// Options configures a 1Password client.
type Options struct {
	Provider           string
	Token              string
	URL                string
	Vault              string
	Proxy              string
	IntegrationVersion string
	HTTPClient         *http.Client
}

// Vault is a minimal vault descriptor safe to serialize to UI/API responses.
type Vault struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// ItemSummary is a minimal item descriptor safe to serialize to UI/API responses.
type ItemSummary struct {
	ID       string   `json:"id"`
	VaultID  string   `json:"vault_id"`
	Title    string   `json:"title"`
	Category string   `json:"category"`
	URLs     []string `json:"urls,omitempty"`
	Tags     []string `json:"tags,omitempty"`
}

// ItemField represents a single field on a 1Password item. Secret values and
// live TOTP codes are intentionally excluded from JSON serialization.
type ItemField struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Label        string `json:"label,omitempty"`
	Purpose      string `json:"purpose,omitempty"`
	SectionID    string `json:"section_id,omitempty"`
	SectionTitle string `json:"section_title,omitempty"`
	Type         string `json:"type"`
	Value        string `json:"-"`
	TOTP         string `json:"-"`
}

// Item represents a fetched 1Password item. Fields are excluded from JSON
// serialization so secret material can never leak through API responses.
type Item struct {
	ItemSummary
	Fields []ItemField `json:"-"`
}

// Client is the provider-agnostic interface for browsing vaults/items and
// resolving op:// secret references.
type Client interface {
	ListVaults(ctx context.Context) ([]Vault, error)
	ListItems(ctx context.Context, vaultID string) ([]ItemSummary, error)
	GetItem(ctx context.Context, vaultID, itemID string) (Item, error)
	Resolve(ctx context.Context, ref string) (string, error)
	Close() error
}

// ErrWriteDenied reports that the configured 1Password credential lacks write
// permission for the target vault or item.
var ErrWriteDenied = errors.New("onepassword: write permission denied for this vault")

// ErrWriteUnsupported reports that a Client implementation does not support
// creating or updating items.
var ErrWriteUnsupported = errors.New("onepassword: client does not support writing items")

// IsWriteDenied reports whether err indicates a missing 1Password write permission.
func IsWriteDenied(err error) bool {
	return errors.Is(err, ErrWriteDenied)
}

// BatchResolver is an optional Client capability for resolving multiple op://
// references in one batched or memoized pass.
type BatchResolver interface {
	ResolveAll(ctx context.Context, refs []string) (map[string]string, map[string]error)
}

// ItemWriteField describes a single field to write or merge into a 1Password item.
// Type is one of "text", "concealed", "totp", "url", or "email".
type ItemWriteField struct {
	ID           string
	Title        string
	SectionTitle string
	Type         string
	Purpose      string
	Value        string
}

// ItemWriteParams describes an item to create or merge into a 1Password vault.
type ItemWriteParams struct {
	VaultID  string
	Title    string
	Category string
	Notes    string
	URLs     []string
	Tags     []string
	Fields   []ItemWriteField
}

// Writer is an optional Client capability for creating and safely updating items.
type Writer interface {
	CreateItem(ctx context.Context, params ItemWriteParams) (Item, error)
	UpdateItem(ctx context.Context, vaultID, itemID string, params ItemWriteParams) (Item, error)
}

// ResolveAll deduplicates refs and resolves them using BatchResolver when the
// client supports it, falling back to sequential Resolve calls otherwise.
func ResolveAll(ctx context.Context, client Client, refs []string) (map[string]string, map[string]error) {
	unique := make([]string, 0, len(refs))
	seen := make(map[string]bool, len(refs))
	for _, r := range refs {
		r = strings.TrimSpace(r)
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		unique = append(unique, r)
	}
	if len(unique) == 0 {
		return map[string]string{}, map[string]error{}
	}
	if client == nil {
		errs := make(map[string]error, len(unique))
		for _, r := range unique {
			errs[r] = errors.New("onepassword: client is not initialized")
		}
		return map[string]string{}, errs
	}
	if br, ok := client.(BatchResolver); ok {
		return br.ResolveAll(ctx, unique)
	}
	values := make(map[string]string, len(unique))
	errs := map[string]error{}
	for _, r := range unique {
		v, err := client.Resolve(ctx, r)
		if err != nil {
			errs[r] = err
			continue
		}
		values[r] = v
	}
	return values, errs
}

// New constructs a 1Password client using either a Service Account token or a
// self-hosted Connect server. Errors never echo tokens or passwords.
func New(ctx context.Context, opts Options) (Client, error) {
	provider := strings.ToLower(strings.TrimSpace(opts.Provider))
	if provider == "" {
		provider = ProviderServiceAccount
	}
	if provider != ProviderServiceAccount && provider != ProviderConnect {
		return nil, fmt.Errorf("onepassword: unsupported provider %q (want %q or %q)", provider, ProviderServiceAccount, ProviderConnect)
	}
	token := strings.TrimSpace(opts.Token)
	if token == "" {
		return nil, errors.New("onepassword: access token is required")
	}
	opts.Provider = provider
	opts.Token = token

	if p := strings.TrimSpace(opts.Proxy); p != "" {
		u, err := url.Parse(p)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") || u.Host == "" {
			return nil, errors.New("onepassword: proxy must be a valid http, https, or socks5 URL")
		}
		opts.Proxy = p
	} else {
		opts.Proxy = ""
	}

	if provider == ProviderConnect {
		rawURL := strings.TrimSpace(opts.URL)
		if rawURL == "" {
			return nil, errors.New("onepassword: connect server URL is required")
		}
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return nil, errors.New("onepassword: connect server URL must be an http(s) URL without embedded credentials")
		}
		opts.URL = strings.TrimRight(rawURL, "/")
		return newConnectClient(opts)
	}

	return newServiceAccountClient(ctx, opts)
}

func redactSecrets(msg string, secrets ...string) string {
	out := msg
	for _, s := range secrets {
		if s != "" {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
		}
	}
	return out
}
