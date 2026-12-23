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
