package onepassword

import (
	"context"
	"errors"
	"fmt"
	"strings"

	opsdk "github.com/1password/onepassword-sdk-go"
)

type serviceAccountClient struct {
	client *opsdk.Client
	token  string
}

func newServiceAccountClient(ctx context.Context, opts Options) (*serviceAccountClient, error) {
	ver := strings.TrimSpace(opts.IntegrationVersion)
	if ver == "" {
		ver = "dev"
	}
	c, err := opsdk.NewClient(
		ctx,
		opsdk.WithServiceAccountToken(opts.Token),
		opsdk.WithIntegrationInfo("HuntDeck", ver),
	)
	if err != nil {
		return nil, fmt.Errorf("onepassword: service account initialization failed: %s", redactSecrets(err.Error(), opts.Token))
	}
	return &serviceAccountClient{
		client: c,
		token:  opts.Token,
	}, nil
}

func (c *serviceAccountClient) Close() error { return nil }

func (c *serviceAccountClient) ListVaults(ctx context.Context) ([]Vault, error) {
	if c == nil || c.client == nil {
		return nil, errors.New("onepassword: client is not initialized")
	}
	raw, err := c.client.Vaults().List(ctx)
	if err != nil {
		return nil, fmt.Errorf("onepassword: list vaults failed: %s", redactSecrets(err.Error(), c.token))
	}
	out := make([]Vault, 0, len(raw))
	for _, v := range raw {
		out = append(out, Vault{ID: v.ID, Title: v.Title})
	}
	return out, nil
}

func (c *serviceAccountClient) ListItems(ctx context.Context, vaultID string) ([]ItemSummary, error) {
	if c == nil || c.client == nil {
		return nil, errors.New("onepassword: client is not initialized")
	}
	if strings.TrimSpace(vaultID) == "" {
		return nil, errors.New("onepassword: vault ID is required")
	}
	raw, err := c.client.Items().List(ctx, vaultID)
	if err != nil {
		return nil, fmt.Errorf("onepassword: list items failed: %s", redactSecrets(err.Error(), c.token))
	}
	out := make([]ItemSummary, 0, len(raw))
	for _, it := range raw {
		var urls []string
		for _, w := range it.Websites {
			if w.URL != "" {
				urls = append(urls, w.URL)
			}
		}
		out = append(out, ItemSummary{
			ID:       it.ID,
			VaultID:  it.VaultID,
			Title:    it.Title,
			Category: string(it.Category),
			URLs:     urls,
		})
	}
	return out, nil
}

func (c *serviceAccountClient) GetItem(ctx context.Context, vaultID, itemID string) (Item, error) {
	if c == nil || c.client == nil {
		return Item{}, errors.New("onepassword: client is not initialized")
	}
	if strings.TrimSpace(vaultID) == "" || strings.TrimSpace(itemID) == "" {
		return Item{}, errors.New("onepassword: vault ID and item ID are required")
	}
	raw, err := c.client.Items().Get(ctx, vaultID, itemID)
	if err != nil {
		return Item{}, fmt.Errorf("onepassword: get item failed: %s", redactSecrets(err.Error(), c.token))
	}
	secTitles := make(map[string]string, len(raw.Sections))
	for _, sec := range raw.Sections {
		secTitles[sec.ID] = sec.Title
	}
	var urls []string
	for _, w := range raw.Websites {
		if w.URL != "" {
			urls = append(urls, w.URL)
		}
	}
	fields := make([]ItemField, 0, len(raw.Fields))
	for _, f := range raw.Fields {
		secID := ""
		if f.SectionID != nil {
			secID = *f.SectionID
		}
		totpCode := ""
		if f.Details != nil {
			if otp := f.Details.OTP(); otp != nil && otp.Code != nil {
				totpCode = *otp.Code
			}
		}
		fields = append(fields, ItemField{
			ID:           f.ID,
			Title:        f.Title,
			Label:        f.Title,
			SectionID:    secID,
			SectionTitle: secTitles[secID],
			Type:         string(f.FieldType),
			Value:        f.Value,
			TOTP:         totpCode,
		})
	}
	return Item{
		ItemSummary: ItemSummary{
			ID:       raw.ID,
			VaultID:  raw.VaultID,
			Title:    raw.Title,
			Category: string(raw.Category),
			URLs:     urls,
		},
		Fields: fields,
	}, nil
}

func (c *serviceAccountClient) Resolve(ctx context.Context, rawRef string) (string, error) {
	if c == nil || c.client == nil {
		return "", errors.New("onepassword: client is not initialized")
	}
	if _, err := ParseReference(rawRef); err != nil {
		return "", err
	}
	val, err := c.client.Secrets().Resolve(ctx, strings.TrimSpace(rawRef))
	if err != nil {
		// Never leak the resolved value or token in errors.
		return "", fmt.Errorf("onepassword: resolve secret failed: %s", redactSecrets(err.Error(), c.token))
	}
	return val, nil
}
