package onepassword

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/totp"
)

const (
	connectTimeout      = 15 * time.Second
	maxConnectBodyBytes = 8 << 20 // 8 MiB
)

type connectClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func newConnectClient(opts Options) (*connectClient, error) {
	hc := opts.HTTPClient
	if hc == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if opts.Proxy != "" {
			pu, err := url.Parse(opts.Proxy)
			if err != nil {
				return nil, errors.New("onepassword: invalid proxy URL")
			}
			tr.Proxy = http.ProxyURL(pu)
		}
		hc = &http.Client{
			Timeout:   connectTimeout,
			Transport: tr,
		}
	}
	return &connectClient{
		baseURL: strings.TrimRight(opts.URL, "/"),
		token:   opts.Token,
		http:    hc,
	}, nil
}

func (c *connectClient) Close() error { return nil }

type connectVault struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type connectURL struct {
	Href string `json:"href"`
}

type connectItemSummary struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Category string `json:"category"`
	Vault    struct {
		ID string `json:"id"`
	} `json:"vault"`
	URLs []connectURL `json:"urls"`
}

type connectSection struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

type connectField struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Purpose string `json:"purpose"`
	Label   string `json:"label"`
	Value   string `json:"value"`
	TOTP    string `json:"totp"`
	Section struct {
		ID string `json:"id"`
	} `json:"section"`
}

type connectItem struct {
	connectItemSummary
	Sections []connectSection `json:"sections"`
	Fields   []connectField   `json:"fields"`
}

func (c *connectClient) getJSON(ctx context.Context, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return errors.New("onepassword connect: failed to build request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("onepassword connect: request failed: %s", redactSecrets(err.Error(), c.token))
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Never include response body or token in returned errors.
		return fmt.Errorf("onepassword connect: HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxConnectBodyBytes+1))
	if err != nil {
		return fmt.Errorf("onepassword connect: read response failed: %s", redactSecrets(err.Error(), c.token))
	}
	if int64(len(body)) > maxConnectBodyBytes {
		return errors.New("onepassword connect: response exceeds maximum size")
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return errors.New("onepassword connect: invalid JSON response")
	}
	return nil
}

func (c *connectClient) ListVaults(ctx context.Context) ([]Vault, error) {
	var raw []connectVault
	if err := c.getJSON(ctx, "/v1/vaults", &raw); err != nil {
		return nil, err
	}
	out := make([]Vault, 0, len(raw))
	for _, v := range raw {
		out = append(out, Vault{ID: v.ID, Title: v.Name})
	}
	return out, nil
}

func (c *connectClient) ListItems(ctx context.Context, vaultID string) ([]ItemSummary, error) {
	if strings.TrimSpace(vaultID) == "" {
		return nil, errors.New("onepassword connect: vault ID is required")
	}
	var raw []connectItemSummary
	path := "/v1/vaults/" + url.PathEscape(vaultID) + "/items"
	if err := c.getJSON(ctx, path, &raw); err != nil {
		return nil, err
	}
	out := make([]ItemSummary, 0, len(raw))
	for _, it := range raw {
		out = append(out, mapConnectItemSummary(it, vaultID))
	}
	return out, nil
}

func (c *connectClient) GetItem(ctx context.Context, vaultID, itemID string) (Item, error) {
	if strings.TrimSpace(vaultID) == "" || strings.TrimSpace(itemID) == "" {
		return Item{}, errors.New("onepassword connect: vault ID and item ID are required")
	}
	var raw connectItem
	path := "/v1/vaults/" + url.PathEscape(vaultID) + "/items/" + url.PathEscape(itemID)
	if err := c.getJSON(ctx, path, &raw); err != nil {
		return Item{}, err
	}
	secTitles := make(map[string]string, len(raw.Sections))
	for _, sec := range raw.Sections {
		secTitles[sec.ID] = sec.Label
	}
	fields := make([]ItemField, 0, len(raw.Fields))
	for _, f := range raw.Fields {
		fields = append(fields, ItemField{
			ID:           f.ID,
			Title:        f.Label,
			Label:        f.Label,
			Purpose:      f.Purpose,
			SectionID:    f.Section.ID,
			SectionTitle: secTitles[f.Section.ID],
			Type:         f.Type,
			Value:        f.Value,
			TOTP:         f.TOTP,
		})
	}
	return Item{
		ItemSummary: mapConnectItemSummary(raw.connectItemSummary, vaultID),
		Fields:      fields,
	}, nil
}

func mapConnectItemSummary(it connectItemSummary, fallbackVaultID string) ItemSummary {
	vid := it.Vault.ID
	if vid == "" {
		vid = fallbackVaultID
	}
	var urls []string
	for _, u := range it.URLs {
		if u.Href != "" {
			urls = append(urls, u.Href)
		}
	}
	return ItemSummary{
		ID:       it.ID,
		VaultID:  vid,
		Title:    it.Title,
		Category: it.Category,
		URLs:     urls,
	}
}

func (c *connectClient) Resolve(ctx context.Context, rawRef string) (string, error) {
	ref, err := ParseReference(rawRef)
	if err != nil {
		return "", err
	}

	vaults, err := c.ListVaults(ctx)
	if err != nil {
		return "", err
	}
	vaultID, ok := matchVaultID(vaults, ref.Vault)
	if !ok {
		return "", errors.New("onepassword connect: vault not found")
	}

	items, err := c.ListItems(ctx, vaultID)
	if err != nil {
		return "", err
	}
	itemID, ok := matchItemID(items, ref.Item)
	if !ok {
		return "", errors.New("onepassword connect: item not found")
	}

	item, err := c.GetItem(ctx, vaultID, itemID)
	if err != nil {
		return "", err
	}
	field, ok := matchField(item.Fields, ref.Section, ref.Field)
	if !ok {
		return "", errors.New("onepassword connect: field not found")
	}

	if ref.Attribute == "otp" || ref.Attribute == "totp" {
		if strings.TrimSpace(field.Value) != "" {
			code, err := totp.Code(field.Value, time.Now())
			if err != nil {
				return "", errors.New("onepassword connect: failed to generate OTP code")
			}
			return code, nil
		}
		if strings.TrimSpace(field.TOTP) != "" {
			return strings.TrimSpace(field.TOTP), nil
		}
		return "", errors.New("onepassword connect: OTP value not available")
	}

	return field.Value, nil
}

func matchVaultID(vaults []Vault, target string) (string, bool) {
	for _, v := range vaults {
		if v.ID == target {
			return v.ID, true
		}
	}
	for _, v := range vaults {
		if strings.EqualFold(v.Title, target) {
			return v.ID, true
		}
	}
	return "", false
}

func matchItemID(items []ItemSummary, target string) (string, bool) {
	for _, it := range items {
		if it.ID == target {
			return it.ID, true
		}
	}
	for _, it := range items {
		if strings.EqualFold(it.Title, target) {
			return it.ID, true
		}
	}
	return "", false
}

func matchField(fields []ItemField, section, target string) (ItemField, bool) {
	sectionMatches := func(f ItemField) bool {
		if section == "" {
			return true
		}
		return f.SectionID == section || strings.EqualFold(f.SectionTitle, section)
	}

	// 1. Exact field ID match (respecting section filter when specified).
	for _, f := range fields {
		if sectionMatches(f) && f.ID == target {
			return f, true
		}
	}
	// 2. When no section is specified, prefer top-level (unsectioned) fields first.
	if section == "" {
		if f, ok := matchFieldMeta(fields, true, target); ok {
			return f, true
		}
	}
	// 3. Label / title match within section (or across all fields when unsectioned).
	for _, f := range fields {
		if !sectionMatches(f) {
			continue
		}
		if strings.EqualFold(f.Label, target) || strings.EqualFold(f.Title, target) {
			return f, true
		}
	}
	// 4. Purpose match (e.g. USERNAME, PASSWORD).
	for _, f := range fields {
		if !sectionMatches(f) {
			continue
		}
		if f.Purpose != "" && strings.EqualFold(f.Purpose, target) {
			return f, true
		}
	}
	return ItemField{}, false
}

func matchFieldMeta(fields []ItemField, topLevelOnly bool, target string) (ItemField, bool) {
	for _, f := range fields {
		if topLevelOnly && f.SectionID != "" {
			continue
		}
		if strings.EqualFold(f.Label, target) || strings.EqualFold(f.Title, target) {
			return f, true
		}
	}
	for _, f := range fields {
		if topLevelOnly && f.SectionID != "" {
			continue
		}
		if f.Purpose != "" && strings.EqualFold(f.Purpose, target) {
			return f, true
		}
	}
	return ItemField{}, false
}
