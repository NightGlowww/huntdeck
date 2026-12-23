package onepassword

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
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
	Tags []string     `json:"tags,omitempty"`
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
	return c.sendJSON(ctx, http.MethodGet, path, nil, dst)
}

func (c *connectClient) sendJSON(ctx context.Context, method, path string, reqBody, dst any, extraSecrets ...string) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return errors.New("onepassword connect: failed to encode request")
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return errors.New("onepassword connect: failed to build request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	secrets := append([]string{c.token}, extraSecrets...)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("onepassword connect: request failed: %s", redactSecrets(err.Error(), secrets...))
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Never include response body or token in returned errors.
		if method != http.MethodGet && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			return fmt.Errorf("%w: HTTP %d", ErrWriteDenied, resp.StatusCode)
		}
		return fmt.Errorf("onepassword connect: HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxConnectBodyBytes+1))
	if err != nil {
		return fmt.Errorf("onepassword connect: read response failed: %s", redactSecrets(err.Error(), secrets...))
	}
	if int64(len(body)) > maxConnectBodyBytes {
		return errors.New("onepassword connect: response exceeds maximum size")
	}
	if dst != nil {
		if err := json.Unmarshal(body, dst); err != nil {
			return errors.New("onepassword connect: invalid JSON response")
		}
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
		Tags:     slices.Clone(it.Tags),
	}
}

func (c *connectClient) Resolve(ctx context.Context, rawRef string) (string, error) {
	values, errs := c.ResolveAll(ctx, []string{rawRef})
	if err, ok := errs[rawRef]; ok {
		return "", err
	}
	return values[rawRef], nil
}

func (c *connectClient) ResolveAll(ctx context.Context, refs []string) (map[string]string, map[string]error) {
	values := make(map[string]string, len(refs))
	errs := map[string]error{}

	var (
		vaultsLoaded bool
		vaults       []Vault
		vaultsErr    error
		itemsByVault = map[string][]ItemSummary{}
		itemsErr     = map[string]error{}
		itemCache    = map[string]Item{}
		itemErr      = map[string]error{}
	)

	for _, rawRef := range refs {
		ref, err := ParseReference(rawRef)
		if err != nil {
			errs[rawRef] = err
			continue
		}
		if !vaultsLoaded {
			vaults, vaultsErr = c.ListVaults(ctx)
			vaultsLoaded = true
		}
		if vaultsErr != nil {
			errs[rawRef] = vaultsErr
			continue
		}
		vaultID, ok := matchVaultID(vaults, ref.Vault)
		if !ok {
			errs[rawRef] = errors.New("onepassword connect: vault not found")
			continue
		}

		items, seen := itemsByVault[vaultID]
		iErr := itemsErr[vaultID]
		if !seen && iErr == nil {
			items, iErr = c.ListItems(ctx, vaultID)
			if iErr != nil {
				itemsErr[vaultID] = iErr
			} else {
				itemsByVault[vaultID] = items
			}
		}
		if iErr != nil {
			errs[rawRef] = iErr
			continue
		}
		itemID, ok := matchItemID(items, ref.Item)
		if !ok {
			errs[rawRef] = errors.New("onepassword connect: item not found")
			continue
		}

		cacheKey := vaultID + "\x00" + itemID
		item, seenItem := itemCache[cacheKey]
		gErr := itemErr[cacheKey]
		if !seenItem && gErr == nil {
			item, gErr = c.GetItem(ctx, vaultID, itemID)
			if gErr != nil {
				itemErr[cacheKey] = gErr
			} else {
				itemCache[cacheKey] = item
			}
		}
		if gErr != nil {
			errs[rawRef] = gErr
			continue
		}
		field, ok := matchField(item.Fields, ref.Section, ref.Field)
		if !ok {
			errs[rawRef] = errors.New("onepassword connect: field not found")
			continue
		}
		val, err := resolveConnectField(field, ref.Attribute)
		if err != nil {
			errs[rawRef] = err
			continue
		}
		values[rawRef] = val
	}
	return values, errs
}

func resolveConnectField(field ItemField, attr string) (string, error) {
	if attr == "otp" || attr == "totp" {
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

func (c *connectClient) CreateItem(ctx context.Context, params ItemWriteParams) (Item, error) {
	vaultID := strings.TrimSpace(params.VaultID)
	if vaultID == "" || strings.TrimSpace(params.Title) == "" {
		return Item{}, errors.New("onepassword connect: vault ID and title are required")
	}
	var sections []connectSection
	secIDs := map[string]string{}
	for _, f := range params.Fields {
		st := strings.TrimSpace(f.SectionTitle)
		if st == "" {
			continue
		}
		if _, ok := secIDs[st]; !ok {
			id := slugFieldID("sec", st)
			secIDs[st] = id
			sections = append(sections, connectSection{ID: id, Label: st})
		}
	}
	fields := make([]map[string]any, 0, len(params.Fields))
	for _, f := range params.Fields {
		fields = append(fields, connectWriteFieldMap(f, secIDs))
	}
	var urls []connectURL
	for _, u := range mergeUniqueStrings(nil, params.URLs) {
		urls = append(urls, connectURL{Href: u})
	}
	payload := map[string]any{
		"title":    strings.TrimSpace(params.Title),
		"category": connectItemCategory(params.Category),
		"vault":    map[string]string{"id": vaultID},
		"tags":     mergeUniqueStrings(nil, params.Tags),
		"urls":     urls,
		"sections": sections,
		"fields":   fields,
	}
	if notes := strings.TrimSpace(params.Notes); notes != "" {
		payload["fields"] = append(fields, map[string]any{
			"id":      "notesPlain",
			"type":    "STRING",
			"purpose": "NOTES",
			"label":   "notesPlain",
			"value":   notes,
		})
	}
	var raw connectItem
	path := "/v1/vaults/" + url.PathEscape(vaultID) + "/items"
	if err := c.sendJSON(ctx, http.MethodPost, path, payload, &raw, writeFieldSecrets(params.Fields)...); err != nil {
		return Item{}, err
	}
	return mapConnectItem(raw, vaultID), nil
}

func (c *connectClient) UpdateItem(ctx context.Context, vaultID, itemID string, params ItemWriteParams) (Item, error) {
	if strings.TrimSpace(vaultID) == "" || strings.TrimSpace(itemID) == "" {
		return Item{}, errors.New("onepassword connect: vault ID and item ID are required")
	}
	path := "/v1/vaults/" + url.PathEscape(vaultID) + "/items/" + url.PathEscape(itemID)
	var existing map[string]any
	if err := c.sendJSON(ctx, http.MethodGet, path, nil, &existing, writeFieldSecrets(params.Fields)...); err != nil {
		return Item{}, err
	}
	if title := strings.TrimSpace(params.Title); title != "" {
		existing["title"] = title
	}
	var curTags []string
	if rawTags, ok := existing["tags"].([]any); ok {
		for _, rt := range rawTags {
			if s, ok := rt.(string); ok {
				curTags = append(curTags, s)
			}
		}
	}
	existing["tags"] = mergeUniqueStrings(curTags, params.Tags)

	var curURLs []any
	seenURL := map[string]bool{}
	if rawURLs, ok := existing["urls"].([]any); ok {
		for _, ru := range rawURLs {
			curURLs = append(curURLs, ru)
			if m, ok := ru.(map[string]any); ok {
				if href, ok := m["href"].(string); ok {
					seenURL[strings.TrimSpace(href)] = true
				}
			}
		}
	}
	for _, u := range mergeUniqueStrings(nil, params.URLs) {
		if !seenURL[u] {
			curURLs = append(curURLs, map[string]any{"href": u})
			seenURL[u] = true
		}
	}
	existing["urls"] = curURLs

	var curSections []any
	secIDs := map[string]string{}
	if rawSecs, ok := existing["sections"].([]any); ok {
		for _, rs := range rawSecs {
			curSections = append(curSections, rs)
			if m, ok := rs.(map[string]any); ok {
				id, _ := m["id"].(string)
				label, _ := m["label"].(string)
				if id != "" && label != "" {
					secIDs[label] = id
				}
			}
		}
	}
	for _, f := range params.Fields {
		st := strings.TrimSpace(f.SectionTitle)
		if st == "" {
			continue
		}
		if _, ok := secIDs[st]; !ok {
			id := slugFieldID("sec", st)
			secIDs[st] = id
			curSections = append(curSections, map[string]any{"id": id, "label": st})
		}
	}
	existing["sections"] = curSections

	var curFields []any
	if rawFields, ok := existing["fields"].([]any); ok {
		curFields = rawFields
	}
	for _, wf := range params.Fields {
		built := connectWriteFieldMap(wf, secIDs)
		wantID, _ := built["id"].(string)
		wantPurpose := strings.ToUpper(strings.TrimSpace(wf.Purpose))
		wantSec := ""
		if sm, ok := built["section"].(map[string]string); ok {
			wantSec = sm["id"]
		}
		matched := false
		for i, rf := range curFields {
			m, ok := rf.(map[string]any)
			if !ok {
				continue
			}
			efID, _ := m["id"].(string)
			efLabel, _ := m["label"].(string)
			efPurpose, _ := m["purpose"].(string)
			efSec := ""
			if sm, ok := m["section"].(map[string]any); ok {
				efSec, _ = sm["id"].(string)
			}
			if (wf.ID != "" && efID == wf.ID) ||
				(wantID != "" && efID == wantID) ||
				(wantPurpose != "" && strings.EqualFold(efPurpose, wantPurpose)) ||
				(efSec == wantSec && wf.Title != "" && strings.EqualFold(efLabel, wf.Title)) {
				m["value"] = built["value"]
				if wf.Title != "" {
					m["label"] = wf.Title
				}
				if wf.Type != "" {
					m["type"] = built["type"]
				}
				curFields[i] = m
				matched = true
				break
			}
		}
		if !matched {
			curFields = append(curFields, built)
		}
	}
	if notes := strings.TrimSpace(params.Notes); notes != "" {
		foundNotes := false
		for i, rf := range curFields {
			if m, ok := rf.(map[string]any); ok {
				if p, _ := m["purpose"].(string); strings.EqualFold(p, "NOTES") {
					m["value"] = notes
					curFields[i] = m
					foundNotes = true
					break
				}
			}
		}
		if !foundNotes {
			curFields = append(curFields, map[string]any{
				"id":      "notesPlain",
				"type":    "STRING",
				"purpose": "NOTES",
				"label":   "notesPlain",
				"value":   notes,
			})
		}
	}
	existing["fields"] = curFields

	var updated connectItem
	if err := c.sendJSON(ctx, http.MethodPut, path, existing, &updated, writeFieldSecrets(params.Fields)...); err != nil {
		return Item{}, err
	}
	return mapConnectItem(updated, vaultID), nil
}

func mapConnectItem(raw connectItem, vaultID string) Item {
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
	}
}

func connectItemCategory(cat string) string {
	switch strings.ToUpper(strings.TrimSpace(cat)) {
	case "API_CREDENTIAL", "APICREDENTIALS":
		return "API_CREDENTIAL"
	case "PASSWORD":
		return "PASSWORD"
	case "SECURE_NOTE", "SECURENOTE":
		return "SECURE_NOTE"
	default:
		return "LOGIN"
	}
}

func connectWriteFieldMap(wf ItemWriteField, secIDs map[string]string) map[string]any {
	id := strings.TrimSpace(wf.ID)
	purpose := strings.ToUpper(strings.TrimSpace(wf.Purpose))
	if id == "" {
		switch purpose {
		case "USERNAME":
			id = "username"
		case "PASSWORD":
			id = "password"
		default:
			id = slugFieldID(wf.SectionTitle, wf.Title)
		}
	}
	label := strings.TrimSpace(wf.Title)
	if label == "" {
		label = id
	}
	ftype := "STRING"
	switch strings.ToLower(strings.TrimSpace(wf.Type)) {
	case "concealed", "password":
		ftype = "CONCEALED"
	case "totp", "otp":
		ftype = "OTP"
	case "url":
		ftype = "URL"
	case "email":
		ftype = "EMAIL"
	default:
		if purpose == "PASSWORD" {
			ftype = "CONCEALED"
		}
	}
	out := map[string]any{
		"id":    id,
		"type":  ftype,
		"label": label,
		"value": wf.Value,
	}
	if purpose != "" {
		out["purpose"] = purpose
	}
	if st := strings.TrimSpace(wf.SectionTitle); st != "" {
		if sid := secIDs[st]; sid != "" {
			out["section"] = map[string]string{"id": sid}
		}
	}
	return out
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
