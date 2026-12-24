package onepassword

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	opsdk "github.com/1password/onepassword-sdk-go"
)

var _ EnvironmentClient = (*serviceAccountClient)(nil)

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
			Tags:     slices.Clone(it.Tags),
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
			Tags:     slices.Clone(raw.Tags),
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

func (c *serviceAccountClient) ResolveAll(ctx context.Context, refs []string) (map[string]string, map[string]error) {
	values := make(map[string]string, len(refs))
	errs := map[string]error{}
	if c == nil || c.client == nil {
		for _, r := range refs {
			errs[r] = errors.New("onepassword: client is not initialized")
		}
		return values, errs
	}
	valid := make([]string, 0, len(refs))
	for _, r := range refs {
		if _, err := ParseReference(r); err != nil {
			errs[r] = err
			continue
		}
		valid = append(valid, r)
	}
	if len(valid) == 0 {
		return values, errs
	}
	resp, err := c.client.Secrets().ResolveAll(ctx, valid)
	if err != nil {
		msg := redactSecrets(err.Error(), c.token)
		for _, r := range valid {
			errs[r] = fmt.Errorf("onepassword: resolve secret failed: %s", msg)
		}
		return values, errs
	}
	for _, r := range valid {
		res, ok := resp.IndividualResponses[r]
		if !ok {
			errs[r] = errors.New("onepassword: resolve secret failed: missing response")
			continue
		}
		if res.Error != nil {
			errs[r] = fmt.Errorf("onepassword: resolve secret failed: %s", redactSecrets(string(res.Error.Type), c.token))
			continue
		}
		if res.Content == nil {
			errs[r] = errors.New("onepassword: resolve secret failed: empty response")
			continue
		}
		values[r] = res.Content.Secret
	}
	return values, errs
}

func (c *serviceAccountClient) CreateItem(ctx context.Context, params ItemWriteParams) (Item, error) {
	if c == nil || c.client == nil {
		return Item{}, errors.New("onepassword: client is not initialized")
	}
	if strings.TrimSpace(params.VaultID) == "" || strings.TrimSpace(params.Title) == "" {
		return Item{}, errors.New("onepassword: vault ID and title are required")
	}
	var sections []opsdk.ItemSection
	secIDs := map[string]string{}
	for _, f := range params.Fields {
		st := strings.TrimSpace(f.SectionTitle)
		if st == "" {
			continue
		}
		if _, exists := secIDs[st]; !exists {
			id := slugFieldID("sec", st)
			secIDs[st] = id
			sections = append(sections, opsdk.ItemSection{ID: id, Title: st})
		}
	}
	fields := make([]opsdk.ItemField, 0, len(params.Fields))
	for _, f := range params.Fields {
		fields = append(fields, sdkWriteField(f, secIDs))
	}
	var websites []opsdk.Website
	for _, u := range mergeUniqueStrings(nil, params.URLs) {
		websites = append(websites, opsdk.Website{
			URL:              u,
			Label:            "website",
			AutofillBehavior: opsdk.AutofillBehaviorAnywhereOnWebsite,
		})
	}
	createParams := opsdk.ItemCreateParams{
		Category: sdkItemCategory(params.Category),
		VaultID:  strings.TrimSpace(params.VaultID),
		Title:    strings.TrimSpace(params.Title),
		Fields:   fields,
		Sections: sections,
		Tags:     mergeUniqueStrings(nil, params.Tags),
		Websites: websites,
	}
	if notes := strings.TrimSpace(params.Notes); notes != "" {
		createParams.Notes = &notes
	}
	created, err := c.client.Items().Create(ctx, createParams)
	if err != nil {
		secrets := append([]string{c.token}, writeFieldSecrets(params.Fields)...)
		msg := redactSecrets(err.Error(), secrets...)
		if looksLikeWriteDenied(msg) {
			return Item{}, fmt.Errorf("%w: %s", ErrWriteDenied, msg)
		}
		return Item{}, fmt.Errorf("onepassword: create item failed: %s", msg)
	}
	return mapSDKItem(created), nil
}

func (c *serviceAccountClient) UpdateItem(ctx context.Context, vaultID, itemID string, params ItemWriteParams) (Item, error) {
	if c == nil || c.client == nil {
		return Item{}, errors.New("onepassword: client is not initialized")
	}
	if strings.TrimSpace(vaultID) == "" || strings.TrimSpace(itemID) == "" {
		return Item{}, errors.New("onepassword: vault ID and item ID are required")
	}
	existing, err := c.client.Items().Get(ctx, vaultID, itemID)
	if err != nil {
		secrets := append([]string{c.token}, writeFieldSecrets(params.Fields)...)
		msg := redactSecrets(err.Error(), secrets...)
		if looksLikeWriteDenied(msg) {
			return Item{}, fmt.Errorf("%w: %s", ErrWriteDenied, msg)
		}
		return Item{}, fmt.Errorf("onepassword: get item for update failed: %s", msg)
	}

	if title := strings.TrimSpace(params.Title); title != "" {
		existing.Title = title
	}
	if notes := strings.TrimSpace(params.Notes); notes != "" {
		existing.Notes = notes
	}
	existing.Tags = mergeUniqueStrings(existing.Tags, params.Tags)

	existingURLs := make(map[string]bool, len(existing.Websites))
	for _, w := range existing.Websites {
		existingURLs[strings.TrimSpace(w.URL)] = true
	}
	for _, u := range mergeUniqueStrings(nil, params.URLs) {
		if !existingURLs[u] {
			existing.Websites = append(existing.Websites, opsdk.Website{
				URL:              u,
				Label:            "website",
				AutofillBehavior: opsdk.AutofillBehaviorAnywhereOnWebsite,
			})
			existingURLs[u] = true
		}
	}

	secIDs := map[string]string{}
	secTitles := map[string]string{}
	for _, sec := range existing.Sections {
		secIDs[sec.Title] = sec.ID
		secTitles[sec.ID] = sec.Title
	}
	for _, f := range params.Fields {
		st := strings.TrimSpace(f.SectionTitle)
		if st == "" {
			continue
		}
		if _, exists := secIDs[st]; !exists {
			id := slugFieldID("sec", st)
			secIDs[st] = id
			secTitles[id] = st
			existing.Sections = append(existing.Sections, opsdk.ItemSection{ID: id, Title: st})
		}
	}

	// Merge only specified fields so user-added custom fields and Passkeys survive intact.
	for _, wf := range params.Fields {
		built := sdkWriteField(wf, secIDs)
		wantSec := ""
		if built.SectionID != nil {
			wantSec = *built.SectionID
		}
		matched := false
		for i := range existing.Fields {
			ef := &existing.Fields[i]
			if ef.FieldType == opsdk.ItemFieldTypeUnsupported {
				continue
			}
			efSec := ""
			if ef.SectionID != nil {
				efSec = *ef.SectionID
			}
			if (wf.ID != "" && ef.ID == wf.ID) ||
				(built.ID != "" && ef.ID == built.ID) ||
				(efSec == wantSec && strings.EqualFold(ef.Title, wf.Title) && wf.Title != "") {
				ef.Value = built.Value
				if wf.Title != "" {
					ef.Title = wf.Title
				}
				if wf.Type != "" {
					ef.FieldType = built.FieldType
				}
				matched = true
				break
			}
		}
		if !matched {
			existing.Fields = append(existing.Fields, built)
		}
	}

	updated, err := c.client.Items().Put(ctx, existing)
	if err != nil {
		secrets := append([]string{c.token}, writeFieldSecrets(params.Fields)...)
		msg := redactSecrets(err.Error(), secrets...)
		if looksLikeWriteDenied(msg) {
			return Item{}, fmt.Errorf("%w: %s", ErrWriteDenied, msg)
		}
		return Item{}, fmt.Errorf("onepassword: update item failed: %s", msg)
	}
	return mapSDKItem(updated), nil
}

func mapSDKItem(raw opsdk.Item) Item {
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
			Tags:     slices.Clone(raw.Tags),
		},
		Fields: fields,
	}
}

func sdkItemCategory(cat string) opsdk.ItemCategory {
	switch strings.ToUpper(strings.TrimSpace(cat)) {
	case "API_CREDENTIAL", "APICREDENTIALS":
		return opsdk.ItemCategoryAPICredentials
	case "PASSWORD":
		return opsdk.ItemCategoryPassword
	case "SECURE_NOTE", "SECURENOTE":
		return opsdk.ItemCategorySecureNote
	default:
		return opsdk.ItemCategoryLogin
	}
}

func sdkWriteField(wf ItemWriteField, secIDs map[string]string) opsdk.ItemField {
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
	title := strings.TrimSpace(wf.Title)
	if title == "" {
		switch purpose {
		case "USERNAME":
			title = "username"
		case "PASSWORD":
			title = "password"
		default:
			title = id
		}
	}
	var ft opsdk.ItemFieldType
	switch strings.ToLower(strings.TrimSpace(wf.Type)) {
	case "concealed", "password":
		ft = opsdk.ItemFieldTypeConcealed
	case "totp", "otp":
		ft = opsdk.ItemFieldTypeTOTP
	case "url":
		ft = opsdk.ItemFieldTypeURL
	case "email":
		ft = opsdk.ItemFieldTypeEmail
	default:
		if purpose == "PASSWORD" {
			ft = opsdk.ItemFieldTypeConcealed
		} else {
			ft = opsdk.ItemFieldTypeText
		}
	}
	f := opsdk.ItemField{
		ID:        id,
		Title:     title,
		FieldType: ft,
		Value:     wf.Value,
	}
	if st := strings.TrimSpace(wf.SectionTitle); st != "" {
		if sid := secIDs[st]; sid != "" {
			f.SectionID = &sid
		}
	}
	return f
}

func (c *serviceAccountClient) ListEnvironments(ctx context.Context) ([]Environment, error) {
	if c == nil || c.client == nil {
		return nil, errors.New("onepassword: client is not initialized")
	}
	raw, err := c.client.Environments().List(ctx)
	if err != nil {
		return nil, fmt.Errorf("onepassword: list environments failed: %s", redactSecrets(err.Error(), c.token))
	}
	out := make([]Environment, 0, len(raw))
	for _, e := range raw {
		out = append(out, Environment{
			ID:             e.ID,
			Name:           e.Name,
			ContentVersion: e.ContentVersion,
			UpdatedAt:      e.UpdatedAt,
		})
	}
	return out, nil
}

func (c *serviceAccountClient) ListEnvironmentSecrets(ctx context.Context, envNameOrID string, reveal bool) ([]EnvironmentSecret, error) {
	if c == nil || c.client == nil {
		return nil, errors.New("onepassword: client is not initialized")
	}
	envNameOrID = strings.TrimSpace(envNameOrID)
	if envNameOrID == "" {
		return nil, errors.New("onepassword: environment name or ID is required")
	}
	raw, err := c.client.Environments().ListSecrets(ctx, envNameOrID, reveal)
	if err != nil {
		return nil, fmt.Errorf("onepassword: list environment secrets failed: %s", redactSecrets(err.Error(), c.token))
	}
	out := make([]EnvironmentSecret, 0, len(raw))
	for _, s := range raw {
		out = append(out, EnvironmentSecret{
			Name:      s.Name,
			Value:     s.Value,
			Concealed: s.Concealed,
		})
	}
	return out, nil
}

func (c *serviceAccountClient) UpsertEnvironmentSecret(ctx context.Context, envNameOrID, name, value string, concealed bool) error {
	if c == nil || c.client == nil {
		return errors.New("onepassword: client is not initialized")
	}
	envNameOrID = strings.TrimSpace(envNameOrID)
	name = strings.TrimSpace(name)
	if envNameOrID == "" || name == "" {
		return errors.New("onepassword: environment name or ID and secret name are required")
	}
	existing, err := c.client.Environments().ListSecrets(ctx, envNameOrID, false)
	if err != nil {
		msg := redactSecrets(err.Error(), c.token, value)
		if looksLikeWriteDenied(msg) {
			return fmt.Errorf("%w: %s", ErrWriteDenied, msg)
		}
		return fmt.Errorf("onepassword: list environment secrets failed: %s", msg)
	}
	exists := false
	for _, s := range existing {
		if s.Name == name {
			exists = true
			break
		}
	}
	if exists {
		_, err = c.client.Environments().EditSecret(ctx, envNameOrID, name, opsdk.EditEnvironmentSecretInput{
			Value:     &value,
			Concealed: &concealed,
		})
	} else {
		_, err = c.client.Environments().CreateSecret(ctx, envNameOrID, opsdk.CreateEnvironmentSecretInput{
			Name:      name,
			Value:     &value,
			Concealed: &concealed,
		})
	}
	if err != nil {
		msg := redactSecrets(err.Error(), c.token, value)
		if looksLikeWriteDenied(msg) {
			return fmt.Errorf("%w: %s", ErrWriteDenied, msg)
		}
		return fmt.Errorf("onepassword: upsert environment secret failed: %s", msg)
	}
	return nil
}
