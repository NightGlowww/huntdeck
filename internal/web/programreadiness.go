package web

import (
	"cmp"
	"slices"
	"strings"
)

// A handle is useful when it identifies the program more precisely than the name.
func (d programData) HeaderHandle() string {
	handle := shortHandle(d.P.Handle)
	if strings.EqualFold(strings.TrimSpace(d.P.Name), handle) {
		return ""
	}
	return handle
}

// The summary names recorded rules. The full policy excerpts stay in the
// details, and no summary implies that the researcher meets a condition.
type readinessItem struct {
	Key   string
	Value string
	Alert bool
}

func (item readinessItem) priority() int {
	if item.Alert {
		return 0
	}
	switch item.Key {
	case "Traffic rate limits":
		return 2
	case "Request header instructions":
		return 3
	case "Test account instructions":
		return 4
	}
	return 1
}

// Use the same short labels as the library. The separate Signal comparison
// and terms control already describe those conditions when present.
func (d programData) entryConditions() []readinessItem {
	if d.P == nil {
		return nil
	}
	var items []readinessItem
	for _, req := range requires(d.P.Platform, d.P.Requirements) {
		switch {
		case strings.HasPrefix(req.Label, "Signal ") && d.SignalCheck != nil && !d.SignalCheck.Meets:
			continue
		case req.Label == "Rules accepted", d.AcceptsTerms && (req.Label == "Rules pending" || req.Label == "Terms"):
			continue
		}
		items = append(items, readinessItem{Key: req.Label})
	}
	return items
}

// Only the platform can promise credentials. Policy excerpts may instead
// describe a signup option, sandbox access or rules for test accounts.
func (d programData) credentialSummary(rule testRule) string {
	if rule.FromPolicy {
		switch rule.Title {
		case "Self-service signup available", "Sandbox or API docs available":
			return rule.Title
		}
		return "Test account instructions"
	}
	if rule.Title == "Test credentials" && d.P != nil && d.P.PublicStats != nil {
		if pool := d.P.PublicStats.Profile.CredentialPool; pool != nil && !pool.Available {
			return "No test credentials currently available"
		}
	}
	return "Test credentials available from the platform"
}

func (d programData) ReadinessItems() []readinessItem {
	items := d.entryConditions()
	index := make(map[string]int)
	for _, rule := range d.Before {
		item := readinessItem{Key: rule.Title, Alert: rule.Alert}
		switch rule.Kind {
		case "req":
			if !rule.FromPolicy {
				continue // already represented by entryConditions
			}
			item.Key = "Reporting or disclosure deadline"
		case "header", "agent":
			item.Key, item.Value = "Request header instructions", rule.Copy
		case "rate":
			if rule.Title == "" {
				item.Key = "Traffic rate limits"
			}
		case "email":
			item.Key = "Test account instructions"
		case "creds":
			item.Key = d.credentialSummary(rule)
		case "auto":
			if rule.Title == "" {
				item.Key = "No automated tools"
			}
		}
		if item.Key == "" {
			item.Key = "Additional program rules"
		}
		if i, found := index[item.Key]; found {
			items[i].Alert = items[i].Alert || item.Alert
			if items[i].Value == "" {
				items[i].Value = item.Value
			}
			continue
		}
		index[item.Key] = len(items)
		items = append(items, item)
	}
	slices.SortStableFunc(items, func(a, b readinessItem) int {
		return cmp.Compare(a.priority(), b.priority())
	})
	return items
}
