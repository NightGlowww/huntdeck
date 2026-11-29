package web

// readinessItem is a compact pointer to recorded rules, not a declaration that
// the hunter meets them. The complete policy-derived facts remain below.
type readinessItem struct {
	Key   string
	Value string
	Alert bool
}

func (d programData) ReadinessItems() []readinessItem {
	items := map[string]readinessItem{}
	for _, rule := range d.Before {
		var key string
		switch rule.Kind {
		case "auto":
			key = "No automated tools"
		case "req":
			key = "Entry requirements"
		case "creds":
			key = "Test credentials"
		case "header", "agent":
			key = "Request header instructions"
		case "rate":
			key = "Traffic rate limits"
		case "email":
			key = "Test account instructions"
		default:
			key = "Additional program rules"
		}
		item := items[key]
		item.Key, item.Alert = key, item.Alert || rule.Alert
		if item.Value == "" && (rule.Kind == "header" || rule.Kind == "agent") {
			item.Value = rule.Copy
		}
		items[key] = item
	}
	var out []readinessItem
	for _, key := range []string{"No automated tools", "Entry requirements", "Test credentials", "Traffic rate limits", "Request header instructions", "Test account instructions", "Additional program rules"} {
		if item, ok := items[key]; ok {
			out = append(out, item)
		}
	}
	return out
}
