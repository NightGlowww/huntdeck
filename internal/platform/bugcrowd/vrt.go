package bugcrowd

import (
	"context"
	"strings"
)

// The Vulnerability Rating Taxonomy: the bug types a hunter picks from
// when submitting, each with a default priority (P1-P5, or none where it
// varies). bugcrowd.com serves it as JSON at the address each report's
// VRT links to (GET /vulnerability-rating-taxonomy with Accept:
// application/json; verified 2026-12-01): {"content": [categories]}, each
// node {id, name, type, priority, children}.
//
// A hunter on Bugcrowd doesn't pick a priority, only a VRT entry, whose
// default priority is the one the report goes in with. The activity feed
// gives triage's new priority, never the old one; but while the VRT is
// still the one the hunter picked, its default is what was submitted.

const vrtPath = "/vulnerability-rating-taxonomy"

type vrtNode struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Priority *int      `json:"priority"`
	Children []vrtNode `json:"children"`
}

type vrtTaxonomy struct {
	Content []vrtNode `json:"content"`
}

// readVRT reads the taxonomy (one request).
func (c *Client) readVRT(ctx context.Context) (vrtTaxonomy, error) {
	var t vrtTaxonomy
	err := c.getJSON(ctx, c.base.String()+vrtPath, &t)
	return t, err
}

// priority is the default priority of the entry a report's lineage names
// ("Category > Subcategory > Variant"), or false when the lineage isn't in
// the taxonomy or that entry has none.
func (t vrtTaxonomy) priority(lineage string) (int, bool) {
	return vrtFind(t.Content, strings.Join(strings.Fields(lineage), " "))
}

func vrtFind(nodes []vrtNode, rest string) (int, bool) {
	for _, n := range nodes {
		name := strings.Join(strings.Fields(n.Name), " ")
		if name == "" {
			continue
		}
		if strings.EqualFold(rest, name) {
			if n.Priority == nil || *n.Priority < 1 || *n.Priority > 5 {
				return 0, false
			}
			return *n.Priority, true
		}
		if len(rest) > len(name)+3 && strings.EqualFold(rest[:len(name)], name) && rest[len(name):len(name)+3] == " > " {
			if p, ok := vrtFind(n.Children, rest[len(name)+3:]); ok {
				return p, true
			}
		}
	}
	return 0, false
}

// entryPriority is the default priority of the entry named (or with the ID)
// given, wherever it sits: a duplicate's activity names its original's VRT
// entry by its last part alone ("Modify Sensitive Information(Iterable
// Object Identifiers)"). False when no entry has that name, or entries
// that do have different priorities, or none.
func (t vrtTaxonomy) entryPriority(name string) (int, bool) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" {
		return 0, false
	}
	found := 0
	var walk func([]vrtNode) bool
	walk = func(nodes []vrtNode) bool {
		for _, n := range nodes {
			if strings.EqualFold(strings.Join(strings.Fields(n.Name), " "), name) || (n.ID != "" && n.ID == name) {
				if n.Priority == nil || *n.Priority < 1 || *n.Priority > 5 || (found != 0 && found != *n.Priority) {
					return false
				}
				found = *n.Priority
			}
			if !walk(n.Children) {
				return false
			}
		}
		return true
	}
	if !walk(t.Content) || found == 0 {
		return 0, false
	}
	return found, true
}

// lineageOfID turns an entry's ID path, as the submission's revisions
// show it ("broken_access_control.idor.modify_sensitive_information"),
// into its names joined as a report's lineage, with the entry's default
// priority (0 when it has none). False when the path isn't in the
// taxonomy (an entry since renamed or removed).
func (t vrtTaxonomy) lineageOfID(path string) (string, int, bool) {
	nodes, names, prio := t.Content, []string(nil), 0
	for id := range strings.SplitSeq(strings.TrimSpace(path), ".") {
		var next *vrtNode
		for i := range nodes {
			if nodes[i].ID == id {
				next = &nodes[i]
				break
			}
		}
		if next == nil {
			return "", 0, false
		}
		names = append(names, strings.Join(strings.Fields(next.Name), " "))
		prio = 0
		if p := next.Priority; p != nil && *p >= 1 && *p <= 5 {
			prio = *p
		}
		nodes = next.Children
	}
	if len(names) == 0 {
		return "", 0, false
	}
	return strings.Join(names, " > "), prio, true
}
