package web

import (
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntqueue"
	"github.com/mdpsec/huntdeck/internal/i18n"
)

// Opening a breakdown used to stretch the data row to the height of all
// eight factors. The details must span the table and belong to the right
// row, including when an intervening record has no details.
func TestQueueDisclosureLayout(t *testing.T) {
	m, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	pages, err := loadTemplates(func() *time.Location { return time.UTC }, "test", false, readOnlyLinks{}, "", []string{"zh"}, m)
	if err != nil {
		t.Fatal(err)
	}
	points := []huntqueue.Factor{{Name: "quality", Known: true}, {Name: "personal"}}
	d := queueData{
		ComputedAt: time.Now(), Total: 3, Pager: pager{Page: 1, PerPage: 50, Total: 3},
		Rows: []queueRowView{
			{Name: "Example One", Factors: points, CanHandoff: true, ScanURL: "#preview", Value: "example.com"},
			{Name: "Example Two"},
			{Name: "Example Three", Factors: points, CanHandoff: true, ManualOnly: true},
		},
	}
	var body strings.Builder
	if err := pages["zh"]["queue"].ExecuteTemplate(&body, "content", pageData{Data: d}); err != nil {
		t.Fatal(err)
	}
	table := contractElements(parseContractHTML(t, body.String()), "table", "qlist")
	if len(table) != 1 {
		t.Fatal("missing results table")
	}
	rows := contractElements(table[0], "tr", "")
	if len(rows) != 6 {
		t.Fatalf("got %d rows, want header, 3 records and 2 separate breakdowns", len(rows))
	}
	// A row action must not compete with the target for line length.
	targets := contractElements(rows[1], "td", "c-target")
	previews := contractElements(table[0], "a", "q-prepare")
	if len(targets) != 1 || len(contractElements(targets[0], "a", "q-prepare")) != 0 ||
		len(previews) != 1 || attrVal(previews[0], "href") != "#preview" {
		t.Fatal("preview must stay separate from the target and only on its own eligible row")
	}
	actions := contractElements(rows[1], "div", "q-actions")
	if len(actions) != 1 || len(contractElements(actions[0], "a", "q-prepare")) != 1 ||
		len(contractElements(actions[0], "button", "q-disclosure")) != 1 {
		t.Fatal("row controls must stay together")
	}
	seen := map[string]bool{}
	for _, i := range []int{1, 4} {
		buttons := contractElements(rows[i], "button", "q-disclosure")
		cells := contractElements(rows[i+1], "td", "")
		if len(buttons) != 1 || len(cells) != 1 || attrVal(cells[0], "colspan") != "4" || hasAttr(rows[i+1], "data-href") {
			t.Fatalf("invalid breakdown after row %d", i)
		}
		id := attrVal(buttons[0], "aria-controls")
		if id == "" || seen[id] || attrVal(rows[i+1], "id") != id {
			t.Errorf("ambiguous relationship for row %d", i)
		}
		seen[id] = true
		if len(contractElements(cells[0], "summary", "")) != 1 || len(contractElements(cells[0], "li", "")) != len(points) {
			t.Errorf("incomplete no-script disclosure at row %d", i)
		}
	}
	if len(contractElements(rows[3], "button", "q-disclosure")) != 0 {
		t.Error("empty disclosure control")
	}
}
