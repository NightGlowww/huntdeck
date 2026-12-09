package web

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/i18n"
)

// TestQueueReasonsAreTranslated pins the queue's why-column, where the reader
// decides what to hunt. A reason is built in huntqueue as an English sentence
// and reaches the page through the catalog (queueViews passes s.T); one built
// with %s has its values spliced in first, so only the static ones can be
// checked from their source literal.
//
// This is the path that matters: an earlier version of this test checked the
// shape table in reason.go instead, which static reasons never pass through -
// it reported four reasons as untranslated that the catalog had carried all
// along, and would have passed four that only looked fixed.
func TestQueueReasonsAreTranslated(t *testing.T) {
	bundle, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile("../huntqueue/huntqueue.go")
	if err != nil {
		t.Fatal(err)
	}
	lit := regexp.MustCompile(`Reason\{Key: "([^"%]{1,80})"\}`)
	seen := 0
	var missing []string
	for _, m := range lit.FindAllStringSubmatch(string(body), -1) {
		seen++
		if !bundle.HasMsg("zh", m[1]) {
			missing = append(missing, m[1])
		}
	}
	if seen < 8 {
		t.Fatalf("only %d static reasons found: the pattern stopped matching", seen)
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf("%d reason(s) have no zh entry:\n%s", len(missing), strings.Join(missing, "\n"))
	}
}

// TestParameterisedQueueReasonsAreTranslated covers the reasons the test above
// cannot read from a literal: those with %s in the key. Their English key is
// the catalog key, and the compact pills built from them have their own.
func TestParameterisedQueueReasonsAreTranslated(t *testing.T) {
	bundle, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile("../huntqueue/huntqueue.go")
	if err != nil {
		t.Fatal(err)
	}
	// key := "..." assignments and Reason{Key: "..."} literals that carry %s.
	lit := regexp.MustCompile(`(?:Key: |key = )"([^"]*%s[^"]*)"`)
	seen := 0
	var missing []string
	for _, m := range lit.FindAllStringSubmatch(string(body), -1) {
		seen++
		if !bundle.HasMsg("zh", m[1]) {
			missing = append(missing, m[1])
		}
	}
	if seen < 12 {
		t.Fatalf("only %d parameterised reasons found: the pattern stopped matching", seen)
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf("%d parameterised reason(s) have no zh entry:\n%s", len(missing), strings.Join(missing, "\n"))
	}
}

// TestHuntScoreStaticReasonsAreTranslated reads the fixed sentences scoring
// stores with a score and requires the Chinese page to translate each, through
// the catalog or a shape. Reasons built with + or Sprintf are covered by the
// shape cases in TestChineseHuntReasons.
func TestHuntScoreStaticReasonsAreTranslated(t *testing.T) {
	bundle, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	lit := regexp.MustCompile(`Reasons, "([^"%]{1,100})"\)`)
	seen := 0
	var missing []string
	for _, f := range []string{"../huntscore/parts.go", "../huntscore/huntscore.go"} {
		body, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range lit.FindAllStringSubmatch(string(body), -1) {
			seen++
			if reasonText("zh", bundle, m[1]) == m[1] {
				missing = append(missing, m[1])
			}
		}
	}
	if seen < 7 {
		t.Fatalf("only %d static reasons found: the pattern stopped matching", seen)
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf("%d HuntScore reason(s) stay English in zh:\n%s", len(missing), strings.Join(missing, "\n"))
	}
}
