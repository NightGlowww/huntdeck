package web

import (
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/i18n"
)

func TestUnknownScoreReasonIsTextNotMarkup(t *testing.T) {
	m, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "zh"} {
		for _, reason := range []string{`unrecognized <img src=x onerror=alert(1)>`, "Newest: <script>example</script>\nasset, 1d ago"} {
			got := string(reasonHTML(lang, m, reason))
			if strings.Contains(got, "<img") || strings.Contains(got, "<script>") || !strings.Contains(got, "&lt;") {
				t.Errorf("%s: unknown reason was not escaped: %q", lang, got)
			}
		}
	}
}

func TestCurrencyScoreReasonsRemainLocalized(t *testing.T) {
	m, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, reason := range []string{"Average bounty €2.5k (top 20% on Intigriti)", "Bounties up to ¥500k (top 50% on Bugcrowd)", "Top bounty $3M (top 10% on HackerOne)"} {
		if got := reasonText("zh", m, reason); !strings.Contains(got, "赏金") || strings.Contains(got, "top ") {
			t.Errorf("currency explanation stayed English: %q", got)
		}
	}
}
