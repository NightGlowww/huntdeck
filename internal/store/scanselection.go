package store

import (
	"fmt"
	"strings"
	"unicode"
)

// ScanSelection is a named subset of the normal, currently eligible backlog.
// An empty selection retains the existing global FIFO behavior. ExactTargets
// is used by a preview form after aliases have been resolved to scope entries:
// a changed scope must not expand the set the person just reviewed.
type ScanSelection struct {
	Program      string
	Targets      []string
	ExactTargets bool
}

const MaxScanSelectionTargets = 5000

func (s ScanSelection) Active() bool { return s.Program != "" || len(s.Targets) > 0 }

// Validate refuses malformed names, including a submitted empty target. It
// never turns a bad selection into the empty/global filter.
func (s ScanSelection) Validate() error {
	if s.Program != "" {
		platform, handle, ok := strings.Cut(s.Program, "/")
		if !ok || platform == "" || handle == "" || strings.ContainsAny(platform+handle, "/\\?#") || len(s.Program) > 512 ||
			platform == "." || platform == ".." || handle == "." || handle == ".." || invalidScanName(s.Program) {
			return fmt.Errorf("program must be platform/handle")
		}
	}
	if len(s.Targets) > MaxScanSelectionTargets {
		return fmt.Errorf("too many selected targets")
	}
	if s.ExactTargets && len(s.Targets) == 0 {
		return fmt.Errorf("an exact selection must name its targets")
	}
	for _, target := range s.Targets {
		if target == "" || len(target) > 2048 || invalidScanName(target) {
			return fmt.Errorf("a selected target is empty or invalid")
		}
	}
	return nil
}

func invalidScanName(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) })
}
