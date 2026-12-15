package overrides

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/store"
)

type scheduleValue struct {
	Enabled bool   `json:"enabled"`
	Quick   string `json:"quick"`
	Full    string `json:"full"`
}

func preferenceOwned(name string) bool {
	if name == "HUNTDECK_TIMEZONE" {
		return true
	}
	for _, p := range config.PollingFields {
		if name == p.Prefix+"_QUICK_INTERVAL" || name == p.Prefix+"_FULL_INTERVAL" {
			return true
		}
	}
	return false
}

func schedule(raw, platform string) (scheduleValue, error) {
	var value scheduleValue
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		return value, fmt.Errorf("%s polling settings cannot be read", platform)
	}
	return value, nil
}
func preferenceValue(state store.AppSettingsSnapshot, name string) (string, bool, error) {
	if name == "HUNTDECK_TIMEZONE" {
		v, ok := state.Preferences[store.TimezoneSetting]
		return v, ok, nil
	}
	for _, p := range config.PollingFields {
		quick := name == p.Prefix+"_QUICK_INTERVAL"
		if !quick && name != p.Prefix+"_FULL_INTERVAL" {
			continue
		}
		raw, ok := state.Preferences["platform."+p.Platform]
		if !ok {
			return "", false, nil
		}
		v, err := schedule(raw, p.Platform)
		if err != nil {
			return "", false, err
		}
		result := v.Full
		if quick {
			result = v.Quick
		}
		// Existing schedule JSON treats an empty interval as off; config's legacy
		// resolver uses empty for defaults, so preserve the owner's meaning.
		if result == "" || result == "off" || result == "none" || result == "never" || result == "0s" {
			result = "0"
		}
		if days, ok := parseDays(result); ok {
			result = days.String()
		}
		return result, true, nil
	}
	return "", false, nil
}

func parseDays(raw string) (time.Duration, bool) {
	var days int
	if _, err := fmt.Sscanf(raw, "%dd", &days); err == nil && fmt.Sprintf("%dd", days) == raw {
		return time.Duration(days) * 24 * time.Hour, true
	}
	return 0, false
}

func pollingValues(c config.Config) map[string]scheduleValue {
	makeValue := func(quick, full time.Duration) scheduleValue {
		format := func(d time.Duration) string {
			if d == 0 {
				return "0"
			}
			return d.String()
		}
		return scheduleValue{Enabled: true, Quick: format(quick), Full: format(full)}
	}
	return map[string]scheduleValue{
		config.GroupHackerOne: makeValue(c.HackerOne.QuickInterval, c.HackerOne.FullInterval),
		config.GroupBugcrowd:  makeValue(c.Bugcrowd.QuickInterval, c.Bugcrowd.FullInterval),
		config.GroupIntigriti: makeValue(c.Intigriti.QuickInterval, c.Intigriti.FullInterval),
		config.GroupYesWeHack: makeValue(c.YesWeHack.QuickInterval, c.YesWeHack.FullInterval),
		config.GroupVulBox:    makeValue(c.VulBox.QuickInterval, c.VulBox.FullInterval),
		config.GroupIssueHunt: makeValue(c.IssueHunt.QuickInterval, c.IssueHunt.FullInterval),
		config.GroupGObugfree: makeValue(c.GObugfree.QuickInterval, c.GObugfree.FullInterval),
		config.GroupInspectiv: makeValue(c.Inspectiv.QuickInterval, c.Inspectiv.FullInterval),
		config.GroupCyberBay:  makeValue(c.CyberBay.QuickInterval, c.CyberBay.FullInterval),
	}
}

func validateSchedule(platform string, value scheduleValue) error {
	quick, err := time.ParseDuration(value.Quick)
	if err != nil {
		return fmt.Errorf("%s quick poll interval is invalid", platform)
	}
	full, err := time.ParseDuration(value.Full)
	if err != nil {
		return fmt.Errorf("%s full poll interval is invalid", platform)
	}
	if quick != 0 && (quick < 5*time.Minute || quick > 7*24*time.Hour) {
		return fmt.Errorf("%s quick poll interval must be off or between 5 minutes and 7 days", platform)
	}
	if full != 0 && (full < time.Hour || full > 7*24*time.Hour) {
		return fmt.Errorf("%s full poll interval must be off or between 1 hour and 7 days", platform)
	}
	if quick != 0 && full != 0 && quick >= full {
		return fmt.Errorf("%s quick poll must run more often than its full poll", platform)
	}
	return nil
}

func importPreferences(state store.AppSettingsSnapshot, vals map[string]string, cfg config.Config, update *store.AppSettingsUpdate) error {
	if timezone, ok := vals["HUNTDECK_TIMEZONE"]; ok {
		if _, exists := state.Preferences[store.TimezoneSetting]; !exists {
			update.Preferences[store.TimezoneSetting] = &timezone
		}
	}
	for _, p := range config.PollingFields {
		_, quick := vals[p.Prefix+"_QUICK_INTERVAL"]
		_, full := vals[p.Prefix+"_FULL_INTERVAL"]
		if !quick && !full {
			continue
		}
		current := pollingValues(cfg)[p.Platform]
		if err := validateSchedule(p.Platform, current); err != nil {
			return err
		}
		key := "platform." + p.Platform
		if _, exists := state.Preferences[key]; exists || cfg.ReadOnly {
			continue
		}
		raw, err := json.Marshal(current)
		if err != nil {
			return err
		}
		value := string(raw)
		update.Preferences[key] = &value
	}
	return nil
}

func validateChanges(env config.Source, state store.AppSettingsSnapshot, vals map[string]string, changes map[string]*string, update *store.AppSettingsUpdate) error {
	if value, changed := changes["HUNTDECK_SCAN_READ_BATCH"]; changed && value != nil && strings.TrimSpace(*value) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(*value))
		if err != nil || n < 1 || n > 100 {
			return fmt.Errorf("HUNTDECK_SCAN_READ_BATCH: use a whole number from 1 to 100")
		}
	}

	effective := config.ManagedValues(vals)
	for _, f := range config.Managed {
		if !preferenceOwned(f.Name) {
			continue
		}
		if value, changed := changes[f.Name]; changed {
			if value == nil {
				delete(effective, f.Name)
			} else if f.Name != "HUNTDECK_TIMEZONE" {
				switch strings.ToLower(strings.TrimSpace(*value)) {
				case "", "off", "none", "never":
					effective[f.Name] = "0"
				}
			}
		} else if value, ok, err := preferenceValue(state, f.Name); err != nil {
			return err
		} else if ok {
			effective[f.Name] = value
		}
	}
	cfg, err := config.Load(config.BootstrapSource(env).Overlay(effective))
	if err != nil {
		return err
	}
	if err = config.Check(cfg); err != nil {
		return err
	}
	if cfg.ReadOnly {
		for name := range changes {
			if !config.ReadOnlySetting(name) {
				return fmt.Errorf("%s cannot be configured on a read-only install", name)
			}
		}
	}
	if value, changed := changes["HUNTDECK_TIMEZONE"]; changed {
		update.Preferences[store.TimezoneSetting] = value
	}
	for _, p := range config.PollingFields {
		_, quick := changes[p.Prefix+"_QUICK_INTERVAL"]
		_, full := changes[p.Prefix+"_FULL_INTERVAL"]
		if !quick && !full {
			continue
		}
		key := "platform." + p.Platform
		value := pollingValues(cfg)[p.Platform]
		if raw, ok := state.Preferences[key]; ok {
			prior, err := schedule(raw, p.Platform)
			if err != nil {
				return err
			}
			value.Enabled = prior.Enabled
		}
		if err = validateSchedule(p.Platform, value); err != nil {
			return err
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return err
		}
		encoded := string(raw)
		update.Preferences[key] = &encoded
	}
	return nil
}
