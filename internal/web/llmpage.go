package web

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/overrides"
)

// The optional model has its own page: an endpoint, a model name and a key are
// configuration of their own, not a platform credential, and the thing they
// turn on (reading each program's policy once) deserves to be visible.
func (s *server) llmPage(w http.ResponseWriter, r *http.Request) {
	s.renderLLM(w, r, http.StatusOK, "")
}

func (s *server) renderLLM(w http.ResponseWriter, r *http.Request, status int, problem string) {
	d := llmPageData{
		CanSave:               s.Accounts != nil,
		BackURL:               accountReturn(r),
		OnePasswordConfigured: s.onePasswordConfigured(r.Context()),
		OnePasswordError:      strings.TrimSpace(s.OnePasswordErrors[config.GroupAI]),
	}
	if s.Restart != nil {
		if pending, runs := s.Restart.Pending(r.Context()); pending {
			d.Restart = &restartState{Waiting: runs, Return: "/llm"}
		}
	}
	if s.Accounts == nil {
		for _, f := range config.Editable {
			if f.Group == config.GroupAI {
				d.Fields = append(d.Fields, fieldView(overrides.FieldState{Field: f, From: overrides.FromNone}, nil))
			}
		}
	} else {
		fields, err := s.Accounts.Fields(r.Context())
		if err != nil {
			s.renderError(w, r, http.StatusServiceUnavailable, "Configuration could not be loaded. Reload this page to try again.")
			return
		}
		d.KeyUnavailable = configurationStorageUnavailable(fields)
		for _, f := range fields {
			if d.KeyUnavailable {
				f.KeyUnavailable = true
			}
			if f.Group == config.GroupAI {
				d.Fields = append(d.Fields, fieldView(f, accountDraftFrom(r.Context())))
				if f.Name == "HUNTDECK_AI_KEY" && f.Set && !f.Unreadable && !f.KeyUnavailable && !f.FromOnePassword {
					d.HasLocalSecrets = true
				}
				d.KeyUnavailable = d.KeyUnavailable || f.KeyUnavailable
				d.Unreadable = d.Unreadable || f.Unreadable
			}
		}
	}
	d.Configured = s.AI != nil
	d.Model = s.AIModel
	d.Endpoint = s.AIBaseURL
	if v := r.URL.Query().Get("checked"); v == "1" {
		d.Checked = true
		d.CheckAnswer = "ok"
		d.CheckMS = r.URL.Query().Get("ms")
	} else if v := r.URL.Query().Get("failed"); v != "" {
		d.Checked = true
		d.CheckError = llmCheckProblem(v)
	}
	s.render(w, r, status, "llm", pageData{Title: "AI policy extraction", Nav: "llm", Data: d, FlashErr: problem})
}

// llmTest asks the configured model one question, the same way the ai-check
// command does, so "is it working" is answerable from the page.
func (s *server) llmTest(w http.ResponseWriter, r *http.Request) {
	if s.Restart != nil {
		if pending, _ := s.Restart.Pending(r.Context()); pending {
			http.Redirect(w, r, "/llm?failed=pending", http.StatusSeeOther)
			return
		}
	}
	if s.Accounts != nil {
		fields, err := s.Accounts.Fields(r.Context())
		if err != nil || configurationStorageUnavailable(fields) {
			http.Redirect(w, r, "/llm?failed=storage", http.StatusSeeOther)
			return
		}
		for _, field := range fields {
			if field.KeyUnavailable {
				http.Redirect(w, r, "/llm?failed=storage", http.StatusSeeOther)
				return
			}
			if field.Group == config.GroupAI && field.Unreadable {
				http.Redirect(w, r, "/llm?failed=unreadable", http.StatusSeeOther)
				return
			}
		}
	}
	if s.AI == nil {
		http.Redirect(w, r, "/llm?failed=configuration", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var out struct {
		Answer string `json:"answer"`
	}
	start := time.Now()
	err := s.AI.CompleteJSON(ctx, "You answer with JSON only.",
		`Reply with {"answer":"ok"} and nothing else.`, &out)
	if err != nil {
		code := "connection"
		if strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "403") {
			code = "credentials"
		}
		http.Redirect(w, r, "/llm?failed="+code, http.StatusSeeOther)
		return
	}
	if strings.TrimSpace(out.Answer) != "ok" {
		http.Redirect(w, r, "/llm?failed=unexpected", http.StatusSeeOther)
		return
	}
	took := time.Since(start).Round(time.Millisecond)
	http.Redirect(w, r, "/llm?checked=1&ms="+urlQuery(took.String()), http.StatusSeeOther)
}

type llmPageData struct {
	Fields                     []accountField
	CanSave                    bool
	BackURL                    string
	KeyUnavailable, Unreadable bool
	Restart                    *restartState
	Configured                 bool
	Model                      string
	Endpoint                   string
	Checked                    bool
	CheckAnswer                string
	CheckMS                    string
	CheckError                 string
	OnePasswordConfigured      bool
	HasLocalSecrets            bool
	OnePasswordError           string
}

func llmCheckProblem(code string) string {
	switch code {
	case "storage":
		return "Saved configuration storage is unavailable. Restore the data backup before changing these settings."
	case "unreadable":
		return "Re-enter the marked model settings before testing."
	case "pending":
		return "Wait for the saved settings to take effect before testing."
	case "configuration":
		return "Save the model address and name before testing it."
	case "credentials":
		return "The model service did not accept the API key. Update it and try again."
	case "unexpected":
		return "The model answered in an unexpected format. Check the selected model and try again."
	default:
		return "The model could not be reached. Check its address and your network connection."
	}
}
