package hackerone

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestFetchResearcherStats(t *testing.T) {
	sig90, imp90 := 1.25, 12.5
	pctSig90, pctImp90 := 68.4, 52.0
	rep90, rank90 := 42, 87

	sig1y := -2.67
	rep1y, rank1y := -7, 450

	sigAll, impAll := 3.14, 18.0
	pctSigAll := 80.0
	repAll, rankAll := 120, 45

	reset := true

	tests := []struct {
		name         string
		noWeb        bool
		quotaHandle  string
		handler      func(t *testing.T, bodyQuery string, vars map[string]any, sess string, w http.ResponseWriter)
		wantErr      bool
		wantNoWeb    bool
		wantUsername string
		check        func(t *testing.T, rs platform.ResearcherStats)
	}{
		{
			name:      "no website login returns ErrNoWebLogin",
			noWeb:     true,
			wantErr:   true,
			wantNoWeb: true,
		},
		{
			name: "combined query decodes all windows, negative signal and float percentiles",
			handler: func(_ *testing.T, q string, _ map[string]any, sess string, w http.ResponseWriter) {
				if sess == "" {
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"me": nil}})
					return
				}
				if strings.Contains(q, "me { id }") {
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"me": map[string]any{"id": "gid://hackerone/User/1"}}})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{
						"me": map[string]any{
							"id":                         "gid://hackerone/User/1",
							"username":                   "alice_example",
							"signal":                     sigAll,
							"signal_percentile":          pctSigAll,
							"impact":                     impAll,
							"impact_percentile":          nil,
							"reputation":                 repAll,
							"rank":                       rankAll,
							"trial_report_reset_process": reset,
							"last_90_days": map[string]any{
								"signal":            sig90,
								"signal_percentile": pctSig90,
								"impact":            imp90,
								"impact_percentile": pctImp90,
								"reputation":        rep90,
								"rank":              rank90,
							},
							"past_year": map[string]any{
								"signal":            sig1y,
								"signal_percentile": nil,
								"impact":            nil,
								"impact_percentile": nil,
								"reputation":        rep1y,
								"rank":              rank1y,
							},
						},
					},
				})
			},
			wantUsername: "alice_example",
			check: func(t *testing.T, rs platform.ResearcherStats) {
				t.Helper()
				if rs.Last90Days.Signal == nil || *rs.Last90Days.Signal != 1.25 {
					t.Errorf("last90 signal = %v, want 1.25", rs.Last90Days.Signal)
				}
				if rs.Last90Days.SignalPercentile == nil || *rs.Last90Days.SignalPercentile != 68 {
					t.Errorf("last90 signal_percentile = %v, want 68", rs.Last90Days.SignalPercentile)
				}
				if rs.PastYear.Signal == nil || *rs.PastYear.Signal != -2.67 {
					t.Errorf("past_year signal = %v, want -2.67", rs.PastYear.Signal)
				}
				if rs.PastYear.Impact != nil || rs.PastYear.SignalPercentile != nil {
					t.Errorf("past_year expected nil impact/pct, got %+v", rs.PastYear)
				}
				if rs.AllTime.Rank == nil || *rs.AllTime.Rank != 45 {
					t.Errorf("all_time rank = %v, want 45", rs.AllTime.Rank)
				}
				if rs.TrialResetOnTriage == nil || !*rs.TrialResetOnTriage {
					t.Errorf("trial_reset_on_triage = %v, want true", rs.TrialResetOnTriage)
				}
			},
		},
		{
			name: "sparse new account keeps nil stats and reputation",
			handler: func(_ *testing.T, q string, _ map[string]any, _ string, w http.ResponseWriter) {
				if strings.Contains(q, "me { id }") {
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"me": map[string]any{"id": "gid://hackerone/User/2"}}})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{
						"me": map[string]any{
							"id":                         "gid://hackerone/User/2",
							"username":                   "bob_example",
							"signal":                     nil,
							"signal_percentile":          nil,
							"impact":                     nil,
							"impact_percentile":          nil,
							"reputation":                 7,
							"rank":                       nil,
							"trial_report_reset_process": nil,
							"last_90_days": map[string]any{
								"signal":     nil,
								"reputation": 7,
							},
							"past_year": map[string]any{
								"signal":     nil,
								"reputation": 7,
							},
						},
					},
				})
			},
			wantUsername: "bob_example",
			check: func(t *testing.T, rs platform.ResearcherStats) {
				t.Helper()
				if rs.Last90Days.Signal != nil || rs.Last90Days.Reputation == nil || *rs.Last90Days.Reputation != 7 {
					t.Errorf("sparse 90d = %+v", rs.Last90Days)
				}
				if rs.AllTime.Rank != nil || rs.AllTime.Reputation == nil || *rs.AllTime.Reputation != 7 {
					t.Errorf("sparse all_time = %+v", rs.AllTime)
				}
			},
		},
		{
			name: "combined graphql schema error falls back to separate snapshot queries",
			handler: func(_ *testing.T, q string, vars map[string]any, _ string, w http.ResponseWriter) {
				switch {
				case strings.Contains(q, "me { id }"):
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"me": map[string]any{"id": "gid://1"}}})
				case strings.Contains(q, "trial_report_reset_process"):
					_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]any{{"message": "Field 'trial_report_reset_process' doesn't exist"}}})
				case strings.HasPrefix(q, "query ResearcherStatsAllTime"):
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"me": map[string]any{"id": "gid://1", "username": "carol_example", "reputation": 15}}})
				case strings.HasPrefix(q, "query UserProfileStatsCardSnapshot"):
					snap, _ := vars["snapshotType"].(string)
					sig := 2.5
					if snap == "last_90_days" {
						sig = 1.0
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": map[string]any{
							"user": map[string]any{
								"id":                  "gid://1",
								"statistics_snapshot": map[string]any{"signal": sig, "reputation": 5},
							},
						},
					})
				}
			},
			wantUsername: "carol_example",
			check: func(t *testing.T, rs platform.ResearcherStats) {
				t.Helper()
				if rs.Last90Days.Signal == nil || *rs.Last90Days.Signal != 1.0 {
					t.Errorf("fallback 90d signal = %v, want 1.0", rs.Last90Days.Signal)
				}
				if rs.PastYear.Signal == nil || *rs.PastYear.Signal != 2.5 {
					t.Errorf("fallback 1y signal = %v, want 2.5", rs.PastYear.Signal)
				}
				if rs.AllTime.Reputation == nil || *rs.AllTime.Reputation != 15 {
					t.Errorf("fallback all_time rep = %v, want 15", rs.AllTime.Reputation)
				}
			},
		},
		{
			name:        "submission quota numeric remaining_reports and subject_to_signal_requirement",
			quotaHandle: "  acme-h1  ",
			handler: func(t *testing.T, q string, vars map[string]any, _ string, w http.ResponseWriter) {
				switch {
				case strings.Contains(q, "me { id }"):
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"me": map[string]any{"id": "gid://1"}}})
				case strings.HasPrefix(q, "query ResearcherSubmissionQuota"):
					if gotHandle, _ := vars["handle"].(string); gotHandle != "acme-h1" {
						t.Errorf("quota handle = %q, want acme-h1", gotHandle)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": map[string]any{
							"me": map[string]any{
								"id":                            "gid://1",
								"remaining_reports":             3,
								"exhaustion_reason":             nil,
								"subject_to_signal_requirement": true,
							},
						},
					})
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": map[string]any{
							"me": map[string]any{
								"id":       "gid://1",
								"username": "alice_example",
							},
						},
					})
				}
			},
			wantUsername: "alice_example",
			check: func(t *testing.T, rs platform.ResearcherStats) {
				t.Helper()
				if rs.RemainingReports == nil || *rs.RemainingReports != 3 {
					t.Errorf("remaining_reports = %v, want 3", rs.RemainingReports)
				}
				if rs.ExhaustionReason != "" {
					t.Errorf("exhaustion_reason = %q, want empty", rs.ExhaustionReason)
				}
				if rs.SubjectToSignalReq == nil || !*rs.SubjectToSignalReq {
					t.Errorf("subject_to_signal_requirement = %v, want true", rs.SubjectToSignalReq)
				}
			},
		},
		{
			name: "submission quota zero remaining_reports with exhaustion_reason and default security handle",
			handler: func(t *testing.T, q string, vars map[string]any, _ string, w http.ResponseWriter) {
				switch {
				case strings.Contains(q, "me { id }"):
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"me": map[string]any{"id": "gid://1"}}})
				case strings.HasPrefix(q, "query ResearcherSubmissionQuota"):
					if gotHandle, _ := vars["handle"].(string); gotHandle != "security" {
						t.Errorf("default quota handle = %q, want security", gotHandle)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": map[string]any{
							"me": map[string]any{
								"id":                            "gid://1",
								"remaining_reports":             0,
								"exhaustion_reason":             "platform_budget",
								"subject_to_signal_requirement": false,
							},
						},
					})
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": map[string]any{
							"me": map[string]any{
								"id":       "gid://1",
								"username": "alice_example",
							},
						},
					})
				}
			},
			wantUsername: "alice_example",
			check: func(t *testing.T, rs platform.ResearcherStats) {
				t.Helper()
				if rs.RemainingReports == nil || *rs.RemainingReports != 0 {
					t.Errorf("remaining_reports = %v, want 0", rs.RemainingReports)
				}
				if rs.ExhaustionReason != "platform_budget" {
					t.Errorf("exhaustion_reason = %q, want platform_budget", rs.ExhaustionReason)
				}
				if rs.SubjectToSignalReq == nil || *rs.SubjectToSignalReq {
					t.Errorf("subject_to_signal_requirement = %v, want false", rs.SubjectToSignalReq)
				}
			},
		},
		{
			name: "submission quota graphql error is ignored gracefully",
			handler: func(_ *testing.T, q string, _ map[string]any, _ string, w http.ResponseWriter) {
				switch {
				case strings.Contains(q, "me { id }"):
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"me": map[string]any{"id": "gid://1"}}})
				case strings.HasPrefix(q, "query ResearcherSubmissionQuota"):
					_ = json.NewEncoder(w).Encode(map[string]any{
						"errors": []map[string]any{{"message": "Field 'remaining_reports' doesn't exist"}},
					})
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": map[string]any{
							"me": map[string]any{
								"id":       "gid://1",
								"username": "alice_example",
								"signal":   2.0,
							},
						},
					})
				}
			},
			wantUsername: "alice_example",
			check: func(t *testing.T, rs platform.ResearcherStats) {
				t.Helper()
				if rs.AllTime.Signal == nil || *rs.AllTime.Signal != 2.0 {
					t.Errorf("all_time signal = %v, want 2.0", rs.AllTime.Signal)
				}
				if rs.RemainingReports != nil || rs.ExhaustionReason != "" || rs.SubjectToSignalReq != nil {
					t.Errorf("expected nil/empty quota fields on fallback, got rem=%v reason=%q sig=%v", rs.RemainingReports, rs.ExhaustionReason, rs.SubjectToSignalReq)
				}
			},
		},
		{
			name: "separate fallback path still populates trial_report_reset_process and quota",
			handler: func(_ *testing.T, q string, vars map[string]any, _ string, w http.ResponseWriter) {
				switch {
				case strings.Contains(q, "me { id }"):
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"me": map[string]any{"id": "gid://1"}}})
				case strings.HasPrefix(q, "query ResearcherStats "):
					_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]any{{"message": "Field 'statistics_snapshot' doesn't exist"}}})
				case strings.HasPrefix(q, "query ResearcherStatsAllTime"):
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"me": map[string]any{"id": "gid://1", "username": "dave_example", "reputation": 22}}})
				case strings.HasPrefix(q, "query ResearcherTrialReset"):
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"me": map[string]any{"id": "gid://1", "trial_report_reset_process": true}}})
				case strings.HasPrefix(q, "query UserProfileStatsCardSnapshot"):
					snap, _ := vars["snapshotType"].(string)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": map[string]any{
							"user": map[string]any{
								"id":                  "gid://1",
								"statistics_snapshot": map[string]any{"signal": 1.5, "reputation": map[string]int{"last_90_days": 3, "past_year": 10}[snap]},
							},
						},
					})
				case strings.HasPrefix(q, "query ResearcherSubmissionQuota"):
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": map[string]any{
							"me": map[string]any{
								"id":                "gid://1",
								"remaining_reports": 2,
							},
						},
					})
				}
			},
			wantUsername: "dave_example",
			check: func(t *testing.T, rs platform.ResearcherStats) {
				t.Helper()
				if rs.TrialResetOnTriage == nil || !*rs.TrialResetOnTriage {
					t.Errorf("trial_reset_on_triage = %v, want true", rs.TrialResetOnTriage)
				}
				if rs.RemainingReports == nil || *rs.RemainingReports != 2 {
					t.Errorf("remaining_reports = %v, want 2", rs.RemainingReports)
				}
			},
		},
		{
			name: "fetches identity_verified and cleared verification status",
			handler: func(_ *testing.T, q string, _ map[string]any, _ string, w http.ResponseWriter) {
				switch {
				case strings.Contains(q, "me { id }"):
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"me": map[string]any{"id": "gid://1"}}})
				case strings.HasPrefix(q, "query ResearcherVerification"):
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": map[string]any{
							"me": map[string]any{
								"id":       "gid://1",
								"verified": true,
								"cleared":  true,
								"user_identity": map[string]any{
									"identity_verified": true,
									"cleared":           true,
								},
							},
						},
					})
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": map[string]any{
							"me": map[string]any{
								"id":       "gid://1",
								"username": "alice_example",
							},
						},
					})
				}
			},
			wantUsername: "alice_example",
			check: func(t *testing.T, rs platform.ResearcherStats) {
				t.Helper()
				if rs.Verified == nil || !*rs.Verified {
					t.Errorf("Verified = %v, want true", rs.Verified)
				}
				if rs.SanctionCleared == nil || !*rs.SanctionCleared {
					t.Errorf("SanctionCleared = %v, want true", rs.SanctionCleared)
				}
			},
		},
		{
			name: "verification query falls back when cleared field is rejected",
			handler: func(_ *testing.T, q string, _ map[string]any, _ string, w http.ResponseWriter) {
				switch {
				case strings.Contains(q, "me { id }"):
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"me": map[string]any{"id": "gid://1"}}})
				case strings.HasPrefix(q, "query ResearcherVerification"):
					_ = json.NewEncoder(w).Encode(map[string]any{
						"errors": []map[string]any{{"message": "Field 'user_identity' doesn't exist"}},
					})
				case strings.HasPrefix(q, "query ResearcherIdentityVerified"):
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": map[string]any{
							"me": map[string]any{
								"id":       "gid://1",
								"verified": true,
							},
						},
					})
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": map[string]any{
							"me": map[string]any{
								"id":       "gid://1",
								"username": "alice_example",
							},
						},
					})
				}
			},
			wantUsername: "alice_example",
			check: func(t *testing.T, rs platform.ResearcherStats) {
				t.Helper()
				if rs.Verified == nil || !*rs.Verified {
					t.Errorf("Verified = %v, want true", rs.Verified)
				}
				if rs.SanctionCleared != nil {
					t.Errorf("SanctionCleared = %v, want nil", rs.SanctionCleared)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.noWeb {
				c, err := New(Options{Username: "user", Token: "token", ScopesPerMinute: 1e6, StatsPerSecond: 1e6,
					HTTP: httpclient.New(httpclient.Options{RatePerSecond: 1000, Burst: 100, MaxAttempts: 1})})
				if err != nil {
					t.Fatal(err)
				}
				_, err = c.FetchResearcherStats(context.Background())
				if !errors.Is(err, platform.ErrNoWebLogin) {
					t.Fatalf("got err %v, want ErrNoWebLogin", err)
				}
				return
			}

			var sessActive = true
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ck, _ := r.Cookie(sessionCookie)
				sess := ""
				if ck != nil && sessActive && ck.Value == "s1" {
					sess = ck.Value
				}
				switch r.URL.Path {
				case csrfPage:
					_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="tok-s1"></head></html>`))
				case "/graphql":
					if r.Header.Get("X-CSRF-Token") != "tok-s1" {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					var body struct {
						Query     string         `json:"query"`
						Variables map[string]any `json:"variables"`
					}
					_ = json.NewDecoder(r.Body).Decode(&body)
					tc.handler(t, body.Query, body.Variables, sess, w)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			jar, _ := cookiejar.New(nil)
			opts := httpclient.Options{RatePerSecond: 1000, Burst: 100, MaxAttempts: 1, Sleep: func(context.Context, time.Duration) error { return nil }}
			webOpts := opts
			webOpts.Jar = jar
			u, _ := url.Parse(srv.URL)
			jar.SetCookies(u, []*http.Cookie{{Name: sessionCookie, Value: "s1", Path: "/"}})
			c, err := New(Options{
				Username: "user", Token: "token", BaseURL: "http://127.0.0.1:1",
				ScopesPerMinute: 1e6, StatsPerSecond: 1e6,
				HTTP:       httpclient.New(opts),
				GraphQLURL: srv.URL + "/graphql",
				Email:      "hunter@example.com", Password: "pw",
				WebHTTP: httpclient.New(webOpts), Jar: jar, WebURL: srv.URL,
				Login: func(context.Context) error { return errors.New("unexpected login") },
			})
			if err != nil {
				t.Fatal(err)
			}
			if tc.quotaHandle != "" {
				c.SetQuotaHandle(tc.quotaHandle)
			}

			got, err := c.FetchResearcherStats(context.Background())
			if (err != nil) != tc.wantErr {
				t.Fatalf("FetchResearcherStats() error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if got.Username != tc.wantUsername {
				t.Errorf("username = %q, want %q", got.Username, tc.wantUsername)
			}
			if tc.check != nil {
				tc.check(t, got)
			}
		})
	}

	t.Run("SetKnownUsername falls back to public profile query without website login or when web login fails", func(t *testing.T) {
		for _, withBrokenWeb := range []bool{false, true} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/graphql" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				var body struct {
					Query     string         `json:"query"`
					Variables map[string]any `json:"variables"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				if !strings.HasPrefix(body.Query, "query ResearcherPublicProfile") {
					t.Errorf("unexpected query %q", body.Query)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if got, _ := body.Variables["username"].(string); got != "alice_example" {
					t.Errorf("username var = %q, want alice_example", got)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{
						"user": map[string]any{
							"id":                "gid://1",
							"username":          "alice_example",
							"verified":          false,
							"cleared":           false,
							"signal":            3.5,
							"signal_percentile": 72.0,
							"impact":            14.2,
							"impact_percentile": 65.0,
							"reputation":        120,
							"user_identity": map[string]any{
								"identity_verified": true,
								"cleared":           false,
							},
							"last_90_days": map[string]any{"reputation": 9, "rank": 5120},
							"past_year":    map[string]any{"signal": -2.67, "reputation": -6},
						},
					},
				})
			}))
			opts := httpclient.Options{RatePerSecond: 1000, Burst: 100, MaxAttempts: 1, Sleep: func(context.Context, time.Duration) error { return nil }}
			cfg := Options{
				Username: "user", Token: "token", BaseURL: "http://127.0.0.1:1",
				ScopesPerMinute: 1e6, StatsPerSecond: 1e6,
				HTTP:       httpclient.New(opts),
				GraphQLURL: srv.URL + "/graphql",
			}
			if withBrokenWeb {
				jar, _ := cookiejar.New(nil)
				webOpts := opts
				webOpts.Jar = jar
				cfg.Email = "hunter@example.com"
				cfg.Password = "pw"
				cfg.WebHTTP = httpclient.New(webOpts)
				cfg.Jar = jar
				cfg.WebURL = srv.URL
				cfg.Login = func(context.Context) error { return errors.New("still at \"login\"") }
			}
			c, err := New(cfg)
			if err != nil {
				srv.Close()
				t.Fatal(err)
			}
			c.SetKnownUsername("alice_example")
			got, err := c.FetchResearcherStats(context.Background())
			srv.Close()
			if err != nil {
				t.Fatalf("withBrokenWeb=%v FetchResearcherStats() err = %v", withBrokenWeb, err)
			}
			if got.Verified == nil || !*got.Verified {
				t.Errorf("withBrokenWeb=%v Verified = %v, want true", withBrokenWeb, got.Verified)
			}
			if got.SanctionCleared == nil || *got.SanctionCleared {
				t.Errorf("withBrokenWeb=%v SanctionCleared = %v, want false", withBrokenWeb, got.SanctionCleared)
			}
			if got.AllTime.Reputation == nil || *got.AllTime.Reputation != 120 || got.Last90Days.Reputation == nil || *got.Last90Days.Reputation != 9 {
				t.Errorf("withBrokenWeb=%v stats = %+v", withBrokenWeb, got)
			}
		}
	})
}
