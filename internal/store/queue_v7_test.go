package store

import (
	"slices"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/testability"
)

func TestV7Migration0105AddsArtexReadyColumn(t *testing.T) {
	q := newQueueTest(t)
	var found bool
	rows, err := q.s.db.R.QueryContext(q.ctx, `PRAGMA table_info(hunt_queue)`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		if name == "artex_ready" {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("hunt_queue.artex_ready column missing after migration 0105")
	}
}

func TestV7QueueArtexFilterMaterialisedAndFresh(t *testing.T) {
	q := newQueueTest(t)
	now := q.s.Now()
	q.seed(t, []queueSeed{
		{"acme", "domain", "app.example.com", 80, "", now},
		{"initech", "domain", "blog.example.net", 80, "", now},
		{"globex", "domain", "captcha.example.org", 80, "", now},
	})
	rewardsJSON := `[{"scope":"All","low":{"min":100,"max":200},"medium":{"min":500,"max":1000},"high":{"min":1500,"max":3000},"critical":{"min":3000,"max":5000}}]`
	if _, err := q.s.db.W.ExecContext(q.ctx,
		`UPDATE programs SET policy='Self-register a free account to test.', bounty_max=5000, currency='USD', rewards=? WHERE id=?`,
		rewardsJSON, q.ids["acme"]); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx,
		`UPDATE programs SET policy='Self-register a free account to test.', bounty_max=5000, currency='USD', rewards=? WHERE id=?`,
		rewardsJSON, q.ids["initech"]); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx,
		`UPDATE programs SET policy='Self-register a free account to test. Cloudflare Turnstile is enabled.', bounty_max=5000, currency='USD', rewards=? WHERE id=?`,
		rewardsJSON, q.ids["globex"]); err != nil {
		t.Fatal(err)
	}
	// Seed verified 90-day payouts for all three so the test isolates static/CAPTCHA gates.
	paidTS := ts(now.AddDate(0, 0, -5))
	for _, h := range []string{"acme", "initech", "globex"} {
		if _, err := q.s.db.W.ExecContext(q.ctx,
			`INSERT INTO accepted_reports(program_id, report_id, submitted_at, accepted_at, bounty, before_window, first_seen_at, updated_at)
			 VALUES (?, 'acc-1', ?, ?, 500, 0, ?, ?)`, q.ids[h], paidTS, paidTS, paidTS, paidTS); err != nil {
			t.Fatal(err)
		}
	}
	// Replace initech entry identifier with static path so StaticOrContent is true.
	if _, err := q.s.db.W.ExecContext(q.ctx,
		`UPDATE scope_entries SET identifier='https://example.net/blog/welcome' WHERE program_id=?`,
		q.ids["initech"]); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx,
		`UPDATE target_scores SET kind='url', value='https://example.net/blog/welcome' WHERE program_id=?`,
		q.ids["initech"]); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx,
		`UPDATE scope_targets SET kind='url', value='https://example.net/blog/welcome' WHERE program_id=?`,
		q.ids["initech"]); err != nil {
		t.Fatal(err)
	}

	// Fresh CLI path.
	freshArtex, err := q.s.QueueCandidatesFiltered(q.ctx, QueueFilter{Artex: true}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(freshArtex) != 1 || freshArtex[0].Value != "app.example.com" || !freshArtex[0].ArtexReady {
		t.Fatalf("fresh Artex filter = %+v, want only app.example.com", freshArtex)
	}
	freshEmpty, err := q.s.QueueCandidatesFiltered(q.ctx, QueueFilter{Platform: "bugcrowd", Artex: true}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(freshEmpty) != 0 {
		t.Fatalf("fresh Artex empty fallback returned %+v", freshEmpty)
	}

	// Materialised path.
	now = q.s.Now()
	if err := q.s.RefreshHuntQueue(q.ctx, now); err != nil {
		t.Fatal(err)
	}
	rows, _, err := q.s.HuntQueueTop(q.ctx, QueueFilter{Artex: true}, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Value != "app.example.com" || !rows[0].ArtexReady {
		t.Fatalf("HuntQueueTop Artex = %+v, want only app.example.com", rows)
	}
	count, _, err := q.s.HuntQueueCount(q.ctx, QueueFilter{Artex: true})
	if err != nil || count != 1 {
		t.Fatalf("HuntQueueCount Artex = %d, %v (want 1)", count, err)
	}
	facets, err := q.s.HuntQueueFacets(q.ctx, QueueFilter{Artex: true})
	if err != nil || facets.Total != 1 {
		t.Fatalf("HuntQueueFacets Artex = %+v, %v (want Total=1)", facets, err)
	}
	emptyRows, _, err := q.s.HuntQueueTop(q.ctx, QueueFilter{Platform: "bugcrowd", Artex: true}, 20, 0)
	if err != nil || len(emptyRows) != 0 {
		t.Fatalf("HuntQueueTop empty Artex fallback = %+v, %v", emptyRows, err)
	}

	// Check WebSocket-only and staging-only candidate suppression.
	s2 := newTestStore(t, func() time.Time { return now })
	b5000 := 5000.0
	if err := s2.Write(t.Context(), func(tx *Tx) error {
		pid, err := tx.UpsertProgram(t.Context(), "hackerone", platform.Program{
			Handle: "ws-only", Name: "WS Only", State: "open", OffersBounty: true, Currency: "USD",
			Policy: "Self-register a free account to test.", BountyMax: &b5000,
		})
		if err != nil {
			return err
		}
		entries := []struct {
			key, id, asset, kind, value, apex, instr string
		}{
			{"ws", "wss://ws.acme.example/stream", scope.AssetURL, scope.KindURL, "wss://ws.acme.example/stream", "acme.example", "WebSocket-only endpoint"},
			{"static", "https://acme.example/blog/post", scope.AssetURL, scope.KindURL, "https://acme.example/blog/post", "acme.example", "api"},
			{"stg", "staging.acme.example", scope.AssetDomain, scope.KindDomain, "staging.acme.example", "acme.example", "staging-only"},
		}
		for _, e := range entries {
			eid, err := tx.InsertEntry(t.Context(), pid, e.key, "h1", platform.ScopeEntry{
				Identifier: e.id, AssetType: e.asset, InScope: true, BountyEligible: true, Instruction: e.instr, CreatedAt: &now,
			}, false)
			if err != nil {
				return err
			}
			if err := tx.ReplaceTargets(t.Context(), eid, []scope.Target{{Kind: e.kind, Value: e.value, Host: e.value, Apex: e.apex}}); err != nil {
				return err
			}
			if _, err := tx.tx.ExecContext(t.Context(), `INSERT INTO target_scores(program_id,kind,value,apex,bounty,added_at,score,reasons) VALUES(?,?,?,?,1,?,75,'[]')`,
				pid, e.kind, e.value, e.apex, ts(now)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cands, err := s2.QueueCandidates(t.Context(), 20)
	if err != nil {
		t.Fatal(err)
	}
	byVal := map[string]QueueInput{}
	for _, c := range cands {
		byVal[c.Value] = c
	}
	if c := byVal["wss://ws.acme.example/stream"]; !c.WebSocketOnly || c.RichBusinessSurface || c.ArtexReady {
		t.Fatalf("ws candidate = ws:%v rich:%v artex:%v, want true/false/false", c.WebSocketOnly, c.RichBusinessSurface, c.ArtexReady)
	}
	if c := byVal["https://acme.example/blog/post"]; !c.StaticOrContent || c.RichBusinessSurface || c.ArtexReady {
		t.Fatalf("static candidate = static:%v rich:%v artex:%v, want true/false/false", c.StaticOrContent, c.RichBusinessSurface, c.ArtexReady)
	}
	if c := byVal["staging.acme.example"]; !c.StagingOrTestnet || c.ArtexReady {
		t.Fatalf("staging candidate = staging:%v artex:%v, want true/false", c.StagingOrTestnet, c.ArtexReady)
	}
}

func TestV7IsFortressScopeDensityAndCurrency(t *testing.T) {
	intVal := func(v int) *int { return &v }
	floatVal := func(v float64) *float64 { return &v }

	// validSaturationCountPtrs ignores raw unaccepted total_reports.
	if got := validSaturationCountPtrs(intVal(120), intVal(200), intVal(180), intVal(100)); got != 200 {
		t.Fatalf("validSaturationCountPtrs = %d, want 200", got)
	}
	if got := saturationCountPtrs(intVal(120), intVal(200), intVal(180), intVal(5000), intVal(100)); got != 5000 {
		t.Fatalf("saturationCountPtrs = %d, want 5000", got)
	}

	// 34-asset quiet SaaS (400 valid/total, 45/90d) is NOT a fortress.
	if isFortress(false, 400, 150, 45, 34, nil, "USD") {
		t.Fatal("34-asset quiet SaaS (400 valid, 45/90d) must NOT be a fortress")
	}

	// 5-asset 800-valid dense giant IS a fortress.
	if !isFortress(false, 800, 200, 60, 5, nil, "USD") {
		t.Fatal("5-asset 800-valid dense giant MUST be a fortress")
	}

	// Non-USD 500,000 JPY (~$3,200 USD) is NOT treated as $500k USD.
	if isFortress(false, 100, 50, 20, 10, floatVal(500_000), "JPY") {
		t.Fatal("500,000 JPY must NOT trigger paidTotal USD fortress threshold")
	}

	// Unknown currency is never treated as face-value USD.
	if isFortress(false, 100, 50, 20, 1, floatVal(5_000_000), "XYZ") {
		t.Fatal("unknown currency XYZ must NOT trigger paidTotal USD fortress threshold")
	}

	// Private programs are never fortresses.
	if isFortress(true, 5000, 2000, 500, 1, floatVal(10_000_000), "USD") {
		t.Fatal("private program must NOT be a fortress")
	}

	// Mega-giant with low density is not a fortress; with high density it is.
	if isFortress(false, 1600, 200, 100, 200, nil, "USD") {
		t.Fatal("low-density 200-asset program should not be mega fortress")
	}
	if !isFortress(false, 1600, 200, 100, 100, nil, "USD") {
		t.Fatal("high-density mega program (1600/100=16 >= 15) MUST be a fortress")
	}
}

func TestV7PlatformEmailFlagUnlocksReadyWithEmptyPolicy(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	ctx := t.Context()

	if err := s.Write(ctx, func(tx *Tx) error {
		b2500 := 2500.0
		pid, err := tx.UpsertProgram(ctx, "hackerone", platform.Program{
			Handle: "alias-prog", Name: "Alias Program", State: "open", OffersBounty: true, Currency: "USD",
			Policy: "", BountyMax: &b2500,
		})
		if err != nil {
			return err
		}
		if err := tx.SetTesting(ctx, pid, platform.TestingRules{PlatformEmail: true}); err != nil {
			return err
		}
		if err := tx.SetRewards(ctx, pid, []platform.RewardRow{{
			Scope:    "All",
			Low:      platform.RewardRange{Min: 100, Max: 250},
			Medium:   platform.RewardRange{Min: 300, Max: 750},
			High:     platform.RewardRange{Min: 1000, Max: 1500},
			Critical: platform.RewardRange{Min: 1500, Max: 2500},
		}}); err != nil {
			return err
		}
		eid, err := tx.InsertEntry(ctx, pid, "app.acme.example", "h1", platform.ScopeEntry{
			Identifier: "app.acme.example", AssetType: scope.AssetDomain, InScope: true, BountyEligible: true, CreatedAt: &now,
		}, false)
		if err != nil {
			return err
		}
		if err := tx.ReplaceTargets(ctx, eid, []scope.Target{{Kind: scope.KindDomain, Value: "app.acme.example", Host: "app.acme.example", Apex: "acme.example"}}); err != nil {
			return err
		}
		_, err = tx.tx.ExecContext(ctx, `INSERT INTO target_scores(program_id,kind,value,apex,bounty,added_at,score,reasons) VALUES(?,?,?,?,1,?,80,'[]')`,
			pid, scope.KindDomain, "app.acme.example", "acme.example", ts(now))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Seed verified 90-day payout so ARTEX hard gate passes.
	if err := s.Write(ctx, func(tx *Tx) error {
		var pid int64
		if err := tx.tx.QueryRowContext(ctx, `SELECT id FROM programs WHERE handle='alias-prog'`).Scan(&pid); err != nil {
			return err
		}
		paidTS := ts(now.AddDate(0, 0, -5))
		_, err := tx.tx.ExecContext(ctx,
			`INSERT INTO accepted_reports(program_id, report_id, submitted_at, accepted_at, bounty, before_window, first_seen_at, updated_at)
			 VALUES (?, 'acc-alias', ?, ?, 500, 0, ?, ?)`, pid, paidTS, paidTS, paidTS, paidTS)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	detail, err := s.Program(ctx, "hackerone", "alias-prog")
	if err != nil {
		t.Fatal(err)
	}
	if !detail.Testability.Ready || detail.Testability.AccountAccess != testability.AccountSelfSignup {
		t.Fatalf("ProgramDetail.Testability = %+v, want Ready=true and AccountSelfSignup", detail.Testability)
	}
	if !detail.ArtexReady {
		t.Fatalf("ProgramDetail.ArtexReady = false, want true")
	}

	cands, err := s.QueueCandidates(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 || !cands[0].SelfSignup || !cands[0].Ready || !cands[0].ArtexReady {
		t.Fatalf("QueueCandidates = %+v, want SelfSignup=true Ready=true ArtexReady=true", cands)
	}
}

func TestV7ProgramDetailFieldsAndAuthorizedRoots(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	ctx := t.Context()

	// Empty program: AuthorizedRoots must be non-nil []string{}.
	if err := s.Write(ctx, func(tx *Tx) error {
		_, err := tx.UpsertProgram(ctx, "hackerone", platform.Program{
			Handle: "empty-roots", Name: "Empty", State: "open", OffersBounty: false,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	empty, err := s.Program(ctx, "hackerone", "empty-roots")
	if err != nil {
		t.Fatal(err)
	}
	if empty.AuthorizedRoots == nil || len(empty.AuthorizedRoots) != 0 {
		t.Fatalf("empty AuthorizedRoots = %#v, want non-nil []string{}", empty.AuthorizedRoots)
	}
	if empty.AuthorizedHostsAndPaths == nil || len(empty.AuthorizedHostsAndPaths) != 0 {
		t.Fatalf("empty AuthorizedHostsAndPaths = %#v, want non-nil []string{}", empty.AuthorizedHostsAndPaths)
	}

	// Populated program with internal/3P exclusions, staging-only sibling, verified payout, and 0-valid history.
	if err := s.Write(ctx, func(tx *Tx) error {
		// 1) Staging-only + verified payout via resolved_reports + 0 valid of 2 reports.
		b1500 := 1500.0
		stgID, err := tx.UpsertProgram(ctx, "hackerone", platform.Program{
			Handle: "stg-prog", Name: "Staging", State: "open", OffersBounty: true, Currency: "USD",
			Policy: "Self-register a free account to test.", BountyMax: &b1500,
		})
		if err != nil {
			return err
		}
		e1, err := tx.InsertEntry(ctx, stgID, "staging.acme.example", "h1", platform.ScopeEntry{
			Identifier: "staging.acme.example", AssetType: scope.AssetDomain, InScope: true, BountyEligible: true, CreatedAt: &now,
		}, false)
		if err != nil {
			return err
		}
		if err := tx.ReplaceTargets(ctx, e1, []scope.Target{{Kind: scope.KindDomain, Value: "staging.acme.example", Host: "staging.acme.example", Apex: "acme.example"}}); err != nil {
			return err
		}
		// Internal and third-party entries must be excluded from AuthorizedRoots.
		e2, err := tx.InsertEntry(ctx, stgID, "http://10.0.0.5/internal", "h1", platform.ScopeEntry{
			Identifier: "http://10.0.0.5/internal", AssetType: scope.AssetURL, InScope: true, CreatedAt: &now,
		}, false)
		if err != nil {
			return err
		}
		if err := tx.ReplaceTargets(ctx, e2, []scope.Target{{Kind: scope.KindURL, Value: "http://10.0.0.5/internal", Host: "10.0.0.5", Apex: "10.0.0.5"}}); err != nil {
			return err
		}
		e3, err := tx.InsertEntry(ctx, stgID, "https://github.com/acme/repo", "h1", platform.ScopeEntry{
			Identifier: "https://github.com/acme/repo", AssetType: scope.AssetURL, InScope: true, CreatedAt: &now,
		}, false)
		if err != nil {
			return err
		}
		if err := tx.ReplaceTargets(ctx, e3, []scope.Target{{Kind: scope.KindURL, Value: "https://github.com/acme/repo", Host: "github.com", Apex: "github.com"}}); err != nil {
			return err
		}
		// Add a non-staging android app (non-web/API): StagingOnlyScope should remain true.
		if _, err := tx.InsertEntry(ctx, stgID, "com.example.stg", "h1", platform.ScopeEntry{
			Identifier: "com.example.stg", AssetType: scope.AssetAndroid, InScope: true, CreatedAt: &now,
		}, false); err != nil {
			return err
		}
		recentTS := ts(now.AddDate(0, 0, -10))
		if _, err := tx.tx.ExecContext(ctx,
			`INSERT INTO resolved_reports (program_id, report_id, resolved_at, action, bounty, first_seen_at, updated_at)
			 VALUES (?, 'res-1', ?, 'resolved', 500, ?, ?)`,
			stgID, recentTS, recentTS, recentTS); err != nil {
			return err
		}
		if _, err := tx.tx.ExecContext(ctx,
			`INSERT INTO my_reports (platform, report_key, program_id, program_handle, title, state, submitted_at, first_seen_at, updated_at)
			 VALUES ('hackerone', 'mr-1', ?, 'stg-prog', 'Dup 1', 'duplicate', ?, ?, ?),
			        ('hackerone', 'mr-2', ?, 'stg-prog', 'NA 2', 'not_applicable', ?, ?, ?)`,
			stgID, recentTS, recentTS, recentTS, stgID, recentTS, recentTS, recentTS); err != nil {
			return err
		}

		// 2) Production program with sorted unique AuthorizedRoots and fresh public stats payout.
		b5000 := 5000.0
		prodID, err := tx.UpsertProgram(ctx, "hackerone", platform.Program{
			Handle: "prod-prog", Name: "Prod", State: "open", OffersBounty: true, Currency: "USD",
			Policy: "Self-register a free account to test.", BountyMax: &b5000,
		})
		if err != nil {
			return err
		}
		for _, item := range []struct {
			key, id, asset, kind, value, apex string
		}{
			{"z", "*.zeta.example", scope.AssetWildcard, scope.KindWildcard, "*.zeta.example", "zeta.example"},
			{"a1", "api.alpha.example", scope.AssetDomain, scope.KindDomain, "api.alpha.example", "alpha.example"},
			{"a2", "https://portal.alpha.example/app", scope.AssetURL, scope.KindURL, "https://portal.alpha.example/app", "alpha.example"},
			{"b", "https://beta.example.net/v1", scope.AssetAPI, scope.KindURL, "https://beta.example.net/v1", ""},
			{"cloud", "https://quicksight.aws.example.com", scope.AssetURL, scope.KindURL, "https://quicksight.aws.example.com", "example.com"},
			{"vendor", "https://www.vendor.example/lpro-web/login", scope.AssetURL, scope.KindURL, "https://www.vendor.example/lpro-web/login", "vendor.example"},
			{"paas", "chat-tenant.azurewebsites.net", scope.AssetDomain, scope.KindDomain, "chat-tenant.azurewebsites.net", "azurewebsites.net"},
		} {
			eid, err := tx.InsertEntry(ctx, prodID, item.key, "h1", platform.ScopeEntry{
				Identifier: item.id, AssetType: item.asset, InScope: true, BountyEligible: true, CreatedAt: &now,
			}, false)
			if err != nil {
				return err
			}
			if err := tx.ReplaceTargets(ctx, eid, []scope.Target{{Kind: item.kind, Value: item.value, Host: item.value, Apex: item.apex}}); err != nil {
				return err
			}
		}
		if err := tx.SetRewards(ctx, prodID, []platform.RewardRow{{
			Scope:    "All",
			Low:      platform.RewardRange{Min: 100, Max: 250},
			Medium:   platform.RewardRange{Min: 500, Max: 1000},
			High:     platform.RewardRange{Min: 1500, Max: 3000},
			Critical: platform.RewardRange{Min: 3000, Max: 5000},
		}}); err != nil {
			return err
		}
		paid90 := 12500.0
		return tx.RecordProgramStats(ctx, prodID, platform.ProgramStats{
			Currency:            "USD",
			BountiesPaidLast90d: &paid90,
		})
	}); err != nil {
		t.Fatal(err)
	}

	stg, err := s.Program(ctx, "hackerone", "stg-prog")
	if err != nil {
		t.Fatal(err)
	}
	if !stg.StagingOnlyScope {
		t.Fatal("stg.StagingOnlyScope = false, want true")
	}
	if !stg.VerifiedPayout90d {
		t.Fatal("stg.VerifiedPayout90d = false, want true (resolved_reports bounty > 0)")
	}
	if !stg.ZeroValidHistory {
		t.Fatal("stg.ZeroValidHistory = false, want true (0 valid of 2 reports)")
	}
	if stg.ArtexReady {
		t.Fatal("stg.ArtexReady = true, want false (staging-only + 0-valid)")
	}

	prod, err := s.Program(ctx, "hackerone", "prod-prog")
	if err != nil {
		t.Fatal(err)
	}
	wantRoots := []string{"zeta.example"}
	if !slices.Equal(prod.AuthorizedRoots, wantRoots) {
		t.Fatalf("prod.AuthorizedRoots = %v, want %v", prod.AuthorizedRoots, wantRoots)
	}
	wantHostsAndPaths := []string{
		"*.zeta.example",
		"api.alpha.example",
		"beta.example.net/v1",
		"chat-tenant.azurewebsites.net",
		"portal.alpha.example/app",
		"quicksight.aws.example.com",
		"www.vendor.example/lpro-web/login",
	}
	if !slices.Equal(prod.AuthorizedHostsAndPaths, wantHostsAndPaths) {
		t.Fatalf("prod.AuthorizedHostsAndPaths = %v, want %v", prod.AuthorizedHostsAndPaths, wantHostsAndPaths)
	}
	if prod.StagingOnlyScope {
		t.Fatal("prod.StagingOnlyScope = true, want false")
	}
	if !prod.VerifiedPayout90d {
		t.Fatal("prod.VerifiedPayout90d = false, want true (fresh BountiesPaidLast90d > 0)")
	}
	if prod.ZeroValidHistory {
		t.Fatal("prod.ZeroValidHistory = true, want false")
	}
	if !prod.ArtexReady {
		t.Fatal("prod.ArtexReady = false, want true")
	}
}

func TestV7ScoreEntryStaticAndStagingFields(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	ctx := t.Context()
	recentAt := now.AddDate(0, 0, -5)

	if err := s.Write(ctx, func(tx *Tx) error {
		pid, err := tx.UpsertProgram(ctx, "hackerone", platform.Program{
			Handle: "entries-v7", Name: "Entries v7", State: "open", OffersBounty: true, Currency: "USD",
		})
		if err != nil {
			return err
		}
		for _, item := range []struct {
			key, id, asset, instr string
		}{
			{"blog", "https://acme.example/blog/news", scope.AssetURL, ""},
			{"stg", "staging.acme.example", scope.AssetDomain, "staging environment"},
			{"prod", "api.acme.example", scope.AssetDomain, ""},
		} {
			if _, err := tx.InsertEntry(ctx, pid, item.key, "h1", platform.ScopeEntry{
				Identifier: item.id, AssetType: item.asset, InScope: true, BountyEligible: true,
				Instruction: item.instr, CreatedAt: &recentAt,
			}, false); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	sd, err := s.ScoreData(ctx, now.AddDate(0, 0, -90))
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]ScoreEntry{}
	for _, e := range sd.Recent {
		byID[e.Identifier] = e
	}
	if e := byID["https://acme.example/blog/news"]; !e.StaticOrContent || e.StagingOrTestnet {
		t.Fatalf("blog entry = static:%v staging:%v, want true/false", e.StaticOrContent, e.StagingOrTestnet)
	}
	if e := byID["staging.acme.example"]; e.StaticOrContent || !e.StagingOrTestnet {
		t.Fatalf("staging entry = static:%v staging:%v, want false/true", e.StaticOrContent, e.StagingOrTestnet)
	}
	if e := byID["api.acme.example"]; e.StaticOrContent || e.StagingOrTestnet {
		t.Fatalf("prod entry = static:%v staging:%v, want false/false", e.StaticOrContent, e.StagingOrTestnet)
	}
}

func TestV8ProgramDetailArtexReadyParityWithQueue(t *testing.T) {
	q := newQueueTest(t)
	now := q.s.Now()
	q.seed(t, []queueSeed{
		{"acme", "domain", "api.acme.example", 80, "", now},
		{"initech", "domain", "unpaid.example.net", 80, "", now},
		{"globex", "domain", "dl.example.org", 80, "", now},
	})
	rewardsJSON := `[{"scope":"All","low":{"min":100,"max":200},"medium":{"min":500,"max":1000},"high":{"min":1500,"max":3000},"critical":{"min":3000,"max":5000}}]`
	if _, err := q.s.db.W.ExecContext(q.ctx,
		`UPDATE programs SET offers_bounty=1, policy='Self-register a free account to test.', bounty_max=5000, currency='USD', rewards=? WHERE id IN (?,?,?)`,
		rewardsJSON, q.ids["acme"], q.ids["initech"], q.ids["globex"]); err != nil {
		t.Fatal(err)
	}
	// Replace globex entry with an .xpi download URL only.
	for _, stmt := range []string{
		`UPDATE scope_entries SET asset_type='url', identifier='https://downloads.example.org/ext/latest.xpi' WHERE program_id=?`,
		`UPDATE target_scores SET kind='url', value='https://downloads.example.org/ext/latest.xpi' WHERE program_id=?`,
		`UPDATE scope_targets SET kind='url', value='https://downloads.example.org/ext/latest.xpi' WHERE program_id=?`,
	} {
		if _, err := q.s.db.W.ExecContext(q.ctx, stmt, q.ids["globex"]); err != nil {
			t.Fatal(err)
		}
	}
	// Verified 90-day payout ONLY on acme and globex; initech has verified_payout_90d=false.
	paidTS := ts(now.AddDate(0, 0, -5))
	for _, h := range []string{"acme", "globex"} {
		if _, err := q.s.db.W.ExecContext(q.ctx,
			`INSERT INTO accepted_reports(program_id, report_id, submitted_at, accepted_at, bounty, before_window, first_seen_at, updated_at)
			 VALUES (?, 'acc-v8', ?, ?, 500, 0, ?, ?)`, q.ids[h], paidTS, paidTS, paidTS, paidTS); err != nil {
			t.Fatal(err)
		}
	}
	// Seed a multi-tier Bugcrowd program whose API entry has empty max_severity
	// and matches only via scope_entries.reward_tier (regression for v2.10.2 parity).
	if err := q.s.Write(q.ctx, func(tx *Tx) error {
		tieredID, err := tx.UpsertProgram(q.ctx, "bugcrowd", platform.Program{
			Handle: "tiered-bc", Name: "Tiered Bugcrowd", State: platform.StateOpen, OffersBounty: true, Currency: "USD",
			Policy: "Self-register a free account to test.",
		})
		if err != nil {
			return err
		}
		eid, err := tx.InsertEntry(q.ctx, tieredID, "tier-api", "bc", platform.ScopeEntry{
			Identifier: "https://api.tiered.example/", AssetType: scope.AssetAPI, InScope: true, BountyEligible: true,
			RewardTier: "In Scope - Secondary", CreatedAt: &now,
		}, false)
		if err != nil {
			return err
		}
		if err := tx.ReplaceTargets(q.ctx, eid, []scope.Target{{Kind: scope.KindDomain, Value: "api.tiered.example", Host: "api.tiered.example", Apex: "tiered.example"}}); err != nil {
			return err
		}
		if err := tx.SetEntryRewardTiers(q.ctx, tieredID, map[string]string{"tier-api": "In Scope - Secondary"}); err != nil {
			return err
		}
		if err := tx.SetRewards(q.ctx, tieredID, []platform.RewardRow{
			{
				Scope:    "In Scope - Primary",
				Low:      platform.RewardRange{Min: 100, Max: 250},
				Medium:   platform.RewardRange{Min: 500, Max: 750},
				High:     platform.RewardRange{Min: 1500, Max: 3000},
				Critical: platform.RewardRange{Min: 6000, Max: 50000},
			},
			{
				Scope:    "In Scope - Secondary",
				Low:      platform.RewardRange{Min: 100, Max: 250},
				Medium:   platform.RewardRange{Min: 500, Max: 750},
				High:     platform.RewardRange{Min: 1500, Max: 3000},
				Critical: platform.RewardRange{Min: 3500, Max: 10000},
			},
		}); err != nil {
			return err
		}
		paid90 := 9200.0
		if err := tx.RecordProgramStats(q.ctx, tieredID, platform.ProgramStats{
			Currency:            "USD",
			BountiesPaidLast90d: &paid90,
		}); err != nil {
			return err
		}
		_, err = tx.tx.ExecContext(q.ctx, `INSERT INTO target_scores(program_id,kind,value,apex,bounty,added_at,score,reasons) VALUES(?,?,?,?,1,?,80,'[]')`,
			tieredID, scope.KindDomain, "api.tiered.example", "tiered.example", ts(now))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	now = q.s.Now()
	if err := q.s.RefreshHuntQueue(q.ctx, now); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		platform, handle string
		want             bool
	}{
		{"hackerone", "acme", true},
		{"bugcrowd", "tiered-bc", true}, // multi-tier Bugcrowd program must match via EntryView.RewardTier
		{"bugcrowd", "initech", false},  // verified_payout_90d=false must fail BOTH detail and queue
		{"hackerone", "globex", false},  // .xpi download only must fail BOTH detail and queue
	} {
		rows, _, err := q.s.HuntQueueTop(q.ctx, QueueFilter{Program: tc.platform + "/" + tc.handle, Artex: true}, 10, 0)
		if err != nil {
			t.Fatal(err)
		}
		detail, err := q.s.Program(q.ctx, tc.platform, tc.handle)
		if err != nil {
			t.Fatal(err)
		}
		queueHas := len(rows) > 0
		if detail.ArtexReady != tc.want || queueHas != tc.want {
			t.Fatalf("%s/%s: detail.ArtexReady=%v queueHas=%v, want %v (verified_payout_90d=%v)",
				tc.platform, tc.handle, detail.ArtexReady, queueHas, tc.want, detail.VerifiedPayout90d)
		}
	}
}

func TestV8KindAPIStaticDownloadExcludedFromArtexReady(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	ctx := t.Context()

	b5000 := 5000.0
	paid90 := 8000.0
	rewards := []platform.RewardRow{{
		Scope:    "All",
		Low:      platform.RewardRange{Min: 100, Max: 250},
		Medium:   platform.RewardRange{Min: 500, Max: 1000},
		High:     platform.RewardRange{Min: 1500, Max: 3000},
		Critical: platform.RewardRange{Min: 3000, Max: 5000},
	}}

	cases := []struct {
		handle     string
		identifier string
		wantStatic bool
		wantArtex  bool
	}{
		{
			handle:     "acme-api-xpi",
			identifier: "https://api.acme.example/ext/client.xpi",
			wantStatic: true,
			wantArtex:  false,
		},
		{
			handle:     "acme-api-v1",
			identifier: "https://api.acme.example/v1",
			wantStatic: false,
			wantArtex:  true,
		},
	}

	if err := s.Write(ctx, func(tx *Tx) error {
		for _, tc := range cases {
			pid, err := tx.UpsertProgram(ctx, "hackerone", platform.Program{
				Handle: tc.handle, Name: tc.handle, State: platform.StateOpen, OffersBounty: true, Currency: "USD",
				Policy: "Self-register a free account to test.", BountyMax: &b5000,
			})
			if err != nil {
				return err
			}
			eid, err := tx.InsertEntry(ctx, pid, tc.identifier, "h1", platform.ScopeEntry{
				Identifier: tc.identifier, AssetType: scope.AssetAPI, InScope: true, BountyEligible: true, CreatedAt: &now,
			}, false)
			if err != nil {
				return err
			}
			if err := tx.ReplaceTargets(ctx, eid, []scope.Target{{
				Kind: scope.KindURL, Value: tc.identifier, Host: "api.acme.example", Apex: "acme.example",
			}}); err != nil {
				return err
			}
			if err := tx.SetRewards(ctx, pid, rewards); err != nil {
				return err
			}
			if err := tx.RecordProgramStats(ctx, pid, platform.ProgramStats{
				Currency:            "USD",
				BountiesPaidLast90d: &paid90,
			}); err != nil {
				return err
			}
			if _, err := tx.tx.ExecContext(ctx, `INSERT INTO target_scores(program_id,kind,value,apex,bounty,added_at,score,reasons) VALUES(?,?,?,?,1,?,80,'[]')`,
				pid, scope.KindURL, tc.identifier, "acme.example", ts(now)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := s.RefreshHuntQueue(ctx, now); err != nil {
		t.Fatal(err)
	}

	cands, err := s.QueueCandidates(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	byHandle := map[string]QueueInput{}
	for _, c := range cands {
		byHandle[c.Handle] = c
	}

	for _, tc := range cases {
		cand, ok := byHandle[tc.handle]
		if !ok {
			t.Fatalf("missing QueueCandidate for %s (got %+v)", tc.handle, cands)
		}
		if cand.StaticOrContent != tc.wantStatic {
			t.Fatalf("%s: cand.StaticOrContent = %v, want %v", tc.handle, cand.StaticOrContent, tc.wantStatic)
		}
		if cand.ArtexReady != tc.wantArtex {
			t.Fatalf("%s: cand.ArtexReady = %v, want %v", tc.handle, cand.ArtexReady, tc.wantArtex)
		}
		detail, err := s.Program(ctx, "hackerone", tc.handle)
		if err != nil {
			t.Fatal(err)
		}
		if detail.ArtexReady != tc.wantArtex {
			t.Fatalf("%s: detail.ArtexReady = %v, want %v", tc.handle, detail.ArtexReady, tc.wantArtex)
		}
		rows, _, err := s.HuntQueueTop(ctx, QueueFilter{Program: "hackerone/" + tc.handle, Artex: true}, 10, 0)
		if err != nil {
			t.Fatal(err)
		}
		wantRows := 0
		if tc.wantArtex {
			wantRows = 1
		}
		if len(rows) != wantRows {
			t.Fatalf("%s: HuntQueueTop(Artex: true) returned %d rows (%+v), want %d", tc.handle, len(rows), rows, wantRows)
		}
	}

	// ScoreData passes scope_entries.asset_type ("api") directly to IsStaticOrContentURL.
	sd, err := s.ScoreData(ctx, now.AddDate(0, 0, -90))
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]ScoreEntry{}
	for _, e := range sd.Recent {
		byID[e.Identifier] = e
	}
	for _, tc := range cases {
		entry, ok := byID[tc.identifier]
		if !ok {
			t.Fatalf("missing ScoreData.Recent entry for %s", tc.identifier)
		}
		if entry.AssetType != scope.AssetAPI || entry.StaticOrContent != tc.wantStatic {
			t.Fatalf("%s: ScoreEntry asset_type=%q static=%v, want %q/%v", tc.handle, entry.AssetType, entry.StaticOrContent, scope.AssetAPI, tc.wantStatic)
		}
	}
}
