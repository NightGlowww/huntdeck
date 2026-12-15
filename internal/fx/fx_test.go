package fx

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/httpclient"
)

const histCSV = "Date,USD,JPY,GBP,CYP,\n" +
	"2026-12-04,1.0801,173.95,0.83413,N/A,\n" +
	"2026-12-03,1.0790,173.10,0.8339,N/A,\n" +
	"1999-01-04,1.1789,133.73,0.7111,0.58231,\n"

func histZip(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, err := zw.Create("eurofxref-hist.csv")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(histCSV))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// server serves the two files; fails answers that many requests with 503
// first, and garbage replaces the 90 days with something else.
func server(t *testing.T, fails int32, garbage bool) (*Client, *atomic.Int32) {
	t.Helper()
	xmlDoc, err := os.ReadFile(filepath.Join("testdata", "eurofxref-hist-90d.xml"))
	if err != nil {
		t.Fatal(err)
	}
	zipDoc := histZip(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) <= fails {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/eurofxref-hist-90d.xml":
			if garbage {
				_, _ = w.Write([]byte("<html>maintenance</html>"))
				return
			}
			_, _ = w.Write(xmlDoc)
		case "/eurofxref-hist.zip":
			_, _ = w.Write(zipDoc)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, httpclient.Options{RatePerSecond: 1000, MaxAttempts: 3,
		Sleep: func(ctx context.Context, _ time.Duration) error { return ctx.Err() }})
	return c, &hits
}

func join(rs []Rate) string {
	var parts []string
	for _, r := range rs {
		parts = append(parts, r.Currency+"@"+r.Day+"="+strconv.FormatFloat(r.PerEUR, 'f', -1, 64))
	}
	return strings.Join(parts, " ")
}

func TestRates(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		fails   int32
		garbage bool
		history bool
		want    []string
		since   string
		wantErr string
		hits    int32
	}{
		{name: "last 90 days, the currencies asked for and dollars", want: []string{"gbp"},
			hits: 1, wantErr: ""},
		{name: "a 503 is retried", want: []string{"GBP"}, fails: 1, hits: 2},
		{name: "a page that isn't the rates", want: []string{"GBP"}, garbage: true, wantErr: "no rates in it", hits: 1},
		{name: "unavailable throughout", want: []string{"GBP"}, fails: 9, wantErr: "fx: last 90 days", hits: 3},
		{name: "history since a day, N/A skipped", history: true, want: []string{"GBP", "CYP"}, since: "2026-12-04", hits: 1},
		{name: "all history", history: true, want: []string{"JPY"}, hits: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, hits := server(t, tt.fails, tt.garbage)
			var got []Rate
			var err error
			if tt.history {
				got, err = c.History(context.Background(), tt.want, tt.since)
			} else {
				got, err = c.Recent(context.Background(), tt.want)
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err %v, want %q", err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if hits.Load() != tt.hits {
				t.Errorf("%d requests, want %d", hits.Load(), tt.hits)
			}
			if tt.wantErr != "" {
				return
			}
			want := map[string]string{
				"last 90 days, the currencies asked for and dollars": "USD@2026-12-04=1.0801 GBP@2026-12-04=0.83413 USD@2026-12-03=1.079 GBP@2026-12-03=0.8339",
				"a 503 is retried":                 "USD@2026-12-04=1.0801 GBP@2026-12-04=0.83413 USD@2026-12-03=1.079 GBP@2026-12-03=0.8339",
				"history since a day, N/A skipped": "USD@2026-12-04=1.0801 GBP@2026-12-04=0.83413",
				"all history":                      "USD@2026-12-04=1.0801 JPY@2026-12-04=173.95 USD@2026-12-03=1.079 JPY@2026-12-03=173.1 USD@1999-01-04=1.1789 JPY@1999-01-04=133.73",
			}[tt.name]
			if g := join(got); g != want {
				t.Errorf("got  %s\nwant %s", g, want)
			}
		})
	}
}
