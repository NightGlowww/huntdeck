// Package fx reads exchange rates, so earnings paid in other currencies
// can be shown in US dollars: the European Central Bank's euro reference
// rates (www.ecb.europa.eu, public, no key), units of each currency per
// euro on each working day. Read only when there are earnings in another
// currency, at most a couple of requests a day (the last 90 days, about
// 70 KB), and once the whole history back to 1999 (a 650 KB zip) when a
// payment is older than that. It doesn't touch the database.
package fx

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/httpclient"
)

// DefaultBase is where the European Central Bank publishes the rates.
const DefaultBase = "https://www.ecb.europa.eu/stats/eurofxref"

// Rate is a currency's rate on one day, in units per euro.
type Rate struct {
	Currency string
	Day      string // YYYY-MM-DD
	PerEUR   float64
}

// Client reads the rates.
type Client struct {
	http *httpclient.Client
	base string
}

// New returns a Client; base is DefaultBase but in tests.
func New(base string, o httpclient.Options) *Client {
	if base == "" {
		base = DefaultBase
	}
	if o.RatePerSecond <= 0 {
		o.RatePerSecond = 0.5
	}
	return &Client{http: httpclient.New(o), base: strings.TrimSuffix(base, "/")}
}

// Recent reads the last 90 days' rates of the currencies wanted (US dollars
// always: converting to them needs their rate too).
func (c *Client) Recent(ctx context.Context, want []string) ([]Rate, error) {
	body, err := c.get(ctx, "/eurofxref-hist-90d.xml")
	if err != nil {
		return nil, fmt.Errorf("fx: last 90 days: %w", err)
	}
	var doc struct {
		Days []struct {
			Time  string `xml:"time,attr"`
			Rates []struct {
				Currency string `xml:"currency,attr"`
				Rate     string `xml:"rate,attr"`
			} `xml:"Cube"`
		} `xml:"Cube>Cube"`
	}
	if err := xml.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("fx: last 90 days: decode: %w", err)
	}
	keep := wanted(want)
	var out []Rate
	for _, d := range doc.Days {
		if !isDay(d.Time) {
			continue
		}
		for _, r := range d.Rates {
			if v, ok := rate(r.Rate); ok && keep[r.Currency] {
				out = append(out, Rate{r.Currency, d.Time, v})
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("fx: last 90 days: no rates in it (format changed?)")
	}
	return out, nil
}

// History reads every day's rates since the day given (YYYY-MM-DD; "" for
// all), of the currencies wanted and US dollars.
func (c *Client) History(ctx context.Context, want []string, since string) ([]Rate, error) {
	body, err := c.get(ctx, "/eurofxref-hist.zip")
	if err != nil {
		return nil, fmt.Errorf("fx: history: %w", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return nil, fmt.Errorf("fx: history: %w", err)
	}
	if len(zr.File) != 1 {
		return nil, fmt.Errorf("fx: history: %d files in the zip, want 1 (format changed?)", len(zr.File))
	}
	f, err := zr.File[0].Open()
	if err != nil {
		return nil, fmt.Errorf("fx: history: %w", err)
	}
	defer func() { _ = f.Close() }()
	cr := csv.NewReader(io.LimitReader(f, 16<<20))
	cr.FieldsPerRecord = -1
	head, err := cr.Read()
	if err != nil {
		return nil, fmt.Errorf("fx: history: %w", err)
	}
	if len(head) < 2 || head[0] != "Date" {
		return nil, errors.New("fx: history: unexpected header (format changed?)")
	}
	keep := wanted(want)
	var out []Rate
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("fx: history: %w", err)
		}
		day := strings.TrimSpace(rec[0])
		if !isDay(day) || (since != "" && day < since) {
			continue
		}
		for i := 1; i < len(rec) && i < len(head); i++ {
			cur := strings.TrimSpace(head[i])
			if v, ok := rate(rec[i]); ok && keep[cur] {
				out = append(out, Rate{cur, day, v})
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("fx: history: no rates in it")
	}
	return out, nil
}

func (c *Client) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, err
	}
	res, err := c.http.Do(ctx, req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	return res.Body, nil
}

func wanted(want []string) map[string]bool {
	keep := map[string]bool{"USD": true}
	for _, c := range want {
		keep[strings.ToUpper(c)] = true
	}
	return keep
}

func isDay(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}

// rate reads a rate; "N/A" (a currency not quoted that day) isn't one.
func rate(s string) (float64, bool) {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return v, err == nil && v > 0
}
