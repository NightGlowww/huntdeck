package mcpserver

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestEvidenceOnlyTransport(t *testing.T) {
	const calls = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"huntdeck_report","arguments":{}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"huntdeck_report","arguments":{"id":2}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"huntdeck_report","arguments":{"view":"full"}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"huntdeck_reports"}}
{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"huntdeck_report_retest","arguments":{"id":1,"retest_revision":0,"retest_status":"skipped"}}}
{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"huntdeck_poll"}}
`
	var b bytes.Buffer
	if err := ServeEvidence(t.Context(), "test", []byte(`{"redacted":false}`), strings.NewReader(calls), &b); err == nil || b.Len() != 0 {
		t.Fatal("exposed an unredacted snapshot")
	}
	if err := ServeEvidence(t.Context(), "test", []byte(`{"redacted":true,"state":"sample-status"}`), strings.NewReader(calls), &b); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 7 || strings.Count(b.String(), "sample-status") != 1 {
		t.Fatal("incomplete snapshot isolation")
	}
	for i, line := range lines {
		if !json.Valid([]byte(line)) {
			t.Fatal("invalid snapshot reply")
		}
		if i == 0 && (strings.Count(line, `"name":`) != 1 || !strings.Contains(line, `"huntdeck_report"`)) {
			t.Fatal("snapshot transport listed other tools")
		}
		if (i >= 2) != strings.Contains(line, `"isError":true`) {
			t.Fatalf("unexpected tool visibility for call %d", i+1)
		}
	}
}
