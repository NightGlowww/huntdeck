package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const statusCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"huntdeck_status","arguments":{}}}`
const listCall = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`

func stdioFlagsProcess(t *testing.T, args []string, env map[string]string, input string) (int, string, string) {
	t.Helper()
	childArgs := append([]string{"-test.run=^TestStdioUsesTheInstanceDecisionConfiguration$", "--"}, args...)
	cmd := exec.Command(os.Args[0], childArgs...)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "HUNTDECK_") && !strings.HasPrefix(entry, "HD_MCP_TEST_CHILD=") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "HD_MCP_TEST_CHILD=1")
	for key, value := range env {
		cmd.Env = append(cmd.Env, key+"="+value)
	}
	cmd.Stdin = strings.NewReader(input)
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else {
			t.Fatal(err)
		}
	}
	return code, out.String(), stderr.String()
}

func flagSessionFile(t *testing.T, base, value string) string {
	t.Helper()
	u, _ := url.Parse(base)
	body := fmt.Sprintf("# Netscape HTTP Cookie File\n# HuntDeck-Auth-Required: yes\n#HttpOnly_%s\tFALSE\t/\tFALSE\t%d\thd_session\t%s\n", u.Hostname(), time.Now().Unix()+3600, value)
	path := filepath.Join(t.TempDir(), "session.cookies")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestStdioFlagsOverrideTransportEnvironment(t *testing.T) {
	var envCalls, flagCalls atomic.Int32
	environment := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		envCalls.Add(1)
		_, _ = w.Write([]byte(`{"version":"wrong-environment-instance","platforms":[]}`))
	}))
	defer environment.Close()
	value := fmt.Sprintf("v1|%d|fixture_flag_nonce.fixture_flag_signature", time.Now().Unix())
	selected := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flagCalls.Add(1)
		cookie, err := r.Cookie("hd_session")
		if err != nil || cookie.Value != value || r.Header.Get("Authorization") != "" {
			http.Error(w, "wrong credential", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"version":"flag-selected-instance","platforms":[]}`))
	}))
	defer selected.Close()
	file := flagSessionFile(t, selected.URL, value)
	env := map[string]string{"HUNTDECK_URL": environment.URL, "HUNTDECK_COOKIE_FILE": filepath.Join(t.TempDir(), "missing"), "HUNTDECK_MCP_READONLY": "0", "HUNTDECK_TOKEN": "fixture-stale-token", "HUNTDECK_PASSWORD": "fixture-stale-password"}
	code, out, _ := stdioFlagsProcess(t, []string{"--url", selected.URL, "--cookie-file", file, "--read-only"}, env, listCall+"\n"+statusCall+"\n")
	if code != 0 || !strings.Contains(out, "flag-selected-instance") || strings.Contains(out, `"isError":true`) {
		t.Fatalf("flags did not select the requested instance and cookie file: exit %d", code)
	}
	if envCalls.Load() != 0 || flagCalls.Load() != 1 {
		t.Fatalf("connected to wrong instance: env=%d flag=%d", envCalls.Load(), flagCalls.Load())
	}
	if strings.Contains(out, "huntdeck_poll") {
		t.Error("explicit read-only flag did not hide writes")
	}
	code, out, _ = stdioFlagsProcess(t, []string{"--read-only=false"}, map[string]string{"HUNTDECK_URL": selected.URL, "HUNTDECK_COOKIE_FILE": file, "HUNTDECK_MCP_READONLY": "1"}, listCall+"\n")
	if code != 0 || !strings.Contains(out, "huntdeck_poll") {
		t.Error("explicit false did not override read-only environment input")
	}
}

func TestStdioRejectsUnknownArgumentsBeforeConnecting(t *testing.T) {
	var calls atomic.Int32
	instance := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"version":"must-not-be-contacted","platforms":[]}`))
	}))
	defer instance.Close()
	value := fmt.Sprintf("v1|%d|fixture_nonce.fixture_signature", time.Now().Unix())
	env := map[string]string{"HUNTDECK_URL": instance.URL, "HUNTDECK_COOKIE_FILE": flagSessionFile(t, instance.URL, value), "HUNTDECK_TOKEN": "fixture-stale-token", "HUNTDECK_PASSWORD": "fixture-stale-password"}
	for _, test := range []struct {
		name string
		args []string
		code int
	}{
		{"unknown", []string{"--unknown-option"}, 2},
		{"positional", []string{"unexpected-instance"}, 2},
		{"missing_url", []string{"--url"}, 2},
		{"missing_cookie", []string{"--cookie-file"}, 2},
		{"invalid_bool", []string{"--read-only=must-not-echo-this-value"}, 2},
		{"no_plain_password", []string{"--password=must-not-echo-this-value"}, 2},
		{"empty_url", []string{"--url="}, 2},
		{"empty_cookie", []string{"--cookie-file="}, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := calls.Load()
			code, out, stderr := stdioFlagsProcess(t, test.args, env, statusCall+"\n")
			if code != test.code || calls.Load() != before || out != "" {
				t.Errorf("invalid argument was ignored: exit=%d API calls=%d", code, calls.Load()-before)
			}
			if strings.Contains(stderr, "must-not-echo-this-value") {
				t.Error("argument failure echoed a sensitive value")
			}
		})
	}
}

func TestStdioHelpIsUsefulWithoutLoadingCredentials(t *testing.T) {
	code, out, stderr := stdioFlagsProcess(t, []string{"--help"}, map[string]string{"HUNTDECK_URL": "http://private:must-not-echo-this-value@example.net", "HUNTDECK_COOKIE_FILE": "/missing/must-not-read-this"}, statusCall+"\n")
	if code != 0 || stderr != "" {
		t.Fatalf("help failed: exit=%d", code)
	}
	for _, want := range []string{"--url", "--cookie-file", "--read-only", "--help", "server"} {
		if !strings.Contains(out, want) {
			t.Errorf("help lacks %s", want)
		}
	}
	if strings.Contains(out, "must-not-echo-this-value") || strings.Contains(out, "must-not-read-this") {
		t.Error("help read or displayed a credential input")
	}
}
