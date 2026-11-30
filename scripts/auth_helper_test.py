#!/usr/bin/env python3
"""Hermetic cookie-file/authentication checks; no real Docker or credentials."""

import contextlib
import http.server
import io
import json
import os
from pathlib import Path
import subprocess
import sqlite3
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.request

from auth_helper import AuthError, container_value, issue_session, migration_state, read_session, verify_session, write_private


TOKEN = "v1|1796030400|fixture_nonce.fixture_signature"


def cookie_bytes(base, required=True, token=TOKEN):
    from urllib.parse import urlsplit
    u = urlsplit(base)
    body = "# Netscape HTTP Cookie File\n# HuntDeck-Auth-Required: " + ("yes" if required else "no") + "\n"
    if required:
        secure = "TRUE" if u.scheme == "https" else "FALSE"
        body += f"#HttpOnly_{u.hostname}\tFALSE\t/\t{secure}\t{int(time.time())+3600}\thd_session\t{token}\n"
    return body.encode()


class FakeDocker:
    container = "fixture-container"

    def __init__(self, failure="", required=True):
        self.failure, self.required = failure, required
        self.files, self.calls = {}, []

    def run(self, *args, check=True):
        self.calls.append(args)
        if any("HUNTDECK_PASSWORD" in str(a) or ".Config.Env" in str(a) for a in args):
            raise AssertionError("normal authentication read an environment password")
        if args[0] == "exec" and args[2:4] == ("/huntdeck", "session"):
            if args[-1] == "--help":
                return subprocess.CompletedProcess(args, 0, b"", b"")
            if self.failure == "config":
                raise AuthError("configuration unavailable")
            base, target = args[args.index("--url")+1], args[args.index("--to")+1]
            self.files[target] = cookie_bytes(base, self.required)
            return subprocess.CompletedProcess(args, 0, TOKEN.encode() if self.failure == "stdout" else b"", b"")
        if args[0] == "cp":
            if self.failure == "copy":
                raise AuthError("copy failed")
            path = args[1].split(":", 1)[1]
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode="w") as archive:
                info = tarfile.TarInfo(Path(path).name)
                info.mode = 0o600
                if self.failure == "symlink-tar":
                    info.type, info.linkname = tarfile.SYMTYPE, "/fixture/never-extract"
                    archive.addfile(info)
                else:
                    info.size = len(self.files[path])
                    archive.addfile(info, io.BytesIO(self.files[path]))
            return subprocess.CompletedProcess(args, 0, stream.getvalue(), b"")
        if args[0] == "exec" and args[2] == "/bin/rm":
            if self.failure == "cleanup":
                return subprocess.CompletedProcess(args, 1, b"", b"")
            self.files.pop(args[-1], None)
            return subprocess.CompletedProcess(args, 0, b"", b"")
        raise AssertionError("unexpected Docker operation")


class Service(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        from urllib.parse import parse_qs
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        fields = parse_qs(body.decode())
        if self.path != "/login" or fields.get("password") != ["fixture-legacy-password"]:
            self.send_response(401)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Set-Cookie", f"hd_session={self.server.token}; Path=/; HttpOnly; Max-Age=3600")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if self.path == "/healthz":
            code, body = 200, b'{"status":"ok"}'
        elif self.path == "/login":
            code, body = 200, b"login"
        elif self.server.protected and self.headers.get("Cookie") != "hd_session=" + self.server.token:
            code, body = 401, b"unauthorized"
        elif self.path.startswith("/api/"):
            code, body = 200, json.dumps({"version": "fixture", "last_polls": [], "platforms": []}).encode()
        else:
            page = self.path.split("?", 1)[0]
            marker = {"/": "dashboard", "/queue": "queue", "/programs": "programs", "/targets": "targets", "/changes": "changes", "/disclosed": "disclosed", "/settings": "settings", "/api": "api"}.get(page, "program")
            code, body = 200, ('<body data-page="' + marker + '">fixture</body>').encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="huntdeck-auth-tests-")
        self.root = Path(self.temp.name)
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Service)
        self.server.protected, self.server.token = True, TOKEN
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp.cleanup()

    def test_normal_session_is_private_silent_and_cleans_container(self):
        docker, target = FakeDocker(), self.root / "session.cookies"
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            issue_session(self.base, target, docker)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(docker.files, {})
        self.assertTrue(read_session(target, self.base)[1])
        self.assertTrue(verify_session(target, self.base)[1])

    def test_failures_do_not_leave_usable_host_cookie(self):
        for failure in ("config", "stdout", "copy", "symlink-tar", "cleanup"):
            with self.subTest(failure=failure):
                docker, target = FakeDocker(failure), self.root / failure
                with self.assertRaises(AuthError):
                    issue_session(self.base, target, docker)
                self.assertFalse(target.exists())
                if failure != "cleanup":
                    self.assertEqual(docker.files, {})

    def test_existing_file_is_not_removed_even_if_container_cleanup_fails(self):
        target = self.root / "existing"
        target.write_bytes(b"unchanged")
        with self.assertRaises(AuthError):
            issue_session(self.base, target, FakeDocker("cleanup"))
        self.assertEqual(target.read_bytes(), b"unchanged")

    def test_pending_changed_enabled_or_disabled_password_is_not_ready(self):
        signed, anonymous = self.root / "signed", self.root / "anonymous"
        write_private(signed, cookie_bytes(self.base))
        write_private(anonymous, cookie_bytes(self.base, False))
        self.server.token = "old-fixture-token"
        with self.assertRaises(AuthError):
            verify_session(signed, self.base)
        self.server.protected = False
        with self.assertRaises(AuthError):
            verify_session(signed, self.base)
        self.server.protected = True
        with self.assertRaises(AuthError):
            verify_session(anonymous, self.base)

    def test_wait_observes_new_cookie_becoming_active(self):
        target = self.root / "signed"
        write_private(target, cookie_bytes(self.base))
        self.server.token = "old-fixture-token"
        timer = threading.Timer(0.03, lambda: setattr(self.server, "token", TOKEN))
        timer.start()
        try:
            self.assertTrue(verify_session(target, self.base, wait=0.1)[1])
        finally:
            timer.join()

    def test_private_file_validation(self):
        target = self.root / "session"
        write_private(target, cookie_bytes(self.base))
        target.chmod(0o644)
        with self.assertRaises(AuthError):
            read_session(target, self.base)
        target.chmod(0o600)
        link = self.root / "link"
        link.symlink_to(target)
        with self.assertRaises(AuthError):
            read_session(link, self.base)
        with self.assertRaises(AuthError):
            read_session(target, "http://example.com")

    def test_localhost_cookie_remains_bound_to_exact_host(self):
        base = f"http://localhost:{self.server.server_port}"
        target = self.root / "localhost.cookies"
        write_private(target, cookie_bytes(base))
        self.assertTrue(verify_session(target, base)[1])
        jar, _ = read_session(target, base)
        other = urllib.request.Request("http://other.localhost/api/v1/status")
        jar.add_cookie_header(other)
        self.assertIsNone(other.get_header("Cookie"))

    def test_legacy_bridge_only_accepts_explicit_unmigrated_old_binary(self):
        class LegacyDocker:
            container = "fixture-legacy"

            def __init__(self, database):
                self.database, self.password_reads = database, 0

            def database_path(self):
                return self.database

            def run(self, *args, check=True):
                if args[2:4] == ("/huntdeck", "session"):
                    return subprocess.CompletedProcess(args, 2, b"", b'huntdeck: unknown command "session"\n')
                if args[2:] == ("/huntdeck", "version"):
                    return subprocess.CompletedProcess(args, 0, b"huntdeck v1.10.7 (fixture)\n", b"")
                if args[2:4] == ("sh", "-c") and "HUNTDECK_PASSWORD" in args[-1]:
                    self.password_reads += 1
                    return subprocess.CompletedProcess(args, 0, b"value\nfixture-legacy-password", b"")
                raise AssertionError("unexpected legacy Docker operation")

        for state in ("old-schema", "empty", "complete", "invalid-marker", "partial", "broken-db", "schema81-no-table", "schema81-no-marker", "no-schema-history", "initialized-old-schema"):
            with self.subTest(state=state):
                database, target = self.root / (state + ".db"), self.root / (state + ".cookies")
                if state == "broken-db":
                    database.write_bytes(b"not a database")
                else:
                    with contextlib.closing(sqlite3.connect(database)) as conn, conn:
                        if state != "no-schema-history":
                            conn.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY)")
                            conn.execute("INSERT INTO schema_migrations VALUES(?)", (81 if state.startswith("schema81-") or state == "complete" else 79,))
                        if state not in ("old-schema", "schema81-no-table"):
                            conn.execute("CREATE TABLE app_settings(key TEXT PRIMARY KEY,value TEXT)")
                        if state in ("complete", "invalid-marker", "initialized-old-schema"):
                            conn.execute("INSERT INTO app_settings VALUES('__initialized__',?)", ("invalid" if state == "invalid-marker" else "1",))
                        if state == "partial":
                            conn.execute("INSERT INTO app_settings VALUES('HUNTDECK_PASSWORD','sealed-fixture')")
                docker = LegacyDocker(database)
                if state in ("old-schema", "empty"):
                    self.assertEqual(migration_state(database, allow_sudo=False), "pending")
                    issue_session(self.base, target, docker)
                    self.assertEqual(docker.password_reads, 1)
                    self.assertTrue(verify_session(target, self.base)[1])
                else:
                    with self.assertRaises(AuthError):
                        issue_session(self.base, target, docker)
                    self.assertEqual(docker.password_reads, 0)
                    self.assertFalse(target.exists())

    def test_session_help_error_is_not_an_unsupported_command(self):
        class BrokenHelp(FakeDocker):
            def database_path(self):
                raise AssertionError("ambiguous help failure attempted a legacy database read")

            def run(self, *args, check=True):
                if args[-1] == "--help":
                    return subprocess.CompletedProcess(args, 2, b"", b"configuration unavailable")
                raise AssertionError("ambiguous help failure attempted a legacy read")
        target = self.root / "ambiguous.cookies"
        with self.assertRaises(AuthError):
            issue_session(self.base, target, BrokenHelp())
        self.assertFalse(target.exists())

    def test_bootstrap_files_and_conflicts_match_configuration_rules(self):
        class ShellDocker:
            container = "fixture-shell"

            def __init__(self, env):
                self.env = dict(PATH=os.environ["PATH"], **env)

            def run(self, *args, check=True):
                result = subprocess.run(["sh", "-c", args[-1]], env=self.env, capture_output=True)
                if result.returncode != 0:
                    raise AuthError("bootstrap read failed")
                return result

        data_file = self.root / "data-path"
        data_file.write_text(" /data/private \n")
        self.assertEqual(container_value(ShellDocker({"HUNTDECK_DATA_DIR_FILE": str(data_file)}), "HUNTDECK_DATA_DIR", "/data"), "/data/private")
        self.assertEqual(container_value(ShellDocker({}), "HUNTDECK_DATA_DIR", "/data"), "/data")
        with self.assertRaises(AuthError):
            container_value(ShellDocker({"HUNTDECK_DATA_DIR": "/data", "HUNTDECK_DATA_DIR_FILE": str(data_file)}), "HUNTDECK_DATA_DIR", "/data")
        with self.assertRaises(AuthError):
            container_value(ShellDocker({"HUNTDECK_PASSWORD_FILE": str(self.root / "missing")}), "HUNTDECK_PASSWORD")

    def test_shell_smoke_bench_and_watch_use_cookie_files_without_password_env(self):
        target = self.root / "session.cookies"
        write_private(target, cookie_bytes(self.base))
        scripts = Path(__file__).resolve().parent
        env = dict(os.environ)
        for key in list(env):
            if key in ("HUNTDECK_PASSWORD", "HD_PASSWORD", "HD_WATCH_STATE", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy") or key.startswith("HD_ALERT_"):
                env.pop(key)
        env["NO_PROXY"] = "127.0.0.1,localhost"
        for name, args in [
            ("smoke.sh", ["--url", self.base, "--cookie-file", str(target), "--json"]),
            ("bench.sh", ["--cookie-file", str(target), "--check"]),
            ("watch.sh", ["--url", self.base, "--cookie-file", str(target), "--state", str(self.root / "watch.state")]),
        ]:
            with self.subTest(script=name):
                result = subprocess.run(["bash", str(scripts / name), *args], capture_output=True, text=True, env=dict(env, base=self.base), timeout=30)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn(TOKEN, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
