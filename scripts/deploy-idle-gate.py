#!/usr/bin/env python3
"""Exercise the real deploy.sh and idle guard, without a host or Docker daemon."""

import argparse
import http.server
from contextlib import closing
import time
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import urllib.parse


ROOT = Path(__file__).resolve().parent.parent
SECRET = "fixture-only-password-never-log"
TOKEN = "v1|1796030400|fixture_nonce.fixture_signature"


class Fixture(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, body=b"", cookie=False):
        self.send_response(status)
        if cookie:
            self.send_header("Set-Cookie", "hd_session=" + TOKEN + "; Path=/; Max-Age=3600; HttpOnly")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        fields = urllib.parse.parse_qs(body.decode())
        if self.path != "/login" or self.server.scenario == "legacy-auth-error" or fields.get("password") != [SECRET]:
            self.reply(401, SECRET.encode())
        else:
            self.reply(200, cookie=True)

    def do_GET(self):
        expected = "old-fixture-token" if self.server.scenario == "pending-change" else TOKEN
        protected = self.server.scenario != "pending-open"
        if self.path != "/api/v1/status" or (protected and self.headers.get("Cookie") != "hd_session=" + expected):
            self.reply(401, SECRET.encode())
            return
        with (self.server.work / "calls").open("a") as log:
            log.write("status\n")
        if self.server.scenario == "status-error":
            self.reply(503, SECRET.encode())
            return
        if self.server.scenario == "malformed":
            self.reply(200, SECRET.encode())
            return
        runs = []
        if self.server.scenario != "database-error":
            with closing(sqlite3.connect(self.server.work / "volume" / "huntdeck.db")) as conn:
                # The current and v1.10.7 API both project LatestRuns this way.
                for platform, mode, status, finished in conn.execute(
                    "SELECT platform,mode,status,finished_at FROM poll_runs "
                    "WHERE id IN (SELECT MAX(id) FROM poll_runs GROUP BY platform,mode)"
                ):
                    runs.append(dict(platform=platform, mode=mode, status=status, finished_at=finished))
        self.reply(200, json.dumps(dict(version="fixture", last_polls=runs)).encode())


MOCK = r'''#!/usr/bin/env python3
import json, os, pathlib, shutil, subprocess, sys, time, urllib.parse
tool=pathlib.Path(sys.argv[0]).name
work=pathlib.Path(os.environ["GATE_WORK"])
scenario=os.environ["GATE_SCENARIO"]
def event(name):
    with (work/"calls").open("a") as log: log.write(name+"\n")
if tool in ("go","sleep"):
    sys.exit(0)
if tool=="stat":
    # The runtime image uses GNU stat. Preserve its two metadata reads when
    # this fixture runs on macOS, whose system stat uses different switches.
    info=pathlib.Path(sys.argv[-1]).stat()
    print(format(info.st_mode & 0o7777,"o") if sys.argv[2]=="%a" else info.st_size)
    sys.exit(0)
if tool=="sudo":
    args=sys.argv[1:]
    if args and args[0]=="-n": args=args[1:]
    os.execvp(args[0],args)
if tool=="rsync":
    src=sys.argv[-2]
    files=["scripts/deploy-idle.py","scripts/auth_helper.py","scripts/auth-helper.sh",
           "internal/store/deploy_active_polls.sql","internal/store/appsettings_table.sql","internal/store/appsettings_status.sql","internal/store/appsettings_legacy_schema.sql"]
    for file in files:
        if src!="./" and src!=file: continue
        if scenario=="missing-query" and file=="internal/store/deploy_active_polls.sql": continue
        dest=work/"remote"/file;dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(pathlib.Path(os.environ["GATE_ROOT"])/file,dest)
    sys.exit(0)
if tool=="docker":
    args=sys.argv[1:]
    if args==["compose","ps","-q","huntdeck"]:
        if scenario=="container-error": sys.exit(1)
        if scenario=="no-container": sys.exit(0)
        print("fixture-container")
    elif args==["inspect","--format","{{.State.Running}}","fixture-container"]:
        print("true")
    elif args==["inspect","--format","{{json .Mounts}}","fixture-container"]:
        print(json.dumps([{"Type":"bind","Source":str(work/"volume"),"Destination":"/data"}]))
    elif args[:4]==["exec","fixture-container","sh","-c"]:
        if len(args)>5 and args[-2]=="huntdeck-session-read":
            if scenario=="read-error": sys.exit(1)
            source=work/"container"/pathlib.Path(args[-1]).name
            sys.exit(subprocess.call(["sh","-c",args[4],args[-2],str(source)]))
        elif "HUNTDECK_DATA_DIR" in args[4]: print("value\n/data",end="")
        elif "HUNTDECK_PASSWORD" in args[4]:
            event("legacy-password-read");print("value\nfixture-only-password-never-log",end="")
        else: sys.exit(98)
    elif args[:4]==["exec","fixture-container","/huntdeck","session"]:
        legacy=scenario.startswith("legacy-") or scenario=="migrated-old"
        if args[-1]=="--help":
            if scenario=="ambiguous-help":
                print("configuration unavailable",file=sys.stderr);sys.exit(2)
            if legacy:
                print('huntdeck: unknown command "session"',file=sys.stderr);sys.exit(2)
            sys.exit(0)
        if scenario=="session-error": sys.exit(1)
        base=args[args.index("--url")+1];remote=args[args.index("--to")+1]
        target=work/"container"/pathlib.Path(remote).name;target.parent.mkdir(exist_ok=True)
        required=scenario!="pending-clear"
        content="# Netscape HTTP Cookie File\n# HuntDeck-Auth-Required: "+("yes" if required else "no")+"\n"
        if required:
            content+="#HttpOnly_"+urllib.parse.urlsplit(base).hostname+"\tFALSE\t/\tFALSE\t"+str(int(time.time())+3600)+"\thd_session\tv1|1796030400|fixture_nonce.fixture_signature\n"
        target.write_text(content);target.chmod(0o600);event("session-issued")
    elif args==["exec","fixture-container","/huntdeck","version"]:
        print("huntdeck v1.10.7 (fixture)" if scenario=="legacy-1.10.7" else "huntdeck v1.11.1 (fixture)")
    elif args and args[0]=="cp":
        event("forbidden-docker-archive");sys.exit(98)
    elif args[:4]==["exec","fixture-container","/bin/rm","--"]:
        (work/"container"/pathlib.Path(args[-1]).name).unlink(missing_ok=True);event("session-removed")
    elif args[:2]==["compose","build"]:
        expected=["--build-arg","GOPROXY="+os.environ["GOPROXY"],
                  "--build-arg","VERSION="+os.environ["DEPLOY_VERSION"],
                  "--build-arg","WITH_NOVNC="+os.environ["WITH_NOVNC"]]
        if args[2:]!=expected:
            event("build-arguments-invalid");sys.exit(97)
        event("build")
    elif args[:2]==["compose","up"]: event("up")
    else: sys.exit(98)
    sys.exit(0)
if tool=="ssh":
    command=sys.argv[-1]
    if "scripts/deploy-idle.py" in command:
        # Execute the real guard and && recreate command, without rewriting it.
        sys.exit(subprocess.call(["bash","-c",command]))
    if "mkdir -p internal/store" in command:
        sys.exit(subprocess.call(["bash","-c",command]))
    if "docker compose build" in command or "docker compose up" in command:
        sys.exit(subprocess.call(["bash","-c",command]))
    if "nohup docker build" in command:
        event("build");print("12345");sys.exit(0)
    if "docker image inspect" in command or "Successfully tagged" in command or "huntdeck-build.log" in command:
        sys.exit(0)
    if "/huntdeck version" in command:
        print("huntdeck "+os.environ["DEPLOY_VERSION"]+" (abcdef0)");sys.exit(0)
    if "docker compose ps --format" in command:
        print("fixture healthy");sys.exit(0)
    if "/healthz" in command:
        if os.environ["GATE_URL"] not in command: sys.exit(98)
        if "http_code" in command: print("200")
        sys.exit(0)
    if "scripts/smoke.sh" in command:
        if os.environ["GATE_URL"] not in command: sys.exit(98)
        print("all checks passed");sys.exit(0)
    if "scripts/bench.sh" in command:
        event("duplicate-bench");sys.exit(98)
    if "[ -d " in command: sys.exit(1)
    if "scripts/perf-snapshot.sh" in command:
        if "base="+os.environ["GATE_URL"] not in command: sys.exit(98)
        event("snapshot")
        print("every route answered, inside its budget");sys.exit(0)
    if "sleep 6" in command or "ls -t perf/" in command: sys.exit(0)
    print("unhandled fake remote command",file=sys.stderr);sys.exit(98)
sys.exit(99)
'''


SCENARIOS = (
    "idle", "active", "shadowed", "status-error", "malformed", "database-error", "container-error",
    "no-container", "missing-query", "session-error", "read-error", "pending-change", "pending-open",
    "pending-clear", "legacy-idle", "legacy-empty", "legacy-active", "legacy-shadowed",
    "migrated-old", "legacy-partial", "legacy-bad-marker", "legacy-broken-db", "legacy-auth-error",
    "legacy-1.10.7", "legacy-schema81-no-table", "legacy-schema81-no-marker",
    "legacy-initialized-pre81", "ambiguous-help",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--push", action="store_true", help="exercise shared guard cases once on a main push")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="huntdeck-deploy-gate-") as scratch:
        scratch = Path(scratch)
        bindir = scratch / "bin"
        bindir.mkdir()
        for name in ("ssh", "sudo", "docker", "rsync", "go", "sleep", "stat"):
            executable = bindir / name
            executable.write_text(MOCK)
            executable.chmod(0o700)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for mode in ("binary", "full"):
                # Both modes call recreate_when_idle. Exercise the entire guard
                # through the production path and check the other caller's wiring.
                scenarios = ("idle", "shadowed", "status-error") if args.push and mode == "full" else SCENARIOS
                for scenario in scenarios:
                    work = scratch / (mode + "-" + scenario)
                    (work / "volume").mkdir(parents=True)
                    (work / "remote").mkdir()
                    with closing(sqlite3.connect(work / "volume" / "huntdeck.db")) as conn, conn:
                        conn.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY)")
                        schema = 79 if scenario in ("legacy-1.10.7", "ambiguous-help") else (80 if scenario.startswith("legacy-") and not scenario.startswith("legacy-schema81-") else 81)
                        conn.execute("INSERT INTO schema_migrations VALUES(?)", (schema,))
                        if scenario != "database-error":
                            conn.execute("CREATE TABLE poll_runs(id INTEGER PRIMARY KEY,platform TEXT,mode TEXT,trigger TEXT,status TEXT,finished_at TEXT)")
                            if scenario in ("active", "shadowed", "legacy-active", "legacy-shadowed"):
                                conn.execute("INSERT INTO poll_runs VALUES(1,'fake','full','scheduled','running',NULL)")
                            if scenario in ("shadowed", "legacy-shadowed"):
                                conn.execute("INSERT INTO poll_runs VALUES(2,'fake','full','program','ok','2026-11-30T00:00:00Z')")
                        if (not scenario.startswith("legacy-") and scenario != "ambiguous-help") or scenario in ("legacy-empty", "legacy-partial", "legacy-bad-marker", "legacy-schema81-no-marker", "legacy-initialized-pre81"):
                            conn.execute("CREATE TABLE app_settings(key TEXT PRIMARY KEY,value TEXT)")
                            if scenario == "legacy-partial":
                                conn.execute("INSERT INTO app_settings VALUES('HUNTDECK_PASSWORD','sealed-fixture')")
                            elif scenario not in ("legacy-empty", "legacy-schema81-no-marker"):
                                conn.execute("INSERT INTO app_settings VALUES('__initialized__',?)", ("bad" if scenario == "legacy-bad-marker" else "1",))
                    if scenario == "legacy-broken-db":
                        (work / "volume" / "huntdeck.db").write_bytes(b"broken database")
                    server.scenario, server.work = scenario, work
                    env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ["PATH"],
                               GATE_ROOT=str(ROOT), GATE_WORK=str(work), GATE_SCENARIO=scenario,
                               GATE_URL=f"http://127.0.0.1:{server.server_port}",
                               SKIP_TESTS="1", DEPLOY_VERSION="v9.0.0-fixture+build.1",
                               GOPROXY="https://goproxy.cn|https://goproxy.io|direct", WITH_NOVNC="0")
                    completed = subprocess.run(
                        ["bash", str(ROOT / "scripts" / "deploy.sh"), "--host", f"gate-{os.getpid()}-{mode}-{scenario}",
                         "--dir", str(work / "remote"), "--mode", mode, "--idle-timeout", "0", "--url", env["GATE_URL"]],
                        cwd=ROOT, env=env, capture_output=True, text=True, timeout=30,
                    )
                    output = completed.stdout + completed.stderr
                    calls = (work / "calls").read_text().splitlines() if (work / "calls").exists() else []
                    idle = scenario in ("idle", "legacy-idle", "legacy-empty", "legacy-1.10.7")
                    valid = (completed.returncode == 0) == idle and calls.count("up") == int(idle) and "build" in calls
                    if idle:
                        valid = valid and "status" in calls and calls.index("build") < calls.index("status") < calls.index("up")
                        valid = valid and calls.count("snapshot") == 1 and "duplicate-bench" not in calls
                        valid = valid and "every route answered, inside its budget" in output
                    else:
                        valid = valid and "refusing to recreate HuntDeck:" in output
                    valid = valid and SECRET not in output and TOKEN not in output
                    legacy_expected = scenario in ("legacy-idle", "legacy-empty", "legacy-active", "legacy-shadowed", "legacy-auth-error", "legacy-1.10.7")
                    valid = valid and calls.count("legacy-password-read") == int(legacy_expected)
                    valid = valid and not list((work / "container").glob("*.cookies"))
                    if not valid:
                        print(f"FAIL deploy.sh {mode}/{scenario}: exit={completed.returncode}, events={calls}", file=sys.stderr)
                        # Even a broken guard must not expose its captured output.
                        return 1
                    print(f"PASS deploy.sh {mode}/{scenario}: compose up {'once' if idle else 'not called'}")
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
    return 0


if __name__ == "__main__":
    sys.exit(main())
