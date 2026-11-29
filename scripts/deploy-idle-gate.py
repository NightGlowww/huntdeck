#!/usr/bin/env python3
"""Exercise the real deploy.sh and idle guard, without a host or Docker daemon."""

import http.server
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


class Fixture(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, body=b"", cookie=False):
        self.send_response(status)
        if cookie:
            self.send_header("Set-Cookie", "hd_session=fixture-only-cookie; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        fields = urllib.parse.parse_qs(body.decode())
        if self.path != "/login" or self.server.scenario == "auth-error" or fields.get("password") != [SECRET]:
            self.reply(401, SECRET.encode())
        else:
            self.reply(200, cookie=True)

    def do_GET(self):
        if self.path != "/api/v1/status" or self.headers.get("Cookie") != "hd_session=fixture-only-cookie":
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
            with sqlite3.connect(self.server.work / "volume" / "huntdeck.db") as conn:
                # The current and v1.10.7 API both project LatestRuns this way.
                for platform, mode, status, finished in conn.execute(
                    "SELECT platform,mode,status,finished_at FROM poll_runs "
                    "WHERE id IN (SELECT MAX(id) FROM poll_runs GROUP BY platform,mode)"
                ):
                    runs.append(dict(platform=platform, mode=mode, status=status, finished_at=finished))
        self.reply(200, json.dumps(dict(version="fixture", last_polls=runs)).encode())


MOCK = r'''#!/usr/bin/env python3
import json, os, pathlib, shutil, subprocess, sys
tool=pathlib.Path(sys.argv[0]).name
work=pathlib.Path(os.environ["GATE_WORK"])
scenario=os.environ["GATE_SCENARIO"]
def event(name):
    with (work/"calls").open("a") as log: log.write(name+"\n")
if tool in ("go","sleep"):
    sys.exit(0)
if tool=="sudo":
    os.execvp(sys.argv[1],sys.argv[1:])
if tool=="rsync":
    src=sys.argv[-2]
    if src=="./" or src.endswith("scripts/deploy-idle.py"):
        dest=work/"remote"/"scripts";dest.mkdir(parents=True,exist_ok=True)
        shutil.copy2(pathlib.Path(os.environ["GATE_ROOT"])/"scripts"/"deploy-idle.py",dest/"deploy-idle.py")
    if src=="./" or src.endswith("internal/store/deploy_active_polls.sql"):
        dest=work/"remote"/"internal"/"store";dest.mkdir(parents=True,exist_ok=True)
        if scenario!="missing-query":
            shutil.copy2(pathlib.Path(os.environ["GATE_ROOT"])/"internal"/"store"/"deploy_active_polls.sql",dest/"deploy_active_polls.sql")
    sys.exit(0)
if tool=="docker":
    args=sys.argv[1:]
    if args==["compose","ps","-q","huntdeck"]:
        if scenario=="container-error": sys.exit(1)
        if scenario=="no-container": sys.exit(0)
        print("fixture-container")
    elif args==["inspect","fixture-container"]:
        print(json.dumps([{"State":{"Running":True},"Config":{"Env":["HUNTDECK_PASSWORD=fixture-only-password-never-log","HUNTDECK_DATA_DIR=/data"]},"Mounts":[{"Type":"bind","Source":str(work/"volume"),"Destination":"/data"}]}]))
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
        if "base="+os.environ["GATE_URL"] not in command: sys.exit(98)
        print("every route answered, inside its budget");sys.exit(0)
    if "[ -d " in command: sys.exit(1)
    if "scripts/perf-snapshot.sh" in command:
        if "base="+os.environ["GATE_URL"] not in command: sys.exit(98)
        sys.exit(0)
    if "sleep 6" in command or "ls -t perf/" in command: sys.exit(0)
    print("unhandled fake remote command",file=sys.stderr);sys.exit(98)
sys.exit(99)
'''


def main():
    with tempfile.TemporaryDirectory(prefix="huntdeck-deploy-gate-") as scratch:
        scratch = Path(scratch)
        bindir = scratch / "bin"
        bindir.mkdir()
        for name in ("ssh", "sudo", "docker", "rsync", "go", "sleep"):
            executable = bindir / name
            executable.write_text(MOCK)
            executable.chmod(0o700)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for mode in ("binary", "full"):
                for scenario in ("idle", "active", "shadowed", "status-error", "auth-error", "malformed", "database-error", "container-error", "no-container", "missing-query"):
                    work = scratch / (mode + "-" + scenario)
                    (work / "volume").mkdir(parents=True)
                    (work / "remote").mkdir()
                    with sqlite3.connect(work / "volume" / "huntdeck.db") as conn:
                        if scenario != "database-error":
                            conn.execute("CREATE TABLE poll_runs(id INTEGER PRIMARY KEY,platform TEXT,mode TEXT,trigger TEXT,status TEXT,finished_at TEXT)")
                            if scenario in ("active", "shadowed"):
                                conn.execute("INSERT INTO poll_runs VALUES(1,'fake','full','scheduled','running',NULL)")
                            if scenario == "shadowed":
                                conn.execute("INSERT INTO poll_runs VALUES(2,'fake','full','program','ok','2026-11-30T00:00:00Z')")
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
                    idle = scenario == "idle"
                    valid = (completed.returncode == 0) == idle and calls.count("up") == int(idle) and "build" in calls
                    if idle:
                        valid = valid and "status" in calls and calls.index("build") < calls.index("status") < calls.index("up")
                    else:
                        valid = valid and "refusing to recreate HuntDeck:" in output
                    valid = valid and SECRET not in output and "fixture-only-cookie" not in output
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
