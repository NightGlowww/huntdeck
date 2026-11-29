#!/usr/bin/env python3
"""Fail closed before recreating an existing HuntDeck container.

Run on the deployment host with permission to inspect Docker and read its data
volume. Credentials and HTTP responses stay in memory; only a poll count leaves
the process. No database writes, migrations, polling or external HTTP requests.
"""

import argparse
from contextlib import closing
import http.cookiejar
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
import urllib.parse
import urllib.request


class GuardError(Exception):
    pass


def docker(*args):
    try:
        return subprocess.check_output(
            ["docker", *args], stderr=subprocess.DEVNULL, timeout=15, text=True
        )
    except (OSError, subprocess.SubprocessError):
        raise GuardError("cannot inspect the running container") from None


def container_info():
    ids = docker("compose", "ps", "-q", "huntdeck").split()
    if len(ids) != 1:
        raise GuardError("expected one running HuntDeck container")
    try:
        info = json.loads(docker("inspect", ids[0]))[0]
        if info["State"]["Running"] is not True:
            raise ValueError()
        env = dict(item.split("=", 1) for item in info["Config"]["Env"] if "=" in item)
        data_dir = Path(env.get("HUNTDECK_DATA_DIR", "/data"))
        if not data_dir.is_absolute():
            raise ValueError()
        # A bind or named volume can contain the data directory itself or a
        # parent of it. Never guess a different database when no mount matches.
        matches = []
        for mount in info["Mounts"]:
            destination = Path(mount["Destination"])
            if mount["Type"] not in ("bind", "volume"):
                continue
            try:
                suffix = data_dir.relative_to(destination)
            except ValueError:
                continue
            matches.append((len(destination.parts), mount, suffix))
        _, mount, suffix = max(matches, key=lambda item: item[0])
        database = Path(mount["Source"]) / suffix / "huntdeck.db"
        if not database.is_file():
            raise ValueError()
        return database, env.get("HUNTDECK_PASSWORD", "")
    except (ValueError, KeyError, IndexError, TypeError):
        raise GuardError("cannot locate the running container's database") from None


class LocalRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, origin):
        self.origin = origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if (parsed.scheme, parsed.netloc) != self.origin:
            raise GuardError("loopback authentication redirected elsewhere")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def api_client(base, password):
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise GuardError("the status URL must be an HTTP loopback origin")
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        LocalRedirect((parsed.scheme, parsed.netloc)),
    )
    if password:
        body = urllib.parse.urlencode({"password": password, "next": "/"}).encode()
        try:
            with opener.open(base + "/login", data=body, timeout=10) as response:
                if response.status != 200:
                    raise ValueError()
        except Exception:
            raise GuardError("loopback authentication failed") from None
    return opener


def verify_status(opener, base):
    try:
        with opener.open(base + "/api/v1/status", timeout=10) as response:
            if response.status != 200:
                raise ValueError()
            body = response.read(1024 * 1024 + 1)
        if len(body) > 1024 * 1024:
            raise ValueError()
        status = json.loads(body)
        if not isinstance(status, dict) or not isinstance(status.get("version"), str) or not status["version"] or not isinstance(status.get("last_polls"), list):
            raise ValueError()
        for run in status["last_polls"]:
            if not isinstance(run, dict) or "finished_at" not in run or (run["finished_at"] is not None and not isinstance(run["finished_at"], str)):
                raise ValueError()
    except Exception:
        raise GuardError("authenticated loopback status is unavailable or invalid") from None


def running_count(database, census_sql):
    try:
        # Do not use immutable=1: the running service writes to the WAL. A fresh
        # read-only connection sees current rows, including both independent
        # leases even when LatestRuns hides an older same-mode poll.
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=5)) as conn:
            row = conn.execute(census_sql).fetchone()
        if row is None or not isinstance(row[0], int) or row[0] < 0:
            raise ValueError()
        return row[0]
    except (OSError, ValueError, sqlite3.Error):
        raise GuardError("cannot read the complete active-poll census") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--census-sql", type=Path, default=Path(__file__).resolve().parent.parent / "internal/store/deploy_active_polls.sql")
    args = parser.parse_args()
    if args.timeout < 0:
        parser.error("timeout must be nonnegative")
    base = args.url.rstrip("/")
    try:
        try:
            census_sql = args.census_sql.read_text()
        except OSError:
            raise GuardError("the store-owned poll census query is unavailable") from None
        database, password = container_info()
        opener = api_client(base, password)
        deadline = time.monotonic() + args.timeout
        while True:
            verify_status(opener, base)
            count = running_count(database, census_sql)
            if count == 0:
                print("  polls idle (complete database census)", flush=True)
                return 0
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise GuardError("active polls did not finish before the deadline")
            print(f"  waiting for {count} active poll(s)", flush=True)
            time.sleep(min(5, remaining))
    except GuardError as error:
        print(f"  refusing to recreate HuntDeck: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
