#!/usr/bin/env python3
"""Fail closed before recreating an existing HuntDeck container.

Run on the deployment host with permission to inspect Docker and read its data
volume. Credentials and HTTP responses stay in memory; only a poll count leaves
the process. No database writes, migrations, polling or external HTTP requests.
"""

import argparse
from contextlib import closing
import sqlite3
import sys
import time
import urllib.parse
from pathlib import Path

from auth_helper import AuthError, Docker, temporary_session, verify_session


class GuardError(Exception):
    pass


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
        parsed = urllib.parse.urlsplit(base)
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
            raise GuardError("the deployment status URL must be an HTTP loopback origin")
        try:
            census_sql = args.census_sql.read_text()
        except OSError:
            raise GuardError("the store-owned poll census query is unavailable") from None
        docker = Docker.current()
        database = docker.database_path()
        with temporary_session(base, docker=docker) as cookie_file:
            deadline = time.monotonic() + args.timeout
            while True:
                verify_session(cookie_file, base)
                count = running_count(database, census_sql)
                if count == 0:
                    print("  polls idle (complete database census)", flush=True)
                    return 0
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise GuardError("active polls did not finish before the deadline")
                print(f"  waiting for {count} active poll(s)", flush=True)
                time.sleep(min(5, remaining))
    except (GuardError, AuthError) as error:
        print(f"  refusing to recreate HuntDeck: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
