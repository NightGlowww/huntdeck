#!/usr/bin/env python3
"""Private cookie-file authentication for HuntDeck maintenance commands.

Normal operation asks the running container's read-only session command to mint
its existing access cookie. No password is read from .env or Docker metadata.
"""

import argparse
from contextlib import closing, contextmanager
import http.cookiejar
import io
import json
import os
from pathlib import Path
import stat
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid


class AuthError(Exception):
    pass


def container_value(docker, name, default=""):
    # Only deployment DataDir and the explicitly gated legacy access-password
    # read may use this. Match Source's NAME/NAME_FILE conflict and trim rules.
    if name not in ("HUNTDECK_DATA_DIR", "HUNTDECK_PASSWORD") or default not in ("", "/data"):
        raise AuthError("unsupported container bootstrap value")
    command = (
        f'if [ "${{{name}+x}}" = x ] && [ "${{{name}_FILE+x}}" = x ]; then exit 2; '
        f'elif [ "${{{name}_FILE+x}}" = x ]; then printf "file\\n"; cat -- "${{{name}_FILE}}"; '
        f'elif [ "${{{name}+x}}" = x ]; then printf "value\\n%s" "${{{name}}}"; '
        f'else printf "value\\n%s" "{default}"; fi'
    )
    try:
        raw = docker.run("exec", docker.container, "sh", "-c", command).stdout.decode()
        kind, value = raw.split("\n", 1)
        if kind not in ("file", "value"):
            raise ValueError()
        return value.strip() if kind == "file" else value
    except (ValueError, UnicodeError):
        raise AuthError("container bootstrap value is unreadable") from None


def origin(value):
    try:
        u = urllib.parse.urlsplit(value)
        if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.path not in ("", "/") or u.query or u.fragment:
            raise ValueError()
        if u.port is not None and not 1 <= u.port <= 65535:
            raise ValueError()
    except ValueError:
        raise AuthError("give an HTTP(S) origin without credentials or a path") from None
    return value.rstrip("/")


class Docker:
    def __init__(self, prefix, container):
        self.prefix, self.container = prefix, container

    def run(self, *args, check=True):
        try:
            # Compose belongs to this installation even when cron invokes a
            # script by absolute path from another working directory.
            result = subprocess.run([*self.prefix, *args], capture_output=True, timeout=30,
                                    cwd=Path(__file__).resolve().parent.parent)
        except (OSError, subprocess.SubprocessError):
            raise AuthError("cannot reach the current HuntDeck container") from None
        if check and result.returncode != 0:
            raise AuthError("the current container could not complete the authentication operation")
        return result

    @classmethod
    def current(cls, container=None):
        for prefix in (["docker"], ["sudo", "-n", "docker"]):
            candidate = cls(prefix, container)
            if container is None:
                try:
                    result = candidate.run("compose", "ps", "-q", "huntdeck", check=False)
                except AuthError:
                    continue
                ids = result.stdout.decode(errors="replace").split()
                if result.returncode != 0 or len(ids) != 1:
                    continue
                candidate.container = ids[0]
            try:
                result = candidate.run("inspect", "--format", "{{.State.Running}}", candidate.container, check=False)
            except AuthError:
                continue
            if result.returncode == 0 and result.stdout.strip() == b"true":
                return candidate
        raise AuthError("expected one accessible running HuntDeck container")

    def database_path(self):
        try:
            mounts = json.loads(self.run("inspect", "--format", "{{json .Mounts}}", self.container).stdout)
            # DataDir is a bootstrap path, not a functional setting or secret.
            data_dir = Path(container_value(self, "HUNTDECK_DATA_DIR", "/data"))
            if not data_dir.is_absolute():
                raise ValueError()
            matches = []
            for mount in mounts:
                if mount["Type"] not in ("bind", "volume"):
                    continue
                destination = Path(mount["Destination"])
                try:
                    suffix = data_dir.relative_to(destination)
                except ValueError:
                    continue
                matches.append((len(destination.parts), Path(mount["Source"]) / suffix / "huntdeck.db"))
            database = max(matches, key=lambda item: item[0])[1]
            if not database.is_file():
                raise ValueError()
            return database
        except (OSError, ValueError, KeyError, TypeError, UnicodeError):
            raise AuthError("cannot locate the current mounted database") from None


def private_bytes(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077 or info.st_size > 16384:
                raise ValueError()
            return handle.read(16385)
    except (OSError, ValueError):
        raise AuthError("cookie file must be a private regular file (mode 0600)") from None


class HostBoundPolicy(http.cookiejar.DefaultCookiePolicy):
    # Netscape's default policy rewrites single-label hosts as localhost.local.
    # These files explicitly bind one exact URL host, like browser host-only
    # cookies; do not broaden them to subdomains while fixing that convention.
    def domain_return_ok(self, domain, request):
        host = urllib.parse.urlsplit(request.get_full_url()).hostname
        return host is not None and host.lower() == domain.lower()

    def return_ok_domain(self, cookie, request):
        return self.domain_return_ok(cookie.domain, request)


def read_session(path, base):
    base = origin(base)
    target = urllib.parse.urlsplit(base)
    try:
        text = private_bytes(path).decode("utf-8")
        if not text.startswith("# Netscape HTTP Cookie File\n"):
            raise ValueError()
        required = None
        jar = http.cookiejar.CookieJar(policy=HostBoundPolicy())
        cookies = []
        for line in text.splitlines():
            if line.startswith("# HuntDeck-Auth-Required:"):
                if required is not None or line.rsplit(":", 1)[1].strip() not in ("yes", "no"):
                    raise ValueError()
                required = line.endswith(" yes")
                continue
            if not line or (line.startswith("#") and not line.startswith("#HttpOnly_")):
                continue
            fields = line.removeprefix("#HttpOnly_").split("\t")
            if len(fields) != 7:
                raise ValueError()
            domain, subdomains, path_value, secure, expiry, name, value = fields
            if domain.lower() != target.hostname.lower() or subdomains != "FALSE" or path_value != "/" or secure not in ("TRUE", "FALSE") or name != "hd_session" or not value or int(expiry) <= time.time():
                raise ValueError()
            if (secure == "TRUE") != (target.scheme == "https"):
                raise ValueError()
            cookie = http.cookiejar.Cookie(0, name, value, None, False, domain, False, False,
                                           "/", True, secure == "TRUE", int(expiry), False,
                                           None, None, {"HttpOnly": None}, False)
            cookies.append(cookie)
            jar.set_cookie(cookie)
        if required is None or len(cookies) != int(required):
            raise ValueError()
        return jar, required
    except (ValueError, UnicodeError):
        raise AuthError("cookie file is invalid, expired or belongs to another origin") from None


def write_private(path, body):
    created = False
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        if created:
            Path(path).unlink(missing_ok=True)
        raise AuthError("cannot create a new private cookie file") from None


def migration_state(database, allow_sudo=True):
    """Read core's marker contract; unavailable/corrupt never means legacy."""
    sql_dir = Path(__file__).resolve().parent.parent / "internal" / "store"
    try:
        schema_sql = (sql_dir / "appsettings_legacy_schema.sql").read_text()
        table_sql = (sql_dir / "appsettings_table.sql").read_text()
        status_sql = (sql_dir / "appsettings_status.sql").read_text()
        with closing(sqlite3.connect(Path(database).as_uri() + "?mode=ro", uri=True, timeout=5)) as conn:
            schema = conn.execute(schema_sql).fetchone()
            if schema is None or len(schema) != 2 or not isinstance(schema[0], int) or schema[0] < 1 or schema[1] not in (0, 1):
                raise ValueError()
            legacy_allowed = schema[1] == 1
            present = conn.execute(table_sql).fetchone()
            if present == (0,):
                if legacy_allowed:
                    return "pending"
                raise ValueError()
            if present != (1,):
                raise ValueError()
            state = conn.execute(status_sql).fetchone()
        if state is None or len(state) != 2 or not isinstance(state[1], int) or state[1] < 0:
            raise ValueError()
        if state[0] == "1":
            return "complete"
        if state == (None, 0) and legacy_allowed:
            return "pending"
        raise ValueError()
    except (OSError, ValueError, sqlite3.Error):
        # The data volume is normally private to the container's UID. A host
        # operator with the same noninteractive sudo access used for Docker may
        # ask this metadata-only reader; no decrypted values leave that process.
        if allow_sudo and os.geteuid() != 0 and not os.access(database, os.R_OK):
            try:
                result = subprocess.run(["sudo", "-n", sys.executable, str(Path(__file__).resolve()),
                                         "--migration-state", "--database", str(database)],
                                        capture_output=True, timeout=15)
                if result.returncode == 0 and result.stdout.strip() in (b"pending", b"complete"):
                    return result.stdout.decode().strip()
            except (OSError, subprocess.SubprocessError):
                pass
        raise AuthError("application settings migration state is unavailable or invalid") from None


def legacy_session(base, destination, docker):
    # The bridge exists solely for upgrading the pre-session binary. A broken
    # modern session command never enters it, even before initialization.
    database = docker.database_path()
    if migration_state(database) != "pending":
        raise AuthError("application settings are authoritative; legacy authentication is disabled")
    if urllib.parse.urlsplit(base).hostname != "127.0.0.1":
        raise AuthError("legacy upgrade authentication requires loopback")
    # This is the only password-environment read. It is gated by the explicit
    # pre-migration state, captured in memory and never printed or put in argv.
    password = container_value(docker, "HUNTDECK_PASSWORD")
    jar = http.cookiejar.CookieJar()
    opener = session_opener(jar, base)
    if password:
        try:
            body = urllib.parse.urlencode({"password": password, "next": "/"}).encode()
            with opener.open(base + "/login", data=body, timeout=10) as response:
                if response.status != 200:
                    raise ValueError()
        except Exception:
            raise AuthError("legacy upgrade authentication failed") from None
    if migration_state(database) != "pending":
        raise AuthError("configuration migrated during authentication; request a new local session")
    cookies = [cookie for cookie in jar if cookie.name == "hd_session"]
    if len(cookies) != int(bool(password)):
        raise AuthError("legacy service did not supply the expected session")
    target = urllib.parse.urlsplit(base)
    text = "# Netscape HTTP Cookie File\n# HuntDeck-Auth-Required: " + ("yes" if password else "no") + "\n"
    if cookies:
        cookie = cookies[0]
        if cookie.domain.lstrip(".").lower() != target.hostname.lower() or cookie.path != "/" or not cookie.expires:
            raise AuthError("legacy service supplied an invalid session")
        secure = "TRUE" if target.scheme == "https" else "FALSE"
        text += f"#HttpOnly_{target.hostname}\tFALSE\t/\t{secure}\t{cookie.expires}\thd_session\t{cookie.value}\n"
    write_private(destination, text.encode())
    try:
        verify_session(destination, base)
    except AuthError:
        Path(destination).unlink(missing_ok=True)
        raise


def issue_session(base, destination, docker):
    base = origin(base)
    capability = docker.run("exec", docker.container, "/huntdeck", "session", "--help", check=False)
    if capability.returncode != 0:
        # The historical CLI reports this exact dispatch error. A generic exit
        # 2 (bad flags, configuration failure, etc.) is not proof of old code.
        first_error = capability.stderr.splitlines()[0].strip() if capability.stderr else b""
        if capability.returncode != 2 or first_error != b'huntdeck: unknown command "session"':
            raise AuthError("the running binary cannot issue a local session")
        legacy_session(base, destination, docker)
        return
    remote = "/tmp/huntdeck-auth-" + uuid.uuid4().hex + ".cookies"
    issued = False
    local_created = False
    try:
        result = docker.run("exec", docker.container, "/huntdeck", "session", "--url", base, "--to", remote)
        issued = True
        if result.stdout:
            raise AuthError("the session command produced unexpected output")
        archive = docker.run("cp", docker.container + ":" + remote, "-").stdout
        if len(archive) > 131072:
            raise AuthError("unexpected session transfer")
        try:
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:*") as tar:
                entries = tar.getmembers()
                if len(entries) != 1 or not entries[0].isfile() or entries[0].size > 16384:
                    raise ValueError()
                with tar.extractfile(entries[0]) as source:
                    body = source.read(16385)
        except (tarfile.TarError, ValueError, OSError):
            raise AuthError("invalid session transfer") from None
        write_private(destination, body)
        local_created = True
        try:
            read_session(destination, base)
        except AuthError:
            Path(destination).unlink(missing_ok=True)
            local_created = False
            raise
    finally:
        try:
            removed = docker.run("exec", docker.container, "/bin/rm", "--", remote, check=False)
            removed_ok = removed.returncode == 0
        except AuthError:
            removed_ok = False
        if issued and not removed_ok:
            if local_created:
                Path(destination).unlink(missing_ok=True)
            raise AuthError("could not remove the container's temporary session file")


class SameOriginRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, base):
        parsed = urllib.parse.urlsplit(base)
        self.target = parsed.scheme, parsed.netloc

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if (parsed.scheme, parsed.netloc) != self.target:
            raise AuthError("authentication redirected to another origin")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def session_opener(jar, base):
    return urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                      urllib.request.HTTPCookieProcessor(jar), SameOriginRedirect(base))


def status_response(opener, base):
    try:
        with opener.open(base + "/api/v1/status", timeout=10) as response:
            body = response.read(1024 * 1024 + 1)
            if response.status != 200 or len(body) > 1024 * 1024:
                raise ValueError()
        payload = json.loads(body)
        if not isinstance(payload, dict) or not isinstance(payload.get("version"), str) or not payload["version"] or not isinstance(payload.get("last_polls"), list):
            raise ValueError()
        return 200
    except urllib.error.HTTPError as error:
        code = error.code
        error.close()
        if code == 401:
            return 401
        raise AuthError("status request did not answer successfully") from None
    except (OSError, ValueError):
        raise AuthError("status request did not answer with valid HuntDeck data") from None


def verify_session(path, base, wait=0):
    base = origin(base)
    jar, required = read_session(path, base)
    authenticated = session_opener(jar, base)
    anonymous = session_opener(http.cookiejar.CookieJar(), base)
    deadline = time.monotonic() + wait
    while True:
        bare = status_response(anonymous, base)
        accepted = status_response(authenticated, base) if required else bare
        if bare == (401 if required else 200) and accepted == 200:
            return authenticated, required
        if time.monotonic() >= deadline:
            raise AuthError("saved access settings are not active in the running service yet")
        time.sleep(min(0.5, max(0, deadline - time.monotonic())))


@contextmanager
def temporary_session(base, container=None, docker=None):
    with tempfile.TemporaryDirectory(prefix="huntdeck-auth-") as directory:
        path = Path(directory) / "session.cookies"
        issue_session(base, path, docker or Docker.current(container))
        yield path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--cookie-file", type=Path)
    parser.add_argument("--container")
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--wait", type=float, default=0)
    parser.add_argument("--migration-state", action="store_true")
    parser.add_argument("--database", type=Path)
    args = parser.parse_args()
    if args.migration_state:
        if args.database is None or args.out or args.cookie_file:
            parser.error("--migration-state requires only --database")
        try:
            print(migration_state(args.database, allow_sudo=False))
            return 0
        except AuthError as error:
            print(str(error), file=sys.stderr)
            return 1
    if (args.out is None) == (args.cookie_file is None) or args.wait < 0:
        parser.error("give exactly one of --out or --cookie-file, and a nonnegative wait")
    created = False
    try:
        path = args.cookie_file
        if args.out is not None:
            issue_session(args.url, args.out, Docker.current(args.container))
            path, created = args.out, True
        read_session(path, args.url)
        if args.verify:
            verify_session(path, args.url, args.wait)
        return 0
    except AuthError as error:
        if created:
            args.out.unlink(missing_ok=True)
        print("HuntDeck authentication: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
