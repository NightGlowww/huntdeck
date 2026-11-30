#!/usr/bin/env python3
"""Opt-in authentication transport test against a real hardened Docker container.

python3 -B scripts/auth-helper-container-test.py --image huntdeck:dev
Only a synthetic, network-none instance is started; no production data is used.
"""

import argparse
import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import time
import uuid

from auth_helper import AuthError, Docker, issue_session, read_session


def command(*args, check=True):
    result = subprocess.run(["docker", *args], capture_output=True, timeout=60)
    if check and result.returncode:
        raise RuntimeError("fixture Docker command failed; captured output suppressed")
    return result


class TamperedDocker(Docker):
    def __init__(self, container, tamper):
        super().__init__(["docker"], container)
        self.tamper, self.remote = tamper, None

    def run(self, *args, check=True):
        if args and args[0] == "cp":
            raise AssertionError("session transfer used Docker's archive API")
        if args[:4] == ("exec", self.container, "/huntdeck", "session") and "--to" in args:
            self.remote = args[args.index("--to") + 1]
            result = super().run(*args, check=check)
            changes = {
                "mode": 'chmod 644 -- "$1"',
                "symlink": 'mv -- "$1" "$1.saved"; ln -s "$1.saved" "$1"',
                "oversized": 'head -c 16385 /dev/zero > "$1"',
                "missing": 'rm -- "$1"',
            }
            if self.tamper in changes:
                super().run("exec", self.container, "sh", "-c", changes[self.tamper], "fixture-tamper", self.remote)
            return result
        if self.tamper == "read-error" and len(args) > 2 and args[-2] == "huntdeck-session-read":
            # A real failing exec, not a simulated CompletedProcess result.
            return super().run("exec", self.container, "sh", "-c", "exit 23", check=check)
        return super().run(*args, check=check)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--expect-archive-failure", action="store_true", help="also require reproduction of the old Docker archive transport failure")
    args = parser.parse_args()
    command("image", "inspect", args.image)  # Never pull or install implicitly.
    name = "huntdeck-auth-fixture-" + uuid.uuid4().hex[:12]
    created = False
    try:
        command("run", "--detach", "--name", name, "--network", "none", "--read-only",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65532:65532",
                "--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777", "--tmpfs", "/data:rw,nosuid,nodev,uid=65532,gid=65532,mode=0700",
                "--env", "HUNTDECK_PASSWORD=synthetic-container-fixture-password",
                "--env", "HUNTDECK_SEED_URL=off", args.image)
        created = True
        ready = False
        for _ in range(40):
            if command("exec", name, "/huntdeck", "healthcheck", check=False).returncode == 0:
                ready = True
                break
            time.sleep(0.25)
        if not ready:
            raise RuntimeError("synthetic instance did not become healthy")
        info = json.loads(command("inspect", name).stdout)[0]
        assert info["HostConfig"]["ReadonlyRootfs"] is True
        assert info["HostConfig"]["NetworkMode"] == "none"
        assert info["Config"]["User"] == "65532:65532"
        assert "ALL" in info["HostConfig"]["CapDrop"]
        assert any(item.startswith("no-new-privileges") for item in info["HostConfig"]["SecurityOpt"])
        assert "/tmp" in info["HostConfig"]["Tmpfs"] and "/data" in info["HostConfig"]["Tmpfs"]
        print("PASS real container: read-only rootfs, tmpfs, nonroot, cap-drop, no-new-privileges, network none")
        base = "http://127.0.0.1:8080"
        legacy_path = "/tmp/huntdeck-auth-archive-control.cookies"
        command("exec", name, "/huntdeck", "session", "--url", base, "--to", legacy_path)
        try:
            old = command("cp", name + ":" + legacy_path, "-", check=False)
            print(f"OBSERVED old Docker archive transfer: exit={old.returncode}, captured_bytes={len(old.stdout)}, stderr_bytes={len(old.stderr)}; contents suppressed")
            if args.expect_archive_failure:
                assert old.returncode != 0, "this engine did not reproduce the original archive failure"
        finally:
            command("exec", name, "/bin/rm", "--", legacy_path)
        with tempfile.TemporaryDirectory(prefix="huntdeck-container-auth-") as directory:
            for tamper in ("normal", "mode", "symlink", "oversized", "missing", "read-error"):
                docker = TamperedDocker(name, tamper)
                destination = Path(directory) / (tamper + ".cookies")
                captured = io.StringIO()
                failed = False
                with contextlib.redirect_stdout(captured), contextlib.redirect_stderr(captured):
                    try:
                        issue_session(base, destination, docker)
                    except AuthError:
                        failed = True
                assert captured.getvalue() == ""
                assert failed == (tamper != "normal")
                assert destination.exists() == (tamper == "normal")
                if tamper == "normal":
                    jar, required = read_session(destination, base)
                    assert required and destination.stat().st_mode & 0o777 == 0o600
                    # Do not print the value. A round-trip issuer/consumer check
                    # confirms the returned bytes are an actual signed session.
                    assert len(list(jar)) == 1 and next(iter(jar)).value.startswith("v1|")
                assert docker.remote is not None
                absent = command("exec", name, "sh", "-c", '[ ! -e "$1" ] && [ ! -L "$1" ]', "fixture-cleanup-check", docker.remote, check=False)
                assert absent.returncode == 0
                if tamper == "symlink":
                    command("exec", name, "/bin/rm", "--", docker.remote + ".saved")
                print(f"PASS real container/{tamper}: private host file {'created' if tamper == 'normal' else 'refused'}; remote file removed; no credential output")
        return 0
    finally:
        if created:
            command("rm", "--force", name, check=False)


if __name__ == "__main__":
    raise SystemExit(main())
