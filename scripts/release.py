"""Publish one version of this fork through the tag's GitHub Actions workflow."""
import argparse
from datetime import date
import json
import re
import subprocess
import sys
import time


REPO = "NightGlowww/huntdeck"
VERSION = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def git(*args):
    return output("git", *args)


def api(path):
    return json.loads(output("gh", "api", f"repos/{REPO}/{path}"))


def number(tag):
    return tuple(map(int, VERSION.fullmatch(tag).groups()))


def release_notes(tag, commit):
    log = git("show", f"{commit}:CHANGELOG.md")
    sections = re.split(r"^## ", log, flags=re.M)
    releases = [s for s in sections if s.startswith(f"[{tag[1:]}] - ")]
    require(len(releases) == 1, f"Expected one dated CHANGELOG entry for {tag}")
    heading, _, body = releases[0].partition("\n")
    try:
        date.fromisoformat(heading.split(" - ", 1)[1])
    except ValueError:
        raise SystemExit(f"Invalid release date for {tag}") from None
    notes = body.strip()
    require(re.search(r"^- \S", notes, re.M), f"Empty CHANGELOG entry for {tag}")
    return notes


def remote_refs():
    refs = {}
    for line in git("ls-remote", "origin", "refs/heads/main", "refs/tags/v*").splitlines():
        value, name = line.split()
        refs[name] = value
    return refs


def verify_tag(tag, commit):
    ref = f"refs/tags/{tag}"
    require(git("cat-file", "-t", ref) == "tag", f"{tag} must be annotated")
    require(git("rev-parse", ref + "^{}") == commit, f"{tag} points to a different commit")


def check_remote(tag, commit, published=False, *, runner=False):
    refs = remote_refs()
    ref = f"refs/tags/{tag}"
    for name in refs:
        other = name.removeprefix("refs/tags/")
        if VERSION.fullmatch(other):
            require(number(other) <= number(tag), f"{other} is newer than {tag}")
    if published or ref in refs:
        # checkout@v4 may write the peeled commit into its local tag ref.
        # The origin must still publish both the annotation and the same commit.
        require(ref in refs and ref + "^{}" in refs, f"Remote {tag} must be annotated")
        require(refs[ref + "^{}"] == commit, f"Remote {tag} does not match {commit}")
        local = git("rev-parse", ref)
        require(local == refs[ref] or (runner and local == commit), f"Remote {tag} object differs")
    return refs["refs/heads/main"]


def verify_workflow_update(commit, head):
    if head == commit:
        return
    subprocess.run(["git", "merge-base", "--is-ancestor", commit, head], check=True)
    workflow_files = {".github/workflows/ci.yml", "scripts/release.py", "scripts/release_test.py",
                      "scripts/ci.py", "scripts/ci_test.py", "Makefile", "AGENTS.md", "README.md"}
    changed = git("diff", "--no-renames", "--name-only", commit, head).splitlines()
    require(all(path in workflow_files or path.startswith("docs/") for path in changed),
            "Application code changed after the requested tag")


def find_run(tag, commit, ref):
    path = f"actions/workflows/ci.yml/runs?event=workflow_dispatch&head_sha={commit}&per_page=100"
    for run in api(path)["workflow_runs"]:
        if run["head_branch"] != ref or run["head_sha"] != commit:
            continue
        if ref == "main" and run["display_title"] != f"Release {tag}":
            continue
        return run
    return None


def deploy(tag, commit, head):
    # A disconnected terminal can resume the same run without another restart.
    ref, workflow_sha = tag, commit
    run = find_run(tag, commit, ref)
    # A failed tag workflow cannot be edited in place. Use a verified
    # workflow-only revision to deploy the original tagged source.
    if head != commit and run and run.get("conclusion") == "failure":
        ref, workflow_sha = "main", head
        run = find_run(tag, workflow_sha, ref)
    if not run:
        args = ["gh", "workflow", "run", "ci.yml", "--repo", REPO, "--ref", ref,
                "-f", "skip_tests=true"]
        if ref == "main":
            args.extend(["-f", f"release_tag={tag}"])
        subprocess.run(args, check=True)
        for _ in range(20):
            time.sleep(3)
            run = find_run(tag, workflow_sha, ref)
            if run:
                break
        require(run, "Dispatch sent. Check Actions before trying another dispatch.")
    print(run["html_url"], flush=True)
    run_id = run["id"]
    if run["status"] != "completed":
        subprocess.run(["gh", "run", "watch", str(run_id), "--repo", REPO, "--compact",
                        "--interval", "5", "--exit-status"], check=True)
    result = api(f"actions/runs/{run_id}")
    require(result["head_sha"] == workflow_sha and result["head_branch"] == ref and
            result["conclusion"] == "success", "Deployment did not succeed on the requested tag")
    jobs = api(f"actions/runs/{run_id}/jobs")["jobs"]
    require(any(j["name"] == "deploy" and j["conclusion"] == "success" for j in jobs),
            "No successful deployment job. Check Actions before publishing.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", metavar="vX.Y.Z")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--tag-only", action="store_true", help="only prepare a local tag")
    mode.add_argument("--verify-ci", action="store_true", help="validate a checked-out tag on the runner")
    mode.add_argument("--resume", action="store_true", help="resume an already pushed release")
    mode.add_argument("--dry-run", action="store_true", help="check the proposed push without publishing")
    args = parser.parse_args()
    tag = args.version
    require(VERSION.fullmatch(tag), "Use a plain vX.Y.Z release version")
    ref = f"refs/tags/{tag}"
    head = git("rev-parse", "HEAD")
    require(not git("status", "--porcelain"), "Commit or stash local changes first")
    if args.verify_ci:
        require(git("rev-parse", "origin/main") == head, "Release workflow differs from origin/main")
        commit = git("rev-parse", ref + "^{commit}")
        require(check_remote(tag, commit, published=True, runner=True) == head,
                "Remote main advanced after checkout")
        verify_workflow_update(commit, head)
        release_notes(tag, commit)
        print(f"Verified {tag} at {commit}")
        return

    require(git("branch", "--show-current") == "main", "Run from main")
    commit = git("rev-parse", ref + "^{}") if args.resume else head
    notes = release_notes(tag, commit)
    print(f"{tag} -> {commit}", flush=True)
    exists = bool(git("tag", "--list", tag))
    if exists:
        verify_tag(tag, commit)
    if args.tag_only:
        if not exists:
            git("tag", "-a", tag, commit, "-m", f"Release {tag}")
        return

    remote = git("remote", "get-url", "--push", "origin").removesuffix(".git")
    require(remote in (f"git@github.com:{REPO}", f"https://github.com/{REPO}",
                       f"ssh://git@github.com/{REPO}"), "Unexpected origin for this fork")
    require(api("actions/workflows/ci.yml")["state"] == "active", "Enable the ci workflow first")
    main_sha = check_remote(tag, commit, published=args.resume)
    if args.resume:
        require(main_sha == head, "Update main before resuming")
        verify_workflow_update(commit, head)
    else:
        subprocess.run(["git", "merge-base", "--is-ancestor", main_sha, head], check=True)
        if args.dry_run:
            print("Would push main and the version tag atomically, deploy via Actions and publish notes.")
            return
        if not exists:
            git("tag", "-a", tag, commit, "-m", f"Release {tag}")
        subprocess.run(["git", "push", "--atomic", "--no-follow-tags", "origin",
                        f"{head}:refs/heads/main", f"{ref}:{ref}"], check=True)
        require(check_remote(tag, commit, published=True) == head, "Remote main changed during push")

    for release in api("releases?per_page=100"):
        if release["tag_name"] == tag:
            require(not release["draft"] and not release["prerelease"], "Review the existing draft or prerelease")
            print(release["html_url"])
            return
    deploy(tag, commit, head)
    check_remote(tag, commit, published=True)
    subprocess.run(["gh", "release", "create", tag, "--repo", REPO, "--verify-tag",
                    "--latest", "--title", tag, "--notes-file", "-"], input=notes+"\n", text=True, check=True)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
