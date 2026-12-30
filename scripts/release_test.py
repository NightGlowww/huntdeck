"""Exercise release boundaries against a disposable local origin and a fake GitHub CLI."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import release


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(root.name)
        cleanup = contextlib.ExitStack()
        self.addCleanup(cleanup.close)
        cleanup.enter_context(patch.dict(os.environ, {
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_ALLOW_PROTOCOL": "file", "GIT_TERMINAL_PROMPT": "0",
        }))
        self.git = release.git
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Release fixture")
        self.git("config", "user.email", "ci@example.com")
        self.git("init", "--bare", "-q", "upstream.git")
        self.git("remote", "add", "origin", "upstream.git")
        Path(".gitignore").write_text("upstream.git/\n")
        self.git("add", ".gitignore")
        self.git("commit", "-qm", "baseline")
        self.git("push", "-q", "origin", "main")
        Path("CHANGELOG.md").write_text(
            "## [1.0.1] - 2026-01-01\n\n### Fixed\n\n- Visible change\n\n## [1.0.0] - 2025-12-31\n\n- Old\n")
        self.git("add", "CHANGELOG.md")
        self.git("commit", "-qm", "release")
        self.sha = self.git("rev-parse", "HEAD")
        self.calls = []
        self.runs = []
        self.published = []
        self.outcome = "success"
        self.job = "success"
        cleanup.enter_context(patch.object(release, "git", self.local_git))
        cleanup.enter_context(patch.object(release, "api", self.api))
        cleanup.enter_context(patch.object(release.time, "sleep"))
        self.real_run = subprocess.run
        cleanup.enter_context(patch.object(subprocess, "run", self.command))
        cleanup.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def local_git(self, *args):
        if args == ("remote", "get-url", "--push", "origin"):
            return "https://github.com/" + release.REPO
        return self.git(*args)

    def command(self, cmd, **kwargs):
        if cmd[0] == "git":
            return self.real_run(cmd, **kwargs)
        self.assertEqual(cmd[0], "gh")
        self.calls.append(cmd[1])
        if cmd[1] == "workflow":
            self.assertEqual(cmd[-4:], ["--ref", "v1.0.1", "-f", "skip_tests=true"])
            self.assertEqual(self.git("rev-parse", "origin/main"), self.sha)
            self.assertIn("refs/tags/v1.0.1^{}", release.remote_refs())
            self.runs.append(dict(head_sha=self.sha, head_branch="v1.0.1", id=10,
                                  html_url="https://example.com/run", status="completed"))
        elif cmd[1] == "release":
            self.assertIn("--verify-tag", cmd)
            self.assertEqual(kwargs["input"], "### Fixed\n\n- Visible change\n")
            self.published.append(dict(tag_name="v1.0.1", draft=False, prerelease=False,
                                       html_url="https://example.com/release"))
        else:
            self.fail("Unexpected operation")

    def api(self, path):
        if path == "actions/workflows/ci.yml":
            return {"state": "active"}
        if path.startswith("actions/workflows/ci.yml/runs?"):
            return {"workflow_runs": self.runs}
        if path == "actions/runs/10":
            return dict(self.runs[0], conclusion=self.outcome)
        if path == "actions/runs/10/jobs":
            return {"jobs": [dict(name="deploy", conclusion=self.job)]}
        if path.startswith("releases?"):
            return self.published
        self.fail(path)

    def invoke(self, *options):
        with patch.object(sys, "argv", ["release.py", "v1.0.1", *options]):
            release.main()

    def test_atomic_release_then_repeat(self):
        self.invoke("--dry-run")
        self.assertEqual(self.git("tag"), "")
        self.invoke()
        self.invoke("--verify-ci")
        self.invoke()
        self.assertEqual(self.calls, ["workflow", "release"])

    def test_failed_or_skipped_deploy_never_publishes(self):
        self.outcome = "failure"
        with self.assertRaisesRegex(SystemExit, "did not succeed"):
            self.invoke()
        self.outcome, self.job = "success", "skipped"
        with self.assertRaisesRegex(SystemExit, "No successful deployment"):
            self.invoke("--resume")
        self.job = "success"
        self.invoke("--resume")
        self.assertEqual(self.calls, ["workflow", "release"])

    def test_tag_conflict_stops_before_branch_push(self):
        self.git("tag", "-a", "v1.0.1", "HEAD^", "-m", "different release")
        self.git("push", "-q", "origin", "refs/tags/v1.0.1")
        self.git("tag", "-d", "v1.0.1")
        with self.assertRaisesRegex(SystemExit, "does not match"):
            self.invoke()
        self.assertNotEqual(self.git("rev-parse", "origin/main"), self.sha)
        self.assertEqual(self.calls, [])

    def test_resume_after_workflow_only_commit(self):
        self.outcome = "failure"
        with self.assertRaises(SystemExit):
            self.invoke()
        self.git("commit", "--allow-empty", "-qm", "process update")
        self.git("push", "-q", "origin", "main")
        self.outcome = "success"
        self.invoke("--resume")
        self.assertEqual(self.calls, ["workflow", "release"])

    def test_ci_ref_resolved_to_commit_by_checkout(self):
        self.invoke()
        # actions/checkout can end with +<sha>:refs/tags/<tag>. This
        # changes the runner's ref but leaves the remote tag annotated.
        self.git("update-ref", "refs/tags/v1.0.1", self.sha)
        self.assertEqual(self.git("cat-file", "-t", "refs/tags/v1.0.1"), "commit")
        self.invoke("--verify-ci")
        self.git("update-ref", "refs/tags/v1.0.1", "HEAD^")
        with self.assertRaisesRegex(SystemExit, "match"):
            self.invoke("--verify-ci")

    def test_ci_rejects_a_lightweight_origin_tag(self):
        self.invoke("--tag-only")
        self.git("push", "-q", "origin", "main", self.sha + ":refs/tags/v1.0.1")
        with self.assertRaisesRegex(SystemExit, "annotated"):
            self.invoke("--verify-ci")

    def test_workflow_repair_respects_tagged_runtime(self):
        self.invoke()
        Path("scripts").mkdir()
        Path("scripts/release.py").write_text("# workflow fix")
        self.git("add", "scripts/release.py")
        self.git("commit", "-qm", "workflow fix")
        self.git("push", "-q", "origin", "main")
        self.invoke("--verify-ci")
        Path("runtime.go").write_text("package main")
        self.git("add", "runtime.go")
        self.git("commit", "-qm", "different code")
        self.git("push", "-q", "origin", "main")
        with self.assertRaisesRegex(SystemExit, "changed"):
            self.invoke("--verify-ci")

    def test_verify_ci_rejects_a_different_main(self):
        self.invoke("--tag-only")
        with self.assertRaisesRegex(SystemExit, "origin/main"):
            self.invoke("--verify-ci")
        self.assertEqual(self.calls, [])

    def test_newer_tag_prevents_redeploy(self):
        self.git("tag", "-a", "v1.0.10", "-m", "later")
        self.git("push", "-q", "origin", "refs/tags/v1.0.10")
        with self.assertRaisesRegex(SystemExit, "newer"):
            self.invoke()
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
