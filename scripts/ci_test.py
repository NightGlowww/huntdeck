"""Regression cases for the push workflow, without a runner or a deployment."""
from pathlib import Path
import re
import unittest

import ci


class ScopeTest(unittest.TestCase):
    def test_runner_and_test_changes_do_not_redeploy(self):
        plan = ci.select({".github/workflows/ci.yml", "scripts/deploy.sh", "docs/deploy.md"})
        self.assertTrue(plan.gate and plan.ci_test)
        self.assertFalse(plan.deploy)
        self.assertEqual(list(plan.commands()), [])
        self.assertFalse(ci.select({"internal/store/rankingsnapshots_test.go"}).deploy)
        self.assertFalse(ci.select({"scripts/ui-audit.mjs"}).deploy)
        self.assertTrue(ci.select({"scripts/smoke.sh"}).deploy)
        self.assertTrue(ci.select({"scripts/deploy.sh"}, release=True).deploy)

    def test_mix_of_tests_template_and_migration(self):
        paths = {"internal/web/queuefault_test.go", "internal/web/queuepage_test.go",
                 "internal/web/templates/queue.html", "internal/db/migrations/0102_queue_score_sources.sql"}
        plan = ci.select(paths)
        self.assertTrue(plan.deploy and plan.i18n)
        self.assertEqual(plan.packages, {"./internal/db", "./internal/store"})
        commands = [cmd for cmd in plan.commands() if cmd[-1] == ci.WEB]
        self.assertEqual(len(commands), 1)
        pattern = commands[0][commands[0].index("-run") + 1]
        for name in ("TestQueueSaysWhenItsCountsCannotBeRead", "TestQueueComparisonProgress",
                     "TestNoTemplateTextOutsideDefine", "TestTemplatesAreTranslated", "TestListUXGuards"):
            self.assertRegex(name, pattern)
        self.assertNotRegex("TestMailSetupAbsent", pattern)

    def test_shared_or_missing_web_code_cannot_narrow_the_suite(self):
        for file in ("server.go", "auth.go", "env_test.go", "settings_ux_test.go", "deleted_test.go"):
            with self.subTest(file=file):
                plan = ci.select({"internal/web/" + file, "internal/web/templates/queue.html"})
                self.assertTrue(plan.full_web)
        mixed = ci.select({"go.mod", "internal/web/auth.go", "scripts/deploy-idle.py"})
        self.assertTrue(mixed.all_packages and mixed.full_web and mixed.gate and mixed.deploy)
        self.assertTrue(ci.select(None).full_web)

    def test_assets_select_real_checks(self):
        tests = set()
        for file in Path("internal/web").glob("*_test.go"):
            tests.update(re.findall(r"^func (Test\w+)\(", file.read_text(), re.M))
        for asset, guard in (("static/css/00-theme.css", "TestPaletteContrast"),
                             ("static/app.js", "TestScriptMessagesCovered"),
                             ("templates/queue.html", "TestPagesRenderAndEscape"),
                             ("openapi.zh.json", "TestAPIResponsesFitSchemas")):
            with self.subTest(asset=asset):
                plan = ci.select({"internal/web/" + asset})
                self.assertIn(guard, plan.web)
                self.assertFalse(plan.web - tests)
                self.assertTrue(plan.deploy)

    def test_fixture_vs_embedded_files(self):
        fixture = ci.select({"internal/platform/bugcrowd/testdata/activities_2.json"})
        self.assertEqual(fixture.packages, {"./internal/platform/bugcrowd"})
        self.assertFalse(fixture.deploy)
        self.assertTrue(ci.select({"internal/huntmail/setup/bundle/index.js"}).deploy)
        self.assertTrue(ci.select({"internal/store/appsettings_status.sql"}).gate)


if __name__ == "__main__":
    unittest.main()
