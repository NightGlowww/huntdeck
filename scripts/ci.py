"""Select checks for a main push. Run from the repository root."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import subprocess


WEB = "./internal/web"
TEMPLATE_CHECKS = {
    "TestNoTemplateTextOutsideDefine", "TestNoTemplateSyntaxInsideT",
    "TestTemplatesAreTranslated", "TestNoInlineStylesInTemplates",
    "TestPagesRenderAndEscape", "TestAllTemplateSpriteIconsExistAndSidebarDistinct",
}
DEPLOY_CHECKS = {
    "scripts/deploy.sh", "scripts/deploy-idle.py", "scripts/deploy-idle-gate.py",
    "scripts/auth_helper.py", "internal/store/deploy_active_polls.sql",
    "internal/store/appsettings_legacy_schema.sql", "internal/store/appsettings_status.sql",
    "internal/store/appsettings_table.sql",
}
CI_ONLY = {
    "scripts/ci.py", "scripts/ci_test.py", "scripts/release.py", "scripts/release_test.py",
    "scripts/deploy.sh",
    "scripts/deploy-idle-gate.py", "scripts/gates.sh", "scripts/i18n-lint.py",
    "scripts/auth_helper_test.py", "scripts/auth-helper-container-test.py",
    "scripts/restore-drill.sh", "scripts/i18n-audit-baseline.json",
    "Makefile", ".golangci.yml", ".gitignore", "LICENSE",
}


def changed_files(base):
    # Include both sides of renames, even when a source file moves to testdata.
    if not base or not base.strip("0"):
        return None
    if subprocess.run(["git", "cat-file", "-e", f"{base}^{{commit}}"], stderr=subprocess.DEVNULL).returncode:
        return None
    raw = subprocess.check_output(["git", "diff", "--no-renames", "--name-only", "-z", base, "HEAD"])
    return set(os.fsdecode(raw).split("\0")) - {""}


def local_web_tests(path):
    # Only narrow files made up entirely of ordinary test functions. A helper,
    # fixture, TestMain, deletion or unrecognised declaration gets the full suite.
    if not path.is_file():
        return set()
    source = path.read_text()
    if re.search(r"^(?:type\b|var\b|const\b|func\b(?! Test[A-Z0-9_]\w*\()|func TestMain\b|//go:build)", source, re.M):
        return set()
    return set(re.findall(r"^func (Test[A-Z0-9_]\w*)\(", source, re.M))


@dataclass
class Checks:
    packages: set = field(default_factory=set)
    web: set = field(default_factory=set)
    full_web: bool = False
    all_packages: bool = False
    deploy: bool = False
    i18n: bool = False
    gate: bool = False
    ci_test: bool = False

    def commands(self):
        packages = sorted(self.packages)
        if self.all_packages:
            packages = [p for p in subprocess.check_output(["go", "list", "./..."], text=True).splitlines()
                        if not p.endswith("/internal/web")]
        # go test runs vet before executing the tests. Ask for the full vet
        # set once for the packages being checked, including their tests.
        go = ["go", "test", "-vet=all", "-timeout", "10m"]
        if packages:
            yield go + packages
        if self.full_web:
            for shard in ("^Test[A-G]", "^Test[H-P]", "^Test[^A-P]"):
                yield go + ["-run", shard, WEB]
        elif self.web:
            yield go + ["-run", "^(" + "|".join(sorted(self.web)) + ")$", WEB]


def select_web(checks, name):
    path = Path(name)
    if name.endswith("_test.go"):
        tests = local_web_tests(path)
        checks.full_web |= not tests
        checks.web.update(tests)
    elif name.startswith("internal/web/templates/"):
        checks.i18n = True
        checks.web.update(TEMPLATE_CHECKS)
        if path.name in {"queue.html", "targets.html"}:
            checks.web.add("TestListUXGuards")
        if path.name == "settings.html":
            checks.web.add("TestSettingsUX")
        if path.name == "layout.html":
            checks.web.add("TestNavGroupStylesAndMarkup")
    elif name.startswith("internal/web/static/"):
        if name.endswith(".css"):
            checks.web.update({"TestStylesheetsBalance", "TestResponsiveRulesAreNotOverridden"})
            if path.name == "00-theme.css":
                checks.web.update({"TestPaletteContrast", "TestPalettesDefined"})
        else:
            checks.web.update({"TestScriptMessagesCovered", "TestListUXGuards"})
    elif path.name in {"openapi.json", "openapi.zh.json"}:
        checks.web.update({"TestOpenAPIDocumentsEveryRoute", "TestOpenAPIValuesMatchCode",
                           "TestAPIRoutesAreDeclaredOnce", "TestAPIResponsesFitSchemas"})
    else:
        checks.full_web = True


def select(files, release=False):
    if files is None:
        # Never guess HEAD^ for a missing multi-commit push base.
        return Checks(all_packages=True, full_web=True, deploy=True, i18n=True, gate=True, ci_test=True)
    ci_files = {"scripts/ci.py", "scripts/ci_test.py", "scripts/release.py",
                "scripts/release_test.py", ".github/workflows/ci.yml"}
    checks = Checks(deploy=release, gate=bool(files & DEPLOY_CHECKS), ci_test=bool(files & ci_files))
    if files & {"go.mod", "go.sum"}:
        checks.all_packages = True
        checks.web.update(TEMPLATE_CHECKS | {"TestPaletteContrast", "TestAPIRoutesAreDeclaredOnce",
                                             "TestReportsStandingAndRefresh"})
    for name in files:
        path = Path(name)
        if name.startswith(("docs/", ".github/", "analysis/")) or (path.parent == Path(".") and path.suffix == ".md"):
            continue
        if name == "scripts/i18n-lint.py":
            checks.i18n = True
        if name in CI_ONLY or (name.startswith("scripts/") and name.endswith(".mjs")):
            continue
        if name.startswith("internal/huntmail/setup/bundle/"):
            checks.deploy = True
            checks.packages.add("./internal/huntmail/setup")
            continue
        if "/testdata/" in name and not name.startswith("internal/web/static/"):
            owner = name.split("/testdata/", 1)[0]
            if owner == "internal/web":
                checks.full_web = True
            else:
                checks.packages.add("./" + owner)
            continue
        checks.deploy |= not name.endswith("_test.go")
        if name.startswith("internal/web/"):
            select_web(checks, name)
        elif name.startswith("internal/db/migrations/"):
            checks.packages.update({"./internal/db", "./internal/store"})
        elif name.startswith("internal/i18n/"):
            checks.packages.add("./internal/i18n")
            if name.startswith("internal/i18n/catalog/js/"):
                checks.web.add("TestScriptMessagesCovered")
            elif name.endswith(".json"):
                checks.web.update({"TestTemplatesAreTranslated", "TestNoTemplateSyntaxInsideT"})
        elif name.startswith(("cmd/", "internal/")) and name.endswith(".go"):
            if any(path.parent.glob("*.go")):
                checks.packages.add("./" + str(path.parent))
            else:
                checks.all_packages = True
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default=os.environ.get("BEFORE"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    tag = os.environ.get("GITHUB_REF_TYPE") == "tag"
    manual = os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
    base = args.base
    if tag:
        base = subprocess.run(["git", "describe", "--tags", "--abbrev=0", "--match", "v*", "HEAD^"],
                              text=True, capture_output=True).stdout.strip()
    plan = select(changed_files(base), release=tag or manual)
    outputs = {k: str(getattr(plan, k)).lower() for k in ("deploy", "i18n", "gate", "ci_test")}
    print(" ".join(f"{k}={v}" for k, v in outputs.items()))
    commands = list(plan.commands())
    for command in commands:
        print(" ".join(command), flush=True)
    if args.dry_run:
        return
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            for key, value in outputs.items():
                print(f"{key}={value}", file=out)
    with ThreadPoolExecutor(max_workers=4) as pool:
        codes = list(pool.map(subprocess.call, commands))
    if any(codes):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
