"""Turn the weekly scan of the published image into one GitHub issue.

Reads, from ``--reports``, one Trivy JSON report per platform
(``linux-amd64.json`` and ``linux-arm64.json``) for ``--image`` at ``--digest``,
and Trivy's own account of its vulnerability database (``trivy-version.json``):

- findings with a fix, no open issue: open one, assigned to the owner;
- the same findings as last time: no comment, so no notification;
- different findings, or another release: comment, then update the issue;
- nothing with a fix: write nothing. The scan cannot see deployments, so the
  maintainer closes the issue after upgrading them (ADR 0006).

The script exits non-zero, before any write, unless the reports are complete,
the database is recent and the release is still the latest one. Findings do not
make it exit non-zero: that is for a check that did not work.

The reports are untrusted: they hold names and versions taken from the image.
They reach Markdown only through ``cell``, and are never printed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ARCHITECTURES = ("amd64", "arm64")
# What a complete scan of this image covers. Trivy finds nothing in an operating
# system it has no advisories for, so change this together with the base image.
COVERED = {("os-pkgs", "wolfi"), ("lang-pkgs", "python-pkg")}
MAX_DATABASE_AGE = timedelta(days=3)
MAX_CLOCK_SKEW = timedelta(minutes=10)
BOT = "github-actions[bot]"
TITLE = "The published image has HIGH or CRITICAL vulnerabilities with fixes available"
# The first line of the description, with a fingerprint of the findings.
MARKER = re.compile(r"<!-- published-image-scan fingerprint=([0-9a-f]{64}) -->\r?\n")
# GitHub rejects a body over 65,536 characters. These limits keep it well below.
MAX_CELL = 60
MAX_ROWS = 100
PAGE_SIZE = 100


class ScanError(Exception):
    """The check did not work: write nothing and call nothing clean."""


def require(condition: object, problem: str) -> None:
    if not condition:
        raise ScanError(problem)


@dataclass(frozen=True, order=True)
class Finding:
    """One vulnerability in one package, with the platforms it was found on."""

    severity: str
    vulnerability: str
    package: str
    installed: str
    fixed_in: str
    platforms: tuple[str, ...] = ()


@dataclass(frozen=True)
class Scan:
    """What was scanned and what was found."""

    release: str
    reference: str
    fixable: list[Finding]
    unfixed: list[Finding]


def _objects(value: object, name: str) -> list[dict[str, Any]]:
    """``value`` if it is a non-empty list of objects. Trivy omits empty lists."""
    if not (isinstance(value, list) and value and all(isinstance(item, dict) for item in value)):
        message = f"malformed report: {name} is not a list of objects"
        raise ScanError(message)
    return value


def _text(entry: dict[str, Any], key: str) -> str:
    value = entry.get(key)
    if not (isinstance(value, str) and value.strip()):
        message = f"malformed report: an entry has no {key}"
        raise ScanError(message)
    return value


def _finding(entry: dict[str, Any]) -> Finding:
    severity = _text(entry, "Severity")
    require(severity in {"CRITICAL", "HIGH"}, "malformed report: unexpected Severity")
    fixed_in = _text(entry, "FixedVersion") if "FixedVersion" in entry else ""
    # Trivy's --ignore-unfixed, which scan-image uses, goes by Status alone.
    is_fixed = _text(entry, "Status") == "fixed"
    require(is_fixed == bool(fixed_in), "malformed report: Status contradicts FixedVersion")
    return Finding(
        severity=severity,
        vulnerability=_text(entry, "VulnerabilityID"),
        package=_text(entry, "PkgName"),
        installed=_text(entry, "InstalledVersion"),
        fixed_in=fixed_in,
    )


def read_report(report: Any, reference: str, arch: str) -> set[Finding]:  # noqa: ANN401  # JSON
    """The findings in ``report``, once it proves that it covers the platform."""
    metadata = report["Metadata"]
    actual = (
        report["SchemaVersion"],
        report["ArtifactName"],
        metadata["ImageConfig"]["os"],
        metadata["ImageConfig"]["architecture"],
        metadata["OS"]["Family"],
    )
    require(
        actual == (2, reference, "linux", arch, "wolfi"), "not a report for this image and platform"
    )
    covered = set()
    findings = set()
    for result in _objects(report["Results"], "Results"):
        for package in _objects(result["Packages"], "Packages"):
            _text(package, "Name")
            _text(package, "Version")
        covered.add((result["Class"], result["Type"]))
        if "Vulnerabilities" in result:
            findings |= set(map(_finding, _objects(result["Vulnerabilities"], "Vulnerabilities")))
    require(covered >= COVERED, "the report does not cover both Wolfi and Python packages")
    return findings


def load_scan(reports: Path, image: str, digest: str, release: str) -> Scan:
    """Read every platform's report and check the database behind them."""
    reference = f"{image}@{digest}"
    platforms: dict[Finding, tuple[str, ...]] = {}
    source = "trivy-version.json"
    try:
        version = json.loads((reports / source).read_text(encoding="utf-8"))
        updated = datetime.fromisoformat(version["VulnerabilityDB"]["UpdatedAt"])
        age = datetime.now(UTC) - updated
        require(
            -MAX_CLOCK_SKEW <= age <= MAX_DATABASE_AGE, "the vulnerability database is not recent"
        )
        for arch in ARCHITECTURES:
            source = f"linux-{arch}.json"
            report = json.loads((reports / source).read_text(encoding="utf-8"))
            for finding in read_report(report, reference, arch):
                platforms[finding] = (*platforms.get(finding, ()), arch)
    except ScanError as error:
        message = f"{source}: {error}"
        raise ScanError(message) from error
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        message = f"{source}: missing or malformed ({type(error).__name__})"
        raise ScanError(message) from error
    findings = sorted(replace(finding, platforms=found) for finding, found in platforms.items())
    return Scan(
        release=release,
        reference=reference,
        fixable=[f for f in findings if f.fixed_in],
        unfixed=[f for f in findings if not f.fixed_in],
    )


def cell(value: str) -> str:
    """``value`` as inert, bounded Markdown: allowed characters only, in a code span.

    Without backticks, pipes or line breaks it cannot leave the code span or the
    table cell, and GitHub renders no mention, link or HTML inside a code span.
    """
    text = re.sub(r"[^A-Za-z0-9 ._+:~,/=-]", "?", value).strip()
    if len(text) > MAX_CELL:
        text = text[: MAX_CELL - 3] + "..."
    return f"`{text}`" if text else "-"


def table(findings: list[Finding]) -> str:
    """A Markdown table of at most ``MAX_ROWS`` findings."""
    lines = [
        "| Severity | ID | Package | Installed | Fixed in | Platforms |",
        "|---|---|---|---|---|---|",
    ]
    lines.extend(
        f"| {f.severity} | {cell(f.vulnerability)} | {cell(f.package)} | {cell(f.installed)} "
        f"| {cell(f.fixed_in)} | {', '.join(f.platforms)} |"
        for f in findings[:MAX_ROWS]
    )
    if len(findings) > MAX_ROWS:
        lines += ["", f"{len(findings) - MAX_ROWS} more rows are not shown."]
    return "\n".join(lines)


def count(findings: list[Finding]) -> str:
    """For example "2 vulnerability ID(s) in 5 package(s)"."""
    vulnerabilities = len({f.vulnerability for f in findings})
    return (
        f"{vulnerabilities} vulnerability ID(s) in {len({f.package for f in findings})} package(s)"
    )


def describe(scan: Scan, repository_url: str) -> str:
    """The findings and what to do about them, in Markdown."""
    parts = [f"- Release: `{scan.release}`\n- Image: `{scan.reference}`"]
    if scan.fixable:
        guide = f"{repository_url}/blob/main/RELEASING.md"
        guide += "#when-the-published-image-has-vulnerabilities"
        parts += [
            (
                f"Rated HIGH or CRITICAL, with a fix available: {count(scan.fixable)}. Everyone "
                "running this release has these packages until they upgrade."
            ),
            table(scan.fixable),
            "## What to do",
            (
                f"1. Publish a new patch release, following [RELEASING.md]({guide}). The release "
                "build installs current system packages, which brings in their fixes. A Python "
                "package needs its version raised in `uv.lock` first.\n"
                "2. Upgrade every deployment to the new release.\n"
                "3. Close this issue. The scan sees only the published image, not deployments, so "
                "it never closes the issue itself. If you close it while the published image still "
                "has findings, the next weekly scan opens a new one."
            ),
        ]
    else:
        parts.append("No HIGH or CRITICAL vulnerabilities with a fix available.")
    if scan.unfixed:
        parts += ["## No fix yet (for information)", table(scan.unfixed)]
    return "\n\n".join(parts)


class GitHub:
    """The REST API of one repository."""

    def __init__(self, api_url: str, repository: str, token: str) -> None:
        self._base = f"{api_url}/repos/{repository}"
        self._token = token

    def call(self, method: str, path: str, data: dict[str, Any] | None = None) -> Any:  # noqa: ANN401  # JSON
        request = urllib.request.Request(  # noqa: S310  # the URL comes from the runner
            self._base + path,
            method=method,
            data=None if data is None else json.dumps(data).encode(),
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
                return json.load(response)
        except urllib.error.HTTPError as error:
            error.close()
            message = f"GitHub answered {error.code} to {method} {path}"
            raise ScanError(message) from error
        except (OSError, ValueError) as error:
            message = f"{method} {path} failed ({type(error).__name__})"
            raise ScanError(message) from error

    def scan_issues(self) -> list[dict[str, Any]]:
        """This workflow's open issues, newest first. There should be at most one."""
        found: list[dict[str, Any]] = []
        page = 1
        while True:
            query = f"state=open&creator=github-actions%5Bbot%5D&per_page={PAGE_SIZE}&page={page}"
            issues = self.call("GET", f"/issues?{query}")
            found.extend(
                issue
                for issue in issues
                if (issue["user"]["login"], issue["user"]["type"]) == (BOT, "Bot")
                and "pull_request" not in issue
                and issue["title"] == TITLE
                and MARKER.match(issue["body"] or "")
            )
            if len(issues) < PAGE_SIZE:
                return sorted(found, key=lambda issue: -issue["number"])
            page += 1

    def ensure_assigned(self, issue: dict[str, Any], owner: str) -> None:
        """Assign ``owner``: it is what notifies them, and GitHub can drop it silently."""
        path = f"/issues/{issue['number']}/assignees"
        if not _is_assigned(issue, owner):
            issue = self.call("POST", path, {"assignees": [owner]})
            require(_is_assigned(issue, owner), "the issue could not be assigned to the owner")


def _is_assigned(issue: dict[str, Any], owner: str) -> bool:
    return any(user["login"].lower() == owner.lower() for user in issue["assignees"])


def sync_issue(scan: Scan, github: GitHub, owner: str, repository_url: str) -> str:
    """Tell the maintainer about fixable findings, and say what was done."""
    latest = github.call("GET", "/releases/latest")["tag_name"]
    require(latest == scan.release, f"{scan.release} is no longer the latest release; scan again")
    issues = github.scan_issues()
    numbers = [f"#{issue['number']}" for issue in issues]
    if not scan.fixable:
        if not issues:
            return "No issue is open."
        return f"Still open: {', '.join(numbers)}. Close once every deployment is upgraded."

    # Unfixed findings are left out: a change in them notifies nobody.
    rows = [[*vars(f).values()] for f in scan.fixable]
    content = json.dumps([scan.release, scan.reference, rows])
    fingerprint = hashlib.sha256(content.encode()).hexdigest()
    description = describe(scan, repository_url)
    body = f"<!-- published-image-scan fingerprint={fingerprint} -->\n{description}"
    if not issues:
        issue = github.call("POST", "/issues", {"title": TITLE, "body": body, "assignees": [owner]})
        github.ensure_assigned(issue, owner)
        return f"Opened #{issue['number']}."

    issue = issues[0]
    path = f"/issues/{issue['number']}"
    github.ensure_assigned(issue, owner)
    marker = MARKER.match(issue["body"])
    changed = marker is None or marker[1] != fingerprint
    if changed:
        # Before the update that records the fingerprint: if the run fails in
        # between, the next one repeats the comment instead of never sending it.
        news = f"The release or its findings have changed.\n\n{description}"
        github.call("POST", f"{path}/comments", {"body": news})
    # Editing the description notifies nobody. GitHub may store line breaks as CRLF.
    if issue["body"].replace("\r\n", "\n").strip() != body.strip():
        github.call("PATCH", path, {"body": body})
    outcome = f"{'Updated' if changed else 'No change to'} {numbers[0]}."
    return f"{outcome} Also open: {', '.join(numbers[1:])}." if numbers[1:] else outcome


def main() -> None:
    parser = argparse.ArgumentParser(description="Report the published image's scan in an issue.")
    parser.add_argument("--reports", type=Path, required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--digest", required=True)
    parser.add_argument("--release", required=True)
    args = parser.parse_args()
    repository = os.environ["GITHUB_REPOSITORY"]
    repository_url = f"{os.environ['GITHUB_SERVER_URL']}/{repository}"
    github = GitHub(os.environ["GITHUB_API_URL"], repository, os.environ["GITHUB_TOKEN"])
    try:
        scan = load_scan(args.reports, args.image, args.digest, args.release)
        outcome = sync_issue(scan, github, os.environ["GITHUB_REPOSITORY_OWNER"], repository_url)
    except ScanError as error:
        sys.stdout.write(f"::error::{error}\n")
        raise SystemExit(1) from error

    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as file:
        file.write(f"## Published image\n\n{outcome}\n\n{describe(scan, repository_url)}\n")
    sys.stdout.write(
        f"{'::warning::' if scan.fixable else ''}{scan.release}: {count(scan.fixable)} with a fix, "
        f"{count(scan.unfixed)} without. {outcome}\n"
    )


if __name__ == "__main__":
    main()
