"""Turn the weekly scan of the published image into one GitHub issue.

Reads one Trivy JSON report per platform (``linux-amd64.json`` and
``linux-arm64.json`` in ``--reports``) for the image ``--image`` at
``--digest``, and compares the findings with the open issue, if there is one:

- findings with a fix, no open issue: open one, assigned to the owner;
- the same findings as last time: no comment, so no notification;
- different findings, or another release: comment, then update the issue;
- nothing with a fix: comment and close the issue.

"Nothing" needs proof. Every report must be for the expected digest and
platform and list the operating system packages it checked, or the script exits
non-zero before it contacts GitHub, and the issue stays as it is. Findings do
not make it exit non-zero (ADR 0006): that is for a scan that did not work.

The reports are untrusted: they hold names and versions taken from the image.
They reach Markdown only through ``cell``, and are never printed.

The issue is recognised by its author, ``github-actions[bot]``, and a marker
in its description, which also holds a fingerprint of the findings.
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
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ARCHITECTURES = ("amd64", "arm64")
# Trivy finds nothing in an operating system it has no advisories for, so any
# other family means the scan proves nothing. Change it with the base image.
OS_FAMILY = "wolfi"
SEVERITIES = ("CRITICAL", "HIGH")
BOT = "github-actions[bot]"
TITLE = "The published image has HIGH or CRITICAL vulnerabilities with fixes available"
MARKER = re.compile(r"<!-- published-image-scan fingerprint=([0-9a-f]{64}) -->")
# GitHub rejects a body over 65,536 characters. These limits keep it well below.
MAX_CELL = 60
MAX_ROWS = 100
PAGE_SIZE = 100


class ScanError(Exception):
    """The scan or the issue update did not work; nothing may be called clean."""


@dataclass(frozen=True, order=True)
class Finding:
    """One vulnerability in one package, with the platforms it was found on."""

    severity: str
    vulnerability: str
    package: str
    installed: str
    fixed_in: str
    has_fix: bool
    platforms: tuple[str, ...] = ()


@dataclass(frozen=True)
class Scan:
    """What was scanned and what was found."""

    release: str
    reference: str
    fixable: list[Finding]
    unfixed: list[Finding]

    @property
    def fingerprint(self) -> str:
        """Identifies the release and its fixable findings; unfixed ones never notify."""
        rows = [
            [f.severity, f.vulnerability, f.package, f.installed, f.fixed_in, *f.platforms]
            for f in self.fixable
        ]
        content = json.dumps([self.release, self.reference, rows])
        return hashlib.sha256(content.encode()).hexdigest()


def _text(entry: dict[str, Any], key: str, *, required: bool = True) -> str:
    value = entry.get(key, "")
    if not isinstance(value, str) or (required and not value):
        message = f"malformed report: a finding has no valid {key}"
        raise ScanError(message)
    return value


def read_report(report: Any, reference: str, arch: str) -> list[Finding]:  # noqa: ANN401  # JSON
    """The findings in ``report``, once it proves that it covers the platform."""
    try:
        config = report["Metadata"]["ImageConfig"]
        scanned = (report["SchemaVersion"], report["ArtifactName"])
        platform = (config["os"], config["architecture"])
        family = report["Metadata"]["OS"]["Family"]
        results = report["Results"]
        os_packages = [
            package
            for result in results
            if result["Class"] == "os-pkgs" and result["Type"] == OS_FAMILY
            for package in result["Packages"]
        ]
        entries = [entry for result in results for entry in result.get("Vulnerabilities") or []]
        findings = [_finding(entry) for entry in entries]
    except (KeyError, TypeError, AttributeError) as error:
        message = f"linux/{arch}: malformed report ({type(error).__name__})"
        raise ScanError(message) from error
    if scanned != (2, reference):
        message = f"linux/{arch}: the report is not a version 2 report for {reference}"
        raise ScanError(message)
    if platform != ("linux", arch):
        message = f"linux/{arch}: the report is for another platform"
        raise ScanError(message)
    if family != OS_FAMILY or not os_packages:
        message = f"linux/{arch}: no {OS_FAMILY} packages detected, so the scan proves nothing"
        raise ScanError(message)
    return findings


def _finding(entry: dict[str, Any]) -> Finding:
    severity = _text(entry, "Severity")
    if severity not in SEVERITIES:
        message = "malformed report: a finding is neither HIGH nor CRITICAL"
        raise ScanError(message)
    return Finding(
        severity=severity,
        vulnerability=_text(entry, "VulnerabilityID"),
        package=_text(entry, "PkgName"),
        installed=_text(entry, "InstalledVersion", required=False),
        fixed_in=_text(entry, "FixedVersion", required=False),
        # What Trivy's --ignore-unfixed keeps, so the threshold is the one in scan-image.
        has_fix=_text(entry, "Status", required=False) == "fixed",
    )


def load_scan(reports: Path, image: str, digest: str, release: str) -> Scan:
    """Read every platform's report; raise unless all of them are present and valid."""
    reference = f"{image}@{digest}"
    platforms: dict[Finding, list[str]] = {}
    for arch in ARCHITECTURES:
        try:
            report = json.loads((reports / f"linux-{arch}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            message = f"linux/{arch}: no readable report ({type(error).__name__})"
            raise ScanError(message) from error
        for finding in set(read_report(report, reference, arch)):
            platforms.setdefault(finding, []).append(arch)
    findings = sorted(
        Finding(
            f.severity, f.vulnerability, f.package, f.installed, f.fixed_in, f.has_fix, tuple(p)
        )
        for f, p in platforms.items()
    )
    return Scan(
        release=release,
        reference=reference,
        fixable=[f for f in findings if f.has_fix],
        unfixed=[f for f in findings if not f.has_fix],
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
    """For example "2 vulnerabilities in 5 packages"."""
    vulnerabilities = len({f.vulnerability for f in findings})
    packages = len({f.package for f in findings})
    return (
        f"{vulnerabilities} {'vulnerability' if vulnerabilities == 1 else 'vulnerabilities'} "
        f"in {packages} {'package' if packages == 1 else 'packages'}"
    )


def describe(scan: Scan, repository_url: str) -> str:
    """The issue's description, without the marker."""
    guide = f"{repository_url}/blob/main/RELEASING.md#when-the-published-image-has-vulnerabilities"
    parts = [
        (
            f"The weekly scan of the latest release found {count(scan.fixable)}, rated HIGH or "
            "CRITICAL, that already have a fix. Everyone running this release has these packages "
            "until they upgrade."
        ),
        f"- Release: `{scan.release}`\n- Image: `{scan.reference}`",
        table(scan.fixable),
        "## What to do",
        (
            f"1. Publish a new patch release, following [RELEASING.md]({guide}). The release build "
            "installs current system packages, which brings in their fixes. A Python package needs "
            "its version raised in `uv.lock` first.\n"
            "2. Upgrade deployments to the new release."
        ),
        (
            "Leave this issue open: it is updated if the findings change, and closed when the "
            "latest release has none left."
        ),
    ]
    if scan.unfixed:
        parts += ["## No fix yet (for information)", table(scan.unfixed)]
    return "\n\n".join(parts)


class GitHub:
    """The few issue calls this script makes, for one repository."""

    def __init__(self, api_url: str, repository: str, token: str) -> None:
        self._base = f"{api_url}/repos/{repository}/issues"
        self._token = token

    def _call(self, method: str, path: str, data: dict[str, Any] | None = None) -> Any:  # noqa: ANN401  # JSON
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
            message = f"GitHub answered {error.code} to {method} issues"
            raise ScanError(message) from error
        except (OSError, ValueError) as error:
            message = f"{method} issues failed ({type(error).__name__})"
            raise ScanError(message) from error

    def scan_issues(self) -> list[dict[str, Any]]:
        """This workflow's open issues, oldest first. There should be at most one."""
        found: list[dict[str, Any]] = []
        page = 1
        while True:
            query = f"?state=open&creator=github-actions%5Bbot%5D&per_page={PAGE_SIZE}&page={page}"
            issues = self._call("GET", query)
            found.extend(
                issue
                for issue in issues
                if issue["user"]["login"] == BOT
                and issue["user"]["type"] == "Bot"
                and "pull_request" not in issue
                and MARKER.search(issue["body"] or "")
            )
            if len(issues) < PAGE_SIZE:
                return sorted(found, key=lambda issue: issue["number"])
            page += 1

    def create(self, title: str, body: str, assignee: str) -> dict[str, Any]:
        data = {"title": title, "body": body, "assignees": [assignee]}
        issue: dict[str, Any] = self._call("POST", "", data)
        return issue

    def comment(self, number: int, body: str) -> None:
        self._call("POST", f"/{number}/comments", {"body": body})

    def update(self, number: int, **fields: str) -> None:
        self._call("PATCH", f"/{number}", fields)

    def ensure_assigned(self, issue: dict[str, Any], owner: str) -> None:
        """Assign ``owner``: it is what notifies them, and GitHub can drop it silently."""
        if not _is_assigned(issue, owner):
            path = f"/{issue['number']}/assignees"
            if not _is_assigned(self._call("POST", path, {"assignees": [owner]}), owner):
                message = f"issue #{issue['number']} could not be assigned to the repository owner"
                raise ScanError(message)


def _is_assigned(issue: dict[str, Any], owner: str) -> bool:
    return any(user["login"].lower() == owner.lower() for user in issue["assignees"])


def sync_issue(scan: Scan, github: GitHub, owner: str, repository_url: str) -> str:
    """Make the issue match ``scan`` and say what was done.

    Comments come before the change they announce. If the run fails in between,
    the next one repeats the comment instead of never sending it.
    """
    issues = github.scan_issues()
    if not scan.fixable:
        for issue in issues:
            github.comment(
                issue["number"],
                f"The latest release, `{scan.release}` (`{scan.reference}`), has no HIGH or "
                "CRITICAL vulnerabilities with a fix available on any platform. Closing. "
                "Deployments on an older release still need the upgrade.",
            )
            github.update(issue["number"], state="closed", state_reason="completed")
        return f"closed {len(issues)} issue(s)" if issues else "no issue needed"

    marker = f"<!-- published-image-scan fingerprint={scan.fingerprint} -->"
    body = f"{marker}\n{describe(scan, repository_url)}"
    if not issues:
        issue = github.create(TITLE, body, owner)
        github.ensure_assigned(issue, owner)
        return f"opened issue #{issue['number']}"

    issue = issues[0]
    number = issue["number"]
    github.ensure_assigned(issue, owner)
    previous = MARKER.search(issue["body"])
    changed = previous is None or previous[1] != scan.fingerprint
    if changed:
        github.comment(
            number,
            f"The release or its findings have changed. `{scan.release}` has "
            f"{count(scan.fixable)} with a fix available:\n\n{table(scan.fixable)}",
        )
    # Editing the description notifies nobody, so wording and unfixed findings
    # stay current without a comment. GitHub may store line breaks as CRLF.
    if issue["body"].replace("\r\n", "\n").strip() != body.strip():
        github.update(number, body=body)
    return f"updated issue #{number}" if changed else f"issue #{number} is already up to date"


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

    if scan.fixable:
        summary = describe(scan, repository_url)
        level = "::warning::"
    else:
        summary = f"`{scan.reference}` has no HIGH or CRITICAL findings with a fix available."
        if scan.unfixed:
            summary += f"\n\n## No fix yet (for information)\n\n{table(scan.unfixed)}"
        level = ""
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as file:
        file.write(f"## Published image {scan.release}\n\n{summary}\n")
    sys.stdout.write(
        f"{level}{scan.release} on {len(ARCHITECTURES)} platforms: {count(scan.fixable)} with a "
        f"fix, {count(scan.unfixed)} without; {outcome}\n"
    )


if __name__ == "__main__":
    main()
