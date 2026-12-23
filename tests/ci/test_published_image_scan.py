"""The weekly published-image scan: Trivy reports in, one GitHub issue out.

Runs the script's ``main`` against a small stateful stand-in for GitHub's API on
127.0.0.1. All findings are fictitious.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlsplit

import pytest

from local_server import LocalServer, http_response

if TYPE_CHECKING:
    from collections.abc import Iterator

SCRIPT = Path(__file__).parents[2] / ".github/scripts/published_image_scan.py"
IMAGE = "ghcr.io/example-owner/example-relay"
DIGEST = "sha256:" + "a" * 64
OWNER = "example-owner"
BOT = {"login": "github-actions[bot]", "type": "Bot"}
MARKER = f"<!-- published-image-scan fingerprint={'0' * 64} -->\n"


def _load_script() -> Any:
    spec = importlib.util.spec_from_file_location("published_image_scan", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


scan_script = _load_script()


class FakeGitHub:
    """Issues, comments and assignees of one repository, kept in memory."""

    def __init__(self) -> None:
        self.issues: list[dict[str, Any]] = []
        self.comments: list[tuple[int, str]] = []
        self.writes: list[str] = []
        self.assignable = True
        self.latest = "v1.2.3"
        self.fail: str | None = None  # "METHOD path-suffix" to answer with 502
        self.server = LocalServer(self._respond)

    def add(self, **fields: Any) -> dict[str, Any]:
        issue = {
            "number": len(self.issues) + 1,
            "title": scan_script.TITLE,
            "state": "open",
            "user": BOT,
            "assignees": [{"login": OWNER}],
            "body": MARKER,
            **fields,
        }
        self.issues.append(issue)
        return issue

    def _respond(self, request: bytes) -> bytes:
        head, _, body = request.partition(b"\r\n\r\n")
        method, target, _ = head.decode().split("\r\n")[0].split(" ")
        assert b"Bearer fictitious-token" in head
        url = urlsplit(target)
        path = url.path.removeprefix("/repos/example-owner/example-relay")
        data = json.loads(body) if body else {}
        if method != "GET":
            self.writes.append(f"{method} {path}")
        if self.fail == f"{method} {path}":
            return http_response(502, reason="Bad Gateway")
        return http_response(body=json.dumps(self._answer(method, path, url.query, data)).encode())

    def _answer(self, method: str, path: str, query: str, data: dict[str, Any]) -> Any:
        if path == "/releases/latest":
            return {"tag_name": self.latest}
        path = path.removeprefix("/issues")
        if method == "GET":
            # The creator filter is ignored, so the script's own check is tested.
            params = {key: values[0] for key, values in parse_qs(query).items()}
            assert params["state"] == "open"
            assert params["creator"] == BOT["login"]
            size, page = int(params["per_page"]), int(params["page"])
            matching = [issue for issue in self.issues if issue["state"] == "open"]
            return matching[(page - 1) * size : page * size]
        if not path:
            assignees = data.pop("assignees") if self.assignable else data.pop("assignees")[:0]
            return self.add(**data, assignees=[{"login": login} for login in assignees])
        number, _, action = path.removeprefix("/").partition("/")
        issue = self.issues[int(number) - 1]
        if action == "comments":
            self.comments.append((issue["number"], data["body"]))
        elif action == "assignees":
            if self.assignable:
                issue["assignees"] += [{"login": login} for login in data["assignees"]]
        else:
            issue.update(data)
        return issue


@pytest.fixture
def github() -> Iterator[FakeGitHub]:
    fake = FakeGitHub()
    yield fake
    fake.server.close()


class Run:
    """Writes reports and runs the script on them, as the workflow does."""

    def __init__(self, directory: Path, capsys: pytest.CaptureFixture[str]) -> None:
        self.reports = directory / "reports"
        self.reports.mkdir()
        self.summary = directory / "summary.md"
        self._capsys = capsys
        self.write_database(timedelta(hours=6))

    def write_database(self, age: timedelta) -> None:
        updated = (datetime.now(UTC) - age).isoformat().replace("+00:00", "123Z")  # nanoseconds
        version = {"Version": "0.75.0", "VulnerabilityDB": {"UpdatedAt": updated}}
        (self.reports / "trivy-version.json").write_text(json.dumps(version))

    def write(self, arch: str, *findings: dict[str, Any], **changes: Any) -> None:
        report = {**_report(arch, *findings), **changes}
        (self.reports / f"linux-{arch}.json").write_text(json.dumps(report))

    def write_both(self, *findings: dict[str, Any]) -> None:
        self.write("amd64", *findings)
        self.write("arm64", *findings)

    def __call__(self) -> str:
        scan_script.main()
        return self._capsys.readouterr().out

    def fails(self) -> str:
        with pytest.raises(SystemExit) as stopped:
            scan_script.main()
        assert stopped.value.code == 1
        output = self._capsys.readouterr().out
        assert output.startswith("::error::")
        assert not self.summary.exists()
        return output


@pytest.fixture
def run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    github: FakeGitHub,
) -> Run:
    runner = Run(tmp_path, capsys)
    for name, value in {
        "GITHUB_API_URL": github.server.url("").rstrip("/"),
        "GITHUB_REPOSITORY": "example-owner/example-relay",
        "GITHUB_REPOSITORY_OWNER": OWNER,
        "GITHUB_SERVER_URL": "https://github.example.test",
        "GITHUB_STEP_SUMMARY": str(runner.summary),
        "GITHUB_TOKEN": "fictitious-token",
    }.items():
        monkeypatch.setenv(name, value)
    _set_release(monkeypatch, runner.reports, "v1.2.3")
    return runner


def _set_release(monkeypatch: pytest.MonkeyPatch, reports: Path, release: str) -> None:
    arguments = ["--reports", str(reports), "--image", IMAGE, "--digest", DIGEST]
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), *arguments, "--release", release])


def _finding(
    number: int = 1, package: str = "libexample", status: str = "fixed", **changes: Any
) -> dict[str, Any]:
    finding = {
        "VulnerabilityID": f"CVE-2000-{number:04}",
        "PkgName": package,
        "InstalledVersion": "1.0-r0",
        "Status": status,
        "Severity": "HIGH",
    }
    if status == "fixed":
        finding["FixedVersion"] = "1.0-r1"
    return {**finding, **changes}


def _report(arch: str, *findings: dict[str, Any]) -> dict[str, Any]:
    return {
        "SchemaVersion": 2,
        "ArtifactName": f"{IMAGE}@{DIGEST}",
        "Metadata": {
            "OS": {"Family": "wolfi", "Name": "20230201"},
            "ImageConfig": {"os": "linux", "architecture": arch},
        },
        "Results": [
            {
                "Class": "os-pkgs",
                "Type": "wolfi",
                "Packages": [{"Name": "libexample", "Version": "1.0-r0"}],
                # Trivy leaves an empty list out.
                **({"Vulnerabilities": list(findings)} if findings else {}),
            },
            {
                "Class": "lang-pkgs",
                "Type": "python-pkg",
                "Packages": [{"Name": "example", "Version": "1.0"}],
            },
        ],
    }


def test_findings_open_one_assigned_issue(run: Run, github: FakeGitHub) -> None:
    run.write(
        "amd64", _finding(1), _finding(2, Severity="CRITICAL"), _finding(3, status="affected")
    )
    run.write("arm64", _finding(1))

    output = run()

    assert output.startswith("::warning::v1.2.3: 2 vulnerability ID(s) in 1 package(s) with a fix")
    (issue,) = github.issues
    assert issue["assignees"] == [{"login": OWNER}]
    body = issue["body"]
    assert "- Release: `v1.2.3`" in body
    assert f"- Image: `{IMAGE}@{DIGEST}`" in body
    header = "| `CVE-2000-000"
    rows = [line for line in body.splitlines() if header in line]
    assert rows == [
        "| CRITICAL | `CVE-2000-0002` | `libexample` | `1.0-r0` | `1.0-r1` | amd64 |",
        "| HIGH | `CVE-2000-0001` | `libexample` | `1.0-r0` | `1.0-r1` | amd64, arm64 |",
        "| HIGH | `CVE-2000-0003` | `libexample` | `1.0-r0` | - | amd64 |",
    ]
    assert body.index("No fix yet") < body.index(rows[2])
    guide = re.search(r"/blob/main/RELEASING\.md#([a-z-]+)", body)
    assert guide is not None
    headings = (SCRIPT.parents[2] / "RELEASING.md").read_text().lower().replace(" ", "-")
    assert f"##-{guide[1]}\n" in headings
    assert "CVE-2000-0002" in run.summary.read_text()
    assert github.comments == []


def test_same_findings_notify_nobody(run: Run, github: FakeGitHub) -> None:
    run.write_both(_finding(1), _finding(2))
    run()
    github.writes.clear()
    github.issues[0]["body"] = github.issues[0]["body"].replace("\n", "\r\n")

    run.write_both(_finding(2), _finding(1))  # order does not matter
    assert "No change to #1." in run()

    assert github.writes == []


def test_a_change_without_a_fix_updates_the_description_silently(
    run: Run, github: FakeGitHub
) -> None:
    run.write_both(_finding(1))
    run()

    run.write_both(_finding(1), _finding(2, status="affected"))
    run()

    assert "CVE-2000-0002" in github.issues[0]["body"]
    assert github.comments == []


def test_changed_findings_comment_and_update(run: Run, github: FakeGitHub) -> None:
    run.write_both(_finding(1))
    run()

    run.write_both(_finding(1), _finding(2))
    assert "Updated #1." in run()
    assert "No change to #1." in run()

    assert len(github.issues) == 1
    ((number, comment),) = github.comments
    assert number == 1
    assert "CVE-2000-0002" in comment
    assert "CVE-2000-0002" in github.issues[0]["body"]


def test_a_new_release_with_the_same_findings_is_a_change(
    run: Run, github: FakeGitHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    run.write_both(_finding(1))
    run()

    _set_release(monkeypatch, run.reports, "v1.2.4")
    github.latest = "v1.2.4"
    run()

    assert len(github.issues) == 1
    assert "v1.2.4" in github.comments[0][1]
    assert "- Release: `v1.2.4`" in github.issues[0]["body"]


def test_a_failed_description_update_repeats_the_comment(run: Run, github: FakeGitHub) -> None:
    github.add()
    run.write_both(_finding(1))
    github.fail = "PATCH /issues/1"
    run.fails()
    github.fail = None

    run()

    assert len(github.comments) == 2


@pytest.mark.parametrize("findings", [[], [_finding(1, status="affected")]])
def test_a_clean_scan_writes_nothing(
    run: Run, github: FakeGitHub, findings: list[dict[str, Any]]
) -> None:
    run.write_both(*findings)
    assert "No issue is open." in run()

    github.add()
    output = run()

    assert "::" not in output
    assert "Still open: #1. Close once every deployment is upgraded." in output
    assert "Still open: #1." in run.summary.read_text()
    assert all(request.startswith(b"GET ") for request in github.server.requests)
    assert github.issues[0]["state"] == "open"


def test_a_superseded_release_changes_nothing(run: Run, github: FakeGitHub) -> None:
    github.add()
    run.write_both(_finding(1))
    github.latest = "v1.2.4"
    assert "v1.2.3 is no longer the latest release" in run.fails()
    assert github.writes == []


@pytest.mark.parametrize("age", [timedelta(days=3, minutes=1), timedelta(minutes=-11)])
def test_a_database_that_is_not_recent_fails(run: Run, github: FakeGitHub, age: timedelta) -> None:
    run.write_both()
    run.write_database(age)
    assert "database is not recent" in run.fails()
    assert github.server.requests == []


@pytest.mark.parametrize("age", [timedelta(days=2, hours=23), timedelta(minutes=-9)])
def test_a_recent_database_passes(run: Run, age: timedelta) -> None:
    run.write_both()
    run.write_database(age)
    run()


@pytest.mark.parametrize(
    "version",
    [
        None,
        {"Version": "0.75.0"},
        {"VulnerabilityDB": {}},
        {"VulnerabilityDB": {"UpdatedAt": "yesterday"}},
        {"VulnerabilityDB": {"UpdatedAt": datetime.now(UTC).replace(tzinfo=None).isoformat()}},
    ],
)
def test_a_database_of_unknown_age_fails(
    run: Run, github: FakeGitHub, version: dict[str, Any] | None
) -> None:
    run.write_both()
    file = run.reports / "trivy-version.json"
    file.unlink()
    if version is not None:
        file.write_text(json.dumps(version))
    assert "trivy-version.json: missing or malformed" in run.fails()
    assert github.server.requests == []


def test_of_two_issues_the_newest_is_used(run: Run, github: FakeGitHub) -> None:
    github.add()
    github.add()
    run.write_both(_finding(1))

    run()

    assert github.issues[0]["body"] == MARKER
    assert "CVE-2000-0001" in github.issues[1]["body"]
    assert [number for number, _ in github.comments] == [2]
    assert "Updated #2. Also open: #1." in run.summary.read_text()


def test_findings_after_closing_open_a_new_issue(run: Run, github: FakeGitHub) -> None:
    github.add(state="closed")
    run.write_both(_finding(1))
    assert "Opened #2." in run()


@pytest.mark.parametrize(
    "other",
    [
        {"user": {"login": "example-stranger", "type": "User"}},
        {"user": {"login": "github-actions[bot]", "type": "User"}},
        {"pull_request": {}},
        {"title": "Another workflow's issue"},
        {"body": f"Quoted from another issue:\n{MARKER}"},
        {"body": f"> {MARKER}"},
        {"body": "No marker"},
        {"body": None},
    ],
)
def test_only_this_workflows_issue_is_trusted(
    run: Run, github: FakeGitHub, other: dict[str, Any]
) -> None:
    github.add(**other)
    run.write_both()
    run()
    assert github.writes == []

    run.write_both(_finding(1))
    assert "Opened #2." in run()


def test_the_issue_is_found_on_a_later_page(run: Run, github: FakeGitHub) -> None:
    for _ in range(100):
        github.add(pull_request={})
    github.add()
    run.write_both(_finding(1))
    assert "Updated #101." in run()


def test_an_unassigned_issue_is_assigned_again(run: Run, github: FakeGitHub) -> None:
    github.assignable = False
    run.write_both(_finding(1))
    assert "could not be assigned" in run.fails()

    github.assignable = True
    run()
    assert len(github.issues) == 1
    assert github.issues[0]["assignees"] == [{"login": OWNER}]


def _broken(arch: str, *path: str | int, value: Any) -> dict[str, Any]:
    report = _report(arch)
    target: Any = report
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return report


@pytest.mark.parametrize(
    "report",
    [
        None,
        "",
        "{",
        "[]",
        "{}",
        _broken("arm64", "SchemaVersion", value=3),
        _broken("arm64", "ArtifactName", value=f"{IMAGE}@sha256:{'b' * 64}"),
        _broken("arm64", "Results", value=[]),
        _broken("arm64", "Results", value=None),
        _broken("arm64", "Results", 0, "Packages", value=[]),
        _broken("arm64", "Results", 0, "Packages", value=None),
        _broken("arm64", "Results", 0, "Packages", value="libexample"),
        _broken("arm64", "Results", 0, "Packages", value=[{}]),
        _broken("arm64", "Results", 0, "Type", value="alpine"),
        _broken("arm64", "Results", 1, value=_report("arm64")["Results"][0]),
        _broken("arm64", "Results", 0, "Vulnerabilities", value=False),
        _broken("arm64", "Results", 0, "Vulnerabilities", value=None),
        _broken("arm64", "Results", 0, "Vulnerabilities", value=["CVE-2000-0001"]),
        _broken("arm64", "Metadata", "OS", value=None),
        _broken("arm64", "Metadata", "OS", "Family", value="none"),
        _report("amd64"),
        _report("arm64", _finding(PkgName="")),
        _report("arm64", _finding(FixedVersion=["1.0"])),
        _report("arm64", _finding(FixedVersion="")),
        _report("arm64", _finding(Status=None)),
        _report("arm64", _finding(Status="affected")),
        _report("arm64", _finding(status="affected", Status="fixed")),
        _report("arm64", _finding(VulnerabilityID=None)),
        _report("arm64", _finding(InstalledVersion=" ")),
        _report("arm64", _finding(Severity="LOW\n::error::hostile")),
    ],
)
def test_a_missing_or_malformed_report_changes_nothing(
    run: Run, github: FakeGitHub, report: dict[str, Any] | str | None
) -> None:
    github.add()
    run.write("amd64")
    if report is not None:
        text = report if isinstance(report, str) else json.dumps(report)
        (run.reports / "linux-arm64.json").write_text(text)

    output = run.fails()

    assert "linux-arm64.json: " in output
    assert "hostile" not in output
    assert github.server.requests == []


@pytest.mark.parametrize(
    "call", ["GET /releases/latest", "GET /issues", "POST /issues/1/comments", "PATCH /issues/1"]
)
def test_a_github_error_fails_the_run(run: Run, github: FakeGitHub, call: str) -> None:
    github.add()
    run.write_both(_finding(1))
    github.fail = call
    assert "GitHub answered 502" in run.fails()


def test_an_unreachable_github_fails_the_run(run: Run, github: FakeGitHub) -> None:
    run.write_both()
    github.server.close()
    assert "GET /releases/latest failed" in run.fails()


def test_hostile_names_stay_inert(run: Run, github: FakeGitHub) -> None:
    hostile = (
        "a` | @example-stranger <img src=x> [click](https://example.test)\r\n"
        "::warning::x --> <!-- \u202e \ud800"
    )
    changes = dict.fromkeys(("VulnerabilityID", "InstalledVersion", "FixedVersion"), hostile)
    run.write_both(_finding(package=hostile, **changes))

    output = run()

    body = github.issues[0]["body"]
    (row,) = [line for line in body.splitlines() if line.startswith("| HIGH")]
    cells = [cell.strip() for cell in row.strip("|").split("|")]
    assert len(cells) == 6
    for cell in cells[1:5]:
        assert re.fullmatch(r"`[A-Za-z0-9 ._+:~,/=?-]{1,60}`", cell)
    for text in (body, output, run.summary.read_text()):
        assert "@example-stranger" not in text
        assert "<img" not in text
        assert "::warning::x" not in text.removeprefix("::warning::")


def test_the_description_and_comment_are_bounded(run: Run, github: FakeGitHub) -> None:
    findings = [
        _finding(
            n,
            package=f"{n:05}" + "x" * 500,
            status=status,
            InstalledVersion="1" * 500,
            VulnerabilityID="C" * 500,
            Severity="CRITICAL",
            **({"FixedVersion": "2" * 500} if status == "fixed" else {}),
        )
        for n in range(1000)
        for status in ("fixed", "affected")
    ]
    github.add()
    run.write_both(*findings)

    run()

    assert "900 more rows are not shown." in github.issues[0]["body"]
    assert len(github.issues[0]["body"]) < 65_536
    assert len(github.comments[0][1]) < 65_536
