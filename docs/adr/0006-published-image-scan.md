# 0006 Scan the published image and report in an issue

**Updated:** 2026-12-23
**Status:** Accepted
**Date:** 2026-12-23

## Context

The weekly scan covered a fresh build of `main` (ADR 0001, ADR 0003), which always has current Wolfi packages. The released image keeps the packages it was built with. The image of v0.1.2 had collected 25 known vulnerabilities, 4 of them HIGH, all fixed upstream, while the weekly scan stayed green and nobody was told.

## Decision

- **Scan what operators run.** The weekly workflow also scans the image behind `latest`, by digest, on every platform it is published for. The threshold is unchanged: HIGH or CRITICAL with a fix available. Unfixed findings are only reported.
- **Tell the maintainer with one issue,** assigned to the repository owner, because the maintainer does not watch workflow runs. It is updated in place, and commented on only when the release or its fixable findings change.
- **The maintainer closes the issue,** after upgrading deployments. The scan sees only the published image, so a clean scan does not show that the work is done, and it writes to no issue. If the issue is closed while the published image still has findings, the next weekly scan opens a new one.
- **Clean needs proof.** Each platform's report must be for the expected digest and platform, list both Wolfi and Python packages, and hold only complete, consistent findings. Trivy's database must be at most 3 days old, and the scanned release must still be the latest one. Otherwise the run fails before it writes anything.
- **Only this workflow's issue is touched:** open, created by `github-actions[bot]`, with the exact title and the marker as the first line of the description. If several match, the newest is used and the job summary names the others.
- **A repeated comment is better than a missed one.** The comment is posted before the update that records what was reported. If the run fails in between, the next run comments again.
- **Findings leave the run green, with a warning.** A red run means that the check itself did not work. GitHub can email about every failed scheduled run, so a red run for known findings would notify every week although nothing changed, and would hide a scan that is broken.
- **The job that reads the image cannot write.** A second job, which sees only the reports, holds `issues: write`.

## Alternatives considered

- **Fail the run on findings** (rejected), for the reasons above.
- **Close the issue after a clean scan** (rejected). It would drop the reminder to upgrade deployments, and any gap in the scan would close an issue that still matters.
- **Publish a patch release automatically** (rejected). Releases stay a deliberate step by the maintainer.
- **Rebuild and move the existing version tag** (rejected). Version tags never move (RELEASING.md).

## Consequences

- A failed scan notifies only through GitHub's own workflow notifications.
- GitHub disables scheduled workflows in a public repository after 60 days without activity. RELEASING.md says what to check.
- Changing the base image's distribution means updating the package types that the script requires.
