# 0006 Scan the published image and report in an issue

**Updated:** 2026-12-23
**Status:** Accepted
**Date:** 2026-12-23

## Context

The weekly scan covered a fresh build of `main` (ADR 0001, ADR 0003), which always has current Wolfi packages. The released image keeps the packages it was built with. The image of v0.1.2 had collected 25 known vulnerabilities, 4 of them HIGH, all fixed upstream, while the weekly scan stayed green and nobody was told.

## Decision

- **Scan what operators run.** The weekly workflow also scans the image behind `latest`, by digest, on every platform it is published for. The threshold is unchanged: HIGH or CRITICAL with a fix available. Unfixed findings are only reported.
- **Tell the maintainer with one issue,** assigned to the repository owner, because the maintainer does not watch workflow runs. It is updated in place, commented on only when the release or its fixable findings change, and closed by the first clean scan.
- **Clean needs proof.** Each platform's report must be for the expected digest and platform and list Wolfi packages. Otherwise the run fails and the issue stays as it was.
- **Findings leave the run green, with a warning.** A red run means that the check itself did not work. GitHub can email about every failed scheduled run, so a red run for known findings would notify every week although nothing changed, and would hide a scan that is broken.
- **The job that reads the image cannot write.** A second job, which sees only the reports, holds `issues: write`.

## Alternatives considered

- **Fail the run on findings** (rejected), for the reasons above.
- **Publish a patch release automatically** (rejected). Releases stay a deliberate step by the maintainer.
- **Rebuild and move the existing version tag** (rejected). Version tags never move (RELEASING.md).

## Consequences

- A failed scan notifies only through GitHub's own workflow notifications.
- GitHub disables scheduled workflows in a public repository after 60 days without activity. RELEASING.md says what to check.
- Changing the base image's distribution means updating the package family that the script requires.
