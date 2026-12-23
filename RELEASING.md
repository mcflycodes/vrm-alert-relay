# Releasing

**Updated:** 2026-12-23

Releases are made by pushing a version tag. [`.github/workflows/release.yml`](.github/workflows/release.yml) does the rest; nothing is published by hand.

## Versions and tags

Tags use SemVer: `vMAJOR.MINOR.PATCH`, optionally with `-alpha.N`, `-beta.N` or `-rc.N`. `pyproject.toml` holds the same version in canonical [PEP 440](https://peps.python.org/pep-0440/) form, and the workflow fails if the two differ:

| Tag | `pyproject.toml` version | Image tags | GitHub Release |
|---|---|---|---|
| `v0.1.0-rc.1` | `0.1.0rc1` | `0.1.0-rc.1` | pre-release |
| `v0.1.0-beta.2` | `0.1.0b2` | `0.1.0-beta.2` | pre-release |
| `v0.1.0` | `0.1.0` | `0.1.0`, and `latest` if it is the highest stable version | latest release, on the same condition |

Other forms, such as `0.1.0-rc1`, `0.1.0.rc1` or `v0.1.0+build.1`, are rejected. The tagged commit must be on `main`.

## Steps

1. On a branch, set `version` in `pyproject.toml`, run `uv lock` (the lock file records the project's version, and CI uses `--locked`), and merge the pull request once CI passes.
2. Tag the merge commit on `main` and push the tag:

   ```sh
   git switch main && git pull --ff-only
   git tag -a v0.1.0-rc.1 -m "v0.1.0-rc.1"
   git push origin v0.1.0-rc.1
   ```

   Push one release tag at a time. Releases run one after another, but GitHub keeps only one waiting run: a third tag pushed while one release runs and another waits cancels the waiting run before it starts. That run published nothing; re-run it from the Actions tab.

3. Watch the Release workflow in the Actions tab. When it finishes, check the release notes and [verify the image](docs/deploy-docker.md#verifying-a-release-image). Verification needs cosign 3.x or newer; cosign 2 reports "no signatures found" for images signed with cosign 3.

To promote a release candidate, repeat the steps with the final version (`0.1.0`, tag `v0.1.0`). Only the version changes, so the code is the one that was tested as the candidate. Wolfi packages are not version-pinned, so the image is a new build with its own scan and SBOM.

## What the workflow does

Jobs run in this order, each only if the previous ones succeeded:

1. **prepare:** checks the tag's form, that `pyproject.toml` has the matching version, and that the commit is on `main`.
2. **build:** builds `linux/amd64` and `linux/arm64` (arm64 through QEMU) once, into an OCI layout. Everything after works on that layout: the build-log checks from CI, smoke tests of each platform (user, command, working directory, `--version`, the runtime contract, the state directory, TLS verification), the same Trivy gate as CI (HIGH and CRITICAL findings with a fix available block the release; unfixed ones are listed in the job summary), and a CycloneDX SBOM per platform. Nothing is pushed.
3. **publish:** pushes the layout's objects to `ghcr.io/mcflycodes/vrm-alert-relay` by digest, without a tag, and checks that the pushed image index and both platform manifests are byte-for-byte the built ones.
4. **sign:** signs the index and both platform images with cosign keyless signing through GitHub Actions OIDC, attests each platform's SBOM, and verifies the signatures and attestations against this workflow's identity.
5. **tag:** applies the version tag (`0.1.0-rc.1`) to the signed digest. If the tag already points to that digest, it does nothing; if it points elsewhere, or the tags cannot be listed, the job fails.
6. **release:** creates the GitHub Release, a pre-release for `-alpha`, `-beta` and `-rc` tags, with the image digest, a verification command, generated notes and the SBOMs attached. A stable release is marked latest only if its version is higher than every other stable version released (all pages of the release list are read). If a release for the tag already exists from an earlier attempt and was created by this workflow, the job uploads the assets again and publishes it instead of failing.
7. **latest:** only for a stable release marked latest in step 6: points `latest` at the digest.

Releases run one at a time across the repository, so two cannot race on `latest`. The workflow uses only its `GITHUB_TOKEN`, and each job has only the permissions it needs.

## When the published image has vulnerabilities

A released image keeps the packages it was built with, so vulnerabilities found later stay in it until the next release. Every Monday, [`.github/workflows/scheduled-scan.yml`](.github/workflows/scheduled-scan.yml) scans the image behind `latest` on both platforms. If it finds HIGH or CRITICAL vulnerabilities that already have a fix, it opens an issue titled "The published image has HIGH or CRITICAL vulnerabilities with fixes available", assigned to the repository owner. The issue names the release and digest and lists the findings.

To respond:

1. Release a new patch version with the [steps](#steps) above. No code change is needed for system packages: the release build installs the current ones. If the issue lists a Python package, raise it first with `uv lock --upgrade-package NAME`.
2. [Upgrade](docs/deploy-docker.md#upgrades) every deployment. The scan sees only the published image, not what is running.
3. Close the issue. The workflow never closes it, because it cannot tell whether deployments were upgraded. To check first that the new release is clean, run "Scheduled image scan" from the Actions tab, on `main`, and read the `report-published` summary.

If you close the issue while the published image still has findings, the next weekly scan opens a new one. While it is open, the same findings add nothing to it, and different findings, or a new release that still has some, add a comment. Keep its title and the first line of its description, which is how the workflow recognizes it. If several are open, the workflow uses the newest and names the others in the job summary. Vulnerabilities without a fix are listed for information and never open an issue.

Findings do not fail the run. A failed `scan-published` or `report-published` job means that the check itself did not work, so the state of the image is unknown. Open the run to see why:

- **The registry, the Trivy database or GitHub did not answer:** re-run all jobs.
- **The release is no longer the latest, or the vulnerability database is not recent:** a release was published during the run, an old run was re-run, or Trivy's database has not been updated for 3 days. Start a new run.
- **`latest` is not the latest release:** a release is still running, or its last job failed. See [If a release fails](#if-a-release-fails).
- **A report is missing, malformed or incomplete:** Trivy or the base image changed. Fix the scan; do not treat the image as clean.

GitHub [disables scheduled workflows](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/disable-and-enable-workflows) in a public repository after 60 days without repository activity, and then nothing is scanned. In a quiet period, check in the Actions tab that "Scheduled image scan" still runs, and enable it again there if it does not.

## If a release fails

The job that failed decides what is left behind. Fix the cause first, then either:

- **Re-run the failed jobs** from the Actions tab. This reuses the run's own build: the same digest, image artifact and SBOMs. The tag and release jobs are safe to re-run: the tag job accepts a version tag that already points to this digest, and the release job completes a release that an earlier attempt left as a draft or without its assets.
- **Push a fresh tag:** delete the tag (`git push origin :refs/tags/v0.1.0-rc.1`, then `git tag -d v0.1.0-rc.1`), tag again and push. This rebuilds, so the image gets a new digest. It is needed when the fix changed code, and it is possible only while the version tag does not yet exist in GHCR.

| Failed job | Left behind | What to do |
|---|---|---|
| prepare, build | Nothing published. | Either. |
| publish | Possibly some blobs or manifests in GHCR, untagged and unsigned. | Either. Untagged objects are harmless; nothing refers to them. |
| sign | An untagged image in GHCR, possibly with some of its signatures or attestations. | Re-run the failed jobs to sign the same digest. A fresh tag rebuilds instead, and the old digest stays untagged and unused. |
| tag | A signed, attested image, untagged or under the version tag. The job also fails, without tagging, if it cannot list the tags or the version tag points to another digest. | Re-run the failed jobs. If the version tag points to another digest, release a new version instead. |
| release | A signed image under the version tag, and possibly a draft or published release that is missing assets. | Re-run the failed jobs. Do not push a fresh tag: the version tag in GHCR already points to this digest, and the tag job refuses to move it. A release for the tag that this workflow did not create stops the job; remove or fix it by hand. |
| latest | Everything except the `latest` move. The GitHub Release may already be marked latest. | Re-run the failed job. |

The image artifact is kept for 7 days, so re-run failed jobs within that time. Release a new version rather than reuse a version tag in GHCR that already points to an image someone may have pulled.

To remove leftover untagged images, open the package's settings on GitHub (Your profile, Packages, `vrm-alert-relay`, Package settings) and delete the version with that digest. Its signatures and attestations are separate entries in the same package that refer to that digest (tagged `sha256-<digest>`, or untagged); delete those too. Never delete a digest that a version tag points to.
