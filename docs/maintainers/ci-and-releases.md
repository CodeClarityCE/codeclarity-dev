# CI and releases

How CodeClarity's CI is built, how releases are made, and the scripts maintainers use around them. Why it is built this way: [ADR 0009](../adr/0009-ci-on-github-actions-via-central-reusable-workflows.md). Org setup: `scripts/setup-github-actions-org.sh`.

## Where the pipeline lives

- The pipeline logic lives once, in reusable workflows in [`CodeClarityCE/.github`](https://github.com/CodeClarityCE/.github). Its README documents each workflow, its inputs and the caller template.
- Each repository's `.github/workflows/ci.yml` is a short caller that references those workflows at the moving `v1` tag. Third-party actions and images are pinned by SHA or digest.
- Central changes land on `.github`'s `develop`, then merge to its `main` through a PR. Only then does `v1` move, and always to a commit on `main`. The central repo's own CI turns its fixtures' version check off, so its `develop` to `main` PRs need no version bump; callers keep the check.

## Toolchains

- Go steps run in the digest-pinned `golang` image with `GOTOOLCHAIN=local`. The digest lives in `.github`'s `go-checks.yml`; keep it in sync with the Dockerfiles and `go.mod`.
- Node steps run in the Dockerfile's `toolchain` target, so the `packageManager` field of `package.json` stays the single source of truth for pnpm.
- Go image repositories test with `GOWORK=off`, like the image build, so they pass only after `scripts/release-all.sh` has bumped the utility versions.

## The `ci` gate

- The required check on `main` is a job named `ci` in the caller itself, because called jobs report as `<caller job> / <job>`. Rulesets, `scripts/release-all.sh` and the callers all depend on that name.
- The caller also sets concurrency: in-progress runs are cancelled for PRs only.
- A caller job that uses `go-image.yml` or `node-image.yml` grants `contents: write`, `id-token: write` and `attestations: write`, because GitHub validates the skipped release jobs too. It passes `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` by name under `secrets:` (not `secrets: inherit`): reusable workflows only get the secrets their caller passes.

## Releases

- PRs to `main` must bump the version (`config.json` or `package.json`).
- On `main`, release jobs run only when the repository variable `CI_RELEASE` is `true`, in the `release` environment that holds the Docker Hub credentials. They build amd64 and arm64 natively, attest provenance, then create the tag and the release at the built commit. An existing tag is never released again.
- A new repository ships nothing until `CI_RELEASE` is on. [ci-release-test.md](ci-release-test.md) is the checklist for turning it on; `scripts/release-all.sh` stops on such a repository while it is off.
- `scripts/release-all.sh` releases every repository in dependency order. It ends with the umbrella's release (`.github/workflows/release.yml`), which runs the CLI on the released checkout against a throwaway stack (`.cloud/scripts/release-sbom.sh`) and creates the release only with that CycloneDX SBOM attached, so a failed SBOM leaves no tag.
- Umbrella CI also runs the upgrade test, which installs the newest release and upgrades it to the checkout's Compose file: see [upgrade-test.md](upgrade-test.md).

## Other checks

- **Secret scan**: every caller runs gitleaks with `.github`'s `.gitleaks.toml` over a PR's or a push's commits. A finding fails `ci`; the log names the rule, file, line and fingerprint, never the value. `.githooks/gitleaks.toml` and `gitleaks.env` copy the central rules and image, and `gitleaks-sync.test.sh` fails when they differ from `v1`, so change the version in `.github`, `.githooks/gitleaks.env` and the devcontainer Dockerfile together.
- **Type sync**: the `type-sync` job fails when a frontend copy of an API enum or allow-list (`scripts/type-sync/pairs.txt`) misses a value the API defines. Add a pair as one line there; run it with `node scripts/type-sync/check.mjs`.
- **Root lockfile**: the `root-lockfile` job fails when the root `pnpm-lock.yaml` is out of date with the api's or frontend's `package.json`. Fix it with `scripts/root-lockfile.sh update`, on the host (Docker) or in the devcontainer (through the broker). `scripts/release-all.sh` regenerates it with each api or frontend pointer bump.
- **Results gate**: fails when a fixture's vulnerabilities, SBOM entries or licences change ([ADR 0021](../adr/0021-a-results-gate-is-the-correctness-test-for-analyzers.md), [scripts/results-gate/README.md](../../scripts/results-gate/README.md)).
- **Nightly runs**: API fuzzing ([scripts/api-fuzz/README.md](../../scripts/api-fuzz/README.md)) and monkey runs ([scripts/monkey/README.md](../../scripts/monkey/README.md)) open a `ci-failure` issue when they find something.

## Dependabot

Dependabot opens weekly grouped updates into `develop`, with a 3-day cooldown. `github.com/CodeClarityCE/*` modules are bumped only by `scripts/release-all.sh`.

Dependabot cannot see the pnpm overrides in the api's and frontend's `.cloud/docker/pnpm-workspace.yaml`, so its npm PRs fail with `ERR_PNPM_LOCKFILE_CONFIG_MISMATCH`. Run `scripts/fix-dependabot-lockfile.sh <api|frontend> <pr>` on each one.

## Status and housekeeping

- `scripts/ci-status.sh` prints one row per non-archived repository: submodule path, `ci` on `main` and `develop`, `CI_RELEASE`, private reporting, open PRs and other branches. `scripts/ci-status.sh --wait api#12 codeclarity-dev#200` waits for those PRs' `ci` and exits non-zero if any failed.
- `scripts/sync-labels.sh --check` lists the severity, contributor and triage labels a repository lacks; without `--check` it creates or edits them (see [../agents/triage-labels.md](../agents/triage-labels.md)).
- Each repository has its own `.github/CODEOWNERS`. The default PR template lives in `.github`'s `.github/pull_request_template.md`.
