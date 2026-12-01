#!/usr/bin/env bash
# Cascading release of every CodeClarityCE repo, in dependency order.
#
# For each repo:
#   1. bump CodeClarityCE go.mod requirements to the tags released upstream in
#      this run (or, for backend / codeclarity-dev, the submodule pointers; a moved
#      api or frontend pointer also regenerates the root pnpm-lock.yaml in Docker);
#   2. bump the version file CI checks (config.json, or package.json for
#      api / frontend) to the next vX.Y.(N+1), keeping its suffix (such as
#      -beta) unless --suffix names a new one;
#   3. open a develop -> main PR with gh, wait for its CI check, merge it;
#   4. wait for the main build to push the image and create the tag + GitHub
#      release (or create the release here, see below);
#   5. fast-forward develop onto main.
# The Go dependency graph is derived from each go.mod, so it never drifts.
#
# CI runs on GitHub Actions: each repo's .github/workflows/ci.yml calls the
# central workflows in CodeClarityCE/.github and ends in the required `ci` job.
# Who creates the release in step 4:
#   actions  the caller uses a releasing workflow (go-library, go-image,
#            node-image) or has its own release job (deployment), and the
#            repo variable CI_RELEASE is true;
#   workflow the repo has a .github/workflows/release.yml, which this script
#            dispatches on main with the tag and waits for (the umbrella's
#            runs the CLI on the released code and attaches CodeClarity's
#            SBOM; a failed run stops this script and leaves no tag);
#   script   the caller has no release jobs, so this script creates the
#            release itself.
# A releasing caller with CI_RELEASE off stops the run, since no image would ship.
# GitHub keeps one pending run per concurrency group, so a main push landing
# while another main run is queued can drop that queued run. If a tag never
# appears, re-run the repo's main CI run.
#
# Usage:
#   scripts/release-all.sh --dry-run            # print order and versions, change nothing
#   scripts/release-all.sh                      # release everything
#   scripts/release-all.sh --only backend/utilities/types
#   scripts/release-all.sh --yes                # don't ask before each release
#   scripts/release-all.sh --suffix beta        # switch every repo to -beta
#
# --suffix releases every repo whose latest tag lacks the suffix, changed or
# not, so the switch lands once across every version file and tag. Later runs
# keep the latest tag's suffix, so the flag is needed only for the switch.
#
# Before each repo with changes, it shows the new commits and dependency bumps
# and asks y (release) / n (keep current tag) / q (quit).
#
# Resumable: released (and declined) repos are recorded in scripts/.release-state
# and skipped; delete a line there to be asked again. A repo that failed midway
# resumes with the same version: every step is skipped once it is done.
#
# Env: CI_CHECK_PATTERN (regex of PR checks that must pass, default "^ci$"),
#      CI_TIMEOUT_SECONDS, TAG_TIMEOUT_SECONDS (default 3600 each),
#      RELEASE_WORKFLOW_TIMEOUT_SECONDS (default 9000: the SBOM job builds and starts a stack).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_FILE="$ROOT/scripts/.release-state"
CI_CHECK_PATTERN="${CI_CHECK_PATTERN:-^ci\$}"
CI_TIMEOUT_SECONDS="${CI_TIMEOUT_SECONDS:-3600}"
TAG_TIMEOUT_SECONDS="${TAG_TIMEOUT_SECONDS:-3600}"
RELEASE_WORKFLOW_TIMEOUT_SECONDS="${RELEASE_WORKFLOW_TIMEOUT_SECONDS:-9000}"
POLL_SECONDS=30

# Resolve our own modules straight from GitHub (no proxy.golang.org lag on
# fresh tags); everything else still goes through the proxy and the sumdb.
export GOWORK=off
export GONOPROXY="github.com/CodeClarityCE/*"

DRY_RUN=0
ASSUME_YES=0
ONLY=""
SUFFIX=""
parse_args() {
	while [[ $# -gt 0 ]]; do
		case "$1" in
		--dry-run) DRY_RUN=1 ;;
		-y | --yes) ASSUME_YES=1 ;;
		--only)
			ONLY="${2:?--only needs a repo path}"
			shift
			;;
		--suffix)
			SUFFIX="${2:?--suffix needs a name, such as beta}"
			[[ "$SUFFIX" =~ ^[a-z]+$ ]] || {
				echo "--suffix takes lowercase letters only, such as beta" >&2
				exit 2
			}
			shift
			;;
		-h | --help)
			sed -n '2,54p' "$0"
			exit 0
			;;
		*)
			echo "unknown argument: $1" >&2
			exit 2
			;;
		esac
		shift
	done
	ONLY="${ONLY%/}"
}

log() { printf '\033[1;34m[%s]\033[0m %s\n' "$1" "${*:2}" >&2; }
die() {
	printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2
	exit 1
}
in_repo() { git -C "$ROOT/$1" "${@:2}"; }
gh_in() { (cd "$ROOT/$1" && gh "${@:2}"); }

# ---------------------------------------------------------------------------
# Repo discovery
# ---------------------------------------------------------------------------

# Go submodules: the `use` block of backend/go.work, minus the backend itself.
mapfile -t GO_KEYS < <(
	sed -n '/^use (/,/^)/p' "$ROOT/backend/go.work" |
		sed -n 's#^[[:space:]]*\./\(.\+\)$#backend/\1#p'
)
SUPER_KEYS=(backend api frontend deployment .)

declare -A MODULE_OF KEY_OF
for key in "${GO_KEYS[@]}"; do
	mod="$(sed -n 's/^module[[:space:]]\+//p' "$ROOT/$key/go.mod")"
	MODULE_OF[$key]="$mod"
	KEY_OF[$mod]="$key"
done

# CodeClarityCE modules (in our set) that a Go submodule requires, as "mod version".
ccce_requires() {
	grep -oE 'github\.com/CodeClarityCE/[^[:space:]]+[[:space:]]+v[^[:space:]]+' "$ROOT/$1/go.mod" |
		while read -r mod ver; do
			[[ -n "${KEY_OF[$mod]:-}" && "$mod" != "${MODULE_OF[$1]}" ]] && echo "$mod $ver"
		done || true
}

topo_order() {
	for key in "${GO_KEYS[@]}"; do
		echo "$key $key"
		while read -r mod _; do
			[[ -n "$mod" ]] && echo "${KEY_OF[$mod]} $key"
		done < <(ccce_requires "$key")
	done | tsort
}

mapfile -t ORDER < <(topo_order)
ORDER+=("${SUPER_KEYS[@]}")

actions_caller() { echo "$ROOT/$1/.github/workflows/ci.yml"; }
has_actions() { [[ -f "$(actions_caller "$1")" ]]; }
# The caller uses a central workflow that has release jobs, or has its own (deployment's).
actions_can_release() {
	has_actions "$1" &&
		grep -qE "CodeClarityCE/\.github/.+/(go-library|go-image|node-image)\.yml@|vars\.CI_RELEASE == 'true'" "$(actions_caller "$1")"
}

# True when the repo variable CI_RELEASE is true (looked up once per repo).
declare -A CI_RELEASE_OF
ci_release_on() {
	if [[ -z "${CI_RELEASE_OF[$1]:-}" ]]; then
		CI_RELEASE_OF[$1]="$(gh_in "$1" variable get CI_RELEASE 2>/dev/null || echo unset)"
	fi
	[[ "${CI_RELEASE_OF[$1]}" == true ]]
}

# Actions releases once the repo variable CI_RELEASE is true.
actions_releases() {
	actions_can_release "$1" && ci_release_on "$1"
}

# The repo's own release workflow, dispatched on main with the new tag (the umbrella's attaches the SBOM).
# A release.yml without workflow_dispatch (backend's runs on cli-v* tags) is not one.
has_release_workflow() {
	grep -qs 'workflow_dispatch' "$ROOT/$1/.github/workflows/release.yml"
}

# Who creates the tag + GitHub release: workflow, actions or script.
releaser() {
	if has_release_workflow "$1"; then
		ci_release_on "$1" ||
			die "$1 has a release workflow but CI_RELEASE is not true (see docs/maintainers/ci-release-test.md)"
		echo workflow
	elif actions_releases "$1"; then
		echo actions
	elif actions_can_release "$1"; then
		die "$1 has a releasing caller but CI_RELEASE is not true (see docs/maintainers/ci-release-test.md)"
	else
		echo script
	fi
}

# Regex of the PR checks to wait on; empty when the repo has no CI.
check_pattern() {
	has_actions "$1" && echo "$CI_CHECK_PATTERN"
	return 0
}

# The file whose version the PR version check compares against main.
version_file() {
	if [[ -f "$ROOT/$1/config.json" ]]; then
		echo config.json
	elif [[ -f "$ROOT/$1/package.json" ]] && actions_can_release "$1"; then
		echo package.json
	fi
}

# ---------------------------------------------------------------------------
# Versions and state
# ---------------------------------------------------------------------------

declare -A NEWTAG
if [[ -f "$STATE_FILE" ]]; then
	while IFS='=' read -r key tag; do
		[[ -n "$key" ]] && NEWTAG[$key]="$tag"
	done <"$STATE_FILE"
fi

# The newest v* tag on main; git stops at one, since piping to head can kill git under pipefail.
latest_tag() {
	in_repo "$1" for-each-ref --count=1 --merged origin/main --sort=-v:refname --format='%(refname:strip=2)' 'refs/tags/v*'
}

# Next patch version; keeps the suffix unless a new one is given (beta for -beta).
bump() {
	local suffix
	[[ "$1" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)(.*)$ ]] || die "cannot bump version '$1'"
	suffix="${BASH_REMATCH[4]}"
	[[ -n "${2:-}" ]] && suffix="-$2"
	echo "v${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((BASH_REMATCH[3] + 1))$suffix"
}

# Version as written in the repo's version file (package.json has no "v").
# Version in main's version file, with a v prefix; empty when there is none.
main_version() {
	local file v
	file="$(version_file "$1")"
	[[ -z "$file" ]] && return 0
	v="$(in_repo "$1" show "origin/main:$file" 2>/dev/null | jq -r '.version // empty' 2>/dev/null || true)"
	[[ -n "$v" ]] && echo "v${v#v}"
	return 0
}

# Succeeds when $1 sorts after $2 by version.
version_gt() {
	[[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" == "$1" ]]
}

# Succeeds when the version lacks the --suffix being switched to.
needs_suffix() {
	[[ -n "$SUFFIX" && "$1" != *"-$SUFFIX" ]]
}

# Next version: one past the latest tag, unless main holds a merged release
# that never got its tag. Then reuse it, or go one past it if develop moved on
# or it lacks the new --suffix.
next_tag() {
	local key="$1" cur="$2" mainv
	mainv="$(main_version "$key")"
	if [[ -n "$mainv" ]] && version_gt "$mainv" "$cur"; then
		if in_repo "$key" merge-base --is-ancestor HEAD origin/main && ! needs_suffix "$mainv"; then
			echo "$mainv"
		else
			bump "$mainv" "$SUFFIX"
		fi
		return
	fi
	bump "$cur" "$SUFFIX"
}

file_version() {
	local file
	file="$(version_file "$1")"
	[[ -n "$file" ]] && jq -r .version "$ROOT/$1/$file"
}

set_file_version() {
	local key="$1" tag="$2" file value
	file="$(version_file "$key")"
	[[ -z "$file" ]] && return
	value="$tag"
	[[ "$file" == package.json ]] && value="${tag#v}"
	# Edit in place (first "version" key only) to keep the file's formatting.
	sed -i "0,/\"version\":[[:space:]]*\"[^\"]*\"/s//\"version\": \"$value\"/" "$ROOT/$key/$file"
	[[ "$(jq -r .version "$ROOT/$key/$file")" == "$value" ]] || die "$key: failed to set $file version"
	# Already bumped by an earlier, interrupted run.
	in_repo "$key" diff --quiet -- "$file" && return
	in_repo "$key" commit -q -m "Bump version to $tag" -- "$file"
}

record() {
	NEWTAG[$1]="$2"
	[[ $DRY_RUN -eq 1 ]] && return
	echo "$1=$2" >>"$STATE_FILE"
}

# "mod@tag" for each CodeClarityCE requirement that is behind its released tag.
pending_bumps() {
	while read -r mod ver; do
		[[ -z "$mod" ]] && continue
		local target="${NEWTAG[${KEY_OF[$mod]}]:-}"
		[[ -n "$target" && "$target" != "$ver" ]] && echo "$mod@$target"
	done < <(ccce_requires "$1")
}

submodule_paths() {
	case "$1" in
	backend) printf '%s\n' "${GO_KEYS[@]#backend/}" ;;
	.) echo backend api frontend deployment | tr ' ' '\n' ;;
	esac
}

# Calls "$@" every POLL_SECONDS until it succeeds; the callee dies on hard failure.
wait_until() {
	local timeout="$1" what="$2" waited=0
	shift 2
	until "$@"; do
		((waited >= timeout)) && die "timed out after ${timeout}s waiting for $what"
		log wait "$what (${waited}s)"
		sleep "$POLL_SECONDS"
		waited=$((waited + POLL_SECONDS))
	done
}

# ---------------------------------------------------------------------------
# Release steps
# ---------------------------------------------------------------------------

preflight() {
	local key fail=die
	[[ $DRY_RUN -eq 1 ]] && fail="log warn"
	if [[ $DRY_RUN -eq 0 ]]; then
		command -v gh >/dev/null || die "gh is not installed"
		command -v jq >/dev/null || die "jq is not installed"
		# The umbrella step regenerates the root lockfile in Docker, or through the devcontainer broker;
		# fail before any repo is released.
		[[ -n "$ONLY" && "$ONLY" != . ]] || command -v docker >/dev/null || [[ -e "${CODECLARITY_BROKER_SOCKET:-/run/codeclarity-broker/broker.sock}" ]] ||
			die "docker is not installed, and there is no devcontainer broker"
		gh auth status >/dev/null 2>&1 || die "gh is not authenticated (run: gh auth login)"
		[[ $ASSUME_YES -eq 1 ]] || { : </dev/tty; } 2>/dev/null || die "no terminal to ask on; use --yes"
	fi
	for key in "${ORDER[@]}"; do
		[[ -n "$ONLY" && "$key" != "$ONLY" ]] && continue
		[[ "$(in_repo "$key" branch --show-current)" == develop ]] || $fail "$key is not on develop"
		# shellcheck disable=SC2015 # fail runs when either diff finds changes, as intended
		in_repo "$key" diff --quiet --ignore-submodules=all &&
			in_repo "$key" diff --cached --quiet --ignore-submodules=all ||
			$fail "$key has uncommitted changes"
	done
}

sync_develop() {
	in_repo "$1" fetch -q --tags origin
	in_repo "$1" pull -q --ff-only origin develop
}

# Tidies go.mod and compiles every package; -o /dev/null so no binary lands in the repo.
tidy_build() {
	(cd "$ROOT/$1" && go mod tidy && go build -o /dev/null ./...) || die "$1: tidy/build failed"
}

bump_go_deps() {
	local key="$1" attempt
	local -a bumps
	mapfile -t bumps < <(pending_bumps "$key")
	[[ ${#bumps[@]} -eq 0 ]] && return

	log "$key" "go get ${bumps[*]}"
	for attempt in 1 2 3 4 5; do
		(cd "$ROOT/$key" && go get "${bumps[@]}") && break
		[[ $attempt -eq 5 ]] && die "$key: go get failed"
		log "$key" "go get failed, retrying in 20s (sumdb may not know the new tag yet)"
		sleep 20
	done
	tidy_build "$key"

	if ! in_repo "$key" diff --quiet -- go.mod go.sum; then
		in_repo "$key" commit -q -m "Update go dependencies" -- go.mod go.sum
	fi
}

bump_submodules() {
	local key="$1" sub
	while read -r sub; do
		in_repo "$key" add -- "$sub"
	done < <(submodule_paths "$key")
	# The root workspace resolves api and frontend, so a moved pointer needs a new root lockfile.
	if [[ "$key" == . && -f "$ROOT/pnpm-lock.yaml" ]] && ! in_repo . diff --cached --quiet -- api frontend; then
		log . "regenerate the root pnpm-lock.yaml"
		bash "$ROOT/scripts/root-lockfile.sh" update || die ".: could not regenerate the root pnpm-lock.yaml"
		in_repo . add -- pnpm-lock.yaml
	fi
	if ! in_repo "$key" diff --cached --quiet; then
		log "$key" "commit submodule pointers"
		in_repo "$key" commit -q -m "Update submodules"
	fi
}

# Succeeds once every check matching the regex passed; dies on failure.
ci_passed() {
	local key="$1" pr="$2" re="$3" checks failed
	checks="$(gh_in "$key" pr checks "$pr" --json name,bucket,event 2>/dev/null || true)"
	checks="$(jq -c --arg re "$re" '[.[]? | select(.name | test($re; "i"))]' <<<"${checks:-[]}")"
	# Actions also runs ci for the develop push; only the PR's own run counts.
	if [[ "$re" == "$CI_CHECK_PATTERN" ]]; then
		checks="$(jq -c '[.[] | select(.event == "pull_request")]' <<<"$checks")"
	fi
	failed="$(jq -r '[.[] | select(.bucket == "fail" or .bucket == "cancel") | .name] | join(", ")' <<<"$checks")"
	[[ -n "$failed" ]] && die "$key: PR #$pr checks failed: $failed"
	[[ "$(jq 'length' <<<"$checks")" -gt 0 ]] &&
		[[ "$(jq '[.[] | select(.bucket == "pending")] | length' <<<"$checks")" -eq 0 ]]
}

pr_merged() {
	local state
	state="$(gh_in "$1" pr view "$2" --json state -q .state)"
	[[ "$state" == CLOSED ]] && die "$1: PR #$2 was closed"
	[[ "$state" == MERGED ]]
}

tag_on_remote() {
	[[ -n "$(in_repo "$1" ls-remote --tags origin "refs/tags/$2")" ]]
}

# Succeeds once the merge is accepted; dies when the PR is closed.
try_merge() {
	pr_merged "$1" "$2" && return
	gh_in "$1" pr merge "$2" --merge
}

merge_pr() {
	local key="$1" tag="$2" pr re
	pr="$(gh_in "$key" pr list --base main --head develop --state open --json number -q '.[0].number')"
	if [[ -z "$pr" ]]; then
		pr="$(gh_in "$key" pr create --base main --head develop \
			--title "Release $tag" --body "Release $tag" | grep -oE '[0-9]+$')"
	fi
	log "$key" "PR #$pr opened"

	re="$(check_pattern "$key")"
	if [[ -n "$re" ]]; then
		wait_until "$CI_TIMEOUT_SECONDS" "$key PR #$pr checks /$re/" ci_passed "$key" "$pr" "$re"
	fi
	log "$key" "merging PR #$pr"
	# A required check can still be settling right after ci passes, so retry.
	wait_until "$CI_TIMEOUT_SECONDS" "$key PR #$pr to accept the merge" try_merge "$key" "$pr"
	wait_until "$CI_TIMEOUT_SECONDS" "$key PR #$pr to merge" pr_merged "$key" "$pr"
}

# Succeeds once the tag exists; dies when the release workflow run for it, started since $3, failed.
release_workflow_done() {
	local key="$1" tag="$2" since="$3" run
	tag_on_remote "$key" "$tag" && return
	run="$(gh_in "$key" run list --workflow release.yml --branch main --event workflow_dispatch --limit 20 \
		--json displayTitle,status,conclusion,createdAt,url |
		jq -c --arg title "Release $tag" --arg since "$since" \
			'[.[] | select(.displayTitle == $title and .createdAt >= $since)] | sort_by(.createdAt) | last // empty')"
	[[ -z "$run" || "$(jq -r .status <<<"$run")" != completed ]] && return 1
	[[ "$(jq -r .conclusion <<<"$run")" == success ]] && return 1
	die "$key: the Release workflow for $tag ended with $(jq -r .conclusion <<<"$run"), so nothing was released: $(jq -r .url <<<"$run")"
}

publish_tag() {
	local key="$1" tag="$2" prerelease=false by since
	tag_on_remote "$key" "$tag" && return
	by="$(releaser "$key")" || exit 1
	case "$by" in
	workflow)
		since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
		gh_in "$key" workflow run release.yml --ref main -f "version=$tag"
		log "$key" "dispatched the Release workflow for $tag"
		wait_until "$RELEASE_WORKFLOW_TIMEOUT_SECONDS" "the Release workflow to release $key $tag" release_workflow_done "$key" "$tag" "$since"
		;;
	actions)
		log "$key" "waiting for the Actions main run (if it failed or never ran, re-run it)"
		wait_until "$TAG_TIMEOUT_SECONDS" "Actions to release $key $tag" tag_on_remote "$key" "$tag"
		;;
	*)
		[[ "$tag" =~ alpha|beta ]] && prerelease=true
		gh_in "$key" release create "$tag" --target main --title "Release $tag" \
			--generate-notes --prerelease="$prerelease"
		;;
	esac
}

# Fast-forward develop onto main (picks up the release merge commit).
finish_develop() {
	in_repo "$1" fetch -q --tags origin
	in_repo "$1" merge-base --is-ancestor origin/main HEAD && return
	in_repo "$1" merge -q --ff-only origin/main
	in_repo "$1" push -q origin develop
}

# Submodule paths of a super-repo whose checked-out commit differs from the pointer.
moved_submodules() {
	local sub
	while read -r sub; do
		in_repo "$1" diff --quiet -- "$sub" || echo "$sub"
	done < <(submodule_paths "$1")
}

# Shows what would be released; returns 0 for yes, 1 for no, exits on quit.
confirm() {
	local key="$1" cur="$2" tag="$3" answer
	shift 3
	[[ $ASSUME_YES -eq 1 ]] && return 0
	{
		printf '\n\033[1m%s: %s -> %s\033[0m\n' "$key" "$cur" "$tag"
		in_repo "$key" log -20 --oneline --no-decorate "$cur..HEAD" | sed 's/^/  /'
		[[ $# -gt 0 ]] && printf '  + %s\n' "$@"
	} >&2
	while :; do
		read -r -p "Release $key as $tag? [y/n/q] " answer </dev/tty
		case "$answer" in
		y | Y) return 0 ;;
		n | N) return 1 ;;
		q | Q) exit 0 ;;
		esac
	done
}

release() {
	local key="$1" cur tag
	local -a changes=()

	if [[ -n "${NEWTAG[$key]:-}" ]]; then
		log "$key" "already handled: ${NEWTAG[$key]} (state file)"
		return
	fi
	# Stops here, before any PR, if the repo can't release.
	releaser "$key" >/dev/null

	sync_develop "$key"
	cur="$(latest_tag "$key")"
	if [[ -n "${MODULE_OF[$key]:-}" ]]; then
		mapfile -t changes < <(pending_bumps "$key")
	else
		mapfile -t changes < <(moved_submodules "$key" | sed 's/$/ (submodule moved)/')
	fi

	# Nothing on develop beyond the latest tag and no new suffix. Also covers a run
	# that died after the tag but before develop was fast-forwarded: no second version.
	if in_repo "$key" merge-base --is-ancestor HEAD "$cur" && [[ ${#changes[@]} -eq 0 ]] && ! needs_suffix "$cur"; then
		log "$key" "nothing new since $cur"
		finish_develop "$key"
		record "$key" "$cur"
		return
	fi

	# Same number on a resumed run: the tag doesn't exist until the release finishes.
	tag="$(next_tag "$key" "$cur")"
	if ! confirm "$key" "$cur" "$tag" "${changes[@]}"; then
		log "$key" "skipped, dependents stay on $cur"
		record "$key" "$cur"
		return
	fi

	if [[ -n "${MODULE_OF[$key]:-}" ]]; then bump_go_deps "$key"; else bump_submodules "$key"; fi
	set_file_version "$key" "$tag"
	in_repo "$key" push -q origin develop

	# Skipped when the PR was already merged by an earlier, interrupted run.
	in_repo "$key" merge-base --is-ancestor HEAD origin/main || merge_pr "$key" "$tag"
	publish_tag "$key" "$tag"

	finish_develop "$key"
	record "$key" "$tag"
	log "$key" "released $tag"
}

plan() {
	local key="$1" cur ahead tag reason by check note=""
	local -a bumps=()
	in_repo "$key" fetch -q --tags origin
	cur="$(latest_tag "$key")"
	ahead="$(in_repo "$key" rev-list --count "$cur..origin/develop")"
	by="$(releaser "$key")"
	check="$(check_pattern "$key")"

	if [[ -n "${MODULE_OF[$key]:-}" ]]; then
		mapfile -t bumps < <(pending_bumps "$key")
	elif [[ "$key" == backend || "$key" == . ]]; then
		ahead=$((ahead + 1)) # submodule pointers will move
	fi

	local fv
	fv="$(file_version "$key" || true)"
	[[ -n "$fv" && "v${fv#v}" != "$cur" ]] && note="[$(version_file "$key") says $fv] "

	if [[ -n "${NEWTAG[$key]:-}" ]]; then
		tag="${NEWTAG[$key]}"
		reason="done"
	elif ((ahead > 0 || ${#bumps[@]} > 0)); then
		tag="$(next_tag "$key" "$cur")"
		reason="$ahead commits"
	elif needs_suffix "$cur"; then
		tag="$(next_tag "$key" "$cur")"
		reason="new suffix"
	else
		tag="$cur"
		reason="unchanged"
	fi
	NEWTAG[$key]="$tag"
	printf '%-32s %-15s -> %-15s %-12s %-8s %-9s %s%s\n' "$key" "$cur" "$tag" "$reason" "$by" "/${check:--}/" "$note" "${bumps[*]#github.com/CodeClarityCE/}"
}

main() {
	parse_args "$@"
	preflight
	# shellcheck disable=SC2076 # literal match of a whole name in the list
	[[ -n "$ONLY" && ! " ${ORDER[*]} " =~ " $ONLY " ]] && die "unknown repo '$ONLY' (expected one of: ${ORDER[*]})"

	if [[ $DRY_RUN -eq 1 ]]; then
		log plan "PR checks: /$CI_CHECK_PATTERN/ in repos with an Actions caller"
		printf '%-32s %-15s    %-15s %-12s %-8s %-9s %s\n' repo current next reason releaser check notes
	fi
	for key in "${ORDER[@]}"; do
		[[ -n "$ONLY" && "$key" != "$ONLY" ]] && continue
		if [[ $DRY_RUN -eq 1 ]]; then plan "$key"; else release "$key"; fi
	done
}

# Sourcing defines the functions only, for scripts/tests/release-all.bats.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
	main "$@"
fi
