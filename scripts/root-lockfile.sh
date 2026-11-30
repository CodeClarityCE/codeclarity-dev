#!/usr/bin/env bash
# Checks or regenerates the root pnpm-lock.yaml for the workspace packages' package.json (api and
# frontend), with the pnpm root package.json pins, in the pinned Node image. Needs Docker, or in the
# devcontainer the broker, whose root-lockfile command runs the same image.
# Usage: scripts/root-lockfile.sh check    # fail when pnpm-lock.yaml is out of date; writes nothing
#        scripts/root-lockfile.sh update   # rewrite pnpm-lock.yaml in place
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Keep in sync with NODE_IMAGE in .github/workflows/ci.yml and the api and frontend toolchain target.
NODE_IMAGE="${NODE_IMAGE:-node:26.10.0-alpine@sha256:0b36e8c136b94cd4fcf02188228e76c31ad5872eef3fec8cbd2eee500cfd9e80}"
# The toolchain target's corepack (keep in sync with the Dockerfiles), for npm ci, which checks its sha512.
# The broker pins the same image and corepack (.devcontainer/broker/lockfile.go); root-lockfile.bats keeps them equal.
COREPACK_PACKAGE='{"private":true,"dependencies":{"corepack":"0.36.0"}}'
COREPACK_LOCK='{"lockfileVersion":3,"requires":true,"packages":{"":{"dependencies":{"corepack":"0.36.0"}},"node_modules/corepack":{"version":"0.36.0","resolved":"https://registry.npmjs.org/corepack/-/corepack-0.36.0.tgz","integrity":"sha512-SiiJsBhZqdBiPHTEl6OT3sASrRrKIcYTQMsVGXx6EE/gM8WFMwYjeIX8Tt8RiU4Iv2J6LbT8KpGfCOsBpRWB/w==","bin":{"corepack":"dist/corepack.js","pnpm":"dist/pnpm.js","pnpx":"dist/pnpx.js","yarn":"dist/yarn.js","yarnpkg":"dist/yarnpkg.js"}}}}'

usage() {
	sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
	printf 'error: %s\n' "$*" >&2
	exit 1
}

# The workspace package directories listed under packages: in pnpm-workspace.yaml.
workspace_packages() {
	sed -n '/^packages:/,/^[^[:space:]-]/s/^[[:space:]]*-[[:space:]]*\(.*\)$/\1/p' "$ROOT/pnpm-workspace.yaml" |
		tr -d "\"'" | tr '\n' ' '
}

# Runs pnpm install --lockfile-only in the Node image. check works on a copy of the manifests and
# mounts the repo read-only; update writes /repo/pnpm-lock.yaml as the calling user.
run_pnpm() {
	local mode="$1" mount=/repo flags=""
	[[ "$mode" == check ]] && mount=/repo:ro flags=--frozen-lockfile
	# corepack checks pnpm against packageManager's sha512.
	# shellcheck disable=SC2016 # expanded by the container's sh
	docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:$mount" -w /repo \
		-e HOME=/tmp -e COREPACK_HOME=/tmp/corepack-home -e COREPACK_ENABLE_DOWNLOAD_PROMPT=0 -e CI=true \
		-e MODE="$mode" -e FLAGS="$flags" -e PACKAGES="$(workspace_packages)" \
		-e COREPACK_PACKAGE="$COREPACK_PACKAGE" -e COREPACK_LOCK="$COREPACK_LOCK" \
		"$NODE_IMAGE" sh -euc '
			mkdir /tmp/corepack
			printf "%s\n" "$COREPACK_PACKAGE" >/tmp/corepack/package.json
			printf "%s\n" "$COREPACK_LOCK" >/tmp/corepack/package-lock.json
			npm ci --prefix /tmp/corepack --ignore-scripts --no-audit --no-fund --silent >/dev/null
			dir=/repo
			if [ "$MODE" = check ]; then
				dir=/tmp/work
				mkdir -p "$dir"
				for f in package.json pnpm-workspace.yaml pnpm-lock.yaml .npmrc; do
					[ ! -f "$f" ] || cp "$f" "$dir/"
				done
				for p in $PACKAGES; do
					mkdir -p "$dir/$p"
					cp "$p/package.json" "$dir/$p/"
				done
			fi
			cd "$dir"
			/tmp/corepack/node_modules/.bin/corepack pnpm install --lockfile-only $FLAGS
		'
}

# The devcontainer broker's socket and client; the tests point them elsewhere.
BROKER_SOCKET="${CODECLARITY_BROKER_SOCKET:-/run/codeclarity-broker/broker.sock}"
BROKER_CLIENT="${CODECLARITY_BROKER_CLIENT:-$ROOT/.devcontainer/broker-client.sh}"

# Exit status of run_broker when the regenerated lockfile differs from pnpm-lock.yaml.
STALE=3

# Gets the regenerated lockfile from the broker. update writes it; check compares it with pnpm-lock.yaml.
run_broker() {
	local mode="$1" lock status=0
	lock="$(mktemp)"
	sh "$BROKER_CLIENT" root-lockfile >"$lock" || status=$?
	if ((status != 0)); then
		cat "$lock"
		rm -f "$lock"
		return "$status"
	fi
	if [[ "$mode" == update ]]; then
		cat "$lock" >"$ROOT/pnpm-lock.yaml"
	elif ! cmp -s "$lock" "$ROOT/pnpm-lock.yaml"; then
		diff -u "$ROOT/pnpm-lock.yaml" "$lock" | head -n 60 || true
		status=$STALE
	fi
	rm -f "$lock"
	return "$status"
}

main() {
	local mode="${1:-}" status=0
	case "$mode" in
	check | update) ;;
	-h | --help)
		usage
		return 0
		;;
	*)
		usage >&2
		exit 2
		;;
	esac
	local run=run_pnpm
	if ! command -v docker >/dev/null; then
		[[ -e "$BROKER_SOCKET" ]] || die "docker is not installed, and there is no devcontainer broker at $BROKER_SOCKET"
		run=run_broker
	fi
	# Global, so the EXIT trap still sees it after main returns.
	out="$(mktemp)"
	trap 'rm -f "$out"' EXIT
	"$run" "$mode" 2>&1 | tee "$out" || status=$?
	((status == 0)) && return 0

	if grep -q minimumReleaseAge "$out"; then
		die "pnpm refused a version published less than minimumReleaseAge (pnpm-workspace.yaml) ago. Wait until it is old enough, then run scripts/root-lockfile.sh update again."
	fi
	if [[ "$mode" == check ]] && { [[ "$run" == run_broker ]] && ((status == STALE)) || grep -qE 'ERR_PNPM_(OUTDATED_LOCKFILE|LOCKFILE_CONFIG_MISMATCH)' "$out"; }; then
		[[ "${GITHUB_ACTIONS:-}" == true ]] &&
			echo "::error file=pnpm-lock.yaml::The root pnpm-lock.yaml is out of date with the workspace package.json files. Run scripts/root-lockfile.sh update and commit pnpm-lock.yaml."
		die "the root pnpm-lock.yaml is out of date with the workspace package.json files (pnpm names the importer and specifiers above). Run scripts/root-lockfile.sh update and commit pnpm-lock.yaml."
	fi
	[[ "$mode" == check ]] && die "the root lockfile check failed before pnpm could compare it (see above)"
	die "pnpm could not regenerate the root pnpm-lock.yaml (see above)"
}

main "$@"
