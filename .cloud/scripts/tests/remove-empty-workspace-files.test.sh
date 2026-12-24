#!/bin/sh
# Tests that make up removes the empty pnpm-workspace.yaml Docker left in api/ and frontend/, on
# the host and through the broker, and keeps any other.
# Usage: sh .cloud/scripts/tests/remove-empty-workspace-files.test.sh
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
chmod +x "$here"/stubs/*
PATH="$here/stubs:$PATH"
export PATH

passed=0 failed=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
STUB_DOCKER_LOG="$work/docker-calls"
STUB_BROKER_LOG="$work/broker-calls"
export STUB_DOCKER_LOG STUB_BROKER_LOG

check() {
	if [ "$2" = ok ]; then
		passed=$((passed + 1))
		echo "ok   $1"
	else
		failed=$((failed + 1))
		echo "FAIL $1"
		sed 's/^/     /' "$work/out"
	fi
}

# A copy of the repo parts make up uses, with the dev certificate already there.
repo="$work/repo"
mkdir -p "$repo/.cloud/docker/certs/rabbitmq"
cp "$root/Makefile" "$repo/"
cp -R "$root/.cloud/scripts" "$repo/.cloud/"
cp -R "$root/.cloud/docker/scripts" "$root/.cloud/docker/compose-files.txt" "$repo/.cloud/docker/"
touch "$repo/.cloud/docker/certs/rabbitmq/server.crt" "$repo/.cloud/docker/certs/rabbitmq/server.key"

# Gives both packages an empty pnpm-workspace.yaml, with their settings mounted at $1.
packages_mounting_at() {
	for package in api frontend; do
		mkdir -p "$repo/$package/.cloud/docker"
		echo "      - ../../$package/.cloud/docker/pnpm-workspace.yaml:$1:ro" >"$repo/$package/.cloud/docker/docker-compose.yaml"
		: >"$repo/$package/pnpm-workspace.yaml"
	done
}

remove() {
	sh "$repo/.cloud/scripts/remove-empty-workspace-files.sh" >"$work/out" 2>&1
}

packages_mounting_at /pnpm-workspace.yaml
result=ok
remove || result=bad
if [ -e "$repo/api/pnpm-workspace.yaml" ] || [ -e "$repo/frontend/pnpm-workspace.yaml" ]; then result=bad; fi
[ -f "$repo/api/.cloud/docker/docker-compose.yaml" ] || result=bad
check "the empty files are removed" $result

result=ok
remove || result=bad
[ -s "$work/out" ] && result=bad
check "a second run does nothing and prints nothing" $result

packages_mounting_at /pnpm-workspace.yaml
echo "minimumReleaseAge: 4320" >"$repo/api/pnpm-workspace.yaml"
result=ok
remove || result=bad
[ "$(cat "$repo/api/pnpm-workspace.yaml")" = "minimumReleaseAge: 4320" ] || result=bad
[ -e "$repo/frontend/pnpm-workspace.yaml" ] && result=bad
check "a file with content is kept, and the other package's empty one removed" $result

packages_mounting_at /app/pnpm-workspace.yaml
result=ok
remove || result=bad
if [ ! -f "$repo/api/pnpm-workspace.yaml" ] || [ ! -f "$repo/frontend/pnpm-workspace.yaml" ]; then result=bad; fi
check "the files stay while the stack still mounts over them" $result

# A socket file, so make takes the broker path.
socket="$work/broker.sock"
python3 -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$socket"
for path in host broker; do
	packages_mounting_at /pnpm-workspace.yaml
	: >"$STUB_DOCKER_LOG"
	: >"$STUB_BROKER_LOG"
	if [ "$path" = broker ]; then
		set -- BROKER_SOCKET="$socket" BROKER="sh $here/stubs/broker"
	else
		set -- BROKER_SOCKET="$work/no-socket"
	fi
	result=ok
	make --no-print-directory -C "$repo" up "$@" >"$work/out" 2>&1 || result=bad
	if [ -e "$repo/api/pnpm-workspace.yaml" ] || [ -e "$repo/frontend/pnpm-workspace.yaml" ]; then result=bad; fi
	if [ "$path" = broker ]; then
		grep -q '^up ' "$STUB_BROKER_LOG" || result=bad
	else
		grep -q ' up -d$' "$STUB_DOCKER_LOG" || result=bad
	fi
	check "$path: make up removes the empty files, then starts the stack" $result
done

rm -rf "$repo/api" "$repo/frontend"
result=ok
remove || result=bad
check "missing submodules are no error" $result

echo "$passed passed, $failed failed"
[ "$failed" -eq 0 ]
