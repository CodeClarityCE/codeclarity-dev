#!/bin/sh
# Removes the empty pnpm-workspace.yaml that Docker left in api/ and frontend/ while the dev stack
# mounted a file there: with it, pnpm run from that folder skips the root policy (#567).
# Keeps a file with content, and any file while the package's Compose file still mounts over it.
# Usage: sh .cloud/scripts/remove-empty-workspace-files.sh
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
for package in api frontend; do
	workspace_file="$root/$package/pnpm-workspace.yaml"
	compose_file="$root/$package/.cloud/docker/docker-compose.yaml"
	if [ ! -f "$workspace_file" ] || [ -s "$workspace_file" ] || [ ! -f "$compose_file" ]; then continue; fi
	if grep -q ':/app/pnpm-workspace.yaml' "$compose_file"; then continue; fi
	rm -f "$workspace_file"
	echo "Removed the empty $package/pnpm-workspace.yaml"
done
