#!/bin/sh
# Checks every AI scan tools container, in the dev stack and in production: no network, a read-only
# root, no capabilities, no new privileges, no secrets, and only its scratch volume (read-only), its
# socket volume and a tmpfs mounted.
# Usage: sh .cloud/scripts/tests/ai-scan-tools.test.sh
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)

files="deployment/docker-compose.yaml backend/services/ai-scan/.cloud/docker/docker-compose.yaml"

passed=0
failed=0
check() {
	if [ "$2" = ok ]; then
		echo "ok   $1"
		passed=$((passed + 1))
	else
		echo "FAIL $1"
		failed=$((failed + 1))
	fi
}

# Prints the block of one service: its lines up to the next key at the same indent.
service_block() {
	awk -v name="  $2:" '
		$0 == name { inside = 1; next }
		inside && /^  [^ #]/ { exit }
		inside && /^[^ #]/ { exit }
		inside { print }
	' "$1"
}

for file in $files; do
	path="$root/$file"
	if [ ! -f "$path" ]; then
		check "$file exists" bad
		continue
	fi
	services=$(grep -oE '^  ai-scan-tools-[0-9]+:' "$path" | tr -d ' :')
	[ -n "$services" ] && r=ok || r=bad
	check "$file declares a tools container" "$r"
	for svc in $services; do
		n=${svc#ai-scan-tools-}
		block=$(service_block "$path" "$svc")
		for want in "network_mode: none" "read_only: true" "cap_drop: [ALL]" 'security_opt: ["no-new-privileges:true"]'; do
			printf '%s\n' "$block" | grep -qxF "    $want" && r=ok || r=bad
			check "$file $svc: $want" "$r"
		done
		printf '%s\n' "$block" | grep -qE '^    (env_file|entrypoint|networks|ports|cap_add|privileged|extra_hosts):' && r=bad || r=ok
		check "$file $svc: no env file, entrypoint, network, port or extra privilege" "$r"
		printf '%s\n' "$block" | grep -q 'secrets' && r=bad || r=ok
		check "$file $svc: mounts no secrets" "$r"
		# Every mount is the pair's scratch (read-only), its socket, or the /tmp tmpfs.
		mounts=$(printf '%s\n' "$block" | awk '/^    volumes:/ { v = 1; next } v && /^    [^ ]/ { v = 0 } v' | grep -E '^      - ' | sed 's/^      - //')
		bad=0
		for m in $mounts; do
			case "$m" in
			"ai-scan-scratch-$n:/scratch:ro" | "ai-scan-socket-$n:/run/ai-scan-tools" | "type:" | "tmpfs" | "target:" | "/tmp") ;;
			*) bad=1 ;;
			esac
		done
		printf '%s\n' "$mounts" | grep -qx "ai-scan-scratch-$n:/scratch:ro" || bad=1
		[ "$bad" -eq 0 ] && r=ok || r=bad
		check "$file $svc: mounts only its scratch read-only, its socket and /tmp" "$r"
	done
done

echo "$passed passed, $failed failed"
[ "$failed" -eq 0 ]
