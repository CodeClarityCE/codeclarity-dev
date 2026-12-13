#!/bin/sh
# Checks deployment's rabbitmq-definitions.json: every queue argument is one RabbitMQ 4.3 accepts
# for that queue's type, and ai_scan_steps is declared as the AI scan service and the API declare it.
# With RABBITMQ_MGMT_URL (e.g. http://guest:guest@localhost:15672) it also imports the file into a
# throwaway vhost of that broker.
# Usage: sh .cloud/scripts/tests/rabbitmq-definitions.test.sh
# Env: DEPLOYMENT_DIR, API_DIR, AI_SCAN_DIR (default: the submodules).
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
definitions="${DEPLOYMENT_DIR:-$root/deployment}/config/rabbitmq-definitions.json"
api_args="${API_DIR:-$root/api}/src/codeclarity_modules/ai_scans/ai-scan-step-publisher.ts"
go_args="${AI_SCAN_DIR:-$root/backend/services/ai-scan}/internal/queue/queue.go"

# Arguments RabbitMQ 4.3.6 accepts at declaration, probed per type through its management API.
classic_args="x-queue-type x-dead-letter-exchange x-dead-letter-routing-key x-expires x-max-length
x-max-length-bytes x-max-priority x-message-ttl x-overflow x-queue-mode x-queue-version
x-single-active-consumer x-queue-leader-locator"
quorum_args="x-queue-type x-dead-letter-exchange x-dead-letter-routing-key x-dead-letter-strategy
x-expires x-max-length x-max-length-bytes x-message-ttl x-overflow x-single-active-consumer
x-queue-leader-locator x-delivery-limit x-consumer-timeout x-consumer-disconnected-timeout
x-quorum-initial-group-size x-quorum-target-group-size x-max-in-memory-length x-max-in-memory-bytes"

passed=0 failed=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

check() {
	if [ "$2" = ok ]; then
		passed=$((passed + 1))
		echo "ok   $1"
	else
		failed=$((failed + 1))
		echo "FAIL $1"
		sed 's/^/     /' "$work/out" 2>/dev/null
	fi
}

# Prints "<queue> <type> <argument>" for every queue argument in a definitions file.
queue_args() {
	jq -r '.queues[] | (.arguments["x-queue-type"] // "classic") as $t
		| .name as $n | (.arguments // {}) | keys[] | "\($n) \($t) \(.)"' "$1"
}

# Succeeds when every queue argument in a definitions file is accepted for its queue type.
arguments_accepted() {
	queue_args "$1" >"$work/args" || return 1
	bad=0
	while read -r queue type arg; do
		case $type in
		classic) allowed=$classic_args ;;
		quorum) allowed=$quorum_args ;;
		*) allowed="" ;;
		esac
		printf '%s\n' "$allowed" | tr ' ' '\n' | grep -qx -- "$arg" || {
			echo "queue $queue ($type) has $arg, which RabbitMQ refuses for that type" >>"$work/out"
			bad=1
		}
	done <"$work/args"
	[ "$bad" = 0 ]
}

# Prints the sorted x- argument keys in the lines of a file between two patterns.
keys_between() {
	sed -n "/$2/,/$3/p" "$1" | grep -oE '"x-[a-z-]+"' | tr -d '"' | sort
}

test_every_queue_argument_is_accepted_for_its_type() {
	: >"$work/out"
	result=ok
	arguments_accepted "$definitions" || result=bad
	check "every queue argument in rabbitmq-definitions.json is one RabbitMQ accepts for its type" $result
}

test_the_check_refuses_a_consumer_timeout_on_a_classic_queue() {
	: >"$work/out"
	printf '%s' '{"queues":[{"name":"q","arguments":{"x-consumer-timeout":1}}]}' >"$work/classic.json"
	printf '%s' '{"queues":[{"name":"q","arguments":{"x-queue-type":"quorum","x-max-priority":5}}]}' >"$work/quorum.json"
	result=ok
	arguments_accepted "$work/classic.json" && result=bad
	arguments_accepted "$work/quorum.json" && result=bad
	: >"$work/out"
	check "the check refuses arguments a queue type does not accept" $result
}

test_ai_scan_steps_matches_the_service_and_the_api() {
	: >"$work/out"
	result=ok
	jq -r '.queues[] | select(.name == "ai_scan_steps") | .arguments | keys[]' "$definitions" | sort >"$work/want"
	[ -s "$work/want" ] || {
		echo "rabbitmq-definitions.json does not declare ai_scan_steps with arguments" >>"$work/out"
		result=bad
	}
	type=$(jq -r '.queues[] | select(.name == "ai_scan_steps") | .arguments["x-queue-type"]' "$definitions")
	keys_between "$go_args" '^func Args()' '^}' >"$work/go"
	keys_between "$api_args" 'AI_SCAN_STEPS_QUEUE_ARGS = {' '};' >"$work/api"
	for side in go api; do
		cmp -s "$work/want" "$work/$side" || {
			echo "$side declares ai_scan_steps with $(tr '\n' ' ' <"$work/$side"), definitions with $(tr '\n' ' ' <"$work/want")" >>"$work/out"
			result=bad
		}
	done
	grep -q "\"x-queue-type\": *\"$type\"" "$go_args" || result=bad
	grep -q "\"x-queue-type\": *\"$type\"" "$api_args" || result=bad
	check "ai_scan_steps has the same argument keys and queue type in definitions, service and API" $result
}

test_the_broker_imports_the_definitions() {
	if [ -z "$RABBITMQ_MGMT_URL" ]; then
		echo "skip the broker imports the definitions (RABBITMQ_MGMT_URL unset)"
		return
	fi
	: >"$work/out"
	result=ok
	vhost="definitions-test-$$"
	api="$RABBITMQ_MGMT_URL/api"
	curl -fsS -X PUT -H content-type:application/json "$api/vhosts/$vhost" >>"$work/out" 2>&1 || result=bad
	curl -fsS -X POST -H content-type:application/json --data-binary @"$definitions" \
		"$api/definitions/$vhost" >>"$work/out" 2>&1 || result=bad
	curl -fsS -X DELETE "$api/vhosts/$vhost" >>"$work/out" 2>&1
	check "the broker imports rabbitmq-definitions.json" $result
}

test_every_queue_argument_is_accepted_for_its_type
test_the_check_refuses_a_consumer_timeout_on_a_classic_queue
test_ai_scan_steps_matches_the_service_and_the_api
test_the_broker_imports_the_definitions

echo "$passed passed, $failed failed"
[ "$failed" = 0 ]
