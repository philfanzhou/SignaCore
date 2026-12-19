#!/usr/bin/env bash
#
# Pull container images, retrying only the failures that a retry can actually fix.
#
# Anonymous pulls intermittently fail with "unauthorized: authentication required" or a rate-limit
# message. That fails the job for a reason unrelated to the change under test, and the message
# points at credentials rather than at the registry being unhappy. Everything pulled here is
# public, so those responses are treated as transient. Anything else fails on the first attempt,
# so a missing or misspelled image is still reported immediately.
#
# Each attempt is bounded by DOCKER_PULL_TIMEOUT seconds (default 180): a stalled layer pull once
# held a CI job for 910 seconds. A timeout is treated as transient and retried.
set -euo pipefail

readonly attempts=3
readonly pull_timeout="${DOCKER_PULL_TIMEOUT:-180}"
if ! [[ "$pull_timeout" =~ ^[1-9][0-9]*$ ]]; then
  echo "DOCKER_PULL_TIMEOUT must be a positive integer number of seconds." >&2
  exit 2
fi

if [ "$#" -eq 0 ]; then
  echo "usage: docker-pull.sh IMAGE [IMAGE...]" >&2
  exit 2
fi

for image in "$@"; do
  echo "::group::docker pull ${image}"
  started=$SECONDS

  for attempt in $(seq 1 "$attempts"); do
    set +e
    pull_output=$(timeout --kill-after=10 "$pull_timeout" docker pull "$image" 2>&1)
    pull_status=$?
    set -e

    if [ "$pull_status" -eq 0 ]; then
      printf '%s\n' "$pull_output"
      echo "Pulled ${image} in $((SECONDS - started))s on attempt ${attempt}."
      break
    fi

    printf '%s\n' "$pull_output"

    if [ "$pull_status" -eq 124 ] || [ "$pull_status" -eq 137 ]; then
      reason="timed out after ${pull_timeout}s"
    elif printf '%s' "$pull_output" | grep -Eqi \
      'unauthorized|authentication required|toomanyrequests|rate limit|timeout|temporary failure|connection reset|connection refused|i/o timeout|TLS handshake|EOF'; then
      reason="hit a transient registry error"
    else
      echo "::endgroup::"
      echo "docker pull ${image} failed for a reason a retry will not fix." >&2
      exit 1
    fi

    if [ "$attempt" -eq "$attempts" ]; then
      echo "::endgroup::"
      echo "docker pull ${image} did not succeed after ${attempts} attempts (${reason})." >&2
      exit 1
    fi

    delay=$((attempt * 10))
    echo "docker pull ${image} ${reason}; retrying in ${delay}s." >&2
    sleep "$delay"
  done

  echo "::endgroup::"
done
