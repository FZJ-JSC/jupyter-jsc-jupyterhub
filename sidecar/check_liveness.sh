#!/bin/bash

# Initialize failure counter
FAIL_COUNT=0

# Continuous loop to check the target pod's health every 5 seconds
while true; do
    # Check the health of the target pod
    if ! curl --fail --silent --show-error --connect-timeout 5 --max-time 10 "${HEALTH_ENDPOINT}"; then
    echo "$(date) - Health check failed for the hub"
    FAIL_COUNT=$((FAIL_COUNT+1))
    else
    echo "$(date) - Health check passed for the hub"
    FAIL_COUNT=0
    fi

    # If ${LIVENESS_PROBE_NUMBER_OF_FAILS} consecutive failures, restart the target deployment
    if [ $FAIL_COUNT -ge ${LIVENESS_PROBE_NUMBER_OF_FAILS} ]; then
    # Guard: never restart a hub pod that is younger than LIVENESS_PROBE_MIN_POD_AGE_SECONDS
    # (default 300) - a pod that just started has not finished booting yet and the
    # health endpoint failing during startup must not kill it again. The fail counter
    # is kept, so the restart fires on the next check once the pod is old enough.
    MIN_AGE=${LIVENESS_PROBE_MIN_POD_AGE_SECONDS:-300}
    POD_START=$(kubectl get pods -n ${TARGET_NAMESPACE} -o jsonpath='{range .items[?(@.metadata.ownerReferences[0].kind=="ReplicaSet")]}{.metadata.ownerReferences[0].name} {.status.startTime}{"\n"}{end}' 2>/dev/null | awk -v d="${TARGET_DEPLOYMENT}-" 'index($1,d)==1 && $2!="" {print $2}' | sort | tail -1)
    if [ -n "${POD_START}" ]; then
    START_EPOCH=$(date -u -d "${POD_START}" +%s 2>/dev/null)
    if [ -n "${START_EPOCH}" ] && [ $(( $(date -u +%s) - START_EPOCH )) -lt "${MIN_AGE}" ]; then
    echo "$(date) - Hub pod is only $(( $(date -u +%s) - START_EPOCH ))s old (< ${MIN_AGE}s) - skipping restart, rechecking"
    sleep ${LIVENESS_PROBE_SLEEP_SECONDS:-5}
    continue
    fi
    fi
    echo "$(date) - Health check failed ${LIVENESS_PROBE_NUMBER_OF_FAILS} times in a row. Restarting deployment ${TARGET_DEPLOYMENT}..."
    kubectl rollout restart deployment ${TARGET_DEPLOYMENT} -n ${TARGET_NAMESPACE}
    sleep ${LIVENESS_PROBE_INITIAL_DELAY_SECONDS:-30}  # Wait for the pod to restart and become healthy
    FAIL_COUNT=0  # Reset counter after restart
    fi

    sleep ${LIVENESS_PROBE_SLEEP_SECONDS:-5}
done