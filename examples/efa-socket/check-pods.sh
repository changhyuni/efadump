#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# Check the current logs of the same regular container in each named Pod.
set -euo pipefail
if (( $# < 3 )); then
    echo "Usage: bash check-pods.sh NAMESPACE CONTAINER POD [POD ...]" >&2
    exit 2
fi
for name in "$@"; do
    if [[ ! $name =~ ^[a-z0-9][a-z0-9.-]*$ ]]; then
        echo "Expected Kubernetes names." >&2
        exit 2
    fi
done
root=$(cd "$(dirname "$0")/../.." && pwd)
namespace=$1
container=$2
shift 2
status=0
for pod in "$@"; do
    printf 'pod=%s\n' "$pod"
    if ! kubectl logs -n "$namespace" "$pod" -c "$container" |
        "$root/bin/efadump" explain nccl --summary --require-efa; then
        status=1
    fi
done
exit "$status"
