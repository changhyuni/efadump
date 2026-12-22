#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# Read each Pod separately or check one launcher with consolidated rank logs.
set -euo pipefail
usage() {
    echo "Usage: bash check-pods.sh NAMESPACE CONTAINER POD [POD ...]" >&2
    echo "       bash check-pods.sh --mpirun STREAMS NAMESPACE CONTAINER LAUNCHER_POD" >&2
    exit 2
}
extra=(--summary --require-efa)
if [[ ${1:-} == --mpirun ]]; then
    if (( $# != 5 )) || [[ ! $2 =~ ^[1-9][0-9]*$ ]]; then usage; fi
    extra+=(--expect-streams "$2")
    shift 2
fi
if (( $# < 3 )); then usage; fi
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
        "$root/bin/efadump" explain nccl "${extra[@]}"; then
        status=1
    fi
done
exit "$status"
