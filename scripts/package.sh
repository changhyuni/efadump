#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C TZ=UTC
umask 022
version=$(./bin/efadump --version)
version=${version#efadump }
[[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
[[ $(uname -sm) == 'Linux x86_64' ]]
if [[ -n ${RELEASE_TAG:-} && $RELEASE_TAG != "v$version" ]]; then
    echo "Expected v$version, received $RELEASE_TAG" >&2
    exit 1
fi
name="efadump_${version}_linux_amd64"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
root="$tmp/$name"
mkdir -p "$root"/{bin,docs/assets,examples/efa-connect,examples/efa-topology,scripts,wireshark} dist
install -m 0755 bin/efadump "$root/bin/"
install -m 0644 README.md CONTRIBUTING.md CHANGELOG.md SECURITY.md LICENSE NOTICE.txt "$root/"
install -m 0644 ROADMAP.md MAINTAINERS.md GOVERNANCE.md CODE_OF_CONDUCT.md "$root/"
install -m 0644 docs/USAGE.md docs/VALIDATION.md docs/RELEASING.md docs/efadump.1 "$root/docs/"
install -m 0644 docs/assets/efadump.png "$root/docs/assets/"
install -m 0644 wireshark/efadump.lua "$root/wireshark/"
install -m 0644 scripts/install-wireshark.sh "$root/scripts/"
install -m 0644 examples/{efadump-demo,sockets-loopback}.pcapng "$root/examples/"
install -m 0644 examples/efa-connect/{nccl.txt,interfaces.json,before.json,after.json} "$root/examples/efa-connect/"
install -m 0644 examples/efa-topology/{failed.txt,fallback.txt,rdma.txt,shortfall.json,unresolved.json,restored.json} "$root/examples/efa-topology/"
awk -v v="$version" '/^## / {if (printing) exit; printing=($2==v); next} printing' CHANGELOG.md > "$tmp/notes.md"
grep -q '[^[:space:]]' "$tmp/notes.md"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --format=gnu \
    -C "$tmp" -cf - "$name" | gzip -n -9 > "$tmp/$name.tar.gz"
(
    cd "$tmp"
    sha256sum "$name.tar.gz" > SHA256SUMS
    sha256sum -c SHA256SUMS
    mkdir extracted
    tar -xzf "$name.tar.gz" -C extracted
    cd "extracted/$name"
    for doc in ROADMAP.md MAINTAINERS.md GOVERNANCE.md CODE_OF_CONDUCT.md; do
        test -s "$doc"
    done
    test "$(./bin/efadump --version)" = "efadump $version"
    test "$(./bin/efadump -r examples/efadump-demo.pcapng --count 'write and retry')" = 1
    test "$(./bin/efadump -r examples/sockets-loopback.pcapng --count cq)" = 4
    ./bin/efadump -i demo -w - | cmp - examples/efadump-demo.pcapng
    demo=examples/efa-connect
    test "$(./bin/efadump explain nccl < "$demo/nccl.txt" | grep -c efa_connect_failed)" = 2
    ./bin/efadump explain security-groups --interfaces "$demo/interfaces.json" < "$demo/before.json" | grep -q missing_self_rules
    ./bin/efadump explain security-groups --interfaces "$demo/interfaces.json" < "$demo/after.json" | grep -q self_rules_present
    demo=examples/efa-topology
    ./bin/efadump explain nccl --expect-efa 32 < "$demo/failed.txt" | grep -q invalid_topology
    ./bin/efadump explain nccl --expect-efa 32 < "$demo/fallback.txt" | grep -q efa_sendrecv_fallback
    ./bin/efadump explain nccl --expect-efa 32 < "$demo/rdma.txt" | grep -q efa_selected
    ./bin/efadump explain placement --expect-efa 10 < "$demo/shortfall.json" | grep -q minimum_shortfall=8
    ./bin/efadump explain placement --expect-efa 10 < "$demo/unresolved.json" | grep -q efa_identity_unresolved
    ./bin/efadump explain placement --expect-efa 10 < "$demo/restored.json" | grep -q efa_count_met
)
install -m 0644 "$tmp/$name.tar.gz" "$tmp/SHA256SUMS" "$tmp/notes.md" dist/
echo "Built and tested dist/$name.tar.gz"
