# SPDX-License-Identifier: BSD-2-Clause
# Optional userspace for a disposable lab on nodes with the EFA driver.
FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
         bash coreutils grep ibverbs-providers libfabric-bin \
    && rm -rf /var/lib/apt/lists/* \
    && test -r /etc/libibverbs.d/efa.driver \
    && command -v fi_pingpong \
    && fi_info -l | grep -q '^efa:' \
    && fi_info -l | grep -q '^ofi_hook_trace:'
USER 1000:1000
