# SPDX-License-Identifier: BSD-2-Clause
# Use bin/ as the build context. The image contains only the static CLI.
FROM scratch
LABEL org.opencontainers.image.source="https://github.com/changhyuni/efadump"
COPY efadump /usr/local/bin/efadump
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/efadump"]
