# SPDX-License-Identifier: BSD-2-Clause
# Build with --target minimal for the static CLI and offline SG checks.
FROM scratch AS minimal
LABEL org.opencontainers.image.source="https://github.com/changhyuni/efadump"
COPY efadump /usr/local/bin/efadump
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/efadump"]

# Keep the AWS CLI and its runtime together. Run as the same non-root user.
FROM public.ecr.aws/aws-cli/aws-cli:2.44.7@sha256:fb403a66a6ff9d8b166a20c18e6904b04aa25fcf8f27ce748752dcffece394f7 AS aws
LABEL org.opencontainers.image.source="https://github.com/changhyuni/efadump"
ENV HOME=/home/efadump
WORKDIR /
USER 65532:65532
RUN ["aws", "--version"]
COPY --from=minimal /usr/local/bin/efadump /usr/local/bin/efadump
ENTRYPOINT ["/usr/local/bin/efadump"]
