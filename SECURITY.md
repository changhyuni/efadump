# Security

## Report a vulnerability

Contact a maintainer privately or use GitHub private vulnerability reporting if enabled. Include the affected version, environment, impact and a minimal synthetic example. Keep sensitive traces and operational details out of public issues.

## Trace an authorized workload

Start with a short capture on a test host. Select one host PID and check the loss counters. Driver probes attach to shared kernel functions and filter the target PID inside BPF. Tracing can affect application timing.

Review the executable and any Lua plugin before installation. Run Wireshark as an ordinary user. The personal extcap installer grants no additional privileges.

## Protect capture data

Only `explain security-groups --instances` starts the AWS CLI. Run it as an ordinary user with a trusted AWS CLI v2 installation, profile and region. It needs only EC2 DescribeNetworkInterfaces and DescribeSecurityGroups. For offline use, keep both EC2 snapshots private. Reports use array indices and omit resource IDs by default. Keep live `--show-ids` output private. It identifies the first uncovered pair and its shared groups.

Raw libfabric logs can contain addresses and transport keys. Pipe them directly to the parser. Avoid saving or forwarding the raw stream. The parser discards unrecognized lines, including unrelated diagnostics.

Exported captures retain process IDs, timestamps, operation sizes, access flags and memory interface hints. Store them in a private directory and review the contents before sharing.
