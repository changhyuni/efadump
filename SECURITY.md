# Security

## Report a vulnerability

Contact a maintainer privately or use GitHub private vulnerability reporting if enabled. Include the affected version, environment, impact and a minimal synthetic example. Keep sensitive traces and operational details out of public issues.

## Trace an authorized workload

Start with a short capture on a test host. Start with one explicit host PID and check the loss counters. For multiple ranks, validate every selected PID. The `--comm` selector reads Linux task names and process start times. Use `--cgroup` to narrow the selection to an exact cgroup v2 path. These values are selectors and cannot establish authorization. A name alone can match another job. Driver probes attach to shared kernel functions and filter the target PID inside BPF. Tracing can affect application timing.

Review the executable and any Lua plugin before installation. Run Wireshark as an ordinary user. The personal extcap installer grants no additional privileges.

## Protect capture data

`peers` filters driver callbacks by the selected host PIDs. Its default output includes local device names and process-local resource IDs. Only `--show-addresses` enables reading peer GIDs and local QP numbers. With this option, treat the output, derived MAC candidates and any `--interfaces` snapshot as private. The snapshot can reveal instance IDs, ENIs and card placement. Use a trusted, current file scoped to the test workers. Peer records stay separate from pcapng and extcap.

Keep per-attempt `--show-stream-key` JSON and verbose verifier logs private. The former contains hostnames and process IDs. Neither option is required for summary checks. Use trusted workloads and debug files. For stripped providers, the local build-ID lookup can also read the selected process's debug tree. A matching build ID checks correspondence with the library. It does not authenticate the publisher. Use `--symbols` with a trusted matching file to override automatic lookup. efadump never downloads or executes debug files.

Run `doctor --nccl-plugin FILE` as an ordinary user inside the intended workload environment. Use a trusted local ELF file. The check reads dynamic symbols and compares file identities for search candidates from the current process environment. It never loads a plugin, invokes a loader or reads another process's environment. The report omits paths and raw environment values.

The optional `examples/efa-socket/check-pods.sh` script runs `kubectl logs` for each named Pod with the current context. It streams logs to the local parser. The output includes Pod names and may include kubectl errors. Keep it private. Avoid sharing unfiltered logs.

Use `explain nccl --framework` only with a trusted ELF shared library. The command reads dynamic symbols locally without loading the library. It reports two export flags and omits the filename. Keep the library and original workload log private.

With a namespace, Pod and container, `explain placement` runs an embedded Python helper and `kubectl get`. Use trusted Python 3 and kubectl executables, kubeconfig and credentials in the intended context. Kubernetes authentication plugins may run. The helper reads the Pod and, for explicit claims, its ResourceClaims and node-local ResourceSlices. It requests no Pod logs or exec access. The CLI omits resource names and PCI IDs. Protect raw placement snapshots because they contain PCI identifiers. Stdin mode runs without cluster access.

Only `explain security-groups --instances` starts the AWS CLI. Run it as an ordinary user with a trusted AWS CLI v2 installation, profile and region. It needs only EC2 DescribeNetworkInterfaces and DescribeSecurityGroups. For offline use, keep both EC2 snapshots private. Reports use array indices and omit resource IDs by default. Keep live `--show-ids` output private. It identifies the first uncovered pair and its shared groups.

Raw libfabric logs can contain addresses and transport keys. Pipe them directly to the parser. Avoid saving or forwarding the raw stream. The parser discards unrecognized lines, including unrelated diagnostics.

Exported captures retain process IDs, timestamps, operation sizes, access flags and memory interface hints. Store them in a private directory and review the contents before sharing.
