# Test efadump

Start with a saved capture. Move to a local workload to check libfabric, then use the [Kubernetes lab](kubernetes/README.md) to test an EFA cluster.

| Environment | Start here | Expected result |
| --- | --- | --- |
| Wireshark on any desktop | [Demo capture](efadump-demo.pcapng) | Two 1 MiB WRITE calls, one retry |
| Linux x86-64 | [Replay a capture](#replay-a-capture) | One matching MR pair and four loopback completions |
| Linux x86-64, no AWS access | [Diagnose an EFA connection](../docs/USAGE.md#diagnose-a-two-worker-efa-connection) | Initialization succeeds, Connect fails and the snapshots show missing self rules |
| Linux x86-64, no AWS access | [Diagnose NCCL Socket fallback](../docs/USAGE.md#diagnose-nccl-socket-fallback) | One stream selects EFA and one selects Socket after a completion queue error |
| Kubernetes with an existing training job | [Check NCCL logs by Pod](kubernetes/README.md#check-nccl-logs-by-pod) | Per-Pod summaries and an exit status for automation |
| Linux with libfabric | [Run a local workload](#run-a-local-workload) | Nine loopback events and nine memory registrations |
| Kubernetes with AWS EFA | [Run the lab](kubernetes/README.md) | One Pod for MR, two workers for message delivery |

## Inspect the demo in Wireshark

1. Open [efadump-demo.pcapng](efadump-demo.pcapng) on GitHub and select **Download raw file**.
2. Open the file in Wireshark. Apply `json.value.string == "WRITE"`. Two calls match.
3. Apply `frame.comment contains "RETRY"`. Only the retryable call remains.

Expand the JSON tree to read `bytes`. The Wireshark Length column measures the encoded event. The demo uses synthetic data. The [sockets capture](sockets-loopback.pcapng) comes from a local libfabric run.

## Replay a capture

After [building the CLI](../docs/USAGE.md#installation), run these commands at the repository root. Replay requires no additional privileges.

```bash
./bin/efadump -r examples/efadump-demo.pcapng -ttt -q 'write'
./bin/efadump -r examples/efadump-demo.pcapng --mr-summary 'driver and mr'
./bin/efadump -r examples/sockets-loopback.pcapng --count 'hook and cq'
```

The first command prints two rows.

```text
DEMO 00:00:00.000000 4242 WRITE 1048576B retry
DEMO 00:00:00.000021 4242 WRITE 1048576B accepted
```

Look for `mr_paired=1` in the second command's summary and `4` on stdout from the third. To save a smaller capture, choose a new output name.

```bash
./bin/efadump -r examples/efadump-demo.pcapng -w writes.pcapng 'write'
./bin/efadump -r writes.pcapng --count 'retry'
```

The new file contains two calls. The retry count is `1`. Acceptance alone cannot establish remote completion.

## Run a local workload

Install the additional dependencies on a Debian build host with the sockets provider and trace hook. Run the tests as an ordinary user.

```bash
sudo apt-get install libfabric-dev libfabric-bin pkg-config python3
make smoke
```

Expect the offline Kubernetes checks to pass, followed by these two lines.

```text
sockets loopback: PASS (9 rows, data verified by workload)
MR workload: PASS (9 registrations, three sizes)
```

To record the loopback run in Bash, pipe the trace directly into the parser. Keep raw trace output private.

```bash
set -o pipefail
env -u FI_LOG_LOCATION -u FI_LOG_SUBSYS -u FI_LOG_PROV \
  FI_PROVIDER=sockets FI_HOOK=trace FI_LOG_LEVEL=trace \
  timeout 15s ./bin/loopback 2>&1 | ./bin/efadump hook --provider sockets -w local.pcapng
./bin/efadump -r local.pcapng --count 'write and bytes == 48'
```

Expect one 48-byte WRITE. This verifies the sockets path. Continue with [AWS EFA on Kubernetes](kubernetes/README.md) for device and driver checks.
