<h1 align="center">
  <img src="docs/assets/efadump.svg" width="348" alt="efadump">
</h1>

<p align="center">
  <strong>Trace AWS EFA calls by process and inspect them in Wireshark.</strong>
</p>

<p align="center">
  <a href="https://github.com/changhyuni/efadump/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/changhyuni/efadump/ci.yml?branch=main&amp;label=CI" alt="CI on main"></a>
  <a href="docs/USAGE.md#installation"><img src="https://img.shields.io/github/go-mod/go-version/changhyuni/efadump?label=Go&amp;color=1677a8" alt="Minimum Go version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-BSD--2--Clause-007e79" alt="BSD-2-Clause license"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/USAGE.md">User guide</a> ·
  <a href="https://github.com/changhyuni/efadump/tree/main/examples">Examples</a> ·
  <a href="https://github.com/changhyuni/efadump/tree/main/examples/kubernetes">Kubernetes</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

efadump traces memory registrations and libfabric calls for selected processes on AWS Elastic Fabric Adapter (EFA). It uses eBPF to collect host events. Use [tcpdump-style options](docs/USAGE.md#tcpdump-options) to filter events in the terminal or save events to a pcapng file.

**[efadump v0.1.0](https://github.com/changhyuni/efadump/releases/tag/v0.1.0).** Trace on Linux x86-64. Replay captures and analyze logs on Linux or macOS. Review [validation coverage](docs/VALIDATION.md) before tracing a training job.

## Quick start

Inspect two 1 MiB WRITE calls in a synthetic capture. You can try it without an AWS account, an EFA device or root access.

**In Wireshark**, [download the sample capture](https://raw.githubusercontent.com/changhyuni/efadump/main/examples/efadump-demo.pcapng) and apply `json.value.string == "WRITE"`. Narrow it to the retry with `frame.comment contains "RETRY"`. Both filters work without a plugin.

**In the terminal**, replay the same [six events](examples/efadump-demo.pcapng) with the local binary.

<details>
<summary>Install with Go on Linux or macOS</summary>

With Go 1.23 or later, install the release and use `efadump` in place of `./bin/efadump`. Download the sample separately or use `efadump -i demo`.

Release numbering restarted at v0.1.0 with the tracing and replay behavior of v0.8.0. Pin the version below because Go ranks the earlier v0.8.0 tag higher.

```bash
go install github.com/changhyuni/efadump/cmd/efadump@v0.1.0
efadump -i demo -ttt -q 'write'
```

</details>

<details>
<summary>Build the CLI on Debian or Ubuntu</summary>

Install Go 1.23 or later and Git, then run the following commands.

```bash
git clone https://github.com/changhyuni/efadump.git
cd efadump
sudo apt-get install build-essential clang binutils linux-libc-dev libbpf-dev
make CLANG=/usr/bin/clang
```

See [installation](docs/USAGE.md#installation) to install the binary and manual.

</details>

```bash
./bin/efadump -r examples/efadump-demo.pcapng -ttt -q 'write'
```

```text
DEMO 00:00:00.000000 4242 WRITE 1048576B retry
DEMO 00:00:00.000021 4242 WRITE 1048576B accepted
```

The first call returned a retryable error. The provider accepted another WRITE **21 microseconds later**. These events alone cannot prove that the calls belong to the same request or that the data reached the peer.

To open just those two events in Wireshark, save them to a new file.

```bash
./bin/efadump -r examples/efadump-demo.pcapng -w writes.pcapng 'write'
```

## Trace a process

On an authorized EFA test worker, replace `12345` with the host PID of one rank. Check the adapters and probe support, then trace driver events for five seconds and review the [memory region summary](docs/USAGE.md#pair-memory-regions).

```bash
PID=12345
./bin/efadump devices
./bin/efadump doctor --pid "$PID"
sudo ./bin/efadump -i driver --pid "$PID" --duration 5s --mr-summary
```

For a training job, [wait for a process or select multiple ranks](docs/USAGE.md#select-training-processes). Use `topology --summary` for a row per GPU and [sum the selected port counters](docs/USAGE.md#inspect-port-counters) during a repeat run.

To see which local adapters a rank opens, start [`peers`](docs/USAGE.md#observe-address-handles-and-queue-pairs) before EFA initialization. Try `efadump peers --demo` offline. Use `efadump counters --all-efa --directions --gb-per-sec` for traffic on each port.

For NCCL registration checks, use [`-i both --ofi-ops mr`](docs/USAGE.md#limit-ofi-overhead) with matching [provider symbols](docs/USAGE.md#check-provider-symbols). In a [two-node H200 test](docs/VALIDATION.md#h200-field-test), all 2,138 registrations paired with releases and the rings dropped no events. Full tracing reduced bus bandwidth by 39%. To [inspect NCCL writes](docs/USAGE.md#inspect-nccl-writes), record a separate, short capture on one rank.

For live OFI data, start with one rank for five seconds. The [v0.8.0 H200 retest](docs/VALIDATION.md#live-attachment-on-h200) reported zero active unmatched returns in 18 late attachments. For multiple ranks, save to a file with `-w` and [check ring drops per PID](docs/USAGE.md#interpret-ofi-counters) before relying on event totals.

Captures contain host event metadata. They exclude raw SRD packets, application payloads, virtual addresses and RDMA keys.

[Capture sources](docs/USAGE.md#choose-a-source) · [Filters](docs/USAGE.md#filters) · [File rotation](docs/USAGE.md#rotate-files) · [Wireshark and extcap](docs/USAGE.md#wireshark)

## Troubleshoot an EFA workload

Start with a synthetic NCCL log. One initialization attempt selected EFA. Another selected Socket after a completion queue error.

```bash
./bin/efadump explain nccl --summary < examples/efa-socket/mixed.txt
```

Omit `--summary` for per-attempt findings. Add `--require-efa` to exit with status 1 if any observed attempt fails the EFA check or the log shows a recognized MPI abort.

| What happened? | Where to start |
| --- | --- |
| NCCL selected Socket on some workers | [Check plugin discovery](docs/USAGE.md#diagnose-nccl-socket-fallback) or [compare Pod logs](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes#check-nccl-logs-by-pod) |
| NCCL initialized but the first collective failed | [Check peer connectivity and EC2 security groups](docs/USAGE.md#diagnose-a-two-worker-efa-connection) |
| NCCL found the NICs but could not group them | [Inspect topology and SENDRECV fallback](docs/USAGE.md#diagnose-an-empty-efa-topology-group) |
| The peers report different rail counts | [Compare OFI data and control rails](docs/USAGE.md#diagnose-a-rail-mismatch) |
| A Pod sees fewer EFAs than expected | [Check the container allocation](docs/USAGE.md#check-an-efa-allocation-on-kubernetes) |
| A GPU and an adapter appear far apart | [Compare PCIe paths and NUMA nodes](docs/USAGE.md#compare-gpu-and-efa-placement) |
| Retries increased during a job | [Sample hardware counters](docs/USAGE.md#inspect-port-counters) and [interpret completion errors](docs/USAGE.md#interpret-completion-errors) |

## Contributing

Read the [source layout and test guide](CONTRIBUTING.md#source-layout) or [choose an issue](https://github.com/changhyuni/efadump/issues). If you have an EFA test host, run the [hardware validation plan](docs/VALIDATION.md#efa-hardware-test-plan) and [report aggregate results](https://github.com/changhyuni/efadump/issues/new?template=hardware_validation.md). Keep raw logs and captures private.

[Roadmap](docs/ROADMAP.md) · [Changelog](CHANGELOG.md) · [Release process](docs/RELEASING.md) · [Maintainers](docs/MAINTAINERS.md) · [Governance](docs/GOVERNANCE.md) · [Code of conduct](docs/CODE_OF_CONDUCT.md) · [Security](SECURITY.md)

[BSD-2-Clause](LICENSE) · [Third-party notices](NOTICE.txt). The BPF sources also offer GPL-2.0-only under their SPDX declarations.
