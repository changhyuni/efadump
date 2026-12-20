<img src="docs/assets/efadump.png" align="right" width="76" alt="efadump">

# efadump

Trace memory registrations and libfabric calls for a single process using AWS Elastic Fabric Adapter (EFA). Filter events in the terminal or open the capture in Wireshark.

**v0.4.0 preview** for Linux x86-64. The CLI and Wireshark integration have been tested with synthetic events and local libfabric traffic. Live EFA tracing still needs hardware validation.

## Quick start

[Try the examples](https://github.com/changhyuni/efadump/tree/main/examples) or [test EFA on Kubernetes](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes) with one or two workers.

Open [efadump-demo.pcapng](examples/efadump-demo.pcapng) in Wireshark and apply `json.value.string == "WRITE"`. The sample works without an EFA device or a plugin.

To use the CLI, install Go 1.23 or later. On Debian or Ubuntu, run these commands from the repository root.

```bash
sudo apt-get install build-essential clang binutils linux-libc-dev libbpf-dev
make CLANG=/usr/bin/clang
./bin/efadump -i demo -ttt -q 'write'
```

```text
DEMO 00:00:00.000000 4242 WRITE 1048576B retry
DEMO 00:00:00.000021 4242 WRITE 1048576B accepted
```

The first call returned a retryable error. The provider accepted a second call 21 microseconds later. The trace cannot establish whether both calls belonged to the same request.

## Save and filter a capture

```bash
./bin/efadump -i demo -w job.pcapng
./bin/efadump -r job.pcapng --count 'write and bytes >= 1MiB and retry'
./bin/efadump -r job.pcapng --mr-summary 'driver and mr'
```

The demo contains one retryable WRITE and one memory region (MR) with an observed lifetime of 3.698 ms.

## Find EFA devices

Run `./bin/efadump devices` on a worker to list adapters bound to the AWS EFA driver. No GPU or tracing privileges are required. Try the same view without hardware.

```bash
./bin/efadump devices --demo
```

```text
DEMO (synthetic)
EFA   PCI           NUMA     PORT  STATE    PORT_COUNTERS  DEVICE_COUNTERS
efa0  0000:1a:01.0  0        1     ACTIVE   4              2
efa1  0000:2b:00.0  0        1     ACTIVE   4              2
efa2  0000:81:01.0  unknown  1     unknown  4              unknown
```

The last two columns count visible counter names. Use [`devices --json`](docs/USAGE.md#list-efa-devices) to see the names and `counters --all-efa` to measure changes. An active port alone cannot confirm traffic.

## Trace a process

On an authorized EFA test host, replace `12345` with the host PID of one rank.

```bash
PID=12345
./bin/efadump doctor --pid "$PID"
sudo ./bin/efadump -i driver --pid "$PID" --duration 5s --mr-summary
```

Use `-i both` to include provider calls when `doctor` finds matching symbols. Each row describes a host event. The capture excludes raw SRD packets, application data, virtual addresses and transport keys.

For automation, run `./bin/efadump doctor --pid "$PID" --expect-fabric efa --json`. The [symbol check](docs/USAGE.md#check-provider-symbols) reports missing functions and exits nonzero if the selected reference set is incomplete. It does not attach probes.

## Compare GPU and EFA placement

Try the synthetic topology on any supported host. Omit `--demo` on a GPU worker to read the local PCI hierarchy.

```bash
./bin/efadump topology --demo --gpu 0000:1a:00.0
```

```text
DEMO (synthetic)
GPU_PCI       GPU_NODE  EFA   EFA_PCI       EFA_NODE  NUMA     PCIE             COMMON
0000:1a:00.0  0         efa0  0000:1a:01.0  0         same     shared_bridge    0000:00:01.0
0000:1a:00.0  0         efa1  0000:2b:00.0  0         same     shared_root      pci0000:00
0000:1a:00.0  0         efa2  0000:81:01.0  unknown   unknown  different_roots  -
```

The first two adapters share NUMA node 0 with the GPU. Only `efa0` also shares a visible bridge. See [topology output](docs/USAGE.md#compare-gpu-and-efa-placement) and the [read-only Kubernetes example](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes#inspect-an-existing-gpu-pod) to check a real allocation.

## Check an NCCL job

### Find Socket fallback

An EFA provider can discover four NICs before NCCL selects Socket. Replay a mixed job and check its replacement without a cluster.

```bash
demo=examples/efa-socket
./bin/efadump explain nccl --summary < "$demo/mixed.txt"
./bin/efadump explain nccl --require-efa < "$demo/recovered.txt"
```

The mixed log has two attempts. One selected EFA and the other selected Socket after a completion queue error. Omit `--summary` for per-attempt checks. Use `--require-efa` to return a nonzero status if any observed attempt fails the EFA check.

On Kubernetes, run `bash examples/efa-socket/check-pods.sh training trainer worker-0 worker-1` with your namespace, container and Pod names. See [Socket diagnostics](docs/USAGE.md#diagnose-nccl-socket-fallback) for loader checks and verification.

### Check GPU grouping

If a job discovers all expected NICs but cannot group them with GPUs, [check the topology and protocol](docs/USAGE.md#diagnose-an-empty-efa-topology-group). Try these synthetic EKS scenarios without a cluster.

```bash
demo=examples/efa-topology
./bin/efadump explain nccl --expect-efa 32 < "$demo/failed.txt"
./bin/efadump explain nccl --expect-efa 32 < "$demo/fallback.txt"
./bin/efadump explain placement --expect-efa 10 < "$demo/shortfall.json"
```

The first two runs find 32 NICs and an empty topology group. Only the second selects EFA SENDRECV after the error. The separate [allocation example](docs/USAGE.md#check-an-efa-allocation-on-kubernetes) finds a container short by at least eight EFAs despite complete PCIe root information.

### Check a connection failure

Keep the log through the first failed collective. A worker can select EFA, finish initialization and then fail to connect to its peer.

```bash
kubectl logs -n training worker-0 -c trainer | ./bin/efadump explain nccl --json
./bin/efadump counters --all-efa --scope both --interval 1s --samples 10
```

For `efa_connect_failed`, check that the peer is still running and inspect both workers' EFA security groups. With AWS CLI v2 configured, replace the example EC2 instance IDs and run the read-only check.

```bash
./bin/efadump explain security-groups --instances i-00000001,i-00000002
```

Try the [offline example](docs/USAGE.md#diagnose-a-two-worker-efa-connection) without AWS access. See [NCCL findings](docs/USAGE.md#explain-nccl-initialization) and [port counters](docs/USAGE.md#inspect-port-counters) to separate selection, initialization and delivery.

## Documentation

- [Usage](docs/USAGE.md) covers installation, filters, file rotation and Wireshark.
- [Validation](docs/VALIDATION.md) lists test results and the EFA hardware test plan.
- [Contributing](CONTRIBUTING.md) covers the [source layout](CONTRIBUTING.md#source-layout), tests and pull request review.
- [Releases](docs/RELEASING.md) covers versioning, packaging and publication.

## Project

The next milestone is [EFA hardware validation](docs/ROADMAP.md). To contribute, run the [Kubernetes lab](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes) and submit a [hardware report](https://github.com/changhyuni/efadump/issues/new?template=hardware_validation.md) with aggregate results. You can also [work on an issue](https://github.com/changhyuni/efadump/issues) without an EFA host.

[Roadmap](docs/ROADMAP.md) | [Maintainers](docs/MAINTAINERS.md) | [Governance](docs/GOVERNANCE.md) | [Code of conduct](docs/CODE_OF_CONDUCT.md)

[Changelog](CHANGELOG.md) | [Security](SECURITY.md) | [BSD-2-Clause license](LICENSE) | [Third-party notices](NOTICE.txt)

The BPF sources also offer GPL-2.0-only under their SPDX declarations.
