# Changelog

## Unreleased

## 0.1.0

efadump v0.1.0 starts a new release sequence with the same tracing and replay behavior as v0.8.0. The previous tags and downloads remain available. Existing captures require no conversion.

- Trace EFA memory registrations and libfabric calls on Linux x86-64. Use `peers` for address handles and queue pairs, and `counters --directions` for port traffic.
- Save events to pcapng, inspect them in Wireshark and replay them on Linux or macOS. Try `efadump -i demo -Q out -c 2 'write'` without EFA hardware.
- For NCCL registrations, start with `-i both --ofi-ops mr`. For data probes, sample one rank for five seconds and [check ring drops](https://github.com/changhyuni/efadump/blob/v0.1.0/docs/USAGE.md#interpret-ofi-counters) before interpreting totals.

**Install v0.1.0 explicitly.** Go ranks the earlier v0.8.0 tag higher. Download an archive below and verify it with `SHA256SUMS`, or use one of these commands.

```sh
go install github.com/changhyuni/efadump/cmd/efadump@v0.1.0
docker pull ghcr.io/changhyuni/efadump:v0.1.0
```

The [H200 field results](https://github.com/changhyuni/efadump/blob/v0.1.0/docs/VALIDATION.md#live-attachment-on-h200) apply to v0.8.0. This release updates the version reported by the CLI, extcap and pcapng writer. Probe code and the event schema are unchanged.

## 0.8.0

- Use `-Q in|out|inout` or the `inbound` and `outbound` filters to select local data requests. Direction also narrows the live OFI probe set. Retried and failed requests can match.
- Combine tcpdump options such as `-nnvv -s0 -w FILE`. Use `--skip` to omit matches and `--print-sampling` to limit terminal output while saving the full selection.
- Inspect Wireshark Upper PDU metadata with `-e`, `--lengths`, `-xx` and `-XX`. Existing captures remain readable. The record contains no application payload.
- Check `ofi_attach_orphans` and `ofi_detach_orphans` separately when attaching to a running rank. `orphan_exits` still covers unmatched returns during active tracing and all unmatched driver returns. Ring loss accounting is unchanged.
- Use separate [NCCL write and registration captures](https://github.com/changhyuni/efadump/blob/v0.8.0/docs/USAGE.md#inspect-nccl-writes). Invalid `-s` values now produce a single program prefix.

**H200 validation.** The [v0.8.0 release binary](https://github.com/changhyuni/efadump/blob/main/docs/VALIDATION.md#live-attachment-on-h200) reported zero `orphan_exits` in all 18 late attachments. All 17 single-rank captures had zero ring drops. The eight-rank file capture dropped about 20% of trace events. A separate eight-rank live-text run dropped about 60%. The runs started at different times. Start with one rank for five seconds. For multiple ranks, use `-w` and [check the counters](https://github.com/changhyuni/efadump/blob/main/docs/USAGE.md#interpret-ofi-counters) for each PID.

In an [earlier two-worker H200 test on 92ac426](https://github.com/changhyuni/efadump/blob/v0.8.0/docs/VALIDATION.md#h200-field-test), peer and MR tracing reported zero ring drops. Full tracing reduced bus bandwidth by 39% and dropped 31% of trace events. With `-i ofi -Q out`, bandwidth fell by 23% and 12% of trace events were dropped.

The v0.8.0 tag, archives and image are unchanged from the pre-release. The bundled documentation predates the live retest.

Pull the Linux x86-64 image with `docker pull ghcr.io/changhyuni/efadump:v0.8.0`.

## 0.7.0 - Preview

- Observe EFA address handle and local queue pair lifetimes with `peers`. Use `--show-addresses` to include GIDs and local QP numbers. An optional EC2 interface snapshot can identify the peer.
- Use `counters --directions` for port TX and RX totals, operation byte counts and receive drops.

Try `efadump peers --demo` without EFA hardware. For a live check, start `efadump peers --pid "$PID" --duration 10s` before EFA initialization. In another terminal, run `efadump counters --all-efa --directions --gb-per-sec`. See the [user guide](https://github.com/changhyuni/efadump/blob/v0.7.0/docs/USAGE.md#observe-address-handles-and-queue-pairs) for Pod selection and offline interface lookup.

Peer addresses are disabled by default. Address handles and queue pairs have independent lifetimes. The port totals cover all processes using each port. These observations cannot identify the destination or completion of a particular operation. The pcapng format is unchanged.

The new probes passed verifier checks and synthetic tests. [Two-worker validation](https://github.com/changhyuni/efadump/blob/v0.7.0/docs/VALIDATION.md#validate-peer-lifetimes-and-traffic-direction) of live attachment, peer mapping, traffic direction, event loss and overhead is pending.

Pull the Linux x86-64 image with `docker pull ghcr.io/changhyuni/efadump:v0.7.0`.

## 0.6.2 - Preview

- Resolve matching build-ID debug files in the target process's filesystem when the tracer lacks them. Report `symbol_source` in `doctor` and live OFI diagnostics.
- Warn once before waiting for ranks when OFI data probes are selected. Unfiltered `-i ofi` and `-i both` still request all supported operations.
- Offer registration-only choices in the Wireshark live capture selector. Label full OFI choices as high overhead.
- Explain missing kubectl and distinguish device plugin capacity from DRA device counts in `explain placement`.

For NCCL registration checks, use `-i both --ofi-ops mr`. In a [two-node field test](https://github.com/changhyuni/efadump/blob/main/docs/VALIDATION.md#062-preview) of the symbol fix at `2ee7eae029fb`, all 2,140 registrations paired with releases and the rings dropped no events. Full OFI tracing reduced bus bandwidth by 40% and dropped about 72% of trace events in that run. The new warning leaves the cost of full tracing unchanged.

## 0.6.1 - Preview

- Match containerd `.slice:cri-containerd:<id>` paths with `--pod-uid`. Explain name matches outside the selected Pod and missing cgroup visibility.
- Show the mapped OFI library path and target PID on attachment.
- Explain why live placement inspection stops when a Pod or container has finished.
- Include AWS CLI v2 in the default container image for live EC2 security group checks. Use the `minimal` build target for a smaller image with offline checks.

The default Linux image adds about 147 MB of compressed layers. Standalone binaries still require AWS CLI v2 on PATH for live lookups. The initial EC2 checks used a local test endpoint. [Follow-up validation](docs/VALIDATION.md#061-preview) covers a two-worker job, a live security group lookup and the OFI symbol limitation in the default image.

## 0.6.0 - Preview

- Limit live OFI probes with `--ofi-ops` or a compatible display filter. Select a cgroup v2 subtree or a Kubernetes Pod UID before container startup.
- Apply PID predicates to MR summaries and flag failed deregistrations during possible teardown. Use `explain mr` to compare a paired lifetime with port counter samples.
- Report MPI aborts separately from NCCL selection. Check the expected number of launcher log streams, recognize disabled plugins and explain missing INIT evidence.
- Check device plugin requests against visible node capacity. Require security group self rules with an explicit exit-status option.
- Hide empty counter rows with `--nonzero`, sort device names numerically and condense the counter inventory in `doctor`.

## 0.5.0 - Preview

- Load driver access flags through direct context reads with Clang 19. Use `-vv` to see the full verifier log on failure.
- Support Go installation with an embedded Linux x86-64 probe and offline builds for macOS on Intel and Apple Silicon.
- Select up to 16 PIDs, or wait for an exact command name and optional cgroup v2 path. Inspect MR sizes and counts by driver registration path.
- Parse Open MPI output tags, ignore isolated diagnostic fragments and report data and control rail mismatches. Summaries include checks. Only `--show-stream-key` adds host and PID data to per-attempt JSON.
- Filter counter fields, show decimal GB/s and sum complete per-scope samples. Use `topology --summary` for the closest visible paths per GPU.
- Look for matching system debug files by build ID and report hidden counter directories. Explain invalid filter values.


- Diagnose NCCL Socket selection, NET plugin discovery and OFI completion queue failures. Summarize attempts with `explain nccl --summary` and use `--require-efa` for automated checks. Inspect a trusted NET library with `doctor --nccl-plugin FILE`. The Kubernetes example checks multiple Pods separately.
- Identify an empty RDMA topology group and a subsequent EFA SENDRECV fallback in `explain nccl`. Compare NIC discovery with `--expect-efa` and inspect a trusted shared library with `--framework`.
- Check container EFA counts with `explain placement --expect-efa N` using a placement snapshot or a read-only Kubernetes lookup. Report unresolved EFA4 identities separately from allocation shortfalls.
- Report EFA connection failures and OFI completion errors in `explain nccl`, including failures after initialization. Use `explain security-groups` to check two workers against EC2 snapshots or opt into read-only AWS CLI lookups.

- List EFA adapters, PCI IDs, NUMA nodes, port states and visible counter names with `devices`. Run `devices --demo` without hardware.
- Limit `doctor` counter directory totals to EFA and report `efa_devices`. Explicit `counters --device` selections now require a visible `device/driver` link to `efa`. If a container hides the link, run on the worker.
- Compare visible NVIDIA GPU and EFA PCI paths and NUMA nodes with `topology`. Try `topology --demo` without hardware.
- Inspect one Kubernetes container's GPU and EFA requests and DRA placement with the read-only `placement.py` example.
- Detect `efa_rdm_mr_` registrations and the `efa_proto_` MR, message and RMA functions in libfabric 2.8.
- Check provider symbol coverage with `doctor --json`. Use `--expect-fabric efa` or `--expect-fabric efa-direct` to require a complete reference family.
- Read NCCL initialization logs with `explain nccl` to check transport selection and diagnose plugin failures. Recognize rank-prefixed initialization markers and separate sequential attempts.
- Filter completion errors by `cq_err` and `prov_errno`. Display known EFA statuses in verbose output and Wireshark.
- Compare multiple ports with repeated `--device` options or `--all-efa`. Report actual sample windows, resets and missing counters.
- Sample device errors with `counters --scope device` or include traffic with `--scope both`. Flag short windows that may reuse cached readings.
- Check Kubernetes lab allocations, select an exact MR fabric and draft an aggregate hardware report locally. The optional driver trigger now requires the full `CID` from `lab.py target`.
- Check capture and replay exits and event counts before marking a new Kubernetes driver run as passed.

The capture schema remains `efadump/1`. Hardware validation is tracked in [issue 6](https://github.com/changhyuni/efadump/issues/6).

## 0.4.0 - 2026-12-18

Experimental Linux x86-64 build. Live EFA attachment still needs a hardware test.

- Select a source with `-D` and `-i`. Limit matches with `-c` and set the live ring size with `-B`.
- Replay efadump pcapng or classic pcap with `-r` and `-V`. Filter events by operation, status, size, duration, process and memory metadata.
- Save a subset, print while writing, or rotate files by size or event time. Display relative timestamps and normalized event bytes.
- Pair successful driver registrations and deregistrations with `--mr-summary`.
- Test CLI, Wireshark, sockets and the Linux archive on pull requests. Prepare a draft release with checksums from a reviewed commit.

The event schema remains `efadump/1`. Existing commands and captures continue to work. Download the archive and SHA256SUMS together and run `sha256sum -c SHA256SUMS` before extracting.

## 0.3.0 - 2026-12-17

Initial open-source preview for Linux x86-64.

- Trace memory registration and selected EFA provider calls for one host PID with Go and CO-RE eBPF.
- Read libfabric trace hook events and completion records. Inspect EFA port counter deltas separately.
- Print event summaries, stream JSON Lines, or write Wireshark-compatible pcapng to a file or a pipe.
- Use optional Lua fields and Linux extcap interfaces for interactive analysis.
- Explore the synthetic EFA demo and a real sockets loopback capture without an EFA device.

Live attachment on EFA hardware remains unverified. See [validation notes](docs/VALIDATION.md).
