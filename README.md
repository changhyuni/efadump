<p align="center">
  <img src="docs/assets/efadump.png" alt="efadump falcon" width="148">
</p>
<h1 align="center">efadump</h1>
<p align="center"><strong>Trace AWS EFA calls from one process. Inspect the events in Wireshark.</strong></p>
<p align="center">
  <a href="https://github.com/changhyuni/efadump/actions/workflows/ci.yml"><img src="https://github.com/changhyuni/efadump/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
</p>
<p align="center">
  <a href="README.ko.md">한국어</a> ·
  <a href="examples/efadump-demo.pcapng">Example capture</a> ·
  <a href="docs/USAGE.md">Capture guide</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

When a distributed job slows down, which rank is registering memory? How often does a WRITE return `-11`? **efadump** records driver and provider calls for one Linux process. Compare memory registration, operation size and return codes on a single timeline.

**Experimental · v0.3.0 · Linux x86-64**

The export path has been tested with synthetic events and a local libfabric sockets workload. Live EFA attachment still needs validation on hardware. Each row describes a call or a completion queue entry. Raw SRD packets, application contents, virtual addresses and transport keys are outside the capture format.

## Open the demo in Wireshark

1. Download [efadump-demo.pcapng](examples/efadump-demo.pcapng) using **Download raw file** on GitHub. Open the file in Wireshark. No EFA device, plugin or administrator privileges are needed.
2. Paste `json.value.string == "WRITE"` into the display filter. The two matching requests are both 1 MiB.
3. Try `frame.comment contains "RETRY"`. Only the first WRITE remains. The second was accepted 21 µs later. These observations alone cannot establish a common request ID or remote completion.

```text
[DEMO] WRITE 1 MiB | RETRY rc=-11 | pid=4242 efa/ofi call=3.10 us
[DEMO] WRITE 1 MiB | ACCEPTED | pid=4242 efa/ofi call=2.40 us
```

Read the operation size in **Info** or the JSON `bytes` field. Wireshark's **Length** column measures the encoded event record. A second [capture from a real sockets loopback run](examples/sockets-loopback.pcapng) contains a 48-byte WRITE and four CQ entries.

## Build and try the CLI

On Linux x86-64 use Go 1.23+, Make, GCC, Clang with a BPF backend, binutils, Linux UAPI and libbpf headers. With Go installed, the following works on Debian-based build hosts.

```bash
sudo apt-get install git build-essential clang binutils linux-libc-dev libbpf-dev
git clone https://github.com/changhyuni/efadump.git
cd efadump
make CLANG=/usr/bin/clang
./bin/efadump demo
./bin/efadump demo --errors -w retries.pcapng
```

To stream synthetic events straight into a local Wireshark session, run the following as your desktop user.

```bash
./bin/efadump demo -w - | wireshark -k -i -
```

## Capture one rank on a test node

Use an authorized workload and its host PID. Review the binary before starting a privileged collector. Keep Wireshark unprivileged.

```bash
PID=12345  # replace with the rank's host PID
./bin/efadump doctor --pid "$PID"
(
  umask 077
  set -o noclobber
  sudo ./bin/efadump trace --pid "$PID" --layer driver --duration 5s -w - > rank.pcapng
)
```

Use `driver` for memory registration. For READ, WRITE and messaging calls, use `--layer both` when matching provider symbols and uprobe.multi support are available. Check loss counters on stderr before interpreting gaps. The [capture guide](docs/USAGE.md) covers symbol resolution, hook mode, prerequisites, overhead and the distinction between retries and retransmissions.

## Optional Wireshark fields

Copy [efadump.lua](wireshark/efadump.lua) to your personal Lua plugins folder and restart Wireshark. Linux x86-64 users can run `bash scripts/install-wireshark.sh` from the built tree to install both the plugin and the extcap interfaces for their account.

| Display filter | What it selects |
|---|---|
| `efadump.op == "WRITE" && efadump.retry` | Retryable WRITE calls |
| `efadump.pid == 4242 && efadump.bytes >= 1048576` | Operations of at least 1 MiB from PID 4242 |
| `efadump.hmem == "CUDA"` | Registrations declaring the CUDA memory interface |
| `efadump.mr == "m18e70"` | Registration and release of a capture-local memory region |

## Development

Run `make test` and `go test -race ./...`. With TShark and Lua available, run `make test-wireshark test-extcap` as an ordinary Linux user. For local libfabric workloads, install `libfabric-dev`, `pkg-config` and `python3`, then run `make smoke`.

[Validation notes](docs/VALIDATION.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [BSD-2-Clause](LICENSE) · [Third-party notices](NOTICE.txt)

The two BPF sources also offer GPL-2.0-only under their SPDX declarations.
