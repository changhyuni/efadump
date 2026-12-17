# Changelog

## 0.3.0 · 2026-12-17

Initial open-source preview for Linux x86-64.

- Trace memory registration and selected EFA provider calls for one host PID with Go and CO-RE eBPF.
- Read libfabric trace hook events and completion records. Inspect EFA port counter deltas separately.
- Print event summaries, stream JSON Lines, or write Wireshark-compatible pcapng to a file or a pipe.
- Use optional Lua fields and Linux extcap interfaces for interactive analysis.
- Explore the synthetic EFA demo and a real sockets loopback capture without an EFA device.

Live attachment on EFA hardware remains unverified. See [validation notes](docs/VALIDATION.md).
