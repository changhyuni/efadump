# Contributing to efadump

Start with the demo, the sockets workload, or a short synthetic fixture. A contributor can change the exporter, parser or Wireshark dissector without AWS credentials or hardware.

## Check a change

1. Build on Linux x86-64 with the tools in [README.md](README.md). Run `make clean && make` before invoking Go directly. The BPF object is generated locally.
2. Format Go sources with `gofmt`. Run `make test` and `go test -race ./...`. For hook or ABI changes, run `make smoke` with libfabric 2.1 and the sockets provider.
3. For a capture change, run `make example`. This updates the checked-in demo. Run `make test-wireshark test-extcap` as an ordinary user or the WebAssembly checks in [docs/VALIDATION.md](docs/VALIDATION.md).
4. In a pull request, describe the observed layer and include an expected result, tests run, and any hardware or OS gaps. If you can use EFA hardware, report only aggregate counts and versions from an approved test job.

## Review criteria

- Trace only the selected process. Keep the event allowlist narrow. Omit transport keys, raw virtual addresses, memory contents and arbitrary log fragments.
- Preserve the distinction between a function return, a CQ entry and a port counter. Cover unsupported symbols and incomplete metadata.
- Keep JSON field changes synchronized with the Go writer, Lua fields and tests. Bump the schema for incompatible changes.
- The only real capture in the repository is from the isolated sockets test. Never commit production data.

Contributions use the project license, with the existing SPDX alternatives preserved in the BPF sources.
