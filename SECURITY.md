# Security and capture handling

Use efadump only on workloads you administer and are authorized to inspect. This release is experimental. Start in a test environment. BPF probes can change application timing. Driver probes are installed on shared kernel functions and filter the process ID inside BPF.

Keep Wireshark unprivileged. Review any executable or Lua plugin before installation. The personal extcap installer grants no privileges. The CLI requires an explicit host PID for live tracing. Limit the duration and check loss statistics.

Raw libfabric trace logs can contain addresses and keys. Pipe them directly to the parser and avoid logging or forwarding the raw stream. The parser discards unrecognized lines, including unrelated diagnostics. Exported files retain PID, timing, operation size, access flags and memory interface hints. Treat them as sensitive operational metadata. Review the output before sharing it. Keep binaries, capture files and temporary files in directories with appropriate ownership.

For suspected security defects, use a private maintainer channel or the repository's private vulnerability reporting option if enabled. Include the affected tag, environment, impact and a minimal synthetic reproducer. Keep sensitive traces and operational details out of public issues.
