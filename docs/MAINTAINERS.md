# Maintainers

| Maintainer | Scope | Responsibilities |
| --- | --- | --- |
| [@changhyuni](https://github.com/changhyuni) | Project-wide | Triage, technical decisions, merges, release verification and publication |

Use the [issue tracker](https://github.com/changhyuni/efadump/issues) for technical questions and a pull request for review. Follow the [security policy](../SECURITY.md) for vulnerabilities. Keep private operational data out of public discussions.

## Review responsibilities

| Area | What to check |
| --- | --- |
| Probes | Target process, supported symbols, kernel compatibility and event loss |
| CLI and capture files | Filter behavior, compatibility, bounded reads and safe output paths |
| Wireshark | Built-in JSON decoding, Lua fields and extcap discovery |
| Kubernetes | Device allocation, Pod permissions and workload identity |
| Releases | Reproducible checks, dependencies, checksums and accurate hardware claims |

Anyone can review a change. Contributors who regularly reproduce bugs, review patches or maintain examples can propose a review area in a PR. See [Governance](GOVERNANCE.md#maintainer-changes) for changes in responsibility.
