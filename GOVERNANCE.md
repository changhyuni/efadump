# Governance

efadump is an independent project with one [maintainer](MAINTAINERS.md). Anyone can propose a change, test a build or review a pull request. The maintainer makes the final merge and release decisions.

## Decisions

Small fixes can start as a PR. Open a feature request before introducing a probe, changing stored fields, expanding privileges or breaking compatibility.

Use the issue to explain the use case, alternatives, risks and acceptance test. If discussion happens elsewhere, summarize the technical conclusions in the issue. Keep security reports and personal matters private.

The maintainer seeks agreement and records one of three outcomes.

| Outcome | Record |
| --- | --- |
| Accepted | Scope, acceptance test and the next step |
| Deferred | Missing evidence or the condition for reconsideration |
| Declined | Rationale and any supported alternative |

When participants disagree, document the trade-off and invite a reproducible example. New evidence can reopen a decision.

## Merging and releasing

Changes to `main` go through a pull request. Verify **Required checks** on the latest revision and resolve blocking concerns. For a maintainer-authored change, record the test results and remaining risks in the PR. Ask for independent review when available, particularly for privileged probes and release automation.

Merging runs CI. A [release](docs/RELEASING.md) requires a separate review of the candidate, its evidence and the draft assets. The maintainer can defer publication if a release blocker remains.

## Maintainer changes

Propose a change to [MAINTAINERS.md](MAINTAINERS.md) in a public PR. Include the proposed scope, examples of sustained contributions and the nominee's agreement. The current maintainer reviews the proposal and records the decision. Manage repository permissions separately.

When a maintainer steps down, identify a successor for open reviews and releases. Revisit approval requirements as active reviewer coverage grows.
