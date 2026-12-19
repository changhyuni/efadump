# SPDX-License-Identifier: BSD-2-Clause
"""Build a local hardware issue draft from explicit lab artifacts."""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

from lab import ROOT, check, require

MR_FIELDS = (
    "mr_registered", "mr_paired", "mr_unpaired", "mr_unmatched_close",
    "mr_untagged", "mr_ambiguous", "mr_overflow",
)
LOSS_FIELDS = ("ring_dropped", "map_failures", "orphan_exits", "bad_metadata", "stale_calls")


def driver_result(lines):
    """Accept only allowlisted aggregate fields from one unfiltered lab session."""
    counts = ("events", "shown", "errors", "incomplete", "retry")
    checks = ("capture_exit", "replay_exit", "replay_events")
    fields = MR_FIELDS + LOSS_FIELDS + counts + checks + ("lab_driver",)
    values = {}
    sessions = 0
    fatal = False
    for line in lines:
        if line.startswith("efadump:"):
            fatal = True
        elif line.startswith("tracing host pid="):
            sessions += 1
            require(" layer=driver " in line, "Expected the driver lab log.")
        elif line.startswith(("mr_registered=", "ring_dropped=", "events=", "lab_driver=",
                              "capture_exit=", "replay_exit=")):
            for token in line.split():
                name, _, value = token.partition("=")
                if name not in fields:
                    continue
                require(name not in values, "Use one driver log per report.")
                values[name] = int(value) if re.fullmatch("[0-9]{1,20}", value) else None
    require(sessions <= 1, "Use one driver session per report.")
    # Older summary logs lack the wrapper's exit records. Preserve their
    # aggregate result and identify the missing independent evidence.
    wrapped = "lab_driver" in values or any(k in values for k in checks)
    quality = LOSS_FIELDS + ("errors", "incomplete", "retry")
    events = values.get("events")
    result = "Inconclusive"
    if fatal or any((values.get(k) or 0) > 0 for k in quality + checks[:2]):
        result = "Fail"
    elif (
        sessions == 1 and events and events == values.get("shown")
        and all(values.get(k) == 0 for k in quality + MR_FIELDS[2:])
        and (values.get("mr_paired") or 0) > 0
        and values["mr_paired"] == values.get("mr_registered")
        and events == 2 * values["mr_paired"]
        and (not wrapped or (
            values.get("lab_driver") == 1
            and values.get("capture_exit") == values.get("replay_exit") == 0
            and values.get("replay_events") == events
        ))
    ):
        result = "Pass"
    evidence = ", ".join(
        f"{k}={values[k] if values.get(k) is not None else 'unknown'}"
        for k in MR_FIELDS + LOSS_FIELDS + counts + (checks if wrapped else ())
    )
    if fatal:
        evidence += ", CLI error"
    if not wrapped:
        evidence += ". Legacy summary only. Verify capture and replay exits separately."
    return result, evidence


def hook_result(path, mode):
    # Use the repository reader to enforce the capture schema. Limit the
    # decoded output and never relay parser diagnostics or arbitrary input.
    with path.open("rb") as stream:
        proc = subprocess.run(
            [ROOT / "bin/efadump", "-r", "-", "--json", "-c", "4097"],
            stdin=stream, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30,
        )
    require(proc.returncode == 0, "Could not decode a lab capture.")
    rows = [json.loads(line) for line in proc.stdout.splitlines()]
    require(len(rows) <= 4096, "Expected a small lab capture.")
    require(not any(r.get("synthetic") for r in rows), "Synthetic events cannot verify hardware.")
    try:
        return "Pass", check(rows, mode)
    except SystemExit:
        return "Inconclusive", "Capture did not meet the lab criteria."


def report(mr=None, server=None, client=None, driver_log=None):
    require(any((mr, server, client, driver_log)), "Supply at least one lab artifact.")
    require(bool(server) == bool(client), "Supply both peer captures.")
    unknown = ("Inconclusive", "Confirm independently.")
    missing = ("Not run", "No artifact supplied.")
    hook = hook_result(mr, "mr") if mr else missing
    peers = missing
    if server:
        require(not server.samefile(client), "Use a separate capture from each peer.")
        a, b = hook_result(server, "server"), hook_result(client, "client")
        # A capture cannot certify either workload's exit code or integrity test.
        peers = ("Inconclusive", f"A {a[1]} B {b[1]} Confirm both integrity checks.")
    driver = missing
    if driver_log:
        require(driver_log.stat().st_size <= 1 << 20, "Driver log exceeds 1 MiB.")
        with driver_log.open(encoding="utf-8") as stream:
            driver = driver_result(stream)
    print("## Test environment\n")
    print("Add public versions, instance type, allocation method and selected fabric.\n")
    print("## Observations\n")
    print("| Test | Result | Evidence |\n| --- | --- | --- |")
    for name, (result, evidence) in (
        ("EFA provider", unknown), ("MR workload", unknown), ("MR hook", hook),
        ("Two-worker baseline", unknown), ("Two-worker trace", peers), ("Driver", driver),
    ):
        print(f"| {name} | {result} | {evidence} |")
    print("\n## Interpretation\n")
    print("Hook times have one-second precision. Submission retries are unobservable in hook captures.")
    print("Review each row and record untested paths before sharing.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("mr", "server", "client", "driver-log"):
        parser.add_argument("--" + flag, type=Path)
    report(**vars(parser.parse_args()))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        sys.exit("Could not read lab artifacts. Check the files and the local efadump build.")
