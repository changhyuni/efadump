# Test AWS EFA on Kubernetes

Use one Pod to exercise memory registration (MR). Add a second worker to check message delivery. Both tests use host memory and request **one EFA device per Pod, zero GPUs**. Run the optional eBPF test last because it ends Pod A.

The manifests and event checks have offline tests. Live EFA, the optional container build and driver attachment still need verification on a test cluster. See the [local examples](../README.md) to try efadump without AWS.

If NCCL initializes on both workers and the first collective fails, follow the [two-worker EFA troubleshooting guide](../../docs/USAGE.md#diagnose-a-two-worker-efa-connection). It covers read-only EKS node lookup, security group checks and retesting.

## Check counter visibility

Run `efadump devices` from a trusted diagnostic environment. If port counters show `unknown` in a workload container, compare the same command on the worker. RDMA sysfs visibility can differ across network namespaces. A shared PID namespace alone does not make counters visible. The diagnostic may also be caused by missing driver support or permissions.

Use your approved node diagnostics procedure. A Pod that only reads counters does not need tracing privileges. The following fragment illustrates the namespace settings for a dedicated test Pod when the worker view is required.

```yaml
spec:
  hostNetwork: true
  dnsPolicy: ClusterFirstWithHostNet
```

For an authorized **driver trace**, the diagnostic process also needs host PID visibility and permission to load and attach BPF. Some isolated test clusters use `hostPID: true` and `securityContext.privileged: true` on a short-lived diagnostic container with host networking. Use the minimum privileges approved by your cluster operator. Keep these settings off the training Pods. The tool never switches namespaces or redirects sysfs reads through another process.

```bash
efadump counters --all-efa --fields tx_bytes,rx_bytes,rx_drops,retrans_pkts \
  --sum --gb-per-sec --samples 30
efadump topology --summary
```

On a test worker, [select the workload](../../docs/USAGE.md#select-training-processes) before starting the collective. Use an explicit host PID for one known rank or scope `--comm` to an exact cgroup with an expected process count. Device counters can include unrelated workloads.

## Trace a Pod before the ranks start

Fetch the UID once the Pod exists. The container ID can still be unknown.

```bash
kubectl get pod -n training worker-0 -o jsonpath='{.metadata.uid}{"\n"}'
```

On that worker, set `POD_UID` to the returned value. Use a host shell or an authorized diagnostic container with the host PID and cgroup views. For port counters also check host network visibility. This example expects eight local ranks.

```bash
efadump -i both --ofi-ops mr --comm all_reduce_perf \
  --pod-uid "$POD_UID" --expect-pids 8 --wait --wait-timeout 90s \
  --duration 0 --mr-summary -w job.pcapng
```

Start the launcher after starting the trace. Discovery uses cgroup v2 and selects the processes once. A startup barrier can help capture the earliest calls. Check each PID, the selected OFI function count and loss counters on stderr. Use a fresh output path for each run.

The Pod selector accepts a separate `cri-containerd-<id>.scope` and a single `.slice:cri-containerd:<id>` component. If the name matches outside the Pod, confirm the worker and retrieve the current UID again. If the cgroup path is unavailable, check the tracer's view of `/proc/PID/cgroup` for a non-root `0::` path. For each attached PID, `OFI image=` shows the mapped library path.

Compare an untraced baseline, `-i driver` and `-i both --ofi-ops mr` with identical hosts, placement, message sizes and warmup. Repeat each run. Compare bandwidth at each size, validation errors, per-rank drops and capture bytes. Avoid full data tracing in a throughput baseline. To inspect one rank after the run, use `efadump -r job.pcapng --mr-summary 'pid = 12345 and mr'` with its host PID. For activity during registration, [record separate per-port samples](../../docs/USAGE.md#compare-registrations-with-port-activity).

## Trace a stripped provider

In the diagnostic container, set `PID` to the host PID of a running rank that has loaded libfabric. Run the checks against the same rank before it exits.

```bash
efadump doctor --pid "$PID"
efadump doctor --pid "$PID" --json
```

Look for `symbol_source=target_debug` if the matching build-ID file exists only in the workload image. Compare `matched_probes` with a known-good run. For a short trace, start the following command before a new registration. An idle rank can have complete symbol coverage and no new MR events.

```bash
efadump -i both --ofi-ops mr --pid "$PID" --duration 10s --mr-summary
```

If no symbols match, compare the GNU build ID in text output with the workload's debug package. For a trusted file visible to the tracer, try `efadump doctor --pid "$PID" --symbols "$DEBUG_FILE"`. An explicit file must have the same GNU build ID. See the [lookup order](../../docs/USAGE.md#check-provider-symbols).

If no matching debug file is available, use a short, isolated test with the trace hook. The image needs libfabric with hook support and an approved efadump binary. Run the following **inside a disposable workload container** with Bash. The example assumes that the MR test program has been built and installed there.

```bash
set -o pipefail
umask 077
fi_info -l | grep -F ofi_hook_trace
env -u FI_LOG_LOCATION -u FI_LOG_SUBSYS -u FI_LOG_PROV \
  FI_PROVIDER=efa FI_HOOK=trace FI_LOG_LEVEL=trace \
  timeout 30s ./bin/mr-workload efa 0 2>&1 |
  efadump hook --provider efa -w hook.pcapng
efadump -r hook.pcapng --count mr
```

Stop if the hook is unavailable. Pipe inside the container so raw trace output stays out of Kubernetes logs. Check the workload and parser exit statuses and keep the capture private. Restarting a process with a hook can change performance. Hook events and driver registrations have different coverage.

## Check NCCL logs by Pod

Use this read-only check when a distributed job is slow or a new image might have changed the transport. Collect NCCL INFO logs from startup through the first collective. Use Bash and a trusted kubectl context with permission to read `pods/log`. Run from a built checkout or extracted archive. Replace the namespace, regular container and Pod names.

```bash
kubectl config current-context
bash examples/efa-socket/check-pods.sh training trainer worker-0 worker-1
```

The script reads each current container log separately with `kubectl logs`. It prints the Pod name and a summary, then proceeds to the next Pod even if an earlier check failed. It exits with status 1 if any log retrieval or EFA check fails. It creates no resources and writes no raw log files. Keep the Pod names and any kubectl errors private.

When `mpirun` forwards all rank logs to the launcher, check just that Pod. Include stderr so that a rank exit or MPI abort is visible. Set the expected stream count to match the launch plan.

```bash
bash examples/efa-socket/check-pods.sh --mpirun 16 training trainer worker-0
```

This mode requires one launcher Pod and fails on a stream count mismatch. Preserve rank prefixes. A matching count alone cannot verify rank identity.

For the affected Pod, review individual attempts. Add `--previous` to `kubectl logs` to inspect a previous container after a restart. Avoid log tail limits that remove plugin startup messages.

```bash
set -o pipefail
kubectl logs -n training worker-0 -c trainer |
  ./bin/efadump explain nccl --json
```

Look for `net_plugin=not_found`, `ofi_failure=cq_open` or `socket_forced=true`. Follow the [diagnosis and retest steps](../../docs/USAGE.md#diagnose-nccl-socket-fallback). Check the number of observed streams against your expected workers and processes. Log rotation and missing prefixes can hide ranks.

## Inspect an existing GPU Pod

For a quick count, specify the minimum EFA allocation for one container. Run from a trusted client with Python 3.9 or newer and kubectl. The example expects ten EFAs. Choose the workload's actual target, especially on shared workers.

```bash
kubectl config current-context
./bin/efadump explain placement --expect-efa 10 \
  --namespace training --pod worker-0 --container trainer
```

If `dra_root_coverage=complete` and `minimum_shortfall=8` appear together, the two assigned devices have usable root information but the allocation is too small. Follow the [EFA allocation guide](../../docs/USAGE.md#check-an-efa-allocation-on-kubernetes) to check DRANET discovery, ResourceClaims and EFA4 names. If the application discovers its expected NICs but reports an empty group, follow the [NCCL topology guide](../../docs/USAGE.md#diagnose-an-empty-efa-topology-group).

### Inspect individual PCIe pairs

This optional check is independent of the host-memory lab below. It uses only `kubectl get` in the current context. It creates no resources, executes no commands inside the Pod and needs no access to Pod logs. Run from the repository root with Python 3.9 or newer. Replace the example namespace, Pod and regular container.

```bash
kubectl config current-context
umask 077
python3 -B examples/kubernetes/placement.py \
  --namespace training --pod worker-0 --container trainer > placement.json
```

Save the snapshot while the container is running. Once the Pod shows `Completed`, replay the saved file. Live inspection cannot reconstruct an earlier allocation.

```bash
./bin/efadump explain placement --expect-efa 10 < placement.json
```

The CLI embeds this helper. It reads the selected running Pod twice to detect replacement or a container restart. For a device plugin request the helper tries to get the assigned Node and read EFA allocatable capacity. If that read is unavailable, the request is still reported. With explicit DRA claims it also needs permission to get those namespaced ResourceClaims and list ResourceSlices. Slice queries are filtered by node and driver. Keep helper output private because it can include PCI identifiers. Pipe it to `./bin/efadump explain placement --expect-efa 10` for an aggregate report.

| Allocation | What the report can show |
| --- | --- |
| Device plugin | Container requests and optional `node_allocatable_efa`. Advertised capacity cannot establish container assignment, free capacity or PCIe locality. |
| Direct or template-backed DRA claim | Devices reserved for this Pod and referenced by this container. The helper matches driver, pool and device against the latest complete pool generation. |
| Partial DRA evidence | Unsupported devices, ambiguous matches and incomplete pools contribute to `unresolved_devices`. An absent root leaves a pair's comparison unknown. |

The `efadump/placement/1` JSON report uses zero-based indices into `devices`. For example, `{"gpu": 1, "efa": 0, "pcie_root": "same"}` compares the second device with the first. All resolved GPU and EFA combinations appear. `dra_root_coverage` describes the available comparisons across selected DRA allocations. A complete report can contain different roots. `process_visibility` stays unknown because the helper cannot verify runtime access, GPU selection or traffic.

The optional `dra_net` object reports unique `allocated_devices` for the selected container and the node's `published_efa` and `unknown_efa4` counts. Incomplete pool generations, duplicate device names or a missing allocated device leave both inventory counts null. Only explicit EFA product names qualify as recognized EFAs.

The example supports node-local `resource.k8s.io/v1` slices for full GPUs advertised by `gpu.nvidia.com` and Elastic Fabric Adapters advertised by `dra.net`. It checks the adapter type because this driver also publishes other network devices. MIG, VFIO, implicit extended-resource claims and other drivers need separate verification. A missing allocation, missing reservation or changing target stops the check.

To inspect one reported pair, use the two PCI IDs on the same worker. Replace both synthetic IDs. If either ID is missing, leave the mapping unresolved.

```bash
./bin/efadump topology --gpu 0000:1a:00.0 --device 0000:1a:01.0 --json
```

Compare the worker's PCIe roots with the DRA attributes before interpreting NUMA placement. Repeat the checks after any reschedule. See [EKS EFA allocation](https://docs.aws.amazon.com/eks/latest/userguide/device-management-efa.html), [standard DRA attributes](https://kubernetes.io/docs/reference/node/dra-standard-device-attributes/) and the [host topology guide](../../docs/USAGE.md#compare-gpu-and-efa-placement).

## 1. Preview the manifests

From the root of a source checkout, use Bash and Python 3.9 or newer. This step runs locally and needs no Kubernetes credentials.

```bash
make test-examples
cd examples/kubernetes
export NS=efa-lab
export IMAGE=registry.example.com/efa-lab:1
export NODE_A=efa-worker-a
export HUGEPAGES=512Mi
unset NODE_B EFA_CLASS TOLERATE
python3 lab.py render
```

The default manifest contains `efadump-a`. The following previews add a second Pod. The last command also adds a `ResourceClaimTemplate`. These inline overrides apply to a single command.

```bash
NODE_B=efa-worker-b python3 lab.py render
NODE_B=efa-worker-b EFA_CLASS=efa.networking.k8s.aws python3 lab.py render
```

The Pods run as UID 1000, drop all capabilities and use temporary volumes. They have no host mounts, host PID namespace or service account token. The active deadline is 20 minutes. The helper never creates or deletes Kubernetes resources.

## 2. Prepare the binaries and image

From `examples/kubernetes`, build on Linux x86-64 with Go 1.23 or newer. These packages cover a Debian build host. If your workstation uses another platform, copy the two Linux binaries into the checkout's `bin/` directory.

```bash
sudo apt-get install build-essential clang binutils linux-libc-dev libbpf-dev libfabric-dev pkg-config
make -C ../.. CLANG=/usr/bin/clang bin/efadump bin/mr-workload
```

Use an approved Linux amd64 image with Bash, GNU coreutils, grep, EFA userspace drivers, libfabric API 1.14 or newer, `fi_info` and the trace hook. The two-worker test also needs `fi_pingpong`. Build the workload against a glibc version compatible with your image. The helper searches `/opt/amazon/efa` and standard paths.

If you need a runtime image, the optional [Dockerfile](Dockerfile) uses Debian packages and checks the installed providers. Set `IMAGE` to a writable test registry path first. Publish only to a registry approved for the lab.

```bash
docker build --platform linux/amd64 -t "$IMAGE" - < Dockerfile
docker push "$IMAGE"
```

The image supplies the user-space tools. The node supplies the kernel driver. The helper copies the binaries after scheduling and verifies their SHA-256 checksums.

## 3. Select workers and create the lab

Check your context, node capacity and current reservations. Use an isolated namespace where you can create, inspect, exec into and delete test Pods. Choose a namespace where `efadump-a`, `efadump-b` and the `efadump-lab` claim template are free.

```bash
kubectl config current-context
kubectl get nodes -L topology.kubernetes.io/zone
kubectl get nodes -o custom-columns='NODE:.metadata.name,EFA:.status.allocatable.vpc\.amazonaws\.com/efa,HP2MI:.status.allocatable.hugepages-2Mi'
```

Replace the preview values in your shell. Set `NS` to an existing namespace, `IMAGE` to the image the cluster can pull and `NODE_A` to the exact worker name. Check `kubectl describe node "$NODE_A"` for allocated resources. The example hugepage size is adjustable.

| Setting | When to use it |
| --- | --- |
| `unset EFA_CLASS` | The device plugin advertises `vpc.amazonaws.com/efa`. Each container requests and limits one device. |
| `export EFA_CLASS=efa.networking.k8s.aws` | EKS 1.34 or newer with the EFA DRA driver and this class. Check `kubectl get deviceclass` and `kubectl get resourceslices`. Each Pod gets its own claim. |
| `export NODE_B=efa-worker-b` | For traffic tests, choose a different worker in the same availability zone before rendering. |
| `export TOLERATE=nvidia.com/gpu=true` | Only if the test workers have this exact `NoSchedule` taint. Use `key=` for an empty value. |

Check the cluster's EFA security group and Pod network policy. The traffic test needs IPv4 connectivity from B to A on TCP port 47592 for coordination. The data path selects the EFA RDM provider.

```bash
python3 lab.py render > lab.json
kubectl create --dry-run=server -f lab.json
kubectl create -f lab.json
kubectl -n "$NS" wait --for=condition=Ready pod \
  -l app.kubernetes.io/name=efadump-lab --timeout=180s
kubectl -n "$NS" get pods -o wide -l app.kubernetes.io/name=efadump-lab
python3 lab.py preflight
```

Stop on any error. Readiness requires `fi_info -p efa -t FI_EP_RDM` to report the EFA provider. Keep the original manifest for cleanup.

The read-only preflight checks each named Pod, image, worker and container identity. In device plugin mode it verifies one EFA request and limit. In DRA mode it also needs permission to get the generated namespaced ResourceClaim. It checks the selected class, reservation for this Pod UID and one allocation from `dra.net`. Neither mode determines GPU locality or proves traffic.

## 4. Verify memory registration

```bash
python3 lab.py stage
python3 lab.py mr
```

`stage` runs an untraced workload on each Pod. Expect `9 registrations and 9 closes completed` per Pod. The next command enables `FI_HOOK=trace` on A and checks the provider, PID, sizes and order of the events. The three sizes repeat three times.

```text
PASS: 9 MR records at 64 KiB, 1 MiB and 4 MiB.
```

Open the printed `efa-mr-*.pcapng` file in Wireshark and apply `json.value.string == "MR"`. The hook observes registration calls. A single Pod cannot establish cross-node delivery or kernel deregistration.

To compare MR paths, run each supported fabric separately. These commands request an exact fabric from the EFA provider. An unavailable or mismatched fabric stops the run. Keep the two captures separate and record the requested fabric for each.

```bash
python3 lab.py mr --fabric efa
python3 lab.py mr --fabric efa-direct
```

Use the [single-node probe procedure](../../docs/VALIDATION.md#single-node) for symbol coverage. The hook alone cannot verify uprobe attachment.

## 5. Exchange 4 KiB messages

Skip this step with one worker. For two workers, use two terminals in `examples/kubernetes` with the same exported settings and Kubernetes context. Start A first and then B within 120 seconds. Wait for both commands to finish before the next run.

| Run | Terminal A | Terminal B |
| --- | --- | --- |
| Baseline | `python3 lab.py server --baseline` | `python3 lab.py client --baseline` |
| Trace | `python3 lab.py server` | `python3 lab.py client` |

Both peers run `fi_pingpong -p efa -e rdm -I 16 -S 4096 -c`. The client also receives the server Pod IP. Both sides must exit successfully with data verification enabled. Each trace must contain at least 16 SEND and 16 RECV records of 4 KiB. The helper reports the completion queue count separately.

Open `efa-server-*.pcapng` and `efa-client-*.pcapng` in Wireshark. With the [Lua plugin](../../wireshark/efadump.lua) loaded, filter for `efadump.op == "SEND" && efadump.bytes == 4096`. Extra posted receives and short control messages are normal. Keep captures private and avoid saving raw libfabric logs.

On each worker, run [`devices`](../../docs/USAGE.md#list-efa-devices) from the repository root to check the visible EFA adapters and counter names. A worker can expose more devices than the Pod received. If the container hides the driver links, keep this check on the worker. Compare [port traffic and device errors](../../docs/USAGE.md#inspect-port-counters) during a quiet window and during the same transfer.

```bash
./bin/efadump devices --json
./bin/efadump counters --all-efa --scope both --interval 1s --samples 10 --json
```

Check device rows for changes in `reg_mr_err`, `create_qp_err` and `create_cq_err`. Use `--scope port` if the worker exposes only port counters. These measurements include other workloads on the device. Test NCCL and GPUDirect RDMA separately with your own GPU workload.

## 6. Optional driver test

Use an authorized Linux amd64 worker with containerd, `crictl`, `jq`, kernel BTF and permission to attach eBPF probes. Review the [script](capture-node.sh) and the [capture policy](../../SECURITY.md) first.

1. On the workstation run `python3 lab.py target`. This writes a marker in the lab volume. Record worker A and the full container ID privately.
2. On worker A use a trusted checkout with `bin/efadump` built. From `examples/kubernetes` set `NS` and `CID` to the test namespace and the printed ID. Run `bash capture-node.sh "$NS" "$CID"`.
3. Wait for the tracer line beginning with `tracing host pid=`. The waiting shell has not loaded libfabric yet, so an OFI lookup warning is expected.
4. On the workstation, set `CID` to the same full ID without the `containerd://` prefix and trigger the workload.

```bash
export CID='replace-with-the-64-character-id'
python3 lab.py trigger
kubectl -n "$NS" logs -f efadump-a -c lab
kubectl -n "$NS" get pod efadump-a
```

The worker checks the container identity and cgroup before using its host PID. The trigger checks the current ID and target marker. If the target changes, stop the original capture and repeat selection and attachment. The waiting shell replaces itself with the workload using `exec`, preserving the PID. Confirm the Pod reaches `Succeeded`.

On the worker, inspect `efadump-driver.*/driver.pcapng` and `capture.log`. Look for successful `MR_REG` and `MR_DEREG` events with a matching tag and zero loss counters. Provider caching and internal buffers can change the count. An empty trace is inconclusive.

The wrapper records `lab_driver=1` before starting. After a successful capture it reopens the file and counts driver MR events with the synthetic flag clear. Check `capture_exit=0`, `replay_exit=0` and `replay_events` against the live `events` and `shown` totals. Keep the complete log from a single run.

## 7. Draft a hardware report

Run the helper locally on an approved Linux x86-64 machine with `bin/efadump` built. Replace each example filename with one specific output from the lab. Supply any subset of tests, keeping server and client captures together. You can run the driver command separately on the worker to keep the log there.

```bash
python3 report.py --mr efa-mr-example.pcapng \
  --server efa-server-example.pcapng --client efa-client-example.pcapng > observations.md
python3 report.py --driver-log efadump-driver.example/capture.log > driver.md
```

The helper reads up to 4,096 events per hook capture or a single driver log of at most 1 MiB. It rejects synthetic hook records and prints only fixed text and aggregate counts.

| Driver result | Evidence |
| --- | --- |
| Pass | At least one matched pair, complete accounting, equal event totals, zero losses or errors and successful capture and replay. |
| Fail | A CLI error, a nonzero capture or replay exit, or a reported loss, error, retry or incomplete event. |
| Inconclusive | Missing summaries, interrupted exit records, empty traces, mismatched totals or unresolved pairs. |

Legacy logs lack exit records. Their verdict covers only the summary and is labeled accordingly. Verify both exits independently or repeat the run with the current wrapper. Confirm Pod exits, peer integrity checks and the baseline separately.

Review the draft and complete the [hardware validation form](https://github.com/changhyuni/efadump/issues/new?template=hardware_validation.md) with public versions and aggregate results. The helper does not submit an issue. Keep captures, identifiers and raw logs private.

## Troubleshooting and cleanup

| Symptom | Check |
| --- | --- |
| Pod stays Pending | Run `kubectl -n "$NS" describe pod efadump-a`. Check taints, node affinity, free devices, hugepages and claims. |
| Pod exits before Ready | Read `kubectl -n "$NS" logs efadump-a -c lab`. Check the image, EFA provider and device access. |
| Stage fails | Check library compatibility, the locked memory limit and whether the user can execute files under `/lab`. |
| Baseline passes, trace fails | Confirm trace hook support, provider name and log format. |
| Peer times out | Check worker placement, IPv4 connectivity, server startup and EFA security group rules. |
| Driver attach fails | Check BTF, probe policy and the `efa_reg_mr` and `efa_dereg_mr` symbols. |

After a successful creation, delete the lab resources using the original manifest. If creation failed partway through, delete only the objects created by that attempt. Local and worker captures remain on disk.

```bash
kubectl delete -f lab.json --ignore-not-found
```

[Amazon EKS EFA allocation](https://docs.aws.amazon.com/eks/latest/userguide/device-management-efa.html) | [EFA security groups](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/efa-start.html) | [fi_pingpong](https://ofiwg.github.io/libfabric/main/man/fi_pingpong.1.html)
