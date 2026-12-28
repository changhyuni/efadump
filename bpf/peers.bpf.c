// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Linux x86-64. This collection is loaded only by the peers command.
#include <linux/bpf.h>
#ifndef EFADUMP_HOST_TEST
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
const volatile __u32 target_pid;
const volatile __u32 show_addresses;
#endif

// Local declarations describe field paths. CO-RE resolves every offset.
#ifndef EFADUMP_HOST_TEST
#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)
#endif
struct pt_regs { unsigned long ax, di, si; };
struct ib_device { char name[64]; };
struct ib_qp { struct ib_device *device; __u32 qp_num; };
struct ib_ah { struct ib_device *device; };
union ib_gid { __u8 raw[16]; };
struct ib_global_route { union ib_gid dgid; };
struct rdma_ah_attr { struct ib_global_route grh; };
struct rdma_ah_init_attr { struct rdma_ah_attr *ah_attr; };
#ifndef EFADUMP_HOST_TEST
#pragma clang attribute pop
#endif

enum operation { AH_CREATE = 1, AH_DESTROY, QP_CREATE, QP_DESTROY };
enum issue { RING_OVERFLOW, STATE_FAILURE, ORPHAN_EXIT, METADATA_MISSING, STALE, ISSUES };
struct call_key { __u64 thread, op; };
struct pending { __u64 object, init; };
struct resource {
    __u64 id;
    char device[64];
    __u8 gid[16];
    __u32 qpn, address_valid;
};
struct peer_event {
    __u64 end_ns;
    __u32 pid, op;
    struct resource resource;
};
_Static_assert(sizeof(struct peer_event) == 112, "unexpected peer event size");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct call_key);
    __type(value, struct pending);
} calls SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct call_key);
    __type(value, struct resource);
} active SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, ISSUES);
    __type(key, __u32);
    __type(value, __u64);
} issues SEC(".maps");
static __u64 sequence;

static __always_inline void count(__u32 index)
{
    __u64 *v = bpf_map_lookup_elem(&issues, &index);
    if (v) (*v)++;
}

SEC("kprobe") int peer_enter(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    if (!target_pid || target_pid != (id >> 32)) return 0;
    __u64 op = bpf_get_attach_cookie(ctx);
    struct call_key key = {id, op};
    struct pending p = {.object = ctx->di};
    if (show_addresses && op == AH_CREATE) p.init = ctx->si;
    if (bpf_map_lookup_elem(&calls, &key)) count(STALE);
    if (bpf_map_update_elem(&calls, &key, &p, BPF_ANY)) count(STATE_FAILURE);
    return 0;
}

// These objects and the caller's AH attributes are live at successful
// create return. No kernel pointer goes into a resource or ring record.
static __always_inline void describe(struct resource *r, struct pending p, __u64 op)
{
    struct ib_device *dev = 0;
    if (op == AH_CREATE) {
        struct ib_ah *ah = (void *)p.object;
        bpf_core_read(&dev, sizeof(dev), &ah->device);
        if (show_addresses) {
            struct rdma_ah_init_attr *init = (void *)p.init;
            struct rdma_ah_attr *attr = 0;
            if (init && !bpf_core_read(&attr, sizeof(attr), &init->ah_attr) && attr &&
                !bpf_core_read(r->gid, sizeof(r->gid), &attr->grh.dgid.raw))
                r->address_valid = 1;
        }
    } else {
        struct ib_qp *qp = (void *)p.object;
        bpf_core_read(&dev, sizeof(dev), &qp->device);
        if (show_addresses && !bpf_core_read(&r->qpn, sizeof(r->qpn), &qp->qp_num))
            r->address_valid = 1;
    }
    if (!dev || bpf_core_read_str(r->device, sizeof(r->device), &dev->name) <= 1)
        count(METADATA_MISSING);
    if (show_addresses && !r->address_valid) count(METADATA_MISSING);
}

SEC("kretprobe") int peer_leave(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    if (!target_pid || target_pid != (id >> 32)) return 0;
    __u64 op = bpf_get_attach_cookie(ctx);
    struct call_key key = {id, op};
    struct pending *frame = bpf_map_lookup_elem(&calls, &key);
    if (!frame) { count(ORPHAN_EXIT); return 0; }
    struct pending p = *frame;
    bpf_map_delete_elem(&calls, &key);
    // All four callbacks return int. Only a successful return changes state.
    if ((__s32)ctx->ax || !p.object || op < AH_CREATE || op > QP_DESTROY) return 0;
    struct peer_event e = {.end_ns = bpf_ktime_get_ns(), .pid = id >> 32, .op = op};
    struct call_key resource_key = {p.object, op <= AH_DESTROY ? AH_CREATE : QP_CREATE};
    struct resource *known = bpf_map_lookup_elem(&active, &resource_key);
    if (op == AH_CREATE || op == QP_CREATE) {
        if (known) count(STALE);
        e.resource.id = __sync_fetch_and_add(&sequence, 1) + 1;
        describe(&e.resource, p, op);
        if (bpf_map_update_elem(&active, &resource_key, &e.resource, BPF_ANY))
            count(STATE_FAILURE);
    } else if (known) {
        e.resource = *known;
        bpf_map_delete_elem(&active, &resource_key);
    }
    // An unmatched destroy has id zero, including after a late attachment.
    if (bpf_ringbuf_output(&events, &e, sizeof(e), 0)) count(RING_OVERFLOW);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
