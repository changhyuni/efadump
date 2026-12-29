// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Linux x86-64. Kernel CO-RE relocates the named fields of pt_regs.
// The libfabric userspace ABI is separate and is checked in tests/loopback.c.
#include <linux/bpf.h>
#ifndef EFADUMP_HOST_TEST
#include <bpf/bpf_helpers.h>
#endif
#define get_user bpf_probe_read_user
#include "metadata.h"

struct pt_regs {
    unsigned long ax, cx, dx, si, di, r8, r9;
} __attribute__((preserve_access_index));

#ifndef EFADUMP_HOST_TEST
const volatile __u32 target_pid = 0;
#endif
struct call_key { __u64 id; __u32 op, pad; };
struct pending { struct event ev; __u64 handle; __u32 depth, pad; };
struct region { __u64 tag, bytes; __u32 bits, pad; };
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, struct call_key);
    __type(value, struct pending);
} calls SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct region);
} regions SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} events SEC(".maps");
// Each traced PID has a private collection. The return link is installed
// first and removed last. Only consult the phase for an unpaired OFI exit.
enum phase { OFI_ATTACHING, OFI_ACTIVE, OFI_DETACHING };
volatile __u32 ofi_phase;
enum issue { RING_OVERFLOW, STATE_FAILURE, ORPHAN_EXIT, METADATA_MISSING, STALE,
             OFI_ATTACH_ORPHAN, OFI_DETACH_ORPHAN, ISSUES };
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, ISSUES);
    __type(key, __u32);
    __type(value, __u64);
} issues SEC(".maps");

static __always_inline void count(__u32 index)
{
    __u64 *v = bpf_map_lookup_elem(&issues, &index);
    if (v) (*v)++;
}

static __always_inline int enter(struct pt_regs *ctx, int driver)
{
    __u64 id = bpf_get_current_pid_tgid();
    if (!target_pid || target_pid != (id >> 32)) return 0;
    __u64 cookie = bpf_get_attach_cookie(ctx);
    __u32 op = cookie & 255;
    struct call_key key = {.id = id, .op = op};
    __u64 now = bpf_ktime_get_ns();
    struct pending *old = bpf_map_lookup_elem(&calls, &key);
    // The EFA provider may implement write via writev, then writemsg.
    // Emit only the outer invocation per thread and operation.
    if (old && now - old->ev.end_ns < 60000000000ULL) {
        old->depth++;
        return 0;
    }
    if (old) count(STALE);
    struct pending p = {};
    p.ev.end_ns = now;  // temporary start time, overwritten on return
    p.ev.pid = id >> 32;
    p.ev.tid = (__u32)id;
    p.ev.op = op;
    if (!driver) {
        metadata(&p.ev, (cookie >> 8) & 255, ctx->si, ctx->dx, ctx->cx);
    } else if (op == DEREG) {
        // Internal kernel handle, never copied to a ring buffer event.
        __u64 h = ctx->di;
        p.handle = h;
        struct region *r = bpf_map_lookup_elem(&regions, &h);
        if (r) {
            p.ev.mr_tag = r->tag;
            p.ev.bytes = r->bytes;
            p.ev.bits = r->bits;
        }
    } else {
        p.ev.bytes = ctx->dx;
        p.ev.bits = LEN_OK | (op == DMABUF ? IS_DMABUF : 0);
        // Select the loaded values. Clang 19 can otherwise select an offset
        // and dereference a modified context pointer, rejected by the verifier.
        __u64 r8 = ctx->r8, r9 = ctx->r9;
        asm volatile("" : "+r"(r8), "+r"(r9));
        permission(&p.ev, op == DMABUF ? r9 : r8, 1);
    }
    if (bpf_map_update_elem(&calls, &key, &p, BPF_ANY)) count(STATE_FAILURE);
    return 0;
}

static __always_inline int leave(struct pt_regs *ctx, int driver)
{
    __u64 id = bpf_get_current_pid_tgid();
    if (!target_pid || target_pid != (id >> 32)) return 0;
    __u32 op = bpf_get_attach_cookie(ctx) & 255;
    struct call_key key = {.id = id, .op = op};
    struct pending *p = bpf_map_lookup_elem(&calls, &key);
    if (!p) {
        __u32 phase = driver ? OFI_ACTIVE : ofi_phase;
        count(phase == OFI_ATTACHING ? OFI_ATTACH_ORPHAN :
              phase == OFI_DETACHING ? OFI_DETACH_ORPHAN : ORPHAN_EXIT);
        return 0;
    }
    if (p->depth) { p->depth--; return 0; }
    struct event e = p->ev;
    __u64 h = p->handle;
    bpf_map_delete_elem(&calls, &key);
    __u64 now = bpf_ktime_get_ns(), ret = ctx->ax;
    e.elapsed_ns = now - e.end_ns;
    e.end_ns = now;
    if (driver && (op == REG || op == DMABUF)) {
        // Linux ERR_PTR(-errno). A successful pointer must never become rc.
        if (ret >= (__u64)-4095) e.rc = (__s32)ret;
        else if (!ret) e.rc = -1; // unexpected NULL
        else {
            e.mr_tag = now;
            struct region r = {.tag = now, .bytes = e.bytes, .bits = e.bits};
            if (bpf_map_update_elem(&regions, &ret, &r, BPF_ANY)) count(STATE_FAILURE);
        }
    } else {
        e.rc = (__s32)ret;
        if (driver && op == DEREG && !e.rc && e.mr_tag) {
            struct region *r = bpf_map_lookup_elem(&regions, &h);
            if (r && r->tag == e.mr_tag) bpf_map_delete_elem(&regions, &h);
        }
    }
    if (e.bits & INCOMPLETE) count(METADATA_MISSING);
    if (bpf_ringbuf_output(&events, &e, sizeof(e), 0)) count(RING_OVERFLOW);
    return 0;
}

SEC("kprobe") int k_enter(struct pt_regs *ctx) { return enter(ctx, 1); }
SEC("kretprobe") int k_leave(struct pt_regs *ctx) { return leave(ctx, 1); }
SEC("uprobe.multi") int u_enter(struct pt_regs *ctx) { return enter(ctx, 0); }
SEC("uretprobe.multi") int u_leave(struct pt_regs *ctx) { return leave(ctx, 0); }
char LICENSE[] SEC("license") = "Dual BSD/GPL";
