// SPDX-License-Identifier: BSD-2-Clause
// Native, single-threaded test double for the EFA resource probes.
#include <assert.h>
#include <linux/bpf.h>
#include <stdio.h>
#include <string.h>
#define EFADUMP_HOST_TEST
#define __uint(name, val) int name
#define __type(name, val) val *name
#define SEC(name)
static const __u32 target_pid = 4242;
static __u32 show_addresses;
static __u64 thread = (4242ULL << 32) | 7, op, now;
static __u64 bpf_get_current_pid_tgid(void) { return thread; }
static __u64 bpf_ktime_get_ns(void) { return ++now; }
#define bpf_get_attach_cookie(ctx) cookie()
static __u64 cookie(void) { return op; }
static int reads;
static int bpf_core_read(void *dest, unsigned size, const void *src)
{
    reads++;
    memcpy(dest, src, size);
    return 0;
}
static int bpf_core_read_str(char *dest, unsigned size, const void *src)
{
    return snprintf(dest, size, "%s", (const char *)src) + 1;
}
static void *bpf_map_lookup_elem(const void *, const void *);
static int bpf_map_update_elem(const void *, const void *, const void *, int);
static int bpf_map_delete_elem(const void *, const void *);
static int bpf_ringbuf_output(const void *, const void *, unsigned long, int);
#include "../bpf/peers.bpf.c"

static struct pending frame;
static struct call_key call, resource;
static struct resource tracked;
static struct peer_event last;
static __u64 stats[ISSUES];
static int emitted, overflow;

static void *bpf_map_lookup_elem(const void *m, const void *k)
{
    if (m == &calls) return memcmp(k, &call, sizeof(call)) ? NULL : &frame;
    if (m == &active) return memcmp(k, &resource, sizeof(resource)) ? NULL : &tracked;
    assert(m == &issues);
    return &stats[*(const __u32 *)k];
}
static int bpf_map_update_elem(const void *m, const void *k, const void *v, int flags)
{
    assert(flags == BPF_ANY);
    if (m == &calls) {
        call = *(const struct call_key *)k;
        frame = *(const struct pending *)v;
    } else {
        assert(m == &active);
        resource = *(const struct call_key *)k;
        tracked = *(const struct resource *)v;
    }
    return 0;
}
static int bpf_map_delete_elem(const void *m, const void *k)
{
    assert(bpf_map_lookup_elem(m, k));
    if (m == &calls) call.thread = 0;
    else resource.thread = 0;
    return 0;
}
static int bpf_ringbuf_output(const void *m, const void *data, unsigned long n, int flags)
{
    assert(m == &events && n == 112 && !flags);
    if (overflow) return -1;
    last = *(const struct peer_event *)data;
    emitted++;
    return 0;
}
static void invoke(unsigned code, void *object, void *init, int rc)
{
    op = code;
    struct pt_regs ctx = {.di = (unsigned long)object, .si = (unsigned long)init};
    peer_enter(&ctx);
    ctx.ax = (__u32)rc;
    peer_leave(&ctx);
}
int main(void)
{
    struct ib_device dev = {.name = "rdmap0s0"};
    struct ib_qp qp = {.device = &dev, .qp_num = 42};
    struct ib_ah ah = {.device = &dev};
    struct rdma_ah_attr attr = {.grh.dgid.raw = {0xfe, 0x80}};
    struct rdma_ah_init_attr init = {.ah_attr = &attr};
    thread += 1ULL << 32;
    invoke(AH_CREATE, &ah, &init, 0);
    thread -= 1ULL << 32;
    invoke(AH_CREATE, &ah, &init, -22);
    assert(!emitted && !reads && !resource.thread && !call.thread);

    // Default mode only reads the local device. The address is never copied.
    invoke(AH_CREATE, &ah, &init, 0);
    assert(reads == 1 && !frame.init && !last.resource.gid[0] && !last.resource.address_valid);
    assert(!strcmp(last.resource.device, dev.name) && last.resource.id == 1);
    invoke(AH_DESTROY, &ah, NULL, -16);
    assert(emitted == 1 && resource.thread);
    thread++;
    invoke(AH_DESTROY, &ah, NULL, 0);
    assert(!resource.thread && last.resource.id == 1 && last.op == AH_DESTROY);
    invoke(AH_DESTROY, &ah, NULL, 0);
    assert(!last.resource.id && !last.resource.device[0]);
    invoke(QP_CREATE, &qp, NULL, 0);
    assert(reads == 2 && !last.resource.qpn && !last.resource.address_valid);
    invoke(QP_DESTROY, &qp, NULL, 0);
    assert(last.resource.id == 2);

    show_addresses = 1;
    invoke(AH_CREATE, &ah, &init, 0);
    assert(last.resource.address_valid && !memcmp(last.resource.gid, attr.grh.dgid.raw, 16));
    invoke(AH_DESTROY, &ah, NULL, 0);
    assert(last.resource.id == 3 && last.resource.gid[0] == 0xfe);
    op = QP_CREATE;
    struct pt_regs ctx = {.di = (unsigned long)&qp};
    peer_enter(&ctx);
    qp.qp_num = 123;
    peer_leave(&ctx);
    assert(last.resource.qpn == 123 && last.resource.address_valid && !last.resource.gid[0]);
    overflow = 1;
    invoke(QP_DESTROY, &qp, NULL, 0);
    assert(!resource.thread && stats[RING_OVERFLOW] == 1);
    peer_leave(&ctx);
    assert(stats[ORPHAN_EXIT] == 1);
    puts("native peer handlers: PASS");
}
