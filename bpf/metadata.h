// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
#ifndef EFADUMP_METADATA_H
#define EFADUMP_METADATA_H

// Shared wire layout. Keep in sync with internal/trace/event.go. Only lengths, permissions,
// and an interface hint are read. Never read a key, iov_base or message data.
enum operation {
    REG = 1, DMABUF = 2, DEREG = 3, MR = 4,
    WRITE = 5, READ = 6, SEND = 7, RECV = 8, TSEND = 9, TRECV = 10
};
enum shape { SCALAR = 0, VECTOR = 1, MESSAGE = 2, ATTRIBUTE = 3 };
enum status_bits {
    LEN_OK = 1, ACCESS_OK = 2, REMOTE_R = 4, REMOTE_W = 8, IFACE_OK = 16,
    IS_DMABUF = 32, INCOMPLETE = 64
};
struct event {
    __u64 end_ns, elapsed_ns, bytes, mr_tag;
    __u32 pid, tid;
    __s32 rc;
    __u32 op, bits, iface;
};
_Static_assert(sizeof(struct event) == 56, "wire format");

// x86_64 libfabric ABI. The host integration test checks offsets against headers.
#define MR_DMABUF_FLAG (1ULL << 40)
#define MAX_IOV 8
static __always_inline void permission(struct event *e, __u64 a, int driver)
{
    e->bits |= ACCESS_OK;
    if (a & (driver ? (1ULL << 2) : (1ULL << 12))) e->bits |= REMOTE_R;
    if (a & (driver ? (1ULL << 1) : (1ULL << 13))) e->bits |= REMOTE_W;
}

static __always_inline void lengths(struct event *e, __u64 vec, __u64 n, int dmabuf)
{
    __u64 total = 0;
    if (n > MAX_IOV || (n && !vec)) goto bad;
#ifdef __BPF__
#pragma unroll
#endif
    for (int i = 0; i < MAX_IOV; i++) {
        if ((__u64)i >= n) break;
        __u64 len = 0;
        // struct iovec.iov_len or struct fi_mr_dmabuf.len, never iov_base.
        __u64 off = dmabuf ? 32 * i + 16 : 16 * i + 8;
        if (get_user(&len, sizeof(len), (const void *)(vec + off))
            || len > ~total) goto bad;
        total += len;
    }
    e->bytes = total;
    e->bits |= LEN_OK;
    return;
bad:
    e->bits |= INCOMPLETE;
}

static __always_inline void metadata(struct event *e, __u32 shape,
                                     __u64 arg2, __u64 arg3, __u64 arg4)
{
    __u64 vec = 0, n = 0, access = 0;
    __u32 iface = 0;
    int dmabuf = 0;
    if (shape == ATTRIBUTE) {
        if (get_user(&iface, sizeof(iface), (const void *)(arg2 + 64)))
            e->bits |= INCOMPLETE;
        else {
            e->iface = iface;
            e->bits |= IFACE_OK;
        }
        if (get_user(&access, sizeof(access), (const void *)(arg2 + 16)))
            e->bits |= INCOMPLETE;
        else permission(e, access, 0);
        dmabuf = !!(arg3 & MR_DMABUF_FLAG);
        if (dmabuf) e->bits |= IS_DMABUF;
    } else if (e->op == MR) {
        permission(e, arg4, 0);
    }
    if (shape == SCALAR) {
        e->bytes = arg3;
        e->bits |= LEN_OK;
        return;
    }
    if (shape == VECTOR) {
        vec = arg2;
        n = e->op == MR ? arg3 : arg4;
    } else {
        // fi_msg{,_rma,_tagged}.iov_count @ 16, fi_mr_attr.iov_count @ 8.
        if (get_user(&vec, sizeof(vec), (const void *)arg2) ||
            get_user(&n, sizeof(n), (const void *)(arg2 + (shape == ATTRIBUTE ? 8 : 16)))) {
            e->bits |= INCOMPLETE;
            return;
        }
    }
    lengths(e, vec, n, dmabuf);
}
#endif
