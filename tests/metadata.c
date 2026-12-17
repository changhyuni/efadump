// Exercise the same argument decoding compiled into the BPF object.
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
typedef uint64_t __u64;
typedef uint32_t __u32;
typedef int32_t __s32;
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
static int get_user(void *out, unsigned n, const void *p)
{
    if ((uintptr_t)p < 4096) return -1;
    memcpy(out,p,n);
    return 0;
}
#include "../bpf/metadata.h"
int main(void)
{
    struct event e = {.op = WRITE};
    metadata(&e, SCALAR, 0, 64, 0);
    assert(e.bytes == 64 && e.bits == LEN_OK);
    __u64 v[] = {0, 48, 0, 32};
    memset(&e, 0, sizeof e);
    metadata(&e, VECTOR, (uintptr_t)v, 0, 2);
    assert(e.bytes == 80 && e.bits == LEN_OK);
    __u64 msg[] = {(uintptr_t)v, 0, 2};
    memset(&e, 0, sizeof e);
    metadata(&e, MESSAGE, (uintptr_t)msg, 0, 0);
    assert(e.bytes == 80 && e.bits == LEN_OK);
    __u64 attr[] = {(uintptr_t)v, 2, 3ULL<<12, 0, 0, 0, 0, 0, 1};
    e = (struct event){.op=MR};
    metadata(&e, ATTRIBUTE, (uintptr_t)attr, 0, 0);
    assert(e.bytes == 80 && e.iface == 1);
    assert(e.bits == (LEN_OK|REMOTE_R|REMOTE_W|ACCESS_OK|IFACE_OK));
    __u64 dma[] = {99, 12345, 4096, 0};
    attr[0] = (uintptr_t)dma;
    attr[1] = 1;
    e = (struct event){.op=MR};
    metadata(&e, ATTRIBUTE, (uintptr_t)attr, MR_DMABUF_FLAG, 0);
    assert(e.bytes == 4096 && (e.bits & IS_DMABUF));
    e = (struct event){.op=MR};
    metadata(&e, VECTOR, (uintptr_t)v, 1, 1ULL<<12);
    assert(e.bytes == 48 && e.bits == (LEN_OK|REMOTE_R|ACCESS_OK));
    e = (struct event){.op=MR};
    metadata(&e, ATTRIBUTE, 0, 0, 0);
    assert(e.bits==INCOMPLETE);
    memset(&e, 0, sizeof e);
    lengths(&e,(uintptr_t)v,9,0);
    assert(e.bits==INCOMPLETE);
    memset(&e, 0, sizeof e);
    v[1] = UINT64_MAX;
    lengths(&e,(uintptr_t)v,2,0);
    assert(e.bits==INCOMPLETE);
    memset(&e, 0, sizeof e);
    permission(&e,2,1);
    assert(e.bits==(ACCESS_OK|REMOTE_W));
    puts("metadata: PASS");
    return 0;
}
