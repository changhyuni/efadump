// Native test double for maps, clock and helpers. Exercises unmodified handler
// logic on a single logical thread. This cannot replace the kernel verifier.
#include <assert.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define EFADUMP_HOST_TEST
#define __uint(name,val) int name
#define __type(name,val) val *name
#define SEC(name)
static const unsigned target_pid=4242;
static __u64 id=(4242ULL<<32)|11, cookie, clock_ns;
#define bpf_get_current_pid_tgid() id_value()
static __u64 id_value(void){return id;}
#define bpf_get_attach_cookie(ctx) cookie_value()
static __u64 cookie_value(void){return cookie;}
static __u64 bpf_ktime_get_ns(void){return clock_ns+=100;}
static int bpf_probe_read_user(void *out,unsigned n,const void *p){
    if ((uintptr_t)p<4096) return -1;
    memcpy(out,p,n);return 0;
}
static void *bpf_map_lookup_elem(const void *,const void *);
static int bpf_map_update_elem(const void *,const void *,const void *,int);
static int bpf_map_delete_elem(const void *,const void *);
static int bpf_ringbuf_output(const void *,const void *,unsigned long,int);
#include "../bpf/trace.bpf.c"
static struct pending frames[11];
static struct region reg;
static __u64 handle,stats[ISSUES];
static struct event seen[16];
static int nseen,overflow;
static void *bpf_map_lookup_elem(const void *m,const void *k){
    if (m==&calls){
        struct pending *p=&frames[((const struct call_key *)k)->op];
        return p->ev.pid ? p : NULL;
    }
    if (m==&regions) return handle&&handle==*(const __u64 *)k?&reg:NULL;
    assert(m==&issues);
    return &stats[*(const __u32 *)k];
}
static int bpf_map_update_elem(const void *m,const void *k,const void *v,int flags){
    assert(flags==BPF_ANY);
    if(m==&calls) frames[((const struct call_key *)k)->op]=*(const struct pending *)v;
    else{assert(m==&regions);handle=*(const __u64 *)k;reg=*(const struct region *)v;}
    return 0;
}
static int bpf_map_delete_elem(const void *m,const void *k){
    if(m==&calls) memset(&frames[((const struct call_key *)k)->op],0,sizeof(struct pending));
    else {assert(m==&regions);handle=0;}
    return 0;
}
static int bpf_ringbuf_output(const void *m,const void *p,unsigned long n,int flags){
    assert(m==&events && n==sizeof(struct event) && !flags);
    if(overflow) return -1;
    seen[nseen++]=*(const struct event *)p;return 0;
}
int main(void){
    struct pt_regs ctx={.dx=65536,.r8=2,.r9=4,.ax=0x12345678};
    cookie=REG;
    id+=1ULL<<32;k_enter(&ctx);k_leave(&ctx);id-=1ULL<<32;
    assert(nseen==0 && stats[ORPHAN_EXIT]==0);
    k_enter(&ctx);k_leave(&ctx);
    assert(nseen==1 && seen[0].bytes==65536 && seen[0].rc==0);
    assert(seen[0].mr_tag==200 && seen[0].elapsed_ns==100);
    assert(seen[0].bits==(ACCESS_OK|REMOTE_W|LEN_OK));
    ctx.di=ctx.ax;ctx.ax=0;cookie=DEREG;k_enter(&ctx);k_leave(&ctx);
    assert(!handle && seen[1].mr_tag==seen[0].mr_tag && seen[1].bytes==65536);
    cookie=DMABUF;ctx.ax=(__u64)-12;k_enter(&ctx);k_leave(&ctx);
    assert(seen[2].rc==-12 && !seen[2].mr_tag);
    assert(seen[2].bits==(ACCESS_OK|REMOTE_R|LEN_OK|IS_DMABUF));
    // A running rank may hit a return-only link many times during setup.
    assert(ofi_phase==OFI_ATTACHING);
    cookie=WRITE;
    for(int i=0;i<50000;i++) u_leave(&ctx);
    assert(stats[OFI_ATTACH_ORPHAN]==50000 && !stats[ORPHAN_EXIT] && nseen==3);
    // In a combined trace a missing driver entry still counts immediately.
    cookie=DEREG;k_leave(&ctx);
    assert(stats[ORPHAN_EXIT]==1 && stats[OFI_ATTACH_ORPHAN]==50000);
    cookie=WRITE;ctx.dx=1024;u_enter(&ctx);
    ofi_phase=OFI_ACTIVE;
    cookie=WRITE|(VECTOR<<8);ctx.dx=0;u_enter(&ctx);ctx.ax=(__u64)-11;u_leave(&ctx);
    assert(nseen==3);
    cookie=WRITE;u_leave(&ctx);
    assert(nseen==4 && seen[3].bytes==1024 && seen[3].rc==-11);
    u_leave(&ctx);assert(stats[ORPHAN_EXIT]==2);
    // reg can call regattr. Only the outer MR operation should reach userspace.
    cookie=MR;ctx.dx=65536;u_enter(&ctx);
    cookie=MR|(ATTRIBUTE<<8);ctx.dx=0;u_enter(&ctx);ctx.ax=0;u_leave(&ctx);
    assert(nseen==4);
    cookie=MR;u_leave(&ctx);
    assert(nseen==5 && seen[4].op==MR && seen[4].bytes==65536 && !seen[4].rc);
    overflow=1;u_enter(&ctx);u_leave(&ctx);assert(stats[RING_OVERFLOW]==1);
    overflow=0;u_enter(&ctx);
    ofi_phase=OFI_DETACHING;
    u_leave(&ctx);assert(nseen==6);
    u_leave(&ctx);assert(stats[OFI_DETACH_ORPHAN]==1 && stats[ORPHAN_EXIT]==2);
    assert(stats[OFI_ATTACH_ORPHAN]==50000 && stats[RING_OVERFLOW]==1);
    puts("native probe handlers: PASS");
    return 0;
}
