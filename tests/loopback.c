// Local libfabric smoke workload. No EFA device, root, or remote host needed.
#include <rdma/fabric.h>
#include <rdma/fi_cm.h>
#include <rdma/fi_domain.h>
#include <rdma/fi_endpoint.h>
#include <rdma/fi_rma.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <rdma/fi_tagged.h>
#include <stddef.h>

_Static_assert(sizeof(struct iovec)==16 && offsetof(struct iovec,iov_len)==8, "iovec");
_Static_assert(offsetof(struct fi_msg,iov_count)==16 &&
               offsetof(struct fi_msg_tagged,iov_count)==16 &&
               offsetof(struct fi_msg_rma,iov_count)==16, "msg");
_Static_assert(offsetof(struct fi_mr_attr,iface)==64 &&
               offsetof(struct fi_mr_attr,access)==16 &&
               offsetof(struct fi_mr_attr,iov_count)==8, "mr");
_Static_assert(FI_REMOTE_READ==(1ULL<<12) && FI_REMOTE_WRITE==(1ULL<<13), "access");
_Static_assert(FI_HMEM_SYSTEM==0 && FI_HMEM_CUDA==1, "hmem");
#ifdef FI_MR_DMABUF
_Static_assert(sizeof(struct fi_mr_dmabuf)==32 &&
               offsetof(struct fi_mr_dmabuf,len)==16 &&
               FI_MR_DMABUF==(1ULL<<40), "dmabuf");
#endif

#define CHECK(call) do { long n = (call); if (n < 0) { \
    fprintf(stderr, "smoke: %s: %s (%ld)\n", #call, fi_strerror((int)-n), n); \
    return 1; } } while (0)

static int wait_cq(struct fid_cq *cq, unsigned count)
{
    struct fi_cq_data_entry cqe;
    for (unsigned t = 0; count && t < 4000; t++) {
        ssize_t n = fi_cq_read(cq, &cqe, 1);
        if (n == 1) count--;
        else if (n == -FI_EAGAIN) usleep(1000);
        else return n < 0 ? (int)n : -FI_EIO;
    }
    return count ? -FI_ETIMEDOUT : 0;
}

int main(void)
{
    struct fi_info *info, *hints = fi_allocinfo();
    struct fid_fabric *fabric;
    struct fid_domain *domain;
    struct fid_ep *ep;
    struct fid_av *av;
    struct fid_cq *cq;
    struct fid_mr *mr;
    struct fi_av_attr aa = { .type = FI_AV_MAP, .count = 8 };
    struct fi_cq_attr ca = { .format = FI_CQ_FORMAT_DATA, .size = 64 };
    unsigned char addr[256], src[64] = {0}, dst[64] = {0}, back[64] = {0};
    size_t addrlen = sizeof(addr);
    fi_addr_t self;
    if (!hints) return 1;
    hints->ep_attr->type = FI_EP_RDM;
    hints->caps = FI_MSG | FI_RMA;
    hints->domain_attr->mr_mode = FI_MR_VIRT_ADDR | FI_MR_PROV_KEY;
    hints->fabric_attr->prov_name = strdup("sockets");
    CHECK(fi_getinfo(FI_VERSION(1, 11), "127.0.0.1", "0", FI_SOURCE, hints, &info));
    CHECK(fi_fabric(info->fabric_attr, &fabric, NULL));
    CHECK(fi_domain(fabric, info, &domain, NULL));
    CHECK(fi_av_open(domain, &aa, &av, NULL));
    CHECK(fi_cq_open(domain, &ca, &cq, NULL));
    CHECK(fi_endpoint(domain, info, &ep, NULL));
    CHECK(fi_ep_bind(ep, &av->fid, 0));
    CHECK(fi_ep_bind(ep, &cq->fid, FI_TRANSMIT | FI_RECV));
    CHECK(fi_enable(ep));
    CHECK(fi_getname(&ep->fid, addr, &addrlen));
    if (fi_av_insert(av, addr, 1, &self, 0, NULL) != 1) return 2;
    CHECK(fi_mr_reg(domain, dst, sizeof dst, FI_REMOTE_WRITE | FI_REMOTE_READ,
                    0, 0, 0, &mr, NULL));
    uint64_t remote = (info->domain_attr->mr_mode & FI_MR_VIRT_ADDR) ? (uintptr_t)dst : 0;
    memset(src, 0x51, sizeof src);
    CHECK(fi_recv(ep, back, sizeof back, NULL, FI_ADDR_UNSPEC, NULL));
    CHECK(fi_send(ep, src, 16, NULL, self, NULL));
    CHECK(wait_cq(cq, 2));
    if (memcmp(src, back, 16)) return 3;
    CHECK(fi_write(ep, src, 48, NULL, self, remote, fi_mr_key(mr), NULL));
    CHECK(wait_cq(cq, 1));
    CHECK(fi_read(ep, back, 32, NULL, self, remote, fi_mr_key(mr), NULL));
    CHECK(wait_cq(cq, 1));
    if (memcmp(src, back, 32) || memcmp(src, dst, 48)) return 4;
    CHECK(fi_close(&mr->fid));
    CHECK(fi_close(&ep->fid));
    CHECK(fi_close(&cq->fid));
    CHECK(fi_close(&av->fid));
    CHECK(fi_close(&domain->fid));
    CHECK(fi_close(&fabric->fid));
    fi_freeinfo(info);
    fi_freeinfo(hints);
    return 0;
}
