// Register ordinary process-owned memory without creating an endpoint or a peer.
#include <rdma/fabric.h>
#include <rdma/fi_domain.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(call) do { int status = (call); if (status < 0) { \
    fprintf(stderr, "mr-workload: %s failed (%d) %s\n", #call, status, fi_strerror(-status)); \
    return 1; } } while (0)

int main(int argc, char **argv)
{
    if ((argc != 3 && argc != 4) || (strcmp(argv[1],"efa") && strcmp(argv[1],"sockets")) ||
        (argc == 4 && (strcmp(argv[1],"efa") ||
                       (strcmp(argv[3],"efa") && strcmp(argv[3],"efa-direct"))))) {
        fprintf(stderr,"usage: mr-workload efa|sockets DELAY_SECONDS [efa|efa-direct]\n");
        return 2;
    }
    char *end;
    unsigned long delay = strtoul(argv[2], &end, 10);
    if (!argv[2][0] || *end || delay > 300) return 2;
    struct fi_info *hints = fi_allocinfo(), *info;
    struct fid_fabric *fabric;
    struct fid_domain *domain;
    const size_t sizes[] = {65536, 1048576, 4194304};
    if (!hints) return 1;
    hints->fabric_attr->prov_name = strdup(argv[1]);
    if (argc == 4) hints->fabric_attr->name = strdup(argv[3]);
    if (!hints->fabric_attr->prov_name || (argc == 4 && !hints->fabric_attr->name)) return 1;
    hints->ep_attr->type = FI_EP_RDM;
    hints->caps = FI_MSG;
    hints->mode = FI_CONTEXT | FI_CONTEXT2;
    hints->domain_attr->mr_mode = FI_MR_LOCAL | FI_MR_VIRT_ADDR |
                                  FI_MR_PROV_KEY | FI_MR_ALLOCATED;
    CHECK(fi_getinfo(FI_VERSION(1, 14), NULL, NULL, 0, hints, &info));
    if (!info->fabric_attr->prov_name || strcmp(info->fabric_attr->prov_name, argv[1])) return 3;
    const char *name = info->fabric_attr->name;
    if (argc == 4 && (!name || strcmp(name, argv[3]))) {
        fprintf(stderr, "mr-workload: requested fabric was not selected\n");
        return 3;
    }
    CHECK(fi_fabric(info->fabric_attr, &fabric, NULL));
    CHECK(fi_domain(fabric, info, &domain, NULL));
    void *buf = NULL;
    if (posix_memalign(&buf, 4096, sizes[2])) return 4;
    memset(buf, 1, sizes[2]);
    printf("pid=%ld provider=%s wait=%lus calls=9 fabric=%s\n", (long)getpid(),
           argv[1], delay, name && (!strcmp(name,"efa") || !strcmp(name,"efa-direct")) ? name : "other");
    fflush(stdout);
    sleep((unsigned int)delay);
    for (int i = 0; i < 9; ++i) {
        struct iovec v = {.iov_base = buf, .iov_len = sizes[i%3]};
        struct fi_mr_attr attr = {.mr_iov = &v, .iov_count = 1,
            .access = FI_SEND | FI_RECV, .iface = FI_HMEM_SYSTEM};
        struct fid_mr *mr;
        CHECK(fi_mr_regattr(domain,&attr,0,&mr));
        usleep(50000);
        CHECK(fi_close(&mr->fid));
        usleep(50000);
    }
    free(buf);
    CHECK(fi_close(&domain->fid));
    CHECK(fi_close(&fabric->fid));
    fi_freeinfo(info);
    fi_freeinfo(hints);
    puts("9 registrations and 9 closes completed");
    return 0;
}
