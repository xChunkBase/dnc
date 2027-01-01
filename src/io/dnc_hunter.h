#ifndef DNC_HUNTER_H
#define DNC_HUNTER_H

#include "dnc/dnc_types.h"
#include "core/dnc_crypto.h"
#include "core/dnc_dns.h"
#include "core/dnc_swarm.h"
#include "io/dnc_os.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DNC_HUNTER_MAX_CANDS  4096U

typedef struct {
    int            udp_fd;
    uint8_t        secret[16];
    double         pps_limit;
    dnc_carrier_t  carrier;
    uint64_t       next_probe_us;
    uint64_t       start_us;
    uint16_t       seq;

    uint32_t       cands_ip4[DNC_HUNTER_MAX_CANDS];
    uint16_t       cands_port[DNC_HUNTER_MAX_CANDS];
    uint32_t       cand_count;
    uint32_t       cand_cursor;

    uint32_t       probes_sent;
    uint32_t       resolvers_found;
    uint32_t       poisoned_dropped;
} dnc_hunter_t;

dnc_err_t dnc_hunter_init(dnc_hunter_t *h, double pps_limit, uint64_t now_us);
void      dnc_hunter_destroy(dnc_hunter_t *h);

void      dnc_hunter_add_ip4(dnc_hunter_t *h, uint32_t ip_host_order, uint16_t port);
void      dnc_hunter_add_addr_str(dnc_hunter_t *h, const char *addr_str);
void      dnc_hunter_add_cidr(dnc_hunter_t *h, const char *cidr_str);
void      dnc_hunter_load_resolv_conf(dnc_hunter_t *h);
void      dnc_hunter_load_default_seeds(dnc_hunter_t *h);
void      dnc_hunter_load_cache(dnc_hunter_t *h, const char *path);
void      dnc_hunter_save_cache(const dnc_swarm_t *sw, const char *path);

uint32_t  dnc_hunter_step(dnc_hunter_t *h, const dnc_identity_t *id,
                          const dnc_swarm_t *sw, uint64_t now_us);
uint32_t  dnc_hunter_recv(dnc_hunter_t *h, const dnc_identity_t *id,
                          dnc_swarm_t *sw, uint64_t now_us);

#ifdef __cplusplus
}
#endif

#endif
