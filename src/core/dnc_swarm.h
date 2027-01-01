#ifndef DNC_SWARM_H
#define DNC_SWARM_H

#include "dnc/dnc_types.h"
#include "core/dnc_cc.h"
#include "core/dnc_dns.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DNC_SWARM_BENCH_CAP     128U
#define DNC_SWARM_MAX_CLUSTERS  64U

typedef enum {
    DNC_INTENT_EXPRESS  = 0,
    DNC_INTENT_DOWNLOAD = 1,
    DNC_INTENT_UPLOAD   = 2
} dnc_intent_t;

typedef enum {
    DNC_ROLE_BALANCED = 0,
    DNC_ROLE_EXPRESS  = 1,
    DNC_ROLE_DOWNLOAD = 2,
    DNC_ROLE_UPLOAD   = 3,
    DNC_ROLE_MEGA_TCP = 4
} dnc_path_role_t;

typedef struct {
    uint8_t  ip_ver;
    uint8_t  ip[16];
    uint16_t port;
    bool     is_tcp;
    bool     is_direct;
} dnc_endpoint_t;

typedef struct {
    bool             active;
    uint8_t          path_id;
    dnc_endpoint_t   ep;
    uint32_t         egress_cluster_id;
    int8_t           cluster_slot;
    dnc_path_role_t  role;

    uint16_t         max_qname_chars;
    uint16_t         max_down_bytes;
    dnc_qname_enc_t  qname_enc;
    dnc_carrier_t    carrier;

    dnc_cc_t         cc;
    uint64_t         bytes_up;
    uint64_t         bytes_down;
    uint32_t         queries_sent;
    uint32_t         queries_acked;
    uint32_t         queries_lost;
    uint32_t         large_acks;
    uint8_t          large_consec_timeouts;
} dnc_path_t;

typedef struct {
    bool            occupied;
    dnc_endpoint_t  ep;
    uint32_t        egress_cluster_id;
    uint64_t        srtt_us;
    uint16_t        max_qname_chars;
    uint16_t        max_down_bytes;
    dnc_qname_enc_t qname_enc;
    dnc_carrier_t   carrier;
    uint64_t        last_verified_us;
} dnc_bench_entry_t;

typedef struct {
    const char *zones[DNC_MAX_ZONES];
    uint8_t     num_zones;
    uint32_t    zone_consec_fail[DNC_MAX_ZONES];
    uint64_t    zone_suspend_until[DNC_MAX_ZONES];
    uint8_t     zone_rr;

    dnc_path_t        paths[DNC_MAX_PATHS];
    uint8_t           active_count;
    dnc_cluster_cc_t  clusters[DNC_SWARM_MAX_CLUSTERS];
    uint8_t           cluster_count;

    dnc_bench_entry_t bench[DNC_SWARM_BENCH_CAP];
    uint8_t           bench_count;

    uint32_t          failovers_total;
    uint32_t          deduped_forwarders;
} dnc_swarm_t;

void      dnc_swarm_init(dnc_swarm_t *sw, const char *const *zones, uint8_t num_zones);
dnc_err_t dnc_swarm_add_resolver(dnc_swarm_t *sw,
                                 const dnc_endpoint_t *ep,
                                 uint32_t egress_cluster_id,
                                 uint64_t rtt_us,
                                 uint16_t max_qname_chars,
                                 uint16_t max_down_bytes,
                                 dnc_qname_enc_t enc,
                                 dnc_carrier_t carrier,
                                 uint64_t now_us,
                                 int *out_path_id);
dnc_err_t dnc_swarm_pick(dnc_swarm_t *sw,
                         dnc_intent_t intent,
                         uint64_t now_us,
                         uint8_t *out_path_id,
                         uint8_t *out_zone_idx);
void      dnc_swarm_on_send(dnc_swarm_t *sw, uint8_t path_id, uint64_t now_us, uint8_t jitter);
void      dnc_swarm_on_ack(dnc_swarm_t *sw, uint8_t path_id, uint8_t zone_idx,
                           uint64_t rtt_us, size_t up_bytes, size_t down_bytes,
                           uint64_t now_us, bool active_traffic);
void      dnc_swarm_on_loss(dnc_swarm_t *sw, uint8_t path_id, uint8_t zone_idx,
                            bool was_large_ans, uint64_t now_us);
bool      dnc_swarm_failover_path(dnc_swarm_t *sw, uint8_t path_id, uint64_t now_us);
double    dnc_swarm_total_qps(const dnc_swarm_t *sw);
double    dnc_swarm_loss_rate(const dnc_swarm_t *sw);
uint64_t  dnc_swarm_next_send_us(const dnc_swarm_t *sw, uint64_t now_us);

typedef struct {
    bool     has_rtt;
    uint64_t srtt_us;
    uint64_t rttvar_us;
    uint64_t max_acked_down_pn;
} dnc_srv_path_state_t;

typedef struct {
    dnc_srv_path_state_t paths[DNC_MAX_PATHS];
} dnc_srv_paths_t;

void     dnc_srv_paths_init(dnc_srv_paths_t *sp);
void     dnc_srv_paths_on_ack(dnc_srv_paths_t *sp, uint8_t path_id,
                              uint64_t down_pn, uint64_t rtt_us);
bool     dnc_srv_paths_is_lost(const dnc_srv_paths_t *sp, uint8_t path_id,
                               uint64_t down_pn, uint64_t sent_us, uint64_t now_us);

#ifdef __cplusplus
}
#endif

#endif
