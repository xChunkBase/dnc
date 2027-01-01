#ifndef DNC_CC_H
#define DNC_CC_H

#include "dnc/dnc_types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    DNC_CC_STARTUP = 0,
    DNC_CC_CRUISE  = 1,
    DNC_CC_PROBE   = 2,
    DNC_CC_DRAIN   = 3
} dnc_cc_state_t;

typedef struct {
    dnc_cc_state_t state;

    bool     has_rtt;
    uint64_t srtt_us;
    uint64_t rttvar_us;
    uint64_t min_rtt_us;
    uint64_t min_rtt_ts_us;

    double   rate_qps;
    double   min_qps;
    double   max_qps;
    double   delivered_qps;
    double   rrl_ceiling_qps;
    uint64_t rrl_learn_ts_us;
    double   cwnd_q;
    uint32_t inflight_q;

    uint64_t delivery_win_start_us;
    uint32_t delivery_win_acked;

    uint64_t next_send_us;
    uint64_t last_cut_us;
    uint64_t state_ts_us;

    uint32_t loss_window;
    uint8_t  loss_samples;
    uint32_t consec_losses;
    uint64_t last_ack_us;
    uint64_t suspended_until_us;
} dnc_cc_t;

typedef struct {
    uint32_t cluster_id;
    bool     active;
    double   max_cluster_qps;
    double   rrl_ceiling_qps;
    uint64_t next_send_us;
    uint32_t inflight_q;
    uint32_t cwnd_q;
    uint32_t loss_window;
    uint8_t  loss_samples;
    uint64_t last_cut_us;
} dnc_cluster_cc_t;

void     dnc_cc_init(dnc_cc_t *cc, double init_qps, double max_qps, uint64_t now_us);
bool     dnc_cc_can_send(const dnc_cc_t *cc, uint64_t now_us);
uint64_t dnc_cc_wait_us(const dnc_cc_t *cc, uint64_t now_us);
void     dnc_cc_on_send(dnc_cc_t *cc, uint64_t now_us, uint8_t jitter_byte);
void     dnc_cc_on_ack(dnc_cc_t *cc, uint64_t rtt_us, uint64_t now_us, bool active_traffic);
void     dnc_cc_on_loss(dnc_cc_t *cc, uint64_t now_us);
double   dnc_cc_loss_rate(const dnc_cc_t *cc);
uint64_t dnc_cc_rto_us(const dnc_cc_t *cc);

void     dnc_cluster_cc_init(dnc_cluster_cc_t *cl, uint32_t cluster_id, double max_qps);
bool     dnc_cluster_cc_can_send(const dnc_cluster_cc_t *cl, uint64_t now_us);
uint64_t dnc_cluster_cc_wait_us(const dnc_cluster_cc_t *cl, uint64_t now_us);
void     dnc_cluster_cc_on_send(dnc_cluster_cc_t *cl, uint64_t now_us);
void     dnc_cluster_cc_on_ack(dnc_cluster_cc_t *cl, uint64_t now_us);
void     dnc_cluster_cc_on_loss(dnc_cluster_cc_t *cl, uint64_t now_us);

#ifdef __cplusplus
}
#endif

#endif
