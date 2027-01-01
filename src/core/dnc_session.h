#ifndef DNC_SESSION_H
#define DNC_SESSION_H

#include "dnc/dnc_types.h"
#include "core/dnc_crypto.h"
#include "core/dnc_dns.h"
#include "core/dnc_frames.h"
#include "core/dnc_rlnc.h"
#include "core/dnc_slab.h"
#include "core/dnc_stream.h"
#include "core/dnc_swarm.h"
#include "core/dnc_wheel.h"
#include "io/dnc_os.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DNC_TX_RING_CAP      512U
#define DNC_HELD_POLL_CAP    128U
#define DNC_RETX_Q_CAP       256U
#define DNC_CTRL_Q_CAP       64U
#define DNC_TX_SLAB_CAP      (DNC_TX_RING_CAP + DNC_RETX_Q_CAP + DNC_CTRL_Q_CAP)
#define DNC_MAX_PKT_PLAIN    4096U
#define DNC_RLNC_DEC_SLOTS   4U

typedef struct dnc_session dnc_session_t;

typedef struct {
    bool           active;
    uint32_t       gen_id;
    dnc_rlnc_dec_t dec;
    uint8_t        delivered_mask[4];
} dnc_rlnc_slot_t;

typedef struct {
    uint8_t        count;
    dnc_pn_range_t ranges[DNC_MAX_ACK_RANGES];
    bool           dirty;
    uint64_t       last_sent_us;
} dnc_ackset_t;

void dnc_ackset_init(dnc_ackset_t *a);
void dnc_ackset_add(dnc_ackset_t *a, uint64_t pn);
bool dnc_ackset_build(dnc_ackset_t *a, uint64_t now_us, dnc_fr_ack_t *out_ack);

typedef struct {
    uint8_t  kind;
    uint32_t stream_id;
    uint64_t offset;
    bool     fin;
    uint8_t  status_or_atyp;
    uint16_t port;
    uint32_t err_code;
    uint16_t len;
    uint8_t  data[4096];
} dnc_tx_item_t;

typedef struct {
    bool     in_use;
    uint64_t pn;
    uint64_t bound_up_pn;
    uint16_t dns_id;
    uint8_t  path_id;
    uint8_t  zone_idx;
    uint64_t sent_us;
    uint64_t deadline_us;
    bool     is_poll;
    bool     is_express;
    uint16_t max_down_bytes;
    uint16_t up_bytes;
    uint32_t payload_idx;
} dnc_inflight_t;

typedef struct {
    bool            active;
    dnc_session_t  *owner;
    uint64_t        up_pn;
    uint8_t         path_id;
    dnc_carrier_t   carrier;
    uint16_t        max_down_bytes;
    uint64_t        arrived_us;
    uint64_t        hold_until_us;
    dnc_sockaddr_t  peer;
    int             tcp_fd;
    size_t          req_len;
    uint8_t         req_wire[512];
    dnc_dns_query_t q;
    dnc_timer_t     timer;
} dnc_held_poll_t;

typedef struct {
    void (*on_stream_open)(void *ctx, uint16_t sid, const dnc_fr_open_t *op);
    void (*on_stream_opened)(void *ctx, uint16_t sid, uint32_t stream_id, uint8_t status);
    void (*on_stream_data)(void *ctx, uint16_t sid, uint32_t stream_id);
    void (*on_stream_reset)(void *ctx, uint16_t sid, uint32_t stream_id, uint32_t err_code);
    void (*on_send_dns_reply)(void *ctx, const dnc_sockaddr_t *peer, int tcp_fd,
                              const uint8_t *wire, size_t wire_len);
} dnc_session_cbs_t;

struct dnc_session {
    bool                 active;
    bool                 is_server;
    uint16_t             sid;
    uint64_t             last_activity_us;

    dnc_session_crypto_t crypto;
    dnc_mux_t            mux;
    dnc_ackset_t         rx_acks;
    dnc_srv_paths_t      srv_paths;

    uint64_t             max_backlog_pn;
    uint8_t              remote_backlog;

    uint64_t             pending_lost[DNC_MAX_LOST_PNS];
    uint8_t              pending_lost_cnt;

    dnc_slab_t           tx_slab;

    uint32_t             ctrl_q[DNC_CTRL_Q_CAP];
    uint32_t             ctrl_head;
    uint32_t             ctrl_tail;

    uint32_t             retx_q[DNC_RETX_Q_CAP];
    uint32_t             retx_head;
    uint32_t             retx_tail;

    dnc_inflight_t       inflight[DNC_TX_RING_CAP];
    uint32_t             inflight_cnt;
    uint32_t             inflight_polls;

    dnc_held_poll_t      held[DNC_HELD_POLL_CAP];
    uint32_t             held_cnt;

    bool                 rlnc_enabled;
    bool                 rlnc_active;
    uint64_t             rlnc_last_loss_us;
    uint32_t             rlnc_gen_id;
    uint8_t              rlnc_parity_rem;
    dnc_rlnc_enc_t       rlnc_enc;
    dnc_rlnc_slot_t      rlnc_decs[DNC_RLNC_DEC_SLOTS];
    uint32_t             rlnc_max_rx_gen;
    uint32_t             rlnc_repairs_sent;
    uint32_t             rlnc_repairs_solved;

    uint64_t             last_tx_us;

    dnc_session_cbs_t    cbs;
    void                *cb_ctx;
};

void      dnc_session_init(dnc_session_t *s, bool is_server,
                           const dnc_session_crypto_t *sc,
                           const dnc_session_cbs_t *cbs, void *cb_ctx,
                           uint64_t now_us);
void      dnc_session_destroy(dnc_session_t *s);

bool      dnc_session_queue_open(dnc_session_t *s, const dnc_fr_open_t *op);
bool      dnc_session_queue_opened(dnc_session_t *s, uint32_t stream_id, uint8_t status);
bool      dnc_session_queue_reset(dnc_session_t *s, uint32_t stream_id, uint32_t err_code);
bool      dnc_session_queue_max_stream(dnc_session_t *s, uint32_t stream_id, uint64_t max_off);

dnc_err_t dnc_session_client_build_query(dnc_session_t *s,
                                         const dnc_identity_t *id,
                                         dnc_swarm_t *sw,
                                         uint16_t dns_id,
                                         dnc_label_mode_t label_mode,
                                         uint64_t now_us,
                                         uint8_t *out_wire, size_t out_cap, size_t *out_len,
                                         uint8_t *out_path_id,
                                         bool *out_sent);
dnc_err_t dnc_session_client_on_answer(dnc_session_t *s,
                                       dnc_swarm_t *sw,
                                       const uint8_t *wire, size_t wire_len,
                                       uint64_t now_us);
uint32_t  dnc_session_client_tick(dnc_session_t *s, dnc_swarm_t *sw, uint64_t now_us);

dnc_err_t dnc_session_server_on_query(dnc_session_t *s,
                                      const dnc_wire_route_t *route,
                                      const dnc_dns_query_t *q,
                                      const uint8_t *req_wire, size_t req_len,
                                      const uint8_t *raw_pkt, size_t raw_len,
                                      const dnc_sockaddr_t *peer, int tcp_fd,
                                      dnc_wheel_t *wheel,
                                      uint64_t now_us);
uint32_t  dnc_session_server_flush_held(dnc_session_t *s, dnc_wheel_t *wheel, uint64_t now_us);
uint32_t  dnc_session_server_tick(dnc_session_t *s, dnc_wheel_t *wheel, uint64_t now_us);
void      dnc_session_on_held_timeout(dnc_timer_t *timer, void *ctx);
void      dnc_session_cancel_timers(dnc_session_t *s, dnc_wheel_t *wheel);

#ifdef __cplusplus
}
#endif

#endif
