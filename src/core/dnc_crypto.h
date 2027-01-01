#ifndef DNC_CRYPTO_H
#define DNC_CRYPTO_H

#include "dnc/dnc_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DNC_HS_REQ_OVERHEAD   50U
#define DNC_HS_RSP_OVERHEAD   58U
#define DNC_PROBE_REQ_MIN     22U
#define DNC_PROBE_RSP_LEN     24U
#define DNC_MAX_FORGERIES     32U

typedef struct {
    uint8_t server_sk[DNC_KEY_LEN];
    uint8_t server_pk[DNC_PUBKEY_LEN];
    uint8_t psk[DNC_KEY_LEN];
    uint8_t routing_key[DNC_KEY_LEN];
    uint8_t probe_key[DNC_KEY_LEN];
    uint8_t tag_len;
    bool    has_sk;
    bool    has_psk;
} dnc_identity_t;

// Upstream wire layout: [tag (8 or 16B)] [masked hdr (5B)] [ciphertext]
// Downstream wire layout: [tag (8 or 16B)] [masked hdr (4B)] [ciphertext]
void dnc_keygen(const uint8_t rand32[32], uint8_t out_sk[32], uint8_t out_pk[32]);
dnc_err_t dnc_identity_init_server(dnc_identity_t *id,
                                   const uint8_t server_sk[32],
                                   const uint8_t *psk_opt,
                                   uint8_t tag_len);
dnc_err_t dnc_identity_init_client(dnc_identity_t *id,
                                   const uint8_t server_pk[32],
                                   const uint8_t *psk_opt,
                                   uint8_t tag_len);
void dnc_identity_wipe(dnc_identity_t *id);

typedef struct {
    uint16_t sid;
    uint16_t pn_low;
    uint8_t  path_meta;
} dnc_wire_route_t;

dnc_err_t dnc_unmask_route(const dnc_identity_t *id,
                           const uint8_t *pkt, size_t pkt_len,
                           dnc_wire_route_t *out_route);

typedef struct {
    uint64_t largest_pn;
    uint64_t words[DNC_REPLAY_WINDOW_BITS / 64U];
    bool     initialized;
} dnc_replay_t;

void     dnc_replay_init(dnc_replay_t *r);
uint64_t dnc_pn_reconstruct(uint64_t largest_pn, bool initialized, uint16_t pn_low);
bool     dnc_replay_check(const dnc_replay_t *r, uint64_t pn);
void     dnc_replay_accept(dnc_replay_t *r, uint64_t pn);

typedef struct {
    uint16_t     sid;
    uint8_t      tag_len;
    uint8_t      up_aead_key[DNC_KEY_LEN];
    uint8_t      down_aead_key[DNC_KEY_LEN];
    uint8_t      down_hp_key[DNC_KEY_LEN];
    uint64_t     next_tx_pn;
    dnc_replay_t rx_replay;
    uint32_t     auth_failures;
} dnc_session_crypto_t;

void dnc_session_crypto_wipe(dnc_session_crypto_t *sc);

typedef struct {
    uint8_t c_hidden[32];
    uint8_t c_eph_sk[32];
    uint8_t c_eph_pk[32];
    uint8_t es[32];
} dnc_hs_client_state_t;

typedef struct {
    uint16_t sid;
    uint16_t server_caps;
    uint32_t egress_cluster_id;
    uint16_t observed_edns;
} dnc_hs_reply_meta_t;

dnc_err_t dnc_hs_client_init(const dnc_identity_t *id,
                             dnc_hs_client_state_t *st,
                             const uint8_t rand32[32],
                             const uint8_t *early_data, size_t early_len,
                             uint8_t *out_pkt, size_t out_cap, size_t *out_len);
dnc_err_t dnc_hs_server_accept(const dnc_identity_t *id,
                               const uint8_t rand32[32],
                               const uint8_t *req_pkt, size_t req_len,
                               const dnc_hs_reply_meta_t *meta,
                               uint8_t *out_early, size_t early_cap, size_t *out_early_len,
                               const uint8_t *early_rsp, size_t early_rsp_len,
                               dnc_session_crypto_t *out_sess,
                               uint8_t *out_rsp_pkt, size_t rsp_cap, size_t *out_rsp_len);
dnc_err_t dnc_hs_client_finish(const dnc_identity_t *id,
                               dnc_hs_client_state_t *st,
                               const uint8_t *rsp_pkt, size_t rsp_len,
                               dnc_hs_reply_meta_t *out_meta,
                               uint8_t *out_early_rsp, size_t rsp_cap, size_t *out_early_rsp_len,
                               dnc_session_crypto_t *out_sess);

dnc_err_t dnc_seal_upstream(const dnc_identity_t *id,
                            dnc_session_crypto_t *sc,
                            uint8_t path_id,
                            uint8_t flags,
                            const uint8_t *plain, size_t plain_len,
                            uint8_t *out_pkt, size_t out_cap, size_t *out_len,
                            uint64_t *out_pn);
dnc_err_t dnc_open_upstream(dnc_session_crypto_t *sc,
                            const dnc_wire_route_t *route,
                            const uint8_t *pkt, size_t pkt_len,
                            uint8_t *out_plain, size_t plain_cap, size_t *out_plain_len,
                            uint64_t *out_pn,
                            uint8_t *out_path_id,
                            uint8_t *out_flags);
dnc_err_t dnc_seal_downstream(dnc_session_crypto_t *sc,
                              uint64_t up_pn_bound,
                              uint8_t held_10ms,
                              uint8_t backlog_pkts,
                              const uint8_t *plain, size_t plain_len,
                              uint8_t *out_pkt, size_t out_cap, size_t *out_len,
                              uint64_t *out_down_pn);
dnc_err_t dnc_open_downstream(dnc_session_crypto_t *sc,
                              uint64_t expected_up_pn,
                              const uint8_t *pkt, size_t pkt_len,
                              uint8_t *out_plain, size_t plain_cap, size_t *out_plain_len,
                              uint64_t *out_down_pn,
                              uint8_t *out_held_10ms,
                              uint8_t *out_backlog_pkts);

typedef struct {
    uint64_t hunter_token;
    uint8_t  probe_flags;
    uint8_t  domain_idx;
    uint16_t probe_seq;
} dnc_probe_req_t;

typedef struct {
    uint64_t echoed_token;
    uint32_t egress_cluster_id;
    uint16_t observed_edns;
    uint8_t  caps_flags;
    uint8_t  domain_idx;
} dnc_probe_rsp_t;

uint32_t dnc_egress_cluster_id(const uint8_t server_salt[16],
                               const uint8_t *ip_prefix, size_t prefix_len);
dnc_err_t dnc_probe_seal_req(const dnc_identity_t *id,
                             const dnc_probe_req_t *req,
                             uint8_t *out_pkt, size_t out_cap, size_t *out_len);
dnc_err_t dnc_probe_open_req(const dnc_identity_t *id,
                             const uint8_t *pkt, size_t pkt_len,
                             dnc_probe_req_t *out_req);
dnc_err_t dnc_probe_seal_rsp(const dnc_identity_t *id,
                             const dnc_probe_rsp_t *rsp,
                             uint8_t *out_pkt, size_t out_cap, size_t *out_len);
dnc_err_t dnc_probe_open_rsp(const dnc_identity_t *id,
                             const uint8_t *pkt, size_t pkt_len,
                             dnc_probe_rsp_t *out_rsp);

#ifdef __cplusplus
}
#endif

#endif
