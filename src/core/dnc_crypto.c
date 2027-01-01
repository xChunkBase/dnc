#include "core/dnc_crypto.h"
#include "monocypher.h"
#include <string.h>

static int ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0U;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

static bool is_all_zero32(const uint8_t buf[32]) {
    uint8_t acc = 0U;
    for (size_t i = 0; i < 32U; i++) {
        acc |= buf[i];
    }
    return acc == 0U;
}

/* Derive domain-separated subkeys so routing masks and probes never share keystream. */
static void derive_label_key(uint8_t out[32],
                             const uint8_t key[32],
                             const char *label,
                             const uint8_t *extra1, size_t len1,
                             const uint8_t *extra2, size_t len2) {
    crypto_blake2b_ctx ctx;
    crypto_blake2b_keyed_init(&ctx, 32U, key, 32U);
    crypto_blake2b_update(&ctx, (const uint8_t *)label, strlen(label));
    if (extra1 && len1 > 0U) {
        crypto_blake2b_update(&ctx, extra1, len1);
    }
    if (extra2 && len2 > 0U) {
        crypto_blake2b_update(&ctx, extra2, len2);
    }
    crypto_blake2b_final(&ctx, out);
}

void dnc_keygen(const uint8_t rand32[32], uint8_t out_sk[32], uint8_t out_pk[32]) {
    memcpy(out_sk, rand32, 32U);
    crypto_x25519_public_key(out_pk, out_sk);
}

static dnc_err_t identity_init_common(dnc_identity_t *id,
                                      const uint8_t server_pk[32],
                                      const uint8_t *psk_opt,
                                      uint8_t tag_len) {
    if (!id || !server_pk) {
        return DNC_ERR_INVAL;
    }
    if (tag_len != DNC_TAG_LEN_SHORT && tag_len != DNC_TAG_LEN_FULL) {
        return DNC_ERR_INVAL;
    }
    memcpy(id->server_pk, server_pk, 32U);
    if (psk_opt) {
        memcpy(id->psk, psk_opt, 32U);
        id->has_psk = true;
    } else {
        memset(id->psk, 0, 32U);
        id->has_psk = false;
    }
    id->tag_len = tag_len;

    derive_label_key(id->routing_key, id->server_pk, "dnc-v1-route", id->psk, 32U, NULL, 0U);
    derive_label_key(id->probe_key,   id->server_pk, "dnc-v1-probe", id->psk, 32U, NULL, 0U);
    return DNC_OK;
}

dnc_err_t dnc_identity_init_server(dnc_identity_t *id,
                                   const uint8_t server_sk[32],
                                   const uint8_t *psk_opt,
                                   uint8_t tag_len) {
    if (!id || !server_sk) {
        return DNC_ERR_INVAL;
    }
    memset(id, 0, sizeof(*id));
    memcpy(id->server_sk, server_sk, 32U);
    id->has_sk = true;

    uint8_t pk[32];
    crypto_x25519_public_key(pk, server_sk);
    dnc_err_t err = identity_init_common(id, pk, psk_opt, tag_len);
    crypto_wipe(pk, sizeof(pk));
    return err;
}

dnc_err_t dnc_identity_init_client(dnc_identity_t *id,
                                   const uint8_t server_pk[32],
                                   const uint8_t *psk_opt,
                                   uint8_t tag_len) {
    if (!id || !server_pk) {
        return DNC_ERR_INVAL;
    }
    memset(id, 0, sizeof(*id));
    id->has_sk = false;
    return identity_init_common(id, server_pk, psk_opt, tag_len);
}

void dnc_identity_wipe(dnc_identity_t *id) {
    if (id) {
        crypto_wipe(id, sizeof(*id));
    }
}

void dnc_session_crypto_wipe(dnc_session_crypto_t *sc) {
    if (sc) {
        crypto_wipe(sc, sizeof(*sc));
    }
}

static void chacha_mask(uint8_t *dst, const uint8_t *src, size_t len,
                        const uint8_t key[32], const uint8_t nonce8[8]) {
    crypto_chacha20_djb(dst, src, len, key, nonce8, 0ULL);
}

/* Unmask the routing header stored right after the AEAD tag (pkt + tag_len):
 * 5 bytes for data packets (sid, pn_low, path_meta) or 2 bytes (sid) for
 * handshakes/probes, masked with ChaCha20 using pkt[0..7] as the nonce. */
dnc_err_t dnc_unmask_route(const dnc_identity_t *id,
                           const uint8_t *pkt, size_t pkt_len,
                           dnc_wire_route_t *out_route) {
    if (!id || !pkt || !out_route) {
        return DNC_ERR_INVAL;
    }
    size_t tl = id->tag_len;
    if (pkt_len < tl + 2U) {
        return DNC_ERR_SHORT;
    }

    uint8_t hdr[DNC_MASKED_UP_HDR_LEN];
    size_t hdr_len = (pkt_len >= tl + DNC_MASKED_UP_HDR_LEN) ? DNC_MASKED_UP_HDR_LEN : 2U;
    chacha_mask(hdr, pkt + tl, hdr_len, id->routing_key, pkt);

    out_route->sid = dnc_get_be16(hdr);
    if (out_route->sid < DNC_MAX_SESSIONS) {
        if (hdr_len < DNC_MASKED_UP_HDR_LEN) {
            return DNC_ERR_SHORT;
        }
        out_route->pn_low    = dnc_get_be16(hdr + 2);
        out_route->path_meta = hdr[4];
    } else {
        out_route->pn_low    = 0U;
        out_route->path_meta = 0U;
    }
    return DNC_OK;
}

void dnc_replay_init(dnc_replay_t *r) {
    if (r) {
        memset(r, 0, sizeof(*r));
    }
}

uint64_t dnc_pn_reconstruct(uint64_t largest_pn, bool initialized, uint16_t pn_low) {
    if (!initialized) {
        return (uint64_t)pn_low;
    }
    const uint64_t pn_win  = 1ULL << 16;
    const uint64_t pn_hwin = pn_win / 2ULL;
    const uint64_t pn_mask = pn_win - 1ULL;

    uint64_t expected  = largest_pn + 1ULL;
    uint64_t candidate = (expected & ~pn_mask) | (uint64_t)pn_low;

    if (candidate + pn_hwin <= expected && candidate < (UINT64_MAX - pn_win)) {
        return candidate + pn_win;
    }
    if (candidate > expected + pn_hwin && candidate >= pn_win) {
        return candidate - pn_win;
    }
    return candidate;
}

bool dnc_replay_check(const dnc_replay_t *r, uint64_t pn) {
    if (!r) {
        return false;
    }
    if (!r->initialized) {
        return true;
    }
    if (pn > r->largest_pn) {
        return true;
    }
    uint64_t diff = r->largest_pn - pn;
    if (diff >= DNC_REPLAY_WINDOW_BITS) {
        return false;
    }
    uint64_t idx = pn & (DNC_REPLAY_WINDOW_BITS - 1U);
    return (r->words[idx >> 6] & (1ULL << (idx & 63U))) == 0ULL;
}

void dnc_replay_accept(dnc_replay_t *r, uint64_t pn) {
    if (!r) {
        return;
    }
    if (!r->initialized) {
        r->initialized = true;
        r->largest_pn  = pn;
        memset(r->words, 0, sizeof(r->words));
        uint64_t idx = pn & (DNC_REPLAY_WINDOW_BITS - 1U);
        r->words[idx >> 6] |= (1ULL << (idx & 63U));
        return;
    }

    if (pn > r->largest_pn) {
        uint64_t shift = pn - r->largest_pn;
        if (shift >= DNC_REPLAY_WINDOW_BITS) {
            memset(r->words, 0, sizeof(r->words));
        } else {
            for (uint64_t p = r->largest_pn + 1ULL; p <= pn; p++) {
                uint64_t clear_idx = p & (DNC_REPLAY_WINDOW_BITS - 1U);
                r->words[clear_idx >> 6] &= ~(1ULL << (clear_idx & 63U));
            }
        }
        r->largest_pn = pn;
    }

    uint64_t idx = pn & (DNC_REPLAY_WINDOW_BITS - 1U);
    r->words[idx >> 6] |= (1ULL << (idx & 63U));
}

static void derive_hs1_key(uint8_t out[32],
                           const uint8_t es[32],
                           const uint8_t c_eph_pk[32],
                           const uint8_t server_pk[32],
                           const uint8_t psk[32]) {
    crypto_blake2b_ctx ctx;
    crypto_blake2b_keyed_init(&ctx, 32U, es, 32U);
    crypto_blake2b_update(&ctx, (const uint8_t *)"dnc-v1-hs1", 10U);
    crypto_blake2b_update(&ctx, c_eph_pk, 32U);
    crypto_blake2b_update(&ctx, server_pk, 32U);
    crypto_blake2b_update(&ctx, psk, 32U);
    crypto_blake2b_final(&ctx, out);
}

static void derive_session_keys(const uint8_t es[32],
                                const uint8_t ee[32],
                                const uint8_t c_eph_pk[32],
                                const uint8_t s_eph_pk[32],
                                const uint8_t server_pk[32],
                                const uint8_t psk[32],
                                uint8_t out_hs2_key[32],
                                dnc_session_crypto_t *out_sess) {
    uint8_t master[32];
    crypto_blake2b_ctx ctx;
    crypto_blake2b_keyed_init(&ctx, 32U, ee, 32U);
    crypto_blake2b_update(&ctx, (const uint8_t *)"dnc-v1-master", 13U);
    crypto_blake2b_update(&ctx, es, 32U);
    crypto_blake2b_update(&ctx, c_eph_pk, 32U);
    crypto_blake2b_update(&ctx, s_eph_pk, 32U);
    crypto_blake2b_update(&ctx, server_pk, 32U);
    crypto_blake2b_update(&ctx, psk, 32U);
    crypto_blake2b_final(&ctx, master);

    derive_label_key(out_hs2_key,             master, "dnc-v1-hs2",     NULL, 0U, NULL, 0U);
    derive_label_key(out_sess->up_aead_key,   master, "dnc-v1-up-aead", NULL, 0U, NULL, 0U);
    derive_label_key(out_sess->down_aead_key, master, "dnc-v1-dn-aead", NULL, 0U, NULL, 0U);
    derive_label_key(out_sess->down_hp_key,   master, "dnc-v1-dn-hp",   NULL, 0U, NULL, 0U);
    crypto_wipe(master, sizeof(master));
}

dnc_err_t dnc_hs_client_init(const dnc_identity_t *id,
                             dnc_hs_client_state_t *st,
                             const uint8_t rand32[32],
                             const uint8_t *early_data, size_t early_len,
                             uint8_t *out_pkt, size_t out_cap, size_t *out_len) {
    if (!id || !st || !rand32 || !out_pkt || !out_len) {
        return DNC_ERR_INVAL;
    }
    if (early_len > 0U && !early_data) {
        return DNC_ERR_INVAL;
    }
    size_t total = DNC_HS_REQ_OVERHEAD + early_len;
    if (out_cap < total) {
        return DNC_ERR_OVERFLOW;
    }

    uint8_t seed[32];
    memcpy(seed, rand32, 32U);
    crypto_elligator_key_pair(st->c_hidden, st->c_eph_sk, seed);
    crypto_elligator_map(st->c_eph_pk, st->c_hidden);

    crypto_x25519(st->es, st->c_eph_sk, id->server_pk);
    if (is_all_zero32(st->es)) {
        crypto_wipe(st, sizeof(*st));
        return DNC_ERR_AUTH;
    }

    uint8_t hs1_key[32];
    derive_hs1_key(hs1_key, st->es, st->c_eph_pk, id->server_pk, id->psk);

    size_t tl = id->tag_len;

    memcpy(out_pkt, st->c_hidden, tl);

    uint8_t sid_raw[2];
    dnc_put_be16(sid_raw, DNC_SID_HANDSHAKE);
    chacha_mask(out_pkt + tl, sid_raw, 2U, id->routing_key, st->c_hidden);

    memcpy(out_pkt + tl + 2U, st->c_hidden + tl, 32U - tl);

    uint8_t ad[42];
    memcpy(ad, "dnc-v1-c2s", 10U);
    memcpy(ad + 10U, st->c_hidden, 32U);

    const uint8_t nonce12[12] = { 'D','N','C','_','H','S','_','1', 0,0,0,0 };
    crypto_aead_ctx aead;
    crypto_aead_init_ietf(&aead, hs1_key, nonce12);
    crypto_aead_write(&aead,
                      out_pkt + DNC_HS_REQ_OVERHEAD,
                      out_pkt + 34U,
                      ad, sizeof(ad),
                      early_data, early_len);

    crypto_wipe(hs1_key, sizeof(hs1_key));
    crypto_wipe(&aead, sizeof(aead));
    *out_len = total;
    return DNC_OK;
}

dnc_err_t dnc_hs_server_accept(const dnc_identity_t *id,
                               const uint8_t rand32[32],
                               const uint8_t *req_pkt, size_t req_len,
                               const dnc_hs_reply_meta_t *meta,
                               uint8_t *out_early, size_t early_cap, size_t *out_early_len,
                               const uint8_t *early_rsp, size_t early_rsp_len,
                               dnc_session_crypto_t *out_sess,
                               uint8_t *out_rsp_pkt, size_t rsp_cap, size_t *out_rsp_len) {
    if (!id || !id->has_sk || !rand32 || !req_pkt || !meta || !out_sess || !out_rsp_pkt || !out_rsp_len) {
        return DNC_ERR_INVAL;
    }
    if (meta->sid >= DNC_MAX_SESSIONS) {
        return DNC_ERR_INVAL;
    }
    if (req_len < DNC_HS_REQ_OVERHEAD) {
        return DNC_ERR_SHORT;
    }
    size_t early_len = req_len - DNC_HS_REQ_OVERHEAD;
    if (early_len > 0U && (!out_early || early_cap < early_len)) {
        return DNC_ERR_OVERFLOW;
    }
    size_t rsp_total = DNC_HS_RSP_OVERHEAD + early_rsp_len;
    if (rsp_cap < rsp_total) {
        return DNC_ERR_OVERFLOW;
    }

    size_t tl = id->tag_len;

    uint8_t c_hidden[32];
    memcpy(c_hidden, req_pkt, tl);
    memcpy(c_hidden + tl, req_pkt + tl + 2U, 32U - tl);

    uint8_t c_eph_pk[32];
    crypto_elligator_map(c_eph_pk, c_hidden);

    uint8_t es[32];
    crypto_x25519(es, id->server_sk, c_eph_pk);
    if (is_all_zero32(es)) {
        return DNC_ERR_AUTH;
    }

    uint8_t hs1_key[32];
    derive_hs1_key(hs1_key, es, c_eph_pk, id->server_pk, id->psk);

    uint8_t ad1[42];
    memcpy(ad1, "dnc-v1-c2s", 10U);
    memcpy(ad1 + 10U, c_hidden, 32U);

    const uint8_t nonce1[12] = { 'D','N','C','_','H','S','_','1', 0,0,0,0 };
    crypto_aead_ctx aead1;
    crypto_aead_init_ietf(&aead1, hs1_key, nonce1);
    int rc = crypto_aead_read(&aead1,
                              out_early,
                              req_pkt + 34U,
                              ad1, sizeof(ad1),
                              req_pkt + DNC_HS_REQ_OVERHEAD, early_len);
    crypto_wipe(hs1_key, sizeof(hs1_key));
    crypto_wipe(&aead1, sizeof(aead1));
    if (rc != 0) {
        if (out_early && early_len > 0U) {
            crypto_wipe(out_early, early_len);
        }
        crypto_wipe(es, sizeof(es));
        return DNC_ERR_AUTH;
    }
    if (out_early_len) {
        *out_early_len = early_len;
    }

    uint8_t s_eph_sk[32], s_eph_pk[32], ee[32];
    dnc_keygen(rand32, s_eph_sk, s_eph_pk);
    crypto_x25519(ee, s_eph_sk, c_eph_pk);
    crypto_wipe(s_eph_sk, sizeof(s_eph_sk));
    if (is_all_zero32(ee)) {
        crypto_wipe(es, sizeof(es));
        return DNC_ERR_AUTH;
    }

    memset(out_sess, 0, sizeof(*out_sess));
    out_sess->sid     = meta->sid;
    out_sess->tag_len = id->tag_len;
    dnc_replay_init(&out_sess->rx_replay);

    uint8_t hs2_key[32];
    derive_session_keys(es, ee, c_eph_pk, s_eph_pk, id->server_pk, id->psk, hs2_key, out_sess);
    crypto_wipe(es, sizeof(es));
    crypto_wipe(ee, sizeof(ee));

    uint8_t plain_hdr[10];
    dnc_put_be16(plain_hdr + 0, meta->sid);
    dnc_put_be16(plain_hdr + 2, meta->server_caps);
    dnc_put_be32(plain_hdr + 4, meta->egress_cluster_id);
    dnc_put_be16(plain_hdr + 8, meta->observed_edns);

    memcpy(out_rsp_pkt, s_eph_pk, 32U);
    memcpy(out_rsp_pkt + 48U, plain_hdr, 10U);
    if (early_rsp_len > 0U && early_rsp) {
        memcpy(out_rsp_pkt + 58U, early_rsp, early_rsp_len);
    }

    uint8_t ad2[74];
    memcpy(ad2, "dnc-v1-s2c", 10U);
    memcpy(ad2 + 10U, c_hidden, 32U);
    memcpy(ad2 + 42U, s_eph_pk, 32U);

    const uint8_t nonce2[12] = { 'D','N','C','_','H','S','_','2', 0,0,0,0 };
    crypto_aead_ctx aead2;
    crypto_aead_init_ietf(&aead2, hs2_key, nonce2);
    crypto_aead_write(&aead2,
                      out_rsp_pkt + 48U,
                      out_rsp_pkt + 32U,
                      ad2, sizeof(ad2),
                      out_rsp_pkt + 48U, 10U + early_rsp_len);

    crypto_wipe(hs2_key, sizeof(hs2_key));
    crypto_wipe(&aead2, sizeof(aead2));
    *out_rsp_len = rsp_total;
    return DNC_OK;
}

dnc_err_t dnc_hs_client_finish(const dnc_identity_t *id,
                               dnc_hs_client_state_t *st,
                               const uint8_t *rsp_pkt, size_t rsp_len,
                               dnc_hs_reply_meta_t *out_meta,
                               uint8_t *out_early_rsp, size_t rsp_cap, size_t *out_early_rsp_len,
                               dnc_session_crypto_t *out_sess) {
    if (!id || !st || !rsp_pkt || !out_meta || !out_sess) {
        return DNC_ERR_INVAL;
    }
    if (rsp_len < DNC_HS_RSP_OVERHEAD) {
        return DNC_ERR_SHORT;
    }
    size_t early_rsp_len = rsp_len - DNC_HS_RSP_OVERHEAD;
    if (early_rsp_len > 0U && (!out_early_rsp || rsp_cap < early_rsp_len)) {
        return DNC_ERR_OVERFLOW;
    }

    const uint8_t *s_eph_pk = rsp_pkt;
    const uint8_t *hs2_mac  = rsp_pkt + 32U;
    const uint8_t *hs2_ct   = rsp_pkt + 48U;

    uint8_t ee[32];
    crypto_x25519(ee, st->c_eph_sk, s_eph_pk);
    if (is_all_zero32(ee)) {
        return DNC_ERR_AUTH;
    }

    memset(out_sess, 0, sizeof(*out_sess));
    out_sess->tag_len = id->tag_len;
    dnc_replay_init(&out_sess->rx_replay);

    uint8_t hs2_key[32];
    derive_session_keys(st->es, ee, st->c_eph_pk, s_eph_pk, id->server_pk, id->psk, hs2_key, out_sess);
    crypto_wipe(ee, sizeof(ee));

    uint8_t ad2[74];
    memcpy(ad2, "dnc-v1-s2c", 10U);
    memcpy(ad2 + 10U, st->c_hidden, 32U);
    memcpy(ad2 + 42U, s_eph_pk, 32U);

    uint8_t plain_buf[1536];
    size_t plain_len = 10U + early_rsp_len;
    if (plain_len > sizeof(plain_buf)) {
        crypto_wipe(hs2_key, sizeof(hs2_key));
        dnc_session_crypto_wipe(out_sess);
        return DNC_ERR_OVERFLOW;
    }

    const uint8_t nonce2[12] = { 'D','N','C','_','H','S','_','2', 0,0,0,0 };
    crypto_aead_ctx aead2;
    crypto_aead_init_ietf(&aead2, hs2_key, nonce2);
    int rc = crypto_aead_read(&aead2, plain_buf, hs2_mac, ad2, sizeof(ad2), hs2_ct, plain_len);
    crypto_wipe(hs2_key, sizeof(hs2_key));
    crypto_wipe(&aead2, sizeof(aead2));

    if (rc != 0) {
        crypto_wipe(plain_buf, plain_len);
        dnc_session_crypto_wipe(out_sess);
        return DNC_ERR_AUTH;
    }

    out_meta->sid               = dnc_get_be16(plain_buf + 0);
    out_meta->server_caps       = dnc_get_be16(plain_buf + 2);
    out_meta->egress_cluster_id = dnc_get_be32(plain_buf + 4);
    out_meta->observed_edns     = dnc_get_be16(plain_buf + 8);
    if (out_meta->sid >= DNC_MAX_SESSIONS) {
        crypto_wipe(plain_buf, plain_len);
        dnc_session_crypto_wipe(out_sess);
        return DNC_ERR_PROTO;
    }
    out_sess->sid = out_meta->sid;

    if (early_rsp_len > 0U && out_early_rsp) {
        memcpy(out_early_rsp, plain_buf + 10U, early_rsp_len);
    }
    if (out_early_rsp_len) {
        *out_early_rsp_len = early_rsp_len;
    }

    crypto_wipe(plain_buf, plain_len);
    crypto_wipe(st, sizeof(*st));
    return DNC_OK;
}

dnc_err_t dnc_seal_upstream(const dnc_identity_t *id,
                            dnc_session_crypto_t *sc,
                            uint8_t path_id,
                            uint8_t flags,
                            const uint8_t *plain, size_t plain_len,
                            uint8_t *out_pkt, size_t out_cap, size_t *out_len,
                            uint64_t *out_pn) {
    if (!id || !sc || !out_pkt || !out_len || path_id >= DNC_MAX_PATHS || flags > 3U) {
        return DNC_ERR_INVAL;
    }
    if (plain_len > 0U && !plain) {
        return DNC_ERR_INVAL;
    }
    size_t tl = sc->tag_len;
    size_t total = tl + DNC_MASKED_UP_HDR_LEN + plain_len;
    if (out_cap < total) {
        return DNC_ERR_OVERFLOW;
    }

    uint64_t pn = sc->next_tx_pn++;
    uint8_t path_meta = (uint8_t)((path_id << 2) | (flags & 0x03U));

    uint8_t nonce12[12];
    memcpy(nonce12, "DNUp", 4U);
    dnc_put_be64(nonce12 + 4U, pn);

    uint8_t ad[16];
    memcpy(ad, "dnc1U", 5U);
    dnc_put_be16(ad + 5U, sc->sid);
    dnc_put_be64(ad + 7U, pn);
    ad[15] = path_meta;

    uint8_t full_mac[16];
    crypto_aead_ctx aead;
    crypto_aead_init_ietf(&aead, sc->up_aead_key, nonce12);
    crypto_aead_write(&aead,
                      out_pkt + tl + DNC_MASKED_UP_HDR_LEN,
                      full_mac,
                      ad, sizeof(ad),
                      plain, plain_len);
    crypto_wipe(&aead, sizeof(aead));

    memcpy(out_pkt, full_mac, tl);

    uint8_t raw_hdr[DNC_MASKED_UP_HDR_LEN];
    dnc_put_be16(raw_hdr + 0, sc->sid);
    dnc_put_be16(raw_hdr + 2, (uint16_t)(pn & 0xFFFFU));
    raw_hdr[4] = path_meta;
    chacha_mask(out_pkt + tl, raw_hdr, DNC_MASKED_UP_HDR_LEN, id->routing_key, out_pkt);

    *out_len = total;
    if (out_pn) {
        *out_pn = pn;
    }
    return DNC_OK;
}

static bool aead_ietf_unlock_trunc(const uint8_t key[32],
                                   const uint8_t nonce12[12],
                                   const uint8_t *ad, size_t ad_len,
                                   const uint8_t *ct, size_t ct_len,
                                   const uint8_t *wire_tag, size_t tag_len,
                                   uint8_t *out_plain) {
    uint8_t poly_key[64];
    memset(poly_key, 0, sizeof(poly_key));
    crypto_chacha20_ietf(poly_key, poly_key, 64U, key, nonce12, 0U);

    static const uint8_t zeros16[16] = {0};
    crypto_poly1305_ctx pctx;
    crypto_poly1305_init(&pctx, poly_key);
    crypto_wipe(poly_key, sizeof(poly_key));

    if (ad_len > 0U) {
        crypto_poly1305_update(&pctx, ad, ad_len);
        size_t pad_ad = (16U - (ad_len & 15U)) & 15U;
        if (pad_ad > 0U) {
            crypto_poly1305_update(&pctx, zeros16, pad_ad);
        }
    }
    if (ct_len > 0U) {
        crypto_poly1305_update(&pctx, ct, ct_len);
        size_t pad_ct = (16U - (ct_len & 15U)) & 15U;
        if (pad_ct > 0U) {
            crypto_poly1305_update(&pctx, zeros16, pad_ct);
        }
    }
    uint8_t lens[16];
    dnc_put_le64(lens,      (uint64_t)ad_len);
    dnc_put_le64(lens + 8U, (uint64_t)ct_len);
    crypto_poly1305_update(&pctx, lens, 16U);

    uint8_t computed_mac[16];
    crypto_poly1305_final(&pctx, computed_mac);
    crypto_wipe(&pctx, sizeof(pctx));

    if (!ct_equal(computed_mac, wire_tag, tag_len)) {
        crypto_wipe(computed_mac, sizeof(computed_mac));
        return false;
    }
    crypto_wipe(computed_mac, sizeof(computed_mac));

    if (ct_len > 0U) {
        crypto_chacha20_ietf(out_plain, ct, ct_len, key, nonce12, 1U);
    }
    return true;
}

dnc_err_t dnc_open_upstream(dnc_session_crypto_t *sc,
                            const dnc_wire_route_t *route,
                            const uint8_t *pkt, size_t pkt_len,
                            uint8_t *out_plain, size_t plain_cap, size_t *out_plain_len,
                            uint64_t *out_pn,
                            uint8_t *out_path_id,
                            uint8_t *out_flags) {
    if (!sc || !route || !pkt || !out_plain_len) {
        return DNC_ERR_INVAL;
    }
    if (sc->auth_failures >= DNC_MAX_FORGERIES) {
        return DNC_ERR_CLOSED;
    }
    if (route->sid != sc->sid) {
        return DNC_ERR_AUTH;
    }
    size_t tl = sc->tag_len;
    size_t hdr_total = tl + DNC_MASKED_UP_HDR_LEN;
    if (pkt_len < hdr_total) {
        return DNC_ERR_SHORT;
    }
    size_t ct_len = pkt_len - hdr_total;
    if (ct_len > 0U && (!out_plain || plain_cap < ct_len)) {
        return DNC_ERR_OVERFLOW;
    }

    uint64_t pn = dnc_pn_reconstruct(sc->rx_replay.largest_pn, sc->rx_replay.initialized, route->pn_low);
    if (!dnc_replay_check(&sc->rx_replay, pn)) {
        return DNC_ERR_REPLAY;
    }

    uint8_t nonce12[12];
    memcpy(nonce12, "DNUp", 4U);
    dnc_put_be64(nonce12 + 4U, pn);

    uint8_t ad[16];
    memcpy(ad, "dnc1U", 5U);
    dnc_put_be16(ad + 5U, sc->sid);
    dnc_put_be64(ad + 7U, pn);
    ad[15] = route->path_meta;

    if (!aead_ietf_unlock_trunc(sc->up_aead_key, nonce12, ad, sizeof(ad),
                                pkt + hdr_total, ct_len, pkt, tl, out_plain)) {
        sc->auth_failures++;
        return DNC_ERR_AUTH;
    }

    sc->auth_failures = 0U;
    dnc_replay_accept(&sc->rx_replay, pn);

    *out_plain_len = ct_len;
    if (out_pn)      *out_pn      = pn;
    if (out_path_id) *out_path_id = (uint8_t)(route->path_meta >> 2);
    if (out_flags)   *out_flags   = (uint8_t)(route->path_meta & 0x03U);
    return DNC_OK;
}

dnc_err_t dnc_seal_downstream(dnc_session_crypto_t *sc,
                              uint64_t up_pn_bound,
                              uint8_t held_10ms,
                              uint8_t backlog_pkts,
                              const uint8_t *plain, size_t plain_len,
                              uint8_t *out_pkt, size_t out_cap, size_t *out_len,
                              uint64_t *out_down_pn) {
    if (!sc || !out_pkt || !out_len) {
        return DNC_ERR_INVAL;
    }
    if (plain_len > 0U && !plain) {
        return DNC_ERR_INVAL;
    }
    size_t tl = sc->tag_len;
    size_t total = tl + DNC_MASKED_DOWN_HDR_LEN + plain_len;
    if (out_cap < total) {
        return DNC_ERR_OVERFLOW;
    }

    uint64_t down_pn = sc->next_tx_pn++;

    uint8_t nonce12[12];
    memcpy(nonce12, "DNDn", 4U);
    dnc_put_be64(nonce12 + 4U, down_pn);

    uint8_t ad[25];
    memcpy(ad, "dnc1D", 5U);
    dnc_put_be16(ad + 5U,  sc->sid);
    dnc_put_be64(ad + 7U,  up_pn_bound);
    dnc_put_be64(ad + 15U, down_pn);
    ad[23] = held_10ms;
    ad[24] = backlog_pkts;

    uint8_t full_mac[16];
    crypto_aead_ctx aead;
    crypto_aead_init_ietf(&aead, sc->down_aead_key, nonce12);
    crypto_aead_write(&aead,
                      out_pkt + tl + DNC_MASKED_DOWN_HDR_LEN,
                      full_mac,
                      ad, sizeof(ad),
                      plain, plain_len);
    crypto_wipe(&aead, sizeof(aead));

    memcpy(out_pkt, full_mac, tl);

    uint8_t raw_hdr[DNC_MASKED_DOWN_HDR_LEN];
    dnc_put_be16(raw_hdr + 0, (uint16_t)(down_pn & 0xFFFFU));
    raw_hdr[2] = held_10ms;
    raw_hdr[3] = backlog_pkts;
    chacha_mask(out_pkt + tl, raw_hdr, DNC_MASKED_DOWN_HDR_LEN, sc->down_hp_key, out_pkt);

    *out_len = total;
    if (out_down_pn) {
        *out_down_pn = down_pn;
    }
    return DNC_OK;
}

dnc_err_t dnc_open_downstream(dnc_session_crypto_t *sc,
                              uint64_t expected_up_pn,
                              const uint8_t *pkt, size_t pkt_len,
                              uint8_t *out_plain, size_t plain_cap, size_t *out_plain_len,
                              uint64_t *out_down_pn,
                              uint8_t *out_held_10ms,
                              uint8_t *out_backlog_pkts) {
    if (!sc || !pkt || !out_plain_len) {
        return DNC_ERR_INVAL;
    }
    if (sc->auth_failures >= DNC_MAX_FORGERIES) {
        return DNC_ERR_CLOSED;
    }
    size_t tl = sc->tag_len;
    size_t hdr_total = tl + DNC_MASKED_DOWN_HDR_LEN;
    if (pkt_len < hdr_total) {
        return DNC_ERR_SHORT;
    }
    size_t ct_len = pkt_len - hdr_total;
    if (ct_len > 0U && (!out_plain || plain_cap < ct_len)) {
        return DNC_ERR_OVERFLOW;
    }

    uint8_t raw_hdr[DNC_MASKED_DOWN_HDR_LEN];
    chacha_mask(raw_hdr, pkt + tl, DNC_MASKED_DOWN_HDR_LEN, sc->down_hp_key, pkt);
    uint16_t pn_low  = dnc_get_be16(raw_hdr + 0);
    uint8_t  held    = raw_hdr[2];
    uint8_t  backlog = raw_hdr[3];

    uint64_t down_pn = dnc_pn_reconstruct(sc->rx_replay.largest_pn, sc->rx_replay.initialized, pn_low);
    if (!dnc_replay_check(&sc->rx_replay, down_pn)) {
        return DNC_ERR_REPLAY;
    }

    uint8_t nonce12[12];
    memcpy(nonce12, "DNDn", 4U);
    dnc_put_be64(nonce12 + 4U, down_pn);

    uint8_t ad[25];
    memcpy(ad, "dnc1D", 5U);
    dnc_put_be16(ad + 5U,  sc->sid);
    dnc_put_be64(ad + 7U,  expected_up_pn);
    dnc_put_be64(ad + 15U, down_pn);
    ad[23] = held;
    ad[24] = backlog;

    if (!aead_ietf_unlock_trunc(sc->down_aead_key, nonce12, ad, sizeof(ad),
                                pkt + hdr_total, ct_len, pkt, tl, out_plain)) {
        sc->auth_failures++;
        return DNC_ERR_AUTH;
    }

    sc->auth_failures = 0U;
    dnc_replay_accept(&sc->rx_replay, down_pn);

    *out_plain_len = ct_len;
    if (out_down_pn)      *out_down_pn      = down_pn;
    if (out_held_10ms)    *out_held_10ms    = held;
    if (out_backlog_pkts) *out_backlog_pkts = backlog;
    return DNC_OK;
}

uint32_t dnc_egress_cluster_id(const uint8_t server_salt[16],
                               const uint8_t *ip_prefix, size_t prefix_len) {
    uint64_t h = dnc_siphash24(server_salt, ip_prefix, prefix_len);
    return (uint32_t)(h ^ (h >> 32));
}

dnc_err_t dnc_probe_seal_req(const dnc_identity_t *id,
                             const dnc_probe_req_t *req,
                             uint8_t *out_pkt, size_t out_cap, size_t *out_len) {
    if (!id || !req || !out_pkt || !out_len) {
        return DNC_ERR_INVAL;
    }
    size_t tl = id->tag_len;
    size_t total = tl + 14U;
    if (out_cap < total) {
        return DNC_ERR_OVERFLOW;
    }

    uint8_t body[12];
    dnc_put_be64(body + 0,  req->hunter_token);
    body[8] = req->probe_flags;
    body[9] = req->domain_idx;
    dnc_put_be16(body + 10, req->probe_seq);

    uint8_t mac[16];
    crypto_blake2b_ctx ctx;
    crypto_blake2b_keyed_init(&ctx, 16U, id->probe_key, 32U);
    crypto_blake2b_update(&ctx, (const uint8_t *)"dnc-prq", 7U);
    crypto_blake2b_update(&ctx, body, sizeof(body));
    crypto_blake2b_final(&ctx, mac);

    memcpy(out_pkt, mac, tl);

    uint8_t sid_raw[2];
    dnc_put_be16(sid_raw, DNC_SID_PROBE);
    chacha_mask(out_pkt + tl, sid_raw, 2U, id->routing_key, out_pkt);
    chacha_mask(out_pkt + tl + 2U, body, sizeof(body), id->probe_key, out_pkt);

    *out_len = total;
    return DNC_OK;
}

dnc_err_t dnc_probe_open_req(const dnc_identity_t *id,
                             const uint8_t *pkt, size_t pkt_len,
                             dnc_probe_req_t *out_req) {
    if (!id || !pkt || !out_req) {
        return DNC_ERR_INVAL;
    }
    size_t tl = id->tag_len;
    if (pkt_len < tl + 14U) {
        return DNC_ERR_SHORT;
    }

    uint8_t body[12];
    chacha_mask(body, pkt + tl + 2U, sizeof(body), id->probe_key, pkt);

    uint8_t mac[16];
    crypto_blake2b_ctx ctx;
    crypto_blake2b_keyed_init(&ctx, 16U, id->probe_key, 32U);
    crypto_blake2b_update(&ctx, (const uint8_t *)"dnc-prq", 7U);
    crypto_blake2b_update(&ctx, body, sizeof(body));
    crypto_blake2b_final(&ctx, mac);

    if (!ct_equal(mac, pkt, tl)) {
        return DNC_ERR_AUTH;
    }

    out_req->hunter_token = dnc_get_be64(body + 0);
    out_req->probe_flags  = body[8];
    out_req->domain_idx   = body[9];
    out_req->probe_seq    = dnc_get_be16(body + 10);
    return DNC_OK;
}

dnc_err_t dnc_probe_seal_rsp(const dnc_identity_t *id,
                             const dnc_probe_rsp_t *rsp,
                             uint8_t *out_pkt, size_t out_cap, size_t *out_len) {
    if (!id || !rsp || !out_pkt || !out_len) {
        return DNC_ERR_INVAL;
    }
    if (out_cap < DNC_PROBE_RSP_LEN) {
        return DNC_ERR_OVERFLOW;
    }

    uint8_t body[16];
    dnc_put_be64(body + 0,  rsp->echoed_token);
    dnc_put_be32(body + 8,  rsp->egress_cluster_id);
    dnc_put_be16(body + 12, rsp->observed_edns);
    body[14] = rsp->caps_flags;
    body[15] = rsp->domain_idx;

    uint8_t mac[8];
    crypto_blake2b_ctx ctx;
    crypto_blake2b_keyed_init(&ctx, 8U, id->probe_key, 32U);
    crypto_blake2b_update(&ctx, (const uint8_t *)"dnc-prs", 7U);
    crypto_blake2b_update(&ctx, body, sizeof(body));
    crypto_blake2b_final(&ctx, mac);

    memcpy(out_pkt, mac, 8U);
    chacha_mask(out_pkt + 8U, body, sizeof(body), id->probe_key, out_pkt);

    *out_len = DNC_PROBE_RSP_LEN;
    return DNC_OK;
}

dnc_err_t dnc_probe_open_rsp(const dnc_identity_t *id,
                             const uint8_t *pkt, size_t pkt_len,
                             dnc_probe_rsp_t *out_rsp) {
    if (!id || !pkt || !out_rsp) {
        return DNC_ERR_INVAL;
    }
    if (pkt_len < DNC_PROBE_RSP_LEN) {
        return DNC_ERR_SHORT;
    }

    uint8_t body[16];
    chacha_mask(body, pkt + 8U, sizeof(body), id->probe_key, pkt);

    uint8_t mac[8];
    crypto_blake2b_ctx ctx;
    crypto_blake2b_keyed_init(&ctx, 8U, id->probe_key, 32U);
    crypto_blake2b_update(&ctx, (const uint8_t *)"dnc-prs", 7U);
    crypto_blake2b_update(&ctx, body, sizeof(body));
    crypto_blake2b_final(&ctx, mac);

    if (!ct_equal(mac, pkt, 8U)) {
        return DNC_ERR_AUTH;
    }

    out_rsp->echoed_token      = dnc_get_be64(body + 0);
    out_rsp->egress_cluster_id = dnc_get_be32(body + 8);
    out_rsp->observed_edns     = dnc_get_be16(body + 12);
    out_rsp->caps_flags        = body[14];
    out_rsp->domain_idx        = body[15];
    return DNC_OK;
}
