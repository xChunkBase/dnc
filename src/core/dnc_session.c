#include "core/dnc_session.h"
#include <string.h>

void dnc_ackset_init(dnc_ackset_t *a) {
    if (a) memset(a, 0, sizeof(*a));
}

void dnc_ackset_add(dnc_ackset_t *a, uint64_t pn) {
    if (!a) return;
    a->dirty = true;

    uint8_t idx = 0U;
    while (idx < a->count && a->ranges[idx].start > pn + 1ULL) {
        idx++;
    }

    if (idx < a->count && pn >= a->ranges[idx].start && pn <= a->ranges[idx].end) {
        return;
    }

    bool merge_left  = (idx < a->count && a->ranges[idx].start == pn + 1ULL);
    bool merge_right = (idx < a->count && a->ranges[idx].end + 1ULL == pn);

    if (merge_left) {
        a->ranges[idx].start = pn;
        if (idx + 1U < a->count && a->ranges[idx + 1U].end + 1ULL >= a->ranges[idx].start) {
            a->ranges[idx].start = a->ranges[idx + 1U].start;
            memmove(&a->ranges[idx + 1U], &a->ranges[idx + 2U],
                    (size_t)(a->count - idx - 2U) * sizeof(dnc_pn_range_t));
            a->count--;
        }
        return;
    }

    if (merge_right) {
        a->ranges[idx].end = pn;
        if (idx > 0U && a->ranges[idx - 1U].start <= a->ranges[idx].end + 1ULL) {
            a->ranges[idx - 1U].start = a->ranges[idx].start;
            memmove(&a->ranges[idx], &a->ranges[idx + 1U],
                    (size_t)(a->count - idx - 1U) * sizeof(dnc_pn_range_t));
            a->count--;
        }
        return;
    }

    if (a->count == DNC_MAX_ACK_RANGES) {
        if (idx >= DNC_MAX_ACK_RANGES) return;
        a->count--;
    }
    if (idx < a->count) {
        memmove(&a->ranges[idx + 1U], &a->ranges[idx],
                (size_t)(a->count - idx) * sizeof(dnc_pn_range_t));
    }
    a->ranges[idx].start = pn;
    a->ranges[idx].end   = pn;
    a->count++;
}

static bool dnc_ackset_ready(const dnc_ackset_t *a, uint64_t now_us) {
    if (!a || a->count == 0U) return false;

    if (a->dirty) return true;
    return (now_us > a->last_sent_us && (now_us - a->last_sent_us) >= 150000ULL);
}

bool dnc_ackset_build(dnc_ackset_t *a, uint64_t now_us, dnc_fr_ack_t *out_ack) {
    if (!dnc_ackset_ready(a, now_us) || !out_ack) return false;
    out_ack->largest_pn   = a->ranges[0].end;
    out_ack->ack_delay_ms = 0U;
    out_ack->range_count  = a->count;
    memcpy(out_ack->ranges, a->ranges, (size_t)a->count * sizeof(dnc_pn_range_t));
    a->dirty        = false;
    a->last_sent_us = now_us;
    return true;
}

/* Slab-backed TX item queues pass 32-bit slot indices instead of copying 4 KB structs. */
static uint32_t tx_alloc(dnc_session_t *s) {
    uint32_t idx = dnc_slab_alloc(&s->tx_slab);
    if (idx != DNC_SLAB_NONE) {
        dnc_tx_item_t *it = (dnc_tx_item_t *)dnc_slab_ptr(&s->tx_slab, idx);
        it->kind           = 0U;
        it->stream_id      = 0U;
        it->offset         = 0ULL;
        it->fin            = false;
        it->status_or_atyp = 0U;
        it->port           = 0U;
        it->err_code       = 0U;
        it->len            = 0U;
    }
    return idx;
}

static dnc_tx_item_t *tx_item(dnc_session_t *s, uint32_t idx) {
    return (dnc_tx_item_t *)dnc_slab_ptr(&s->tx_slab, idx);
}

static const dnc_tx_item_t *tx_item_const(const dnc_session_t *s, uint32_t idx) {
    return (const dnc_tx_item_t *)((const uint8_t *)s->tx_slab.base + (size_t)idx * s->tx_slab.slot_size);
}

static void tx_free(dnc_session_t *s, uint32_t idx) {
    if (idx != DNC_SLAB_NONE) {
        (void)dnc_slab_free(&s->tx_slab, idx);
    }
}

static bool ctrl_push(dnc_session_t *s, uint32_t idx) {
    uint32_t next = (s->ctrl_head + 1U) % DNC_CTRL_Q_CAP;
    if (next == s->ctrl_tail) {
        tx_free(s, idx);
        return false;
    }
    s->ctrl_q[s->ctrl_head] = idx;
    s->ctrl_head = next;
    return true;
}

static bool ctrl_pop(dnc_session_t *s, uint32_t *out_idx) {
    if (s->ctrl_head == s->ctrl_tail) return false;
    *out_idx = s->ctrl_q[s->ctrl_tail];
    s->ctrl_tail = (s->ctrl_tail + 1U) % DNC_CTRL_Q_CAP;
    return true;
}

static bool retx_push(dnc_session_t *s, uint32_t idx) {
    uint32_t next = (s->retx_head + 1U) % DNC_RETX_Q_CAP;
    if (next == s->retx_tail) {
        tx_free(s, idx);
        return false;
    }
    s->retx_q[s->retx_head] = idx;
    s->retx_head = next;
    return true;
}

static bool retx_pop(dnc_session_t *s, uint32_t *out_idx) {
    if (s->retx_head == s->retx_tail) return false;
    *out_idx = s->retx_q[s->retx_tail];
    s->retx_tail = (s->retx_tail + 1U) % DNC_RETX_Q_CAP;
    return true;
}

static size_t retx_pending_bytes(const dnc_session_t *s) {
    size_t total = 0U;
    uint32_t cur = s->retx_tail;
    while (cur != s->retx_head) {
        uint32_t idx = s->retx_q[cur];
        if (idx != DNC_SLAB_NONE && s->tx_slab.base) {
            total += tx_item_const(s, idx)->len + 16U;
        }
        cur = (cur + 1U) % DNC_RETX_Q_CAP;
    }
    return total;
}

void dnc_session_init(dnc_session_t *s, bool is_server,
                      const dnc_session_crypto_t *sc,
                      const dnc_session_cbs_t *cbs, void *cb_ctx,
                      uint64_t now_us) {
    if (!s || !sc) return;
    memset(s, 0, sizeof(*s));
    if (dnc_slab_init(&s->tx_slab, DNC_TX_SLAB_CAP, sizeof(dnc_tx_item_t)) != DNC_OK) {
        return;
    }
    for (uint32_t i = 0U; i < DNC_TX_RING_CAP; i++) {
        s->inflight[i].payload_idx = DNC_SLAB_NONE;
    }
    s->active           = true;
    s->is_server        = is_server;
    s->sid              = sc->sid;
    s->last_activity_us = now_us;
    s->crypto           = *sc;
    dnc_mux_init(&s->mux);
    dnc_ackset_init(&s->rx_acks);
    dnc_srv_paths_init(&s->srv_paths);
    s->rlnc_enabled     = true;
    s->rlnc_gen_id      = 1U;
    dnc_rlnc_enc_reset(&s->rlnc_enc, 1U);
    if (cbs) s->cbs = *cbs;
    s->cb_ctx = cb_ctx;
}

void dnc_session_cancel_timers(dnc_session_t *s, dnc_wheel_t *wheel) {
    if (!s || !wheel) return;
    for (uint32_t i = 0U; i < DNC_HELD_POLL_CAP; i++) {
        if (s->held[i].active) {
            dnc_wheel_cancel(wheel, &s->held[i].timer);
            s->held[i].active = false;
        }
    }
    s->held_cnt = 0U;
}

void dnc_session_destroy(dnc_session_t *s) {
    if (!s) return;
    dnc_slab_destroy(&s->tx_slab);
    dnc_mux_destroy(&s->mux);
    dnc_session_crypto_wipe(&s->crypto);
    memset(s, 0, sizeof(*s));
}

bool dnc_session_queue_open(dnc_session_t *s, const dnc_fr_open_t *op) {
    uint32_t idx = tx_alloc(s);
    if (idx == DNC_SLAB_NONE) return false;
    dnc_tx_item_t *it = tx_item(s, idx);
    it->kind           = DNC_FR_OPEN;
    it->stream_id      = op->stream_id;
    it->status_or_atyp = (uint8_t)op->atyp;
    it->port           = op->port;
    it->len            = op->addr_len;
    memcpy(it->data, op->addr, op->addr_len);
    return ctrl_push(s, idx);
}

bool dnc_session_queue_opened(dnc_session_t *s, uint32_t stream_id, uint8_t status) {
    uint32_t idx = tx_alloc(s);
    if (idx == DNC_SLAB_NONE) return false;
    dnc_tx_item_t *it = tx_item(s, idx);
    it->kind           = DNC_FR_OPENED;
    it->stream_id      = stream_id;
    it->status_or_atyp = status;
    return ctrl_push(s, idx);
}

bool dnc_session_queue_reset(dnc_session_t *s, uint32_t stream_id, uint32_t err_code) {
    uint32_t idx = tx_alloc(s);
    if (idx == DNC_SLAB_NONE) return false;
    dnc_tx_item_t *it = tx_item(s, idx);
    it->kind      = DNC_FR_RESET;
    it->stream_id = stream_id;
    it->err_code  = err_code;
    return ctrl_push(s, idx);
}

bool dnc_session_queue_max_stream(dnc_session_t *s, uint32_t stream_id, uint64_t max_off) {
    uint32_t idx = tx_alloc(s);
    if (idx == DNC_SLAB_NONE) return false;
    dnc_tx_item_t *it = tx_item(s, idx);
    it->kind      = DNC_FR_MAX_STREAM;
    it->stream_id = stream_id;
    it->offset    = max_off;
    return ctrl_push(s, idx);
}

static void apply_ack_frame(dnc_session_t *s, const dnc_fr_ack_t *ack, uint64_t now_us) {
    for (uint32_t i = 0U; i < DNC_TX_RING_CAP; i++) {
        dnc_inflight_t *inf = &s->inflight[i];
        if (!inf->in_use) continue;
        for (uint8_t r = 0U; r < ack->range_count; r++) {
            if (inf->pn >= ack->ranges[r].start && inf->pn <= ack->ranges[r].end) {
                if (s->is_server) {
                    uint64_t rtt = (now_us > inf->sent_us) ? (now_us - inf->sent_us) : 10000ULL;
                    dnc_srv_paths_on_ack(&s->srv_paths, inf->path_id, inf->pn, rtt);
                }
                tx_free(s, inf->payload_idx);
                inf->payload_idx = DNC_SLAB_NONE;
                inf->in_use = false;
                if (s->inflight_cnt > 0U) s->inflight_cnt--;
                break;
            }
        }
    }

    if (s->is_server && s->inflight_cnt > 0U) {
        uint32_t newly_lost = 0U;
        for (uint32_t i = 0U; i < DNC_TX_RING_CAP; i++) {
            dnc_inflight_t *inf = &s->inflight[i];
            if (!inf->in_use) continue;
            if (dnc_srv_paths_is_lost(&s->srv_paths, inf->path_id, inf->pn, inf->sent_us, now_us)) {
                if (inf->payload_idx != DNC_SLAB_NONE) {
                    (void)retx_push(s, inf->payload_idx);
                    inf->payload_idx = DNC_SLAB_NONE;
                }
                inf->in_use = false;
                if (s->inflight_cnt > 0U) s->inflight_cnt--;
                newly_lost++;
            }
        }

        if (s->rlnc_enabled && newly_lost > 0U) {
            if (newly_lost >= 2U || (s->rlnc_last_loss_us > 0ULL &&
                                     now_us > s->rlnc_last_loss_us &&
                                     (now_us - s->rlnc_last_loss_us) < 400000ULL)) {
                s->rlnc_active = true;
            }
            s->rlnc_last_loss_us = now_us;
        }
    }
}

static void apply_lost_frame(dnc_session_t *s, const dnc_fr_lost_t *lost, uint64_t now_us) {
    if (s->rlnc_enabled && lost->count > 0U) {
        s->rlnc_active       = true;
        s->rlnc_last_loss_us = now_us;
    }
    for (uint8_t k = 0U; k < lost->count; k++) {
        uint64_t up_pn = lost->pns[k];
        for (uint32_t i = 0U; i < DNC_TX_RING_CAP; i++) {
            dnc_inflight_t *inf = &s->inflight[i];
            if (inf->in_use && inf->bound_up_pn == up_pn) {
                if (inf->payload_idx != DNC_SLAB_NONE) {
                    (void)retx_push(s, inf->payload_idx);
                    inf->payload_idx = DNC_SLAB_NONE;
                }
                inf->in_use = false;
                if (s->inflight_cnt > 0U) s->inflight_cnt--;
                break;
            }
        }
    }
}

static dnc_rlnc_slot_t *find_or_alloc_rlnc_slot(dnc_session_t *s, uint32_t gen_id, uint8_t k) {
    int free_idx = -1;
    int oldest_idx = 0;
    uint32_t oldest_gen = UINT32_MAX;

    for (uint32_t i = 0U; i < DNC_RLNC_DEC_SLOTS; i++) {
        if (s->rlnc_decs[i].active) {
            if (s->rlnc_decs[i].gen_id == gen_id) {
                return &s->rlnc_decs[i];
            }
            if (s->rlnc_decs[i].gen_id < oldest_gen) {
                oldest_gen = s->rlnc_decs[i].gen_id;
                oldest_idx = (int)i;
            }
        } else if (free_idx < 0) {
            free_idx = (int)i;
        }
    }

    if (s->rlnc_max_rx_gen > DNC_RLNC_DEC_SLOTS &&
        gen_id + DNC_RLNC_DEC_SLOTS <= s->rlnc_max_rx_gen) {
        return NULL;
    }

    int target = (free_idx >= 0) ? free_idx : oldest_idx;
    dnc_rlnc_slot_t *slot = &s->rlnc_decs[target];
    slot->active = true;
    slot->gen_id = gen_id;
    memset(slot->delivered_mask, 0, sizeof(slot->delivered_mask));
    dnc_rlnc_dec_reset(&slot->dec, gen_id, k);
    if (gen_id > s->rlnc_max_rx_gen) {
        s->rlnc_max_rx_gen = gen_id;
    }
    return slot;
}

static void process_incoming_frames(dnc_session_t *s, const uint8_t *buf, size_t len, uint64_t now_us) {
    size_t pos = 0U;
    dnc_frame_t fr;
    while (dnc_frame_next(buf, len, &pos, &fr) == DNC_OK) {
        switch (fr.type) {
            case DNC_FR_ACK:
                apply_ack_frame(s, &fr.u.ack, now_us);
                break;

            case DNC_FR_LOST:
                if (s->is_server) {
                    apply_lost_frame(s, &fr.u.lost, now_us);
                }
                break;

            case DNC_FR_OPEN:
                if (s->is_server) {
                    dnc_stream_t *st = dnc_mux_open(&s->mux, fr.u.open.stream_id);
                    if (st && s->cbs.on_stream_open) {
                        s->cbs.on_stream_open(s->cb_ctx, s->sid, &fr.u.open);
                    }
                }
                break;

            case DNC_FR_OPENED:
                if (!s->is_server && s->cbs.on_stream_opened) {
                    s->cbs.on_stream_opened(s->cb_ctx, s->sid, fr.u.opened.stream_id, fr.u.opened.status);
                }
                break;

            case DNC_FR_MAX_STREAM: {
                dnc_stream_t *st = dnc_mux_find(&s->mux, fr.u.max_stream.stream_id);
                if (st) {
                    dnc_stream_on_max_data(st, fr.u.max_stream.max_off);
                }
                break;
            }

            case DNC_FR_RESET:
                dnc_mux_close(&s->mux, fr.u.reset.stream_id);
                if (s->cbs.on_stream_reset) {
                    s->cbs.on_stream_reset(s->cb_ctx, s->sid, fr.u.reset.stream_id, fr.u.reset.err_code);
                }
                break;

            case DNC_FR_STREAM_BASE: {
                dnc_stream_t *st = dnc_mux_find(&s->mux, fr.u.stream.stream_id);
                if (!st && s->is_server) {
                    st = dnc_mux_open(&s->mux, fr.u.stream.stream_id);
                }
                if (st) {
                    if (dnc_stream_on_rx(st, fr.u.stream.offset, fr.u.stream.data,
                                         fr.u.stream.len, fr.u.stream.fin) == DNC_OK) {
                        if (s->cbs.on_stream_data) {
                            s->cbs.on_stream_data(s->cb_ctx, s->sid, fr.u.stream.stream_id);
                        }
                    }
                }
                break;
            }

            case DNC_FR_RLNC:
                if (!s->is_server) {
                    dnc_rlnc_slot_t *slot = find_or_alloc_rlnc_slot(s, fr.u.rlnc.gen_id, fr.u.rlnc.k);
                    if (!slot) break;
                    if ((fr.u.rlnc.seed & 0x8000U) != 0U) {
                        uint8_t idx = (uint8_t)(fr.u.rlnc.seed & 0x1FU);
                        if (idx < slot->dec.k) {
                            bool already = (slot->delivered_mask[idx >> 3] & (1U << (idx & 7U))) != 0U;
                            if (!already) {
                                slot->delivered_mask[idx >> 3] |= (uint8_t)(1U << (idx & 7U));
                                process_incoming_frames(s, fr.u.rlnc.data, fr.u.rlnc.len, now_us);
                            }
                            if (dnc_rlnc_dec_add_systematic(&slot->dec, idx,
                                                            fr.u.rlnc.data, fr.u.rlnc.len) == DNC_OK) {
                                for (uint8_t r = 0U; r < slot->dec.k; r++) {
                                    if ((slot->delivered_mask[r >> 3] & (1U << (r & 7U))) != 0U) continue;
                                    uint8_t pkt[DNC_RLNC_MAX_SYM];
                                    size_t plen = 0U;
                                    if (dnc_rlnc_dec_get_pkt(&slot->dec, r, pkt, sizeof(pkt), &plen) == DNC_OK) {
                                        slot->delivered_mask[r >> 3] |= (uint8_t)(1U << (r & 7U));
                                        s->rlnc_repairs_solved++;
                                        process_incoming_frames(s, pkt, plen, now_us);
                                    }
                                }
                            }
                        }
                    } else if (dnc_rlnc_dec_add_coded(&slot->dec, fr.u.rlnc.seed,
                                                      fr.u.rlnc.data, fr.u.rlnc.len) == DNC_OK) {
                        for (uint8_t r = 0U; r < slot->dec.k; r++) {
                            if ((slot->delivered_mask[r >> 3] & (1U << (r & 7U))) != 0U) continue;
                            uint8_t pkt[DNC_RLNC_MAX_SYM];
                            size_t plen = 0U;
                            if (dnc_rlnc_dec_get_pkt(&slot->dec, r, pkt, sizeof(pkt), &plen) == DNC_OK) {
                                slot->delivered_mask[r >> 3] |= (uint8_t)(1U << (r & 7U));
                                s->rlnc_repairs_solved++;
                                process_incoming_frames(s, pkt, plen, now_us);
                            }
                        }
                    }
                }
                break;

            default:
                break;
        }
    }
}

static dnc_err_t encode_tx_item(const dnc_tx_item_t *it, bool is_last,
                                uint8_t *buf, size_t cap, size_t *io_pos) {
    switch (it->kind) {
        case DNC_FR_OPEN: {
            dnc_fr_open_t op;
            memset(&op, 0, sizeof(op));
            op.stream_id = it->stream_id;
            op.atyp      = (dnc_atyp_t)it->status_or_atyp;
            op.addr_len  = (uint8_t)it->len;
            memcpy(op.addr, it->data, it->len);
            op.port      = it->port;
            return dnc_put_fr_open(buf, cap, io_pos, &op);
        }
        case DNC_FR_OPENED:
            return dnc_put_fr_opened(buf, cap, io_pos, it->stream_id, it->status_or_atyp);
        case DNC_FR_RESET:
            return dnc_put_fr_reset(buf, cap, io_pos, it->stream_id, it->err_code);
        case DNC_FR_MAX_STREAM:
            return dnc_put_fr_max_stream(buf, cap, io_pos, it->stream_id, it->offset);
        case DNC_FR_STREAM_BASE: {
            dnc_fr_stream_t st = {
                .stream_id = it->stream_id,
                .offset    = it->offset,
                .data      = it->data,
                .len       = it->len,
                .fin       = it->fin
            };
            return dnc_put_fr_stream(buf, cap, io_pos, &st, is_last);
        }
        default:
            return DNC_ERR_INVAL;
    }
}

static uint16_t pick_unique_dns_id(const dnc_session_t *s, uint16_t seed) {
    uint16_t id = (seed == 0U) ? 1U : seed;
    for (uint32_t tries = 0U; tries < 1024U; tries++) {
        bool taken = false;
        for (uint32_t i = 0U; i < DNC_TX_RING_CAP; i++) {
            if (s->inflight[i].in_use && s->inflight[i].dns_id == id) {
                taken = true;
                break;
            }
        }
        if (!taken) return id;
        id = (uint16_t)((id == 0xFFFFU) ? 1U : (id + 1U));
    }
    return id;
}

static dnc_inflight_t *alloc_inflight(dnc_session_t *s) {
    for (uint32_t i = 0U; i < DNC_TX_RING_CAP; i++) {
        if (!s->inflight[i].in_use) {
            memset(&s->inflight[i], 0, sizeof(s->inflight[i]));
            s->inflight[i].in_use      = true;
            s->inflight[i].payload_idx = DNC_SLAB_NONE;
            s->inflight_cnt++;
            return &s->inflight[i];
        }
    }
    return NULL;
}

dnc_err_t dnc_session_client_build_query(dnc_session_t *s,
                                         const dnc_identity_t *id,
                                         dnc_swarm_t *sw,
                                         uint16_t dns_id,
                                         dnc_label_mode_t label_mode,
                                         uint64_t now_us,
                                         uint8_t *out_wire, size_t out_cap, size_t *out_len,
                                         uint8_t *out_path_id,
                                         bool *out_sent) {
    if (!s || !id || !sw || !out_wire || !out_len || !out_sent) return DNC_ERR_INVAL;
    *out_sent = false;
    if (s->inflight_cnt >= DNC_TX_RING_CAP - 4U) return DNC_OK;

    for (uint32_t i = 0U; i < DNC_MAX_STREAMS; i++) {
        if (s->mux.streams[i].active && s->mux.streams[i].need_max_stream_update) {
            if (dnc_session_queue_max_stream(s, s->mux.streams[i].stream_id,
                                             s->mux.streams[i].local_max_data)) {
                s->mux.streams[i].need_max_stream_update = false;
            }
        }
    }

    bool has_ctrl = (s->ctrl_head != s->ctrl_tail);
    bool has_retx = (s->retx_head != s->retx_tail);
    bool has_tx   = (dnc_mux_pending_tx_bytes(&s->mux) > 0U);
    bool has_lost = (s->pending_lost_cnt > 0U);

    bool has_ack  = dnc_ackset_ready(&s->rx_acks, now_us);

    uint32_t want_polls = 0U;
    if (s->remote_backlog > 0U) {
        want_polls = (uint32_t)s->remote_backlog + 24U;
        if (want_polls > 384U) want_polls = 384U;
    } else if (s->mux.active_count > 0U) {
        bool recent_req = (s->last_tx_us > 0ULL && now_us >= s->last_tx_us &&
                           (now_us - s->last_tx_us) < 2000000ULL);
        want_polls = recent_req ? 8U : 1U;
    }
    bool need_poll = (s->inflight_polls < want_polls);

    bool ack_alone_ready = (has_ack && (now_us > s->rx_acks.last_sent_us &&
                                        (now_us - s->rx_acks.last_sent_us) >= 40000ULL));
    if (!has_ctrl && !has_retx && !has_tx && !has_lost && !ack_alone_ready && !need_poll) {
        return DNC_OK;
    }

    dnc_intent_t intent = DNC_INTENT_DOWNLOAD;
    if (has_ctrl || has_lost) {
        intent = DNC_INTENT_EXPRESS;
    } else if (has_retx || has_tx) {
        intent = DNC_INTENT_UPLOAD;
    } else if (has_ack && s->remote_backlog == 0U) {
        intent = DNC_INTENT_EXPRESS;
    }

    uint8_t pid = 0U, zid = 0U;
    if (dnc_swarm_pick(sw, intent, now_us, &pid, &zid) != DNC_OK) {
        return DNC_OK;
    }

    const dnc_path_t *path = &sw->paths[pid];
    const char *zone = sw->zones[zid];
    size_t max_raw = dnc_dns_max_up_payload(path->max_qname_chars, zone, path->qname_enc, label_mode);
    size_t crypto_ov = (size_t)s->crypto.tag_len + DNC_MASKED_UP_HDR_LEN;
    if (max_raw <= crypto_ov + 2U) return DNC_ERR_OVERFLOW;
    size_t plain_cap = max_raw - crypto_ov;

    uint8_t plain[256];
    if (plain_cap > sizeof(plain)) plain_cap = sizeof(plain);
    size_t pos = 0U;

    bool is_pure_poll = (!has_ctrl && !has_retx && !has_tx && !has_lost);
    uint8_t hold_cls = 0U;
    if (is_pure_poll) {
        hold_cls = (s->remote_backlog > 0U) ? 1U : 3U;
    }

    uint16_t ask_down = (intent == DNC_INTENT_UPLOAD && !need_poll && sw->active_count >= 3U)
                        ? DNC_MIN_DNS_SIZE
                        : path->max_down_bytes;
    plain[pos++] = dnc_pack_up_ctrl(hold_cls, ask_down);

    if (has_ack) {
        dnc_fr_ack_t ack_fr;
        if (dnc_ackset_build(&s->rx_acks, now_us, &ack_fr)) {
            (void)dnc_put_fr_ack(plain, plain_cap, &pos, &ack_fr);
        }
    }
    if (has_lost) {
        dnc_fr_lost_t lfr;
        lfr.count = s->pending_lost_cnt;
        memcpy(lfr.pns, s->pending_lost, (size_t)lfr.count * sizeof(uint64_t));
        if (dnc_put_fr_lost(plain, plain_cap, &pos, &lfr) == DNC_OK) {
            s->pending_lost_cnt = 0U;
        }
    }

    uint32_t saved_idx = DNC_SLAB_NONE;
    uint16_t up_payload_len = 0U;

    if (has_ctrl) {
        uint32_t idx = DNC_SLAB_NONE;
        if (ctrl_pop(s, &idx)) {
            const dnc_tx_item_t *it = tx_item(s, idx);
            if (encode_tx_item(it, true, plain, plain_cap, &pos) == DNC_OK) {
                saved_idx      = idx;
                up_payload_len = it->len;
                if (it->kind == DNC_FR_OPEN) s->last_tx_us = now_us;
            } else {
                (void)ctrl_push(s, idx);
            }
        }
    }

    if (saved_idx == DNC_SLAB_NONE && has_retx) {
        uint32_t idx = DNC_SLAB_NONE;
        if (retx_pop(s, &idx)) {
            dnc_tx_item_t *it = tx_item(s, idx);
            if (it->kind == DNC_FR_STREAM_BASE && pos + 10U < plain_cap) {
                size_t avail = plain_cap - pos - 8U;
                if (it->len > avail && avail >= 4U) {
                    uint32_t tail_idx = tx_alloc(s);
                    if (tail_idx != DNC_SLAB_NONE) {
                        dnc_tx_item_t *tail = tx_item(s, tail_idx);
                        tail->kind      = DNC_FR_STREAM_BASE;
                        tail->stream_id = it->stream_id;
                        tail->offset    = it->offset + avail;
                        tail->fin       = it->fin;
                        tail->len       = (uint16_t)(it->len - avail);
                        memcpy(tail->data, it->data + avail, tail->len);
                        if (retx_push(s, tail_idx)) {
                            it->len = (uint16_t)avail;
                            it->fin = false;
                        }
                    }
                }
            }
            if (encode_tx_item(it, true, plain, plain_cap, &pos) == DNC_OK) {
                saved_idx      = idx;
                up_payload_len = it->len;
            } else {
                (void)retx_push(s, idx);
            }
        }
    } else if (saved_idx == DNC_SLAB_NONE && has_tx && pos + 20U < plain_cap) {
        size_t avail = plain_cap - pos - 16U;
        if (avail > 256U) avail = 256U;
        uint32_t idx = tx_alloc(s);
        if (idx != DNC_SLAB_NONE) {
            dnc_tx_item_t *it = tx_item(s, idx);
            uint32_t sid_s = 0U; uint64_t off_s = 0ULL; size_t dlen_s = 0U;
            bool fin_s = false, inter_s = false;
            if (dnc_mux_pop_tx(&s->mux, avail, &sid_s, &off_s, it->data, &dlen_s, &fin_s, &inter_s)) {
                it->kind      = DNC_FR_STREAM_BASE;
                it->stream_id = sid_s;
                it->offset    = off_s;
                it->fin       = fin_s;
                it->len       = (uint16_t)dlen_s;

                dnc_fr_stream_t sfr = {
                    .stream_id = sid_s, .offset = off_s, .data = it->data, .len = dlen_s,
                    .fin = fin_s
                };
                if (dnc_put_fr_stream(plain, plain_cap, &pos, &sfr, true) == DNC_OK) {
                    saved_idx      = idx;
                    up_payload_len = it->len;
                    s->last_tx_us  = now_us;
                } else {
                    (void)retx_push(s, idx);
                }
            } else {
                tx_free(s, idx);
            }
        }
    }

    while (pos < 4U && pos < plain_cap) {
        plain[pos++] = DNC_FR_PAD;
    }

    uint8_t sealed[300];
    size_t slen = 0U;
    uint64_t up_pn = 0ULL;
    uint8_t flags = (uint8_t)((is_pure_poll ? 1U : 0U) |
                              ((path->carrier == DNC_CARRIER_TXT_ASCII) ? 2U : 0U));
    dnc_err_t err = dnc_seal_upstream(id, &s->crypto, pid, flags, plain, pos,
                                      sealed, sizeof(sealed), &slen, &up_pn);
    if (err != DNC_OK) {
        tx_free(s, saved_idx);
        return err;
    }

    dns_id = pick_unique_dns_id(s, dns_id);

    uint16_t qtype = (path->carrier == DNC_CARRIER_AAAA) ? DNC_RR_AAAA :
                     (path->carrier == DNC_CARRIER_A)    ? DNC_RR_A    : DNC_RR_TXT;
    uint16_t edns  = (path->max_down_bytes > DNC_MIN_DNS_SIZE) ? path->max_down_bytes : 0U;
    err = dnc_dns_build_query(dns_id, zone, qtype, path->qname_enc, label_mode,
                              edns, sealed, slen, out_wire, out_cap, out_len);
    if (err != DNC_OK) {
        tx_free(s, saved_idx);
        return err;
    }

    dnc_inflight_t *inf = alloc_inflight(s);
    if (inf) {
        uint64_t hold_extra = (hold_cls == 1U) ? 200000ULL :
                              (hold_cls == 2U) ? 1500000ULL :
                              (hold_cls == 3U) ? 2500000ULL : 0ULL;
        uint64_t rto_us = dnc_cc_rto_us(&path->cc);

        if (path->ep.is_tcp && rto_us < 4000000ULL) {
            rto_us = 4000000ULL;
        }
        inf->pn             = up_pn;
        inf->dns_id         = dns_id;
        inf->path_id        = pid;
        inf->zone_idx       = zid;
        inf->sent_us        = now_us;
        inf->deadline_us    = now_us + rto_us + hold_extra;
        inf->is_poll        = is_pure_poll;
        inf->is_express     = (intent == DNC_INTENT_EXPRESS);
        inf->max_down_bytes = ask_down;
        inf->up_bytes       = up_payload_len;
        inf->payload_idx    = saved_idx;
        if (is_pure_poll) s->inflight_polls++;
    } else {
        tx_free(s, saved_idx);
    }

    dnc_swarm_on_send(sw, pid, now_us, (uint8_t)(dns_id & 0xFFU));
    if (out_path_id) *out_path_id = pid;
    *out_sent = true;
    return DNC_OK;
}

dnc_err_t dnc_session_client_on_answer(dnc_session_t *s,
                                       dnc_swarm_t *sw,
                                       const uint8_t *wire, size_t wire_len,
                                       uint64_t now_us) {
    if (!s || !sw || !wire || wire_len < DNC_DNS_HDR_LEN) return DNC_ERR_SHORT;
    uint16_t rx_id = dnc_get_be16(wire);

    dnc_err_t last_err = DNC_ERR_NOTFOUND;
    dnc_inflight_t *match = NULL;
    uint8_t plain[DNC_MAX_DNS_TCP_MSG];
    size_t plain_len = 0U;
    uint64_t down_pn = 0ULL;
    uint8_t held_10ms = 0U, backlog = 0U;

    for (uint32_t i = 0U; i < DNC_TX_RING_CAP; i++) {
        dnc_inflight_t *cand = &s->inflight[i];
        if (!cand->in_use || cand->dns_id != rx_id) continue;

        dnc_path_t *path = &sw->paths[cand->path_id];
        dnc_dns_response_t rmeta;
        uint8_t raw[DNC_MAX_DNS_TCP_MSG];
        size_t raw_len = 0U;
        dnc_err_t err = dnc_dns_parse_answer(wire, wire_len, path->carrier, &rmeta,
                                             raw, sizeof(raw), &raw_len);
        if (err != DNC_OK) {
            last_err = err;
            continue;
        }
        if (rmeta.tc) {
            if (path->max_down_bytes > DNC_MIN_DNS_SIZE) {
                path->max_down_bytes = DNC_MIN_DNS_SIZE;
            }
            last_err = DNC_ERR_DNS;
            continue;
        }
        if (rmeta.rcode != DNC_RCODE_NOERROR || raw_len == 0U) {
            last_err = DNC_ERR_AUTH;
            continue;
        }

        err = dnc_open_downstream(&s->crypto, cand->pn, raw, raw_len,
                                  plain, sizeof(plain), &plain_len,
                                  &down_pn, &held_10ms, &backlog);
        if (err == DNC_OK) {
            match = cand;
            break;
        }
        last_err = err;
    }
    if (!match) return last_err;

    /* Subtract server hold time from gross RTT so long-polling does not skew srtt. */
    uint64_t gross_rtt = (now_us > match->sent_us) ? (now_us - match->sent_us) : 1000ULL;
    uint64_t held_us   = (uint64_t)held_10ms * 10000ULL;
    uint64_t net_rtt   = (gross_rtt > held_us + 1000ULL) ? (gross_rtt - held_us) : 1000ULL;
    bool active_traffic = (!match->is_poll || plain_len > 2U || backlog > 0U);

    dnc_swarm_on_ack(sw, match->path_id, match->zone_idx, net_rtt,
                     match->up_bytes, plain_len, now_us, active_traffic);

    if (down_pn >= s->max_backlog_pn) {
        s->max_backlog_pn = down_pn;
        s->remote_backlog = backlog;
    }

    dnc_ackset_add(&s->rx_acks, down_pn);

    tx_free(s, match->payload_idx);
    match->payload_idx = DNC_SLAB_NONE;
    if (match->is_poll && s->inflight_polls > 0U) s->inflight_polls--;
    match->in_use = false;
    if (s->inflight_cnt > 0U) s->inflight_cnt--;
    s->last_activity_us = now_us;

    if (plain_len > 0U) {
        process_incoming_frames(s, plain, plain_len, now_us);
    }
    return DNC_OK;
}

uint32_t dnc_session_client_tick(dnc_session_t *s, dnc_swarm_t *sw, uint64_t now_us) {
    if (!s || !sw) return 0U;
    uint32_t expired = 0U;
    for (uint32_t i = 0U; i < DNC_TX_RING_CAP; i++) {
        dnc_inflight_t *inf = &s->inflight[i];
        if (!inf->in_use || now_us < inf->deadline_us) continue;

        expired++;
        bool large = (inf->max_down_bytes > DNC_MIN_DNS_SIZE);
        dnc_swarm_on_loss(sw, inf->path_id, inf->zone_idx, large, now_us);

        if (s->pending_lost_cnt < DNC_MAX_LOST_PNS) {
            s->pending_lost[s->pending_lost_cnt++] = inf->pn;
        }

        if (inf->payload_idx != DNC_SLAB_NONE) {
            (void)retx_push(s, inf->payload_idx);
            inf->payload_idx = DNC_SLAB_NONE;
        }

        if (inf->is_poll && s->inflight_polls > 0U) s->inflight_polls--;
        inf->in_use = false;
        if (s->inflight_cnt > 0U) s->inflight_cnt--;
    }
    return expired;
}

static uint8_t compute_server_backlog(const dnc_session_t *s) {
    size_t pending = dnc_mux_pending_tx_bytes(&s->mux) + retx_pending_bytes(s);
    if (pending == 0U && s->ctrl_head == s->ctrl_tail) return 0U;
    size_t pkts = (pending + 999U) / 1000U;
    if (pkts == 0U) pkts = 1U;
    if (pkts > 255U) pkts = 255U;
    return (uint8_t)pkts;
}

static bool server_has_outbound_data(const dnc_session_t *s) {
    return (s->ctrl_head != s->ctrl_tail) ||
           (s->retx_head != s->retx_tail) ||
           (s->rlnc_parity_rem > 0U && s->rlnc_enc.k >= 2U) ||
           (dnc_mux_pending_tx_bytes(&s->mux) > 0U);
}

static dnc_err_t server_emit_reply(dnc_session_t *s,
                                   const dnc_held_poll_t *hp,
                                   uint64_t now_us) {
    size_t max_raw = dnc_dns_max_down_payload(hp->max_down_bytes, hp->q.question_wire_len,
                                              hp->carrier, hp->q.has_opt);
    size_t crypto_ov = (size_t)s->crypto.tag_len + DNC_MASKED_DOWN_HDR_LEN;
    if (max_raw <= crypto_ov + 2U) return DNC_ERR_OVERFLOW;
    size_t plain_cap = max_raw - crypto_ov;
    if (plain_cap > 8192U) plain_cap = 8192U;

    uint8_t plain[8192];
    size_t pos = 0U;

    if (s->rlnc_active && (now_us - s->rlnc_last_loss_us) > 3000000ULL && s->rlnc_parity_rem == 0U) {
        s->rlnc_active = false;
        dnc_rlnc_enc_reset(&s->rlnc_enc, ++s->rlnc_gen_id);
    }

    for (uint32_t i = 0U; i < DNC_MAX_STREAMS; i++) {
        if (s->mux.streams[i].active && s->mux.streams[i].need_max_stream_update) {
            if (dnc_session_queue_max_stream(s, s->mux.streams[i].stream_id,
                                             s->mux.streams[i].local_max_data)) {
                s->mux.streams[i].need_max_stream_update = false;
            }
        }
    }

    uint32_t saved_idx = DNC_SLAB_NONE;
    if (s->ctrl_head != s->ctrl_tail && pos + 32U < plain_cap) {
        uint32_t idx = DNC_SLAB_NONE;
        if (ctrl_pop(s, &idx)) {
            if (encode_tx_item(tx_item(s, idx), false, plain, plain_cap, &pos) == DNC_OK) {
                saved_idx = idx;
            } else {
                (void)ctrl_push(s, idx);
            }
        }
    }

    bool emitted_rlnc_repair = false;
    if (saved_idx == DNC_SLAB_NONE && s->rlnc_parity_rem > 0U && s->rlnc_enc.k >= 2U &&
        pos + (size_t)s->rlnc_enc.max_sym_len + 12U <= plain_cap) {
        uint16_t seed = 0U;
        uint8_t coded[DNC_RLNC_MAX_SYM];
        size_t clen = 0U;
        if (dnc_rlnc_enc_make_coded(&s->rlnc_enc, &seed, coded, sizeof(coded), &clen) == DNC_OK) {
            dnc_fr_rlnc_t rfr = {
                .gen_id = s->rlnc_enc.gen_id, .k = s->rlnc_enc.k,
                .seed = seed, .data = coded, .len = clen
            };
            if (dnc_put_fr_rlnc(plain, plain_cap, &pos, &rfr, true) == DNC_OK) {
                s->rlnc_repairs_sent++;
                s->rlnc_parity_rem--;
                emitted_rlnc_repair = true;
                if (s->rlnc_parity_rem == 0U) {
                    dnc_rlnc_enc_reset(&s->rlnc_enc, ++s->rlnc_gen_id);
                }
            }
        }
    }

    bool allow_retx_on_this_path = true;
    if (saved_idx == DNC_SLAB_NONE && s->retx_head != s->retx_tail && hp->path_id < DNC_MAX_PATHS) {
        const dnc_srv_path_state_t *curp = &s->srv_paths.paths[hp->path_id];
        uint64_t cur_rtt = curp->has_rtt ? curp->srtt_us : 250000ULL;
        for (uint8_t k = 0U; k < DNC_MAX_PATHS; k++) {
            if (k != hp->path_id && s->srv_paths.paths[k].has_rtt &&
                s->srv_paths.paths[k].srtt_us * 2ULL < cur_rtt) {
                allow_retx_on_this_path = false;
                break;
            }
        }
    }

    if (saved_idx == DNC_SLAB_NONE && !emitted_rlnc_repair && allow_retx_on_this_path &&
        s->retx_head != s->retx_tail && pos + 16U < plain_cap) {
        uint32_t idx = DNC_SLAB_NONE;
        if (retx_pop(s, &idx)) {
            dnc_tx_item_t *it = tx_item(s, idx);
            if (it->kind == DNC_FR_STREAM_BASE) {
                size_t avail = plain_cap - pos - 10U;
                if (it->len > avail && avail >= 8U) {
                    uint32_t tail_idx = tx_alloc(s);
                    if (tail_idx != DNC_SLAB_NONE) {
                        dnc_tx_item_t *tail = tx_item(s, tail_idx);
                        tail->kind      = DNC_FR_STREAM_BASE;
                        tail->stream_id = it->stream_id;
                        tail->offset    = it->offset + avail;
                        tail->fin       = it->fin;
                        tail->len       = (uint16_t)(it->len - avail);
                        memcpy(tail->data, it->data + avail, tail->len);
                        if (retx_push(s, tail_idx)) {
                            it->len = (uint16_t)avail;
                            it->fin = false;
                        }
                    }
                }
            }
            if (encode_tx_item(it, true, plain, plain_cap, &pos) == DNC_OK) {
                saved_idx = idx;
            } else {
                (void)retx_push(s, idx);
            }
        }
    } else if (saved_idx == DNC_SLAB_NONE && !emitted_rlnc_repair &&
               dnc_mux_pending_tx_bytes(&s->mux) > 0U && pos + 28U < plain_cap) {
        bool use_rlnc = (s->rlnc_active && s->rlnc_enc.k < 8U && s->rlnc_parity_rem == 0U &&
                         plain_cap >= 1024U && plain_cap <= 1600U);

        size_t avail = plain_cap - pos - 24U;
        if (avail > DNC_MAX_PKT_PLAIN) avail = DNC_MAX_PKT_PLAIN;
        if (use_rlnc && avail > 1080U) avail = 1080U;
        if (avail >= 8U) {
            uint32_t idx = tx_alloc(s);
            if (idx != DNC_SLAB_NONE) {
                dnc_tx_item_t *it = tx_item(s, idx);
                uint32_t sid_s = 0U; uint64_t off_s = 0ULL; size_t dlen_s = 0U;
                bool fin_s = false, inter_s = false;
                if (dnc_mux_pop_tx(&s->mux, avail, &sid_s, &off_s, it->data, &dlen_s, &fin_s, &inter_s)) {
                    it->kind      = DNC_FR_STREAM_BASE;
                    it->stream_id = sid_s;
                    it->offset    = off_s;
                    it->fin       = fin_s;
                    it->len       = (uint16_t)dlen_s;

                    dnc_fr_stream_t sfr = {
                        .stream_id = sid_s, .offset = off_s, .data = it->data, .len = dlen_s,
                        .fin = fin_s
                    };

                    bool encoded_ok = false;
                    if (use_rlnc) {
                        uint8_t inner[1160];
                        size_t inner_len = 0U;
                        if (dnc_put_fr_stream(inner, sizeof(inner), &inner_len, &sfr, true) == DNC_OK) {
                            uint8_t sidx = 0U;
                            if (dnc_rlnc_enc_add_src(&s->rlnc_enc, inner, inner_len, &sidx) == DNC_OK) {
                                dnc_fr_rlnc_t rfr = {
                                    .gen_id = s->rlnc_enc.gen_id, .k = 8U,
                                    .seed = (uint16_t)(0x8000U | sidx),
                                    .data = inner, .len = inner_len
                                };
                                if (dnc_put_fr_rlnc(plain, plain_cap, &pos, &rfr, true) == DNC_OK) {
                                    encoded_ok = true;
                                    saved_idx  = idx;
                                    if (s->rlnc_enc.k >= 8U) {
                                        s->rlnc_parity_rem = 1U;
                                    }
                                }
                            }
                        }
                    } else if (dnc_put_fr_stream(plain, plain_cap, &pos, &sfr, true) == DNC_OK) {
                        encoded_ok = true;
                        saved_idx  = idx;
                    }

                    if (!encoded_ok) {
                        (void)retx_push(s, idx);
                    }
                } else {
                    tx_free(s, idx);
                }
            }
        }
    }

    uint64_t held_us = (now_us > hp->arrived_us) ? (now_us - hp->arrived_us) : 0ULL;
    uint8_t held_10ms = (uint8_t)((held_us / 10000ULL > 255ULL) ? 255ULL : (held_us / 10000ULL));
    uint8_t backlog   = compute_server_backlog(s);

    uint8_t sealed[8256];
    size_t slen = 0U;
    uint64_t down_pn = 0ULL;
    dnc_err_t err = dnc_seal_downstream(&s->crypto, hp->up_pn, held_10ms, backlog,
                                        plain, pos, sealed, sizeof(sealed), &slen, &down_pn);
    if (err != DNC_OK) {
        tx_free(s, saved_idx);
        return err;
    }

    if (saved_idx != DNC_SLAB_NONE) {
        dnc_inflight_t *inf = alloc_inflight(s);
        if (inf) {
            inf->pn          = down_pn;
            inf->bound_up_pn = hp->up_pn;
            inf->path_id     = hp->path_id;
            inf->sent_us     = now_us;
            inf->payload_idx = saved_idx;
        } else {
            tx_free(s, saved_idx);
        }
    }

    uint8_t ans_wire[DNC_MAX_DNS_TCP_MSG];
    size_t alen = 0U;
    err = dnc_dns_build_answer(hp->req_wire, hp->req_len, &hp->q, hp->carrier,
                               30U, DNC_DEFAULT_EDNS_SIZE,
                               sealed, slen, ans_wire, sizeof(ans_wire), &alen);
    if (err != DNC_OK) return err;

    if (s->cbs.on_send_dns_reply) {
        s->cbs.on_send_dns_reply(s->cb_ctx, &hp->peer, hp->tcp_fd, ans_wire, alen);
    }
    return DNC_OK;
}

dnc_err_t dnc_session_server_on_query(dnc_session_t *s,
                                      const dnc_wire_route_t *route,
                                      const dnc_dns_query_t *q,
                                      const uint8_t *req_wire, size_t req_len,
                                      const uint8_t *raw_pkt, size_t raw_len,
                                      const dnc_sockaddr_t *peer, int tcp_fd,
                                      dnc_wheel_t *wheel,
                                      uint64_t now_us) {
    if (!s || !route || !q || !req_wire || !raw_pkt || !peer) return DNC_ERR_INVAL;

    uint8_t plain[512];
    size_t plain_len = 0U;
    uint64_t up_pn = 0ULL;
    uint8_t path_id = 0U, flags = 0U;
    dnc_err_t err = dnc_open_upstream(&s->crypto, route, raw_pkt, raw_len,
                                      plain, sizeof(plain), &plain_len,
                                      &up_pn, &path_id, &flags);
    if (err != DNC_OK) return err;

    s->last_activity_us = now_us;
    if (plain_len < 1U) return DNC_ERR_PROTO;

    uint8_t hold_cls = 0U;
    uint16_t max_down = DNC_DEFAULT_EDNS_SIZE;
    dnc_unpack_up_ctrl(plain[0], &hold_cls, &max_down);

    if (tcp_fd < 0) {
        uint16_t eff_edns = (q->has_opt && q->edns_udp_size >= DNC_MIN_DNS_SIZE)
                            ? q->edns_udp_size : DNC_MIN_DNS_SIZE;
        if (max_down > eff_edns) max_down = eff_edns;
    }

    if (plain_len > 1U) {
        process_incoming_frames(s, plain + 1U, plain_len - 1U, now_us);
    }

    dnc_carrier_t carrier = (q->qtype == DNC_RR_AAAA) ? DNC_CARRIER_AAAA :
                            (q->qtype == DNC_RR_A)    ? DNC_CARRIER_A    :
                            ((flags & 2U) ? DNC_CARRIER_TXT_ASCII : DNC_CARRIER_TXT_BIN);

    dnc_held_poll_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.owner          = s;
    tmp.up_pn          = up_pn;
    tmp.path_id        = path_id;
    tmp.carrier        = carrier;
    tmp.max_down_bytes = max_down;
    tmp.arrived_us     = now_us;
    tmp.peer           = *peer;
    tmp.tcp_fd         = tcp_fd;
    tmp.req_len        = (req_len <= sizeof(tmp.req_wire)) ? req_len : sizeof(tmp.req_wire);
    memcpy(tmp.req_wire, req_wire, tmp.req_len);
    tmp.q              = *q;

    if (hold_cls == 0U || server_has_outbound_data(s)) {
        return server_emit_reply(s, &tmp, now_us);
    }

    uint64_t hold_us = (hold_cls == 1U) ? 450000ULL :
                       (hold_cls == 2U) ? 1400000ULL : 2400000ULL;

    int free_slot = -1;
    int oldest_slot = 0;
    uint64_t oldest_ts = UINT64_MAX;
    for (uint32_t i = 0U; i < DNC_HELD_POLL_CAP; i++) {
        if (!s->held[i].active) {
            free_slot = (int)i;
            break;
        }
        if (s->held[i].arrived_us < oldest_ts) {
            oldest_ts   = s->held[i].arrived_us;
            oldest_slot = (int)i;
        }
    }
    if (free_slot < 0) {
        if (wheel) dnc_wheel_cancel(wheel, &s->held[oldest_slot].timer);
        server_emit_reply(s, &s->held[oldest_slot], now_us);
        s->held[oldest_slot].active = false;
        s->held_cnt--;
        free_slot = oldest_slot;
    }

    dnc_held_poll_t *slot = &s->held[free_slot];
    *slot               = tmp;
    slot->active        = true;
    slot->hold_until_us = now_us + hold_us;
    s->held_cnt++;
    if (wheel) {
        slot->timer.user_data = slot;
        dnc_wheel_schedule(wheel, &slot->timer, slot->hold_until_us / 1000ULL);
    }
    return DNC_OK;
}

uint32_t dnc_session_server_flush_held(dnc_session_t *s, dnc_wheel_t *wheel, uint64_t now_us) {
    if (!s || s->held_cnt == 0U) return 0U;
    uint32_t flushed = 0U;

    while (s->held_cnt > 0U && server_has_outbound_data(s)) {
        bool urgent = (s->retx_head != s->retx_tail || s->ctrl_head != s->ctrl_tail);
        int best = -1;
        uint16_t best_cap = 0U;
        uint64_t best_rtt = UINT64_MAX;
        for (uint32_t i = 0U; i < DNC_HELD_POLL_CAP; i++) {
            if (!s->held[i].active) continue;
            uint8_t pid = s->held[i].path_id;
            uint64_t prtt = (pid < DNC_MAX_PATHS && s->srv_paths.paths[pid].has_rtt)
                            ? s->srv_paths.paths[pid].srtt_us : 200000ULL;
            if (urgent) {
                if (best < 0 || prtt < best_rtt) {
                    best_rtt = prtt;
                    best     = (int)i;
                }
            } else if (s->held[i].max_down_bytes > best_cap ||
                       (s->held[i].max_down_bytes == best_cap && prtt < best_rtt)) {
                best_cap = s->held[i].max_down_bytes;
                best_rtt = prtt;
                best     = (int)i;
            }
        }
        if (best < 0) break;

        if (wheel) dnc_wheel_cancel(wheel, &s->held[best].timer);
        server_emit_reply(s, &s->held[best], now_us);
        s->held[best].active = false;
        s->held_cnt--;
        flushed++;
    }
    return flushed;
}

/* Invoked by the server timing wheel when a held poll expires without outbound data. */
void dnc_session_on_held_timeout(dnc_timer_t *timer, void *ctx) {
    if (!timer || !timer->user_data) return;
    dnc_held_poll_t *hp = (dnc_held_poll_t *)timer->user_data;
    dnc_session_t *s = hp->owner;
    if (!s || !s->active || !hp->active) return;
    uint64_t now_us = ctx ? *(const uint64_t *)ctx : dnc_now_us();
    server_emit_reply(s, hp, now_us);
    hp->active = false;
    if (s->held_cnt > 0U) s->held_cnt--;
}

uint32_t dnc_session_server_tick(dnc_session_t *s, dnc_wheel_t *wheel, uint64_t now_us) {
    if (!s) return 0U;
    uint32_t actions = 0U;

    for (uint32_t i = 0U; i < DNC_TX_RING_CAP; i++) {
        dnc_inflight_t *inf = &s->inflight[i];
        if (!inf->in_use) continue;
        if (dnc_srv_paths_is_lost(&s->srv_paths, inf->path_id, inf->pn, inf->sent_us, now_us)) {
            if (s->rlnc_enabled) {
                s->rlnc_active       = true;
                s->rlnc_last_loss_us = now_us;
            }
            if (inf->payload_idx != DNC_SLAB_NONE) {
                (void)retx_push(s, inf->payload_idx);
                inf->payload_idx = DNC_SLAB_NONE;
            }
            inf->in_use = false;
            if (s->inflight_cnt > 0U) s->inflight_cnt--;
            actions++;
        }
    }

    actions += dnc_session_server_flush_held(s, wheel, now_us);

    if (!wheel) {
        for (uint32_t i = 0U; i < DNC_HELD_POLL_CAP; i++) {
            if (s->held[i].active && now_us >= s->held[i].hold_until_us) {
                server_emit_reply(s, &s->held[i], now_us);
                s->held[i].active = false;
                s->held_cnt--;
                actions++;
            }
        }
    }
    return actions;
}
