#include "core/dnc_swarm.h"
#include <string.h>

static bool ep_equal(const dnc_endpoint_t *a, const dnc_endpoint_t *b) {
    if (a->ip_ver != b->ip_ver || a->port != b->port || a->is_tcp != b->is_tcp) {
        return false;
    }
    size_t n = (a->ip_ver == 6U) ? 16U : 4U;
    return memcmp(a->ip, b->ip, n) == 0;
}

static dnc_path_role_t classify_role(const dnc_endpoint_t *ep,
                                     uint64_t rtt_us,
                                     uint16_t max_qname,
                                     uint16_t max_down) {
    if (ep->is_tcp && max_down >= 2048U) {
        return DNC_ROLE_MEGA_TCP;
    }
    if (rtt_us <= 45000ULL) {
        return DNC_ROLE_EXPRESS;
    }
    if (max_qname <= 120U && max_down >= 1024U) {
        return DNC_ROLE_DOWNLOAD;
    }
    if (max_qname >= 220U && max_down <= 600U) {
        return DNC_ROLE_UPLOAD;
    }
    return DNC_ROLE_BALANCED;
}

static int8_t find_or_create_cluster(dnc_swarm_t *sw, uint32_t cluster_id) {
    for (uint8_t i = 0U; i < sw->cluster_count; i++) {
        if (sw->clusters[i].active && sw->clusters[i].cluster_id == cluster_id) {
            return (int8_t)i;
        }
    }
    if (sw->cluster_count >= DNC_SWARM_MAX_CLUSTERS) {
        return -1;
    }
    uint8_t slot = sw->cluster_count++;
    dnc_cluster_cc_init(&sw->clusters[slot], cluster_id, 1200.0);
    return (int8_t)slot;
}

static void add_to_bench(dnc_swarm_t *sw,
                         const dnc_endpoint_t *ep,
                         uint32_t cluster_id,
                         uint64_t rtt_us,
                         uint16_t max_qname,
                         uint16_t max_down,
                         dnc_qname_enc_t enc,
                         dnc_carrier_t carrier,
                         uint64_t now_us) {
    int free_slot = -1;
    int worst_slot = 0;
    uint64_t worst_rtt = 0ULL;

    for (uint8_t i = 0U; i < DNC_SWARM_BENCH_CAP; i++) {
        if (sw->bench[i].occupied) {
            if (ep_equal(&sw->bench[i].ep, ep)) {
                sw->bench[i].srtt_us           = rtt_us;
                sw->bench[i].max_qname_chars   = max_qname;
                sw->bench[i].max_down_bytes    = max_down;
                sw->bench[i].egress_cluster_id = cluster_id;
                sw->bench[i].last_verified_us  = now_us;
                return;
            }
            if (sw->bench[i].srtt_us > worst_rtt) {
                worst_rtt  = sw->bench[i].srtt_us;
                worst_slot = (int)i;
            }
        } else if (free_slot < 0) {
            free_slot = (int)i;
        }
    }

    int target = (free_slot >= 0) ? free_slot : worst_slot;
    if (free_slot < 0 && rtt_us >= worst_rtt) {
        return;
    }
    if (!sw->bench[target].occupied) {
        sw->bench_count++;
    }
    sw->bench[target].occupied          = true;
    sw->bench[target].ep                = *ep;
    sw->bench[target].egress_cluster_id = cluster_id;
    sw->bench[target].srtt_us           = rtt_us;
    sw->bench[target].max_qname_chars   = max_qname;
    sw->bench[target].max_down_bytes    = max_down;
    sw->bench[target].qname_enc         = enc;
    sw->bench[target].carrier           = carrier;
    sw->bench[target].last_verified_us  = now_us;
}

void dnc_swarm_init(dnc_swarm_t *sw, const char *const *zones, uint8_t num_zones) {
    if (!sw) return;
    memset(sw, 0, sizeof(*sw));
    if (zones && num_zones > 0U) {
        if (num_zones > DNC_MAX_ZONES) num_zones = DNC_MAX_ZONES;
        sw->num_zones = num_zones;
        for (uint8_t i = 0U; i < num_zones; i++) {
            sw->zones[i] = zones[i];
        }
    }
}

static void init_active_path(dnc_swarm_t *sw,
                             uint8_t pid,
                             const dnc_endpoint_t *ep,
                             uint32_t cluster_id,
                             int8_t cslot,
                             uint64_t rtt_us,
                             uint16_t max_qname,
                             uint16_t max_down,
                             dnc_qname_enc_t enc,
                             dnc_carrier_t carrier,
                             uint64_t now_us) {
    dnc_path_t *p = &sw->paths[pid];
    memset(p, 0, sizeof(*p));
    p->active            = true;
    p->path_id           = pid;
    p->ep                = *ep;
    p->egress_cluster_id = cluster_id;
    p->cluster_slot      = cslot;
    p->max_qname_chars   = max_qname;
    p->max_down_bytes    = max_down;
    p->qname_enc         = enc;
    p->carrier           = carrier;
    p->role              = classify_role(ep, rtt_us, max_qname, max_down);

    double max_qps  = ep->is_direct ? 8000.0 : (ep->is_tcp ? 2000.0 : 1200.0);
    double init_qps = ep->is_direct ? 120.0  : (ep->is_tcp ? 60.0   : 55.0);
    dnc_cc_init(&p->cc, init_qps, max_qps, now_us);
    if (cslot >= 0 && (ep->is_direct || ep->is_tcp)) {
        sw->clusters[cslot].max_cluster_qps = max_qps;
        sw->clusters[cslot].cwnd_q          = 220U;
    }

    p->cc.has_rtt    = false;
    p->cc.srtt_us    = (rtt_us > 1000ULL) ? rtt_us : 1000ULL;
    p->cc.min_rtt_us = p->cc.srtt_us;
    p->cc.rttvar_us  = p->cc.srtt_us / 2ULL;
}

dnc_err_t dnc_swarm_add_resolver(dnc_swarm_t *sw,
                                 const dnc_endpoint_t *ep,
                                 uint32_t egress_cluster_id,
                                 uint64_t rtt_us,
                                 uint16_t max_qname_chars,
                                 uint16_t max_down_bytes,
                                 dnc_qname_enc_t enc,
                                 dnc_carrier_t carrier,
                                 uint64_t now_us,
                                 int *out_path_id) {
    if (!sw || !ep) return DNC_ERR_INVAL;
    if (out_path_id) *out_path_id = -1;

    for (uint8_t i = 0U; i < DNC_MAX_PATHS; i++) {
        if (sw->paths[i].active && ep_equal(&sw->paths[i].ep, ep)) {
            if (out_path_id) *out_path_id = (int)i;
            return DNC_OK;
        }
    }
    for (uint8_t i = 0U; i < DNC_SWARM_BENCH_CAP; i++) {
        if (sw->bench[i].occupied && ep_equal(&sw->bench[i].ep, ep)) {
            sw->bench[i].last_verified_us = now_us;
            return DNC_OK;
        }
    }

    /* Multiple public resolver IPs often egress through the same recursive cluster.
     * Keep one active path per egress_cluster_id and bench duplicates for failover. */
    for (uint8_t i = 0U; i < DNC_MAX_PATHS; i++) {
        if (sw->paths[i].active && sw->paths[i].egress_cluster_id == egress_cluster_id) {
            sw->deduped_forwarders++;

            bool better = (max_down_bytes > sw->paths[i].max_down_bytes + 256U) ||
                          (rtt_us + 5000ULL < (sw->paths[i].cc.srtt_us * 4ULL) / 5ULL &&
                           max_down_bytes >= sw->paths[i].max_down_bytes);
            if (better) {
                add_to_bench(sw, &sw->paths[i].ep, sw->paths[i].egress_cluster_id,
                             sw->paths[i].cc.srtt_us, sw->paths[i].max_qname_chars,
                             sw->paths[i].max_down_bytes, sw->paths[i].qname_enc,
                             sw->paths[i].carrier, now_us);
                init_active_path(sw, i, ep, egress_cluster_id, sw->paths[i].cluster_slot,
                                 rtt_us, max_qname_chars, max_down_bytes, enc, carrier, now_us);
                if (out_path_id) *out_path_id = (int)i;
            } else {
                add_to_bench(sw, ep, egress_cluster_id, rtt_us, max_qname_chars,
                             max_down_bytes, enc, carrier, now_us);
            }
            return DNC_OK;
        }
    }

    for (uint8_t i = 0U; i < DNC_MAX_PATHS; i++) {
        if (!sw->paths[i].active) {
            int8_t cslot = find_or_create_cluster(sw, egress_cluster_id);
            init_active_path(sw, i, ep, egress_cluster_id, cslot,
                             rtt_us, max_qname_chars, max_down_bytes, enc, carrier, now_us);
            sw->active_count++;
            if (out_path_id) *out_path_id = (int)i;
            return DNC_OK;
        }
    }

    add_to_bench(sw, ep, egress_cluster_id, rtt_us, max_qname_chars,
                 max_down_bytes, enc, carrier, now_us);
    return DNC_OK;
}

static uint8_t pick_healthy_zone(dnc_swarm_t *sw, uint64_t now_us) {
    if (sw->num_zones <= 1U) return 0U;
    for (uint8_t tries = 0U; tries < sw->num_zones; tries++) {
        uint8_t z = sw->zone_rr % sw->num_zones;
        sw->zone_rr++;
        if (now_us >= sw->zone_suspend_until[z]) {
            return z;
        }
    }

    uint8_t z = sw->zone_rr % sw->num_zones;
    sw->zone_rr++;
    return z;
}

dnc_err_t dnc_swarm_pick(dnc_swarm_t *sw,
                         dnc_intent_t intent,
                         uint64_t now_us,
                         uint8_t *out_path_id,
                         uint8_t *out_zone_idx) {
    if (!sw || !out_path_id || !out_zone_idx || sw->active_count == 0U) {
        return DNC_ERR_AGAIN;
    }

    int reserved_express_id = -1;
    if (sw->active_count >= 12U && intent != DNC_INTENT_EXPRESS) {
        uint64_t best_exp_rtt = UINT64_MAX;
        for (uint8_t i = 0U; i < DNC_MAX_PATHS; i++) {
            const dnc_path_t *p = &sw->paths[i];
            if (!p->active || p->role == DNC_ROLE_MEGA_TCP) continue;
            if (p->role == DNC_ROLE_EXPRESS && p->cc.srtt_us < best_exp_rtt) {
                best_exp_rtt        = p->cc.srtt_us;
                reserved_express_id = (int)i;
            }
        }
    }

    int best_id = -1;
    double best_score = -1.0;

    for (uint8_t i = 0U; i < DNC_MAX_PATHS; i++) {
        dnc_path_t *p = &sw->paths[i];
        if (!p->active) continue;
        if (!dnc_cc_can_send(&p->cc, now_us)) continue;
        if (p->cluster_slot >= 0 &&
            !dnc_cluster_cc_can_send(&sw->clusters[p->cluster_slot], now_us)) {
            continue;
        }

        double loss = dnc_cc_loss_rate(&p->cc);
        double reliability = 1.0 - (loss > 0.90 ? 0.90 : loss);
        double rel3 = reliability * reliability * reliability;
        double rtt_ms = (double)p->cc.srtt_us * 1e-3;
        if (rtt_ms < 2.0) rtt_ms = 2.0;
        double load_factor = 1.0 + ((double)p->cc.inflight_q / (p->cc.cwnd_q + 1.0));
        double score = 0.0;

        if (intent == DNC_INTENT_EXPRESS) {
            score = (1000.0 * rel3) / (rtt_ms * load_factor);
            if (p->role == DNC_ROLE_EXPRESS) score *= 2.0;
        } else if (intent == DNC_INTENT_DOWNLOAD) {
            if ((int)i == reserved_express_id) {
                continue;
            }

            double down_eff = (double)p->max_down_bytes;
            if (p->carrier == DNC_CARRIER_TXT_ASCII) down_eff *= 0.75;
            else if (p->carrier == DNC_CARRIER_AAAA) down_eff *= 0.48;
            else if (p->carrier == DNC_CARRIER_A)    down_eff *= 0.14;
            score = (down_eff * p->cc.rate_qps * rel3) / (load_factor * (rtt_ms + 30.0));
            if (p->role == DNC_ROLE_MEGA_TCP) score *= 1.5;
            if (p->role == DNC_ROLE_DOWNLOAD) score *= 1.25;
        } else {
            if ((int)i == reserved_express_id) {
                continue;
            }
            double up_eff = (double)p->max_qname_chars *
                            ((p->qname_enc == DNC_ENC_BASE62) ? 0.72 : 0.63);
            score = (up_eff * p->cc.rate_qps * rel3) / (load_factor * (rtt_ms + 20.0));
            if (p->role == DNC_ROLE_UPLOAD) score *= 1.3;
            if (p->max_qname_chars <= 110U) score *= 0.25;
        }

        if (score > best_score) {
            best_score = score;
            best_id    = (int)i;
        }
    }

    if (best_id < 0) {
        return DNC_ERR_AGAIN;
    }

    *out_path_id  = (uint8_t)best_id;
    *out_zone_idx = pick_healthy_zone(sw, now_us);
    return DNC_OK;
}

void dnc_swarm_on_send(dnc_swarm_t *sw, uint8_t path_id, uint64_t now_us, uint8_t jitter) {
    if (!sw || path_id >= DNC_MAX_PATHS || !sw->paths[path_id].active) return;
    dnc_path_t *p = &sw->paths[path_id];
    p->queries_sent++;
    dnc_cc_on_send(&p->cc, now_us, jitter);
    if (p->cluster_slot >= 0) {
        dnc_cluster_cc_on_send(&sw->clusters[p->cluster_slot], now_us);
    }
}

void dnc_swarm_on_ack(dnc_swarm_t *sw, uint8_t path_id, uint8_t zone_idx,
                      uint64_t rtt_us, size_t up_bytes, size_t down_bytes,
                      uint64_t now_us, bool active_traffic) {
    if (!sw || path_id >= DNC_MAX_PATHS || !sw->paths[path_id].active) return;
    dnc_path_t *p = &sw->paths[path_id];
    p->queries_acked++;
    p->bytes_up   += up_bytes;
    p->bytes_down += down_bytes;
    if (down_bytes > DNC_MIN_DNS_SIZE) {
        p->large_acks++;
    }
    p->large_consec_timeouts = 0U;

    dnc_cc_on_ack(&p->cc, rtt_us, now_us, active_traffic);
    if (p->cluster_slot >= 0) {
        dnc_cluster_cc_on_ack(&sw->clusters[p->cluster_slot], now_us);
    }
    if (zone_idx < sw->num_zones) {
        sw->zone_consec_fail[zone_idx]   = 0U;
        sw->zone_suspend_until[zone_idx] = 0ULL;
    }
    p->role = classify_role(&p->ep, p->cc.srtt_us, p->max_qname_chars, p->max_down_bytes);
}

bool dnc_swarm_failover_path(dnc_swarm_t *sw, uint8_t path_id, uint64_t now_us) {
    if (!sw || path_id >= DNC_MAX_PATHS || !sw->paths[path_id].active || sw->bench_count == 0U) {
        return false;
    }

    int best_idx = -1;
    uint64_t best_score = UINT64_MAX;
    bool best_fresh_cluster = false;

    for (uint8_t i = 0U; i < DNC_SWARM_BENCH_CAP; i++) {
        if (!sw->bench[i].occupied) continue;
        bool cluster_in_use = false;
        for (uint8_t p = 0U; p < DNC_MAX_PATHS; p++) {
            if (p != path_id && sw->paths[p].active &&
                sw->paths[p].egress_cluster_id == sw->bench[i].egress_cluster_id) {
                cluster_in_use = true;
                break;
            }
        }
        bool fresh = !cluster_in_use;
        if (best_idx < 0 ||
            (fresh && !best_fresh_cluster) ||
            (fresh == best_fresh_cluster && sw->bench[i].srtt_us < best_score)) {
            best_idx           = (int)i;
            best_score         = sw->bench[i].srtt_us;
            best_fresh_cluster = fresh;
        }
    }

    if (best_idx < 0) {
        return false;
    }

    dnc_bench_entry_t b = sw->bench[best_idx];
    sw->bench[best_idx].occupied = false;
    sw->bench_count--;

    int8_t cslot = find_or_create_cluster(sw, b.egress_cluster_id);
    init_active_path(sw, path_id, &b.ep, b.egress_cluster_id, cslot,
                     b.srtt_us, b.max_qname_chars, b.max_down_bytes,
                     b.qname_enc, b.carrier, now_us);
    sw->failovers_total++;
    return true;
}

void dnc_swarm_on_loss(dnc_swarm_t *sw, uint8_t path_id, uint8_t zone_idx,
                       bool was_large_ans, uint64_t now_us) {
    if (!sw || path_id >= DNC_MAX_PATHS || !sw->paths[path_id].active) return;
    dnc_path_t *p = &sw->paths[path_id];
    p->queries_lost++;

    if (was_large_ans && !p->ep.is_tcp && p->large_acks == 0U) {
        p->large_consec_timeouts++;

        if (p->large_consec_timeouts >= 10U && p->max_down_bytes > DNC_MIN_DNS_SIZE) {
            p->max_down_bytes = (p->max_down_bytes > DNC_DEFAULT_EDNS_SIZE)
                                ? DNC_DEFAULT_EDNS_SIZE
                                : DNC_MIN_DNS_SIZE;
            p->large_consec_timeouts = 0U;
        }
    }

    dnc_cc_on_loss(&p->cc, now_us);
    if (p->cluster_slot >= 0) {
        dnc_cluster_cc_on_loss(&sw->clusters[p->cluster_slot], now_us);
    }

    if (zone_idx < sw->num_zones && sw->num_zones > 1U) {
        sw->zone_consec_fail[zone_idx]++;
        if (sw->zone_consec_fail[zone_idx] >= 8U) {
            sw->zone_suspend_until[zone_idx] = now_us + 15000000ULL;
        }
    }

    if (sw->active_count >= 2U && p->cc.loss_samples >= 16U &&
        dnc_cc_loss_rate(&p->cc) >= 0.55 && p->cc.delivered_qps < 10.0) {
        uint8_t healthy = 0U;
        for (uint8_t i = 0U; i < DNC_MAX_PATHS; i++) {
            if (i != path_id && sw->paths[i].active &&
                now_us >= sw->paths[i].cc.suspended_until_us &&
                dnc_cc_loss_rate(&sw->paths[i].cc) < 0.15) {
                healthy++;
            }
        }
        if (healthy >= 1U) {
            p->cc.suspended_until_us = now_us + 15000000ULL;
            p->cc.rate_qps = p->cc.min_qps;
        }
    }

    if (sw->active_count <= 1U) {
        p->cc.suspended_until_us = 0ULL;
    }

    if (now_us < p->cc.suspended_until_us && sw->bench_count > 0U) {
        dnc_swarm_failover_path(sw, path_id, now_us);
    }
}

double dnc_swarm_total_qps(const dnc_swarm_t *sw) {
    if (!sw) return 0.0;
    double total = 0.0;
    for (uint8_t i = 0U; i < DNC_MAX_PATHS; i++) {
        if (sw->paths[i].active) {
            total += sw->paths[i].cc.rate_qps;
        }
    }
    return total;
}

double dnc_swarm_loss_rate(const dnc_swarm_t *sw) {
    if (!sw) return 0.0;
    double sum = 0.0;
    uint32_t cnt = 0U;
    for (uint8_t i = 0U; i < DNC_MAX_PATHS; i++) {
        if (sw->paths[i].active && sw->paths[i].cc.loss_samples > 0U) {
            sum += dnc_cc_loss_rate(&sw->paths[i].cc);
            cnt++;
        }
    }
    return (cnt > 0U) ? (sum / (double)cnt) : 0.0;
}

uint64_t dnc_swarm_next_send_us(const dnc_swarm_t *sw, uint64_t now_us) {
    if (!sw) return UINT64_MAX;
    uint64_t best = UINT64_MAX;
    for (uint8_t i = 0U; i < DNC_MAX_PATHS; i++) {
        const dnc_path_t *p = &sw->paths[i];
        if (!p->active) continue;
        uint64_t w = dnc_cc_wait_us(&p->cc, now_us);
        if (p->cluster_slot >= 0) {
            uint64_t cw = dnc_cluster_cc_wait_us(&sw->clusters[p->cluster_slot], now_us);
            if (cw > w) w = cw;
        }
        if (w < best) best = w;
    }
    return best;
}

void dnc_srv_paths_init(dnc_srv_paths_t *sp) {
    if (!sp) return;
    memset(sp, 0, sizeof(*sp));
    for (uint8_t i = 0U; i < DNC_MAX_PATHS; i++) {
        sp->paths[i].srtt_us   = 150000ULL;
        sp->paths[i].rttvar_us = 75000ULL;
    }
}

void dnc_srv_paths_on_ack(dnc_srv_paths_t *sp, uint8_t path_id,
                          uint64_t down_pn, uint64_t rtt_us) {
    if (!sp || path_id >= DNC_MAX_PATHS) return;
    dnc_srv_path_state_t *ps = &sp->paths[path_id];
    if (down_pn > ps->max_acked_down_pn) {
        ps->max_acked_down_pn = down_pn;
    }
    if (rtt_us < 1000ULL) rtt_us = 1000ULL;
    if (!ps->has_rtt) {
        ps->has_rtt   = true;
        ps->srtt_us   = rtt_us;
        ps->rttvar_us = rtt_us / 2ULL;
    } else {
        uint64_t diff = (rtt_us > ps->srtt_us) ? (rtt_us - ps->srtt_us) : (ps->srtt_us - rtt_us);
        ps->rttvar_us = (3ULL * ps->rttvar_us + diff) / 4ULL;
        ps->srtt_us   = (7ULL * ps->srtt_us + rtt_us) / 8ULL;
    }
}

/* Track server-side loss per path_id so a slow resolver never triggers false
 * fast-retransmit on packets that were sent over a faster path. */
bool dnc_srv_paths_is_lost(const dnc_srv_paths_t *sp, uint8_t path_id,
                           uint64_t down_pn, uint64_t sent_us, uint64_t now_us) {
    if (!sp || path_id >= DNC_MAX_PATHS || now_us <= sent_us) return false;
    const dnc_srv_path_state_t *ps = &sp->paths[path_id];
    uint64_t age = now_us - sent_us;

    if (ps->has_rtt && down_pn < ps->max_acked_down_pn) {
        if (down_pn + 6ULL <= ps->max_acked_down_pn && age >= 35000ULL) {
            return true;
        }
        uint64_t thresh = ps->srtt_us + ps->rttvar_us + 25000ULL;
        if (thresh < 80000ULL) thresh = 80000ULL;
        if (age >= thresh) {
            return true;
        }
    }

    if (!ps->has_rtt) {
        return age >= 260000ULL;
    }
    uint64_t safety = ps->srtt_us * 2ULL + ps->rttvar_us * 4ULL;
    if (safety < 450000ULL) safety = 450000ULL;
    if (safety > 5000000ULL) safety = 5000000ULL;
    return age >= safety;
}
