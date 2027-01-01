#include "core/dnc_cc.h"
#include <string.h>

static uint32_t popcnt32(uint32_t x) {
    return (uint32_t)__builtin_popcount(x);
}

static double clamp_d(double v, double lo, double hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static uint64_t clamp_u64(uint64_t v, uint64_t lo, uint64_t hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

void dnc_cc_init(dnc_cc_t *cc, double init_qps, double max_qps, uint64_t now_us) {
    if (!cc) return;
    memset(cc, 0, sizeof(*cc));
    cc->state                 = DNC_CC_STARTUP;
    cc->srtt_us               = 120000ULL;
    cc->rttvar_us             = 60000ULL;
    cc->min_rtt_us            = 120000ULL;
    cc->min_rtt_ts_us         = now_us;
    cc->min_qps               = 4.0;
    cc->max_qps               = (max_qps >= 8.0) ? max_qps : 500.0;
    cc->rate_qps              = clamp_d(init_qps, cc->min_qps, cc->max_qps);
    cc->delivered_qps         = cc->rate_qps;
    cc->cwnd_q                = 32.0;
    cc->delivery_win_start_us = now_us;
    cc->next_send_us          = now_us;
    cc->state_ts_us           = now_us;
    cc->last_ack_us           = now_us;
}

double dnc_cc_loss_rate(const dnc_cc_t *cc) {
    if (!cc || cc->loss_samples == 0U) {
        return 0.0;
    }
    uint32_t mask = (cc->loss_samples >= 32U) ? 0xFFFFFFFFU : ((1U << cc->loss_samples) - 1U);
    uint32_t lost = popcnt32(cc->loss_window & mask);
    return (double)lost / (double)cc->loss_samples;
}

uint64_t dnc_cc_rto_us(const dnc_cc_t *cc) {
    if (!cc || !cc->has_rtt) {
        return 600000ULL;
    }
    uint64_t var = cc->rttvar_us * 4ULL;
    if (var < 100000ULL) var = 100000ULL;
    return clamp_u64(cc->srtt_us + var, 250000ULL, 5000000ULL);
}

bool dnc_cc_can_send(const dnc_cc_t *cc, uint64_t now_us) {
    if (!cc) return false;
    if (now_us < cc->suspended_until_us) return false;

    uint64_t slack = (cc->rate_qps >= 60.0) ? 1500ULL : 0ULL;
    if (now_us + slack < cc->next_send_us) return false;
    uint32_t cap = (uint32_t)cc->cwnd_q;
    if (cap < 2U) cap = 2U;
    return cc->inflight_q < cap;
}

uint64_t dnc_cc_wait_us(const dnc_cc_t *cc, uint64_t now_us) {
    if (!cc) return UINT64_MAX;
    if (now_us < cc->suspended_until_us) {
        return cc->suspended_until_us - now_us;
    }
    uint32_t cap = (uint32_t)cc->cwnd_q;
    if (cap < 2U) cap = 2U;
    if (cc->inflight_q >= cap) {
        return cc->has_rtt ? (cc->srtt_us / 2ULL + 1000ULL) : 50000ULL;
    }
    if (now_us < cc->next_send_us) {
        return cc->next_send_us - now_us;
    }
    return 0ULL;
}

void dnc_cc_on_send(dnc_cc_t *cc, uint64_t now_us, uint8_t jitter_byte) {
    if (!cc) return;
    cc->inflight_q++;
    double base_interval = 1000000.0 / clamp_d(cc->rate_qps, cc->min_qps, cc->max_qps);

    double j = 0.90 + ((double)jitter_byte / 255.0) * 0.20;
    uint64_t step_us = (uint64_t)(base_interval * j);
    if (step_us < 100ULL) step_us = 100ULL;

    if (cc->next_send_us < now_us) {
        cc->next_send_us = now_us + step_us;
    } else {
        cc->next_send_us += step_us;
    }
}

static void update_cwnd_from_rate(dnc_cc_t *cc) {
    double rtt_sec = (double)cc->srtt_us * 1e-6;
    if (rtt_sec < 0.015) rtt_sec = 0.015;
    double target = cc->rate_qps * rtt_sec * 1.5 + 4.0;
    cc->cwnd_q = clamp_d(target, 4.0, 192.0);
}

void dnc_cc_on_ack(dnc_cc_t *cc, uint64_t rtt_us, uint64_t now_us, bool active_traffic) {
    if (!cc) return;
    if (cc->inflight_q > 0U) cc->inflight_q--;
    cc->consec_losses = 0U;
    cc->last_ack_us   = now_us;

    cc->loss_window <<= 1;
    if (cc->loss_samples < 32U) cc->loss_samples++;

    if (rtt_us < 1000ULL) rtt_us = 1000ULL;
    if (!cc->has_rtt) {
        cc->has_rtt       = true;
        cc->srtt_us       = rtt_us;
        cc->rttvar_us     = rtt_us / 2ULL;
        cc->min_rtt_us    = rtt_us;
        cc->min_rtt_ts_us = now_us;
    } else {
        uint64_t diff = (rtt_us > cc->srtt_us) ? (rtt_us - cc->srtt_us) : (cc->srtt_us - rtt_us);
        cc->rttvar_us = (3ULL * cc->rttvar_us + diff) / 4ULL;
        cc->srtt_us   = (7ULL * cc->srtt_us + rtt_us) / 8ULL;

        if (rtt_us <= cc->min_rtt_us || (now_us - cc->min_rtt_ts_us) > 10000000ULL) {
            cc->min_rtt_us    = rtt_us;
            cc->min_rtt_ts_us = now_us;
        }
    }

    if (!active_traffic) {
        return;
    }

    uint64_t idle_gap = (now_us > cc->delivery_win_start_us) ? (now_us - cc->delivery_win_start_us) : 0ULL;
    if (cc->delivery_win_acked == 0U && idle_gap > (cc->srtt_us * 2ULL + 150000ULL)) {
        cc->delivery_win_start_us = now_us;
    }
    cc->delivery_win_acked++;
    uint64_t win_dt = (now_us > cc->delivery_win_start_us) ? (now_us - cc->delivery_win_start_us) : 0ULL;
    uint64_t min_win = (cc->srtt_us > 150000ULL) ? cc->srtt_us : 150000ULL;
    if (win_dt >= min_win) {
        double inst_qps = ((double)cc->delivery_win_acked * 1000000.0) / (double)win_dt;

        if (inst_qps >= cc->delivered_qps || cc->loss_samples <= 12U) {
            cc->delivered_qps = inst_qps;
        } else {
            cc->delivered_qps = 0.55 * cc->delivered_qps + 0.45 * inst_qps;
        }
        if (cc->rrl_ceiling_qps > 0.0 && inst_qps > cc->rrl_ceiling_qps * 1.02) {
            cc->rrl_ceiling_qps = inst_qps;
            cc->rrl_learn_ts_us = now_us;
        }
        cc->delivery_win_acked    = 0U;
        cc->delivery_win_start_us = now_us;
    }

    uint64_t q_delay = (cc->srtt_us > cc->min_rtt_us) ? (cc->srtt_us - cc->min_rtt_us) : 0ULL;
    uint64_t delay_target = cc->min_rtt_us;
    if (delay_target < 120000ULL) delay_target = 120000ULL;

    double loss = dnc_cc_loss_rate(cc);

    if (q_delay > delay_target * 2ULL && (now_us - cc->last_cut_us) > cc->srtt_us) {
        double floor_qps = (loss < 0.05 && cc->delivered_qps > cc->min_qps)
                           ? (cc->delivered_qps * 0.85) : cc->min_qps;
        cc->rate_qps    = clamp_d(cc->rate_qps * 0.90, floor_qps, cc->max_qps);
        cc->last_cut_us = now_us;
        cc->state       = DNC_CC_CRUISE;
        update_cwnd_from_rate(cc);
        return;
    }

    if (cc->rrl_ceiling_qps > 0.0 && (now_us - cc->rrl_learn_ts_us) > 6000000ULL) {
        cc->rrl_ceiling_qps = 0.0;
    }

    double soft_cap = (cc->rrl_ceiling_qps > 0.0) ? (cc->rrl_ceiling_qps * 0.96) : cc->max_qps;

    if (cc->state == DNC_CC_STARTUP) {
        if (cc->rrl_ceiling_qps > 0.0 && cc->rate_qps >= soft_cap * 0.96) {
            cc->state = DNC_CC_CRUISE;
            cc->state_ts_us = now_us;
        } else {
            double inc = 1.0 / ((cc->cwnd_q > 1.0) ? cc->cwnd_q : 1.0);
            cc->rate_qps = clamp_d(cc->rate_qps * (1.0 + inc), cc->min_qps, soft_cap);
            if (cc->rate_qps >= soft_cap * 0.98) {
                cc->state = DNC_CC_CRUISE;
                cc->state_ts_us = now_us;
            }
        }
    } else if (cc->state == DNC_CC_CRUISE) {
        if (loss < 0.16 && q_delay <= delay_target) {
            double add = 4.0 / ((cc->cwnd_q > 1.0) ? cc->cwnd_q : 1.0);
            cc->rate_qps = clamp_d(cc->rate_qps + add, cc->min_qps, soft_cap);
        }

        if (loss < 0.15 && (now_us - cc->state_ts_us) > 1500000ULL) {
            cc->state       = DNC_CC_PROBE;
            cc->state_ts_us = now_us;
            cc->rate_qps    = clamp_d(cc->rate_qps * 1.25, cc->min_qps, cc->max_qps);
        }
    } else if (cc->state == DNC_CC_PROBE) {
        if ((now_us - cc->state_ts_us) > (cc->srtt_us * 2ULL + 100000ULL)) {
            cc->state       = DNC_CC_CRUISE;
            cc->state_ts_us = now_us;
        }
    } else {
        if ((now_us - cc->state_ts_us) > cc->srtt_us) {
            cc->state       = DNC_CC_CRUISE;
            cc->state_ts_us = now_us;
        }
    }

    update_cwnd_from_rate(cc);
}

void dnc_cc_on_loss(dnc_cc_t *cc, uint64_t now_us) {
    if (!cc) return;
    if (cc->inflight_q > 0U) cc->inflight_q--;
    cc->consec_losses++;

    cc->loss_window = (cc->loss_window << 1) | 1U;
    if (cc->loss_samples < 32U) cc->loss_samples++;

    double loss = dnc_cc_loss_rate(cc);
    uint64_t rto = dnc_cc_rto_us(cc);

    if (cc->consec_losses >= 6U && (now_us - cc->last_ack_us) > 2000000ULL) {
        uint64_t backoff = 1000000ULL << ((cc->consec_losses > 10U) ? 4U : (cc->consec_losses - 6U));
        if (backoff > 15000000ULL) backoff = 15000000ULL;
        cc->suspended_until_us = now_us + backoff;
        cc->rate_qps = clamp_d(cc->rate_qps * 0.5, cc->min_qps, cc->max_qps);
        cc->cwnd_q   = 2.0;
        cc->state    = DNC_CC_DRAIN;
        return;
    }

    /* Detect recursive-resolver RRL walls (high loss without queuing delay) and
     * lock the soft ceiling near observed delivered_qps instead of halving blindly. */
    bool rate_overshoot = (cc->loss_samples >= 16U && cc->delivered_qps >= cc->min_qps &&
                           loss >= 0.18 && cc->rate_qps > cc->delivered_qps * 1.35);
    bool rrl_triggered  = (cc->loss_samples >= 20U && loss >= 0.22) || rate_overshoot;
    bool burst_loss     = (cc->consec_losses >= 4U);

    if ((rrl_triggered || burst_loss) && (now_us - cc->last_cut_us) >= (rto / 2ULL)) {
        uint64_t q_delay = (cc->srtt_us > cc->min_rtt_us) ? (cc->srtt_us - cc->min_rtt_us) : 0ULL;

        if (rrl_triggered && q_delay < 40000ULL && cc->delivered_qps >= cc->min_qps) {
            double wall = (cc->delivered_qps > cc->rrl_ceiling_qps)
                          ? cc->delivered_qps
                          : (0.7 * cc->rrl_ceiling_qps + 0.3 * cc->delivered_qps);
            cc->rrl_ceiling_qps = wall;
            cc->rrl_learn_ts_us = now_us;
            cc->rate_qps        = clamp_d(wall * 0.96, cc->min_qps, cc->max_qps);
        } else {
            cc->rate_qps = clamp_d(cc->rate_qps * 0.88, cc->min_qps, cc->max_qps);
        }
        cc->last_cut_us = now_us;
        cc->state       = DNC_CC_DRAIN;
        cc->state_ts_us = now_us;
        update_cwnd_from_rate(cc);
    }
}

void dnc_cluster_cc_init(dnc_cluster_cc_t *cl, uint32_t cluster_id, double max_qps) {
    if (!cl) return;
    memset(cl, 0, sizeof(*cl));
    cl->cluster_id      = cluster_id;
    cl->active          = true;
    cl->max_cluster_qps = (max_qps >= 8.0) ? max_qps : 500.0;
    cl->cwnd_q          = 220U;
}

bool dnc_cluster_cc_can_send(const dnc_cluster_cc_t *cl, uint64_t now_us) {
    if (!cl || !cl->active) return true;
    if (now_us + 1500ULL < cl->next_send_us) return false;
    return cl->inflight_q < cl->cwnd_q;
}

uint64_t dnc_cluster_cc_wait_us(const dnc_cluster_cc_t *cl, uint64_t now_us) {
    if (!cl || !cl->active) return 0ULL;
    if (cl->inflight_q >= cl->cwnd_q) return 5000ULL;
    if (now_us < cl->next_send_us) return cl->next_send_us - now_us;
    return 0ULL;
}

void dnc_cluster_cc_on_send(dnc_cluster_cc_t *cl, uint64_t now_us) {
    if (!cl || !cl->active) return;
    cl->inflight_q++;
    double eff_qps = (cl->rrl_ceiling_qps > 0.0) ? cl->rrl_ceiling_qps : cl->max_cluster_qps;
    uint64_t step_us = (uint64_t)(1000000.0 / clamp_d(eff_qps, 4.0, cl->max_cluster_qps));
    if (cl->next_send_us < now_us) {
        cl->next_send_us = now_us + step_us;
    } else {
        cl->next_send_us += step_us;
    }
}

void dnc_cluster_cc_on_ack(dnc_cluster_cc_t *cl, uint64_t now_us) {
    (void)now_us;
    if (!cl || !cl->active) return;
    if (cl->inflight_q > 0U) cl->inflight_q--;
    cl->loss_window <<= 1;
    if (cl->loss_samples < 32U) cl->loss_samples++;
    if (cl->rrl_ceiling_qps > 0.0) {
        uint32_t mask = (cl->loss_samples >= 32U) ? 0xFFFFFFFFU : ((1U << cl->loss_samples) - 1U);
        double loss = (double)popcnt32(cl->loss_window & mask) / (double)cl->loss_samples;
        if (loss < 0.08) {
            cl->rrl_ceiling_qps = clamp_d(cl->rrl_ceiling_qps + 1.0, 8.0, cl->max_cluster_qps);
        }
    }
}

void dnc_cluster_cc_on_loss(dnc_cluster_cc_t *cl, uint64_t now_us) {
    if (!cl || !cl->active) return;
    if (cl->inflight_q > 0U) cl->inflight_q--;
    cl->loss_window = (cl->loss_window << 1) | 1U;
    if (cl->loss_samples < 32U) cl->loss_samples++;

    if (cl->loss_samples >= 20U && (now_us - cl->last_cut_us) > 400000ULL) {
        uint32_t mask = (cl->loss_samples >= 32U) ? 0xFFFFFFFFU : ((1U << cl->loss_samples) - 1U);
        double loss = (double)popcnt32(cl->loss_window & mask) / (double)cl->loss_samples;
        if (loss >= 0.22) {
            double cur = (cl->rrl_ceiling_qps > 0.0) ? cl->rrl_ceiling_qps : cl->max_cluster_qps;
            cl->rrl_ceiling_qps = clamp_d(cur * 0.85, 8.0, cl->max_cluster_qps);
            cl->last_cut_us     = now_us;
        }
    }
}
