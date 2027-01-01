#include "core/dnc_wheel.h"
#include <string.h>

/* 4-level hierarchical timing wheel (6 bits/level, 1ms ticks -> ~4.6h max span). */
static void bucket_link(dnc_wheel_t *w, uint8_t lvl, uint8_t slot, dnc_timer_t *t) {
    dnc_timer_t *head = w->buckets[lvl][slot];
    t->prev   = NULL;
    t->next   = head;
    t->active = 1U;
    t->level  = lvl;
    t->slot   = slot;
    if (head) {
        head->prev = t;
    }
    w->buckets[lvl][slot] = t;
    w->bitmap[lvl] |= (1ULL << slot);
}

static void bucket_unlink(dnc_wheel_t *w, dnc_timer_t *t) {
    uint8_t lvl  = t->level;
    uint8_t slot = t->slot;
    if (t->prev) {
        t->prev->next = t->next;
    } else {
        w->buckets[lvl][slot] = t->next;
    }
    if (t->next) {
        t->next->prev = t->prev;
    }
    if (!w->buckets[lvl][slot]) {
        w->bitmap[lvl] &= ~(1ULL << slot);
    }
    t->prev   = NULL;
    t->next   = NULL;
    t->active = 0U;
}

static void insert_timer(dnc_wheel_t *w, dnc_timer_t *t) {
    uint64_t delta = (t->expire_ms > w->now_ms) ? (t->expire_ms - w->now_ms) : 0ULL;
    if (delta > DNC_WHEEL_MAX_SPAN) {
        delta = DNC_WHEEL_MAX_SPAN;
    }

    uint8_t lvl = 0U;
    uint64_t idx_val = t->expire_ms;
    if (delta < (1ULL << 6)) {
        lvl = 0U;
        idx_val = (w->now_ms + delta) & DNC_WHEEL_MASK;
    } else if (delta < (1ULL << 12)) {
        lvl = 1U;
        idx_val = ((w->now_ms + delta) >> 6) & DNC_WHEEL_MASK;
    } else if (delta < (1ULL << 18)) {
        lvl = 2U;
        idx_val = ((w->now_ms + delta) >> 12) & DNC_WHEEL_MASK;
    } else {
        lvl = 3U;
        idx_val = ((w->now_ms + delta) >> 18) & DNC_WHEEL_MASK;
    }

    bucket_link(w, lvl, (uint8_t)idx_val, t);
}

void dnc_wheel_init(dnc_wheel_t *w, uint64_t now_ms) {
    if (!w) {
        return;
    }
    memset(w, 0, sizeof(*w));
    w->now_ms = now_ms;
}

void dnc_wheel_schedule(dnc_wheel_t *w, dnc_timer_t *t, uint64_t expire_ms) {
    if (!w || !t) {
        return;
    }
    if (t->active) {
        bucket_unlink(w, t);
        w->count--;
    }
    t->expire_ms = expire_ms;
    insert_timer(w, t);
    w->count++;
}

void dnc_wheel_cancel(dnc_wheel_t *w, dnc_timer_t *t) {
    if (!w || !t || !t->active) {
        return;
    }
    bucket_unlink(w, t);
    w->count--;
}

static void cascade_level(dnc_wheel_t *w, uint8_t lvl, uint8_t slot) {
    dnc_timer_t *list = w->buckets[lvl][slot];
    if (!list) {
        return;
    }
    w->buckets[lvl][slot] = NULL;
    w->bitmap[lvl] &= ~(1ULL << slot);

    while (list) {
        dnc_timer_t *next = list->next;
        list->prev   = NULL;
        list->next   = NULL;
        list->active = 0U;
        insert_timer(w, list);
        list = next;
    }
}

uint32_t dnc_wheel_advance(dnc_wheel_t *w, uint64_t now_ms, dnc_timer_cb cb, void *ctx) {
    if (!w || now_ms < w->now_ms) {
        return 0U;
    }
    uint32_t fired = 0U;

    if (w->count == 0U) {
        w->now_ms = now_ms;
        return 0U;
    }

    while (w->now_ms <= now_ms) {
        uint8_t s0 = (uint8_t)(w->now_ms & DNC_WHEEL_MASK);

        if (s0 == 0U) {
            uint8_t s1 = (uint8_t)((w->now_ms >> 6) & DNC_WHEEL_MASK);
            cascade_level(w, 1U, s1);
            if (s1 == 0U) {
                uint8_t s2 = (uint8_t)((w->now_ms >> 12) & DNC_WHEEL_MASK);
                cascade_level(w, 2U, s2);
                if (s2 == 0U) {
                    uint8_t s3 = (uint8_t)((w->now_ms >> 18) & DNC_WHEEL_MASK);
                    cascade_level(w, 3U, s3);
                }
            }
        }

        dnc_timer_t *list = w->buckets[0][s0];
        if (list) {
            w->buckets[0][s0] = NULL;
            w->bitmap[0] &= ~(1ULL << s0);

            while (list) {
                dnc_timer_t *next = list->next;
                list->prev   = NULL;
                list->next   = NULL;
                list->active = 0U;

                if (list->expire_ms <= now_ms) {
                    w->count--;
                    fired++;
                    if (cb) {
                        cb(list, ctx);
                    }
                } else {
                    insert_timer(w, list);
                }
                list = next;
            }
        }

        if (w->now_ms == now_ms) {
            break;
        }
        w->now_ms++;
        if (w->count == 0U) {
            w->now_ms = now_ms;
            break;
        }
    }

    return fired;
}

static uint32_t ctz64(uint64_t x) {
    return (uint32_t)__builtin_ctzll(x);
}

uint64_t dnc_wheel_next_delay_ms(const dnc_wheel_t *w) {
    if (!w || w->count == 0U) {
        return UINT64_MAX;
    }

    uint64_t best = UINT64_MAX;
    for (uint8_t lvl = 0U; lvl < DNC_WHEEL_LEVELS; lvl++) {
        uint64_t bm = w->bitmap[lvl];
        if (bm == 0ULL) {
            continue;
        }
        uint32_t shift = (uint32_t)lvl * DNC_WHEEL_BITS;
        uint32_t cur_slot = (uint32_t)((w->now_ms >> shift) & DNC_WHEEL_MASK);

        uint64_t rot = (cur_slot == 0U) ? bm : ((bm >> cur_slot) | (bm << (64U - cur_slot)));
        uint32_t dist_slots = ctz64(rot);

        uint64_t delay;
        if (lvl == 0U) {
            delay = (uint64_t)dist_slots;
        } else {
            uint64_t tick_unit = 1ULL << shift;
            uint64_t rem_in_slot = w->now_ms & (tick_unit - 1ULL);
            if (dist_slots == 0U) {
                delay = 0ULL;
            } else {
                delay = ((uint64_t)dist_slots * tick_unit) - rem_in_slot;
            }
        }
        if (delay < best) {
            best = delay;
        }
    }
    return best;
}
