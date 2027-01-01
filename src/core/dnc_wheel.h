#ifndef DNC_WHEEL_H
#define DNC_WHEEL_H

#include "dnc/dnc_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DNC_WHEEL_LEVELS    4U
#define DNC_WHEEL_BITS      6U
#define DNC_WHEEL_SLOTS     (1U << DNC_WHEEL_BITS)
#define DNC_WHEEL_MASK      (DNC_WHEEL_SLOTS - 1U)
#define DNC_WHEEL_MAX_SPAN  ((1ULL << (DNC_WHEEL_LEVELS * DNC_WHEEL_BITS)) - 1ULL)

typedef struct dnc_timer dnc_timer_t;

struct dnc_timer {
    dnc_timer_t *prev;
    dnc_timer_t *next;
    uint64_t     expire_ms;
    void        *user_data;
    uint8_t      active;
    uint8_t      level;
    uint8_t      slot;
};

typedef struct {
    dnc_timer_t *buckets[DNC_WHEEL_LEVELS][DNC_WHEEL_SLOTS];
    uint64_t     bitmap[DNC_WHEEL_LEVELS];
    uint64_t     now_ms;
    uint32_t     count;
} dnc_wheel_t;

typedef void (*dnc_timer_cb)(dnc_timer_t *timer, void *ctx);

void     dnc_wheel_init(dnc_wheel_t *w, uint64_t now_ms);
void     dnc_wheel_schedule(dnc_wheel_t *w, dnc_timer_t *t, uint64_t expire_ms);
void     dnc_wheel_cancel(dnc_wheel_t *w, dnc_timer_t *t);
uint32_t dnc_wheel_advance(dnc_wheel_t *w, uint64_t now_ms, dnc_timer_cb cb, void *ctx);
uint64_t dnc_wheel_next_delay_ms(const dnc_wheel_t *w);

static inline bool dnc_timer_is_active(const dnc_timer_t *t) {
    return t && t->active != 0U;
}

#ifdef __cplusplus
}
#endif

#endif
