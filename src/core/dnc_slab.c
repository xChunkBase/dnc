#include "core/dnc_slab.h"
#if defined(_WIN32)
#include <malloc.h>
#endif
#include <stdlib.h>
#include <string.h>

/* Cache-line aligned fixed-slot pool used by dnc_session_t to avoid copying 4 KB TX items. */
static size_t align_up_64(size_t n) {
    return (n + 63U) & ~(size_t)63U;
}

dnc_err_t dnc_slab_init(dnc_slab_t *slab, uint32_t capacity, size_t slot_size) {
    if (!slab || capacity == 0 || slot_size == 0 || capacity == DNC_SLAB_NONE) {
        return DNC_ERR_INVAL;
    }
    memset(slab, 0, sizeof(*slab));

    size_t aligned = align_up_64(slot_size);
    if (aligned < slot_size || ((size_t)capacity > (SIZE_MAX / aligned))) {
        return DNC_ERR_OVERFLOW;
    }

    size_t total_bytes = (size_t)capacity * aligned;
    uint8_t *base = NULL;
    /* Windows UCRT omits C11 aligned_alloc because free() cannot release aligned blocks. */
#if defined(_WIN32)
    base = (uint8_t *)_aligned_malloc(total_bytes, 64U);
#elif defined(_ISOC11_SOURCE) || (defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L)
    base = (uint8_t *)aligned_alloc(64U, total_bytes);
#else
    base = (uint8_t *)malloc(total_bytes);
#endif
    if (!base) {
        return DNC_ERR_NOMEM;
    }

    uint32_t *next = (uint32_t *)malloc((size_t)capacity * sizeof(uint32_t));
    uint8_t *in_use = (uint8_t *)calloc((size_t)capacity, 1U);
    if (!next || !in_use) {
#if defined(_WIN32)
        _aligned_free(base);
#else
        free(base);
#endif
        free(next);
        free(in_use);
        return DNC_ERR_NOMEM;
    }

    for (uint32_t i = 0; i + 1U < capacity; i++) {
        next[i] = i + 1U;
    }
    next[capacity - 1U] = DNC_SLAB_NONE;

    slab->base      = base;
    slab->next      = next;
    slab->in_use    = in_use;
    slab->free_head = 0U;
    slab->capacity  = capacity;
    slab->used      = 0U;
    slab->slot_size = aligned;
    return DNC_OK;
}

void dnc_slab_destroy(dnc_slab_t *slab) {
    if (!slab) {
        return;
    }
#if defined(_WIN32)
    _aligned_free(slab->base);
#else
    free(slab->base);
#endif
    free(slab->next);
    free(slab->in_use);
    memset(slab, 0, sizeof(*slab));
    slab->free_head = DNC_SLAB_NONE;
}

uint32_t dnc_slab_alloc(dnc_slab_t *slab) {
    if (!slab || slab->free_head == DNC_SLAB_NONE) {
        return DNC_SLAB_NONE;
    }
    uint32_t idx = slab->free_head;
    slab->free_head = slab->next[idx];
    slab->next[idx] = DNC_SLAB_NONE;
    slab->in_use[idx] = 1U;
    slab->used++;
    return idx;
}

dnc_err_t dnc_slab_free(dnc_slab_t *slab, uint32_t idx) {
    if (!slab || idx >= slab->capacity) {
        return DNC_ERR_INVAL;
    }
    if (!slab->in_use[idx]) {
        return DNC_ERR_INVAL;
    }
    slab->in_use[idx] = 0U;
    slab->next[idx] = slab->free_head;
    slab->free_head = idx;
    slab->used--;
    return DNC_OK;
}

dnc_err_t dnc_spsc_init(dnc_spsc_t *q, uint32_t capacity_pow2) {
    if (!q || capacity_pow2 < 2U || (capacity_pow2 & (capacity_pow2 - 1U)) != 0U) {
        return DNC_ERR_INVAL;
    }
    uint64_t *slots = (uint64_t *)calloc((size_t)capacity_pow2, sizeof(uint64_t));
    if (!slots) {
        return DNC_ERR_NOMEM;
    }
    atomic_init(&q->head, 0U);
    atomic_init(&q->tail, 0U);
    q->slots    = slots;
    q->mask     = capacity_pow2 - 1U;
    q->capacity = capacity_pow2;
    return DNC_OK;
}

void dnc_spsc_destroy(dnc_spsc_t *q) {
    if (!q) {
        return;
    }
    free(q->slots);
    q->slots    = NULL;
    q->mask     = 0U;
    q->capacity = 0U;
}

bool dnc_spsc_push(dnc_spsc_t *q, uint64_t item) {
    uint32_t head = atomic_load_explicit(&q->head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(&q->tail, memory_order_acquire);
    if ((uint32_t)(head - tail) >= q->capacity) {
        return false;
    }
    q->slots[head & q->mask] = item;
    atomic_store_explicit(&q->head, head + 1U, memory_order_release);
    return true;
}

bool dnc_spsc_pop(dnc_spsc_t *q, uint64_t *out_item) {
    uint32_t tail = atomic_load_explicit(&q->tail, memory_order_relaxed);
    uint32_t head = atomic_load_explicit(&q->head, memory_order_acquire);
    if (tail == head) {
        return false;
    }
    *out_item = q->slots[tail & q->mask];
    atomic_store_explicit(&q->tail, tail + 1U, memory_order_release);
    return true;
}

uint32_t dnc_spsc_count(const dnc_spsc_t *q) {
    uint32_t head = atomic_load_explicit(&q->head, memory_order_acquire);
    uint32_t tail = atomic_load_explicit(&q->tail, memory_order_acquire);
    return (uint32_t)(head - tail);
}
