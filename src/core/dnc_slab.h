#ifndef DNC_SLAB_H
#define DNC_SLAB_H

#include "dnc/dnc_types.h"
#include <stdatomic.h>
#include <stdalign.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DNC_SLAB_NONE UINT32_MAX

typedef struct {
    uint8_t  *base;
    uint32_t *next;
    uint8_t  *in_use;
    uint32_t  free_head;
    uint32_t  capacity;
    uint32_t  used;
    size_t    slot_size;
} dnc_slab_t;

dnc_err_t dnc_slab_init(dnc_slab_t *slab, uint32_t capacity, size_t slot_size);
void      dnc_slab_destroy(dnc_slab_t *slab);

uint32_t  dnc_slab_alloc(dnc_slab_t *slab);
dnc_err_t dnc_slab_free(dnc_slab_t *slab, uint32_t idx);

static inline void *dnc_slab_ptr(const dnc_slab_t *slab, uint32_t idx) {
    if (!slab || idx >= slab->capacity) {
        return NULL;
    }
    return slab->base + ((size_t)idx * slab->slot_size);
}

static inline uint32_t dnc_slab_used(const dnc_slab_t *slab) {
    return slab ? slab->used : 0U;
}

typedef struct {
    alignas(64) _Atomic uint32_t head;
    alignas(64) _Atomic uint32_t tail;
    alignas(64) uint64_t        *slots;
    uint32_t                     mask;
    uint32_t                     capacity;
} dnc_spsc_t;

dnc_err_t dnc_spsc_init(dnc_spsc_t *q, uint32_t capacity_pow2);
void      dnc_spsc_destroy(dnc_spsc_t *q);

bool      dnc_spsc_push(dnc_spsc_t *q, uint64_t item);
bool      dnc_spsc_pop(dnc_spsc_t *q, uint64_t *out_item);
uint32_t  dnc_spsc_count(const dnc_spsc_t *q);

#ifdef __cplusplus
}
#endif

#endif
