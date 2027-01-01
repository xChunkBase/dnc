#ifndef DNC_TYPES_H
#define DNC_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DNC_PROTO_VERSION          1U

/* Reserved session IDs multiplexed over the same masked routing header. */
#define DNC_SID_HANDSHAKE          0xFFFFU
#define DNC_SID_PROBE              0xFFFEU
#define DNC_MAX_SESSIONS           65534U

#define DNC_KEY_LEN                32U
#define DNC_PUBKEY_LEN             32U
#define DNC_SIG_LEN                64U
#define DNC_TAG_LEN_SHORT          8U
#define DNC_TAG_LEN_FULL           16U
#define DNC_MASKED_UP_HDR_LEN      5U
#define DNC_MASKED_DOWN_HDR_LEN    4U

#define DNC_MAX_QNAME_CHARS        253U
#define DNC_SAFE_QNAME_CHARS       101U
#define DNC_MAX_LABEL_LEN          63U
#define DNC_MAX_DNS_UDP_MSG        4096U
#define DNC_MAX_DNS_TCP_MSG        16384U
#define DNC_DEFAULT_EDNS_SIZE      1232U
#define DNC_MIN_DNS_SIZE           512U

#define DNC_MAX_PATHS              64U
#define DNC_MAX_ZONES              16U
#define DNC_REPLAY_WINDOW_BITS     16384U

typedef enum {
    DNC_OK           =  0,
    DNC_ERR_INVAL    = -1,
    DNC_ERR_NOMEM    = -2,
    DNC_ERR_SHORT    = -3,
    DNC_ERR_OVERFLOW = -4,
    DNC_ERR_AUTH     = -5,
    DNC_ERR_REPLAY   = -6,
    DNC_ERR_DNS      = -7,
    DNC_ERR_PROTO    = -8,
    DNC_ERR_NOTFOUND = -9,
    DNC_ERR_AGAIN    = -10,
    DNC_ERR_CLOSED   = -11,
    DNC_ERR_LIMIT    = -12
} dnc_err_t;

static inline uint16_t dnc_get_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t dnc_get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static inline uint64_t dnc_get_be64(const uint8_t *p) {
    return ((uint64_t)dnc_get_be32(p) << 32) | (uint64_t)dnc_get_be32(p + 4);
}

static inline void dnc_put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFU);
}

static inline void dnc_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8)  & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static inline void dnc_put_be64(uint8_t *p, uint64_t v) {
    dnc_put_be32(p,     (uint32_t)(v >> 32));
    dnc_put_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFU));
}

static inline uint32_t dnc_get_le32(const uint8_t *p) {
    return  (uint32_t)p[0]        | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t dnc_get_le64(const uint8_t *p) {
    return (uint64_t)dnc_get_le32(p) | ((uint64_t)dnc_get_le32(p + 4) << 32);
}

static inline void dnc_put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8)  & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)(v >> 24);
}

static inline void dnc_put_le64(uint8_t *p, uint64_t v) {
    dnc_put_le32(p,     (uint32_t)(v & 0xFFFFFFFFU));
    dnc_put_le32(p + 4, (uint32_t)(v >> 32));
}

static inline uint64_t dnc_rotl64(uint64_t x, unsigned b) {
    return (x << b) | (x >> (64U - b));
}

#define DNC_SIPROUND(v0, v1, v2, v3)            \
    do {                                        \
        (v0) += (v1); (v1) = dnc_rotl64((v1), 13); (v1) ^= (v0); (v0) = dnc_rotl64((v0), 32); \
        (v2) += (v3); (v3) = dnc_rotl64((v3), 16); (v3) ^= (v2);                              \
        (v0) += (v3); (v3) = dnc_rotl64((v3), 21); (v3) ^= (v0);                              \
        (v2) += (v1); (v1) = dnc_rotl64((v1), 17); (v1) ^= (v2); (v2) = dnc_rotl64((v2), 32); \
    } while (0)

static inline uint64_t dnc_siphash24(const uint8_t key[16], const uint8_t *in, size_t inlen) {
    uint64_t k0 = dnc_get_le64(key);
    uint64_t k1 = dnc_get_le64(key + 8);
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    const uint8_t *end = in + (inlen & ~(size_t)7U);
    for (; in != end; in += 8) {
        uint64_t m = dnc_get_le64(in);
        v3 ^= m;
        DNC_SIPROUND(v0, v1, v2, v3);
        DNC_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
    }

    uint64_t b = ((uint64_t)inlen) << 56;
    size_t tail = inlen & 7U;
    for (size_t i = 0U; i < tail; i++) {
        b |= ((uint64_t)in[i]) << (8U * i);
    }

    v3 ^= b;
    DNC_SIPROUND(v0, v1, v2, v3);
    DNC_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xffULL;
    DNC_SIPROUND(v0, v1, v2, v3);
    DNC_SIPROUND(v0, v1, v2, v3);
    DNC_SIPROUND(v0, v1, v2, v3);
    DNC_SIPROUND(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

#undef DNC_SIPROUND

#ifdef __cplusplus
}
#endif

#endif
