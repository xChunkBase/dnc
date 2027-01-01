#include "core/dnc_rlnc.h"
#include <string.h>

/* GF(2^8) tables using primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
 * Doubling g_gf_exp avoids modulo on multiplication. */
static uint8_t g_gf_exp[512];
static uint8_t g_gf_log[256];
static bool    g_gf_ready = false;

void dnc_gf256_init(void) {
    if (g_gf_ready) {
        return;
    }
    uint16_t x = 1U;
    for (int i = 0; i < 255; i++) {
        g_gf_exp[i] = (uint8_t)x;
        g_gf_log[x] = (uint8_t)i;
        x <<= 1;
        if (x & 0x100U) {
            x ^= 0x11DU;
        }
    }
    for (int i = 255; i < 512; i++) {
        g_gf_exp[i] = g_gf_exp[i - 255];
    }
    g_gf_log[0] = 0U;
    g_gf_ready = true;
}

uint8_t dnc_gf256_mul(uint8_t a, uint8_t b) {
    if (a == 0U || b == 0U) {
        return 0U;
    }
    return g_gf_exp[(unsigned)g_gf_log[a] + (unsigned)g_gf_log[b]];
}

uint8_t dnc_gf256_inv(uint8_t a) {
    if (a == 0U) {
        return 0U;
    }
    return g_gf_exp[255U - (unsigned)g_gf_log[a]];
}

void dnc_gf256_muladd(uint8_t *dst, const uint8_t *src, uint8_t coeff, size_t len) {
    if (coeff == 0U || len == 0U) {
        return;
    }
    if (coeff == 1U) {
        for (size_t i = 0U; i < len; i++) {
            dst[i] ^= src[i];
        }
        return;
    }
    unsigned log_c = g_gf_log[coeff];
    for (size_t i = 0U; i < len; i++) {
        uint8_t s = src[i];
        if (s != 0U) {
            dst[i] ^= g_gf_exp[log_c + (unsigned)g_gf_log[s]];
        }
    }
}

static void gf256_scale(uint8_t *buf, uint8_t coeff, size_t len) {
    if (coeff == 1U || len == 0U) {
        return;
    }
    if (coeff == 0U) {
        memset(buf, 0, len);
        return;
    }
    unsigned log_c = g_gf_log[coeff];
    for (size_t i = 0U; i < len; i++) {
        uint8_t v = buf[i];
        if (v != 0U) {
            buf[i] = g_gf_exp[log_c + (unsigned)g_gf_log[v]];
        }
    }
}

void dnc_rlnc_gen_coeffs(uint32_t gen_id, uint16_t seed, uint8_t k, uint8_t *out_coeffs) {
    uint32_t s = ((uint32_t)gen_id * 0x9E3779B1U) ^ ((uint32_t)seed * 0x85EBCA6BU) ^ 0xC2B2AE35U;
    if (s == 0U) s = 0x12345678U;
    for (uint8_t i = 0U; i < k; i++) {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        uint8_t c = (uint8_t)(s & 0xFFU);
        if (c == 0U) c = 1U;
        out_coeffs[i] = c;
    }
}

void dnc_rlnc_enc_reset(dnc_rlnc_enc_t *enc, uint32_t gen_id) {
    dnc_gf256_init();
    if (!enc) return;
    memset(enc, 0, sizeof(*enc));
    enc->gen_id    = gen_id;
    enc->next_seed = 1U;
}

dnc_err_t dnc_rlnc_enc_add_src(dnc_rlnc_enc_t *enc, const uint8_t *pkt, size_t pkt_len, uint8_t *out_idx) {
    if (!enc || !pkt || pkt_len + 2U > DNC_RLNC_MAX_SYM) {
        return DNC_ERR_INVAL;
    }
    if (enc->k >= DNC_RLNC_MAX_K) {
        return DNC_ERR_LIMIT;
    }
    /* Prefix each source packet with its 2-byte length so coded linear
     * combinations can recover variable-length packets unambiguously. */
    uint8_t idx = enc->k++;
    uint16_t sym_len = (uint16_t)(pkt_len + 2U);
    memset(enc->syms[idx], 0, DNC_RLNC_MAX_SYM);
    dnc_put_be16(enc->syms[idx], (uint16_t)pkt_len);
    memcpy(enc->syms[idx] + 2U, pkt, pkt_len);
    if (sym_len > enc->max_sym_len) {
        enc->max_sym_len = sym_len;
    }
    if (out_idx) {
        *out_idx = idx;
    }
    return DNC_OK;
}

dnc_err_t dnc_rlnc_enc_make_coded(dnc_rlnc_enc_t *enc,
                                  uint16_t *out_seed,
                                  uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    if (!enc || !out_seed || !out_buf || !out_len || enc->k < 2U) {
        return DNC_ERR_INVAL;
    }
    if (out_cap < enc->max_sym_len) {
        return DNC_ERR_OVERFLOW;
    }
    uint16_t seed = enc->next_seed++;
    if (seed == 0U) seed = enc->next_seed++;

    uint8_t coeffs[DNC_RLNC_MAX_K];
    dnc_rlnc_gen_coeffs(enc->gen_id, seed, enc->k, coeffs);

    memset(out_buf, 0, enc->max_sym_len);
    for (uint8_t i = 0U; i < enc->k; i++) {
        dnc_gf256_muladd(out_buf, enc->syms[i], coeffs[i], enc->max_sym_len);
    }

    *out_seed = seed;
    *out_len  = enc->max_sym_len;
    return DNC_OK;
}

void dnc_rlnc_dec_reset(dnc_rlnc_dec_t *dec, uint32_t gen_id, uint8_t k) {
    dnc_gf256_init();
    if (!dec) return;
    memset(dec, 0, sizeof(*dec));
    dec->gen_id = gen_id;
    dec->k      = (k > DNC_RLNC_MAX_K) ? DNC_RLNC_MAX_K : k;
}

static dnc_err_t rlnc_dec_insert_row(dnc_rlnc_dec_t *dec,
                                     uint8_t coeffs[DNC_RLNC_MAX_K],
                                     uint8_t sym[DNC_RLNC_MAX_SYM],
                                     uint16_t slen) {
    if (dec->solved) {
        return DNC_OK;
    }
    if (slen > dec->sym_len) {
        dec->sym_len = slen;
    }
    uint16_t width = dec->sym_len;

    int pivot = -1;
    for (uint8_t col = 0U; col < dec->k; col++) {
        uint8_t c = coeffs[col];
        if (c == 0U) {
            continue;
        }
        if (dec->has_row[col]) {
            dnc_gf256_muladd(coeffs + col, dec->mat[col] + col, c, (size_t)(dec->k - col));
            dnc_gf256_muladd(sym, dec->syms[col], c, width);
        } else {
            pivot = (int)col;
            break;
        }
    }

    if (pivot < 0) {
        return DNC_ERR_AGAIN;
    }

    uint8_t p = (uint8_t)pivot;
    uint8_t inv = dnc_gf256_inv(coeffs[p]);
    gf256_scale(coeffs + p, inv, (size_t)(dec->k - p));
    gf256_scale(sym, inv, width);

    memcpy(dec->mat[p], coeffs, dec->k);
    memcpy(dec->syms[p], sym, width);
    dec->has_row[p] = true;
    dec->rank++;

    if (dec->rank < dec->k) {
        return DNC_ERR_AGAIN;
    }

    for (int r = (int)dec->k - 1; r >= 0; r--) {
        for (int up = 0; up < r; up++) {
            uint8_t factor = dec->mat[up][r];
            if (factor != 0U) {
                dec->mat[up][r] = 0U;
                dnc_gf256_muladd(dec->syms[up], dec->syms[r], factor, width);
            }
        }
    }

    dec->solved = true;
    return DNC_OK;
}

dnc_err_t dnc_rlnc_dec_add_systematic(dnc_rlnc_dec_t *dec, uint8_t idx,
                                      const uint8_t *pkt, size_t pkt_len) {
    if (!dec || !pkt || idx >= dec->k || pkt_len + 2U > DNC_RLNC_MAX_SYM) {
        return DNC_ERR_INVAL;
    }
    if (dec->solved) {
        return DNC_OK;
    }
    uint8_t coeffs[DNC_RLNC_MAX_K];
    memset(coeffs, 0, sizeof(coeffs));
    coeffs[idx] = 1U;

    uint8_t sym[DNC_RLNC_MAX_SYM];
    memset(sym, 0, sizeof(sym));
    dnc_put_be16(sym, (uint16_t)pkt_len);
    memcpy(sym + 2U, pkt, pkt_len);

    return rlnc_dec_insert_row(dec, coeffs, sym, (uint16_t)(pkt_len + 2U));
}

dnc_err_t dnc_rlnc_dec_add_coded(dnc_rlnc_dec_t *dec, uint16_t seed,
                                 const uint8_t *coded, size_t coded_len) {
    if (!dec || !coded || coded_len < 2U || coded_len > DNC_RLNC_MAX_SYM) {
        return DNC_ERR_INVAL;
    }
    if (dec->solved) {
        return DNC_OK;
    }
    uint8_t coeffs[DNC_RLNC_MAX_K];
    dnc_rlnc_gen_coeffs(dec->gen_id, seed, dec->k, coeffs);

    uint8_t sym[DNC_RLNC_MAX_SYM];
    memset(sym, 0, sizeof(sym));
    memcpy(sym, coded, coded_len);

    return rlnc_dec_insert_row(dec, coeffs, sym, (uint16_t)coded_len);
}

dnc_err_t dnc_rlnc_dec_get_pkt(const dnc_rlnc_dec_t *dec, uint8_t idx,
                               uint8_t *out_pkt, size_t out_cap, size_t *out_len) {
    if (!dec || !out_pkt || !out_len || idx >= dec->k) {
        return DNC_ERR_INVAL;
    }
    if (!dec->solved) {
        return DNC_ERR_AGAIN;
    }
    uint16_t plen = dnc_get_be16(dec->syms[idx]);
    if (plen + 2U > dec->sym_len || plen > out_cap) {
        return DNC_ERR_PROTO;
    }
    memcpy(out_pkt, dec->syms[idx] + 2U, plen);
    *out_len = plen;
    return DNC_OK;
}
