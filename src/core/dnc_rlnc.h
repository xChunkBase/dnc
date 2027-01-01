#ifndef DNC_RLNC_H
#define DNC_RLNC_H

#include "dnc/dnc_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DNC_RLNC_MAX_K      32U
#define DNC_RLNC_MAX_SYM    1500U

void dnc_gf256_init(void);
uint8_t dnc_gf256_mul(uint8_t a, uint8_t b);
uint8_t dnc_gf256_inv(uint8_t a);
void dnc_gf256_muladd(uint8_t *dst, const uint8_t *src, uint8_t coeff, size_t len);

void dnc_rlnc_gen_coeffs(uint32_t gen_id, uint16_t seed, uint8_t k, uint8_t *out_coeffs);

typedef struct {
    uint32_t gen_id;
    uint8_t  k;
    uint16_t max_sym_len;
    uint16_t next_seed;
    uint8_t  syms[DNC_RLNC_MAX_K][DNC_RLNC_MAX_SYM];
} dnc_rlnc_enc_t;

void      dnc_rlnc_enc_reset(dnc_rlnc_enc_t *enc, uint32_t gen_id);
dnc_err_t dnc_rlnc_enc_add_src(dnc_rlnc_enc_t *enc, const uint8_t *pkt, size_t pkt_len, uint8_t *out_idx);
dnc_err_t dnc_rlnc_enc_make_coded(dnc_rlnc_enc_t *enc,
                                  uint16_t *out_seed,
                                  uint8_t *out_buf, size_t out_cap, size_t *out_len);

typedef struct {
    uint32_t gen_id;
    uint8_t  k;
    uint8_t  rank;
    uint16_t sym_len;
    bool     solved;
    bool     has_row[DNC_RLNC_MAX_K];
    uint8_t  mat[DNC_RLNC_MAX_K][DNC_RLNC_MAX_K];
    uint8_t  syms[DNC_RLNC_MAX_K][DNC_RLNC_MAX_SYM];
} dnc_rlnc_dec_t;

void      dnc_rlnc_dec_reset(dnc_rlnc_dec_t *dec, uint32_t gen_id, uint8_t k);
dnc_err_t dnc_rlnc_dec_add_systematic(dnc_rlnc_dec_t *dec, uint8_t idx,
                                      const uint8_t *pkt, size_t pkt_len);
dnc_err_t dnc_rlnc_dec_add_coded(dnc_rlnc_dec_t *dec, uint16_t seed,
                                 const uint8_t *coded, size_t coded_len);
dnc_err_t dnc_rlnc_dec_get_pkt(const dnc_rlnc_dec_t *dec, uint8_t idx,
                               uint8_t *out_pkt, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif
