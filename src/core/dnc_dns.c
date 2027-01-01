#include "core/dnc_dns.h"
#include <ctype.h>
#include <string.h>

/* 7 bytes -> 11 base36 chars (36^11 > 2^56), case-insensitive for DNS-0x20 resolvers. */
static const char B36_ALPHA[] = "abcdefghijklmnopqrstuvwxyz0123456789";

static const uint8_t B36_TAIL_CHARS[7] = { 0U, 2U, 4U, 5U, 7U, 8U, 10U };
static const int8_t  B36_TAIL_BYTES[11] = {
    0, -1, 1, -1, 2, 3, -1, 4, 5, -1, 6
};

size_t dnc_b36_encoded_len(size_t raw_len) {
    return (raw_len / 7U) * 11U + B36_TAIL_CHARS[raw_len % 7U];
}

size_t dnc_b36_max_raw_len(size_t enc_chars) {
    size_t full = enc_chars / 11U;
    size_t rem  = enc_chars % 11U;
    size_t extra = 0U;
    for (size_t b = 1U; b < 7U; b++) {
        if (B36_TAIL_CHARS[b] <= rem) {
            extra = b;
        }
    }
    return full * 7U + extra;
}

static void b36_encode_block(uint64_t v, char *dst, size_t nchars) {
    for (size_t i = nchars; i > 0U; i--) {
        dst[i - 1U] = B36_ALPHA[v % 36U];
        v /= 36U;
    }
}

dnc_err_t dnc_b36_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap, size_t *out_len) {
    if (!out || !out_len || (in_len > 0U && !in)) {
        return DNC_ERR_INVAL;
    }
    size_t need = dnc_b36_encoded_len(in_len);
    if (out_cap < need) {
        return DNC_ERR_OVERFLOW;
    }

    size_t pos_in  = 0U;
    size_t pos_out = 0U;
    while (pos_in + 7U <= in_len) {
        uint64_t v = 0ULL;
        for (size_t i = 0U; i < 7U; i++) {
            v = (v << 8) | in[pos_in + i];
        }
        b36_encode_block(v, out + pos_out, 11U);
        pos_in  += 7U;
        pos_out += 11U;
    }

    size_t rem = in_len - pos_in;
    if (rem > 0U) {
        uint64_t v = 0ULL;
        for (size_t i = 0U; i < rem; i++) {
            v = (v << 8) | in[pos_in + i];
        }
        size_t nc = B36_TAIL_CHARS[rem];
        b36_encode_block(v, out + pos_out, nc);
        pos_out += nc;
    }

    *out_len = pos_out;
    return DNC_OK;
}

static int b36_char_val(char c) {
    if (c >= 'a' && c <= 'z') return (int)(c - 'a');
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= '0' && c <= '9') return 26 + (int)(c - '0');
    return -1;
}

dnc_err_t dnc_b36_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!out || !out_len || (in_len > 0U && !in)) {
        return DNC_ERR_INVAL;
    }
    size_t full = in_len / 11U;
    size_t rem  = in_len % 11U;
    int8_t rem_bytes = B36_TAIL_BYTES[rem];
    if (rem_bytes < 0) {
        return DNC_ERR_DNS;
    }
    size_t total = full * 7U + (size_t)rem_bytes;
    if (out_cap < total) {
        return DNC_ERR_OVERFLOW;
    }

    size_t pos_in  = 0U;
    size_t pos_out = 0U;
    for (size_t b = 0U; b < full; b++) {
        uint64_t v = 0ULL;
        for (size_t i = 0U; i < 11U; i++) {
            int d = b36_char_val(in[pos_in + i]);
            if (d < 0) {
                return DNC_ERR_DNS;
            }
            v = v * 36ULL + (uint64_t)d;
        }
        if (v >= (1ULL << 56)) {
            return DNC_ERR_DNS;
        }
        for (size_t i = 7U; i > 0U; i--) {
            out[pos_out + i - 1U] = (uint8_t)(v & 0xFFU);
            v >>= 8;
        }
        pos_in  += 11U;
        pos_out += 7U;
    }

    if (rem_bytes > 0) {
        uint64_t v = 0ULL;
        for (size_t i = 0U; i < rem; i++) {
            int d = b36_char_val(in[pos_in + i]);
            if (d < 0) {
                return DNC_ERR_DNS;
            }
            v = v * 36ULL + (uint64_t)d;
        }
        uint64_t limit = 1ULL << (8U * (unsigned)rem_bytes);
        if (v >= limit) {
            return DNC_ERR_DNS;
        }
        for (size_t i = (size_t)rem_bytes; i > 0U; i--) {
            out[pos_out + i - 1U] = (uint8_t)(v & 0xFFU);
            v >>= 8;
        }
        pos_out += (size_t)rem_bytes;
    }

    *out_len = pos_out;
    return DNC_OK;
}

static const char B62_ALPHA[] =
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

static const uint8_t B62_TAIL_CHARS[8] = { 0U, 2U, 3U, 5U, 6U, 7U, 9U, 10U };
static const int8_t  B62_TAIL_BYTES[11] = {
    0, -1, 1, 2, -1, 3, 4, 5, -1, 6, 7
};

size_t dnc_b62_encoded_len(size_t raw_len) {
    return (raw_len / 8U) * 11U + B62_TAIL_CHARS[raw_len % 8U];
}

size_t dnc_b62_max_raw_len(size_t enc_chars) {
    size_t full = enc_chars / 11U;
    size_t rem  = enc_chars % 11U;
    size_t extra = 0U;
    for (size_t b = 1U; b < 8U; b++) {
        if (B62_TAIL_CHARS[b] <= rem) {
            extra = b;
        }
    }
    return full * 8U + extra;
}

static void b62_encode_block(uint64_t v, char *dst, size_t nchars) {
    for (size_t i = nchars; i > 0U; i--) {
        dst[i - 1U] = B62_ALPHA[v % 62U];
        v /= 62U;
    }
}

dnc_err_t dnc_b62_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap, size_t *out_len) {
    if (!out || !out_len || (in_len > 0U && !in)) {
        return DNC_ERR_INVAL;
    }
    size_t need = dnc_b62_encoded_len(in_len);
    if (out_cap < need) {
        return DNC_ERR_OVERFLOW;
    }

    size_t pos_in  = 0U;
    size_t pos_out = 0U;
    while (pos_in + 8U <= in_len) {
        uint64_t v = dnc_get_be64(in + pos_in);
        b62_encode_block(v, out + pos_out, 11U);
        pos_in  += 8U;
        pos_out += 11U;
    }

    size_t rem = in_len - pos_in;
    if (rem > 0U) {
        uint64_t v = 0ULL;
        for (size_t i = 0U; i < rem; i++) {
            v = (v << 8) | in[pos_in + i];
        }
        size_t nc = B62_TAIL_CHARS[rem];
        b62_encode_block(v, out + pos_out, nc);
        pos_out += nc;
    }

    *out_len = pos_out;
    return DNC_OK;
}

static int b62_char_val(char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'A' && c <= 'Z') return 10 + (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return 36 + (int)(c - 'a');
    return -1;
}

dnc_err_t dnc_b62_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!out || !out_len || (in_len > 0U && !in)) {
        return DNC_ERR_INVAL;
    }
    size_t full = in_len / 11U;
    size_t rem  = in_len % 11U;
    int8_t rem_bytes = B62_TAIL_BYTES[rem];
    if (rem_bytes < 0) {
        return DNC_ERR_DNS;
    }
    size_t total = full * 8U + (size_t)rem_bytes;
    if (out_cap < total) {
        return DNC_ERR_OVERFLOW;
    }

    size_t pos_in  = 0U;
    size_t pos_out = 0U;
    for (size_t b = 0U; b < full; b++) {
        uint64_t v = 0ULL;
        for (size_t i = 0U; i < 11U; i++) {
            int d = b62_char_val(in[pos_in + i]);
            if (d < 0) {
                return DNC_ERR_DNS;
            }
            if (v > (UINT64_MAX - (uint64_t)d) / 62ULL) {
                return DNC_ERR_DNS;
            }
            v = v * 62ULL + (uint64_t)d;
        }
        dnc_put_be64(out + pos_out, v);
        pos_in  += 11U;
        pos_out += 8U;
    }

    if (rem_bytes > 0) {
        uint64_t v = 0ULL;
        for (size_t i = 0U; i < rem; i++) {
            int d = b62_char_val(in[pos_in + i]);
            if (d < 0) {
                return DNC_ERR_DNS;
            }
            v = v * 62ULL + (uint64_t)d;
        }
        uint64_t limit = 1ULL << (8U * (unsigned)rem_bytes);
        if (v >= limit) {
            return DNC_ERR_DNS;
        }
        for (size_t i = (size_t)rem_bytes; i > 0U; i--) {
            out[pos_out + i - 1U] = (uint8_t)(v & 0xFFU);
            v >>= 8;
        }
        pos_out += (size_t)rem_bytes;
    }

    *out_len = pos_out;
    return DNC_OK;
}

static const char B64U_ALPHA[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static size_t b64u_encoded_len(size_t raw_len) {
    return (raw_len / 3U) * 4U + ((raw_len % 3U == 0U) ? 0U : (raw_len % 3U + 1U));
}

static dnc_err_t b64u_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap, size_t *out_len) {
    size_t need = b64u_encoded_len(in_len);
    if (out_cap < need) {
        return DNC_ERR_OVERFLOW;
    }
    size_t i = 0U, o = 0U;
    while (i + 3U <= in_len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1U] << 8) | in[i + 2U];
        out[o++] = B64U_ALPHA[(v >> 18) & 63U];
        out[o++] = B64U_ALPHA[(v >> 12) & 63U];
        out[o++] = B64U_ALPHA[(v >> 6)  & 63U];
        out[o++] = B64U_ALPHA[v         & 63U];
        i += 3U;
    }
    size_t rem = in_len - i;
    if (rem == 1U) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = B64U_ALPHA[(v >> 18) & 63U];
        out[o++] = B64U_ALPHA[(v >> 12) & 63U];
    } else if (rem == 2U) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1U] << 8);
        out[o++] = B64U_ALPHA[(v >> 18) & 63U];
        out[o++] = B64U_ALPHA[(v >> 12) & 63U];
        out[o++] = B64U_ALPHA[(v >> 6)  & 63U];
    }
    *out_len = o;
    return DNC_OK;
}

static int b64u_val(char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return 26 + (int)(c - 'a');
    if (c >= '0' && c <= '9') return 52 + (int)(c - '0');
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

static dnc_err_t b64u_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t rem = in_len & 3U;
    if (rem == 1U) {
        return DNC_ERR_DNS;
    }
    size_t need = (in_len / 4U) * 3U + ((rem == 0U) ? 0U : (rem - 1U));
    if (out_cap < need) {
        return DNC_ERR_OVERFLOW;
    }
    size_t i = 0U, o = 0U;
    while (i + 4U <= in_len) {
        int a = b64u_val(in[i]), b = b64u_val(in[i + 1U]);
        int c = b64u_val(in[i + 2U]), d = b64u_val(in[i + 3U]);
        if (a < 0 || b < 0 || c < 0 || d < 0) return DNC_ERR_DNS;
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) | (uint32_t)d;
        out[o++] = (uint8_t)(v >> 16);
        out[o++] = (uint8_t)((v >> 8) & 0xFFU);
        out[o++] = (uint8_t)(v & 0xFFU);
        i += 4U;
    }
    if (rem == 2U) {
        int a = b64u_val(in[i]), b = b64u_val(in[i + 1U]);
        if (a < 0 || b < 0) return DNC_ERR_DNS;
        out[o++] = (uint8_t)((a << 2) | (b >> 4));
    } else if (rem == 3U) {
        int a = b64u_val(in[i]), b = b64u_val(in[i + 1U]), c = b64u_val(in[i + 2U]);
        if (a < 0 || b < 0 || c < 0) return DNC_ERR_DNS;
        out[o++] = (uint8_t)((a << 2) | (b >> 4));
        out[o++] = (uint8_t)(((b & 0x0FU) << 4) | (c >> 2));
    }
    *out_len = o;
    return DNC_OK;
}

static size_t trim_trailing_dot(const char *s, size_t len) {
    while (len > 0U && s[len - 1U] == '.') {
        len--;
    }
    return len;
}

size_t dnc_dns_max_up_payload(size_t max_qname_chars,
                              const char *zone,
                              dnc_qname_enc_t enc,
                              dnc_label_mode_t label_mode) {
    if (!zone) {
        return 0U;
    }
    if (max_qname_chars > DNC_MAX_QNAME_CHARS) {
        max_qname_chars = DNC_MAX_QNAME_CHARS;
    }
    size_t zlen = trim_trailing_dot(zone, strlen(zone));
    if (zlen == 0U || max_qname_chars <= zlen + 2U) {
        return 0U;
    }

    size_t avail = max_qname_chars - zlen - 1U;
    size_t max_lbl = (label_mode == DNC_LABEL_STEALTH) ? 16U : DNC_MAX_LABEL_LEN;
    size_t dots = (avail > 0U) ? ((avail - 1U) / (max_lbl + 1U)) : 0U;
    size_t enc_chars = avail - dots;

    return (enc == DNC_ENC_BASE62) ? dnc_b62_max_raw_len(enc_chars)
                                   : dnc_b36_max_raw_len(enc_chars);
}

size_t dnc_dns_max_down_payload(size_t max_dns_msg,
                                size_t question_wire_len,
                                dnc_carrier_t carrier,
                                bool include_opt) {
    size_t opt_len = include_opt ? 11U : 0U;
    size_t fixed = DNC_DNS_HDR_LEN + question_wire_len + opt_len;
    if (max_dns_msg <= fixed + 12U) {
        return 0U;
    }
    size_t room = max_dns_msg - fixed;

    switch (carrier) {
        case DNC_CARRIER_TXT_BIN: {
            size_t rdata = room - 12U;
            if (rdata > 65535U) rdata = 65535U;
            if (rdata <= 1U) return 0U;
            size_t chunks = (rdata + 255U) / 256U;
            return (rdata > chunks) ? (rdata - chunks) : 0U;
        }
        case DNC_CARRIER_TXT_ASCII: {
            size_t rdata = room - 12U;
            if (rdata > 65535U) rdata = 65535U;
            if (rdata <= 1U) return 0U;
            size_t chunks = (rdata + 255U) / 256U;
            size_t ascii_cap = (rdata > chunks) ? (rdata - chunks) : 0U;
            return (ascii_cap / 4U) * 3U + ((ascii_cap % 4U >= 2U) ? (ascii_cap % 4U - 1U) : 0U);
        }
        case DNC_CARRIER_AAAA: {
            size_t n_rr = room / 28U;
            if (n_rr > 255U) n_rr = 255U;
            if (n_rr == 0U) return 0U;
            size_t gross = n_rr * 13U;
            return (gross > 2U) ? (gross - 2U) : 0U;
        }
        case DNC_CARRIER_A: {
            size_t n_rr = room / 16U;
            if (n_rr > 255U) n_rr = 255U;
            if (n_rr == 0U) return 0U;
            size_t gross = n_rr * 2U;
            return (gross > 2U) ? (gross - 2U) : 0U;
        }
        default:
            return 0U;
    }
}

static dnc_err_t write_dotted_name(const char *name, size_t len,
                                   uint8_t *out, size_t cap, size_t *io_pos) {
    len = trim_trailing_dot(name, len);
    size_t pos = *io_pos;
    size_t i = 0U;
    while (i < len) {
        size_t start = i;
        while (i < len && name[i] != '.') {
            i++;
        }
        size_t llen = i - start;
        if (llen == 0U || llen > DNC_MAX_LABEL_LEN) {
            return DNC_ERR_DNS;
        }
        if (pos + 1U + llen >= cap) {
            return DNC_ERR_OVERFLOW;
        }
        out[pos++] = (uint8_t)llen;
        memcpy(out + pos, name + start, llen);
        pos += llen;
        if (i < len && name[i] == '.') {
            i++;
        }
    }
    if (pos + 1U > cap) {
        return DNC_ERR_OVERFLOW;
    }
    out[pos++] = 0U;
    *io_pos = pos;
    return DNC_OK;
}

static dnc_err_t write_opt_rr(uint16_t udp_size, uint8_t *out, size_t cap, size_t *io_pos) {
    size_t pos = *io_pos;
    if (pos + 11U > cap) {
        return DNC_ERR_OVERFLOW;
    }
    out[pos++] = 0U;
    dnc_put_be16(out + pos, DNC_RR_OPT); pos += 2U;
    dnc_put_be16(out + pos, udp_size);   pos += 2U;
    dnc_put_be32(out + pos, 0U);         pos += 4U;
    dnc_put_be16(out + pos, 0U);         pos += 2U;
    *io_pos = pos;
    return DNC_OK;
}

static dnc_err_t skip_wire_name(const uint8_t *wire, size_t wire_len, size_t *io_pos) {
    size_t pos = *io_pos;
    unsigned jumps = 0U;
    bool jumped = false;
    size_t end_pos = 0U;

    while (pos < wire_len) {
        uint8_t len = wire[pos];
        if (len == 0U) {
            pos++;
            *io_pos = jumped ? end_pos : pos;
            return DNC_OK;
        }
        if ((len & 0xC0U) == 0xC0U) {
            if (pos + 1U >= wire_len) return DNC_ERR_DNS;
            if (!jumped) {
                end_pos = pos + 2U;
                jumped = true;
            }
            size_t ptr = ((size_t)(len & 0x3FU) << 8) | wire[pos + 1U];
            if (ptr >= wire_len || ++jumps > 16U) return DNC_ERR_DNS;
            pos = ptr;
        } else if ((len & 0xC0U) == 0U) {
            pos += 1U + (size_t)len;
            if (pos > wire_len) return DNC_ERR_DNS;
        } else {
            return DNC_ERR_DNS;
        }
    }
    return DNC_ERR_DNS;
}

static dnc_err_t read_wire_name(const uint8_t *wire, size_t wire_len,
                                size_t *io_pos,
                                char *out_name, size_t out_cap, size_t *out_len) {
    size_t pos = *io_pos;
    size_t wlen = 0U;
    unsigned jumps = 0U;
    bool jumped = false;
    size_t end_pos = 0U;

    while (pos < wire_len) {
        uint8_t len = wire[pos];
        if (len == 0U) {
            pos++;
            if (wlen >= out_cap) return DNC_ERR_OVERFLOW;
            out_name[wlen] = '\0';
            *out_len = wlen;
            *io_pos = jumped ? end_pos : pos;
            return DNC_OK;
        }
        if ((len & 0xC0U) == 0xC0U) {
            if (pos + 1U >= wire_len) return DNC_ERR_DNS;
            if (!jumped) {
                end_pos = pos + 2U;
                jumped = true;
            }
            size_t ptr = ((size_t)(len & 0x3FU) << 8) | wire[pos + 1U];
            if (ptr >= wire_len || ++jumps > 16U) return DNC_ERR_DNS;
            pos = ptr;
        } else if ((len & 0xC0U) == 0U) {
            if (pos + 1U + len > wire_len) return DNC_ERR_DNS;
            if (wlen > 0U) {
                if (wlen + 1U >= out_cap) return DNC_ERR_OVERFLOW;
                out_name[wlen++] = '.';
            }
            if (wlen + len >= out_cap) return DNC_ERR_OVERFLOW;
            memcpy(out_name + wlen, wire + pos + 1U, len);
            wlen += len;
            pos += 1U + len;
        } else {
            return DNC_ERR_DNS;
        }
    }
    return DNC_ERR_DNS;
}

dnc_err_t dnc_dns_build_query(uint16_t dns_id,
                              const char *zone,
                              uint16_t qtype,
                              dnc_qname_enc_t enc,
                              dnc_label_mode_t label_mode,
                              uint16_t edns_size,
                              const uint8_t *payload, size_t payload_len,
                              uint8_t *out_wire, size_t out_cap, size_t *out_len) {
    if (!zone || !out_wire || !out_len || (payload_len > 0U && !payload)) {
        return DNC_ERR_INVAL;
    }
    if (out_cap < DNC_DNS_HDR_LEN + 16U) {
        return DNC_ERR_OVERFLOW;
    }

    char encoded[DNC_MAX_QNAME_CHARS + 16U];
    size_t enc_len = 0U;
    dnc_err_t err = (enc == DNC_ENC_BASE62)
        ? dnc_b62_encode(payload, payload_len, encoded, sizeof(encoded), &enc_len)
        : dnc_b36_encode(payload, payload_len, encoded, sizeof(encoded), &enc_len);
    if (err != DNC_OK) {
        return err;
    }

    memset(out_wire, 0, DNC_DNS_HDR_LEN);
    dnc_put_be16(out_wire + 0, dns_id);
    dnc_put_be16(out_wire + 2, 0x0100U);
    dnc_put_be16(out_wire + 4, 1U);
    dnc_put_be16(out_wire + 10, (edns_size > 0U) ? 1U : 0U);

    size_t pos = DNC_DNS_HDR_LEN;
    size_t i = 0U;
    size_t lbl_idx = 0U;
    while (i < enc_len) {
        size_t chunk = DNC_MAX_LABEL_LEN;
        if (label_mode == DNC_LABEL_STEALTH) {
            uint8_t s = (payload_len > 0U) ? payload[(lbl_idx * 3U) % payload_len] : (uint8_t)dns_id;
            chunk = 12U + (size_t)(s & 0x0FU);
        }
        if (enc_len - i < chunk) {
            chunk = enc_len - i;
        }
        if (pos + 1U + chunk >= out_cap) {
            return DNC_ERR_OVERFLOW;
        }
        out_wire[pos++] = (uint8_t)chunk;
        memcpy(out_wire + pos, encoded + i, chunk);
        pos += chunk;
        i += chunk;
        lbl_idx++;
    }

    err = write_dotted_name(zone, strlen(zone), out_wire, out_cap, &pos);
    if (err != DNC_OK) {
        return err;
    }
    if ((pos - DNC_DNS_HDR_LEN) > 255U) {
        return DNC_ERR_OVERFLOW;
    }

    if (pos + 4U > out_cap) {
        return DNC_ERR_OVERFLOW;
    }
    dnc_put_be16(out_wire + pos, qtype);            pos += 2U;
    dnc_put_be16(out_wire + pos, DNC_DNS_CLASS_IN); pos += 2U;

    if (edns_size > 0U) {
        err = write_opt_rr(edns_size, out_wire, out_cap, &pos);
        if (err != DNC_OK) {
            return err;
        }
    }

    *out_len = pos;
    return DNC_OK;
}

static bool ascii_ieq(const char *a, const char *b, size_t n) {
    for (size_t i = 0U; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (tolower(ca) != tolower(cb)) {
            return false;
        }
    }
    return true;
}

dnc_err_t dnc_dns_parse_query(const uint8_t *wire, size_t wire_len,
                              const char *const *zones, size_t num_zones,
                              dnc_dns_query_t *out_q) {
    if (!wire || !out_q) {
        return DNC_ERR_INVAL;
    }
    if (wire_len < DNC_DNS_HDR_LEN) {
        return DNC_ERR_SHORT;
    }
    memset(out_q, 0, sizeof(*out_q));
    out_q->zone_idx = -1;
    out_q->kind     = DNC_DNS_KIND_FOREIGN;

    out_q->id    = dnc_get_be16(wire + 0);
    out_q->flags = dnc_get_be16(wire + 2);
    out_q->rd    = (out_q->flags & 0x0100U) != 0U;
    out_q->tc    = (out_q->flags & 0x0200U) != 0U;
    out_q->rcode = (uint8_t)(out_q->flags & 0x000FU);

    if ((out_q->flags & 0x8000U) != 0U) {
        return DNC_ERR_DNS;
    }
    uint16_t qdcount = dnc_get_be16(wire + 4);
    uint16_t ancount = dnc_get_be16(wire + 6);
    uint16_t nscount = dnc_get_be16(wire + 8);
    uint16_t arcount = dnc_get_be16(wire + 10);
    if (qdcount < 1U) {
        return DNC_ERR_DNS;
    }

    size_t pos = DNC_DNS_HDR_LEN;
    dnc_err_t err = read_wire_name(wire, wire_len, &pos,
                                   out_q->qname, sizeof(out_q->qname), &out_q->qname_len);
    if (err != DNC_OK) {
        return err;
    }
    out_q->qname_end_off = pos;
    if (pos + 4U > wire_len) {
        return DNC_ERR_SHORT;
    }
    out_q->qtype  = dnc_get_be16(wire + pos);     pos += 2U;
    out_q->qclass = dnc_get_be16(wire + pos);     pos += 2U;
    out_q->question_wire_len = pos - DNC_DNS_HDR_LEN;

    for (uint16_t i = 1U; i < qdcount; i++) {
        if (skip_wire_name(wire, wire_len, &pos) != DNC_OK || pos + 4U > wire_len) return DNC_ERR_DNS;
        pos += 4U;
    }
    uint32_t skip_rrs = (uint32_t)ancount + (uint32_t)nscount;
    for (uint32_t i = 0U; i < skip_rrs; i++) {
        if (skip_wire_name(wire, wire_len, &pos) != DNC_OK || pos + 10U > wire_len) return DNC_ERR_DNS;
        uint16_t rdlen = dnc_get_be16(wire + pos + 8U);
        pos += 10U + rdlen;
        if (pos > wire_len) return DNC_ERR_DNS;
    }

    for (uint16_t i = 0U; i < arcount && pos < wire_len; i++) {
        if (skip_wire_name(wire, wire_len, &pos) != DNC_OK || pos + 10U > wire_len) {
            break;
        }
        uint16_t rtype  = dnc_get_be16(wire + pos);
        uint16_t rclass = dnc_get_be16(wire + pos + 2U);
        uint16_t rdlen  = dnc_get_be16(wire + pos + 8U);
        pos += 10U + rdlen;
        if (pos > wire_len) {
            break;
        }
        if (rtype == DNC_RR_OPT) {
            out_q->has_opt       = true;
            out_q->edns_udp_size = rclass;
            break;
        }
    }

    size_t best_zlen = 0U;
    int    best_idx  = -1;
    for (size_t z = 0U; z < num_zones; z++) {
        if (!zones || !zones[z]) continue;
        size_t zlen = trim_trailing_dot(zones[z], strlen(zones[z]));
        if (zlen == 0U || out_q->qname_len < zlen) continue;
        if (out_q->qname_len == zlen) {
            if (ascii_ieq(out_q->qname, zones[z], zlen) && zlen > best_zlen) {
                best_zlen = zlen;
                best_idx  = (int)z;
            }
        } else if (out_q->qname[out_q->qname_len - zlen - 1U] == '.' &&
                   ascii_ieq(out_q->qname + out_q->qname_len - zlen, zones[z], zlen)) {
            if (zlen > best_zlen) {
                best_zlen = zlen;
                best_idx  = (int)z;
            }
        }
    }

    if (best_idx < 0) {
        out_q->kind = DNC_DNS_KIND_FOREIGN;
        return DNC_OK;
    }

    out_q->zone_idx = best_idx;
    if (out_q->qname_len == best_zlen) {
        out_q->kind = DNC_DNS_KIND_NODATA;
        return DNC_OK;
    }

    size_t sub_end = out_q->qname_len - best_zlen - 1U;
    size_t flen = 0U;
    for (size_t i = 0U; i < sub_end; i++) {
        char c = out_q->qname[i];
        if (c == '.') continue;
        if (c >= 'A' && c <= 'Z') {
            out_q->has_uppercase = true;
        }
        out_q->sub_flat[flen++] = c;
    }
    out_q->sub_flat[flen] = '\0';
    out_q->sub_flat_len   = flen;

    if (out_q->qtype == DNC_RR_TXT || out_q->qtype == DNC_RR_AAAA ||
        out_q->qtype == DNC_RR_A   || out_q->qtype == DNC_RR_CNAME ||
        out_q->qtype == DNC_RR_HTTPS) {
        out_q->kind = DNC_DNS_KIND_TUNNEL;
    } else {
        out_q->kind = DNC_DNS_KIND_NODATA;
    }
    return DNC_OK;
}

dnc_err_t dnc_dns_extract_payload(const dnc_dns_query_t *q,
                                  dnc_qname_enc_t enc,
                                  uint8_t *out_raw, size_t out_cap, size_t *out_len) {
    if (!q || q->kind != DNC_DNS_KIND_TUNNEL) {
        return DNC_ERR_DNS;
    }
    return (enc == DNC_ENC_BASE62)
        ? dnc_b62_decode(q->sub_flat, q->sub_flat_len, out_raw, out_cap, out_len)
        : dnc_b36_decode(q->sub_flat, q->sub_flat_len, out_raw, out_cap, out_len);
}

static void rr_xor_mask(uint8_t *buf, size_t len, uint16_t dns_id, uint8_t idx) {
    uint32_t s = ((uint32_t)dns_id << 8) ^ ((uint32_t)idx * 0x9E3779B1U) ^ 0xA5A55A5AU;
    for (size_t i = 0U; i < len; i++) {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        buf[i] ^= (uint8_t)(s & 0xFFU);
    }
}

static dnc_err_t write_answer_prefix(const uint8_t *req_wire, size_t req_len,
                                     const dnc_dns_query_t *q,
                                     uint8_t rcode,
                                     uint16_t ancount, uint16_t nscount, uint16_t arcount,
                                     uint8_t *out, size_t out_cap, size_t *out_pos) {
    size_t copy_len = DNC_DNS_HDR_LEN + q->question_wire_len;
    if (req_len < copy_len || out_cap < copy_len) {
        return DNC_ERR_OVERFLOW;
    }
    memcpy(out, req_wire, copy_len);

    uint16_t flags = (uint16_t)(0x8400U | (q->rd ? 0x0100U : 0U) | (rcode & 0x0FU));
    dnc_put_be16(out + 2,  flags);
    dnc_put_be16(out + 4,  1U);
    dnc_put_be16(out + 6,  ancount);
    dnc_put_be16(out + 8,  nscount);
    dnc_put_be16(out + 10, arcount);

    *out_pos = copy_len;
    return DNC_OK;
}

dnc_err_t dnc_dns_build_answer(const uint8_t *req_wire, size_t req_len,
                               const dnc_dns_query_t *q,
                               dnc_carrier_t carrier,
                               uint32_t ttl,
                               uint16_t server_edns_size,
                               const uint8_t *payload, size_t payload_len,
                               uint8_t *out_wire, size_t out_cap, size_t *out_len) {
    if (!req_wire || !q || !out_wire || !out_len || (payload_len > 0U && !payload)) {
        return DNC_ERR_INVAL;
    }
    bool add_opt = (q->has_opt && server_edns_size > 0U);
    size_t pos = 0U;

    if (payload_len == 0U) {
        dnc_err_t err = write_answer_prefix(req_wire, req_len, q, DNC_RCODE_NOERROR,
                                            0U, 0U, add_opt ? 1U : 0U,
                                            out_wire, out_cap, &pos);
        if (err != DNC_OK) return err;
        if (add_opt) {
            err = write_opt_rr(server_edns_size, out_wire, out_cap, &pos);
            if (err != DNC_OK) return err;
        }
        *out_len = pos;
        return DNC_OK;
    }

    if (carrier == DNC_CARRIER_TXT_BIN || carrier == DNC_CARRIER_TXT_ASCII) {
        const uint8_t *src = payload;
        size_t src_len = payload_len;
        char ascii_buf[DNC_MAX_DNS_TCP_MSG];
        if (carrier == DNC_CARRIER_TXT_ASCII) {
            dnc_err_t err = b64u_encode(payload, payload_len, ascii_buf, sizeof(ascii_buf), &src_len);
            if (err != DNC_OK) return err;
            src = (const uint8_t *)ascii_buf;
        }

        size_t chunks = (src_len + 254U) / 255U;
        size_t rdata_len = src_len + chunks;
        if (rdata_len > 65535U) return DNC_ERR_OVERFLOW;

        dnc_err_t err = write_answer_prefix(req_wire, req_len, q, DNC_RCODE_NOERROR,
                                            1U, 0U, add_opt ? 1U : 0U,
                                            out_wire, out_cap, &pos);
        if (err != DNC_OK) return err;

        if (pos + 12U + rdata_len > out_cap) return DNC_ERR_OVERFLOW;

        out_wire[pos++] = 0xC0U;
        out_wire[pos++] = 0x0CU;
        dnc_put_be16(out_wire + pos, DNC_RR_TXT);        pos += 2U;
        dnc_put_be16(out_wire + pos, DNC_DNS_CLASS_IN);  pos += 2U;
        dnc_put_be32(out_wire + pos, ttl);               pos += 4U;
        dnc_put_be16(out_wire + pos, (uint16_t)rdata_len); pos += 2U;

        size_t rem = src_len;
        size_t off = 0U;
        while (rem > 0U) {
            size_t c = (rem > 255U) ? 255U : rem;
            out_wire[pos++] = (uint8_t)c;
            memcpy(out_wire + pos, src + off, c);
            pos += c;
            off += c;
            rem -= c;
        }

        if (add_opt) {
            err = write_opt_rr(server_edns_size, out_wire, out_cap, &pos);
            if (err != DNC_OK) return err;
        }
        *out_len = pos;
        return DNC_OK;
    }

    if (carrier == DNC_CARRIER_AAAA) {
        if (payload_len > 3300U) return DNC_ERR_OVERFLOW;
        uint8_t framed[3312];
        dnc_put_be16(framed, (uint16_t)payload_len);
        memcpy(framed + 2U, payload, payload_len);
        size_t framed_len = payload_len + 2U;
        size_t n_rr = (framed_len + 12U) / 13U;
        if (n_rr > 255U) return DNC_ERR_OVERFLOW;

        dnc_err_t err = write_answer_prefix(req_wire, req_len, q, DNC_RCODE_NOERROR,
                                            (uint16_t)n_rr, 0U, add_opt ? 1U : 0U,
                                            out_wire, out_cap, &pos);
        if (err != DNC_OK) return err;

        for (size_t idx = 0U; idx < n_rr; idx++) {
            if (pos + 28U > out_cap) return DNC_ERR_OVERFLOW;
            out_wire[pos++] = 0xC0U;
            out_wire[pos++] = 0x0CU;
            dnc_put_be16(out_wire + pos, DNC_RR_AAAA);       pos += 2U;
            dnc_put_be16(out_wire + pos, DNC_DNS_CLASS_IN);  pos += 2U;
            dnc_put_be32(out_wire + pos, ttl);               pos += 4U;
            dnc_put_be16(out_wire + pos, 16U);               pos += 2U;

            uint8_t rr[16];
            rr[0] = 0x26U;
            rr[1] = 0x06U;
            rr[2] = (uint8_t)idx;
            memset(rr + 3U, 0, 13U);
            size_t off = idx * 13U;
            size_t take = (framed_len - off > 13U) ? 13U : (framed_len - off);
            memcpy(rr + 3U, framed + off, take);

            uint8_t idx_mask = (uint8_t)((q->id ^ (q->id >> 8) ^ 0x5AU) & 0xFFU);
            rr[2] = (uint8_t)(idx ^ idx_mask);
            rr_xor_mask(rr + 3U, 13U, q->id, (uint8_t)idx);

            memcpy(out_wire + pos, rr, 16U);
            pos += 16U;
        }

        if (add_opt) {
            err = write_opt_rr(server_edns_size, out_wire, out_cap, &pos);
            if (err != DNC_OK) return err;
        }
        *out_len = pos;
        return DNC_OK;
    }

    if (carrier == DNC_CARRIER_A) {
        if (payload_len > 500U) return DNC_ERR_OVERFLOW;
        uint8_t framed[512];
        dnc_put_be16(framed, (uint16_t)payload_len);
        memcpy(framed + 2U, payload, payload_len);
        size_t framed_len = payload_len + 2U;
        size_t n_rr = (framed_len + 1U) / 2U;
        if (n_rr > 255U) return DNC_ERR_OVERFLOW;

        dnc_err_t err = write_answer_prefix(req_wire, req_len, q, DNC_RCODE_NOERROR,
                                            (uint16_t)n_rr, 0U, add_opt ? 1U : 0U,
                                            out_wire, out_cap, &pos);
        if (err != DNC_OK) return err;

        uint8_t idx_mask = (uint8_t)((q->id ^ (q->id >> 8) ^ 0x3CU) & 0xFFU);
        for (size_t idx = 0U; idx < n_rr; idx++) {
            if (pos + 16U > out_cap) return DNC_ERR_OVERFLOW;
            out_wire[pos++] = 0xC0U;
            out_wire[pos++] = 0x0CU;
            dnc_put_be16(out_wire + pos, DNC_RR_A);          pos += 2U;
            dnc_put_be16(out_wire + pos, DNC_DNS_CLASS_IN);  pos += 2U;
            dnc_put_be32(out_wire + pos, ttl);               pos += 4U;
            dnc_put_be16(out_wire + pos, 4U);                pos += 2U;

            uint8_t rr[4];
            rr[0] = 104U;
            rr[1] = (uint8_t)(idx ^ idx_mask);
            size_t off = idx * 2U;
            rr[2] = framed[off];
            rr[3] = (off + 1U < framed_len) ? framed[off + 1U] : 0U;
            rr_xor_mask(rr + 2U, 2U, q->id, (uint8_t)idx);

            memcpy(out_wire + pos, rr, 4U);
            pos += 4U;
        }

        if (add_opt) {
            err = write_opt_rr(server_edns_size, out_wire, out_cap, &pos);
            if (err != DNC_OK) return err;
        }
        *out_len = pos;
        return DNC_OK;
    }

    return DNC_ERR_INVAL;
}

dnc_err_t dnc_dns_build_soa_reply(const uint8_t *req_wire, size_t req_len,
                                  const dnc_dns_query_t *q,
                                  uint8_t rcode,
                                  const char *zone,
                                  uint16_t server_edns_size,
                                  uint8_t *out_wire, size_t out_cap, size_t *out_len) {
    if (!req_wire || !q || !zone || !out_wire || !out_len) {
        return DNC_ERR_INVAL;
    }
    bool add_opt = (q->has_opt && server_edns_size > 0U);
    size_t pos = 0U;
    dnc_err_t err = write_answer_prefix(req_wire, req_len, q, rcode,
                                        0U, 1U, add_opt ? 1U : 0U,
                                        out_wire, out_cap, &pos);
    if (err != DNC_OK) return err;

    err = write_dotted_name(zone, strlen(zone), out_wire, out_cap, &pos);
    if (err != DNC_OK) return err;
    if (pos + 10U > out_cap) return DNC_ERR_OVERFLOW;
    dnc_put_be16(out_wire + pos, DNC_RR_SOA);        pos += 2U;
    dnc_put_be16(out_wire + pos, DNC_DNS_CLASS_IN);  pos += 2U;
    dnc_put_be32(out_wire + pos, 300U);              pos += 4U;
    size_t rdlen_pos = pos;
    pos += 2U;

    size_t rdata_start = pos;

    char mname[DNC_MAX_QNAME_CHARS + 16U];
    char rname[DNC_MAX_QNAME_CHARS + 16U];
    size_t zlen = trim_trailing_dot(zone, strlen(zone));
    if (zlen + 12U >= sizeof(rname)) return DNC_ERR_OVERFLOW;
    memcpy(mname, "ns1.", 4U);
    memcpy(mname + 4U, zone, zlen);
    mname[4U + zlen] = '\0';
    memcpy(rname, "hostmaster.", 11U);
    memcpy(rname + 11U, zone, zlen);
    rname[11U + zlen] = '\0';

    err = write_dotted_name(mname, 4U + zlen, out_wire, out_cap, &pos);
    if (err != DNC_OK) return err;
    err = write_dotted_name(rname, 11U + zlen, out_wire, out_cap, &pos);
    if (err != DNC_OK) return err;

    if (pos + 20U > out_cap) return DNC_ERR_OVERFLOW;
    dnc_put_be32(out_wire + pos, 2027010101U); pos += 4U;
    dnc_put_be32(out_wire + pos, 7200U);       pos += 4U;
    dnc_put_be32(out_wire + pos, 1800U);       pos += 4U;
    dnc_put_be32(out_wire + pos, 1209600U);    pos += 4U;
    dnc_put_be32(out_wire + pos, 300U);        pos += 4U;

    dnc_put_be16(out_wire + rdlen_pos, (uint16_t)(pos - rdata_start));

    if (add_opt) {
        err = write_opt_rr(server_edns_size, out_wire, out_cap, &pos);
        if (err != DNC_OK) return err;
    }
    *out_len = pos;
    return DNC_OK;
}

dnc_err_t dnc_dns_parse_answer(const uint8_t *wire, size_t wire_len,
                               dnc_carrier_t expected_carrier,
                               dnc_dns_response_t *out_meta,
                               uint8_t *out_payload, size_t out_cap, size_t *out_len) {
    if (!wire || !out_meta || !out_len) {
        return DNC_ERR_INVAL;
    }
    if (wire_len < DNC_DNS_HDR_LEN) {
        return DNC_ERR_SHORT;
    }
    memset(out_meta, 0, sizeof(*out_meta));
    *out_len = 0U;

    out_meta->id      = dnc_get_be16(wire + 0);
    out_meta->flags   = dnc_get_be16(wire + 2);
    out_meta->qr      = (out_meta->flags & 0x8000U) != 0U;
    out_meta->tc      = (out_meta->flags & 0x0200U) != 0U;
    out_meta->rcode   = (uint8_t)(out_meta->flags & 0x000FU);
    uint16_t qdcount  = dnc_get_be16(wire + 4);
    out_meta->ancount = dnc_get_be16(wire + 6);

    if (!out_meta->qr) {
        return DNC_ERR_DNS;
    }
    if (out_meta->rcode != DNC_RCODE_NOERROR || out_meta->ancount == 0U) {
        return DNC_OK;
    }

    size_t pos = DNC_DNS_HDR_LEN;
    for (uint16_t i = 0U; i < qdcount; i++) {
        if (skip_wire_name(wire, wire_len, &pos) != DNC_OK || pos + 4U > wire_len) {
            return DNC_ERR_DNS;
        }
        if (i == 0U) {
            out_meta->qtype = dnc_get_be16(wire + pos);
        }
        pos += 4U;
    }

    if (expected_carrier == DNC_CARRIER_TXT_BIN || expected_carrier == DNC_CARRIER_TXT_ASCII) {
        char ascii_tmp[DNC_MAX_DNS_TCP_MSG];
        size_t total = 0U;

        for (uint16_t i = 0U; i < out_meta->ancount; i++) {
            if (skip_wire_name(wire, wire_len, &pos) != DNC_OK || pos + 10U > wire_len) {
                return DNC_ERR_DNS;
            }
            uint16_t rtype = dnc_get_be16(wire + pos);
            uint16_t rdlen = dnc_get_be16(wire + pos + 8U);
            pos += 10U;
            if (pos + rdlen > wire_len) return DNC_ERR_DNS;

            if (rtype == DNC_RR_TXT) {
                size_t end = pos + rdlen;
                size_t p = pos;
                while (p < end) {
                    uint8_t slen = wire[p++];
                    if (p + slen > end) return DNC_ERR_DNS;
                    if (expected_carrier == DNC_CARRIER_TXT_BIN) {
                        if (!out_payload || total + slen > out_cap) return DNC_ERR_OVERFLOW;
                        memcpy(out_payload + total, wire + p, slen);
                    } else {
                        if (total + slen > sizeof(ascii_tmp)) return DNC_ERR_OVERFLOW;
                        memcpy(ascii_tmp + total, wire + p, slen);
                    }
                    total += slen;
                    p += slen;
                }
            }
            pos += rdlen;
        }

        if (expected_carrier == DNC_CARRIER_TXT_ASCII && total > 0U) {
            dnc_err_t err = b64u_decode(ascii_tmp, total, out_payload, out_cap, out_len);
            if (err != DNC_OK) return err;
            out_meta->payload_len = *out_len;
        } else {
            *out_len = total;
            out_meta->payload_len = total;
        }
        return DNC_OK;
    }

    if (expected_carrier == DNC_CARRIER_AAAA) {
        uint8_t framed[3315];
        uint8_t seen[256];
        memset(seen, 0, sizeof(seen));
        size_t max_idx = 0U;
        size_t count = 0U;
        uint8_t idx_mask = (uint8_t)((out_meta->id ^ (out_meta->id >> 8) ^ 0x5AU) & 0xFFU);

        for (uint16_t i = 0U; i < out_meta->ancount; i++) {
            if (skip_wire_name(wire, wire_len, &pos) != DNC_OK || pos + 10U > wire_len) {
                return DNC_ERR_DNS;
            }
            uint16_t rtype = dnc_get_be16(wire + pos);
            uint16_t rdlen = dnc_get_be16(wire + pos + 8U);
            pos += 10U;
            if (pos + rdlen > wire_len) return DNC_ERR_DNS;

            if (rtype == DNC_RR_AAAA && rdlen == 16U) {
                uint8_t idx = (uint8_t)(wire[pos + 2U] ^ idx_mask);
                if (!seen[idx]) {
                    uint8_t chunk[13];
                    memcpy(chunk, wire + pos + 3U, 13U);
                    rr_xor_mask(chunk, 13U, out_meta->id, idx);
                    memcpy(framed + ((size_t)idx * 13U), chunk, 13U);
                    seen[idx] = 1U;
                    count++;
                    if (idx > max_idx) max_idx = idx;
                }
            }
            pos += rdlen;
        }

        if (count == 0U || !seen[0]) return DNC_ERR_DNS;
        uint16_t plen = dnc_get_be16(framed);
        size_t need_rrs = ((size_t)plen + 2U + 12U) / 13U;
        if (need_rrs == 0U || need_rrs > 255U || count < need_rrs) return DNC_ERR_DNS;
        for (size_t k = 0U; k < need_rrs; k++) {
            if (!seen[k]) return DNC_ERR_DNS;
        }
        if (!out_payload || out_cap < plen) return DNC_ERR_OVERFLOW;
        memcpy(out_payload, framed + 2U, plen);
        *out_len = plen;
        out_meta->payload_len = plen;
        return DNC_OK;
    }

    if (expected_carrier == DNC_CARRIER_A) {
        uint8_t framed[512];
        uint8_t seen[256];
        memset(seen, 0, sizeof(seen));
        size_t count = 0U;
        uint8_t idx_mask = (uint8_t)((out_meta->id ^ (out_meta->id >> 8) ^ 0x3CU) & 0xFFU);

        for (uint16_t i = 0U; i < out_meta->ancount; i++) {
            if (skip_wire_name(wire, wire_len, &pos) != DNC_OK || pos + 10U > wire_len) {
                return DNC_ERR_DNS;
            }
            uint16_t rtype = dnc_get_be16(wire + pos);
            uint16_t rdlen = dnc_get_be16(wire + pos + 8U);
            pos += 10U;
            if (pos + rdlen > wire_len) return DNC_ERR_DNS;

            if (rtype == DNC_RR_A && rdlen == 4U) {
                uint8_t idx = (uint8_t)(wire[pos + 1U] ^ idx_mask);
                if (!seen[idx]) {
                    uint8_t chunk[2];
                    chunk[0] = wire[pos + 2U];
                    chunk[1] = wire[pos + 3U];
                    rr_xor_mask(chunk, 2U, out_meta->id, idx);
                    framed[(size_t)idx * 2U]      = chunk[0];
                    framed[(size_t)idx * 2U + 1U] = chunk[1];
                    seen[idx] = 1U;
                    count++;
                }
            }
            pos += rdlen;
        }

        if (count == 0U || !seen[0]) return DNC_ERR_DNS;
        uint16_t plen = dnc_get_be16(framed);
        size_t need_rrs = ((size_t)plen + 2U + 1U) / 2U;
        if (need_rrs == 0U || need_rrs > 255U || count < need_rrs) return DNC_ERR_DNS;
        for (size_t k = 0U; k < need_rrs; k++) {
            if (!seen[k]) return DNC_ERR_DNS;
        }
        if (!out_payload || out_cap < plen) return DNC_ERR_OVERFLOW;
        memcpy(out_payload, framed + 2U, plen);
        *out_len = plen;
        out_meta->payload_len = plen;
        return DNC_OK;
    }

    return DNC_ERR_INVAL;
}
