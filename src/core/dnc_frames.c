#include "core/dnc_frames.h"
#include <string.h>

/* QUIC-style 1/2/4/8-byte variable-length integer encoding (RFC 9000 section 16). */
size_t dnc_varint_len(uint64_t v) {
    if (v < (1ULL << 6))  return 1U;
    if (v < (1ULL << 14)) return 2U;
    if (v < (1ULL << 30)) return 4U;
    return 8U;
}

dnc_err_t dnc_varint_put(uint8_t *buf, size_t cap, size_t *io_pos, uint64_t v) {
    if (v >= (1ULL << 62)) return DNC_ERR_OVERFLOW;
    size_t pos = *io_pos;
    if (v < (1ULL << 6)) {
        if (pos + 1U > cap) return DNC_ERR_OVERFLOW;
        buf[pos++] = (uint8_t)v;
    } else if (v < (1ULL << 14)) {
        if (pos + 2U > cap) return DNC_ERR_OVERFLOW;
        dnc_put_be16(buf + pos, (uint16_t)(v | 0x4000U));
        pos += 2U;
    } else if (v < (1ULL << 30)) {
        if (pos + 4U > cap) return DNC_ERR_OVERFLOW;
        dnc_put_be32(buf + pos, (uint32_t)(v | 0x80000000U));
        pos += 4U;
    } else {
        if (pos + 8U > cap) return DNC_ERR_OVERFLOW;
        dnc_put_be64(buf + pos, v | 0xC000000000000000ULL);
        pos += 8U;
    }
    *io_pos = pos;
    return DNC_OK;
}

dnc_err_t dnc_varint_get(const uint8_t *buf, size_t len, size_t *io_pos, uint64_t *out_v) {
    size_t pos = *io_pos;
    if (pos >= len) return DNC_ERR_SHORT;
    uint8_t first = buf[pos];
    uint8_t tag = (uint8_t)(first >> 6);
    if (tag == 0U) {
        *out_v = first & 0x3FU;
        *io_pos = pos + 1U;
        return DNC_OK;
    }
    if (tag == 1U) {
        if (pos + 2U > len) return DNC_ERR_SHORT;
        *out_v = (uint64_t)(dnc_get_be16(buf + pos) & 0x3FFFU);
        *io_pos = pos + 2U;
        return DNC_OK;
    }
    if (tag == 2U) {
        if (pos + 4U > len) return DNC_ERR_SHORT;
        *out_v = (uint64_t)(dnc_get_be32(buf + pos) & 0x3FFFFFFFU);
        *io_pos = pos + 4U;
        return DNC_OK;
    }
    if (pos + 8U > len) return DNC_ERR_SHORT;
    *out_v = dnc_get_be64(buf + pos) & 0x3FFFFFFFFFFFFFFFULL;
    *io_pos = pos + 8U;
    return DNC_OK;
}

uint16_t dnc_size_class_to_bytes(uint8_t cls6) {
    cls6 &= 0x3FU;
    if (cls6 <= 23U) return (uint16_t)(512U + (uint16_t)cls6 * 32U);
    if (cls6 <= 47U) return (uint16_t)(1280U + (uint16_t)(cls6 - 24U) * 128U);
    if (cls6 == 63U) return 16384U;
    return (uint16_t)(4608U + (uint16_t)(cls6 - 48U) * 768U);
}

uint8_t dnc_bytes_to_size_class(uint16_t bytes) {
    uint8_t best = 0U;
    for (uint8_t c = 0U; c < 64U; c++) {
        if (dnc_size_class_to_bytes(c) <= bytes) {
            best = c;
        } else {
            break;
        }
    }
    return best;
}

uint8_t dnc_pack_up_ctrl(uint8_t hold_cls, uint16_t max_down_bytes) {
    uint8_t sc = dnc_bytes_to_size_class(max_down_bytes);
    return (uint8_t)(((hold_cls & 0x03U) << 6) | (sc & 0x3FU));
}

void dnc_unpack_up_ctrl(uint8_t byte, uint8_t *out_hold_cls, uint16_t *out_max_down_bytes) {
    if (out_hold_cls)       *out_hold_cls       = (uint8_t)(byte >> 6);
    if (out_max_down_bytes) *out_max_down_bytes = dnc_size_class_to_bytes(byte & 0x3FU);
}

dnc_err_t dnc_put_fr_ack(uint8_t *buf, size_t cap, size_t *io_pos, const dnc_fr_ack_t *fr) {
    if (!fr || fr->range_count == 0U || fr->range_count > DNC_MAX_ACK_RANGES) {
        return DNC_ERR_INVAL;
    }
    size_t saved = *io_pos;
    size_t pos = saved;
    if (pos + 1U > cap) return DNC_ERR_OVERFLOW;
    buf[pos++] = DNC_FR_ACK;

    dnc_err_t err;
    if ((err = dnc_varint_put(buf, cap, &pos, fr->largest_pn)) != DNC_OK) goto fail;
    if ((err = dnc_varint_put(buf, cap, &pos, fr->ack_delay_ms)) != DNC_OK) goto fail;
    if ((err = dnc_varint_put(buf, cap, &pos, (uint64_t)(fr->range_count - 1U))) != DNC_OK) goto fail;

    if (fr->ranges[0].end < fr->ranges[0].start) { err = DNC_ERR_INVAL; goto fail; }
    uint64_t first_len = fr->ranges[0].end - fr->ranges[0].start;
    if ((err = dnc_varint_put(buf, cap, &pos, first_len)) != DNC_OK) goto fail;

    uint64_t prev_start = fr->ranges[0].start;
    for (uint8_t i = 1U; i < fr->range_count; i++) {
        if (fr->ranges[i].end < fr->ranges[i].start || prev_start < fr->ranges[i].end + 2ULL) {
            err = DNC_ERR_INVAL;
            goto fail;
        }
        uint64_t gap = prev_start - fr->ranges[i].end - 2ULL;
        uint64_t rlen = fr->ranges[i].end - fr->ranges[i].start;
        if ((err = dnc_varint_put(buf, cap, &pos, gap)) != DNC_OK) goto fail;
        if ((err = dnc_varint_put(buf, cap, &pos, rlen)) != DNC_OK) goto fail;
        prev_start = fr->ranges[i].start;
    }

    *io_pos = pos;
    return DNC_OK;
fail:
    *io_pos = saved;
    return err;
}

dnc_err_t dnc_put_fr_lost(uint8_t *buf, size_t cap, size_t *io_pos, const dnc_fr_lost_t *fr) {
    if (!fr || fr->count == 0U || fr->count > DNC_MAX_LOST_PNS) {
        return DNC_ERR_INVAL;
    }
    size_t saved = *io_pos;
    size_t pos = saved;
    if (pos + 2U > cap) return DNC_ERR_OVERFLOW;
    buf[pos++] = DNC_FR_LOST;
    buf[pos++] = fr->count;

    dnc_err_t err;
    if ((err = dnc_varint_put(buf, cap, &pos, fr->pns[0])) != DNC_OK) goto fail;
    for (uint8_t i = 1U; i < fr->count; i++) {
        if (fr->pns[i] <= fr->pns[i - 1U]) { err = DNC_ERR_INVAL; goto fail; }
        uint64_t delta = fr->pns[i] - fr->pns[i - 1U] - 1ULL;
        if ((err = dnc_varint_put(buf, cap, &pos, delta)) != DNC_OK) goto fail;
    }

    *io_pos = pos;
    return DNC_OK;
fail:
    *io_pos = saved;
    return err;
}

dnc_err_t dnc_put_fr_stream(uint8_t *buf, size_t cap, size_t *io_pos,
                            const dnc_fr_stream_t *fr, bool is_last_in_pkt) {
    if (!fr || (fr->len > 0U && !fr->data)) {
        return DNC_ERR_INVAL;
    }
    size_t saved = *io_pos;
    size_t pos = saved;

    uint8_t flags = 0U;
    if (fr->fin)           flags |= DNC_FR_STREAM_FIN;
    if (!is_last_in_pkt)   flags |= DNC_FR_STREAM_LEN;
    if (fr->offset > 0ULL) flags |= DNC_FR_STREAM_OFF;

    if (pos + 1U > cap) return DNC_ERR_OVERFLOW;
    buf[pos++] = (uint8_t)(DNC_FR_STREAM_BASE + flags);

    dnc_err_t err;
    if ((err = dnc_varint_put(buf, cap, &pos, fr->stream_id)) != DNC_OK) goto fail;
    if (fr->offset > 0ULL) {
        if ((err = dnc_varint_put(buf, cap, &pos, fr->offset)) != DNC_OK) goto fail;
    }
    if (!is_last_in_pkt) {
        if ((err = dnc_varint_put(buf, cap, &pos, fr->len)) != DNC_OK) goto fail;
    }
    if (pos + fr->len > cap) { err = DNC_ERR_OVERFLOW; goto fail; }
    if (fr->len > 0U) {
        memcpy(buf + pos, fr->data, fr->len);
        pos += fr->len;
    }

    *io_pos = pos;
    return DNC_OK;
fail:
    *io_pos = saved;
    return err;
}

dnc_err_t dnc_put_fr_open(uint8_t *buf, size_t cap, size_t *io_pos, const dnc_fr_open_t *fr) {
    if (!fr || fr->addr_len == 0U) return DNC_ERR_INVAL;
    if (fr->atyp == DNC_ATYP_IPV4 && fr->addr_len != 4U)  return DNC_ERR_INVAL;
    if (fr->atyp == DNC_ATYP_IPV6 && fr->addr_len != 16U) return DNC_ERR_INVAL;

    size_t saved = *io_pos;
    size_t pos = saved;
    if (pos + 1U > cap) return DNC_ERR_OVERFLOW;
    buf[pos++] = DNC_FR_OPEN;

    dnc_err_t err;
    if ((err = dnc_varint_put(buf, cap, &pos, fr->stream_id)) != DNC_OK) goto fail;
    size_t need = 1U + ((fr->atyp == DNC_ATYP_DOMAIN) ? 1U : 0U) + fr->addr_len + 2U;
    if (pos + need > cap) { err = DNC_ERR_OVERFLOW; goto fail; }

    buf[pos++] = (uint8_t)fr->atyp;
    if (fr->atyp == DNC_ATYP_DOMAIN) {
        buf[pos++] = fr->addr_len;
    }
    memcpy(buf + pos, fr->addr, fr->addr_len);
    pos += fr->addr_len;
    dnc_put_be16(buf + pos, fr->port);
    pos += 2U;

    *io_pos = pos;
    return DNC_OK;
fail:
    *io_pos = saved;
    return err;
}

dnc_err_t dnc_put_fr_opened(uint8_t *buf, size_t cap, size_t *io_pos, uint32_t stream_id, uint8_t status) {
    size_t saved = *io_pos;
    size_t pos = saved;
    if (pos + 1U > cap) return DNC_ERR_OVERFLOW;
    buf[pos++] = DNC_FR_OPENED;
    dnc_err_t err = dnc_varint_put(buf, cap, &pos, stream_id);
    if (err != DNC_OK || pos + 1U > cap) { *io_pos = saved; return (err != DNC_OK) ? err : DNC_ERR_OVERFLOW; }
    buf[pos++] = status;
    *io_pos = pos;
    return DNC_OK;
}

dnc_err_t dnc_put_fr_max_stream(uint8_t *buf, size_t cap, size_t *io_pos, uint32_t stream_id, uint64_t max_off) {
    size_t saved = *io_pos;
    size_t pos = saved;
    if (pos + 1U > cap) return DNC_ERR_OVERFLOW;
    buf[pos++] = DNC_FR_MAX_STREAM;
    dnc_err_t err;
    if ((err = dnc_varint_put(buf, cap, &pos, stream_id)) != DNC_OK) goto fail;
    if ((err = dnc_varint_put(buf, cap, &pos, max_off))   != DNC_OK) goto fail;
    *io_pos = pos;
    return DNC_OK;
fail:
    *io_pos = saved;
    return err;
}

dnc_err_t dnc_put_fr_reset(uint8_t *buf, size_t cap, size_t *io_pos, uint32_t stream_id, uint32_t err_code) {
    size_t saved = *io_pos;
    size_t pos = saved;
    if (pos + 1U > cap) return DNC_ERR_OVERFLOW;
    buf[pos++] = DNC_FR_RESET;
    dnc_err_t err;
    if ((err = dnc_varint_put(buf, cap, &pos, stream_id)) != DNC_OK) goto fail;
    if ((err = dnc_varint_put(buf, cap, &pos, err_code))  != DNC_OK) goto fail;
    *io_pos = pos;
    return DNC_OK;
fail:
    *io_pos = saved;
    return err;
}

dnc_err_t dnc_put_fr_rlnc(uint8_t *buf, size_t cap, size_t *io_pos,
                          const dnc_fr_rlnc_t *fr, bool is_last_in_pkt) {
    if (!fr || fr->k < 2U || fr->k > 32U || (fr->len > 0U && !fr->data)) return DNC_ERR_INVAL;
    size_t saved = *io_pos;
    size_t pos = saved;
    if (pos + 1U > cap) return DNC_ERR_OVERFLOW;
    buf[pos++] = is_last_in_pkt ? DNC_FR_RLNC : DNC_FR_RLNC_LEN;

    dnc_err_t err;
    if ((err = dnc_varint_put(buf, cap, &pos, fr->gen_id)) != DNC_OK) goto fail;
    if (pos + 3U > cap) { err = DNC_ERR_OVERFLOW; goto fail; }
    buf[pos++] = fr->k;
    dnc_put_be16(buf + pos, fr->seed);
    pos += 2U;

    if (!is_last_in_pkt) {
        if ((err = dnc_varint_put(buf, cap, &pos, fr->len)) != DNC_OK) goto fail;
    }
    if (pos + fr->len > cap) { err = DNC_ERR_OVERFLOW; goto fail; }
    if (fr->len > 0U) {
        memcpy(buf + pos, fr->data, fr->len);
        pos += fr->len;
    }
    *io_pos = pos;
    return DNC_OK;
fail:
    *io_pos = saved;
    return err;
}

dnc_err_t dnc_frame_next(const uint8_t *buf, size_t len, size_t *io_pos, dnc_frame_t *out_fr) {
    if (!buf || !io_pos || !out_fr) return DNC_ERR_INVAL;
    size_t pos = *io_pos;

    while (pos < len && buf[pos] == DNC_FR_PAD) {
        pos++;
    }
    if (pos >= len) {
        *io_pos = pos;
        return DNC_ERR_NOTFOUND;
    }

    uint8_t ftype = buf[pos++];
    memset(out_fr, 0, sizeof(*out_fr));
    dnc_err_t err;

    if (ftype >= DNC_FR_STREAM_BASE && ftype < DNC_FR_STREAM_BASE + 8U) {
        uint8_t flags = (uint8_t)(ftype - DNC_FR_STREAM_BASE);
        out_fr->type = DNC_FR_STREAM_BASE;
        out_fr->u.stream.fin = (flags & DNC_FR_STREAM_FIN) != 0U;

        uint64_t sid = 0ULL, off = 0ULL, flen = 0ULL;
        if ((err = dnc_varint_get(buf, len, &pos, &sid)) != DNC_OK) return err;
        if (sid > UINT32_MAX) return DNC_ERR_PROTO;
        out_fr->u.stream.stream_id = (uint32_t)sid;

        if ((flags & DNC_FR_STREAM_OFF) != 0U) {
            if ((err = dnc_varint_get(buf, len, &pos, &off)) != DNC_OK) return err;
        }
        out_fr->u.stream.offset = off;

        if ((flags & DNC_FR_STREAM_LEN) != 0U) {
            if ((err = dnc_varint_get(buf, len, &pos, &flen)) != DNC_OK) return err;
            if (flen > len - pos) return DNC_ERR_SHORT;
        } else {
            flen = len - pos;
        }
        out_fr->u.stream.data = buf + pos;
        out_fr->u.stream.len  = (size_t)flen;
        pos += (size_t)flen;
        *io_pos = pos;
        return DNC_OK;
    }

    switch (ftype) {
        case DNC_FR_ACK: {
            out_fr->type = DNC_FR_ACK;
            uint64_t largest = 0ULL, delay = 0ULL, extra = 0ULL, first_len = 0ULL;
            if ((err = dnc_varint_get(buf, len, &pos, &largest))   != DNC_OK) return err;
            if ((err = dnc_varint_get(buf, len, &pos, &delay))     != DNC_OK) return err;
            if ((err = dnc_varint_get(buf, len, &pos, &extra))     != DNC_OK) return err;
            if ((err = dnc_varint_get(buf, len, &pos, &first_len)) != DNC_OK) return err;
            if (extra >= DNC_MAX_ACK_RANGES || first_len > largest) return DNC_ERR_PROTO;

            out_fr->u.ack.largest_pn   = largest;
            out_fr->u.ack.ack_delay_ms = (uint32_t)delay;
            out_fr->u.ack.range_count  = (uint8_t)(extra + 1U);
            out_fr->u.ack.ranges[0].end   = largest;
            out_fr->u.ack.ranges[0].start = largest - first_len;

            uint64_t prev_start = out_fr->u.ack.ranges[0].start;
            for (uint8_t i = 1U; i <= (uint8_t)extra; i++) {
                uint64_t gap = 0ULL, rlen = 0ULL;
                if ((err = dnc_varint_get(buf, len, &pos, &gap))  != DNC_OK) return err;
                if ((err = dnc_varint_get(buf, len, &pos, &rlen)) != DNC_OK) return err;
                if (prev_start < gap + 2ULL) return DNC_ERR_PROTO;
                uint64_t end = prev_start - gap - 2ULL;
                if (rlen > end) return DNC_ERR_PROTO;
                out_fr->u.ack.ranges[i].end   = end;
                out_fr->u.ack.ranges[i].start = end - rlen;
                prev_start = out_fr->u.ack.ranges[i].start;
            }
            *io_pos = pos;
            return DNC_OK;
        }

        case DNC_FR_LOST: {
            out_fr->type = DNC_FR_LOST;
            if (pos >= len) return DNC_ERR_SHORT;
            uint8_t cnt = buf[pos++];
            if (cnt == 0U || cnt > DNC_MAX_LOST_PNS) return DNC_ERR_PROTO;
            out_fr->u.lost.count = cnt;
            uint64_t cur = 0ULL;
            if ((err = dnc_varint_get(buf, len, &pos, &cur)) != DNC_OK) return err;
            out_fr->u.lost.pns[0] = cur;
            for (uint8_t i = 1U; i < cnt; i++) {
                uint64_t delta = 0ULL;
                if ((err = dnc_varint_get(buf, len, &pos, &delta)) != DNC_OK) return err;
                cur += delta + 1ULL;
                out_fr->u.lost.pns[i] = cur;
            }
            *io_pos = pos;
            return DNC_OK;
        }

        case DNC_FR_OPEN: {
            out_fr->type = DNC_FR_OPEN;
            uint64_t sid = 0ULL;
            if ((err = dnc_varint_get(buf, len, &pos, &sid)) != DNC_OK) return err;
            if (sid > UINT32_MAX || pos >= len) return DNC_ERR_PROTO;
            out_fr->u.open.stream_id = (uint32_t)sid;
            uint8_t atyp = buf[pos++];
            uint8_t alen = 0U;
            if (atyp == DNC_ATYP_IPV4) {
                alen = 4U;
            } else if (atyp == DNC_ATYP_IPV6) {
                alen = 16U;
            } else if (atyp == DNC_ATYP_DOMAIN) {
                if (pos >= len) return DNC_ERR_SHORT;
                alen = buf[pos++];
                if (alen == 0U) return DNC_ERR_PROTO;
            } else {
                return DNC_ERR_PROTO;
            }
            if (pos + alen + 2U > len) return DNC_ERR_SHORT;
            out_fr->u.open.atyp     = (dnc_atyp_t)atyp;
            out_fr->u.open.addr_len = alen;
            memcpy(out_fr->u.open.addr, buf + pos, alen);
            out_fr->u.open.addr[alen] = '\0';
            pos += alen;
            out_fr->u.open.port = dnc_get_be16(buf + pos);
            pos += 2U;
            *io_pos = pos;
            return DNC_OK;
        }

        case DNC_FR_OPENED: {
            out_fr->type = DNC_FR_OPENED;
            uint64_t sid = 0ULL;
            if ((err = dnc_varint_get(buf, len, &pos, &sid)) != DNC_OK) return err;
            if (sid > UINT32_MAX || pos >= len) return DNC_ERR_SHORT;
            out_fr->u.opened.stream_id = (uint32_t)sid;
            out_fr->u.opened.status    = buf[pos++];
            *io_pos = pos;
            return DNC_OK;
        }

        case DNC_FR_MAX_STREAM: {
            out_fr->type = DNC_FR_MAX_STREAM;
            uint64_t sid = 0ULL, max_off = 0ULL;
            if ((err = dnc_varint_get(buf, len, &pos, &sid))     != DNC_OK) return err;
            if ((err = dnc_varint_get(buf, len, &pos, &max_off)) != DNC_OK) return err;
            if (sid > UINT32_MAX) return DNC_ERR_PROTO;
            out_fr->u.max_stream.stream_id = (uint32_t)sid;
            out_fr->u.max_stream.max_off   = max_off;
            *io_pos = pos;
            return DNC_OK;
        }

        case DNC_FR_RESET: {
            out_fr->type = DNC_FR_RESET;
            uint64_t sid = 0ULL, ec = 0ULL;
            if ((err = dnc_varint_get(buf, len, &pos, &sid)) != DNC_OK) return err;
            if ((err = dnc_varint_get(buf, len, &pos, &ec))  != DNC_OK) return err;
            if (sid > UINT32_MAX || ec > UINT32_MAX) return DNC_ERR_PROTO;
            out_fr->u.reset.stream_id = (uint32_t)sid;
            out_fr->u.reset.err_code  = (uint32_t)ec;
            *io_pos = pos;
            return DNC_OK;
        }

        case DNC_FR_RLNC:
        case DNC_FR_RLNC_LEN: {
            out_fr->type = DNC_FR_RLNC;
            uint64_t gid = 0ULL, dlen = 0ULL;
            if ((err = dnc_varint_get(buf, len, &pos, &gid)) != DNC_OK) return err;
            if (gid > UINT32_MAX || pos + 3U > len) return DNC_ERR_SHORT;
            out_fr->u.rlnc.gen_id = (uint32_t)gid;
            out_fr->u.rlnc.k      = buf[pos++];
            out_fr->u.rlnc.seed   = dnc_get_be16(buf + pos);
            pos += 2U;
            if (out_fr->u.rlnc.k < 2U || out_fr->u.rlnc.k > 32U) return DNC_ERR_PROTO;
            if (ftype == DNC_FR_RLNC_LEN) {
                if ((err = dnc_varint_get(buf, len, &pos, &dlen)) != DNC_OK) return err;
                if (dlen > len - pos) return DNC_ERR_SHORT;
            } else {
                dlen = len - pos;
            }
            out_fr->u.rlnc.data = buf + pos;
            out_fr->u.rlnc.len  = (size_t)dlen;
            pos += (size_t)dlen;
            *io_pos = pos;
            return DNC_OK;
        }

        default:
            return DNC_ERR_PROTO;
    }
}
