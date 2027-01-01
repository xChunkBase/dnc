#include "io/dnc_proxy.h"
#include "core/dnc_dns.h"
#include "io/dnc_os.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* RFC 2544 benchmark range (198.18.0.1+) used for local Fake-IP hostname mapping. */
#define FAKEIP_BASE 0xC6120001U

void dnc_fakeip_init(dnc_fakeip_t *f) {
    if (f) memset(f, 0, sizeof(*f));
}

uint32_t dnc_fakeip_assign(dnc_fakeip_t *f, const char *hostname) {
    if (!f || !hostname || hostname[0] == '\0') return 0U;

    for (uint32_t i = 0U; i < DNC_FAKEIP_POOL_CAP; i++) {
        if (f->names[i][0] != '\0' && strcmp(f->names[i], hostname) == 0) {
            return FAKEIP_BASE + i;
        }
    }
    uint32_t slot = f->next_idx % DNC_FAKEIP_POOL_CAP;
    f->next_idx++;
    size_t len = strlen(hostname);
    if (len >= sizeof(f->names[slot])) len = sizeof(f->names[slot]) - 1U;
    memcpy(f->names[slot], hostname, len);
    f->names[slot][len] = '\0';
    return FAKEIP_BASE + slot;
}

bool dnc_fakeip_lookup(const dnc_fakeip_t *f, uint32_t ip_host, char *out_host, size_t cap) {
    if (!f || !out_host || cap == 0U) return false;
    if (ip_host < FAKEIP_BASE || ip_host >= FAKEIP_BASE + DNC_FAKEIP_POOL_CAP) {
        return false;
    }
    uint32_t slot = ip_host - FAKEIP_BASE;
    if (f->names[slot][0] == '\0') return false;
    size_t len = strlen(f->names[slot]);
    if (len + 1U > cap) return false;
    memcpy(out_host, f->names[slot], len + 1U);
    return true;
}

dnc_err_t dnc_fakeip_handle_dns(dnc_fakeip_t *f,
                                const uint8_t *req, size_t req_len,
                                uint8_t *out_rsp, size_t out_cap, size_t *out_len) {
    if (!f || !req || !out_rsp || !out_len) return DNC_ERR_INVAL;
    dnc_dns_query_t q;
    dnc_err_t err = dnc_dns_parse_query(req, req_len, NULL, 0U, &q);
    if (err != DNC_OK) return err;

    size_t hdr_q = DNC_DNS_HDR_LEN + q.question_wire_len;
    if (req_len < hdr_q || out_cap < hdr_q + 16U) return DNC_ERR_OVERFLOW;
    memcpy(out_rsp, req, hdr_q);

    if (q.qtype == DNC_RR_A && q.qname_len > 0U) {
        uint32_t ip_h = dnc_fakeip_assign(f, q.qname);
        dnc_put_be16(out_rsp + 2,  0x8180U);
        dnc_put_be16(out_rsp + 4,  1U);
        dnc_put_be16(out_rsp + 6,  1U);
        dnc_put_be16(out_rsp + 8,  0U);
        dnc_put_be16(out_rsp + 10, 0U);

        size_t pos = hdr_q;
        out_rsp[pos++] = 0xC0U;
        out_rsp[pos++] = 0x0CU;
        dnc_put_be16(out_rsp + pos, DNC_RR_A);         pos += 2U;
        dnc_put_be16(out_rsp + pos, DNC_DNS_CLASS_IN); pos += 2U;
        dnc_put_be32(out_rsp + pos, 10U);              pos += 4U;
        dnc_put_be16(out_rsp + pos, 4U);               pos += 2U;
        dnc_put_be32(out_rsp + pos, ip_h);             pos += 4U;
        *out_len = pos;
        return DNC_OK;
    }

    dnc_put_be16(out_rsp + 2,  0x8180U);
    dnc_put_be16(out_rsp + 4,  1U);
    dnc_put_be16(out_rsp + 6,  0U);
    dnc_put_be16(out_rsp + 8,  0U);
    dnc_put_be16(out_rsp + 10, 0U);
    *out_len = hdr_q;
    return DNC_OK;
}

void dnc_proxy_init(dnc_proxy_conn_t *pc, uint32_t stream_id) {
    if (!pc) return;
    memset(pc, 0, sizeof(*pc));
    pc->state            = DNC_PROXY_INIT;
    pc->target.stream_id = stream_id;
}

static void maybe_translate_fakeip(dnc_fr_open_t *t, const dnc_fakeip_t *fakeip) {
    if (!fakeip || t->atyp != DNC_ATYP_IPV4 || t->addr_len != 4U) return;
    uint32_t ip_h = dnc_get_be32(t->addr);
    char host[256];
    if (dnc_fakeip_lookup(fakeip, ip_h, host, sizeof(host))) {
        size_t hlen = strlen(host);
        if (hlen > 0U && hlen <= 255U) {
            t->atyp     = DNC_ATYP_DOMAIN;
            t->addr_len = (uint8_t)hlen;
            memcpy(t->addr, host, hlen);
            t->addr[hlen] = '\0';
        }
    }
}

dnc_err_t dnc_proxy_feed(dnc_proxy_conn_t *pc,
                         const dnc_fakeip_t *fakeip_opt,
                         const uint8_t *in, size_t in_len,
                         uint8_t *out_reply, size_t reply_cap, size_t *out_reply_len) {
    if (!pc || !out_reply || !out_reply_len) return DNC_ERR_INVAL;
    *out_reply_len = 0U;
    if (in_len > 0U) {
        if (pc->buf_len + in_len > sizeof(pc->buf)) {
            pc->state = DNC_PROXY_ERR;
            return DNC_ERR_OVERFLOW;
        }
        memcpy(pc->buf + pc->buf_len, in, in_len);
        pc->buf_len += in_len;
    }

    if (pc->state == DNC_PROXY_INIT) {
        if (pc->buf_len < 1U) return DNC_ERR_AGAIN;
        if (pc->buf[0] == 0x05U) {
            if (pc->buf_len < 2U) return DNC_ERR_AGAIN;
            size_t need = 2U + (size_t)pc->buf[1];
            if (pc->buf_len < need) return DNC_ERR_AGAIN;
            if (reply_cap < 2U) return DNC_ERR_OVERFLOW;
            out_reply[0] = 0x05U;
            out_reply[1] = 0x00U;
            *out_reply_len = 2U;

            pc->buf_len -= need;
            if (pc->buf_len > 0U) memmove(pc->buf, pc->buf + need, pc->buf_len);
            pc->state = DNC_PROXY_SOCKS5_REQ;
        } else if (pc->buf[0] == 'C') {
            pc->is_http = true;
            pc->state   = DNC_PROXY_HTTP_HDR;
        } else {
            pc->state = DNC_PROXY_ERR;
            return DNC_ERR_PROTO;
        }
    }

    if (pc->state == DNC_PROXY_SOCKS5_REQ) {
        if (pc->buf_len < 7U) return DNC_ERR_AGAIN;
        if (pc->buf[0] != 0x05U || pc->buf[1] != 0x01U) {
            pc->state = DNC_PROXY_ERR;
            return DNC_ERR_PROTO;
        }
        uint8_t atyp = pc->buf[3];
        size_t need = 0U;
        if (atyp == 0x01U) {
            need = 10U;
            if (pc->buf_len < need) return DNC_ERR_AGAIN;
            pc->target.atyp     = DNC_ATYP_IPV4;
            pc->target.addr_len = 4U;
            memcpy(pc->target.addr, pc->buf + 4U, 4U);
            pc->target.port     = dnc_get_be16(pc->buf + 8U);
        } else if (atyp == 0x03U) {
            uint8_t dlen = pc->buf[4];
            need = 7U + (size_t)dlen;
            if (pc->buf_len < need) return DNC_ERR_AGAIN;
            pc->target.atyp     = DNC_ATYP_DOMAIN;
            pc->target.addr_len = dlen;
            memcpy(pc->target.addr, pc->buf + 5U, dlen);
            pc->target.addr[dlen] = '\0';
            pc->target.port     = dnc_get_be16(pc->buf + 5U + dlen);
        } else if (atyp == 0x04U) {
            need = 22U;
            if (pc->buf_len < need) return DNC_ERR_AGAIN;
            pc->target.atyp     = DNC_ATYP_IPV6;
            pc->target.addr_len = 16U;
            memcpy(pc->target.addr, pc->buf + 4U, 16U);
            pc->target.port     = dnc_get_be16(pc->buf + 20U);
        } else {
            pc->state = DNC_PROXY_ERR;
            return DNC_ERR_PROTO;
        }

        maybe_translate_fakeip(&pc->target, fakeip_opt);

        static const uint8_t ok_rep[10] = { 0x05, 0x00, 0x00, 0x01, 0,0,0,0, 0,0 };
        if (reply_cap < *out_reply_len + sizeof(ok_rep)) return DNC_ERR_OVERFLOW;
        memcpy(out_reply + *out_reply_len, ok_rep, sizeof(ok_rep));
        *out_reply_len += sizeof(ok_rep);

        pc->early_data = pc->buf + need;
        pc->early_len  = pc->buf_len - need;
        pc->state      = DNC_PROXY_READY;
        return DNC_OK;
    }

    if (pc->state == DNC_PROXY_HTTP_HDR) {
        size_t hdr_end = 0U;
        for (size_t i = 0U; i + 3U < pc->buf_len; i++) {
            if (pc->buf[i] == '\r' && pc->buf[i + 1U] == '\n' &&
                pc->buf[i + 2U] == '\r' && pc->buf[i + 3U] == '\n') {
                hdr_end = i + 4U;
                break;
            }
        }
        if (hdr_end == 0U) return DNC_ERR_AGAIN;

        char hostport[280];
        if (sscanf((const char *)pc->buf, "CONNECT %279s", hostport) != 1) {
            pc->state = DNC_PROXY_ERR;
            return DNC_ERR_PROTO;
        }
        char *colon = strrchr(hostport, ':');
        if (!colon) { pc->state = DNC_PROXY_ERR; return DNC_ERR_PROTO; }
        *colon = '\0';
        int port = atoi(colon + 1);
        if (port <= 0 || port > 65535) { pc->state = DNC_PROXY_ERR; return DNC_ERR_PROTO; }

        char *host = hostport;
        if (host[0] == '[') {
            host++;
            char *rb = strchr(host, ']');
            if (rb) *rb = '\0';
        }
        size_t hlen = strlen(host);
        if (hlen == 0U || hlen > 255U) { pc->state = DNC_PROXY_ERR; return DNC_ERR_PROTO; }

        struct in_addr in4;
        if (inet_pton(AF_INET, host, &in4) == 1) {
            pc->target.atyp     = DNC_ATYP_IPV4;
            pc->target.addr_len = 4U;
            memcpy(pc->target.addr, &in4, 4U);
        } else {
            pc->target.atyp     = DNC_ATYP_DOMAIN;
            pc->target.addr_len = (uint8_t)hlen;
            memcpy(pc->target.addr, host, hlen);
            pc->target.addr[hlen] = '\0';
        }
        pc->target.port = (uint16_t)port;
        maybe_translate_fakeip(&pc->target, fakeip_opt);

        static const char http_ok[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
        size_t rlen = sizeof(http_ok) - 1U;
        if (reply_cap < rlen) return DNC_ERR_OVERFLOW;
        memcpy(out_reply, http_ok, rlen);
        *out_reply_len = rlen;

        pc->early_data = pc->buf + hdr_end;
        pc->early_len  = pc->buf_len - hdr_end;
        pc->state      = DNC_PROXY_READY;
        return DNC_OK;
    }

    return DNC_ERR_PROTO;
}
