#include "io/dnc_hunter.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Stateless probe cookie bound to (resolver IP, port, 10s epoch, zone) to drop spoofed replies. */
static uint64_t hunter_compute_token(const uint8_t secret[16],
                                     uint32_t ip_host,
                                     uint16_t port,
                                     uint32_t epoch_10s,
                                     uint8_t domain_idx) {
    uint8_t msg[11];
    dnc_put_be32(msg + 0, ip_host);
    dnc_put_be16(msg + 4, port);
    dnc_put_be32(msg + 6, epoch_10s);
    msg[10] = domain_idx;
    return dnc_siphash24(secret, msg, sizeof(msg));
}

dnc_err_t dnc_hunter_init(dnc_hunter_t *h, double pps_limit, uint64_t now_us) {
    if (!h) return DNC_ERR_INVAL;
    memset(h, 0, sizeof(*h));
    h->udp_fd = dnc_udp_socket(AF_INET);
    if (h->udp_fd < 0) return DNC_ERR_PROTO;
    dnc_random_bytes(h->secret, sizeof(h->secret));
    h->pps_limit     = (pps_limit >= 10.0) ? pps_limit : 400.0;
    h->carrier       = DNC_CARRIER_TXT_BIN;
    h->next_probe_us = now_us;
    h->start_us      = now_us;
    return DNC_OK;
}

void dnc_hunter_destroy(dnc_hunter_t *h) {
    if (!h) return;
    if (h->udp_fd >= 0) {
        dnc_close_socket(h->udp_fd);
        h->udp_fd = -1;
    }
}

void dnc_hunter_add_ip4(dnc_hunter_t *h, uint32_t ip_host_order, uint16_t port) {
    if (!h || h->cand_count >= DNC_HUNTER_MAX_CANDS) return;
    if (port == 0U) port = 53U;

    for (uint32_t i = 0U; i < h->cand_count; i++) {
        if (h->cands_ip4[i] == ip_host_order && h->cands_port[i] == port) return;
    }
    h->cands_ip4[h->cand_count]  = ip_host_order;
    h->cands_port[h->cand_count] = port;
    h->cand_count++;
}

void dnc_hunter_add_addr_str(dnc_hunter_t *h, const char *addr_str) {
    dnc_sockaddr_t sa;
    if (dnc_parse_addr(addr_str, 53U, &sa) != DNC_OK) return;
    if (sa.ss.ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)&sa.ss;
        dnc_hunter_add_ip4(h, ntohl(s4->sin_addr.s_addr), ntohs(s4->sin_port));
    }
}

void dnc_hunter_add_cidr(dnc_hunter_t *h, const char *cidr_str) {
    if (!h || !cidr_str) return;
    char buf[64];
    size_t len = strlen(cidr_str);
    if (len >= sizeof(buf)) return;
    memcpy(buf, cidr_str, len + 1U);

    char *slash = strchr(buf, '/');
    int prefix = 32;
    if (slash) {
        *slash = '\0';
        prefix = atoi(slash + 1);
        if (prefix < 16 || prefix > 32) return;
    }

    struct in_addr in4;
    if (inet_pton(AF_INET, buf, &in4) != 1) return;
    uint32_t base = ntohl(in4.s_addr);
    uint32_t mask = (prefix == 0) ? 0U : (~0U << (32 - prefix));
    uint32_t net  = base & mask;
    uint32_t count = (prefix == 32) ? 1U : (1U << (32 - prefix));

    if (count >= 256U) {
        static const uint8_t hot_octets[] = { 1U, 2U, 53U, 100U, 200U, 254U };
        for (uint32_t s = 0U; s < count; s += 256U) {
            for (size_t k = 0U; k < sizeof(hot_octets); k++) {
                dnc_hunter_add_ip4(h, net + s + hot_octets[k], 53U);
            }
        }
    }
    for (uint32_t i = (count > 2U ? 1U : 0U); i < count && h->cand_count < DNC_HUNTER_MAX_CANDS; i++) {
        dnc_hunter_add_ip4(h, net + i, 53U);
    }
}

void dnc_hunter_load_resolv_conf(dnc_hunter_t *h) {
    FILE *fp = fopen("/etc/resolv.conf", "r");
    if (!fp) return;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        char ip[128];
        if (sscanf(line, " nameserver %127s", ip) == 1) {
            dnc_hunter_add_addr_str(h, ip);
        }
    }
    fclose(fp);
}

void dnc_hunter_load_default_seeds(dnc_hunter_t *h) {
    static const char *SEEDS[] = {
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
        "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
        "94.140.14.14", "94.140.15.15", "76.76.2.0", "76.76.10.0",
        "4.2.2.1", "4.2.2.2", "4.2.2.4", "64.6.64.6",
        "77.88.8.8", "77.88.8.1", "223.5.5.5", "119.29.29.29",
        "185.51.200.2", "178.22.122.100", "10.202.10.202", "10.202.10.102"
    };
    for (size_t i = 0U; i < sizeof(SEEDS) / sizeof(SEEDS[0]); i++) {
        dnc_hunter_add_addr_str(h, SEEDS[i]);
    }
}

void dnc_hunter_load_cache(dnc_hunter_t *h, const char *path) {
    if (!h || !path) return;
    FILE *fp = fopen(path, "r");
    if (!fp) return;
    char line[128];
    while (fgets(line, sizeof(line), fp)) {
        char addr[96];
        if (sscanf(line, "%95s", addr) == 1 && addr[0] != '#') {
            dnc_hunter_add_addr_str(h, addr);
        }
    }
    fclose(fp);
}

void dnc_hunter_save_cache(const dnc_swarm_t *sw, const char *path) {
    if (!sw || !path) return;
    FILE *fp = fopen(path, "w");
    if (!fp) return;
    fprintf(fp, "# dnc verified swarm resolvers\n");
    for (uint8_t i = 0U; i < DNC_MAX_PATHS; i++) {
        if (sw->paths[i].active && sw->paths[i].ep.ip_ver == 4U) {
            const uint8_t *ip = sw->paths[i].ep.ip;
            fprintf(fp, "%u.%u.%u.%u:%u\n", ip[0], ip[1], ip[2], ip[3], sw->paths[i].ep.port);
        }
    }
    fclose(fp);
}

uint32_t dnc_hunter_step(dnc_hunter_t *h, const dnc_identity_t *id,
                         const dnc_swarm_t *sw, uint64_t now_us) {
    if (!h || !id || !sw || h->udp_fd < 0 || h->cand_count == 0U || sw->num_zones == 0U) {
        return 0U;
    }
    uint32_t sent = 0U;
    uint64_t step_us = (uint64_t)(1000000.0 / h->pps_limit);
    if (step_us < 200ULL) step_us = 200ULL;

    uint8_t batch_bufs[16][256];
    dnc_udp_pkt_t batch[16];
    int batch_cnt = 0;

    uint16_t qtype = (h->carrier == DNC_CARRIER_AAAA) ? DNC_RR_AAAA :
                     (h->carrier == DNC_CARRIER_A)    ? DNC_RR_A    : DNC_RR_TXT;
    uint8_t pflags = (uint8_t)(0x03U | ((h->carrier == DNC_CARRIER_TXT_ASCII) ? 0x04U : 0U));

    uint32_t epoch_10s = (uint32_t)((now_us - h->start_us) / 10000000ULL);
    while (batch_cnt < 16 && now_us >= h->next_probe_us) {
        uint32_t idx = h->cand_cursor % h->cand_count;
        h->cand_cursor++;

        uint32_t ip_h = h->cands_ip4[idx];
        uint16_t port = h->cands_port[idx];
        uint8_t  zidx = (uint8_t)(h->seq % sw->num_zones);

        dnc_probe_req_t preq = {
            .hunter_token = hunter_compute_token(h->secret, ip_h, port, epoch_10s, zidx),
            .probe_flags  = pflags,
            .domain_idx   = zidx,
            .probe_seq    = h->seq++
        };

        uint8_t raw[64];
        size_t raw_len = 0U, wire_len = 0U;
        if (dnc_probe_seal_req(id, &preq, raw, sizeof(raw), &raw_len) == DNC_OK) {
            uint16_t dns_id = (uint16_t)(preq.hunter_token ^ (preq.hunter_token >> 16));
            if (dnc_dns_build_query(dns_id, sw->zones[zidx], qtype,
                                    DNC_ENC_BASE36, DNC_LABEL_TURBO, DNC_DEFAULT_EDNS_SIZE,
                                    raw, raw_len, batch_bufs[batch_cnt], sizeof(batch_bufs[0]),
                                    &wire_len) == DNC_OK) {
                dnc_udp_pkt_t *p = &batch[batch_cnt];
                memset(&p->addr, 0, sizeof(p->addr));
                struct sockaddr_in *s4 = (struct sockaddr_in *)&p->addr.ss;
                s4->sin_family      = AF_INET;
                s4->sin_addr.s_addr = htonl(ip_h);
                s4->sin_port        = htons(port);
                p->addr.len         = (socklen_t)sizeof(struct sockaddr_in);
                p->buf              = batch_bufs[batch_cnt];
                p->cap              = sizeof(batch_bufs[0]);
                p->len              = wire_len;
                batch_cnt++;
            }
        }

        if (h->next_probe_us + step_us < now_us) {
            h->next_probe_us = now_us + step_us;
        } else {
            h->next_probe_us += step_us;
        }

        if (h->cand_cursor >= h->cand_count && h->pps_limit > 15.0) {
            h->pps_limit = 10.0;
            break;
        }
    }
    if (batch_cnt > 0) {
        int n = dnc_udp_send_batch(h->udp_fd, batch, batch_cnt);
        if (n > 0) {
            sent = (uint32_t)n;
            h->probes_sent += sent;
        }
    }
    return sent;
}

uint32_t dnc_hunter_recv(dnc_hunter_t *h, const dnc_identity_t *id,
                         dnc_swarm_t *sw, uint64_t now_us) {
    if (!h || !id || !sw || h->udp_fd < 0) return 0U;

    uint8_t bufs[DNC_UDP_BATCH_MAX][1500];
    dnc_udp_pkt_t pkts[DNC_UDP_BATCH_MAX];
    for (uint32_t i = 0U; i < DNC_UDP_BATCH_MAX; i++) {
        pkts[i].buf = bufs[i];
        pkts[i].cap = sizeof(bufs[i]);
    }

    int n = dnc_udp_recv_batch(h->udp_fd, pkts, (int)DNC_UDP_BATCH_MAX);
    uint32_t found = 0U;
    uint32_t cur_epoch = (uint32_t)((now_us - h->start_us) / 10000000ULL);

    for (int i = 0; i < n; i++) {
        if (pkts[i].addr.ss.ss_family != AF_INET) continue;
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)&pkts[i].addr.ss;
        uint32_t ip_h = ntohl(s4->sin_addr.s_addr);
        uint16_t port = ntohs(s4->sin_port);

        dnc_dns_response_t rmeta;
        uint8_t payload[256];
        size_t plen = 0U;
        if (dnc_dns_parse_answer(pkts[i].buf, pkts[i].len, h->carrier,
                                 &rmeta, payload, sizeof(payload), &plen) != DNC_OK ||
            rmeta.rcode != DNC_RCODE_NOERROR || plen < DNC_PROBE_RSP_LEN) {
            h->poisoned_dropped++;
            continue;
        }

        dnc_probe_rsp_t rsp;
        if (dnc_probe_open_rsp(id, payload, plen, &rsp) != DNC_OK) {
            h->poisoned_dropped++;
            continue;
        }

        uint64_t t_now  = hunter_compute_token(h->secret, ip_h, port, cur_epoch, rsp.domain_idx);
        uint64_t t_prev = (cur_epoch > 0U)
                          ? hunter_compute_token(h->secret, ip_h, port, cur_epoch - 1U, rsp.domain_idx)
                          : t_now;
        if (rsp.echoed_token != t_now && rsp.echoed_token != t_prev) {
            h->poisoned_dropped++;
            continue;
        }

        dnc_endpoint_t ep;
        memset(&ep, 0, sizeof(ep));
        ep.ip_ver = 4U;
        memcpy(ep.ip, &s4->sin_addr, 4U);
        ep.port   = port;

        uint16_t down_cap = (rsp.observed_edns >= DNC_MIN_DNS_SIZE) ? rsp.observed_edns : DNC_MIN_DNS_SIZE;
        if (down_cap > DNC_DEFAULT_EDNS_SIZE) down_cap = DNC_DEFAULT_EDNS_SIZE;

        dnc_qname_enc_t enc = DNC_ENC_BASE36;

        dnc_swarm_add_resolver(sw, &ep, rsp.egress_cluster_id, 60000ULL,
                               DNC_MAX_QNAME_CHARS, down_cap, enc,
                               h->carrier, now_us, NULL);
        h->resolvers_found++;
        found++;
    }
    return found;
}
