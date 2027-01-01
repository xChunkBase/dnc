#include "dnc/dnc_types.h"
#include "core/dnc_crypto.h"
#include "core/dnc_dns.h"
#include "core/dnc_frames.h"
#include "core/dnc_session.h"
#include "core/dnc_swarm.h"
#include "io/dnc_hunter.h"
#include "io/dnc_os.h"
#include "io/dnc_proxy.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CLI_MAX_LOCAL_CONNS 64U

typedef enum {
    CFD_SWARM_UDP = 1,
    CFD_SWARM_UDP6,
    CFD_HUNTER_UDP,
    CFD_PROXY_LISTEN,
    CFD_FAKE_DNS,
    CFD_LOCAL_TCP,
    CFD_TCP_DNS
} cfd_kind_t;

typedef struct {
    cfd_kind_t kind;
    int        fd;
    uint32_t   slot;
} cfd_tag_t;

typedef struct {
    bool             active;
    int              fd;
    uint32_t         stream_id;
    bool             is_raw_forward;
    dnc_proxy_conn_t proxy;
    bool             opened_sent;
    cfd_tag_t        tag;
} cli_local_t;

typedef struct {
    dnc_identity_t         id;
    dnc_swarm_t            swarm;
    dnc_hunter_t           hunter;
    dnc_fakeip_t           fakeip;
    dnc_session_t          session;
    bool                   session_ready;
    bool                   hs_inflight;
    uint64_t               hs_sent_us;
    uint16_t               hs_dns_id;
    dnc_hs_client_state_t  hs_state;
    dnc_label_mode_t       label_mode;
    dnc_carrier_t          carrier;
    bool                   hunt_enabled;
    bool                   tui_enabled;
    bool                   has_forward;
    char                   fwd_remote_host[256];
    uint16_t               fwd_remote_port;

    dnc_ev_t               ev;
    int                    swarm_udp_fd;
    cfd_tag_t              swarm_tag;
    int                    swarm_udp6_fd;
    cfd_tag_t              swarm6_tag;
    cfd_tag_t              hunter_tag;
    int                    proxy_listen_fd;
    cfd_tag_t              proxy_tag;
    int                    fake_dns_fd;
    cfd_tag_t              fake_dns_tag;

    int                    tcp_dns_fd;
    bool                   tcp_dns_connecting;
    dnc_sockaddr_t         tcp_dns_addr;
    cfd_tag_t              tcp_dns_tag;
    uint8_t                tcp_dns_rx[16384];
    size_t                 tcp_dns_rx_len;

    const char            *cache_path;

    cli_local_t            locals[CLI_MAX_LOCAL_CONNS];
    uint32_t               next_stream_id;
    uint64_t               rng_state;

    uint64_t               stat_tx_bytes;
    uint64_t               stat_rx_bytes;
    uint64_t               last_tui_us;
} dnc_client_t;

static volatile sig_atomic_t g_cli_stop = 0;
static void on_cli_sig(int sig) { (void)sig; g_cli_stop = 1; }

static cli_local_t *find_local_by_stream(dnc_client_t *cli, uint32_t stream_id) {
    for (uint32_t i = 0U; i < CLI_MAX_LOCAL_CONNS; i++) {
        if (cli->locals[i].active && cli->locals[i].stream_id == stream_id) {
            return &cli->locals[i];
        }
    }
    return NULL;
}

static void close_local(dnc_client_t *cli, cli_local_t *lc) {
    if (!lc || !lc->active) return;
    dnc_ev_del(&cli->ev, lc->fd);
    dnc_close_socket(lc->fd);
    lc->active = false;
    lc->fd     = -1;
}

static bool sockaddr_to_ep(const dnc_sockaddr_t *sa, bool is_direct, bool is_tcp,
                           dnc_endpoint_t *out) {
    memset(out, 0, sizeof(*out));
    out->is_direct = is_direct;
    out->is_tcp    = is_tcp;
    if (sa->ss.ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)&sa->ss;
        out->ip_ver = 4U;
        memcpy(out->ip, &s4->sin_addr, 4U);
        out->port = ntohs(s4->sin_port);
        return true;
    }
    if (sa->ss.ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&sa->ss;
        out->ip_ver = 6U;
        memcpy(out->ip, &s6->sin6_addr, 16U);
        out->port = ntohs(s6->sin6_port);
        return true;
    }
    return false;
}

static void ep_to_sockaddr(const dnc_endpoint_t *ep, dnc_sockaddr_t *out) {
    memset(out, 0, sizeof(*out));
    if (ep->ip_ver == 6U) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&out->ss;
        s6->sin6_family = AF_INET6;
        memcpy(&s6->sin6_addr, ep->ip, 16U);
        s6->sin6_port = htons(ep->port);
        out->len = (socklen_t)sizeof(struct sockaddr_in6);
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&out->ss;
        s4->sin_family = AF_INET;
        memcpy(&s4->sin_addr, ep->ip, 4U);
        s4->sin_port = htons(ep->port);
        out->len = (socklen_t)sizeof(struct sockaddr_in);
    }
}

static uint16_t cli_next_dns_id(dnc_client_t *cli) {
    uint64_t x = cli->rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    cli->rng_state = x;
    uint16_t id = (uint16_t)((x * 2685821657736338717ULL) >> 48);
    return (id == 0U) ? 1U : id;
}

static void cli_cb_stream_data(void *ctx, uint16_t sid, uint32_t stream_id) {
    (void)sid;
    dnc_client_t *cli = (dnc_client_t *)ctx;
    cli_local_t  *lc  = find_local_by_stream(cli, stream_id);
    if (!lc) return;
    dnc_stream_t *st = dnc_mux_find(&cli->session.mux, stream_id);
    if (!st) return;

    for (;;) {
        size_t avail = 0U;
        const uint8_t *ptr = dnc_stream_rx_peek(st, &avail);
        if (!ptr || avail == 0U) break;
        if (avail > 16384U) avail = 16384U;

        int sent = dnc_sock_send(lc->fd, ptr, avail);
        if (sent > 0) {
            dnc_stream_rx_consume(st, (size_t)sent);
            cli->stat_rx_bytes += (uint64_t)sent;
        } else {
            if (dnc_sock_wouldblock()) {
                dnc_ev_mod(&cli->ev, lc->fd, DNC_EV_READ | DNC_EV_WRITE, &lc->tag);
            } else {
                dnc_session_queue_reset(&cli->session, stream_id, 1U);
                close_local(cli, lc);
            }
            break;
        }
    }

    if (st->remote_fin && st->rx_read_off >= st->rx_fin_off) {
        dnc_sock_shutdown(lc->fd, SHUT_WR);
        if (st->local_fin && st->fin_sent) {
            close_local(cli, lc);
            dnc_mux_close(&cli->session.mux, stream_id);
        }
    }
}

static void cli_cb_stream_reset(void *ctx, uint16_t sid, uint32_t stream_id, uint32_t err_code) {
    (void)sid; (void)err_code;
    dnc_client_t *cli = (dnc_client_t *)ctx;
    cli_local_t *lc = find_local_by_stream(cli, stream_id);
    if (lc) close_local(cli, lc);
}

static void start_handshake_if_needed(dnc_client_t *cli, uint64_t now_us) {
    if (cli->session_ready || cli->swarm.active_count == 0U) return;
    if (cli->hs_inflight && (now_us - cli->hs_sent_us) < 300000ULL) return;

    static uint32_t hs_try = 0U;
    uint8_t pid = 0U, zid = 0U;
    uint8_t active_ids[DNC_MAX_PATHS];
    uint8_t n_act = 0U;
    for (uint8_t i = 0U; i < DNC_MAX_PATHS; i++) {
        if (cli->swarm.paths[i].active) active_ids[n_act++] = i;
    }
    if (n_act == 0U) return;
    pid = active_ids[hs_try % n_act];
    zid = (cli->swarm.num_zones > 0U) ? (uint8_t)(hs_try % cli->swarm.num_zones) : 0U;
    hs_try++;

    uint8_t rand32[32], hs_raw[128], hs_wire[512];
    size_t raw_len = 0U, wire_len = 0U;
    dnc_random_bytes(rand32, sizeof(rand32));
    uint8_t hs_early = (uint8_t)cli->carrier;
    const uint8_t *early_ptr = (cli->carrier == DNC_CARRIER_TXT_ASCII) ? &hs_early : NULL;
    size_t early_len = early_ptr ? 1U : 0U;
    if (dnc_hs_client_init(&cli->id, &cli->hs_state, rand32, early_ptr, early_len,
                           hs_raw, sizeof(hs_raw), &raw_len) != DNC_OK) {
        return;
    }

    uint16_t dns_id = (uint16_t)(rand32[0] ^ (rand32[1] << 8));
    if (dns_id == 0U) dns_id = 1U;
    uint16_t qtype = (cli->carrier == DNC_CARRIER_AAAA) ? DNC_RR_AAAA :
                     (cli->carrier == DNC_CARRIER_A)    ? DNC_RR_A    : DNC_RR_TXT;
    if (dnc_dns_build_query(dns_id, cli->swarm.zones[zid], qtype,
                            DNC_ENC_BASE36, cli->label_mode, DNC_DEFAULT_EDNS_SIZE,
                            hs_raw, raw_len, hs_wire, sizeof(hs_wire), &wire_len) != DNC_OK) {
        return;
    }

    if (cli->swarm.paths[pid].ep.is_tcp) {
        if (cli->tcp_dns_fd < 0 || cli->tcp_dns_connecting) return;
        uint8_t hdr[2];
        dnc_put_be16(hdr, (uint16_t)wire_len);
        (void)dnc_sock_send(cli->tcp_dns_fd, hdr, 2U);
        (void)dnc_sock_send(cli->tcp_dns_fd, hs_wire, wire_len);
    } else {
        dnc_sockaddr_t dst;
        ep_to_sockaddr(&cli->swarm.paths[pid].ep, &dst);
        int fd = (cli->swarm.paths[pid].ep.ip_ver == 6U) ? cli->swarm_udp6_fd : cli->swarm_udp_fd;
        if (fd >= 0) (void)dnc_sock_sendto(fd, hs_wire, wire_len, &dst);
    }

    cli->hs_inflight = true;
    cli->hs_sent_us  = now_us;
    cli->hs_dns_id   = dns_id;
}

/* Batch outbound UDP queries into sendmmsg bursts across the active resolver swarm. */
static void pump_swarm_queries(dnc_client_t *cli, uint64_t now_us) {
    if (!cli->session_ready) return;

    uint8_t udp4_bufs[DNC_UDP_BATCH_MAX][512];
    dnc_udp_pkt_t udp4_batch[DNC_UDP_BATCH_MAX];
    int udp4_cnt = 0;

    uint8_t udp6_bufs[DNC_UDP_BATCH_MAX][512];
    dnc_udp_pkt_t udp6_batch[DNC_UDP_BATCH_MAX];
    int udp6_cnt = 0;

    for (int burst = 0; burst < 64; burst++) {
        uint8_t wire[512];
        size_t wlen = 0U;
        uint8_t pid = 0U;
        bool sent = false;

        uint16_t dns_id = cli_next_dns_id(cli);

        if (dnc_session_client_build_query(&cli->session, &cli->id, &cli->swarm,
                                           dns_id, cli->label_mode, now_us,
                                           wire, sizeof(wire), &wlen, &pid, &sent) != DNC_OK || !sent) {
            break;
        }

        if (cli->swarm.paths[pid].ep.is_tcp && cli->tcp_dns_fd >= 0 && !cli->tcp_dns_connecting) {
            uint8_t hdr[2];
            dnc_put_be16(hdr, (uint16_t)wlen);
            (void)dnc_sock_send(cli->tcp_dns_fd, hdr, 2U);
            (void)dnc_sock_send(cli->tcp_dns_fd, wire, wlen);
        } else if (cli->swarm.paths[pid].ep.ip_ver == 6U && cli->swarm_udp6_fd >= 0) {
            memcpy(udp6_bufs[udp6_cnt], wire, wlen);
            udp6_batch[udp6_cnt].buf = udp6_bufs[udp6_cnt];
            udp6_batch[udp6_cnt].cap = sizeof(udp6_bufs[0]);
            udp6_batch[udp6_cnt].len = wlen;
            ep_to_sockaddr(&cli->swarm.paths[pid].ep, &udp6_batch[udp6_cnt].addr);
            udp6_cnt++;
            if (udp6_cnt >= (int)DNC_UDP_BATCH_MAX) {
                (void)dnc_udp_send_batch(cli->swarm_udp6_fd, udp6_batch, udp6_cnt);
                udp6_cnt = 0;
            }
        } else {
            memcpy(udp4_bufs[udp4_cnt], wire, wlen);
            udp4_batch[udp4_cnt].buf = udp4_bufs[udp4_cnt];
            udp4_batch[udp4_cnt].cap = sizeof(udp4_bufs[0]);
            udp4_batch[udp4_cnt].len = wlen;
            ep_to_sockaddr(&cli->swarm.paths[pid].ep, &udp4_batch[udp4_cnt].addr);
            udp4_cnt++;
            if (udp4_cnt >= (int)DNC_UDP_BATCH_MAX) {
                (void)dnc_udp_send_batch(cli->swarm_udp_fd, udp4_batch, udp4_cnt);
                udp4_cnt = 0;
            }
        }
    }
    if (udp4_cnt > 0) {
        (void)dnc_udp_send_batch(cli->swarm_udp_fd, udp4_batch, udp4_cnt);
    }
    if (udp6_cnt > 0 && cli->swarm_udp6_fd >= 0) {
        (void)dnc_udp_send_batch(cli->swarm_udp6_fd, udp6_batch, udp6_cnt);
    }
}

static void drain_swarm_udp(dnc_client_t *cli, int udp_fd, uint64_t now_us) {
    if (udp_fd < 0) return;
    uint8_t bufs[DNC_UDP_BATCH_MAX][2048];
    dnc_udp_pkt_t pkts[DNC_UDP_BATCH_MAX];
    for (uint32_t i = 0U; i < DNC_UDP_BATCH_MAX; i++) {
        pkts[i].buf = bufs[i];
        pkts[i].cap = sizeof(bufs[i]);
    }

    for (;;) {
        int n = dnc_udp_recv_batch(udp_fd, pkts, (int)DNC_UDP_BATCH_MAX);
        if (n <= 0) break;
        for (int i = 0; i < n; i++) {
            if (!cli->session_ready && cli->hs_inflight && pkts[i].len >= DNC_DNS_HDR_LEN) {
                uint16_t rx_id = dnc_get_be16(pkts[i].buf);
                if (rx_id == cli->hs_dns_id) {
                    dnc_dns_response_t rmeta;
                    uint8_t payload[512];
                    size_t plen = 0U;
                    if (dnc_dns_parse_answer(pkts[i].buf, pkts[i].len, cli->carrier,
                                             &rmeta, payload, sizeof(payload), &plen) == DNC_OK &&
                        rmeta.rcode == DNC_RCODE_NOERROR && plen >= DNC_HS_RSP_OVERHEAD) {
                        dnc_hs_reply_meta_t hmeta;
                        dnc_session_crypto_t sc;
                        if (dnc_hs_client_finish(&cli->id, &cli->hs_state, payload, plen,
                                                 &hmeta, NULL, 0U, NULL, &sc) == DNC_OK) {
                            dnc_session_cbs_t cbs;
                            memset(&cbs, 0, sizeof(cbs));
                            cbs.on_stream_data  = cli_cb_stream_data;
                            cbs.on_stream_reset = cli_cb_stream_reset;
                            dnc_session_init(&cli->session, false, &sc, &cbs, cli, now_us);
                            cli->session_ready = true;
                            cli->hs_inflight   = false;
                            fprintf(stderr, "[dnc-client] connected sid=%u cluster=0x%08x edns=%u swarm=%u\n",
                                    (unsigned)hmeta.sid, hmeta.egress_cluster_id,
                                    (unsigned)hmeta.observed_edns, (unsigned)cli->swarm.active_count);
                            continue;
                        }
                    }
                }
            }

            if (cli->session_ready) {
                (void)dnc_session_client_on_answer(&cli->session, &cli->swarm,
                                                   pkts[i].buf, pkts[i].len, now_us);
            }
        }
    }
}

static void cli_usage(void) {
    fprintf(stderr,
        "dnc-client - Multi-Resolver DNS Tunnel Client\n\n"
        "Options:\n"
        "  -d <zone[,...]>        Delegated tunnel domain(s) (required)\n"
        "  -p <64hex>             Server public key in hex (required)\n"
        "  -r <ip:port[,...]>     Recursive DNS resolver UDP address(es)\n"
        "  --direct <ip:port>     Direct authoritative server UDP address\n"
        "  --tcp-resolver <ip:p>  Pipelined RFC 7766 TCP/53 resolver or server\n"
        "  --cache <file>         Load and save verified resolver cache\n"
        "  --psk <64hex>          Optional 32-byte pre-shared key\n"
        "  -s <ip:port>           SOCKS5 + HTTP CONNECT listen address (default 127.0.0.1:1080)\n"
        "  --fake-dns <ip:port>   Local Fake-IP DNS server address (e.g. 127.0.0.1:5353)\n"
        "  --forward <host:port>  Raw TCP port-forward target on -s listener\n"
        "  --hunt                 Enable stateless resolver discovery\n"
        "  --scan <cidr[,...]>    Add IPv4 CIDR range(s) to resolver discovery\n"
        "  --pps <rate>           Resolver discovery probe rate limit (default 300)\n"
        "  --carrier <type>       Downstream RR carrier: txt, txt-ascii, aaaa, a (default txt)\n"
        "  --stealth              Use variable-length DNS labels\n"
        "  --full-tag             Use 16-byte AEAD tags (must match server)\n"
        "  --tui                  Show live telemetry status line\n"
        "  -h, --help             Show this help message\n");
}

int main(int argc, char **argv) {
    const char *pk_hex      = NULL;
    const char *psk_hex     = NULL;
    const char *listen_str  = "127.0.0.1:1080";
    const char *fakedns_str = NULL;
    const char *fwd_str     = NULL;
    const char *cache_str   = NULL;
    char zones_buf[512]     = {0};
    char res_buf[1024]      = {0};
    char direct_buf[256]    = {0};
    char tcp_res_buf[256]   = {0};
    char scan_buf[1024]     = {0};
    double pps              = 300.0;
    uint8_t tag_len         = DNC_TAG_LEN_SHORT;
    dnc_carrier_t carrier   = DNC_CARRIER_TXT_BIN;
    bool hunt               = false;
    bool stealth            = false;
    bool tui                = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-d") == 0 && i + 1 < argc) snprintf(zones_buf, sizeof(zones_buf), "%s", argv[++i]);
        else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) pk_hex = argv[++i];
        else if (strcmp(argv[i], "--psk") == 0 && i + 1 < argc) psk_hex = argv[++i];
        else if (strcmp(argv[i], "-r") == 0 && i + 1 < argc) snprintf(res_buf, sizeof(res_buf), "%s", argv[++i]);
        else if (strcmp(argv[i], "--direct") == 0 && i + 1 < argc) snprintf(direct_buf, sizeof(direct_buf), "%s", argv[++i]);
        else if (strcmp(argv[i], "--tcp-resolver") == 0 && i + 1 < argc) snprintf(tcp_res_buf, sizeof(tcp_res_buf), "%s", argv[++i]);
        else if (strcmp(argv[i], "--cache") == 0 && i + 1 < argc) cache_str = argv[++i];
        else if (strcmp(argv[i], "-s") == 0 && i + 1 < argc) listen_str = argv[++i];
        else if (strcmp(argv[i], "--fake-dns") == 0 && i + 1 < argc) fakedns_str = argv[++i];
        else if (strcmp(argv[i], "--forward") == 0 && i + 1 < argc) fwd_str = argv[++i];
        else if (strcmp(argv[i], "--scan") == 0 && i + 1 < argc) { snprintf(scan_buf, sizeof(scan_buf), "%s", argv[++i]); hunt = true; }
        else if (strcmp(argv[i], "--pps") == 0 && i + 1 < argc) pps = atof(argv[++i]);
        else if (strcmp(argv[i], "--carrier") == 0 && i + 1 < argc) {
            const char *c = argv[++i];
            if (strcmp(c, "txt") == 0) carrier = DNC_CARRIER_TXT_BIN;
            else if (strcmp(c, "txt-ascii") == 0) carrier = DNC_CARRIER_TXT_ASCII;
            else if (strcmp(c, "aaaa") == 0) carrier = DNC_CARRIER_AAAA;
            else if (strcmp(c, "a") == 0) carrier = DNC_CARRIER_A;
            else { cli_usage(); return 1; }
        }
        else if (strcmp(argv[i], "--hunt") == 0) hunt = true;
        else if (strcmp(argv[i], "--stealth") == 0) stealth = true;
        else if (strcmp(argv[i], "--full-tag") == 0) tag_len = DNC_TAG_LEN_FULL;
        else if (strcmp(argv[i], "--tui") == 0) tui = true;
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) { cli_usage(); return 0; }
        else { cli_usage(); return 1; }
    }

    if (!pk_hex || zones_buf[0] == '\0' || (!hunt && res_buf[0] == '\0' && direct_buf[0] == '\0' && tcp_res_buf[0] == '\0')) {
        cli_usage();
        return 1;
    }

    dnc_os_init();
    dnc_client_t *cli = (dnc_client_t *)calloc(1U, sizeof(dnc_client_t));
    if (!cli) return 1;
    cli->label_mode   = stealth ? DNC_LABEL_STEALTH : DNC_LABEL_TURBO;
    cli->carrier      = carrier;
    cli->hunt_enabled = hunt;
    cli->tui_enabled  = tui;
    cli->next_stream_id = 1U;
    dnc_random_bytes((uint8_t *)&cli->rng_state, sizeof(cli->rng_state));
    if (cli->rng_state == 0ULL) cli->rng_state = 0x9e3779b97f4a7c15ULL;
    cli->swarm_udp_fd   = -1;
    cli->swarm_udp6_fd  = -1;
    cli->fake_dns_fd    = -1;
    cli->tcp_dns_fd     = -1;
    cli->cache_path     = cache_str;

    uint8_t pk[32], psk[32];
    if (dnc_hex_decode(pk_hex, pk, 32U) != DNC_OK) {
        fprintf(stderr, "invalid -p server_pk hex\n");
        return 1;
    }
    const uint8_t *psk_ptr = NULL;
    if (psk_hex) {
        if (dnc_hex_decode(psk_hex, psk, 32U) != DNC_OK) return 1;
        psk_ptr = psk;
    }
    if (dnc_identity_init_client(&cli->id, pk, psk_ptr, tag_len) != DNC_OK) return 1;

    const char *zones[DNC_MAX_ZONES];
    uint8_t num_zones = 0U;
    char *tok = zones_buf;
    while (tok && *tok && num_zones < DNC_MAX_ZONES) {
        char *comma = strchr(tok, ',');
        if (comma) *comma = '\0';
        zones[num_zones++] = tok;
        tok = comma ? (comma + 1) : NULL;
    }
    dnc_swarm_init(&cli->swarm, zones, num_zones);
    dnc_fakeip_init(&cli->fakeip);

    uint64_t now_us = dnc_now_us();
    if (dnc_hunter_init(&cli->hunter, pps, now_us) != DNC_OK) {
        perror("dnc_hunter_init");
        return 1;
    }
    cli->hunter.carrier = carrier;

    uint32_t synthetic_cluster = 0x50000001U;
    if (direct_buf[0] != '\0') {
        dnc_sockaddr_t sa;
        dnc_endpoint_t ep;
        if (dnc_parse_addr(direct_buf, 53U, &sa) == DNC_OK && sockaddr_to_ep(&sa, true, false, &ep)) {
            dnc_swarm_add_resolver(&cli->swarm, &ep, synthetic_cluster++, 15000ULL,
                                   DNC_MAX_QNAME_CHARS, DNC_DEFAULT_EDNS_SIZE,
                                   DNC_ENC_BASE62, carrier, now_us, NULL);
        }
    }

    tok = res_buf;
    while (tok && *tok) {
        char *comma = strchr(tok, ',');
        if (comma) *comma = '\0';
        dnc_sockaddr_t sa;
        dnc_endpoint_t ep;
        if (dnc_parse_addr(tok, 53U, &sa) == DNC_OK && sockaddr_to_ep(&sa, false, false, &ep)) {
            dnc_swarm_add_resolver(&cli->swarm, &ep, synthetic_cluster++, 35000ULL,
                                   DNC_MAX_QNAME_CHARS, DNC_DEFAULT_EDNS_SIZE,
                                   DNC_ENC_BASE36, carrier, now_us, NULL);
            if (sa.ss.ss_family == AF_INET) {
                const struct sockaddr_in *s4 = (const struct sockaddr_in *)&sa.ss;
                dnc_hunter_add_ip4(&cli->hunter, ntohl(s4->sin_addr.s_addr), ep.port);
            }
        }
        tok = comma ? (comma + 1) : NULL;
    }

    if (hunt) {
        if (cache_str) dnc_hunter_load_cache(&cli->hunter, cache_str);
        dnc_hunter_load_resolv_conf(&cli->hunter);
        dnc_hunter_load_default_seeds(&cli->hunter);
        tok = scan_buf;
        while (tok && *tok) {
            char *comma = strchr(tok, ',');
            if (comma) *comma = '\0';
            dnc_hunter_add_cidr(&cli->hunter, tok);
            tok = comma ? (comma + 1) : NULL;
        }
    }

    if (tcp_res_buf[0] != '\0') {
        dnc_endpoint_t ep;
        if (dnc_parse_addr(tcp_res_buf, 53U, &cli->tcp_dns_addr) == DNC_OK &&
            sockaddr_to_ep(&cli->tcp_dns_addr, false, true, &ep)) {
            bool in_prog = false;
            cli->tcp_dns_fd = dnc_tcp_connect_nb(&cli->tcp_dns_addr, &in_prog);
            if (cli->tcp_dns_fd >= 0) {
                cli->tcp_dns_connecting = in_prog;
                dnc_swarm_add_resolver(&cli->swarm, &ep, synthetic_cluster++, 25000ULL,
                                       DNC_MAX_QNAME_CHARS, 8192U,
                                       DNC_ENC_BASE36, carrier, now_us, NULL);
            }
        }
    }

    if (fwd_str) {
        const char *colon = strrchr(fwd_str, ':');
        if (!colon) { fprintf(stderr, "invalid --forward host:port\n"); return 1; }
        size_t hlen = (size_t)(colon - fwd_str);
        if (hlen >= sizeof(cli->fwd_remote_host)) return 1;
        memcpy(cli->fwd_remote_host, fwd_str, hlen);
        cli->fwd_remote_host[hlen] = '\0';
        cli->fwd_remote_port = (uint16_t)atoi(colon + 1);
        cli->has_forward = true;
    }

    if (dnc_ev_init(&cli->ev) != DNC_OK) return 1;

    cli->swarm_udp_fd = dnc_udp_socket(AF_INET);
    if (cli->swarm_udp_fd < 0) return 1;
    cli->swarm_tag.kind = CFD_SWARM_UDP;
    cli->swarm_tag.fd   = cli->swarm_udp_fd;
    dnc_ev_add(&cli->ev, cli->swarm_udp_fd, DNC_EV_READ, &cli->swarm_tag);

    cli->swarm_udp6_fd = dnc_udp_socket(AF_INET6);
    if (cli->swarm_udp6_fd >= 0) {
        cli->swarm6_tag.kind = CFD_SWARM_UDP6;
        cli->swarm6_tag.fd   = cli->swarm_udp6_fd;
        dnc_ev_add(&cli->ev, cli->swarm_udp6_fd, DNC_EV_READ, &cli->swarm6_tag);
    }

    cli->hunter_tag.kind = CFD_HUNTER_UDP;
    cli->hunter_tag.fd   = cli->hunter.udp_fd;
    dnc_ev_add(&cli->ev, cli->hunter.udp_fd, DNC_EV_READ, &cli->hunter_tag);

    if (cli->tcp_dns_fd >= 0) {
        cli->tcp_dns_tag.kind = CFD_TCP_DNS;
        cli->tcp_dns_tag.fd   = cli->tcp_dns_fd;
        dnc_ev_add(&cli->ev, cli->tcp_dns_fd,
                   DNC_EV_READ | (cli->tcp_dns_connecting ? DNC_EV_WRITE : 0U),
                   &cli->tcp_dns_tag);
    }

    dnc_sockaddr_t laddr;
    if (dnc_parse_addr(listen_str, 1080U, &laddr) != DNC_OK) return 1;
    cli->proxy_listen_fd = dnc_tcp_listen(&laddr, 128);
    if (cli->proxy_listen_fd < 0) { perror("proxy listen"); return 1; }
    cli->proxy_tag.kind = CFD_PROXY_LISTEN;
    cli->proxy_tag.fd   = cli->proxy_listen_fd;
    dnc_ev_add(&cli->ev, cli->proxy_listen_fd, DNC_EV_READ, &cli->proxy_tag);

    if (fakedns_str) {
        dnc_sockaddr_t fdaddr;
        if (dnc_parse_addr(fakedns_str, 5353U, &fdaddr) == DNC_OK) {
            cli->fake_dns_fd = dnc_udp_bind(&fdaddr, false);
            if (cli->fake_dns_fd >= 0) {
                cli->fake_dns_tag.kind = CFD_FAKE_DNS;
                cli->fake_dns_tag.fd   = cli->fake_dns_fd;
                dnc_ev_add(&cli->ev, cli->fake_dns_fd, DNC_EV_READ, &cli->fake_dns_tag);
            }
        }
    }

    signal(SIGINT, on_cli_sig);
    signal(SIGTERM, on_cli_sig);
#ifdef SIGPIPE
    signal(SIGPIPE, SIG_IGN);
#endif

    fprintf(stderr, "[dnc-client] proxy=%s | zones=%u | resolvers=%u | hunter=%s\n",
            listen_str, (unsigned)num_zones, (unsigned)cli->swarm.active_count,
            hunt ? "ON" : "off");

    uint64_t last_tick_us = now_us;

    while (!g_cli_stop) {
        now_us = dnc_now_us();

        if (cli->hunt_enabled) {
            dnc_hunter_step(&cli->hunter, &cli->id, &cli->swarm, now_us);
        }

        start_handshake_if_needed(cli, now_us);
        pump_swarm_queries(cli, now_us);

        int timeout_ms = 5;
        if (cli->session_ready && (cli->session.remote_backlog > 0U || dnc_mux_pending_tx_bytes(&cli->session.mux) > 0U)) {
            uint64_t wait_us = dnc_swarm_next_send_us(&cli->swarm, now_us);
            if (wait_us == 0ULL) {
                timeout_ms = 0;
            } else if (wait_us < 5000ULL) {
                timeout_ms = (int)(wait_us / 1000ULL);
                if (timeout_ms < 1) timeout_ms = 1;
            }
        }

        dnc_ev_item_t evs[DNC_EV_MAX];
        int n = dnc_ev_wait(&cli->ev, evs, DNC_EV_MAX, timeout_ms);
        now_us = dnc_now_us();

        for (int i = 0; i < n; i++) {
            cfd_tag_t *tag = (cfd_tag_t *)evs[i].udata;
            if (!tag) continue;

            if (tag->kind == CFD_SWARM_UDP) {
                drain_swarm_udp(cli, cli->swarm_udp_fd, now_us);
                pump_swarm_queries(cli, dnc_now_us());
            } else if (tag->kind == CFD_SWARM_UDP6) {
                drain_swarm_udp(cli, cli->swarm_udp6_fd, now_us);
                pump_swarm_queries(cli, dnc_now_us());
            } else if (tag->kind == CFD_TCP_DNS) {
                if (evs[i].events & DNC_EV_WRITE) {
                    cli->tcp_dns_connecting = false;
                    dnc_ev_mod(&cli->ev, cli->tcp_dns_fd, DNC_EV_READ, &cli->tcp_dns_tag);
                }
                if (evs[i].events & (DNC_EV_READ | DNC_EV_ERR)) {
                    int r = dnc_sock_recv(cli->tcp_dns_fd, cli->tcp_dns_rx + cli->tcp_dns_rx_len,
                                          sizeof(cli->tcp_dns_rx) - cli->tcp_dns_rx_len);
                    if (r <= 0) {
                        if (r == 0 || !dnc_sock_wouldblock()) {
                            dnc_ev_del(&cli->ev, cli->tcp_dns_fd);
                            dnc_close_socket(cli->tcp_dns_fd);
                            cli->tcp_dns_fd = -1;
                        }
                    } else {
                        cli->tcp_dns_rx_len += (size_t)r;
                        while (cli->tcp_dns_rx_len >= 2U) {
                            uint16_t mlen = dnc_get_be16(cli->tcp_dns_rx);
                            if (cli->tcp_dns_rx_len < 2U + (size_t)mlen) break;
                            const uint8_t *msg = cli->tcp_dns_rx + 2U;
                            if (!cli->session_ready && cli->hs_inflight && mlen >= DNC_DNS_HDR_LEN &&
                                dnc_get_be16(msg) == cli->hs_dns_id) {
                                dnc_dns_response_t rmeta;
                                uint8_t payload[512];
                                size_t plen = 0U;
                                if (dnc_dns_parse_answer(msg, mlen, cli->carrier,
                                                         &rmeta, payload, sizeof(payload), &plen) == DNC_OK &&
                                    rmeta.rcode == DNC_RCODE_NOERROR && plen >= DNC_HS_RSP_OVERHEAD) {
                                    dnc_hs_reply_meta_t hmeta;
                                    dnc_session_crypto_t sc;
                                    if (dnc_hs_client_finish(&cli->id, &cli->hs_state, payload, plen,
                                                             &hmeta, NULL, 0U, NULL, &sc) == DNC_OK) {
                                        dnc_session_cbs_t cbs;
                                        memset(&cbs, 0, sizeof(cbs));
                                        cbs.on_stream_data  = cli_cb_stream_data;
                                        cbs.on_stream_reset = cli_cb_stream_reset;
                                        dnc_session_init(&cli->session, false, &sc, &cbs, cli, now_us);
                                        cli->session_ready = true;
                                        cli->hs_inflight   = false;
                                        fprintf(stderr, "[dnc-client] connected (tcp/53) sid=%u cluster=0x%08x swarm=%u\n",
                                                (unsigned)hmeta.sid, hmeta.egress_cluster_id,
                                                (unsigned)cli->swarm.active_count);
                                    }
                                }
                            } else if (cli->session_ready) {
                                (void)dnc_session_client_on_answer(&cli->session, &cli->swarm,
                                                                   msg, mlen, now_us);
                            }
                            size_t cons = 2U + (size_t)mlen;
                            cli->tcp_dns_rx_len -= cons;
                            if (cli->tcp_dns_rx_len > 0U) {
                                memmove(cli->tcp_dns_rx, cli->tcp_dns_rx + cons, cli->tcp_dns_rx_len);
                            }
                        }
                        pump_swarm_queries(cli, dnc_now_us());
                    }
                }
            } else if (tag->kind == CFD_HUNTER_UDP) {
                dnc_hunter_recv(&cli->hunter, &cli->id, &cli->swarm, now_us);
            } else if (tag->kind == CFD_FAKE_DNS) {
                uint8_t qbuf[512], rbuf[512];
                dnc_sockaddr_t peer;
                int r = dnc_sock_recvfrom(cli->fake_dns_fd, qbuf, sizeof(qbuf), &peer);
                size_t rlen = 0U;
                if (r > 0 && dnc_fakeip_handle_dns(&cli->fakeip, qbuf, (size_t)r,
                                                   rbuf, sizeof(rbuf), &rlen) == DNC_OK) {
                    (void)dnc_sock_sendto(cli->fake_dns_fd, rbuf, rlen, &peer);
                }
            } else if (tag->kind == CFD_PROXY_LISTEN) {
                for (;;) {
                    int cfd = dnc_sock_accept(cli->proxy_listen_fd, NULL);
                    if (cfd < 0) break;
                    if (!cli->session_ready) { dnc_close_socket(cfd); continue; }
                    dnc_set_nonblock(cfd);
                    dnc_set_tcp_nodelay(cfd);

                    int slot = -1;
                    for (uint32_t s = 0U; s < CLI_MAX_LOCAL_CONNS; s++) {
                        if (!cli->locals[s].active) { slot = (int)s; break; }
                    }
                    if (slot < 0) { dnc_close_socket(cfd); continue; }

                    uint32_t sid = cli->next_stream_id++;
                    dnc_stream_t *st = dnc_mux_open(&cli->session.mux, sid);
                    if (!st) { dnc_close_socket(cfd); continue; }

                    cli_local_t *lc = &cli->locals[slot];
                    memset(lc, 0, sizeof(*lc));
                    lc->active         = true;
                    lc->fd             = cfd;
                    lc->stream_id      = sid;
                    lc->is_raw_forward = cli->has_forward;
                    lc->tag.kind       = CFD_LOCAL_TCP;
                    lc->tag.fd         = cfd;
                    lc->tag.slot       = (uint32_t)slot;
                    dnc_proxy_init(&lc->proxy, sid);

                    if (cli->has_forward) {
                        dnc_fr_open_t op;
                        memset(&op, 0, sizeof(op));
                        op.stream_id = sid;
                        op.atyp      = DNC_ATYP_DOMAIN;
                        op.addr_len  = (uint8_t)strlen(cli->fwd_remote_host);
                        memcpy(op.addr, cli->fwd_remote_host, op.addr_len);
                        op.port      = cli->fwd_remote_port;
                        dnc_session_queue_open(&cli->session, &op);
                        lc->opened_sent = true;
                        lc->proxy.state = DNC_PROXY_READY;
                    }
                    dnc_ev_add(&cli->ev, cfd, DNC_EV_READ, &lc->tag);
                }
            } else if (tag->kind == CFD_LOCAL_TCP) {
                cli_local_t *lc = &cli->locals[tag->slot];
                if (!lc->active) continue;

                if (evs[i].events & DNC_EV_WRITE) {
                    dnc_ev_mod(&cli->ev, lc->fd, DNC_EV_READ, &lc->tag);
                    cli_cb_stream_data(cli, cli->session.sid, lc->stream_id);
                }
                if (evs[i].events & (DNC_EV_READ | DNC_EV_ERR)) {
                    dnc_stream_t *st = dnc_mux_find(&cli->session.mux, lc->stream_id);
                    if (!st) { close_local(cli, lc); continue; }

                    uint8_t rbuf[4096];
                    if (lc->proxy.state != DNC_PROXY_READY) {
                        int r = dnc_sock_recv(lc->fd, rbuf, sizeof(rbuf));
                        if (r <= 0) {
                            dnc_mux_close(&cli->session.mux, lc->stream_id);
                            close_local(cli, lc);
                            continue;
                        }
                        uint8_t rep[128];
                        size_t rep_len = 0U;
                        dnc_err_t perr = dnc_proxy_feed(&lc->proxy, &cli->fakeip,
                                                        rbuf, (size_t)r, rep, sizeof(rep), &rep_len);
                        if (rep_len > 0U) {
                            (void)dnc_sock_send(lc->fd, rep, rep_len);
                        }
                        if (perr == DNC_OK && lc->proxy.state == DNC_PROXY_READY) {
                            dnc_session_queue_open(&cli->session, &lc->proxy.target);
                            lc->opened_sent = true;
                            if (lc->proxy.early_len > 0U) {
                                dnc_stream_write(st, lc->proxy.early_data, lc->proxy.early_len, false);
                                cli->stat_tx_bytes += lc->proxy.early_len;
                            }
                        } else if (perr != DNC_ERR_AGAIN) {
                            dnc_mux_close(&cli->session.mux, lc->stream_id);
                            close_local(cli, lc);
                        }
                    } else {
                        for (;;) {
                            size_t room = st->tx_cap - st->tx_len;
                            if (room == 0U) break;
                            size_t want = (room < sizeof(rbuf)) ? room : sizeof(rbuf);
                            int r = dnc_sock_recv(lc->fd, rbuf, want);
                            if (r > 0) {
                                dnc_stream_write(st, rbuf, (size_t)r, false);
                                cli->stat_tx_bytes += (uint64_t)r;
                            } else if (r == 0) {
                                dnc_stream_write(st, NULL, 0U, true);
                                dnc_sock_shutdown(lc->fd, SHUT_RD);
                                break;
                            } else {
                                if (!dnc_sock_wouldblock()) {
                                    dnc_session_queue_reset(&cli->session, lc->stream_id, 2U);
                                    close_local(cli, lc);
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }

        if (now_us - last_tick_us >= 25000ULL) {
            last_tick_us = now_us;
            now_us = dnc_now_us();
            if (cli->session_ready) {
                dnc_session_client_tick(&cli->session, &cli->swarm, now_us);

                if (cli->session.inflight_cnt > 0U &&
                    now_us > cli->session.last_activity_us &&
                    (now_us - cli->session.last_activity_us) > 12000000ULL) {
                    fprintf(stderr, "\n[dnc-client] session stale (>12s), auto-reconnecting...\n");
                    for (uint32_t k = 0U; k < CLI_MAX_LOCAL_CONNS; k++) close_local(cli, &cli->locals[k]);
                    dnc_session_destroy(&cli->session);
                    cli->session_ready = false;
                    cli->hs_inflight   = false;
                }
            }
        }

        if (cli->tui_enabled && now_us - cli->last_tui_us >= 1000000ULL) {
            cli->last_tui_us = now_us;
            fprintf(stderr,
                "\r[dnc-swarm] active=%u bench=%u qps=%.0f down=%uB inf=%u bl=%u loss=%.1f%% rlnc=%u | RX=%.1fKB  ",
                (unsigned)cli->swarm.active_count,
                (unsigned)cli->swarm.bench_count,
                dnc_swarm_total_qps(&cli->swarm),
                (unsigned)cli->swarm.paths[0].max_down_bytes,
                cli->session_ready ? cli->session.inflight_cnt : 0U,
                cli->session_ready ? (unsigned)cli->session.remote_backlog : 0U,
                dnc_swarm_loss_rate(&cli->swarm) * 100.0,
                cli->session_ready ? cli->session.rlnc_repairs_solved : 0U,
                (double)cli->stat_rx_bytes / 1024.0);
        }
    }

    if (cli->tui_enabled) fprintf(stderr, "\n");
    if (cli->cache_path) dnc_hunter_save_cache(&cli->swarm, cli->cache_path);
    for (uint32_t i = 0U; i < CLI_MAX_LOCAL_CONNS; i++) close_local(cli, &cli->locals[i]);
    if (cli->session_ready) dnc_session_destroy(&cli->session);
    dnc_hunter_destroy(&cli->hunter);
    if (cli->swarm_udp_fd >= 0) dnc_close_socket(cli->swarm_udp_fd);
    if (cli->swarm_udp6_fd >= 0) dnc_close_socket(cli->swarm_udp6_fd);
    if (cli->tcp_dns_fd >= 0) dnc_close_socket(cli->tcp_dns_fd);
    if (cli->proxy_listen_fd >= 0) dnc_close_socket(cli->proxy_listen_fd);
    if (cli->fake_dns_fd >= 0) dnc_close_socket(cli->fake_dns_fd);
    dnc_ev_destroy(&cli->ev);
    dnc_identity_wipe(&cli->id);
    free(cli);
    return 0;
}
