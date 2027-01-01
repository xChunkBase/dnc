#include "dnc/dnc_types.h"
#include "core/dnc_crypto.h"
#include "core/dnc_dns.h"
#include "core/dnc_frames.h"
#include "core/dnc_session.h"
#include "core/dnc_slab.h"
#include "core/dnc_wheel.h"
#include "io/dnc_os.h"

#if !defined(_WIN32)
#include <poll.h>
#include <pthread.h>
#endif
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SRV_MAX_SESSIONS   256U
#define SRV_MAX_EGRESS     512U
#define SRV_MAX_TCPDNS     32U
#define SRV_MAX_WORKERS    16U
#define SRV_MAX_DNS_JOBS   32U

typedef struct {
    bool           in_use;
    uint16_t       sid;
    uint32_t       stream_id;
    uint16_t       port;
    char           host[260];
    bool           ok;
    dnc_sockaddr_t resolved;
} srv_dns_job_t;

typedef enum {
    FD_KIND_UDP_DNS = 1,
    FD_KIND_TCP_LISTEN,
    FD_KIND_TCP_DNS,
    FD_KIND_EGRESS,
    FD_KIND_XCORE_WAKE
} fd_kind_t;

#define XCORE_SLOT_CAP    256U
#define XCORE_TCP_RSP_CAP 64U

typedef struct {
    _Atomic uint8_t busy;
    dnc_sockaddr_t  peer;
    int             tcp_fd;
    size_t          len;
    uint8_t         wire[1600];
} xcore_pkt_t;

typedef struct {
    _Atomic uint8_t busy;
    int             tcp_fd;
    size_t          len;
    uint8_t         wire[DNC_MAX_DNS_TCP_MSG];
} xcore_tcp_rsp_t;

typedef struct {
    dnc_spsc_t      rings[SRV_MAX_WORKERS][SRV_MAX_WORKERS];
    xcore_pkt_t     pool[SRV_MAX_WORKERS][XCORE_SLOT_CAP];
    uint32_t        cursor[SRV_MAX_WORKERS];
    dnc_spsc_t      tcp_rsp_rings[SRV_MAX_WORKERS];
    xcore_tcp_rsp_t tcp_rsp_pool[SRV_MAX_WORKERS][XCORE_TCP_RSP_CAP];
    uint32_t        tcp_rsp_cursor[SRV_MAX_WORKERS];
    int             wake_rd[SRV_MAX_WORKERS];
    int             wake_wr[SRV_MAX_WORKERS];
} xcore_mesh_t;

static xcore_mesh_t *g_mesh = NULL;

typedef struct {
    fd_kind_t kind;
    int       fd;
    uint32_t  slot;
} fd_tag_t;

typedef struct {
    bool      active;
    int       fd;
    uint16_t  sid;
    uint32_t  stream_id;
    bool      connecting;
    bool      read_paused;
    bool      peer_eof;
    fd_tag_t  tag;
} srv_egress_t;

typedef struct {
    bool           active;
    int            fd;
    dnc_sockaddr_t peer;
    uint8_t        rx_buf[2048];
    size_t         rx_len;
    uint8_t        tx_buf[262144];
    size_t         tx_off;
    size_t         tx_len;
    fd_tag_t       tag;
} srv_tcpdns_t;

typedef struct {
    dnc_identity_t id;
    uint8_t        cluster_salt[16];
    const char    *zones[DNC_MAX_ZONES];
    size_t         num_zones;
    bool           has_forward;
    dnc_sockaddr_t forward_addr;
    bool           has_fallback;
    dnc_sockaddr_t fallback_addr;
    int            fallback_fd;
    uint32_t       worker_id;
    uint32_t       num_workers;

    dnc_ev_t       ev;
    dnc_wheel_t    wheel;
    int            udp_fd;
    fd_tag_t       udp_tag;
    int            tcp_listen_fd;
    fd_tag_t       tcp_listen_tag;
    fd_tag_t       wake_tag;

    dnc_session_t *sessions[SRV_MAX_SESSIONS];
    srv_egress_t   egress[SRV_MAX_EGRESS];
    srv_tcpdns_t   tcpdns[SRV_MAX_TCPDNS];

    srv_dns_job_t   dns_jobs[SRV_MAX_DNS_JOBS];
    dnc_spsc_t      dns_req_q;
    dnc_spsc_t      dns_rsp_q;
    bool            dns_started;
    _Atomic uint8_t dns_stop;
#if defined(_WIN32)
    HANDLE          dns_thread;
#else
    pthread_t       dns_thread;
    int             dns_wake_rd;
    int             dns_wake_wr;
#endif

    uint8_t        udp_tx_bufs[DNC_UDP_BATCH_MAX][2048];
    dnc_udp_pkt_t  udp_tx_pkts[DNC_UDP_BATCH_MAX];
    int            udp_tx_cnt;

    uint64_t       stat_queries;
    uint64_t       stat_probes;
    uint64_t       stat_handshakes;
} dnc_server_t;

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int sig) { (void)sig; g_stop = 1; }

static dnc_session_t *find_session(dnc_server_t *srv, uint16_t sid) {
    for (uint32_t i = 0U; i < SRV_MAX_SESSIONS; i++) {
        if (srv->sessions[i] && srv->sessions[i]->active && srv->sessions[i]->sid == sid) {
            return srv->sessions[i];
        }
    }
    return NULL;
}

static srv_egress_t *find_egress(dnc_server_t *srv, uint16_t sid, uint32_t stream_id) {
    for (uint32_t i = 0U; i < SRV_MAX_EGRESS; i++) {
        if (srv->egress[i].active && srv->egress[i].sid == sid && srv->egress[i].stream_id == stream_id) {
            return &srv->egress[i];
        }
    }
    return NULL;
}

static void close_egress(dnc_server_t *srv, srv_egress_t *eg) {
    if (!eg || !eg->active) return;
    dnc_ev_del(&srv->ev, eg->fd);
    dnc_close_socket(eg->fd);
    eg->active = false;
    eg->fd     = -1;
}

static void flush_tcpdns_tx(dnc_server_t *srv, srv_tcpdns_t *tc) {
    while (tc->tx_len > 0U) {
        int n = dnc_sock_send(tc->fd, tc->tx_buf + tc->tx_off, tc->tx_len);
        if (n > 0) {
            tc->tx_off += (size_t)n;
            tc->tx_len -= (size_t)n;
            if (tc->tx_len == 0U) {
                tc->tx_off = 0U;
            }
        } else {
            if (dnc_sock_wouldblock()) {
                dnc_ev_mod(&srv->ev, tc->fd, DNC_EV_READ | DNC_EV_WRITE, &tc->tag);
            }
            return;
        }
    }
    dnc_ev_mod(&srv->ev, tc->fd, DNC_EV_READ, &tc->tag);
}

static void flush_udp_tx(dnc_server_t *srv) {
    if (srv->udp_tx_cnt <= 0) return;
    (void)dnc_udp_send_batch(srv->udp_fd, srv->udp_tx_pkts, srv->udp_tx_cnt);
    srv->udp_tx_cnt = 0;
}

static void cb_send_dns_reply(void *ctx, const dnc_sockaddr_t *peer, int tcp_fd,
                              const uint8_t *wire, size_t wire_len) {
    dnc_server_t *srv = (dnc_server_t *)ctx;
    if (tcp_fd >= 0) {
        srv_tcpdns_t *tc = NULL;
        for (uint32_t i = 0U; i < SRV_MAX_TCPDNS; i++) {
            if (srv->tcpdns[i].active && srv->tcpdns[i].fd == tcp_fd) {
                tc = &srv->tcpdns[i];
                break;
            }
        }
        if (tc) {
            size_t need = 2U + wire_len;
            if (tc->tx_off > 0U && tc->tx_off + tc->tx_len + need > sizeof(tc->tx_buf)) {
                memmove(tc->tx_buf, tc->tx_buf + tc->tx_off, tc->tx_len);
                tc->tx_off = 0U;
            }
            if (tc->tx_off + tc->tx_len + need <= sizeof(tc->tx_buf)) {
                size_t dst = tc->tx_off + tc->tx_len;
                dnc_put_be16(tc->tx_buf + dst, (uint16_t)wire_len);
                memcpy(tc->tx_buf + dst + 2U, wire, wire_len);
                tc->tx_len += need;
                flush_tcpdns_tx(srv, tc);
            }
        } else if (g_mesh && srv->worker_id != 0U && wire_len <= DNC_MAX_DNS_TCP_MSG) {
#if !defined(_WIN32)
            uint32_t from = srv->worker_id;
            uint32_t idx  = g_mesh->tcp_rsp_cursor[from] % XCORE_TCP_RSP_CAP;
            g_mesh->tcp_rsp_cursor[from]++;
            xcore_tcp_rsp_t *slot = &g_mesh->tcp_rsp_pool[from][idx];
            uint8_t expected = 0U;
            if (atomic_compare_exchange_strong_explicit(&slot->busy, &expected, 1U,
                                                        memory_order_acquire, memory_order_relaxed)) {
                slot->tcp_fd = tcp_fd;
                slot->len    = wire_len;
                memcpy(slot->wire, wire, wire_len);
                if (dnc_spsc_push(&g_mesh->tcp_rsp_rings[from], (uint64_t)idx)) {
                    uint8_t b = 1U;
                    ssize_t wr = write(g_mesh->wake_wr[0], &b, 1U);
                    (void)wr;
                } else {
                    atomic_store_explicit(&slot->busy, 0U, memory_order_release);
                }
            }
#endif
        }
    } else if (wire_len <= sizeof(srv->udp_tx_bufs[0])) {
        int idx = srv->udp_tx_cnt++;
        memcpy(srv->udp_tx_bufs[idx], wire, wire_len);
        srv->udp_tx_pkts[idx].buf  = srv->udp_tx_bufs[idx];
        srv->udp_tx_pkts[idx].cap  = sizeof(srv->udp_tx_bufs[0]);
        srv->udp_tx_pkts[idx].len  = wire_len;
        srv->udp_tx_pkts[idx].addr = *peer;
        if (srv->udp_tx_cnt >= (int)DNC_UDP_BATCH_MAX) {
            flush_udp_tx(srv);
        }
    } else {
        (void)dnc_sock_sendto(srv->udp_fd, wire, wire_len, peer);
    }
}

static void connect_egress_addr(dnc_server_t *srv, uint16_t sid, uint32_t stream_id,
                                const dnc_sockaddr_t *dst) {
    dnc_session_t *sess = find_session(srv, sid);
    if (!sess) return;
    if (find_egress(srv, sid, stream_id)) return;

    int free_slot = -1;
    for (uint32_t i = 0U; i < SRV_MAX_EGRESS; i++) {
        if (!srv->egress[i].active) { free_slot = (int)i; break; }
    }
    if (free_slot < 0) {
        dnc_session_queue_reset(sess, stream_id, 2U);
        return;
    }

    bool in_prog = false;
    int fd = dnc_tcp_connect_nb(dst, &in_prog);
    if (fd < 0) {
        dnc_session_queue_opened(sess, stream_id, 2U);
        dnc_session_queue_reset(sess, stream_id, 2U);
        return;
    }

    srv_egress_t *eg = &srv->egress[free_slot];
    eg->active      = true;
    eg->fd          = fd;
    eg->sid         = sid;
    eg->stream_id   = stream_id;
    eg->connecting  = in_prog;
    eg->read_paused = false;
    eg->peer_eof    = false;
    eg->tag.kind    = FD_KIND_EGRESS;
    eg->tag.fd      = fd;
    eg->tag.slot    = (uint32_t)free_slot;

    uint32_t evmask = DNC_EV_READ | (in_prog ? DNC_EV_WRITE : 0U);
    dnc_ev_add(&srv->ev, fd, evmask, &eg->tag);
    dnc_session_queue_opened(sess, stream_id, 0U);
}

/* Single persistent resolver thread per worker, fed via lock-free SPSC queues. */
#if defined(_WIN32)
static DWORD WINAPI dns_resolve_loop(LPVOID arg) {
    dnc_server_t *srv = (dnc_server_t *)arg;
    while (!atomic_load_explicit(&srv->dns_stop, memory_order_acquire)) {
        uint64_t idx = 0ULL;
        if (dnc_spsc_pop(&srv->dns_req_q, &idx)) {
            srv_dns_job_t *job = &srv->dns_jobs[idx];
            job->ok = (dnc_parse_addr(job->host, job->port, &job->resolved) == DNC_OK);
            while (!dnc_spsc_push(&srv->dns_rsp_q, idx)) {
                Sleep(1);
            }
        } else {
            Sleep(2);
        }
    }
    return 0;
}
#else
static void *dns_resolve_loop(void *arg) {
    dnc_server_t *srv = (dnc_server_t *)arg;
    struct pollfd pfd = { .fd = srv->dns_wake_rd, .events = POLLIN, .revents = 0 };
    for (;;) {
        uint64_t idx = 0ULL;
        while (dnc_spsc_pop(&srv->dns_req_q, &idx)) {
            srv_dns_job_t *job = &srv->dns_jobs[idx];
            job->ok = (dnc_parse_addr(job->host, job->port, &job->resolved) == DNC_OK);
            (void)dnc_spsc_push(&srv->dns_rsp_q, idx);
        }
        if (atomic_load_explicit(&srv->dns_stop, memory_order_acquire)) {
            break;
        }
        if (poll(&pfd, 1, 50) > 0) {
            uint8_t drain[32];
            while (read(srv->dns_wake_rd, drain, sizeof(drain)) > 0) {}
        }
    }
    return NULL;
}
#endif

static bool ensure_dns_thread(dnc_server_t *srv) {
    if (srv->dns_started) return true;
    if (dnc_spsc_init(&srv->dns_req_q, SRV_MAX_DNS_JOBS) != DNC_OK) return false;
    if (dnc_spsc_init(&srv->dns_rsp_q, SRV_MAX_DNS_JOBS) != DNC_OK) {
        dnc_spsc_destroy(&srv->dns_req_q);
        return false;
    }
    atomic_store_explicit(&srv->dns_stop, 0U, memory_order_release);
#if defined(_WIN32)
    srv->dns_thread = CreateThread(NULL, 0, dns_resolve_loop, srv, 0, NULL);
    if (!srv->dns_thread) {
        dnc_spsc_destroy(&srv->dns_req_q);
        dnc_spsc_destroy(&srv->dns_rsp_q);
        return false;
    }
#else
    int pfd[2];
    if (pipe(pfd) != 0) {
        dnc_spsc_destroy(&srv->dns_req_q);
        dnc_spsc_destroy(&srv->dns_rsp_q);
        return false;
    }
    dnc_set_nonblock(pfd[0]);
    dnc_set_nonblock(pfd[1]);
    srv->dns_wake_rd = pfd[0];
    srv->dns_wake_wr = pfd[1];
    if (pthread_create(&srv->dns_thread, NULL, dns_resolve_loop, srv) != 0) {
        close(pfd[0]);
        close(pfd[1]);
        dnc_spsc_destroy(&srv->dns_req_q);
        dnc_spsc_destroy(&srv->dns_rsp_q);
        return false;
    }
#endif
    srv->dns_started = true;
    return true;
}

static void stop_dns_thread(dnc_server_t *srv) {
    if (!srv->dns_started) return;
    atomic_store_explicit(&srv->dns_stop, 1U, memory_order_release);
#if defined(_WIN32)
    WaitForSingleObject(srv->dns_thread, INFINITE);
    CloseHandle(srv->dns_thread);
#else
    uint8_t b = 1U;
    ssize_t wr = write(srv->dns_wake_wr, &b, 1U);
    (void)wr;
    pthread_join(srv->dns_thread, NULL);
    close(srv->dns_wake_rd);
    close(srv->dns_wake_wr);
#endif
    dnc_spsc_destroy(&srv->dns_req_q);
    dnc_spsc_destroy(&srv->dns_rsp_q);
    srv->dns_started = false;
}

static void harvest_dns_jobs(dnc_server_t *srv) {
    if (!srv->dns_started) return;
    uint64_t idx = 0ULL;
    while (dnc_spsc_pop(&srv->dns_rsp_q, &idx)) {
        srv_dns_job_t *job = &srv->dns_jobs[idx];
        if (job->ok) {
            connect_egress_addr(srv, job->sid, job->stream_id, &job->resolved);
        } else {
            dnc_session_t *sess = find_session(srv, job->sid);
            if (sess) {
                dnc_session_queue_opened(sess, job->stream_id, 1U);
                dnc_session_queue_reset(sess, job->stream_id, 1U);
            }
        }
        job->in_use = false;
    }
}

static void cb_on_stream_open(void *ctx, uint16_t sid, const dnc_fr_open_t *op) {
    dnc_server_t *srv = (dnc_server_t *)ctx;
    dnc_session_t *sess = find_session(srv, sid);
    if (!sess) return;
    if (find_egress(srv, sid, op->stream_id)) return;

    dnc_sockaddr_t dst;
    memset(&dst, 0, sizeof(dst));

    if (srv->has_forward) {
        dst = srv->forward_addr;
        connect_egress_addr(srv, sid, op->stream_id, &dst);
        return;
    }
    if (op->atyp == DNC_ATYP_IPV4) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&dst.ss;
        s4->sin_family = AF_INET;
        memcpy(&s4->sin_addr, op->addr, 4U);
        s4->sin_port = htons(op->port);
        dst.len = (socklen_t)sizeof(struct sockaddr_in);
        connect_egress_addr(srv, sid, op->stream_id, &dst);
        return;
    }
    if (op->atyp == DNC_ATYP_IPV6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&dst.ss;
        s6->sin6_family = AF_INET6;
        memcpy(&s6->sin6_addr, op->addr, 16U);
        s6->sin6_port = htons(op->port);
        dst.len = (socklen_t)sizeof(struct sockaddr_in6);
        connect_egress_addr(srv, sid, op->stream_id, &dst);
        return;
    }
    if (op->atyp == DNC_ATYP_DOMAIN) {
        char host[260];
        size_t hlen = op->addr_len;
        if (hlen >= sizeof(host)) hlen = sizeof(host) - 1U;
        memcpy(host, op->addr, hlen);
        host[hlen] = '\0';

        struct sockaddr_in *s4 = (struct sockaddr_in *)&dst.ss;
        if (inet_pton(AF_INET, host, &s4->sin_addr) == 1) {
            s4->sin_family = AF_INET;
            s4->sin_port   = htons(op->port);
            dst.len        = (socklen_t)sizeof(struct sockaddr_in);
            connect_egress_addr(srv, sid, op->stream_id, &dst);
            return;
        }
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&dst.ss;
        if (inet_pton(AF_INET6, host, &s6->sin6_addr) == 1) {
            s6->sin6_family = AF_INET6;
            s6->sin6_port   = htons(op->port);
            dst.len         = (socklen_t)sizeof(struct sockaddr_in6);
            connect_egress_addr(srv, sid, op->stream_id, &dst);
            return;
        }

        if (ensure_dns_thread(srv)) {
            for (uint32_t i = 0U; i < SRV_MAX_DNS_JOBS; i++) {
                srv_dns_job_t *job = &srv->dns_jobs[i];
                if (!job->in_use) {
                    job->in_use    = true;
                    job->sid       = sid;
                    job->stream_id = op->stream_id;
                    job->port      = op->port;
                    job->ok        = false;
                    memcpy(job->host, host, hlen + 1U);
                    if (dnc_spsc_push(&srv->dns_req_q, (uint64_t)i)) {
#if !defined(_WIN32)
                        uint8_t b = 1U;
                        ssize_t wr = write(srv->dns_wake_wr, &b, 1U);
                        (void)wr;
#endif
                        return;
                    }
                    job->in_use = false;
                    break;
                }
            }
        }
        dnc_session_queue_opened(sess, op->stream_id, 1U);
        dnc_session_queue_reset(sess, op->stream_id, 1U);
        return;
    }

    dnc_session_queue_reset(sess, op->stream_id, 1U);
}

static void cb_on_stream_data(void *ctx, uint16_t sid, uint32_t stream_id) {
    dnc_server_t *srv = (dnc_server_t *)ctx;
    dnc_session_t *sess = find_session(srv, sid);
    srv_egress_t  *eg   = find_egress(srv, sid, stream_id);
    if (!sess || !eg || eg->connecting) return;
    dnc_stream_t *st = dnc_mux_find(&sess->mux, stream_id);
    if (!st) return;

    for (;;) {
        size_t avail = 0U;
        const uint8_t *ptr = dnc_stream_rx_peek(st, &avail);
        if (!ptr || avail == 0U) break;
        if (avail > 16384U) avail = 16384U;

        int sent = dnc_sock_send(eg->fd, ptr, avail);
        if (sent > 0) {
            dnc_stream_rx_consume(st, (size_t)sent);
        } else {
            if (dnc_sock_wouldblock()) {
                dnc_ev_mod(&srv->ev, eg->fd, DNC_EV_READ | DNC_EV_WRITE, &eg->tag);
            } else {
                close_egress(srv, eg);
                dnc_session_queue_reset(sess, stream_id, 3U);
            }
            break;
        }
    }

    if (st->remote_fin && st->rx_read_off >= st->rx_fin_off) {
        dnc_sock_shutdown(eg->fd, SHUT_WR);
    }
}

static void cb_on_stream_reset(void *ctx, uint16_t sid, uint32_t stream_id, uint32_t err_code) {
    (void)err_code;
    dnc_server_t *srv = (dnc_server_t *)ctx;
    srv_egress_t *eg = find_egress(srv, sid, stream_id);
    if (eg) close_egress(srv, eg);
}

static bool try_dispatch_enc(dnc_server_t *srv,
                             const dnc_dns_query_t *q,
                             const uint8_t *wire, size_t wire_len,
                             const dnc_sockaddr_t *peer, int tcp_fd,
                             dnc_qname_enc_t enc, uint64_t now_us,
                             uint32_t *out_remote_owner, bool *out_has_remote) {
    uint8_t raw[256];
    size_t raw_len = 0U;
    if (dnc_dns_extract_payload(q, enc, raw, sizeof(raw), &raw_len) != DNC_OK) {
        return false;
    }

    dnc_wire_route_t route;
    if (dnc_unmask_route(&srv->id, raw, raw_len, &route) != DNC_OK) {
        return false;
    }

    if (route.sid == DNC_SID_PROBE) {
        dnc_probe_req_t preq;
        if (dnc_probe_open_req(&srv->id, raw, raw_len, &preq) != DNC_OK) {
            return false;
        }
        srv->stat_probes++;
        uint8_t prefix[6];
        size_t plen = 0U;
        dnc_addr_to_prefix(peer, prefix, &plen);

        dnc_probe_rsp_t prsp = {
            .echoed_token      = preq.hunter_token,
            .egress_cluster_id = dnc_egress_cluster_id(srv->cluster_salt, prefix, plen),
            .observed_edns     = q->has_opt ? q->edns_udp_size : DNC_MIN_DNS_SIZE,
            .caps_flags        = (uint8_t)((q->has_uppercase ? 1U : 0U) | (srv->tcp_listen_fd >= 0 ? 2U : 0U)),
            .domain_idx        = preq.domain_idx
        };
        dnc_carrier_t pcar = (q->qtype == DNC_RR_AAAA) ? DNC_CARRIER_AAAA :
                             (q->qtype == DNC_RR_A)    ? DNC_CARRIER_A    :
                             ((preq.probe_flags & 0x04U) ? DNC_CARRIER_TXT_ASCII : DNC_CARRIER_TXT_BIN);
        uint8_t rsp_raw[64], rsp_wire[512];
        size_t rrlen = 0U, rwlen = 0U;
        if (dnc_probe_seal_rsp(&srv->id, &prsp, rsp_raw, sizeof(rsp_raw), &rrlen) == DNC_OK &&
            dnc_dns_build_answer(wire, wire_len, q, pcar, 5U,
                                 DNC_DEFAULT_EDNS_SIZE, rsp_raw, rrlen,
                                 rsp_wire, sizeof(rsp_wire), &rwlen) == DNC_OK) {
            cb_send_dns_reply(srv, peer, tcp_fd, rsp_wire, rwlen);
        }
        return true;
    }

    if (route.sid == DNC_SID_HANDSHAKE) {
        int slot = -1;
        for (uint32_t i = 0U; i < SRV_MAX_SESSIONS; i++) {
            if (!srv->sessions[i] || !srv->sessions[i]->active) { slot = (int)i; break; }
        }
        if (slot < 0) return true;

        uint8_t rand32[32];
        dnc_random_bytes(rand32, sizeof(rand32));
        uint32_t nw = (srv->num_workers > 0U) ? srv->num_workers : 1U;
        uint16_t base_sid = (uint16_t)(((rand32[0] << 8) | rand32[1]) % (DNC_MAX_SESSIONS / nw));
        uint16_t new_sid  = (uint16_t)(base_sid * nw + srv->worker_id);
        while (find_session(srv, new_sid) != NULL || new_sid >= DNC_MAX_SESSIONS) {
            new_sid = (uint16_t)((new_sid + nw) % DNC_MAX_SESSIONS);
            if ((new_sid % nw) != srv->worker_id) {
                new_sid = (uint16_t)srv->worker_id;
            }
        }

        uint8_t prefix[6];
        size_t plen = 0U;
        dnc_addr_to_prefix(peer, prefix, &plen);

        dnc_hs_reply_meta_t meta = {
            .sid               = new_sid,
            .server_caps       = 0x0003U,
            .egress_cluster_id = dnc_egress_cluster_id(srv->cluster_salt, prefix, plen),
            .observed_edns     = q->has_opt ? q->edns_udp_size : DNC_MIN_DNS_SIZE
        };
        uint8_t early[256], rsp_raw[256], rsp_wire[1024];
        size_t early_len = 0U, rrlen = 0U, rwlen = 0U;
        dnc_session_crypto_t sc;

        if (dnc_hs_server_accept(&srv->id, rand32, raw, raw_len, &meta,
                                 early, sizeof(early), &early_len, NULL, 0U,
                                 &sc, rsp_raw, sizeof(rsp_raw), &rrlen) != DNC_OK) {
            return false;
        }

        if (!srv->sessions[slot]) {
            srv->sessions[slot] = (dnc_session_t *)calloc(1U, sizeof(dnc_session_t));
            if (!srv->sessions[slot]) return true;
        }

        dnc_session_cbs_t cbs;
        memset(&cbs, 0, sizeof(cbs));
        cbs.on_stream_open    = cb_on_stream_open;
        cbs.on_stream_data    = cb_on_stream_data;
        cbs.on_stream_reset   = cb_on_stream_reset;
        cbs.on_send_dns_reply = cb_send_dns_reply;
        dnc_session_init(srv->sessions[slot], true, &sc, &cbs, srv, now_us);
        srv->stat_handshakes++;

        dnc_carrier_t hcar = (q->qtype == DNC_RR_AAAA) ? DNC_CARRIER_AAAA :
                             (q->qtype == DNC_RR_A)    ? DNC_CARRIER_A    :
                             ((early_len == 1U && early[0] == (uint8_t)DNC_CARRIER_TXT_ASCII)
                              ? DNC_CARRIER_TXT_ASCII : DNC_CARRIER_TXT_BIN);
        if (dnc_dns_build_answer(wire, wire_len, q, hcar, 5U,
                                 DNC_DEFAULT_EDNS_SIZE, rsp_raw, rrlen,
                                 rsp_wire, sizeof(rsp_wire), &rwlen) == DNC_OK) {
            cb_send_dns_reply(srv, peer, tcp_fd, rsp_wire, rwlen);
        }
        return true;
    }

    uint32_t nw = (srv->num_workers > 0U) ? srv->num_workers : 1U;
    uint32_t owner = route.sid % nw;
    if (owner != srv->worker_id) {
        if (out_remote_owner) *out_remote_owner = owner;
        if (out_has_remote)   *out_has_remote   = true;
        return false;
    }

    dnc_session_t *sess = find_session(srv, route.sid);
    if (!sess) return false;
    return dnc_session_server_on_query(sess, &route, q, wire, wire_len,
                                       raw, raw_len, peer, tcp_fd, &srv->wheel, now_us) == DNC_OK;
}

static void xcore_forward(dnc_server_t *srv, uint32_t owner,
                          const uint8_t *wire, size_t wire_len,
                          const dnc_sockaddr_t *peer, int tcp_fd) {
#if defined(_WIN32)
    (void)srv; (void)owner; (void)wire; (void)wire_len; (void)peer; (void)tcp_fd;
#else
    if (!g_mesh || owner == srv->worker_id || wire_len > sizeof(g_mesh->pool[0][0].wire)) return;
    uint32_t from = srv->worker_id;
    uint32_t idx  = g_mesh->cursor[from] % XCORE_SLOT_CAP;
    g_mesh->cursor[from]++;
    xcore_pkt_t *slot = &g_mesh->pool[from][idx];
    uint8_t expected = 0U;
    if (atomic_compare_exchange_strong_explicit(&slot->busy, &expected, 1U,
                                                memory_order_acquire, memory_order_relaxed)) {
        slot->peer   = *peer;
        slot->tcp_fd = tcp_fd;
        slot->len    = wire_len;
        memcpy(slot->wire, wire, wire_len);
        if (dnc_spsc_push(&g_mesh->rings[from][owner], (uint64_t)idx)) {
            uint8_t b = 1U;
            ssize_t wr = write(g_mesh->wake_wr[owner], &b, 1U);
            (void)wr;
        } else {
            atomic_store_explicit(&slot->busy, 0U, memory_order_release);
        }
    }
#endif
}

static void handle_dns_packet(dnc_server_t *srv,
                              const uint8_t *wire, size_t wire_len,
                              const dnc_sockaddr_t *peer, int tcp_fd,
                              bool from_xcore, uint64_t now_us) {
    dnc_dns_query_t q;
    if (dnc_dns_parse_query(wire, wire_len, srv->zones, srv->num_zones, &q) != DNC_OK) {
        if (srv->has_fallback && srv->fallback_fd >= 0 && tcp_fd < 0) {
            (void)dnc_sock_sendto(srv->fallback_fd, wire, wire_len, &srv->fallback_addr);
        }
        return;
    }
    srv->stat_queries++;

    if (q.kind != DNC_DNS_KIND_TUNNEL) {
        uint8_t rcode = (q.kind == DNC_DNS_KIND_NODATA) ? DNC_RCODE_NOERROR : DNC_RCODE_NXDOMAIN;
        const char *z = (q.zone_idx >= 0) ? srv->zones[q.zone_idx] : srv->zones[0];
        uint8_t soa[512];
        size_t slen = 0U;
        if (dnc_dns_build_soa_reply(wire, wire_len, &q, rcode, z, DNC_DEFAULT_EDNS_SIZE,
                                    soa, sizeof(soa), &slen) == DNC_OK) {
            cb_send_dns_reply(srv, peer, tcp_fd, soa, slen);
        }
        return;
    }

    uint32_t rem_b36 = 0U, rem_b62 = 0U;
    bool has_rem_b36 = false, has_rem_b62 = false;

    if (try_dispatch_enc(srv, &q, wire, wire_len, peer, tcp_fd,
                         DNC_ENC_BASE36, now_us, &rem_b36, &has_rem_b36)) {
        return;
    }
    if (q.has_uppercase &&
        try_dispatch_enc(srv, &q, wire, wire_len, peer, tcp_fd,
                         DNC_ENC_BASE62, now_us, &rem_b62, &has_rem_b62)) {
        return;
    }

    bool forwarded = false;
    if (!from_xcore && srv->num_workers > 1U && g_mesh) {
        if (has_rem_b36) {
            xcore_forward(srv, rem_b36, wire, wire_len, peer, tcp_fd);
            forwarded = true;
        }
        if (has_rem_b62 && (!has_rem_b36 || rem_b62 != rem_b36)) {
            xcore_forward(srv, rem_b62, wire, wire_len, peer, tcp_fd);
            forwarded = true;
        }
    }

    /* Reply NOERROR+SOA for unauthenticated labels under our zone (RFC 8020)
     * so QNAME-minimizing resolvers do not cache NXDOMAIN for parent labels. */
    if (!forwarded && !from_xcore) {
        const char *z = (q.zone_idx >= 0) ? srv->zones[q.zone_idx] : srv->zones[0];
        uint8_t soa[512];
        size_t slen = 0U;
        if (dnc_dns_build_soa_reply(wire, wire_len, &q, DNC_RCODE_NOERROR, z,
                                    DNC_DEFAULT_EDNS_SIZE, soa, sizeof(soa), &slen) == DNC_OK) {
            cb_send_dns_reply(srv, peer, tcp_fd, soa, slen);
        }
    }
}

static void *server_worker_loop(void *arg) {
    dnc_server_t *srv = (dnc_server_t *)arg;

    uint8_t udp_bufs[DNC_UDP_BATCH_MAX][2048];
    dnc_udp_pkt_t udp_pkts[DNC_UDP_BATCH_MAX];
    for (uint32_t i = 0U; i < DNC_UDP_BATCH_MAX; i++) {
        udp_pkts[i].buf = udp_bufs[i];
        udp_pkts[i].cap = sizeof(udp_bufs[i]);
    }

    uint64_t last_tick_us = dnc_now_us();

    while (!g_stop) {
        uint64_t next_ms = dnc_wheel_next_delay_ms(&srv->wheel);
        int wait_ms = 5;
        if (next_ms < (uint64_t)wait_ms) {
            wait_ms = (next_ms == 0ULL) ? 1 : (int)next_ms;
        }
        dnc_ev_item_t evs[DNC_EV_MAX];
        int n = dnc_ev_wait(&srv->ev, evs, DNC_EV_MAX, wait_ms);
        uint64_t now_us = dnc_now_us();

        for (int i = 0; i < n; i++) {
            fd_tag_t *tag = (fd_tag_t *)evs[i].udata;
            if (!tag) continue;

            if (tag->kind == FD_KIND_UDP_DNS) {
                for (;;) {
                    int cnt = dnc_udp_recv_batch(srv->udp_fd, udp_pkts, (int)DNC_UDP_BATCH_MAX);
                    if (cnt <= 0) break;
                    for (int k = 0; k < cnt; k++) {
                        handle_dns_packet(srv, udp_pkts[k].buf, udp_pkts[k].len,
                                          &udp_pkts[k].addr, -1, false, now_us);
                    }
                }
            } else if (tag->kind == FD_KIND_XCORE_WAKE && g_mesh) {
#if !defined(_WIN32)
                uint8_t drain[64];
                while (read(g_mesh->wake_rd[srv->worker_id], drain, sizeof(drain)) > 0) {}
                for (uint32_t from = 0U; from < srv->num_workers; from++) {
                    if (from == srv->worker_id) continue;
                    uint64_t idx = 0ULL;
                    while (dnc_spsc_pop(&g_mesh->rings[from][srv->worker_id], &idx)) {
                        xcore_pkt_t *slot = &g_mesh->pool[from][idx];
                        handle_dns_packet(srv, slot->wire, slot->len, &slot->peer, slot->tcp_fd, true, now_us);
                        atomic_store_explicit(&slot->busy, 0U, memory_order_release);
                    }
                    if (srv->worker_id == 0U) {
                        while (dnc_spsc_pop(&g_mesh->tcp_rsp_rings[from], &idx)) {
                            xcore_tcp_rsp_t *rslot = &g_mesh->tcp_rsp_pool[from][idx];
                            cb_send_dns_reply(srv, NULL, rslot->tcp_fd, rslot->wire, rslot->len);
                            atomic_store_explicit(&rslot->busy, 0U, memory_order_release);
                        }
                    }
                }
#endif
            } else if (tag->kind == FD_KIND_TCP_LISTEN) {
                for (;;) {
                    dnc_sockaddr_t peer;
                    int cfd = dnc_sock_accept(srv->tcp_listen_fd, &peer);
                    if (cfd < 0) break;
                    dnc_set_nonblock(cfd);
                    dnc_set_tcp_nodelay(cfd);
                    int slot = -1;
                    for (uint32_t s = 0U; s < SRV_MAX_TCPDNS; s++) {
                        if (!srv->tcpdns[s].active) { slot = (int)s; break; }
                    }
                    if (slot < 0) { dnc_close_socket(cfd); continue; }
                    srv->tcpdns[slot].active   = true;
                    srv->tcpdns[slot].fd       = cfd;
                    srv->tcpdns[slot].peer     = peer;
                    srv->tcpdns[slot].rx_len   = 0U;
                    srv->tcpdns[slot].tx_off   = 0U;
                    srv->tcpdns[slot].tx_len   = 0U;
                    srv->tcpdns[slot].tag.kind = FD_KIND_TCP_DNS;
                    srv->tcpdns[slot].tag.fd   = cfd;
                    srv->tcpdns[slot].tag.slot = (uint32_t)slot;
                    dnc_ev_add(&srv->ev, cfd, DNC_EV_READ, &srv->tcpdns[slot].tag);
                }
            } else if (tag->kind == FD_KIND_TCP_DNS) {
                srv_tcpdns_t *tc = &srv->tcpdns[tag->slot];
                if (!tc->active) continue;
                if (evs[i].events & DNC_EV_WRITE) {
                    flush_tcpdns_tx(srv, tc);
                }
                if (!(evs[i].events & (DNC_EV_READ | DNC_EV_ERR))) continue;
                int r = dnc_sock_recv(tc->fd, tc->rx_buf + tc->rx_len, sizeof(tc->rx_buf) - tc->rx_len);
                if (r <= 0) {
                    if (r == 0 || !dnc_sock_wouldblock()) {
                        dnc_ev_del(&srv->ev, tc->fd);
                        dnc_close_socket(tc->fd);
                        tc->active = false;
                    }
                    continue;
                }
                tc->rx_len += (size_t)r;
                while (tc->rx_len >= 2U) {
                    uint16_t mlen = dnc_get_be16(tc->rx_buf);
                    if (tc->rx_len < 2U + (size_t)mlen) break;
                    handle_dns_packet(srv, tc->rx_buf + 2U, mlen, &tc->peer, tc->fd, false, now_us);
                    size_t consumed = 2U + (size_t)mlen;
                    tc->rx_len -= consumed;
                    if (tc->rx_len > 0U) memmove(tc->rx_buf, tc->rx_buf + consumed, tc->rx_len);
                }
            } else if (tag->kind == FD_KIND_EGRESS) {
                srv_egress_t *eg = &srv->egress[tag->slot];
                if (!eg->active) continue;
                dnc_session_t *sess = find_session(srv, eg->sid);
                if (!sess) { close_egress(srv, eg); continue; }
                dnc_stream_t *st = dnc_mux_find(&sess->mux, eg->stream_id);
                if (!st) { close_egress(srv, eg); continue; }

                if (evs[i].events & DNC_EV_WRITE) {
                    eg->connecting = false;
                    dnc_ev_mod(&srv->ev, eg->fd, DNC_EV_READ, &eg->tag);
                    cb_on_stream_data(srv, eg->sid, eg->stream_id);
                }
                /* Pause egress reads when the stream TX ring fills to prevent level-triggered spin. */
                if (evs[i].events & (DNC_EV_READ | DNC_EV_ERR)) {
                    uint8_t rbuf[8192];
                    for (;;) {
                        size_t room = st->tx_cap - st->tx_len;
                        if (room == 0U) {
                            if (!eg->read_paused) {
                                eg->read_paused = true;
                                dnc_ev_mod(&srv->ev, eg->fd, eg->connecting ? DNC_EV_WRITE : 0U, &eg->tag);
                            }
                            break;
                        }
                        size_t want = (room < sizeof(rbuf)) ? room : sizeof(rbuf);
                        int r = dnc_sock_recv(eg->fd, rbuf, want);
                        if (r > 0) {
                            dnc_stream_write(st, rbuf, (size_t)r, false);
                        } else if (r == 0) {
                            dnc_stream_write(st, NULL, 0U, true);
                            close_egress(srv, eg);
                            break;
                        } else {
                            if (!dnc_sock_wouldblock()) {
                                dnc_session_queue_reset(sess, eg->stream_id, 4U);
                                close_egress(srv, eg);
                            }
                            break;
                        }
                    }
                    dnc_session_server_flush_held(sess, &srv->wheel, now_us);
                }
            }
        }

        harvest_dns_jobs(srv);
        dnc_wheel_advance(&srv->wheel, now_us / 1000ULL, dnc_session_on_held_timeout, &now_us);

        if (now_us - last_tick_us >= 20000ULL) {
            last_tick_us = now_us;

            for (uint32_t e = 0U; e < SRV_MAX_EGRESS; e++) {
                srv_egress_t *eg = &srv->egress[e];
                if (!eg->active || !eg->read_paused) continue;
                dnc_session_t *sess = find_session(srv, eg->sid);
                dnc_stream_t  *st   = sess ? dnc_mux_find(&sess->mux, eg->stream_id) : NULL;
                if (!st) { close_egress(srv, eg); continue; }
                if (st->tx_len < (st->tx_cap * 3U) / 4U) {
                    eg->read_paused = false;
                    dnc_ev_mod(&srv->ev, eg->fd, DNC_EV_READ | (eg->connecting ? DNC_EV_WRITE : 0U), &eg->tag);
                }
            }
            for (uint32_t i = 0U; i < SRV_MAX_SESSIONS; i++) {
                if (!srv->sessions[i] || !srv->sessions[i]->active) continue;
                dnc_session_server_tick(srv->sessions[i], &srv->wheel, now_us);
                if (now_us > srv->sessions[i]->last_activity_us &&
                    (now_us - srv->sessions[i]->last_activity_us) > 300000000ULL) {
                    dnc_session_cancel_timers(srv->sessions[i], &srv->wheel);
                    dnc_session_destroy(srv->sessions[i]);
                }
            }
        }
        flush_udp_tx(srv);
    }
    stop_dns_thread(srv);
    return NULL;
}

static void usage(void) {
    fprintf(stderr,
        "dnc-server - Authoritative DNS Tunnel Server\n\n"
        "Options:\n"
        "  --keygen              Generate a new server keypair and exit\n"
        "  -l <ip:port>          UDP listen address (default 0.0.0.0:5353)\n"
        "  -d <zone[,...]>       Delegated tunnel domain(s) (required)\n"
        "  -k <64hex>            Server private key in hex (required)\n"
        "  --psk <64hex>         Optional 32-byte pre-shared key\n"
        "  --tcp <ip:port>       Also listen on RFC 7766 pipelined TCP/53\n"
        "  --forward <ip:port>   Forward all streams to a fixed TCP target\n"
        "  --fallback <ip:port>  Relay non-DNS UDP packets to a fallback address\n"
        "  --workers <N>         Number of SO_REUSEPORT worker threads (1..16, default 1)\n"
        "  --full-tag            Use 16-byte AEAD tags (default 8-byte)\n"
        "  -h, --help            Show this help message\n");
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--keygen") == 0) {
        uint8_t r[32], sk[32], pk[32];
        char sk_hex[65], pk_hex[65];
        dnc_random_bytes(r, sizeof(r));
        dnc_keygen(r, sk, pk);
        dnc_hex_encode(sk, 32U, sk_hex);
        dnc_hex_encode(pk, 32U, pk_hex);
        printf("server_sk=%s\nserver_pk=%s\n", sk_hex, pk_hex);
        return 0;
    }

    const char *bind_str     = "0.0.0.0:5353";
    const char *tcp_str      = NULL;
    const char *fwd_str      = NULL;
    const char *fallback_str = NULL;
    const char *sk_hex       = NULL;
    const char *psk_hex      = NULL;
    char zones_buf[512]      = {0};
    uint8_t tag_len          = DNC_TAG_LEN_SHORT;
    uint32_t num_workers     = 1U;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-l") == 0 && i + 1 < argc) bind_str = argv[++i];
        else if (strcmp(argv[i], "-d") == 0 && i + 1 < argc) snprintf(zones_buf, sizeof(zones_buf), "%s", argv[++i]);
        else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc) sk_hex = argv[++i];
        else if (strcmp(argv[i], "--psk") == 0 && i + 1 < argc) psk_hex = argv[++i];
        else if (strcmp(argv[i], "--tcp") == 0 && i + 1 < argc) tcp_str = argv[++i];
        else if (strcmp(argv[i], "--forward") == 0 && i + 1 < argc) fwd_str = argv[++i];
        else if (strcmp(argv[i], "--fallback") == 0 && i + 1 < argc) fallback_str = argv[++i];
        else if (strcmp(argv[i], "--workers") == 0 && i + 1 < argc) {
            int w = atoi(argv[++i]);
            if (w >= 1 && w <= (int)SRV_MAX_WORKERS) num_workers = (uint32_t)w;
        }
        else if (strcmp(argv[i], "--full-tag") == 0) tag_len = DNC_TAG_LEN_FULL;
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) { usage(); return 0; }
        else { usage(); return 1; }
    }

    if (!sk_hex || zones_buf[0] == '\0') {
        usage();
        return 1;
    }

    dnc_os_init();
    dnc_server_t *srv = (dnc_server_t *)calloc(1U, sizeof(dnc_server_t));
    if (!srv) return 1;
    srv->udp_fd = -1;
    srv->tcp_listen_fd = -1;
    srv->fallback_fd = -1;
#if defined(_WIN32)
    num_workers = 1U;
#endif
    srv->num_workers = num_workers;

    uint8_t sk[32], psk[32];
    if (dnc_hex_decode(sk_hex, sk, 32U) != DNC_OK) {
        fprintf(stderr, "invalid -k hex key (expected 64 hex chars)\n");
        return 1;
    }
    const uint8_t *psk_ptr = NULL;
    if (psk_hex) {
        if (dnc_hex_decode(psk_hex, psk, 32U) != DNC_OK) {
            fprintf(stderr, "invalid --psk hex key\n");
            return 1;
        }
        psk_ptr = psk;
    }
    if (dnc_identity_init_server(&srv->id, sk, psk_ptr, tag_len) != DNC_OK) return 1;
    dnc_random_bytes(srv->cluster_salt, sizeof(srv->cluster_salt));

    char *tok = zones_buf;
    while (tok && *tok && srv->num_zones < DNC_MAX_ZONES) {
        char *comma = strchr(tok, ',');
        if (comma) *comma = '\0';
        srv->zones[srv->num_zones++] = tok;
        tok = comma ? (comma + 1) : NULL;
    }

    if (fwd_str) {
        if (dnc_parse_addr(fwd_str, 80U, &srv->forward_addr) != DNC_OK) {
            fprintf(stderr, "invalid --forward address: %s\n", fwd_str);
            return 1;
        }
        srv->has_forward = true;
    }
    if (fallback_str) {
        if (dnc_parse_addr(fallback_str, 53U, &srv->fallback_addr) == DNC_OK) {
            srv->fallback_fd = dnc_udp_socket(srv->fallback_addr.ss.ss_family);
            if (srv->fallback_fd >= 0) srv->has_fallback = true;
        }
    }

    dnc_sockaddr_t bind_addr;
    if (dnc_parse_addr(bind_str, 53U, &bind_addr) != DNC_OK) {
        fprintf(stderr, "invalid -l bind address: %s\n", bind_str);
        return 1;
    }
    srv->udp_fd = dnc_udp_bind(&bind_addr, true);
    if (srv->udp_fd < 0) {
        perror("dnc_udp_bind");
        return 1;
    }

    if (dnc_ev_init(&srv->ev) != DNC_OK) {
        perror("dnc_ev_init");
        return 1;
    }
    dnc_wheel_init(&srv->wheel, dnc_now_ms());

    srv->udp_tag.kind = FD_KIND_UDP_DNS;
    srv->udp_tag.fd   = srv->udp_fd;
    dnc_ev_add(&srv->ev, srv->udp_fd, DNC_EV_READ, &srv->udp_tag);

    if (tcp_str) {
        dnc_sockaddr_t taddr;
        if (dnc_parse_addr(tcp_str, 53U, &taddr) == DNC_OK) {
            srv->tcp_listen_fd = dnc_tcp_listen(&taddr, 128);
            if (srv->tcp_listen_fd >= 0) {
                srv->tcp_listen_tag.kind = FD_KIND_TCP_LISTEN;
                srv->tcp_listen_tag.fd   = srv->tcp_listen_fd;
                dnc_ev_add(&srv->ev, srv->tcp_listen_fd, DNC_EV_READ, &srv->tcp_listen_tag);
            }
        }
    }

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
#ifdef SIGPIPE
    signal(SIGPIPE, SIG_IGN);
#endif

#if !defined(_WIN32)
    dnc_server_t *workers[SRV_MAX_WORKERS] = {0};
    pthread_t     threads[SRV_MAX_WORKERS] = {0};
    workers[0] = srv;

    if (num_workers > 1U) {
        g_mesh = (xcore_mesh_t *)calloc(1U, sizeof(xcore_mesh_t));
        for (uint32_t i = 0U; i < num_workers; i++) {
            int pfd[2];
            if (pipe(pfd) == 0) {
                dnc_set_nonblock(pfd[0]);
                dnc_set_nonblock(pfd[1]);
                g_mesh->wake_rd[i] = pfd[0];
                g_mesh->wake_wr[i] = pfd[1];
            }
            for (uint32_t j = 0U; j < num_workers; j++) {
                if (i != j) (void)dnc_spsc_init(&g_mesh->rings[i][j], XCORE_SLOT_CAP);
            }
            if (i != 0U) {
                (void)dnc_spsc_init(&g_mesh->tcp_rsp_rings[i], XCORE_TCP_RSP_CAP);
            }
        }
        srv->wake_tag.kind = FD_KIND_XCORE_WAKE;
        srv->wake_tag.fd   = g_mesh->wake_rd[0];
        dnc_ev_add(&srv->ev, g_mesh->wake_rd[0], DNC_EV_READ, &srv->wake_tag);

        for (uint32_t w = 1U; w < num_workers; w++) {
            dnc_server_t *ws = (dnc_server_t *)calloc(1U, sizeof(dnc_server_t));
            ws->id            = srv->id;
            memcpy(ws->cluster_salt, srv->cluster_salt, sizeof(ws->cluster_salt));
            ws->num_zones     = srv->num_zones;
            for (size_t z = 0U; z < srv->num_zones; z++) ws->zones[z] = srv->zones[z];
            ws->has_forward   = srv->has_forward;
            ws->forward_addr  = srv->forward_addr;
            ws->has_fallback  = srv->has_fallback;
            ws->fallback_addr = srv->fallback_addr;
            ws->fallback_fd   = srv->fallback_fd;
            ws->worker_id     = w;
            ws->num_workers   = num_workers;
            ws->tcp_listen_fd = -1;
            ws->udp_fd        = dnc_udp_bind(&bind_addr, true);
            dnc_ev_init(&ws->ev);
            dnc_wheel_init(&ws->wheel, dnc_now_ms());
            ws->udp_tag.kind  = FD_KIND_UDP_DNS;
            ws->udp_tag.fd    = ws->udp_fd;
            dnc_ev_add(&ws->ev, ws->udp_fd, DNC_EV_READ, &ws->udp_tag);
            ws->wake_tag.kind = FD_KIND_XCORE_WAKE;
            ws->wake_tag.fd   = g_mesh->wake_rd[w];
            dnc_ev_add(&ws->ev, g_mesh->wake_rd[w], DNC_EV_READ, &ws->wake_tag);
            workers[w] = ws;
            pthread_create(&threads[w], NULL, server_worker_loop, ws);
        }
    }
#endif

    char pk_hex[65];
    dnc_hex_encode(srv->id.server_pk, 32U, pk_hex);
    fprintf(stderr, "[dnc-server] listening UDP %s%s%s | workers=%u | zones=%u | pk=%s\n",
            bind_str, tcp_str ? " + TCP " : "", tcp_str ? tcp_str : "",
            (unsigned)num_workers, (unsigned)srv->num_zones, pk_hex);

    server_worker_loop(srv);

#if !defined(_WIN32)
    for (uint32_t w = 1U; w < num_workers; w++) {
        if (workers[w]) {
            pthread_join(threads[w], NULL);
            for (uint32_t i = 0U; i < SRV_MAX_EGRESS; i++) close_egress(workers[w], &workers[w]->egress[i]);
            for (uint32_t i = 0U; i < SRV_MAX_SESSIONS; i++) {
                if (workers[w]->sessions[i]) {
                    dnc_session_cancel_timers(workers[w]->sessions[i], &workers[w]->wheel);
                    dnc_session_destroy(workers[w]->sessions[i]);
                    free(workers[w]->sessions[i]);
                }
            }
            if (workers[w]->udp_fd >= 0) dnc_close_socket(workers[w]->udp_fd);
            dnc_ev_destroy(&workers[w]->ev);
            free(workers[w]);
        }
    }
    if (g_mesh) {
        for (uint32_t i = 0U; i < num_workers; i++) {
            close(g_mesh->wake_rd[i]);
            close(g_mesh->wake_wr[i]);
            for (uint32_t j = 0U; j < num_workers; j++) {
                if (i != j) dnc_spsc_destroy(&g_mesh->rings[i][j]);
            }
            if (i != 0U) {
                dnc_spsc_destroy(&g_mesh->tcp_rsp_rings[i]);
            }
        }
        free(g_mesh);
        g_mesh = NULL;
    }
#endif

    for (uint32_t i = 0U; i < SRV_MAX_EGRESS; i++) close_egress(srv, &srv->egress[i]);
    for (uint32_t i = 0U; i < SRV_MAX_SESSIONS; i++) {
        if (srv->sessions[i]) {
            dnc_session_cancel_timers(srv->sessions[i], &srv->wheel);
            dnc_session_destroy(srv->sessions[i]);
            free(srv->sessions[i]);
        }
    }
    if (srv->udp_fd >= 0) dnc_close_socket(srv->udp_fd);
    if (srv->tcp_listen_fd >= 0) dnc_close_socket(srv->tcp_listen_fd);
    if (srv->fallback_fd >= 0) dnc_close_socket(srv->fallback_fd);
    dnc_ev_destroy(&srv->ev);
    dnc_identity_wipe(&srv->id);
    free(srv);
    return 0;
}
