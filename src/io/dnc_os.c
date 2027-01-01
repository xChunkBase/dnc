#if defined(__linux__)
#define _GNU_SOURCE
#endif

#include "io/dnc_os.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <bcrypt.h>
#else
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <time.h>
#if defined(__linux__)
#include <sys/epoll.h>
#include <sys/random.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#include <sys/event.h>
#endif
#endif

void dnc_os_init(void) {
#if defined(_WIN32)
    static bool wsa_started = false;
    if (!wsa_started) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            wsa_started = true;
        }
    }
#endif
}

void dnc_close_socket(int fd) {
    if (fd < 0) return;
#if defined(_WIN32)
    closesocket((SOCKET)fd);
#else
    close(fd);
#endif
}

void dnc_sock_shutdown(int fd, int how) {
    if (fd < 0) return;
#if defined(_WIN32)
    (void)shutdown((SOCKET)fd, how);
#else
    (void)shutdown(fd, how);
#endif
}

bool dnc_sock_wouldblock(void) {
#if defined(_WIN32)
    int err = WSAGetLastError();
    return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
}

uint64_t dnc_now_us(void) {
#if defined(_WIN32)
    static LARGE_INTEGER freq = {0};
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    /* Split division avoids 64-bit overflow on multi-week Windows uptimes. */
    uint64_t ticks = (uint64_t)now.QuadPart;
    uint64_t f     = (uint64_t)freq.QuadPart;
    return (ticks / f) * 1000000ULL + ((ticks % f) * 1000000ULL) / f;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
#endif
}

uint64_t dnc_now_ms(void) {
    return dnc_now_us() / 1000ULL;
}

dnc_err_t dnc_random_bytes(uint8_t *buf, size_t len) {
    if (!buf && len > 0U) return DNC_ERR_INVAL;
#if defined(_WIN32)
    if (len == 0U) return DNC_OK;
    return (BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0)
               ? DNC_OK
               : DNC_ERR_PROTO;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    arc4random_buf(buf, len);
    return DNC_OK;
#elif defined(__linux__)
    size_t got = 0U;
    while (got < len) {
        ssize_t n = getrandom(buf + got, len - got, 0U);
        if (n < 0) {
            if (errno == EINTR) continue;
            return DNC_ERR_PROTO;
        }
        got += (size_t)n;
    }
    return DNC_OK;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return DNC_ERR_PROTO;
    size_t got = 0U;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n <= 0) { close(fd); return DNC_ERR_PROTO; }
        got += (size_t)n;
    }
    close(fd);
    return DNC_OK;
#endif
}

void dnc_hex_encode(const uint8_t *in, size_t len, char *out_hex) {
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0U; i < len; i++) {
        out_hex[i * 2U]      = H[in[i] >> 4];
        out_hex[i * 2U + 1U] = H[in[i] & 0x0FU];
    }
    out_hex[len * 2U] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

dnc_err_t dnc_hex_decode(const char *hex, uint8_t *out, size_t out_len) {
    if (!hex || !out || strlen(hex) != out_len * 2U) return DNC_ERR_INVAL;
    for (size_t i = 0U; i < out_len; i++) {
        int hi = hex_nibble(hex[i * 2U]);
        int lo = hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) return DNC_ERR_INVAL;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return DNC_OK;
}

dnc_err_t dnc_parse_addr(const char *str, uint16_t default_port, dnc_sockaddr_t *out) {
    if (!str || !out) return DNC_ERR_INVAL;
    memset(out, 0, sizeof(*out));

    char host[256];
    uint16_t port = default_port;

    if (str[0] == '[') {
        const char *rb = strchr(str, ']');
        if (!rb) return DNC_ERR_INVAL;
        size_t hlen = (size_t)(rb - (str + 1));
        if (hlen >= sizeof(host)) return DNC_ERR_INVAL;
        memcpy(host, str + 1, hlen);
        host[hlen] = '\0';
        if (rb[1] == ':') {
            long p = strtol(rb + 2, NULL, 10);
            if (p <= 0 || p > 65535) return DNC_ERR_INVAL;
            port = (uint16_t)p;
        }
    } else {
        const char *colon = strrchr(str, ':');
        const char *first_colon = strchr(str, ':');
        if (colon && colon == first_colon) {
            size_t hlen = (size_t)(colon - str);
            if (hlen >= sizeof(host)) return DNC_ERR_INVAL;
            memcpy(host, str, hlen);
            host[hlen] = '\0';
            long p = strtol(colon + 1, NULL, 10);
            if (p <= 0 || p > 65535) return DNC_ERR_INVAL;
            port = (uint16_t)p;
        } else {
            size_t slen = strlen(str);
            if (slen >= sizeof(host)) return DNC_ERR_INVAL;
            memcpy(host, str, slen + 1U);
        }
    }

    struct sockaddr_in *s4 = (struct sockaddr_in *)&out->ss;
    if (inet_pton(AF_INET, host, &s4->sin_addr) == 1) {
        s4->sin_family = AF_INET;
        s4->sin_port   = htons(port);
        out->len       = (socklen_t)sizeof(struct sockaddr_in);
        return DNC_OK;
    }

    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&out->ss;
    if (inet_pton(AF_INET6, host, &s6->sin6_addr) == 1) {
        s6->sin6_family = AF_INET6;
        s6->sin6_port   = htons(port);
        out->len        = (socklen_t)sizeof(struct sockaddr_in6);
        return DNC_OK;
    }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%u", (unsigned)port);
    if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) {
        return DNC_ERR_DNS;
    }
    memcpy(&out->ss, res->ai_addr, res->ai_addrlen);
    out->len = (socklen_t)res->ai_addrlen;
    freeaddrinfo(res);
    return DNC_OK;
}

void dnc_format_addr(const dnc_sockaddr_t *sa, char *buf, size_t cap) {
    if (!sa || !buf || cap == 0U) return;
    char ip[INET6_ADDRSTRLEN];
    if (sa->ss.ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)&sa->ss;
        inet_ntop(AF_INET, &s4->sin_addr, ip, sizeof(ip));
        snprintf(buf, cap, "%s:%u", ip, (unsigned)ntohs(s4->sin_port));
    } else if (sa->ss.ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&sa->ss;
        inet_ntop(AF_INET6, &s6->sin6_addr, ip, sizeof(ip));
        snprintf(buf, cap, "[%s]:%u", ip, (unsigned)ntohs(s6->sin6_port));
    } else {
        snprintf(buf, cap, "<unknown>");
    }
}

void dnc_addr_to_prefix(const dnc_sockaddr_t *sa, uint8_t *out_prefix, size_t *out_len) {
    if (!sa || !out_prefix || !out_len) return;
    if (sa->ss.ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)&sa->ss;
        memcpy(out_prefix, &s4->sin_addr, 3U);
        *out_len = 3U;
    } else if (sa->ss.ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&sa->ss;
        memcpy(out_prefix, &s6->sin6_addr, 6U);
        *out_len = 6U;
    } else {
        *out_len = 0U;
    }
}

dnc_err_t dnc_set_nonblock(int fd) {
#if defined(_WIN32)
    u_long nb = 1UL;
    return (ioctlsocket((SOCKET)fd, (long)FIONBIO, &nb) == 0) ? DNC_OK : DNC_ERR_PROTO;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return DNC_ERR_PROTO;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return DNC_ERR_PROTO;
    return DNC_OK;
#endif
}

void dnc_set_tcp_nodelay(int fd) {
    int one = 1;
#if defined(_WIN32)
    (void)setsockopt((SOCKET)fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, (int)sizeof(one));
#else
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#endif
}

void dnc_tune_udp_buffers(int fd, int bytes) {
#if defined(_WIN32)
    (void)setsockopt((SOCKET)fd, SOL_SOCKET, SO_RCVBUF, (const char *)&bytes, (int)sizeof(bytes));
    (void)setsockopt((SOCKET)fd, SOL_SOCKET, SO_SNDBUF, (const char *)&bytes, (int)sizeof(bytes));
#else
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof(bytes));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bytes, sizeof(bytes));
#endif
}

int dnc_udp_socket(int family) {
    dnc_os_init();
#if defined(_WIN32)
    SOCKET s = socket(family, SOCK_DGRAM, 0);
    if (s == INVALID_SOCKET) return -1;
    int fd = (int)s;
#else
    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
#endif
    dnc_set_nonblock(fd);
    dnc_tune_udp_buffers(fd, 4 * 1024 * 1024);
    return fd;
}

int dnc_udp_bind(const dnc_sockaddr_t *bind_addr, bool reuseport) {
    if (!bind_addr) return -1;
    dnc_os_init();
#if defined(_WIN32)
    SOCKET s = socket(bind_addr->ss.ss_family, SOCK_DGRAM, 0);
    if (s == INVALID_SOCKET) return -1;
    int fd = (int)s;
    int one = 1;
    (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, (int)sizeof(one));
    (void)reuseport;
#else
    int fd = socket(bind_addr->ss.ss_family, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    if (reuseport) {
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
    }
#else
    (void)reuseport;
#endif
#endif
    dnc_tune_udp_buffers(fd, 8 * 1024 * 1024);
    if (dnc_set_nonblock(fd) != DNC_OK) {
        dnc_close_socket(fd);
        return -1;
    }
#if defined(_WIN32)
    if (bind((SOCKET)fd, (const struct sockaddr *)&bind_addr->ss, (int)bind_addr->len) < 0) {
#else
    if (bind(fd, (const struct sockaddr *)&bind_addr->ss, bind_addr->len) < 0) {
#endif
        dnc_close_socket(fd);
        return -1;
    }
    return fd;
}

int dnc_tcp_listen(const dnc_sockaddr_t *bind_addr, int backlog) {
    if (!bind_addr) return -1;
    dnc_os_init();
#if defined(_WIN32)
    SOCKET s = socket(bind_addr->ss.ss_family, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return -1;
    int fd = (int)s;
    int one = 1;
    (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, (int)sizeof(one));
#else
    int fd = socket(bind_addr->ss.ss_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#endif
    if (dnc_set_nonblock(fd) != DNC_OK) {
        dnc_close_socket(fd);
        return -1;
    }
#if defined(_WIN32)
    if (bind((SOCKET)fd, (const struct sockaddr *)&bind_addr->ss, (int)bind_addr->len) < 0 ||
        listen((SOCKET)fd, backlog) < 0) {
#else
    if (bind(fd, (const struct sockaddr *)&bind_addr->ss, bind_addr->len) < 0 ||
        listen(fd, backlog) < 0) {
#endif
        dnc_close_socket(fd);
        return -1;
    }
    return fd;
}

int dnc_tcp_connect_nb(const dnc_sockaddr_t *dst, bool *out_in_progress) {
    if (!dst) return -1;
    dnc_os_init();
#if defined(_WIN32)
    SOCKET s = socket(dst->ss.ss_family, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return -1;
    int fd = (int)s;
#else
    int fd = socket(dst->ss.ss_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
#endif
    dnc_set_nonblock(fd);
    dnc_set_tcp_nodelay(fd);

#if defined(_WIN32)
    int rc = connect((SOCKET)fd, (const struct sockaddr *)&dst->ss, (int)dst->len);
#else
    int rc = connect(fd, (const struct sockaddr *)&dst->ss, dst->len);
#endif
    if (rc == 0) {
        if (out_in_progress) *out_in_progress = false;
        return fd;
    }
#if defined(_WIN32)
    int werr = WSAGetLastError();
    if (werr == WSAEWOULDBLOCK || werr == WSAEINPROGRESS) {
        if (out_in_progress) *out_in_progress = true;
        return fd;
    }
#else
    if (errno == EINPROGRESS) {
        if (out_in_progress) *out_in_progress = true;
        return fd;
    }
#endif
    dnc_close_socket(fd);
    return -1;
}

int dnc_sock_recv(int fd, void *buf, size_t len) {
#if defined(_WIN32)
    return recv((SOCKET)fd, (char *)buf, (int)len, 0);
#else
    return (int)recv(fd, buf, len, 0);
#endif
}

int dnc_sock_send(int fd, const void *buf, size_t len) {
#if defined(_WIN32)
    return send((SOCKET)fd, (const char *)buf, (int)len, 0);
#else
    return (int)send(fd, buf, len, MSG_NOSIGNAL);
#endif
}

int dnc_sock_recvfrom(int fd, void *buf, size_t len, dnc_sockaddr_t *peer) {
    peer->len = (socklen_t)sizeof(peer->ss);
#if defined(_WIN32)
    return recvfrom((SOCKET)fd, (char *)buf, (int)len, 0,
                    (struct sockaddr *)&peer->ss, &peer->len);
#else
    return (int)recvfrom(fd, buf, len, 0,
                         (struct sockaddr *)&peer->ss, &peer->len);
#endif
}

int dnc_sock_sendto(int fd, const void *buf, size_t len, const dnc_sockaddr_t *dst) {
#if defined(_WIN32)
    return sendto((SOCKET)fd, (const char *)buf, (int)len, 0,
                  (const struct sockaddr *)&dst->ss, dst->len);
#else
    return (int)sendto(fd, buf, len, 0,
                       (const struct sockaddr *)&dst->ss, dst->len);
#endif
}

int dnc_sock_accept(int fd, dnc_sockaddr_t *peer) {
#if defined(_WIN32)
    SOCKET c;
    if (peer) {
        peer->len = (socklen_t)sizeof(peer->ss);
        c = accept((SOCKET)fd, (struct sockaddr *)&peer->ss, &peer->len);
    } else {
        c = accept((SOCKET)fd, NULL, NULL);
    }
    return (c == INVALID_SOCKET) ? -1 : (int)c;
#else
    if (peer) {
        peer->len = (socklen_t)sizeof(peer->ss);
        return accept(fd, (struct sockaddr *)&peer->ss, &peer->len);
    }
    return accept(fd, NULL, NULL);
#endif
}

int dnc_udp_recv_batch(int fd, dnc_udp_pkt_t *pkts, int max_pkts) {
    if (max_pkts <= 0) return 0;
    if (max_pkts > (int)DNC_UDP_BATCH_MAX) max_pkts = (int)DNC_UDP_BATCH_MAX;

#if defined(__linux__)
    struct mmsghdr msgs[DNC_UDP_BATCH_MAX];
    struct iovec   iovs[DNC_UDP_BATCH_MAX];
    memset(msgs, 0, (size_t)max_pkts * sizeof(msgs[0]));
    for (int i = 0; i < max_pkts; i++) {
        iovs[i].iov_base            = pkts[i].buf;
        iovs[i].iov_len             = pkts[i].cap;
        msgs[i].msg_hdr.msg_iov     = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen  = 1U;
        msgs[i].msg_hdr.msg_name    = &pkts[i].addr.ss;
        msgs[i].msg_hdr.msg_namelen = (socklen_t)sizeof(struct sockaddr_storage);
    }
    int n = recvmmsg(fd, msgs, (unsigned int)max_pkts, MSG_DONTWAIT, NULL);
    if (n <= 0) return 0;
    for (int i = 0; i < n; i++) {
        pkts[i].len      = msgs[i].msg_len;
        pkts[i].addr.len = msgs[i].msg_hdr.msg_namelen;
    }
    return n;
#else
    int n = 0;
    for (int i = 0; i < max_pkts; i++) {
        int r = dnc_sock_recvfrom(fd, pkts[i].buf, pkts[i].cap, &pkts[i].addr);
        if (r < 0) break;
        pkts[i].len = (size_t)r;
        n++;
    }
    return n;
#endif
}

int dnc_udp_send_batch(int fd, const dnc_udp_pkt_t *pkts, int count) {
    if (count <= 0) return 0;
    if (count > (int)DNC_UDP_BATCH_MAX) count = (int)DNC_UDP_BATCH_MAX;

#if defined(__linux__)
    struct mmsghdr msgs[DNC_UDP_BATCH_MAX];
    struct iovec   iovs[DNC_UDP_BATCH_MAX];
    memset(msgs, 0, (size_t)count * sizeof(msgs[0]));
    for (int i = 0; i < count; i++) {
        iovs[i].iov_base            = (void *)pkts[i].buf;
        iovs[i].iov_len             = pkts[i].len;
        msgs[i].msg_hdr.msg_iov     = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen  = 1U;
        msgs[i].msg_hdr.msg_name    = (void *)&pkts[i].addr.ss;
        msgs[i].msg_hdr.msg_namelen = pkts[i].addr.len;
    }
    int n = sendmmsg(fd, msgs, (unsigned int)count, MSG_DONTWAIT);
    return (n > 0) ? n : 0;
#else
    int sent = 0;
    for (int i = 0; i < count; i++) {
        int r = dnc_sock_sendto(fd, pkts[i].buf, pkts[i].len, &pkts[i].addr);
        if (r >= 0) sent++;
    }
    return sent;
#endif
}

dnc_err_t dnc_ev_init(dnc_ev_t *ev) {
    if (!ev) return DNC_ERR_INVAL;
#if defined(_WIN32)
    memset(ev, 0, sizeof(*ev));
    return DNC_OK;
#elif defined(__linux__)
    ev->ev_fd = epoll_create1(EPOLL_CLOEXEC);
    return (ev->ev_fd >= 0) ? DNC_OK : DNC_ERR_PROTO;
#else
    ev->ev_fd = kqueue();
    return (ev->ev_fd >= 0) ? DNC_OK : DNC_ERR_PROTO;
#endif
}

void dnc_ev_destroy(dnc_ev_t *ev) {
    if (!ev) return;
#if defined(_WIN32)
    ev->count = 0;
#else
    if (ev->ev_fd >= 0) {
        close(ev->ev_fd);
        ev->ev_fd = -1;
    }
#endif
}

dnc_err_t dnc_ev_add(dnc_ev_t *ev, int fd, uint32_t events, void *udata) {
    if (!ev || fd < 0) return DNC_ERR_INVAL;
#if defined(_WIN32)
    SHORT mask = 0;
    if (events & DNC_EV_READ)  mask = (SHORT)(mask | POLLRDNORM);
    if (events & DNC_EV_WRITE) mask = (SHORT)(mask | POLLWRNORM);
    for (int i = 0; i < ev->count; i++) {
        if (ev->fds[i].fd == (SOCKET)fd) {
            ev->fds[i].events = mask;
            ev->udata[i]      = udata;
            return DNC_OK;
        }
    }
    if (ev->count >= DNC_EV_WIN_CAP) return DNC_ERR_LIMIT;
    ev->fds[ev->count].fd      = (SOCKET)fd;
    ev->fds[ev->count].events  = mask;
    ev->fds[ev->count].revents = 0;
    ev->udata[ev->count]       = udata;
    ev->count++;
    return DNC_OK;
#elif defined(__linux__)
    if (ev->ev_fd < 0) return DNC_ERR_INVAL;
    struct epoll_event ee;
    memset(&ee, 0, sizeof(ee));
    ee.data.ptr = udata;
    if (events & DNC_EV_READ)  ee.events |= EPOLLIN;
    if (events & DNC_EV_WRITE) ee.events |= EPOLLOUT;
    return (epoll_ctl(ev->ev_fd, EPOLL_CTL_ADD, fd, &ee) == 0) ? DNC_OK : DNC_ERR_PROTO;
#else
    if (ev->ev_fd < 0) return DNC_ERR_INVAL;
    struct kevent ch[2];
    int n = 0;
    EV_SET(&ch[n++], (uintptr_t)fd, EVFILT_READ,
           (events & DNC_EV_READ) ? (EV_ADD | EV_ENABLE) : (EV_ADD | EV_DISABLE), 0, 0, udata);
    EV_SET(&ch[n++], (uintptr_t)fd, EVFILT_WRITE,
           (events & DNC_EV_WRITE) ? (EV_ADD | EV_ENABLE) : (EV_ADD | EV_DISABLE), 0, 0, udata);
    return (kevent(ev->ev_fd, ch, n, NULL, 0, NULL) == 0) ? DNC_OK : DNC_ERR_PROTO;
#endif
}

dnc_err_t dnc_ev_mod(dnc_ev_t *ev, int fd, uint32_t events, void *udata) {
    if (!ev || fd < 0) return DNC_ERR_INVAL;
#if defined(_WIN32)
    return dnc_ev_add(ev, fd, events, udata);
#elif defined(__linux__)
    if (ev->ev_fd < 0) return DNC_ERR_INVAL;
    struct epoll_event ee;
    memset(&ee, 0, sizeof(ee));
    ee.data.ptr = udata;
    if (events & DNC_EV_READ)  ee.events |= EPOLLIN;
    if (events & DNC_EV_WRITE) ee.events |= EPOLLOUT;
    return (epoll_ctl(ev->ev_fd, EPOLL_CTL_MOD, fd, &ee) == 0) ? DNC_OK : DNC_ERR_PROTO;
#else
    return dnc_ev_add(ev, fd, events, udata);
#endif
}

void dnc_ev_del(dnc_ev_t *ev, int fd) {
    if (!ev || fd < 0) return;
#if defined(_WIN32)
    for (int i = 0; i < ev->count; i++) {
        if (ev->fds[i].fd == (SOCKET)fd) {
            ev->count--;
            if (i < ev->count) {
                ev->fds[i]   = ev->fds[ev->count];
                ev->udata[i] = ev->udata[ev->count];
            }
            return;
        }
    }
#elif defined(__linux__)
    if (ev->ev_fd < 0) return;
    (void)epoll_ctl(ev->ev_fd, EPOLL_CTL_DEL, fd, NULL);
#else
    if (ev->ev_fd < 0) return;
    struct kevent ch[2];
    EV_SET(&ch[0], (uintptr_t)fd, EVFILT_READ,  EV_DELETE, 0, 0, NULL);
    EV_SET(&ch[1], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    (void)kevent(ev->ev_fd, ch, 2, NULL, 0, NULL);
#endif
}

int dnc_ev_wait(dnc_ev_t *ev, dnc_ev_item_t *out, int max_events, int timeout_ms) {
    if (!ev || !out || max_events <= 0) return 0;
    if (max_events > DNC_EV_MAX) max_events = DNC_EV_MAX;

#if defined(_WIN32)
    if (ev->count <= 0) {
        if (timeout_ms > 0) Sleep((DWORD)timeout_ms);
        return 0;
    }
    int rc = WSAPoll(ev->fds, (ULONG)ev->count, timeout_ms);
    if (rc <= 0) return 0;
    int ready = 0;
    for (int i = 0; i < ev->count && ready < max_events; i++) {
        SHORT re = ev->fds[i].revents;
        if (re == 0) continue;
        out[ready].fd     = (int)ev->fds[i].fd;
        out[ready].udata  = ev->udata[i];
        out[ready].events = 0U;
        if (re & POLLRDNORM) out[ready].events |= DNC_EV_READ;
        if (re & POLLWRNORM) out[ready].events |= DNC_EV_WRITE;
        if (re & (POLLERR | POLLHUP | POLLNVAL)) out[ready].events |= DNC_EV_ERR;
        ready++;
    }
    return ready;
#elif defined(__linux__)
    if (ev->ev_fd < 0) return 0;
    struct epoll_event evs[DNC_EV_MAX];
    int n = epoll_wait(ev->ev_fd, evs, max_events, timeout_ms);
    if (n <= 0) return 0;
    for (int i = 0; i < n; i++) {
        out[i].fd     = -1;
        out[i].udata  = evs[i].data.ptr;
        out[i].events = 0U;
        if (evs[i].events & EPOLLIN)  out[i].events |= DNC_EV_READ;
        if (evs[i].events & EPOLLOUT) out[i].events |= DNC_EV_WRITE;
        if (evs[i].events & (EPOLLERR | EPOLLHUP)) out[i].events |= DNC_EV_ERR;
    }
    return n;
#else
    if (ev->ev_fd < 0) return 0;
    struct kevent evs[DNC_EV_MAX];
    struct timespec ts;
    struct timespec *pts = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec  = timeout_ms / 1000;
        ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
        pts = &ts;
    }
    int n = kevent(ev->ev_fd, NULL, 0, evs, max_events, pts);
    if (n <= 0) return 0;
    for (int i = 0; i < n; i++) {
        out[i].fd     = (int)evs[i].ident;
        out[i].udata  = evs[i].udata;
        out[i].events = 0U;
        if (evs[i].filter == EVFILT_READ)  out[i].events |= DNC_EV_READ;
        if (evs[i].filter == EVFILT_WRITE) out[i].events |= DNC_EV_WRITE;
        if (evs[i].flags  & (EV_EOF | EV_ERROR)) out[i].events |= DNC_EV_ERR;
    }
    return n;
#endif
}
