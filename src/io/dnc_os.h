#ifndef DNC_OS_H
#define DNC_OS_H

#include "dnc/dnc_types.h"

#if defined(_WIN32)
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#ifndef SHUT_RD
#define SHUT_RD SD_RECEIVE
#endif
#ifndef SHUT_WR
#define SHUT_WR SD_SEND
#endif
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#ifdef __cplusplus
extern "C" {
#endif

void      dnc_os_init(void);
void      dnc_close_socket(int fd);
void      dnc_sock_shutdown(int fd, int how);
bool      dnc_sock_wouldblock(void);

uint64_t  dnc_now_us(void);
uint64_t  dnc_now_ms(void);
dnc_err_t dnc_random_bytes(uint8_t *buf, size_t len);

void      dnc_hex_encode(const uint8_t *in, size_t len, char *out_hex);
dnc_err_t dnc_hex_decode(const char *hex, uint8_t *out, size_t out_len);

typedef struct {
    struct sockaddr_storage ss;
    socklen_t               len;
} dnc_sockaddr_t;

dnc_err_t dnc_parse_addr(const char *str, uint16_t default_port, dnc_sockaddr_t *out);
void      dnc_format_addr(const dnc_sockaddr_t *sa, char *buf, size_t cap);
void      dnc_addr_to_prefix(const dnc_sockaddr_t *sa, uint8_t *out_prefix, size_t *out_len);

dnc_err_t dnc_set_nonblock(int fd);
void      dnc_set_tcp_nodelay(int fd);
void      dnc_tune_udp_buffers(int fd, int bytes);

int       dnc_udp_bind(const dnc_sockaddr_t *bind_addr, bool reuseport);
int       dnc_udp_socket(int family);
int       dnc_tcp_listen(const dnc_sockaddr_t *bind_addr, int backlog);
int       dnc_tcp_connect_nb(const dnc_sockaddr_t *dst, bool *out_in_progress);

int       dnc_sock_recv(int fd, void *buf, size_t len);
int       dnc_sock_send(int fd, const void *buf, size_t len);
int       dnc_sock_recvfrom(int fd, void *buf, size_t len, dnc_sockaddr_t *peer);
int       dnc_sock_sendto(int fd, const void *buf, size_t len, const dnc_sockaddr_t *dst);
int       dnc_sock_accept(int fd, dnc_sockaddr_t *peer);

#define DNC_UDP_BATCH_MAX 32U

typedef struct {
    uint8_t       *buf;
    size_t         cap;
    size_t         len;
    dnc_sockaddr_t addr;
} dnc_udp_pkt_t;

int dnc_udp_recv_batch(int fd, dnc_udp_pkt_t *pkts, int max_pkts);
int dnc_udp_send_batch(int fd, const dnc_udp_pkt_t *pkts, int count);

#define DNC_EV_READ   0x01U
#define DNC_EV_WRITE  0x02U
#define DNC_EV_ERR    0x04U
#define DNC_EV_MAX    128

typedef struct {
    int      fd;
    uint32_t events;
    void    *udata;
} dnc_ev_item_t;

#if defined(_WIN32)
#define DNC_EV_WIN_CAP 512
typedef struct {
    WSAPOLLFD fds[DNC_EV_WIN_CAP];
    void     *udata[DNC_EV_WIN_CAP];
    int       count;
} dnc_ev_t;
#else
typedef struct {
    int ev_fd;
} dnc_ev_t;
#endif

dnc_err_t dnc_ev_init(dnc_ev_t *ev);
void      dnc_ev_destroy(dnc_ev_t *ev);
dnc_err_t dnc_ev_add(dnc_ev_t *ev, int fd, uint32_t events, void *udata);
dnc_err_t dnc_ev_mod(dnc_ev_t *ev, int fd, uint32_t events, void *udata);
void      dnc_ev_del(dnc_ev_t *ev, int fd);
int       dnc_ev_wait(dnc_ev_t *ev, dnc_ev_item_t *out, int max_events, int timeout_ms);

#ifdef __cplusplus
}
#endif

#endif
