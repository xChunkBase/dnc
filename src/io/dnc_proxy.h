#ifndef DNC_PROXY_H
#define DNC_PROXY_H

#include "dnc/dnc_types.h"
#include "core/dnc_frames.h"
#include "io/dnc_os.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DNC_FAKEIP_POOL_CAP  4096U

typedef struct {
    char     names[DNC_FAKEIP_POOL_CAP][256];
    uint32_t next_idx;
} dnc_fakeip_t;

void     dnc_fakeip_init(dnc_fakeip_t *f);
uint32_t dnc_fakeip_assign(dnc_fakeip_t *f, const char *hostname);
bool     dnc_fakeip_lookup(const dnc_fakeip_t *f, uint32_t ip_host, char *out_host, size_t cap);

dnc_err_t dnc_fakeip_handle_dns(dnc_fakeip_t *f,
                                const uint8_t *req, size_t req_len,
                                uint8_t *out_rsp, size_t out_cap, size_t *out_len);

typedef enum {
    DNC_PROXY_INIT       = 0,
    DNC_PROXY_SOCKS5_REQ = 1,
    DNC_PROXY_HTTP_HDR   = 2,
    DNC_PROXY_READY      = 3,
    DNC_PROXY_ERR        = 4
} dnc_proxy_state_t;

typedef struct {
    dnc_proxy_state_t state;
    bool              is_http;
    uint8_t           buf[1024];
    size_t            buf_len;
    dnc_fr_open_t     target;
    const uint8_t    *early_data;
    size_t            early_len;
} dnc_proxy_conn_t;

void dnc_proxy_init(dnc_proxy_conn_t *pc, uint32_t stream_id);

dnc_err_t dnc_proxy_feed(dnc_proxy_conn_t *pc,
                         const dnc_fakeip_t *fakeip_opt,
                         const uint8_t *in, size_t in_len,
                         uint8_t *out_reply, size_t reply_cap, size_t *out_reply_len);

#ifdef __cplusplus
}
#endif

#endif
