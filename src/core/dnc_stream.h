#ifndef DNC_STREAM_H
#define DNC_STREAM_H

#include "dnc/dnc_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DNC_MAX_STREAMS          64U
#define DNC_STREAM_BUF_CAP       1048576U
#define DNC_INTERACTIVE_BUDGET   8192U

typedef struct {
    bool     active;
    uint32_t stream_id;
    bool     local_fin;
    bool     remote_fin;
    bool     fin_sent;

    uint8_t *tx_buf;
    size_t   tx_cap;
    size_t   tx_head;
    uint64_t tx_base_off;
    size_t   tx_len;
    uint64_t tx_sent_off;
    uint64_t peer_max_data;

    uint8_t *rx_buf;
    uint8_t *rx_present;
    size_t   rx_cap;
    uint64_t rx_read_off;
    uint64_t rx_contig_off;
    uint64_t rx_fin_off;
    uint64_t local_max_data;
    bool     need_max_stream_update;
} dnc_stream_t;

typedef struct {
    dnc_stream_t streams[DNC_MAX_STREAMS];
    uint32_t     active_count;
    uint32_t     wfq_rr;
} dnc_mux_t;

void          dnc_mux_init(dnc_mux_t *m);
void          dnc_mux_destroy(dnc_mux_t *m);
dnc_stream_t *dnc_mux_open(dnc_mux_t *m, uint32_t stream_id);
dnc_stream_t *dnc_mux_find(dnc_mux_t *m, uint32_t stream_id);
void          dnc_mux_close(dnc_mux_t *m, uint32_t stream_id);

size_t         dnc_stream_write(dnc_stream_t *st, const uint8_t *data, size_t len, bool fin);
dnc_err_t      dnc_stream_on_rx(dnc_stream_t *st, uint64_t offset,
                                const uint8_t *data, size_t len, bool fin);
const uint8_t *dnc_stream_rx_peek(const dnc_stream_t *st, size_t *out_len);
void           dnc_stream_rx_consume(dnc_stream_t *st, size_t n);
size_t         dnc_stream_read(dnc_stream_t *st, uint8_t *out, size_t cap);
void           dnc_stream_on_max_data(dnc_stream_t *st, uint64_t max_off);

bool          dnc_mux_pop_tx(dnc_mux_t *m, size_t max_chunk,
                             uint32_t *out_stream_id, uint64_t *out_offset,
                             uint8_t *out_data, size_t *out_len,
                             bool *out_fin, bool *out_is_interactive);
size_t        dnc_mux_pending_tx_bytes(const dnc_mux_t *m);

#ifdef __cplusplus
}
#endif

#endif
