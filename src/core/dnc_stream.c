#include "core/dnc_stream.h"
#include <stdlib.h>
#include <string.h>

void dnc_mux_init(dnc_mux_t *m) {
    if (!m) return;
    memset(m, 0, sizeof(*m));
}

void dnc_mux_destroy(dnc_mux_t *m) {
    if (!m) return;
    for (uint32_t i = 0U; i < DNC_MAX_STREAMS; i++) {
        free(m->streams[i].tx_buf);
        free(m->streams[i].rx_buf);
        free(m->streams[i].rx_present);
    }
    memset(m, 0, sizeof(*m));
}

dnc_stream_t *dnc_mux_find(dnc_mux_t *m, uint32_t stream_id) {
    if (!m) return NULL;
    for (uint32_t i = 0U; i < DNC_MAX_STREAMS; i++) {
        if (m->streams[i].active && m->streams[i].stream_id == stream_id) {
            return &m->streams[i];
        }
    }
    return NULL;
}

dnc_stream_t *dnc_mux_open(dnc_mux_t *m, uint32_t stream_id) {
    if (!m) return NULL;
    dnc_stream_t *existing = dnc_mux_find(m, stream_id);
    if (existing) return existing;

    for (uint32_t i = 0U; i < DNC_MAX_STREAMS; i++) {
        if (!m->streams[i].active) {
            dnc_stream_t *st = &m->streams[i];
            memset(st, 0, sizeof(*st));
            // tx_buf and rx_buf are power-of-2 ring buffers; rx_present tracks out-of-order bytes.
            st->tx_buf     = (uint8_t *)malloc(DNC_STREAM_BUF_CAP);
            st->rx_buf     = (uint8_t *)malloc(DNC_STREAM_BUF_CAP);
            st->rx_present = (uint8_t *)calloc(DNC_STREAM_BUF_CAP, 1U);
            if (!st->tx_buf || !st->rx_buf || !st->rx_present) {
                free(st->tx_buf);
                free(st->rx_buf);
                free(st->rx_present);
                memset(st, 0, sizeof(*st));
                return NULL;
            }
            st->active         = true;
            st->stream_id      = stream_id;
            st->tx_cap         = DNC_STREAM_BUF_CAP;
            st->rx_cap         = DNC_STREAM_BUF_CAP;
            st->peer_max_data  = DNC_STREAM_BUF_CAP;
            st->local_max_data = DNC_STREAM_BUF_CAP;
            m->active_count++;
            return st;
        }
    }
    return NULL;
}

void dnc_mux_close(dnc_mux_t *m, uint32_t stream_id) {
    dnc_stream_t *st = dnc_mux_find(m, stream_id);
    if (!st) return;
    free(st->tx_buf);
    free(st->rx_buf);
    free(st->rx_present);
    memset(st, 0, sizeof(*st));
    if (m->active_count > 0U) m->active_count--;
}

size_t dnc_stream_write(dnc_stream_t *st, const uint8_t *data, size_t len, bool fin) {
    if (!st || !st->active) return 0U;
    size_t room = st->tx_cap - st->tx_len;
    size_t take = (len < room) ? len : room;
    if (take > 0U && data) {
        size_t mask = st->tx_cap - 1U;
        size_t tail = (st->tx_head + st->tx_len) & mask;
        size_t first = st->tx_cap - tail;
        if (first > take) first = take;
        memcpy(st->tx_buf + tail, data, first);
        if (take > first) {
            memcpy(st->tx_buf, data + first, take - first);
        }
        st->tx_len += take;
    }
    if (fin && take == len) {
        st->local_fin = true;
    }
    return take;
}

void dnc_stream_on_max_data(dnc_stream_t *st, uint64_t max_off) {
    if (!st || !st->active) return;
    if (max_off > st->peer_max_data) {
        st->peer_max_data = max_off;
    }
}

dnc_err_t dnc_stream_on_rx(dnc_stream_t *st, uint64_t offset,
                           const uint8_t *data, size_t len, bool fin) {
    if (!st || !st->active) return DNC_ERR_CLOSED;
    uint64_t end = offset + len;
    if (end > st->local_max_data) {
        return DNC_ERR_LIMIT;
    }
    if (fin) {
        st->remote_fin = true;
        st->rx_fin_off = end;
    }

    if (end <= st->rx_read_off) {
        return DNC_OK;
    }
    if (offset < st->rx_read_off) {
        size_t skip = (size_t)(st->rx_read_off - offset);
        offset = st->rx_read_off;
        len -= skip;
        data += skip;
    }

    if (len > 0U) {
        size_t mask = st->rx_cap - 1U;
        size_t pos = (size_t)(offset & mask);
        size_t first = st->rx_cap - pos;
        if (first > len) first = len;
        memcpy(st->rx_buf + pos, data, first);
        memset(st->rx_present + pos, 1, first);
        if (len > first) {
            size_t rem = len - first;
            memcpy(st->rx_buf, data + first, rem);
            memset(st->rx_present, 1, rem);
        }
    }

    size_t mask = st->rx_cap - 1U;
    while (st->rx_contig_off < st->local_max_data) {
        if (!st->rx_present[(size_t)(st->rx_contig_off & mask)]) break;
        st->rx_contig_off++;
    }
    return DNC_OK;
}

const uint8_t *dnc_stream_rx_peek(const dnc_stream_t *st, size_t *out_len) {
    if (out_len) *out_len = 0U;
    if (!st || !st->active) return NULL;
    uint64_t avail = st->rx_contig_off - st->rx_read_off;
    if (avail == 0ULL) return NULL;
    size_t pos = (size_t)(st->rx_read_off & (st->rx_cap - 1U));
    size_t contig = st->rx_cap - pos;
    if (avail < (uint64_t)contig) contig = (size_t)avail;
    if (out_len) *out_len = contig;
    return st->rx_buf + pos;
}

void dnc_stream_rx_consume(dnc_stream_t *st, size_t n) {
    if (!st || !st->active || n == 0U) return;
    uint64_t avail = st->rx_contig_off - st->rx_read_off;
    if ((uint64_t)n > avail) n = (size_t)avail;

    size_t pos = (size_t)(st->rx_read_off & (st->rx_cap - 1U));
    size_t first = st->rx_cap - pos;
    if (first > n) first = n;
    memset(st->rx_present + pos, 0, first);
    if (n > first) {
        memset(st->rx_present, 0, n - first);
    }
    st->rx_read_off += n;

    uint64_t new_max = st->rx_read_off + st->rx_cap;
    if (new_max >= st->local_max_data + (st->rx_cap / 4U)) {
        st->local_max_data         = new_max;
        st->need_max_stream_update = true;
    }
}

size_t dnc_stream_read(dnc_stream_t *st, uint8_t *out, size_t cap) {
    if (!st || !st->active || !out || cap == 0U) return 0U;
    size_t total = 0U;
    while (total < cap) {
        size_t chunk = 0U;
        const uint8_t *ptr = dnc_stream_rx_peek(st, &chunk);
        if (!ptr || chunk == 0U) break;
        if (chunk > cap - total) chunk = cap - total;
        memcpy(out + total, ptr, chunk);
        dnc_stream_rx_consume(st, chunk);
        total += chunk;
    }
    return total;
}

static size_t stream_sendable_bytes(const dnc_stream_t *st) {
    if (!st->active || st->tx_len == 0U) return 0U;
    if (st->tx_base_off >= st->peer_max_data) return 0U;
    uint64_t win = st->peer_max_data - st->tx_base_off;
    return (st->tx_len < win) ? st->tx_len : (size_t)win;
}

static bool stream_has_work(const dnc_stream_t *st) {
    if (!st->active) return false;
    if (stream_sendable_bytes(st) > 0U) return true;
    if (st->local_fin && !st->fin_sent && st->tx_len == 0U) return true;
    return false;
}

bool dnc_mux_pop_tx(dnc_mux_t *m, size_t max_chunk,
                    uint32_t *out_stream_id, uint64_t *out_offset,
                    uint8_t *out_data, size_t *out_len,
                    bool *out_fin, bool *out_is_interactive) {
    if (!m || max_chunk == 0U || m->active_count == 0U) return false;

    int chosen = -1;
    bool interactive = false;
    for (uint32_t step = 0U; step < DNC_MAX_STREAMS; step++) {
        uint32_t idx = (m->wfq_rr + step) % DNC_MAX_STREAMS;
        const dnc_stream_t *st = &m->streams[idx];
        if (stream_has_work(st) && st->tx_base_off < DNC_INTERACTIVE_BUDGET) {
            chosen = (int)idx;
            interactive = true;
            break;
        }
    }

    if (chosen < 0) {
        for (uint32_t step = 0U; step < DNC_MAX_STREAMS; step++) {
            uint32_t idx = (m->wfq_rr + step) % DNC_MAX_STREAMS;
            if (stream_has_work(&m->streams[idx])) {
                chosen = (int)idx;
                break;
            }
        }
    }

    if (chosen < 0) return false;
    m->wfq_rr = ((uint32_t)chosen + 1U) % DNC_MAX_STREAMS;

    dnc_stream_t *st = &m->streams[chosen];
    size_t sendable = stream_sendable_bytes(st);
    size_t take = (sendable < max_chunk) ? sendable : max_chunk;

    *out_stream_id      = st->stream_id;
    *out_offset         = st->tx_base_off;
    *out_len            = take;
    *out_is_interactive = interactive;

    if (take > 0U) {
        size_t first = st->tx_cap - st->tx_head;
        if (first > take) first = take;
        memcpy(out_data, st->tx_buf + st->tx_head, first);
        if (take > first) {
            memcpy(out_data + first, st->tx_buf, take - first);
        }
        st->tx_head = (st->tx_head + take) & (st->tx_cap - 1U);
        st->tx_len -= take;
        st->tx_base_off += take;
        if (st->tx_base_off > st->tx_sent_off) {
            st->tx_sent_off = st->tx_base_off;
        }
    }

    bool send_fin = (st->local_fin && !st->fin_sent && st->tx_len == 0U);
    if (send_fin) {
        st->fin_sent = true;
    }
    *out_fin = send_fin;
    return true;
}

size_t dnc_mux_pending_tx_bytes(const dnc_mux_t *m) {
    if (!m) return 0U;
    size_t total = 0U;
    for (uint32_t i = 0U; i < DNC_MAX_STREAMS; i++) {
        if (m->streams[i].active) {
            total += m->streams[i].tx_len;
        }
    }
    return total;
}
