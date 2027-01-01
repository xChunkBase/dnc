#ifndef DNC_FRAMES_H
#define DNC_FRAMES_H

#include "dnc/dnc_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DNC_FR_PAD          0x00U
#define DNC_FR_ACK          0x01U
#define DNC_FR_LOST         0x02U
#define DNC_FR_STREAM_BASE  0x04U
#define DNC_FR_STREAM_FIN   0x01U
#define DNC_FR_STREAM_LEN   0x02U
#define DNC_FR_STREAM_OFF   0x04U
#define DNC_FR_OPEN         0x14U
#define DNC_FR_OPENED       0x15U
#define DNC_FR_MAX_STREAM   0x16U
#define DNC_FR_RESET        0x17U
#define DNC_FR_RLNC         0x1AU
#define DNC_FR_RLNC_LEN     0x1BU

#define DNC_MAX_ACK_RANGES  32U
#define DNC_MAX_LOST_PNS    32U

size_t    dnc_varint_len(uint64_t v);
dnc_err_t dnc_varint_put(uint8_t *buf, size_t cap, size_t *io_pos, uint64_t v);
dnc_err_t dnc_varint_get(const uint8_t *buf, size_t len, size_t *io_pos, uint64_t *out_v);

typedef struct {
    uint64_t start;
    uint64_t end;
} dnc_pn_range_t;

typedef struct {
    uint64_t       largest_pn;
    uint32_t       ack_delay_ms;
    uint8_t        range_count;
    dnc_pn_range_t ranges[DNC_MAX_ACK_RANGES];
} dnc_fr_ack_t;

typedef struct {
    uint8_t  count;
    uint64_t pns[DNC_MAX_LOST_PNS];
} dnc_fr_lost_t;

typedef struct {
    uint32_t       stream_id;
    uint64_t       offset;
    const uint8_t *data;
    size_t         len;
    bool           fin;
} dnc_fr_stream_t;

typedef enum {
    DNC_ATYP_IPV4   = 1,
    DNC_ATYP_DOMAIN = 3,
    DNC_ATYP_IPV6   = 4
} dnc_atyp_t;

typedef struct {
    uint32_t   stream_id;
    dnc_atyp_t atyp;
    uint8_t    addr[256];
    uint8_t    addr_len;
    uint16_t   port;
} dnc_fr_open_t;

typedef struct {
    uint32_t       gen_id;
    uint8_t        k;
    uint16_t       seed;
    const uint8_t *data;
    size_t         len;
} dnc_fr_rlnc_t;

uint8_t  dnc_pack_up_ctrl(uint8_t hold_cls, uint16_t max_down_bytes);
void     dnc_unpack_up_ctrl(uint8_t byte, uint8_t *out_hold_cls, uint16_t *out_max_down_bytes);
uint16_t dnc_size_class_to_bytes(uint8_t cls6);
uint8_t  dnc_bytes_to_size_class(uint16_t bytes);

dnc_err_t dnc_put_fr_ack(uint8_t *buf, size_t cap, size_t *io_pos, const dnc_fr_ack_t *fr);
dnc_err_t dnc_put_fr_lost(uint8_t *buf, size_t cap, size_t *io_pos, const dnc_fr_lost_t *fr);
dnc_err_t dnc_put_fr_stream(uint8_t *buf, size_t cap, size_t *io_pos,
                            const dnc_fr_stream_t *fr, bool is_last_in_pkt);
dnc_err_t dnc_put_fr_open(uint8_t *buf, size_t cap, size_t *io_pos, const dnc_fr_open_t *fr);
dnc_err_t dnc_put_fr_opened(uint8_t *buf, size_t cap, size_t *io_pos, uint32_t stream_id, uint8_t status);
dnc_err_t dnc_put_fr_max_stream(uint8_t *buf, size_t cap, size_t *io_pos, uint32_t stream_id, uint64_t max_off);
dnc_err_t dnc_put_fr_reset(uint8_t *buf, size_t cap, size_t *io_pos, uint32_t stream_id, uint32_t err_code);
dnc_err_t dnc_put_fr_rlnc(uint8_t *buf, size_t cap, size_t *io_pos,
                          const dnc_fr_rlnc_t *fr, bool is_last_in_pkt);

typedef struct {
    uint8_t type;
    union {
        dnc_fr_ack_t    ack;
        dnc_fr_lost_t   lost;
        dnc_fr_stream_t stream;
        dnc_fr_open_t   open;
        struct { uint32_t stream_id; uint8_t status; } opened;
        struct { uint32_t stream_id; uint64_t max_off; } max_stream;
        struct { uint32_t stream_id; uint32_t err_code; } reset;
        dnc_fr_rlnc_t   rlnc;
    } u;
} dnc_frame_t;

dnc_err_t dnc_frame_next(const uint8_t *buf, size_t len, size_t *io_pos, dnc_frame_t *out_fr);

#ifdef __cplusplus
}
#endif

#endif
