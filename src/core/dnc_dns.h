#ifndef DNC_DNS_H
#define DNC_DNS_H

#include "dnc/dnc_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DNC_DNS_HDR_LEN     12U
#define DNC_DNS_CLASS_IN    1U

#define DNC_RR_A            1U
#define DNC_RR_NS           2U
#define DNC_RR_CNAME        5U
#define DNC_RR_SOA          6U
#define DNC_RR_TXT          16U
#define DNC_RR_AAAA         28U
#define DNC_RR_OPT          41U
#define DNC_RR_HTTPS        65U

#define DNC_RCODE_NOERROR   0U
#define DNC_RCODE_FORMERR   1U
#define DNC_RCODE_SERVFAIL  2U
#define DNC_RCODE_NXDOMAIN  3U
#define DNC_RCODE_NOTIMP    4U
#define DNC_RCODE_REFUSED   5U

typedef enum {
    DNC_ENC_BASE36 = 0,
    DNC_ENC_BASE62 = 1
} dnc_qname_enc_t;

typedef enum {
    DNC_LABEL_TURBO   = 0,
    DNC_LABEL_STEALTH = 1
} dnc_label_mode_t;

typedef enum {
    DNC_CARRIER_TXT_BIN   = 0,
    DNC_CARRIER_TXT_ASCII = 1,
    DNC_CARRIER_AAAA      = 2,
    DNC_CARRIER_A         = 3
} dnc_carrier_t;

typedef enum {
    DNC_DNS_KIND_TUNNEL   = 0,
    DNC_DNS_KIND_NODATA   = 1,
    DNC_DNS_KIND_FOREIGN  = 2
} dnc_dns_kind_t;

size_t dnc_b36_encoded_len(size_t raw_len);
size_t dnc_b36_max_raw_len(size_t enc_chars);
dnc_err_t dnc_b36_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap, size_t *out_len);
dnc_err_t dnc_b36_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len);

size_t dnc_b62_encoded_len(size_t raw_len);
size_t dnc_b62_max_raw_len(size_t enc_chars);
dnc_err_t dnc_b62_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap, size_t *out_len);
dnc_err_t dnc_b62_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len);

size_t dnc_dns_max_up_payload(size_t max_qname_chars,
                              const char *zone,
                              dnc_qname_enc_t enc,
                              dnc_label_mode_t label_mode);
size_t dnc_dns_max_down_payload(size_t max_dns_msg,
                                size_t question_wire_len,
                                dnc_carrier_t carrier,
                                bool include_opt);

typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t qtype;
    uint16_t qclass;
    uint16_t edns_udp_size;
    bool     has_opt;
    bool     rd;
    bool     tc;
    uint8_t  rcode;
    size_t   question_wire_len;
    size_t   qname_end_off;
    dnc_dns_kind_t kind;
    int      zone_idx;
    bool     has_uppercase;
    char     qname[DNC_MAX_QNAME_CHARS + 2U];
    size_t   qname_len;
    char     sub_flat[DNC_MAX_QNAME_CHARS + 2U];
    size_t   sub_flat_len;
} dnc_dns_query_t;

typedef struct {
    uint16_t id;
    uint16_t flags;
    uint8_t  rcode;
    bool     qr;
    bool     tc;
    uint16_t ancount;
    uint16_t qtype;
    size_t   payload_len;
} dnc_dns_response_t;

dnc_err_t dnc_dns_build_query(uint16_t dns_id,
                              const char *zone,
                              uint16_t qtype,
                              dnc_qname_enc_t enc,
                              dnc_label_mode_t label_mode,
                              uint16_t edns_size,
                              const uint8_t *payload, size_t payload_len,
                              uint8_t *out_wire, size_t out_cap, size_t *out_len);
dnc_err_t dnc_dns_parse_query(const uint8_t *wire, size_t wire_len,
                              const char *const *zones, size_t num_zones,
                              dnc_dns_query_t *out_q);
dnc_err_t dnc_dns_extract_payload(const dnc_dns_query_t *q,
                                  dnc_qname_enc_t enc,
                                  uint8_t *out_raw, size_t out_cap, size_t *out_len);
dnc_err_t dnc_dns_build_answer(const uint8_t *req_wire, size_t req_len,
                               const dnc_dns_query_t *q,
                               dnc_carrier_t carrier,
                               uint32_t ttl,
                               uint16_t server_edns_size,
                               const uint8_t *payload, size_t payload_len,
                               uint8_t *out_wire, size_t out_cap, size_t *out_len);
dnc_err_t dnc_dns_build_soa_reply(const uint8_t *req_wire, size_t req_len,
                                  const dnc_dns_query_t *q,
                                  uint8_t rcode,
                                  const char *zone,
                                  uint16_t server_edns_size,
                                  uint8_t *out_wire, size_t out_cap, size_t *out_len);
dnc_err_t dnc_dns_parse_answer(const uint8_t *wire, size_t wire_len,
                               dnc_carrier_t expected_carrier,
                               dnc_dns_response_t *out_meta,
                               uint8_t *out_payload, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif
