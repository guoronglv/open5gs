/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * Control-Plane RoHC (RFC 3095 Small-CID Profiles 0x0000/0x0002/0x0004)
 * & 3GPP TS 24.008 / TS 24.301 Serving PLMN / APN Rate Control.
 */

#if !defined(OGS_CIOT_INSIDE) && !defined(OGS_CIOT_COMPILATION)
#error "This header cannot be included directly."
#endif

#ifndef OGS_CIOT_CP_ROHC_H
#define OGS_CIOT_CP_ROHC_H

#ifdef __cplusplus
extern "C" {
#endif

#define OGS_ROHC_PROFILE_BIT_0x0002     0x01 /* UDP/IP */
#define OGS_ROHC_PROFILE_BIT_0x0003     0x02 /* ESP/IP */
#define OGS_ROHC_PROFILE_BIT_0x0004     0x04 /* IP-only */
#define OGS_ROHC_PROFILE_BIT_0x0006     0x08 /* TCP/IP */
#define OGS_ROHC_PROFILE_BIT_0x0102     0x10 /* UDPv2/IP */
#define OGS_ROHC_PROFILE_BIT_0x0103     0x20 /* ESPv2/IP */
#define OGS_ROHC_PROFILE_BIT_0x0104     0x40 /* IPv2-only */

#define OGS_ROHC_SUPPORTED_MASK \
    (OGS_ROHC_PROFILE_BIT_0x0002 | OGS_ROHC_PROFILE_BIT_0x0004 | \
     OGS_ROHC_PROFILE_BIT_0x0102 | OGS_ROHC_PROFILE_BIT_0x0104)

#define OGS_ROHC_PROFILE_ID_UNCOMP      0x00
#define OGS_ROHC_PROFILE_ID_UDP         0x02
#define OGS_ROHC_PROFILE_ID_IP          0x04
#define OGS_ROHC_MAX_SMALL_CID          15

#define OGS_PCO_ID_NON_IP_LINK_MTU      0x0015
#define OGS_PCO_ID_SPLMN_RATE_CONTROL   0x0016
#define OGS_PCO_ID_APN_RATE_CONTROL     0x0017

typedef struct ogs_rohc_flow_ctx_s {
    bool valid;
    uint8_t profile_id;
    uint8_t ip_version;
    uint8_t protocol;
    uint8_t tos_tc;
    uint8_t ttl_hl;
    uint32_t flow_label;
    uint32_t saddr4;
    uint32_t daddr4;
    uint8_t saddr6[16];
    uint8_t daddr6[16];
    uint16_t sport;
    uint16_t dport;
    uint16_t ip_id;
    uint16_t sn;
    uint32_t pkt_count;
} ogs_rohc_flow_ctx_t;

typedef struct ogs_cp_rohc_engine_s {
    bool enabled;
    uint8_t profiles;
    uint16_t max_cid;
    uint8_t next_evict_cid;
    uint64_t compressed_pkts;
    uint64_t decompressed_pkts;
    ogs_rohc_flow_ctx_t comp_ctx[OGS_ROHC_MAX_SMALL_CID + 1];
    ogs_rohc_flow_ctx_t decomp_ctx[OGS_ROHC_MAX_SMALL_CID + 1];
} ogs_cp_rohc_engine_t;

typedef struct ogs_ciot_rate_limiter_s {
    uint32_t max_pkts;
    uint32_t window_sec;
    uint64_t window_start_sec;
    bool started;
    uint32_t used_pkts;
    uint64_t dropped_pkts;
} ogs_ciot_rate_limiter_t;

void ogs_cp_rohc_configure(
        ogs_cp_rohc_engine_t *eng, uint8_t negotiated_profiles, uint16_t max_cid);
void ogs_cp_rohc_reset(ogs_cp_rohc_engine_t *eng);

bool ogs_cp_rohc_compress(
        ogs_cp_rohc_engine_t *eng,
        const uint8_t *in, size_t in_len,
        uint8_t *out, size_t out_cap, size_t *out_len);
bool ogs_cp_rohc_decompress(
        ogs_cp_rohc_engine_t *eng,
        const uint8_t *in, size_t in_len,
        uint8_t *out, size_t out_cap, size_t *out_len);

uint8_t ogs_cp_rohc_crc8(const uint8_t *data, size_t len);
uint8_t ogs_cp_rohc_crc3(const uint8_t *data, size_t len);
uint16_t ogs_cp_rohc_ipv4_csum(const uint8_t *hdr20);

void ogs_ciot_rate_limiter_configure(
        ogs_ciot_rate_limiter_t *rl, uint32_t max_pkts, uint32_t window_sec);
bool ogs_ciot_rate_limiter_allow(ogs_ciot_rate_limiter_t *rl);
bool ogs_ciot_rate_limiter_allow_at(
        ogs_ciot_rate_limiter_t *rl, uint64_t now_sec);
void ogs_ciot_encode_apn_rate_control_pco(
        uint32_t max_pkts, uint32_t window_sec, bool aer_allowed,
        uint8_t out4[4]);

#ifdef __cplusplus
}
#endif

#endif /* OGS_CIOT_CP_ROHC_H */
