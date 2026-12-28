/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * CRC32-Protected Atomic Warm-Restart UE Snapshot Store & Rel-13 PSM/eDRX
 * Timer Negotiation Helpers for Spaceborne (LEO SEU Recovery) & Gateways.
 */

#if !defined(OGS_CIOT_INSIDE) && !defined(OGS_CIOT_COMPILATION)
#error "This header cannot be included directly."
#endif

#ifndef OGS_CIOT_UE_STORE_H
#define OGS_CIOT_UE_STORE_H

#ifdef __cplusplus
extern "C" {
#endif

#define OGS_UE_STORE_VERSION 1
#define OGS_CIOT_TIMER_DEACTIVATED UINT32_MAX

typedef struct ogs_psm_edrx_cfg_s {
    bool psm_enable;
    uint32_t psm_max_t3324_s;
    uint32_t psm_min_t3412_ext_s;
    uint32_t psm_max_t3412_ext_s;
    bool edrx_enable;
    uint8_t edrx_max_cycle_idx;
    uint8_t edrx_max_ptw_idx;
} ogs_psm_edrx_cfg_t;

typedef struct ogs_psm_edrx_grant_s {
    bool psm_granted;
    uint8_t t3324_ie;
    uint32_t t3324_s;
    uint8_t t3412_ext_ie;
    uint32_t t3412_ext_s;

    bool edrx_granted;
    uint8_t edrx_value; /* [7:4]=PTW, [3:0]=eDRX cycle */
} ogs_psm_edrx_grant_t;

/* Compact POD record persisted per registered UE across spaceborne warm restarts */
typedef struct ogs_ue_snapshot_rec_s {
    char imsi[16];
    uint32_t m_tmsi;
    uint16_t mme_gid;
    uint8_t mme_code;
    uint8_t security_alg_enc;
    uint8_t security_alg_int;
    uint8_t ciot_mode; /* 0=UP, 1=CP, 2=Non-IP, 3=5G-NR */
    uint16_t current_tac;
    uint32_t last_enb_id;
    uint32_t last_eci;

    uint8_t kasme[32];
    uint8_t knas_enc[16];
    uint8_t knas_int[16];
    uint32_t ul_count;
    uint32_t dl_count;

    uint8_t default_ebi;
    char apn[64];
    uint32_t ue_ipv4;
    uint8_t has_ipv6;
    uint8_t ue_ipv6[16];

    ogs_psm_edrx_grant_t psm_grant;
} ogs_ue_snapshot_rec_t;

uint32_t ogs_ue_store_crc32(const uint8_t *data, size_t len);

bool ogs_ue_store_save(
        const char *path,
        const ogs_ue_snapshot_rec_t *records, size_t count);

bool ogs_ue_store_load(
        const char *path,
        ogs_ue_snapshot_rec_t **out_records, size_t *out_count);

/* 3GPP TS 24.008 §10.5.7.4a / §10.5.7.3 GPRS Timer 2 & Timer 3 codecs */
uint32_t ogs_ciot_decode_gprs_timer2_s(uint8_t ie_val);
uint8_t ogs_ciot_encode_gprs_timer2_s(uint32_t seconds);
uint32_t ogs_ciot_decode_gprs_timer3_s(uint8_t ie_val);
uint8_t ogs_ciot_encode_gprs_timer3_s(uint32_t seconds);

void ogs_ciot_negotiate_psm_edrx(
        const ogs_psm_edrx_cfg_t *cfg,
        bool req_t3324_present, uint8_t req_t3324_ie,
        bool req_t3412_ext_present, uint8_t req_t3412_ext_ie,
        bool req_edrx_present, uint8_t req_edrx_val,
        ogs_psm_edrx_grant_t *out_grant);

#ifdef __cplusplus
}
#endif

#endif /* OGS_CIOT_UE_STORE_H */
