/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * This file is part of Open5GS-NTN.
 *
 * Zero-MongoDB 16-Shard Encrypted SQLite DBI Backend with Torn-Write-Safe
 * 28-Byte SQN WAL Journal for Spaceborne (LEO) & Ground Gateway Deployments.
 */

#if !defined(OGS_DBI_INSIDE) && !defined(OGS_DBI_COMPILATION)
#error "This header cannot be included directly."
#endif

#ifndef OGS_DBI_SQLITE_H
#define OGS_DBI_SQLITE_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ogs_dbi_sqlite_sub_spec_s {
    char name[64];
    char auth[16];          /* "mil" or "xor" */
    char imsi[16];          /* 15-digit IMSI */
    char msisdn[40];        /* Optional E.164 MSISDN, or two separated by ',' (auto-derived if empty) */
    char key_hex[33];       /* 32 hex chars (empty on edit preserves Ki) */
    char op_type[8];        /* "op" or "opc" */
    char op_hex[33];        /* 32 hex chars (empty on edit preserves OP/OPc) */
    char amf_hex[5];        /* 4 hex chars */
    char sqn_hex[13];       /* 12 hex chars */
    uint16_t qci;           /* Default QCI/5QI (typically 9) */
    char ip_alloc[96];      /* "dynamic", IPv4, IPv6, or "IPv4,IPv6" */
    char allowed_apns[256]; /* "*" or ";"-separated APN/DNN list */
    char allowed_tacs[256]; /* "*" or ";"-separated decimal/0xhex TAC list */
    uint32_t ambr_ul_kbps;  /* 0 = unlimited (1 Gbps default) */
    uint32_t ambr_dl_kbps;  /* 0 = unlimited (1 Gbps default) */
    uint8_t slice_sst;      /* Default 1 (eMBB / IoT-NTN unified slice) */
    char slice_sd[8];       /* Optional 6-hex SD */
    bool enabled;
    bool cs_allowed;        /* CSFB / SGs services; packet only if false */
} ogs_dbi_sqlite_sub_spec_t;

bool ogs_dbi_sqlite_uri_is_sqlite(const char *db_uri);
bool ogs_dbi_sqlite_is_enabled(void);
const char *ogs_dbi_sqlite_db_path(void);

int ogs_dbi_sqlite_init(const char *db_uri_or_path);
void ogs_dbi_sqlite_final(void);
int ogs_dbi_sqlite_sync(bool force);

/* Standard Open5GS DBI query interface hooks (4G HSS, 5G UDR, IMS Cx, PCRF/PCF, EIR) */
int ogs_dbi_sqlite_auth_info(const char *supi, ogs_dbi_auth_info_t *auth_info);
int ogs_dbi_sqlite_update_sqn(const char *supi, uint64_t sqn);
int ogs_dbi_sqlite_increment_sqn(const char *supi);
int ogs_dbi_sqlite_update_imeisv(const char *supi, const char *imeisv);
int ogs_dbi_sqlite_update_mme(
        const char *supi, const char *mme_host, const char *mme_realm,
        bool purge_flag);
int ogs_dbi_sqlite_subscription_data(
        const char *supi, ogs_subscription_data_t *subscription_data);
int ogs_dbi_sqlite_session_data(
        const char *supi, const ogs_s_nssai_t *s_nssai, const char *dnn,
        ogs_session_data_t *session_data);
int ogs_dbi_sqlite_msisdn_data(
        const char *imsi_or_msisdn_bcd, ogs_msisdn_data_t *msisdn_data);
int ogs_dbi_sqlite_ims_data(const char *supi, ogs_ims_data_t *ims_data);
int ogs_dbi_sqlite_eir_check_equipment(
        const char *supi, const char *pei, ogs_dbi_eir_record_t *record);

/* Extended TIENCHU iot-EPC 14-column access policy & online hot management */
bool ogs_dbi_sqlite_authorize_access(
        const char *imsi_bcd, const char *requested_apn, uint16_t current_tac,
        char *resolved_apn, size_t resolved_apn_len,
        uint32_t *ambr_ul_kbps, uint32_t *ambr_dl_kbps);
uint64_t ogs_dbi_sqlite_resolve_dest_imsi(const char *dest_digits);

int ogs_dbi_sqlite_upsert_subscriber(
        const ogs_dbi_sqlite_sub_spec_t *spec, bool is_create,
        char *err_buf, size_t err_buf_len);
int ogs_dbi_sqlite_delete_subscriber(
        const char *imsi_bcd, char *err_buf, size_t err_buf_len);
int ogs_dbi_sqlite_set_subscriber_enabled(
        const char *imsi_bcd, bool enabled,
        char *err_buf, size_t err_buf_len);
size_t ogs_dbi_sqlite_subscriber_count(void);

/* Secretbox helper exposed for unit verification (compatible with iot-EPC enc1:) */
bool ogs_dbi_secretbox_encrypt(
        const uint8_t master_key[32], const char *plain,
        char *out_buf, size_t out_buf_len);
bool ogs_dbi_secretbox_decrypt(
        const uint8_t master_key[32], const char *stored,
        char *plain_buf, size_t plain_buf_len, bool *was_encrypted);

#ifdef __cplusplus
}
#endif

#endif /* OGS_DBI_SQLITE_H */
