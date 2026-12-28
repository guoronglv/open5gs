/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * MME Native Integration of TIENCHU iot-EPC Capabilities for LEO <= 1000 km:
 *   - S1AP Rel-19 Procedures 52, 55, 56, 58, 59, 60, 61 (CP Relocation & Suspend/Resume)
 *   - IoT-NTN Coarse Location Verification & Satellite RAT Type Reporting
 *   - Control-Plane Small Data (CP Service Request / ESM Data Transport / RoHC / Rate Ctrl)
 *   - SCEF T6a Non-IP Data Delivery (UDP T6A1 & TS 29.128 Diameter + Orbit Queue)
 *   - LEO Orbit-Aware 3-Stage Smart Steered Paging & Rel-13 PSM / NB-IoT eDRX
 *   - Unified Satellite SMS over NAS <-> Kamailio IMS SIP MESSAGE Bridge
 *   - CRC32 Warm-Restart UE Context Snapshot & Loopback 9091 Live Admin API
 */

#ifndef MME_NTN_CIOT_H
#define MME_NTN_CIOT_H

#include "ogs-ciot.h"
#include "access-tac.h"

#ifdef __cplusplus
extern "C" {
#endif

struct mme_enb_s;
struct enb_ue_s;
struct mme_ue_s;

typedef struct mme_ntn_cfg_s {
    bool ntn_enabled;
    char s11u_addr[64];
    ogs_access_tacs_t satellite_tacs, nbiot_tacs;
    ogs_access_tacs_t nbiot_cells, lte_cells;
    char ntn_orbit[16];             /* "leo", "meo", "geo", "othersat" */
    uint32_t ntn_altitude_km;       /* Default 1000 km for LEO */
    uint32_t ntn_rtt_margin_s;      /* Added to T3413/T3450/T3460/T3470 */
    bool regenerative_payload;      /* true = on-board satellite eNB+Core */
    uint32_t leo_enb_ttl_s;         /* Skip Stage-1 last_enb after pass window (180s) */
    char coarse_location_dir[256];  /* Directory holding signed <15-digit-imsi>.loc */

    bool smart_paging;
    bool strict_tac_check;

    int32_t reroute_dcn_id;         /* -1 = disabled */
    uint16_t reroute_mme_group;

    bool rohc_enable;
    uint16_t rohc_max_cid;
    uint32_t cp_to_up_bytes;
    uint32_t up_to_cp_pkts;
    uint16_t non_ip_mtu;
    uint32_t splmn_rate_ctrl_ul;
    uint32_t apn_rate_ctrl_pkts;
    uint32_t apn_rate_ctrl_window_s;

    ogs_psm_edrx_cfg_t psm;
    ogs_t6a_config_t t6a;
    ogs_sms_nas_cfg_t sms;

    char state_file[256];
    uint32_t state_save_interval_s;

    char admin_bind_addr[64];
    uint16_t admin_port;            /* Default 9091 (loopback live admin API) */
    char snapshot_tsv_path[256];    /* 1 Hz status.tsv for TIENCHU Web NMS */
} mme_ntn_cfg_t;

typedef struct mme_ue_ciot_s {
    bool cp_ciot_preferred;
    bool up_context_suspended;
    uint32_t suspended_mme_ue_s1ap_id;
    uint8_t access_rat;
    bool is_non_ip;

    bool coarse_location_requested;
    bool coverage_extended;
    uint8_t last_celevel[8];
    uint8_t last_celevel_len;

    bool dl_buffered_in_psm;
    ogs_time_t psm_unreachable_from_us;
    ogs_psm_edrx_grant_t psm_grant;

    uint8_t pending_mt_nidd[2048];
    uint16_t pending_mt_nidd_len;
    uint8_t pending_mt_nidd_ebi;

    ogs_cp_rohc_engine_t rohc_by_ebi[16];
    ogs_ciot_rate_limiter_t splmn_rl;
    ogs_ciot_rate_limiter_t apn_rl;

    uint64_t ul_cp_bytes;
    uint64_t dl_cp_bytes;
} mme_ue_ciot_t;

void mme_ntn_cfg_set_defaults(mme_ntn_cfg_t *cfg);
int mme_ntn_parse_yaml_block(ogs_yaml_iter_t *ntn_iter, mme_ntn_cfg_t *cfg);

int mme_ntn_runtime_open(void);
void mme_ntn_runtime_close(void);
void mme_ntn_periodic_tick(void);

int mme_ntn_admin_open(void);
void mme_ntn_admin_close(void);
void mme_ntn_admin_poll(void);

void mme_ntn_ue_init(struct mme_ue_s *mme_ue);
void mme_ntn_ue_cleanup(struct mme_ue_s *mme_ue);
ogs_time_t mme_ntn_mobile_reachable_duration(const struct mme_ue_s *mme_ue);
ogs_cp_rohc_engine_t *mme_ntn_rohc_for_ebi(
        struct mme_ue_s *mme_ue, uint8_t ebi);

/* GTPv2-C Satellite NB-IoT RAT Type selection */
uint8_t mme_ntn_select_gtp2_rat_type(const struct mme_ue_s *mme_ue);

/* Rel-17/19 IoT-NTN Coarse Location & InitialUEMessage Reroute hooks */
bool mme_ntn_inspect_initial_ue_message(
        struct mme_enb_s *enb,
        S1AP_S1AP_PDU_t *pdu,
        const ogs_pkbuf_t *raw_s1ap_pkbuf,
        bool *out_coarse_loc_req,
        bool *out_coverage_ext);

void mme_ntn_attach_coarse_location_ie(
        struct mme_ue_s *mme_ue,
        S1AP_InitialContextSetupRequest_t *req);

/* Rel-19 S1AP Procedures 55, 56, 58, 59, 60, 61 */
void mme_ntn_handle_retrieve_ue_information(
        struct mme_enb_s *enb, S1AP_S1AP_PDU_t *pdu);
void mme_ntn_handle_enb_cp_relocation_indication(
        struct mme_enb_s *enb, S1AP_S1AP_PDU_t *pdu);
void mme_ntn_handle_ue_context_suspend_request(
        struct mme_enb_s *enb, S1AP_S1AP_PDU_t *pdu);
void mme_ntn_handle_ue_context_resume_request(
        struct mme_enb_s *enb, S1AP_S1AP_PDU_t *pdu);

/* LEO <= 1000 km 3-Stage Smart Steered Paging + PSM Paging Suppression */
bool mme_ntn_ue_is_in_psm(const struct mme_ue_s *mme_ue);
void mme_ntn_ue_enter_idle(struct mme_ue_s *mme_ue);
void mme_ntn_ue_on_connected(struct mme_ue_s *mme_ue);
int mme_ntn_send_paging(struct mme_ue_s *mme_ue, S1AP_CNDomain_t cn_domain);

/* Control-Plane Small Data (CP Service Request 0x4D / ESM Data Transport 0xEB) & NAS SMS */
bool mme_ntn_handle_raw_nas_ciot(
        struct enb_ue_s *enb_ue, struct mme_ue_s *mme_ue, ogs_pkbuf_t *nasbuf);
bool mme_ntn_handle_uplink_nas_transport_sms(
        struct mme_ue_s *mme_ue, const uint8_t *buf, size_t len);

/* Rel-13 PSM/eDRX/CP-CIoT Attach & TAU Negotiation + SQLite Access Policy */
void mme_ntn_on_attach_request(
        struct mme_ue_s *mme_ue, const ogs_nas_eps_attach_request_t *req);
void mme_ntn_populate_attach_accept(
        struct mme_ue_s *mme_ue, ogs_nas_eps_attach_accept_t *acc);
void mme_ntn_on_tau_request(
        struct mme_ue_s *mme_ue,
        const ogs_nas_eps_tracking_area_update_request_t *req);
void mme_ntn_populate_tau_accept(
        struct mme_ue_s *mme_ue,
        ogs_nas_eps_tracking_area_update_accept_t *acc);
bool mme_ntn_authorize_ue_access(
        struct mme_ue_s *mme_ue, const char *requested_apn);

#ifdef __cplusplus
}
#endif

#endif /* MME_NTN_CIOT_H */
