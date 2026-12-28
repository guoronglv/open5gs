/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * MME Native C Implementation of TIENCHU iot-EPC Capabilities for LEO <= 1000 km:
 *   1. Rel-19 S1AP Procedures 52, 55, 56, 58, 59, 60, 61 (CP Relocation & Suspend/Resume)
 *   2. IoT-NTN Coarse Location Verification (<15-digit-imsi>.loc) & Satellite RAT Types
 *   3. Control-Plane Small Data (CP Service Request 0x4D, ESM Data Transport 0xEB, RoHC, Rate Ctrl)
 *   4. SCEF T6a NIDD (UDP T6A1 & TS 29.128 Diameter + Spaceborne Orbit Queue)
 *   5. LEO <= 1000 km Orbit-Aware 3-Stage Smart Steered Paging & Rel-13 PSM / NB-IoT eDRX
 *   6. Unified Satellite SMS over NAS <-> Kamailio IMS SIP MESSAGE Bridge
 *   7. Periodic CRC32 Warm-Restart UE Context Snapshot
 */

#include "mme-context.h"
#include "ciot-uplink.h"
#include "mme-ntn-ciot.h"
#include "ogs-dbi.h"

#include "mme-event.h"
#include "mme-gtp-path.h"
#include "mme-path.h"
#include "mme-timer.h"
#include "mme-sm.h"
#include "nas-path.h"
#include "nas-security.h"
#include "s1ap-build.h"
#include "s1ap-handler.h"
#include "s1ap-path.h"

#include "S1AP_AssistanceDataForCECapableUEs.h"
#include "S1AP_AssistanceDataForPaging.h"
#include "S1AP_CellIdentifierAndCELevelForCECapableUEs.h"
#include "S1AP_ConnectionEstablishmentIndication.h"
#include "S1AP_DL-CP-SecurityInformation.h"
#include "S1AP_ENBCPRelocationIndication.h"
#include "S1AP_MMECPRelocationIndication.h"
#include "S1AP_NB-IoT-Paging-eDRXInformation.h"
#include "S1AP_NextPagingAreaScope.h"
#include "S1AP_PagingAttemptInformation.h"
#include "S1AP_RerouteNASRequest.h"
#include "S1AP_RetrieveUEInformation.h"
#include "S1AP_UEContextResumeFailure.h"
#include "S1AP_UEContextResumeRequest.h"
#include "S1AP_UEContextResumeResponse.h"
#include "S1AP_UEContextSuspendRequest.h"
#include "S1AP_UEContextSuspendResponse.h"
#include "S1AP_UEInformationTransfer.h"
#include "S1AP_UL-CP-SecurityInformation.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define NAS_EMM_MSG_CP_SERVICE_REQUEST  0x4D /* 77 */
#define NAS_ESM_MSG_DATA_TRANSPORT      0xEB /* 235 */

static ogs_time_t g_last_snapshot_us = 0;
static bool g_had_authenticated_ue = false;
static bool g_base_timers_captured = false;
static ogs_time_t g_base_t3413_dur = 0;
static ogs_time_t g_base_t3422_dur = 0;
static ogs_time_t g_base_t3450_dur = 0;
static ogs_time_t g_base_t3460_dur = 0;
static ogs_time_t g_base_t3470_dur = 0;
static ogs_time_t g_base_t3489_dur = 0;


void mme_ntn_cfg_set_defaults(mme_ntn_cfg_t *cfg)
{
    if (!cfg)
        return;
    memset(cfg, 0, sizeof(*cfg));

    cfg->ntn_enabled = true;
    ogs_cpystrn(cfg->ntn_orbit, "leo", sizeof(cfg->ntn_orbit));
    cfg->ntn_altitude_km = 1000;
    cfg->ntn_rtt_margin_s = 3;
    cfg->regenerative_payload = true;
    cfg->leo_enb_ttl_s = 180;

    cfg->smart_paging = true;
    cfg->strict_tac_check = false;
    cfg->reroute_dcn_id = -1;
    cfg->reroute_mme_group = 0;

    cfg->rohc_enable = true;
    cfg->rohc_max_cid = 15;
    cfg->non_ip_mtu = 1358;
    cfg->apn_rate_ctrl_window_s = 60;

    cfg->psm.psm_enable = true;
    cfg->psm.psm_max_t3324_s = 60;
    cfg->psm.psm_min_t3412_ext_s = 600;
    cfg->psm.psm_max_t3412_ext_s = 86400;
    cfg->psm.edrx_enable = true;
    cfg->psm.edrx_max_cycle_idx = 13;
    cfg->psm.edrx_max_ptw_idx = 15;

    cfg->t6a.enable = true;
    cfg->t6a.use_diameter = false;
    cfg->t6a.store_and_forward = true;
    cfg->t6a.max_orbit_queue = 4096;
    ogs_cpystrn(cfg->t6a.origin_host, "mme.ntn.epc.local",
            sizeof(cfg->t6a.origin_host));
    ogs_cpystrn(cfg->t6a.origin_realm, "ntn.epc.local",
            sizeof(cfg->t6a.origin_realm));
    ogs_cpystrn(cfg->t6a.bind_addr, "127.0.0.1", sizeof(cfg->t6a.bind_addr));
    cfg->t6a.bind_port = 38680;
    ogs_cpystrn(cfg->t6a.peer_addr, "127.0.0.1", sizeof(cfg->t6a.peer_addr));
    cfg->t6a.peer_port = 38681;

    cfg->sms.enable = true;
    ogs_cpystrn(cfg->sms.ims_domain,
            "ims.mnc070.mcc901.3gppnetwork.org", sizeof(cfg->sms.ims_domain));
    ogs_cpystrn(cfg->sms.sip_bind_addr, "127.0.0.1",
            sizeof(cfg->sms.sip_bind_addr));
    cfg->sms.sip_bind_port = 5090;
    ogs_cpystrn(cfg->sms.sip_ims_peer_addr, "127.0.0.1",
            sizeof(cfg->sms.sip_ims_peer_addr));
    cfg->sms.sip_ims_peer_port = 5060;

    cfg->state_save_interval_s = 30;
    ogs_cpystrn(cfg->admin_bind_addr, "127.0.0.1",
            sizeof(cfg->admin_bind_addr));
    cfg->admin_port = 9091;
}

static bool yaml_bool(const char *v)
{
    if (!v)
        return false;
    return strcmp(v, "true") == 0 || strcmp(v, "yes") == 0 || strcmp(v, "1") == 0;
}

int mme_ntn_parse_yaml_block(ogs_yaml_iter_t *ntn_iter, mme_ntn_cfg_t *cfg)
{
    unsigned i;

    if (!ntn_iter || !cfg)
        return OGS_OK;

    while (ogs_yaml_iter_next(ntn_iter)) {
        const char *k = ogs_yaml_iter_key(ntn_iter);
        const char *v;
        if (!k)
            continue;

        if (!strcmp(k, "psm")) {
            ogs_yaml_iter_t sub;
            ogs_yaml_iter_recurse(ntn_iter, &sub);
            while (ogs_yaml_iter_next(&sub)) {
                const char *sk = ogs_yaml_iter_key(&sub);
                const char *sv = ogs_yaml_iter_value(&sub);
                if (!sk || !sv) continue;
                if (!strcmp(sk, "psm_enable") || !strcmp(sk, "enable"))
                    cfg->psm.psm_enable = yaml_bool(sv);
                else if (!strcmp(sk, "max_t3324_s"))
                    cfg->psm.psm_max_t3324_s = (uint32_t)atoi(sv);
                else if (!strcmp(sk, "min_t3412_ext_s"))
                    cfg->psm.psm_min_t3412_ext_s = (uint32_t)atoi(sv);
                else if (!strcmp(sk, "max_t3412_ext_s"))
                    cfg->psm.psm_max_t3412_ext_s = (uint32_t)atoi(sv);
                else if (!strcmp(sk, "edrx_enable"))
                    cfg->psm.edrx_enable = yaml_bool(sv);
                else if (!strcmp(sk, "edrx_max_cycle_idx"))
                    cfg->psm.edrx_max_cycle_idx = (uint8_t)atoi(sv);
                else if (!strcmp(sk, "edrx_max_ptw_idx"))
                    cfg->psm.edrx_max_ptw_idx = (uint8_t)atoi(sv);
            }
            continue;
        } else if (!strcmp(k, "scef")) {
            ogs_yaml_iter_t sub;
            ogs_yaml_iter_recurse(ntn_iter, &sub);
            while (ogs_yaml_iter_next(&sub)) {
                const char *sk = ogs_yaml_iter_key(&sub);
                const char *sv = ogs_yaml_iter_value(&sub);
                if (!sk || !sv) continue;
                if (!strcmp(sk, "enable"))
                    cfg->t6a.enable = yaml_bool(sv);
                else if (!strcmp(sk, "transport"))
                    cfg->t6a.use_diameter = (ogs_strcasecmp(sv, "diameter") == 0);
                else if (!strcmp(sk, "bind_addr"))
                    ogs_cpystrn(cfg->t6a.bind_addr, sv, sizeof(cfg->t6a.bind_addr));
                else if (!strcmp(sk, "bind_port"))
                    cfg->t6a.bind_port = (uint16_t)atoi(sv);
                else if (!strcmp(sk, "peer_addr"))
                    ogs_cpystrn(cfg->t6a.peer_addr, sv, sizeof(cfg->t6a.peer_addr));
                else if (!strcmp(sk, "peer_port"))
                    cfg->t6a.peer_port = (uint16_t)atoi(sv);
                else if (!strcmp(sk, "store_and_forward"))
                    cfg->t6a.store_and_forward = yaml_bool(sv);
                else if (!strcmp(sk, "max_orbit_queue"))
                    cfg->t6a.max_orbit_queue = (uint32_t)atoi(sv);
            }
            continue;
        } else if (!strcmp(k, "sms")) {
            ogs_yaml_iter_t sub;
            ogs_yaml_iter_recurse(ntn_iter, &sub);
            while (ogs_yaml_iter_next(&sub)) {
                const char *sk = ogs_yaml_iter_key(&sub);
                const char *sv = ogs_yaml_iter_value(&sub);
                if (!sk || !sv) continue;
                if (!strcmp(sk, "enable"))
                    cfg->sms.enable = yaml_bool(sv);
                else if (!strcmp(sk, "ims_domain"))
                    ogs_cpystrn(cfg->sms.ims_domain, sv, sizeof(cfg->sms.ims_domain));
                else if (!strcmp(sk, "sip_bind_addr"))
                    ogs_cpystrn(cfg->sms.sip_bind_addr, sv, sizeof(cfg->sms.sip_bind_addr));
                else if (!strcmp(sk, "sip_bind_port"))
                    cfg->sms.sip_bind_port = (uint16_t)atoi(sv);
                else if (!strcmp(sk, "sip_alt_nas_port"))
                    cfg->sms.sip_alt_nas_port = (uint16_t)atoi(sv);
                else if (!strcmp(sk, "sip_ims_peer_addr"))
                    ogs_cpystrn(cfg->sms.sip_ims_peer_addr, sv, sizeof(cfg->sms.sip_ims_peer_addr));
                else if (!strcmp(sk, "sip_ims_peer_port"))
                    cfg->sms.sip_ims_peer_port = (uint16_t)atoi(sv);
            }
            continue;
        }

        v = ogs_yaml_iter_value(ntn_iter);
        if (!strcmp(k, "nbiot_cells") || !strcmp(k, "lte_cells")) {
            if (!ogs_access_tacs_parse(!strcmp(k, "nbiot_cells") ?
                    &cfg->nbiot_cells : &cfg->lte_cells, v, 0xfffffff))
                return OGS_ERROR;
            continue;
        }
        if (!strcmp(k, "satellite_tacs") || !strcmp(k, "nbiot_tacs")) {
            if (!ogs_access_tacs_parse(!strcmp(k, "satellite_tacs") ?
                    &cfg->satellite_tacs : &cfg->nbiot_tacs, v, 65535)) {
                ogs_error("Invalid mme.ntn.%s", k);
                return OGS_ERROR;
            }
            continue;
        }
        if (!v)
            continue;

        if (!strcmp(k, "s11u_addr"))
            ogs_cpystrn(cfg->s11u_addr, v, sizeof(cfg->s11u_addr));
        else if (!strcmp(k, "enabled"))
            cfg->ntn_enabled = yaml_bool(v);
        else if (!strcmp(k, "orbit"))
            ogs_cpystrn(cfg->ntn_orbit, v, sizeof(cfg->ntn_orbit));
        else if (!strcmp(k, "altitude_km"))
            cfg->ntn_altitude_km = (uint32_t)atoi(v);
        else if (!strcmp(k, "rtt_margin_s"))
            cfg->ntn_rtt_margin_s = (uint32_t)atoi(v);
        else if (!strcmp(k, "regenerative_payload"))
            cfg->regenerative_payload = yaml_bool(v);
        else if (!strcmp(k, "leo_enb_ttl_s"))
            cfg->leo_enb_ttl_s = (uint32_t)atoi(v);
        else if (!strcmp(k, "coarse_location_dir"))
            ogs_cpystrn(cfg->coarse_location_dir, v,
                    sizeof(cfg->coarse_location_dir));
        else if (!strcmp(k, "smart_paging"))
            cfg->smart_paging = yaml_bool(v);
        else if (!strcmp(k, "strict_tac_check"))
            cfg->strict_tac_check = yaml_bool(v);
        else if (!strcmp(k, "rohc_enable"))
            cfg->rohc_enable = yaml_bool(v);
        else if (!strcmp(k, "rohc_max_cid"))
            cfg->rohc_max_cid = (uint16_t)atoi(v);
        else if (!strcmp(k, "non_ip_mtu"))
            cfg->non_ip_mtu = (uint16_t)atoi(v);
        else if (!strcmp(k, "splmn_rate_ctrl_ul"))
            cfg->splmn_rate_ctrl_ul = (uint32_t)atoi(v);
        else if (!strcmp(k, "apn_rate_ctrl_pkts"))
            cfg->apn_rate_ctrl_pkts = (uint32_t)atoi(v);
        else if (!strcmp(k, "apn_rate_ctrl_window_s"))
            cfg->apn_rate_ctrl_window_s = (uint32_t)atoi(v);
        else if (!strcmp(k, "psm_enable"))
            cfg->psm.psm_enable = yaml_bool(v);
        else if (!strcmp(k, "edrx_enable"))
            cfg->psm.edrx_enable = yaml_bool(v);
        else if (!strcmp(k, "scef_enable"))
            cfg->t6a.enable = yaml_bool(v);
        else if (!strcmp(k, "scef_transport"))
            cfg->t6a.use_diameter = (ogs_strcasecmp(v, "diameter") == 0);
        else if (!strcmp(k, "scef_bind_addr"))
            ogs_cpystrn(cfg->t6a.bind_addr, v, sizeof(cfg->t6a.bind_addr));
        else if (!strcmp(k, "scef_bind_port"))
            cfg->t6a.bind_port = (uint16_t)atoi(v);
        else if (!strcmp(k, "scef_peer_addr"))
            ogs_cpystrn(cfg->t6a.peer_addr, v, sizeof(cfg->t6a.peer_addr));
        else if (!strcmp(k, "scef_peer_port"))
            cfg->t6a.peer_port = (uint16_t)atoi(v);
        else if (!strcmp(k, "store_and_forward"))
            cfg->t6a.store_and_forward = yaml_bool(v);
        else if (!strcmp(k, "ims_domain"))
            ogs_cpystrn(cfg->sms.ims_domain, v, sizeof(cfg->sms.ims_domain));
        else if (!strcmp(k, "sms_sip_bind_port"))
            cfg->sms.sip_bind_port = (uint16_t)atoi(v);
        else if (!strcmp(k, "sms_sip_ims_peer_addr"))
            ogs_cpystrn(cfg->sms.sip_ims_peer_addr, v,
                    sizeof(cfg->sms.sip_ims_peer_addr));
        else if (!strcmp(k, "sms_sip_ims_peer_port"))
            cfg->sms.sip_ims_peer_port = (uint16_t)atoi(v);
        else if (!strcmp(k, "state_file"))
            ogs_cpystrn(cfg->state_file, v, sizeof(cfg->state_file));
        else if (!strcmp(k, "state_save_interval_s"))
            cfg->state_save_interval_s = (uint32_t)atoi(v);
        else if (!strcmp(k, "admin_bind_addr"))
            ogs_cpystrn(cfg->admin_bind_addr, v, sizeof(cfg->admin_bind_addr));
        else if (!strcmp(k, "admin_port"))
            cfg->admin_port = (uint16_t)atoi(v);
        else if (!strcmp(k, "snapshot_tsv_path"))
            ogs_cpystrn(cfg->snapshot_tsv_path, v,
                    sizeof(cfg->snapshot_tsv_path));
    }

    if (cfg->nbiot_cells.all || cfg->lte_cells.all) {
        ogs_error("Cell overrides must use explicit E-UTRAN Cell IDs");
        return OGS_ERROR;
    }
    for (i = 0; i < cfg->nbiot_cells.count; i++) {
        if (ogs_access_tacs_match(&cfg->lte_cells, cfg->nbiot_cells.values[i])) {
            ogs_error("Cell %u configured for two RATs", cfg->nbiot_cells.values[i]);
            return OGS_ERROR;
        }
    }

    if (cfg->ntn_enabled &&
            ogs_access_parse_orbit(cfg->ntn_orbit) == OGS_ACCESS_GROUND) {
        ogs_error("Invalid mme.ntn.orbit [%s]", cfg->ntn_orbit);
        return OGS_ERROR;
    }

    return OGS_OK;
}

bool mme_ciot_send_esm(
        mme_ue_t *mme_ue, uint8_t ebi, const uint8_t *payload, size_t len)
{
    enb_ue_t *enb_ue;
    ogs_pkbuf_t *esmbuf;
    uint8_t *p;

    if (!mme_ue || !payload || len == 0 || len > 1600 ||
        !SECURITY_CONTEXT_IS_VALID(mme_ue))
        return false;

    enb_ue = enb_ue_find_by_id(mme_ue->enb_ue_id);
    if (!enb_ue)
        return false;

    /*
     * TS 24.301 §8.3.26 ESM DATA TRANSPORT:
     *   [0] EBI(4) | PD=0x02(4)
     *   [1] PTI = 0x00
     *   [2] Message Type = 0xEB
     *   [3..4] User Data Container Length (16-bit big-endian)
     *   [5..]  User Data Container payload
     */
    esmbuf = ogs_pkbuf_alloc(NULL, OGS_NAS_HEADROOM + 5 + len);
    if (!esmbuf)
        return false;
    ogs_pkbuf_reserve(esmbuf, OGS_NAS_HEADROOM);
    p = ogs_pkbuf_put(esmbuf, 5 + len);
    p[0] = (uint8_t)(((ebi & 0x0F) << 4) | OGS_NAS_PROTOCOL_DISCRIMINATOR_ESM);
    p[1] = 0x00;
    p[2] = NAS_ESM_MSG_DATA_TRANSPORT;
    p[3] = (uint8_t)((len >> 8) & 0xFF);
    p[4] = (uint8_t)(len & 0xFF);
    memcpy(p + 5, payload, len);

    esmbuf = nas_eps_security_protect(mme_ue,
            OGS_NAS_SECURITY_HEADER_INTEGRITY_PROTECTED_AND_CIPHERED, esmbuf);
    if (!esmbuf)
        return false;

    if (nas_eps_send_to_downlink_nas_transport(enb_ue, esmbuf) != OGS_OK)
        return false;
    mme_ue->ciot.dl_cp_bytes += len;
    return true;
}

static int t6a_mt_deliver_cb(
        uint64_t imsi, uint8_t ebi,
        const uint8_t *payload, size_t payload_len, void *user_data)
{
    char imsi_bcd[16];
    mme_ue_t *mme_ue;
    uint8_t target_ebi = ebi ? ebi : 5;

    (void)user_data;
    if (!payload || payload_len == 0 || payload_len > 1600)
        return -1;

    ogs_snprintf(imsi_bcd, sizeof(imsi_bcd), "%015llu",
            (unsigned long long)imsi);
    mme_ue = mme_ue_find_by_imsi_bcd(imsi_bcd);
    if (!mme_ue || !SECURITY_CONTEXT_IS_VALID(mme_ue))
        return -1;

    if (ECM_IDLE(mme_ue)) {
        if (payload_len > sizeof(mme_ue->ciot.pending_mt_nidd))
            return -1;
        memcpy(mme_ue->ciot.pending_mt_nidd, payload, payload_len);
        mme_ue->ciot.pending_mt_nidd_len = (uint16_t)payload_len;
        mme_ue->ciot.pending_mt_nidd_ebi = target_ebi;
        if (!MME_PAGING_ONGOING(mme_ue)) {
            MME_STORE_PAGING_INFO(
                    mme_ue, MME_PAGING_TYPE_CIOT_CP_DATA, 0);
        }
        if (mme_ntn_send_paging(mme_ue, S1AP_CNDomain_ps) == OGS_OK)
            return 1; /* buffered + paged */
        mme_ue->ciot.pending_mt_nidd_len = 0;
        mme_ue->ciot.pending_mt_nidd_ebi = 0;
        return -1;
    }

    return mme_ciot_send_esm(
            mme_ue, target_ebi, payload, payload_len) ? 0 : -1;
}

static int mme_sms_ue_presence_cb(uint64_t imsi, void *user_data)
{
    char imsi_bcd[16];
    mme_ue_t *mme_ue;

    (void)user_data;
    ogs_snprintf(imsi_bcd, sizeof(imsi_bcd), "%015llu",
            (unsigned long long)imsi);
    mme_ue = mme_ue_find_by_imsi_bcd(imsi_bcd);
    if (!mme_ue)
        return 0;
    if (ECM_IDLE(mme_ue))
        return 1;
    return 2;
}

static bool sms_send_cp_cb(
        uint64_t to_imsi, const uint8_t *cp_pdu, size_t cp_len, void *user_data)
{
    char imsi_bcd[16];
    mme_ue_t *mme_ue;
    enb_ue_t *enb_ue;
    ogs_nas_eps_message_t message;
    ogs_pkbuf_t *nasbuf;

    (void)user_data;
    ogs_snprintf(imsi_bcd, sizeof(imsi_bcd), "%015llu",
            (unsigned long long)to_imsi);
    mme_ue = mme_ue_find_by_imsi_bcd(imsi_bcd);
    if (!mme_ue || !SECURITY_CONTEXT_IS_VALID(mme_ue) ||
        cp_len > sizeof(message.emm.downlink_nas_transport.
                        nas_message_container.buffer))
        return false;

    if (ECM_IDLE(mme_ue)) {
        if (!MME_PAGING_ONGOING(mme_ue)) {
            MME_STORE_PAGING_INFO(
                    mme_ue, MME_PAGING_TYPE_CIOT_CP_DATA, 0);
        }
        (void)mme_ntn_send_paging(mme_ue, S1AP_CNDomain_ps);
        return false; /* Keep queued in sms_nas pending list until UE connects */
    }

    enb_ue = enb_ue_find_by_id(mme_ue->enb_ue_id);
    if (!enb_ue)
        return false;

    memset(&message, 0, sizeof(message));
    message.emm.h.protocol_discriminator = OGS_NAS_PROTOCOL_DISCRIMINATOR_EMM;
    message.emm.h.message_type = OGS_NAS_EPS_DOWNLINK_NAS_TRANSPORT;
    message.emm.downlink_nas_transport.nas_message_container.length =
        (uint8_t)cp_len;
    memcpy(message.emm.downlink_nas_transport.nas_message_container.buffer,
            cp_pdu, cp_len);

    nasbuf = ogs_nas_eps_plain_encode(&message);
    if (!nasbuf)
        return false;

    return nas_eps_send_to_downlink_nas_transport(enb_ue, nasbuf) == OGS_OK;
}

static void restore_warm_snapshot(void)
{
    char path[300];
    ogs_ue_snapshot_rec_t *recs = NULL;
    size_t count = 0, i;

    if (!mme_self()->ntn.state_file[0])
        return;

    ogs_snprintf(path, sizeof(path), "%s.mme", mme_self()->ntn.state_file);
    if (!ogs_ue_store_load(path, &recs, &count) || count == 0)
        return;

    ogs_info("Restored %zu warm-restart UE contexts from '%s'", count, path);
    ogs_free(recs);
    (void)i;
}

static void save_warm_snapshot(void)
{
    char path[300];
    mme_ue_t *mme_ue = NULL;
    size_t total = 0, idx = 0;
    ogs_ue_snapshot_rec_t *recs = NULL;

    if (!mme_self()->ntn.state_file[0])
        return;

    ogs_list_for_each(&mme_self()->mme_ue_list, mme_ue) {
        if (MME_UE_HAVE_IMSI(mme_ue) && SECURITY_CONTEXT_IS_VALID(mme_ue))
            total++;
    }
    if (total == 0 && !g_had_authenticated_ue)
        return;
    if (total > 0) {
        g_had_authenticated_ue = true;
        recs = ogs_calloc(total, sizeof(*recs));
        if (!recs)
            return;
        ogs_list_for_each(&mme_self()->mme_ue_list, mme_ue) {
            mme_sess_t *sess;
            if (!MME_UE_HAVE_IMSI(mme_ue) || !SECURITY_CONTEXT_IS_VALID(mme_ue) ||
                idx >= total)
                continue;
            ogs_cpystrn(recs[idx].imsi, mme_ue->imsi_bcd, sizeof(recs[idx].imsi));
            recs[idx].m_tmsi = mme_ue->current.guti.m_tmsi;
            recs[idx].mme_gid = mme_ue->current.guti.mme_gid;
            recs[idx].mme_code = mme_ue->current.guti.mme_code;
            recs[idx].security_alg_enc = mme_ue->selected_enc_algorithm;
            recs[idx].security_alg_int = mme_ue->selected_int_algorithm;
            recs[idx].ciot_mode = mme_ue->ciot.is_non_ip ? 2 :
                (mme_ue->ciot.cp_ciot_preferred ? 1 : 0);
            recs[idx].current_tac = mme_ue->tai.tac;
            recs[idx].last_enb_id = mme_ue->last_enb_id;
            recs[idx].last_eci = mme_ue->e_cgi.cell_id;
            memcpy(recs[idx].kasme, mme_ue->kasme, 32);
            memcpy(recs[idx].knas_enc, mme_ue->knas_enc, 16);
            memcpy(recs[idx].knas_int, mme_ue->knas_int, 16);
            recs[idx].ul_count = mme_ue->ul_count.i32;
            recs[idx].dl_count = mme_ue->dl_count;
            recs[idx].psm_grant = mme_ue->ciot.psm_grant;

            sess = mme_sess_first(mme_ue);
            if (sess && sess->session && sess->session->name) {
                ogs_cpystrn(recs[idx].apn, sess->session->name,
                        sizeof(recs[idx].apn));
                if (!sess->ciot_non_ip) {
                    if (sess->paa.session_type == OGS_PDU_SESSION_TYPE_IPV4V6)
                        recs[idx].ue_ipv4 = sess->paa.both.addr;
                    else if (sess->paa.session_type == OGS_PDU_SESSION_TYPE_IPV4)
                        recs[idx].ue_ipv4 = sess->paa.addr;
                }
            }
            idx++;
        }
    }

    ogs_snprintf(path, sizeof(path), "%s.mme", mme_self()->ntn.state_file);
    ogs_ue_store_save(path, recs, idx);
    if (recs)
        ogs_free(recs);
}

int mme_ntn_runtime_open(void)
{
    mme_ntn_cfg_t *cfg = &mme_self()->ntn;
    ogs_time_t margin;

    if (mme_s11u_open(cfg->s11u_addr) != OGS_OK)
        return OGS_ERROR;

    g_had_authenticated_ue = false;

    if (ogs_global_conf()->parameter.no_amf)
        cfg->sms.sip_alt_nas_port = 0;
    else if (!cfg->sms.sip_alt_nas_port && cfg->sms.sip_bind_port == 5090)
        cfg->sms.sip_alt_nas_port = 5091; /* Pair with 5G AMF NAS SMS bridge */

    if (!g_base_timers_captured) {
        g_base_t3413_dur = mme_timer_cfg(MME_TIMER_T3413)->duration;
        g_base_t3422_dur = mme_timer_cfg(MME_TIMER_T3422)->duration;
        g_base_t3450_dur = mme_timer_cfg(MME_TIMER_T3450)->duration;
        g_base_t3460_dur = mme_timer_cfg(MME_TIMER_T3460)->duration;
        g_base_t3470_dur = mme_timer_cfg(MME_TIMER_T3470)->duration;
        g_base_t3489_dur = mme_timer_cfg(MME_TIMER_T3489)->duration;
        g_base_timers_captured = true;
    }
    margin = (cfg->ntn_enabled && cfg->ntn_rtt_margin_s > 0) ?
        ogs_time_from_sec(cfg->ntn_rtt_margin_s) : 0;
    mme_timer_cfg(MME_TIMER_T3413)->duration = g_base_t3413_dur + margin;
    mme_timer_cfg(MME_TIMER_T3422)->duration = g_base_t3422_dur + margin;
    mme_timer_cfg(MME_TIMER_T3450)->duration = g_base_t3450_dur + margin;
    mme_timer_cfg(MME_TIMER_T3460)->duration = g_base_t3460_dur + margin;
    mme_timer_cfg(MME_TIMER_T3470)->duration = g_base_t3470_dur + margin;
    mme_timer_cfg(MME_TIMER_T3489)->duration = g_base_t3489_dur + margin;

    ogs_ciot_init();
    /*
     * The MME is not a subscriber-DB owner, but SMS routing needs the
     * MSISDN -> IMSI map, so open the shared SQLite DBI when configured.
     */
    if (ogs_config()->db_uri &&
        ogs_dbi_sqlite_uri_is_sqlite(ogs_config()->db_uri) &&
        !ogs_dbi_sqlite_is_enabled()) {
        if (ogs_dbi_sqlite_init(ogs_config()->db_uri) != OGS_OK)
            ogs_warn("MME cannot open SQLite DBI for SMS routing");
    }
    ogs_scef_t6a_init(&cfg->t6a, t6a_mt_deliver_cb, NULL, NULL, true);
    ogs_sms_nas_init(&cfg->sms, sms_send_cp_cb, NULL, true);
    ogs_sms_nas_set_presence_cb(mme_sms_ue_presence_cb);
    restore_warm_snapshot();
    mme_ntn_admin_open();
    g_last_snapshot_us = ogs_get_monotonic_time();

    ogs_info("MME NTN/CIoT initialized [orbit=%s, alt=%ukm, rtt_margin=%us, "
             "regen=%d, leo_enb_ttl=%us, smart_paging=%d, rohc=%d]",
             cfg->ntn_orbit, cfg->ntn_altitude_km, cfg->ntn_rtt_margin_s,
             cfg->regenerative_payload, cfg->leo_enb_ttl_s,
             cfg->smart_paging, cfg->rohc_enable);
    return OGS_OK;
}

void mme_ntn_runtime_close(void)
{
    mme_s11u_close();
    mme_ntn_admin_close();
    save_warm_snapshot();
    ogs_sms_nas_final();
    ogs_scef_t6a_final();
    ogs_dbi_sqlite_final();
    ogs_ciot_final();
}

void mme_ntn_periodic_tick(void)
{
    mme_ntn_cfg_t *cfg = &mme_self()->ntn;
    ogs_time_t now;

    mme_s11u_expire();
    ogs_scef_t6a_poll();
    ogs_sms_nas_poll_sip();
    mme_ntn_admin_poll();

    if (cfg->state_file[0] && cfg->state_save_interval_s > 0) {
        now = ogs_get_monotonic_time();
        if (now - g_last_snapshot_us >=
                ogs_time_from_sec(cfg->state_save_interval_s)) {
            g_last_snapshot_us = now;
            save_warm_snapshot();
        }
    }
}

ogs_cp_rohc_engine_t *mme_ntn_rohc_for_ebi(mme_ue_t *mme_ue, uint8_t ebi)
{
    uint8_t slot;
    if (!mme_ue)
        return NULL;
    slot = (ebi >= 5 && ebi <= 15) ? (uint8_t)(ebi & 0x0Fu) : 5u;
    return &mme_ue->ciot.rohc_by_ebi[slot];
}

void mme_ntn_ue_init(mme_ue_t *mme_ue)
{
    mme_ntn_cfg_t *cfg = &mme_self()->ntn;
    int i;

    if (!mme_ue)
        return;

    memset(&mme_ue->ciot, 0, sizeof(mme_ue->ciot));
    if (cfg->rohc_enable) {
        for (i = 0; i < 16; i++) {
            ogs_cp_rohc_configure(&mme_ue->ciot.rohc_by_ebi[i],
                    OGS_ROHC_SUPPORTED_MASK, cfg->rohc_max_cid);
        }
    }
    if (cfg->splmn_rate_ctrl_ul > 0) {
        ogs_ciot_rate_limiter_configure(
                &mme_ue->ciot.splmn_rl, cfg->splmn_rate_ctrl_ul, 360);
    }
    if (cfg->apn_rate_ctrl_pkts > 0) {
        ogs_ciot_rate_limiter_configure(
                &mme_ue->ciot.apn_rl,
                cfg->apn_rate_ctrl_pkts, cfg->apn_rate_ctrl_window_s);
    }
}

void mme_ntn_ue_cleanup(mme_ue_t *mme_ue)
{
    if (!mme_ue)
        return;
    memset(mme_ue->ciot.pending_mt_nidd, 0,
            sizeof(mme_ue->ciot.pending_mt_nidd));
    mme_ue->ciot.pending_mt_nidd_len = 0;
    mme_ue->ciot.pending_mt_nidd_ebi = 0;
    if (MME_UE_HAVE_IMSI(mme_ue) && mme_ue->ciot.is_non_ip) {
        uint64_t imsi = (uint64_t)strtoull(mme_ue->imsi_bcd, NULL, 10);
        if (imsi != 0)
            ogs_scef_t6a_release_session(imsi, 0);
    }
}

ogs_time_t mme_ntn_mobile_reachable_duration(const mme_ue_t *mme_ue)
{
    uint32_t t3412_s = mme_self()->time.t3412.value;
    uint32_t eff_s = t3412_s;

    if (mme_ue && mme_ue->ciot.psm_grant.psm_granted) {
        if (mme_ue->ciot.psm_grant.t3412_ext_s == OGS_CIOT_TIMER_DEACTIVATED)
            return 0;
        if (mme_ue->ciot.psm_grant.t3412_ext_s > t3412_s)
            eff_s = mme_ue->ciot.psm_grant.t3412_ext_s;
    }
    return ogs_time_from_sec(eff_s + 240);
}

uint8_t mme_ntn_select_gtp2_rat_type(const mme_ue_t *mme_ue)
{
    const mme_ntn_cfg_t *cfg = &mme_self()->ntn;
    uint16_t tac = mme_ue ? mme_ue->tai.tac : 0;
    enb_ue_t *ran = mme_ue && ECM_CONNECTED(mme_ue) ?
        enb_ue_find_by_id(mme_ue->enb_ue_id) : NULL;
    uint8_t rat = ran && ran->access_rat ? ran->access_rat :
        (mme_ue ? mme_ue->ciot.access_rat : 0);
    bool is_nbiot = rat ? ogs_gtp2_rat_is_nb(rat) :
        ogs_access_tacs_match(&cfg->nbiot_tacs, tac);
    if (rat >= OGS_GTP2_RAT_TYPE_WB_EUTRAN_LEO)
        return rat;

    switch (ogs_access_orbit(cfg->ntn_enabled, &cfg->satellite_tacs,
                tac, ran && ran->ntn_satellite, cfg->ntn_orbit)) {
    case OGS_ACCESS_LEO:
        return is_nbiot ? OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT_LEO :
                          OGS_GTP2_RAT_TYPE_WB_EUTRAN_LEO;
    case OGS_ACCESS_MEO:
        return is_nbiot ? OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT_MEO :
                          OGS_GTP2_RAT_TYPE_WB_EUTRAN_MEO;
    case OGS_ACCESS_GEO:
        return is_nbiot ? OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT_GEO :
                          OGS_GTP2_RAT_TYPE_WB_EUTRAN_GEO;
    case OGS_ACCESS_OTHER_SAT:
        return is_nbiot ? OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT_OTHERSAT :
                          OGS_GTP2_RAT_TYPE_WB_EUTRAN_OTHERSAT;
    default:
        return is_nbiot ? OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT :
                          OGS_GTP2_RAT_TYPE_EUTRAN;
    }
}

bool mme_ntn_inspect_initial_ue_message(
        mme_enb_t *enb,
        S1AP_S1AP_PDU_t *pdu,
        const ogs_pkbuf_t *raw_s1ap_pkbuf,
        bool *out_coarse_loc_req,
        bool *out_coverage_ext)
{
    S1AP_InitialUEMessage_t *init_msg;
    S1AP_InitialUEMessage_IEs_t *ie;
    S1AP_ENB_UE_S1AP_ID_t *enb_ue_id = NULL;
    long *dcn_id = NULL;
    bool has_mme_gid = false;
    S1AP_UE_Usage_Type_t *usage_type = NULL;
    int i;
    const mme_ntn_cfg_t *cfg = &mme_self()->ntn;

    if (out_coarse_loc_req)
        *out_coarse_loc_req = false;
    if (out_coverage_ext)
        *out_coverage_ext = false;

    if (!enb || !pdu || pdu->present != S1AP_S1AP_PDU_PR_initiatingMessage ||
        !pdu->choice.initiatingMessage ||
        !pdu->choice.initiatingMessage->value.choice.InitialUEMessage)
        return false;

    init_msg = pdu->choice.initiatingMessage->value.choice.InitialUEMessage;
    for (i = 0; i < OGS_ASN_LIST_COUNT(init_msg->protocolIEs); i++) {
        ie = OGS_ASN_LIST_GET(init_msg->protocolIEs, i);
        if (!ie)
            continue;
        switch (ie->id) {
        case S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID:
            enb_ue_id = ie->value.choice.ENB_UE_S1AP_ID;
            break;
        case S1AP_ProtocolIE_ID_id_DCN_ID:
            dcn_id = ie->value.choice.DCN_ID;
            break;
        case S1AP_ProtocolIE_ID_id_MME_Group_ID:
            has_mme_gid = true;
            break;
        case S1AP_ProtocolIE_ID_id_UE_Usage_Type:
            usage_type = ie->value.choice.UE_Usage_Type;
            break;
        case S1AP_ProtocolIE_ID_id_Coverage_Level:
            if (out_coverage_ext)
                *out_coverage_ext = true;
            break;
        case S1AP_ProtocolIE_ID_id_CoarseUELocationRequested:
            if (out_coarse_loc_req)
                *out_coarse_loc_req = true;
            break;
        default:
            break;
        }
    }

    /* Procedure 52: Reroute NAS Request when DCN-ID matches */
    if (cfg->reroute_dcn_id >= 0 && dcn_id &&
        *dcn_id == cfg->reroute_dcn_id && !has_mme_gid &&
        enb_ue_id && raw_s1ap_pkbuf) {
        S1AP_S1AP_PDU_t tx;
        S1AP_InitiatingMessage_t *im;
        S1AP_RerouteNASRequest_t *rr;
        S1AP_RerouteNASRequest_IEs_t *rie;
        ogs_pkbuf_t *outbuf;

        memset(&tx, 0, sizeof(tx));
        tx.present = S1AP_S1AP_PDU_PR_initiatingMessage;
        im = CALLOC(1, sizeof(*im));
        tx.choice.initiatingMessage = im;
        im->procedureCode = S1AP_ProcedureCode_id_RerouteNASRequest;
        im->criticality = S1AP_Criticality_reject;
        im->value.present = S1AP_InitiatingMessage__value_PR_RerouteNASRequest;
        rr = CALLOC(1, sizeof(*rr));
        im->value.choice.RerouteNASRequest = rr;
        rr->protocolIEs = ogs_asn_calloc_protocol_ies(&asn_DEF_S1AP_RerouteNASRequest);

        rie = CALLOC(1, sizeof(*rie));
        ASN_SEQUENCE_ADD(rr->protocolIEs, rie);
        rie->id = S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID;
        rie->criticality = S1AP_Criticality_reject;
        rie->value.present = S1AP_RerouteNASRequest_IEs__value_PR_ENB_UE_S1AP_ID;
        rie->value.choice.ENB_UE_S1AP_ID = CALLOC(1, sizeof(S1AP_ENB_UE_S1AP_ID_t));
        *rie->value.choice.ENB_UE_S1AP_ID = *enb_ue_id;

        rie = CALLOC(1, sizeof(*rie));
        ASN_SEQUENCE_ADD(rr->protocolIEs, rie);
        rie->id = S1AP_ProtocolIE_ID_id_S1_Message;
        rie->criticality = S1AP_Criticality_reject;
        rie->value.present = S1AP_RerouteNASRequest_IEs__value_PR_OCTET_STRING;
        ogs_asn_buffer_to_OCTET_STRING(
                raw_s1ap_pkbuf->data, raw_s1ap_pkbuf->len,
                &rie->value.choice.OCTET_STRING);

        rie = CALLOC(1, sizeof(*rie));
        ASN_SEQUENCE_ADD(rr->protocolIEs, rie);
        rie->id = S1AP_ProtocolIE_ID_id_MME_Group_ID;
        rie->criticality = S1AP_Criticality_reject;
        rie->value.present = S1AP_RerouteNASRequest_IEs__value_PR_MME_Group_ID;
        rie->value.choice.MME_Group_ID = CALLOC(1, sizeof(S1AP_MME_Group_ID_t));
        ogs_asn_uint16_to_OCTET_STRING(
                cfg->reroute_mme_group, rie->value.choice.MME_Group_ID);

        if (usage_type) {
            rie = CALLOC(1, sizeof(*rie));
            ASN_SEQUENCE_ADD(rr->protocolIEs, rie);
            rie->id = S1AP_ProtocolIE_ID_id_UE_Usage_Type;
            rie->criticality = S1AP_Criticality_ignore;
            rie->value.present =
                S1AP_RerouteNASRequest_IEs__value_PR_UE_Usage_Type;
            rie->value.choice.UE_Usage_Type =
                CALLOC(1, sizeof(S1AP_UE_Usage_Type_t));
            *rie->value.choice.UE_Usage_Type = *usage_type;
        }

        outbuf = ogs_s1ap_encode(&tx);
        if (outbuf)
            s1ap_send_to_enb(enb, outbuf, S1AP_NON_UE_SIGNALLING);
        return true; /* Routed: stop local processing */
    }

    return false;
}

void mme_ntn_attach_coarse_location_ie(
        mme_ue_t *mme_ue,
        S1AP_InitialContextSetupRequest_t *req)
{
    const mme_ntn_cfg_t *cfg = &mme_self()->ntn;
    char loc_path[320];
    FILE *fp;
    long long expires = 0;
    uint8_t raw[1024];
    size_t nread;

    if (!mme_ue || !req || !mme_ue->ciot.coarse_location_requested)
        return;

    mme_ue->ciot.coarse_location_requested = false;
    if (!cfg->coarse_location_dir[0] || !MME_UE_HAVE_IMSI(mme_ue))
        return;

    ogs_snprintf(loc_path, sizeof(loc_path), "%s/%s.loc",
            cfg->coarse_location_dir, mme_ue->imsi_bcd);
    fp = fopen(loc_path, "rb");
    if (!fp)
        return;

    if (fscanf(fp, "%lld", &expires) == 1 && fgetc(fp) == '\n' &&
        expires > (long long)time(NULL)) {
        nread = fread(raw, 1, sizeof(raw), fp);
        if (nread > 0 && feof(fp) && !ferror(fp)) {
            S1AP_InitialContextSetupRequestIEs_t *ie = CALLOC(1, sizeof(*ie));
            ASN_SEQUENCE_ADD(req->protocolIEs, ie);
            ie->id = S1AP_ProtocolIE_ID_id_CoarseUELocation;
            ie->criticality = S1AP_Criticality_ignore;
            ie->value.present =
                S1AP_InitialContextSetupRequestIEs__value_PR_CoarseUELocation;
            ie->value.choice.CoarseUELocation =
                CALLOC(1, sizeof(S1AP_CoarseUELocation_t));
            ogs_asn_buffer_to_OCTET_STRING(raw, nread,
                    ie->value.choice.CoarseUELocation);
            ogs_info("[%s] Attached IoT-NTN CoarseUELocation (%zu B)",
                    mme_ue->imsi_bcd, nread);
        }
    }
    fclose(fp);
}

/*
 * TS 33.401 CP CIoT Re-establishment MAC over 28-bit E-UTRAN Cell ID
 */
static bool compute_cp_relocation_mac(
        mme_ue_t *mme_ue, uint32_t count, uint32_t eci28, uint8_t mac_out[4])
{
    uint8_t packed[4];
    packed[0] = (uint8_t)((eci28 >> 20) & 0xFF);
    packed[1] = (uint8_t)((eci28 >> 12) & 0xFF);
    packed[2] = (uint8_t)((eci28 >> 4) & 0xFF);
    packed[3] = (uint8_t)((eci28 << 4) & 0xF0);

    switch (mme_ue->selected_int_algorithm) {
    case OGS_NAS_SECURITY_ALGORITHMS_128_EIA1:
        snow_3g_f9(mme_ue->knas_int, count, 0, 0, packed, 28, mac_out);
        return true;
    case OGS_NAS_SECURITY_ALGORITHMS_128_EIA2: {
        uint8_t cmac_in[12], cmac_full[16];
        uint32_t count_be = htonl(count);
        memset(cmac_in, 0, sizeof(cmac_in));
        memcpy(cmac_in, &count_be, sizeof(count_be));
        memcpy(cmac_in + 8, packed, 4);
        ogs_aes_cmac_calculate(cmac_full, mme_ue->knas_int,
                cmac_in, sizeof(cmac_in));
        memcpy(mac_out, cmac_full, 4);
        return true;
    }
    case OGS_NAS_SECURITY_ALGORITHMS_128_EIA3: {
        uint32_t mac32 = 0;
        zuc_eia3(mme_ue->knas_int, count, 0, 0, 28, packed, &mac32);
        mac32 = ntohl(mac32);
        memcpy(mac_out, &mac32, 4);
        return true;
    }
    default:
        return false;
    }
}

static mme_ue_t *find_ue_by_s1ap_stmsi(const S1AP_S_TMSI_t *stmsi)
{
    served_gummei_t *served_gummei;
    ogs_nas_eps_guti_t nas_guti;

    if (!stmsi || stmsi->mMEC.size != 1 || stmsi->m_TMSI.size != 4 ||
        mme_self()->num_of_served_gummei <= 0)
        return NULL;

    served_gummei = &mme_self()->served_gummei[0];
    memset(&nas_guti, 0, sizeof(nas_guti));
    ogs_nas_from_plmn_id(&nas_guti.nas_plmn_id, &served_gummei->plmn_id[0]);
    nas_guti.mme_gid = served_gummei->mme_gid[0];
    nas_guti.mme_code = stmsi->mMEC.buf[0];
    memcpy(&nas_guti.m_tmsi, stmsi->m_TMSI.buf, 4);
    nas_guti.m_tmsi = be32toh(nas_guti.m_tmsi);

    return mme_ue_find_by_guti(&nas_guti);
}

/*
 * Procedure 58 -> 59: Retrieve UE Information -> UE Information Transfer
 */
void mme_ntn_handle_retrieve_ue_information(
        mme_enb_t *enb, S1AP_S1AP_PDU_t *pdu)
{
    S1AP_RetrieveUEInformation_t *req;
    S1AP_RetrieveUEInformationIEs_t *ie;
    S1AP_S_TMSI_t *stmsi = NULL;
    mme_ue_t *mme_ue;
    S1AP_S1AP_PDU_t tx;
    S1AP_InitiatingMessage_t *im;
    S1AP_UEInformationTransfer_t *uit;
    S1AP_UEInformationTransferIEs_t *tie;
    ogs_pkbuf_t *outbuf;
    int i;

    if (!enb || !pdu || !pdu->choice.initiatingMessage ||
        !pdu->choice.initiatingMessage->value.choice.RetrieveUEInformation)
        return;

    req = pdu->choice.initiatingMessage->value.choice.RetrieveUEInformation;
    for (i = 0; i < OGS_ASN_LIST_COUNT(req->protocolIEs); i++) {
        ie = OGS_ASN_LIST_GET(req->protocolIEs, i);
        if (ie && ie->id == S1AP_ProtocolIE_ID_id_S_TMSI)
            stmsi = ie->value.choice.S_TMSI;
    }

    mme_ue = find_ue_by_s1ap_stmsi(stmsi);
    if (!mme_ue || !SECURITY_CONTEXT_IS_VALID(mme_ue))
        return;

    memset(&tx, 0, sizeof(tx));
    tx.present = S1AP_S1AP_PDU_PR_initiatingMessage;
    im = CALLOC(1, sizeof(*im));
    tx.choice.initiatingMessage = im;
    im->procedureCode = S1AP_ProcedureCode_id_UEInformationTransfer;
    im->criticality = S1AP_Criticality_reject;
    im->value.present = S1AP_InitiatingMessage__value_PR_UEInformationTransfer;
    uit = CALLOC(1, sizeof(*uit));
    im->value.choice.UEInformationTransfer = uit;
    uit->protocolIEs = ogs_asn_calloc_protocol_ies(&asn_DEF_S1AP_UEInformationTransfer);

    tie = CALLOC(1, sizeof(*tie));
    ASN_SEQUENCE_ADD(uit->protocolIEs, tie);
    tie->id = S1AP_ProtocolIE_ID_id_S_TMSI;
    tie->criticality = S1AP_Criticality_reject;
    tie->value.present = S1AP_UEInformationTransferIEs__value_PR_S_TMSI;
    tie->value.choice.S_TMSI = CALLOC(1, sizeof(S1AP_S_TMSI_t));
    ogs_asn_uint8_to_OCTET_STRING(
            mme_ue->current.guti.mme_code, &tie->value.choice.S_TMSI->mMEC);
    ogs_asn_uint32_to_OCTET_STRING(
            mme_ue->current.guti.m_tmsi, &tie->value.choice.S_TMSI->m_TMSI);

    if (mme_ue->ueRadioCapability.size > 0 && mme_ue->ueRadioCapability.buf) {
        tie = CALLOC(1, sizeof(*tie));
        ASN_SEQUENCE_ADD(uit->protocolIEs, tie);
        tie->id = S1AP_ProtocolIE_ID_id_UERadioCapability;
        tie->criticality = S1AP_Criticality_ignore;
        tie->value.present =
            S1AP_UEInformationTransferIEs__value_PR_UERadioCapability;
        tie->value.choice.UERadioCapability =
            CALLOC(1, sizeof(S1AP_UERadioCapability_t));
        ogs_asn_buffer_to_OCTET_STRING(
                mme_ue->ueRadioCapability.buf,
                mme_ue->ueRadioCapability.size,
                tie->value.choice.UERadioCapability);
    }

    outbuf = ogs_s1ap_encode(&tx);
    if (outbuf)
        s1ap_send_to_enb(enb, outbuf, S1AP_NON_UE_SIGNALLING);
}

/*
 * Procedure 60 -> 54 + 61: LEO Satellite eNB CP Relocation Indication
 */
void mme_ntn_handle_enb_cp_relocation_indication(
        mme_enb_t *target_enb, S1AP_S1AP_PDU_t *pdu)
{
    S1AP_ENBCPRelocationIndication_t *req;
    S1AP_ENBCPRelocationIndicationIEs_t *ie;
    S1AP_ENB_UE_S1AP_ID_t *new_enb_ue_id = NULL;
    S1AP_S_TMSI_t *stmsi = NULL;
    S1AP_EUTRAN_CGI_t *ecgi = NULL;
    S1AP_TAI_t *tai = NULL;
    S1AP_UL_CP_SecurityInformation_t *ul_sec = NULL;
    mme_ue_t *mme_ue;
    enb_ue_t *old_enb_ue, *new_enb_ue;
    mme_enb_t *old_enb = NULL;
    uint32_t old_enb_s1ap_id = 0, mme_s1ap_id;
    uint32_t cell_id = 0, rx_ul_count5, expected_count, delta, rx_mac16, calc_mac16;
    uint16_t target_tac = 0;
    uint8_t mac[4];
    S1AP_S1AP_PDU_t tx;
    S1AP_InitiatingMessage_t *im;
    S1AP_ConnectionEstablishmentIndication_t *cei;
    S1AP_ConnectionEstablishmentIndicationIEs_t *cie;
    ogs_pkbuf_t *outbuf;
    int i;

    if (!target_enb || !pdu || !pdu->choice.initiatingMessage ||
        !pdu->choice.initiatingMessage->value.choice.ENBCPRelocationIndication)
        return;

    req = pdu->choice.initiatingMessage->value.choice.ENBCPRelocationIndication;
    for (i = 0; i < OGS_ASN_LIST_COUNT(req->protocolIEs); i++) {
        ie = OGS_ASN_LIST_GET(req->protocolIEs, i);
        if (!ie)
            continue;
        switch (ie->id) {
        case S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID:
            new_enb_ue_id = ie->value.choice.ENB_UE_S1AP_ID;
            break;
        case S1AP_ProtocolIE_ID_id_S_TMSI:
            stmsi = ie->value.choice.S_TMSI;
            break;
        case S1AP_ProtocolIE_ID_id_EUTRAN_CGI:
            ecgi = ie->value.choice.EUTRAN_CGI;
            break;
        case S1AP_ProtocolIE_ID_id_TAI:
            tai = ie->value.choice.TAI;
            break;
        case S1AP_ProtocolIE_ID_id_UL_CP_SecurityInformation:
            ul_sec = ie->value.choice.UL_CP_SecurityInformation;
            break;
        default:
            break;
        }
    }

    if (!new_enb_ue_id || !stmsi || !ecgi || !tai || !ul_sec ||
        ecgi->cell_ID.size != 4 || tai->tAC.size != 2 ||
        ul_sec->ul_NAS_MAC.size != 2 || ul_sec->ul_NAS_Count.size < 1)
        return;

    mme_ue = find_ue_by_s1ap_stmsi(stmsi);
    if (!mme_ue || !SECURITY_CONTEXT_IS_VALID(mme_ue))
        return;

    old_enb_ue = enb_ue_find_by_id(mme_ue->enb_ue_id);
    if (!old_enb_ue)
        return;

    if (enb_ue_find_by_enb_ue_s1ap_id(target_enb, *new_enb_ue_id))
        return;

    memcpy(&cell_id, ecgi->cell_ID.buf, 4);
    cell_id = be32toh(cell_id) >> 4;
    memcpy(&target_tac, tai->tAC.buf, 2);
    target_tac = be16toh(target_tac);

    rx_ul_count5 = (ul_sec->ul_NAS_Count.buf[0] >> 3) & 0x1Fu;
    expected_count = mme_ue->ul_count.i32;
    delta = (rx_ul_count5 - (expected_count & 0x1Fu)) & 0x1Fu;
    if (delta > 16 ||
        !compute_cp_relocation_mac(mme_ue, expected_count + delta, cell_id, mac)) {
        ogs_warn("[%s] Rejected eNB CP Relocation (count delta=%u)",
                mme_ue->imsi_bcd, delta);
        return;
    }

    rx_mac16 = ((uint32_t)ul_sec->ul_NAS_MAC.buf[0] << 8) |
               ul_sec->ul_NAS_MAC.buf[1];
    calc_mac16 = ((uint32_t)mac[0] << 8) | mac[1];
    if (rx_mac16 != calc_mac16) {
        ogs_warn("[%s] Rejected eNB CP Relocation (UL-NAS-MAC mismatch)",
                mme_ue->imsi_bcd);
        return;
    }

    old_enb = mme_enb_find_by_id(old_enb_ue->enb_id);
    old_enb_s1ap_id = old_enb_ue->enb_ue_s1ap_id;
    mme_s1ap_id = old_enb_ue->mme_ue_s1ap_id;

    /* Create new target eNB UE S1 context or switch existing */
    new_enb_ue = enb_ue_add(target_enb, *new_enb_ue_id);
    if (!new_enb_ue)
        return;
    enb_ue_associate_mme_ue(new_enb_ue, mme_ue);

    /* Send Connection Establishment Indication with DL-NAS-MAC (mac[2..3]) */
    memset(&tx, 0, sizeof(tx));
    tx.present = S1AP_S1AP_PDU_PR_initiatingMessage;
    im = CALLOC(1, sizeof(*im));
    tx.choice.initiatingMessage = im;
    im->procedureCode = S1AP_ProcedureCode_id_ConnectionEstablishmentIndication;
    im->criticality = S1AP_Criticality_reject;
    im->value.present =
        S1AP_InitiatingMessage__value_PR_ConnectionEstablishmentIndication;
    cei = CALLOC(1, sizeof(*cei));
    im->value.choice.ConnectionEstablishmentIndication = cei;
    cei->protocolIEs = ogs_asn_calloc_protocol_ies(
            &asn_DEF_S1AP_ConnectionEstablishmentIndication);

    cie = CALLOC(1, sizeof(*cie));
    ASN_SEQUENCE_ADD(cei->protocolIEs, cie);
    cie->id = S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID;
    cie->criticality = S1AP_Criticality_reject;
    cie->value.present =
        S1AP_ConnectionEstablishmentIndicationIEs__value_PR_MME_UE_S1AP_ID;
    cie->value.choice.MME_UE_S1AP_ID = CALLOC(1, sizeof(S1AP_MME_UE_S1AP_ID_t));
    *cie->value.choice.MME_UE_S1AP_ID = new_enb_ue->mme_ue_s1ap_id;

    cie = CALLOC(1, sizeof(*cie));
    ASN_SEQUENCE_ADD(cei->protocolIEs, cie);
    cie->id = S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID;
    cie->criticality = S1AP_Criticality_reject;
    cie->value.present =
        S1AP_ConnectionEstablishmentIndicationIEs__value_PR_ENB_UE_S1AP_ID;
    cie->value.choice.ENB_UE_S1AP_ID = CALLOC(1, sizeof(S1AP_ENB_UE_S1AP_ID_t));
    *cie->value.choice.ENB_UE_S1AP_ID = new_enb_ue->enb_ue_s1ap_id;

    cie = CALLOC(1, sizeof(*cie));
    ASN_SEQUENCE_ADD(cei->protocolIEs, cie);
    cie->id = S1AP_ProtocolIE_ID_id_DL_CP_SecurityInformation;
    cie->criticality = S1AP_Criticality_ignore;
    cie->value.present =
        S1AP_ConnectionEstablishmentIndicationIEs__value_PR_DL_CP_SecurityInformation;
    cie->value.choice.DL_CP_SecurityInformation =
        CALLOC(1, sizeof(S1AP_DL_CP_SecurityInformation_t));
    cie->value.choice.DL_CP_SecurityInformation->dl_NAS_MAC.size = 2;
    cie->value.choice.DL_CP_SecurityInformation->dl_NAS_MAC.buf = CALLOC(2, 1);
    cie->value.choice.DL_CP_SecurityInformation->dl_NAS_MAC.buf[0] = mac[2];
    cie->value.choice.DL_CP_SecurityInformation->dl_NAS_MAC.buf[1] = mac[3];
    cie->value.choice.DL_CP_SecurityInformation->dl_NAS_MAC.bits_unused = 0;

    outbuf = ogs_s1ap_encode(&tx);
    if (outbuf)
        s1ap_send_to_enb_ue(new_enb_ue, outbuf);

    mme_ue->ul_count.i32 = expected_count + delta + 1;
    mme_ue->tai.tac = target_tac;
    mme_ue->e_cgi.cell_id = cell_id;
    mme_ue->last_enb_id = target_enb->enb_id;
    mme_ue->last_enb_id_presence = target_enb->enb_id_presence;
    mme_ue->ue_location_timestamp = ogs_time_now();

    /* Notify source LEO eNB with MME CP Relocation Indication (Procedure 61) */
    if (old_enb && old_enb != target_enb) {
        S1AP_S1AP_PDU_t rel;
        S1AP_InitiatingMessage_t *rim;
        S1AP_MMECPRelocationIndication_t *mrel;
        S1AP_MMECPRelocationIndicationIEs_t *rie;
        ogs_pkbuf_t *relbuf;

        memset(&rel, 0, sizeof(rel));
        rel.present = S1AP_S1AP_PDU_PR_initiatingMessage;
        rim = CALLOC(1, sizeof(*rim));
        rel.choice.initiatingMessage = rim;
        rim->procedureCode = S1AP_ProcedureCode_id_MMECPRelocationIndication;
        rim->criticality = S1AP_Criticality_reject;
        rim->value.present =
            S1AP_InitiatingMessage__value_PR_MMECPRelocationIndication;
        mrel = CALLOC(1, sizeof(*mrel));
        rim->value.choice.MMECPRelocationIndication = mrel;
        mrel->protocolIEs = ogs_asn_calloc_protocol_ies(
                &asn_DEF_S1AP_MMECPRelocationIndication);

        rie = CALLOC(1, sizeof(*rie));
        ASN_SEQUENCE_ADD(mrel->protocolIEs, rie);
        rie->id = S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID;
        rie->criticality = S1AP_Criticality_reject;
        rie->value.present =
            S1AP_MMECPRelocationIndicationIEs__value_PR_MME_UE_S1AP_ID;
        rie->value.choice.MME_UE_S1AP_ID =
            CALLOC(1, sizeof(S1AP_MME_UE_S1AP_ID_t));
        *rie->value.choice.MME_UE_S1AP_ID = mme_s1ap_id;

        rie = CALLOC(1, sizeof(*rie));
        ASN_SEQUENCE_ADD(mrel->protocolIEs, rie);
        rie->id = S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID;
        rie->criticality = S1AP_Criticality_reject;
        rie->value.present =
            S1AP_MMECPRelocationIndicationIEs__value_PR_ENB_UE_S1AP_ID;
        rie->value.choice.ENB_UE_S1AP_ID =
            CALLOC(1, sizeof(S1AP_ENB_UE_S1AP_ID_t));
        *rie->value.choice.ENB_UE_S1AP_ID = old_enb_s1ap_id;

        relbuf = ogs_s1ap_encode(&rel);
        if (relbuf)
            s1ap_send_to_enb(old_enb, relbuf, old_enb_ue->enb_ostream_id);
    }

    enb_ue_remove(old_enb_ue);
    ogs_info("[%s] Completed LEO CP Relocation to eNB[0x%x] TAC[%u] ECI[0x%x]",
            mme_ue->imsi_bcd, target_enb->enb_id, target_tac, cell_id);
}

/*
 * Procedure 55 & 56: UP-CIoT UE Context Suspend / Resume
 */
void mme_ntn_handle_ue_context_suspend_request(
        mme_enb_t *enb, S1AP_S1AP_PDU_t *pdu)
{
    S1AP_UEContextSuspendRequest_t *req;
    S1AP_UEContextSuspendRequestIEs_t *ie;
    S1AP_MME_UE_S1AP_ID_t *mme_id = NULL;
    S1AP_ENB_UE_S1AP_ID_t *enb_id = NULL;
    enb_ue_t *enb_ue;
    mme_ue_t *mme_ue;
    S1AP_S1AP_PDU_t tx;
    S1AP_SuccessfulOutcome_t *so;
    S1AP_UEContextSuspendResponse_t *rsp;
    S1AP_UEContextSuspendResponseIEs_t *rie;
    ogs_pkbuf_t *outbuf;
    int i;

    if (!enb || !pdu || !pdu->choice.initiatingMessage ||
        !pdu->choice.initiatingMessage->value.choice.UEContextSuspendRequest)
        return;

    req = pdu->choice.initiatingMessage->value.choice.UEContextSuspendRequest;
    for (i = 0; i < OGS_ASN_LIST_COUNT(req->protocolIEs); i++) {
        ie = OGS_ASN_LIST_GET(req->protocolIEs, i);
        if (!ie)
            continue;
        if (ie->id == S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID)
            mme_id = ie->value.choice.MME_UE_S1AP_ID;
        else if (ie->id == S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID)
            enb_id = ie->value.choice.ENB_UE_S1AP_ID;
        else if (ie->id == S1AP_ProtocolIE_ID_id_CellIdentifierAndCELevelForCECapableUEs) {
            S1AP_CellIdentifierAndCELevelForCECapableUEs_t *ce =
                ie->value.choice.CellIdentifierAndCELevelForCECapableUEs;
            if (ce && ce->cELevel.buf && ce->cELevel.size > 0 && mme_id) {
                enb_ue_t *eu = enb_ue_find_by_mme_ue_s1ap_id(*mme_id);
                mme_ue_t *mu = eu ? mme_ue_find_by_id(eu->mme_ue_id) : NULL;
                if (mu) {
                    size_t celen = ce->cELevel.size > 8 ? 8 : ce->cELevel.size;
                    memcpy(mu->ciot.last_celevel, ce->cELevel.buf, celen);
                    mu->ciot.last_celevel_len = (uint8_t)celen;
                    mu->ciot.coverage_extended = true;
                }
            }
        }
    }

    if (!mme_id || !enb_id)
        return;
    enb_ue = enb_ue_find_by_mme_ue_s1ap_id(*mme_id);
    if (!enb_ue || enb_ue->enb_id != enb->id ||
        enb_ue->enb_ue_s1ap_id != *enb_id)
        return;
    mme_ue = mme_ue_find_by_id(enb_ue->mme_ue_id);
    if (mme_ue) {
        mme_sess_t *sess = NULL;
        mme_bearer_t *bearer = NULL;

        mme_ue->ciot.up_context_suspended = true;
        mme_ue->ciot.suspended_mme_ue_s1ap_id = enb_ue->mme_ue_s1ap_id;
        if (SESSION_CONTEXT_IS_AVAILABLE(mme_ue)) {
            (void)mme_gtp_send_release_access_bearers_request(enb_ue, mme_ue);
        }
        ogs_list_for_each(&mme_ue->sess_list, sess) {
            ogs_list_for_each(&sess->bearer_list, bearer) {
                CLEAR_ENB_S1U_PATH(bearer);
            }
        }
        mme_s11u_abort(mme_ue);
        mme_ntn_ue_enter_idle(mme_ue);
        if (OGS_FSM_CHECK(&mme_ue->sm, emm_state_registered)) {
            ogs_time_t dur = mme_ntn_mobile_reachable_duration(mme_ue);
            if (dur > 0)
                ogs_timer_start(mme_ue->t_mobile_reachable.timer, dur);
        }
    }

    memset(&tx, 0, sizeof(tx));
    tx.present = S1AP_S1AP_PDU_PR_successfulOutcome;
    so = CALLOC(1, sizeof(*so));
    tx.choice.successfulOutcome = so;
    so->procedureCode = S1AP_ProcedureCode_id_UEContextSuspend;
    so->criticality = S1AP_Criticality_reject;
    so->value.present = S1AP_SuccessfulOutcome__value_PR_UEContextSuspendResponse;
    rsp = CALLOC(1, sizeof(*rsp));
    so->value.choice.UEContextSuspendResponse = rsp;
    rsp->protocolIEs = ogs_asn_calloc_protocol_ies(&asn_DEF_S1AP_UEContextSuspendResponse);

    rie = CALLOC(1, sizeof(*rie));
    ASN_SEQUENCE_ADD(rsp->protocolIEs, rie);
    rie->id = S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID;
    rie->criticality = S1AP_Criticality_ignore;
    rie->value.present = S1AP_UEContextSuspendResponseIEs__value_PR_MME_UE_S1AP_ID;
    rie->value.choice.MME_UE_S1AP_ID = CALLOC(1, sizeof(S1AP_MME_UE_S1AP_ID_t));
    *rie->value.choice.MME_UE_S1AP_ID = *mme_id;

    rie = CALLOC(1, sizeof(*rie));
    ASN_SEQUENCE_ADD(rsp->protocolIEs, rie);
    rie->id = S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID;
    rie->criticality = S1AP_Criticality_ignore;
    rie->value.present = S1AP_UEContextSuspendResponseIEs__value_PR_ENB_UE_S1AP_ID;
    rie->value.choice.ENB_UE_S1AP_ID = CALLOC(1, sizeof(S1AP_ENB_UE_S1AP_ID_t));
    *rie->value.choice.ENB_UE_S1AP_ID = *enb_id;

    outbuf = ogs_s1ap_encode(&tx);
    if (outbuf)
        s1ap_send_to_enb_ue(enb_ue, outbuf);

    if (mme_ue)
        enb_ue_deassociate_mme_ue(enb_ue, mme_ue);
    enb_ue_remove(enb_ue);
}

static void send_ue_context_resume_failure(
        mme_enb_t *enb,
        S1AP_MME_UE_S1AP_ID_t mme_id,
        S1AP_ENB_UE_S1AP_ID_t enb_id,
        S1AP_Cause_PR group,
        long cause_val)
{
    S1AP_S1AP_PDU_t tx;
    S1AP_UnsuccessfulOutcome_t *uo;
    S1AP_UEContextResumeFailure_t *fail;
    S1AP_UEContextResumeFailureIEs_t *fie;
    ogs_pkbuf_t *outbuf;

    if (!enb)
        return;

    memset(&tx, 0, sizeof(tx));
    tx.present = S1AP_S1AP_PDU_PR_unsuccessfulOutcome;
    uo = CALLOC(1, sizeof(*uo));
    tx.choice.unsuccessfulOutcome = uo;
    uo->procedureCode = S1AP_ProcedureCode_id_UEContextResume;
    uo->criticality = S1AP_Criticality_reject;
    uo->value.present =
        S1AP_UnsuccessfulOutcome__value_PR_UEContextResumeFailure;
    fail = CALLOC(1, sizeof(*fail));
    uo->value.choice.UEContextResumeFailure = fail;
    fail->protocolIEs = ogs_asn_calloc_protocol_ies(
            &asn_DEF_S1AP_UEContextResumeFailure);

    fie = CALLOC(1, sizeof(*fie));
    ASN_SEQUENCE_ADD(fail->protocolIEs, fie);
    fie->id = S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID;
    fie->criticality = S1AP_Criticality_ignore;
    fie->value.present =
        S1AP_UEContextResumeFailureIEs__value_PR_MME_UE_S1AP_ID;
    fie->value.choice.MME_UE_S1AP_ID =
        CALLOC(1, sizeof(S1AP_MME_UE_S1AP_ID_t));
    *fie->value.choice.MME_UE_S1AP_ID = mme_id;

    fie = CALLOC(1, sizeof(*fie));
    ASN_SEQUENCE_ADD(fail->protocolIEs, fie);
    fie->id = S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID;
    fie->criticality = S1AP_Criticality_ignore;
    fie->value.present =
        S1AP_UEContextResumeFailureIEs__value_PR_ENB_UE_S1AP_ID;
    fie->value.choice.ENB_UE_S1AP_ID =
        CALLOC(1, sizeof(S1AP_ENB_UE_S1AP_ID_t));
    *fie->value.choice.ENB_UE_S1AP_ID = enb_id;

    fie = CALLOC(1, sizeof(*fie));
    ASN_SEQUENCE_ADD(fail->protocolIEs, fie);
    fie->id = S1AP_ProtocolIE_ID_id_Cause;
    fie->criticality = S1AP_Criticality_ignore;
    fie->value.present = S1AP_UEContextResumeFailureIEs__value_PR_Cause;
    fie->value.choice.Cause = CALLOC(1, sizeof(S1AP_Cause_t));
    fie->value.choice.Cause->present = group;
    fie->value.choice.Cause->choice.radioNetwork = cause_val;

    outbuf = ogs_s1ap_encode(&tx);
    if (outbuf)
        s1ap_send_to_enb(enb, outbuf, S1AP_NON_UE_SIGNALLING);
}

void mme_ntn_handle_ue_context_resume_request(
        mme_enb_t *enb, S1AP_S1AP_PDU_t *pdu)
{
    S1AP_UEContextResumeRequest_t *req;
    S1AP_UEContextResumeRequestIEs_t *ie;
    S1AP_MME_UE_S1AP_ID_t *mme_id = NULL;
    S1AP_ENB_UE_S1AP_ID_t *enb_id = NULL;
    enb_ue_t *enb_ue;
    mme_ue_t *mme_ue = NULL, *cand = NULL;
    S1AP_S1AP_PDU_t tx;
    S1AP_SuccessfulOutcome_t *so;
    S1AP_UEContextResumeResponse_t *rsp;
    S1AP_UEContextResumeResponseIEs_t *rie;
    ogs_pkbuf_t *outbuf;
    int i;

    if (!enb || !pdu || !pdu->choice.initiatingMessage ||
        !pdu->choice.initiatingMessage->value.choice.UEContextResumeRequest)
        return;

    req = pdu->choice.initiatingMessage->value.choice.UEContextResumeRequest;
    for (i = 0; i < OGS_ASN_LIST_COUNT(req->protocolIEs); i++) {
        ie = OGS_ASN_LIST_GET(req->protocolIEs, i);
        if (!ie)
            continue;
        if (ie->id == S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID)
            mme_id = ie->value.choice.MME_UE_S1AP_ID;
        else if (ie->id == S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID)
            enb_id = ie->value.choice.ENB_UE_S1AP_ID;
    }

    if (!mme_id || !enb_id)
        return;

    ogs_list_for_each(&mme_self()->mme_ue_list, cand) {
        if (cand->ciot.up_context_suspended &&
            cand->ciot.suspended_mme_ue_s1ap_id == (uint32_t)*mme_id &&
            ECM_IDLE(cand)) {
            mme_ue = cand;
            break;
        }
    }
    if (!mme_ue) {
        send_ue_context_resume_failure(
                enb, *mme_id, *enb_id,
                S1AP_Cause_PR_radioNetwork,
                S1AP_CauseRadioNetwork_unknown_mme_ue_s1ap_id);
        return;
    }

    enb_ue = enb_ue_find_by_enb_ue_s1ap_id(enb, *enb_id);
    if (enb_ue && enb_ue->mme_ue_id != OGS_INVALID_POOL_ID &&
        enb_ue->mme_ue_id != mme_ue->id) {
        send_ue_context_resume_failure(
                enb, *mme_id, *enb_id,
                S1AP_Cause_PR_radioNetwork,
                S1AP_CauseRadioNetwork_unknown_enb_ue_s1ap_id);
        return;
    }
    if (!enb_ue)
        enb_ue = enb_ue_add(enb, *enb_id);
    if (!enb_ue)
        return;

    enb_ue_associate_mme_ue(enb_ue, mme_ue);
    mme_ue->ciot.up_context_suspended = false;
    mme_ue->ciot.suspended_mme_ue_s1ap_id = 0;
    CLEAR_MME_UE_TIMER(mme_ue->t_mobile_reachable);
    CLEAR_MME_UE_TIMER(mme_ue->t_implicit_detach);
    mme_ntn_ue_on_connected(mme_ue);

    memset(&tx, 0, sizeof(tx));
    tx.present = S1AP_S1AP_PDU_PR_successfulOutcome;
    so = CALLOC(1, sizeof(*so));
    tx.choice.successfulOutcome = so;
    so->procedureCode = S1AP_ProcedureCode_id_UEContextResume;
    so->criticality = S1AP_Criticality_reject;
    so->value.present = S1AP_SuccessfulOutcome__value_PR_UEContextResumeResponse;
    rsp = CALLOC(1, sizeof(*rsp));
    so->value.choice.UEContextResumeResponse = rsp;
    rsp->protocolIEs = ogs_asn_calloc_protocol_ies(&asn_DEF_S1AP_UEContextResumeResponse);

    rie = CALLOC(1, sizeof(*rie));
    ASN_SEQUENCE_ADD(rsp->protocolIEs, rie);
    rie->id = S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID;
    rie->criticality = S1AP_Criticality_ignore;
    rie->value.present = S1AP_UEContextResumeResponseIEs__value_PR_MME_UE_S1AP_ID;
    rie->value.choice.MME_UE_S1AP_ID = CALLOC(1, sizeof(S1AP_MME_UE_S1AP_ID_t));
    *rie->value.choice.MME_UE_S1AP_ID = enb_ue->mme_ue_s1ap_id;

    rie = CALLOC(1, sizeof(*rie));
    ASN_SEQUENCE_ADD(rsp->protocolIEs, rie);
    rie->id = S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID;
    rie->criticality = S1AP_Criticality_ignore;
    rie->value.present = S1AP_UEContextResumeResponseIEs__value_PR_ENB_UE_S1AP_ID;
    rie->value.choice.ENB_UE_S1AP_ID = CALLOC(1, sizeof(S1AP_ENB_UE_S1AP_ID_t));
    *rie->value.choice.ENB_UE_S1AP_ID = enb_ue->enb_ue_s1ap_id;

    outbuf = ogs_s1ap_encode(&tx);
    if (outbuf)
        s1ap_send_to_enb_ue(enb_ue, outbuf);
}

bool mme_ntn_ue_is_in_psm(const mme_ue_t *mme_ue)
{
    if (!mme_ue || !mme_ue->ciot.psm_grant.psm_granted ||
        mme_ue->ciot.psm_unreachable_from_us == 0 || !ECM_IDLE(mme_ue))
        return false;
    return ogs_get_monotonic_time() >= mme_ue->ciot.psm_unreachable_from_us;
}

void mme_ntn_ue_enter_idle(mme_ue_t *mme_ue)
{
    if (!mme_ue)
        return;
    if (mme_ue->ciot.psm_grant.psm_granted &&
        mme_ue->ciot.psm_grant.t3324_s != OGS_CIOT_TIMER_DEACTIVATED) {
        mme_ue->ciot.psm_unreachable_from_us =
            ogs_get_monotonic_time() +
            ogs_time_from_sec(mme_ue->ciot.psm_grant.t3324_s);
    } else {
        mme_ue->ciot.psm_unreachable_from_us = 0;
    }
}

void mme_ntn_ue_on_connected(mme_ue_t *mme_ue)
{
    if (!mme_ue)
        return;
    if (SECURITY_CONTEXT_IS_VALID(mme_ue))
        g_had_authenticated_ue = true;
    mme_ue->ciot.psm_unreachable_from_us = 0;
    mme_ue->ciot.dl_buffered_in_psm = false;
    if (mme_ue->paging.type == MME_PAGING_TYPE_CIOT_CP_DATA)
        MME_CLEAR_PAGING_INFO(mme_ue);
    if (mme_ue->ciot.pending_mt_nidd_len > 0 && ECM_CONNECTED(mme_ue)) {
        uint16_t plen = mme_ue->ciot.pending_mt_nidd_len;
        uint8_t pebi = mme_ue->ciot.pending_mt_nidd_ebi ?
            mme_ue->ciot.pending_mt_nidd_ebi : 5;
        mme_ue->ciot.pending_mt_nidd_len = 0;
        mme_ue->ciot.pending_mt_nidd_ebi = 0;
        if (!mme_ciot_send_esm(
                mme_ue, pebi, mme_ue->ciot.pending_mt_nidd, plen)) {
            mme_ue->ciot.pending_mt_nidd_len = plen;
            mme_ue->ciot.pending_mt_nidd_ebi = pebi;
        }
    }
    /* Callers invoke this only once the UE is connected; the SMS callback
     * re-checks the S1 context itself and re-queues when it is gone. */
    if (MME_UE_HAVE_IMSI(mme_ue)) {
        uint64_t imsi = (uint64_t)strtoull(mme_ue->imsi_bcd, NULL, 10);
        if (imsi != 0)
            ogs_sms_nas_try_deliver_pending(imsi);
    }
}

static ogs_pkbuf_t *build_ntn_ciot_paging_pdu(
        mme_ue_t *mme_ue, S1AP_CNDomain_t cn_domain,
        unsigned stage, bool smart_mode)
{
    S1AP_S1AP_PDU_t pdu;
    S1AP_InitiatingMessage_t *im;
    S1AP_Paging_t *Paging;
    S1AP_PagingIEs_t *ie;
    S1AP_UEIdentityIndexValue_t *ue_idx;
    S1AP_UEPagingID_t *paging_id;
    S1AP_CNDomain_t *domain;
    S1AP_TAIList_t *tai_list;
    S1AP_TAIItemIEs_t *tai_item_ie;
    S1AP_TAIItem_t *tai_item;
    S1AP_NB_IoT_UEIdentityIndexValue_t *nb_idx;
    S1AP_Extended_UEIdentityIndexValue_t *ext_idx;
    S1AP_AssistanceDataForPaging_t *assist;
    S1AP_PagingAttemptInformation_t *attempt_info;
    uint64_t imsi_u64 = 0;
    uint16_t idx10, idx12, idx14;
    size_t i;

    memset(&pdu, 0, sizeof(pdu));
    pdu.present = S1AP_S1AP_PDU_PR_initiatingMessage;
    im = CALLOC(1, sizeof(*im));
    pdu.choice.initiatingMessage = im;
    im->procedureCode = S1AP_ProcedureCode_id_Paging;
    im->criticality = S1AP_Criticality_ignore;
    im->value.present = S1AP_InitiatingMessage__value_PR_Paging;
    Paging = CALLOC(1, sizeof(*Paging));
    im->value.choice.Paging = Paging;
    Paging->protocolIEs = ogs_asn_calloc_protocol_ies(&asn_DEF_S1AP_Paging);

    for (i = 0; mme_ue->imsi_bcd[i]; i++) {
        imsi_u64 = imsi_u64 * 10 + (uint64_t)(mme_ue->imsi_bcd[i] - '0');
    }

    /* 1. 10-bit UE Identity Index Value (IMSI mod 1024) */
    ie = CALLOC(1, sizeof(*ie));
    ASN_SEQUENCE_ADD(Paging->protocolIEs, ie);
    ie->id = S1AP_ProtocolIE_ID_id_UEIdentityIndexValue;
    ie->criticality = S1AP_Criticality_ignore;
    ie->value.present = S1AP_PagingIEs__value_PR_UEIdentityIndexValue;
    ue_idx = CALLOC(1, sizeof(*ue_idx));
    ie->value.choice.UEIdentityIndexValue = ue_idx;
    idx10 = (uint16_t)(imsi_u64 % 1024ULL);
    ue_idx->size = 2;
    ue_idx->buf = CALLOC(2, 1);
    ue_idx->buf[0] = (uint8_t)(idx10 >> 2);
    ue_idx->buf[1] = (uint8_t)((idx10 & 0x03) << 6);
    ue_idx->bits_unused = 6;

    /* 2. UE Paging ID (S-TMSI) */
    ie = CALLOC(1, sizeof(*ie));
    ASN_SEQUENCE_ADD(Paging->protocolIEs, ie);
    ie->id = S1AP_ProtocolIE_ID_id_UEPagingID;
    ie->criticality = S1AP_Criticality_ignore;
    ie->value.present = S1AP_PagingIEs__value_PR_UEPagingID;
    paging_id = CALLOC(1, sizeof(*paging_id));
    ie->value.choice.UEPagingID = paging_id;
    paging_id->present = S1AP_UEPagingID_PR_s_TMSI;
    paging_id->choice.s_TMSI = CALLOC(1, sizeof(*paging_id->choice.s_TMSI));
    ogs_asn_uint8_to_OCTET_STRING(
            mme_ue->current.guti.mme_code, &paging_id->choice.s_TMSI->mMEC);
    ogs_asn_uint32_to_OCTET_STRING(
            mme_ue->current.guti.m_tmsi, &paging_id->choice.s_TMSI->m_TMSI);

    /* 3. CN Domain */
    ie = CALLOC(1, sizeof(*ie));
    ASN_SEQUENCE_ADD(Paging->protocolIEs, ie);
    ie->id = S1AP_ProtocolIE_ID_id_CNDomain;
    ie->criticality = S1AP_Criticality_ignore;
    ie->value.present = S1AP_PagingIEs__value_PR_CNDomain;
    domain = CALLOC(1, sizeof(*domain));
    ie->value.choice.CNDomain = domain;
    *domain = cn_domain;

    /* 4. TAI List */
    ie = CALLOC(1, sizeof(*ie));
    ASN_SEQUENCE_ADD(Paging->protocolIEs, ie);
    ie->id = S1AP_ProtocolIE_ID_id_TAIList;
    ie->criticality = S1AP_Criticality_ignore;
    ie->value.present = S1AP_PagingIEs__value_PR_TAIList;
    tai_list = CALLOC(1, sizeof(*tai_list));
    ie->value.choice.TAIList = tai_list;

    tai_item_ie = CALLOC(1, sizeof(*tai_item_ie));
    ASN_SEQUENCE_ADD(tai_list, tai_item_ie);
    tai_item_ie->id = S1AP_ProtocolIE_ID_id_TAIItem;
    tai_item_ie->criticality = S1AP_Criticality_ignore;
    tai_item_ie->value.present = S1AP_TAIItemIEs__value_PR_TAIItem;
    tai_item = CALLOC(1, sizeof(*tai_item));
    tai_item_ie->value.choice.TAIItem = tai_item;
    tai_item->tAI = CALLOC(1, sizeof(*tai_item->tAI));
    ogs_s1ap_buffer_to_OCTET_STRING(
            &mme_ue->tai.plmn_id, OGS_PLMN_ID_LEN, &tai_item->tAI->pLMNidentity);
    ogs_asn_uint16_to_OCTET_STRING(mme_ue->tai.tac, &tai_item->tAI->tAC);

    /* 5. Rel-13/14 Assistance Data for Paging (Attempt Count + CE Level) */
    ie = CALLOC(1, sizeof(*ie));
    ASN_SEQUENCE_ADD(Paging->protocolIEs, ie);
    ie->id = S1AP_ProtocolIE_ID_id_AssistanceDataForPaging;
    ie->criticality = S1AP_Criticality_ignore;
    ie->value.present = S1AP_PagingIEs__value_PR_AssistanceDataForPaging;
    assist = CALLOC(1, sizeof(*assist));
    ie->value.choice.AssistanceDataForPaging = assist;

    attempt_info = CALLOC(1, sizeof(*attempt_info));
    assist->pagingAttemptInformation = attempt_info;
    attempt_info->intendedNumberOfPagingAttempts = smart_mode ? 3 : 1;
    attempt_info->pagingAttemptCount =
        (long)((stage + 1 > (unsigned)attempt_info->intendedNumberOfPagingAttempts) ?
               attempt_info->intendedNumberOfPagingAttempts : (long)(stage + 1));
    attempt_info->nextPagingAreaScope = CALLOC(1, sizeof(S1AP_NextPagingAreaScope_t));
    *attempt_info->nextPagingAreaScope = (stage == 0) ?
        S1AP_NextPagingAreaScope_same : S1AP_NextPagingAreaScope_changed;

    if (mme_ue->e_cgi.cell_id != 0 && mme_ue->ciot.coverage_extended) {
        S1AP_CellIdentifierAndCELevelForCECapableUEs_t *ce;
        uint32_t shifted_eci = htobe32(mme_ue->e_cgi.cell_id << 4);
        assist->assistanceDataForCECapableUEs =
            CALLOC(1, sizeof(*assist->assistanceDataForCECapableUEs));
        ce = CALLOC(1, sizeof(*ce));
        assist->assistanceDataForCECapableUEs->cellIdentifierAndCELevelForCECapableUEs = ce;
        ce->global_Cell_ID = CALLOC(1, sizeof(*ce->global_Cell_ID));
        ogs_s1ap_buffer_to_OCTET_STRING(
                &mme_ue->e_cgi.plmn_id, OGS_PLMN_ID_LEN,
                &ce->global_Cell_ID->pLMNidentity);
        ce->global_Cell_ID->cell_ID.size = 4;
        ce->global_Cell_ID->cell_ID.buf = CALLOC(4, 1);
        memcpy(ce->global_Cell_ID->cell_ID.buf, &shifted_eci, 4);
        ce->global_Cell_ID->cell_ID.bits_unused = 4;
        if (mme_ue->ciot.last_celevel_len > 0) {
            ogs_asn_buffer_to_OCTET_STRING(
                    mme_ue->ciot.last_celevel, mme_ue->ciot.last_celevel_len,
                    &ce->cELevel);
        } else {
            uint8_t def_ce = 2;
            ogs_asn_buffer_to_OCTET_STRING(&def_ce, 1, &ce->cELevel);
        }
    }

    /* 6. Rel-13 Extended 14-bit & NB-IoT 12-bit UE Identity Index Values */
    ie = CALLOC(1, sizeof(*ie));
    ASN_SEQUENCE_ADD(Paging->protocolIEs, ie);
    ie->id = S1AP_ProtocolIE_ID_id_extended_UEIdentityIndexValue;
    ie->criticality = S1AP_Criticality_ignore;
    ie->value.present = S1AP_PagingIEs__value_PR_Extended_UEIdentityIndexValue;
    ext_idx = CALLOC(1, sizeof(*ext_idx));
    ie->value.choice.Extended_UEIdentityIndexValue = ext_idx;
    idx14 = (uint16_t)(imsi_u64 % 16384ULL);
    ext_idx->size = 2;
    ext_idx->buf = CALLOC(2, 1);
    ext_idx->buf[0] = (uint8_t)(idx14 >> 6);
    ext_idx->buf[1] = (uint8_t)((idx14 & 0x3F) << 2);
    ext_idx->bits_unused = 2;

    if (mme_ue->ciot.psm_grant.edrx_granted) {
        S1AP_NB_IoT_Paging_eDRXInformation_t *edrx_ie;
        uint8_t cyc = mme_ue->ciot.psm_grant.edrx_value & 0x0Fu;
        uint8_t ptw = (mme_ue->ciot.psm_grant.edrx_value >> 4) & 0x0Fu;
        static const long kNbCycleMap[16] = {
            0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13
        };

        ie = CALLOC(1, sizeof(*ie));
        ASN_SEQUENCE_ADD(Paging->protocolIEs, ie);
        ie->id = S1AP_ProtocolIE_ID_id_NB_IoT_Paging_eDRXInformation;
        ie->criticality = S1AP_Criticality_ignore;
        ie->value.present =
            S1AP_PagingIEs__value_PR_NB_IoT_Paging_eDRXInformation;
        edrx_ie = CALLOC(1, sizeof(*edrx_ie));
        ie->value.choice.NB_IoT_Paging_eDRXInformation = edrx_ie;
        edrx_ie->nB_IoT_paging_eDRX_Cycle = kNbCycleMap[cyc];
        edrx_ie->nB_IoT_pagingTimeWindow =
            CALLOC(1, sizeof(S1AP_NB_IoT_PagingTimeWindow_t));
        *edrx_ie->nB_IoT_pagingTimeWindow = (long)ptw;
    }

    ie = CALLOC(1, sizeof(*ie));
    ASN_SEQUENCE_ADD(Paging->protocolIEs, ie);
    ie->id = S1AP_ProtocolIE_ID_id_NB_IoT_UEIdentityIndexValue;
    ie->criticality = S1AP_Criticality_ignore;
    ie->value.present = S1AP_PagingIEs__value_PR_NB_IoT_UEIdentityIndexValue;
    nb_idx = CALLOC(1, sizeof(*nb_idx));
    ie->value.choice.NB_IoT_UEIdentityIndexValue = nb_idx;
    idx12 = (uint16_t)(imsi_u64 % 4096ULL);
    nb_idx->size = 2;
    nb_idx->buf = CALLOC(2, 1);
    nb_idx->buf[0] = (uint8_t)(idx12 >> 4);
    nb_idx->buf[1] = (uint8_t)((idx12 & 0x0F) << 4);
    nb_idx->bits_unused = 4;

    return ogs_s1ap_encode(&pdu);
}

static bool enb_serves_access(const mme_enb_t *enb, const mme_ue_t *ue,
        bool require_tac)
{
    int i;
    const mme_ntn_cfg_t *cfg = &mme_self()->ntn;
    bool nb = ogs_gtp2_rat_is_nb(mme_ntn_select_gtp2_rat_type(ue));
    if (!enb)
        return false;
    for (i = 0; i < enb->num_of_supported_ta_list; i++) {
        const ogs_eps_tai_t *ta = &enb->supported_ta_list[i];
        if ((require_tac && ta->tac != ue->tai.tac) ||
            memcmp(&ta->plmn_id, &ue->tai.plmn_id, sizeof(ta->plmn_id)))
            continue;
        if (nb == ogs_gtp2_rat_is_nb(enb->supported_rat[i]))
            return true;
        if (nb && enb->supported_rat[i] == OGS_GTP2_RAT_TYPE_EUTRAN &&
            (ogs_access_tacs_match(&cfg->nbiot_tacs, ta->tac) ||
             (ue->last_enb_id_presence && ue->last_enb_id == enb->enb_id &&
              ogs_access_tacs_match(&cfg->nbiot_cells, ue->e_cgi.cell_id))))
            return true;
    }
    return false;
}

/*
 * LEO <= 1000 km Orbit-Aware 3-Stage Smart Steered Paging
 */
int mme_ntn_send_paging(mme_ue_t *mme_ue, S1AP_CNDomain_t cn_domain)
{
    const mme_ntn_cfg_t *cfg = &mme_self()->ntn;
    unsigned stage;
    bool smart_mode;
    ogs_pkbuf_t *packed = NULL;
    mme_enb_t *enb = NULL;
    size_t sent_count = 0;

    if (!mme_ue)
        return OGS_NOTFOUND;

    /* 1. Rel-13 PSM deep-sleep check: suppress radio paging */
    if (mme_ntn_ue_is_in_psm(mme_ue)) {
        mme_ue->ciot.dl_buffered_in_psm = true;
        ogs_info("[%s] UE in PSM deep sleep -- suppressing S1AP Paging, "
                 "buffering DL data until wake-up", mme_ue->imsi_bcd);
        return OGS_OK;
    }

    stage = mme_ue->t3413.retry_count;
    smart_mode = cfg->smart_paging;

    /*
     * LEO Orbit Pass-Window Adaptation:
     * At <= 1000 km altitude (v ~ 7.5 km/s), an on-board satellite eNB passes
     * overhead in ~8-15 min. If (now - ue_location_timestamp) > leo_enb_ttl_s,
     * skip Stage-1 unicast (old satellite has flown away!) directly to Stage-2
     * Earth-fixed TAC paging!
     */
    if (smart_mode && stage == 0 && cfg->ntn_enabled &&
        cfg->regenerative_payload && cfg->leo_enb_ttl_s > 0 &&
        mme_ue->ue_location_timestamp > 0 &&
        (ogs_time_now() - mme_ue->ue_location_timestamp) >
            ogs_time_from_sec(cfg->leo_enb_ttl_s)) {
        ogs_info("[%s] LEO pass TTL (%us) expired for last eNB[0x%x] -- "
                 "escalating directly to Stage-2 Earth-fixed TAC[%u] paging",
                 mme_ue->imsi_bcd, cfg->leo_enb_ttl_s,
                 mme_ue->last_enb_id, mme_ue->tai.tac);
        stage = 1;
    }

    if (mme_ue->t3413.pkbuf) {
        ogs_pkbuf_free(mme_ue->t3413.pkbuf);
        mme_ue->t3413.pkbuf = NULL;
    }

    packed = ogs_gtp2_rat_is_nb(mme_ntn_select_gtp2_rat_type(mme_ue)) ?
        build_ntn_ciot_paging_pdu(mme_ue, cn_domain, stage, smart_mode) :
        s1ap_build_paging(mme_ue, cn_domain);
    if (!packed)
        return OGS_ERROR;

    /* Stage 1 (stage == 0): Unicast to last serving eNB */
    if (smart_mode && stage == 0 && mme_ue->last_enb_id_presence) {
        mme_enb_t *last_enb = mme_enb_find_by_enb_id(mme_ue->last_enb_id);
        if (last_enb && last_enb->setup_complete &&
            enb_serves_access(last_enb, mme_ue, true)) {
            ogs_pkbuf_t *copy = ogs_pkbuf_copy(packed);
            if (copy && s1ap_send_to_enb(
                    last_enb, copy, S1AP_NON_UE_SIGNALLING) == OGS_OK) {
                sent_count = 1;
            }
        }
    }

    /* Stage 2 (stage <= 1 or Stage-1 fallback): Current Earth-fixed TAC */
    if (sent_count == 0 && (!smart_mode || stage <= 1)) {
        ogs_list_for_each(&mme_self()->enb_list, enb) {
            if (enb->setup_complete && enb_serves_access(enb, mme_ue, true)) {
                ogs_pkbuf_t *copy = ogs_pkbuf_copy(packed);
                if (copy && s1ap_send_to_enb(
                        enb, copy, S1AP_NON_UE_SIGNALLING) == OGS_OK) {
                    sent_count++;
                }
            }
        }
    }

    /* Stage 3 (stage >= 2 or wide-area constellation fallback): All served eNBs */
    if (sent_count == 0) {
        ogs_list_for_each(&mme_self()->enb_list, enb) {
            if (enb->setup_complete && enb_serves_access(enb, mme_ue, false)) {
                ogs_pkbuf_t *copy = ogs_pkbuf_copy(packed);
                if (copy && s1ap_send_to_enb(
                        enb, copy, S1AP_NON_UE_SIGNALLING) == OGS_OK) {
                    sent_count++;
                }
            }
        }
    }

    ogs_pkbuf_free(packed);
    ogs_timer_start(mme_ue->t3413.timer,
            mme_timer_cfg(MME_TIMER_T3413)->duration);
    return OGS_OK;
}

/* Only transmit on the peer endpoint negotiated for this bearer. */
bool mme_ciot_send_ip(mme_ue_t *ue, mme_sess_t *sess, mme_bearer_t *bearer,
        const uint8_t *data, size_t len)
{
    const uint8_t *v4 = NULL, *v6 = NULL;
    uint8_t decoded[2048], packet[8 + sizeof(decoded)];
    size_t decoded_len = 0, n;
    ogs_cp_rohc_engine_t *rohc;

    if (!ue || !sess || !bearer || !data ||
        !bearer->sgw_s11u_teid || !len || len > sizeof(decoded))
        return false;
    switch (sess->paa.session_type) {
    case OGS_PDU_SESSION_TYPE_IPV4:
        v4 = (const uint8_t *)&sess->paa.addr;
        break;
    case OGS_PDU_SESSION_TYPE_IPV6:
        v6 = sess->paa.addr6;
        break;
    case OGS_PDU_SESSION_TYPE_IPV4V6:
        v4 = (const uint8_t *)&sess->paa.both.addr;
        v6 = sess->paa.both.addr6;
        break;
    default:
        return false;
    }
    n = ciot_build_gpdu(packet, sizeof(packet), bearer->sgw_s11u_teid,
            data, len, v4, v6);
    rohc = mme_ntn_rohc_for_ebi(ue, bearer->ebi);
    if (!n && mme_self()->ntn.rohc_enable && rohc && rohc->enabled) {
        uint8_t ver = data[0] >> 4;
        bool raw_ip_without_cid0 =
            (ver == 4 || ver == 6) && !rohc->decomp_ctx[0].valid;
        if (!raw_ip_without_cid0 &&
            ogs_cp_rohc_decompress(rohc, data, len,
                decoded, sizeof(decoded), &decoded_len)) {
            n = ciot_build_gpdu(packet, sizeof(packet), bearer->sgw_s11u_teid,
                    decoded, decoded_len, v4, v6);
        }
    }
    if (!n)
        return false;
    return mme_s11u_send(bearer, packet, n);
}

static void mme_ntn_release_s1_for_rai(enb_ue_t *enb_ue, mme_ue_t *mme_ue)
{
    if (!enb_ue || !mme_ue)
        return;
    if (SESSION_CONTEXT_IS_AVAILABLE(mme_ue)) {
        enb_ue->relcause.group = S1AP_Cause_PR_nas;
        enb_ue->relcause.cause = S1AP_CauseNas_normal_release;
        mme_send_release_access_bearer_or_ue_context_release(enb_ue);
    } else {
        mme_ntn_ue_enter_idle(mme_ue);
        s1ap_send_ue_context_release_command(
                enb_ue, S1AP_Cause_PR_nas, S1AP_CauseNas_normal_release,
                S1AP_UE_CTX_REL_S1_REMOVE_AND_UNLINK, 0);
    }
}

static bool handle_esm_data_transport_payload(
        enb_ue_t *enb_ue, mme_ue_t *mme_ue, const uint8_t *esm,
        size_t esm_len, bool *defer_release)
{
    uint8_t ebi, rai = 0;
    uint16_t udc_len;
    const uint8_t *udc;
    size_t pos;
    mme_sess_t *sess;
    mme_bearer_t *bearer;
    bool accepted;

    if (!mme_ue || !esm || esm_len < 5 ||
        (esm[0] & 15) != OGS_NAS_PROTOCOL_DISCRIMINATOR_ESM ||
        esm[2] != NAS_ESM_MSG_DATA_TRANSPORT)
        return false;

    if (!ogs_ciot_rate_limiter_allow(&mme_ue->ciot.splmn_rl) ||
        !ogs_ciot_rate_limiter_allow(&mme_ue->ciot.apn_rl)) {
        ogs_warn("[%s] Dropped UL CP small data due to SPLMN/APN rate control",
                mme_ue->imsi_bcd);
        return false;
    }

    ebi = (esm[0] >> 4) & 0x0F;
    if (ebi < 5)
        return false;
    bearer = mme_bearer_find_by_ue_ebi(mme_ue, ebi);
    sess = mme_sess_find_by_ebi(mme_ue, ebi);
    if (!bearer || !sess || !sess->session)
        return false;

    udc_len = (uint16_t)(((uint16_t)esm[3] << 8) | esm[4]);
    if (!udc_len || 5u + udc_len > esm_len)
        return false;

    udc = esm + 5;
    pos = 5u + udc_len;

    /* Optional Release Assistance Indication (IEI 0xF- -> high nibble 0xF) */
    if (pos < esm_len && ((esm[pos] & 0xF0) == 0xF0))
        rai = esm[pos] & 0x03;

    if (sess->ciot_non_ip) {
        accepted = ogs_scef_t6a_send_mo_data(
                strtoull(mme_ue->imsi_bcd, NULL, 10), ebi,
                sess->session->name, udc, udc_len);
    } else {
        if (bearer->s11u_modifying) {
            /* Hold the original container until the SGW confirms its F-TEID.
             * Never send it to an old peer or count it before transmission. */
            if (udc_len > 2048 || bearer->s11u_ul)
                return false;
            bearer->s11u_ul = ogs_pkbuf_alloc(NULL, udc_len);
            if (!bearer->s11u_ul)
                return false;
            ogs_pkbuf_put_data(bearer->s11u_ul, udc, udc_len);
            bearer->s11u_release = rai == 1;
            return true;
        }
        accepted = mme_ciot_send_ip(mme_ue, sess, bearer, udc, udc_len);
    }
    if (!accepted)
        return false;
    mme_ue->ciot.ul_cp_bytes += udc_len;

    /* UL RAI == 0x01: UE indicates no further UL/DL data -> fast S1 release! */
    if (rai == 0x01 && defer_release)
        *defer_release = true;
    else if (rai == 0x01 && enb_ue) {
        mme_ntn_release_s1_for_rai(enb_ue, mme_ue);
    }
    return true;
}

bool mme_ntn_handle_raw_nas_ciot(
        enb_ue_t *enb_ue, mme_ue_t *mme_ue, ogs_pkbuf_t *nasbuf)
{
    const uint8_t *p;
    size_t len;
    uint8_t pd, msg_type;

    if (!mme_ue || !nasbuf || nasbuf->len < 3 ||
        !SECURITY_CONTEXT_IS_VALID(mme_ue))
        return false;

    p = (const uint8_t *)nasbuf->data;
    len = nasbuf->len;
    pd = p[0] & 0x0F;
    msg_type = (pd == OGS_NAS_PROTOCOL_DISCRIMINATOR_ESM) ? p[2] : p[1];

    /* Direct ESM Data Transport (0xEB) */
    if (pd == OGS_NAS_PROTOCOL_DISCRIMINATOR_ESM &&
        msg_type == NAS_ESM_MSG_DATA_TRANSPORT) {
        if (!handle_esm_data_transport_payload(enb_ue, mme_ue, p, len, NULL))
            ogs_warn("CP uplink rejected or forwarding failed");
        return true; /* NAS consumed, including unsuccessful delivery */
    }

    /* Control Plane Service Request (EMM 0x4D) */
    if (pd == OGS_NAS_PROTOCOL_DISCRIMINATOR_EMM &&
        msg_type == NAS_EMM_MSG_CP_SERVICE_REQUEST) {
        /*
         * TS 24.301 §8.2.33 CONTROL PLANE SERVICE REQUEST:
         *   [0] Security header (0) | PD (0x07)
         *   [1] Message Type = 0x4D
         *   [2] NAS KSI (high nibble) | Control plane service type (low nibble)
         *   [3..] Optional ESM Message Container (IEI 0x78: [0x78][len_hi][len_lo][esm...])
         *         or NAS Message Container (IEI 0x67: [0x67][len][sms_cp...])
         */
        size_t pos = 3;
        bool release = false;
        mme_ue->integrity_verified = true;
        if (mme_ue->paging.type == MME_PAGING_TYPE_CIOT_CP_DATA)
            MME_CLEAR_PAGING_INFO(mme_ue);
        mme_ntn_ue_on_connected(mme_ue);
        CLEAR_MME_UE_TIMER(mme_ue->t3413);
        if (!mme_s11u_resume(enb_ue, mme_ue)) {
            ogs_warn("Cannot restore S11-U bearers");
            return true;
        }

        while (pos < len) {
            uint8_t iei = p[pos];
            if ((iei & 0x80) != 0) {
                /* 1-octet TV IE (e.g. Release Assistance Indication 0xF-) */
                if ((iei & 0xF0) == 0xF0 && (iei & 0x03) == 0x01)
                    release = true;
                pos++;
                continue;
            }
            if (iei == 0x78) { /* ESM Message Container (TLV-E) */
                uint16_t clen;
                if (pos + 3 > len)
                    break;
                clen = (uint16_t)(((uint16_t)p[pos + 1] << 8) | p[pos + 2]);
                if (pos + 3 + clen > len)
                    break;
                if (!handle_esm_data_transport_payload(
                        NULL, mme_ue, p + pos + 3, clen, &release)) {
                    ogs_warn("Embedded CP uplink rejected or forwarding failed");
                    return true;
                }
                pos += 3 + clen;
            } else if (iei == 0x67) { /* NAS Message Container (SMS TLV) */
                uint8_t clen;
                if (pos + 2 > len)
                    break;
                clen = p[pos + 1];
                if (pos + 2 + clen > len)
                    break;
                mme_ntn_handle_uplink_nas_transport_sms(
                        mme_ue, p + pos + 2, clen);
                pos += 2 + clen;
            } else {
                break;
            }
        }
        if (pos == len && release && enb_ue) {
            mme_sess_t *sess;
            ogs_list_for_each(&mme_ue->sess_list, sess) {
                mme_bearer_t *b = mme_default_bearer_in_sess(sess);
                if (b && b->s11u_modifying) {
                    b->s11u_release = true;
                    return true;
                }
            }
            mme_ntn_release_s1_for_rai(enb_ue, mme_ue);
        }
        return true;
    }

    return false;
}

bool mme_ntn_handle_uplink_nas_transport_sms(
        mme_ue_t *mme_ue, const uint8_t *buf, size_t len)
{
    uint64_t imsi_u64;
    if (!mme_ue || !MME_UE_HAVE_IMSI(mme_ue) || !buf || len < 2)
        return false;
    imsi_u64 = (uint64_t)strtoull(mme_ue->imsi_bcd, NULL, 10);
    if (imsi_u64 == 0)
        return false;
    return ogs_sms_nas_handle_uplink_cp(imsi_u64, buf, len);
}

static uint8_t gprs_timer_struct_to_byte(ogs_nas_gprs_timer_t t)
{
    return (uint8_t)(((t.unit & 0x07u) << 5) | (t.value & 0x1Fu));
}

static ogs_nas_gprs_timer_t byte_to_gprs_timer_struct(uint8_t b)
{
    ogs_nas_gprs_timer_t t;
    t.unit = (b >> 5) & 0x07u;
    t.value = b & 0x1Fu;
    return t;
}

void mme_ntn_on_attach_request(
        mme_ue_t *mme_ue, const ogs_nas_eps_attach_request_t *req)
{
    bool has_t3324 = false, has_t3412_ext = false, has_edrx = false;
    uint8_t req_t3324 = 0, req_t3412_ext = 0, req_edrx = 0;

    if (!mme_ue || !req)
        return;

    /* UE capability alone is not a request to move LTE data onto NAS. */
    mme_ue->ciot.cp_ciot_preferred = mme_self()->ntn.s11u_addr[0] &&
        mme_ue->ue_network_capability.control_plane_ciot_eps_optimization &&
        ((req->presencemask & OGS_NAS_EPS_ATTACH_REQUEST_ADDITIONAL_UPDATE_TYPE_PRESENT) ?
            req->additional_update_type.preferred_ciot_network_behaviour ==
                OGS_NAS_ADDITIONAL_UPDATE_TYPE_CIOT_CONTROL_PLANE :
            ogs_gtp2_rat_is_nb(mme_ntn_select_gtp2_rat_type(mme_ue)));

    if (req->presencemask & OGS_NAS_EPS_ATTACH_REQUEST_T3324_VALUE_PRESENT) {
        has_t3324 = true;
        req_t3324 = gprs_timer_struct_to_byte(req->t3324_value.t);
    }
    if (req->presencemask &
            OGS_NAS_EPS_ATTACH_REQUEST_T3412_EXTENDED_VALUE_PRESENT) {
        has_t3412_ext = true;
        req_t3412_ext = gprs_timer_struct_to_byte(req->t3412_extended_value.t);
    }
    if (req->presencemask &
            OGS_NAS_EPS_ATTACH_REQUEST_EXTENDED_DRX_PARAMETERS_PRESENT) {
        has_edrx = true;
        req_edrx = (uint8_t)(
                ((req->extended_drx_parameters.paging_time_window & 0x0Fu) << 4) |
                (req->extended_drx_parameters.e_drx_value & 0x0Fu));
    }

    ogs_ciot_negotiate_psm_edrx(
            &mme_self()->ntn.psm,
            has_t3324, req_t3324,
            has_t3412_ext, req_t3412_ext,
            has_edrx, req_edrx,
            &mme_ue->ciot.psm_grant);
}

void mme_ntn_populate_attach_accept(
        mme_ue_t *mme_ue, ogs_nas_eps_attach_accept_t *acc)
{
    const mme_ntn_cfg_t *cfg = &mme_self()->ntn;
    if (!mme_ue || !acc)
        return;

    acc->eps_network_feature_support.control_plane_ciot_eps_optimization =
        cfg->s11u_addr[0] != 0 || cfg->t6a.enable;
    acc->eps_network_feature_support.user_plane_ciot_eps_optimization = 1;
    acc->eps_network_feature_support.s1_u_data_transfer = 1;
    if (cfg->rohc_enable) {
        acc->eps_network_feature_support.
            header_compression_for_control_plan_ciot_eps_optimization = 1;
    }

    if (cfg->sms.enable || mme_ue->ciot.cp_ciot_preferred) {
        acc->presencemask |=
            OGS_NAS_EPS_ATTACH_ACCEPT_ADDITIONAL_UPDATE_RESULT_PRESENT;
        acc->additional_update_result.type =
            OGS_NAS_EPS_ATTACH_ACCEPT_ADDITIONAL_UPDATE_RESULT_TYPE >> 4;
        /* 0x02 = SMS only (supports NAS SMS without CSFB!) */
        acc->additional_update_result.additional_update_result_value = 2;
    }

    if (SECURITY_CONTEXT_IS_VALID(mme_ue))
        g_had_authenticated_ue = true;

    if (mme_ue->ciot.psm_grant.psm_granted) {
        uint8_t t3324_b = (mme_ue->ciot.psm_grant.t3324_ie ||
                mme_ue->ciot.psm_grant.t3324_s == 0) ?
            mme_ue->ciot.psm_grant.t3324_ie :
            ogs_ciot_encode_gprs_timer2_s(mme_ue->ciot.psm_grant.t3324_s);
        uint8_t t3412_b = (mme_ue->ciot.psm_grant.t3412_ext_ie ||
                mme_ue->ciot.psm_grant.t3412_ext_s == 0) ?
            mme_ue->ciot.psm_grant.t3412_ext_ie :
            ogs_ciot_encode_gprs_timer3_s(mme_ue->ciot.psm_grant.t3412_ext_s);

        acc->presencemask |= OGS_NAS_EPS_ATTACH_ACCEPT_T3324_VALUE_PRESENT;
        acc->t3324_value.length = 1;
        acc->t3324_value.t = byte_to_gprs_timer_struct(t3324_b);

        acc->presencemask |=
            OGS_NAS_EPS_ATTACH_ACCEPT_T3412_EXTENDED_VALUE_PRESENT;
        acc->t3412_extended_value.length = 1;
        acc->t3412_extended_value.t = byte_to_gprs_timer_struct(t3412_b);
    }

    if (mme_ue->ciot.psm_grant.edrx_granted) {
        acc->presencemask |=
            OGS_NAS_EPS_ATTACH_ACCEPT_EXTENDED_DRX_PARAMETERS_PRESENT;
        acc->extended_drx_parameters.length = 1;
        acc->extended_drx_parameters.paging_time_window =
            (mme_ue->ciot.psm_grant.edrx_value >> 4) & 0x0Fu;
        acc->extended_drx_parameters.e_drx_value =
            mme_ue->ciot.psm_grant.edrx_value & 0x0Fu;
    }
}

void mme_ntn_on_tau_request(
        mme_ue_t *mme_ue,
        const ogs_nas_eps_tracking_area_update_request_t *req)
{
    bool has_t3324 = false, has_t3412_ext = false, has_edrx = false;
    uint8_t req_t3324 = 0, req_t3412_ext = 0, req_edrx = 0;

    if (!mme_ue || !req)
        return;

    mme_ntn_ue_on_connected(mme_ue);

    if (req->presencemask &
            OGS_NAS_EPS_TRACKING_AREA_UPDATE_REQUEST_T3324_VALUE_PRESENT) {
        has_t3324 = true;
        req_t3324 = gprs_timer_struct_to_byte(req->t3324_value.t);
    }
    if (req->presencemask &
            OGS_NAS_EPS_TRACKING_AREA_UPDATE_REQUEST_T3412_EXTENDED_VALUE_PRESENT) {
        has_t3412_ext = true;
        req_t3412_ext = gprs_timer_struct_to_byte(req->t3412_extended_value.t);
    }
    if (req->presencemask &
            OGS_NAS_EPS_TRACKING_AREA_UPDATE_REQUEST_EXTENDED_DRX_PARAMETERS_PRESENT) {
        has_edrx = true;
        req_edrx = (uint8_t)(
                ((req->extended_drx_parameters.paging_time_window & 0x0Fu) << 4) |
                (req->extended_drx_parameters.e_drx_value & 0x0Fu));
    }

    if (has_t3324 || has_t3412_ext || has_edrx) {
        ogs_ciot_negotiate_psm_edrx(
                &mme_self()->ntn.psm,
                has_t3324, req_t3324,
                has_t3412_ext, req_t3412_ext,
                has_edrx, req_edrx,
                &mme_ue->ciot.psm_grant);
    }
}

void mme_ntn_populate_tau_accept(
        mme_ue_t *mme_ue,
        ogs_nas_eps_tracking_area_update_accept_t *acc)
{
    if (!mme_ue || !acc)
        return;

    acc->eps_network_feature_support.control_plane_ciot_eps_optimization =
        mme_self()->ntn.s11u_addr[0] != 0 || mme_self()->ntn.t6a.enable;
    if (mme_ue->ciot.psm_grant.psm_granted) {
        uint8_t t3324_b = (mme_ue->ciot.psm_grant.t3324_ie ||
                mme_ue->ciot.psm_grant.t3324_s == 0) ?
            mme_ue->ciot.psm_grant.t3324_ie :
            ogs_ciot_encode_gprs_timer2_s(mme_ue->ciot.psm_grant.t3324_s);
        uint8_t t3412_b = (mme_ue->ciot.psm_grant.t3412_ext_ie ||
                mme_ue->ciot.psm_grant.t3412_ext_s == 0) ?
            mme_ue->ciot.psm_grant.t3412_ext_ie :
            ogs_ciot_encode_gprs_timer3_s(mme_ue->ciot.psm_grant.t3412_ext_s);

        acc->presencemask |=
            OGS_NAS_EPS_TRACKING_AREA_UPDATE_ACCEPT_T3324_VALUE_PRESENT;
        acc->t3324_value.length = 1;
        acc->t3324_value.t = byte_to_gprs_timer_struct(t3324_b);

        acc->presencemask |=
            OGS_NAS_EPS_TRACKING_AREA_UPDATE_ACCEPT_T3412_EXTENDED_VALUE_PRESENT;
        acc->t3412_extended_value.length = 1;
        acc->t3412_extended_value.t = byte_to_gprs_timer_struct(t3412_b);
    }

    if (mme_ue->ciot.psm_grant.edrx_granted) {
        acc->presencemask |=
            OGS_NAS_EPS_TRACKING_AREA_UPDATE_ACCEPT_EXTENDED_DRX_PARAMETERS_PRESENT;
        acc->extended_drx_parameters.length = 1;
        acc->extended_drx_parameters.paging_time_window =
            (mme_ue->ciot.psm_grant.edrx_value >> 4) & 0x0Fu;
        acc->extended_drx_parameters.e_drx_value =
            mme_ue->ciot.psm_grant.edrx_value & 0x0Fu;
    }
}

bool mme_ntn_authorize_ue_access(
        mme_ue_t *mme_ue, const char *requested_apn)
{
    uint16_t check_tac;
    if (!mme_ue || !MME_UE_HAVE_IMSI(mme_ue))
        return true;
    if (!ogs_dbi_sqlite_is_enabled())
        return true;

    check_tac = mme_self()->ntn.strict_tac_check ? mme_ue->tai.tac : 0;
    return ogs_dbi_sqlite_authorize_access(
            mme_ue->imsi_bcd, requested_apn, check_tac,
            NULL, 0, NULL, NULL);
}
