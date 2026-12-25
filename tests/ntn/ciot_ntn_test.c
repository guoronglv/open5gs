/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * Self-Contained C Unit & Integration Verification Suite for Open5GS-NTN:
 *   1. AES-256-CTR + HMAC-SHA256 `enc1:` Secretbox compatibility with Web NMS
 *   2. Zero-MongoDB Encrypted SQLite DBI (4G HSS + 5G UDR + IMS Cx + .sqn WAL)
 *   3. Control-Plane RoHC (RFC 3095 IR / UO-0 / UOR-2 IPv4+UDP round-trip)
 *   4. SPLMN & APN Rate Control + PCO encoding
 *   5. SCEF T6a NIDD framing + Spaceborne LEO Orbit Store-and-Forward queue
 *   6. Satellite SMS over NAS (GSM 7-bit & UTF-8/UCS-2 Chinese) <-> Kamailio
 *      IMS RFC 3428 SIP MESSAGE Ocean-Island Cross-Generation Gateway
 *   7. CRC32-verified Atomic UE Context Warm-Restart Snapshot + PSM/eDRX Timers
 */

#include "ogs-core.h"
#include "ogs-crypt.h"
#include "ogs-dbi.h"
#include "ogs-ciot.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>

#define NTN_ASSERT(cond) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1); \
        } \
    } while (0)

static uint64_t g_last_mt_sms_imsi = 0;
static uint8_t g_last_mt_sms_pdu[300];
static size_t g_last_mt_sms_len = 0;

static bool mock_sms_send_cp_cb(
        uint64_t to_imsi, const uint8_t *cp_pdu, size_t cp_len, void *user_data)
{
    (void)user_data;
    g_last_mt_sms_imsi = to_imsi;
    if (cp_pdu && cp_len <= sizeof(g_last_mt_sms_pdu)) {
        memcpy(g_last_mt_sms_pdu, cp_pdu, cp_len);
        g_last_mt_sms_len = cp_len;
    }
    return true;
}

static void test_secretbox_and_sqlite_dbi(void)
{
    uint8_t master[32];
    char enc_buf[256], dec_buf[128];
    bool was_enc = false;
    const char *db_path = "/tmp/open5gs_ntn_unit_test.db";
    ogs_dbi_sqlite_sub_spec_t sub;
    ogs_dbi_auth_info_t auth;
    ogs_ims_data_t ims;
    ogs_subscription_data_t sub_5g;
    ogs_session_data_t sess;
    ogs_s_nssai_t s_nssai;
    ogs_dbi_eir_record_t eir;
    sqlite3 *raw = NULL;
    bool found_iot = false;
    int i;

    memset(master, 0x11, sizeof(master));
    NTN_ASSERT(ogs_dbi_secretbox_encrypt(
            master, "00112233445566778899aabbccddeeff",
            enc_buf, sizeof(enc_buf)));
    NTN_ASSERT(strncmp(enc_buf, "enc1:", 5) == 0);
    NTN_ASSERT(ogs_dbi_secretbox_decrypt(
            master, enc_buf, dec_buf, sizeof(dec_buf), &was_enc));
    NTN_ASSERT(was_enc == true);
    NTN_ASSERT(strcmp(dec_buf, "00112233445566778899aabbccddeeff") == 0);

    (void)remove(db_path);
    NTN_ASSERT(ogs_dbi_sqlite_init(db_path) == OGS_OK);

    memset(&sub, 0, sizeof(sub));
    ogs_cpystrn(sub.name, "LEO-Phone-01", sizeof(sub.name));
    ogs_cpystrn(sub.auth, "mil", sizeof(sub.auth));
    ogs_cpystrn(sub.imsi, "901700000000001", sizeof(sub.imsi));
    ogs_cpystrn(sub.msisdn, "8613900000001", sizeof(sub.msisdn));
    ogs_cpystrn(sub.key_hex, "00112233445566778899aabbccddeeff",
            sizeof(sub.key_hex));
    ogs_cpystrn(sub.op_type, "opc", sizeof(sub.op_type));
    ogs_cpystrn(sub.op_hex, "63bfa50ee6523365ff14c1f45f88737d",
            sizeof(sub.op_hex));
    ogs_cpystrn(sub.amf_hex, "8000", sizeof(sub.amf_hex));
    ogs_cpystrn(sub.sqn_hex, "000000000020", sizeof(sub.sqn_hex));
    sub.qci = 9;
    ogs_cpystrn(sub.ip_alloc, "dynamic", sizeof(sub.ip_alloc));
    ogs_cpystrn(sub.allowed_apns, "ims;internet;iot", sizeof(sub.allowed_apns));
    ogs_cpystrn(sub.allowed_tacs, "7;301;302", sizeof(sub.allowed_tacs));
    sub.ambr_ul_kbps = 512;
    sub.ambr_dl_kbps = 1024;
    sub.slice_sst = 1;
    ogs_cpystrn(sub.slice_sd, "010203", sizeof(sub.slice_sd));
    sub.enabled = true;

    NTN_ASSERT(ogs_dbi_sqlite_upsert_subscriber(&sub, true, NULL, 0) == OGS_OK);
    NTN_ASSERT(ogs_dbi_sqlite_auth_info("imsi-901700000000001", &auth) == OGS_OK);
    NTN_ASSERT(ogs_dbi_sqlite_increment_sqn("901700000000001") == OGS_OK);
    NTN_ASSERT(ogs_dbi_sqlite_ims_data("901700000000001", &ims) == OGS_OK);
    NTN_ASSERT(ogs_dbi_sqlite_subscription_data(
            "imsi-901700000000001", &sub_5g) == OGS_OK);
    NTN_ASSERT(sub_5g.num_of_slice == 1);
    NTN_ASSERT(sub_5g.slice[0].s_nssai.sst == 1);
    NTN_ASSERT(sub_5g.slice[0].s_nssai.sd.v ==
            ogs_s_nssai_sd_from_string("010203").v);

    memset(&s_nssai, 0, sizeof(s_nssai));
    s_nssai.sst = 1;
    s_nssai.sd = ogs_s_nssai_sd_from_string("010203");
    memset(&sess, 0, sizeof(sess));
    NTN_ASSERT(ogs_dbi_sqlite_session_data(
            "imsi-901700000000001", &s_nssai, "internet", &sess) == OGS_OK);
    OGS_SESSION_DATA_FREE(&sess);

    s_nssai.sd = ogs_s_nssai_sd_from_string("aabbcc");
    memset(&sess, 0, sizeof(sess));
    NTN_ASSERT(ogs_dbi_sqlite_session_data(
            "imsi-901700000000001", &s_nssai, "internet", &sess) == OGS_ERROR);

    s_nssai.sst = 2;
    s_nssai.sd = ogs_s_nssai_sd_from_string("010203");
    memset(&sess, 0, sizeof(sess));
    NTN_ASSERT(ogs_dbi_sqlite_session_data(
            "imsi-901700000000001", &s_nssai, "internet", &sess) == OGS_ERROR);

    NTN_ASSERT(ogs_dbi_sqlite_update_imeisv(
            "imsi-901700000000001", "1234567890123456") == OGS_OK);
    NTN_ASSERT(ogs_dbi_sqlite_update_mme(
            "imsi-901700000000001", "mme.local", "epc.local", false) == OGS_OK);
    ogs_subscription_data_free(&sub_5g);
    memset(&sub_5g, 0, sizeof(sub_5g));
    NTN_ASSERT(ogs_dbi_sqlite_subscription_data(
            "imsi-901700000000001", &sub_5g) == OGS_OK);
    NTN_ASSERT(sub_5g.mme_host && strcmp(sub_5g.mme_host, "mme.local") == 0);
    NTN_ASSERT(sub_5g.mme_realm && strcmp(sub_5g.mme_realm, "epc.local") == 0);
    NTN_ASSERT(sub_5g.purge_flag == false);

    NTN_ASSERT(ogs_dbi_sqlite_update_mme(
            "imsi-901700000000001", "mme.local", "epc.local", true) == OGS_OK);
    ogs_subscription_data_free(&sub_5g);
    memset(&sub_5g, 0, sizeof(sub_5g));
    NTN_ASSERT(ogs_dbi_sqlite_subscription_data(
            "imsi-901700000000001", &sub_5g) == OGS_OK);
    NTN_ASSERT(sub_5g.purge_flag == true);

    /* NMS-style upsert must keep runtime IMEISV / MME location */
    ogs_cpystrn(sub.name, "LEO-Phone-01b", sizeof(sub.name));
    NTN_ASSERT(ogs_dbi_sqlite_upsert_subscriber(&sub, false, NULL, 0) == OGS_OK);
    ogs_subscription_data_free(&sub_5g);
    memset(&sub_5g, 0, sizeof(sub_5g));
    NTN_ASSERT(ogs_dbi_sqlite_subscription_data(
            "imsi-901700000000001", &sub_5g) == OGS_OK);
    NTN_ASSERT(sub_5g.mme_host && strcmp(sub_5g.mme_host, "mme.local") == 0);
    NTN_ASSERT(sub_5g.purge_flag == true);
    ogs_subscription_data_free(&sub_5g);

    NTN_ASSERT(sqlite3_open(db_path, &raw) == SQLITE_OK);
    NTN_ASSERT(sqlite3_exec(raw,
            "INSERT INTO eir(pei,supi,status) VALUES("
            "'imeisv-1234567890123456','imsi-901700000000001','WHITELISTED');",
            NULL, NULL, NULL) == SQLITE_OK);
    sqlite3_close(raw);
    memset(&eir, 0, sizeof(eir));
    NTN_ASSERT(ogs_dbi_sqlite_eir_check_equipment(
            "imsi-901700000000001", "imeisv-1234567890123456", &eir) == OGS_OK);
    NTN_ASSERT(eir.status == OGS_DBI_EIR_STATUS_WHITELISTED);
    ogs_dbi_eir_record_free(&eir);

    /* Policy check: TAC 301 + APN 'ims' allowed; TAC 999 rejected */
    NTN_ASSERT(ogs_dbi_sqlite_authorize_access(
            "901700000000001", "ims", 301, NULL, 0, NULL, NULL) == true);
    NTN_ASSERT(ogs_dbi_sqlite_authorize_access(
            "901700000000001", "ims", 999, NULL, 0, NULL, NULL) == false);
    NTN_ASSERT(ogs_dbi_sqlite_resolve_dest_imsi("8613900000001") ==
            901700000000001ULL);

    /* Wildcard subscriber advertises the IoT APN used by NB-IoT templates */
    ogs_cpystrn(sub.imsi, "901700000000002", sizeof(sub.imsi));
    ogs_cpystrn(sub.allowed_apns, "*", sizeof(sub.allowed_apns));
    ogs_cpystrn(sub.slice_sd, "", sizeof(sub.slice_sd));
    NTN_ASSERT(ogs_dbi_sqlite_upsert_subscriber(&sub, true, NULL, 0) == OGS_OK);
    memset(&sub_5g, 0, sizeof(sub_5g));
    NTN_ASSERT(ogs_dbi_sqlite_subscription_data(
            "imsi-901700000000002", &sub_5g) == OGS_OK);
    for (i = 0; i < sub_5g.slice[0].num_of_session; i++) {
        if (sub_5g.slice[0].session[i].name &&
                strcmp(sub_5g.slice[0].session[i].name, "iot") == 0)
            found_iot = true;
    }
    NTN_ASSERT(found_iot);
    ogs_subscription_data_free(&sub_5g);

    /* Multi-slice, per-DNN QoS/PCC and IMS IFC child tables */
    NTN_ASSERT(sqlite3_open(db_path, &raw) == SQLITE_OK);
    NTN_ASSERT(sqlite3_exec(raw,
            "INSERT INTO subscriber_slices(imsi,sst,sd,is_default) VALUES"
            "('901700000000001',1,'010203',1),"
            "('901700000000001',2,'aabbcc',0);"
            "INSERT INTO subscriber_sessions("
            "imsi,sst,sd,dnn,qci,arp_priority,ambr_ul_kbps,ambr_dl_kbps) VALUES"
            "('901700000000001',1,'010203','internet',8,8,256,512),"
            "('901700000000001',2,'aabbcc','iot',9,8,64,128);"
            "INSERT INTO subscriber_pcc_rules("
            "imsi,sst,sd,dnn,rule_id,qci,precedence,flow) VALUES"
            "('901700000000001',1,'010203','internet','allow-web',8,10,"
            "'permit out ip from any to assigned');"
            "INSERT INTO subscriber_ifc("
            "imsi,priority,server_name,default_handling,method) VALUES"
            "('901700000000001',10,'sip:as.ims.example:6060',0,'INVITE');",
            NULL, NULL, NULL) == SQLITE_OK);
    sqlite3_close(raw);
    NTN_ASSERT(ogs_dbi_sqlite_sync(true) == OGS_OK);

    memset(&sub_5g, 0, sizeof(sub_5g));
    NTN_ASSERT(ogs_dbi_sqlite_subscription_data(
            "imsi-901700000000001", &sub_5g) == OGS_OK);
    NTN_ASSERT(sub_5g.num_of_slice == 2);
    NTN_ASSERT(sub_5g.slice[0].s_nssai.sst == 1);
    NTN_ASSERT(sub_5g.slice[0].num_of_session == 1);
    NTN_ASSERT(sub_5g.slice[0].session[0].name &&
            strcmp(sub_5g.slice[0].session[0].name, "internet") == 0);
    NTN_ASSERT(sub_5g.slice[0].session[0].qos.index == 8);
    NTN_ASSERT(sub_5g.slice[1].s_nssai.sst == 2);
    NTN_ASSERT(sub_5g.slice[1].s_nssai.sd.v ==
            ogs_s_nssai_sd_from_string("aabbcc").v);
    ogs_subscription_data_free(&sub_5g);

    memset(&s_nssai, 0, sizeof(s_nssai));
    s_nssai.sst = 2;
    s_nssai.sd = ogs_s_nssai_sd_from_string("aabbcc");
    memset(&sess, 0, sizeof(sess));
    NTN_ASSERT(ogs_dbi_sqlite_session_data(
            "imsi-901700000000001", &s_nssai, "iot", &sess) == OGS_OK);
    NTN_ASSERT(sess.session.qos.index == 9);
    OGS_SESSION_DATA_FREE(&sess);

    s_nssai.sst = 1;
    s_nssai.sd = ogs_s_nssai_sd_from_string("010203");
    memset(&sess, 0, sizeof(sess));
    NTN_ASSERT(ogs_dbi_sqlite_session_data(
            "imsi-901700000000001", &s_nssai, "internet", &sess) == OGS_OK);
    NTN_ASSERT(sess.session.qos.index == 8);
    NTN_ASSERT(sess.num_of_pcc_rule == 1);
    NTN_ASSERT(sess.pcc_rule[0].id &&
            strcmp(sess.pcc_rule[0].id, "allow-web") == 0);
    NTN_ASSERT(sess.pcc_rule[0].num_of_flow == 1);
    OGS_SESSION_DATA_FREE(&sess);

    memset(&sess, 0, sizeof(sess));
    NTN_ASSERT(ogs_dbi_sqlite_session_data(
            "imsi-901700000000001", &s_nssai, "ims", &sess) == OGS_ERROR);

    memset(&ims, 0, sizeof(ims));
    NTN_ASSERT(ogs_dbi_sqlite_ims_data("901700000000001", &ims) == OGS_OK);
    NTN_ASSERT(ims.num_of_ifc == 1);
    NTN_ASSERT(ims.ifc[0].priority == 10);
    NTN_ASSERT(ims.ifc[0].application_server.server_name &&
            strcmp(ims.ifc[0].application_server.server_name,
                    "sip:as.ims.example:6060") == 0);
    NTN_ASSERT(ims.ifc[0].trigger_point.num_of_spt == 1);
    NTN_ASSERT(ims.ifc[0].trigger_point.spt[0].method &&
            strcmp(ims.ifc[0].trigger_point.spt[0].method, "INVITE") == 0);
    ogs_ims_data_free(&ims);
}

static void test_cp_rohc_and_rate_ctrl(void)
{
    ogs_cp_rohc_engine_t tx_eng, rx_eng;
    uint8_t pkt[40], comp[128], decomp[128];
    size_t comp_len = 0, decomp_len = 0;
    uint16_t csum;
    int i;
    ogs_ciot_rate_limiter_t rl;

    ogs_cp_rohc_configure(&tx_eng, OGS_ROHC_SUPPORTED_MASK, 15);
    ogs_cp_rohc_configure(&rx_eng, OGS_ROHC_SUPPORTED_MASK, 15);

    for (i = 0; i < 4; i++) {
        memset(pkt, 0, sizeof(pkt));
        pkt[0] = 0x45;
        pkt[2] = 0x00;
        pkt[3] = 40;
        pkt[4] = 0x12;
        pkt[5] = (uint8_t)(0x30 + i);
        pkt[6] = i == 0 ? 0 : 0x40; /* DF clear, then compact profile */
        pkt[8] = 64;
        pkt[9] = 17; /* UDP */
        pkt[12] = 10; pkt[13] = 47; pkt[14] = 0; pkt[15] = 2;
        pkt[16] = 10; pkt[17] = 47; pkt[18] = 0; pkt[19] = 1;
        csum = ogs_cp_rohc_ipv4_csum(pkt);
        pkt[10] = (uint8_t)(csum >> 8);
        pkt[11] = (uint8_t)(csum & 0xFF);
        /* UDP header + 12B telemetry */
        pkt[20] = 0x16; pkt[21] = 0x33;
        pkt[22] = 0x16; pkt[23] = 0x33;
        pkt[24] = 0x00; pkt[25] = 20;
        memcpy(pkt + 28, "LEO-NB-DATA!", 12);

        NTN_ASSERT(ogs_cp_rohc_compress(
                &tx_eng, pkt, sizeof(pkt), comp, sizeof(comp), &comp_len));
        if (i >= 2) {
            /* Subsequent UO-0/UOR-2 packets compress 28B UDP/IPv4 header! */
            NTN_ASSERT(comp_len < sizeof(pkt));
        }
        NTN_ASSERT(ogs_cp_rohc_decompress(
                &rx_eng, comp, comp_len, decomp, sizeof(decomp), &decomp_len));
        NTN_ASSERT(decomp_len == sizeof(pkt));
        NTN_ASSERT(memcmp(pkt, decomp, sizeof(pkt)) == 0);
    }

    ogs_ciot_rate_limiter_configure(&rl, 2, 60);
    NTN_ASSERT(ogs_ciot_rate_limiter_allow_at(&rl, 1000) == true);
    NTN_ASSERT(ogs_ciot_rate_limiter_allow_at(&rl, 1010) == true);
    NTN_ASSERT(ogs_ciot_rate_limiter_allow_at(&rl, 1020) == false);
    NTN_ASSERT(ogs_ciot_rate_limiter_allow_at(&rl, 1061) == true);
}

static void test_scef_t6a_and_orbit_queue(void)
{
    ogs_t6a_config_t cfg;
    const uint8_t payload[] = {0xAA, 0xBB, 0xCC, 0xDD};

    memset(&cfg, 0, sizeof(cfg));
    cfg.enable = true;
    cfg.store_and_forward = true;
    cfg.max_orbit_queue = 32;

    NTN_ASSERT(ogs_scef_t6a_init(&cfg, NULL, NULL, NULL, false) == OGS_OK);
    NTN_ASSERT(ogs_scef_t6a_establish_session(901700000000001ULL, 5, "nidd"));
    /* With no peer socket open (simulating LEO feeder-link blind zone!),
     * MO NIDD telemetry must be buffered into orbit_queue! */
    NTN_ASSERT(ogs_scef_t6a_send_mo_data(
            901700000000001ULL, 5, "nidd", payload, sizeof(payload)));
    NTN_ASSERT(ogs_scef_t6a_orbit_queue_depth() == 1);
    ogs_scef_t6a_final();
}

static void test_cross_gen_sms_and_sip_bridge(void)
{
    ogs_sms_nas_cfg_t cfg;
    const char *sip_msg =
        "MESSAGE sip:901700000000001@ims.mnc070.mcc901.3gppnetwork.org SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK776asdhds\r\n"
        "From: <sip:8613900000002@ims.mnc070.mcc901.3gppnetwork.org>;tag=49394\r\n"
        "To: <sip:901700000000001@ims.mnc070.mcc901.3gppnetwork.org>\r\n"
        "Call-ID: ocean-island-01@ims\r\n"
        "CSeq: 1 MESSAGE\r\n"
        "Content-Type: text/plain; charset=UTF-8\r\n"
        "Content-Length: 18\r\n\r\n"
        "远洋孤岛呼叫";
    char sip_reply[1024];

    memset(&cfg, 0, sizeof(cfg));
    cfg.enable = true;
    NTN_ASSERT(ogs_sms_nas_init(&cfg, mock_sms_send_cp_cb, NULL, false) == OGS_OK);

    g_last_mt_sms_imsi = 0;
    g_last_mt_sms_len = 0;
    NTN_ASSERT(ogs_sms_handle_sip_message_packet(
            sip_msg, strlen(sip_msg), sip_reply, sizeof(sip_reply)));
    NTN_ASSERT(strstr(sip_reply, "202 Accepted") != NULL);
    NTN_ASSERT(g_last_mt_sms_imsi == 901700000000001ULL);
    NTN_ASSERT(g_last_mt_sms_len > 10);
    NTN_ASSERT((g_last_mt_sms_pdu[0] & 0x0F) == 0x09); /* CP-DATA SMS PD */

    ogs_sms_nas_final();
}

static void test_ue_snapshot_and_psm_timers(void)
{
    const char *snap_path = "/tmp/open5gs_ntn_ue.snap";
    ogs_ue_snapshot_rec_t rec, *loaded = NULL;
    size_t count = 0;
    ogs_psm_edrx_cfg_t pcfg;
    ogs_psm_edrx_grant_t grant;

    memset(&rec, 0, sizeof(rec));
    ogs_cpystrn(rec.imsi, "901700000000001", sizeof(rec.imsi));
    rec.m_tmsi = 0xCAFE1234u;
    rec.current_tac = 301;
    ogs_cpystrn(rec.apn, "iot", sizeof(rec.apn));

    NTN_ASSERT(ogs_ue_store_save(snap_path, &rec, 1));
    NTN_ASSERT(ogs_ue_store_load(snap_path, &loaded, &count));
    NTN_ASSERT(count == 1 && loaded != NULL);
    NTN_ASSERT(strcmp(loaded[0].imsi, "901700000000001") == 0);
    NTN_ASSERT(loaded[0].m_tmsi == 0xCAFE1234u);
    ogs_free(loaded);

    memset(&pcfg, 0, sizeof(pcfg));
    pcfg.psm_enable = true;
    pcfg.psm_max_t3324_s = 60;
    pcfg.psm_min_t3412_ext_s = 600;
    pcfg.psm_max_t3412_ext_s = 86400;
    pcfg.edrx_enable = true;
    pcfg.edrx_max_cycle_idx = 13;
    pcfg.edrx_max_ptw_idx = 15;

    ogs_ciot_negotiate_psm_edrx(
            &pcfg,
            true, ogs_ciot_encode_gprs_timer2_s(30),
            true, ogs_ciot_encode_gprs_timer3_s(3600),
            true, 0x35,
            &grant);
    NTN_ASSERT(grant.psm_granted == true);
    NTN_ASSERT(grant.t3324_s == 30);
    NTN_ASSERT(grant.edrx_granted == true);
}

int main(void)
{
    ogs_core_initialize();
    ogs_ciot_init();

    test_secretbox_and_sqlite_dbi();
    test_cp_rohc_and_rate_ctrl();
    test_scef_t6a_and_orbit_queue();
    test_cross_gen_sms_and_sip_bridge();
    test_ue_snapshot_and_psm_timers();

    ogs_dbi_sqlite_final();
    ogs_ciot_final();
    ogs_core_terminate();

    printf("[PASS] All Open5GS-NTN CIoT/SQLite/IMS/LEO unit tests succeeded.\n");
    return 0;
}
