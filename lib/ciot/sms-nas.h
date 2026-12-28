/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * Unified Satellite SMS Center (SMS over NAS for 4G NB-IoT/LTE & 5G NR-NTN)
 * with Store-and-Forward SQLite Queue & Built-in RFC 3428 SIP MESSAGE Bridge
 * to Kamailio IMS (enabling Spaceborne Ocean-Island Cross-Gen Texting!).
 */

#if !defined(OGS_CIOT_INSIDE) && !defined(OGS_CIOT_COMPILATION)
#error "This header cannot be included directly."
#endif

#ifndef OGS_CIOT_SMS_NAS_H
#define OGS_CIOT_SMS_NAS_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ogs_sms_record_s {
    uint64_t id;
    uint64_t from_imsi;
    uint64_t to_imsi;
    char dest[32];
    char text[512];
    char state[16]; /* "stored", "delivered", "ims_forwarded", "failed" */
    uint64_t ts;
} ogs_sms_record_t;

/*
 * Callback implemented by MME / AMF to deliver a raw 3GPP TS 24.011 CP PDU
 * (PD=0x09) inside a ciphered+integrity-protected Downlink NAS Transport,
 * or trigger 3-stage LEO Smart Paging and return false if UE is ECM-IDLE.
 */
typedef bool (*ogs_sms_send_cp_cb_f)(
        uint64_t to_imsi, const uint8_t *cp_pdu, size_t cp_len, void *user_data);

/*
 * Optional presence query callback implemented by MME / AMF:
 *   0 = subscriber is NOT registered in this NF instance
 *   1 = registered in this NF instance (currently IDLE / paging)
 *   2 = registered in this NF instance (currently CONNECTED)
 */
typedef int (*ogs_sms_ue_presence_cb_f)(uint64_t imsi, void *user_data);

typedef struct ogs_sms_nas_cfg_s {
    bool enable;
    char ims_domain[128];       /* e.g. "ims.mnc070.mcc901.3gppnetwork.org" */
    char sip_bind_addr[64];     /* e.g. "127.0.0.1" */
    uint16_t sip_bind_port;     /* e.g. 5090 (MME) or 5091 (AMF) */
    char sip_ims_peer_addr[64]; /* e.g. "127.0.0.1" (Kamailio S-CSCF/I-CSCF) */
    uint16_t sip_ims_peer_port; /* e.g. 5060 */
    uint16_t sip_alt_nas_port;  /* Optional sibling NAS SMS port (5091 / 5090) */
} ogs_sms_nas_cfg_t;

int ogs_sms_nas_init(
        const ogs_sms_nas_cfg_t *cfg,
        ogs_sms_send_cp_cb_f send_cp_cb,
        void *cb_user_data,
        bool open_sip_socket);
void ogs_sms_nas_set_presence_cb(ogs_sms_ue_presence_cb_f presence_cb);
void ogs_sms_nas_final(void);

int ogs_sms_nas_sip_fd(void);
bool ogs_sms_nas_poll_sip(void);

/* Handle decrypted Uplink NAS Transport payload (3GPP TS 24.011 CP-DATA/CP-ACK) */
bool ogs_sms_nas_handle_uplink_cp(
        uint64_t from_imsi, const uint8_t *cp_pdu, size_t cp_len);

/* Submit MT SMS from Web NMS, REST API, or incoming Kamailio IMS SIP MESSAGE */
bool ogs_sms_nas_submit_mt(
        uint64_t from_imsi, const char *dest_or_imsi, const char *utf8_text,
        char *err_buf, size_t err_buf_len);

/* Flush pending store-and-forward SMS when UE wakes from PSM / LEO blind zone */
size_t ogs_sms_nas_try_deliver_pending(uint64_t imsi);

size_t ogs_sms_nas_list_recent(ogs_sms_record_t *out_recs, size_t max_recs);

/* Codec helpers exposed for unit testing */
bool ogs_sms_parse_mo_submit_tpdu(
        const uint8_t *tpdu, size_t len,
        char *dest_out, size_t dest_cap,
        char *text_out, size_t text_cap);
size_t ogs_sms_build_mt_deliver_tpdu(
        uint64_t from_imsi, const char *utf8_text,
        uint8_t *tpdu_out, size_t tpdu_cap);
bool ogs_sms_handle_sip_message_packet(
        const char *sip_pkt, size_t pkt_len,
        char *sip_reply_out, size_t reply_cap);

#ifdef __cplusplus
}
#endif

#endif /* OGS_CIOT_SMS_NAS_H */
