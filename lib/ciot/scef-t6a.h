/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * 3GPP TS 23.682 / TS 29.128 SCEF T6a Non-IP Data Delivery (NIDD)
 * Supporting UDP T6A1 Frames, Diameter T6a (App-Id 16777346), and
 * Spaceborne LEO Feeder-Link Store-and-Forward Telemetry Queueing.
 */

#if !defined(OGS_CIOT_INSIDE) && !defined(OGS_CIOT_COMPILATION)
#error "This header cannot be included directly."
#endif

#ifndef OGS_CIOT_SCEF_T6A_H
#define OGS_CIOT_SCEF_T6A_H

#ifdef __cplusplus
extern "C" {
#endif

#define OGS_T6A_MSG_CONN_MGMT_REQ       1
#define OGS_T6A_MSG_CONN_MGMT_ANS       2
#define OGS_T6A_MSG_MO_DATA_REQ         3
#define OGS_T6A_MSG_MO_DATA_ANS         4
#define OGS_T6A_MSG_MT_DATA_REQ         5
#define OGS_T6A_MSG_MT_DATA_ANS         6

#define OGS_T6A_CAUSE_SUCCESS           0
#define OGS_T6A_ACTION_ESTABLISH        1
#define OGS_T6A_ACTION_RELEASE          2
#define OGS_T6A_CAUSE_BUFFERED_PAGING   3
#define OGS_T6A_CAUSE_SESSION_NOT_FOUND 4
#define OGS_T6A_CAUSE_RATE_LIMITED      5
#define OGS_T6A_CAUSE_DELIVERY_FAILED   6
#define OGS_T6A_CAUSE_STORED_ORBIT      7

#define OGS_DIAM_APP_T6A                16777346u
#define OGS_DIAM_VENDOR_3GPP            10415u
#define OGS_DIAM_CMD_CER                257u
#define OGS_DIAM_CMD_DWR                280u
#define OGS_DIAM_CMD_CMR                8388732u
#define OGS_DIAM_CMD_ODR                8388733u
#define OGS_DIAM_CMD_TDR                8388734u

typedef int (*ogs_t6a_mt_deliver_cb_f)(
        uint64_t imsi, uint8_t ebi,
        const uint8_t *payload, size_t payload_len, void *user_data);

typedef void (*ogs_t6a_session_release_cb_f)(
        uint64_t imsi, uint8_t ebi, void *user_data);

typedef struct ogs_t6a_config_s {
    bool enable;
    bool use_diameter;          /* false = UDP T6A1, true = TS 29.128 Diameter */
    bool store_and_forward;     /* Buffer MO NIDD in LEO blind zones */
    uint32_t max_orbit_queue;   /* Max queued MO NIDD packets (default 4096) */
    char origin_host[128];
    char origin_realm[128];
    char bind_addr[64];
    uint16_t bind_port;
    char peer_addr[64];
    uint16_t peer_port;
} ogs_t6a_config_t;

typedef struct ogs_t6a_frame_s {
    uint8_t msg_type;
    uint8_t ebi;
    uint8_t action_or_cause;
    uint64_t imsi;
    char apn[104];
    uint8_t payload[2048];
    uint16_t payload_len;
} ogs_t6a_frame_t;

int ogs_scef_t6a_init(
        const ogs_t6a_config_t *cfg,
        ogs_t6a_mt_deliver_cb_f mt_cb,
        ogs_t6a_session_release_cb_f rel_cb,
        void *cb_user_data,
        bool open_sockets);
void ogs_scef_t6a_final(void);

typedef struct ogs_t6a_stats_s {
    uint64_t mo_packets;
    uint64_t mt_packets;
    uint64_t mo_dropped;
    uint64_t orbit_queued;
    uint64_t orbit_flushed;
} ogs_t6a_stats_t;

int ogs_scef_t6a_fd(void);
bool ogs_scef_t6a_poll(void);
size_t ogs_scef_t6a_flush_orbit_queue(void);
size_t ogs_scef_t6a_orbit_queue_depth(void);
void ogs_scef_t6a_get_stats(ogs_t6a_stats_t *out_stats);

bool ogs_scef_t6a_establish_session(uint64_t imsi, uint8_t ebi, const char *apn);
bool ogs_scef_t6a_release_session(uint64_t imsi, uint8_t ebi);
bool ogs_scef_t6a_send_mo_data(
        uint64_t imsi, uint8_t ebi, const char *apn,
        const uint8_t *data, size_t len);

bool ogs_scef_t6a_encode_frame(
        const ogs_t6a_frame_t *frame,
        uint8_t *out, size_t out_cap, size_t *out_len);
bool ogs_scef_t6a_decode_frame(
        const uint8_t *buf, size_t len, ogs_t6a_frame_t *out);

/* Exposed for unit/loopback testing without live sockets */
bool ogs_scef_t6a_handle_rx_datagram(
        const uint8_t *buf, size_t len,
        uint8_t *reply_out, size_t reply_cap, size_t *reply_len);

#ifdef __cplusplus
}
#endif

#endif /* OGS_CIOT_SCEF_T6A_H */
