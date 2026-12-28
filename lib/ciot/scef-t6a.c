/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * Pure-C Port of SCEF T6a (UDP T6A1 + TS 29.128 Diameter T6a) with
 * Spaceborne LEO Disconnected Feeder-Link Store-and-Forward Queueing.
 */

#include "ogs-ciot.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#define DIAM_AVP_USER_NAME      1u
#define DIAM_AVP_AUTH_SESS      277u
#define DIAM_AVP_ORIGIN_HOST    264u
#define DIAM_AVP_RESULT_CODE    268u
#define DIAM_AVP_ORIGIN_REALM   296u
#define DIAM_AVP_VENDOR_ID      266u
#define DIAM_AVP_PRODUCT_NAME   269u
#define DIAM_AVP_SESSION_ID     263u
#define DIAM_AVP_SERVICE_SEL    493u
#define DIAM_AVP_USER_ID        3102u
#define DIAM_AVP_BEARER_ID      1020u
#define DIAM_AVP_NON_IP_DATA    4315u
#define DIAM_AVP_CONN_ACTION    4314u
#define DIAM_SUCCESS            2001u

typedef struct t6a_sess_node_s {
    ogs_lnode_t lnode;
    uint64_t imsi;
    uint8_t ebi;
    char apn[104];
    uint64_t mo_pkts;
    uint64_t mt_pkts;
} t6a_sess_node_t;

typedef struct t6a_orbit_item_s {
    ogs_lnode_t lnode;
    ogs_t6a_frame_t frame;
} t6a_orbit_item_t;

typedef struct t6a_diam_client_s {
    int fd;
    bool cer_done;
    uint8_t rx_buf[8192];
    size_t rx_len;
} t6a_diam_client_t;

typedef struct t6a_ctx_s {
    bool initialized;
    ogs_t6a_config_t cfg;
    ogs_t6a_mt_deliver_cb_f mt_cb;
    ogs_t6a_session_release_cb_f rel_cb;
    void *cb_user_data;

    int fd;
    t6a_diam_client_t diam_clients[16];
    int num_diam_clients;
    uint32_t diam_hop;
    uint32_t diam_end;

    ogs_thread_mutex_t mutex;
    ogs_list_t sessions;
    ogs_list_t orbit_queue;
    size_t orbit_queue_count;

    uint64_t diam_tx_count;
    uint64_t diam_rx_count;
    uint64_t mo_packets;
    uint64_t mt_packets;
    uint64_t mo_dropped;
    uint64_t orbit_total_queued;
    uint64_t orbit_total_flushed;
} t6a_ctx_t;

static t6a_ctx_t g_t6a;

static void put_u24(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 16) & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)(v & 0xFF);
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFF);
    p[1] = (uint8_t)((v >> 16) & 0xFF);
    p[2] = (uint8_t)((v >> 8) & 0xFF);
    p[3] = (uint8_t)(v & 0xFF);
}

static uint32_t get_u24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static size_t diam_append_avp(
        uint8_t *buf, size_t cap, size_t off,
        uint32_t code, uint8_t flags, uint32_t vendor,
        const uint8_t *data, size_t data_len)
{
    bool has_vendor = (vendor != 0);
    size_t hdr_len = has_vendor ? 12u : 8u;
    size_t unpadded = hdr_len + data_len;
    size_t padded = (unpadded + 3u) & ~((size_t)3u);

    if (off + padded > cap)
        return off;

    put_u32(buf + off, code);
    buf[off + 4] = has_vendor ? (uint8_t)(flags | 0x80) : flags;
    put_u24(buf + off + 5, (uint32_t)unpadded);
    if (has_vendor)
        put_u32(buf + off + 8, vendor);
    if (data && data_len > 0)
        memcpy(buf + off + hdr_len, data, data_len);
    if (padded > unpadded)
        memset(buf + off + unpadded, 0, padded - unpadded);

    return off + padded;
}

static size_t diam_append_u32(
        uint8_t *buf, size_t cap, size_t off,
        uint32_t code, uint8_t flags, uint32_t vendor, uint32_t val)
{
    uint8_t tmp[4];
    put_u32(tmp, val);
    return diam_append_avp(buf, cap, off, code, flags, vendor, tmp, 4);
}

static size_t diam_append_str(
        uint8_t *buf, size_t cap, size_t off,
        uint32_t code, uint8_t flags, uint32_t vendor, const char *s)
{
    return diam_append_avp(buf, cap, off, code, flags, vendor,
            (const uint8_t *)s, s ? strlen(s) : 0);
}

static size_t diam_append_user_imsi(
        uint8_t *buf, size_t cap, size_t off, uint64_t imsi)
{
    char imsi_str[16];
    uint8_t inner[32];
    size_t inner_len = 0;

    ogs_snprintf(imsi_str, sizeof(imsi_str), "%015llu",
            (unsigned long long)imsi);
    inner_len = diam_append_str(inner, sizeof(inner), 0,
            DIAM_AVP_USER_NAME, 0x40, 0, imsi_str);
    return diam_append_avp(buf, cap, off,
            DIAM_AVP_USER_ID, 0xC0, OGS_DIAM_VENDOR_3GPP, inner, inner_len);
}

static size_t diam_finalize_msg(
        uint8_t *buf, size_t total_len,
        uint8_t flags, uint32_t cmd, uint32_t app_id,
        uint32_t hop, uint32_t end_id)
{
    buf[0] = 1;
    put_u24(buf + 1, (uint32_t)total_len);
    buf[4] = flags;
    put_u24(buf + 5, cmd);
    put_u32(buf + 8, app_id);
    put_u32(buf + 12, hop);
    put_u32(buf + 16, end_id);
    return total_len;
}

bool ogs_scef_t6a_encode_frame(
        const ogs_t6a_frame_t *frame,
        uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t apn_len, total;
    int i;

    if (!frame || !out || !out_len)
        return false;
    apn_len = strlen(frame->apn);
    if (apn_len > 100 || frame->payload_len > sizeof(frame->payload))
        return false;

    total = 18u + apn_len + frame->payload_len;
    if (out_cap < total)
        return false;

    out[0] = 'T'; out[1] = '6'; out[2] = 'A'; out[3] = '1';
    out[4] = frame->msg_type;
    out[5] = frame->ebi;
    out[6] = frame->action_or_cause;
    out[7] = (uint8_t)apn_len;
    for (i = 0; i < 8; i++) {
        out[8 + i] = (uint8_t)((frame->imsi >> (56 - 8 * i)) & 0xFFu);
    }
    out[16] = (uint8_t)(frame->payload_len >> 8);
    out[17] = (uint8_t)(frame->payload_len & 0xFFu);
    if (apn_len > 0)
        memcpy(out + 18, frame->apn, apn_len);
    if (frame->payload_len > 0)
        memcpy(out + 18 + apn_len, frame->payload, frame->payload_len);

    *out_len = total;
    return true;
}

bool ogs_scef_t6a_decode_frame(
        const uint8_t *buf, size_t len, ogs_t6a_frame_t *out)
{
    uint8_t apn_len;
    uint16_t pay_len;
    uint64_t imsi = 0;
    int i;

    if (!buf || !out || len < 18 ||
        buf[0] != 'T' || buf[1] != '6' || buf[2] != 'A' || buf[3] != '1')
        return false;

    apn_len = buf[7];
    pay_len = (uint16_t)((buf[16] << 8) | buf[17]);
    if (apn_len > 100 || pay_len > sizeof(out->payload) ||
        len != (size_t)(18u + apn_len + pay_len))
        return false;

    memset(out, 0, sizeof(*out));
    out->msg_type = buf[4];
    out->ebi = buf[5];
    out->action_or_cause = buf[6];
    for (i = 0; i < 8; i++) {
        imsi = (imsi << 8) | buf[8 + i];
    }
    out->imsi = imsi;
    if (apn_len > 0) {
        memcpy(out->apn, buf + 18, apn_len);
        out->apn[apn_len] = '\0';
    }
    if (pay_len > 0) {
        memcpy(out->payload, buf + 18 + apn_len, pay_len);
        out->payload_len = pay_len;
    }
    return true;
}

static t6a_sess_node_t *find_session_locked(uint64_t imsi, uint8_t ebi)
{
    t6a_sess_node_t *node = NULL;
    ogs_list_for_each(&g_t6a.sessions, node) {
        if (node->imsi == imsi && (ebi == 0 || node->ebi == ebi))
            return node;
    }
    return NULL;
}

static bool enqueue_orbit_frame_locked(const ogs_t6a_frame_t *frame)
{
    uint32_t cap = g_t6a.cfg.max_orbit_queue ? g_t6a.cfg.max_orbit_queue : 4096u;
    t6a_orbit_item_t *item;

    if (g_t6a.orbit_queue_count >= cap) {
        t6a_orbit_item_t *oldest = ogs_list_first(&g_t6a.orbit_queue);
        if (oldest) {
            ogs_list_remove(&g_t6a.orbit_queue, oldest);
            ogs_free(oldest);
            g_t6a.orbit_queue_count--;
            g_t6a.mo_dropped++;
        }
    }
    item = ogs_calloc(1, sizeof(*item));
    if (!item) {
        g_t6a.mo_dropped++;
        return false;
    }
    item->frame = *frame;
    ogs_list_add(&g_t6a.orbit_queue, item);
    g_t6a.orbit_queue_count++;
    g_t6a.orbit_total_queued++;
    return true;
}

#if !defined(_WIN32)
#ifdef MSG_NOSIGNAL
#define T6A_SEND_FLAGS MSG_NOSIGNAL
#else
#define T6A_SEND_FLAGS 0
#endif

static bool send_all_nonblock(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    int spins = 0;

    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, T6A_SEND_FLAGS);
        if (n > 0) {
            off += (size_t)n;
            spins = 0;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && spins < 50) {
            spins++;
            continue;
        }
        return false;
    }
    return true;
}
#endif

static bool transmit_raw_to_peer_locked(const ogs_t6a_frame_t *frame)
{
#if !defined(_WIN32)
    if (g_t6a.cfg.use_diameter) {
        uint8_t dbuf[3072];
        size_t off = 20;
        char sid[192];
        int i;
        bool any_sent = false;

        if (g_t6a.num_diam_clients == 0)
            return false;

        ogs_snprintf(sid, sizeof(sid), "%s;%015llu;%u",
                g_t6a.cfg.origin_host,
                (unsigned long long)frame->imsi, frame->ebi);

        off = diam_append_str(dbuf, sizeof(dbuf), off,
                DIAM_AVP_SESSION_ID, 0x40, 0, sid);
        off = diam_append_u32(dbuf, sizeof(dbuf), off,
                DIAM_AVP_AUTH_SESS, 0x40, 0, 1);
        off = diam_append_str(dbuf, sizeof(dbuf), off,
                DIAM_AVP_ORIGIN_HOST, 0x40, 0, g_t6a.cfg.origin_host);
        off = diam_append_str(dbuf, sizeof(dbuf), off,
                DIAM_AVP_ORIGIN_REALM, 0x40, 0, g_t6a.cfg.origin_realm);
        off = diam_append_user_imsi(dbuf, sizeof(dbuf), off, frame->imsi);
        off = diam_append_avp(dbuf, sizeof(dbuf), off,
                DIAM_AVP_BEARER_ID, 0xC0, OGS_DIAM_VENDOR_3GPP, &frame->ebi, 1);
        off = diam_append_str(dbuf, sizeof(dbuf), off,
                DIAM_AVP_SERVICE_SEL, 0x40, 0, frame->apn);

        if (frame->msg_type == OGS_T6A_MSG_CONN_MGMT_REQ) {
            uint32_t act = (frame->action_or_cause == OGS_T6A_ACTION_RELEASE) ? 1u : 0u;
            off = diam_append_u32(dbuf, sizeof(dbuf), off,
                    DIAM_AVP_CONN_ACTION, 0xC0, OGS_DIAM_VENDOR_3GPP, act);
            diam_finalize_msg(dbuf, off, 0xC0, OGS_DIAM_CMD_CMR,
                    OGS_DIAM_APP_T6A, g_t6a.diam_hop++, g_t6a.diam_end++);
        } else {
            off = diam_append_avp(dbuf, sizeof(dbuf), off,
                    DIAM_AVP_NON_IP_DATA, 0xC0, OGS_DIAM_VENDOR_3GPP,
                    frame->payload, frame->payload_len);
            diam_finalize_msg(dbuf, off, 0xC0, OGS_DIAM_CMD_ODR,
                    OGS_DIAM_APP_T6A, g_t6a.diam_hop++, g_t6a.diam_end++);
        }

        for (i = 0; i < g_t6a.num_diam_clients; i++) {
            if (g_t6a.diam_clients[i].fd >= 0 &&
                g_t6a.diam_clients[i].cer_done &&
                send_all_nonblock(g_t6a.diam_clients[i].fd, dbuf, off)) {
                any_sent = true;
                g_t6a.diam_tx_count++;
            }
        }
        return any_sent;
    } else if (g_t6a.fd >= 0 && g_t6a.cfg.peer_addr[0] && g_t6a.cfg.peer_port > 0) {
        uint8_t raw[2304];
        size_t raw_len = 0;
        struct sockaddr_in dst;

        if (!ogs_scef_t6a_encode_frame(frame, raw, sizeof(raw), &raw_len))
            return false;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons(g_t6a.cfg.peer_port);
        if (inet_pton(AF_INET, g_t6a.cfg.peer_addr, &dst.sin_addr) != 1)
            return false;

        return sendto(g_t6a.fd, raw, raw_len, 0,
                (const struct sockaddr *)&dst, sizeof(dst)) == (ssize_t)raw_len;
    }
#else
    (void)frame;
#endif
    return false;
}

int ogs_scef_t6a_init(
        const ogs_t6a_config_t *cfg,
        ogs_t6a_mt_deliver_cb_f mt_cb,
        ogs_t6a_session_release_cb_f rel_cb,
        void *cb_user_data,
        bool open_sockets)
{
    int i;
    if (g_t6a.initialized)
        ogs_scef_t6a_final();

    memset(&g_t6a, 0, sizeof(g_t6a));
    g_t6a.fd = -1;
    for (i = 0; i < 16; i++)
        g_t6a.diam_clients[i].fd = -1;
    g_t6a.diam_hop = 1;
    g_t6a.diam_end = 1;

    if (cfg)
        g_t6a.cfg = *cfg;
    if (!g_t6a.cfg.origin_host[0])
        ogs_cpystrn(g_t6a.cfg.origin_host, "mme.ntn.epc.local",
                sizeof(g_t6a.cfg.origin_host));
    if (!g_t6a.cfg.origin_realm[0])
        ogs_cpystrn(g_t6a.cfg.origin_realm, "ntn.epc.local",
                sizeof(g_t6a.cfg.origin_realm));

    g_t6a.mt_cb = mt_cb;
    g_t6a.rel_cb = rel_cb;
    g_t6a.cb_user_data = cb_user_data;

    ogs_thread_mutex_init(&g_t6a.mutex);
    ogs_list_init(&g_t6a.sessions);
    ogs_list_init(&g_t6a.orbit_queue);
    g_t6a.initialized = true;

#if !defined(_WIN32)
    if (g_t6a.cfg.enable && open_sockets && g_t6a.cfg.bind_port > 0) {
        struct sockaddr_in sin;
        int reuse = 1;
        g_t6a.fd = socket(AF_INET,
                g_t6a.cfg.use_diameter ? SOCK_STREAM : SOCK_DGRAM, 0);
        if (g_t6a.fd >= 0) {
            int fl = fcntl(g_t6a.fd, F_GETFL, 0);
            if (fl >= 0)
                fcntl(g_t6a.fd, F_SETFL, fl | O_NONBLOCK);
            setsockopt(g_t6a.fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            sin.sin_port = htons(g_t6a.cfg.bind_port);
            if (!g_t6a.cfg.bind_addr[0] ||
                inet_pton(AF_INET, g_t6a.cfg.bind_addr, &sin.sin_addr) != 1)
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

            if (bind(g_t6a.fd, (const struct sockaddr *)&sin, sizeof(sin)) < 0 ||
                (g_t6a.cfg.use_diameter && listen(g_t6a.fd, 8) < 0)) {
                ogs_warn("SCEF T6a bind(%s:%u) failed: %s",
                        g_t6a.cfg.bind_addr, g_t6a.cfg.bind_port, strerror(errno));
                close(g_t6a.fd);
                g_t6a.fd = -1;
            } else {
                ogs_info("SCEF T6a (%s) listening on %s:%u",
                        g_t6a.cfg.use_diameter ? "Diameter TS 29.128" : "UDP T6A1",
                        g_t6a.cfg.bind_addr, g_t6a.cfg.bind_port);
            }
        }
    }
#else
    (void)open_sockets;
#endif
    return OGS_OK;
}

void ogs_scef_t6a_final(void)
{
    t6a_sess_node_t *s = NULL, *snext = NULL;
    t6a_orbit_item_t *q = NULL, *qnext = NULL;
    int i;

    if (!g_t6a.initialized)
        return;

    ogs_thread_mutex_lock(&g_t6a.mutex);
#if !defined(_WIN32)
    if (g_t6a.fd >= 0) {
        close(g_t6a.fd);
        g_t6a.fd = -1;
    }
    for (i = 0; i < g_t6a.num_diam_clients; i++) {
        if (g_t6a.diam_clients[i].fd >= 0) {
            close(g_t6a.diam_clients[i].fd);
            g_t6a.diam_clients[i].fd = -1;
        }
    }
#else
    (void)i;
#endif
    ogs_list_for_each_safe(&g_t6a.sessions, snext, s) {
        ogs_list_remove(&g_t6a.sessions, s);
        ogs_free(s);
    }
    ogs_list_for_each_safe(&g_t6a.orbit_queue, qnext, q) {
        ogs_list_remove(&g_t6a.orbit_queue, q);
        ogs_free(q);
    }
    g_t6a.orbit_queue_count = 0;
    ogs_thread_mutex_unlock(&g_t6a.mutex);

    ogs_thread_mutex_destroy(&g_t6a.mutex);
    g_t6a.initialized = false;
}

int ogs_scef_t6a_fd(void)
{
    return g_t6a.initialized ? g_t6a.fd : -1;
}

bool ogs_scef_t6a_establish_session(uint64_t imsi, uint8_t ebi, const char *apn)
{
    t6a_sess_node_t *node;
    ogs_t6a_frame_t cmr;

    if (!g_t6a.initialized || !g_t6a.cfg.enable || imsi == 0 || ebi < 5 || ebi > 15)
        return false;

    ogs_thread_mutex_lock(&g_t6a.mutex);
    node = find_session_locked(imsi, ebi);
    if (!node) {
        node = ogs_calloc(1, sizeof(*node));
        if (!node) {
            ogs_thread_mutex_unlock(&g_t6a.mutex);
            return false;
        }
        node->imsi = imsi;
        node->ebi = ebi;
        ogs_list_add(&g_t6a.sessions, node);
    }
    ogs_cpystrn(node->apn, apn ? apn : "nidd", sizeof(node->apn));

    memset(&cmr, 0, sizeof(cmr));
    cmr.msg_type = OGS_T6A_MSG_CONN_MGMT_REQ;
    cmr.ebi = ebi;
    cmr.action_or_cause = OGS_T6A_ACTION_ESTABLISH;
    cmr.imsi = imsi;
    ogs_cpystrn(cmr.apn, node->apn, sizeof(cmr.apn));
    transmit_raw_to_peer_locked(&cmr);

    ogs_thread_mutex_unlock(&g_t6a.mutex);
    return true;
}

bool ogs_scef_t6a_release_session(uint64_t imsi, uint8_t ebi)
{
    t6a_sess_node_t *s = NULL, *next = NULL;
    bool removed = false;

    if (!g_t6a.initialized)
        return false;

    ogs_thread_mutex_lock(&g_t6a.mutex);
    ogs_list_for_each_safe(&g_t6a.sessions, next, s) {
        if (s->imsi == imsi && (ebi == 0 || s->ebi == ebi)) {
            ogs_t6a_frame_t cmr;
            memset(&cmr, 0, sizeof(cmr));
            cmr.msg_type = OGS_T6A_MSG_CONN_MGMT_REQ;
            cmr.ebi = s->ebi;
            cmr.action_or_cause = OGS_T6A_ACTION_RELEASE;
            cmr.imsi = imsi;
            ogs_cpystrn(cmr.apn, s->apn, sizeof(cmr.apn));
            transmit_raw_to_peer_locked(&cmr);

            ogs_list_remove(&g_t6a.sessions, s);
            ogs_free(s);
            removed = true;
        }
    }
    ogs_thread_mutex_unlock(&g_t6a.mutex);
    return removed;
}

bool ogs_scef_t6a_send_mo_data(
        uint64_t imsi, uint8_t ebi, const char *apn,
        const uint8_t *data, size_t len)
{
    t6a_sess_node_t *node;
    ogs_t6a_frame_t mod;
    bool sent;

    if (!g_t6a.initialized || !g_t6a.cfg.enable ||
        !data || len == 0 || len > sizeof(mod.payload)) {
        if (g_t6a.initialized && g_t6a.cfg.enable) {
            ogs_thread_mutex_lock(&g_t6a.mutex);
            g_t6a.mo_dropped++;
            ogs_thread_mutex_unlock(&g_t6a.mutex);
        }
        return false;
    }

    ogs_thread_mutex_lock(&g_t6a.mutex);
    node = find_session_locked(imsi, ebi);
    if (!node) {
        node = ogs_calloc(1, sizeof(*node));
        if (node) {
            node->imsi = imsi;
            node->ebi = ebi;
            ogs_cpystrn(node->apn, apn ? apn : "nidd", sizeof(node->apn));
            ogs_list_add(&g_t6a.sessions, node);
        }
    }

    memset(&mod, 0, sizeof(mod));
    mod.msg_type = OGS_T6A_MSG_MO_DATA_REQ;
    mod.ebi = ebi;
    mod.action_or_cause = OGS_T6A_CAUSE_SUCCESS;
    mod.imsi = imsi;
    ogs_cpystrn(mod.apn, apn ? apn : (node ? node->apn : "nidd"), sizeof(mod.apn));
    memcpy(mod.payload, data, len);
    mod.payload_len = (uint16_t)len;

    sent = transmit_raw_to_peer_locked(&mod);
    if (!sent && g_t6a.cfg.store_and_forward) {
        sent = enqueue_orbit_frame_locked(&mod);
    }
    if (sent) {
        if (node)
            node->mo_pkts++;
        g_t6a.mo_packets++;
    } else if (!g_t6a.cfg.store_and_forward) {
        g_t6a.mo_dropped++;
    }
    ogs_thread_mutex_unlock(&g_t6a.mutex);
    return sent;
}

size_t ogs_scef_t6a_flush_orbit_queue(void)
{
    t6a_orbit_item_t *item = NULL, *next = NULL;
    size_t flushed = 0;

    if (!g_t6a.initialized)
        return 0;

    ogs_thread_mutex_lock(&g_t6a.mutex);
    ogs_list_for_each_safe(&g_t6a.orbit_queue, next, item) {
        if (!transmit_raw_to_peer_locked(&item->frame))
            break;
        ogs_list_remove(&g_t6a.orbit_queue, item);
        ogs_free(item);
        g_t6a.orbit_queue_count--;
        g_t6a.orbit_total_flushed++;
        flushed++;
    }
    ogs_thread_mutex_unlock(&g_t6a.mutex);
    return flushed;
}

size_t ogs_scef_t6a_orbit_queue_depth(void)
{
    size_t n;
    if (!g_t6a.initialized)
        return 0;
    ogs_thread_mutex_lock(&g_t6a.mutex);
    n = g_t6a.orbit_queue_count;
    ogs_thread_mutex_unlock(&g_t6a.mutex);
    return n;
}

bool ogs_scef_t6a_handle_rx_datagram(
        const uint8_t *buf, size_t len,
        uint8_t *reply_out, size_t reply_cap, size_t *reply_len)
{
    ogs_t6a_frame_t rx, ans;

    if (reply_len)
        *reply_len = 0;
    if (!g_t6a.initialized || !ogs_scef_t6a_decode_frame(buf, len, &rx))
        return false;

    memset(&ans, 0, sizeof(ans));
    ans.imsi = rx.imsi;
    ans.ebi = rx.ebi;
    ogs_cpystrn(ans.apn, rx.apn, sizeof(ans.apn));

    if (rx.msg_type == OGS_T6A_MSG_CONN_MGMT_REQ) {
        ans.msg_type = OGS_T6A_MSG_CONN_MGMT_ANS;
        ans.action_or_cause = OGS_T6A_CAUSE_SUCCESS;
        if (rx.action_or_cause == OGS_T6A_ACTION_RELEASE) {
            ogs_scef_t6a_release_session(rx.imsi, rx.ebi);
            if (g_t6a.rel_cb)
                g_t6a.rel_cb(rx.imsi, rx.ebi, g_t6a.cb_user_data);
        }
        if (reply_out && reply_len)
            ogs_scef_t6a_encode_frame(&ans, reply_out, reply_cap, reply_len);
        return true;
    }

    if (rx.msg_type == OGS_T6A_MSG_MT_DATA_REQ) {
        t6a_sess_node_t *sess;
        uint8_t target_ebi = rx.ebi;

        ans.msg_type = OGS_T6A_MSG_MT_DATA_ANS;
        ans.action_or_cause = OGS_T6A_CAUSE_SESSION_NOT_FOUND;

        ogs_thread_mutex_lock(&g_t6a.mutex);
        g_t6a.mt_packets++;
        sess = find_session_locked(rx.imsi, target_ebi);
        if (sess) {
            target_ebi = sess->ebi;
            ans.ebi = target_ebi;
            sess->mt_pkts++;
        }
        ogs_thread_mutex_unlock(&g_t6a.mutex);

        if (sess && g_t6a.mt_cb && rx.payload_len > 0) {
            int rc = g_t6a.mt_cb(rx.imsi, target_ebi,
                    rx.payload, rx.payload_len, g_t6a.cb_user_data);
            if (rc == 0)
                ans.action_or_cause = OGS_T6A_CAUSE_SUCCESS;
            else if (rc == 1)
                ans.action_or_cause = OGS_T6A_CAUSE_BUFFERED_PAGING;
            else
                ans.action_or_cause = OGS_T6A_CAUSE_DELIVERY_FAILED;
        }
        if (reply_out && reply_len)
            ogs_scef_t6a_encode_frame(&ans, reply_out, reply_cap, reply_len);
        return true;
    }

    return true;
}

#if !defined(_WIN32)
static void handle_diam_packet(
        t6a_diam_client_t *cli, const uint8_t *pkt, size_t len)
{
    uint8_t flags;
    uint32_t cmd, hop, end_id;
    uint8_t resp[1024];
    size_t off = 20;

    if (!cli || len < 20 || pkt[0] != 1)
        return;

    g_t6a.diam_rx_count++;
    flags = pkt[4];
    cmd = get_u24(pkt + 5);
    hop = get_u32(pkt + 12);
    end_id = get_u32(pkt + 16);

    if (!(flags & 0x80))
        return;

    if (cmd == OGS_DIAM_CMD_CER) {
        off = diam_append_u32(resp, sizeof(resp), off,
                DIAM_AVP_RESULT_CODE, 0x40, 0, DIAM_SUCCESS);
        off = diam_append_str(resp, sizeof(resp), off,
                DIAM_AVP_ORIGIN_HOST, 0x40, 0, g_t6a.cfg.origin_host);
        off = diam_append_str(resp, sizeof(resp), off,
                DIAM_AVP_ORIGIN_REALM, 0x40, 0, g_t6a.cfg.origin_realm);
        off = diam_append_u32(resp, sizeof(resp), off,
                DIAM_AVP_VENDOR_ID, 0x40, 0, OGS_DIAM_VENDOR_3GPP);
        off = diam_append_str(resp, sizeof(resp), off,
                DIAM_AVP_PRODUCT_NAME, 0x40, 0, "open5gs-ntnd");
        diam_finalize_msg(resp, off, 0x00, OGS_DIAM_CMD_CER, 0, hop, end_id);
        (void)send_all_nonblock(cli->fd, resp, off);
        ogs_thread_mutex_lock(&g_t6a.mutex);
        cli->cer_done = true;
        ogs_thread_mutex_unlock(&g_t6a.mutex);
        /* Newly authenticated ground SCEF peer: flush buffered LEO MO NIDD */
        ogs_scef_t6a_flush_orbit_queue();
        return;
    }

    if (cmd == OGS_DIAM_CMD_DWR) {
        off = diam_append_u32(resp, sizeof(resp), off,
                DIAM_AVP_RESULT_CODE, 0x40, 0, DIAM_SUCCESS);
        off = diam_append_str(resp, sizeof(resp), off,
                DIAM_AVP_ORIGIN_HOST, 0x40, 0, g_t6a.cfg.origin_host);
        off = diam_append_str(resp, sizeof(resp), off,
                DIAM_AVP_ORIGIN_REALM, 0x40, 0, g_t6a.cfg.origin_realm);
        diam_finalize_msg(resp, off, 0x00, OGS_DIAM_CMD_DWR, 0, hop, end_id);
        (void)send_all_nonblock(cli->fd, resp, off);
        return;
    }

    if (cmd == OGS_DIAM_CMD_TDR) {
        size_t pos = 20;
        uint64_t imsi = 0;
        uint8_t ebi = 0;
        const uint8_t *nidd_ptr = NULL;
        size_t nidd_len = 0;
        char sid[192] = {0};
        uint32_t res_code = 5012u;

        if (!cli->cer_done)
            return;

        while (pos + 8 <= len) {
            uint32_t code = get_u32(pkt + pos);
            uint8_t aflags = pkt[pos + 4];
            uint32_t alen = get_u24(pkt + pos + 5);
            size_t ahdr = (aflags & 0x80) ? 12u : 8u;
            size_t padded = ((size_t)alen + 3u) & ~((size_t)3u);

            if (alen < ahdr || pos + alen > len)
                break;

            if (code == DIAM_AVP_SESSION_ID && (alen - ahdr) < sizeof(sid)) {
                memcpy(sid, pkt + pos + ahdr, alen - ahdr);
                sid[alen - ahdr] = '\0';
            } else if (code == DIAM_AVP_BEARER_ID && alen > ahdr) {
                ebi = pkt[pos + ahdr];
            } else if (code == DIAM_AVP_NON_IP_DATA) {
                nidd_ptr = pkt + pos + ahdr;
                nidd_len = alen - ahdr;
            } else if (code == DIAM_AVP_USER_ID) {
                size_t ipos = pos + ahdr;
                size_t iend = pos + alen;
                while (ipos + 8 <= iend) {
                    uint32_t icode = get_u32(pkt + ipos);
                    uint8_t ifl = pkt[ipos + 4];
                    uint32_t ilen = get_u24(pkt + ipos + 5);
                    size_t ihdr = (ifl & 0x80) ? 12u : 8u;
                    if (ilen < ihdr || ipos + ilen > iend)
                        break;
                    if (icode == DIAM_AVP_USER_NAME && (ilen - ihdr) < 24) {
                        char ibuf[24];
                        memcpy(ibuf, pkt + ipos + ihdr, ilen - ihdr);
                        ibuf[ilen - ihdr] = '\0';
                        imsi = (uint64_t)strtoull(ibuf, NULL, 10);
                    }
                    ipos += ((size_t)ilen + 3u) & ~((size_t)3u);
                }
            }
            pos = (padded <= len - pos) ? (pos + padded) : len;
        }

        if (imsi != 0 && nidd_ptr && nidd_len > 0 &&
            nidd_len <= sizeof(((ogs_t6a_frame_t *)0)->payload)) {
            ogs_t6a_frame_t mt, ans;
            uint8_t mt_raw[2304], ans_raw[256];
            size_t mt_raw_len = 0, ans_raw_len = 0;

            memset(&mt, 0, sizeof(mt));
            mt.msg_type = OGS_T6A_MSG_MT_DATA_REQ;
            mt.imsi = imsi;
            mt.ebi = ebi;
            memcpy(mt.payload, nidd_ptr, nidd_len);
            mt.payload_len = (uint16_t)nidd_len;

            if (ogs_scef_t6a_encode_frame(&mt, mt_raw, sizeof(mt_raw), &mt_raw_len) &&
                ogs_scef_t6a_handle_rx_datagram(
                    mt_raw, mt_raw_len, ans_raw, sizeof(ans_raw), &ans_raw_len) &&
                ogs_scef_t6a_decode_frame(ans_raw, ans_raw_len, &ans) &&
                (ans.action_or_cause == OGS_T6A_CAUSE_SUCCESS ||
                 ans.action_or_cause == OGS_T6A_CAUSE_BUFFERED_PAGING)) {
                res_code = DIAM_SUCCESS;
            }
        }

        if (sid[0]) {
            off = diam_append_str(resp, sizeof(resp), off,
                    DIAM_AVP_SESSION_ID, 0x40, 0, sid);
        }
        off = diam_append_u32(resp, sizeof(resp), off,
                DIAM_AVP_RESULT_CODE, 0x40, 0, res_code);
        off = diam_append_str(resp, sizeof(resp), off,
                DIAM_AVP_ORIGIN_HOST, 0x40, 0, g_t6a.cfg.origin_host);
        off = diam_append_str(resp, sizeof(resp), off,
                DIAM_AVP_ORIGIN_REALM, 0x40, 0, g_t6a.cfg.origin_realm);
        diam_finalize_msg(resp, off, 0x00, OGS_DIAM_CMD_TDR,
                OGS_DIAM_APP_T6A, hop, end_id);
        (void)send_all_nonblock(cli->fd, resp, off);
    }
}
#endif

bool ogs_scef_t6a_poll(void)
{
#if !defined(_WIN32)
    bool any = false;
    if (!g_t6a.initialized || g_t6a.fd < 0)
        return false;

    if (g_t6a.cfg.use_diameter) {
        int i;
        while (g_t6a.num_diam_clients < 16) {
            int cfd = accept(g_t6a.fd, NULL, NULL);
            int fl;
            t6a_diam_client_t *cli;
            if (cfd < 0)
                break;
            fl = fcntl(cfd, F_GETFL, 0);
            if (fl >= 0)
                fcntl(cfd, F_SETFL, fl | O_NONBLOCK);
            cli = &g_t6a.diam_clients[g_t6a.num_diam_clients++];
            cli->fd = cfd;
            cli->cer_done = false;
            cli->rx_len = 0;
        }
        for (i = 0; i < g_t6a.num_diam_clients; ) {
            t6a_diam_client_t *cli = &g_t6a.diam_clients[i];
            ssize_t n;
            size_t off = 0;
            bool drop = false;

            if (cli->rx_len >= sizeof(cli->rx_buf)) {
                drop = true;
            } else {
                n = recv(cli->fd, cli->rx_buf + cli->rx_len,
                        sizeof(cli->rx_buf) - cli->rx_len, 0);
                if (n == 0 || (n < 0 && errno != EAGAIN &&
                               errno != EWOULDBLOCK && errno != EINTR)) {
                    drop = true;
                } else if (n > 0) {
                    cli->rx_len += (size_t)n;
                }
            }

            if (!drop && cli->rx_len >= 20) {
                while (off + 20 <= cli->rx_len) {
                    uint8_t ver = cli->rx_buf[off];
                    uint32_t mlen = get_u24(cli->rx_buf + off + 1);
                    if (ver != 1 || mlen < 20 || mlen > sizeof(cli->rx_buf)) {
                        drop = true;
                        break;
                    }
                    if (off + mlen > cli->rx_len)
                        break;
                    handle_diam_packet(cli, cli->rx_buf + off, mlen);
                    off += mlen;
                    any = true;
                }
                if (!drop && off > 0) {
                    if (off < cli->rx_len)
                        memmove(cli->rx_buf, cli->rx_buf + off,
                                cli->rx_len - off);
                    cli->rx_len -= off;
                }
            }

            if (drop) {
                close(cli->fd);
                g_t6a.diam_clients[i] =
                    g_t6a.diam_clients[--g_t6a.num_diam_clients];
                g_t6a.diam_clients[g_t6a.num_diam_clients].fd = -1;
                g_t6a.diam_clients[g_t6a.num_diam_clients].cer_done = false;
                g_t6a.diam_clients[g_t6a.num_diam_clients].rx_len = 0;
                continue;
            }
            i++;
        }
        return any;
    } else {
        int pkt_idx;
        struct in_addr expected_peer;
        bool check_peer = false;

        if (g_t6a.cfg.peer_addr[0] &&
            strcmp(g_t6a.cfg.peer_addr, "0.0.0.0") != 0 &&
            inet_pton(AF_INET, g_t6a.cfg.peer_addr, &expected_peer) == 1 &&
            expected_peer.s_addr != htonl(INADDR_ANY)) {
            check_peer = true;
        }

        for (pkt_idx = 0; pkt_idx < 64; pkt_idx++) {
            uint8_t buf[4096], rep[512];
            size_t rep_len = 0;
            struct sockaddr_in peer;
            socklen_t plen = sizeof(peer);
            ssize_t n = recvfrom(g_t6a.fd, buf, sizeof(buf), 0,
                    (struct sockaddr *)&peer, &plen);
            if (n <= 0)
                break;
            if (check_peer && peer.sin_addr.s_addr != expected_peer.s_addr)
                continue;
            any = true;
            if (ogs_scef_t6a_handle_rx_datagram(
                    buf, (size_t)n, rep, sizeof(rep), &rep_len) &&
                rep_len > 0) {
                (void)sendto(g_t6a.fd, rep, rep_len, 0,
                        (const struct sockaddr *)&peer, plen);
            }
        }
        return any;
    }
#endif
    return false;
}

void ogs_scef_t6a_get_stats(ogs_t6a_stats_t *out_stats)
{
    if (!out_stats)
        return;
    memset(out_stats, 0, sizeof(*out_stats));
    if (!g_t6a.initialized)
        return;

    ogs_thread_mutex_lock(&g_t6a.mutex);
    out_stats->mo_packets = g_t6a.mo_packets;
    out_stats->mt_packets = g_t6a.mt_packets;
    out_stats->mo_dropped = g_t6a.mo_dropped;
    out_stats->orbit_queued = (uint64_t)g_t6a.orbit_queue_count;
    out_stats->orbit_flushed = g_t6a.orbit_total_flushed;
    ogs_thread_mutex_unlock(&g_t6a.mutex);
}
