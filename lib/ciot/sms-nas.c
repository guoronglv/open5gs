/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * Pure-C Port of TIENCHU iot-EPC SMS over NAS (TS 24.011 / TS 23.040 / TS 23.038)
 * Extended with Spaceborne SQLite Persistence & Direct RFC 3428 SIP MESSAGE
 * Gateway to Kamailio IMS for Ocean-Island Cross-Generation Messaging.
 */

#include "ogs-ciot.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if !defined(_WIN32)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#define OGS_SMS_MAX_HISTORY 500
#define OGS_SMS_MAX_PENDING 500

typedef struct sms_pending_node_s {
    ogs_lnode_t lnode;
    ogs_sms_record_t rec;
} sms_pending_node_t;

typedef struct sms_ctx_s {
    bool initialized;
    ogs_sms_nas_cfg_t cfg;
    ogs_sms_send_cp_cb_f send_cp_cb;
    void *cb_user_data;
    int sip_fd;

    ogs_thread_mutex_t mutex;
    uint64_t next_id;
    ogs_sms_record_t history[OGS_SMS_MAX_HISTORY];
    size_t history_count;
    size_t history_head;

    ogs_list_t pending_list;
    size_t pending_count;
} sms_ctx_t;

static sms_ctx_t g_sms;

static void decode_semi_octets(
        const uint8_t *p, size_t nbytes, size_t digits,
        char *out, size_t out_cap)
{
    size_t i, w = 0;
    if (!out || out_cap == 0)
        return;
    for (i = 0; i < nbytes && w < digits && w + 1 < out_cap; i++) {
        uint8_t lo = p[i] & 0x0F;
        uint8_t hi = (p[i] >> 4) & 0x0F;
        if (lo <= 9)
            out[w++] = (char)('0' + lo);
        if (w < digits && w + 1 < out_cap && hi <= 9)
            out[w++] = (char)('0' + hi);
    }
    out[w] = '\0';
}

static size_t encode_semi_octets(
        const char *digits, uint8_t *out, size_t out_cap)
{
    size_t dlen = strlen(digits), i, w = 0;
    for (i = 0; i < dlen && w < out_cap; i += 2) {
        uint8_t lo = (uint8_t)(digits[i] - '0');
        uint8_t hi = (i + 1 < dlen) ? (uint8_t)(digits[i + 1] - '0') : 0x0F;
        out[w++] = (uint8_t)((hi << 4) | lo);
    }
    return w;
}

static void decode_gsm7(
        const uint8_t *ud, size_t ud_len, size_t septets,
        char *out, size_t out_cap)
{
    uint32_t buf = 0;
    int bits = 0;
    size_t idx = 0, w = 0;

    while (w < septets && idx < ud_len && w + 1 < out_cap) {
        buf |= (uint32_t)ud[idx++] << bits;
        bits += 8;
        while (bits >= 7 && w < septets && w + 1 < out_cap) {
            out[w++] = (char)(buf & 0x7F);
            buf >>= 7;
            bits -= 7;
        }
    }
    out[w] = '\0';
}

static size_t encode_gsm7(
        const char *text, size_t septet_count, uint8_t *out, size_t out_cap)
{
    uint32_t buf = 0;
    int bits = 0;
    size_t i, w = 0;

    for (i = 0; i < septet_count; i++) {
        buf |= ((uint32_t)((unsigned char)text[i] & 0x7F)) << bits;
        bits += 7;
        while (bits >= 8 && w < out_cap) {
            out[w++] = (uint8_t)(buf & 0xFF);
            buf >>= 8;
            bits -= 8;
        }
    }
    if (bits > 0 && w < out_cap)
        out[w++] = (uint8_t)(buf & 0xFF);
    return w;
}

static bool has_non_ascii(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        if (*p >= 0x80u)
            return true;
        p++;
    }
    return false;
}

static size_t append_utf8_cp(uint32_t cp, char *out, size_t cap, size_t w)
{
    if (cp < 0x80u && w + 1 < cap) {
        out[w++] = (char)cp;
    } else if (cp < 0x800u && w + 2 < cap) {
        out[w++] = (char)(0xC0u | (cp >> 6));
        out[w++] = (char)(0x80u | (cp & 0x3Fu));
    } else if (cp < 0x10000u && w + 3 < cap) {
        out[w++] = (char)(0xE0u | (cp >> 12));
        out[w++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        out[w++] = (char)(0x80u | (cp & 0x3Fu));
    } else if (cp <= 0x10FFFFu && w + 4 < cap) {
        out[w++] = (char)(0xF0u | (cp >> 18));
        out[w++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        out[w++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        out[w++] = (char)(0x80u | (cp & 0x3Fu));
    }
    return w;
}

static size_t encode_utf8_to_ucs2be(
        const char *text, uint8_t *out, size_t max_bytes)
{
    size_t i = 0, slen = strlen(text), w = 0;

    while (i < slen) {
        uint8_t b0 = (uint8_t)text[i];
        uint32_t cp = 0xFFFDu;
        size_t step = 1;

        if (b0 < 0x80u) {
            cp = b0;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < slen) {
            cp = ((uint32_t)(b0 & 0x1Fu) << 6) |
                 ((uint8_t)text[i + 1] & 0x3Fu);
            step = 2;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < slen) {
            cp = ((uint32_t)(b0 & 0x0Fu) << 12) |
                 (((uint32_t)((uint8_t)text[i + 1] & 0x3Fu)) << 6) |
                 ((uint8_t)text[i + 2] & 0x3Fu);
            step = 3;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < slen) {
            cp = ((uint32_t)(b0 & 0x07u) << 18) |
                 (((uint32_t)((uint8_t)text[i + 1] & 0x3Fu)) << 12) |
                 (((uint32_t)((uint8_t)text[i + 2] & 0x3Fu)) << 6) |
                 ((uint8_t)text[i + 3] & 0x3Fu);
            step = 4;
        }
        i += step;

        if (cp <= 0xFFFFu) {
            if (w + 2 > max_bytes)
                break;
            out[w++] = (uint8_t)((cp >> 8) & 0xFFu);
            out[w++] = (uint8_t)(cp & 0xFFu);
        } else if (cp <= 0x10FFFFu) {
            uint32_t v = cp - 0x10000u;
            uint16_t hi = (uint16_t)(0xD800u | (v >> 10));
            uint16_t lo = (uint16_t)(0xDC00u | (v & 0x3FFu));
            if (w + 4 > max_bytes)
                break;
            out[w++] = (uint8_t)(hi >> 8);
            out[w++] = (uint8_t)(hi & 0xFFu);
            out[w++] = (uint8_t)(lo >> 8);
            out[w++] = (uint8_t)(lo & 0xFFu);
        }
    }
    return w;
}

bool ogs_sms_parse_mo_submit_tpdu(
        const uint8_t *tpdu, size_t len,
        char *dest_out, size_t dest_cap,
        char *text_out, size_t text_cap)
{
    size_t pos = 0, da_bytes;
    uint8_t fo, da_digits, dcs, vpf, udl;

    if (!tpdu || len < 8 || !dest_out || !text_out ||
        dest_cap < 2 || text_cap < 2)
        return false;

    fo = tpdu[pos++];
    if ((fo & 0x03) != 0x01) /* SMS-SUBMIT */
        return false;

    pos++; /* TP-MR */
    if (pos + 2 > len)
        return false;

    da_digits = tpdu[pos++];
    pos++; /* TOA */
    da_bytes = (da_digits + 1) / 2;
    if (pos + da_bytes + 3 > len)
        return false;

    decode_semi_octets(tpdu + pos, da_bytes, da_digits, dest_out, dest_cap);
    pos += da_bytes;
    pos++; /* TP-PID */
    dcs = tpdu[pos++];

    vpf = (fo >> 3) & 0x03;
    if (vpf == 0x02) {
        if (pos >= len)
            return false;
        pos++;
    } else if (vpf == 0x01 || vpf == 0x03) {
        if (pos + 7 > len)
            return false;
        pos += 7;
    }
    if (pos >= len)
        return false;

    udl = tpdu[pos++];
    if ((dcs & 0x0C) == 0x08) {
        /* UCS-2 / UTF-16BE -> UTF-8 */
        size_t avail = (udl < (len - pos)) ? udl : (len - pos);
        size_t off = 0, w = 0;
        while (off + 1 < avail) {
            uint32_t u1 = ((uint32_t)tpdu[pos + off] << 8) | tpdu[pos + off + 1];
            off += 2;
            if (u1 >= 0xD800u && u1 <= 0xDBFFu && off + 1 < avail) {
                uint32_t u2 = ((uint32_t)tpdu[pos + off] << 8) |
                              tpdu[pos + off + 1];
                if (u2 >= 0xDC00u && u2 <= 0xDFFFu) {
                    off += 2;
                    u1 = 0x10000u + (((u1 - 0xD800u) << 10) | (u2 - 0xDC00u));
                }
            }
            w = append_utf8_cp(u1, text_out, text_cap, w);
        }
        text_out[w] = '\0';
    } else {
        decode_gsm7(tpdu + pos, len - pos, udl, text_out, text_cap);
    }

    return dest_out[0] != '\0';
}

static uint8_t swapped_bcd_2digit(int v)
{
    int x = v % 100;
    return (uint8_t)(((x % 10) << 4) | (x / 10));
}

size_t ogs_sms_build_mt_deliver_tpdu(
        uint64_t from_imsi, const char *utf8_text,
        uint8_t *tpdu_out, size_t tpdu_cap)
{
    char oa_digits[16];
    size_t w = 0;
    bool use_ucs2;
    time_t now;
    struct tm tmv;

    if (!utf8_text || !tpdu_out || tpdu_cap < 180)
        return 0;

    ogs_snprintf(oa_digits, sizeof(oa_digits), "%015llu",
            (unsigned long long)from_imsi);
    use_ucs2 = has_non_ascii(utf8_text);

    tpdu_out[w++] = 0x04; /* SMS-DELIVER + TP-MMS=1 */
    tpdu_out[w++] = 15;   /* 15 digits */
    tpdu_out[w++] = 0x91; /* International E.164 */
    w += encode_semi_octets(oa_digits, tpdu_out + w, tpdu_cap - w);
    tpdu_out[w++] = 0x00; /* TP-PID */
    tpdu_out[w++] = use_ucs2 ? 0x08 : 0x00; /* TP-DCS */

    now = time(NULL);
    memset(&tmv, 0, sizeof(tmv));
#if defined(_WIN32)
    gmtime_s(&tmv, &now);
#else
    gmtime_r(&now, &tmv);
#endif
    tpdu_out[w++] = swapped_bcd_2digit(tmv.tm_year % 100);
    tpdu_out[w++] = swapped_bcd_2digit(tmv.tm_mon + 1);
    tpdu_out[w++] = swapped_bcd_2digit(tmv.tm_mday);
    tpdu_out[w++] = swapped_bcd_2digit(tmv.tm_hour);
    tpdu_out[w++] = swapped_bcd_2digit(tmv.tm_min);
    tpdu_out[w++] = swapped_bcd_2digit(tmv.tm_sec);
    tpdu_out[w++] = 0x00; /* UTC+0 */

    if (use_ucs2) {
        uint8_t ud[140];
        size_t ud_len = encode_utf8_to_ucs2be(utf8_text, ud, 140);
        tpdu_out[w++] = (uint8_t)ud_len;
        memcpy(tpdu_out + w, ud, ud_len);
        w += ud_len;
    } else {
        size_t slen = strlen(utf8_text);
        uint8_t ud[140];
        size_t ud_len;
        if (slen > 160)
            slen = 160;
        tpdu_out[w++] = (uint8_t)slen;
        ud_len = encode_gsm7(utf8_text, slen, ud, sizeof(ud));
        memcpy(tpdu_out + w, ud, ud_len);
        w += ud_len;
    }
    return w;
}

static void record_history_locked(const ogs_sms_record_t *rec)
{
    size_t idx;
    if (g_sms.history_count < OGS_SMS_MAX_HISTORY) {
        idx = (g_sms.history_head + g_sms.history_count) % OGS_SMS_MAX_HISTORY;
        g_sms.history_count++;
    } else {
        idx = g_sms.history_head;
        g_sms.history_head = (g_sms.history_head + 1) % OGS_SMS_MAX_HISTORY;
    }
    g_sms.history[idx] = *rec;
}

static void update_history_state_locked(uint64_t id, const char *state)
{
    size_t i;
    for (i = 0; i < g_sms.history_count; i++) {
        size_t idx = (g_sms.history_head + i) % OGS_SMS_MAX_HISTORY;
        if (g_sms.history[idx].id == id) {
            ogs_cpystrn(g_sms.history[idx].state, state,
                    sizeof(g_sms.history[idx].state));
            break;
        }
    }
}

static bool send_cp_frame(
        uint64_t to_imsi, uint8_t ti, uint8_t msg_type,
        const uint8_t *rp, size_t rp_len)
{
    uint8_t cp[256];
    size_t w = 0;

    if (!g_sms.send_cp_cb || (msg_type == 0x01 && rp_len > 250))
        return false;

    cp[w++] = (uint8_t)(((ti & 0x0F) << 4) | 0x09); /* PD=0x09 SMS */
    cp[w++] = msg_type;
    if (msg_type == 0x01 && rp && rp_len > 0) {
        cp[w++] = (uint8_t)rp_len;
        memcpy(cp + w, rp, rp_len);
        w += rp_len;
    }
    return g_sms.send_cp_cb(to_imsi, cp, w, g_sms.cb_user_data);
}

static bool deliver_mt_to_nas_ue(const ogs_sms_record_t *rec)
{
    uint8_t tpdu[200];
    uint8_t rp[210];
    size_t tpdu_len, w = 0;

    tpdu_len = ogs_sms_build_mt_deliver_tpdu(
            rec->from_imsi, rec->text, tpdu, sizeof(tpdu));
    if (tpdu_len == 0)
        return false;

    rp[w++] = 0x01; /* RP-DATA Network -> MS */
    rp[w++] = (uint8_t)(rec->id & 0xFF);
    rp[w++] = 0x00; /* RP-OA len = 0 */
    rp[w++] = 0x00; /* RP-DA len = 0 */
    rp[w++] = (uint8_t)tpdu_len;
    memcpy(rp + w, tpdu, tpdu_len);
    w += tpdu_len;

    return send_cp_frame(rec->to_imsi, 0, 0x01, rp, w);
}

/*
 * Forward MO NAS SMS as an RFC 3428 SIP MESSAGE to Kamailio IMS so a
 * VoLTE / VoNR satellite smartphone receives texts from NB-IoT terminals
 * directly on-board the LEO satellite (even in ocean island mode!).
 */
static bool forward_sms_to_kamailio_ims(const ogs_sms_record_t *rec)
{
#if !defined(_WIN32)
    char sip_pkt[1536];
    char from_id[20];
    size_t body_len;
    int pkt_len;
    struct sockaddr_in dst;
    bool sent_any = false;

    if (g_sms.sip_fd < 0)
        return false;
    if ((!g_sms.cfg.sip_ims_peer_addr[0] || g_sms.cfg.sip_ims_peer_port == 0) &&
        g_sms.cfg.sip_alt_nas_port == 0)
        return false;

    ogs_snprintf(from_id, sizeof(from_id), "%015llu",
            (unsigned long long)rec->from_imsi);
    body_len = strlen(rec->text);

    pkt_len = snprintf(sip_pkt, sizeof(sip_pkt),
            "MESSAGE sip:%s@%s SIP/2.0\r\n"
            "Via: SIP/2.0/UDP %s:%u;branch=z9hG4bKntnsms%llu\r\n"
            "Max-Forwards: 70\r\n"
            "From: <sip:%s@%s>;tag=ntn%llu\r\n"
            "To: <sip:%s@%s>\r\n"
            "Call-ID: ntn-sms-%llu-%llu@%s\r\n"
            "CSeq: 1 MESSAGE\r\n"
            "Content-Type: text/plain; charset=UTF-8\r\n"
            "Content-Length: %zu\r\n\r\n"
            "%s",
            rec->dest, g_sms.cfg.ims_domain,
            g_sms.cfg.sip_bind_addr, g_sms.cfg.sip_bind_port,
            (unsigned long long)rec->id,
            from_id, g_sms.cfg.ims_domain, (unsigned long long)rec->id,
            rec->dest, g_sms.cfg.ims_domain,
            (unsigned long long)rec->id, (unsigned long long)rec->ts,
            g_sms.cfg.ims_domain,
            body_len, rec->text);

    if (pkt_len <= 0 || (size_t)pkt_len >= sizeof(sip_pkt))
        return false;

    if (g_sms.cfg.sip_alt_nas_port > 0 &&
        g_sms.cfg.sip_alt_nas_port != g_sms.cfg.sip_bind_port) {
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons(g_sms.cfg.sip_alt_nas_port);
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (sendto(g_sms.sip_fd, sip_pkt, (size_t)pkt_len, 0,
                (const struct sockaddr *)&dst, sizeof(dst)) == pkt_len) {
            sent_any = true;
        }
    }

    if (g_sms.cfg.sip_ims_peer_addr[0] && g_sms.cfg.sip_ims_peer_port > 0) {
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons(g_sms.cfg.sip_ims_peer_port);
        if (inet_pton(AF_INET, g_sms.cfg.sip_ims_peer_addr, &dst.sin_addr) == 1) {
            if (sendto(g_sms.sip_fd, sip_pkt, (size_t)pkt_len, 0,
                    (const struct sockaddr *)&dst, sizeof(dst)) == pkt_len) {
                sent_any = true;
            }
        }
    }

    return sent_any;
#else
    (void)rec;
    return false;
#endif
}

int ogs_sms_nas_init(
        const ogs_sms_nas_cfg_t *cfg,
        ogs_sms_send_cp_cb_f send_cp_cb,
        void *cb_user_data,
        bool open_sip_socket)
{
    if (g_sms.initialized)
        ogs_sms_nas_final();

    memset(&g_sms, 0, sizeof(g_sms));
    g_sms.sip_fd = -1;
    g_sms.next_id = 1;
    if (cfg)
        g_sms.cfg = *cfg;
    if (!g_sms.cfg.ims_domain[0])
        ogs_cpystrn(g_sms.cfg.ims_domain,
                "ims.mnc070.mcc901.3gppnetwork.org",
                sizeof(g_sms.cfg.ims_domain));
    if (!g_sms.cfg.sip_bind_addr[0])
        ogs_cpystrn(g_sms.cfg.sip_bind_addr, "127.0.0.1",
                sizeof(g_sms.cfg.sip_bind_addr));

    g_sms.send_cp_cb = send_cp_cb;
    g_sms.cb_user_data = cb_user_data;

    ogs_thread_mutex_init(&g_sms.mutex);
    ogs_list_init(&g_sms.pending_list);
    g_sms.initialized = true;

#if !defined(_WIN32)
    if (g_sms.cfg.enable && open_sip_socket && g_sms.cfg.sip_bind_port > 0) {
        struct sockaddr_in sin;
        int reuse = 1;
        g_sms.sip_fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (g_sms.sip_fd >= 0) {
            int fl = fcntl(g_sms.sip_fd, F_GETFL, 0);
            if (fl >= 0)
                fcntl(g_sms.sip_fd, F_SETFL, fl | O_NONBLOCK);
            setsockopt(g_sms.sip_fd, SOL_SOCKET, SO_REUSEADDR,
                    &reuse, sizeof(reuse));
            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            sin.sin_port = htons(g_sms.cfg.sip_bind_port);
            if (inet_pton(AF_INET, g_sms.cfg.sip_bind_addr, &sin.sin_addr) != 1)
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (bind(g_sms.sip_fd, (const struct sockaddr *)&sin, sizeof(sin)) < 0) {
                ogs_warn("SMS-IMS SIP bridge bind(%s:%u) failed: %s",
                        g_sms.cfg.sip_bind_addr, g_sms.cfg.sip_bind_port,
                        strerror(errno));
                close(g_sms.sip_fd);
                g_sms.sip_fd = -1;
            } else {
                ogs_info("SMS-IMS SIP MESSAGE bridge listening on %s:%u",
                        g_sms.cfg.sip_bind_addr, g_sms.cfg.sip_bind_port);
            }
        }
    }
#else
    (void)open_sip_socket;
#endif
    return OGS_OK;
}

void ogs_sms_nas_final(void)
{
    sms_pending_node_t *p = NULL, *next = NULL;

    if (!g_sms.initialized)
        return;

    ogs_thread_mutex_lock(&g_sms.mutex);
#if !defined(_WIN32)
    if (g_sms.sip_fd >= 0) {
        close(g_sms.sip_fd);
        g_sms.sip_fd = -1;
    }
#endif
    ogs_list_for_each_safe(&g_sms.pending_list, next, p) {
        ogs_list_remove(&g_sms.pending_list, p);
        ogs_free(p);
    }
    g_sms.pending_count = 0;
    ogs_thread_mutex_unlock(&g_sms.mutex);

    ogs_thread_mutex_destroy(&g_sms.mutex);
    g_sms.initialized = false;
}

int ogs_sms_nas_sip_fd(void)
{
    return g_sms.initialized ? g_sms.sip_fd : -1;
}

static void enqueue_pending_locked(const ogs_sms_record_t *rec)
{
    sms_pending_node_t *node;
    if (g_sms.pending_count >= OGS_SMS_MAX_PENDING) {
        sms_pending_node_t *oldest = ogs_list_first(&g_sms.pending_list);
        if (oldest) {
            ogs_list_remove(&g_sms.pending_list, oldest);
            ogs_free(oldest);
            g_sms.pending_count--;
        }
    }
    node = ogs_calloc(1, sizeof(*node));
    if (!node)
        return;
    node->rec = *rec;
    ogs_list_add(&g_sms.pending_list, node);
    g_sms.pending_count++;
}

bool ogs_sms_nas_handle_uplink_cp(
        uint64_t from_imsi, const uint8_t *cp_pdu, size_t cp_len)
{
    uint8_t pd, rx_ti, reply_ti, cp_typ, rp_len, rp_mti;
    const uint8_t *rp;
    size_t pos;
    uint8_t oa_len, da_len, tp_len;
    ogs_sms_record_t rec;
    uint8_t rp_ack[2];

    if (!g_sms.initialized || !cp_pdu || cp_len < 2)
        return false;

    pd = cp_pdu[0] & 0x0F;
    rx_ti = (cp_pdu[0] >> 4) & 0x0F;
    reply_ti = (uint8_t)(rx_ti ^ 0x08u);
    cp_typ = cp_pdu[1];

    if (pd != 0x09)
        return false;
    if (cp_typ == 0x04) /* CP-ACK */
        return true;
    if (cp_typ != 0x01 || cp_len < 4)
        return false;

    rp_len = cp_pdu[2];
    if (3u + rp_len > cp_len || rp_len < 2)
        return false;

    rp = cp_pdu + 3;
    rp_mti = rp[0] & 0x07;

    /* Always acknowledge CP layer immediately (TS 24.011) */
    send_cp_frame(from_imsi, reply_ti, 0x04, NULL, 0);

    if (rp_mti == 0x02) /* RP-ACK from UE */
        return true;
    if (rp_mti != 0x00 || rp_len < 5)
        return false;

    pos = 2;
    oa_len = rp[pos++];
    if (pos + oa_len >= rp_len)
        return false;
    pos += oa_len;

    da_len = rp[pos++];
    if (pos + da_len >= rp_len)
        return false;
    pos += da_len;

    tp_len = rp[pos++];
    if (pos + tp_len > rp_len)
        return false;

    memset(&rec, 0, sizeof(rec));
    rec.from_imsi = from_imsi;
    rec.ts = (uint64_t)time(NULL);

    if (!ogs_sms_parse_mo_submit_tpdu(
            rp + pos, tp_len,
            rec.dest, sizeof(rec.dest),
            rec.text, sizeof(rec.text))) {
        ogs_cpystrn(rec.state, "failed", sizeof(rec.state));
    } else {
        rec.to_imsi = ogs_dbi_sqlite_resolve_dest_imsi(rec.dest);
        if (rec.to_imsi == 0 && strlen(rec.dest) == 15)
            rec.to_imsi = (uint64_t)strtoull(rec.dest, NULL, 10);
        ogs_cpystrn(rec.state, "stored", sizeof(rec.state));
    }

    /* Reply RP-ACK (Network -> MS, 0x03) */
    rp_ack[0] = 0x03;
    rp_ack[1] = rp[1];
    send_cp_frame(from_imsi, reply_ti, 0x01, rp_ack, sizeof(rp_ack));

    ogs_thread_mutex_lock(&g_sms.mutex);
    rec.id = g_sms.next_id++;
    record_history_locked(&rec);
    ogs_thread_mutex_unlock(&g_sms.mutex);

    if (strcmp(rec.state, "failed") == 0)
        return true;

    /*
     * 1) Try local NAS delivery (4G NB-IoT / 5G NAS UE);
     * 2) Also bridge via SIP MESSAGE to Kamailio IMS if target is on VoLTE/VoNR!
     */
    if (rec.to_imsi != 0 && deliver_mt_to_nas_ue(&rec)) {
        ogs_thread_mutex_lock(&g_sms.mutex);
        update_history_state_locked(rec.id, "delivered");
        ogs_thread_mutex_unlock(&g_sms.mutex);
    } else {
        bool ims_sent = forward_sms_to_kamailio_ims(&rec);
        ogs_thread_mutex_lock(&g_sms.mutex);
        if (rec.to_imsi != 0)
            enqueue_pending_locked(&rec);
        if (ims_sent)
            update_history_state_locked(rec.id, "ims_forwarded");
        ogs_thread_mutex_unlock(&g_sms.mutex);
    }

    return true;
}

bool ogs_sms_nas_submit_mt(
        uint64_t from_imsi, const char *dest_or_imsi, const char *utf8_text,
        char *err_buf, size_t err_buf_len)
{
    ogs_sms_record_t rec;
    uint64_t to_imsi;

    if (!g_sms.initialized || !dest_or_imsi || !dest_or_imsi[0] ||
        !utf8_text || !utf8_text[0]) {
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "invalid_sms", err_buf_len);
        return false;
    }

    to_imsi = ogs_dbi_sqlite_resolve_dest_imsi(dest_or_imsi);
    if (to_imsi == 0 && strlen(dest_or_imsi) == 15)
        to_imsi = (uint64_t)strtoull(dest_or_imsi, NULL, 10);
    if (to_imsi == 0) {
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "unknown_subscriber", err_buf_len);
        return false;
    }

    memset(&rec, 0, sizeof(rec));
    rec.from_imsi = from_imsi;
    rec.to_imsi = to_imsi;
    ogs_cpystrn(rec.dest, dest_or_imsi, sizeof(rec.dest));
    ogs_cpystrn(rec.text, utf8_text, sizeof(rec.text));
    ogs_cpystrn(rec.state, "stored", sizeof(rec.state));
    rec.ts = (uint64_t)time(NULL);

    ogs_thread_mutex_lock(&g_sms.mutex);
    rec.id = g_sms.next_id++;
    record_history_locked(&rec);
    ogs_thread_mutex_unlock(&g_sms.mutex);

    if (deliver_mt_to_nas_ue(&rec)) {
        ogs_thread_mutex_lock(&g_sms.mutex);
        update_history_state_locked(rec.id, "delivered");
        ogs_thread_mutex_unlock(&g_sms.mutex);
    } else {
        ogs_thread_mutex_lock(&g_sms.mutex);
        enqueue_pending_locked(&rec);
        ogs_thread_mutex_unlock(&g_sms.mutex);
    }
    return true;
}

size_t ogs_sms_nas_try_deliver_pending(uint64_t imsi)
{
    ogs_sms_record_t due[32];
    size_t due_count = 0, i, delivered = 0;
    sms_pending_node_t *p = NULL, *next = NULL;

    if (!g_sms.initialized || imsi == 0)
        return 0;

    ogs_thread_mutex_lock(&g_sms.mutex);
    ogs_list_for_each_safe(&g_sms.pending_list, next, p) {
        if (p->rec.to_imsi == imsi && due_count < 32) {
            due[due_count++] = p->rec;
            ogs_list_remove(&g_sms.pending_list, p);
            ogs_free(p);
            g_sms.pending_count--;
        }
    }
    ogs_thread_mutex_unlock(&g_sms.mutex);

    for (i = 0; i < due_count; i++) {
        if (deliver_mt_to_nas_ue(&due[i])) {
            delivered++;
            ogs_thread_mutex_lock(&g_sms.mutex);
            update_history_state_locked(due[i].id, "delivered");
            ogs_thread_mutex_unlock(&g_sms.mutex);
        } else {
            ogs_thread_mutex_lock(&g_sms.mutex);
            enqueue_pending_locked(&due[i]);
            ogs_thread_mutex_unlock(&g_sms.mutex);
        }
    }
    return delivered;
}

size_t ogs_sms_nas_list_recent(ogs_sms_record_t *out_recs, size_t max_recs)
{
    size_t n = 0, i;
    if (!g_sms.initialized || !out_recs || max_recs == 0)
        return 0;

    ogs_thread_mutex_lock(&g_sms.mutex);
    for (i = g_sms.history_count; i > 0 && n < max_recs; i--) {
        size_t idx = (g_sms.history_head + i - 1) % OGS_SMS_MAX_HISTORY;
        out_recs[n++] = g_sms.history[idx];
    }
    ogs_thread_mutex_unlock(&g_sms.mutex);
    return n;
}

static void extract_sip_uri_user(const char *hdr_line, char *out, size_t cap)
{
    const char *sip = strstr(hdr_line, "sip:");
    size_t w = 0;
    if (!sip)
        sip = strstr(hdr_line, "tel:");
    if (!sip) {
        out[0] = '\0';
        return;
    }
    sip += 4;
    if (*sip == '+')
        sip++;
    while (*sip && *sip != '@' && *sip != '>' && *sip != ';' &&
           *sip != ' ' && w + 1 < cap) {
        if (isdigit((unsigned char)*sip))
            out[w++] = *sip;
        sip++;
    }
    out[w] = '\0';
}

/*
 * Parse incoming RFC 3428 SIP MESSAGE from Kamailio IMS (VoLTE/VoNR smartphone
 * texting an NB-IoT terminal!) and reply SIP/2.0 202 Accepted.
 */
bool ogs_sms_handle_sip_message_packet(
        const char *sip_pkt, size_t pkt_len,
        char *sip_reply_out, size_t reply_cap)
{
    char via[256] = {0}, from_hdr[256] = {0}, to_hdr[256] = {0};
    char call_id[192] = {0}, cseq[96] = {0};
    char from_digits[32] = {0}, to_digits[32] = {0};
    const char *body_sep, *line, *end;
    uint64_t from_imsi = 0;
    bool ok;

    if (!sip_pkt || pkt_len < 24 || strncmp(sip_pkt, "MESSAGE ", 8) != 0)
        return false;

    extract_sip_uri_user(sip_pkt, to_digits, sizeof(to_digits));

    body_sep = strstr(sip_pkt, "\r\n\r\n");
    if (!body_sep)
        return false;

    line = sip_pkt;
    end = body_sep;
    while (line < end) {
        const char *eol = strstr(line, "\r\n");
        size_t llen = eol ? (size_t)(eol - line) : (size_t)(end - line);
        if (llen > 0 && llen < 250) {
            if (ogs_strncasecmp(line, "Via:", 4) == 0 && !via[0])
                ogs_cpystrn(via, line, llen + 1);
            else if (ogs_strncasecmp(line, "From:", 5) == 0)
                ogs_cpystrn(from_hdr, line, llen + 1);
            else if (ogs_strncasecmp(line, "To:", 3) == 0)
                ogs_cpystrn(to_hdr, line, llen + 1);
            else if (ogs_strncasecmp(line, "Call-ID:", 8) == 0)
                ogs_cpystrn(call_id, line, llen + 1);
            else if (ogs_strncasecmp(line, "CSeq:", 5) == 0)
                ogs_cpystrn(cseq, line, llen + 1);
        }
        if (!eol)
            break;
        line = eol + 2;
    }

    if (!to_digits[0] && to_hdr[0])
        extract_sip_uri_user(to_hdr, to_digits, sizeof(to_digits));
    if (from_hdr[0]) {
        extract_sip_uri_user(from_hdr, from_digits, sizeof(from_digits));
        from_imsi = ogs_dbi_sqlite_resolve_dest_imsi(from_digits);
        if (from_imsi == 0 && from_digits[0])
            from_imsi = (uint64_t)strtoull(from_digits, NULL, 10);
    }

    ok = ogs_sms_nas_submit_mt(from_imsi, to_digits, body_sep + 4, NULL, 0);

    if (sip_reply_out && reply_cap > 0) {
        snprintf(sip_reply_out, reply_cap,
                "SIP/2.0 %s\r\n"
                "%s\r\n"
                "%s\r\n"
                "%s;tag=ntnsmsc\r\n"
                "%s\r\n"
                "%s\r\n"
                "Content-Length: 0\r\n\r\n",
                ok ? "202 Accepted" : "404 Not Found",
                via, from_hdr, to_hdr, call_id, cseq);
    }
    return ok;
}

bool ogs_sms_nas_poll_sip(void)
{
#if !defined(_WIN32)
    char buf[2048];
    char reply[1024];
    struct sockaddr_in peer;
    socklen_t plen = sizeof(peer);
    ssize_t n;

    if (!g_sms.initialized || g_sms.sip_fd < 0)
        return false;

    n = recvfrom(g_sms.sip_fd, buf, sizeof(buf) - 1, 0,
            (struct sockaddr *)&peer, &plen);
    if (n > 0) {
        buf[n] = '\0';
        reply[0] = '\0';
        ogs_sms_handle_sip_message_packet(buf, (size_t)n, reply, sizeof(reply));
        if (reply[0]) {
            (void)sendto(g_sms.sip_fd, reply, strlen(reply), 0,
                    (const struct sockaddr *)&peer, plen);
        }
        return true;
    }
#endif
    return false;
}
