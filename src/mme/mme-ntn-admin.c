/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * Loopback Live Admin HTTP API (127.0.0.1:9091) & 1 Hz Atomic status.tsv
 * Snapshot Exporter for TIENCHU Web NMS Compatibility:
 *   - GET  /healthz
 *   - GET  /metrics
 *   - GET  /api/admin/apns
 *   - POST /api/admin/subscribers/reload
 *   - POST /api/admin/ue            (detach, release_s1, page, disable_and_detach)
 *   - GET  /api/admin/sms
 *   - POST /api/admin/sms
 */

#include "mme-context.h"
#include "mme-ntn-ciot.h"
#include "ogs-dbi.h"

#include "mme-gtp-path.h"
#include "mme-path.h"
#include "nas-path.h"
#include "s1ap-path.h"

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
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#endif

static int g_admin_listen_fd = -1;
static ogs_time_t g_last_tsv_us = 0;
static uint64_t g_admin_force_detaches = 0;

static void ensure_parent_dir_mode(const char *filepath)
{
#if !defined(_WIN32)
    char dir[256];
    char *slash;
    ogs_cpystrn(dir, filepath, sizeof(dir));
    slash = strrchr(dir, '/');
    if (slash && slash != dir) {
        *slash = '\0';
        (void)mkdir(dir, 0700);
    }
#else
    (void)filepath;
#endif
}

static bool extract_json_str(
        const char *json, const char *key, char *out, size_t out_cap)
{
    char pat[64];
    const char *p, *q;
    size_t w = 0;

    if (!out || out_cap == 0)
        return false;
    out[0] = '\0';
    if (!json || !key)
        return false;

    ogs_snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(json, pat);
    if (!p)
        return false;
    p += strlen(pat);
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
        p++;
    if (*p != ':')
        return false;
    p++;
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
        p++;
    if (*p != '"')
        return false;
    q = p + 1;
    while (*q && *q != '"' && w + 1 < out_cap) {
        if (*q == '\\' && q[1]) {
            q++;
            if (*q == 'n')
                out[w++] = '\n';
            else if (*q == 'r')
                out[w++] = '\r';
            else if (*q == 't')
                out[w++] = '\t';
            else
                out[w++] = *q;
            q++;
        } else {
            out[w++] = *q++;
        }
    }
    out[w] = '\0';
    return true;
}

static size_t json_escape(const char *src, char *dst, size_t dst_cap)
{
    size_t w = 0;
    const unsigned char *p = (const unsigned char *)(src ? src : "");
    if (!dst || dst_cap == 0)
        return 0;
    while (*p && w + 2 < dst_cap) {
        if (*p == '"' || *p == '\\') {
            if (w + 3 >= dst_cap)
                break;
            dst[w++] = '\\';
            dst[w++] = (char)*p;
        } else if (*p == '\n') {
            if (w + 3 >= dst_cap)
                break;
            dst[w++] = '\\';
            dst[w++] = 'n';
        } else if (*p == '\r') {
            if (w + 3 >= dst_cap)
                break;
            dst[w++] = '\\';
            dst[w++] = 'r';
        } else if (*p >= 32) {
            dst[w++] = (char)*p;
        }
        p++;
    }
    dst[w] = '\0';
    return w;
}

static void write_status_tsv_snapshot(void)
{
    const char *tsv_path = mme_self()->ntn.snapshot_tsv_path;
    char tmp_path[300];
    FILE *fp;
    uint64_t epoch_ms;
    mme_enb_t *enb = NULL;
    mme_ue_t *mme_ue = NULL;
    uint32_t active_ues = 0, ims_ues = 0, iot_ues = 0, internet_ues = 0;
    uint32_t free_default;
    ogs_t6a_stats_t t6a_st;

    if (!tsv_path || !tsv_path[0])
        return;

    ensure_parent_dir_mode(tsv_path);
#if !defined(_WIN32)
    ogs_snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld",
            tsv_path, (long)getpid());
#else
    ogs_snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", tsv_path);
#endif
    fp = fopen(tmp_path, "wb");
    if (!fp)
        return;

    ogs_scef_t6a_get_stats(&t6a_st);
    ogs_list_for_each(&mme_self()->mme_ue_list, mme_ue) {
        if (MME_UE_HAVE_IMSI(mme_ue))
            active_ues++;
    }
    free_default = (32768u > active_ues) ? (32768u - active_ues) : 0u;
    epoch_ms = (uint64_t)(ogs_time_now() / 1000LL);

    /* Header: M <stamp_ms> <overload> <free_ips> <gtpc_failures> */
    fprintf(fp, "M\t%llu\t0\t%u\t0\n",
            (unsigned long long)epoch_ms, free_default);

    /* Core metrics counters */
    fprintf(fp, "s1_setup_ok=%u\n", mme_self()->num_of_setup_enb);
    fprintf(fp, "s1_setup_fail=0\n");
    fprintf(fp, "spgw_sessions=%u\n", active_ues);
    fprintf(fp, "spgw_dl_expired=0\n");
    fprintf(fp, "hss_shards=16\n");
    fprintf(fp, "admin_force_detaches=%llu\n",
            (unsigned long long)g_admin_force_detaches);
    fprintf(fp, "scef_diameter_rx=%llu\n",
            (unsigned long long)(t6a_st.mt_packets + t6a_st.mo_dropped));
    fprintf(fp, "scef_diameter_tx=%llu\n",
            (unsigned long long)t6a_st.mo_packets);
    fprintf(fp, "scef_orbit_queued=%llu\n",
            (unsigned long long)t6a_st.orbit_queued);
    fprintf(fp, "scef_orbit_flushed=%llu\n",
            (unsigned long long)t6a_st.orbit_flushed);

    /* Connected Satellite / Gateway eNBs */
    ogs_list_for_each(&mme_self()->enb_list, enb) {
        char tacs_csv[256];
        size_t pos = 0;
        int i, primary_tac = -1;

        if (!enb->setup_complete)
            continue;
        tacs_csv[0] = '\0';
        for (i = 0; i < enb->num_of_supported_ta_list; i++) {
            uint16_t tac = enb->supported_ta_list[i].tac;
            int n;
            if (i == 0)
                primary_tac = (int)tac;
            n = snprintf(tacs_csv + pos, sizeof(tacs_csv) - pos,
                    "%s%u", (i > 0) ? "," : "", (unsigned)tac);
            if (n > 0 && pos + (size_t)n < sizeof(tacs_csv))
                pos += (size_t)n;
        }
        fprintf(fp, "B\t%u\t%u\t%d\t%s\t%s\n",
                enb->enb_id,
                (unsigned)enb->id,
                primary_tac,
                enb->enb_name[0] ? enb->enb_name : "LEO-NTN-eNB",
                tacs_csv);
    }

    /* Registered / Active UEs */
    ogs_list_for_each(&mme_self()->mme_ue_list, mme_ue) {
        const char *state_str;
        const char *mode_str;
        const char *apn_str = "internet";
        uint32_t ipv4_host = 0;
        char enb_str[24] = "";
        mme_sess_t *sess;

        if (!MME_UE_HAVE_IMSI(mme_ue))
            continue;

        if (ECM_CONNECTED(mme_ue))
            state_str = "Connected";
        else if (mme_ntn_ue_is_in_psm(mme_ue))
            state_str = "PSM";
        else
            state_str = "Idle";

        sess = mme_sess_first(mme_ue);
        if (sess && sess->session && sess->session->name) {
            apn_str = sess->session->name;
            if (!sess->ciot_non_ip) {
                if (sess->paa.session_type == OGS_PDU_SESSION_TYPE_IPV4V6)
                    ipv4_host = be32toh(sess->paa.both.addr);
                else if (sess->paa.session_type == OGS_PDU_SESSION_TYPE_IPV4)
                    ipv4_host = be32toh(sess->paa.addr);
            }
        }

        if (ogs_strcasecmp(apn_str, "ims") == 0) {
            ims_ues++;
            mode_str = "VoLTE";
        } else if (mme_ue->ciot.is_non_ip) {
            iot_ues++;
            mode_str = "Non-IP";
        } else if (mme_ue->ciot.cp_ciot_preferred) {
            iot_ues++;
            mode_str = "CP";
        } else {
            internet_ues++;
            mode_str = "UP";
        }

        if (mme_ue->last_enb_id_presence) {
            ogs_snprintf(enb_str, sizeof(enb_str), "%u", mme_ue->last_enb_id);
        }

        fprintf(fp, "U\t%s\t%u\t%s\t%s\t%llu\t%llu\t%s\t%u\t%s\t%s\t-\n",
                mme_ue->imsi_bcd,
                ipv4_host,
                state_str,
                enb_str,
                (unsigned long long)mme_ue->ciot.ul_cp_bytes,
                (unsigned long long)mme_ue->ciot.dl_cp_bytes,
                apn_str,
                (unsigned)mme_ue->tai.tac,
                mode_str,
                mme_ue->imeisv_bcd[0] ? mme_ue->imeisv_bcd : "-");
    }

    /* Standard NTN Multi-APN Pools (internet, ims, iot) */
    fprintf(fp, "A\t1\tinternet\t10.45.0.0/16\t10.45.0.1\t0\t65533\t%u\t%u\t2001:db8:cafe::/64\n",
            (65533u > internet_ues) ? (65533u - internet_ues) : 0u, internet_ues);
    fprintf(fp, "A\t2\tims\t10.46.0.0/16\t10.46.0.1\t0\t65533\t%u\t%u\t2001:db8:caff::/64\n",
            (65533u > ims_ues) ? (65533u - ims_ues) : 0u, ims_ues);
    fprintf(fp, "A\t3\tiot\t10.47.0.0/16\t10.47.0.1\t1\t65533\t%u\t%u\t2001:db8:cb00::/64\n",
            (65533u > iot_ues) ? (65533u - iot_ues) : 0u, iot_ues);

    fflush(fp);
    fclose(fp);
    (void)rename(tmp_path, tsv_path);
}

static int handle_admin_ue_control(
        const char *action, const char *imsi,
        char *json_out, size_t json_cap)
{
    mme_ue_t *mme_ue;
    enb_ue_t *enb_ue;

    if (!imsi || strlen(imsi) != 15) {
        snprintf(json_out, json_cap, "{\"ok\":false,\"error\":\"invalid_imsi\"}");
        return 400;
    }

    if (strcmp(action, "disable_and_detach") == 0) {
        if (ogs_dbi_sqlite_is_enabled()) {
            ogs_dbi_sqlite_set_subscriber_enabled(imsi, false, NULL, 0);
        }
    }

    mme_ue = mme_ue_find_by_imsi_bcd(imsi);
    if (!mme_ue) {
        if (strcmp(action, "disable_and_detach") == 0) {
            snprintf(json_out, json_cap, "{\"ok\":true}");
            return 200;
        }
        snprintf(json_out, json_cap, "{\"ok\":false,\"error\":\"ue_not_online\"}");
        return 200;
    }

    if (strcmp(action, "page") == 0) {
        if (ECM_CONNECTED(mme_ue)) {
            snprintf(json_out, json_cap,
                    "{\"ok\":false,\"error\":\"ue_already_connected\"}");
            return 200;
        }
        if (mme_ntn_ue_is_in_psm(mme_ue)) {
            snprintf(json_out, json_cap,
                    "{\"ok\":false,\"error\":\"ue_in_psm\"}");
            return 200;
        }
        mme_ntn_send_paging(mme_ue, S1AP_CNDomain_ps);
        snprintf(json_out, json_cap, "{\"ok\":true}");
        return 200;
    }

    if (strcmp(action, "release_s1") == 0) {
        if (ECM_IDLE(mme_ue)) {
            snprintf(json_out, json_cap,
                    "{\"ok\":false,\"error\":\"ue_already_idle\"}");
            return 200;
        }
        enb_ue = enb_ue_find_by_id(mme_ue->enb_ue_id);
        if (enb_ue) {
            mme_s11u_abort(mme_ue);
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
        snprintf(json_out, json_cap, "{\"ok\":true}");
        return 200;
    }

    if (strcmp(action, "detach") == 0 ||
        strcmp(action, "disable_and_detach") == 0) {
        g_admin_force_detaches++;
        mme_s11u_abort(mme_ue);
        enb_ue = enb_ue_find_by_id(mme_ue->enb_ue_id);
        if (enb_ue && SECURITY_CONTEXT_IS_VALID(mme_ue)) {
            mme_ue->detach_type = MME_DETACH_TYPE_MME_EXPLICIT;
            mme_ue->nas_eps.type = MME_EPS_TYPE_DETACH_REQUEST_TO_UE;
            mme_ue->nas_eps.detach.value =
                OGS_NAS_DETACH_TYPE_TO_UE_RE_ATTACH_NOT_REQUIRED;
            (void)nas_eps_send_detach_request(mme_ue);
            CLEAR_MME_UE_TIMER(mme_ue->t3422);
        }
        if (SESSION_CONTEXT_IS_AVAILABLE(mme_ue) && mme_sess_count(mme_ue) > 0) {
            int xact_count = mme_ue_xact_count(
                    mme_ue, OGS_GTP_LOCAL_ORIGINATOR);
            mme_gtp_send_delete_all_sessions(
                    enb_ue, mme_ue,
                    OGS_GTP_DELETE_SEND_RELEASE_WITH_UE_CONTEXT_REMOVE);
            if (mme_ue_xact_count(mme_ue, OGS_GTP_LOCAL_ORIGINATOR) ==
                    xact_count &&
                !MME_SESSION_RELEASE_PENDING(mme_ue)) {
                if (enb_ue) {
                    s1ap_send_ue_context_release_command(
                            enb_ue, S1AP_Cause_PR_nas, S1AP_CauseNas_detach,
                            S1AP_UE_CTX_REL_UE_CONTEXT_REMOVE, 0);
                } else {
                    MME_UE_REMOVE_WITH_PAGING_FAIL(mme_ue);
                }
            }
        } else if (enb_ue) {
            s1ap_send_ue_context_release_command(
                    enb_ue, S1AP_Cause_PR_nas, S1AP_CauseNas_detach,
                    S1AP_UE_CTX_REL_UE_CONTEXT_REMOVE, 0);
        } else {
            MME_UE_REMOVE_WITH_PAGING_FAIL(mme_ue);
        }
        snprintf(json_out, json_cap, "{\"ok\":true}");
        return 200;
    }

    snprintf(json_out, json_cap, "{\"ok\":false,\"error\":\"unknown_action\"}");
    return 400;
}

#if !defined(_WIN32)
static bool extract_http_header(
        const char *req, const char *hdr_end,
        const char *name, char *out, size_t out_cap)
{
    size_t name_len;
    const char *line;

    if (!out || out_cap == 0)
        return false;
    out[0] = '\0';
    if (!req || !hdr_end || !name)
        return false;

    name_len = strlen(name);
    line = strstr(req, "\r\n");
    if (!line || line >= hdr_end)
        return false;
    line += 2;

    while (line < hdr_end) {
        const char *eol = strstr(line, "\r\n");
        if (!eol || eol > hdr_end)
            eol = hdr_end;
        if ((size_t)(eol - line) > name_len &&
            ogs_strncasecmp(line, name, name_len) == 0 &&
            line[name_len] == ':') {
            const char *v = line + name_len + 1;
            const char *ve = eol;
            size_t vlen;
            while (v < ve && (*v == ' ' || *v == '\t'))
                v++;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t'))
                ve--;
            vlen = (size_t)(ve - v);
            if (vlen >= out_cap)
                vlen = out_cap - 1;
            memcpy(out, v, vlen);
            out[vlen] = '\0';
            return true;
        }
        if (eol >= hdr_end)
            break;
        line = eol + 2;
    }
    return false;
}

static bool send_all_bytes(int fd, const char *buf, size_t len)
{
    size_t off = 0;
    int flags =
#ifdef MSG_NOSIGNAL
        MSG_NOSIGNAL;
#else
        0;
#endif
    while (off < len) {
        ssize_t w = send(fd, buf + off, len - off, flags);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (w == 0)
            return false;
        off += (size_t)w;
    }
    return true;
}

static const char *http_status_reason(int status)
{
    switch (status) {
    case 200:
        return "OK";
    case 400:
        return "Bad Request";
    case 401:
        return "Unauthorized";
    case 404:
        return "Not Found";
    default:
        return "Error";
    }
}

static void handle_admin_http_client(int cfd)
{
    char req[4096];
    char body_buf[8192];
    char resp_hdr[512];
    struct timeval tv;
    size_t total = 0, content_len = 0;
    bool have_hdr = false;
    char *hdr_end = NULL;
    char method[16] = {0}, path[128] = {0};
    const char *json_body = "";
    const char *expected_tok;
    int status = 200;
    const char *ctype = "application/json; charset=utf-8";

    tv.tv_sec = 0;
    tv.tv_usec = 50000;
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    while (total < sizeof(req) - 1) {
        ssize_t n = recv(cfd, req + total, sizeof(req) - 1 - total, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (n == 0)
            break;
        total += (size_t)n;
        req[total] = '\0';

        if (!have_hdr) {
            hdr_end = strstr(req, "\r\n\r\n");
            if (hdr_end) {
                char cl_str[32];
                have_hdr = true;
                if (extract_http_header(req, hdr_end,
                        "Content-Length", cl_str, sizeof(cl_str))) {
                    unsigned long cl = strtoul(cl_str, NULL, 10);
                    size_t max_body = sizeof(req) - 1 -
                        (size_t)((hdr_end + 4) - req);
                    content_len = (cl > max_body) ? max_body : (size_t)cl;
                }
            }
        }
        if (have_hdr) {
            size_t rx_body = total - (size_t)((hdr_end + 4) - req);
            if (rx_body >= content_len)
                break;
        }
    }

    if (total == 0)
        return;
    req[total] = '\0';

    if (sscanf(req, "%15s %127s", method, path) != 2)
        return;

    if (hdr_end)
        json_body = hdr_end + 4;
    body_buf[0] = '\0';

    expected_tok = getenv("EPC_ADMIN_TOKEN");
    if (expected_tok && expected_tok[0] != '\0' &&
        strncmp(path, "/api/admin", 10) == 0) {
        char got_tok[256];
        if (!hdr_end ||
            !extract_http_header(req, hdr_end,
                "X-EPC-Admin-Token", got_tok, sizeof(got_tok)) ||
            strcmp(got_tok, expected_tok) != 0) {
            status = 401;
            snprintf(body_buf, sizeof(body_buf),
                    "{\"ok\":false,\"error\":\"unauthorized\"}");
            goto send_resp;
        }
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/healthz") == 0) {
        snprintf(body_buf, sizeof(body_buf),
                "{\"ok\":true,\"orbit\":\"%s\",\"regenerative\":%s}",
                mme_self()->ntn.ntn_orbit,
                mme_self()->ntn.regenerative_payload ? "true" : "false");
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/metrics") == 0) {
        ogs_t6a_stats_t st;
        ogs_scef_t6a_get_stats(&st);
        ctype = "text/plain; version=0.0.4";
        snprintf(body_buf, sizeof(body_buf),
                "open5gs_ntn_enbs %u\n"
                "open5gs_ntn_t6a_mo_packets %llu\n"
                "open5gs_ntn_t6a_mt_packets %llu\n"
                "open5gs_ntn_t6a_orbit_queued %llu\n"
                "open5gs_ntn_t6a_orbit_flushed %llu\n"
                "open5gs_ntn_admin_force_detaches %llu\n",
                mme_self()->num_of_setup_enb,
                (unsigned long long)st.mo_packets,
                (unsigned long long)st.mt_packets,
                (unsigned long long)st.orbit_queued,
                (unsigned long long)st.orbit_flushed,
                (unsigned long long)g_admin_force_detaches);
    } else if (strcmp(method, "GET") == 0 &&
               strcmp(path, "/api/admin/apns") == 0) {
        snprintf(body_buf, sizeof(body_buf),
                "{\"ok\":true,\"apns\":["
                "{\"apn_id\":1,\"apn\":\"internet\",\"cidr\":\"10.45.0.0/16\","
                "\"gateway\":\"10.45.0.1\",\"isolate_ues\":false},"
                "{\"apn_id\":2,\"apn\":\"ims\",\"cidr\":\"10.46.0.0/16\","
                "\"gateway\":\"10.46.0.1\",\"isolate_ues\":false},"
                "{\"apn_id\":3,\"apn\":\"iot\",\"cidr\":\"10.47.0.0/16\","
                "\"gateway\":\"10.47.0.1\",\"isolate_ues\":true}"
                "]}");
    } else if (strcmp(method, "POST") == 0 &&
               strcmp(path, "/api/admin/subscribers/reload") == 0) {
        if (ogs_dbi_sqlite_is_enabled())
            ogs_dbi_sqlite_sync(true);
        snprintf(body_buf, sizeof(body_buf), "{\"ok\":true}");
    } else if (strcmp(method, "POST") == 0 &&
               (strcmp(path, "/api/admin/ue") == 0 ||
                strcmp(path, "/api/admin/ue_action") == 0)) {
        char action[32], imsi[32];
        extract_json_str(json_body, "action", action, sizeof(action));
        extract_json_str(json_body, "imsi", imsi, sizeof(imsi));
        status = handle_admin_ue_control(
                action, imsi, body_buf, sizeof(body_buf));
    } else if (strcmp(method, "GET") == 0 &&
               strcmp(path, "/api/admin/sms") == 0) {
        ogs_sms_record_t recs[64];
        size_t cnt = ogs_sms_nas_list_recent(recs, 64);
        size_t pos = 0, i;
        int sn;

        sn = snprintf(body_buf, sizeof(body_buf), "{\"ok\":true,\"sms\":[");
        if (sn > 0 && (size_t)sn < sizeof(body_buf) - 4)
            pos = (size_t)sn;
        for (i = 0; i < cnt; i++) {
            char esc_txt[512], esc_dst[64];
            char from_s[20], to_s[20];

            if (pos >= sizeof(body_buf) - 4)
                break;
            json_escape(recs[i].text, esc_txt, sizeof(esc_txt));
            json_escape(recs[i].dest, esc_dst, sizeof(esc_dst));
            ogs_snprintf(from_s, sizeof(from_s), "%015llu",
                    (unsigned long long)recs[i].from_imsi);
            ogs_snprintf(to_s, sizeof(to_s), "%015llu",
                    (unsigned long long)recs[i].to_imsi);
            sn = snprintf(body_buf + pos, sizeof(body_buf) - pos,
                    "%s{\"id\":%llu,\"from\":\"%s\",\"to\":\"%s\","
                    "\"dest\":\"%s\",\"text\":\"%s\",\"state\":\"%s\","
                    "\"ts\":%llu}",
                    (i > 0) ? "," : "",
                    (unsigned long long)recs[i].id,
                    from_s, to_s, esc_dst, esc_txt, recs[i].state,
                    (unsigned long long)recs[i].ts);
            if (sn < 0 || (size_t)sn >= sizeof(body_buf) - pos - 4) {
                body_buf[pos] = '\0';
                break;
            }
            pos += (size_t)sn;
        }
        snprintf(body_buf + pos, sizeof(body_buf) - pos, "]}");
    } else if (strcmp(method, "POST") == 0 &&
               strcmp(path, "/api/admin/sms") == 0) {
        char imsi[32], text[512], err[64] = {0};
        extract_json_str(json_body, "imsi", imsi, sizeof(imsi));
        extract_json_str(json_body, "text", text, sizeof(text));
        if (ogs_sms_nas_submit_mt(0, imsi, text, err, sizeof(err))) {
            snprintf(body_buf, sizeof(body_buf), "{\"ok\":true}");
        } else {
            snprintf(body_buf, sizeof(body_buf),
                    "{\"ok\":false,\"error\":\"%s\"}",
                    err[0] ? err : "sms_failed");
        }
    } else {
        status = 404;
        snprintf(body_buf, sizeof(body_buf), "{\"ok\":false,\"error\":\"not_found\"}");
    }

send_resp:
    snprintf(resp_hdr, sizeof(resp_hdr),
            "HTTP/1.1 %d %s\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %zu\r\n"
            "Connection: close\r\n\r\n",
            status, http_status_reason(status),
            ctype, strlen(body_buf));
    if (send_all_bytes(cfd, resp_hdr, strlen(resp_hdr)))
        (void)send_all_bytes(cfd, body_buf, strlen(body_buf));
}
#endif

int mme_ntn_admin_open(void)
{
    const mme_ntn_cfg_t *cfg = &mme_self()->ntn;
    g_last_tsv_us = 0;

#if !defined(_WIN32)
    if (cfg->admin_port > 0) {
        struct sockaddr_in sin;
        int reuse = 1, fl;

        g_admin_listen_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (g_admin_listen_fd >= 0) {
            fl = fcntl(g_admin_listen_fd, F_GETFL, 0);
            if (fl >= 0)
                fcntl(g_admin_listen_fd, F_SETFL, fl | O_NONBLOCK);
            setsockopt(g_admin_listen_fd, SOL_SOCKET, SO_REUSEADDR,
                    &reuse, sizeof(reuse));
            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            sin.sin_port = htons(cfg->admin_port);
            if (!cfg->admin_bind_addr[0] ||
                inet_pton(AF_INET, cfg->admin_bind_addr, &sin.sin_addr) != 1) {
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            }
            if (bind(g_admin_listen_fd,
                    (const struct sockaddr *)&sin, sizeof(sin)) == 0 &&
                listen(g_admin_listen_fd, 16) == 0) {
                ogs_info("MME NTN Live Admin HTTP API listening on %s:%u",
                        cfg->admin_bind_addr[0] ?
                            cfg->admin_bind_addr : "127.0.0.1",
                        cfg->admin_port);
            } else {
                ogs_warn("MME NTN Admin bind(%u) failed: %s",
                        cfg->admin_port, strerror(errno));
                close(g_admin_listen_fd);
                g_admin_listen_fd = -1;
            }
        }
    }
#else
    (void)cfg;
#endif
    write_status_tsv_snapshot();
    return OGS_OK;
}

void mme_ntn_admin_close(void)
{
#if !defined(_WIN32)
    if (g_admin_listen_fd >= 0) {
        close(g_admin_listen_fd);
        g_admin_listen_fd = -1;
    }
#endif
}

void mme_ntn_admin_poll(void)
{
    ogs_time_t now = ogs_get_monotonic_time();

#if !defined(_WIN32)
    if (g_admin_listen_fd >= 0) {
        int i;
        for (i = 0; i < 4; i++) {
            struct sockaddr_in cli;
            socklen_t clen = sizeof(cli);
            int cfd = accept(g_admin_listen_fd,
                    (struct sockaddr *)&cli, &clen);
            if (cfd < 0)
                break;
            handle_admin_http_client(cfd);
            close(cfd);
        }
    }
#endif

    if (now - g_last_tsv_us >= ogs_time_from_sec(1)) {
        g_last_tsv_us = now;
        write_status_tsv_snapshot();
    }
}
