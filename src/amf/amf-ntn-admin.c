/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * Loopback Live Admin HTTP API (127.0.0.1:9092) & 1 Hz Atomic
 * status-amf.tsv Snapshot Exporter for TIENCHU Web NMS:
 *   - GET  /healthz
 *   - GET  /metrics
 *   - GET  /api/admin/apns
 *   - POST /api/admin/subscribers/reload
 *   - POST /api/admin/ue  (detach, release_s1/release_ng, page, disable_and_detach)
 *   - GET  /api/admin/sms
 *   - POST /api/admin/sms
 */

#include "context.h"
#include "amf-sm.h"
#include "amf-ntn-admin.h"
#include "nas-path.h"
#include "ngap-path.h"
#include "sbi-path.h"
#include "ogs-dbi.h"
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
        } else if (*p == '\t') {
            if (w + 3 >= dst_cap)
                break;
            dst[w++] = '\\';
            dst[w++] = 't';
        } else if (*p >= 32) {
            dst[w++] = (char)*p;
        }
        p++;
    }
    dst[w] = '\0';
    return w;
}

static const char *imsi_from_supi(const char *supi)
{
    if (!supi || !supi[0])
        return NULL;
    if (!strncmp(supi, "imsi-", 5) && strlen(supi + 5) == 15)
        return supi + 5;
    if (strlen(supi) == 15)
        return supi;
    return NULL;
}

static amf_ue_t *find_ue_by_imsi(const char *imsi)
{
    char supi[32];
    amf_ue_t *amf_ue;

    if (!imsi)
        return NULL;
    ogs_snprintf(supi, sizeof(supi), "imsi-%s", imsi);
    amf_ue = amf_ue_find_by_supi(supi);
    if (amf_ue)
        return amf_ue;
    return amf_ue_find_by_supi((char *)imsi);
}

static const char *rat_type_to_mode_str(OpenAPI_rat_type_e rat)
{
    switch (rat) {
    case OpenAPI_rat_type_NR_LEO:
        return "NR_LEO";
    case OpenAPI_rat_type_NR_MEO:
        return "NR_MEO";
    case OpenAPI_rat_type_NR_GEO:
        return "NR_GEO";
    case OpenAPI_rat_type_NR_OTHER_SAT:
        return "NR_OTHER_SAT";
    default:
        return "NR";
    }
}

static bool amf_ue_is_deregistered(const amf_ue_t *amf_ue)
{
    if (!amf_ue)
        return true;
    return OGS_FSM_CHECK(&amf_ue->sm, gmm_state_de_registered) ||
           OGS_FSM_CHECK(&amf_ue->sm, gmm_state_ue_context_will_remove);
}

static void write_status_tsv_snapshot(void)
{
    const char *tsv_path = amf_self()->ntn.snapshot_tsv_path;
    char tmp_path[320];
    FILE *fp;
    uint64_t epoch_ms;
    amf_gnb_t *gnb = NULL;
    amf_ue_t *amf_ue = NULL;
    uint32_t active_ues = 0, ims_ues = 0, internet_ues = 0;
    uint32_t free_default;
    long pid = 0;
    int sn;

    if (!tsv_path || !tsv_path[0])
        return;

#if !defined(_WIN32)
    pid = (long)getpid();
#endif
    ensure_parent_dir_mode(tsv_path);
    sn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", tsv_path, pid);
    if (sn < 0 || (size_t)sn >= sizeof(tmp_path))
        return;
    fp = fopen(tmp_path, "wb");
    if (!fp)
        return;

    ogs_list_for_each(&amf_self()->amf_ue_list, amf_ue) {
        if (!amf_ue_is_deregistered(amf_ue) && imsi_from_supi(amf_ue->supi))
            active_ues++;
    }
    free_default = (32768u > active_ues) ? (32768u - active_ues) : 0u;
    epoch_ms = (uint64_t)(ogs_time_now() / 1000LL);

    fprintf(fp, "M\t%llu\t0\t%u\t0\n",
            (unsigned long long)epoch_ms, free_default);
    fprintf(fp, "ng_setup_ok=%u\n", amf_self()->num_of_setup_gnb);
    fprintf(fp, "spgw_sessions=%u\n", active_ues);
    fprintf(fp, "spgw_dl_expired=0\n");
    fprintf(fp, "hss_shards=16\n");
    fprintf(fp, "admin_force_detaches=%llu\n",
            (unsigned long long)g_admin_force_detaches);

    ogs_list_for_each(&amf_self()->gnb_list, gnb) {
        char tacs_csv[256];
        size_t pos = 0;
        int i, primary_tac = -1;

        if (!gnb->setup_complete)
            continue;
        tacs_csv[0] = '\0';
        for (i = 0; i < gnb->num_of_supported_ta_list; i++) {
            uint32_t tac = gnb->supported_ta_list[i].tac.v;
            int n;
            if (i == 0)
                primary_tac = (int)tac;
            n = snprintf(tacs_csv + pos, sizeof(tacs_csv) - pos,
                    "%s%u", (i > 0) ? "," : "", (unsigned)tac);
            if (n > 0 && pos + (size_t)n < sizeof(tacs_csv))
                pos += (size_t)n;
        }
        fprintf(fp, "B\tn%u\t%u\t%d\t%s\t%s\n",
                gnb->gnb_id,
                (unsigned)gnb->id,
                primary_tac,
                gnb->ran_node_name[0] ? gnb->ran_node_name : "LEO-NTN-gNB",
                tacs_csv);
    }

    ogs_list_for_each(&amf_self()->amf_ue_list, amf_ue) {
        const char *imsi = imsi_from_supi(amf_ue->supi);
        const char *state_str;
        const char *mode_str;
        const char *dnn_str = "internet";
        char gnb_str[24] = "";
        amf_sess_t *sess = NULL;
        ran_ue_t *ran_ue;
        amf_gnb_t *serving = NULL;

        if (!imsi || amf_ue_is_deregistered(amf_ue))
            continue;

        if (CM_CONNECTED(amf_ue))
            state_str = "Connected";
        else
            state_str = "Idle";

        mode_str = rat_type_to_mode_str(amf_ue_rat_type(amf_ue));

        ogs_list_for_each(&amf_ue->sess_list, sess) {
            if (sess && sess->dnn && sess->dnn[0]) {
                dnn_str = sess->dnn;
                break;
            }
        }
        if (ogs_strcasecmp(dnn_str, "ims") == 0) {
            ims_ues++;
        } else {
            internet_ues++;
        }

        ran_ue = ran_ue_find_by_id(amf_ue->ran_ue_id);
        if (ran_ue)
            serving = amf_gnb_find_by_id(ran_ue->gnb_id);
        if (serving && serving->gnb_id_presence) {
            ogs_snprintf(gnb_str, sizeof(gnb_str), "n%u", serving->gnb_id);
        }

        fprintf(fp, "U\t%s\t0\t%s\t%s\t0\t0\t%s\t%u\t%s\t%s\t-\n",
                imsi,
                state_str,
                gnb_str,
                dnn_str,
                (unsigned)amf_ue->nr_tai.tac.v,
                mode_str,
                amf_ue->imeisv_bcd[0] ? amf_ue->imeisv_bcd : "-");
    }

    fprintf(fp, "A\t1\tinternet\t10.45.0.0/16\t10.45.0.1\t0\t65533\t%u\t%u\t2001:db8:cafe::/64\n",
            (65533u > internet_ues) ? (65533u - internet_ues) : 0u, internet_ues);
    fprintf(fp, "A\t2\tims\t10.46.0.0/16\t10.46.0.1\t0\t65533\t%u\t%u\t2001:db8:caff::/64\n",
            (65533u > ims_ues) ? (65533u - ims_ues) : 0u, ims_ues);
    fprintf(fp, "A\t3\tiot\t10.47.0.0/16\t10.47.0.1\t1\t65533\t65533\t0\t2001:db8:cb00::/64\n");

    fflush(fp);
    fclose(fp);
    (void)rename(tmp_path, tsv_path);
}

static bool has_matching_gnb_for_tai(const ogs_5gs_tai_t *nr_tai)
{
    amf_gnb_t *gnb = NULL;

    if (!nr_tai)
        return false;

    ogs_list_for_each(&amf_self()->gnb_list, gnb) {
        int i, j;

        if (!gnb->setup_complete || !gnb->sctp.sock ||
            gnb->sctp.sock->fd == INVALID_SOCKET)
            continue;

        for (i = 0; i < gnb->num_of_supported_ta_list; i++) {
            if (gnb->supported_ta_list[i].tac.v != nr_tai->tac.v)
                continue;
            for (j = 0; j < gnb->supported_ta_list[i].num_of_bplmn_list; j++) {
                if (memcmp(&gnb->supported_ta_list[i].bplmn_list[j].plmn_id,
                           &nr_tai->plmn_id, OGS_PLMN_ID_LEN) == 0)
                    return true;
            }
        }
    }
    return false;
}

static int handle_admin_ue_control(
        const char *action, const char *imsi,
        char *json_out, size_t json_cap)
{
    amf_ue_t *amf_ue;
    ran_ue_t *ran_ue;

    if (!imsi || strlen(imsi) != 15) {
        snprintf(json_out, json_cap, "{\"ok\":false,\"error\":\"invalid_imsi\"}");
        return 400;
    }

    if (strcmp(action, "disable_and_detach") == 0) {
        if (ogs_dbi_sqlite_is_enabled()) {
            ogs_dbi_sqlite_set_subscriber_enabled(imsi, false, NULL, 0);
        }
    }

    amf_ue = find_ue_by_imsi(imsi);
    if (!amf_ue || amf_ue_is_deregistered(amf_ue)) {
        if (strcmp(action, "disable_and_detach") == 0) {
            snprintf(json_out, json_cap, "{\"ok\":true}");
            return 200;
        }
        snprintf(json_out, json_cap, "{\"ok\":false,\"error\":\"ue_not_online\"}");
        return 200;
    }

    if (strcmp(action, "page") == 0) {
        if (CM_CONNECTED(amf_ue)) {
            snprintf(json_out, json_cap,
                    "{\"ok\":false,\"error\":\"ue_already_connected\"}");
            return 200;
        }
        if (!AMF_UE_HAVE_PAGING_PARAMETERS(amf_ue)) {
            snprintf(json_out, json_cap,
                    "{\"ok\":false,\"error\":\"missing_paging_parameters\"}");
            return 409;
        }
        if (!has_matching_gnb_for_tai(&amf_ue->nr_tai) ||
            ngap_send_paging(amf_ue) != OGS_OK) {
            snprintf(json_out, json_cap,
                    "{\"ok\":false,\"error\":\"no_matching_gnb_for_tai\"}");
            return 409;
        }
        snprintf(json_out, json_cap, "{\"ok\":true}");
        return 200;
    }

    if (strcmp(action, "release_s1") == 0 ||
        strcmp(action, "release_ng") == 0) {
        int xact_count;

        ran_ue = ran_ue_find_by_id(amf_ue->ran_ue_id);
        if (CM_IDLE(amf_ue) || !ran_ue || !RAN_UE_IS_SERVING(amf_ue, ran_ue)) {
            snprintf(json_out, json_cap,
                    "{\"ok\":false,\"error\":\"ue_already_idle\"}");
            return 200;
        }

        xact_count = amf_sess_xact_count(amf_ue);
        ran_ue->deactivation.group = NGAP_Cause_PR_nas;
        ran_ue->deactivation.cause = NGAP_CauseNas_normal_release;

        amf_sbi_send_deactivate_all_sessions(
                ran_ue, amf_ue, AMF_UPDATE_SM_CONTEXT_DEACTIVATED,
                NGAP_Cause_PR_nas, NGAP_CauseNas_normal_release);

        if (amf_sess_xact_count(amf_ue) == xact_count) {
            (void)ngap_send_ran_ue_context_release_command(
                    ran_ue, NGAP_Cause_PR_nas, NGAP_CauseNas_normal_release,
                    NGAP_UE_CTX_REL_NG_REMOVE_AND_UNLINK, 0);
        }
        snprintf(json_out, json_cap, "{\"ok\":true}");
        return 200;
    }

    if (strcmp(action, "detach") == 0 ||
        strcmp(action, "disable_and_detach") == 0) {
        int xact_count, r = OGS_DONE;
        bool has_pending_sbi;
        amf_nsmf_pdusession_sm_context_param_t param;
        const int state = AMF_NETWORK_INITIATED_IMPLICIT_DE_REGISTERED;

        g_admin_force_detaches++;
        ran_ue = ran_ue_find_by_id(amf_ue->ran_ue_id);
        if (ran_ue && RAN_UE_IS_SERVING(amf_ue, ran_ue) &&
            SECURITY_CONTEXT_IS_VALID(amf_ue) &&
            amf_ue->integrity_verified) {
            (void)nas_5gs_send_de_registration_request(
                    amf_ue,
                    OpenAPI_deregistration_reason_SUBSCRIPTION_WITHDRAWN,
                    OGS_5GMM_CAUSE_5GS_SERVICES_NOT_ALLOWED);
            CLEAR_AMF_UE_TIMER(amf_ue->t3522);
        }

        if (!OGS_FSM_CHECK(&amf_ue->sm, gmm_state_de_registered))
            OGS_FSM_TRAN(&amf_ue->sm, &gmm_state_de_registered);

        xact_count = amf_sess_xact_count(amf_ue);
        memset(&param, 0, sizeof(param));
        param.cause = OpenAPI_cause_REL_DUE_TO_UNSPECIFIED_REASON;
        param.ngApCause.group = NGAP_Cause_PR_nas;
        param.ngApCause.value = NGAP_CauseNas_deregister;
        param.ue_location = true;
        param.ue_timezone = true;

        (void)amf_sbi_send_release_all_sessions(NULL, amf_ue, state, &param);
        if (!AMF_SESSION_RELEASE_PENDING(amf_ue) &&
            amf_sess_xact_count(amf_ue) == xact_count) {
            r = amf_sbi_send_de_registration_cleanup(amf_ue, state);
        } else {
            r = OGS_OK;
        }

        has_pending_sbi = (r == OGS_OK) ||
            AMF_SESSION_RELEASE_PENDING(amf_ue) ||
            (amf_sess_xact_count(amf_ue) > 0) ||
            (ogs_list_count(&amf_ue->sbi.xact_list) > 0);

        if (ran_ue && !ran_ue->ue_ctx_rel_command_sent) {
            (void)ngap_send_ran_ue_context_release_command(
                    ran_ue, NGAP_Cause_PR_nas, NGAP_CauseNas_deregister,
                    has_pending_sbi ?
                        NGAP_UE_CTX_REL_NG_REMOVE_AND_UNLINK :
                        NGAP_UE_CTX_REL_UE_CONTEXT_REMOVE,
                    0);
        } else if (!has_pending_sbi) {
            amf_ue_remove(amf_ue);
        }
        snprintf(json_out, json_cap, "{\"ok\":true}");
        return 200;
    }

    snprintf(json_out, json_cap, "{\"ok\":false,\"error\":\"unknown_action\"}");
    return 400;
}

#if !defined(_WIN32)
#ifdef MSG_NOSIGNAL
#define ADMIN_SEND_FLAGS MSG_NOSIGNAL
#else
#define ADMIN_SEND_FLAGS 0
#endif

static bool send_all_http(int cfd, const char *buf, size_t len)
{
    size_t off = 0;

    while (off < len) {
        ssize_t s = send(cfd, buf + off, len - off, ADMIN_SEND_FLAGS);
        if (s < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (s == 0)
            return false;
        off += (size_t)s;
    }
    return true;
}

static bool extract_http_header(
        const char *req, size_t hdr_end_off, const char *name,
        char *out, size_t out_cap)
{
    size_t name_len = strlen(name);
    const char *line = req;
    const char *end = req + hdr_end_off;

    if (!out || out_cap == 0)
        return false;
    out[0] = '\0';

    while (line < end) {
        const char *eol = strstr(line, "\r\n");
        size_t llen = (eol && eol < end) ?
            (size_t)(eol - line) : (size_t)(end - line);

        if (llen > name_len &&
            ogs_strncasecmp(line, name, name_len) == 0 &&
            line[name_len] == ':') {
            const char *v = line + name_len + 1;
            const char *vend = line + llen;
            size_t vlen;

            while (v < vend && (*v == ' ' || *v == '\t'))
                v++;
            while (vend > v &&
                   (vend[-1] == ' ' || vend[-1] == '\t' || vend[-1] == '\r'))
                vend--;
            vlen = (size_t)(vend - v);
            if (vlen >= out_cap)
                vlen = out_cap - 1;
            if (vlen > 0)
                memcpy(out, v, vlen);
            out[vlen] = '\0';
            return true;
        }
        if (!eol || eol >= end)
            break;
        line = eol + 2;
    }
    return false;
}

static size_t parse_http_content_length(const char *req, size_t hdr_end_off)
{
    char val[32];

    if (!extract_http_header(req, hdr_end_off,
                "Content-Length", val, sizeof(val)))
        return 0;
    return (size_t)strtoul(val, NULL, 10);
}

static bool admin_token_matches(const char *expected, const char *got)
{
    size_t elen = strlen(expected);
    size_t glen = strlen(got);
    size_t i;
    unsigned char diff = (elen == glen) ? 0u : 1u;

    for (i = 0; i < elen; i++) {
        unsigned char g = (i < glen) ? (unsigned char)got[i] : 0u;
        diff |= (unsigned char)expected[i] ^ g;
    }
    return diff == 0u;
}

static const char *http_status_reason(int status)
{
    switch (status) {
    case 200: return "OK";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 404: return "Not Found";
    case 409: return "Conflict";
    default:  return "Error";
    }
}

static void handle_admin_http_client(int cfd)
{
    char req[4096];
    char body_buf[8192];
    char resp_hdr[512];
    size_t req_len = 0, hdr_end_off = 0, content_len = 0;
    bool have_hdr = false;
    char method[16] = {0}, path[128] = {0};
    const char *json_body;
    const char *expected_tok;
    int status = 200;
    const char *ctype = "application/json; charset=utf-8";

    while (req_len < sizeof(req) - 1) {
        ssize_t n = recv(cfd, req + req_len, sizeof(req) - 1 - req_len, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (n == 0)
            break;
        req_len += (size_t)n;
        req[req_len] = '\0';

        if (!have_hdr) {
            char *sep = strstr(req, "\r\n\r\n");
            if (sep) {
                have_hdr = true;
                hdr_end_off = (size_t)(sep - req) + 4u;
                content_len = parse_http_content_length(req, hdr_end_off);
                if (content_len > sizeof(req) - 1 - hdr_end_off)
                    content_len = sizeof(req) - 1 - hdr_end_off;
            }
        }
        if (have_hdr && req_len >= hdr_end_off + content_len)
            break;
    }

    if (req_len == 0 || !have_hdr)
        return;

    if (sscanf(req, "%15s %127s", method, path) != 2)
        return;

    json_body = req + hdr_end_off;
    body_buf[0] = '\0';

    expected_tok = getenv("EPC_ADMIN_TOKEN");
    if (expected_tok && expected_tok[0] != '\0' &&
        (strncmp(path, "/api/admin/", 11) == 0 ||
         strcmp(path, "/api/admin") == 0)) {
        char got_tok[256] = {0};
        if (!extract_http_header(req, hdr_end_off,
                    "X-EPC-Admin-Token", got_tok, sizeof(got_tok)) ||
            !admin_token_matches(expected_tok, got_tok)) {
            status = 401;
            snprintf(body_buf, sizeof(body_buf),
                    "{\"ok\":false,\"error\":\"unauthorized\"}");
            goto send_resp;
        }
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/healthz") == 0) {
        snprintf(body_buf, sizeof(body_buf),
                "{\"ok\":true,\"nf\":\"amf\",\"orbit\":\"%s\"}",
                amf_self()->ntn.orbit);
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/metrics") == 0) {
        ctype = "text/plain; version=0.0.4";
        snprintf(body_buf, sizeof(body_buf),
                "open5gs_ntn_gnbs %u\n"
                "open5gs_ntn_admin_force_detaches %llu\n",
                amf_self()->num_of_setup_gnb,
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
            char esc_txt[1024], esc_dst[128];
            char from_s[20], to_s[20];

            if (pos + 4 >= sizeof(body_buf))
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
        snprintf(body_buf, sizeof(body_buf),
                "{\"ok\":false,\"error\":\"not_found\"}");
    }

send_resp:
    snprintf(resp_hdr, sizeof(resp_hdr),
            "HTTP/1.1 %d %s\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %zu\r\n"
            "Connection: close\r\n\r\n",
            status, http_status_reason(status),
            ctype, strlen(body_buf));
    if (send_all_http(cfd, resp_hdr, strlen(resp_hdr)))
        (void)send_all_http(cfd, body_buf, strlen(body_buf));
}
#endif

int amf_ntn_admin_open(void)
{
    const amf_context_t *ctx = amf_self();
    g_last_tsv_us = 0;

#if !defined(_WIN32)
    if (ctx->ntn.admin_port > 0) {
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
            sin.sin_port = htons(ctx->ntn.admin_port);
            if (!ctx->ntn.admin_bind_addr[0] ||
                inet_pton(AF_INET, ctx->ntn.admin_bind_addr,
                    &sin.sin_addr) != 1) {
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            }
            if (bind(g_admin_listen_fd,
                    (const struct sockaddr *)&sin, sizeof(sin)) == 0 &&
                listen(g_admin_listen_fd, 16) == 0) {
                ogs_info("AMF NTN Live Admin HTTP API listening on %s:%u",
                        ctx->ntn.admin_bind_addr[0] ?
                            ctx->ntn.admin_bind_addr : "127.0.0.1",
                        ctx->ntn.admin_port);
            } else {
                ogs_warn("AMF NTN Admin bind(%u) failed: %s",
                        ctx->ntn.admin_port, strerror(errno));
                close(g_admin_listen_fd);
                g_admin_listen_fd = -1;
            }
        }
    }
#else
    (void)ctx;
#endif
    write_status_tsv_snapshot();
    return OGS_OK;
}

void amf_ntn_admin_close(void)
{
#if !defined(_WIN32)
    if (g_admin_listen_fd >= 0) {
        close(g_admin_listen_fd);
        g_admin_listen_fd = -1;
    }
#endif
}

void amf_ntn_admin_poll(void)
{
    ogs_time_t now = ogs_get_monotonic_time();

#if !defined(_WIN32)
    if (g_admin_listen_fd >= 0) {
        int i;
        for (i = 0; i < 4; i++) {
            struct sockaddr_in cli;
            socklen_t clen = sizeof(cli);
            struct timeval tv;
            int cfd = accept(g_admin_listen_fd,
                    (struct sockaddr *)&cli, &clen);
            if (cfd < 0)
                break;
            tv.tv_sec = 0;
            tv.tv_usec = 50000; /* 50 ms socket timeout */
            (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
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
