/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * Pure-C DBI dispatcher when built without libmongoc/libbson (-Dmongodb=disabled)
 * for ultra-lightweight spaceborne ARM64 (aarch64-linux-gnu) deployments.
 */

#include "ogs-dbi.h"

#ifndef OGS_HAVE_MONGODB

int __ogs_dbi_domain;
static ogs_mongoc_t self;

static void ensure_dbi_log_domain(void)
{
    if (__ogs_dbi_domain == 0)
        ogs_log_install_domain(&__ogs_dbi_domain, "dbi", ogs_core()->log.level);
}

int ogs_mongoc_init(const char *db_uri)
{
    (void)db_uri;
    ensure_dbi_log_domain();
    ogs_error("Built with -Dmongodb=disabled; use db_uri: sqlite://<path>");
    return OGS_ERROR;
}

void ogs_mongoc_final(void)
{
}

ogs_mongoc_t *ogs_mongoc(void)
{
    return &self;
}

int ogs_dbi_mongodb_init(const char *db_uri)
{
    ensure_dbi_log_domain();
    if (!db_uri)
        return OGS_OK;
    if (!db_uri[0]) {
        ogs_error("Empty db_uri");
        return OGS_ERROR;
    }
    if (ogs_dbi_sqlite_uri_is_sqlite(db_uri))
        return ogs_dbi_sqlite_init(db_uri);

    ogs_error("MongoDB support is disabled at build time; set db_uri: sqlite://<path>");
    return OGS_ERROR;
}

void ogs_dbi_mongodb_final(void)
{
    ogs_dbi_sqlite_final();
}

int ogs_dbi_subscriber_file_init(const char *path)
{
    if (!path)
        return OGS_OK;
    ogs_error("YAML subscriber_file requires libbson; use db_uri: sqlite://<path>");
    return OGS_ERROR;
}

void ogs_dbi_subscriber_file_final(void)
{
}

int ogs_dbi_parse_policy_conf(ogs_yaml_iter_t *parent)
{
    (void)parent;
    ensure_dbi_log_domain();
    ogs_warn("Ignoring inline PCF `policy` configuration (built with "
            "-Dmongodb=disabled; use SQLite subscriber_sessions/"
            "subscriber_pcc_rules)");
    return OGS_OK;
}

int ogs_dbi_parse_pcrf_policy_conf(ogs_yaml_iter_t *parent)
{
    (void)parent;
    ensure_dbi_log_domain();
    ogs_warn("Ignoring inline PCRF `policy` configuration (built with "
            "-Dmongodb=disabled; use SQLite subscriber_sessions/"
            "subscriber_pcc_rules)");
    return OGS_OK;
}

int ogs_dbi_parse_qos_profiles_conf(ogs_yaml_iter_t *parent)
{
    ogs_yaml_iter_t list, iter;
    if (!parent)
        return OGS_OK;

    /* Minimal QoS profile parser without libbson for VoLTE/VoNR audio/video */
    ogs_yaml_iter_recurse(parent, &list);
    while (ogs_yaml_iter_next(&list)) {
        const char *ref = NULL, *media = NULL;
        uint8_t qidx = 0;
        bool qidx_invalid = false;
        ogs_dbi_qos_profile_t *prof;
        ogs_dbi_policy_context_t *ctx = ogs_dbi_policy_self();

        if (ctx->num_of_qos_profile >= OGS_DBI_MAX_NUM_OF_QOS_PROFILE)
            break;

        ogs_yaml_iter_recurse(&list, &iter);
        while (ogs_yaml_iter_next(&iter)) {
            const char *k = ogs_yaml_iter_key(&iter);
            const char *v = ogs_yaml_iter_value(&iter);
            if (!k || !v)
                continue;
            if (strcmp(k, "reference") == 0)
                ref = v;
            else if (strcmp(k, "media_type") == 0)
                media = v;
            else if (strcmp(k, "5qi") == 0 || strcmp(k, "qci") == 0 ||
                     strcmp(k, "qos_index") == 0) {
                char *endp = NULL;
                long val = strtol(v, &endp, 10);
                int aval = atoi(v);
                if (endp && endp != v && *endp == '\0' &&
                        aval >= 1 && aval <= 255 &&
                        val >= 1 && val <= 255) {
                    qidx = (uint8_t)aval;
                } else {
                    ensure_dbi_log_domain();
                    ogs_warn("Ignoring invalid qos_profiles %s [%s]", k, v);
                    qidx = 0;
                    qidx_invalid = true;
                }
            }
        }
        if (qidx == 0 || qidx_invalid)
            continue;

        prof = &ctx->qos_profile[ctx->num_of_qos_profile++];
        memset(prof, 0, sizeof(*prof));
        if (ref)
            prof->reference = ogs_strdup(ref);
        if (media) {
            if (ogs_strcasecmp(media, "audio") == 0)
                prof->media_type = OGS_DBI_MEDIA_TYPE_AUDIO;
            else if (ogs_strcasecmp(media, "video") == 0)
                prof->media_type = OGS_DBI_MEDIA_TYPE_VIDEO;
            else if (ogs_strcasecmp(media, "control") == 0)
                prof->media_type = OGS_DBI_MEDIA_TYPE_CONTROL;
            else if (ogs_strcasecmp(media, "application") == 0)
                prof->media_type = OGS_DBI_MEDIA_TYPE_APPLICATION;
        }
        prof->qos_index = qidx;
    }
    return OGS_OK;
}

int ogs_dbi_parse_policy_file(const char *path)
{
    if (!path)
        return OGS_OK;
    ogs_error("YAML policy_file requires libbson; use db_uri: sqlite://<path>");
    return OGS_ERROR;
}

int ogs_dbi_equipment_file_init(const char *path)
{
    if (!path)
        return OGS_OK;
    ogs_error("YAML equipment_file requires libbson; use db_uri: sqlite://<path>");
    return OGS_ERROR;
}

void ogs_dbi_equipment_file_final(void)
{
}

const ogs_dbi_eir_record_t *ogs_dbi_file_equipment_find(
        const char *supi, const char *pei)
{
    (void)supi;
    (void)pei;
    return NULL;
}

int ogs_dbi_auth_info(char *supi, ogs_dbi_auth_info_t *auth_info)
{
    if (ogs_dbi_sqlite_is_enabled())
        return ogs_dbi_sqlite_auth_info(supi, auth_info);
    return OGS_ERROR;
}

int ogs_dbi_update_sqn(char *supi, uint64_t sqn)
{
    if (ogs_dbi_sqlite_is_enabled())
        return ogs_dbi_sqlite_update_sqn(supi, sqn);
    return OGS_ERROR;
}

int ogs_dbi_increment_sqn(char *supi)
{
    if (ogs_dbi_sqlite_is_enabled())
        return ogs_dbi_sqlite_increment_sqn(supi);
    return OGS_ERROR;
}

int ogs_dbi_update_imeisv(char *supi, char *imeisv)
{
    if (ogs_dbi_sqlite_is_enabled())
        return ogs_dbi_sqlite_update_imeisv(supi, imeisv);
    return OGS_OK;
}

int ogs_dbi_update_mme(
        char *supi, char *mme_host, char *mme_realm, bool purge_flag)
{
    if (ogs_dbi_sqlite_is_enabled())
        return ogs_dbi_sqlite_update_mme(supi, mme_host, mme_realm, purge_flag);
    return OGS_OK;
}

int ogs_dbi_subscription_data(
        char *supi, ogs_subscription_data_t *subscription_data)
{
    if (ogs_dbi_sqlite_is_enabled())
        return ogs_dbi_sqlite_subscription_data(supi, subscription_data);
    return OGS_ERROR;
}

int ogs_dbi_session_data(
        const char *supi, const ogs_plmn_id_t *plmn_id,
        const ogs_s_nssai_t *s_nssai, const char *dnn,
        ogs_session_data_t *session_data)
{
    int rv;
    rv = ogs_dbi_policy_session_data(supi, plmn_id, s_nssai, dnn, session_data);
    if (rv == OGS_NOTFOUND && ogs_dbi_sqlite_is_enabled())
        return ogs_dbi_sqlite_session_data(supi, s_nssai, dnn, session_data);
    return rv;
}

int ogs_dbi_msisdn_data(
        char *imsi_or_msisdn_bcd, ogs_msisdn_data_t *msisdn_data)
{
    if (ogs_dbi_sqlite_is_enabled())
        return ogs_dbi_sqlite_msisdn_data(imsi_or_msisdn_bcd, msisdn_data);
    return OGS_ERROR;
}

int ogs_dbi_ims_data(char *supi, ogs_ims_data_t *ims_data)
{
    if (ogs_dbi_sqlite_is_enabled())
        return ogs_dbi_sqlite_ims_data(supi, ims_data);
    return OGS_ERROR;
}

int ogs_dbi_eir_init(void)
{
    return OGS_OK;
}

ogs_dbi_eir_status_t ogs_dbi_eir_status_from_string(const char *status)
{
    if (!status)
        return OGS_DBI_EIR_STATUS_UNKNOWN;
    if (strcmp(status, "WHITELISTED") == 0)
        return OGS_DBI_EIR_STATUS_WHITELISTED;
    if (strcmp(status, "BLACKLISTED") == 0)
        return OGS_DBI_EIR_STATUS_BLACKLISTED;
    if (strcmp(status, "GREYLISTED") == 0)
        return OGS_DBI_EIR_STATUS_GREYLISTED;
    return OGS_DBI_EIR_STATUS_UNKNOWN;
}

int ogs_dbi_eir_check_equipment(
        const char *supi, const char *pei, ogs_dbi_eir_record_t *record)
{
    if (record)
        memset(record, 0, sizeof(*record));
    if (ogs_dbi_sqlite_is_enabled())
        return ogs_dbi_sqlite_eir_check_equipment(supi, pei, record);
    return OGS_NOTFOUND;
}

void ogs_dbi_eir_record_free(ogs_dbi_eir_record_t *record)
{
    if (!record)
        return;
    if (record->pei)
        ogs_free(record->pei);
    if (record->supi)
        ogs_free(record->supi);
    memset(record, 0, sizeof(*record));
}

#endif /* !OGS_HAVE_MONGODB */
