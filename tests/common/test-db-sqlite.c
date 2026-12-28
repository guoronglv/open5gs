/*
 * Writes the test subscriber documents (see test-bson.h) into the SQLite
 * subscriber database. The network functions of a test run read the same file
 * and pick the new rows up when the database changes.
 */

#include "ogs-core.h"
#include "ogs-dbi.h"

#ifndef OGS_HAVE_MONGODB

#include <sqlite3.h>
#include <string.h>

#include "test-bson.h"

#define MAX_SQL 1024

/* 0 = bit/s, 1 = kbit/s, 2 = Mbit/s, 3 = Gbit/s, 4 = Tbit/s */
static uint32_t bitrate_kbps(const bson_t *rate)
{
    int64_t value = test_bson_int(rate, "value", 0);
    int64_t unit = test_bson_int(rate, "unit", 1);

    while (unit > 1 && value < INT64_MAX / 1000) {
        value *= 1000;
        unit--;
    }
    if (unit == 0)
        value /= 1000;
    return value > UINT32_MAX ? UINT32_MAX : (uint32_t)value;
}

static uint32_t ambr_kbps(const bson_t *ambr, const char *direction)
{
    return bitrate_kbps(test_bson_find(ambr, direction));
}

static void to_lower(char *s)
{
    for (; *s; s++)
        if (*s >= 'A' && *s <= 'Z')
            *s = (char)(*s - 'A' + 'a');
}

static void slice_sd(const bson_t *slice, char *out, size_t len)
{
    const char *sd = test_bson_utf8(slice, "sd");

    ogs_cpystrn(out, sd ? sd : "", len);
    to_lower(out);
}

static int exec_sql(sqlite3 *db, const char *sql)
{
    char *err = NULL;

    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        ogs_error("Test fixture SQL failed: %s", err ? err : "unknown");
        sqlite3_free(err);
        return OGS_ERROR;
    }
    return OGS_OK;
}

static int insert_pcc_rules(sqlite3 *db, const char *imsi, int sst,
        const char *sd, const char *dnn, const bson_t *session)
{
    const bson_t *rules = test_bson_find(session, "pcc_rule");
    const bson_t *rule, *qos, *arp, *flow, *flows;
    char sql[MAX_SQL * 2], desc[512];
    int n = 0;

    if (!rules)
        return OGS_OK;
    for (rule = rules->child; rule; rule = rule->next) {
        int dir = 3;

        qos = test_bson_find(rule, "qos");
        arp = test_bson_find(qos, "arp");
        flows = test_bson_find(rule, "flow");
        flow = flows ? flows->child : NULL;
        desc[0] = '\0';
        if (flow) {
            const char *d = test_bson_utf8(flow, "description");

            dir = (int)test_bson_int(flow, "direction", 3);
            if (d)
                ogs_cpystrn(desc, d, sizeof(desc));
        }
        if (strchr(desc, '\''))
            return OGS_ERROR;

        ogs_snprintf(sql, sizeof(sql),
            "INSERT OR REPLACE INTO subscriber_pcc_rules("
            "imsi,sst,sd,dnn,rule_id,qci,arp_priority,arp_preempt_cap,"
            "arp_preempt_vuln,precedence,flow,flow_direction,"
            "mbr_ul_kbps,mbr_dl_kbps,gbr_ul_kbps,gbr_dl_kbps) VALUES("
            "'%s',%d,'%s','%s','rule-%d',%d,%d,%d,%d,%d,'%s',%d,%u,%u,%u,%u);",
            imsi, sst, sd, dnn, ++n,
            (int)test_bson_int(qos, "index", 9),
            (int)test_bson_int(arp, "priority_level", 8),
            (int)test_bson_int(arp, "pre_emption_capability", 1),
            (int)test_bson_int(arp, "pre_emption_vulnerability", 1),
            (int)test_bson_int(rule, "precedence", 255), desc, dir,
            ambr_kbps(test_bson_find(qos, "mbr"), "uplink"),
            ambr_kbps(test_bson_find(qos, "mbr"), "downlink"),
            ambr_kbps(test_bson_find(qos, "gbr"), "uplink"),
            ambr_kbps(test_bson_find(qos, "gbr"), "downlink"));
        if (exec_sql(db, sql) != OGS_OK)
            return OGS_ERROR;
    }
    return OGS_OK;
}

static int insert_children(sqlite3 *db, const char *imsi, const bson_t *doc)
{
    const bson_t *slices = test_bson_find(doc, "slice");
    const bson_t *slice, *sessions, *session, *qos, *arp;
    char sql[MAX_SQL], sd[16], dnn[64];

    if (!slices)
        return OGS_OK;
    for (slice = slices->child; slice; slice = slice->next) {
        int sst = (int)test_bson_int(slice, "sst", 1);

        slice_sd(slice, sd, sizeof(sd));
        ogs_snprintf(sql, sizeof(sql),
            "INSERT OR REPLACE INTO subscriber_slices(imsi,sst,sd,is_default)"
            " VALUES('%s',%d,'%s',%d);", imsi, sst, sd,
            (int)test_bson_int(slice, "default_indicator", 0));
        if (exec_sql(db, sql) != OGS_OK)
            return OGS_ERROR;

        sessions = test_bson_find(slice, "session");
        for (session = sessions ? sessions->child : NULL;
                session; session = session->next) {
            const char *name = test_bson_utf8(session, "name");

            if (!name || strchr(name, '\''))
                return OGS_ERROR;
            ogs_cpystrn(dnn, name, sizeof(dnn));
            to_lower(dnn);
            qos = test_bson_find(session, "qos");
            arp = test_bson_find(qos, "arp");
            ogs_snprintf(sql, sizeof(sql),
                "INSERT OR REPLACE INTO subscriber_sessions("
                "imsi,sst,sd,dnn,qci,arp_priority,arp_preempt_cap,"
                "arp_preempt_vuln,ambr_ul_kbps,ambr_dl_kbps,session_type,"
                "ip_alloc) VALUES('%s',%d,'%s','%s',%d,%d,%d,%d,%u,%u,%d,'');",
                imsi, sst, sd, dnn,
                (int)test_bson_int(qos, "index", 9),
                (int)test_bson_int(arp, "priority_level", 8),
                (int)test_bson_int(arp, "pre_emption_capability", 1),
                (int)test_bson_int(arp, "pre_emption_vulnerability", 1),
                ambr_kbps(test_bson_find(session, "ambr"), "uplink"),
                ambr_kbps(test_bson_find(session, "ambr"), "downlink"),
                (int)test_bson_int(session, "type", 3));
            if (exec_sql(db, sql) != OGS_OK)
                return OGS_ERROR;
            if (insert_pcc_rules(db, imsi, sst, sd, dnn, session) != OGS_OK)
                return OGS_ERROR;
        }
    }
    return OGS_OK;
}

int test_db_sqlite_remove(const char *imsi)
{
    char err[128] = {0};

    ogs_assert(imsi);
    if (!ogs_dbi_sqlite_is_enabled()) {
        ogs_error("The SQLite database is not open");
        return OGS_ERROR;
    }
    (void)ogs_dbi_sqlite_delete_subscriber(imsi, err, sizeof(err));
    return ogs_dbi_sqlite_sync(true) == OGS_OK ? OGS_OK : OGS_ERROR;
}

int test_db_sqlite_insert(const char *imsi,
        const char *k, const char *opc, const bson_t *doc)
{
    ogs_dbi_sqlite_sub_spec_t spec;
    const bson_t *msisdn, *slices, *slice, *sessions, *session, *security;
    const bson_t *first_slice = NULL;
    sqlite3 *db = NULL;
    char err[128] = {0}, apns[sizeof(spec.allowed_apns)] = {0};
    char dnn[64];
    uint64_t sqn;
    int rv = OGS_ERROR;

    ogs_assert(imsi && k && opc && doc);
    if (!ogs_dbi_sqlite_is_enabled()) {
        ogs_error("The SQLite database is not open");
        return OGS_ERROR;
    }

    memset(&spec, 0, sizeof(spec));
    ogs_snprintf(spec.name, sizeof(spec.name), "test-%s", imsi);
    ogs_cpystrn(spec.auth, "mil", sizeof(spec.auth));
    ogs_cpystrn(spec.imsi, imsi, sizeof(spec.imsi));
    msisdn = test_bson_find(doc, "msisdn");
    if (msisdn && msisdn->child && msisdn->child->utf8) {
        if (msisdn->child->next && msisdn->child->next->utf8)
            ogs_snprintf(spec.msisdn, sizeof(spec.msisdn), "%s,%s",
                    msisdn->child->utf8, msisdn->child->next->utf8);
        else
            ogs_cpystrn(spec.msisdn, msisdn->child->utf8, sizeof(spec.msisdn));
    }
    ogs_cpystrn(spec.key_hex, k, sizeof(spec.key_hex));
    ogs_cpystrn(spec.op_type, "opc", sizeof(spec.op_type));
    ogs_cpystrn(spec.op_hex, opc, sizeof(spec.op_hex));
    security = test_bson_find(doc, "security");
    ogs_cpystrn(spec.amf_hex, test_bson_utf8(security, "amf") ?
            test_bson_utf8(security, "amf") : "8000", sizeof(spec.amf_hex));
    sqn = (uint64_t)test_bson_int(security, "sqn", 0);
    ogs_snprintf(spec.sqn_hex, sizeof(spec.sqn_hex), "%012llx",
            (unsigned long long)(sqn & 0xffffffffffffULL));
    spec.qci = 9;
    ogs_cpystrn(spec.ip_alloc, "dynamic", sizeof(spec.ip_alloc));
    ogs_cpystrn(spec.allowed_tacs, "*", sizeof(spec.allowed_tacs));
    spec.ambr_ul_kbps = ambr_kbps(test_bson_find(doc, "ambr"), "uplink");
    spec.ambr_dl_kbps = ambr_kbps(test_bson_find(doc, "ambr"), "downlink");
    spec.enabled = true;
    /* network_access_mode 0 is packet and circuit */
    spec.cs_allowed = test_bson_int(doc, "network_access_mode", 0) == 0;
    spec.slice_sst = 1;

    slices = test_bson_find(doc, "slice");
    for (slice = slices ? slices->child : NULL; slice; slice = slice->next) {
        if (!first_slice || test_bson_int(slice, "default_indicator", 0))
            first_slice = slice;
        sessions = test_bson_find(slice, "session");
        for (session = sessions ? sessions->child : NULL;
                session; session = session->next) {
            const char *name = test_bson_utf8(session, "name");

            if (!name)
                continue;
            ogs_cpystrn(dnn, name, sizeof(dnn));
            to_lower(dnn);
            if (strstr(apns, dnn) == NULL) {
                if (apns[0])
                    strncat(apns, ";", sizeof(apns) - strlen(apns) - 1);
                strncat(apns, dnn, sizeof(apns) - strlen(apns) - 1);
            }
        }
    }
    ogs_cpystrn(spec.allowed_apns, apns[0] ? apns : "*",
            sizeof(spec.allowed_apns));
    if (first_slice) {
        spec.slice_sst = (uint8_t)test_bson_int(first_slice, "sst", 1);
        slice_sd(first_slice, spec.slice_sd, sizeof(spec.slice_sd));
    }

    (void)ogs_dbi_sqlite_delete_subscriber(imsi, err, sizeof(err));
    if (ogs_dbi_sqlite_upsert_subscriber(
                &spec, true, err, sizeof(err)) != OGS_OK) {
        ogs_error("Cannot insert test subscriber [%s]: %s", imsi, err);
        return OGS_ERROR;
    }

    if (sqlite3_open(ogs_dbi_sqlite_db_path(), &db) != SQLITE_OK) {
        ogs_error("Cannot open the test database");
        if (db)
            sqlite3_close(db);
        return OGS_ERROR;
    }
    sqlite3_busy_timeout(db, 5000);
    if (exec_sql(db, "BEGIN IMMEDIATE;") == OGS_OK) {
        if (insert_children(db, imsi, doc) == OGS_OK &&
            exec_sql(db, "COMMIT;") == OGS_OK)
            rv = OGS_OK;
        else
            (void)exec_sql(db, "ROLLBACK;");
    }
    sqlite3_close(db);
    if (rv != OGS_OK)
        return rv;

    return ogs_dbi_sqlite_sync(true) == OGS_OK ? OGS_OK : OGS_ERROR;
}

static int eir_exec(const char *sql)
{
    sqlite3 *db = NULL;
    int rv;

    if (sqlite3_open(ogs_dbi_sqlite_db_path(), &db) != SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return OGS_ERROR;
    }
    sqlite3_busy_timeout(db, 5000);
    rv = exec_sql(db, sql);
    sqlite3_close(db);
    return rv;
}

int test_db_sqlite_eir_set(const char *pei, const char *supi,
        const char *status, bool replace)
{
    char sql[MAX_SQL];
    const char *s = supi ? supi : "";
    const char *st = status ? status : "";

    if (!pei || strchr(pei, '\'') || strchr(s, '\'') || strchr(st, '\''))
        return OGS_ERROR;
    ogs_snprintf(sql, sizeof(sql),
            replace ?
                "INSERT OR REPLACE INTO eir(pei,supi,status) "
                "VALUES('%s','%s','%s');" :
                "INSERT INTO eir(pei,supi,status) "
                "VALUES('%s','%s','%s');",
            pei, s, st);
    return eir_exec(sql);
}

int test_db_sqlite_eir_put(const char *pei, const char *supi)
{
    return test_db_sqlite_eir_set(pei, supi, "WHITELISTED", true);
}

int test_db_sqlite_eir_remove(const char *pei, const char *supi)
{
    char sql[MAX_SQL];
    const char *s = supi ? supi : "";

    if (!pei || strchr(pei, '\'') || strchr(s, '\''))
        return OGS_ERROR;
    ogs_snprintf(sql, sizeof(sql),
            "DELETE FROM eir WHERE pei='%s' AND supi='%s';", pei, s);
    return eir_exec(sql);
}

int test_db_sqlite_eir_clear_pei(const char *pei)
{
    char sql[MAX_SQL];

    if (!pei || strchr(pei, '\''))
        return OGS_ERROR;
    ogs_snprintf(sql, sizeof(sql), "DELETE FROM eir WHERE pei='%s';", pei);
    return eir_exec(sql);
}
#endif /* !OGS_HAVE_MONGODB */