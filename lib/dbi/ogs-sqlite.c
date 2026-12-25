/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * This file is part of Open5GS-NTN.
 *
 * Zero-MongoDB 16-Shard Encrypted SQLite DBI Backend with Torn-Write-Safe
 * 28-Byte SQN WAL Journal for Spaceborne (LEO) & Ground Gateway Deployments.
 *
 * Binary & Schema Compatible with TIENCHU iot-EPC (data/epc.db, data/epc.db.key,
 * data/epc.db.sqn, and web/server.py), extended natively for 5G NR-NTN (UDR/AMF/SMF)
 * and Kamailio IMS VoLTE/VoNR (HSS Cx).
 */

#include "ogs-dbi.h"

#ifdef OGS_HAVE_SQLITE

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif

#define OGS_SQLITE_NUM_SHARDS       16
#define OGS_SQLITE_MAX_APNS         16
#define OGS_SQLITE_MAX_TACS         32
#define OGS_SQLITE_SQN_WAL_REC_LEN  28
#define OGS_SQLITE_SYNC_INTERVAL_US (2 * 1000 * 1000)

typedef struct ogs_sqlite_sub_s {
    ogs_lnode_t lnode;

    uint64_t imsi_u64;
    char imsi[16];
    char msisdn[20];
    char name[64];
    bool use_xor;

    uint8_t k[OGS_KEY_LEN];
    bool use_opc;
    uint8_t op[OGS_KEY_LEN];
    uint8_t opc[OGS_KEY_LEN];
    uint8_t amf[OGS_AMF_LEN];
    uint64_t sqn;

    uint16_t qci;
    char ip_alloc[96];
    bool has_static_v4;
    uint32_t static_v4_addr;
    bool has_static_v6;
    uint8_t static_v6_addr[OGS_IPV6_LEN];

    int num_allowed_apns; /* 0 = wildcard '*' */
    char allowed_apns[OGS_SQLITE_MAX_APNS][64];

    int num_allowed_tacs; /* 0 = wildcard '*' */
    uint16_t allowed_tacs[OGS_SQLITE_MAX_TACS];

    uint32_t ambr_ul_kbps;
    uint32_t ambr_dl_kbps;
    uint8_t slice_sst;
    char slice_sd[8];
    bool enabled;

    char imeisv[OGS_MAX_IMEISV_BCD_LEN + 1];
    char mme_host[OGS_MAX_FQDN_LEN + 1];
    char mme_realm[OGS_MAX_FQDN_LEN + 1];
    bool purge_flag;
} ogs_sqlite_sub_t;

typedef struct ogs_sqlite_shard_s {
    ogs_thread_mutex_t mutex;
    ogs_list_t sub_list;
} ogs_sqlite_shard_t;

typedef struct ogs_sqlite_ctx_s {
    bool enabled;
    char db_path[OGS_MAX_FILEPATH_LEN];
    uint8_t master_key[32];
    bool has_master_key;

    int sqn_fd;
    ogs_thread_mutex_t wal_mutex;
    ogs_time_t last_sync_time;
    time_t last_db_mtime;
    uint64_t last_sig;

    ogs_thread_t *sync_thread;
    volatile bool sync_stop;

    ogs_sqlite_shard_t shards[OGS_SQLITE_NUM_SHARDS];
} ogs_sqlite_ctx_t;

static ogs_sqlite_ctx_t g_sqlite_ctx;

/*
 * Change signature of the DB file and its WAL (the Web NMS writes in WAL mode,
 * so the main file's mtime can lag behind committed rows).
 */
static uint64_t db_signature(void)
{
    struct stat st;
    char wal[OGS_MAX_FILEPATH_LEN + 8];
    uint64_t sig = 1469598103934665603ULL;

    if (stat(g_sqlite_ctx.db_path, &st) == 0) {
        sig = (sig ^ (uint64_t)st.st_mtim.tv_sec) * 1099511628211ULL;
        sig = (sig ^ (uint64_t)st.st_mtim.tv_nsec) * 1099511628211ULL;
        sig = (sig ^ (uint64_t)st.st_size) * 1099511628211ULL;
    }
    ogs_snprintf(wal, sizeof(wal), "%s-wal", g_sqlite_ctx.db_path);
    if (stat(wal, &st) == 0) {
        sig = (sig ^ (uint64_t)st.st_mtim.tv_sec) * 1099511628211ULL;
        sig = (sig ^ (uint64_t)st.st_mtim.tv_nsec) * 1099511628211ULL;
        sig = (sig ^ (uint64_t)st.st_size) * 1099511628211ULL;
    }
    return sig;
}

static void secure_zero(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static size_t shard_for_imsi_u64(uint64_t imsi)
{
    return (size_t)((imsi * 11400714819323198485ULL) >> 60) &
           (OGS_SQLITE_NUM_SHARDS - 1);
}

static bool parse_imsi_u64(const char *imsi_str, uint64_t *out)
{
    char *endp = NULL;
    unsigned long long v;

    if (!imsi_str || !imsi_str[0] || !out)
        return false;

    v = strtoull(imsi_str, &endp, 10);
    if (!endp || *endp != '\0' || v == 0)
        return false;

    *out = (uint64_t)v;
    return true;
}

static const char *strip_supi_prefix(const char *supi)
{
    const char *prefix = OGS_ID_SUPI_TYPE_IMSI "-";
    size_t plen = strlen(prefix);

    if (!supi)
        return NULL;
    if (strncmp(supi, prefix, plen) == 0)
        return supi + plen;
    return supi;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F')
        return 10 + (c - 'A');
    return -1;
}

static void bytes_to_hex(const uint8_t *in, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        out[i * 2] = digits[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = digits[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

static bool hex_to_bytes(const char *hex, uint8_t *out, size_t max_bytes, size_t *out_len)
{
    size_t slen, nbytes, i;

    if (!hex || !out)
        return false;
    slen = strlen(hex);
    if ((slen % 2) != 0)
        return false;
    nbytes = slen / 2;
    if (nbytes > max_bytes)
        return false;

    for (i = 0; i < nbytes; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    if (out_len)
        *out_len = nbytes;
    return true;
}

/*
 * Bit-exact AES-256-CTR matching mbedtls_aes_crypt_ctr / iot-EPC secretbox.h
 */
static bool secretbox_aes256_ctr(
        const uint8_t key[32], const uint8_t iv[16],
        const uint8_t *in, uint8_t *out, size_t len)
{
    uint32_t rk[OGS_AES_RKLENGTH(256)];
    uint8_t nonce_counter[16];
    uint8_t stream_block[16];
    int nrounds;
    size_t i, n = 0;

    nrounds = ogs_aes_setup_enc(rk, key, 256);
    if (nrounds <= 0) {
        secure_zero(rk, sizeof(rk));
        return false;
    }

    memcpy(nonce_counter, iv, 16);
    memset(stream_block, 0, 16);

    for (i = 0; i < len; i++) {
        if (n == 0) {
            int k;
            ogs_aes_encrypt(rk, nrounds, nonce_counter, stream_block);
            for (k = 15; k >= 0; k--) {
                if (++nonce_counter[k] != 0)
                    break;
            }
        }
        out[i] = (uint8_t)(in[i] ^ stream_block[n]);
        n = (n + 1) & 0x0F;
    }

    secure_zero(rk, sizeof(rk));
    secure_zero(stream_block, sizeof(stream_block));
    return true;
}

static void secretbox_derive_keys(
        const uint8_t master[32], uint8_t enc_key[32], uint8_t mac_key[32])
{
    ogs_hmac_sha256(master, 32, (const uint8_t *)"enc", 3, enc_key, 32);
    ogs_hmac_sha256(master, 32, (const uint8_t *)"mac", 3, mac_key, 32);
}

static bool csprng_bytes(uint8_t *buf, size_t len)
{
#if !defined(_WIN32)
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t off = 0;
        while (off < len) {
            ssize_t r = read(fd, buf + off, len - off);
            if (r > 0) {
                off += (size_t)r;
            } else if (r < 0 && errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
        close(fd);
        if (off == len)
            return true;
    }
#endif
    ogs_random(buf, len);
    return true;
}

bool ogs_dbi_secretbox_encrypt(
        const uint8_t master_key[32], const char *plain,
        char *out_buf, size_t out_buf_len)
{
    uint8_t enc[32], mac[32], iv[16], tag[32];
    uint8_t cipher[256];
    uint8_t mac_in[16 + 256];
    size_t plen, needed;
    char iv_hex[33], tag_hex[65], cipher_hex[513];

    if (!master_key || !plain || !out_buf)
        return false;

    plen = strlen(plain);
    if (plen > sizeof(cipher))
        return false;

    /* "enc1:" (5) + iv (32) + tag (64) + cipher (2*plen) + NUL (1) */
    needed = 5 + 32 + 64 + (plen * 2) + 1;
    if (out_buf_len < needed)
        return false;

    secretbox_derive_keys(master_key, enc, mac);
    if (!csprng_bytes(iv, 16)) {
        secure_zero(enc, sizeof(enc));
        secure_zero(mac, sizeof(mac));
        return false;
    }

    if (plen > 0 && !secretbox_aes256_ctr(
            enc, iv, (const uint8_t *)plain, cipher, plen)) {
        secure_zero(enc, sizeof(enc));
        secure_zero(mac, sizeof(mac));
        return false;
    }

    memcpy(mac_in, iv, 16);
    if (plen > 0)
        memcpy(mac_in + 16, cipher, plen);

    ogs_hmac_sha256(mac, 32, mac_in, (uint32_t)(16 + plen), tag, 32);

    bytes_to_hex(iv, 16, iv_hex);
    bytes_to_hex(tag, 32, tag_hex);
    bytes_to_hex(cipher, plen, cipher_hex);

    ogs_snprintf(out_buf, out_buf_len, "enc1:%s%s%s",
            iv_hex, tag_hex, cipher_hex);

    secure_zero(enc, sizeof(enc));
    secure_zero(mac, sizeof(mac));
    secure_zero(cipher, sizeof(cipher));
    return true;
}

bool ogs_dbi_secretbox_decrypt(
        const uint8_t master_key[32], const char *stored,
        char *plain_buf, size_t plain_buf_len, bool *was_encrypted)
{
    uint8_t blob[48 + 256];
    uint8_t enc[32], mac[32], expect[32];
    uint8_t mac_in[16 + 256];
    size_t blob_len = 0, clen, i;
    volatile uint8_t diff = 0;

    if (!master_key || !stored || !plain_buf || plain_buf_len == 0)
        return false;

    if (was_encrypted)
        *was_encrypted = false;

    if (strncmp(stored, "enc1:", 5) != 0) {
        if (strlen(stored) + 1 > plain_buf_len)
            return false;
        ogs_cpystrn(plain_buf, stored, plain_buf_len);
        return true;
    }

    if (!hex_to_bytes(stored + 5, blob, sizeof(blob), &blob_len) ||
            blob_len < 48)
        return false;

    clen = blob_len - 48;
    if (clen + 1 > plain_buf_len || clen > 256)
        return false;

    secretbox_derive_keys(master_key, enc, mac);
    memcpy(mac_in, blob, 16);
    if (clen > 0)
        memcpy(mac_in + 16, blob + 48, clen);

    ogs_hmac_sha256(mac, 32, mac_in, (uint32_t)(16 + clen), expect, 32);
    for (i = 0; i < 32; i++) {
        diff |= (uint8_t)(blob[16 + i] ^ expect[i]);
    }

    secure_zero(mac, sizeof(mac));
    secure_zero(expect, sizeof(expect));

    if (diff != 0) {
        secure_zero(enc, sizeof(enc));
        return false;
    }

    if (clen > 0 && !secretbox_aes256_ctr(
            enc, blob, blob + 48, (uint8_t *)plain_buf, clen)) {
        secure_zero(enc, sizeof(enc));
        secure_zero(plain_buf, plain_buf_len);
        return false;
    }

    plain_buf[clen] = '\0';
    secure_zero(enc, sizeof(enc));
    if (was_encrypted)
        *was_encrypted = true;
    return true;
}

static bool load_or_create_master_key(const char *db_path, uint8_t key_out[32])
{
    char key_path[OGS_MAX_FILEPATH_LEN];
    struct stat st;
    int fd;

    ogs_snprintf(key_path, sizeof(key_path), "%s.key", db_path);
    if (stat(key_path, &st) == 0) {
        ssize_t r;
        if (!S_ISREG(st.st_mode) || st.st_size != 32)
            return false;
        fd = open(key_path, O_RDONLY);
        if (fd < 0)
            return false;
        r = read(fd, key_out, 32);
        close(fd);
#if !defined(_WIN32)
        chmod(key_path, 0600);
#endif
        return r == 32;
    }

    if (!csprng_bytes(key_out, 32))
        return false;

    fd = open(key_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        if (errno == EEXIST) {
            ssize_t r;
            fd = open(key_path, O_RDONLY);
            if (fd < 0)
                return false;
            r = read(fd, key_out, 32);
            close(fd);
            return r == 32;
        }
        return false;
    }

    if (write(fd, key_out, 32) != 32) {
        close(fd);
        unlink(key_path);
        return false;
    }
#if !defined(_WIN32)
    fsync(fd);
    chmod(key_path, 0600);
#endif
    close(fd);
    return true;
}

static void sqn_u64_to_be6(uint64_t sqn, uint8_t out6[6])
{
    int i;
    sqn &= OGS_MAX_SQN;
    for (i = 0; i < 6; i++) {
        out6[5 - i] = (uint8_t)(sqn & 0xFF);
        sqn >>= 8;
    }
}

static uint64_t sqn_be6_to_u64(const uint8_t in6[6])
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < 6; i++) {
        v = (v << 8) | in6[i];
    }
    return v & OGS_MAX_SQN;
}

static void lock_all_shards(void)
{
    int i;
    for (i = 0; i < OGS_SQLITE_NUM_SHARDS; i++) {
        ogs_thread_mutex_lock(&g_sqlite_ctx.shards[i].mutex);
    }
}

static void unlock_all_shards(void)
{
    int i;
    for (i = OGS_SQLITE_NUM_SHARDS - 1; i >= 0; i--) {
        ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[i].mutex);
    }
}

static ogs_sqlite_sub_t *find_sub_in_shard_locked(
        size_t shard_idx, uint64_t imsi_u64)
{
    ogs_sqlite_sub_t *sub = NULL;
    ogs_list_for_each(&g_sqlite_ctx.shards[shard_idx].sub_list, sub) {
        if (sub->imsi_u64 == imsi_u64)
            return sub;
    }
    return NULL;
}

static void free_sub_entry(ogs_sqlite_sub_t *sub)
{
    if (!sub)
        return;
    secure_zero(sub->k, sizeof(sub->k));
    secure_zero(sub->op, sizeof(sub->op));
    secure_zero(sub->opc, sizeof(sub->opc));
    ogs_free(sub);
}

static void clear_all_shards_locked(void)
{
    int i;
    for (i = 0; i < OGS_SQLITE_NUM_SHARDS; i++) {
        ogs_sqlite_sub_t *sub = NULL, *next = NULL;
        ogs_list_for_each_safe(
                &g_sqlite_ctx.shards[i].sub_list, next, sub) {
            ogs_list_remove(&g_sqlite_ctx.shards[i].sub_list, sub);
            free_sub_entry(sub);
        }
    }
}

static void trim_inplace(char *s)
{
    char *p = s;
    size_t len;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        p++;
    if (p != s)
        memmove(s, p, strlen(p) + 1);
    len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' ||
                       s[len - 1] == '\r' || s[len - 1] == '\n')) {
        s[--len] = '\0';
    }
}

static void parse_apn_list_into_sub(const char *raw, ogs_sqlite_sub_t *sub)
{
    char buf[256];
    char *tok = NULL, *saveptr = NULL;

    sub->num_allowed_apns = 0;
    if (!raw || !raw[0])
        return;

    ogs_cpystrn(buf, raw, sizeof(buf));
    trim_inplace(buf);
    if (!buf[0] || strcmp(buf, "*") == 0)
        return;

    for (tok = ogs_strtok_r(buf, ";", &saveptr);
         tok != NULL && sub->num_allowed_apns < OGS_SQLITE_MAX_APNS;
         tok = ogs_strtok_r(NULL, ";", &saveptr)) {
        size_t j;
        trim_inplace(tok);
        if (!tok[0])
            continue;
        if (strcmp(tok, "*") == 0) {
            sub->num_allowed_apns = 0;
            return;
        }
        for (j = 0; tok[j]; j++) {
            tok[j] = (char)tolower((unsigned char)tok[j]);
        }
        ogs_cpystrn(sub->allowed_apns[sub->num_allowed_apns++], tok, 64);
    }
}

static void parse_tac_list_into_sub(const char *raw, ogs_sqlite_sub_t *sub)
{
    char buf[256];
    char *tok = NULL, *saveptr = NULL;

    sub->num_allowed_tacs = 0;
    if (!raw || !raw[0])
        return;

    ogs_cpystrn(buf, raw, sizeof(buf));
    trim_inplace(buf);
    if (!buf[0] || strcmp(buf, "*") == 0)
        return;

    for (tok = ogs_strtok_r(buf, ";", &saveptr);
         tok != NULL && sub->num_allowed_tacs < OGS_SQLITE_MAX_TACS;
         tok = ogs_strtok_r(NULL, ";", &saveptr)) {
        char *endp = NULL;
        unsigned long v;
        trim_inplace(tok);
        if (!tok[0])
            continue;
        if (strcmp(tok, "*") == 0) {
            sub->num_allowed_tacs = 0;
            return;
        }
        v = strtoul(tok, &endp, 0);
        if (endp && *endp == '\0' && v > 0 && v <= 0xFFFFUL) {
            sub->allowed_tacs[sub->num_allowed_tacs++] = (uint16_t)v;
        }
    }
}

static void parse_ambr_into_sub(const char *raw, ogs_sqlite_sub_t *sub)
{
    char buf[64];
    char *colon;

    sub->ambr_ul_kbps = 0;
    sub->ambr_dl_kbps = 0;
    if (!raw || !raw[0])
        return;

    ogs_cpystrn(buf, raw, sizeof(buf));
    trim_inplace(buf);
    if (!buf[0] || strcmp(buf, "0") == 0 || strcmp(buf, "0:0") == 0)
        return;

    colon = strchr(buf, ':');
    if (!colon)
        return;
    *colon = '\0';
    sub->ambr_ul_kbps = (uint32_t)strtoul(buf, NULL, 10);
    sub->ambr_dl_kbps = (uint32_t)strtoul(colon + 1, NULL, 10);
}

static void parse_ip_alloc_into_sub(const char *raw, ogs_sqlite_sub_t *sub)
{
    char buf[96];
    char *tok = NULL, *saveptr = NULL;

    sub->has_static_v4 = false;
    sub->has_static_v6 = false;
    ogs_cpystrn(sub->ip_alloc, raw ? raw : "dynamic", sizeof(sub->ip_alloc));
    trim_inplace(sub->ip_alloc);

    if (!sub->ip_alloc[0] ||
            strcmp(sub->ip_alloc, "dynamic") == 0 ||
            strcmp(sub->ip_alloc, "0.0.0.0") == 0)
        return;

    ogs_cpystrn(buf, sub->ip_alloc, sizeof(buf));
    for (tok = ogs_strtok_r(buf, ",;", &saveptr);
         tok != NULL;
         tok = ogs_strtok_r(NULL, ",;", &saveptr)) {
        ogs_ipsubnet_t ipsub;
        trim_inplace(tok);
        if (!tok[0])
            continue;
        if (strchr(tok, ':')) {
            if (ogs_ipsubnet(&ipsub, tok, NULL) == OGS_OK) {
                sub->has_static_v6 = true;
                memcpy(sub->static_v6_addr, ipsub.sub, OGS_IPV6_LEN);
            }
        } else {
            if (ogs_ipsubnet(&ipsub, tok, NULL) == OGS_OK) {
                sub->has_static_v4 = true;
                sub->static_v4_addr = ipsub.sub[0];
            }
        }
    }
}

static bool sqlite_exec_simple(sqlite3 *db, const char *sql)
{
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (err)
        sqlite3_free(err);
    return rc == SQLITE_OK;
}

static bool sqlite_table_has_column(sqlite3 *db, const char *table, const char *column)
{
    sqlite3_stmt *stmt = NULL;
    char sql[128];
    bool found = false;

    ogs_snprintf(sql, sizeof(sql), "PRAGMA table_info(%s);", table);
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return false;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *name = (const char *)sqlite3_column_text(stmt, 1);
        if (name && strcmp(name, column) == 0) {
            found = true;
            break;
        }
    }
    sqlite3_finalize(stmt);
    return found;
}

static void migrate_legacy_eir_table(sqlite3 *db)
{
    if (!sqlite_table_has_column(db, "eir", "imei") ||
            sqlite_table_has_column(db, "eir", "pei"))
        return;

    sqlite_exec_simple(db,
            "CREATE TABLE IF NOT EXISTS eir_ntn ("
            "pei TEXT NOT NULL,"
            "supi TEXT NOT NULL DEFAULT '',"
            "status TEXT NOT NULL,"
            "PRIMARY KEY (pei, supi));");
    sqlite_exec_simple(db,
            "INSERT OR IGNORE INTO eir_ntn(pei, supi, status) "
            "SELECT imei, CASE WHEN imsi IS NULL THEN '' ELSE imsi END, "
            "CASE status "
            "WHEN 1 THEN 'WHITELISTED' "
            "WHEN 2 THEN 'BLACKLISTED' "
            "WHEN 3 THEN 'GREYLISTED' "
            "ELSE CAST(status AS TEXT) END "
            "FROM eir;");
    sqlite_exec_simple(db, "DROP TABLE eir;");
    sqlite_exec_simple(db, "ALTER TABLE eir_ntn RENAME TO eir;");
}

static void migrate_legacy_sms_queue(sqlite3 *db)
{
    if (!sqlite_table_has_column(db, "sms_queue", "text") ||
            sqlite_table_has_column(db, "sms_queue", "body"))
        return;

    sqlite_exec_simple(db,
            "CREATE TABLE IF NOT EXISTS sms_queue_ntn ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "from_imsi TEXT NOT NULL,"
            "to_imsi TEXT NOT NULL,"
            "dest TEXT NOT NULL,"
            "body TEXT NOT NULL,"
            "state TEXT NOT NULL,"
            "created_at INTEGER NOT NULL);");
    sqlite_exec_simple(db,
            "INSERT INTO sms_queue_ntn(id, from_imsi, to_imsi, dest, body, state, created_at) "
            "SELECT id, from_imsi, to_imsi, dest, text, state, ts FROM sms_queue;");
    sqlite_exec_simple(db, "DROP TABLE sms_queue;");
    sqlite_exec_simple(db, "ALTER TABLE sms_queue_ntn RENAME TO sms_queue;");
}

static bool open_and_ensure_schema(const char *path, sqlite3 **out_db)
{
    sqlite3 *db = NULL;
    char dir_buf[OGS_MAX_FILEPATH_LEN];
    char *slash;

    ogs_cpystrn(dir_buf, path, sizeof(dir_buf));
    slash = strrchr(dir_buf, '/');
    if (slash && slash != dir_buf) {
        *slash = '\0';
#if !defined(_WIN32)
        mkdir(dir_buf, 0700);
#endif
    }

    if (sqlite3_open_v2(path, &db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
            NULL) != SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return false;
    }

    sqlite3_busy_timeout(db, 5000);
    if (!sqlite_exec_simple(db, "PRAGMA foreign_keys=ON;") ||
        !sqlite_exec_simple(db, "PRAGMA journal_mode=WAL;") ||
        !sqlite_exec_simple(db,
            "CREATE TABLE IF NOT EXISTS subscribers ("
            "imsi TEXT PRIMARY KEY,"
            "name TEXT NOT NULL,"
            "auth TEXT NOT NULL,"
            "key_hex TEXT NOT NULL,"
            "op_type TEXT NOT NULL,"
            "op_hex TEXT NOT NULL,"
            "amf TEXT NOT NULL,"
            "sqn TEXT NOT NULL,"
            "qci INTEGER NOT NULL,"
            "ip_alloc TEXT NOT NULL,"
            "allowed_apns TEXT NOT NULL DEFAULT '*',"
            "allowed_tacs TEXT NOT NULL DEFAULT '*',"
            "ambr TEXT NOT NULL DEFAULT '0:0',"
            "enabled INTEGER NOT NULL DEFAULT 1,"
            "msisdn TEXT NOT NULL DEFAULT '',"
            "slice_sst INTEGER NOT NULL DEFAULT 1,"
            "slice_sd TEXT NOT NULL DEFAULT '',"
            "imeisv TEXT NOT NULL DEFAULT '',"
            "mme_host TEXT NOT NULL DEFAULT '',"
            "mme_realm TEXT NOT NULL DEFAULT '',"
            "purge_flag INTEGER NOT NULL DEFAULT 0);"
            "CREATE TABLE IF NOT EXISTS web_users ("
            "name TEXT PRIMARY KEY,"
            "role TEXT NOT NULL,"
            "salt TEXT NOT NULL,"
            "hash TEXT NOT NULL,"
            "enabled INTEGER NOT NULL DEFAULT 1);"
            "CREATE TABLE IF NOT EXISTS enbs ("
            "enb_id INTEGER PRIMARY KEY,"
            "name TEXT,"
            "assoc_id INTEGER,"
            "tac INTEGER,"
            "tacs TEXT,"
            "online INTEGER NOT NULL DEFAULT 0,"
            "last_seen INTEGER);"
            "CREATE TABLE IF NOT EXISTS ue_status ("
            "imsi TEXT PRIMARY KEY,"
            "ipv4 TEXT,"
            "state TEXT,"
            "enb_id TEXT,"
            "apn TEXT,"
            "tac INTEGER,"
            "mode TEXT,"
            "online INTEGER NOT NULL DEFAULT 0,"
            "last_seen INTEGER);"
            "CREATE TABLE IF NOT EXISTS core_settings ("
            "key TEXT PRIMARY KEY,"
            "value TEXT NOT NULL);"
            "CREATE TABLE IF NOT EXISTS eir ("
            "pei TEXT NOT NULL,"
            "supi TEXT NOT NULL DEFAULT '',"
            "status TEXT NOT NULL,"
            "PRIMARY KEY (pei, supi));"
            "CREATE TABLE IF NOT EXISTS sms_queue ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "from_imsi TEXT NOT NULL,"
            "to_imsi TEXT NOT NULL,"
            "dest TEXT NOT NULL,"
            "body TEXT NOT NULL,"
            "state TEXT NOT NULL,"
            "created_at INTEGER NOT NULL);"
            "CREATE TABLE IF NOT EXISTS subscriber_slices ("
            "imsi TEXT NOT NULL,"
            "sst INTEGER NOT NULL,"
            "sd TEXT NOT NULL DEFAULT '',"
            "is_default INTEGER NOT NULL DEFAULT 0,"
            "PRIMARY KEY (imsi, sst, sd));"
            "CREATE TABLE IF NOT EXISTS subscriber_sessions ("
            "imsi TEXT NOT NULL,"
            "sst INTEGER NOT NULL,"
            "sd TEXT NOT NULL DEFAULT '',"
            "dnn TEXT NOT NULL,"
            "qci INTEGER NOT NULL DEFAULT 9,"
            "arp_priority INTEGER NOT NULL DEFAULT 8,"
            "arp_preempt_cap INTEGER NOT NULL DEFAULT 1,"
            "arp_preempt_vuln INTEGER NOT NULL DEFAULT 1,"
            "ambr_ul_kbps INTEGER NOT NULL DEFAULT 0,"
            "ambr_dl_kbps INTEGER NOT NULL DEFAULT 0,"
            "session_type INTEGER NOT NULL DEFAULT 3,"
            "ip_alloc TEXT NOT NULL DEFAULT '',"
            "PRIMARY KEY (imsi, sst, sd, dnn));"
            "CREATE TABLE IF NOT EXISTS subscriber_pcc_rules ("
            "imsi TEXT NOT NULL,"
            "sst INTEGER NOT NULL,"
            "sd TEXT NOT NULL DEFAULT '',"
            "dnn TEXT NOT NULL,"
            "rule_id TEXT NOT NULL,"
            "qci INTEGER NOT NULL DEFAULT 9,"
            "precedence INTEGER NOT NULL DEFAULT 255,"
            "flow TEXT NOT NULL DEFAULT '',"
            "flow_direction INTEGER NOT NULL DEFAULT 3,"
            "mbr_ul_kbps INTEGER NOT NULL DEFAULT 0,"
            "mbr_dl_kbps INTEGER NOT NULL DEFAULT 0,"
            "gbr_ul_kbps INTEGER NOT NULL DEFAULT 0,"
            "gbr_dl_kbps INTEGER NOT NULL DEFAULT 0,"
            "PRIMARY KEY (imsi, sst, sd, dnn, rule_id));"
            "CREATE TABLE IF NOT EXISTS subscriber_ifc ("
            "imsi TEXT NOT NULL,"
            "priority INTEGER NOT NULL,"
            "server_name TEXT NOT NULL,"
            "default_handling INTEGER NOT NULL DEFAULT 0,"
            "method TEXT NOT NULL DEFAULT '',"
            "PRIMARY KEY (imsi, priority));")) {
        sqlite3_close(db);
        return false;
    }

    /* Seamless migration for pre-existing iot-EPC data/epc.db databases */
    sqlite_exec_simple(db,
            "ALTER TABLE subscribers ADD COLUMN msisdn TEXT NOT NULL DEFAULT '';");
    sqlite_exec_simple(db,
            "ALTER TABLE subscribers ADD COLUMN slice_sst INTEGER NOT NULL DEFAULT 1;");
    sqlite_exec_simple(db,
            "ALTER TABLE subscribers ADD COLUMN slice_sd TEXT NOT NULL DEFAULT '';");
    sqlite_exec_simple(db,
            "ALTER TABLE subscribers ADD COLUMN imeisv TEXT NOT NULL DEFAULT '';");
    sqlite_exec_simple(db,
            "ALTER TABLE subscribers ADD COLUMN mme_host TEXT NOT NULL DEFAULT '';");
    sqlite_exec_simple(db,
            "ALTER TABLE subscribers ADD COLUMN mme_realm TEXT NOT NULL DEFAULT '';");
    sqlite_exec_simple(db,
            "ALTER TABLE subscribers ADD COLUMN purge_flag INTEGER NOT NULL DEFAULT 0;");
    migrate_legacy_eir_table(db);
    migrate_legacy_sms_queue(db);

#if !defined(_WIN32)
    chmod(path, 0600);
#endif
    *out_db = db;
    return true;
}

/*
 * Recover 28-byte SQN WAL records:
 *   [0..7]   uint64_t imsi_u64 (host endian)
 *   [8..13]  6-byte big-endian SQN
 *   [14..27] bitwise inverse ~record[0..13] (torn-write detector)
 */
static bool open_and_recover_sqn_wal(void)
{
    char wal_path[OGS_MAX_FILEPATH_LEN];
    struct stat st;
    uint8_t rec[OGS_SQLITE_SQN_WAL_REC_LEN];
    off_t full_bytes, off, valid_end = 0;
    bool tail_torn;

    ogs_snprintf(wal_path, sizeof(wal_path), "%s.sqn", g_sqlite_ctx.db_path);
    if (g_sqlite_ctx.sqn_fd >= 0) {
        close(g_sqlite_ctx.sqn_fd);
        g_sqlite_ctx.sqn_fd = -1;
    }

    g_sqlite_ctx.sqn_fd = open(wal_path, O_RDWR | O_CREAT | O_APPEND, 0600);
    if (g_sqlite_ctx.sqn_fd < 0 || fstat(g_sqlite_ctx.sqn_fd, &st) != 0)
        return false;

    full_bytes = (st.st_size / OGS_SQLITE_SQN_WAL_REC_LEN) *
                 OGS_SQLITE_SQN_WAL_REC_LEN;
    tail_torn = (st.st_size != full_bytes);

    if (lseek(g_sqlite_ctx.sqn_fd, 0, SEEK_SET) < 0)
        return false;

    for (off = 0; off < full_bytes; off += OGS_SQLITE_SQN_WAL_REC_LEN) {
        unsigned i;
        bool valid = true;
        uint64_t imsi_u64 = 0, wal_sqn;
        size_t sidx;
        ogs_sqlite_sub_t *sub;

        if (read(g_sqlite_ctx.sqn_fd, rec, sizeof(rec)) != sizeof(rec))
            return false;

        for (i = 0; i < 14; i++) {
            if ((rec[i] ^ rec[14 + i]) != 0xFF) {
                valid = false;
                break;
            }
        }
        if (!valid) {
            if (off + OGS_SQLITE_SQN_WAL_REC_LEN == full_bytes &&
                    st.st_size == full_bytes) {
                tail_torn = true;
                break;
            }
            ogs_error("Mid-file corruption detected in SQN WAL [%s]", wal_path);
            return false;
        }

        memcpy(&imsi_u64, rec, 8);
        wal_sqn = sqn_be6_to_u64(rec + 8);
        sidx = shard_for_imsi_u64(imsi_u64);
        ogs_thread_mutex_lock(&g_sqlite_ctx.shards[sidx].mutex);
        sub = find_sub_in_shard_locked(sidx, imsi_u64);
        if (sub && wal_sqn > sub->sqn)
            sub->sqn = wal_sqn;
        ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);

        valid_end = off + OGS_SQLITE_SQN_WAL_REC_LEN;
    }

    if (tail_torn) {
        ogs_warn("Truncating torn trailing SQN WAL record in '%s' (%lld -> %lld)",
                wal_path, (long long)st.st_size, (long long)valid_end);
#if !defined(_WIN32)
        if (ftruncate(g_sqlite_ctx.sqn_fd, valid_end) != 0 ||
                fsync(g_sqlite_ctx.sqn_fd) != 0)
            return false;
#endif
    }

    return true;
}

static bool append_sqn_wal(uint64_t imsi_u64, uint64_t new_sqn)
{
    uint8_t rec[OGS_SQLITE_SQN_WAL_REC_LEN];
    unsigned i;
    ssize_t written;

    memcpy(rec, &imsi_u64, 8);
    sqn_u64_to_be6(new_sqn, rec + 8);
    for (i = 0; i < 14; i++) {
        rec[14 + i] = (uint8_t)(~rec[i]);
    }

    ogs_thread_mutex_lock(&g_sqlite_ctx.wal_mutex);
    if (g_sqlite_ctx.sqn_fd < 0) {
        ogs_thread_mutex_unlock(&g_sqlite_ctx.wal_mutex);
        return false;
    }
    written = write(g_sqlite_ctx.sqn_fd, rec, sizeof(rec));
#if !defined(_WIN32)
    if (written == sizeof(rec))
        fsync(g_sqlite_ctx.sqn_fd);
#endif
    ogs_thread_mutex_unlock(&g_sqlite_ctx.wal_mutex);

    return written == sizeof(rec);
}

static void persist_sqn_to_sqlite(const char *imsi_bcd, uint64_t new_sqn)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    uint8_t sqn_be[6];
    char sqn_hex[13];

    if (!open_and_ensure_schema(g_sqlite_ctx.db_path, &db))
        return;

    sqn_u64_to_be6(new_sqn, sqn_be);
    bytes_to_hex(sqn_be, 6, sqn_hex);

    if (sqlite3_prepare_v2(db,
            "UPDATE subscribers SET sqn=?1 WHERE imsi=?2;",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, sqn_hex, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, imsi_bcd, -1, SQLITE_TRANSIENT);
        sqlite3_step(stmt);
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
}

static int reload_subscribers_from_sqlite(bool preserve_higher_runtime_sqn)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    struct stat st;
    int loaded = 0;
    uint64_t sig_before = db_signature();
    const char *sql =
        "SELECT imsi, name, auth, key_hex, op_type, op_hex, amf, sqn, qci, "
        "ip_alloc, allowed_apns, allowed_tacs, ambr, enabled, "
        "msisdn, slice_sst, slice_sd, imeisv, mme_host, mme_realm, "
        "purge_flag FROM subscribers;";

    if (!open_and_ensure_schema(g_sqlite_ctx.db_path, &db)) {
        ogs_error("Cannot open SQLite HSS/UDR database [%s]",
                g_sqlite_ctx.db_path);
        return OGS_ERROR;
    }

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return OGS_ERROR;
    }

    lock_all_shards();

    if (!preserve_higher_runtime_sqn)
        clear_all_shards_locked();

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *imsi_s = (const char *)sqlite3_column_text(stmt, 0);
        const char *name_s = (const char *)sqlite3_column_text(stmt, 1);
        const char *auth_s = (const char *)sqlite3_column_text(stmt, 2);
        const char *key_stored = (const char *)sqlite3_column_text(stmt, 3);
        const char *op_type_s = (const char *)sqlite3_column_text(stmt, 4);
        const char *op_stored = (const char *)sqlite3_column_text(stmt, 5);
        const char *amf_s = (const char *)sqlite3_column_text(stmt, 6);
        const char *sqn_s = (const char *)sqlite3_column_text(stmt, 7);
        int qci_val = sqlite3_column_int(stmt, 8);
        const char *ip_s = (const char *)sqlite3_column_text(stmt, 9);
        const char *apns_s = (const char *)sqlite3_column_text(stmt, 10);
        const char *tacs_s = (const char *)sqlite3_column_text(stmt, 11);
        const char *ambr_s = (const char *)sqlite3_column_text(stmt, 12);
        int enabled_val = sqlite3_column_int(stmt, 13);
        const char *msisdn_s = (const char *)sqlite3_column_text(stmt, 14);
        int sst_val = sqlite3_column_int(stmt, 15);
        const char *sd_s = (const char *)sqlite3_column_text(stmt, 16);
        const char *imeisv_s = (const char *)sqlite3_column_text(stmt, 17);
        const char *mme_host_s = (const char *)sqlite3_column_text(stmt, 18);
        const char *mme_realm_s = (const char *)sqlite3_column_text(stmt, 19);
        int purge_val = sqlite3_column_int(stmt, 20);

        uint64_t imsi_u64 = 0, db_sqn = 0;
        char key_plain[65], op_plain[65];
        uint8_t sqn_be[6];
        size_t sidx, out_len = 0;
        ogs_sqlite_sub_t *sub = NULL, *existing = NULL;

        if (!imsi_s || !parse_imsi_u64(imsi_s, &imsi_u64))
            continue;
        if (!key_stored || !op_stored || !amf_s || !sqn_s)
            continue;
        if (!ogs_dbi_secretbox_decrypt(
                g_sqlite_ctx.master_key, key_stored,
                key_plain, sizeof(key_plain), NULL) ||
            !ogs_dbi_secretbox_decrypt(
                g_sqlite_ctx.master_key, op_stored,
                op_plain, sizeof(op_plain), NULL)) {
            secure_zero(key_plain, sizeof(key_plain));
            secure_zero(op_plain, sizeof(op_plain));
            ogs_warn("Failed decrypting secretbox credentials for IMSI [%s]",
                    imsi_s);
            continue;
        }

        sidx = shard_for_imsi_u64(imsi_u64);
        existing = find_sub_in_shard_locked(sidx, imsi_u64);
        sub = existing ? existing : ogs_calloc(1, sizeof(*sub));
        if (!sub) {
            secure_zero(key_plain, sizeof(key_plain));
            secure_zero(op_plain, sizeof(op_plain));
            continue;
        }

        sub->imsi_u64 = imsi_u64;
        ogs_snprintf(sub->imsi, sizeof(sub->imsi), "%015llu",
                (unsigned long long)imsi_u64);
        ogs_cpystrn(sub->name, name_s ? name_s : "ue", sizeof(sub->name));

        if (msisdn_s && msisdn_s[0]) {
            ogs_cpystrn(sub->msisdn, msisdn_s, sizeof(sub->msisdn));
        } else {
            /* Auto-derive deterministic MSISDN from IMSI for VoLTE/VoNR/SMS */
            ogs_cpystrn(sub->msisdn, sub->imsi, sizeof(sub->msisdn));
        }

        sub->use_xor = (auth_s && strcmp(auth_s, "xor") == 0);
        if (!hex_to_bytes(key_plain, sub->k, OGS_KEY_LEN, &out_len) ||
                out_len != OGS_KEY_LEN ||
            !hex_to_bytes(amf_s, sub->amf, OGS_AMF_LEN, &out_len) ||
                out_len != OGS_AMF_LEN ||
            !hex_to_bytes(sqn_s, sqn_be, 6, &out_len) ||
                out_len != 6) {
            secure_zero(key_plain, sizeof(key_plain));
            secure_zero(op_plain, sizeof(op_plain));
            if (!existing)
                free_sub_entry(sub);
            continue;
        }

        if (op_type_s && strcmp(op_type_s, "op") == 0) {
            sub->use_opc = true;
            if (!hex_to_bytes(op_plain, sub->op, OGS_KEY_LEN, &out_len) ||
                    out_len != OGS_KEY_LEN) {
                secure_zero(key_plain, sizeof(key_plain));
                secure_zero(op_plain, sizeof(op_plain));
                if (!existing)
                    free_sub_entry(sub);
                continue;
            }
            milenage_opc(sub->k, sub->op, sub->opc);
        } else {
            sub->use_opc = true;
            if (!hex_to_bytes(op_plain, sub->opc, OGS_KEY_LEN, &out_len) ||
                    out_len != OGS_KEY_LEN) {
                secure_zero(key_plain, sizeof(key_plain));
                secure_zero(op_plain, sizeof(op_plain));
                if (!existing)
                    free_sub_entry(sub);
                continue;
            }
        }

        secure_zero(key_plain, sizeof(key_plain));
        secure_zero(op_plain, sizeof(op_plain));

        db_sqn = sqn_be6_to_u64(sqn_be);
        if (!existing || !preserve_higher_runtime_sqn || db_sqn > sub->sqn)
            sub->sqn = db_sqn;

        sub->qci = (qci_val > 0 && qci_val <= 255) ? (uint16_t)qci_val : 9;
        parse_ip_alloc_into_sub(ip_s, sub);
        parse_apn_list_into_sub(apns_s, sub);
        parse_tac_list_into_sub(tacs_s, sub);
        parse_ambr_into_sub(ambr_s, sub);
        sub->slice_sst = (sst_val > 0 && sst_val <= 255) ? (uint8_t)sst_val : 1;
        ogs_cpystrn(sub->slice_sd, sd_s ? sd_s : "", sizeof(sub->slice_sd));
        ogs_cpystrn(sub->imeisv, imeisv_s ? imeisv_s : "", sizeof(sub->imeisv));
        ogs_cpystrn(sub->mme_host, mme_host_s ? mme_host_s : "",
                sizeof(sub->mme_host));
        ogs_cpystrn(sub->mme_realm, mme_realm_s ? mme_realm_s : "",
                sizeof(sub->mme_realm));
        sub->purge_flag = (purge_val != 0);
        sub->enabled = (enabled_val != 0);

        if (!existing)
            ogs_list_add(&g_sqlite_ctx.shards[sidx].sub_list, sub);
        loaded++;
    }

    unlock_all_shards();
    sqlite3_finalize(stmt);
    sqlite3_close(db);

    if (stat(g_sqlite_ctx.db_path, &st) == 0)
        g_sqlite_ctx.last_db_mtime = st.st_mtime;
    g_sqlite_ctx.last_sig = sig_before;
    g_sqlite_ctx.last_sync_time = ogs_get_monotonic_time();

    ogs_info("SQLite DBI loaded %d subscribers across %d shards from '%s'",
            loaded, OGS_SQLITE_NUM_SHARDS, g_sqlite_ctx.db_path);
    return OGS_OK;
}

bool ogs_dbi_sqlite_uri_is_sqlite(const char *db_uri)
{
    if (!db_uri)
        return false;
    if (strncmp(db_uri, "sqlite://", 9) == 0)
        return true;
    return false;
}

bool ogs_dbi_sqlite_is_enabled(void)
{
    return g_sqlite_ctx.enabled;
}

const char *ogs_dbi_sqlite_db_path(void)
{
    return g_sqlite_ctx.enabled ? g_sqlite_ctx.db_path : NULL;
}

static void sqlite_sync_main(void *data)
{
    int i;
    (void)data;
    while (!g_sqlite_ctx.sync_stop) {
        for (i = 0; i < 10 && !g_sqlite_ctx.sync_stop; i++)
            usleep(100 * 1000);
        if (!g_sqlite_ctx.sync_stop)
            (void)ogs_dbi_sqlite_sync(false);
    }
}

int ogs_dbi_sqlite_init(const char *db_uri_or_path)
{
    const char *path = db_uri_or_path;
    int i;

    if (__ogs_dbi_domain == 0)
        ogs_log_install_domain(&__ogs_dbi_domain, "dbi", ogs_core()->log.level);

    if (!path || !path[0])
        return OGS_ERROR;

    if (strncmp(path, "sqlite://", 9) == 0)
        path += 9;

    if (g_sqlite_ctx.enabled)
        ogs_dbi_sqlite_final();

    memset(&g_sqlite_ctx, 0, sizeof(g_sqlite_ctx));
    g_sqlite_ctx.sqn_fd = -1;
    ogs_cpystrn(g_sqlite_ctx.db_path, path, sizeof(g_sqlite_ctx.db_path));

    ogs_thread_mutex_init(&g_sqlite_ctx.wal_mutex);
    for (i = 0; i < OGS_SQLITE_NUM_SHARDS; i++) {
        ogs_thread_mutex_init(&g_sqlite_ctx.shards[i].mutex);
        ogs_list_init(&g_sqlite_ctx.shards[i].sub_list);
    }

    if (!load_or_create_master_key(
            g_sqlite_ctx.db_path, g_sqlite_ctx.master_key)) {
        ogs_error("Cannot load or create secretbox master key for '%s'",
                g_sqlite_ctx.db_path);
        return OGS_ERROR;
    }
    g_sqlite_ctx.has_master_key = true;

    if (reload_subscribers_from_sqlite(false) != OGS_OK)
        return OGS_ERROR;

    if (!open_and_recover_sqn_wal()) {
        ogs_error("SQN WAL recovery failed for '%s.sqn'", g_sqlite_ctx.db_path);
        return OGS_ERROR;
    }

    g_sqlite_ctx.enabled = true;
    g_sqlite_ctx.sync_stop = false;
    g_sqlite_ctx.sync_thread = ogs_thread_create(sqlite_sync_main, NULL);
    if (!g_sqlite_ctx.sync_thread)
        ogs_warn("SQLite auto-sync thread unavailable; falling back to lazy sync");
    return OGS_OK;
}

void ogs_dbi_sqlite_final(void)
{
    int i;

    if (!g_sqlite_ctx.enabled && !g_sqlite_ctx.has_master_key)
        return;

    if (g_sqlite_ctx.sync_thread) {
        g_sqlite_ctx.sync_stop = true;
        ogs_thread_destroy(g_sqlite_ctx.sync_thread);
        g_sqlite_ctx.sync_thread = NULL;
    }

    lock_all_shards();
    clear_all_shards_locked();
    unlock_all_shards();

    ogs_thread_mutex_lock(&g_sqlite_ctx.wal_mutex);
    if (g_sqlite_ctx.sqn_fd >= 0) {
        close(g_sqlite_ctx.sqn_fd);
        g_sqlite_ctx.sqn_fd = -1;
    }
    ogs_thread_mutex_unlock(&g_sqlite_ctx.wal_mutex);

    ogs_thread_mutex_destroy(&g_sqlite_ctx.wal_mutex);
    for (i = 0; i < OGS_SQLITE_NUM_SHARDS; i++) {
        ogs_thread_mutex_destroy(&g_sqlite_ctx.shards[i].mutex);
    }

    secure_zero(g_sqlite_ctx.master_key, sizeof(g_sqlite_ctx.master_key));
    memset(&g_sqlite_ctx, 0, sizeof(g_sqlite_ctx));
    g_sqlite_ctx.sqn_fd = -1;
}

int ogs_dbi_sqlite_sync(bool force)
{
    ogs_time_t now;

    if (!g_sqlite_ctx.enabled)
        return OGS_ERROR;

    now = ogs_get_monotonic_time();
    if (!force && (now - g_sqlite_ctx.last_sync_time) <
            OGS_SQLITE_SYNC_INTERVAL_US)
        return OGS_OK;

    g_sqlite_ctx.last_sync_time = now;
    if (!force && db_signature() == g_sqlite_ctx.last_sig)
        return OGS_OK;

    return reload_subscribers_from_sqlite(true);
}

int ogs_dbi_sqlite_auth_info(const char *supi, ogs_dbi_auth_info_t *auth_info)
{
    const char *imsi_s;
    uint64_t imsi_u64 = 0;
    size_t sidx;
    ogs_sqlite_sub_t *sub;

    ogs_assert(supi);
    ogs_assert(auth_info);

    ogs_dbi_sqlite_sync(false);

    imsi_s = strip_supi_prefix(supi);
    if (!parse_imsi_u64(imsi_s, &imsi_u64))
        return OGS_ERROR;

    sidx = shard_for_imsi_u64(imsi_u64);
    ogs_thread_mutex_lock(&g_sqlite_ctx.shards[sidx].mutex);
    sub = find_sub_in_shard_locked(sidx, imsi_u64);
    if (!sub || !sub->enabled) {
        ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
        return OGS_ERROR;
    }

    memset(auth_info, 0, sizeof(*auth_info));
    memcpy(auth_info->k, sub->k, OGS_KEY_LEN);
    auth_info->use_opc = sub->use_opc ? 1 : 0;
    memcpy(auth_info->opc, sub->opc, OGS_KEY_LEN);
    memcpy(auth_info->op, sub->op, OGS_KEY_LEN);
    memcpy(auth_info->amf, sub->amf, OGS_AMF_LEN);
    csprng_bytes(auth_info->rand, OGS_RAND_LEN);
    auth_info->sqn = sub->sqn;

    ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
    return OGS_OK;
}

int ogs_dbi_sqlite_update_sqn(const char *supi, uint64_t sqn)
{
    const char *imsi_s;
    uint64_t imsi_u64 = 0;
    char imsi_bcd[16];
    size_t sidx;
    ogs_sqlite_sub_t *sub;

    imsi_s = strip_supi_prefix(supi);
    if (!parse_imsi_u64(imsi_s, &imsi_u64))
        return OGS_ERROR;

    sqn &= OGS_MAX_SQN;
    sidx = shard_for_imsi_u64(imsi_u64);
    ogs_thread_mutex_lock(&g_sqlite_ctx.shards[sidx].mutex);
    sub = find_sub_in_shard_locked(sidx, imsi_u64);
    if (!sub) {
        ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
        return OGS_ERROR;
    }
    sub->sqn = sqn;
    ogs_cpystrn(imsi_bcd, sub->imsi, sizeof(imsi_bcd));
    ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);

    append_sqn_wal(imsi_u64, sqn);
    persist_sqn_to_sqlite(imsi_bcd, sqn);
    return OGS_OK;
}

int ogs_dbi_sqlite_increment_sqn(const char *supi)
{
    const char *imsi_s;
    uint64_t imsi_u64 = 0, next_sqn;
    char imsi_bcd[16];
    size_t sidx;
    ogs_sqlite_sub_t *sub;

    imsi_s = strip_supi_prefix(supi);
    if (!parse_imsi_u64(imsi_s, &imsi_u64))
        return OGS_ERROR;

    sidx = shard_for_imsi_u64(imsi_u64);
    ogs_thread_mutex_lock(&g_sqlite_ctx.shards[sidx].mutex);
    sub = find_sub_in_shard_locked(sidx, imsi_u64);
    if (!sub) {
        ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
        return OGS_ERROR;
    }
    next_sqn = (sub->sqn + 32) & OGS_MAX_SQN;
    sub->sqn = next_sqn;
    ogs_cpystrn(imsi_bcd, sub->imsi, sizeof(imsi_bcd));
    ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);

    append_sqn_wal(imsi_u64, next_sqn);
    persist_sqn_to_sqlite(imsi_bcd, next_sqn);
    return OGS_OK;
}

static int persist_runtime_text(
        const char *imsi_bcd, const char *column, const char *value)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    char sql[128];
    int rc;

    if (!open_and_ensure_schema(g_sqlite_ctx.db_path, &db))
        return OGS_ERROR;

    ogs_snprintf(sql, sizeof(sql),
            "UPDATE subscribers SET %s=?1 WHERE imsi=?2;", column);
    rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return OGS_ERROR;
    }
    sqlite3_bind_text(stmt, 1, value ? value : "", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, imsi_bcd, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return (rc == SQLITE_DONE) ? OGS_OK : OGS_ERROR;
}

int ogs_dbi_sqlite_update_imeisv(const char *supi, const char *imeisv)
{
    const char *imsi_s;
    uint64_t imsi_u64 = 0;
    char imsi_bcd[16];
    size_t sidx;
    ogs_sqlite_sub_t *sub;

    ogs_assert(supi);

    imsi_s = strip_supi_prefix(supi);
    if (!parse_imsi_u64(imsi_s, &imsi_u64))
        return OGS_ERROR;

    sidx = shard_for_imsi_u64(imsi_u64);
    ogs_thread_mutex_lock(&g_sqlite_ctx.shards[sidx].mutex);
    sub = find_sub_in_shard_locked(sidx, imsi_u64);
    if (!sub) {
        ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
        return OGS_ERROR;
    }
    ogs_cpystrn(sub->imeisv, imeisv ? imeisv : "", sizeof(sub->imeisv));
    ogs_cpystrn(imsi_bcd, sub->imsi, sizeof(imsi_bcd));
    ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);

    return persist_runtime_text(imsi_bcd, "imeisv", imeisv);
}

int ogs_dbi_sqlite_update_mme(
        const char *supi, const char *mme_host, const char *mme_realm,
        bool purge_flag)
{
    const char *imsi_s;
    uint64_t imsi_u64 = 0;
    char imsi_bcd[16];
    size_t sidx;
    ogs_sqlite_sub_t *sub;
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int rc;

    ogs_assert(supi);

    imsi_s = strip_supi_prefix(supi);
    if (!parse_imsi_u64(imsi_s, &imsi_u64))
        return OGS_ERROR;

    sidx = shard_for_imsi_u64(imsi_u64);
    ogs_thread_mutex_lock(&g_sqlite_ctx.shards[sidx].mutex);
    sub = find_sub_in_shard_locked(sidx, imsi_u64);
    if (!sub) {
        ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
        return OGS_ERROR;
    }
    ogs_cpystrn(sub->mme_host, mme_host ? mme_host : "", sizeof(sub->mme_host));
    ogs_cpystrn(sub->mme_realm, mme_realm ? mme_realm : "",
            sizeof(sub->mme_realm));
    sub->purge_flag = purge_flag;
    ogs_cpystrn(imsi_bcd, sub->imsi, sizeof(imsi_bcd));
    ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);

    if (!open_and_ensure_schema(g_sqlite_ctx.db_path, &db))
        return OGS_ERROR;
    rc = sqlite3_prepare_v2(db,
            "UPDATE subscribers SET mme_host=?1, mme_realm=?2, purge_flag=?3 "
            "WHERE imsi=?4;",
            -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return OGS_ERROR;
    }
    sqlite3_bind_text(stmt, 1, mme_host ? mme_host : "", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, mme_realm ? mme_realm : "", -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 3, purge_flag ? 1 : 0);
    sqlite3_bind_text(stmt, 4, imsi_bcd, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return (rc == SQLITE_DONE) ? OGS_OK : OGS_ERROR;
}

typedef struct sqlite_slice_row_s {
    uint8_t sst;
    char sd[8];
    bool is_default;
} sqlite_slice_row_t;

typedef struct sqlite_session_row_s {
    char dnn[64];
    uint16_t qci;
    uint8_t arp_priority;
    uint8_t arp_preempt_cap;
    uint8_t arp_preempt_vuln;
    uint32_t ambr_ul_kbps;
    uint32_t ambr_dl_kbps;
    uint8_t session_type;
    char ip_alloc[96];
} sqlite_session_row_t;

static uint64_t kbps_to_bps(uint32_t kbps, uint64_t fallback)
{
    return kbps ? ((uint64_t)kbps * 1000ULL) : fallback;
}

static void fill_s_nssai(ogs_s_nssai_t *s_nssai, uint8_t sst, const char *sd)
{
    s_nssai->sst = sst ? sst : 1;
    if (sd && sd[0])
        s_nssai->sd = ogs_s_nssai_sd_from_string(sd);
    else
        s_nssai->sd.v = OGS_S_NSSAI_NO_SD_VALUE;
}

static bool slice_sd_matches(const char *sub_sd, const ogs_s_nssai_t *req)
{
    ogs_uint24_t sd;

    if (!req)
        return true;
    sd.v = OGS_S_NSSAI_NO_SD_VALUE;
    if (sub_sd && sub_sd[0])
        sd = ogs_s_nssai_sd_from_string(sub_sd);
    if (req->sd.v != OGS_S_NSSAI_NO_SD_VALUE &&
            sd.v != OGS_S_NSSAI_NO_SD_VALUE &&
            req->sd.v != sd.v)
        return false;
    return true;
}

static bool slice_row_matches(
        const sqlite_slice_row_t *row, const ogs_s_nssai_t *s_nssai)
{
    if (!s_nssai)
        return true;
    if (s_nssai->sst != (row->sst ? row->sst : 1))
        return false;
    return slice_sd_matches(row->sd, s_nssai);
}

static void populate_session_entry(
        ogs_session_t *sess, const char *dnn_name, uint8_t qci,
        uint64_t ul_bps, uint64_t dl_bps, const ogs_sqlite_sub_t *sub,
        bool is_ims)
{
    memset(sess, 0, sizeof(*sess));
    sess->name = ogs_strdup(dnn_name);
    ogs_assert(sess->name);
    sess->session_type = OGS_PDU_SESSION_TYPE_IPV4V6;
    sess->qos.index = is_ims ? 5 : qci;
    sess->qos.arp.priority_level = is_ims ? 1 : 8;
    sess->qos.arp.pre_emption_capability =
        is_ims ? OGS_5GC_PRE_EMPTION_ENABLED : OGS_5GC_PRE_EMPTION_DISABLED;
    sess->qos.arp.pre_emption_vulnerability = OGS_5GC_PRE_EMPTION_DISABLED;
    sess->ambr.uplink = ul_bps;
    sess->ambr.downlink = dl_bps;

    if (!is_ims && sub) {
        if (sub->has_static_v4) {
            sess->ue_ip.ipv4 = true;
            sess->ue_ip.addr = sub->static_v4_addr;
        }
        if (sub->has_static_v6) {
            sess->ue_ip.ipv6 = true;
            memcpy(sess->ue_ip.addr6, sub->static_v6_addr, OGS_IPV6_LEN);
        }
        if (sub->has_static_v4 && !sub->has_static_v6)
            sess->session_type = OGS_PDU_SESSION_TYPE_IPV4;
        else if (!sub->has_static_v4 && sub->has_static_v6)
            sess->session_type = OGS_PDU_SESSION_TYPE_IPV6;
    }
}

static void populate_session_from_row(
        ogs_session_t *sess, const sqlite_session_row_t *row,
        uint64_t fallback_ul, uint64_t fallback_dl,
        const ogs_sqlite_sub_t *sub)
{
    ogs_sqlite_sub_t ip_sub;
    bool is_ims = (ogs_strcasecmp(row->dnn, "ims") == 0);
    uint64_t ul_bps = kbps_to_bps(row->ambr_ul_kbps, fallback_ul);
    uint64_t dl_bps = kbps_to_bps(row->ambr_dl_kbps, fallback_dl);

    populate_session_entry(sess, row->dnn, (uint8_t)row->qci,
            ul_bps, dl_bps, NULL, is_ims);
    if (row->qci)
        sess->qos.index = (uint8_t)row->qci;
    if (row->arp_priority)
        sess->qos.arp.priority_level = row->arp_priority;
    if (row->arp_preempt_cap)
        sess->qos.arp.pre_emption_capability = row->arp_preempt_cap;
    if (row->arp_preempt_vuln)
        sess->qos.arp.pre_emption_vulnerability = row->arp_preempt_vuln;
    if (row->session_type)
        sess->session_type = row->session_type;

    memset(&ip_sub, 0, sizeof(ip_sub));
    if (row->ip_alloc[0] && strcmp(row->ip_alloc, "dynamic") != 0)
        parse_ip_alloc_into_sub(row->ip_alloc, &ip_sub);
    else if (sub)
        ip_sub = *sub;

    if (!is_ims) {
        if (ip_sub.has_static_v4) {
            sess->ue_ip.ipv4 = true;
            sess->ue_ip.addr = ip_sub.static_v4_addr;
        }
        if (ip_sub.has_static_v6) {
            sess->ue_ip.ipv6 = true;
            memcpy(sess->ue_ip.addr6, ip_sub.static_v6_addr, OGS_IPV6_LEN);
        }
        if (!row->session_type) {
            if (ip_sub.has_static_v4 && !ip_sub.has_static_v6)
                sess->session_type = OGS_PDU_SESSION_TYPE_IPV4;
            else if (!ip_sub.has_static_v4 && ip_sub.has_static_v6)
                sess->session_type = OGS_PDU_SESSION_TYPE_IPV6;
        }
    }
}

static int load_subscriber_slices(
        const char *imsi, const ogs_sqlite_sub_t *sub,
        sqlite_slice_row_t *rows, int max_rows)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int n = 0, i;
    bool have_default = false;
    sqlite_slice_row_t flat;

    memset(&flat, 0, sizeof(flat));
    flat.sst = sub->slice_sst ? sub->slice_sst : 1;
    ogs_cpystrn(flat.sd, sub->slice_sd, sizeof(flat.sd));
    flat.is_default = true;

    if (!open_and_ensure_schema(g_sqlite_ctx.db_path, &db)) {
        rows[0] = flat;
        return 1;
    }
    if (sqlite3_prepare_v2(db,
            "SELECT sst, sd, is_default FROM subscriber_slices "
            "WHERE imsi=?1 ORDER BY is_default DESC, sst, sd;",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        rows[0] = flat;
        return 1;
    }
    sqlite3_bind_text(stmt, 1, imsi, -1, SQLITE_TRANSIENT);
    while (sqlite3_step(stmt) == SQLITE_ROW && n < max_rows) {
        const char *sd = (const char *)sqlite3_column_text(stmt, 1);
        memset(&rows[n], 0, sizeof(rows[n]));
        rows[n].sst = (uint8_t)sqlite3_column_int(stmt, 0);
        if (!rows[n].sst)
            rows[n].sst = 1;
        ogs_cpystrn(rows[n].sd, sd ? sd : "", sizeof(rows[n].sd));
        rows[n].is_default = sqlite3_column_int(stmt, 2) ? true : false;
        if (rows[n].is_default)
            have_default = true;
        n++;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);

    if (n == 0) {
        rows[0] = flat;
        return 1;
    }

    if (!have_default) {
        for (i = 0; i < n; i++) {
            if (rows[i].sst == flat.sst &&
                    ogs_strcasecmp(rows[i].sd, flat.sd) == 0) {
                rows[i].is_default = true;
                have_default = true;
                break;
            }
        }
    }
    if (!have_default && n < max_rows) {
        memmove(&rows[1], &rows[0], sizeof(rows[0]) * (size_t)n);
        rows[0] = flat;
        n++;
    } else if (!have_default) {
        rows[0].is_default = true;
    }
    return n;
}

static int load_slice_sessions(
        const char *imsi, const sqlite_slice_row_t *slice,
        sqlite_session_row_t *rows, int max_rows)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int n = 0;

    if (!open_and_ensure_schema(g_sqlite_ctx.db_path, &db))
        return 0;
    if (sqlite3_prepare_v2(db,
            "SELECT dnn, qci, arp_priority, arp_preempt_cap, arp_preempt_vuln, "
            "ambr_ul_kbps, ambr_dl_kbps, session_type, ip_alloc "
            "FROM subscriber_sessions WHERE imsi=?1 AND sst=?2 AND sd=?3 "
            "ORDER BY dnn;",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return 0;
    }
    sqlite3_bind_text(stmt, 1, imsi, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 2, slice->sst);
    sqlite3_bind_text(stmt, 3, slice->sd, -1, SQLITE_TRANSIENT);
    while (sqlite3_step(stmt) == SQLITE_ROW && n < max_rows) {
        const char *dnn = (const char *)sqlite3_column_text(stmt, 0);
        const char *ip = (const char *)sqlite3_column_text(stmt, 8);
        memset(&rows[n], 0, sizeof(rows[n]));
        ogs_cpystrn(rows[n].dnn, dnn ? dnn : "", sizeof(rows[n].dnn));
        rows[n].qci = (uint16_t)sqlite3_column_int(stmt, 1);
        rows[n].arp_priority = (uint8_t)sqlite3_column_int(stmt, 2);
        rows[n].arp_preempt_cap = (uint8_t)sqlite3_column_int(stmt, 3);
        rows[n].arp_preempt_vuln = (uint8_t)sqlite3_column_int(stmt, 4);
        rows[n].ambr_ul_kbps = (uint32_t)sqlite3_column_int(stmt, 5);
        rows[n].ambr_dl_kbps = (uint32_t)sqlite3_column_int(stmt, 6);
        rows[n].session_type = (uint8_t)sqlite3_column_int(stmt, 7);
        ogs_cpystrn(rows[n].ip_alloc, ip ? ip : "", sizeof(rows[n].ip_alloc));
        if (rows[n].dnn[0])
            n++;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return n;
}

static void fill_fallback_slice_sessions(
        ogs_slice_data_t *slice, const ogs_sqlite_sub_t *sub,
        uint64_t ul_bps, uint64_t dl_bps)
{
    int i;
    bool has_ims = false;

    if (sub->num_allowed_apns > 0) {
        for (i = 0; i < sub->num_allowed_apns &&
                    slice->num_of_session < OGS_MAX_NUM_OF_SESS; i++) {
            bool is_ims = (ogs_strcasecmp(sub->allowed_apns[i], "ims") == 0);
            if (is_ims)
                has_ims = true;
            populate_session_entry(
                    &slice->session[slice->num_of_session++],
                    sub->allowed_apns[i], (uint8_t)sub->qci,
                    ul_bps, dl_bps, sub, is_ims);
        }
    } else {
        populate_session_entry(
                &slice->session[slice->num_of_session++],
                "internet", (uint8_t)sub->qci, ul_bps, dl_bps, sub, false);
        if (slice->num_of_session < OGS_MAX_NUM_OF_SESS) {
            populate_session_entry(
                    &slice->session[slice->num_of_session++],
                    "iot", (uint8_t)sub->qci, ul_bps, dl_bps, sub, false);
        }
        if (slice->num_of_session < OGS_MAX_NUM_OF_SESS) {
            populate_session_entry(
                    &slice->session[slice->num_of_session++],
                    "srsapn", (uint8_t)sub->qci, ul_bps, dl_bps, sub, false);
        }
    }

    if (!has_ims && sub->num_allowed_apns == 0 &&
            slice->num_of_session < OGS_MAX_NUM_OF_SESS) {
        populate_session_entry(
                &slice->session[slice->num_of_session++],
                "ims", 5, 100000000ULL, 100000000ULL, NULL, true);
    }
}

static bool sqlite_child_dnn_allowed(const char *imsi, const char *dnn)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    bool found = false;

    if (!dnn || !dnn[0])
        return false;
    if (!open_and_ensure_schema(g_sqlite_ctx.db_path, &db))
        return false;
    if (sqlite3_prepare_v2(db,
            "SELECT 1 FROM subscriber_sessions "
            "WHERE imsi=?1 AND lower(dnn)=lower(?2) LIMIT 1;",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return false;
    }
    sqlite3_bind_text(stmt, 1, imsi, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, dnn, -1, SQLITE_TRANSIENT);
    found = (sqlite3_step(stmt) == SQLITE_ROW);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return found;
}

static int load_pcc_rules(
        const char *imsi, const sqlite_slice_row_t *slice, const char *dnn,
        ogs_session_data_t *session_data)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int n = 0;

    if (!open_and_ensure_schema(g_sqlite_ctx.db_path, &db))
        return 0;
    if (sqlite3_prepare_v2(db,
            "SELECT rule_id, qci, precedence, flow, flow_direction, "
            "mbr_ul_kbps, mbr_dl_kbps, gbr_ul_kbps, gbr_dl_kbps "
            "FROM subscriber_pcc_rules "
            "WHERE imsi=?1 AND sst=?2 AND sd=?3 AND lower(dnn)=lower(?4) "
            "ORDER BY precedence, rule_id;",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return 0;
    }
    sqlite3_bind_text(stmt, 1, imsi, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 2, slice->sst);
    sqlite3_bind_text(stmt, 3, slice->sd, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, dnn, -1, SQLITE_TRANSIENT);
    while (sqlite3_step(stmt) == SQLITE_ROW &&
            n < OGS_MAX_NUM_OF_PCC_RULE) {
        ogs_pcc_rule_t *rule = &session_data->pcc_rule[n];
        const char *rule_id = (const char *)sqlite3_column_text(stmt, 0);
        const char *flow = (const char *)sqlite3_column_text(stmt, 3);
        int dir = sqlite3_column_int(stmt, 4);

        memset(rule, 0, sizeof(*rule));
        rule->type = OGS_PCC_RULE_TYPE_INSTALL;
        if (rule_id && rule_id[0]) {
            rule->id = ogs_strdup(rule_id);
            rule->name = ogs_strdup(rule_id);
        }
        rule->qos.index = (uint8_t)sqlite3_column_int(stmt, 1);
        rule->precedence = (uint32_t)sqlite3_column_int(stmt, 2);
        rule->qos.mbr.uplink =
            kbps_to_bps((uint32_t)sqlite3_column_int(stmt, 5), 0);
        rule->qos.mbr.downlink =
            kbps_to_bps((uint32_t)sqlite3_column_int(stmt, 6), 0);
        rule->qos.gbr.uplink =
            kbps_to_bps((uint32_t)sqlite3_column_int(stmt, 7), 0);
        rule->qos.gbr.downlink =
            kbps_to_bps((uint32_t)sqlite3_column_int(stmt, 8), 0);
        if (flow && flow[0]) {
            rule->flow[0].direction = dir ? (uint8_t)dir :
                OGS_FLOW_BIDIRECTIONAL;
            rule->flow[0].description = ogs_strdup(flow);
            rule->num_of_flow = 1;
        }
        n++;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    session_data->num_of_pcc_rule = n;
    return n;
}

static void load_ifc_rows(const char *imsi, ogs_ims_data_t *ims_data)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int n = 0;

    if (!open_and_ensure_schema(g_sqlite_ctx.db_path, &db))
        return;
    if (sqlite3_prepare_v2(db,
            "SELECT priority, server_name, default_handling, method "
            "FROM subscriber_ifc WHERE imsi=?1 ORDER BY priority;",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return;
    }
    sqlite3_bind_text(stmt, 1, imsi, -1, SQLITE_TRANSIENT);
    while (sqlite3_step(stmt) == SQLITE_ROW && n < OGS_MAX_NUM_OF_IFC) {
        ogs_ifc_t *ifc = &ims_data->ifc[n];
        const char *server = (const char *)sqlite3_column_text(stmt, 1);
        const char *method = (const char *)sqlite3_column_text(stmt, 3);

        memset(ifc, 0, sizeof(*ifc));
        ifc->priority = sqlite3_column_int(stmt, 0);
        if (server && server[0])
            ifc->application_server.server_name = ogs_strdup(server);
        ifc->application_server.default_handling = sqlite3_column_int(stmt, 2);
        if (method && method[0]) {
            ifc->trigger_point.num_of_spt = 1;
            ifc->trigger_point.condition_type_cnf =
                OGS_DISJUNCTIVE_NORMAL_FORMAT;
            ifc->trigger_point.spt[0].type = OGS_SPT_HAS_METHOD;
            ifc->trigger_point.spt[0].method = ogs_strdup(method);
            ifc->trigger_point.spt[0].group = 0;
        }
        n++;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    ims_data->num_of_ifc = n;
}

static void delete_subscriber_children(sqlite3 *db, const char *imsi)
{
    sqlite3_stmt *stmt = NULL;
    const char *sqls[] = {
        "DELETE FROM subscriber_slices WHERE imsi=?1;",
        "DELETE FROM subscriber_sessions WHERE imsi=?1;",
        "DELETE FROM subscriber_pcc_rules WHERE imsi=?1;",
        "DELETE FROM subscriber_ifc WHERE imsi=?1;",
    };
    int i;

    for (i = 0; i < 4; i++) {
        if (sqlite3_prepare_v2(db, sqls[i], -1, &stmt, NULL) != SQLITE_OK)
            continue;
        sqlite3_bind_text(stmt, 1, imsi, -1, SQLITE_TRANSIENT);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
}

int ogs_dbi_sqlite_subscription_data(
        const char *supi, ogs_subscription_data_t *subscription_data)
{
    const char *imsi_s;
    uint64_t imsi_u64 = 0, ul_bps, dl_bps;
    size_t sidx;
    ogs_sqlite_sub_t *sub;
    ogs_sqlite_sub_t snap;
    sqlite_slice_row_t slices[OGS_MAX_NUM_OF_SLICE];
    sqlite_session_row_t sessions[OGS_MAX_NUM_OF_SESS];
    int num_slices, num_sessions, i, j;

    ogs_assert(supi);
    ogs_assert(subscription_data);

    ogs_dbi_sqlite_sync(false);

    imsi_s = strip_supi_prefix(supi);
    if (!parse_imsi_u64(imsi_s, &imsi_u64))
        return OGS_ERROR;

    sidx = shard_for_imsi_u64(imsi_u64);
    ogs_thread_mutex_lock(&g_sqlite_ctx.shards[sidx].mutex);
    sub = find_sub_in_shard_locked(sidx, imsi_u64);
    if (!sub) {
        ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
        return OGS_ERROR;
    }
    snap = *sub;
    ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);

    memset(subscription_data, 0, sizeof(*subscription_data));
    subscription_data->imsi = ogs_strdup(snap.imsi);
    ogs_assert(subscription_data->imsi);

    if (snap.msisdn[0]) {
        ogs_cpystrn(subscription_data->msisdn[0].bcd, snap.msisdn,
                OGS_MAX_MSISDN_BCD_LEN + 1);
        ogs_bcd_to_buffer(subscription_data->msisdn[0].bcd,
                subscription_data->msisdn[0].buf,
                &subscription_data->msisdn[0].len);
        subscription_data->num_of_msisdn = 1;
    }

    subscription_data->subscriber_status = snap.enabled ? 0 : 1;
    subscription_data->operator_determined_barring = snap.enabled ? 0 : 1;
    subscription_data->access_restriction_data = 32;
    subscription_data->network_access_mode = 2; /* PACKET_ONLY */
    subscription_data->subscribed_rau_tau_timer = 12;

    ul_bps = snap.ambr_ul_kbps ?
        ((uint64_t)snap.ambr_ul_kbps * 1000ULL) : 1000000000ULL;
    dl_bps = snap.ambr_dl_kbps ?
        ((uint64_t)snap.ambr_dl_kbps * 1000ULL) : 1000000000ULL;
    subscription_data->ambr.uplink = ul_bps;
    subscription_data->ambr.downlink = dl_bps;

    num_slices = load_subscriber_slices(
            snap.imsi, &snap, slices, OGS_MAX_NUM_OF_SLICE);
    for (i = 0; i < num_slices; i++) {
        ogs_slice_data_t *slice = &subscription_data->slice[i];
        fill_s_nssai(&slice->s_nssai, slices[i].sst, slices[i].sd);
        slice->default_indicator = slices[i].is_default;
        num_sessions = load_slice_sessions(
                snap.imsi, &slices[i], sessions, OGS_MAX_NUM_OF_SESS);
        if (num_sessions > 0) {
            for (j = 0; j < num_sessions; j++) {
                populate_session_from_row(
                        &slice->session[slice->num_of_session++],
                        &sessions[j], ul_bps, dl_bps, &snap);
            }
        } else {
            fill_fallback_slice_sessions(slice, &snap, ul_bps, dl_bps);
        }
    }

    subscription_data->num_of_slice = num_slices;
    if (snap.mme_host[0])
        subscription_data->mme_host = ogs_strdup(snap.mme_host);
    if (snap.mme_realm[0])
        subscription_data->mme_realm = ogs_strdup(snap.mme_realm);
    subscription_data->purge_flag = snap.purge_flag;
    return OGS_OK;
}

int ogs_dbi_sqlite_session_data(
        const char *supi, const ogs_s_nssai_t *s_nssai, const char *dnn,
        ogs_session_data_t *session_data)
{
    const char *imsi_s;
    uint64_t imsi_u64 = 0, ul_bps, dl_bps;
    size_t sidx;
    ogs_sqlite_sub_t *sub;
    ogs_sqlite_sub_t snap;
    sqlite_slice_row_t slices[OGS_MAX_NUM_OF_SLICE];
    sqlite_session_row_t sessions[OGS_MAX_NUM_OF_SESS];
    sqlite_slice_row_t *matched = NULL;
    bool allowed = false, is_ims;
    int num_slices, num_sessions, i, j;

    ogs_assert(supi);
    ogs_assert(dnn);
    ogs_assert(session_data);

    ogs_dbi_sqlite_sync(false);

    imsi_s = strip_supi_prefix(supi);
    if (!parse_imsi_u64(imsi_s, &imsi_u64))
        return OGS_ERROR;

    sidx = shard_for_imsi_u64(imsi_u64);
    ogs_thread_mutex_lock(&g_sqlite_ctx.shards[sidx].mutex);
    sub = find_sub_in_shard_locked(sidx, imsi_u64);
    if (!sub || !sub->enabled) {
        ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
        return OGS_ERROR;
    }
    snap = *sub;
    ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);

    num_slices = load_subscriber_slices(
            snap.imsi, &snap, slices, OGS_MAX_NUM_OF_SLICE);
    for (i = 0; i < num_slices; i++) {
        if (slice_row_matches(&slices[i], s_nssai)) {
            matched = &slices[i];
            break;
        }
    }
    if (!matched)
        return OGS_ERROR;

    ul_bps = snap.ambr_ul_kbps ?
        ((uint64_t)snap.ambr_ul_kbps * 1000ULL) : 1000000000ULL;
    dl_bps = snap.ambr_dl_kbps ?
        ((uint64_t)snap.ambr_dl_kbps * 1000ULL) : 1000000000ULL;

    memset(session_data, 0, sizeof(*session_data));
    num_sessions = load_slice_sessions(
            snap.imsi, matched, sessions, OGS_MAX_NUM_OF_SESS);
    if (num_sessions > 0) {
        for (j = 0; j < num_sessions; j++) {
            if (ogs_strcasecmp(sessions[j].dnn, dnn) == 0) {
                populate_session_from_row(
                        &session_data->session, &sessions[j],
                        ul_bps, dl_bps, &snap);
                allowed = true;
                break;
            }
        }
    } else if (snap.num_allowed_apns == 0) {
        allowed = true;
    } else {
        for (i = 0; i < snap.num_allowed_apns; i++) {
            if (ogs_strcasecmp(snap.allowed_apns[i], dnn) == 0) {
                allowed = true;
                break;
            }
        }
    }

    if (!allowed)
        return OGS_ERROR;

    if (!session_data->session.name) {
        is_ims = (ogs_strcasecmp(dnn, "ims") == 0);
        populate_session_entry(
                &session_data->session, dnn, (uint8_t)snap.qci,
                ul_bps, dl_bps, &snap, is_ims);
    }

    load_pcc_rules(snap.imsi, matched, dnn, session_data);
    return OGS_OK;
}

static ogs_sqlite_sub_t *find_sub_by_imsi_or_msisdn_all_locked(
        const char *imsi_or_msisdn_bcd)
{
    int i;
    for (i = 0; i < OGS_SQLITE_NUM_SHARDS; i++) {
        ogs_sqlite_sub_t *sub = NULL;
        ogs_list_for_each(&g_sqlite_ctx.shards[i].sub_list, sub) {
            if (strcmp(sub->imsi, imsi_or_msisdn_bcd) == 0 ||
                (sub->msisdn[0] &&
                 strcmp(sub->msisdn, imsi_or_msisdn_bcd) == 0))
                return sub;
        }
    }
    return NULL;
}

int ogs_dbi_sqlite_msisdn_data(
        const char *imsi_or_msisdn_bcd, ogs_msisdn_data_t *msisdn_data)
{
    ogs_sqlite_sub_t *sub;

    ogs_assert(imsi_or_msisdn_bcd);
    ogs_assert(msisdn_data);

    ogs_dbi_sqlite_sync(false);
    memset(msisdn_data, 0, sizeof(*msisdn_data));

    lock_all_shards();
    sub = find_sub_by_imsi_or_msisdn_all_locked(imsi_or_msisdn_bcd);
    if (!sub) {
        unlock_all_shards();
        return OGS_ERROR;
    }

    ogs_cpystrn(msisdn_data->imsi.bcd, sub->imsi, OGS_MAX_IMSI_BCD_LEN + 1);
    ogs_bcd_to_buffer(msisdn_data->imsi.bcd,
            msisdn_data->imsi.buf, &msisdn_data->imsi.len);

    if (sub->msisdn[0]) {
        ogs_cpystrn(msisdn_data->msisdn[0].bcd, sub->msisdn,
                OGS_MAX_MSISDN_BCD_LEN + 1);
        ogs_bcd_to_buffer(msisdn_data->msisdn[0].bcd,
                msisdn_data->msisdn[0].buf, &msisdn_data->msisdn[0].len);
        msisdn_data->num_of_msisdn = 1;
    }
    unlock_all_shards();
    return OGS_OK;
}

int ogs_dbi_sqlite_ims_data(const char *supi, ogs_ims_data_t *ims_data)
{
    const char *imsi_s;
    uint64_t imsi_u64 = 0;
    size_t sidx;
    ogs_sqlite_sub_t *sub;
    char imsi_bcd[16];

    ogs_assert(supi);
    ogs_assert(ims_data);

    ogs_dbi_sqlite_sync(false);
    memset(ims_data, 0, sizeof(*ims_data));
    memset(imsi_bcd, 0, sizeof(imsi_bcd));

    imsi_s = strip_supi_prefix(supi);
    if (!parse_imsi_u64(imsi_s, &imsi_u64))
        return OGS_ERROR;

    sidx = shard_for_imsi_u64(imsi_u64);
    ogs_thread_mutex_lock(&g_sqlite_ctx.shards[sidx].mutex);
    sub = find_sub_in_shard_locked(sidx, imsi_u64);
    if (!sub || !sub->enabled) {
        ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
        return OGS_ERROR;
    }

    if (sub->msisdn[0]) {
        ogs_cpystrn(ims_data->msisdn[0].bcd, sub->msisdn,
                OGS_MAX_MSISDN_BCD_LEN + 1);
        ogs_bcd_to_buffer(ims_data->msisdn[0].bcd,
                ims_data->msisdn[0].buf, &ims_data->msisdn[0].len);
        ims_data->num_of_msisdn = 1;
    }
    ogs_cpystrn(imsi_bcd, sub->imsi, sizeof(imsi_bcd));

    ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
    load_ifc_rows(imsi_bcd, ims_data);
    return OGS_OK;
}

int ogs_dbi_sqlite_eir_check_equipment(
        const char *supi, const char *pei, ogs_dbi_eir_record_t *record)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int rv = OGS_NOTFOUND;

    ogs_assert(pei);
    ogs_assert(record);
    memset(record, 0, sizeof(*record));

    if (!open_and_ensure_schema(g_sqlite_ctx.db_path, &db))
        return OGS_ERROR;

    if (sqlite3_prepare_v2(db,
            "SELECT pei, supi, status FROM eir "
            "WHERE pei=?1 AND (supi=?2 OR supi='') "
            "ORDER BY LENGTH(supi) DESC LIMIT 1;",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, pei, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, supi ? supi : "", -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *p = (const char *)sqlite3_column_text(stmt, 0);
            const char *s = (const char *)sqlite3_column_text(stmt, 1);
            const char *st = (const char *)sqlite3_column_text(stmt, 2);
            record->pei = ogs_strdup(p ? p : pei);
            if (s && s[0])
                record->supi = ogs_strdup(s);
            record->status = ogs_dbi_eir_status_from_string(st);
            rv = (record->status == OGS_DBI_EIR_STATUS_UNKNOWN) ?
                OGS_ERROR : OGS_OK;
        }
    }

    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rv;
}

bool ogs_dbi_sqlite_authorize_access(
        const char *imsi_bcd, const char *requested_apn, uint16_t current_tac,
        char *resolved_apn, size_t resolved_apn_len,
        uint32_t *ambr_ul_kbps, uint32_t *ambr_dl_kbps)
{
    uint64_t imsi_u64 = 0;
    size_t sidx;
    ogs_sqlite_sub_t *sub;
    int i;

    if (!g_sqlite_ctx.enabled || !parse_imsi_u64(imsi_bcd, &imsi_u64))
        return false;

    ogs_dbi_sqlite_sync(false);
    sidx = shard_for_imsi_u64(imsi_u64);
    ogs_thread_mutex_lock(&g_sqlite_ctx.shards[sidx].mutex);
    sub = find_sub_in_shard_locked(sidx, imsi_u64);
    if (!sub || !sub->enabled) {
        ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
        return false;
    }

    /* Enforce Allowed_TACs whitelist when configured */
    if (sub->num_allowed_tacs > 0 && current_tac != 0) {
        bool tac_ok = false;
        for (i = 0; i < sub->num_allowed_tacs; i++) {
            if (sub->allowed_tacs[i] == current_tac) {
                tac_ok = true;
                break;
            }
        }
        if (!tac_ok) {
            ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
            return false;
        }
    }

    /* Enforce Allowed_APNs whitelist & resolve empty APN to first allowed item */
    if (sub->num_allowed_apns > 0) {
        if (!requested_apn || !requested_apn[0]) {
            if (resolved_apn && resolved_apn_len > 0)
                ogs_cpystrn(resolved_apn, sub->allowed_apns[0],
                        resolved_apn_len);
        } else {
            bool apn_ok = false;
            for (i = 0; i < sub->num_allowed_apns; i++) {
                if (ogs_strcasecmp(sub->allowed_apns[i], requested_apn) == 0) {
                    apn_ok = true;
                    if (resolved_apn && resolved_apn_len > 0)
                        ogs_cpystrn(resolved_apn, sub->allowed_apns[i],
                                resolved_apn_len);
                    break;
                }
            }
            if (!apn_ok &&
                    !sqlite_child_dnn_allowed(sub->imsi, requested_apn)) {
                ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
                return false;
            }
            if (!apn_ok && resolved_apn && resolved_apn_len > 0)
                ogs_cpystrn(resolved_apn, requested_apn, resolved_apn_len);
        }
    } else if (resolved_apn && resolved_apn_len > 0) {
        ogs_cpystrn(resolved_apn,
                (requested_apn && requested_apn[0]) ? requested_apn : "internet",
                resolved_apn_len);
    }

    if (ambr_ul_kbps)
        *ambr_ul_kbps = sub->ambr_ul_kbps;
    if (ambr_dl_kbps)
        *ambr_dl_kbps = sub->ambr_dl_kbps;

    ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
    return true;
}

/*
 * Resolve 15-digit IMSI, full MSISDN, or unambiguous 4..14 digit tail number
 * (used for intra-satellite short-number SMS & SIP MESSAGE routing).
 */
uint64_t ogs_dbi_sqlite_resolve_dest_imsi(const char *dest_digits)
{
    size_t dlen, i;
    uint64_t matched = 0;
    int s;

    if (!g_sqlite_ctx.enabled || !dest_digits || !dest_digits[0])
        return 0;

    /* Pick up subscribers added by the Web NMS since the last lookup */
    (void)ogs_dbi_sqlite_sync(false);

    /* Strip leading '+' if E.164 */
    if (dest_digits[0] == '+')
        dest_digits++;

    dlen = strlen(dest_digits);
    for (i = 0; i < dlen; i++) {
        if (dest_digits[i] < '0' || dest_digits[i] > '9')
            return 0;
    }

    if (dlen == 15) {
        uint64_t direct = 0;
        if (parse_imsi_u64(dest_digits, &direct))
            return direct;
    }
    if (dlen < 4 || dlen > 15)
        return 0;

    lock_all_shards();
    for (s = 0; s < OGS_SQLITE_NUM_SHARDS; s++) {
        ogs_sqlite_sub_t *sub = NULL;
        ogs_list_for_each(&g_sqlite_ctx.shards[s].sub_list, sub) {
            size_t ilen, mlen;
            bool hit = false;
            if (!sub->enabled)
                continue;
            if (sub->msisdn[0] && strcmp(sub->msisdn, dest_digits) == 0) {
                matched = sub->imsi_u64;
                unlock_all_shards();
                return matched;
            }
            ilen = strlen(sub->imsi);
            mlen = strlen(sub->msisdn);
            if (ilen >= dlen &&
                strcmp(sub->imsi + (ilen - dlen), dest_digits) == 0)
                hit = true;
            if (!hit && mlen >= dlen &&
                strcmp(sub->msisdn + (mlen - dlen), dest_digits) == 0)
                hit = true;
            if (hit) {
                if (matched != 0 && matched != sub->imsi_u64) {
                    /* Ambiguous short tail */
                    unlock_all_shards();
                    return 0;
                }
                matched = sub->imsi_u64;
            }
        }
    }
    unlock_all_shards();
    return matched;
}

int ogs_dbi_sqlite_upsert_subscriber(
        const ogs_dbi_sqlite_sub_spec_t *spec, bool is_create,
        char *err_buf, size_t err_buf_len)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    char enc_key[256], enc_op[256], ambr_str[64];
    uint64_t imsi_u64 = 0;
    const char *sql;
    int rc;

    if (!g_sqlite_ctx.enabled || !spec || !parse_imsi_u64(spec->imsi, &imsi_u64)) {
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "invalid_imsi", err_buf_len);
        return OGS_ERROR;
    }

    if (!ogs_dbi_secretbox_encrypt(
            g_sqlite_ctx.master_key, spec->key_hex, enc_key, sizeof(enc_key)) ||
        !ogs_dbi_secretbox_encrypt(
            g_sqlite_ctx.master_key, spec->op_hex, enc_op, sizeof(enc_op))) {
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "encrypt_failed", err_buf_len);
        return OGS_ERROR;
    }

    ogs_snprintf(ambr_str, sizeof(ambr_str), "%u:%u",
            spec->ambr_ul_kbps, spec->ambr_dl_kbps);

    if (!open_and_ensure_schema(g_sqlite_ctx.db_path, &db)) {
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "db_open_failed", err_buf_len);
        return OGS_ERROR;
    }

    sql = is_create ?
        "INSERT INTO subscribers "
        "(imsi,name,auth,key_hex,op_type,op_hex,amf,sqn,qci,ip_alloc,"
        "allowed_apns,allowed_tacs,ambr,enabled,msisdn,slice_sst,slice_sd) "
        "VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17);" :
        "UPDATE subscribers SET "
        "name=?2,auth=?3,key_hex=?4,op_type=?5,op_hex=?6,amf=?7,sqn=?8,qci=?9,"
        "ip_alloc=?10,allowed_apns=?11,allowed_tacs=?12,ambr=?13,enabled=?14,"
        "msisdn=?15,slice_sst=?16,slice_sd=?17 WHERE imsi=?1;";

    rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return OGS_ERROR;
    }

    sqlite3_bind_text(stmt, 1, spec->imsi, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, spec->name[0] ? spec->name : "ue", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, spec->auth[0] ? spec->auth : "mil", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, enc_key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, spec->op_type[0] ? spec->op_type : "opc", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, enc_op, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, spec->amf_hex[0] ? spec->amf_hex : "8000", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, spec->sqn_hex[0] ? spec->sqn_hex : "000000000020", -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 9, spec->qci ? spec->qci : 9);
    sqlite3_bind_text(stmt, 10, spec->ip_alloc[0] ? spec->ip_alloc : "dynamic", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 11, spec->allowed_apns[0] ? spec->allowed_apns : "*", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 12, spec->allowed_tacs[0] ? spec->allowed_tacs : "*", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 13, ambr_str, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 14, spec->enabled ? 1 : 0);
    sqlite3_bind_text(stmt, 15, spec->msisdn, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 16, spec->slice_sst ? spec->slice_sst : 1);
    sqlite3_bind_text(stmt, 17, spec->slice_sd, -1, SQLITE_TRANSIENT);

    rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE && !is_create && sqlite3_changes(db) <= 0)
        rc = SQLITE_ERROR;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    secure_zero(enc_key, sizeof(enc_key));
    secure_zero(enc_op, sizeof(enc_op));

    if (rc != SQLITE_DONE) {
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "db_step_failed", err_buf_len);
        return OGS_ERROR;
    }

    return reload_subscribers_from_sqlite(true);
}

int ogs_dbi_sqlite_delete_subscriber(
        const char *imsi_bcd, char *err_buf, size_t err_buf_len)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    uint64_t imsi_u64 = 0;
    size_t sidx;
    ogs_sqlite_sub_t *sub;
    int changes;

    if (!g_sqlite_ctx.enabled || !parse_imsi_u64(imsi_bcd, &imsi_u64)) {
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "invalid_imsi", err_buf_len);
        return OGS_ERROR;
    }

    if (!open_and_ensure_schema(g_sqlite_ctx.db_path, &db))
        return OGS_ERROR;

    delete_subscriber_children(db, imsi_bcd);
    if (sqlite3_prepare_v2(db, "DELETE FROM subscribers WHERE imsi=?1;",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return OGS_ERROR;
    }
    sqlite3_bind_text(stmt, 1, imsi_bcd, -1, SQLITE_TRANSIENT);
    sqlite3_step(stmt);
    changes = sqlite3_changes(db);
    sqlite3_finalize(stmt);
    sqlite3_close(db);

    if (changes <= 0) {
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "not_found", err_buf_len);
        return OGS_ERROR;
    }

    sidx = shard_for_imsi_u64(imsi_u64);
    ogs_thread_mutex_lock(&g_sqlite_ctx.shards[sidx].mutex);
    sub = find_sub_in_shard_locked(sidx, imsi_u64);
    if (sub) {
        ogs_list_remove(&g_sqlite_ctx.shards[sidx].sub_list, sub);
        free_sub_entry(sub);
    }
    ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
    return OGS_OK;
}

int ogs_dbi_sqlite_set_subscriber_enabled(
        const char *imsi_bcd, bool enabled,
        char *err_buf, size_t err_buf_len)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    uint64_t imsi_u64 = 0;
    size_t sidx;
    ogs_sqlite_sub_t *sub;
    int changes;

    if (!g_sqlite_ctx.enabled || !parse_imsi_u64(imsi_bcd, &imsi_u64)) {
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "invalid_imsi", err_buf_len);
        return OGS_ERROR;
    }

    if (!open_and_ensure_schema(g_sqlite_ctx.db_path, &db))
        return OGS_ERROR;

    if (sqlite3_prepare_v2(db,
            "UPDATE subscribers SET enabled=?1 WHERE imsi=?2;",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return OGS_ERROR;
    }
    sqlite3_bind_int(stmt, 1, enabled ? 1 : 0);
    sqlite3_bind_text(stmt, 2, imsi_bcd, -1, SQLITE_TRANSIENT);
    sqlite3_step(stmt);
    changes = sqlite3_changes(db);
    sqlite3_finalize(stmt);
    sqlite3_close(db);

    if (changes <= 0) {
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "not_found", err_buf_len);
        return OGS_ERROR;
    }

    sidx = shard_for_imsi_u64(imsi_u64);
    ogs_thread_mutex_lock(&g_sqlite_ctx.shards[sidx].mutex);
    sub = find_sub_in_shard_locked(sidx, imsi_u64);
    if (sub)
        sub->enabled = enabled;
    ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
    return OGS_OK;
}

size_t ogs_dbi_sqlite_subscriber_count(void)
{
    size_t total = 0;
    int i;
    if (!g_sqlite_ctx.enabled)
        return 0;

    lock_all_shards();
    for (i = 0; i < OGS_SQLITE_NUM_SHARDS; i++) {
        total += (size_t)ogs_list_count(&g_sqlite_ctx.shards[i].sub_list);
    }
    unlock_all_shards();
    return total;
}

#else /* !OGS_HAVE_SQLITE */

bool ogs_dbi_sqlite_uri_is_sqlite(const char *db_uri)
{
    (void)db_uri;
    return false;
}
bool ogs_dbi_sqlite_is_enabled(void) { return false; }
const char *ogs_dbi_sqlite_db_path(void) { return NULL; }
static void sqlite_sync_main(void *data)
{
    int i;
    (void)data;
    while (!g_sqlite_ctx.sync_stop) {
        for (i = 0; i < 10 && !g_sqlite_ctx.sync_stop; i++)
            usleep(100 * 1000);
        if (!g_sqlite_ctx.sync_stop)
            (void)ogs_dbi_sqlite_sync(false);
    }
}

int ogs_dbi_sqlite_init(const char *db_uri_or_path)
{
    (void)db_uri_or_path;
    ogs_error("Open5GS was built without SQLite support (-Dsqlite=disabled)");
    return OGS_ERROR;
}
void ogs_dbi_sqlite_final(void) {}
int ogs_dbi_sqlite_sync(bool force) { (void)force; return OGS_ERROR; }
int ogs_dbi_sqlite_auth_info(const char *s, ogs_dbi_auth_info_t *a)
{ (void)s; (void)a; return OGS_ERROR; }
int ogs_dbi_sqlite_update_sqn(const char *s, uint64_t q)
{ (void)s; (void)q; return OGS_ERROR; }
int ogs_dbi_sqlite_increment_sqn(const char *s)
{ (void)s; return OGS_ERROR; }
int ogs_dbi_sqlite_update_imeisv(const char *s, const char *i)
{ (void)s; (void)i; return OGS_ERROR; }
int ogs_dbi_sqlite_update_mme(const char *s, const char *h, const char *r, bool p)
{ (void)s; (void)h; (void)r; (void)p; return OGS_ERROR; }
int ogs_dbi_sqlite_subscription_data(const char *s, ogs_subscription_data_t *d)
{ (void)s; (void)d; return OGS_ERROR; }
int ogs_dbi_sqlite_session_data(const char *s, const ogs_s_nssai_t *n, const char *dnn, ogs_session_data_t *d)
{ (void)s; (void)n; (void)dnn; (void)d; return OGS_ERROR; }
int ogs_dbi_sqlite_msisdn_data(const char *s, ogs_msisdn_data_t *d)
{ (void)s; (void)d; return OGS_ERROR; }
int ogs_dbi_sqlite_ims_data(const char *s, ogs_ims_data_t *d)
{ (void)s; (void)d; return OGS_ERROR; }
int ogs_dbi_sqlite_eir_check_equipment(const char *s, const char *p, ogs_dbi_eir_record_t *r)
{ (void)s; (void)p; (void)r; return OGS_NOTFOUND; }
bool ogs_dbi_sqlite_authorize_access(const char *i, const char *a, uint16_t t, char *r, size_t rl, uint32_t *u, uint32_t *d)
{ (void)i; (void)a; (void)t; (void)r; (void)rl; (void)u; (void)d; return true; }
uint64_t ogs_dbi_sqlite_resolve_dest_imsi(const char *d) { (void)d; return 0; }
int ogs_dbi_sqlite_upsert_subscriber(const ogs_dbi_sqlite_sub_spec_t *s, bool c, char *e, size_t el)
{ (void)s; (void)c; (void)e; (void)el; return OGS_ERROR; }
int ogs_dbi_sqlite_delete_subscriber(const char *i, char *e, size_t el)
{ (void)i; (void)e; (void)el; return OGS_ERROR; }
int ogs_dbi_sqlite_set_subscriber_enabled(const char *i, bool en, char *e, size_t el)
{ (void)i; (void)en; (void)e; (void)el; return OGS_ERROR; }
size_t ogs_dbi_sqlite_subscriber_count(void) { return 0; }
bool ogs_dbi_secretbox_encrypt(const uint8_t k[32], const char *p, char *o, size_t ol)
{ (void)k; (void)p; (void)o; (void)ol; return false; }
bool ogs_dbi_secretbox_decrypt(const uint8_t k[32], const char *s, char *p, size_t pl, bool *w)
{ (void)k; (void)s; (void)p; (void)pl; (void)w; return false; }

#endif /* OGS_HAVE_SQLITE */
