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
#if defined(_WIN32)
#include <io.h>
#include <process.h>
#else
#include <unistd.h>
#endif

#ifdef O_BINARY
#define OGS_SQLITE_O_BINARY O_BINARY
#else
#define OGS_SQLITE_O_BINARY 0
#endif

#define OGS_SQLITE_NUM_SHARDS       16
#define OGS_SQLITE_MAX_APNS         16
#define OGS_SQLITE_MAX_TACS         32
#define OGS_SQLITE_MAX_SLICE_ROWS   16
#define OGS_SQLITE_SQN_WAL_REC_LEN  28
/* Two stat() calls per lookup, so a row written by another process (the NMS,
 * a test) is visible to the next query. */
#define OGS_SQLITE_SYNC_INTERVAL_US (1 * 1000)

typedef struct ogs_sqlite_sub_s {
    ogs_lnode_t lnode;

    uint64_t imsi_u64;
    char imsi[16];
    char msisdn[20];
    char msisdn2[20];   /* additional number */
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
    bool seen;

    char imeisv[OGS_MAX_IMEISV_BCD_LEN + 1];
    char mme_host[OGS_MAX_FQDN_LEN + 1];
    char mme_realm[OGS_MAX_FQDN_LEN + 1];
    bool purge_flag;
    bool cs_allowed;    /* circuit-switched services (CSFB, SMS over SGs) */
} ogs_sqlite_sub_t;

typedef struct ogs_sqlite_shard_s {
    ogs_thread_mutex_t mutex;
    ogs_list_t sub_list;
} ogs_sqlite_shard_t;

typedef struct ogs_sqlite_ctx_s {
    bool enabled;
    bool mutexes_initialized;
    char db_path[OGS_MAX_FILEPATH_LEN];
    uint8_t master_key[32];
    bool has_master_key;

    int sqn_fd;
    ogs_thread_mutex_t wal_mutex;
    ogs_thread_mutex_t sync_lock;
    ogs_time_t last_sync_time;
    time_t last_db_mtime;
    uint64_t last_sig;

    ogs_thread_t *sync_thread;
    volatile bool sync_stop;

    ogs_sqlite_shard_t shards[OGS_SQLITE_NUM_SHARDS];
} ogs_sqlite_ctx_t;

typedef struct sqlite_sqn_pair_s {
    uint64_t imsi_u64;
    uint64_t sqn;
} sqlite_sqn_pair_t;

static ogs_sqlite_ctx_t g_sqlite_ctx;

static unsigned long sqlite_get_pid(void)
{
#if defined(_WIN32)
    return (unsigned long)_getpid();
#else
    return (unsigned long)getpid();
#endif
}

static uint64_t hash_stat_sig(uint64_t sig, const struct stat *st)
{
#if defined(__APPLE__)
    uint64_t sec = (uint64_t)st->st_mtimespec.tv_sec;
    uint64_t nsec = (uint64_t)st->st_mtimespec.tv_nsec;
#elif defined(_WIN32)
    uint64_t sec = (uint64_t)st->st_mtime;
    uint64_t nsec = 0;
#else
    uint64_t sec = (uint64_t)st->st_mtim.tv_sec;
    uint64_t nsec = (uint64_t)st->st_mtim.tv_nsec;
#endif

    sig = (sig ^ sec) * 1099511628211ULL;
    sig = (sig ^ nsec) * 1099511628211ULL;
    sig = (sig ^ (uint64_t)st->st_size) * 1099511628211ULL;
    return sig;
}

/*
 * Change signature of the DB file and its WAL (the Web NMS writes in WAL mode,
 * so the main file's mtime can lag behind committed rows).
 */
static uint64_t db_signature(void)
{
    struct stat st;
    char wal[OGS_MAX_FILEPATH_LEN + 8];
    uint64_t sig = 1469598103934665603ULL;

    if (stat(g_sqlite_ctx.db_path, &st) == 0)
        sig = hash_stat_sig(sig, &st);

    ogs_snprintf(wal, sizeof(wal), "%s-wal", g_sqlite_ctx.db_path);
    if (stat(wal, &st) == 0)
        sig = hash_stat_sig(sig, &st);

    return sig;
}

static void secure_zero(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static void ensure_parent_dir(const char *path)
{
    char dir_buf[OGS_MAX_FILEPATH_LEN];
    char *slash, *bslash, *sep;

    if (!path || !path[0])
        return;

    ogs_cpystrn(dir_buf, path, sizeof(dir_buf));
    slash = strrchr(dir_buf, '/');
    bslash = strrchr(dir_buf, '\\');
    sep = slash;
    if (bslash && (!sep || bslash > sep))
        sep = bslash;
    if (sep && sep != dir_buf) {
        *sep = '\0';
#if defined(_WIN32)
        (void)CreateDirectoryA(dir_buf, NULL);
#else
        (void)mkdir(dir_buf, 0700);
#endif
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
    size_t i, len;

    if (!imsi_str || !imsi_str[0] || !out)
        return false;

    len = strlen(imsi_str);
    if (len == 0 || len > OGS_MAX_IMSI_BCD_LEN)
        return false;
    for (i = 0; i < len; i++) {
        if (imsi_str[i] < '0' || imsi_str[i] > '9')
            return false;
    }

    v = strtoull(imsi_str, &endp, 10);
    if (!endp || *endp != '\0' || v == 0)
        return false;

    *out = (uint64_t)v;
    return true;
}

/*
 * Strip leading whitespace and E.164 '+', validate digits, and cap to
 * OGS_MAX_MSISDN_BCD_LEN (15) digits so ogs_bcd_to_buffer() is always safe.
 */
static void sanitize_msisdn_bcd(const char *raw, char *out, size_t out_size)
{
    const char *p = raw;
    size_t n = 0;

    if (!out || out_size == 0)
        return;
    out[0] = '\0';
    if (!p)
        return;

    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        p++;
    if (*p == '+')
        p++;

    while (*p && *p >= '0' && *p <= '9') {
        if (n < OGS_MAX_MSISDN_BCD_LEN && n + 1 < out_size)
            out[n++] = *p;
        p++;
    }
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        p++;

    if (*p != '\0') {
        out[0] = '\0';
        return;
    }
    out[n] = '\0';
}

/* The msisdn column holds up to two numbers separated by ',' or ';' */
static void split_msisdn_list(const char *raw,
        char *first, size_t first_size, char *second, size_t second_size)
{
    char tmp[64];
    char *sep;

    if (first_size)
        first[0] = '\0';
    if (second_size)
        second[0] = '\0';
    if (!raw)
        return;
    ogs_cpystrn(tmp, raw, sizeof(tmp));
    sep = strpbrk(tmp, ",;");
    if (sep)
        *sep++ = '\0';
    sanitize_msisdn_bcd(tmp, first, first_size);
    if (sep)
        sanitize_msisdn_bcd(sep, second, second_size);
}

static void normalize_msisdn_list(const char *raw, char *out, size_t out_size)
{
    char a[OGS_MAX_MSISDN_BCD_LEN + 1], b[OGS_MAX_MSISDN_BCD_LEN + 1];

    split_msisdn_list(raw, a, sizeof(a), b, sizeof(b));
    if (a[0] && b[0])
        ogs_snprintf(out, out_size, "%s,%s", a, b);
    else
        ogs_cpystrn(out, a[0] ? a : b, out_size);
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

static bool hex_to_bytes(
        const char *hex, uint8_t *out, size_t max_bytes, size_t *out_len)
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
    int fd = open("/dev/urandom", O_RDONLY | OGS_SQLITE_O_BINARY);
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

static bool read_existing_master_key(const char *key_path, uint8_t key_out[32])
{
    struct stat st;
    int fd;
    size_t off = 0;

    if (stat(key_path, &st) != 0)
        return false;
#if defined(S_ISREG)
    if (!S_ISREG(st.st_mode))
        return false;
#endif
    if (st.st_size != 32)
        return false;

    fd = open(key_path, O_RDONLY | OGS_SQLITE_O_BINARY);
    if (fd < 0)
        return false;

    while (off < 32) {
        int r = (int)read(fd, key_out + off, 32 - off);
        if (r > 0) {
            off += (size_t)r;
        } else if (r < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    close(fd);
#if !defined(_WIN32)
    (void)chmod(key_path, 0600);
#endif
    return off == 32;
}

static bool load_or_create_master_key(const char *db_path, uint8_t key_out[32])
{
    char key_path[OGS_MAX_FILEPATH_LEN + 8];
    char tmp_path[OGS_MAX_FILEPATH_LEN + 48];
    uint8_t candidate[32];
    struct stat st;
    int fd;
    size_t off = 0;

    ensure_parent_dir(db_path);
    ogs_snprintf(key_path, sizeof(key_path), "%s.key", db_path);

    if (stat(key_path, &st) == 0)
        return read_existing_master_key(key_path, key_out);

    if (!csprng_bytes(candidate, 32))
        return false;

    ogs_snprintf(tmp_path, sizeof(tmp_path), "%s.key.tmp.%lu",
            db_path, sqlite_get_pid());
    fd = open(tmp_path,
            O_WRONLY | O_CREAT | O_TRUNC | OGS_SQLITE_O_BINARY, 0600);
    if (fd < 0) {
        secure_zero(candidate, sizeof(candidate));
        return read_existing_master_key(key_path, key_out);
    }

    while (off < 32) {
        int w = (int)write(fd, candidate + off, 32 - off);
        if (w > 0) {
            off += (size_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    if (off != 32) {
        close(fd);
        (void)remove(tmp_path);
        secure_zero(candidate, sizeof(candidate));
        return false;
    }
#if !defined(_WIN32)
    (void)fsync(fd);
    (void)chmod(tmp_path, 0600);
#endif
    close(fd);

    /*
     * Atomically publish the fully-written 32-byte temporary file so
     * concurrent daemon startups never observe a 0-byte .key file and
     * never overwrite a peer daemon's winning key.
     */
#if !defined(_WIN32)
    if (link(tmp_path, key_path) == 0) {
        (void)unlink(tmp_path);
        memcpy(key_out, candidate, 32);
        secure_zero(candidate, sizeof(candidate));
        return true;
    }
    if (errno == EEXIST) {
        (void)unlink(tmp_path);
        secure_zero(candidate, sizeof(candidate));
        return read_existing_master_key(key_path, key_out);
    }
#endif

    if (stat(key_path, &st) == 0) {
        (void)remove(tmp_path);
        secure_zero(candidate, sizeof(candidate));
        return read_existing_master_key(key_path, key_out);
    }

    if (rename(tmp_path, key_path) == 0) {
        memcpy(key_out, candidate, 32);
        secure_zero(candidate, sizeof(candidate));
        return true;
    }

    (void)remove(tmp_path);
    secure_zero(candidate, sizeof(candidate));
    return read_existing_master_key(key_path, key_out);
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

static void lowercase_copy(char *dst, const char *src, size_t dst_size)
{
    size_t i;

    if (!dst || dst_size == 0)
        return;
    ogs_cpystrn(dst, src ? src : "", dst_size);
    for (i = 0; dst[i]; i++)
        dst[i] = (char)tolower((unsigned char)dst[i]);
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

static bool open_sqlite_handle(const char *path, sqlite3 **out_db)
{
    sqlite3 *db = NULL;

    if (!path || !path[0] || !out_db)
        return false;
    *out_db = NULL;

    if (sqlite3_open(path, &db) != SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return false;
    }

    sqlite3_busy_timeout(db, 2000);
    if (!sqlite_exec_simple(db, "PRAGMA foreign_keys=ON;")) {
        sqlite3_close(db);
        return false;
    }

    *out_db = db;
    return true;
}

static bool sqlite_table_has_column(
        sqlite3 *db, const char *table, const char *column)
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

static bool ensure_table_column(
        sqlite3 *db, const char *table, const char *column,
        const char *col_def)
{
    char sql[256];

    if (sqlite_table_has_column(db, table, column))
        return true;

    ogs_snprintf(sql, sizeof(sql),
            "ALTER TABLE %s ADD COLUMN %s %s;", table, column, col_def);
    return sqlite_exec_simple(db, sql);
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
            "SELECT "
            "CASE "
            "WHEN imei LIKE 'imei-%' OR imei LIKE 'imeisv-%' THEN imei "
            "ELSE 'imei-' || imei END, "
            "CASE "
            "WHEN imsi IS NULL OR imsi = '' THEN '' "
            "WHEN imsi LIKE 'imsi-%' THEN imsi "
            "ELSE 'imsi-' || imsi END, "
            "CASE status "
            "WHEN 1 THEN 'WHITELISTED' "
            "WHEN 2 THEN 'BLACKLISTED' "
            "WHEN 3 THEN 'GREYLISTED' "
            "ELSE CAST(status AS TEXT) END "
            "FROM eir WHERE imei IS NOT NULL AND imei != '';");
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

static bool open_and_ensure_schema(const char *path)
{
    sqlite3 *db = NULL;

    ensure_parent_dir(path);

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
            "purge_flag INTEGER NOT NULL DEFAULT 0,"
            "cs_allowed INTEGER NOT NULL DEFAULT 0);"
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
            "arp_priority INTEGER NOT NULL DEFAULT 8,"
            "arp_preempt_cap INTEGER NOT NULL DEFAULT 1,"
            "arp_preempt_vuln INTEGER NOT NULL DEFAULT 1,"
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

    /*
     * Check PRAGMA table_info(...) before issuing any ALTER TABLE so
     * pre-existing databases migrate seamlessly with zero failing DDLs.
     */
    if (!ensure_table_column(db, "subscribers", "msisdn",
                "TEXT NOT NULL DEFAULT ''") ||
        !ensure_table_column(db, "subscribers", "slice_sst",
                "INTEGER NOT NULL DEFAULT 1") ||
        !ensure_table_column(db, "subscribers", "slice_sd",
                "TEXT NOT NULL DEFAULT ''") ||
        !ensure_table_column(db, "subscribers", "imeisv",
                "TEXT NOT NULL DEFAULT ''") ||
        !ensure_table_column(db, "subscribers", "mme_host",
                "TEXT NOT NULL DEFAULT ''") ||
        !ensure_table_column(db, "subscribers", "mme_realm",
                "TEXT NOT NULL DEFAULT ''") ||
        !ensure_table_column(db, "subscribers", "purge_flag",
                "INTEGER NOT NULL DEFAULT 0") ||
        !ensure_table_column(db, "subscribers", "cs_allowed",
                "INTEGER NOT NULL DEFAULT 0") ||
        !ensure_table_column(db, "subscriber_pcc_rules", "arp_priority",
                "INTEGER NOT NULL DEFAULT 8") ||
        !ensure_table_column(db, "subscriber_pcc_rules", "arp_preempt_cap",
                "INTEGER NOT NULL DEFAULT 1") ||
        !ensure_table_column(db, "subscriber_pcc_rules", "arp_preempt_vuln",
                "INTEGER NOT NULL DEFAULT 1")) {
        sqlite3_close(db);
        return false;
    }

    migrate_legacy_eir_table(db);
    migrate_legacy_sms_queue(db);

    sqlite3_close(db);
#if !defined(_WIN32)
    (void)chmod(path, 0600);
#endif
    return true;
}

static void build_sqn_wal_record(
        uint64_t imsi_u64, uint64_t sqn,
        uint8_t rec[OGS_SQLITE_SQN_WAL_REC_LEN])
{
    unsigned i;

    memcpy(rec, &imsi_u64, 8);
    sqn_u64_to_be6(sqn, rec + 8);
    for (i = 0; i < 14; i++) {
        rec[14 + i] = (uint8_t)(~rec[i]);
    }
}

/*
 * Recover 28-byte SQN WAL records:
 *   [0..7]   uint64_t imsi_u64 (host endian)
 *   [8..13]  6-byte big-endian SQN
 *   [14..27] bitwise inverse ~record[0..13] (torn-write detector)
 */
static bool open_and_recover_sqn_wal(void)
{
    char wal_path[OGS_MAX_FILEPATH_LEN + 8];
    struct stat st;
    uint8_t rec[OGS_SQLITE_SQN_WAL_REC_LEN];
    off_t full_bytes, off, valid_end = 0;
    bool tail_torn;

    ogs_snprintf(wal_path, sizeof(wal_path), "%s.sqn", g_sqlite_ctx.db_path);
    if (g_sqlite_ctx.sqn_fd >= 0) {
        close(g_sqlite_ctx.sqn_fd);
        g_sqlite_ctx.sqn_fd = -1;
    }

    g_sqlite_ctx.sqn_fd = open(wal_path,
            O_RDWR | O_CREAT | O_APPEND | OGS_SQLITE_O_BINARY, 0600);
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
    int written;

    build_sqn_wal_record(imsi_u64, new_sqn, rec);

    ogs_thread_mutex_lock(&g_sqlite_ctx.wal_mutex);
    if (g_sqlite_ctx.sqn_fd < 0) {
        ogs_thread_mutex_unlock(&g_sqlite_ctx.wal_mutex);
        return false;
    }
    written = (int)write(g_sqlite_ctx.sqn_fd, rec, sizeof(rec));
#if !defined(_WIN32)
    if (written == (int)sizeof(rec))
        (void)fsync(g_sqlite_ctx.sqn_fd);
#endif
    ogs_thread_mutex_unlock(&g_sqlite_ctx.wal_mutex);

    return written == (int)sizeof(rec);
}

/*
 * Rewrite/compact .sqn WAL from current in-memory shard SQNs so explicit
 * SQN resets (lowering SQN via upsert) and delete+recreate cycles never
 * resurrect stale higher SQNs from older WAL records on restart.
 */
static bool compact_sqn_wal(void)
{
    sqlite_sqn_pair_t *pairs = NULL;
    size_t count = 0, idx = 0, i;
    int s, tmp_fd;
    char wal_path[OGS_MAX_FILEPATH_LEN + 8];
    char tmp_path[OGS_MAX_FILEPATH_LEN + 48];
    bool ok = true;

    lock_all_shards();
    for (s = 0; s < OGS_SQLITE_NUM_SHARDS; s++) {
        count += (size_t)ogs_list_count(&g_sqlite_ctx.shards[s].sub_list);
    }
    if (count > 0) {
        pairs = ogs_calloc(count, sizeof(*pairs));
        if (!pairs) {
            unlock_all_shards();
            return false;
        }
        for (s = 0; s < OGS_SQLITE_NUM_SHARDS; s++) {
            ogs_sqlite_sub_t *sub = NULL;
            ogs_list_for_each(&g_sqlite_ctx.shards[s].sub_list, sub) {
                if (idx < count) {
                    pairs[idx].imsi_u64 = sub->imsi_u64;
                    pairs[idx].sqn = sub->sqn;
                    idx++;
                }
            }
        }
    }
    unlock_all_shards();

    ogs_snprintf(wal_path, sizeof(wal_path), "%s.sqn", g_sqlite_ctx.db_path);
    ogs_snprintf(tmp_path, sizeof(tmp_path), "%s.sqn.tmp.%lu",
            g_sqlite_ctx.db_path, sqlite_get_pid());

    ogs_thread_mutex_lock(&g_sqlite_ctx.wal_mutex);
    tmp_fd = open(tmp_path,
            O_WRONLY | O_CREAT | O_TRUNC | OGS_SQLITE_O_BINARY, 0600);
    if (tmp_fd < 0) {
        ogs_thread_mutex_unlock(&g_sqlite_ctx.wal_mutex);
        if (pairs)
            ogs_free(pairs);
        return false;
    }

    for (i = 0; i < idx; i++) {
        uint8_t rec[OGS_SQLITE_SQN_WAL_REC_LEN];
        build_sqn_wal_record(pairs[i].imsi_u64, pairs[i].sqn, rec);
        if (write(tmp_fd, rec, sizeof(rec)) != (int)sizeof(rec)) {
            ok = false;
            break;
        }
    }

#if !defined(_WIN32)
    if (ok && fsync(tmp_fd) != 0)
        ok = false;
    (void)chmod(tmp_path, 0600);
#endif
    close(tmp_fd);

    if (!ok) {
        (void)remove(tmp_path);
        ogs_thread_mutex_unlock(&g_sqlite_ctx.wal_mutex);
        if (pairs)
            ogs_free(pairs);
        return false;
    }

    if (g_sqlite_ctx.sqn_fd >= 0) {
        close(g_sqlite_ctx.sqn_fd);
        g_sqlite_ctx.sqn_fd = -1;
    }
#if defined(_WIN32)
    (void)remove(wal_path);
#endif
    if (rename(tmp_path, wal_path) != 0) {
        (void)remove(tmp_path);
        ok = false;
    }

    g_sqlite_ctx.sqn_fd = open(wal_path,
            O_RDWR | O_CREAT | O_APPEND | OGS_SQLITE_O_BINARY, 0600);
    if (g_sqlite_ctx.sqn_fd < 0)
        ok = false;

    ogs_thread_mutex_unlock(&g_sqlite_ctx.wal_mutex);
    if (pairs)
        ogs_free(pairs);
    return ok;
}

static void persist_sqn_to_sqlite(const char *imsi_bcd, uint64_t new_sqn)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    uint8_t sqn_be[6];
    char sqn_hex[13];

    if (!open_sqlite_handle(g_sqlite_ctx.db_path, &db))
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
    int loaded = 0, rc, shard_i;
    uint64_t sig_before = db_signature();
    const char *sql =
        "SELECT imsi, name, auth, key_hex, op_type, op_hex, amf, sqn, qci, "
        "ip_alloc, allowed_apns, allowed_tacs, ambr, enabled, "
        "msisdn, slice_sst, slice_sd, imeisv, mme_host, mme_realm, "
        "purge_flag, cs_allowed FROM subscribers;";

    if (!open_sqlite_handle(g_sqlite_ctx.db_path, &db)) {
        ogs_error("Cannot open SQLite HSS/UDR database [%s]",
                g_sqlite_ctx.db_path);
        return OGS_ERROR;
    }

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return OGS_ERROR;
    }

    lock_all_shards();

    for (shard_i = 0; shard_i < OGS_SQLITE_NUM_SHARDS; shard_i++) {
        ogs_sqlite_sub_t *cur = NULL;
        ogs_list_for_each(&g_sqlite_ctx.shards[shard_i].sub_list, cur) {
            cur->seen = false;
        }
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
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
        int cs_val = sqlite3_column_int(stmt, 21);

        uint64_t imsi_u64 = 0, db_sqn = 0;
        char key_plain[65], op_plain[65];
        char clean_msisdn[OGS_MAX_MSISDN_BCD_LEN + 1];
        uint8_t tmp_k[OGS_KEY_LEN];
        uint8_t tmp_op[OGS_KEY_LEN];
        uint8_t tmp_opc[OGS_KEY_LEN];
        uint8_t tmp_amf[OGS_AMF_LEN];
        uint8_t sqn_be[6];
        bool tmp_use_opc = true;
        size_t sidx, out_len = 0;
        ogs_sqlite_sub_t *sub = NULL, *existing = NULL;

        if (!imsi_s || !parse_imsi_u64(imsi_s, &imsi_u64))
            continue;

        sidx = shard_for_imsi_u64(imsi_u64);
        existing = find_sub_in_shard_locked(sidx, imsi_u64);

        if (!key_stored || !op_stored || !amf_s || !sqn_s) {
            if (existing)
                existing->seen = true;
            continue;
        }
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
            if (existing)
                existing->seen = true;
            continue;
        }

        memset(tmp_op, 0, sizeof(tmp_op));
        memset(tmp_opc, 0, sizeof(tmp_opc));

        if (!hex_to_bytes(key_plain, tmp_k, OGS_KEY_LEN, &out_len) ||
                out_len != OGS_KEY_LEN ||
            !hex_to_bytes(amf_s, tmp_amf, OGS_AMF_LEN, &out_len) ||
                out_len != OGS_AMF_LEN ||
            !hex_to_bytes(sqn_s, sqn_be, 6, &out_len) ||
                out_len != 6) {
            secure_zero(key_plain, sizeof(key_plain));
            secure_zero(op_plain, sizeof(op_plain));
            secure_zero(tmp_k, sizeof(tmp_k));
            if (existing)
                existing->seen = true;
            continue;
        }

        if (op_type_s && strcmp(op_type_s, "op") == 0) {
            if (!hex_to_bytes(op_plain, tmp_op, OGS_KEY_LEN, &out_len) ||
                    out_len != OGS_KEY_LEN) {
                secure_zero(key_plain, sizeof(key_plain));
                secure_zero(op_plain, sizeof(op_plain));
                secure_zero(tmp_k, sizeof(tmp_k));
                secure_zero(tmp_op, sizeof(tmp_op));
                if (existing)
                    existing->seen = true;
                continue;
            }
            milenage_opc(tmp_k, tmp_op, tmp_opc);
        } else {
            if (!hex_to_bytes(op_plain, tmp_opc, OGS_KEY_LEN, &out_len) ||
                    out_len != OGS_KEY_LEN) {
                secure_zero(key_plain, sizeof(key_plain));
                secure_zero(op_plain, sizeof(op_plain));
                secure_zero(tmp_k, sizeof(tmp_k));
                secure_zero(tmp_opc, sizeof(tmp_opc));
                if (existing)
                    existing->seen = true;
                continue;
            }
        }

        secure_zero(key_plain, sizeof(key_plain));
        secure_zero(op_plain, sizeof(op_plain));

        sub = existing ? existing : ogs_calloc(1, sizeof(*sub));
        if (!sub) {
            secure_zero(tmp_k, sizeof(tmp_k));
            secure_zero(tmp_op, sizeof(tmp_op));
            secure_zero(tmp_opc, sizeof(tmp_opc));
            continue;
        }

        sub->imsi_u64 = imsi_u64;
        ogs_snprintf(sub->imsi, sizeof(sub->imsi), "%015llu",
                (unsigned long long)imsi_u64);
        ogs_cpystrn(sub->name, name_s ? name_s : "ue", sizeof(sub->name));

        split_msisdn_list(msisdn_s, clean_msisdn, sizeof(clean_msisdn),
                sub->msisdn2, sizeof(sub->msisdn2));
        if (clean_msisdn[0]) {
            ogs_cpystrn(sub->msisdn, clean_msisdn, sizeof(sub->msisdn));
        } else {
            /* Auto-derive deterministic MSISDN from IMSI for VoLTE/VoNR/SMS */
            ogs_cpystrn(sub->msisdn, sub->imsi, sizeof(sub->msisdn));
        }

        sub->use_xor = (auth_s && strcmp(auth_s, "xor") == 0);
        sub->use_opc = tmp_use_opc;
        memcpy(sub->k, tmp_k, OGS_KEY_LEN);
        memcpy(sub->op, tmp_op, OGS_KEY_LEN);
        memcpy(sub->opc, tmp_opc, OGS_KEY_LEN);
        memcpy(sub->amf, tmp_amf, OGS_AMF_LEN);

        secure_zero(tmp_k, sizeof(tmp_k));
        secure_zero(tmp_op, sizeof(tmp_op));
        secure_zero(tmp_opc, sizeof(tmp_opc));

        db_sqn = sqn_be6_to_u64(sqn_be);
        if (!existing || !preserve_higher_runtime_sqn || db_sqn > sub->sqn)
            sub->sqn = db_sqn;

        sub->qci = (qci_val > 0 && qci_val <= 255) ? (uint16_t)qci_val : 9;
        parse_ip_alloc_into_sub(ip_s, sub);
        parse_apn_list_into_sub(apns_s, sub);
        parse_tac_list_into_sub(tacs_s, sub);
        parse_ambr_into_sub(ambr_s, sub);
        sub->slice_sst = (sst_val > 0 && sst_val <= 255) ? (uint8_t)sst_val : 1;
        lowercase_copy(sub->slice_sd, sd_s, sizeof(sub->slice_sd));
        ogs_cpystrn(sub->imeisv, imeisv_s ? imeisv_s : "", sizeof(sub->imeisv));
        ogs_cpystrn(sub->mme_host, mme_host_s ? mme_host_s : "",
                sizeof(sub->mme_host));
        ogs_cpystrn(sub->mme_realm, mme_realm_s ? mme_realm_s : "",
                sizeof(sub->mme_realm));
        sub->purge_flag = (purge_val != 0);
        sub->cs_allowed = (cs_val != 0);
        sub->enabled = (enabled_val != 0);
        sub->seen = true;

        if (!existing)
            ogs_list_add(&g_sqlite_ctx.shards[sidx].sub_list, sub);
        loaded++;
    }

    if (rc != SQLITE_DONE) {
        unlock_all_shards();
        sqlite3_finalize(stmt);
        sqlite3_close(db);
        ogs_warn("SQLite subscriber reload failed (rc=%d) on '%s'; "
                "keeping existing cache", rc, g_sqlite_ctx.db_path);
        return OGS_ERROR;
    }

    for (shard_i = 0; shard_i < OGS_SQLITE_NUM_SHARDS; shard_i++) {
        ogs_sqlite_sub_t *cur = NULL, *next = NULL;
        ogs_list_for_each_safe(
                &g_sqlite_ctx.shards[shard_i].sub_list, next, cur) {
            if (!cur->seen) {
                ogs_list_remove(&g_sqlite_ctx.shards[shard_i].sub_list, cur);
                free_sub_entry(cur);
            }
        }
    }

    unlock_all_shards();
    sqlite3_finalize(stmt);
    sqlite3_close(db);

    ogs_thread_mutex_lock(&g_sqlite_ctx.sync_lock);
    if (stat(g_sqlite_ctx.db_path, &st) == 0)
        g_sqlite_ctx.last_db_mtime = st.st_mtime;
    g_sqlite_ctx.last_sig = sig_before;
    g_sqlite_ctx.last_sync_time = ogs_get_monotonic_time();
    ogs_thread_mutex_unlock(&g_sqlite_ctx.sync_lock);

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
        for (i = 0; i < 10 && !g_sqlite_ctx.sync_stop; i++) {
#if defined(_WIN32)
            Sleep(100);
#else
            usleep(100 * 1000);
#endif
        }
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
    if (!path[0])
        return OGS_ERROR;

    if (g_sqlite_ctx.enabled || g_sqlite_ctx.mutexes_initialized)
        ogs_dbi_sqlite_final();

    memset(&g_sqlite_ctx, 0, sizeof(g_sqlite_ctx));
    g_sqlite_ctx.sqn_fd = -1;
    ogs_cpystrn(g_sqlite_ctx.db_path, path, sizeof(g_sqlite_ctx.db_path));

    ogs_thread_mutex_init(&g_sqlite_ctx.wal_mutex);
    ogs_thread_mutex_init(&g_sqlite_ctx.sync_lock);
    for (i = 0; i < OGS_SQLITE_NUM_SHARDS; i++) {
        ogs_thread_mutex_init(&g_sqlite_ctx.shards[i].mutex);
        ogs_list_init(&g_sqlite_ctx.shards[i].sub_list);
    }
    g_sqlite_ctx.mutexes_initialized = true;

    ensure_parent_dir(g_sqlite_ctx.db_path);

    if (!load_or_create_master_key(
            g_sqlite_ctx.db_path, g_sqlite_ctx.master_key)) {
        ogs_error("Cannot load or create secretbox master key for '%s'",
                g_sqlite_ctx.db_path);
        ogs_dbi_sqlite_final();
        return OGS_ERROR;
    }
    g_sqlite_ctx.has_master_key = true;

    if (!open_and_ensure_schema(g_sqlite_ctx.db_path)) {
        ogs_error("Cannot initialize SQLite schema for '%s'",
                g_sqlite_ctx.db_path);
        ogs_dbi_sqlite_final();
        return OGS_ERROR;
    }

    if (reload_subscribers_from_sqlite(false) != OGS_OK) {
        ogs_dbi_sqlite_final();
        return OGS_ERROR;
    }

    if (!open_and_recover_sqn_wal()) {
        ogs_error("SQN WAL recovery failed for '%s.sqn'", g_sqlite_ctx.db_path);
        ogs_dbi_sqlite_final();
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

    if (!g_sqlite_ctx.enabled && !g_sqlite_ctx.has_master_key &&
            !g_sqlite_ctx.mutexes_initialized)
        return;

    if (g_sqlite_ctx.sync_thread) {
        g_sqlite_ctx.sync_stop = true;
        ogs_thread_destroy(g_sqlite_ctx.sync_thread);
        g_sqlite_ctx.sync_thread = NULL;
    }

    if (g_sqlite_ctx.mutexes_initialized) {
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
        ogs_thread_mutex_destroy(&g_sqlite_ctx.sync_lock);
        for (i = 0; i < OGS_SQLITE_NUM_SHARDS; i++) {
            ogs_thread_mutex_destroy(&g_sqlite_ctx.shards[i].mutex);
        }
    } else if (g_sqlite_ctx.sqn_fd >= 0) {
        close(g_sqlite_ctx.sqn_fd);
        g_sqlite_ctx.sqn_fd = -1;
    }

    secure_zero(g_sqlite_ctx.master_key, sizeof(g_sqlite_ctx.master_key));
    memset(&g_sqlite_ctx, 0, sizeof(g_sqlite_ctx));
    g_sqlite_ctx.sqn_fd = -1;
}

int ogs_dbi_sqlite_sync(bool force)
{
    ogs_time_t now;
    uint64_t cur_sig;

    if (!g_sqlite_ctx.enabled)
        return OGS_ERROR;

    ogs_thread_mutex_lock(&g_sqlite_ctx.sync_lock);
    if (!force) {
        now = ogs_get_monotonic_time();
        if ((now - g_sqlite_ctx.last_sync_time) <
                OGS_SQLITE_SYNC_INTERVAL_US) {
            ogs_thread_mutex_unlock(&g_sqlite_ctx.sync_lock);
            return OGS_OK;
        }
        cur_sig = db_signature();
        if (cur_sig == g_sqlite_ctx.last_sig) {
            g_sqlite_ctx.last_sync_time = now;
            ogs_thread_mutex_unlock(&g_sqlite_ctx.sync_lock);
            return OGS_OK;
        }
    }
    ogs_thread_mutex_unlock(&g_sqlite_ctx.sync_lock);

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
    if (sub->use_xor) {
        ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
        ogs_error("XOR auth not supported by Milenage vector generator for [%s]",
                supi);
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

    if (!open_sqlite_handle(g_sqlite_ctx.db_path, &db))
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

    if (!open_sqlite_handle(g_sqlite_ctx.db_path, &db))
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
    int qci;
    int arp_priority;
    int arp_preempt_cap;
    int arp_preempt_vuln;
    uint32_t ambr_ul_kbps;
    uint32_t ambr_dl_kbps;
    int session_type;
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

static ogs_uint24_t slice_row_sd(const sqlite_slice_row_t *row)
{
    ogs_uint24_t sd;

    sd.v = OGS_S_NSSAI_NO_SD_VALUE;
    if (row && row->sd[0])
        sd = ogs_s_nssai_sd_from_string(row->sd);
    return sd;
}

static uint8_t clamp_qci_u8(int qci, uint8_t fallback)
{
    if (qci >= 1 && qci <= 255)
        return (uint8_t)qci;
    if (qci > 255)
        return 255;
    return fallback ? fallback : 9;
}

static uint8_t clamp_arp_priority(int prio, uint8_t fallback)
{
    if (prio >= 1 && prio <= 15)
        return (uint8_t)prio;
    if (prio > 15)
        return 15;
    return (fallback >= 1 && fallback <= 15) ? fallback : 8;
}

static uint8_t clamp_arp_preempt(int val, uint8_t fallback)
{
    if (val == OGS_5GC_PRE_EMPTION_DISABLED ||
            val == OGS_5GC_PRE_EMPTION_ENABLED)
        return (uint8_t)val;
    if (fallback == OGS_5GC_PRE_EMPTION_DISABLED ||
            fallback == OGS_5GC_PRE_EMPTION_ENABLED)
        return fallback;
    return OGS_5GC_PRE_EMPTION_DISABLED;
}

static void populate_session_entry(
        ogs_session_t *sess, const char *dnn_name, uint8_t qci,
        uint64_t ul_bps, uint64_t dl_bps, const ogs_sqlite_sub_t *sub,
        bool is_ims)
{
    uint8_t valid_qci = qci ? qci : 9;

    memset(sess, 0, sizeof(*sess));
    sess->name = ogs_strdup(dnn_name);
    ogs_assert(sess->name);
    sess->session_type = OGS_PDU_SESSION_TYPE_IPV4V6;
    sess->qos.index = is_ims ? 5 : valid_qci;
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
    bool ims_generic_defaults = (is_ims &&
            row->qci == 9 &&
            row->arp_priority == 8 &&
            row->arp_preempt_cap == 1);
    uint8_t base_qci = (sub && sub->qci >= 1 && sub->qci <= 255) ?
        (uint8_t)sub->qci : 9;
    uint64_t ul_bps = kbps_to_bps(row->ambr_ul_kbps, fallback_ul);
    uint64_t dl_bps = kbps_to_bps(row->ambr_dl_kbps, fallback_dl);

    populate_session_entry(sess, row->dnn, base_qci,
            ul_bps, dl_bps, NULL, is_ims);

    if (!ims_generic_defaults) {
        sess->qos.index = clamp_qci_u8(row->qci, sess->qos.index);
        sess->qos.arp.priority_level = clamp_arp_priority(
                row->arp_priority, sess->qos.arp.priority_level);
        sess->qos.arp.pre_emption_capability = clamp_arp_preempt(
                row->arp_preempt_cap, sess->qos.arp.pre_emption_capability);
        sess->qos.arp.pre_emption_vulnerability = clamp_arp_preempt(
                row->arp_preempt_vuln, sess->qos.arp.pre_emption_vulnerability);
    }

    if (row->session_type >= OGS_PDU_SESSION_TYPE_IPV4 &&
            row->session_type <= OGS_PDU_SESSION_TYPE_ETHERNET) {
        sess->session_type = (uint8_t)row->session_type;
    }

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
        if (row->session_type <= 0) {
            if (ip_sub.has_static_v4 && !ip_sub.has_static_v6)
                sess->session_type = OGS_PDU_SESSION_TYPE_IPV4;
            else if (!ip_sub.has_static_v4 && ip_sub.has_static_v6)
                sess->session_type = OGS_PDU_SESSION_TYPE_IPV6;
        }
    }
}

static bool slice_list_contains(
        const sqlite_slice_row_t *rows, int count, uint8_t sst, const char *sd)
{
    int i;
    const char *norm_sd = sd ? sd : "";

    for (i = 0; i < count; i++) {
        if (rows[i].sst == sst && ogs_strcasecmp(rows[i].sd, norm_sd) == 0)
            return true;
    }
    return false;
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
    lowercase_copy(flat.sd, sub->slice_sd, sizeof(flat.sd));
    flat.is_default = true;

    if (!open_sqlite_handle(g_sqlite_ctx.db_path, &db)) {
        rows[0] = flat;
        return 1;
    }

    if (sqlite3_prepare_v2(db,
            "SELECT sst, lower(sd), is_default FROM subscriber_slices "
            "WHERE imsi=?1 ORDER BY is_default DESC, sst, lower(sd);",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, imsi, -1, SQLITE_TRANSIENT);
        while (sqlite3_step(stmt) == SQLITE_ROW && n < max_rows) {
            int sst_val = sqlite3_column_int(stmt, 0);
            const char *sd = (const char *)sqlite3_column_text(stmt, 1);
            bool is_def = sqlite3_column_int(stmt, 2) ? true : false;
            uint8_t sst = (sst_val > 0 && sst_val <= 255) ?
                (uint8_t)sst_val : 1;

            if (slice_list_contains(rows, n, sst, sd))
                continue;
            memset(&rows[n], 0, sizeof(rows[n]));
            rows[n].sst = sst;
            lowercase_copy(rows[n].sd, sd, sizeof(rows[n].sd));
            rows[n].is_default = is_def;
            if (is_def)
                have_default = true;
            n++;
        }
        sqlite3_finalize(stmt);
        stmt = NULL;
    }

    /*
     * Also include any distinct (sst, lower(sd)) present in subscriber_sessions
     * so orphan session rows without a matching subscriber_slices entry remain
     * visible to 5G UDR/PCF and 4G PCRF.
     */
    if (n < max_rows && sqlite3_prepare_v2(db,
            "SELECT DISTINCT sst, lower(sd) FROM subscriber_sessions "
            "WHERE imsi=?1 ORDER BY sst, lower(sd);",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, imsi, -1, SQLITE_TRANSIENT);
        while (sqlite3_step(stmt) == SQLITE_ROW && n < max_rows) {
            int sst_val = sqlite3_column_int(stmt, 0);
            const char *sd = (const char *)sqlite3_column_text(stmt, 1);
            uint8_t sst = (sst_val > 0 && sst_val <= 255) ?
                (uint8_t)sst_val : 1;

            if (slice_list_contains(rows, n, sst, sd))
                continue;
            memset(&rows[n], 0, sizeof(rows[n]));
            rows[n].sst = sst;
            lowercase_copy(rows[n].sd, sd, sizeof(rows[n].sd));
            rows[n].is_default = false;
            n++;
        }
        sqlite3_finalize(stmt);
        stmt = NULL;
    }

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

static void read_session_row_from_stmt(
        sqlite3_stmt *stmt, sqlite_session_row_t *out)
{
    const char *dnn = (const char *)sqlite3_column_text(stmt, 0);
    const char *ip = (const char *)sqlite3_column_text(stmt, 8);
    int ul_val = sqlite3_column_int(stmt, 5);
    int dl_val = sqlite3_column_int(stmt, 6);

    memset(out, 0, sizeof(*out));
    ogs_cpystrn(out->dnn, dnn ? dnn : "", sizeof(out->dnn));
    out->qci = sqlite3_column_int(stmt, 1);
    out->arp_priority = sqlite3_column_int(stmt, 2);
    out->arp_preempt_cap = sqlite3_column_int(stmt, 3);
    out->arp_preempt_vuln = sqlite3_column_int(stmt, 4);
    out->ambr_ul_kbps = (ul_val > 0) ? (uint32_t)ul_val : 0;
    out->ambr_dl_kbps = (dl_val > 0) ? (uint32_t)dl_val : 0;
    out->session_type = sqlite3_column_int(stmt, 7);
    ogs_cpystrn(out->ip_alloc, ip ? ip : "", sizeof(out->ip_alloc));
}

static int load_slice_sessions(
        const char *imsi, const sqlite_slice_row_t *slice,
        sqlite_session_row_t *rows, int max_rows)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int n = 0;

    if (!open_sqlite_handle(g_sqlite_ctx.db_path, &db))
        return 0;
    if (sqlite3_prepare_v2(db,
            "SELECT dnn, qci, arp_priority, arp_preempt_cap, arp_preempt_vuln, "
            "ambr_ul_kbps, ambr_dl_kbps, session_type, ip_alloc "
            "FROM subscriber_sessions "
            "WHERE imsi=?1 AND sst=?2 AND lower(sd)=lower(?3) "
            "ORDER BY dnn;",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return 0;
    }
    sqlite3_bind_text(stmt, 1, imsi, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 2, slice->sst);
    sqlite3_bind_text(stmt, 3, slice->sd, -1, SQLITE_TRANSIENT);
    while (sqlite3_step(stmt) == SQLITE_ROW && n < max_rows) {
        read_session_row_from_stmt(stmt, &rows[n]);
        if (rows[n].dnn[0])
            n++;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return n;
}

static bool find_slice_session_by_dnn(
        const char *imsi, const sqlite_slice_row_t *slice,
        const char *dnn, sqlite_session_row_t *out_row)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    bool found = false;

    if (!dnn || !dnn[0] || !out_row)
        return false;
    if (!open_sqlite_handle(g_sqlite_ctx.db_path, &db))
        return false;
    if (sqlite3_prepare_v2(db,
            "SELECT dnn, qci, arp_priority, arp_preempt_cap, arp_preempt_vuln, "
            "ambr_ul_kbps, ambr_dl_kbps, session_type, ip_alloc "
            "FROM subscriber_sessions "
            "WHERE imsi=?1 AND sst=?2 AND lower(sd)=lower(?3) "
            "AND lower(dnn)=lower(?4) LIMIT 1;",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return false;
    }
    sqlite3_bind_text(stmt, 1, imsi, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 2, slice->sst);
    sqlite3_bind_text(stmt, 3, slice->sd, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, dnn, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        read_session_row_from_stmt(stmt, out_row);
        if (out_row->dnn[0])
            found = true;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return found;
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

/*
 * Check subscriber_sessions for APN authorization in a single query:
 *   - sets *has_any_sessions = true if any non-empty DNN row exists for imsi
 *   - sets first_dnn to the first DNN ordered by rowid, dnn
 *   - if requested_apn is non-empty, sets *req_found and matched_dnn
 *   - if preferred_apn is non-empty, sets *pref_found and pref_dnn
 */
static void inspect_subscriber_session_dnns(
        const char *imsi, const char *requested_apn, const char *preferred_apn,
        bool *has_any_sessions,
        bool *req_found, char *matched_dnn, size_t matched_dnn_len,
        bool *pref_found, char *pref_dnn, size_t pref_dnn_len,
        char *first_dnn, size_t first_dnn_len)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;

    *has_any_sessions = false;
    *req_found = false;
    *pref_found = false;
    if (matched_dnn && matched_dnn_len > 0)
        matched_dnn[0] = '\0';
    if (pref_dnn && pref_dnn_len > 0)
        pref_dnn[0] = '\0';
    if (first_dnn && first_dnn_len > 0)
        first_dnn[0] = '\0';

    if (!open_sqlite_handle(g_sqlite_ctx.db_path, &db))
        return;

    if (sqlite3_prepare_v2(db,
            "SELECT dnn FROM subscriber_sessions "
            "WHERE imsi=?1 AND dnn != '' ORDER BY rowid, dnn;",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return;
    }
    sqlite3_bind_text(stmt, 1, imsi, -1, SQLITE_TRANSIENT);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *d = (const char *)sqlite3_column_text(stmt, 0);
        if (!d || !d[0])
            continue;
        if (!(*has_any_sessions)) {
            *has_any_sessions = true;
            if (first_dnn && first_dnn_len > 0)
                ogs_cpystrn(first_dnn, d, first_dnn_len);
        }
        if (!(*req_found) && requested_apn && requested_apn[0] &&
                ogs_strcasecmp(d, requested_apn) == 0) {
            *req_found = true;
            if (matched_dnn && matched_dnn_len > 0)
                ogs_cpystrn(matched_dnn, d, matched_dnn_len);
        }
        if (!(*pref_found) && preferred_apn && preferred_apn[0] &&
                ogs_strcasecmp(d, preferred_apn) == 0) {
            *pref_found = true;
            if (pref_dnn && pref_dnn_len > 0)
                ogs_cpystrn(pref_dnn, d, pref_dnn_len);
        }
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
}

static int load_pcc_rules(
        const char *imsi, const sqlite_slice_row_t *slice, const char *dnn,
        ogs_session_data_t *session_data)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int n = 0;
    uint8_t sess_qci = session_data->session.qos.index ?
        session_data->session.qos.index : 9;
    uint8_t sess_prio = session_data->session.qos.arp.priority_level;
    uint8_t sess_cap = session_data->session.qos.arp.pre_emption_capability;
    uint8_t sess_vuln = session_data->session.qos.arp.pre_emption_vulnerability;

    if (!open_sqlite_handle(g_sqlite_ctx.db_path, &db))
        return 0;
    if (sqlite3_prepare_v2(db,
            "SELECT rule_id, qci, precedence, flow, flow_direction, "
            "mbr_ul_kbps, mbr_dl_kbps, gbr_ul_kbps, gbr_dl_kbps, "
            "arp_priority, arp_preempt_cap, arp_preempt_vuln "
            "FROM subscriber_pcc_rules "
            "WHERE imsi=?1 AND sst=?2 AND lower(sd)=lower(?3) "
            "AND lower(dnn)=lower(?4) "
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
        ogs_pcc_rule_t *rule;
        const char *rule_id = (const char *)sqlite3_column_text(stmt, 0);
        int qci = sqlite3_column_int(stmt, 1);
        int prec = sqlite3_column_int(stmt, 2);
        const char *flow = (const char *)sqlite3_column_text(stmt, 3);
        int dir = sqlite3_column_int(stmt, 4);
        int mbr_ul = sqlite3_column_int(stmt, 5);
        int mbr_dl = sqlite3_column_int(stmt, 6);
        int gbr_ul = sqlite3_column_int(stmt, 7);
        int gbr_dl = sqlite3_column_int(stmt, 8);
        int arp_prio = sqlite3_column_int(stmt, 9);
        int arp_cap = sqlite3_column_int(stmt, 10);
        int arp_vuln = sqlite3_column_int(stmt, 11);

        if (!rule_id || !rule_id[0])
            continue;

        rule = &session_data->pcc_rule[n];
        memset(rule, 0, sizeof(*rule));
        rule->type = OGS_PCC_RULE_TYPE_INSTALL;
        rule->id = ogs_strdup(rule_id);
        rule->name = ogs_strdup(rule_id);
        ogs_assert(rule->id);
        ogs_assert(rule->name);

        rule->qos.index = (qci >= 1 && qci <= 255) ? (uint8_t)qci : sess_qci;
        rule->qos.arp.priority_level = clamp_arp_priority(arp_prio, sess_prio);
        rule->qos.arp.pre_emption_capability =
            clamp_arp_preempt(arp_cap, sess_cap);
        rule->qos.arp.pre_emption_vulnerability =
            clamp_arp_preempt(arp_vuln, sess_vuln);

        rule->precedence = (prec > 0) ? (uint32_t)prec : (uint32_t)(n + 1);
        rule->qos.mbr.uplink =
            kbps_to_bps((mbr_ul > 0) ? (uint32_t)mbr_ul : 0, 0);
        rule->qos.mbr.downlink =
            kbps_to_bps((mbr_dl > 0) ? (uint32_t)mbr_dl : 0, 0);
        rule->qos.gbr.uplink =
            kbps_to_bps((gbr_ul > 0) ? (uint32_t)gbr_ul : 0, 0);
        rule->qos.gbr.downlink =
            kbps_to_bps((gbr_dl > 0) ? (uint32_t)gbr_dl : 0, 0);

        if (flow && flow[0]) {
            if (dir == OGS_FLOW_DOWNLINK_ONLY ||
                dir == OGS_FLOW_UPLINK_ONLY ||
                dir == OGS_FLOW_BIDIRECTIONAL) {
                rule->flow[0].direction = (uint8_t)dir;
            } else {
                rule->flow[0].direction = OGS_FLOW_BIDIRECTIONAL;
            }
            rule->flow[0].description = ogs_strdup(flow);
            ogs_assert(rule->flow[0].description);
            rule->num_of_flow = 1;
        }
        n++;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    session_data->num_of_pcc_rule = n;
    return n;
}

static bool has_xml_metachar(const char *s)
{
    const char *p;

    if (!s)
        return false;
    for (p = s; *p; p++) {
        if (*p == '<' || *p == '>' || *p == '&' ||
            *p == '"' || *p == '\'' ||
            (unsigned char)*p < 0x20)
            return true;
    }
    return false;
}

static void load_ifc_rows(const char *imsi, ogs_ims_data_t *ims_data)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int n = 0;

    if (!open_sqlite_handle(g_sqlite_ctx.db_path, &db))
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
        ogs_ifc_t *ifc;
        const char *server = (const char *)sqlite3_column_text(stmt, 1);
        const char *method = (const char *)sqlite3_column_text(stmt, 3);

        if (!server || !server[0] || !method || !method[0])
            continue;
        if (has_xml_metachar(server) || has_xml_metachar(method)) {
            ogs_warn("Skipping IFC row with XML metacharacters for IMSI [%s]",
                    imsi);
            continue;
        }

        ifc = &ims_data->ifc[n];
        memset(ifc, 0, sizeof(*ifc));
        ifc->priority = sqlite3_column_int(stmt, 0);
        ifc->application_server.server_name = ogs_strdup(server);
        ifc->application_server.default_handling = sqlite3_column_int(stmt, 2);
        ifc->trigger_point.num_of_spt = 1;
        ifc->trigger_point.condition_type_cnf = OGS_DISJUNCTIVE_NORMAL_FORMAT;
        ifc->trigger_point.spt[0].type = OGS_SPT_HAS_METHOD;
        ifc->trigger_point.spt[0].method = ogs_strdup(method);
        ifc->trigger_point.spt[0].group = 0;
        n++;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    ims_data->num_of_ifc = n;
}

static bool delete_subscriber_children(sqlite3 *db, const char *imsi)
{
    sqlite3_stmt *stmt = NULL;
    const char *sqls[] = {
        "DELETE FROM subscriber_slices WHERE imsi=?1;",
        "DELETE FROM subscriber_sessions WHERE imsi=?1;",
        "DELETE FROM subscriber_pcc_rules WHERE imsi=?1;",
        "DELETE FROM subscriber_ifc WHERE imsi=?1;",
    };
    int i, rc;

    for (i = 0; i < 4; i++) {
        if (sqlite3_prepare_v2(db, sqls[i], -1, &stmt, NULL) != SQLITE_OK)
            return false;
        sqlite3_bind_text(stmt, 1, imsi, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        stmt = NULL;
        if (rc != SQLITE_DONE)
            return false;
    }
    return true;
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
    char clean_msisdn[OGS_MAX_MSISDN_BCD_LEN + 1];
    int num_slices, num_sessions, i, j;

    ogs_assert(supi);
    ogs_assert(subscription_data);

    memset(subscription_data, 0, sizeof(*subscription_data));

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

    subscription_data->imsi = ogs_strdup(snap.imsi);
    ogs_assert(subscription_data->imsi);

    sanitize_msisdn_bcd(snap.msisdn, clean_msisdn, sizeof(clean_msisdn));
    if (clean_msisdn[0]) {
        ogs_cpystrn(subscription_data->msisdn[0].bcd, clean_msisdn,
                OGS_MAX_MSISDN_BCD_LEN + 1);
        ogs_bcd_to_buffer(subscription_data->msisdn[0].bcd,
                subscription_data->msisdn[0].buf,
                &subscription_data->msisdn[0].len);
        subscription_data->num_of_msisdn = 1;
    }
    if (subscription_data->num_of_msisdn == 1 && snap.msisdn2[0]) {
        ogs_cpystrn(subscription_data->msisdn[1].bcd, snap.msisdn2,
                OGS_MAX_MSISDN_BCD_LEN + 1);
        ogs_bcd_to_buffer(subscription_data->msisdn[1].bcd,
                subscription_data->msisdn[1].buf, &subscription_data->msisdn[1].len);
        subscription_data->num_of_msisdn = 2;
    }

    subscription_data->subscriber_status = 0;
    subscription_data->operator_determined_barring = 0;
    subscription_data->access_restriction_data = 32;
    /* Packet only unless the subscriber is provisioned for CSFB */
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

static bool match_dnn_on_slice(
        const ogs_sqlite_sub_t *snap, const sqlite_slice_row_t *slice,
        const char *dnn, uint64_t ul_bps, uint64_t dl_bps,
        bool require_explicit_session_row,
        bool *slice_had_sessions,
        ogs_session_data_t *session_data)
{
    sqlite_session_row_t sessions[OGS_SQLITE_MAX_APNS];
    sqlite_session_row_t direct_row;
    int num_sessions, i;
    bool allowed = false, is_ims;

    if (slice_had_sessions)
        *slice_had_sessions = false;

    num_sessions = load_slice_sessions(
            snap->imsi, slice, sessions, OGS_SQLITE_MAX_APNS);
    if (num_sessions > 0) {
        if (slice_had_sessions)
            *slice_had_sessions = true;
        for (i = 0; i < num_sessions; i++) {
            if (ogs_strcasecmp(sessions[i].dnn, dnn) == 0) {
                populate_session_from_row(
                        &session_data->session, &sessions[i],
                        ul_bps, dl_bps, snap);
                return true;
            }
        }
        if (num_sessions == OGS_SQLITE_MAX_APNS &&
                find_slice_session_by_dnn(
                    snap->imsi, slice, dnn, &direct_row)) {
            populate_session_from_row(
                    &session_data->session, &direct_row,
                    ul_bps, dl_bps, snap);
            return true;
        }
        return false;
    }

    if (require_explicit_session_row)
        return false;

    if (snap->num_allowed_apns == 0) {
        allowed = true;
    } else {
        for (i = 0; i < snap->num_allowed_apns; i++) {
            if (ogs_strcasecmp(snap->allowed_apns[i], dnn) == 0) {
                allowed = true;
                break;
            }
        }
    }
    if (!allowed)
        return false;

    is_ims = (ogs_strcasecmp(dnn, "ims") == 0);
    populate_session_entry(
            &session_data->session, dnn, (uint8_t)snap->qci,
            ul_bps, dl_bps, snap, is_ims);
    return true;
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
    sqlite_slice_row_t slices[OGS_SQLITE_MAX_SLICE_ROWS];
    sqlite_slice_row_t *matched = NULL;
    bool allowed = false;
    int num_slices, i;

    ogs_assert(supi);
    ogs_assert(dnn);
    ogs_assert(session_data);

    memset(session_data, 0, sizeof(*session_data));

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

    ul_bps = snap.ambr_ul_kbps ?
        ((uint64_t)snap.ambr_ul_kbps * 1000ULL) : 1000000000ULL;
    dl_bps = snap.ambr_dl_kbps ?
        ((uint64_t)snap.ambr_dl_kbps * 1000ULL) : 1000000000ULL;

    num_slices = load_subscriber_slices(
            snap.imsi, &snap, slices, OGS_SQLITE_MAX_SLICE_ROWS);
    if (num_slices <= 0)
        return OGS_ERROR;

    if (!s_nssai) {
        /*
         * 4G PCRF (Gx) passes s_nssai == NULL: iterate ALL slices of the
         * subscriber looking for an explicit subscriber_sessions row for dnn,
         * falling back to flat allowed_apns only if no slice has child rows.
         */
        bool any_slice_has_sessions = false;

        for (i = 0; i < num_slices; i++) {
            bool slice_had = false;
            if (match_dnn_on_slice(&snap, &slices[i], dnn, ul_bps, dl_bps,
                        true, &slice_had, session_data)) {
                matched = &slices[i];
                allowed = true;
                break;
            }
            if (slice_had)
                any_slice_has_sessions = true;
        }
        if (!allowed && !any_slice_has_sessions) {
            if (match_dnn_on_slice(&snap, &slices[0], dnn, ul_bps, dl_bps,
                        false, NULL, session_data)) {
                matched = &slices[0];
                allowed = true;
            }
        }
    } else {
        /*
         * 5G PCF/UDR:
         * 1) Match exact (sst == req->sst && sd.v == req->sd.v) first.
         *    Empty sub_sd (NO_SD) is NEVER a wildcard when req->sd != NO_SD.
         * 2) Only if req->sd.v == NO_SD and no exact (req->sst, NO_SD) slice
         *    exists, allow fallback to a slice with matching req->sst.
         */
        for (i = 0; i < num_slices; i++) {
            uint8_t row_sst = slices[i].sst ? slices[i].sst : 1;
            ogs_uint24_t row_sd = slice_row_sd(&slices[i]);
            if (row_sst == s_nssai->sst && row_sd.v == s_nssai->sd.v) {
                matched = &slices[i];
                break;
            }
        }

        if (matched) {
            allowed = match_dnn_on_slice(&snap, matched, dnn, ul_bps, dl_bps,
                    false, NULL, session_data);
        } else if (s_nssai->sd.v == OGS_S_NSSAI_NO_SD_VALUE) {
            for (i = 0; i < num_slices; i++) {
                uint8_t row_sst = slices[i].sst ? slices[i].sst : 1;
                if (row_sst == s_nssai->sst &&
                        match_dnn_on_slice(&snap, &slices[i], dnn,
                            ul_bps, dl_bps, false, NULL, session_data)) {
                    matched = &slices[i];
                    allowed = true;
                    break;
                }
            }
        }
    }

    if (!allowed || !matched)
        return OGS_ERROR;

    load_pcc_rules(snap.imsi, matched, dnn, session_data);
    return OGS_OK;
}

static ogs_sqlite_sub_t *find_sub_by_imsi_or_msisdn_all_locked(
        const char *imsi_or_msisdn_bcd)
{
    int i;
    const char *query = imsi_or_msisdn_bcd;

    if (query[0] == '+')
        query++;

    for (i = 0; i < OGS_SQLITE_NUM_SHARDS; i++) {
        ogs_sqlite_sub_t *sub = NULL;
        ogs_list_for_each(&g_sqlite_ctx.shards[i].sub_list, sub) {
            if (!sub->enabled)
                continue;
            if (strcmp(sub->imsi, query) == 0 ||
                (sub->msisdn[0] && strcmp(sub->msisdn, query) == 0) ||
                (sub->msisdn2[0] && strcmp(sub->msisdn2, query) == 0))
                return sub;
        }
    }
    return NULL;
}

int ogs_dbi_sqlite_msisdn_data(
        const char *imsi_or_msisdn_bcd, ogs_msisdn_data_t *msisdn_data)
{
    ogs_sqlite_sub_t *sub;
    char clean_msisdn[2 * OGS_MAX_MSISDN_BCD_LEN + 2];

    ogs_assert(imsi_or_msisdn_bcd);
    ogs_assert(msisdn_data);

    ogs_dbi_sqlite_sync(false);
    memset(msisdn_data, 0, sizeof(*msisdn_data));

    lock_all_shards();
    sub = find_sub_by_imsi_or_msisdn_all_locked(imsi_or_msisdn_bcd);
    if (!sub || !sub->enabled) {
        unlock_all_shards();
        return OGS_ERROR;
    }

    ogs_cpystrn(msisdn_data->imsi.bcd, sub->imsi, OGS_MAX_IMSI_BCD_LEN + 1);
    ogs_bcd_to_buffer(msisdn_data->imsi.bcd,
            msisdn_data->imsi.buf, &msisdn_data->imsi.len);

    sanitize_msisdn_bcd(sub->msisdn, clean_msisdn, sizeof(clean_msisdn));
    if (clean_msisdn[0]) {
        ogs_cpystrn(msisdn_data->msisdn[0].bcd, clean_msisdn,
                OGS_MAX_MSISDN_BCD_LEN + 1);
        ogs_bcd_to_buffer(msisdn_data->msisdn[0].bcd,
                msisdn_data->msisdn[0].buf, &msisdn_data->msisdn[0].len);
        msisdn_data->num_of_msisdn = 1;
    }
    if (msisdn_data->num_of_msisdn == 1 && sub->msisdn2[0]) {
        ogs_cpystrn(msisdn_data->msisdn[1].bcd, sub->msisdn2,
                OGS_MAX_MSISDN_BCD_LEN + 1);
        ogs_bcd_to_buffer(msisdn_data->msisdn[1].bcd,
                msisdn_data->msisdn[1].buf, &msisdn_data->msisdn[1].len);
        msisdn_data->num_of_msisdn = 2;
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
    char clean_msisdn[2 * OGS_MAX_MSISDN_BCD_LEN + 2];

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

    sanitize_msisdn_bcd(sub->msisdn, clean_msisdn, sizeof(clean_msisdn));
    if (clean_msisdn[0]) {
        ogs_cpystrn(ims_data->msisdn[0].bcd, clean_msisdn,
                OGS_MAX_MSISDN_BCD_LEN + 1);
        ogs_bcd_to_buffer(ims_data->msisdn[0].bcd,
                ims_data->msisdn[0].buf, &ims_data->msisdn[0].len);
        ims_data->num_of_msisdn = 1;
    }
    if (ims_data->num_of_msisdn == 1 && sub->msisdn2[0]) {
        ogs_cpystrn(ims_data->msisdn[1].bcd, sub->msisdn2,
                OGS_MAX_MSISDN_BCD_LEN + 1);
        ogs_bcd_to_buffer(ims_data->msisdn[1].bcd,
                ims_data->msisdn[1].buf, &ims_data->msisdn[1].len);
        ims_data->num_of_msisdn = 2;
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
    int rc;
    int rv = OGS_NOTFOUND;

    ogs_assert(pei);
    ogs_assert(record);
    memset(record, 0, sizeof(*record));

    if (!g_sqlite_ctx.enabled ||
            !open_sqlite_handle(g_sqlite_ctx.db_path, &db))
        return OGS_ERROR;

    if (sqlite3_prepare_v2(db,
            "SELECT pei, supi, status FROM eir "
            "WHERE pei=?1 AND (supi=?2 OR supi='') "
            "ORDER BY LENGTH(supi) DESC LIMIT 1;",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return OGS_ERROR;
    }

    sqlite3_bind_text(stmt, 1, pei, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, supi ? supi : "", -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        const char *p = (const char *)sqlite3_column_text(stmt, 0);
        const char *s = (const char *)sqlite3_column_text(stmt, 1);
        const char *st = (const char *)sqlite3_column_text(stmt, 2);
        record->pei = ogs_strdup(p ? p : pei);
        if (s && s[0])
            record->supi = ogs_strdup(s);
        record->status = ogs_dbi_eir_status_from_string(st);
        if (record->status == OGS_DBI_EIR_STATUS_UNKNOWN) {
            if (record->pei)
                ogs_free(record->pei);
            if (record->supi)
                ogs_free(record->supi);
            memset(record, 0, sizeof(*record));
            rv = OGS_ERROR;
        } else {
            rv = OGS_OK;
        }
    } else if (rc == SQLITE_DONE) {
        rv = OGS_NOTFOUND;
    } else {
        rv = OGS_ERROR;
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
    ogs_sqlite_sub_t snap;
    bool has_any_sessions = false, req_found = false, pref_found = false;
    char matched_dnn[64], pref_dnn[64], first_dnn[64];
    const char *preferred_apn = NULL;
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
    snap = *sub;
    ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);

    /* Enforce Allowed_TACs whitelist when configured */
    if (snap.num_allowed_tacs > 0 && current_tac != 0) {
        bool tac_ok = false;
        for (i = 0; i < snap.num_allowed_tacs; i++) {
            if (snap.allowed_tacs[i] == current_tac) {
                tac_ok = true;
                break;
            }
        }
        if (!tac_ok)
            return false;
    }

    if (snap.num_allowed_apns > 0)
        preferred_apn = snap.allowed_apns[0];

    inspect_subscriber_session_dnns(
            snap.imsi, requested_apn, preferred_apn,
            &has_any_sessions,
            &req_found, matched_dnn, sizeof(matched_dnn),
            &pref_found, pref_dnn, sizeof(pref_dnn),
            first_dnn, sizeof(first_dnn));

    if (has_any_sessions) {
        /* subscriber_sessions is authoritative when rows exist for this UE */
        if (!requested_apn || !requested_apn[0]) {
            if (resolved_apn && resolved_apn_len > 0) {
                ogs_cpystrn(resolved_apn,
                        pref_found ? pref_dnn : first_dnn,
                        resolved_apn_len);
            }
        } else {
            if (!req_found)
                return false;
            if (resolved_apn && resolved_apn_len > 0)
                ogs_cpystrn(resolved_apn, matched_dnn, resolved_apn_len);
        }
    } else if (snap.num_allowed_apns > 0) {
        if (!requested_apn || !requested_apn[0]) {
            if (resolved_apn && resolved_apn_len > 0)
                ogs_cpystrn(resolved_apn, snap.allowed_apns[0],
                        resolved_apn_len);
        } else {
            bool apn_ok = false;
            for (i = 0; i < snap.num_allowed_apns; i++) {
                if (ogs_strcasecmp(snap.allowed_apns[i], requested_apn) == 0) {
                    apn_ok = true;
                    if (resolved_apn && resolved_apn_len > 0)
                        ogs_cpystrn(resolved_apn, snap.allowed_apns[i],
                                resolved_apn_len);
                    break;
                }
            }
            if (!apn_ok)
                return false;
        }
    } else if (resolved_apn && resolved_apn_len > 0) {
        ogs_cpystrn(resolved_apn,
                (requested_apn && requested_apn[0]) ? requested_apn : "internet",
                resolved_apn_len);
    }

    if (ambr_ul_kbps)
        *ambr_ul_kbps = snap.ambr_ul_kbps;
    if (ambr_dl_kbps)
        *ambr_dl_kbps = snap.ambr_dl_kbps;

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
            if ((sub->msisdn[0] && strcmp(sub->msisdn, dest_digits) == 0) ||
                (sub->msisdn2[0] &&
                 strcmp(sub->msisdn2, dest_digits) == 0)) {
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
    char enc_key[300], enc_op[300], ambr_str[64];
    char eff_op_type[16], eff_sqn_hex[16];
    char clean_msisdn[2 * OGS_MAX_MSISDN_BCD_LEN + 2];
    char clean_sd[8];
    uint8_t tmp_bytes[OGS_KEY_LEN];
    size_t parsed_len = 0, sidx;
    uint64_t imsi_u64 = 0, explicit_sqn = 0;
    bool has_explicit_sqn = false;
    const char *sql;
    int rc, rv;

    if (!g_sqlite_ctx.enabled || !spec ||
            !parse_imsi_u64(spec->imsi, &imsi_u64)) {
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "invalid_imsi", err_buf_len);
        return OGS_ERROR;
    }

    if (is_create && (!spec->key_hex[0] || !spec->op_hex[0])) {
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "missing_credentials", err_buf_len);
        return OGS_ERROR;
    }

    if (spec->key_hex[0]) {
        if (!hex_to_bytes(spec->key_hex, tmp_bytes, OGS_KEY_LEN, &parsed_len) ||
                parsed_len != OGS_KEY_LEN) {
            secure_zero(tmp_bytes, sizeof(tmp_bytes));
            if (err_buf && err_buf_len)
                ogs_cpystrn(err_buf, "invalid_key_hex", err_buf_len);
            return OGS_ERROR;
        }
        secure_zero(tmp_bytes, sizeof(tmp_bytes));
        if (!ogs_dbi_secretbox_encrypt(
                g_sqlite_ctx.master_key, spec->key_hex,
                enc_key, sizeof(enc_key))) {
            if (err_buf && err_buf_len)
                ogs_cpystrn(err_buf, "encrypt_failed", err_buf_len);
            return OGS_ERROR;
        }
    } else {
        enc_key[0] = '\0';
    }

    if (spec->op_hex[0]) {
        if (!hex_to_bytes(spec->op_hex, tmp_bytes, OGS_KEY_LEN, &parsed_len) ||
                parsed_len != OGS_KEY_LEN) {
            secure_zero(tmp_bytes, sizeof(tmp_bytes));
            secure_zero(enc_key, sizeof(enc_key));
            if (err_buf && err_buf_len)
                ogs_cpystrn(err_buf, "invalid_op_hex", err_buf_len);
            return OGS_ERROR;
        }
        secure_zero(tmp_bytes, sizeof(tmp_bytes));
        if (!ogs_dbi_secretbox_encrypt(
                g_sqlite_ctx.master_key, spec->op_hex,
                enc_op, sizeof(enc_op))) {
            secure_zero(enc_key, sizeof(enc_key));
            if (err_buf && err_buf_len)
                ogs_cpystrn(err_buf, "encrypt_failed", err_buf_len);
            return OGS_ERROR;
        }
    } else {
        enc_op[0] = '\0';
    }

    if (spec->sqn_hex[0]) {
        uint8_t sqn_be[6];
        if (!hex_to_bytes(spec->sqn_hex, sqn_be, 6, &parsed_len) ||
                parsed_len != 6) {
            secure_zero(enc_key, sizeof(enc_key));
            secure_zero(enc_op, sizeof(enc_op));
            if (err_buf && err_buf_len)
                ogs_cpystrn(err_buf, "invalid_sqn_hex", err_buf_len);
            return OGS_ERROR;
        }
        explicit_sqn = sqn_be6_to_u64(sqn_be);
        has_explicit_sqn = true;
        ogs_cpystrn(eff_sqn_hex, spec->sqn_hex, sizeof(eff_sqn_hex));
    } else {
        ogs_cpystrn(eff_sqn_hex, "000000000020", sizeof(eff_sqn_hex));
    }

    ogs_cpystrn(eff_op_type,
            spec->op_type[0] ? spec->op_type : "opc", sizeof(eff_op_type));
    normalize_msisdn_list(spec->msisdn, clean_msisdn, sizeof(clean_msisdn));
    lowercase_copy(clean_sd, spec->slice_sd, sizeof(clean_sd));

    ogs_snprintf(ambr_str, sizeof(ambr_str), "%u:%u",
            spec->ambr_ul_kbps, spec->ambr_dl_kbps);

    if (!open_sqlite_handle(g_sqlite_ctx.db_path, &db)) {
        secure_zero(enc_key, sizeof(enc_key));
        secure_zero(enc_op, sizeof(enc_op));
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "db_open_failed", err_buf_len);
        return OGS_ERROR;
    }

    /*
     * On edit (!is_create), preserve existing encrypted key_hex / op_hex
     * (and op_type / sqn when omitted) from subscribers instead of
     * overwriting credentials with an encrypted empty string.
     */
    if (!is_create && (!enc_key[0] || !enc_op[0] || !has_explicit_sqn)) {
        sqlite3_stmt *sel = NULL;
        if (sqlite3_prepare_v2(db,
                "SELECT key_hex, op_type, op_hex, sqn "
                "FROM subscribers WHERE imsi=?1;",
                -1, &sel, NULL) != SQLITE_OK) {
            sqlite3_close(db);
            secure_zero(enc_key, sizeof(enc_key));
            secure_zero(enc_op, sizeof(enc_op));
            return OGS_ERROR;
        }
        sqlite3_bind_text(sel, 1, spec->imsi, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(sel) != SQLITE_ROW) {
            sqlite3_finalize(sel);
            sqlite3_close(db);
            secure_zero(enc_key, sizeof(enc_key));
            secure_zero(enc_op, sizeof(enc_op));
            if (err_buf && err_buf_len)
                ogs_cpystrn(err_buf, "not_found", err_buf_len);
            return OGS_ERROR;
        }
        if (!enc_key[0]) {
            const char *cur_k = (const char *)sqlite3_column_text(sel, 0);
            ogs_cpystrn(enc_key, cur_k ? cur_k : "", sizeof(enc_key));
        }
        if (!enc_op[0]) {
            const char *cur_ot = (const char *)sqlite3_column_text(sel, 1);
            const char *cur_op = (const char *)sqlite3_column_text(sel, 2);
            ogs_cpystrn(enc_op, cur_op ? cur_op : "", sizeof(enc_op));
            if (cur_ot && cur_ot[0])
                ogs_cpystrn(eff_op_type, cur_ot, sizeof(eff_op_type));
        }
        if (!has_explicit_sqn) {
            const char *cur_sqn = (const char *)sqlite3_column_text(sel, 3);
            if (cur_sqn && cur_sqn[0])
                ogs_cpystrn(eff_sqn_hex, cur_sqn, sizeof(eff_sqn_hex));
        }
        sqlite3_finalize(sel);
    }

    sql = is_create ?
        "INSERT INTO subscribers "
        "(imsi,name,auth,key_hex,op_type,op_hex,amf,sqn,qci,ip_alloc,"
        "allowed_apns,allowed_tacs,ambr,enabled,msisdn,slice_sst,slice_sd,"
        "cs_allowed) "
        "VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18);" :
        "UPDATE subscribers SET "
        "name=?2,auth=?3,key_hex=?4,op_type=?5,op_hex=?6,amf=?7,sqn=?8,qci=?9,"
        "ip_alloc=?10,allowed_apns=?11,allowed_tacs=?12,ambr=?13,enabled=?14,"
        "msisdn=?15,slice_sst=?16,slice_sd=?17,cs_allowed=?18 WHERE imsi=?1;";

    rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        secure_zero(enc_key, sizeof(enc_key));
        secure_zero(enc_op, sizeof(enc_op));
        return OGS_ERROR;
    }

    sqlite3_bind_text(stmt, 1, spec->imsi, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, spec->name[0] ? spec->name : "ue", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, spec->auth[0] ? spec->auth : "mil", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, enc_key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, eff_op_type, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, enc_op, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, spec->amf_hex[0] ? spec->amf_hex : "8000", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, eff_sqn_hex, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 9, spec->qci ? spec->qci : 9);
    sqlite3_bind_text(stmt, 10, spec->ip_alloc[0] ? spec->ip_alloc : "dynamic", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 11, spec->allowed_apns[0] ? spec->allowed_apns : "*", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 12, spec->allowed_tacs[0] ? spec->allowed_tacs : "*", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 13, ambr_str, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 14, spec->enabled ? 1 : 0);
    sqlite3_bind_text(stmt, 15, clean_msisdn, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 16, spec->slice_sst ? spec->slice_sst : 1);
    sqlite3_bind_text(stmt, 17, clean_sd, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 18, spec->cs_allowed ? 1 : 0);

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

    rv = reload_subscribers_from_sqlite(true);
    if (rv != OGS_OK)
        return rv;

    if (has_explicit_sqn) {
        ogs_sqlite_sub_t *sub;
        sidx = shard_for_imsi_u64(imsi_u64);
        ogs_thread_mutex_lock(&g_sqlite_ctx.shards[sidx].mutex);
        sub = find_sub_in_shard_locked(sidx, imsi_u64);
        if (sub)
            sub->sqn = explicit_sqn;
        ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);
        (void)compact_sqn_wal();
    }

    return OGS_OK;
}

int ogs_dbi_sqlite_delete_subscriber(
        const char *imsi_bcd, char *err_buf, size_t err_buf_len)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    uint64_t imsi_u64 = 0;
    size_t sidx;
    ogs_sqlite_sub_t *sub;
    int rc, changes;

    if (!g_sqlite_ctx.enabled || !parse_imsi_u64(imsi_bcd, &imsi_u64)) {
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "invalid_imsi", err_buf_len);
        return OGS_ERROR;
    }

    if (!open_sqlite_handle(g_sqlite_ctx.db_path, &db))
        return OGS_ERROR;

    if (!sqlite_exec_simple(db, "BEGIN IMMEDIATE;")) {
        sqlite3_close(db);
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "db_tx_failed", err_buf_len);
        return OGS_ERROR;
    }

    if (!delete_subscriber_children(db, imsi_bcd)) {
        (void)sqlite_exec_simple(db, "ROLLBACK;");
        sqlite3_close(db);
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "db_step_failed", err_buf_len);
        return OGS_ERROR;
    }

    if (sqlite3_prepare_v2(db, "DELETE FROM subscribers WHERE imsi=?1;",
            -1, &stmt, NULL) != SQLITE_OK) {
        (void)sqlite_exec_simple(db, "ROLLBACK;");
        sqlite3_close(db);
        return OGS_ERROR;
    }
    sqlite3_bind_text(stmt, 1, imsi_bcd, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    changes = sqlite3_changes(db);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        (void)sqlite_exec_simple(db, "ROLLBACK;");
        sqlite3_close(db);
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "db_step_failed", err_buf_len);
        return OGS_ERROR;
    }

    if (changes <= 0) {
        (void)sqlite_exec_simple(db, "ROLLBACK;");
        sqlite3_close(db);
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "not_found", err_buf_len);
        return OGS_ERROR;
    }

    if (!sqlite_exec_simple(db, "COMMIT;")) {
        (void)sqlite_exec_simple(db, "ROLLBACK;");
        sqlite3_close(db);
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "db_commit_failed", err_buf_len);
        return OGS_ERROR;
    }
    sqlite3_close(db);

    sidx = shard_for_imsi_u64(imsi_u64);
    ogs_thread_mutex_lock(&g_sqlite_ctx.shards[sidx].mutex);
    sub = find_sub_in_shard_locked(sidx, imsi_u64);
    if (sub) {
        ogs_list_remove(&g_sqlite_ctx.shards[sidx].sub_list, sub);
        free_sub_entry(sub);
    }
    ogs_thread_mutex_unlock(&g_sqlite_ctx.shards[sidx].mutex);

    (void)compact_sqn_wal();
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
    int rc, changes;

    if (!g_sqlite_ctx.enabled || !parse_imsi_u64(imsi_bcd, &imsi_u64)) {
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "invalid_imsi", err_buf_len);
        return OGS_ERROR;
    }

    if (!open_sqlite_handle(g_sqlite_ctx.db_path, &db))
        return OGS_ERROR;

    if (sqlite3_prepare_v2(db,
            "UPDATE subscribers SET enabled=?1 WHERE imsi=?2;",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return OGS_ERROR;
    }
    sqlite3_bind_int(stmt, 1, enabled ? 1 : 0);
    sqlite3_bind_text(stmt, 2, imsi_bcd, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    changes = sqlite3_changes(db);
    sqlite3_finalize(stmt);
    sqlite3_close(db);

    if (rc != SQLITE_DONE) {
        if (err_buf && err_buf_len)
            ogs_cpystrn(err_buf, "db_step_failed", err_buf_len);
        return OGS_ERROR;
    }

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

int ogs_dbi_sqlite_init(const char *db_uri_or_path)
{
    (void)db_uri_or_path;
    if (__ogs_dbi_domain == 0)
        ogs_log_install_domain(&__ogs_dbi_domain, "dbi", ogs_core()->log.level);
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
{ (void)i; (void)a; (void)t; (void)r; (void)rl; (void)u; (void)d; return false; }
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
