/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * Pure-C Port of CRC32 Atomic Warm-Restart UE Snapshot Store &
 * 3GPP Rel-13/14 PSM / NB-IoT eDRX Timer Negotiation.
 */

#include "ogs-ciot.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif

static const char kSnapshotMagic[8] = {'O', '5', 'G', 'N', 'T', 'N', 'S', '1'};

uint32_t ogs_ue_store_crc32(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    size_t i;
    int b;

    for (i = 0; i < len; i++) {
        crc ^= data[i];
        for (b = 0; b < 8; b++) {
            if (crc & 1u)
                crc = (crc >> 1) ^ 0xEDB88320u;
            else
                crc >>= 1;
        }
    }
    return ~crc;
}

typedef struct snapshot_hdr_s {
    char magic[8];
    uint32_t version;
    uint32_t rec_size;
    uint32_t count;
} snapshot_hdr_t;

bool ogs_ue_store_save(
        const char *path,
        const ogs_ue_snapshot_rec_t *records, size_t count)
{
    char tmp_path[OGS_MAX_FILEPATH_LEN];
    snapshot_hdr_t hdr;
    size_t body_len, total_len, off = 0;
    uint8_t *buf;
    uint32_t crc;
    int fd, sn;

    if (!path || !path[0] || (count > 0 && !records) || count > 131072)
        return false;

    sn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
    if (sn < 0 || (size_t)sn >= sizeof(tmp_path))
        return false;

    memcpy(hdr.magic, kSnapshotMagic, 8);
    hdr.version = OGS_UE_STORE_VERSION;
    hdr.rec_size = (uint32_t)sizeof(ogs_ue_snapshot_rec_t);
    hdr.count = (uint32_t)count;

    body_len = sizeof(hdr) + (count * sizeof(ogs_ue_snapshot_rec_t));
    total_len = body_len + sizeof(uint32_t);

    buf = ogs_malloc(total_len);
    if (!buf)
        return false;

    memcpy(buf, &hdr, sizeof(hdr));
    if (count > 0) {
        memcpy(buf + sizeof(hdr), records,
                count * sizeof(ogs_ue_snapshot_rec_t));
    }
    crc = ogs_ue_store_crc32(buf, body_len);
    memcpy(buf + body_len, &crc, sizeof(crc));

    fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        ogs_free(buf);
        return false;
    }

    while (off < total_len) {
        ssize_t n = write(fd, buf + off, total_len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            unlink(tmp_path);
            ogs_free(buf);
            return false;
        }
        off += (size_t)n;
    }
    ogs_free(buf);
    close(fd);

    if (rename(tmp_path, path) != 0) {
        unlink(tmp_path);
        return false;
    }
    return true;
}

bool ogs_ue_store_load(
        const char *path,
        ogs_ue_snapshot_rec_t **out_records, size_t *out_count)
{
    struct stat st;
    int fd;
    size_t file_len, off = 0, expected_body;
    uint8_t *buf;
    snapshot_hdr_t hdr;
    uint32_t file_crc = 0, calc_crc;
    ogs_ue_snapshot_rec_t *recs = NULL;

    if (!path || !out_records || !out_count)
        return false;

    *out_records = NULL;
    *out_count = 0;

    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return false;
    if ((size_t)st.st_size < sizeof(snapshot_hdr_t) + sizeof(uint32_t) ||
        st.st_size > (64 * 1024 * 1024))
        return false;

    file_len = (size_t)st.st_size;
    buf = ogs_malloc(file_len);
    if (!buf)
        return false;

    fd = open(path, O_RDONLY);
    if (fd < 0) {
        ogs_free(buf);
        return false;
    }
    while (off < file_len) {
        ssize_t n = read(fd, buf + off, file_len - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR)
                continue;
            close(fd);
            ogs_free(buf);
            return false;
        }
        off += (size_t)n;
    }
    close(fd);

    memcpy(&file_crc, buf + (file_len - sizeof(uint32_t)), sizeof(uint32_t));
    calc_crc = ogs_ue_store_crc32(buf, file_len - sizeof(uint32_t));
    if (calc_crc != file_crc) {
        ogs_warn("Rejected corrupt UE snapshot '%s' (CRC32 mismatch)", path);
        ogs_free(buf);
        return false;
    }

    memcpy(&hdr, buf, sizeof(hdr));
    if (memcmp(hdr.magic, kSnapshotMagic, 8) != 0 ||
        hdr.version != OGS_UE_STORE_VERSION ||
        hdr.rec_size != sizeof(ogs_ue_snapshot_rec_t)) {
        ogs_free(buf);
        return false;
    }

    expected_body = sizeof(hdr) +
                    ((size_t)hdr.count * sizeof(ogs_ue_snapshot_rec_t));
    if (expected_body + sizeof(uint32_t) != file_len) {
        ogs_free(buf);
        return false;
    }

    if (hdr.count > 0) {
        recs = ogs_calloc(hdr.count, sizeof(ogs_ue_snapshot_rec_t));
        if (!recs) {
            ogs_free(buf);
            return false;
        }
        memcpy(recs, buf + sizeof(hdr),
                (size_t)hdr.count * sizeof(ogs_ue_snapshot_rec_t));
    }

    ogs_free(buf);
    *out_records = recs;
    *out_count = hdr.count;
    return true;
}

uint32_t ogs_ciot_decode_gprs_timer2_s(uint8_t ie_val)
{
    uint8_t unit = (ie_val >> 5) & 0x07;
    uint32_t val = ie_val & 0x1F;
    switch (unit) {
    case 0: return val * 2u;                  /* 2 seconds (0x00 -> 0s) */
    case 1: return val * 60u;                 /* 1 minute */
    case 2: return val * 360u;                /* decihours (6 min) */
    case 7: return OGS_CIOT_TIMER_DEACTIVATED;/* deactivated (0xE0..0xFF) */
    default: return val * 60u;
    }
}

uint8_t ogs_ciot_encode_gprs_timer2_s(uint32_t seconds)
{
    if (seconds == OGS_CIOT_TIMER_DEACTIVATED)
        return 0xE0; /* deactivated */
    if (seconds == 0)
        return 0x00; /* unit 0 (2s), value 0 = 0 seconds active time */
    if (seconds <= 62)
        return (uint8_t)((0u << 5) | ((seconds + 1) / 2));
    if (seconds <= 31 * 60)
        return (uint8_t)((1u << 5) | ((seconds + 59) / 60));
    if (seconds <= 31 * 360)
        return (uint8_t)((2u << 5) | ((seconds + 359) / 360));
    return (uint8_t)((2u << 5) | 31u);
}

uint32_t ogs_ciot_decode_gprs_timer3_s(uint8_t ie_val)
{
    uint8_t unit = (ie_val >> 5) & 0x07;
    uint32_t val = ie_val & 0x1F;
    switch (unit) {
    case 0: return val * 600u;        /* 10 minutes */
    case 1: return val * 3600u;       /* 1 hour */
    case 2: return val * 36000u;      /* 10 hours */
    case 3: return val * 2u;          /* 2 seconds */
    case 4: return val * 30u;         /* 30 seconds */
    case 5: return val * 60u;         /* 1 minute */
    case 6: return val * 1152000u;    /* 320 hours */
    case 7: return 0u;                /* deactivated */
    default: return 0u;
    }
}

uint8_t ogs_ciot_encode_gprs_timer3_s(uint32_t seconds)
{
    if (seconds == 0 || seconds == OGS_CIOT_TIMER_DEACTIVATED)
        return 0xE0;
    if (seconds <= 62)
        return (uint8_t)((3u << 5) | ((seconds + 1) / 2));
    if (seconds <= 31 * 30)
        return (uint8_t)((4u << 5) | ((seconds + 29) / 30));
    if (seconds <= 31 * 60)
        return (uint8_t)((5u << 5) | ((seconds + 59) / 60));
    if (seconds <= 31 * 600)
        return (uint8_t)((0u << 5) | ((seconds + 599) / 600));
    if (seconds <= 31 * 3600)
        return (uint8_t)((1u << 5) | ((seconds + 3599) / 3600));
    if (seconds <= 31 * 36000)
        return (uint8_t)((2u << 5) | ((seconds + 35999) / 36000));
    if (seconds <= 31u * 1152000u)
        return (uint8_t)((6u << 5) | ((seconds + 1151999u) / 1152000u));
    return (uint8_t)((6u << 5) | 31u);
}

void ogs_ciot_negotiate_psm_edrx(
        const ogs_psm_edrx_cfg_t *cfg,
        bool req_t3324_present, uint8_t req_t3324_ie,
        bool req_t3412_ext_present, uint8_t req_t3412_ext_ie,
        bool req_edrx_present, uint8_t req_edrx_val,
        ogs_psm_edrx_grant_t *out_grant)
{
    if (!out_grant)
        return;
    memset(out_grant, 0, sizeof(*out_grant));
    if (!cfg)
        return;

    if (cfg->psm_enable && req_t3324_present) {
        uint32_t t3324 = ogs_ciot_decode_gprs_timer2_s(req_t3324_ie);
        if (t3324 == OGS_CIOT_TIMER_DEACTIVATED) {
            out_grant->psm_granted = false;
            out_grant->t3324_ie = 0xE0;
        } else {
            uint32_t max_act = cfg->psm_max_t3324_s ? cfg->psm_max_t3324_s : 60u;
            uint32_t t3412_ext = req_t3412_ext_present ?
                ogs_ciot_decode_gprs_timer3_s(req_t3412_ext_ie) : 3600u;
            uint32_t min_tau = cfg->psm_min_t3412_ext_s ?
                cfg->psm_min_t3412_ext_s : 600u;
            uint32_t max_tau = cfg->psm_max_t3412_ext_s ?
                cfg->psm_max_t3412_ext_s : 86400u;

            if (t3324 > max_act)
                t3324 = max_act;
            if (t3412_ext < min_tau)
                t3412_ext = min_tau;
            if (t3412_ext > max_tau)
                t3412_ext = max_tau;

            out_grant->psm_granted = true;
            out_grant->t3324_ie = ogs_ciot_encode_gprs_timer2_s(t3324);
            out_grant->t3324_s =
                ogs_ciot_decode_gprs_timer2_s(out_grant->t3324_ie);
            out_grant->t3412_ext_ie = ogs_ciot_encode_gprs_timer3_s(t3412_ext);
            out_grant->t3412_ext_s =
                ogs_ciot_decode_gprs_timer3_s(out_grant->t3412_ext_ie);
        }
    }

    if (cfg->edrx_enable && req_edrx_present) {
        uint8_t cyc = req_edrx_val & 0x0Fu;
        uint8_t ptw = (req_edrx_val >> 4) & 0x0Fu;
        uint8_t max_cyc = cfg->edrx_max_cycle_idx ? cfg->edrx_max_cycle_idx : 13u;
        uint8_t max_ptw = cfg->edrx_max_ptw_idx ? cfg->edrx_max_ptw_idx : 15u;

        if (cyc > max_cyc)
            cyc = max_cyc;
        if (ptw > max_ptw)
            ptw = max_ptw;

        out_grant->edrx_granted = true;
        out_grant->edrx_value = (uint8_t)((ptw << 4) | cyc);
    }
}
