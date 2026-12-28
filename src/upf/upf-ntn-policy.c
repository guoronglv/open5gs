/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * UPF Multi-APN L3 Isolation, Intra-APN UE Isolation, and AMBR Token-Bucket
 * Policer for Spaceborne (LEO) & Ground Gateway Deployments.
 */

#include "context.h"
#include "upf-ntn-policy.h"

#include <stdlib.h>
#include <string.h>

static upf_ntn_counters_t g_upf_ntn_counters;

static uint64_t upf_mono_ms(void)
{
    return (uint64_t)(ogs_get_monotonic_time() / 1000LL);
}

void upf_ntn_cfg_init(upf_ntn_cfg_t *cfg)
{
    if (!cfg)
        return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->inter_apn_isolation = true;
    cfg->default_ue_isolation = false;

    /* Isolate IoT APNs by default while keeping 'ims' peer media open */
    ogs_cpystrn(cfg->isolated_apns[0], "iot", sizeof(cfg->isolated_apns[0]));
    ogs_cpystrn(cfg->isolated_apns[1], "iot.meter", sizeof(cfg->isolated_apns[1]));
    ogs_cpystrn(cfg->isolated_apns[2], "nidd", sizeof(cfg->isolated_apns[2]));
    cfg->num_isolated_apns = 3;
}

int upf_ntn_parse_yaml(ogs_yaml_iter_t *iter, upf_ntn_cfg_t *cfg)
{
    if (!iter || !cfg)
        return OGS_ERROR;

    while (ogs_yaml_iter_next(iter)) {
        const char *k = ogs_yaml_iter_key(iter);
        if (!k)
            continue;
        if (!strcmp(k, "inter_apn_isolation")) {
            int b = ogs_yaml_iter_bool(iter);
            if (b != OGS_ERROR)
                cfg->inter_apn_isolation = (b != 0);
        } else if (!strcmp(k, "default_ue_isolation")) {
            int b = ogs_yaml_iter_bool(iter);
            if (b != OGS_ERROR)
                cfg->default_ue_isolation = (b != 0);
        } else if (!strcmp(k, "isolated_apns")) {
            ogs_yaml_iter_t seq_iter;
            cfg->num_isolated_apns = 0;
            if (ogs_yaml_iter_recurse_values(iter, &seq_iter) == OGS_OK) {
                do {
                    const char *v;
                    if (ogs_yaml_iter_type(&seq_iter) == YAML_SEQUENCE_NODE) {
                        if (!ogs_yaml_iter_next(&seq_iter))
                            break;
                    }
                    v = ogs_yaml_iter_value(&seq_iter);
                    if (v && v[0] &&
                        cfg->num_isolated_apns < UPF_NTN_MAX_ISOLATED_APNS) {
                        ogs_cpystrn(cfg->isolated_apns[cfg->num_isolated_apns],
                                v,
                                sizeof(cfg->isolated_apns[0]));
                        cfg->num_isolated_apns++;
                    }
                } while (ogs_yaml_iter_type(&seq_iter) == YAML_SEQUENCE_NODE);
            }
        }
    }
    return OGS_OK;
}

bool upf_ntn_apn_isolates_ues(
        const upf_ntn_cfg_t *cfg, const char *apn_dnn)
{
    int i;
    if (!cfg)
        return false;
    if (apn_dnn && apn_dnn[0]) {
        /* IMS VoLTE/VoNR APN never isolates intra-APN RTP unless explicitly listed */
        for (i = 0; i < cfg->num_isolated_apns; i++) {
            if (ogs_strcasecmp(cfg->isolated_apns[i], apn_dnn) == 0)
                return true;
        }
        if (ogs_strcasecmp(apn_dnn, "ims") == 0)
            return false;
    }
    return cfg->default_ue_isolation;
}

void upf_ntn_configure_bucket(
        upf_ntn_ambr_bucket_t *b, uint64_t ul_bps, uint64_t dl_bps)
{
    upf_ntn_bucket_init_at(b, ul_bps, dl_bps, upf_mono_ms());
}

void upf_ntn_refresh_sess_ambr(upf_sess_t *sess)
{
    ogs_pfcp_qer_t *qer = NULL;
    uint64_t max_ul_bps = 0;
    uint64_t max_dl_bps = 0;

    if (!sess)
        return;

    ogs_list_for_each(&sess->pfcp.qer_list, qer) {
        /* Dedicated GBR flow MBR is not the non-GBR session AMBR. */
        if (qer->gbr.uplink || qer->gbr.downlink)
            continue;
        if (qer->mbr.uplink > max_ul_bps)
            max_ul_bps = qer->mbr.uplink;
        if (qer->mbr.downlink > max_dl_bps)
            max_dl_bps = qer->mbr.downlink;
    }

    /* PFCP decoder already converted the wire kbit/s to bit/s. */
    upf_ntn_configure_bucket(&sess->ntn_ambr, max_ul_bps, max_dl_bps);
}

bool upf_ntn_police_bucket(
        upf_ntn_ambr_bucket_t *b, uint32_t pkt_bytes, bool is_uplink,
        upf_ntn_counters_t *counters)
{
    return upf_ntn_bucket_take_at(b, pkt_bytes, is_uplink, counters,
            upf_mono_ms());
}

bool upf_ntn_police_sess(
        upf_sess_t *sess, uint32_t pkt_bytes, bool is_uplink)
{
    if (!sess)
        return true;
    return upf_ntn_police_bucket(
            &sess->ntn_ambr, pkt_bytes, is_uplink, &g_upf_ntn_counters);
}

static bool same_apn_name(const char *a, const char *b)
{
    if (!a || !a[0])
        a = "default";
    if (!b || !b[0])
        b = "default";
    return ogs_strcasecmp(a, b) == 0;
}

static const char *find_subnet_dnn_v4(uint32_t dst_addr_net, bool *out_is_gw)
{
    ogs_pfcp_subnet_t *subnet = NULL;
    if (out_is_gw)
        *out_is_gw = false;
    ogs_list_for_each(&ogs_pfcp_self()->subnet_list, subnet) {
        if (subnet->family == AF_INET && subnet->dnn[0]) {
            if (dst_addr_net == subnet->gw.sub[0]) {
                if (out_is_gw)
                    *out_is_gw = true;
                return subnet->dnn;
            }
            if ((dst_addr_net & subnet->sub.mask[0]) == subnet->sub.sub[0])
                return subnet->dnn;
        }
    }
    return NULL;
}

static const char *find_subnet_dnn_v6(const uint32_t dst6[4], bool *out_is_gw)
{
    ogs_pfcp_subnet_t *subnet = NULL;
    if (out_is_gw)
        *out_is_gw = false;
    ogs_list_for_each(&ogs_pfcp_self()->subnet_list, subnet) {
        if (subnet->family == AF_INET6 && subnet->dnn[0]) {
            if (memcmp(dst6, subnet->gw.sub, 16) == 0) {
                if (out_is_gw)
                    *out_is_gw = true;
                return subnet->dnn;
            }
            if ((dst6[0] & subnet->sub.mask[0]) == subnet->sub.sub[0] &&
                (dst6[1] & subnet->sub.mask[1]) == subnet->sub.sub[1] &&
                (dst6[2] & subnet->sub.mask[2]) == subnet->sub.sub[2] &&
                (dst6[3] & subnet->sub.mask[3]) == subnet->sub.sub[3]) {
                return subnet->dnn;
            }
        }
    }
    return NULL;
}

bool upf_ntn_should_drop_ul_isolation(
        upf_sess_t *src_sess,
        const uint8_t *ip_pkt, uint32_t ip_len,
        upf_sess_t **out_same_apn_dst_sess)
{
    const upf_ntn_cfg_t *cfg = &upf_self()->ntn_cfg;
    uint8_t ip_v;
    upf_sess_t *dst_sess = NULL;
    const char *dst_apn = NULL;
    bool dst_is_subnet_gw = false;

    if (out_same_apn_dst_sess)
        *out_same_apn_dst_sess = NULL;
    if (!src_sess || !ip_pkt || ip_len < 20)
        return false;

    ip_v = ip_pkt[0] >> 4;
    if (ip_v == 4) {
        uint32_t dst_v4;
        memcpy(&dst_v4, ip_pkt + 16, 4);
        dst_sess = upf_sess_find_by_ipv4(dst_v4);
        if (dst_sess)
            dst_apn = dst_sess->apn_dnn;
        else
            dst_apn = find_subnet_dnn_v4(dst_v4, &dst_is_subnet_gw);
    } else if (ip_v == 6 && ip_len >= 40) {
        uint32_t dst6[4];
        memcpy(dst6, ip_pkt + 24, 16);
        dst_sess = upf_sess_find_by_ipv6(dst6);
        if (dst_sess)
            dst_apn = dst_sess->apn_dnn;
        else
            dst_apn = find_subnet_dnn_v6(dst6, &dst_is_subnet_gw);
    } else {
        return false;
    }

    if (dst_sess == src_sess)
        return false;

    /* Allow packets to the UE's own APN gateway IP, even on isolated APNs */
    if (!dst_sess && dst_apn && dst_is_subnet_gw &&
        same_apn_name(src_sess->apn_dnn, dst_apn))
        return false;

    /* 1. Inter-APN Isolation: block cross-APN UE/subnet/gateway packets */
    if (cfg->inter_apn_isolation && dst_apn &&
        !same_apn_name(src_sess->apn_dnn, dst_apn)) {
        g_upf_ntn_counters.apn_isolation_dropped++;
        return true;
    }

    /* 2. Intra-APN UE-to-UE Isolation */
    if (dst_apn && same_apn_name(src_sess->apn_dnn, dst_apn)) {
        if (upf_ntn_apn_isolates_ues(cfg, src_sess->apn_dnn) &&
            !dst_is_subnet_gw) {
            g_upf_ntn_counters.apn_isolation_dropped++;
            return true;
        }
        if (dst_sess && out_same_apn_dst_sess)
            *out_same_apn_dst_sess = dst_sess;
    }

    return false;
}

bool upf_ntn_should_drop_dl_isolation(
        upf_sess_t *dst_sess,
        const uint8_t *ip_pkt, uint32_t ip_len)
{
    const upf_ntn_cfg_t *cfg = &upf_self()->ntn_cfg;
    uint8_t ip_v;
    upf_sess_t *src_sess = NULL;

    if (!dst_sess || !ip_pkt || ip_len < 20)
        return false;

    ip_v = ip_pkt[0] >> 4;
    if (ip_v == 4) {
        uint32_t src_v4;
        memcpy(&src_v4, ip_pkt + 12, 4);
        src_sess = upf_sess_find_by_ipv4(src_v4);
    } else if (ip_v == 6 && ip_len >= 40) {
        uint32_t src6[4];
        memcpy(src6, ip_pkt + 8, 16);
        src_sess = upf_sess_find_by_ipv6(src6);
    }

    if (!src_sess || src_sess == dst_sess)
        return false;

    if (cfg->inter_apn_isolation &&
        !same_apn_name(src_sess->apn_dnn, dst_sess->apn_dnn)) {
        g_upf_ntn_counters.apn_isolation_dropped++;
        return true;
    }

    if (same_apn_name(src_sess->apn_dnn, dst_sess->apn_dnn) &&
        upf_ntn_apn_isolates_ues(cfg, dst_sess->apn_dnn)) {
        g_upf_ntn_counters.apn_isolation_dropped++;
        return true;
    }

    return false;
}

const upf_ntn_counters_t *upf_ntn_get_counters(void)
{
    return &g_upf_ntn_counters;
}
