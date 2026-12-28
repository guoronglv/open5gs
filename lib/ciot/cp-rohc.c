/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * Pure-C Port of TIENCHU iot-EPC Control-Plane RoHC (RFC 3095 Small-CID)
 * & 3GPP Serving PLMN / APN Rate Control.
 */

#include "ogs-ciot.h"

int __ogs_ciot_domain;

void ogs_ciot_init(void)
{
    if (__ogs_ciot_domain == 0)
        ogs_log_install_domain(&__ogs_ciot_domain, "ciot", ogs_core()->log.level);
}

void ogs_ciot_final(void)
{
}

uint8_t ogs_cp_rohc_crc8(const uint8_t *data, size_t len)
{
    uint8_t crc = 0xFF;
    size_t i;
    int b;

    for (i = 0; i < len; i++) {
        crc ^= data[i];
        for (b = 0; b < 8; b++) {
            if (crc & 0x01)
                crc = (uint8_t)((crc >> 1) ^ 0xE0);
            else
                crc = (uint8_t)(crc >> 1);
        }
    }
    return crc;
}

uint8_t ogs_cp_rohc_crc3(const uint8_t *data, size_t len)
{
    uint8_t crc = 0x07;
    size_t i;
    int b;

    for (i = 0; i < len; i++) {
        uint8_t byte = data[i];
        for (b = 0; b < 8; b++) {
            if ((crc ^ byte) & 0x01)
                crc = (uint8_t)(((crc >> 1) ^ 0x06) & 0x07);
            else
                crc = (uint8_t)((crc >> 1) & 0x07);
            byte >>= 1;
        }
    }
    return (uint8_t)(crc & 0x07);
}

uint16_t ogs_cp_rohc_ipv4_csum(const uint8_t *hdr20)
{
    uint32_t sum = 0;
    size_t i;

    for (i = 0; i < 20; i += 2) {
        if (i == 10)
            continue;
        sum += ((uint32_t)hdr20[i] << 8) | hdr20[i + 1];
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFu);
}

void ogs_cp_rohc_reset(ogs_cp_rohc_engine_t *eng)
{
    if (!eng)
        return;
    eng->next_evict_cid = 0;
    memset(eng->comp_ctx, 0, sizeof(eng->comp_ctx));
    memset(eng->decomp_ctx, 0, sizeof(eng->decomp_ctx));
}

void ogs_cp_rohc_configure(
        ogs_cp_rohc_engine_t *eng, uint8_t negotiated_profiles, uint16_t max_cid)
{
    if (!eng)
        return;
    eng->profiles = (uint8_t)(negotiated_profiles & OGS_ROHC_SUPPORTED_MASK);
    eng->max_cid = (max_cid > OGS_ROHC_MAX_SMALL_CID) ?
        OGS_ROHC_MAX_SMALL_CID : max_cid;
    eng->enabled = (eng->profiles != 0);
    ogs_cp_rohc_reset(eng);
}

static bool profile_is_allowed(const ogs_cp_rohc_engine_t *eng, uint8_t profile)
{
    if (profile == OGS_ROHC_PROFILE_ID_UNCOMP)
        return true;
    if (profile == OGS_ROHC_PROFILE_ID_UDP)
        return (eng->profiles &
                (OGS_ROHC_PROFILE_BIT_0x0002 | OGS_ROHC_PROFILE_BIT_0x0102)) != 0;
    if (profile == OGS_ROHC_PROFILE_ID_IP)
        return (eng->profiles &
                (OGS_ROHC_PROFILE_BIT_0x0004 | OGS_ROHC_PROFILE_BIT_0x0104)) != 0;
    return false;
}

static uint8_t select_profile(
        const ogs_cp_rohc_engine_t *eng, uint8_t l4_proto, size_t l4_len)
{
    if (l4_proto == IPPROTO_UDP && l4_len >= 8 &&
        (eng->profiles & (OGS_ROHC_PROFILE_BIT_0x0002 | OGS_ROHC_PROFILE_BIT_0x0102)))
        return OGS_ROHC_PROFILE_ID_UDP;
    if (eng->profiles & (OGS_ROHC_PROFILE_BIT_0x0004 | OGS_ROHC_PROFILE_BIT_0x0104))
        return OGS_ROHC_PROFILE_ID_IP;
    return OGS_ROHC_PROFILE_ID_UNCOMP;
}

static bool same_static_flow(
        const ogs_rohc_flow_ctx_t *a, const ogs_rohc_flow_ctx_t *b)
{
    if (!a->valid || a->profile_id != b->profile_id ||
        a->ip_version != b->ip_version || a->protocol != b->protocol)
        return false;
    if (a->ip_version == 4) {
        if (a->saddr4 != b->saddr4 || a->daddr4 != b->daddr4)
            return false;
    } else {
        if (memcmp(a->saddr6, b->saddr6, 16) != 0 ||
            memcmp(a->daddr6, b->daddr6, 16) != 0 ||
            a->flow_label != b->flow_label)
            return false;
    }
    if (a->profile_id == OGS_ROHC_PROFILE_ID_UDP &&
        (a->sport != b->sport || a->dport != b->dport))
        return false;
    return true;
}

static int find_or_alloc_comp_cid(
        ogs_cp_rohc_engine_t *eng, const ogs_rohc_flow_ctx_t *flow, bool *need_ir)
{
    uint16_t cid;
    int victim;

    for (cid = 0; cid <= eng->max_cid; cid++) {
        if (same_static_flow(&eng->comp_ctx[cid], flow)) {
            const ogs_rohc_flow_ctx_t *cur = &eng->comp_ctx[cid];
            *need_ir = (cur->tos_tc != flow->tos_tc ||
                        cur->ttl_hl != flow->ttl_hl ||
                        (cur->pkt_count % 16u) == 0u);
            return (int)cid;
        }
    }
    for (cid = 0; cid <= eng->max_cid; cid++) {
        if (!eng->comp_ctx[cid].valid) {
            *need_ir = true;
            return (int)cid;
        }
    }
    victim = (int)eng->next_evict_cid;
    eng->next_evict_cid = (uint8_t)((eng->next_evict_cid + 1) % (eng->max_cid + 1));
    *need_ir = true;
    return victim;
}

static size_t build_header_image(const ogs_rohc_flow_ctx_t *ctx, uint8_t hdr[48])
{
    size_t off = 0;
    memset(hdr, 0, 48);

    if (ctx->ip_version == 4) {
        hdr[0] = 0x45;
        hdr[1] = ctx->tos_tc;
        hdr[4] = (uint8_t)(ctx->ip_id >> 8);
        hdr[5] = (uint8_t)(ctx->ip_id & 0xFF);
        hdr[6] = 0x40; /* DF */
        hdr[8] = ctx->ttl_hl;
        hdr[9] = ctx->protocol;
        memcpy(&hdr[12], &ctx->saddr4, 4);
        memcpy(&hdr[16], &ctx->daddr4, 4);
        off = 20;
    } else {
        hdr[0] = (uint8_t)(0x60 | ((ctx->tos_tc >> 4) & 0x0F));
        hdr[1] = (uint8_t)(((ctx->tos_tc & 0x0F) << 4) |
                           ((ctx->flow_label >> 16) & 0x0F));
        hdr[2] = (uint8_t)((ctx->flow_label >> 8) & 0xFF);
        hdr[3] = (uint8_t)(ctx->flow_label & 0xFF);
        hdr[6] = ctx->protocol;
        hdr[7] = ctx->ttl_hl;
        memcpy(&hdr[8], ctx->saddr6, 16);
        memcpy(&hdr[24], ctx->daddr6, 16);
        off = 40;
    }
    if (ctx->profile_id == OGS_ROHC_PROFILE_ID_UDP) {
        hdr[off + 0] = (uint8_t)(ctx->sport >> 8);
        hdr[off + 1] = (uint8_t)(ctx->sport & 0xFF);
        hdr[off + 2] = (uint8_t)(ctx->dport >> 8);
        hdr[off + 3] = (uint8_t)(ctx->dport & 0xFF);
        off += 8;
    }
    return off;
}

static bool emit_uncompressed_ir(
        ogs_cp_rohc_engine_t *eng,
        const uint8_t *in, size_t in_len,
        uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (out_cap < 3 + in_len)
        return false;
    out[0] = 0xFC;
    out[1] = OGS_ROHC_PROFILE_ID_UNCOMP;
    out[2] = 0x00;
    out[2] = ogs_cp_rohc_crc8(out, 3);
    memcpy(out + 3, in, in_len);
    *out_len = 3 + in_len;
    eng->compressed_pkts++;
    return true;
}

bool ogs_cp_rohc_compress(
        ogs_cp_rohc_engine_t *eng,
        const uint8_t *in, size_t in_len,
        uint8_t *out, size_t out_cap, size_t *out_len)
{
    uint8_t ver;
    ogs_rohc_flow_ctx_t flow;
    size_t l3_hdr_len = 0, l4_avail, payload_offset, payload_len, w = 0;
    size_t cid_bytes, needed;
    uint16_t udp_csum = 0;
    bool need_ir = true;
    int cid;
    ogs_rohc_flow_ctx_t *ctx;

    if (!eng || !in || in_len == 0 || !out || !out_len)
        return false;

    if (!eng->enabled || in_len < 20) {
        if (out_cap < in_len)
            return false;
        memcpy(out, in, in_len);
        *out_len = in_len;
        return true;
    }

    if (out_cap < 4)
        return false;

    memset(&flow, 0, sizeof(flow));
    flow.valid = true;
    ver = in[0] >> 4;

    if (ver == 4) {
        uint8_t ihl = (uint8_t)((in[0] & 0x0F) * 4);
        uint16_t tot_len = (uint16_t)((in[2] << 8) | in[3]);
        uint16_t frag = (uint16_t)((in[6] << 8) | in[7]);
        /* The compact profile reconstructs DF=1. Preserve other flags
         * and fragment offsets using the uncompressed profile. */
        if (ihl != 20 || tot_len != in_len || frag != 0x4000u) {
            return emit_uncompressed_ir(eng, in, in_len, out, out_cap, out_len);
        }
        flow.ip_version = 4;
        flow.tos_tc = in[1];
        flow.ip_id = (uint16_t)((in[4] << 8) | in[5]);
        flow.ttl_hl = in[8];
        flow.protocol = in[9];
        memcpy(&flow.saddr4, &in[12], 4);
        memcpy(&flow.daddr4, &in[16], 4);
        l3_hdr_len = 20;
    } else if (ver == 6) {
        uint16_t plen;
        if (in_len < 40) {
            return emit_uncompressed_ir(eng, in, in_len, out, out_cap, out_len);
        }
        plen = (uint16_t)((in[4] << 8) | in[5]);
        if ((size_t)(40 + plen) != in_len) {
            return emit_uncompressed_ir(eng, in, in_len, out, out_cap, out_len);
        }
        flow.ip_version = 6;
        flow.tos_tc = (uint8_t)(((in[0] & 0x0F) << 4) | ((in[1] >> 4) & 0x0F));
        flow.flow_label = (((uint32_t)(in[1] & 0x0F) << 16) |
                           ((uint32_t)in[2] << 8) | in[3]);
        flow.protocol = in[6];
        flow.ttl_hl = in[7];
        memcpy(flow.saddr6, &in[8], 16);
        memcpy(flow.daddr6, &in[24], 16);
        l3_hdr_len = 40;
    } else {
        return emit_uncompressed_ir(eng, in, in_len, out, out_cap, out_len);
    }

    l4_avail = in_len - l3_hdr_len;
    flow.profile_id = select_profile(eng, flow.protocol, l4_avail);
    if (flow.profile_id == OGS_ROHC_PROFILE_ID_UNCOMP)
        return emit_uncompressed_ir(eng, in, in_len, out, out_cap, out_len);

    payload_offset = l3_hdr_len;
    if (flow.profile_id == OGS_ROHC_PROFILE_ID_UDP) {
        const uint8_t *udp = in + l3_hdr_len;
        uint16_t ulen = (uint16_t)((udp[4] << 8) | udp[5]);
        if (ulen != l4_avail) {
            if (eng->profiles & (OGS_ROHC_PROFILE_BIT_0x0004 | OGS_ROHC_PROFILE_BIT_0x0104))
                flow.profile_id = OGS_ROHC_PROFILE_ID_IP;
            else
                return emit_uncompressed_ir(eng, in, in_len, out, out_cap, out_len);
        } else {
            flow.sport = (uint16_t)((udp[0] << 8) | udp[1]);
            flow.dport = (uint16_t)((udp[2] << 8) | udp[3]);
            udp_csum = (uint16_t)((udp[6] << 8) | udp[7]);
            payload_offset = l3_hdr_len + 8;
        }
    }

    payload_len = in_len - payload_offset;
    cid = find_or_alloc_comp_cid(eng, &flow, &need_ir);
    ctx = &eng->comp_ctx[cid];
    cid_bytes = (cid > 0) ? 1u : 0u;

    if (need_ir) {
        uint16_t next_sn;
        size_t crc_idx;

        needed = cid_bytes + 3u +
                 (flow.ip_version == 4 ? 10u : 36u) +
                 (flow.profile_id == OGS_ROHC_PROFILE_ID_UDP ? 4u : 0u) +
                 4u +
                 (flow.ip_version == 4 ? 2u : 0u) +
                 (flow.profile_id == OGS_ROHC_PROFILE_ID_UDP ? 2u : 0u) +
                 payload_len;
        if (out_cap < needed)
            return false;

        if (cid > 0)
            out[w++] = (uint8_t)(0xE0 | (cid & 0x0F));

        next_sn = (ctx->valid && same_static_flow(ctx, &flow)) ?
            (uint16_t)(ctx->sn + 1) : 1;
        crc_idx = w + 2;

        *ctx = flow;
        ctx->sn = next_sn;
        ctx->pkt_count = 1;

        out[w++] = 0xFD;
        out[w++] = ctx->profile_id;
        out[w++] = 0x00;

        if (ctx->ip_version == 4) {
            out[w++] = 0x40;
            out[w++] = ctx->protocol;
            memcpy(&out[w], &ctx->saddr4, 4); w += 4;
            memcpy(&out[w], &ctx->daddr4, 4); w += 4;
        } else {
            out[w++] = (uint8_t)(0x60 | ((ctx->flow_label >> 16) & 0x0F));
            out[w++] = (uint8_t)((ctx->flow_label >> 8) & 0xFF);
            out[w++] = (uint8_t)(ctx->flow_label & 0xFF);
            out[w++] = ctx->protocol;
            memcpy(&out[w], ctx->saddr6, 16); w += 16;
            memcpy(&out[w], ctx->daddr6, 16); w += 16;
        }
        if (ctx->profile_id == OGS_ROHC_PROFILE_ID_UDP) {
            out[w++] = (uint8_t)(ctx->sport >> 8);
            out[w++] = (uint8_t)(ctx->sport & 0xFF);
            out[w++] = (uint8_t)(ctx->dport >> 8);
            out[w++] = (uint8_t)(ctx->dport & 0xFF);
        }

        out[w++] = ctx->tos_tc;
        out[w++] = ctx->ttl_hl;
        if (ctx->ip_version == 4) {
            out[w++] = (uint8_t)(ctx->ip_id >> 8);
            out[w++] = (uint8_t)(ctx->ip_id & 0xFF);
        }
        out[w++] = (uint8_t)(ctx->sn >> 8);
        out[w++] = (uint8_t)(ctx->sn & 0xFF);
        if (ctx->profile_id == OGS_ROHC_PROFILE_ID_UDP) {
            out[w++] = (uint8_t)(udp_csum >> 8);
            out[w++] = (uint8_t)(udp_csum & 0xFF);
        }

        out[crc_idx] = ogs_cp_rohc_crc8(out, w);
    } else {
        uint16_t new_sn = (uint16_t)(ctx->sn + 1);
        uint16_t exp_ip_id = (uint16_t)(ctx->ip_id + 1);
        bool seq_ip_id = (ctx->ip_version == 6) || (flow.ip_id == exp_ip_id);
        uint8_t hdr_img[48];
        size_t hdr_len;
        uint8_t crc3;

        needed = cid_bytes + (seq_ip_id ? 1u : 4u) +
                 (ctx->profile_id == OGS_ROHC_PROFILE_ID_UDP ? 2u : 0u) +
                 payload_len;
        if (out_cap < needed)
            return false;

        if (cid > 0)
            out[w++] = (uint8_t)(0xE0 | (cid & 0x0F));

        ctx->sn = new_sn;
        ctx->ip_id = flow.ip_id;
        ctx->pkt_count++;

        hdr_len = build_header_image(ctx, hdr_img);
        crc3 = ogs_cp_rohc_crc3(hdr_img, hdr_len);

        if (seq_ip_id) {
            out[w++] = (uint8_t)(((ctx->sn & 0x0F) << 3) | (crc3 & 0x07));
        } else {
            out[w++] = (uint8_t)(0xC0 | ((ctx->sn >> 3) & 0x03));
            out[w++] = (uint8_t)(((ctx->sn & 0x07) << 5) | (crc3 & 0x07));
            out[w++] = (uint8_t)(ctx->ip_id >> 8);
            out[w++] = (uint8_t)(ctx->ip_id & 0xFF);
        }
        if (ctx->profile_id == OGS_ROHC_PROFILE_ID_UDP) {
            out[w++] = (uint8_t)(udp_csum >> 8);
            out[w++] = (uint8_t)(udp_csum & 0xFF);
        }
    }

    memcpy(out + w, in + payload_offset, payload_len);
    *out_len = w + payload_len;
    eng->compressed_pkts++;
    return true;
}

bool ogs_cp_rohc_decompress(
        ogs_cp_rohc_engine_t *eng,
        const uint8_t *in, size_t in_len,
        uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t pos = 0, cur, payload_len, l4_total, hdr_len;
    uint8_t cid = 0, b0, rx_crc3;
    uint16_t udp_csum = 0;
    ogs_rohc_flow_ctx_t *ctx, candidate;
    uint8_t hdr_img[48];

    if (!eng || !in || in_len == 0 || !out || !out_len)
        return false;

    if (!eng->enabled) {
        if (out_cap < in_len)
            return false;
        memcpy(out, in, in_len);
        *out_len = in_len;
        return true;
    }

    if ((in[pos] & 0xF0) == 0xE0) {
        cid = (uint8_t)(in[pos] & 0x0F);
        if (cid == 0 || cid > eng->max_cid || in_len < 2)
            return false;
        pos++;
    }

    b0 = in[pos];

    /* IR packet: 0xFC or 0xFD */
    if ((b0 & 0xFE) == 0xFC) {
        bool has_dyn = (b0 & 0x01) != 0;
        uint8_t profile, rx_crc, vbyte;
        ogs_rohc_flow_ctx_t ir_ctx;
        size_t dyn_needed;
        uint8_t crc_buf[128];

        if (in_len - pos < 3)
            return false;
        profile = in[pos + 1];
        rx_crc = in[pos + 2];

        if (profile == OGS_ROHC_PROFILE_ID_UNCOMP) {
            uint8_t hdr_tmp[4] = {0};
            size_t ir_hdr_len = pos + 3;
            memcpy(hdr_tmp, in, ir_hdr_len);
            hdr_tmp[pos + 2] = 0;
            if (ogs_cp_rohc_crc8(hdr_tmp, ir_hdr_len) != rx_crc)
                return false;
            if (out_cap < in_len - ir_hdr_len)
                return false;
            memcpy(out, in + ir_hdr_len, in_len - ir_hdr_len);
            *out_len = in_len - ir_hdr_len;
            eng->decompressed_pkts++;
            return true;
        }

        if ((profile != OGS_ROHC_PROFILE_ID_UDP &&
             profile != OGS_ROHC_PROFILE_ID_IP) ||
            !profile_is_allowed(eng, profile) ||
            !has_dyn || in_len - pos < 4)
            return false;

        cur = pos + 3;
        memset(&ir_ctx, 0, sizeof(ir_ctx));
        ir_ctx.valid = true;
        ir_ctx.profile_id = profile;
        vbyte = in[cur++];
        ir_ctx.ip_version = (uint8_t)(vbyte >> 4);

        if (ir_ctx.ip_version == 4) {
            if (in_len - cur < 9)
                return false;
            ir_ctx.protocol = in[cur++];
            memcpy(&ir_ctx.saddr4, &in[cur], 4); cur += 4;
            memcpy(&ir_ctx.daddr4, &in[cur], 4); cur += 4;
        } else if (ir_ctx.ip_version == 6) {
            if (in_len - cur < 35)
                return false;
            ir_ctx.flow_label = (((uint32_t)(vbyte & 0x0F) << 16) |
                                 ((uint32_t)in[cur] << 8) | in[cur + 1]);
            cur += 2;
            ir_ctx.protocol = in[cur++];
            memcpy(ir_ctx.saddr6, &in[cur], 16); cur += 16;
            memcpy(ir_ctx.daddr6, &in[cur], 16); cur += 16;
        } else {
            return false;
        }

        if (profile == OGS_ROHC_PROFILE_ID_UDP) {
            if (in_len - cur < 4)
                return false;
            ir_ctx.sport = (uint16_t)((in[cur] << 8) | in[cur + 1]);
            ir_ctx.dport = (uint16_t)((in[cur + 2] << 8) | in[cur + 3]);
            cur += 4;
        }

        dyn_needed = 2 + (ir_ctx.ip_version == 4 ? 2 : 0) + 2 +
                     (profile == OGS_ROHC_PROFILE_ID_UDP ? 2 : 0);
        if (in_len - cur < dyn_needed || cur + dyn_needed > sizeof(crc_buf))
            return false;

        ir_ctx.tos_tc = in[cur++];
        ir_ctx.ttl_hl = in[cur++];
        if (ir_ctx.ip_version == 4) {
            ir_ctx.ip_id = (uint16_t)((in[cur] << 8) | in[cur + 1]);
            cur += 2;
        }
        ir_ctx.sn = (uint16_t)((in[cur] << 8) | in[cur + 1]);
        cur += 2;
        if (profile == OGS_ROHC_PROFILE_ID_UDP) {
            udp_csum = (uint16_t)((in[cur] << 8) | in[cur + 1]);
            cur += 2;
        }

        memcpy(crc_buf, in, cur);
        crc_buf[pos + 2] = 0;
        if (ogs_cp_rohc_crc8(crc_buf, cur) != rx_crc)
            return false;

        payload_len = in_len - cur;
        l4_total = payload_len + (profile == OGS_ROHC_PROFILE_ID_UDP ? 8 : 0);
        if (ir_ctx.ip_version == 4) {
            if (20u + l4_total > 65535u)
                return false;
        } else {
            if (l4_total > 65535u)
                return false;
        }
        hdr_len = build_header_image(&ir_ctx, hdr_img);
        if (out_cap < hdr_len + payload_len)
            return false;

        eng->decomp_ctx[cid] = ir_ctx;
        memcpy(out, hdr_img, hdr_len);
        if (ir_ctx.ip_version == 4) {
            uint16_t tot_len = (uint16_t)(20 + l4_total);
            uint16_t ip_csum;
            out[2] = (uint8_t)(tot_len >> 8);
            out[3] = (uint8_t)(tot_len & 0xFF);
            ip_csum = ogs_cp_rohc_ipv4_csum(out);
            out[10] = (uint8_t)(ip_csum >> 8);
            out[11] = (uint8_t)(ip_csum & 0xFF);
        } else {
            uint16_t plen = (uint16_t)l4_total;
            out[4] = (uint8_t)(plen >> 8);
            out[5] = (uint8_t)(plen & 0xFF);
        }
        if (profile == OGS_ROHC_PROFILE_ID_UDP) {
            size_t uoff = (ir_ctx.ip_version == 4) ? 20 : 40;
            out[uoff + 4] = (uint8_t)(l4_total >> 8);
            out[uoff + 5] = (uint8_t)(l4_total & 0xFF);
            out[uoff + 6] = (uint8_t)(udp_csum >> 8);
            out[uoff + 7] = (uint8_t)(udp_csum & 0xFF);
        }
        memcpy(out + hdr_len, in + cur, payload_len);
        *out_len = hdr_len + payload_len;
        eng->decompressed_pkts++;
        return true;
    }

    if (cid == 0 && !eng->decomp_ctx[0].valid) {
        uint8_t ver = b0 >> 4;
        if (ver == 4 && in_len >= 20 &&
            (size_t)((in[2] << 8) | in[3]) == in_len && out_cap >= in_len) {
            memcpy(out, in, in_len);
            *out_len = in_len;
            return true;
        }
        if (ver == 6 && in_len >= 40 &&
            (size_t)(40 + ((in[4] << 8) | in[5])) == in_len && out_cap >= in_len) {
            memcpy(out, in, in_len);
            *out_len = in_len;
            return true;
        }
    }

    ctx = &eng->decomp_ctx[cid];
    if (!ctx->valid || !profile_is_allowed(eng, ctx->profile_id))
        return false;

    candidate = *ctx;
    cur = pos;

    if ((b0 & 0x80) == 0x00) {
        uint8_t sn_lsb = (uint8_t)((b0 >> 3) & 0x0F);
        uint16_t base_sn = (uint16_t)((ctx->sn & 0xFFF0u) | sn_lsb);
        uint16_t delta;
        rx_crc3 = (uint8_t)(b0 & 0x07);
        if (base_sn <= ctx->sn)
            base_sn = (uint16_t)(base_sn + 16u);
        delta = (uint16_t)(base_sn - ctx->sn);
        candidate.sn = base_sn;
        if (candidate.ip_version == 4)
            candidate.ip_id = (uint16_t)(ctx->ip_id + delta);
        cur++;
    } else if ((b0 & 0xE0) == 0xC0) {
        uint8_t sn_lsb;
        uint16_t base_sn;
        if (in_len - cur < 4)
            return false;
        sn_lsb = (uint8_t)(((b0 & 0x03) << 3) | ((in[cur + 1] >> 5) & 0x07));
        rx_crc3 = (uint8_t)(in[cur + 1] & 0x07);
        base_sn = (uint16_t)((ctx->sn & 0xFFE0u) | sn_lsb);
        if (base_sn <= ctx->sn)
            base_sn = (uint16_t)(base_sn + 32u);
        candidate.sn = base_sn;
        candidate.ip_id = (uint16_t)((in[cur + 2] << 8) | in[cur + 3]);
        cur += 4;
    } else {
        return false;
    }

    hdr_len = build_header_image(&candidate, hdr_img);
    if (ogs_cp_rohc_crc3(hdr_img, hdr_len) != rx_crc3)
        return false;

    if (candidate.profile_id == OGS_ROHC_PROFILE_ID_UDP) {
        if (in_len - cur < 2)
            return false;
        udp_csum = (uint16_t)((in[cur] << 8) | in[cur + 1]);
        cur += 2;
    }

    payload_len = in_len - cur;
    l4_total = payload_len + (candidate.profile_id == OGS_ROHC_PROFILE_ID_UDP ? 8 : 0);
    if (candidate.ip_version == 4) {
        if (20u + l4_total > 65535u)
            return false;
    } else {
        if (l4_total > 65535u)
            return false;
    }
    if (out_cap < hdr_len + payload_len)
        return false;

    *ctx = candidate;
    memcpy(out, hdr_img, hdr_len);
    if (ctx->ip_version == 4) {
        uint16_t tot_len = (uint16_t)(20 + l4_total);
        uint16_t ip_csum;
        out[2] = (uint8_t)(tot_len >> 8);
        out[3] = (uint8_t)(tot_len & 0xFF);
        ip_csum = ogs_cp_rohc_ipv4_csum(out);
        out[10] = (uint8_t)(ip_csum >> 8);
        out[11] = (uint8_t)(ip_csum & 0xFF);
    } else {
        uint16_t plen = (uint16_t)l4_total;
        out[4] = (uint8_t)(plen >> 8);
        out[5] = (uint8_t)(plen & 0xFF);
    }
    if (ctx->profile_id == OGS_ROHC_PROFILE_ID_UDP) {
        size_t uoff = (ctx->ip_version == 4) ? 20 : 40;
        out[uoff + 4] = (uint8_t)(l4_total >> 8);
        out[uoff + 5] = (uint8_t)(l4_total & 0xFF);
        out[uoff + 6] = (uint8_t)(udp_csum >> 8);
        out[uoff + 7] = (uint8_t)(udp_csum & 0xFF);
    }
    memcpy(out + hdr_len, in + cur, payload_len);
    *out_len = hdr_len + payload_len;
    eng->decompressed_pkts++;
    return true;
}

void ogs_ciot_rate_limiter_configure(
        ogs_ciot_rate_limiter_t *rl, uint32_t max_pkts, uint32_t window_sec)
{
    if (!rl)
        return;
    rl->max_pkts = max_pkts;
    rl->window_sec = window_sec ? window_sec : 60;
    rl->window_start_sec = 0;
    rl->started = false;
    rl->used_pkts = 0;
    rl->dropped_pkts = 0;
}

bool ogs_ciot_rate_limiter_allow_at(
        ogs_ciot_rate_limiter_t *rl, uint64_t now_sec)
{
    if (!rl || rl->max_pkts == 0 || rl->window_sec == 0)
        return true;
    if (!rl->started || now_sec >= rl->window_start_sec + rl->window_sec) {
        rl->started = true;
        rl->window_start_sec = now_sec;
        rl->used_pkts = 0;
    }
    if (rl->used_pkts >= rl->max_pkts) {
        rl->dropped_pkts++;
        return false;
    }
    rl->used_pkts++;
    return true;
}

bool ogs_ciot_rate_limiter_allow(ogs_ciot_rate_limiter_t *rl)
{
    uint64_t now_sec = (uint64_t)ogs_time_sec(ogs_get_monotonic_time());
    return ogs_ciot_rate_limiter_allow_at(rl, now_sec);
}

void ogs_ciot_encode_apn_rate_control_pco(
        uint32_t max_pkts, uint32_t window_sec, bool aer_allowed,
        uint8_t out4[4])
{
    uint8_t time_unit = 3; /* minute */
    uint64_t scaled = (uint64_t)max_pkts;

    if (!out4)
        return;

    if (window_sec >= 604800u && (window_sec % 604800u) == 0) {
        time_unit = 6;
        scaled = (uint64_t)max_pkts / (window_sec / 604800u);
    } else if (window_sec >= 86400u && (window_sec % 86400u) == 0) {
        time_unit = 5;
        scaled = (uint64_t)max_pkts / (window_sec / 86400u);
    } else if (window_sec >= 3600u && (window_sec % 3600u) == 0) {
        time_unit = 4;
        scaled = (uint64_t)max_pkts / (window_sec / 3600u);
    } else if (window_sec > 60u) {
        scaled = ((uint64_t)max_pkts * 60ULL) / (uint64_t)window_sec;
    } else if (window_sec > 0u && window_sec < 60u) {
        uint64_t mult = (uint64_t)((60u + window_sec - 1u) / window_sec);
        scaled = (uint64_t)max_pkts * mult;
    }
    if (scaled == 0)
        scaled = 1;
    if (scaled > 0xFFFFFFULL)
        scaled = 0xFFFFFFULL;

    out4[0] = (uint8_t)((aer_allowed ? 0x08 : 0x00) | (time_unit & 0x07));
    out4[1] = (uint8_t)((scaled >> 16) & 0xFF);
    out4[2] = (uint8_t)((scaled >> 8) & 0xFF);
    out4[3] = (uint8_t)(scaled & 0xFF);
}
