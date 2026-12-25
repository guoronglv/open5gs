/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * UPF Native C Port of TIENCHU iot-EPC User-Plane Security & QoS Policies:
 *   1. Multi-APN Inter-APN L3 Isolation (blocks cross-APN UE/subnet traffic
 *      such as IoT <-> IMS or IoT <-> Internet before hairpin or TUN write)
 *   2. Per-APN Intra-APN UE-to-UE Isolation (isolate_ues per APN/DNN)
 *   3. Per-Session AMBR / MBR Token-Bucket Policing (UL & DL kbps)
 */

#ifndef UPF_NTN_POLICY_H
#define UPF_NTN_POLICY_H

#include "ogs-core.h"
#include "ogs-config.h"

#ifdef __cplusplus
extern "C" {
#endif

struct upf_sess_s;

#define UPF_NTN_MAX_ISOLATED_APNS 32

typedef struct upf_ntn_cfg_s {
    bool inter_apn_isolation;
    bool default_ue_isolation;
    int num_isolated_apns;
    char isolated_apns[UPF_NTN_MAX_ISOLATED_APNS][64];
} upf_ntn_cfg_t;

#include "ntn-bucket.h"

void upf_ntn_cfg_init(upf_ntn_cfg_t *cfg);
int upf_ntn_parse_yaml(ogs_yaml_iter_t *iter, upf_ntn_cfg_t *cfg);

bool upf_ntn_apn_isolates_ues(
        const upf_ntn_cfg_t *cfg, const char *apn_dnn);

/* Refresh per-session AMBR token bucket rates from installed PFCP QERs */
void upf_ntn_refresh_sess_ambr(struct upf_sess_s *sess);
void upf_ntn_configure_bucket(
        upf_ntn_ambr_bucket_t *b, uint64_t ul_bps, uint64_t dl_bps);

/* Returns true if packet is allowed, false if dropped by token bucket */
bool upf_ntn_police_bucket(
        upf_ntn_ambr_bucket_t *b, uint32_t pkt_bytes, bool is_uplink,
        upf_ntn_counters_t *counters);
bool upf_ntn_police_sess(
        struct upf_sess_s *sess, uint32_t pkt_bytes, bool is_uplink);

/*
 * Check whether an uplink IPv4/IPv6 packet from `src_sess` must be dropped
 * due to Inter-APN isolation or Intra-APN UE-to-UE isolation.
 * Also resolves `*out_same_apn_dst_sess` if destination is a reachable peer UE
 * on the same non-isolated APN (e.g. direct VoLTE/VoNR peer when allowed).
 */
bool upf_ntn_should_drop_ul_isolation(
        struct upf_sess_s *src_sess,
        const uint8_t *ip_pkt, uint32_t ip_len,
        struct upf_sess_s **out_same_apn_dst_sess);

/*
 * Check whether a downlink IPv4/IPv6 packet arriving from TUN towards
 * `dst_sess` originated from a UE IP belonging to a DIFFERENT isolated APN
 * (prevents Linux kernel IP routing bypass across TUN interfaces).
 */
bool upf_ntn_should_drop_dl_isolation(
        struct upf_sess_s *dst_sess,
        const uint8_t *ip_pkt, uint32_t ip_len);

const upf_ntn_counters_t *upf_ntn_get_counters(void);

#ifdef __cplusplus
}
#endif

#endif /* UPF_NTN_POLICY_H */
