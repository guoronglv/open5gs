/* Standalone checks for the same helpers used by MME, SMF and UPF. */
#include <stdio.h>
#include "../../lib/gtp/v2/rat.h"
#include "../../lib/ciot/access-tac.h"
#include "../../src/mme/ciot-uplink.h"
#include "../../src/upf/ntn-bucket.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s\n", __LINE__, #x); return 1; } } while (0)

int main(void)
{
    ogs_access_tacs_t tacs = {0};
    upf_ntn_ambr_bucket_t b = {0};
    upf_ntn_counters_t counters = {0};
    uint8_t ip[40] = {0x45, 0, 0, 20}, packet[48];
    uint8_t addr[4] = {10, 0, 1, 2}, prefix[8] = {0x20, 1};
    uint8_t header[] = {0x30, 0xff, 0, 20, 1, 2, 3, 4};
    unsigned i;

    CHECK(ogs_access_parse_orbit("invalid") == OGS_ACCESS_GROUND);
    CHECK(ogs_access_tacs_parse(&tacs, "301, 302,303", 0xffffff));
    CHECK(!ogs_access_tacs_match(&tacs, 1));
    CHECK(ogs_access_tacs_match(&tacs, 302));
    CHECK(ogs_access_orbit(true, &tacs, 1, false, "leo") == OGS_ACCESS_GROUND);
    CHECK(ogs_access_orbit(true, &tacs, 1, true, "leo") == OGS_ACCESS_LEO);
    CHECK(ogs_access_orbit(false, &tacs, 302, true, "leo") == OGS_ACCESS_GROUND);
    CHECK(ogs_access_orbit(true, &tacs, 302, false, "LEO") == OGS_ACCESS_LEO);
    CHECK(ogs_access_orbit(true, &tacs, 302, false, "meo") == OGS_ACCESS_MEO);
    CHECK(ogs_access_orbit(true, &tacs, 302, false, "geo") == OGS_ACCESS_GEO);
    CHECK(ogs_access_orbit(true, &tacs, 302, false, "othersat") == OGS_ACCESS_OTHER_SAT);
    CHECK(!ogs_access_tacs_parse(&tacs, "65536", 65535));
    CHECK(!ogs_access_tacs_parse(&tacs, "1,", 65535));
    CHECK(ogs_access_tacs_parse(&tacs, "*", 65535));
    CHECK(ogs_access_tacs_match(&tacs, 7));

    /* Identical TAC on two S1 associations, then an ambiguous shared eNB. */
    uint8_t candidates[] = {6, 8, 15};
    CHECK(ogs_gtp2_resolve_access(candidates, 1, 0, 0, 0) == 6);
    CHECK(ogs_gtp2_resolve_access(candidates + 1, 1, 0, 0, 0) == 8);
    CHECK(!ogs_gtp2_resolve_access(candidates, 2, 0, 0, 0));
    CHECK(ogs_gtp2_resolve_access(candidates, 2, 1, 0, 0) == 8);
    CHECK(ogs_gtp2_resolve_access(candidates, 2, 0, 1, 1) == 6);
    CHECK(!ogs_gtp2_resolve_access(candidates, 3, 1, 0, 0));
    CHECK(!ogs_gtp2_resolve_access(candidates, 1, 1, 1, 0));
    CHECK(!ogs_gtp2_resolve_access(candidates, 0, 1, 0, 0));
    CHECK(ogs_gtp2_rat_from_s1ap(0) == 6);
    CHECK(ogs_gtp2_rat_from_s1ap(1) == 8);
    CHECK(ogs_gtp2_rat_from_s1ap(10) == 0);
    for (i = 0; i < 4; i++) {
        CHECK(ogs_gtp2_rat_from_s1ap(2 + i) == 15 + i);
        CHECK(ogs_gtp2_rat_from_s1ap(6 + i) == 11 + i);
        CHECK(ogs_gtp2_rat_is_nb(15 + i) && !ogs_gtp2_rat_is_nb(11 + i));
    }
    CHECK(ogs_gtp2_access_family(6) == 6);
    CHECK(ogs_gtp2_access_family(8) == 6);
    CHECK(ogs_gtp2_access_family(3) == 3);
    CHECK(ogs_gtp2_access_family(10) == 10);
    CHECK(ogs_gtp2_access_family(255) == 255);
    CHECK(ogs_gtp2_eutran_diameter_rat(6) == 1004);
    CHECK(ogs_gtp2_eutran_diameter_rat(8) == 1005);
    for (i = 0; i < 4; i++) {
        CHECK(ogs_gtp2_access_family(11 + i) == 6);
        CHECK(ogs_gtp2_access_family(15 + i) == 6);
        CHECK(ogs_gtp2_eutran_diameter_rat(11 + i) == 1011 + i);
        CHECK(ogs_gtp2_eutran_diameter_rat(15 + i) == 1021 + i);
    }

    memcpy(ip + 12, addr, 4);
    CHECK(ciot_build_gpdu(packet, 48, 0x01020304, ip, 20, addr, NULL) == 28);
    CHECK(!memcmp(packet, header, 8) && !memcmp(packet + 8, ip, 20));
    CHECK(!ciot_build_gpdu(packet, 48, 0, ip, 20, addr, NULL));
    CHECK(!ciot_build_gpdu(packet, 27, 1, ip, 20, addr, NULL));
    CHECK(!ciot_build_gpdu(packet, 48, 1, ip, 19, addr, NULL));
    ip[12]++;
    CHECK(!ciot_build_gpdu(packet, 48, 1, ip, 20, addr, NULL));
    ip[0] = 0x60;
    memcpy(ip + 8, prefix, 8);
    CHECK(ciot_build_gpdu(packet, 48, 1, ip, 40, NULL, prefix) == 48);
    ip[8]++;
    CHECK(!ciot_build_gpdu(packet, 48, 1, ip, 40, NULL, prefix));

    upf_ntn_bucket_init_at(&b, 512000, 10000000, 0);
    CHECK(upf_ntn_bucket_take_at(&b, 64000, true, &counters, 0));
    CHECK(upf_ntn_bucket_take_at(&b, 1250000, false, &counters, 0));
    upf_ntn_bucket_init_at(&b, 512000, 10000000, 0);
    CHECK(!upf_ntn_bucket_take_at(&b, 1, true, &counters, 0));
    CHECK(!upf_ntn_bucket_take_at(&b, 1, false, &counters, 0));
    CHECK(counters.ambr_ul_dropped == 1 && counters.ambr_dl_dropped == 1);
    CHECK(upf_ntn_bucket_take_at(&b, 32000, true, NULL, 500));
    CHECK(upf_ntn_bucket_take_at(&b, 625000, false, NULL, 500));
    upf_ntn_bucket_init_at(&b, 1000000, 0, 500);
    CHECK(b.ul_tokens == 125000);
    CHECK(upf_ntn_bucket_take_at(&b, 9999999, false, NULL, 500));
    upf_ntn_bucket_init_at(&b, 1000, 5000000000ULL, 500);
    CHECK(b.dl_tokens == 625000000);
    CHECK(upf_ntn_bucket_take_at(&b, 1500, true, NULL, 500));
    for (i = 1; i < 8; i++)
        CHECK(!upf_ntn_bucket_take_at(&b, 1, true, NULL, 500 + i));
    CHECK(upf_ntn_bucket_take_at(&b, 1, true, NULL, 508));
    return 0;
}
