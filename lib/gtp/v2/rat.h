#ifndef OGS_GTP2_RAT_H
#define OGS_GTP2_RAT_H
#include <stdint.h>

/* 8.17 RAT Type */
#define OGS_GTP2_RAT_TYPE_UTRAN                                  1
#define OGS_GTP2_RAT_TYPE_GERAN                                  2
#define OGS_GTP2_RAT_TYPE_WLAN                                   3
#define OGS_GTP2_RAT_TYPE_GAN                                    4
#define OGS_GTP2_RAT_TYPE_HSPA_EVOLUTION                         5
#define OGS_GTP2_RAT_TYPE_EUTRAN                                 6
#define OGS_GTP2_RAT_TYPE_VIRTUAL                                7
#define OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT                          8
#define OGS_GTP2_RAT_TYPE_LTE_M                                  9
#define OGS_GTP2_RAT_TYPE_NR                                     10
#define OGS_GTP2_RAT_TYPE_WB_EUTRAN_LEO                          11
#define OGS_GTP2_RAT_TYPE_WB_EUTRAN_MEO                          12
#define OGS_GTP2_RAT_TYPE_WB_EUTRAN_GEO                          13
#define OGS_GTP2_RAT_TYPE_WB_EUTRAN_OTHERSAT                     14
#define OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT_LEO                      15
#define OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT_MEO                      16
#define OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT_GEO                      17
#define OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT_OTHERSAT                 18

/* Share S5/S8 bearer procedures without losing the original RAT on the wire. */
static inline uint8_t ogs_gtp2_access_family(uint8_t rat)
{
    if (rat == OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT ||
        rat == OGS_GTP2_RAT_TYPE_LTE_M ||
        (rat >= OGS_GTP2_RAT_TYPE_WB_EUTRAN_LEO &&
         rat <= OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT_OTHERSAT))
        return OGS_GTP2_RAT_TYPE_EUTRAN;
    return rat;
}

/* TS 29.212 RAT-Type AVP, for the E-UTRAN family only. */
static inline uint32_t ogs_gtp2_eutran_diameter_rat(uint8_t rat)
{
    switch (rat) {
    case OGS_GTP2_RAT_TYPE_EUTRAN: return 1004;
    case OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT: return 1005;
    case OGS_GTP2_RAT_TYPE_LTE_M: return 1007;
    default:
        if (rat >= OGS_GTP2_RAT_TYPE_WB_EUTRAN_LEO &&
            rat <= OGS_GTP2_RAT_TYPE_WB_EUTRAN_OTHERSAT)
            return 1011 + rat - OGS_GTP2_RAT_TYPE_WB_EUTRAN_LEO;
        if (rat >= OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT_LEO &&
            rat <= OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT_OTHERSAT)
            return 1021 + rat - OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT_LEO;
        return 0;
    }
}

/* S1AP SupportedTAs-Item RAT-Type, encoded as value + 1.
 * An absent extension denotes ordinary E-UTRAN. */
static inline uint8_t ogs_gtp2_rat_from_s1ap(unsigned encoded)
{
    if (!encoded) return OGS_GTP2_RAT_TYPE_EUTRAN;
    if (encoded == 1) return OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT;
    if (encoded <= 5) return OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT_LEO + encoded - 2;
    if (encoded <= 9) return OGS_GTP2_RAT_TYPE_WB_EUTRAN_LEO + encoded - 6;
    return 0;
}

static inline int ogs_gtp2_rat_is_nb(uint8_t rat)
{
    return rat == OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT ||
        (rat >= OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT_LEO &&
         rat <= OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT_OTHERSAT);
}

/* One S1 association, one matching PLMN/TAC. Do not guess between
 * conflicting entries or reuse a RAT learned from another association. */
static inline uint8_t ogs_gtp2_resolve_access(const uint8_t *rats,
        unsigned count, int nb_cell, int wb_cell, int legacy_nb_tac)
{
    unsigned i;
    uint8_t result = 0;
    if (!count || (nb_cell && wb_cell))
        return 0;
    for (i = 0; i < count; i++) {
        uint8_t rat = rats[i];
        if ((nb_cell && !ogs_gtp2_rat_is_nb(rat)) ||
            (wb_cell && ogs_gtp2_rat_is_nb(rat)))
            continue;
        if (result && result != rat)
            return 0;
        result = rat;
    }
    if (!result && nb_cell != wb_cell)
        return nb_cell ? OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT : OGS_GTP2_RAT_TYPE_EUTRAN;
    if (result == OGS_GTP2_RAT_TYPE_EUTRAN && !wb_cell && legacy_nb_tac)
        return OGS_GTP2_RAT_TYPE_EUTRAN_NB_IOT;
    return result;
}
#endif
