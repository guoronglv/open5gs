#ifndef OGS_GTP2_S11_U_H
#define OGS_GTP2_S11_U_H

/* TS 29.274. The generated grouped IE uses a single name per instance.
 * Create: MME 7, SGW 6. Modify: MME 4, SGW 3. */
static inline ogs_gtp2_tlv_f_teid_t *ogs_s11u_mme_ie(
        ogs_gtp2_tlv_bearer_context_t *bc, bool modify)
{
    return modify ? &bc->s12_rnc_f_teid : &bc->s11_u_mme_f_teid;
}

static inline ogs_gtp2_tlv_f_teid_t *ogs_s11u_sgw_ie(
        ogs_gtp2_tlv_bearer_context_t *bc, bool modify)
{
    return modify ? &bc->s5_s8_u_pgw_f_teid : &bc->s2a_u_twan_f_teid_6;
}

static inline bool ogs_s11u_requested(ogs_gtp2_tlv_indication_t *flags)
{
    ogs_gtp2_indication_t value = {0};
    if (!flags->presence || !flags->data || flags->len < 6)
        return false;
    memcpy(&value, flags->data, 6);
    return value.s11_u_tunnel_flag;
}

static inline bool ogs_s11u_valid(ogs_gtp2_tlv_f_teid_t *ie, uint8_t type)
{
    ogs_gtp2_f_teid_t *fteid;
    if (!ie->presence || !ie->data || ogs_gtp2_f_teid_check(ie) != OGS_OK)
        return false;
    fteid = ie->data;
    return fteid->interface_type == type && fteid->teid != 0;
}
#endif
