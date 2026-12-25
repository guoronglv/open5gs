#include "ogs-gtp.h"

static ogs_gtp2_tlv_bearer_context_t *context(
        ogs_gtp2_message_t *m, bool modify, bool response)
{
    if (modify)
        return response ? m->modify_bearer_response.bearer_contexts_modified :
            m->modify_bearer_request.bearer_contexts_to_be_modified;
    return response ? m->create_session_response.bearer_contexts_created :
        m->create_session_request.bearer_contexts_to_be_created;
}

static void roundtrip(bool modify, bool response)
{
    ogs_gtp2_message_t m = {0}, decoded;
    ogs_gtp2_tlv_bearer_context_t *bc = context(&m, modify, response);
    ogs_gtp2_tlv_f_teid_t *ie = response ? ogs_s11u_sgw_ie(bc, modify) :
        ogs_s11u_mme_ie(bc, modify);
    ogs_gtp2_f_teid_t ft = {0};
    ogs_gtp2_indication_t flags = {0};
    ogs_gtp2_tlv_indication_t *ind = modify ?
        &m.modify_bearer_request.indication_flags :
        &m.create_session_request.indication_flags;
    ogs_pkbuf_t *buf;
    ogs_gtp2_header_t *h;
    uint8_t instance = modify ? (response ? 3 : 4) : (response ? 6 : 7);
    uint8_t type = response ? 39 : 38;
    bool found = false;
    size_t i;

    m.h.type = modify ?
        (response ? OGS_GTP2_MODIFY_BEARER_RESPONSE_TYPE :
            OGS_GTP2_MODIFY_BEARER_REQUEST_TYPE) :
        (response ? OGS_GTP2_CREATE_SESSION_RESPONSE_TYPE :
            OGS_GTP2_CREATE_SESSION_REQUEST_TYPE);
    if (!response) {
        flags.s11_u_tunnel_flag = 1;
        ind->presence = 1;
        ind->len = 6;
        ind->data = &flags;
        ogs_assert(((uint8_t *)&flags)[5] == 0x08);
        ogs_assert(ogs_s11u_requested(ind));
        ind->len = 5;
        ogs_assert(!ogs_s11u_requested(ind));
        ind->len = 6;
    }
    bc->presence = bc->eps_bearer_id.presence = 1;
    bc->eps_bearer_id.u8 = 5;
    ft.ipv4 = 1;
    ft.addr = htobe32(0x7f000002);
    ft.interface_type = type;
    ft.teid = htobe32(0x11223344);
    ie->presence = 1;
    ie->len = OGS_GTP2_F_TEID_IPV4_LEN;
    ie->data = &ft;
    buf = ogs_gtp2_build_msg(&m);
    ogs_assert(buf);
    for (i = 0; i + 13 <= buf->len; i++) {
        uint8_t expected[] = {87, 0, 9, instance, (uint8_t)(0x80 | type),
            0x11,0x22,0x33,0x44,127,0,0,2};
        if (!memcmp(buf->data + i, expected, sizeof(expected)))
            found = true;
    }
    ogs_assert(found);
    h = ogs_pkbuf_push(buf, OGS_GTPV2C_HEADER_LEN);
    ogs_assert(h);
    memset(h, 0, sizeof(*h));
    h->flags = 0x48;
    h->type = m.h.type;
    h->length = htobe16(buf->len - 4);
    h->teid = htobe32(1);
    ogs_assert(ogs_gtp2_parse_msg(&decoded, buf) == OGS_OK);
    if (!response) {
        ind = modify ? &decoded.modify_bearer_request.indication_flags :
            &decoded.create_session_request.indication_flags;
        ogs_assert(ogs_s11u_requested(ind));
    }
    bc = context(&decoded, modify, response);
    ogs_assert(bc->eps_bearer_id.u8 == 5 && !bc->s1_u_enodeb_f_teid.presence);
    ie = response ? ogs_s11u_sgw_ie(bc, modify) : ogs_s11u_mme_ie(bc, modify);
    ogs_assert(ogs_s11u_valid(ie, type));
    ogs_assert(be32toh(((ogs_gtp2_f_teid_t *)ie->data)->teid) == 0x11223344);
    ogs_assert(!ogs_s11u_valid(ie, response ? 38 : 39));
    ((ogs_gtp2_f_teid_t *)ie->data)->teid = 0;
    ogs_assert(!ogs_s11u_valid(ie, type));
    ogs_pkbuf_free(buf);
}

int main(void)
{
    ogs_pkbuf_config_t config;
    ogs_core_initialize();
    ogs_pkbuf_default_init(&config);
    ogs_pkbuf_default_create(&config);
    roundtrip(false, false);
    roundtrip(false, true);
    roundtrip(true, false);
    roundtrip(true, true);
    ogs_pkbuf_default_destroy();
    ogs_core_terminate();
    return 0;
}
