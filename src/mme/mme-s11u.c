/* S11-U endpoint. All bearer and socket operations run on the MME loop. */
#include "mme-context.h"
#include "mme-gtp-path.h"
#include "mme-path.h"
#include "s1ap-path.h"

static ogs_hash_t *by_teid;
static ogs_list_t pending;
static unsigned queued;
static ogs_sock_t *endpoint;
static ogs_poll_t *reader;
static ogs_sockaddr_t local;

static void discard_pending(mme_bearer_t *b)
{
    if (b->s11u_pending) {
        ogs_list_remove(&pending, &b->s11u_node);
        queued--;
        ogs_pkbuf_free(b->s11u_pending);
    }
    b->s11u_pending = NULL;
    b->s11u_deadline = 0;
}

void mme_s11u_expire(void)
{
    mme_bearer_t *b = NULL, *next_b = NULL;
    ogs_time_t now;

    if (!queued)
        return;
    now = ogs_get_monotonic_time();
    ogs_list_for_each_entry_safe(&pending, next_b, b, s11u_node) {
        if (now >= b->s11u_deadline)
            discard_pending(b);
    }
}

static ogs_time_t s11u_pending_ttl(const mme_ue_t *ue)
{
    static const uint32_t k_nb_edrx_sec[16] = {
        30, 30, 30, 41, 62, 82, 164, 328,
        656, 1311, 2622, 5243, 10486, 10486, 30, 30
    };
    uint32_t ttl_s = 30;

    if (ue) {
        if (ue->ciot.psm_grant.edrx_granted) {
            uint32_t edrx_s = k_nb_edrx_sec[ue->ciot.psm_grant.edrx_value & 0x0Fu] + 30;
            if (edrx_s > ttl_s)
                ttl_s = edrx_s;
        }
        if (ue->ciot.psm_grant.psm_granted &&
            ue->ciot.psm_grant.t3412_ext_s > 0 &&
            ue->ciot.psm_grant.t3412_ext_s != OGS_CIOT_TIMER_DEACTIVATED) {
            uint32_t psm_s = ue->ciot.psm_grant.t3412_ext_s > 86400u ?
                86460u : (ue->ciot.psm_grant.t3412_ext_s + 60u);
            if (psm_s > ttl_s)
                ttl_s = psm_s;
        }
    }
    return ogs_time_from_sec(ttl_s);
}

static void end_modify(mme_bearer_t *b)
{
    if (b->s11u_ul)
        ogs_pkbuf_free(b->s11u_ul);
    b->s11u_ul = NULL;
    b->s11u_modifying = false;
    b->s11u_release = false;
}

void mme_s11u_abort(mme_ue_t *ue)
{
    mme_sess_t *sess;
    mme_bearer_t *b;
    ogs_list_for_each(&ue->sess_list, sess)
        ogs_list_for_each(&sess->bearer_list, b)
            end_modify(b);
}

void mme_s11u_remove(mme_bearer_t *b)
{
    end_modify(b);
    if (by_teid && b->mme_s11u_teid)
        ogs_hash_set(by_teid, &b->mme_s11u_teid, sizeof(uint32_t), NULL);
    b->mme_s11u_teid = b->sgw_s11u_teid = 0;
    memset(&b->sgw_s11u_ip, 0, sizeof(b->sgw_s11u_ip));
    discard_pending(b);
}

bool mme_s11u_offer(mme_bearer_t *b, ogs_gtp2_tlv_f_teid_t *ie,
        ogs_gtp2_f_teid_t *fteid)
{
    int len;
    if (!endpoint || !by_teid)
        return false;
    memset(fteid, 0, sizeof(*fteid));
    if (ogs_gtp2_sockaddr_to_f_teid(
            local.ogs_sa_family == AF_INET ? &local : NULL,
            local.ogs_sa_family == AF_INET6 ? &local : NULL,
            fteid, &len) != OGS_OK)
        return false;
    if (!b->mme_s11u_teid) {
        do {
            b->mme_s11u_teid = ogs_random32();
        } while (!b->mme_s11u_teid ||
                ogs_hash_get(by_teid, &b->mme_s11u_teid, sizeof(uint32_t)));
        ogs_hash_set(by_teid, &b->mme_s11u_teid, sizeof(uint32_t), b);
    }
    fteid->interface_type = OGS_GTP2_F_TEID_S11_MME_GTP_U;
    fteid->teid = htobe32(b->mme_s11u_teid);
    ie->presence = 1;
    ie->data = fteid;
    ie->len = len;
    return true;
}

bool mme_s11u_accept(mme_bearer_t *b, ogs_gtp2_tlv_f_teid_t *ie)
{
    ogs_gtp2_f_teid_t *fteid;
    ogs_ip_t ip = {0};
    static const uint8_t zero6[16] = {0};
    if (!endpoint || !b->mme_s11u_teid ||
        !ogs_s11u_valid(ie, OGS_GTP2_F_TEID_S11_SGW_GTP_U))
        return false;
    fteid = ie->data;
    if (ogs_gtp2_f_teid_to_ip(fteid, &ip) != OGS_OK)
        return false;
    if (local.ogs_sa_family == AF_INET ?
            (!ip.ipv4 || !ip.addr || IN_MULTICAST(be32toh(ip.addr)) ||
             ip.addr == INADDR_BROADCAST) :
            (!ip.ipv6 || !memcmp(ip.addr6, zero6, 16) || ip.addr6[0] == 0xff))
        return false;
    b->sgw_s11u_ip = ip;
    b->sgw_s11u_teid = be32toh(fteid->teid);
    return true;
}

bool mme_s11u_send(mme_bearer_t *b, const uint8_t *packet, size_t len)
{
    ogs_sockaddr_t peer = {0};
    if (!endpoint || !b->sgw_s11u_teid || !b->mme_s11u_teid)
        return false;
    peer.ogs_sa_family = local.ogs_sa_family;
    peer.ogs_sin_port = htobe16(OGS_GTPV1_U_UDP_PORT);
    if (local.ogs_sa_family == AF_INET)
        peer.sin.sin_addr.s_addr = b->sgw_s11u_ip.addr;
    else
        memcpy(&peer.sin6.sin6_addr, b->sgw_s11u_ip.addr6, 16);
    return ogs_sendto(endpoint->fd, packet, len, 0, &peer) == (ssize_t)len;
}

bool mme_s11u_resume(enb_ue_t *ran, mme_ue_t *ue)
{
    mme_sess_t *sess;
    mme_bearer_t *b;
    if (!ran || !ue || !sgw_ue_find_by_id(ue->sgw_ue_id))
        return false;
    if (!endpoint || !ue->ue_network_capability.control_plane_ciot_eps_optimization)
        return true;
    ogs_list_for_each(&ue->sess_list, sess) {
        ogs_list_for_each(&sess->bearer_list, b) {
            if (b->s11u_modifying || b->enb_s1u_teid)
                return false;
        }
    }
    ogs_list_init(&ue->bearer_to_modify_list);
    ogs_list_for_each(&ue->sess_list, sess) {
        ogs_list_for_each(&sess->bearer_list, b) {
            if (b->sgw_s11u_teid || b->sgw_s1u_teid) {
                b->s11u_modifying = true;
                ogs_list_add(&ue->bearer_to_modify_list, &b->to_modify_node);
            }
        }
    }
    if (!ogs_list_count(&ue->bearer_to_modify_list))
        return true;
    if (mme_gtp_send_modify_bearer_request(ran, ue, 1, 0) == OGS_OK)
        return true;
    mme_s11u_abort(ue);
    return false;
}

void mme_s11u_flush(mme_ue_t *ue)
{
    mme_sess_t *sess;
    mme_bearer_t *b;
    bool release = false, sent = true;
    ogs_list_for_each(&ue->sess_list, sess) {
        ogs_list_for_each(&sess->bearer_list, b) {
            if (b->s11u_modifying) {
                release |= b->s11u_release;
                if (b->s11u_ul) {
                    if (mme_ciot_send_ip(ue, sess, b, b->s11u_ul->data,
                                b->s11u_ul->len))
                        ue->ciot.ul_cp_bytes += b->s11u_ul->len;
                    else {
                        ogs_warn("S11-U deferred uplink failed for EBI %u", b->ebi);
                        sent = false;
                    }
                }
                end_modify(b);
            }
            if (!b->s11u_pending)
                continue;
            if (ogs_get_monotonic_time() >= b->s11u_deadline ||
                mme_ciot_send_esm(ue, b->ebi, b->s11u_pending->data,
                    b->s11u_pending->len))
                discard_pending(b);
            else
                sent = false;
        }
    }
    if (release && sent && ECM_CONNECTED(ue)) {
        enb_ue_t *ran = enb_ue_find_by_id(ue->enb_ue_id);
        if (ran) {
            if (SESSION_CONTEXT_IS_AVAILABLE(ue)) {
                ran->relcause.group = S1AP_Cause_PR_nas;
                ran->relcause.cause = S1AP_CauseNas_normal_release;
                mme_send_release_access_bearer_or_ue_context_release(ran);
            } else {
                mme_ntn_ue_enter_idle(ue);
                s1ap_send_ue_context_release_command(ran, S1AP_Cause_PR_nas,
                        S1AP_CauseNas_normal_release,
                        S1AP_UE_CTX_REL_S1_REMOVE_AND_UNLINK, 0);
            }
        }
    }
}

static bool matches_pdn(
        mme_sess_t *sess, const uint8_t *p, size_t n, size_t *out_ip_len)
{
    const ogs_paa_t *paa = &sess->paa;
    bool dual = paa->session_type == OGS_PDU_SESSION_TYPE_IPV4V6;
    if (sess->ciot_non_ip || n < 20)
        return false;
    if ((p[0] >> 4) == 4 &&
        (dual || paa->session_type == OGS_PDU_SESSION_TYPE_IPV4)) {
        size_t ihl = (p[0] & 15) * 4;
        size_t ip_total_len = (((size_t)p[2] << 8) | p[3]);
        uint32_t dst = dual ? paa->both.addr : paa->addr;
        if (ihl >= 20 && ip_total_len >= ihl && ip_total_len <= n &&
            ip_total_len <= 1600 && !memcmp(p + 16, &dst, 4)) {
            if (out_ip_len)
                *out_ip_len = ip_total_len;
            return true;
        }
        return false;
    }
    if ((p[0] >> 4) == 6 && n >= 40 &&
        (dual || paa->session_type == OGS_PDU_SESSION_TYPE_IPV6)) {
        size_t ip_total_len = 40 + (((size_t)p[4] << 8) | p[5]);
        bool is_ll = (p[24] == 0xfe && (p[25] & 0xc0) == 0x80);
        bool is_mcast = (p[24] == 0xff && p[25] == 0x02);
        if (ip_total_len >= 40 && ip_total_len <= n && ip_total_len <= 1600 &&
            (is_ll || is_mcast ||
             !memcmp(p + 24, dual ? paa->both.addr6 : paa->addr6, 8))) {
            if (out_ip_len)
                *out_ip_len = ip_total_len;
            return true;
        }
    }
    return false;
}

static void receive_s11u(short when, ogs_socket_t fd, void *data)
{
    ogs_sockaddr_t from = {0};
    ogs_gtp2_header_desc_t h;
    ogs_pkbuf_t *pkt = ogs_pkbuf_alloc(NULL, 4096);
    mme_bearer_t *b;
    mme_ue_t *ue;
    mme_sess_t *sess;
    size_t ip_len = 0;
    ssize_t n;
    int header;
    if (!pkt)
        return;
    (void)when;
    (void)data;
    n = ogs_recvfrom(fd, pkt->data, 4096, 0, &from);
    if (n < 8 || n >= 4096 || (pkt->data[0] & 0xf0) != 0x30 ||
        ((pkt->data[2] << 8) | pkt->data[3]) != n - 8)
        goto out;
    ogs_pkbuf_put(pkt, n);
    header = ogs_gtpu_parse_header(&h, pkt);
    if (header < 8 || header > n)
        goto out;
    if (h.type == OGS_GTPU_MSGTYPE_ECHO_REQ && !h.teid &&
        (h.flags & OGS_GTPU_FLAGS_S) && n >= 12) {
        ogs_pkbuf_t *echo = ogs_gtp2_handle_echo_req(pkt);
        if (echo) {
            ogs_sendto(fd, echo->data, echo->len, 0, &from);
            ogs_pkbuf_free(echo);
        }
        goto out;
    }
    if (h.type != OGS_GTPU_MSGTYPE_GPDU || !h.teid)
        goto out;
    b = ogs_hash_get(by_teid, &h.teid, sizeof(h.teid));
    if (!b || !b->sgw_s11u_teid || from.ogs_sa_family != local.ogs_sa_family)
        goto out;
    if (from.ogs_sa_family == AF_INET ?
        from.sin.sin_addr.s_addr != b->sgw_s11u_ip.addr :
        memcmp(&from.sin6.sin6_addr, b->sgw_s11u_ip.addr6, 16) != 0)
        goto out;
    ue = mme_ue_find_by_id(b->mme_ue_id);
    sess = mme_sess_find_by_id(b->sess_id);
    ogs_pkbuf_pull(pkt, header);
    if (!ue || !sess || !matches_pdn(sess, pkt->data, pkt->len, &ip_len))
        goto out;
    if (ip_len < pkt->len) {
        pkt->len = (unsigned int)ip_len;
        pkt->tail = pkt->data + ip_len;
    }
    if (ECM_CONNECTED(ue) && !b->s11u_modifying) {
        if (!mme_ciot_send_esm(ue, b->ebi, pkt->data, pkt->len))
            ogs_warn("S11-U NAS delivery failed for EBI %u", b->ebi);
        goto out;
    }
    /* Bound the race between RAN release and SGW buffering. */
    if (b->s11u_pending && ogs_get_monotonic_time() >= b->s11u_deadline)
        discard_pending(b);
    if (b->s11u_pending || queued >= 256)
        goto out;
    ogs_list_add(&pending, &b->s11u_node);
    queued++;
    b->s11u_pending = pkt;
    b->s11u_deadline = ogs_get_monotonic_time() + s11u_pending_ttl(ue);
    if (!ECM_CONNECTED(ue) && !mme_ntn_ue_is_in_psm(ue) && !MME_PAGING_ONGOING(ue))
        s1ap_send_paging(ue, S1AP_CNDomain_ps);
    return;
out:
    ogs_pkbuf_free(pkt);
}

int mme_s11u_open(const char *address)
{
    ogs_list_init(&pending);
    if (!address || !*address)
        return OGS_OK;
    memset(&local, 0, sizeof(local));
    if (ogs_inet_pton(strchr(address, ':') ? AF_INET6 : AF_INET,
                address, &local) != OGS_OK ||
        (local.ogs_sa_family == AF_INET ? !local.sin.sin_addr.s_addr :
         IN6_IS_ADDR_UNSPECIFIED(&local.sin6.sin6_addr)))
        goto fail;
    local.ogs_sin_port = htobe16(OGS_GTPV1_U_UDP_PORT);
    endpoint = ogs_sock_socket(local.ogs_sa_family, SOCK_DGRAM, IPPROTO_UDP);
    if (!endpoint || ogs_nonblocking(endpoint->fd) != OGS_OK ||
            ogs_sock_bind(endpoint, &local) != OGS_OK)
        goto fail;
    by_teid = ogs_hash_make();
    if (!by_teid)
        goto fail;
    reader = ogs_pollset_add(ogs_runtime()->pollset, OGS_POLLIN,
            endpoint->fd, receive_s11u, endpoint);
    if (!reader)
        goto fail;
    ogs_info("S11-U listening on %s:%u", address, OGS_GTPV1_U_UDP_PORT);
    return OGS_OK;
fail:
    ogs_error("Cannot initialize S11-U on %s", address);
    mme_s11u_close();
    return OGS_ERROR;
}

void mme_s11u_close(void)
{
    while (queued) {
        mme_bearer_t *b = ogs_container_of(ogs_list_first(&pending),
                mme_bearer_t, s11u_node);
        discard_pending(b);
    }
    if (reader) ogs_pollset_remove(reader);
    if (endpoint) ogs_sock_destroy(endpoint);
    if (by_teid) ogs_hash_destroy(by_teid);
    reader = NULL;
    endpoint = NULL;
    by_teid = NULL;
}
