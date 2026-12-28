#ifndef MME_CIOT_UPLINK_H
#define MME_CIOT_UPLINK_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* GTPv1-U G-PDU. Reject truncated packets and sources outside the PDN. */
static inline size_t ciot_build_gpdu(uint8_t *out, size_t capacity,
        uint32_t teid, const uint8_t *ip, size_t len,
        const uint8_t *ipv4, const uint8_t *ipv6_prefix)
{
    if (!teid || !ip || !out || len < 20 || len > 65507 - 8 ||
            capacity < len + 8)
        return 0;
    if ((ip[0] >> 4) == 4) {
        size_t ihl = (ip[0] & 15) * 4;
        if (!ipv4 || ihl < 20 || ihl > len ||
            (((size_t)ip[2] << 8) | ip[3]) != len ||
            memcmp(ip + 12, ipv4, 4))
            return 0;
    } else if ((ip[0] >> 4) == 6) {
        int is_ll;
        if (!ipv6_prefix || len < 40 ||
            (((size_t)ip[4] << 8) | ip[5]) != len - 40)
            return 0;
        is_ll = (ip[8] == 0xfe && (ip[9] & 0xc0) == 0x80);
        if (!is_ll && memcmp(ip + 8, ipv6_prefix, 8) != 0)
            return 0;
    } else {
        return 0;
    }
    out[0] = 0x30;
    out[1] = 0xff;
    out[2] = (uint8_t)(len >> 8);
    out[3] = (uint8_t)len;
    out[4] = (uint8_t)(teid >> 24);
    out[5] = (uint8_t)(teid >> 16);
    out[6] = (uint8_t)(teid >> 8);
    out[7] = (uint8_t)teid;
    memcpy(out + 8, ip, len);
    return len + 8;
}
#endif
