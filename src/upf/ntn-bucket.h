#ifndef UPF_NTN_BUCKET_H
#define UPF_NTN_BUCKET_H

#include <stdbool.h>
#include <stdint.h>

typedef struct upf_ntn_ambr_bucket_s {
    uint64_t ul_remainder, dl_remainder;
    uint64_t ul_bps;
    uint64_t dl_bps;
    uint64_t ul_tokens;
    uint64_t dl_tokens;
    uint64_t last_ms;
    uint64_t ul_bytes;
    uint64_t dl_bytes;
} upf_ntn_ambr_bucket_t;

typedef struct upf_ntn_counters_s {
    uint64_t apn_isolation_dropped;
    uint64_t ambr_ul_dropped;
    uint64_t ambr_dl_dropped;
} upf_ntn_counters_t;

static inline void upf_ntn_bucket_init_at(
        upf_ntn_ambr_bucket_t *b, uint64_t ul_bps, uint64_t dl_bps,
        uint64_t now)
{
    if (!b)
        return;
    if (b->ul_bps == ul_bps && b->dl_bps == dl_bps)
        return;
    b->ul_remainder = b->dl_remainder = 0;
    b->ul_bps = ul_bps;
    b->dl_bps = dl_bps;
    b->ul_tokens = ul_bps / 8;
    if (ul_bps > 0 && b->ul_tokens < 1500ULL)
        b->ul_tokens = 1500ULL;
    b->dl_tokens = dl_bps / 8;
    if (dl_bps > 0 && b->dl_tokens < 1500ULL)
        b->dl_tokens = 1500ULL;
    b->last_ms = now;
}

/* Carry fractional bytes across polls, even at sub-8 kbit/s rates. */
static inline void upf_ntn_refill_tokens(uint64_t *tokens, uint64_t *remainder,
        uint64_t bps, uint64_t elapsed_ms)
{
    uint64_t capacity = bps / 8, credit;
    if (!bps)
        return;
    if (capacity < 1500)
        capacity = 1500;
    /* PFCP MBR has 40 bits in kbit/s. Bound the product after long idle. */
    if (elapsed_ms >= 1000 && bps >= 12000) {
        *tokens = capacity;
        *remainder = 0;
        return;
    }
    if (elapsed_ms > 12000000)
        elapsed_ms = 12000000;
    credit = bps * elapsed_ms + *remainder;
    *tokens += credit / 8000;
    *remainder = credit % 8000;
    if (*tokens >= capacity) {
        *tokens = capacity;
        *remainder = 0;
    }
}

static inline bool upf_ntn_bucket_take_at(
        upf_ntn_ambr_bucket_t *b, uint32_t pkt_bytes, bool is_uplink,
        upf_ntn_counters_t *counters, uint64_t now)
{
    uint64_t bps;
    uint64_t elapsed, *tokens;

    if (!b)
        return true;

    bps = is_uplink ? b->ul_bps : b->dl_bps;
    if (bps == 0) {
        if (is_uplink)
            b->ul_bytes += pkt_bytes;
        else
            b->dl_bytes += pkt_bytes;
        return true;
    }

    elapsed = (now > b->last_ms) ? (now - b->last_ms) : 0;
    if (elapsed > 0) {
        upf_ntn_refill_tokens(&b->ul_tokens, &b->ul_remainder, b->ul_bps, elapsed);
        upf_ntn_refill_tokens(&b->dl_tokens, &b->dl_remainder, b->dl_bps, elapsed);
        b->last_ms = now;
    }

    tokens = is_uplink ? &b->ul_tokens : &b->dl_tokens;
    if (*tokens < (uint64_t)pkt_bytes) {
        if (counters) {
            if (is_uplink)
                counters->ambr_ul_dropped++;
            else
                counters->ambr_dl_dropped++;
        }
        return false;
    }

    *tokens -= (uint64_t)pkt_bytes;
    if (is_uplink)
        b->ul_bytes += pkt_bytes;
    else
        b->dl_bytes += pkt_bytes;
    return true;
}

#endif
