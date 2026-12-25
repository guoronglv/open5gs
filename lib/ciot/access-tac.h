#ifndef OGS_CIOT_ACCESS_TAC_H
#define OGS_CIOT_ACCESS_TAC_H

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

typedef enum {
    OGS_ACCESS_GROUND, OGS_ACCESS_LEO, OGS_ACCESS_MEO,
    OGS_ACCESS_GEO, OGS_ACCESS_OTHER_SAT
} ogs_access_orbit_t;

typedef struct ogs_access_tacs_s {
    uint32_t values[64];
    unsigned count;
    bool all;
} ogs_access_tacs_t;

/* Explicit deployment mapping for RANs sharing one core. */
static inline bool ogs_access_tacs_parse(ogs_access_tacs_t *set,
        const char *s, uint32_t maximum)
{
    set->count = 0;
    set->all = false;
    if (!s)
        return false;
    if (*s == '*' && !s[1]) {
        set->all = true;
        return true;
    }
    if (!*s)
        return true;
    for (;;) {
        char *end;
        unsigned long tac;
        while (*s == ' ') s++;
        if (*s < '0' || *s > '9' ||
            set->count == sizeof(set->values) / sizeof(set->values[0]))
            return false;
        tac = strtoul(s, &end, 10);
        if (tac > maximum)
            return false;
        set->values[set->count++] = (uint32_t)tac;
        while (*end == ' ') end++;
        if (!*end)
            return true;
        if (*end != ',')
            return false;
        s = end + 1;
    }
}

static inline bool ogs_access_tacs_match(
        const ogs_access_tacs_t *set, uint32_t tac)
{
    unsigned i;
    for (i = 0; i < set->count; i++)
        if (set->values[i] == tac)
            return true;
    return set->all;
}

static inline ogs_access_orbit_t ogs_access_parse_orbit(const char *orbit)
{
    char name[16];
    size_t i;
    if (!orbit)
        return OGS_ACCESS_GROUND;
    for (i = 0; orbit[i] && i < sizeof(name) - 1; i++)
        name[i] = (char)tolower((unsigned char)orbit[i]);
    name[i] = 0;
    if (!strcmp(name, "leo")) return OGS_ACCESS_LEO;
    if (!strcmp(name, "meo")) return OGS_ACCESS_MEO;
    if (!strcmp(name, "geo")) return OGS_ACCESS_GEO;
    if (!strcmp(name, "othersat")) return OGS_ACCESS_OTHER_SAT;
    return OGS_ACCESS_GROUND;
}

static inline ogs_access_orbit_t ogs_access_orbit(bool enabled,
        const ogs_access_tacs_t *tacs, uint32_t tac, bool ran_ntn,
        const char *orbit)
{
    if (!enabled || (!ran_ntn && !ogs_access_tacs_match(tacs, tac)))
        return OGS_ACCESS_GROUND;
    return ogs_access_parse_orbit(orbit);
}
#endif
