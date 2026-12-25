/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * Unified CIoT & Spaceborne LEO NTN Extension Library for Open5GS.
 */

#ifndef OGS_CIOT_H
#define OGS_CIOT_H

#include "dbi/ogs-dbi.h"

#define OGS_CIOT_INSIDE

#include "ciot/cp-rohc.h"
#include "ciot/scef-t6a.h"
#include "ciot/sms-nas.h"
#include "ciot/ue-store.h"

#undef OGS_CIOT_INSIDE

#ifdef __cplusplus
extern "C" {
#endif

extern int __ogs_ciot_domain;

#ifdef OGS_CIOT_COMPILATION
#undef OGS_LOG_DOMAIN
#define OGS_LOG_DOMAIN __ogs_ciot_domain
#endif

void ogs_ciot_init(void);
void ogs_ciot_final(void);

#ifdef __cplusplus
}
#endif

#endif /* OGS_CIOT_H */
