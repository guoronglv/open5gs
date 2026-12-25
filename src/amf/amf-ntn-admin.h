/*
 * Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration
 *
 * AMF loopback live admin API (default 127.0.0.1:9092) and 1 Hz
 * status-amf.tsv snapshot for the Web NMS.
 */

#ifndef AMF_NTN_ADMIN_H
#define AMF_NTN_ADMIN_H

#ifdef __cplusplus
extern "C" {
#endif

int amf_ntn_admin_open(void);
void amf_ntn_admin_close(void);
void amf_ntn_admin_poll(void);

#ifdef __cplusplus
}
#endif

#endif /* AMF_NTN_ADMIN_H */
