/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef PEACH_STATION_H
#define PEACH_STATION_H
#include "PeachWmi.h"
#include "PeachRx.h"
#include "PeachTx.h"

enum { PeachStationIdle, PeachStationPeer, PeachStationAuth, PeachStationAssoc,
       PeachStationAwaitKeys, PeachStationOpenAssociated, PeachStationFailed };
enum { PeachStationOpen, PeachStationWpa2Psk };
typedef struct {
    PeachWmi *wmi;
    PeachHtt *htt;
    PeachRx *rx;
    PeachTx *tx;
    unsigned phase, security, sequence, on_air_status, on_air_subtype, requested_caps;
    uint32_t peer_generation;
    unsigned char bssid[6], rates[12], rsn[22], frame[512];
    unsigned rate_count, rsn_bytes;
    PeachWmiMgmt received;
    PeachWmiAssociation association;
    int error;
    /* (HakiOS 2026-12-06) block-ack: the last ADDBA request waiting for its answer, and what came of them */
    unsigned ba_pending, ba_token, ba_params, ba_timeout, ba_ssn;
    unsigned ba_requests, ba_answered, ba_declined, ba_failed, ba_busy, ba_delba;
    unsigned ba_last_tid, ba_last_window, ba_last_status;
    int ba_last_error;
    unsigned ba_window[8], ba_off;
} PeachStation;

/* (HakiOS 2026-12-06) 1: answer the AP's ADDBA requests (boot-arg nw_pk_ba, default 1); peach_station_ba_max: the
 * largest window offered (HT: 64). The pool: fresh REO descriptor storage, 512 B per use, set by the caller. */
extern unsigned peach_station_ba_enable, peach_station_ba_max, peach_station_ba_ssn;
/* Block-ack for TID taken back: DELBA to the AP, the original non-BA queue again. Top loop only. */
int peach_station_block_ack_off(PeachStation *, unsigned tid);
extern PeachMhiDma peach_station_ba_pool;
extern unsigned peach_station_ba_pool_used;
/* Answers one waiting ADDBA request: ADDBA response on air, then the TID's queue with the agreed window. Sends WMI
 * commands and waits for them: call it ONLY from the worker's top loop, never from protocol progress. */
int peach_station_block_ack(PeachStation *);

/* (HakiOS 2026-12-06) 1: offer HT20 one stream when the AP has HT and WMM (boot-arg nw_pk_ht, default 1) */
extern unsigned peach_station_ht_enable, peach_station_nss, peach_station_he_enable;
int peach_station_init(PeachStation *, PeachWmi *, PeachHtt *, PeachRx *, PeachTx *);
/* Selection-time compatibility check; does not mutate station/hardware state. */
int peach_station_candidate(const PeachWmiBss *, unsigned security);
/* Explicit BSS selection by the future network control path. Open-system
 * 802.11 auth + real association response, legacy 20MHz and optional WMM.
 * WPA2 supports PSK/CCMP selection and stops in AwaitKeys; no ordinary data
 * authorization, key installation, NIC or address acquisition is implied.
 * Hidden SSIDs, required PMF, enterprise, WPA1 and WPA3 are unsupported. */
int peach_station_associate(PeachStation *, unsigned bss_index, unsigned security);
/* Single worker; called by protocol progress, never recursively polls HTC.
 * Unmap/deauth/regulatory changes revoke TX and propagate failure. */
int peach_station_poll(PeachStation *);
/* Recover an unsuccessful pre-key association. Refuses installed keys,
 * transport errors or ambiguous completions; never reuses old REO queues. */
int peach_station_recover_unkeyed(PeachStation *);
#endif
