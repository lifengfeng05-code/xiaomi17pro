/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef PEACH_EAPOL_DIAG_H
#define PEACH_EAPOL_DIAG_H
#include <stddef.h>
#include <stdint.h>

/* Only count complete Ethernet headers after the RX buffer bounds check. */
static inline int
peach_is_eapol(const unsigned char *p, size_t bytes)
{
    return p && bytes >= 14 && p[12] == 0x88 && p[13] == 0x8e;
}

typedef struct {
    uint32_t seen, dropped, reasons[12];
} PeachEapolRxDiag;

static inline void
peach_eapol_note(PeachEapolRxDiag *d, const unsigned char *p, size_t bytes,
                  unsigned dropped, unsigned reasons)
{
    if (!peach_is_eapol(p, bytes)) return;
    if (d->seen != UINT32_MAX) d->seen++;
    if (!dropped) return;
    if (d->dropped != UINT32_MAX) d->dropped++;
    for (unsigned i = 0; i < 12; i++)
        if ((reasons & (1u << i)) && d->reasons[i] != UINT32_MAX) d->reasons[i]++;
}

/* 0 means proceed, 1 means retry, -1 means the attempts are exhausted. */
static inline int
peach_eapol_retry(unsigned acknowledged, unsigned attempts)
{
    return acknowledged ? 0 : attempts >= 3 ? -1 : 1;
}
#endif
