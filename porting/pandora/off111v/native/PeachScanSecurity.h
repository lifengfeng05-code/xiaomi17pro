/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef PEACH_SCAN_SECURITY_H
#define PEACH_SCAN_SECURITY_H
#include <stddef.h>
#include <stdint.h>

/* Describes advertised information only. Connection eligibility is checked
 * separately by the station's normal validation. */
enum {
    PeachScanPrivacy = 1u << 0, PeachScanRsn = 1u << 1,
    PeachScanWpa = 1u << 2, PeachScanPsk = 1u << 3,
    PeachScanSae = 1u << 4, PeachScanPmfCapable = 1u << 5,
    PeachScanPmfRequired = 1u << 6, PeachScanMalformed = 1u << 7,
    PeachScanTruncated = 1u << 8
};

static inline unsigned
peach_scan_security(uint16_t capability, const unsigned char *ies, size_t bytes, unsigned truncated)
{
    unsigned flags = (capability & 16u) ? PeachScanPrivacy : 0;
    if (truncated) flags |= PeachScanTruncated;
    if (!ies && bytes) return flags | PeachScanMalformed;
    for (size_t off = 0; off < bytes;) {
        if (bytes - off < 2 || ies[off + 1] > bytes - off - 2)
            return flags | PeachScanMalformed;
        unsigned id = ies[off], len = ies[off + 1];
        const unsigned char *p = ies + off + 2;
        if (id == 221 && len >= 4 && p[0] == 0 && p[1] == 0x50 &&
            p[2] == 0xf2 && p[3] == 1) flags |= PeachScanWpa;
        if (id == 48) {
            if (flags & PeachScanRsn) return flags | PeachScanMalformed;
            flags |= PeachScanRsn;
            size_t n = len;
            /* Version and group cipher, followed by pairwise and AKM lists. */
            if (n < 6 || p[0] != 1 || p[1] != 0) return flags | PeachScanMalformed;
            p += 6; n -= 6;
            for (unsigned list = 0; list < 2; list++) {
                if (n < 2) return flags | PeachScanMalformed;
                unsigned count = p[0] | (unsigned)p[1] << 8;
                p += 2; n -= 2;
                if (!count || count > n / 4) return flags | PeachScanMalformed;
                if (list) for (unsigned i = 0; i < count; i++) {
                    const unsigned char *suite = p + 4 * i;
                    if (suite[0] || suite[1] != 15 || suite[2] != 172) continue;
                    if (suite[3] == 2) flags |= PeachScanPsk;
                    if (suite[3] == 8 || suite[3] == 9 || suite[3] == 24 || suite[3] == 25)
                        flags |= PeachScanSae;
                }
                p += 4 * count; n -= 4 * count;
            }
            if (n == 1) return flags | PeachScanMalformed;
            if (n >= 2) {
                unsigned caps = p[0] | (unsigned)p[1] << 8;
                if (caps & 0x80) flags |= PeachScanPmfCapable;
                if (caps & 0x40) flags |= PeachScanPmfRequired;
            }
        }
        off += 2 + len;
    }
    return flags;
}

/* A correlation label for local logs, not a privacy or security primitive. */
static inline uint32_t
peach_scan_name_id(const unsigned char *ssid, size_t bytes)
{
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < bytes; i++) hash = (hash ^ ssid[i]) * 16777619u;
    return hash;
}
#endif
