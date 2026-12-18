/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef PEACH_RX_WBM_DIAG_H
#define PEACH_RX_WBM_DIAG_H
#include <stdint.h>

/* WBM RX info0 fields, per ath12k hal_desc.h. Caller validates source. */
static inline unsigned
peach_wbm_rx_reason(uint32_t info)
{
    return (info >> ((info & 7u) == 1u ? 17 : 24)) & 3u;
}
static inline unsigned
peach_wbm_rx_code(uint32_t info)
{
    return (info >> ((info & 7u) == 1u ? 19 : 26)) & 31u;
}
#endif
