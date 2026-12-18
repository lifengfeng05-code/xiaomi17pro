/* Pandora firmware and boot argument adapter. Firmware is read from the
 * existing read-only pinned pack. No filesystem writes are performed here. */
#include <kern/kalloc.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#include <sys/types.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>

extern int pandora_fw_read(uint64_t, void *, uint64_t);
static const char *const peach_files[] = {
    "amss20.bin", "bd_q200.elf", "regdb_xiaomi.bin", "phy_ucode20.elf",
    "aux_ucode20.elf", "wlan_mac.bin", "qdss_trace_config_v2.cfg"
};
static const uint8_t *peach_data[7];
static uint64_t peach_sizes[7];

int
hakios_wifi_tell(const char *format, ...)
{
    va_list ap;
    va_start(ap, format);
    int result = vprintf(format, ap);
    va_end(ap);
    return result;
}

bool
hakios_nw_bootarg(const char *name, void *value, int size)
{
    return name && value && size > 0 && size <= 8 && PE_parse_boot_argn(name, value, size);
}

const uint8_t *
hakios_nw_fw_file(const char *dir, const char *name, uint64_t *size, int *disk_out)
{
    uint8_t page[4096];
    uint32_t count, reserved;
    uint64_t offset = 0, length = 0;
    unsigned slot;
    if (!dir || !name || !size || strcmp(dir, "fw")) return NULL;
    for (slot = 0; slot < 7 && strcmp(name, peach_files[slot]); slot++) {}
    if (slot == 7) return NULL;
    if (peach_data[slot]) {
        *size = peach_sizes[slot];
        if (disk_out) *disk_out = 0;
        return peach_data[slot];
    }
    if (pandora_fw_read(0, page, sizeof(page)) || memcmp(page, "PANDFW01", 8)) return NULL;
    memcpy(&count, page + 8, 4); memcpy(&reserved, page + 12, 4);
    if (!count || count > 63 || reserved) return NULL;
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *e = page + 16 + 64 * i;
        if (!memchr(e, 0, 48)) return NULL;
        if (strcmp((const char *)e, name)) continue;
        if (length) return NULL;
        memcpy(&offset, e + 48, 8); memcpy(&length, e + 56, 8);
        if (offset < 4096 || (offset & 4095) || !length || length > (16u << 20) ||
            offset > (64u << 20) || length > (64u << 20) - offset) return NULL;
    }
    if (!length) return NULL;
    uint8_t *data = kalloc_data((size_t)length, Z_WAITOK);
    if (!data) return NULL;
    if (pandora_fw_read(offset, data, length)) { kfree_data(data, (size_t)length); return NULL; }
    peach_data[slot] = data; peach_sizes[slot] = length;
    *size = length;
    if (disk_out) *disk_out = 0;
    return data;
}

bool
pandora_peach_fw_ready(void)
{
    for (unsigned i = 0; i < 7; i++) {
        uint64_t size = 0;
        if (!hakios_nw_fw_file("fw", peach_files[i], &size, NULL)) {
            printf("PANDORA PEACH: missing or invalid firmware entry %s\n", peach_files[i]);
            return false;
        }
    }
    const uint8_t *mac = peach_data[5];
    unsigned first = 0, any = 0;
    if (peach_sizes[5] != 18 || memcmp(mac, "wlan0=", 6)) return false;
    for (unsigned i = 6; i < 18; i++) {
        unsigned c = mac[i], v;
        if (c >= '0' && c <= '9') v = c - '0';
        else if ((c | 32) >= 'a' && (c | 32) <= 'f') v = (c | 32) - 'a' + 10;
        else return false;
        if (i == 6) first = v;
        if (i == 7) first = (first << 4) | v;
        any |= v;
    }
    if (!any || (first & 1)) return false;
    return true;
}
