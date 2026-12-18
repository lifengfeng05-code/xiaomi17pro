/*
 * pk.c (popsicle, 2026-12-06): the peach radio (WCN7880, 17cb:110e) through UniXNU's Peach core -- the driver that carries
 * data on the Xiaomi 17 Ultra (~/port/ref/unixnu-wcn7860, revision 0452, GPL-2.0; Peach*.c beside this file, unchanged but
 * for the board file's name) -- in place of the ath12k runtime, whose firmware dies on our first data frames however the
 * frames were made (todo.txt item W). Boot-arg nw_pk=1, with nw=1 (whose umbrella gives peach=1, peach_wait, nw_ios ...).
 *
 * Ours: the power, the link and the radio's SMMU bank (board/pcie.c), DMA in its IOVA window (hakios_pcie_dma_map), the
 * firmware files (hakios_nw_fw_file: fw/ of the image or the root), en0 (sys/board/net.h) and iOS's Wi-Fi station
 * (sys/board/sta.h). Theirs: BHI/MHI, QRTR/WLFW, cold calibration, CE/HTC/WMI/HTT, the SRNGs, scan, association and the
 * WPA2 handshake -- pandora_wifi.c's bring-up order, kept as it is, polled, MSI into a word of our own memory.
 *
 * Made by Desktop/XiaomiOS/work/wifi-1204/build-pk.sh from ~/port/work/pk/pk.c.
 */
#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/random.h>
#include <sys/systm.h>
#include <sys/kpi_mbuf.h>
#include "net.h"
#include "sta.h"
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <mach/vm_param.h>
#include <pexpert/pexpert.h>
#include <vm/vm_kern.h>
#include <vm/memory_types.h>

#include <stdint.h>
extern unsigned fuxi_gpu_access(uintptr_t, uint64_t *, unsigned, unsigned);
#include <stddef.h>
#include <stdarg.h>

#include "cache.h"
#include "kernel.h"

#include "PeachMhiFirmware.h"
#include "PeachMhiHost.h"
#include "PeachWlfw.h"
#include "PeachCe.h"
#include "PeachHtc.h"
#include "PeachHtt.h"
#include "PeachWmi.h"
#include "PeachSrng.h"
#include "PeachRx.h"
#include "PeachTx.h"
#include "PeachStation.h"
#include "PeachScanSecurity.h"
#include "PeachRsn.h"
#include "PeachNet.h"

bool hakios_nw_bootarg(const char *name, void *value, int size);
extern void loader_log_line(const char *line);
extern const uint8_t *hakios_nw_fw_file(const char *dir, const char *name, uint64_t *size, int *disk_out);
extern bool hakios_pcie_radio_start(void);
extern bool hakios_pcie_radio_cycle(void);
extern void hakios_pcie_bar0(uint64_t *physical, uint64_t *size);
extern uint32_t hakios_pcie_root_command(void);
extern uint32_t hakios_pcie_config_read(uint32_t offset, uint32_t size);
extern void hakios_pcie_config_write(uint32_t offset, uint32_t size, uint32_t value);
extern uint64_t hakios_pcie_dma_map(vm_offset_t va, uint64_t size);
extern void hakios_pcie_link_record(uint32_t *debug, uint32_t *status);
extern void hakios_pcie_dma_fault_record(uint32_t *fsr, uint64_t *far, uint32_t *fsynr0);
extern void pmap_set_cache_attributes(ppnum_t pn, unsigned int cacheattr);
extern kern_return_t thread_terminate(thread_t thread);
/* XNU osfmk/vm/vm_page.h is private to osfmk. Read these counters without
 * holding the VM locks because diagnostics only need a point-in-time sample. */
extern unsigned int vm_page_free_count, vm_page_free_min;
extern unsigned int vm_page_free_target, vm_page_wire_count;

bool hakios_pk_wanted(void);
int hakios_pk_start(void);
void hakios_pk_ios_init(void);

/* ---- the log: "nw: pk: ..." in the loader's log (the host's cap-join.ps1 keeps every "nw: " line) ---- */

static void pk_note(const char *format, ...) __printflike(1, 2);
static void
pk_note(const char *format, ...)
{
	char line[224];
	va_list list;
	int n;

	strlcpy(line, "nw: pk: ", sizeof(line));
	va_start(list, format);
	n = vsnprintf(line + 8, sizeof(line) - 9, format, list);
	va_end(list);
	(void)n;
	if (line[strlen(line) - 1] != '\n') {
		strlcat(line, "\n", sizeof(line));
	}
	printf("%s", line);
}

static uint32_t
pk_arg(const char *name, uint32_t def)
{
	uint32_t v = def;

	(void)hakios_nw_bootarg(name, &v, sizeof(v));
	return v;
}

bool
hakios_pk_wanted(void)
{
	return pk_arg("nw_pk", 0) != 0;
}

/* ---- time ---- */

static uint64_t
wifi_now(void *unused)
{
	uint64_t ns;

	(void)unused;
	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / 1000;
}

static void
wifi_sleep(void *unused, unsigned us)
{
	(void)unused;
	delay_for_interval(us ? us : 1, NSEC_PER_USEC);
}

#define WIFI_TRY(expr) do { int err_ = (expr); if (err_) return err_; } while (0)

static int wifi_fault;
static unsigned wifi_phase, wifi_msi_cap;
static const char *wifi_step = "init";

/* ---- the radio's registers: BAR0 (2 MB), mapped once ---- */

static volatile uint8_t *pk_bar;
static uint64_t pk_bar_bytes;

static int
pk_bar_map(void)
{
	uint64_t pa = 0, size = 0;

	if (pk_bar != NULL) {
		return 0;
	}
	hakios_pcie_bar0(&pa, &size);
	if (pa == 0 || size < 0x200000) {
		pk_note("no BAR0 (%#llx, %#llx)", pa, size);
		return ENXIO;
	}
	{
		uint64_t page = trunc_page(pa);
		vm_offset_t va = ml_io_map_unmappable((vm_offset_t)page, (vm_size_t)(round_page(pa + size) - page), VM_WIMG_IO);

		if (va == 0) {
			return ENOMEM;
		}
		pk_bar = (volatile uint8_t *)(va + (pa - page));
	}
	pk_bar_bytes = size;
	pk_note("BAR0 %#llx, %llu KiB", pa, size >> 10);
	return 0;
}

static int
pk_bar_rd(uint32_t off, uint32_t *v)
{
	if (wifi_fault) {
		return EIO;
	}
	if ((off & 3) || off > pk_bar_bytes - 4 || pk_bar == NULL) {
		return EINVAL;
	}
	uint64_t value = 0;
	if (fuxi_gpu_access((uintptr_t)(pk_bar + off), &value, 0, 0)) return EIO;
	*v = (uint32_t)value;
	return 0;
}

static int
pk_bar_wr(uint32_t off, uint32_t v)
{
	if (wifi_fault) {
		return EIO;
	}
	if ((off & 3) || off > pk_bar_bytes - 4 || pk_bar == NULL) {
		return EINVAL;
	}
	uint64_t value = v;
	if (fuxi_gpu_access((uintptr_t)(pk_bar + off), &value, 1, 0)) return EIO;
	__asm__ volatile ("dsb sy" ::: "memory");
	return 0;
}

/* the radio's configuration space (32-bit words; the command register as 16 bits) */
static int
pk_cfg_rd(uint32_t off, uint32_t *v)
{
	*v = hakios_pcie_config_read(off, 4);
	return 0;
}

static int
pk_cfg_wr(uint32_t off, uint32_t v)
{
	if (off == 4) {
		hakios_pcie_config_write(4, 2, v & 0xffff);
	} else {
		hakios_pcie_config_write(off, 4, v);
	}
	return 0;
}

static int
wifi_poll_bar(uint32_t off, uint32_t mask, uint32_t want, unsigned ms)
{
	uint64_t end = wifi_now(NULL) + ms * 1000ull;

	do {
		uint32_t value;

		WIFI_TRY(pk_bar_rd(off, &value));
		if (value != 0xffffffffu && (value & mask) == want) {
			return 0;
		}
		wifi_sleep(NULL, 1000);
	} while (wifi_now(NULL) < end);
	return ETIMEDOUT;
}

/* ---- the radio's SMMU bank: its fault record watched (said, not acted on: the bank may be touch's, shared) ---- */

static uint32_t pk_fsr_seen;
static uint64_t pk_check_at;

static int
wifi_dma_health(void)
{
	uint64_t now = wifi_now(NULL), far = 0;
	uint32_t fsr = 0, syn = 0;

	if (now < pk_check_at) {
		return wifi_fault ? EIO : 0;
	}
	pk_check_at = now + 1000000;
	hakios_pcie_dma_fault_record(&fsr, &far, &syn);
	if ((fsr & 0xc00001feu) != 0 && fsr != pk_fsr_seen) {
		pk_note("SMMU fault record FSR %#x FAR %#llx FSYNR0 %#x (in %s)", fsr, far, syn, wifi_step);
	}
	pk_fsr_seen = fsr;
	return wifi_fault ? EIO : 0;
}

/* ---- DMA: zeroed kernel memory, normal non-cacheable on our side, mapped into the radio's IOVA window ---- */

#define WIFI_IOVA       0x20000000ull
#define WIFI_DMA_BYTES  0x920000u
#define WIFI_DMA_LIMIT  0x30000000ull
#define WIFI_IOVA_LIMIT 0xb0010000ull   /* the DDR range told to the firmware, as CNSS's host_cap on these phones */
#define WIFI_MSI_OFFSET 0x808000u
#define WIFI_RECOVERIES 3u

static uint64_t pk_dma_total;

static int
wifi_allocate_dma(void *unused, size_t bytes, PeachMhiDma *out)
{
	vm_offset_t va = 0;
	size_t rounded = round_page(bytes);
	uint64_t iova;

	(void)unused;
	if (out == NULL || bytes == 0 || rounded < bytes) {
		return ENOMEM;
	}
	if (kmem_alloc(kernel_map, &va, rounded, KMA_KOBJECT | KMA_ZERO | KMA_DATA | KMA_PERMANENT, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
		pk_note("no %lu bytes of memory for DMA", (unsigned long)rounded);
		return ENOMEM;
	}
	hakios_cache_flush((uintptr_t)va, (uintptr_t)va + rounded);
	for (vm_offset_t a = va; a < va + rounded; a += PAGE_SIZE) {
		ppnum_t pn = (ppnum_t)(kvtophys(a) >> PAGE_SHIFT);

		if (pn != 0) {
			pmap_set_cache_attributes(pn, VM_WIMG_WCOMB);
		}
	}
	__asm__ volatile ("dsb sy" ::: "memory");
	iova = hakios_pcie_dma_map(va, rounded);
	if (iova == 0 || iova + rounded > WIFI_DMA_LIMIT) {
		pk_note("no room in the radio's IOVA window for %lu bytes (%llu mapped so far)", (unsigned long)rounded, pk_dma_total);
		return ENOMEM;
	}
	pk_dma_total += rounded;
	*out = (PeachMhiDma){ (void *)va, iova, bytes };
	return 0;
}

static vm_offset_t wifi_arena;
static uint64_t wifi_arena_iova;

static PeachMhiDma
wifi_dma_part(size_t offset, size_t bytes)
{
	return (PeachMhiDma){ (void *)(wifi_arena + offset), wifi_arena_iova + offset, bytes };
}

static void
wifi_barrier(void *c)
{
	(void)c;
	__asm__ volatile ("dsb sy" ::: "memory");
}

/* ---- firmware files: fw/ (the image's, or the root's /fw and /hakios/fw) ---- */

static const uint8_t *
pk_file(const char *name, uint64_t *size)
{
	const char *base = strrchr(name, '/') ? strrchr(name, '/') + 1 : name;

	/* the Ultra's board file is bd_p1.elf; this phone's (Android's own choice, its IPC log) bd_p2.elf. nw_pk_bd=1: bdwlan.elf */
	if (strcmp(base, "bd_p1.elf") == 0) {
		base = "bd_q200.elf";
	}
	return hakios_nw_fw_file("fw", base, size, NULL);
}

static int
pk_file_read(void *c, const char *name, uint64_t off, void *to, size_t n, uint64_t *size_out)
{
	uint64_t size = 0;
	const uint8_t *file = pk_file(name, &size);

	(void)c;
	if (file == NULL) {
		return ENOENT;
	}
	if (size_out != NULL) {
		*size_out = size;
	}
	if (to == NULL || n == 0) {
		return 0;
	}
	if (off > size || n > size - off) {
		return EINVAL;
	}
	memcpy(to, file + off, n);
	return 0;
}

static int
wifi_firmware_read(void *c, uint64_t off, void *to, size_t n)
{
	return pk_file_read(c, "peach/amss20.bin", off, to, n, NULL);
}

/* the radio's address: Android's fw/wlan_mac.bin ("wlan0=2025ccacd0c9") */
static uint8_t pk_mac[6] = { 0 };

static void
pk_read_mac(void)
{
	uint64_t size = 0;
	const uint8_t *file = hakios_nw_fw_file("fw", "wlan_mac.bin", &size, NULL);
	uint8_t mac[6] = { 0 };
	unsigned digits = 0;

	if (file == NULL) {
		return;
	}
	for (uint64_t k = 0; k < size && digits < 12; k++) {
		uint8_t ch = file[k], v;

		if (ch == '=') {
			digits = 0;
			continue;
		}
		if (ch >= '0' && ch <= '9') {
			v = ch - '0';
		} else if ((ch | 0x20) >= 'a' && (ch | 0x20) <= 'f') {
			v = (ch | 0x20) - 'a' + 10;
		} else {
			continue;
		}
		mac[digits / 2] = (uint8_t)((digits & 1) ? (mac[digits / 2] << 4 | v) : v);
		digits++;
	}
	if (digits == 12) {
		memcpy(pk_mac, mac, 6);
	}
}

/* ---- the core's state (pandora_wifi.c's) ---- */

static PeachMhiFirmware wifi_firmware;
static PeachMhiDma wifi_rddm;
static uint32_t wifi_rddm_session;
static PeachMhiHost wifi_host;
static PeachWlfw wifi_wlfw;
static PeachCe wifi_ce;
static PeachHtc wifi_htc;
static PeachHtt wifi_htt;
static PeachWmi wifi_wmi;
static PeachSrng wifi_srng[PeachSrngKinds];
static PeachHttRing wifi_rxmac[2];
static unsigned wifi_rxmac_count;
static PeachRx wifi_rx;
static PeachTx wifi_tx;
static PeachStation wifi_station;
static PeachRsn wifi_rsn;
static PeachNetRequest wifi_request;
static unsigned wifi_net_attached, wifi_net_state = PeachNetStarting;
static uint32_t wifi_target_window = 0xffffffffu;
static unsigned wifi_recoveries;

static int wifi_bar_read(void *c, uint32_t o, uint32_t *v) { (void)c; WIFI_TRY(wifi_dma_health()); return pk_bar_rd(o, v); }
/* Read-only snapshots discriminate PCIe loss from a BHI device error. */
static void
wifi_bhi_snapshot(const char *where)
{
    uint32_t id=~0u, cmd=~0u, link=~0u, ls=~0u, fsr=0, syn=0;
    uint32_t reg=~0u, ver=~0u, ms=~0u, ee=~0u, status=~0u, err=~0u;
    uint64_t far=0;
    (void)pk_cfg_rd(0, &id); (void)pk_cfg_rd(4, &cmd);
    hakios_pcie_link_record(&link, &ls);
    hakios_pcie_dma_fault_record(&fsr, &far, &syn);
    (void)pk_bar_rd(0, &reg); (void)pk_bar_rd(8, &ver); (void)pk_bar_rd(0x48, &ms);
    if (wifi_firmware.bhi) {
        (void)pk_bar_rd(wifi_firmware.bhi+0x28, &ee);
        (void)pk_bar_rd(wifi_firmware.bhi+0x2c, &status);
        (void)pk_bar_rd(wifi_firmware.bhi+0x30, &err);
    }
    pk_note("BHI %s root command/status %08x", where, hakios_pcie_root_command());
    pk_note("BHI %s cfg %08x cmd %08x link %08x/%08x FSR %08x FAR %llx SYN %08x",
        where, id, cmd, link, ls, fsr, far, syn);
    pk_note("BHI %s MHI %08x/%08x status %08x off %x EE %08x BHI %08x err %08x",
        where, reg, ver, ms, wifi_firmware.bhi, ee, status, err);
}
static int
wifi_bar_write(void *c, uint32_t o, uint32_t v)
{
    uint32_t id=~0u, cmd=~0u, ee=~0u, status=~0u, lo=~0u, hi=~0u, size=~0u, root_cmd=~0u;
    (void)c;
    WIFI_TRY(wifi_dma_health());
    bool trigger = wifi_firmware.phase == 4 && wifi_firmware.bhi && o == wifi_firmware.bhi+0x18;
    if (trigger) {
        wifi_bhi_snapshot("before-bme");
        (void)pk_cfg_rd(0, &id); (void)pk_cfg_rd(4, &cmd);
        (void)pk_bar_rd(wifi_firmware.bhi+0x28, &ee);
        (void)pk_bar_rd(wifi_firmware.bhi+0x2c, &status);
        (void)pk_bar_rd(wifi_firmware.bhi+8, &lo); (void)pk_bar_rd(wifi_firmware.bhi+0xc, &hi);
        (void)pk_bar_rd(wifi_firmware.bhi+0x10, &size);
        root_cmd = hakios_pcie_root_command();
        if (root_cmd == 0xffffffffu || (root_cmd & 6u) != 6u ||
            id != 0x110e17cbu || (cmd & 6) != 2 || ee || status ||
            lo != (uint32_t)wifi_firmware.sbl.iova || hi != (uint32_t)(wifi_firmware.sbl.iova>>32) ||
            size != PEACH_MHI_SEGMENT_BYTES) {
            pk_note("BHI preflight rejected tuple %08x:%08x size %x", hi, lo, size);
            return EIO;
        }
        WIFI_TRY(pk_cfg_wr(4, (cmd & 0xffff) | 6));
        (void)pk_cfg_rd(0, &id); (void)pk_cfg_rd(4, &cmd);
        wifi_bhi_snapshot("after-bme");
        (void)pk_bar_rd(wifi_firmware.bhi+0x28, &ee);
        (void)pk_bar_rd(wifi_firmware.bhi+0x2c, &status);
        root_cmd = hakios_pcie_root_command();
        if (root_cmd == 0xffffffffu || (root_cmd & 6u) != 6u ||
            id != 0x110e17cbu || (cmd & 6) != 6 || ee || status) {
            (void)pk_cfg_wr(4, (cmd & 0xffff) & ~4u);
            pk_note("BHI stopped before doorbell after BME");
            return EIO;
        }
    }
    int err = pk_bar_wr(o, v);
    if (trigger) wifi_bhi_snapshot("after-doorbell");
    return err;
}
static void wifi_dma_sync(void *c, const PeachMhiDma *d, size_t n) { (void)c; (void)d; (void)n; __asm__ volatile ("dsb sy" ::: "memory"); }
static PeachMhiIo wifi_mhi_io = { NULL, wifi_bar_read, wifi_bar_write, wifi_dma_sync, wifi_now, wifi_sleep, 0x200000,
	                          WIFI_IOVA, WIFI_DMA_LIMIT - WIFI_IOVA };

/* ---- PCIe: our link (pcie.c), then the endpoint's interrupts off as the core wants them: INTx masked, MSI-X off ---- */

static int
wifi_mask_interrupts(void)
{
	uint32_t value, next;

	WIFI_TRY(pk_cfg_rd(4, &value));
	WIFI_TRY(pk_cfg_wr(4, (value & 0xfffbu) | 0x400));
	wifi_msi_cap = 0;
	if (value & 0x100000) {
		uint64_t visited = 0;

		WIFI_TRY(pk_cfg_rd(0x34, &next));
		next &= 255;
		for (unsigned n = 0; next && n < 48; n++) {
			uint32_t masked;

			if ((next & 3) || next < 0x40 || next > 0xfc || (visited & 1ull << (next / 4))) {
				return EINVAL;
			}
			visited |= 1ull << (next / 4);
			WIFI_TRY(pk_cfg_rd(next, &value));
			masked = value;
			if ((value & 255) == 5) {
				if (wifi_msi_cap) {
					return EINVAL;
				}
				wifi_msi_cap = next;
				masked &= ~(1u << 16);
			}
			if ((value & 255) == 0x11) {
				masked = (masked & ~(1u << 31)) | 1u << 30;
			}
			if (masked != value) {
				uint32_t check;

				WIFI_TRY(pk_cfg_wr(next, masked));
				WIFI_TRY(pk_cfg_rd(next, &check));
				if (check != masked) {
					pk_note("capability %#x: wrote %#x, reads %#x", next, masked, check);
					return EIO;
				}
			}
			next = (value >> 8) & 255;
		}
	}
	WIFI_TRY(pk_cfg_rd(4, &value));
	if ((value & 0x404) != 0x400) {
		pk_note("command register %#x after masking", value);
		return EIO;
	}
	/* memory decoding on, bus mastering off until the firmware is staged (wifi_boot_firmware) */
	WIFI_TRY(pk_cfg_wr(4, (value & 0xfff8) | 2));
	return 0;
}

static int
wifi_enable_poll_msi(void)
{
	uint32_t cap, data, check, address;
	unsigned wide, mask, data_off, mask_off;

	if (!wifi_msi_cap || !wifi_arena) {
		return ENOTSUP;
	}
	WIFI_TRY(pk_cfg_rd(wifi_msi_cap, &cap));
	if ((cap & 255) != 5 || (cap & 1u << 16) || ((cap >> 17) & 7) != 5) {
		pk_note("MSI capability %#x: not 32 vectors, or on", cap);
		return ENOTSUP;
	}
	wide = !!(cap & 1u << 23);
	mask = !!(cap & 1u << 24);
	data_off = wifi_msi_cap + (wide ? 12 : 8);
	mask_off = wifi_msi_cap + (wide ? 16 : 12);
	address = (uint32_t)(wifi_arena_iova + WIFI_MSI_OFFSET);
	*(volatile uint32_t *)(wifi_arena + WIFI_MSI_OFFSET) = 0;
	wifi_barrier(NULL);
	if (mask) {
		WIFI_TRY(pk_cfg_wr(mask_off, 0xffffffffu));
	}
	WIFI_TRY(pk_cfg_wr(wifi_msi_cap + 4, address));
	if (wide) {
		WIFI_TRY(pk_cfg_wr(wifi_msi_cap + 8, 0));
	}
	WIFI_TRY(pk_cfg_rd(data_off, &data));
	WIFI_TRY(pk_cfg_wr(data_off, data & 0xffff0000u));
	cap = (cap & ~(7u << 20 | 1u << 26)) | 5u << 20 | 1u << 16;
	WIFI_TRY(pk_cfg_wr(wifi_msi_cap, cap));
	WIFI_TRY(pk_cfg_rd(wifi_msi_cap, &check));
	if (check != cap) {
		pk_note("MSI control wrote %#x reads %#x", cap, check);
		return EIO;
	}
	WIFI_TRY(pk_cfg_rd(wifi_msi_cap + 4, &check));
	if (check != address) {
		return EIO;
	}
	if (mask) {
		WIFI_TRY(pk_cfg_wr(mask_off, 0));
	}
	pk_note("MSI 32 vectors -> our IOVA %#x (polled)", address);
	return 0;
}

static int
wifi_reset_endpoint(void)
{
	uint32_t command;

	WIFI_TRY(pk_cfg_rd(4, &command));
	WIFI_TRY(pk_cfg_wr(4, command & 0xfffbu));
	wifi_sleep(NULL, 10000);
	if (!hakios_pcie_radio_cycle()) {
		pk_note("the radio does not come back from its power cycle");
		return EIO;
	}
	WIFI_TRY(wifi_mask_interrupts());
	wifi_target_window = 0xffffffffu;
	return 0;
}

/* ---- the target's register window: BAR0 + 0x80000, selected at BAR0 + 0x3278 (cnss2/pci.c) ---- */

static int
wifi_target_offset(uint32_t target, uint32_t *bar)
{
	if ((target & 3) || target >= 0x2000000) {
		return EINVAL;
	}
	WIFI_TRY(wifi_dma_health());
	if (target < 0x80000) {
		*bar = target;
		return 0;
	}
	{
		uint32_t window = 0x40000000u | ((target >> 19) & 0x3f);

		if (window != wifi_target_window) {
			uint32_t check;

			WIFI_TRY(pk_bar_wr(0x3278, window));
			WIFI_TRY(pk_bar_rd(0x3278, &check));
			if (check != window) {
				pk_note("target window wanted %#x reads %#x", window, check);
				return EIO;
			}
			wifi_target_window = window;
		}
	}
	*bar = 0x80000 + (target & 0x7ffff);
	return 0;
}

static int
wifi_target_read(void *c, uint32_t target, uint32_t *value)
{
	uint32_t bar;

	(void)c;
	WIFI_TRY(wifi_target_offset(target, &bar));
	return pk_bar_rd(bar, value);
}

static int
wifi_target_write(void *c, uint32_t target, uint32_t value)
{
	uint32_t bar;

	(void)c;
	WIFI_TRY(wifi_target_offset(target, &bar));
	WIFI_TRY(pk_bar_wr(bar, value));
	wifi_barrier(NULL);
	return 0;
}

static void
wifi_wlfw_log(void *c, const char *s, uint32_t a, uint32_t b)
{
	(void)c;
	pk_note("%s %#x %#x", s, a, b);
}

static const PeachWlfwOps wifi_wlfw_ops = { NULL, wifi_allocate_dma, pk_file_read, wifi_wlfw_log, WIFI_IOVA, WIFI_IOVA_LIMIT - WIFI_IOVA };

/* ---- the data path's callbacks ---- */

static int
wifi_packet_receive(void *c, const void *packet, size_t bytes, const PeachRxInfo *info)
{
	(void)c;
	if (wifi_station.security == PeachStationWpa2Psk) {
		if (peach_rsn_receive(&wifi_rsn, packet, bytes, info)) {
			peach_net_receive(packet, bytes);
		}
	} else if (wifi_station.phase == PeachStationOpenAssociated && wifi_tx.authorized && !info->encrypted &&
	    !memcmp(info->transmitter, wifi_station.bssid, 6)) {
		const PeachHttPeer *p = peach_htt_peer(&wifi_htt, 0, wifi_station.bssid);

		if (p && p->generation == wifi_station.peer_generation && p->peer == info->peer) {
			peach_net_receive(packet, bytes);
		}
	}
	return 0;
}

/*
 * (2026-12-06) block-ack: the AP's ADDBA request (noted by peach_station_poll) answered here, in the worker's top loop
 * only -- the answer sends WMI commands and waits, and protocol progress runs inside every WMI wait. Fresh REO
 * descriptor storage comes from a 16 KiB pool (32 uses); a used-up pool is replaced (DMA memory here is permanent).
 */
static unsigned wifi_ba_watch;
static uint64_t wifi_ba_rx_mark, wifi_ba_drop_mark;

static void
wifi_wbm_returns_note(void)
{
    static uint64_t seen[2][4][32];
    for (unsigned source = 0; source < 2; source++) {
        for (unsigned reason = 0; reason < 4; reason++) {
            for (unsigned code = 0; code < 32; code++) {
                uint64_t count = wifi_rx.wbm_returns[source][reason][code];
                if (count != seen[source][reason][code]) {
                    seen[source][reason][code] = count;
                    pk_note("RX WBM source %u push %u code %u count %llu", source + 1, reason, code, count);
                }
            }
        }
    }
}

static void
wifi_rx_drops_note(const char *why)
{
	char line[200];
	int n = snprintf(line, sizeof(line), "RX drops (%s): rules", why);

	for (unsigned b = 0; b < 11 && n < (int)sizeof(line) - 12; b++) {
		if (wifi_rx.drop_why[b]) {
			n += snprintf(line + n, sizeof(line) - (size_t)n, " %u:%u", b, wifi_rx.drop_why[b]);
		}
	}
	n += snprintf(line + n, sizeof(line) - (size_t)n, ", links %u/%u/%u, REO errors", wifi_rx.drop_links[0],
	    wifi_rx.drop_links[1], wifi_rx.drop_links[2]);
	for (unsigned e = 0; e < 32 && n < (int)sizeof(line) - 12; e++) {
		if (wifi_rx.drop_reo_error[e]) {
			n += snprintf(line + n, sizeof(line) - (size_t)n, " %u:%u", e, wifi_rx.drop_reo_error[e]);
		}
	}
	pk_note("%s", line);
	pk_note("RX last drop: d %08x %08x %08x %08x %08x %08x %08x %08x, mpdu flags %08x, msdu end %08x",
	    wifi_rx.drop_last[0], wifi_rx.drop_last[1], wifi_rx.drop_last[2], wifi_rx.drop_last[3], wifi_rx.drop_last[4],
	    wifi_rx.drop_last[5], wifi_rx.drop_last[6], wifi_rx.drop_last[7], wifi_rx.drop_last_flags, wifi_rx.drop_last_end);
}

/* (2026-12-06) after block-ack: 40 drops with (almost) nothing delivered = the BA queue does not work here -> DELBA,
 * the old queue back, and no more block-ack this boot; 200 delivered = it works */
static int
wifi_ba_check(void)
{
	int err = 0;

	if (!wifi_ba_watch) {
		return 0;
	}
	if (wifi_rx.received - wifi_ba_rx_mark >= 200) {
		wifi_ba_watch = 0;
		pk_note("block-ack: working (%llu delivered, %llu dropped since)", wifi_rx.received - wifi_ba_rx_mark,
		    wifi_rx.discarded - wifi_ba_drop_mark);
		wifi_rx_drops_note("block-ack working");
	} else if (wifi_rx.discarded - wifi_ba_drop_mark >= 40 && wifi_rx.received - wifi_ba_rx_mark < 4) {
		wifi_ba_watch = 0;
		wifi_rx_drops_note("block-ack broke RX");
		for (unsigned tid = 0; tid < 8 && !err; tid++) {
			err = peach_station_block_ack_off(&wifi_station, tid);
		}
		peach_station_ba_enable = 0;
		pk_note("block-ack: taken back (DELBA, old queues, error %d); declined for the rest of this boot", err);
	}
	return err;
}

static int
wifi_block_ack(void)
{
	PeachStation *s = &wifi_station;
	unsigned done = s->ba_answered + s->ba_declined + s->ba_failed;
	int err;

	if (peach_station_ba_pool.bytes == NULL || (peach_station_ba_pool_used + 1) * 512u > peach_station_ba_pool.capacity) {
		PeachMhiDma pool;

		if (wifi_allocate_dma(NULL, 16384, &pool) == 0) {
			peach_station_ba_pool = pool;
			peach_station_ba_pool_used = 0;
		}
	}
	err = peach_station_block_ack(s);
	if (s->ba_answered + s->ba_declined + s->ba_failed != done && s->ba_last_status == 0 && s->ba_last_error == 0) {
		wifi_ba_watch = 1;
		wifi_ba_rx_mark = wifi_rx.received;
		wifi_ba_drop_mark = wifi_rx.discarded;
	}
	if (s->ba_answered + s->ba_declined + s->ba_failed != done) {
		pk_note("block-ack: ADDBA token %u TID %u (AP asks %u, timeout %u, SSN %u) -> status %u, window %u, error %d; "
		    "answered %u declined %u failed %u, %u requests (%u while busy), %u DELBA",
		    s->ba_token, s->ba_last_tid, (s->ba_params >> 6) & 1023, s->ba_timeout, s->ba_ssn, s->ba_last_status,
		    s->ba_last_window, s->ba_last_error, s->ba_answered, s->ba_declined, s->ba_failed, s->ba_requests, s->ba_busy,
		    s->ba_delba);
	}
	return err;
}

static unsigned pk_polls, pk_poll_most, pk_tx_refused;
static uint64_t pk_rx_us;

static int
wifi_protocol_progress(void *c)
{
	int err;

	(void)c;
	err = peach_wlfw_poll(&wifi_wlfw);
	if (!err) {
		err = peach_wmi_poll_management(&wifi_wmi);
	}
	if (!err) {
		/* (12-06) speed diagnosis: polls, the most packets one poll found, time spent handing them to the stack */
		uint64_t before = wifi_rx.received, began = wifi_now(NULL), took;

		err = peach_rx_poll(&wifi_rx, wifi_packet_receive, NULL);
		took = wifi_now(NULL) - began;
		pk_polls++;
		if (wifi_rx.received - before > pk_poll_most) {
			pk_poll_most = (unsigned)(wifi_rx.received - before);
		}
		if (wifi_rx.received != before) {
			pk_rx_us += took;
		}
	}
	if (!err) {
		err = peach_tx_poll(&wifi_tx);
	}
	if (!err) {
		(void)peach_station_poll(&wifi_station);
	}
	if (!err && !wifi_station.error && wifi_tx.authorized) {
		err = peach_net_transmit(&wifi_tx);
	}
	return err;
}

static int
wifi_service_receive(void *c, unsigned service, const void *p, size_t n)
{
	(void)c;
	if (service == 0x100) {
		peach_wmi_receive(&wifi_wmi, p, n);
		if (wifi_wmi.error) {
			pk_note("WMI error %d at event %#x (%lu bytes)", wifi_wmi.error, wifi_wmi.last_event, (unsigned long)n);
		}
		return wifi_wmi.error;
	}
	if (service == 0x300) {
		peach_htt_receive(&wifi_htt, p, n);
		if (wifi_htt.error) {
			pk_note("HTT error %d at message %#x (%lu bytes)", wifi_htt.error, wifi_htt.last_message, (unsigned long)n);
		}
		return wifi_htt.error;
	}
	return PeachCeProtocol;
}

static const PeachCeOps wifi_ce_ops = { NULL, wifi_target_read, wifi_target_write, wifi_barrier, peach_htc_receive, &wifi_htc };
static const PeachHtcOps wifi_htc_ops = { NULL, wifi_protocol_progress, wifi_now, wifi_sleep, wifi_wlfw_log, wifi_service_receive };
static const PeachWmiOps wifi_wmi_ops = { NULL, wifi_allocate_dma, wifi_barrier, wifi_wlfw_log, WIFI_IOVA, WIFI_DMA_LIMIT - WIFI_IOVA };
static int wifi_srng_health(void *c) { (void)c; return wifi_dma_health(); }
static const PeachSrngOps wifi_srng_ops = { NULL, wifi_target_read, wifi_target_write, wifi_srng_health, wifi_barrier };

static int
wifi_prepare_srng(void)
{
	/* (12-08 txq2) TCL TX and its completions 128 -> 512: room for PEACH_TX_BUFFERS (256) in flight */
	static const unsigned entries[PeachSrngKinds] = { 512, 128, 512, 512, 512, 128, 1024, 512, 512 };
	PeachMhiDma memory, rx_memory, tx_memory;
	size_t total = 0, offset = 0;
	int rx_err;

	for (unsigned i = 0; i < PeachSrngKinds; i++) {
		total += peach_srng_bytes(i, entries[i]);
	}
	WIFI_TRY(wifi_allocate_dma(NULL, total, &memory));
	for (unsigned i = 0; i < PeachSrngKinds; i++) {
		size_t bytes = peach_srng_bytes(i, entries[i]);
		PeachMhiDma part = { (unsigned char *)memory.bytes + offset, memory.iova + offset, bytes };

		WIFI_TRY(peach_srng_prepare(&wifi_srng[i], i, entries[i], part, &wifi_srng_ops));
		offset += bytes;
	}
	WIFI_TRY(wifi_allocate_dma(NULL, PEACH_RX_DMA_BYTES, &rx_memory));
	rx_err = peach_rx_prepare(&wifi_rx, wifi_srng, rx_memory);
	if (rx_err) {
		pk_note("REO prepare failed %d at %#x value %#x", rx_err, wifi_rx.last_register, wifi_rx.last_value);
		return EIO;
	}
	WIFI_TRY(wifi_allocate_dma(NULL, PEACH_TX_DMA_BYTES, &tx_memory));
	WIFI_TRY(peach_tx_prepare(&wifi_tx, wifi_srng, &wifi_htt, tx_memory, wifi_wmi.radio.lmac, wifi_wmi.radio.pdev));
	for (unsigned i = 0; i < PeachSrngKinds; i++) {
		if (wifi_srng[i].lmac) {
			continue;
		}
		WIFI_TRY(peach_srng_start_host(&wifi_srng[i]));
	}
	WIFI_TRY(peach_srng_seed_idle(&wifi_srng[PeachSrngIdleLink], wifi_rx.links, PEACH_RX_LINKS));
	pk_note("host REO/TCL/WBM rings and idle pool ready before WMI INIT");
	return 0;
}

static int
wifi_setup_rxmac(void)
{
	enum { entries = 4096, bytes = entries * 8 + 128 };
	PeachMhiDma memory;

	wifi_rxmac_count = 1;   /* SINGLE mode: one PHY */
	WIFI_TRY(wifi_allocate_dma(NULL, bytes * wifi_rxmac_count, &memory));
	memset(memory.bytes, 0, bytes * wifi_rxmac_count);
	for (unsigned i = 0; i < wifi_rxmac_count; i++) {
		unsigned char *p = (unsigned char *)memory.bytes + i * bytes;
		uint64_t base = memory.iova + i * bytes;

		wifi_rxmac[i] = (PeachHttRing){
			{ p, base, entries * 8 }, { p + entries * 8, base + entries * 8, 4 },
			{ p + entries * 8 + 64, base + entries * 8 + 64, 4 },
			i + 1, 0, PeachHttSwToHw, entries, 2
		};
		WIFI_TRY(peach_htt_setup_ring(&wifi_htt, &wifi_rxmac[i]));
	}
	pk_note("%u firmware-owned RXMAC ring setups submitted", wifi_rxmac_count);
	return 0;
}

static int
wifi_setup_srng(void)
{
	int err = peach_tx_start(&wifi_tx);

	if (err) {
		pk_note("TX prepare failed %d", err);
		return EIO;
	}
	err = peach_srng_start_lmac(&wifi_srng[PeachSrngRxBuffer], &wifi_htt, 0, 5, PeachHttSwToSw);
	if (!err) {
		err = wifi_setup_rxmac();
	}
	if (!err) {
		err = peach_srng_start_lmac(&wifi_srng[PeachSrngRxException], &wifi_htt, wifi_wmi.radio.pdev, 7, PeachHttHwToSw);
	}
	if (err) {
		pk_note("HTT SRING_SETUP failed %d, pdev %u ring %u status %#x message %#x", err, wifi_htt.setup_pdev,
		    wifi_htt.setup_id, wifi_htt.setup_status, wifi_htt.last_message);
		return EIO;
	}
	err = peach_rx_start(&wifi_rx, &wifi_htt, wifi_wmi.radio.pdev, wifi_wmi.peer_metadata_version);
	if (err) {
		pk_note("RX start failed %d, in flight %u", err, wifi_rx.in_flight);
		return EIO;
	}
	return 0;
}

static int
wifi_stage_firmware(void)
{
	uint64_t bytes = 0, amss;
	unsigned count;
	int err;

	wifi_step = "stage Peach firmware";
	WIFI_TRY(pk_file_read(NULL, "peach/amss20.bin", 0, NULL, 0, &bytes));
	if (bytes <= PEACH_MHI_SEGMENT_BYTES) {
		return EINVAL;
	}
	amss = bytes - PEACH_MHI_SEGMENT_BYTES;
	count = (unsigned)((amss + PEACH_MHI_SEGMENT_BYTES - 1) / PEACH_MHI_SEGMENT_BYTES);
	if (count > PEACH_MHI_MAX_SEGMENTS || (count + 1ull) * PEACH_MHI_SEGMENT_BYTES > 0x800000) {
		return EFBIG;
	}
	wifi_firmware.sbl = wifi_dma_part(0, PEACH_MHI_SEGMENT_BYTES);
	for (unsigned i = 0; i < count; i++) {
		wifi_firmware.amss[i] = wifi_dma_part((i + 1) * PEACH_MHI_SEGMENT_BYTES, PEACH_MHI_SEGMENT_BYTES);
	}
	wifi_firmware.vectors = wifi_dma_part(0x800000, 0x1000);
	err = peach_mhi_firmware_stage(&wifi_firmware, wifi_firmware_read, NULL, bytes);
	pk_note("firmware stage %d, %llu bytes", err, bytes);
	if (err) {
		return EINVAL;
	}
	wifi_phase = 5;
	return 0;
}

static void
wifi_rddm_reason(void)
{
	const size_t bytes = 0x600000;
	uint32_t header[2];
	size_t offset;
	int err;

	if (!wifi_rddm.bytes || !wifi_rddm_session) {
		return;
	}
	err = peach_mhi_read_rddm(&wifi_firmware, &wifi_mhi_io, wifi_rddm_session);
	pk_note("RDDM result %d status %#x", err, wifi_firmware.last_status);
	if (err) {
		return;
	}
	wifi_barrier(NULL);
	memcpy(header, wifi_rddm.bytes, sizeof(header));
	pk_note("RDDM version %u header %#x", header[0], header[1]);
	if (header[1] < 8 || header[1] > 8 + 12 * 64 || (header[1] - 8) % 64) {
		return;
	}
	offset = header[1];
	for (unsigned i = 0; i < (header[1] - 8) / 64; i++) {
		const unsigned char *entry = (unsigned char *)wifi_rddm.bytes + 8 + i * 64;
		uint64_t size;

		memcpy(&size, entry + 16, sizeof(size));
		if (size > bytes - offset) {
			return;
		}
		pk_note("RDDM file %.20s size %#llx offset %#lx", entry + 44, size, (unsigned long)offset);
		if (!memcmp(entry + 44, "Q6-SFR.bin", 11)) {
			const char *text = (const char *)wifi_rddm.bytes + offset;
			unsigned length = size > 640 ? 640 : (unsigned)size;

			for (unsigned at = 0; at < length; at += 160) {
				pk_note("firmware reason: %.*s", (int)(length - at > 160 ? 160 : length - at), text + at);
			}
		}
		offset += (size_t)size;
	}
}

static void
wifi_mhi_failure(void)
{
	uint32_t status = 0, debug[6] = { 0 };

	if (wifi_phase < 6 || wifi_fault) {
		return;
	}
	pk_note("layer errors CE/HTC/WMI/HTT/RX/TX %d/%d/%d/%d/%d/%d, events WMI %#x HTT %#x", wifi_ce.error, wifi_htc.error,
	    wifi_wmi.error, wifi_htt.error, wifi_rx.error, wifi_tx.error, wifi_wmi.last_event, wifi_htt.last_message);
	if (wifi_tx.error) {
		const uint32_t *d = wifi_tx.last_descriptor;

		pk_note("TX last completion %#x %#x %#x %#x %#x %#x %#x %#x", d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]);
	}
	if (wifi_rx.error) {
		const uint32_t *d = wifi_rx.last_descriptor;

		pk_note("RX last register/value %#x %#x descriptor %#x %#x %#x %#x %#x %#x %#x %#x", wifi_rx.last_register, wifi_rx.last_value,
		    d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]);
		/* (pk22) which PeachRx.c check stopped RX; strays skipped so far (+ the last one) */
		pk_note("RX stopped by PeachRx.c line %u; HTC line %u; strays %u (last at line %u: %#x %#x %#x %#x)",
		    wifi_rx.invalid_line, wifi_htc.bad_line, wifi_rx.stray, wifi_rx.stray_line,
		    wifi_rx.stray_last[0], wifi_rx.stray_last[1], wifi_rx.stray_last[2], wifi_rx.stray_last[7]);
	}
	(void)pk_bar_rd(0x48, &status);
	pk_note("MHI state %u EE %u status %#x, MSI word %#x", wifi_host.state, wifi_host.environment, status,
	    wifi_arena ? *(volatile uint32_t *)(wifi_arena + WIFI_MSI_OFFSET) : 0);
	for (unsigned i = 0; i < 6; i++) {
		if (pk_bar_rd(wifi_firmware.bhi + 0x28 + i * 4, &debug[i])) {
			return;
		}
	}
	pk_note("BHI EE/status/error/debug %#x %#x %#x %#x %#x %#x", debug[0], debug[1], debug[2], debug[3], debug[4], debug[5]);
	if (debug[0] == 3) {
		wifi_rddm_reason();
	}
}

/* ---- the bring-up (pandora_wifi.c's order) ---- */

static int
wifi_boot_firmware(PeachMhiDma calibration)
{
	uint32_t session;
	int err;

	wifi_firmware.phase = 0;
	WIFI_TRY(wifi_stage_firmware());
	wifi_step = "BHI SBL download";
	read_random(&session, sizeof(session));
	session = (session & 0x3fffffffu) | 1;
	err = peach_mhi_download_sbl(&wifi_firmware, &wifi_mhi_io, session);
	if (err) {
		wifi_bhi_snapshot("failed");
		pk_note("BHI result %d, status %#x", err, wifi_firmware.last_status);
		return EIO;
	}
	wifi_step = "configure polled MSI delivery";
	WIFI_TRY(wifi_enable_poll_msi());
	wifi_phase = 6;
	wifi_step = "MHI READY/M0";
	err = peach_mhi_host_start(&wifi_host, &wifi_mhi_io, wifi_dma_part(0x810000, PEACH_MHI_HOST_BYTES), wifi_barrier);
	if (err) {
		pk_note("MHI host start %d (state %u EE %u)", err, wifi_host.state, wifi_host.environment);
		return EIO;
	}
	WIFI_TRY(wifi_poll_bar(wifi_firmware.bhi + 0x28, 0xffffffffu, 1, 10000));
	wifi_step = "prearm firmware crash reason";
	if (!wifi_rddm.bytes) {
		WIFI_TRY(wifi_allocate_dma(NULL, 0x601000, &wifi_rddm));
	}
	{
		PeachMhiDma dump = { wifi_rddm.bytes, wifi_rddm.iova, 0x600000 };
		PeachMhiDma vectors = { (unsigned char *)wifi_rddm.bytes + 0x600000, wifi_rddm.iova + 0x600000, 0x1000 };

		read_random(&wifi_rddm_session, sizeof(wifi_rddm_session));
		wifi_rddm_session = (wifi_rddm_session & 0x3fffffffu) | 1;
		err = peach_mhi_prepare_rddm(&wifi_firmware, &wifi_mhi_io, dump, vectors, wifi_rddm_session);
		if (err) {
			pk_note("RDDM prepare failed: %d", err);
			return EIO;
		}
	}
	wifi_phase = 7;
	wifi_step = "BHIe AMSS download";
	read_random(&session, sizeof(session));
	session = (session & 0x3fffffffu) | 1;
	err = peach_mhi_download_amss(&wifi_firmware, &wifi_mhi_io, session);
	if (err) {
		pk_note("BHIe result %d, status %#x", err, wifi_firmware.last_status);
		return EIO;
	}
	WIFI_TRY(wifi_poll_bar(wifi_firmware.bhi + 0x28, 0xffffffffu, 2, 10000));
	wifi_step = "MHI IPCR channels";
	if (peach_wlfw_init(&wifi_wlfw, &wifi_host, &wifi_wlfw_ops)) {
		return EIO;
	}
	wifi_wlfw.calibration = calibration;
	wifi_wlfw.calibration_done = calibration.bytes != NULL;
	err = peach_mhi_host_open_ipcr(&wifi_host);
	if (err) {
		pk_note("MHI IPCR open failed: %d", err);
		return EIO;
	}
	wifi_phase = 8;
	wifi_step = "QRTR/WLFW bootstrap";
	err = peach_wlfw_bootstrap(&wifi_wlfw);
	if (err) {
		pk_note("WLFW phase %u failed: %d (QMI %#x result %u remote %u)", wifi_wlfw.phase, err, wifi_wlfw.message,
		    wifi_wlfw.result, wifi_wlfw.remote_error);
		return EIO;
	}
	wifi_phase = 9;
	return 0;
}

/* Log changed scan results once. No passwords, keys or frame bodies. */
static void
wifi_scan_security_note(const PeachWmi *w)
{
	static uint32_t previous;
	static unsigned have_previous;
	uint32_t signature = w->bss_count;
	unsigned flags[PEACH_WMI_BSS_ENTRIES], usable[PEACH_WMI_BSS_ENTRIES];
	unsigned open = 0, wpa2 = 0, other = 0;

	for (unsigned i = 0; i < w->bss_count && i < PEACH_WMI_BSS_ENTRIES; i++) {
		const PeachWmiBss *b = &w->bss[i];
		size_t bytes = b->ie_bytes <= sizeof(b->ies) ? b->ie_bytes : sizeof(b->ies);
		uint32_t hash = 2166136261u;
		flags[i] = peach_scan_security(b->capability, b->ies, bytes,
		    b->ies_truncated || b->ie_bytes > sizeof(b->ies));
		usable[i] = b->ie_bytes <= sizeof(b->ies) ?
		    ((!peach_station_candidate(b, PeachStationOpen) ? 1u : 0u) |
		    (!peach_station_candidate(b, PeachStationWpa2Psk) ? 2u : 0u)) : 0;
		if (usable[i] & 1) open++;
		else if (usable[i] & 2) wpa2++;
		else other++;
		for (unsigned j = 0; j < sizeof(b->bssid); j++) hash = (hash ^ b->bssid[j]) * 16777619u;
		hash = (hash ^ b->frequency) * 16777619u;
		hash = (hash ^ flags[i]) * 16777619u;
		hash = (hash ^ usable[i]) * 16777619u;
		hash = (hash ^ peach_scan_name_id(b->ssid, b->ssid_bytes <= 32 ? b->ssid_bytes : 32)) * 16777619u;
		signature ^= hash;
	}
	if (have_previous && previous == signature) return;
	previous = signature; have_previous = 1;
	pk_note("scan security usable open/WPA2/other %u/%u/%u", open, wpa2, other);
	for (unsigned i = 0; i < w->bss_count && i < PEACH_WMI_BSS_ENTRIES; i++) {
		const PeachWmiBss *b = &w->bss[i];
		unsigned n = b->ssid_bytes < 32 ? b->ssid_bytes : 32;
		pk_note("scan security %u MHz flags %#x usable %#x SSID-id %#x", b->frequency, flags[i], usable[i],
		    peach_scan_name_id(b->ssid, n));
	}
}

static int
wifi_mission_start(PeachMhiDma calibration)
{
	PeachMhiDma ce_dma;
	int err;

	hakios_sta_set_country(0);
	WIFI_TRY(wifi_boot_firmware(calibration));
	wifi_step = "prepare CE DMA";
	WIFI_TRY(wifi_allocate_dma(NULL, PEACH_CE_DMA_BYTES, &ce_dma));
	if (peach_ce_prepare(&wifi_ce, ce_dma, &wifi_ce_ops) || peach_htc_init(&wifi_htc, &wifi_ce, &wifi_htc_ops) ||
	    peach_htt_init(&wifi_htt, &wifi_htc) || peach_wmi_init(&wifi_wmi, &wifi_htc, &wifi_wmi_ops)) {
		return EIO;
	}
	wifi_step = "WLFW WLAN_CFG/MISSION";
	if (peach_wlfw_wlan_enable(&wifi_wlfw, pk_mac)) {
		pk_note("WLAN_CFG/MISSION refused (QMI %#x result %u remote %u)", wifi_wlfw.message, wifi_wlfw.result,
		    wifi_wlfw.remote_error);
		return EIO;
	}
	wifi_phase = 10;
	wifi_step = "Peach CE rings";
	err = peach_ce_start(&wifi_ce);
	if (err) {
		pk_note("CE setup failed %d at %#x value %#x", err, wifi_ce.last_register, wifi_ce.last_value);
		return EIO;
	}
	wifi_phase = 11;
	wifi_step = "HTC READY and WMI/HTT connect";
	err = peach_htc_bootstrap(&wifi_htc);
	if (err) {
		pk_note("HTC failed: %d, CE %d at %#x value %#x", err, wifi_ce.error, wifi_ce.last_register, wifi_ce.last_value);
		return EIO;
	}
	wifi_phase = 12;
	wifi_step = "WMI services and PHY capabilities";
	err = peach_wmi_wait_services(&wifi_wmi);
	if (err) {
		pk_note("WMI capabilities failed: %d event %#x tag %u", err, wifi_wmi.last_event, wifi_wmi.last_tag);
		return EIO;
	}
	wifi_step = "host REO setup before WMI INIT";
	WIFI_TRY(wifi_prepare_srng());
	wifi_step = "WMI SERVICE_READY/INIT/READY";
	err = peach_wmi_bootstrap(&wifi_wmi);
	if (err) {
		pk_note("WMI phase %u failed: %d event %#x tag %u", wifi_wmi.phase, err, wifi_wmi.last_event, wifi_wmi.last_tag);
		return EIO;
	}
	pk_note("WMI READY: MAC %02x:%02x:%02x:%02x:%02x:%02x, radio pdev %u lmac %u mode %u, peer metadata v%u",
	    wifi_wmi.mac[0], wifi_wmi.mac[1], wifi_wmi.mac[2], wifi_wmi.mac[3], wifi_wmi.mac[4], wifi_wmi.mac[5],
	    wifi_wmi.radio.pdev, wifi_wmi.radio.lmac, wifi_wmi.radio.mode, wifi_wmi.peer_metadata_version);
	wifi_phase = 13;
	wifi_step = "HTT version negotiation";
	err = peach_htt_negotiate(&wifi_htt);
	if (err) {
		pk_note("HTT failed: %d", err);
		return EIO;
	}
	wifi_phase = 14;
	wifi_step = "management RX refill";
	WIFI_TRY(peach_wmi_start_management(&wifi_wmi, &wifi_htt));
	wifi_step = "Peach UMAC/LMAC SRNG setup";
	WIFI_TRY(wifi_setup_srng());
	if (peach_station_init(&wifi_station, &wifi_wmi, &wifi_htt, &wifi_rx, &wifi_tx)) {
		return EIO;
	}
	wifi_phase = 15;
	if (pk_arg("nw_pk_cc", 1) != 0) {
		/*
		 * (12-06) the firmware's regdb default is CN: no 5 GHz channels 100-140, where Swiss routers often sit. CH asked
		 * before the first scan (a rules change during a scan is fatal to it); refused = the old rules asked back.
		 */
		const PeachWmiRegDomain *r = &wifi_wmi.regulatory[wifi_wmi.radio.phy];

		wifi_step = "country CH";
		err = peach_wmi_set_country(&wifi_wmi, "CH");
		pk_note("country CH: %d, rules now %c%c (%u + %u)", err, r->alpha2 & 0xff, (r->alpha2 >> 8) & 0xff, r->count_2g,
		    r->count_5g);
		if (wifi_wmi.error) {
			return EIO;
		}
	}
	wifi_step = "regulatory rules and passive scan";
	err = peach_wmi_passive_scan(&wifi_wmi);
	if (!err || err == PeachWmiScanFailed) {
		const PeachWmiRegDomain *r = &wifi_wmi.regulatory[wifi_wmi.radio.phy];
		if (r->valid) hakios_sta_set_country((uint16_t)r->alpha2);
	}
	if (err && err != PeachWmiScanFailed) {
		pk_note("passive scan failed %d, event %#x reason %u started %u", err, wifi_wmi.scan_event, wifi_wmi.scan_reason,
		    wifi_wmi.scan_started);
		return EIO;
	}
	wifi_phase = 16;
	if (err == PeachWmiScanFailed) {
		pk_note("the firmware ended the first scan, event %#x reason %u; a new one may be asked", wifi_wmi.scan_event,
		    wifi_wmi.scan_reason);
		return 0;
	}
	pk_note("scan heard %u networks (first scan)", wifi_wmi.bss_count);
	wifi_scan_security_note(&wifi_wmi);
	return 0;
}

static int
wifi_start(void)
{
	PeachMhiDma arena, calibration;
	int err;

	wifi_step = "power and link (pcie.c)";
	if (!hakios_pcie_radio_start()) {
		pk_note("the radio does not come up (pcie.c)");
		return EIO;
	}
	WIFI_TRY(pk_bar_map());
	WIFI_TRY(wifi_mask_interrupts());
	pk_note("link up; MSI capability %#x; DMA next", wifi_msi_cap);
	wifi_step = "DMA arena";
	WIFI_TRY(wifi_allocate_dma(NULL, WIFI_DMA_BYTES, &arena));
	wifi_arena = (vm_offset_t)arena.bytes;
	wifi_arena_iova = arena.iova;
	pk_note("arena IOVA %#llx (%#x bytes)", wifi_arena_iova, WIFI_DMA_BYTES);
	WIFI_TRY(wifi_boot_firmware((PeachMhiDma){ 0 }));
	wifi_step = "cold boot calibration";
	err = peach_wlfw_calibrate(&wifi_wlfw);
	if (err) {
		pk_note("calibration failed %d, QMI %#x remote %u", err, wifi_wlfw.message, wifi_wlfw.remote_error);
		return EIO;
	}
	calibration = wifi_wlfw.calibration;
	WIFI_TRY(wifi_reset_endpoint());
	pk_note("endpoint reset after calibration; CAL DMA kept (IOVA %#llx)", calibration.iova);
	return wifi_mission_start(calibration);
}

/* ---- joining, leaving, recovering (pandora_wifi.c's) ---- */

static int wifi_restart_mission(PeachMhiDma calibration);

static int
pk_bss_score(const PeachWmiBss *b)
{
	return b->rssi + (b->frequency > 4900 && b->rssi >= -72 ? 15 : 0);
}

static unsigned
wifi_select_bss(const PeachControlJoinData *j)
{
	unsigned selected = PEACH_WMI_BSS_ENTRIES;

	for (unsigned i = 0; i < wifi_wmi.bss_count; i++) {
		const PeachWmiBss *b = &wifi_wmi.bss[i];
		int rejected;

		if (b->ssid_bytes != j->ssid_bytes || memcmp(b->ssid, j->ssid, j->ssid_bytes) ||
		    (j->bssid_valid && memcmp(b->bssid, j->bssid, 6))) {
			continue;
		}
		rejected = peach_station_candidate(b, j->security);
		if (rejected) {
			pk_note("candidate refused %d: %u MHz capability %#x DTIM %u IE bytes/cut %u/%u", rejected, b->frequency,
			    b->capability, b->dtim_period, b->ie_bytes, b->ies_truncated);
			continue;
		}
		/* (12-06) 5 GHz first while it is usable (-72 dBm or better): less crowded, room for faster rates */
		if (selected == PEACH_WMI_BSS_ENTRIES || pk_bss_score(b) > pk_bss_score(&wifi_wmi.bss[selected])) {
			selected = i;
		}
	}
	return selected;
}

static int
wifi_connection_request(void)
{
	PeachControlJoinData *j;
	unsigned selected;
	int err = 0;

	if (!peach_net_take_request(&wifi_request)) {
		return 0;
	}
	if (wifi_request.action == PeachControlScan) {
		wifi_step = "requested passive scan";
		err = peach_wmi_passive_scan(&wifi_wmi);
		if (err == PeachWmiScanFailed) {
			peach_net_status(&wifi_wmi, wifi_net_state, EAGAIN);
			return 0;
		}
		if (!err) {
			pk_note("scan heard %u networks", wifi_wmi.bss_count);
			wifi_scan_security_note(&wifi_wmi);
			peach_net_status(&wifi_wmi, wifi_net_state, 0);
		}
		return err;
	}
	if (wifi_request.action == PeachControlJoin) {
		pk_note("join %.*s, %s", (int)wifi_request.join.ssid_bytes, wifi_request.join.ssid,
		    wifi_request.join.security ? "WPA2-PSK" : "open");
		pk_note("join SSID-id %#x", peach_scan_name_id(wifi_request.join.ssid, wifi_request.join.ssid_bytes));
	}
	if (wifi_tx.bound) {
		/*
		 * (12-06) a leave or a switch is asked, not a failure: it does not count against the firmware recoveries (the
		 * 3rd Wi-Fi off/on refused every join after it, EBUSY). The core starts one vdev per firmware boot, so a leave
		 * is a firmware restart (~10 s).
		 */
		static unsigned switches;

		pk_note("leave/switch %u: firmware restart, RX %llu/%llu TX %llu/%llu/%llu", ++switches,
		    wifi_rx.received, wifi_rx.discarded, wifi_tx.submitted, wifi_tx.acked, wifi_tx.dropped);
		wifi_net_state = PeachNetReady;
		peach_net_leave();
		peach_rsn_clear(&wifi_rsn);
		{
			unsigned char mac[6];

			memcpy(mac, wifi_wmi.mac, sizeof(mac));
			err = wifi_restart_mission(wifi_wlfw.calibration);
			if (!err && memcmp(mac, wifi_wmi.mac, sizeof(mac))) {
				err = EIO;
			}
		}
		if (err) {
			goto clear_request;
		}
	}
	if (wifi_request.action == PeachControlLeave) {
		wifi_request.action = 0;
		peach_net_status(&wifi_wmi, PeachNetReady, 0);
		pk_note("leave done; scan ready");
		goto clear_request;
	}
	peach_net_status(&wifi_wmi, PeachNetAssociating, 0);
	j = &wifi_request.join;
	selected = wifi_select_bss(j);
	if (selected == PEACH_WMI_BSS_ENTRIES) {
		wifi_step = "passive rescan for the network asked for";
		err = peach_wmi_passive_scan_target(&wifi_wmi, j->ssid, j->ssid_bytes, j->bssid_valid ? j->bssid : NULL);
		if (err == PeachWmiScanFailed) {
			err = 0;
		}
		if (err) {
			goto clear_request;
		}
		selected = wifi_select_bss(j);
	}
	if (selected == PEACH_WMI_BSS_ENTRIES) {
		pk_note("no usable candidate in %u networks heard (%u dropped)", wifi_wmi.bss_count, wifi_wmi.bss_dropped);
		peach_net_status(&wifi_wmi, PeachNetReady, ENOENT);
	} else {
		const PeachWmiBss *b = &wifi_wmi.bss[selected];
		volatile unsigned char *passphrase = wifi_request.passphrase;

		peach_net_selection(b, j->security);
		pk_note("selected %02x:%02x:%02x:%02x:%02x:%02x at %u MHz, %d dBm", b->bssid[0], b->bssid[1], b->bssid[2],
		    b->bssid[3], b->bssid[4], b->bssid[5], b->frequency, b->rssi);
		if (wifi_request.passphrase_bytes) {
			err = peach_rsn_pmk(wifi_request.passphrase, wifi_request.passphrase_bytes, j->ssid, j->ssid_bytes, j->pmk);
		}
		for (size_t i = 0; i < sizeof(wifi_request.passphrase); i++) {
			passphrase[i] = 0;
		}
		wifi_request.passphrase_bytes = 0;
		if (j->security == PeachStationWpa2Psk && !err) {
			err = peach_rsn_prepare(&wifi_rsn, &wifi_station, selected, j->pmk);
		}
		wifi_step = "802.11 authentication/association";
		if (!err) {
			err = peach_station_associate(&wifi_station, selected, j->security);
		}
		pk_note("association: %d (station phase %u, on-air status %u, HT %u: caps %#x, %u MCS, %u streams (vdev %u), "
		    "density %u, A-MPDU %u; HE %u (vdev %u), %u streams)", err,
		    wifi_station.phase, wifi_station.on_air_status, wifi_station.association.ht, wifi_station.association.ht_caps,
		    wifi_station.association.ht_rate_count, wifi_station.association.ht_nss, wifi_wmi.vdev_streams,
		    wifi_station.association.ht_density, wifi_station.association.ht_max_mpdu,
		    wifi_station.association.he, wifi_wmi.vdev_he, wifi_station.association.he_nss);
		if (!err && j->security == PeachStationWpa2Psk) {
			wifi_step = "RSN four-way handshake";
			err = peach_rsn_start(&wifi_rsn);
			if (!err) {
				wifi_net_state = PeachNetHandshake;
				peach_net_status(&wifi_wmi, wifi_net_state, 0);
			}
		} else if (!err) {
			err = peach_wmi_authorize(&wifi_wmi, &wifi_htt);
			if (!err) {
				err = wifi_station.error;
			}
			if (!err) {
				err = peach_tx_authorize(&wifi_tx, 1);
			}
		}
	}
clear_request:
	{
		volatile unsigned char *secret = (void *)&wifi_request;

		for (size_t i = 0; i < sizeof(wifi_request); i++) {
			secret[i] = 0;
		}
	}
	return err;
}

static int
wifi_connection_recover(int error)
{
	int err;

	if (wifi_htc.error || wifi_ce.error || wifi_wmi.error || wifi_htt.error || wifi_rx.error || wifi_tx.error ||
	    wifi_wlfw.error || wifi_host.poisoned || wifi_dma_health()) {
		return error;
	}
	if (wifi_rsn.station) {
		pk_note("EAPOL RX before delivery seen/dropped %u/%u; layout drops %u, exception links %u/%u",
		    wifi_rx.eapol.seen, wifi_rx.eapol.dropped, wifi_rx.format_drops,
		    wifi_rx.drop_links[0], wifi_rx.drop_links[1]);
		for (unsigned i = 0; i < 12; i++)
			if (wifi_rx.eapol.reasons[i])
				pk_note("EAPOL RX drop reason bit %u count %u", i, wifi_rx.eapol.reasons[i]);
		pk_note("RSN EAPOL seen/security/address/format/full %u/%u/%u/%u/%u", wifi_rsn.rx_eapol,
		    wifi_rsn.rx_security_drop, wifi_rsn.rx_address_drop, wifi_rsn.rx_format_drop, wifi_rsn.rx_queue_full);
		pk_note("RSN EAPOL queued/processed %u/%u", wifi_rsn.rx_queued, wifi_rsn.rx_processed);
	}
	pk_note("connection failed %d, on-air status %u subtype %#x, station/RSN/action %u/%u/%u", error, wifi_station.on_air_status, wifi_station.on_air_subtype,
	    wifi_station.phase, wifi_rsn.phase, wifi_rsn.tx_action);
	peach_rsn_clear(&wifi_rsn);
	err = peach_station_recover_unkeyed(&wifi_station);
	if (err) {
		pk_note("the failed connection could not be retired: %d", err);
		return error;
	}
	wifi_net_state = PeachNetReady;
	peach_net_status(&wifi_wmi, wifi_net_state, error);
	wifi_step = "waiting for a network to be chosen";
	pk_note("the failed connection is retired; a new join may be asked");
	return 0;
}

static int
wifi_restart_mission(PeachMhiDma calibration)
{
	PeachMhiDma arena;

	hakios_sta_set_country(0);
	wifi_step = "firmware restart";
	WIFI_TRY(wifi_reset_endpoint());
	WIFI_TRY(wifi_allocate_dma(NULL, WIFI_DMA_BYTES, &arena));
	wifi_arena = (vm_offset_t)arena.bytes;
	wifi_arena_iova = arena.iova;
	memset(&wifi_firmware, 0, sizeof(wifi_firmware));
	memset(&wifi_rddm, 0, sizeof(wifi_rddm));
	wifi_rddm_session = 0;
	memset(&wifi_host, 0, sizeof(wifi_host));
	memset(&wifi_wlfw, 0, sizeof(wifi_wlfw));
	memset(&wifi_ce, 0, sizeof(wifi_ce));
	memset(&wifi_htc, 0, sizeof(wifi_htc));
	memset(&wifi_htt, 0, sizeof(wifi_htt));
	memset(&wifi_wmi, 0, sizeof(wifi_wmi));
	memset(wifi_srng, 0, sizeof(wifi_srng));
	memset(wifi_rxmac, 0, sizeof(wifi_rxmac));
	wifi_rxmac_count = 0;
	memset(&wifi_rx, 0, sizeof(wifi_rx));
	memset(&wifi_tx, 0, sizeof(wifi_tx));
	memset(&wifi_station, 0, sizeof(wifi_station));
	return wifi_mission_start(calibration);
}

static int
wifi_firmware_recover(int error)
{
	PeachMhiDma calibration;
	unsigned char mac[6];

	if (wifi_fault || wifi_recoveries >= WIFI_RECOVERIES || !wifi_wlfw.calibration_done || !wifi_wlfw.calibration.bytes ||
	    !wifi_wmi.ready) {
		return error;
	}
	calibration = wifi_wlfw.calibration;
	memcpy(mac, wifi_wmi.mac, sizeof(mac));
	wifi_net_state = PeachNetRecovering;
	peach_net_recovering(error);
	peach_rsn_clear(&wifi_rsn);
	while (!wifi_fault && wifi_recoveries < WIFI_RECOVERIES) {
		int err;

		pk_note("firmware recovery %u/%u, error %d, station/RSN %u/%u", ++wifi_recoveries, WIFI_RECOVERIES, error,
		    wifi_station.phase, wifi_rsn.phase);
		wifi_mhi_failure();
		err = wifi_restart_mission(calibration);
		if (!err && memcmp(mac, wifi_wmi.mac, sizeof(mac))) {
			return EIO;
		}
		if (!err) {
			wifi_net_state = PeachNetReady;
			peach_net_status(&wifi_wmi, wifi_net_state, 0);
			pk_note("firmware recovered; en0 kept, a new join may be asked");
			if (pk_arg("nw_pk_cycle", 1)) {
				hakios_sta_cycle_power();       /* (12-08) iOS did not rejoin after a recovery by itself */
			}
			return 0;
		}
		pk_note("recovery bring-up failed %d in %s", err, wifi_step);
		error = err;
		wifi_sleep(NULL, 100000);
	}
	return error;
}

/* the Wi-Fi thread: board/pcie.c's peach_thread, peach_wait s after the drivers (nw_pk=1 in place of hakios_nw_start) */
static bool pk_off_test;        /* nw_pk_off_s: the radio switched off on purpose (a test) */

int
hakios_pk_start(void)
{
	uint64_t began = wifi_now(NULL), beat = 0;
	int err;

	pk_note("start [%llu ms]: UniXNU's Peach core on our power, link and DMA", began / 1000);
	pk_read_mac();
	peach_station_ht_enable = pk_arg("nw_pk_ht", 1) != 0;
	peach_station_nss = pk_arg("nw_pk_nss", 2) >= 2 ? 2 : 1;
	peach_station_he_enable = pk_arg("nw_pk_he", 1) != 0;
	peach_wmi_chain_mask = pk_arg("nw_pk_chains", 0);
	peach_station_ba_enable = pk_arg("nw_pk_ba", 1) != 0;
	/*
	 * (12-06) HE APs ask 256, Android answers 256 -- but Android posts 4096 RX buffers, we post 256 (PEACH_RX_BUFFERS).
	 * (12-08 txq1) with a 256 window the REO's reorder queue can hold ALL our buffers waiting for one lost frame, and
	 * the retry then has no buffer to land in: RX died for good after every fast.com run (rxq1: 256 of 256 in flight,
	 * fill ring fully taken, REO ring empty). 64 leaves room for the hole to be filled. boot-arg nw_pk_ba_max=N.
	 */
	peach_station_ba_max = pk_arg("nw_pk_ba_max", 64);
	peach_station_ba_ssn = pk_arg("nw_pk_ba_ssn", 1) != 0;
	peach_rx_accept_aggregated = pk_arg("nw_pk_rx_agg", 1) != 0;
	if (peach_station_ba_max < 2 || peach_station_ba_max > 256) {
		peach_station_ba_max = 64;
	}
	pk_note("HT20 %s (nw_pk_ht), country %s (nw_pk_cc)", peach_station_ht_enable ? "offered" : "off",
	    pk_arg("nw_pk_cc", 1) ? "CH" : "firmware default");
	err = wifi_start();
	pk_note("bring-up %s [%llu ms]: phase %u, %s, DMA %llu KiB", err ? "FAILED" : "done", (wifi_now(NULL) - began) / 1000,
	    wifi_phase, wifi_step, pk_dma_total >> 10);
	if (!err) {
		wifi_net_state = PeachNetReady;
		peach_net_status(&wifi_wmi, wifi_net_state, wifi_wmi.scan_done ? 0 : EAGAIN);
		wifi_step = "en0 ready";
		err = peach_net_attach(wifi_wmi.mac);
		if (!err) {
			wifi_net_attached = 1;
		}
	}
	while (!err) {
		unsigned rsn_phase;

		err = peach_htc_poll(&wifi_htc);
		if (!err) {
			err = wifi_station.error;
		}
		rsn_phase = wifi_rsn.phase;
		if (!err) {
			err = peach_rsn_poll(&wifi_rsn);
		}
		if (wifi_rsn.phase != rsn_phase) {
			pk_note("RSN phase %u -> %u, error %d, action %u", rsn_phase, wifi_rsn.phase, err, wifi_rsn.tx_action);
		}
		if (!err && wifi_station.ba_pending) {
			err = wifi_block_ack();
		}
		if (!err && wifi_ba_watch) {
			err = wifi_ba_check();
		}
		if (!err) {
			err = wifi_connection_request();
		}
		if (err) {
			err = wifi_connection_recover(err);
		}
		if (!err && wifi_tx.authorized) {
			if (wifi_net_state != PeachNetOnline) {
				wifi_net_state = PeachNetOnline;
				peach_net_status(&wifi_wmi, wifi_net_state, 0);
				pk_note("connected [%llu ms]: en0 link up, DHCP next", wifi_now(NULL) / 1000);
			}
			err = peach_net_transmit(&wifi_tx);
		} else if (!err && wifi_net_attached && wifi_net_state == PeachNetOnline) {
			wifi_net_state = PeachNetHandshake;
			peach_net_status(&wifi_wmi, wifi_net_state, 0);
		}
		if (err && wifi_net_attached) {
			err = wifi_firmware_recover(err);
		}
		if (!err && wifi_now(NULL) - beat >= 10000000) {
			static unsigned online_beats;

			/* (12-06) two minutes online: earlier firmware recoveries no longer count against the limit */
			online_beats = wifi_net_state == PeachNetOnline ? online_beats + 1 : 0;
			if (online_beats >= 12 && wifi_recoveries != 0) {
				pk_note("online 2 min: recoveries %u -> 0", wifi_recoveries);
				wifi_recoveries = 0;
			}
			beat = wifi_now(NULL);
			pk_note("alive [%llu ms]: state %u, RX %llu/%llu, TX %llu/%llu/%llu, MSI %#x", beat / 1000, wifi_net_state,
			    wifi_rx.received, wifi_rx.discarded, wifi_tx.submitted, wifi_tx.acked, wifi_tx.dropped,
			    *(volatile uint32_t *)(wifi_arena + WIFI_MSI_OFFSET));
			pk_note("VM pages free/min/target/wired %u/%u/%u/%u",
			    __atomic_load_n(&vm_page_free_count, __ATOMIC_RELAXED), __atomic_load_n(&vm_page_free_min, __ATOMIC_RELAXED),
			    __atomic_load_n(&vm_page_free_target, __ATOMIC_RELAXED), __atomic_load_n(&vm_page_wire_count, __ATOMIC_RELAXED));
			if (wifi_net_state == PeachNetOnline) {
				/*
				 * (12-08 rxq1) RX went silent after a fast.com run (65429 received, then 0 for minutes while TX
				 * went on). Whenever a beat saw TX but no RX: are our 256 buffers all out with the hardware (a
				 * leak), has the REO ring's hardware pointer moved past ours (we stopped reading), or is the
				 * descriptor at our read point of another lap (the loop nibble)?
				 */
				static uint64_t quiet_rx, quiet_tx;
				static unsigned quiet_said;

				if (wifi_rx.received == quiet_rx && wifi_tx.submitted != quiet_tx && quiet_said < 40) {
					PeachSrng *reo = &wifi_srng[PeachSrngReoRx], *fill = &wifi_srng[PeachSrngRxBuffer];
					PeachSrng *wbm = &wifi_srng[PeachSrngWbmCompletion], *exc = &wifi_srng[PeachSrngRxException];
					uint32_t reo_hw = *(volatile uint32_t *)reo->head.bytes;
					uint32_t fill_hw = *(volatile uint32_t *)fill->tail.bytes;
					uint32_t wbm_hw = *(volatile uint32_t *)wbm->head.bytes;
					uint32_t exc_hw = *(volatile uint32_t *)exc->head.bytes;
					uint32_t at;
					unsigned owned = 0;

					memcpy(&at, (unsigned char *)reo->descriptors.bytes + reo->rp * reo->dwords * 4 + reo->dwords * 4 - 4, 4);

					for (unsigned i = 0; i < PEACH_RX_BUFFERS; i++) {
						owned += wifi_rx.owned[i] != 0;
					}
					quiet_said++;
					pk_note("rxq1: RX quiet, TX on: buffers owned %u in flight %u repost %u err %d; REO hw %u rp %u loop %u "
					    "nibble %u err %d", owned, wifi_rx.in_flight, wifi_rx.repost, wifi_rx.error, reo_hw / reo->dwords,
					    reo->rp, reo->loop, at >> 28, reo->error);
					pk_note("rxq1: fill hw-tail %u wp %u rp %u err %d; WBM hw %u rp %u; RXexc hw %u rp %u; released %llu",
					    fill_hw / fill->dwords, fill->wp, fill->rp, fill->error, wbm_hw / wbm->dwords, wbm->rp,
					    exc_hw / exc->dwords, exc->rp, wifi_rx.released);
				}
				wifi_wbm_returns_note();
				quiet_rx = wifi_rx.received;
				quiet_tx = wifi_tx.submitted;
				pk_note("speed [10 s]: %u polls, most RX in one poll %u, RX handling %llu ms, TX refused (queue full) %u, "
				    "TX in flight %u, ADDBA %u (answered %u), mgmt dropped %u",
				    pk_polls, pk_poll_most, pk_rx_us / 1000,
				    pk_tx_refused, wifi_tx.in_flight, wifi_station.ba_requests, wifi_station.ba_answered,
				    wifi_wmi.mgmt_dropped);
				pk_note("speed2: aggregated RX %llu/%llu/%llu, RX strays skipped %u, layout drops %u, A-MSDU later %u, "
				    "RX in flight %u", wifi_rx.aggregated[1], wifi_rx.aggregated[2], wifi_rx.aggregated[3],
				    wifi_rx.stray, wifi_rx.format_drops, wifi_rx.amsdu_later, wifi_rx.in_flight);
				{
					/* (pk23) RX packets dropped for an unexpected TLV layout: a new line whenever the count moves */
					static unsigned format_seen;
					if (wifi_rx.format_drops != format_seen) {
						const uint32_t *f = wifi_rx.format_last;
						format_seen = wifi_rx.format_drops;
						pk_note("RX layout drops %u: why 1/2/4/3/5/6/7 = %u/%u/%u/%u/%u/%u/%u, first-last 0/1/2/3 = %u/%u/%u/%u, "
						    "TLV %08x/%08x/%08x, d %08x %08x %08x %08x %08x %08x %08x %08x", wifi_rx.format_drops,
						    wifi_rx.format_why[1], wifi_rx.format_why[2], wifi_rx.format_why[4], wifi_rx.format_why[3],
						    wifi_rx.format_why[5], wifi_rx.format_why[6], wifi_rx.format_why[7],
						    wifi_rx.format_first_last[0], wifi_rx.format_first_last[1], wifi_rx.format_first_last[2],
						    wifi_rx.format_first_last[3], wifi_rx.format_tlv[0], wifi_rx.format_tlv[1], wifi_rx.format_tlv[2],
						    f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]);
					}
				}
			}
			/* (12-06) the chip's own view of the link: last answer logged, next one asked */
			if (wifi_tx.authorized && wifi_net_state == PeachNetOnline) {
				if (wifi_wmi.peer_stats != 0) {
					/* (12-06) peer_rssi is signed dBm on this firmware (-52 read as 4294967244) */
					pk_note("link: RX rate %u kb/s, TX rate %u kb/s, signal %d dBm, answer %u",
					    wifi_wmi.peer_rx_kbps, wifi_wmi.peer_tx_kbps, (int)wifi_wmi.peer_rssi, wifi_wmi.peer_stats);
				}
				(void)peach_wmi_request_peer_stats(&wifi_wmi, wifi_station.bssid);
			}
			{
				static uint64_t drops_seen;

				if (wifi_rx.discarded != drops_seen) {
					drops_seen = wifi_rx.discarded;
					wifi_rx_drops_note("so far");
				}
			}
			pk_polls = pk_poll_most = pk_tx_refused = 0;
			pk_rx_us = 0;
			/*
			 * (2026-12-06 test) nw_pk_off_s=N: N s after the start, the Wi-Fi stopped and the chip's WLAN_EN (gpio 16) pulled
			 * low -- does the modem, which loses its registration seconds after the radio's first scan, come back with the
			 * chip off? (mpss.c's nas_keep_registered asks once a minute)
			 */
			/*
			 * (12-08 wcd1 TEST, owner item D) nw_pk_recover_s=N: ONE firmware recovery forced N s after the start, while
			 * online -- the rejoin after a recovery (power cycle, "en0 kept, a new join may be asked") never had a recovery
			 * to run on. Watch: "firmware recovery 1/3", "firmware recovered", then whether wifid joins again by itself.
			 */
			{
				static bool recover_test_done;

				if (!err && !recover_test_done && pk_arg("nw_pk_recover_s", 0) != 0 && wifi_net_state == PeachNetOnline &&
				    beat - began >= (uint64_t)pk_arg("nw_pk_recover_s", 0) * 1000000ull) {
					recover_test_done = true;
					pk_note("TEST nw_pk_recover_s: a firmware recovery forced now [%llu ms] (wcd1)", beat / 1000);
					err = wifi_firmware_recover(EIO);
					pk_note("TEST nw_pk_recover_s: the recovery returned %d", err);
				}
			}
			if (pk_arg("nw_pk_off_s", 0) != 0 && beat - began >= (uint64_t)pk_arg("nw_pk_off_s", 0) * 1000000ull) {
				pk_note("TEST nw_pk_off_s: the radio is switched off now [%llu ms]", beat / 1000);
				err = ECANCELED;
				pk_off_test = true;
			}
		}
		if (!err) {
			wifi_sleep(NULL, wifi_tx.bound ? 1000 : 5000);
		}
	}
	pk_note("failure: station/RSN/action %u/%u/%u, WMI event %#x", wifi_station.phase, wifi_rsn.phase, wifi_rsn.tx_action,
	    wifi_wmi.last_event);
	pk_note("failure: RX %llu/%llu, TX %llu/%llu/%llu", wifi_rx.received, wifi_rx.discarded, wifi_tx.submitted, wifi_tx.acked,
	    wifi_tx.dropped);
	hakios_sta_set_country(0);
	peach_net_stop(err);
	peach_rsn_clear(&wifi_rsn);
	wifi_mhi_failure();
	pk_note("phase %u stopped in %s: %d; Wi-Fi down", wifi_phase, wifi_step, err);
	if (pk_off_test) {
		extern void hakios_pcie_gpio_set(unsigned pin, bool high);

		hakios_pcie_gpio_set(16, false);        /* WLAN_EN */
		pk_note("TEST nw_pk_off_s: WLAN_EN low: the chip is off");
	}
	return err;
}

/*
 * ---- PeachNet.h, ours: en0 (sys/board/net.h) and iOS's station (sys/board/sta.h) in place of PeachNet.c's own ifnet and
 * kernel control socket. sta.c's thread asks (scan, join, leave) and waits; the Wi-Fi thread above takes the request
 * (peach_net_take_request) and says how it went (peach_net_status).
 */

/*
 * (12-08 txq1) 64 -> 512, and the Wi-Fi thread takes up to 64 a turn (was 16): a fast.com download had 468..1899
 * frames per 10 s refused here (queue full) with only up to 39 in flight in the hardware -- TCP's ACKs, lost, so
 * the download throttled itself (45-67 Mb/s; the owner's iPhone ~100 on the same line). ~1.2 MB, taken once.
 */
#define PK_TXQ 512
#define PK_TX_TURN 64
static LCK_GRP_DECLARE(pk_grp, "hakios_pk");
static LCK_MTX_DECLARE(pk_lock, &pk_grp);
static PeachNetRequest pk_request;
static unsigned pk_state = PeachNetStarting, pk_scan_pending, pk_join_pending, pk_leave_pending, pk_online, pk_radio_up;
static int pk_error, pk_join_result;
static uint32_t pk_scan_gen, pk_join_gen, pk_leave_gen;
static PeachWmiBss pk_bss[PEACH_WMI_BSS_ENTRIES], pk_current;
static unsigned pk_bss_count;
static uint64_t pk_bss_at_us;
static PeachWmiScanChannel pk_channels[PEACH_WMI_SCAN_CHANNELS];
static unsigned pk_channel_count;
static struct { uint16_t length; uint8_t bytes[HAKIOS_NET_FRAME_MAX]; } *pk_txq;
static unsigned pk_tx_head, pk_tx_count;
static uint8_t pk_frame[HAKIOS_NET_FRAME_MAX];
static unsigned pk_tx_pending_length;
static uint64_t pk_tx_frames, pk_rx_frames, pk_tx_full;

int
peach_net_init(void)
{
	return 0;
}

int
peach_net_request(const PeachNetRequest *request)
{
	int err = 0;

	lck_mtx_lock(&pk_lock);
	if (pk_request.action != 0 || pk_scan_pending || pk_join_pending || pk_leave_pending) {
		err = EBUSY;
	} else if (pk_state == PeachNetFailed) {
		err = ENXIO;
	} else {
		pk_request = *request;
		if (request->action == PeachControlScan) {
			pk_scan_pending = 1;
		} else if (request->action == PeachControlJoin) {
			pk_join_pending = 1;
		} else {
			pk_leave_pending = 1;
		}
	}
	lck_mtx_unlock(&pk_lock);
	return err;
}

int
peach_net_take_request(PeachNetRequest *out)
{
	unsigned action;

	lck_mtx_lock(&pk_lock);
	action = pk_request.action;
	if (action) {
		volatile unsigned char *v = (void *)&pk_request;

		*out = pk_request;
		for (size_t i = 0; i < sizeof(pk_request); i++) {
			v[i] = 0;
		}
	}
	lck_mtx_unlock(&pk_lock);
	return action != 0;
}

static void
pk_set_link(unsigned up, unsigned voluntary)
{
	unsigned changed;

	lck_mtx_lock(&pk_lock);
	changed = pk_online != !!up;
	pk_online = !!up;
	if (!up) {
		pk_tx_count = 0;
		pk_tx_pending_length = 0;
	}
	lck_mtx_unlock(&pk_lock);
	if (!changed) {
		return;
	}
	pk_note("en0 link %s%s", up ? "UP" : "down", up ? "" : voluntary ? " (asked)" : " (lost)");
	hakios_net_link_state(up != 0);
	if (!up && !voluntary) {
		hakios_sta_lost(ENETDOWN);
	}
}

void
peach_net_status(const PeachWmi *w, unsigned state, int error)
{
	unsigned scan_done, join_done, leave_done;

	lck_mtx_lock(&pk_lock);
	if ((state == PeachNetReady || state == PeachNetOnline) && pk_request.action == PeachControlJoin) {
		state = PeachNetAssociating;
	}
	scan_done = pk_scan_pending && (state == PeachNetReady || state == PeachNetOnline || state == PeachNetAssociating ||
	    state == PeachNetFailed || state == PeachNetRecovering);
	join_done = pk_join_pending && (state == PeachNetOnline || state == PeachNetReady || state == PeachNetFailed ||
	    state == PeachNetRecovering);
	leave_done = pk_leave_pending && (state == PeachNetReady || state == PeachNetFailed || state == PeachNetRecovering);
	pk_state = state;
	pk_error = error;
	if (w != NULL) {
		pk_channel_count = w->channel_count < PEACH_WMI_SCAN_CHANNELS ? w->channel_count : PEACH_WMI_SCAN_CHANNELS;
		memcpy(pk_channels, w->channels, pk_channel_count * sizeof(pk_channels[0]));
		if (w->scan_finished && !w->scan_active && w->scan_done) {
			pk_bss_count = w->bss_count < PEACH_WMI_BSS_ENTRIES ? w->bss_count : PEACH_WMI_BSS_ENTRIES;
			memcpy(pk_bss, w->bss, pk_bss_count * sizeof(pk_bss[0]));
			pk_bss_at_us = wifi_now(NULL);
		}
	}
	if (scan_done) {
		pk_scan_pending = 0;
		pk_scan_gen++;
	}
	if (join_done) {
		pk_join_pending = 0;
		pk_join_result = state == PeachNetOnline && !error ? 0 : error == PeachMhiTimeout ? ETIMEDOUT :
		    error > 0 ? error : EIO;
		pk_join_gen++;
	}
	if (leave_done) {
		pk_leave_pending = 0;
		pk_leave_gen++;
	}
	if (scan_done || join_done || leave_done) {
		wakeup(&pk_request);
	}
	lck_mtx_unlock(&pk_lock);
	if (state == PeachNetOnline) {
		pk_set_link(1, 0);
	} else if (state == PeachNetReady || state == PeachNetHandshake || state == PeachNetFailed || state == PeachNetRecovering) {
		pk_set_link(0, state == PeachNetReady && error == 0);
	}
}

void
peach_net_selection(const PeachWmiBss *b, unsigned security)
{
	(void)security;
	lck_mtx_lock(&pk_lock);
	pk_current = *b;
	lck_mtx_unlock(&pk_lock);
}

void
peach_net_info(PeachNetInfo *out)
{
	lck_mtx_lock(&pk_lock);
	bzero(out, sizeof(*out));
	out->state = pk_state;
	out->error = pk_error;
	out->powered = pk_radio_up;
	out->current = pk_current;
	lck_mtx_unlock(&pk_lock);
}

int
peach_net_bss(unsigned index, PeachWmiBss *out)
{
	int err;

	lck_mtx_lock(&pk_lock);
	err = index < pk_bss_count ? 0 : EIO;
	if (!err) {
		*out = pk_bss[index];
	}
	lck_mtx_unlock(&pk_lock);
	return err;
}

unsigned
peach_net_channels(PeachWmiScanChannel *out, unsigned capacity)
{
	unsigned count;

	lck_mtx_lock(&pk_lock);
	count = pk_channel_count < capacity ? pk_channel_count : capacity;
	memcpy(out, pk_channels, count * sizeof(*out));
	lck_mtx_unlock(&pk_lock);
	return count;
}

int
peach_net_attach(const unsigned char mac[6])
{
	pk_note("the radio is up (MAC %02x:%02x:%02x:%02x:%02x:%02x); iOS may scan and join", mac[0], mac[1], mac[2], mac[3],
	    mac[4], mac[5]);
	if (memcmp(mac, pk_mac, 6) != 0) {
		pk_note("(en0 was made with %02x:%02x:%02x:%02x:%02x:%02x)", pk_mac[0], pk_mac[1], pk_mac[2], pk_mac[3], pk_mac[4],
		    pk_mac[5]);
	}
	pk_radio_up = 1;
	if (pk_arg("nw_pk_cycle", 1)) {
		hakios_sta_cycle_power();       /* (12-08) wifid read POWER on long ago, with nothing to scan with: it is told now */
	}
	return 0;
}

void
peach_net_link(unsigned up)
{
	pk_set_link(up, 0);
}

void
peach_net_leave(void)
{
	pk_set_link(0, 1);
}

/* the first frames each way, said (type, length; no payload) */
static void
pk_trace(const char *way, const uint8_t *p, size_t n, uint64_t count)
{
	if (count > 24 || n < 14) {
		return;
	}
	pk_note("%s %llu: to %02x:%02x:%02x:%02x:%02x:%02x type %02x%02x, %lu bytes", way, count, p[0], p[1], p[2], p[3], p[4],
	    p[5], p[12], p[13], (unsigned long)n);
}

int
peach_net_transmit(PeachTx *tx)
{
	if (tx == NULL || !tx->authorized || pk_txq == NULL) {
		return 0;
	}
	for (unsigned budget = 0; budget < PK_TX_TURN; budget++) {
		int err;

		if (pk_tx_pending_length == 0) {
			lck_mtx_lock(&pk_lock);
			if (pk_tx_count != 0) {
				pk_tx_pending_length = pk_txq[pk_tx_head].length;
				memcpy(pk_frame, pk_txq[pk_tx_head].bytes, pk_tx_pending_length);
				pk_tx_head = (pk_tx_head + 1) % PK_TXQ;
				pk_tx_count--;
			}
			lck_mtx_unlock(&pk_lock);
		}
		if (pk_tx_pending_length == 0) {
			return 0;
		}
		err = peach_tx_send(tx, pk_frame, pk_tx_pending_length, 0);
		if (err == PeachCeFull) {
			pk_tx_full++;
			return 0;
		}
		if (!err) {
			pk_trace("tx", pk_frame, pk_tx_pending_length, ++pk_tx_frames);
		} else {
			pk_note("TX refused %d (%u bytes)", err, pk_tx_pending_length);
		}
		pk_tx_pending_length = 0;
		if (err) {
			return err;
		}
	}
	return 0;
}

void
peach_net_receive(const void *packet, size_t bytes)
{
	if (bytes < 14 || bytes > HAKIOS_NET_FRAME_MAX) {
		return;
	}
	pk_trace("rx", packet, bytes, ++pk_rx_frames);
	hakios_net_input(packet, bytes);
}

void
peach_net_stop(int error)
{
	peach_net_status(NULL, PeachNetFailed, error);
	lck_mtx_lock(&pk_lock);
	bzero(&pk_request, sizeof(pk_request));
	pk_radio_up = 0;
	lck_mtx_unlock(&pk_lock);
}

void
peach_net_recovering(int error)
{
	lck_mtx_lock(&pk_lock);
	bzero(&pk_request, sizeof(pk_request));
	lck_mtx_unlock(&pk_lock);
	peach_net_status(NULL, PeachNetRecovering, error);
}

/* ---- en0's link ---- */

static bool
pk_transmit(mbuf_t packet, size_t length)
{
	bool taken = false;

	if (pk_txq == NULL || length < 14 || length > HAKIOS_NET_FRAME_MAX) {
		return false;
	}
	lck_mtx_lock(&pk_lock);
	if (pk_online && pk_tx_count < PK_TXQ) {
		unsigned at = (pk_tx_head + pk_tx_count) % PK_TXQ;

		if (mbuf_copydata(packet, 0, length, pk_txq[at].bytes) == 0) {
			pk_txq[at].length = (uint16_t)length;
			pk_tx_count++;
			taken = true;
		}
	}
	if (!taken && pk_online) {
		pk_tx_refused++;
	}
	lck_mtx_unlock(&pk_lock);
	return taken;
}

static struct hakios_net_link pk_link = {
	.name = "the phone's radio (UniXNU's Peach core)",
	.unit = 0,
	.wireless = true,
	.up = false,
	.transmit = pk_transmit,
};

/* ---- iOS's station (on sta.c's thread; each call waits for its outcome) ---- */

static int
pk_ask(const PeachNetRequest *request, uint32_t *gen, unsigned timeout_s)
{
	uint32_t was;
	unsigned waited = 0;
	int err;

	lck_mtx_lock(&pk_lock);
	was = *gen;
	lck_mtx_unlock(&pk_lock);
	err = peach_net_request(request);
	if (err) {
		pk_note("request %u refused: %d", request->action, err);
		return err;
	}
	lck_mtx_lock(&pk_lock);
	while (*gen == was) {
		struct timespec second = { 1, 0 };

		(void)msleep(&pk_request, &pk_lock, PZERO, "pk", &second);
		if (*gen == was && ++waited >= timeout_s) {
			lck_mtx_unlock(&pk_lock);
			pk_note("request %u: no outcome in %u s", request->action, timeout_s);
			return ETIMEDOUT;
		}
	}
	lck_mtx_unlock(&pk_lock);
	return 0;
}

static int
sta_power(bool on)
{
	if (!on && pk_online) {
		PeachNetRequest r;

		bzero(&r, sizeof(r));
		r.action = PeachControlLeave;
		(void)pk_ask(&r, &pk_leave_gen, 60);
	}
	return 0;
}

static int
sta_scan(const struct hakios_sta_scan *what)
{
	uint32_t min_s = pk_arg("nw_pk_scan_s", 30);
	PeachNetRequest r;
	int err;

	(void)what;
	if (!pk_radio_up) {
		return pk_bss_count ? 0 : ENETDOWN;
	}
	/* joined, or a scan heard something not long ago: what it heard (a passive sweep takes the radio off its channel) */
	if (pk_online || pk_join_pending || (pk_bss_count != 0 && wifi_now(NULL) - pk_bss_at_us < (uint64_t)min_s * 1000000)) {
		return 0;
	}
	bzero(&r, sizeof(r));
	r.action = PeachControlScan;
	err = pk_ask(&r, &pk_scan_gen, 40);
	return err == EBUSY && pk_bss_count ? 0 : err;
}

/* a network as the core keeps it -> as iOS's station side tells it (only whole elements) */
static void
pk_bss_to_sta(const PeachWmiBss *b, struct hakios_sta_bss *out)
{
	uint64_t now = wifi_now(NULL);
	unsigned at = 0;

	bzero(out, sizeof(*out));
	memcpy(out->bssid, b->bssid, 6);
	out->ssid_length = (uint8_t)(b->ssid_bytes > 32 ? 32 : b->ssid_bytes);
	memcpy(out->ssid, b->ssid, out->ssid_length);
	out->frequency = (uint16_t)b->frequency;
	out->rssi = (int16_t)b->rssi;
	out->beacon_interval = b->beacon_interval;
	out->capability = b->capability;
	out->age_ms = b->seen_us && now > b->seen_us ? (uint32_t)((now - b->seen_us) / 1000) : 0;
	out->elements_length = (uint16_t)(b->ie_bytes > HAKIOS_STA_ELEMENTS_MOST ? HAKIOS_STA_ELEMENTS_MOST : b->ie_bytes);
	memcpy(out->elements, b->ies, out->elements_length);
	while (at + 2 <= out->elements_length && at + 2u + out->elements[at + 1] <= out->elements_length) {
		at += 2u + out->elements[at + 1];
	}
	out->elements_length = (uint16_t)at;
}

static void
sta_heard(void (*each)(const struct hakios_sta_bss *bss, void *context), void *context)
{
	static struct hakios_sta_bss out;

	for (unsigned k = 0;; k++) {
		lck_mtx_lock(&pk_lock);
		if (k >= pk_bss_count) {
			lck_mtx_unlock(&pk_lock);
			break;
		}
		pk_bss_to_sta(&pk_bss[k], &out);
		lck_mtx_unlock(&pk_lock);
		each(&out, context);
	}
}

static int
sta_join(const struct hakios_sta_join *what)
{
	static const uint8_t none[6];
	PeachNetRequest r;
	int err;

	if (!pk_radio_up) {
		return ENETDOWN;
	}
	if (what->ssid_length == 0 || what->ssid_length > 32) {
		return EINVAL;
	}
	bzero(&r, sizeof(r));
	r.action = PeachControlJoin;
	r.join.version = PEACH_CONTROL_VERSION;
	r.join.security = what->security == HAKIOS_STA_WPA2_PSK ? PeachStationWpa2Psk : PeachStationOpen;
	r.join.ssid_bytes = what->ssid_length;
	memcpy(r.join.ssid, what->ssid, what->ssid_length);
	if (memcmp(what->bssid, none, 6) != 0 && !(what->bssid[0] & 1)) {
		r.join.bssid_valid = 1;
		memcpy(r.join.bssid, what->bssid, 6);
	}
	if (r.join.security == PeachStationWpa2Psk) {
		if (what->passphrase_length >= 8 && what->passphrase_length <= 63) {
			r.passphrase_bytes = what->passphrase_length;
			memcpy(r.passphrase, what->passphrase, what->passphrase_length);
		} else {
			memcpy(r.join.pmk, what->pmk, 32);   /* iOS joins with the key itself (11-09) */
		}
	}
	pk_note("iOS asks to join %.*s (%s)", (int)r.join.ssid_bytes, r.join.ssid, r.join.security == PeachStationOpen ? "open" :
	    r.passphrase_bytes ? "WPA2, passphrase" : "WPA2, key from iOS");
	err = pk_ask(&r, &pk_join_gen, 60);
	memset_s(&r, sizeof(r), 0, sizeof(r));
	if (err) {
		return err;
	}
	/* the join's end comes before en0's link is marked up (peach_net_status): iOS asks the state at once on JOIN_DONE */
	for (unsigned waited = 0; pk_join_result == 0 && !pk_online && waited < 200; waited++) {
		delay_for_interval(10, NSEC_PER_MSEC);
	}
	pk_note("join: %d (online %u)", pk_join_result, pk_online);
	return pk_join_result;
}

static int
sta_leave(void)
{
	PeachNetRequest r;

	bzero(&r, sizeof(r));
	r.action = PeachControlLeave;
	return pk_ask(&r, &pk_leave_gen, 60);
}

static void
sta_state(struct hakios_sta_state *state)
{
	bzero(state, sizeof(*state));
	if (pk_online) {
		/*
		 * (12-06 14:05) the WHOLE network, its elements too: without its RSN element iOS took the network joined for an open
		 * one, not its saved WPA2 one -- "failed to join" and a spinner while frames passed (first pk test)
		 */
		state->phase = HAKIOS_STA_JOINED;
		pk_bss_to_sta(&pk_current, &state->bss);
		if (state->bss.rssi == 0 || state->bss.rssi < -100) {
			state->bss.rssi = -65;
		}
	} else if (pk_join_pending) {
		state->phase = HAKIOS_STA_JOINING;
	} else if (pk_scan_pending) {
		state->phase = HAKIOS_STA_SCANNING;
	} else {
		state->phase = HAKIOS_STA_IDLE;
	}
}

static unsigned
sta_channels(struct hakios_sta_channel *channels, unsigned most)
{
	static const uint16_t list[] = {
		2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462, 2467, 2472,
		5180, 5200, 5220, 5240, 5260, 5280, 5300, 5320, 5500, 5520, 5540, 5560, 5580, 5600, 5620, 5640, 5660, 5680, 5700,
		5745, 5765, 5785, 5805, 5825,
	};
	unsigned n = 0;

	for (unsigned k = 0; k < sizeof(list) / sizeof(list[0]) && n < most; k++, n++) {
		channels[n].frequency = list[k];
		channels[n].flags = (list[k] >= 5260 && list[k] <= 5700) ? (HAKIOS_STA_CHANNEL_PASSIVE | HAKIOS_STA_CHANNEL_RADAR) : 0;
	}
	return n;
}

static struct hakios_sta_ops pk_station = {
	.power = sta_power,
	.scan = sta_scan,
	.heard = sta_heard,
	.join = sta_join,
	.leave = sta_leave,
	.state = sta_state,
	.channels = sta_channels,
};

/* nw.c's hakios_peach_init, with nw_pk=1: en0 and iOS's station now (iOS looks for its interface once, early) */
void
hakios_pk_ios_init(void)
{
	pk_txq = kalloc_data(PK_TXQ * sizeof(*pk_txq), Z_WAITOK | Z_ZERO);
	if (pk_txq == NULL) {
		pk_note("no memory for the send queue");
		return;
	}
	pk_read_mac();
	memcpy(pk_link.address, pk_mac, 6);
	memcpy(pk_station.address, pk_mac, 6);
	if (!hakios_net_attach(&pk_link)) {
		pk_note("en0 is taken: the radio is not given to iOS");
		return;
	}
	hakios_sta_attach(&pk_station);
	pk_note("en0 and iOS Wi-Fi station made; the radio comes up later");
}
