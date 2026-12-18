#include "PeachScanSecurity.h"
#include <assert.h>
#include <stdio.h>

int main(void)
{
    unsigned char rsn[] = {
        48,20, 1,0, 0,15,172,4, 1,0, 0,15,172,4,
        1,0, 0,15,172,2, 0x80,0
    };
    unsigned char wpa[] = {221,4,0,0x50,0xf2,1};
    unsigned f = peach_scan_security(16, rsn, sizeof(rsn), 0);
    assert(f == (PeachScanPrivacy | PeachScanRsn | PeachScanPsk | PeachScanPmfCapable));
    rsn[19] = 8; rsn[20] = 0xc0;
    f = peach_scan_security(16, rsn, sizeof(rsn), 1);
    assert(f == (PeachScanPrivacy | PeachScanRsn | PeachScanSae |
                 PeachScanPmfCapable | PeachScanPmfRequired | PeachScanTruncated));
    assert(peach_scan_security(0, wpa, sizeof(wpa), 0) == PeachScanWpa);
    assert(peach_scan_security(0, NULL, 0, 0) == 0);
    assert(peach_scan_security(0, NULL, 1, 0) & PeachScanMalformed);
    for (size_t n = 1; n < sizeof(rsn); n++)
        assert(peach_scan_security(16, rsn, n, 0) & PeachScanMalformed);
    unsigned char data[256];
    uint32_t state = 12345;
    for (unsigned round = 0; round < 50000; round++) {
        for (unsigned i = 0; i < sizeof(data); i++) {
            state = state * 1664525u + 1013904223u;
            data[i] = state >> 24;
        }
        (void)peach_scan_security(16, data, round % (sizeof(data) + 1), round & 1);
    }
    puts("PASS scan security vectors and bounded random inputs");
    return 0;
}
