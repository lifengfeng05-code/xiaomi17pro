/* Apple80211 COUNTRY_CODE wire layout and validation. */
#ifndef PANDORA_COUNTRY_H
#define PANDORA_COUNTRY_H
#include <stdint.h>

struct pandora_country_request {
    uint32_t version;
    uint8_t code[3];
    uint8_t padding;
};
_Static_assert(sizeof(struct pandora_country_request) == 8, "country request size");

/* The firmware reports an alpha-2 code only. A requested environment needs
 * separate regulatory support, so only accept an unspecified environment. */
static inline int
pandora_country_matches(const struct pandora_country_request *request, const uint8_t active[2])
{
    return request->version == 1 && request->code[0] >= 'A' && request->code[0] <= 'Z' &&
        request->code[1] >= 'A' && request->code[1] <= 'Z' &&
        (request->code[2] == 0 || request->code[2] == ' ') &&
        request->code[0] == active[0] && request->code[1] == active[1];
}

#endif
