#ifndef PANDORA_PEACH_LOG_H
#define PANDORA_PEACH_LOG_H
#include <libkern/libkern.h>
#include <stdarg.h>
static inline int hakios_say(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); int n = vprintf(fmt, ap); va_end(ap); return n;
}
#define hakios_wifi_tell(...) hakios_say(__VA_ARGS__)
#endif
