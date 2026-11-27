/* Line-at-a-time logging to this protection domain's one-way log ring. */
#ifndef CLAPET_TARGET_LOG_H
#define CLAPET_TARGET_LOG_H

#include <stdint.h>

void log_str(const char *s);
void log_u64(uint64_t v);
void log_bytes(const uint8_t *p, uint32_t n);
void log_end(void);

#endif
