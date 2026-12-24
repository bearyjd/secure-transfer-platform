/*
 * clapet-sim: the clapet components as isolated Linux processes.
 *
 * Each component is a separate process. Rings are anonymous shared memory;
 * a sender gets a read-write mapping and a receiver gets a read-only mapping
 * made from a read-only file description, which the kernel will not let it
 * upgrade. This is the deployable software form of the device. Its isolation
 * comes from the Linux kernel, not from a verified separation kernel; see
 * docs/ASSURANCE.md.
 */
#ifndef CLAPET_SIM_H
#define CLAPET_SIM_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdint.h>

#include "clapet/chunk.h"
#include "clapet/guard.h"
#include "clapet/policy.h"
#include "clapet/ring.h"
#include "clapet/sha256.h"

struct sim_ring {
    int rw_fd; /* for the sender */
    int ro_fd; /* for the receiver: opened read-only */
};

int sim_ring_create(struct sim_ring *r, const char *name);
struct clapet_ring *sim_map_rw(int rw_fd);
const struct clapet_ring *sim_map_ro(int ro_fd);

uint64_t sim_now_ms(void);
void sim_sleep_us(unsigned us);
void sim_log(struct clapet_ring *log, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

int sim_uuid_parse(const char *s, uint8_t out[16]);   /* 36-char canonical form */
void sim_uuid_format(const uint8_t id[16], char out[37]);
void sim_hex(const uint8_t *p, unsigned n, char *out); /* out holds 2n+1 bytes */
int sim_mkdir_p(const char *path);

int sim_landlock(void); /* its version, or -1 if none that can confine a component */

/* What a component may do with files after sim_confine_files. */
enum sim_files { SIM_FILES_NONE, SIM_FILES_MOVE, SIM_FILES_WRITE };
int sim_confine_files(const char *dir, enum sim_files may);

int role_ingress(uint32_t iface, const char *dir, struct clapet_ring *out,
                 struct clapet_ring *log);
int role_guard(const struct clapet_ring **in, struct clapet_ring **out,
               struct clapet_ring *log);
int role_egress(uint32_t iface, const char *dir, const struct clapet_ring *in,
                struct clapet_ring *log, unsigned partial_timeout_s);
int role_audit(const struct clapet_ring **logs, const char **names, unsigned n);

#endif
