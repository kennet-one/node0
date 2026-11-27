#pragma once

#include <stdint.h>
#include <stdbool.h>

#include "keemash_mesh_root.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Architectural pass 2026-11-27 ("everything is a graph"): one publisher
 * walks the deep reliable stats for the whole fleet (single s_rel_lock
 * traffic source at a 250 ms cadence, non-blocking try-takes inside
 * mesh_v2_root_stats_for_mac); every hot periodic consumer (heater zone
 * control loop, per-packet sensor anchors) reads this lock-free snapshot
 * instead of walking the core lock itself.
 * Event-driven, session-critical callers (mesh_root_bcast command tracker,
 * keelink boot session check) intentionally keep their direct calls. */

#define FLEET_SNAPSHOT_MAX 24 /* mirrors LOG_HTTP_MAX_NODES */

typedef struct {
    uint8_t mac[6];
    char tag[24];
    bool present; /* slot occupied */
    bool uptime_valid;
    uint32_t uptime_s;
    mesh_v2_root_stats_t stats; /* deep stats (shallow when lock busy) */
} fleet_node_t;

/* Start the publisher task (idempotent). Call once from app init. */
void fleet_snapshot_start(void);

/* Find a node by mac; copies the entry into *out. False if absent. */
bool fleet_snapshot_find(const uint8_t mac[6], fleet_node_t *out);

/* Monotonic publish generation (debug/telemetry). */
uint32_t fleet_snapshot_generation(void);

#ifdef __cplusplus
}
#endif
