#pragma once
#include <stdbool.h>
#include <stdint.h>

/* A boot-time estimate from whole-second NODEINFO carries up to 999 ms
 * quantization error. Keep a rolling minimum, never a lifetime minimum:
 * independent oscillators drift during multi-day sessions. */
typedef struct {
    uint32_t session;
    uint64_t updated_ms;
    int64_t upper[3];
    uint8_t count;
} heater_zone_clock_t;

static inline void zone_clock_observe(heater_zone_clock_t *c, uint32_t session,
                                      uint64_t now, uint32_t uptime_s)
{
    if (!session) return;
    if (c->session != session || now - c->updated_ms >= 30000)
        *c = (heater_zone_clock_t){ .session = session };
    if (c->count && now - c->updated_ms < 4000) return;
    c->upper[2] = c->upper[1];
    c->upper[1] = c->upper[0];
    c->upper[0] = (int64_t)now - (int64_t)uptime_s * 1000;
    if (c->count < 3) ++c->count;
    c->updated_ms = now;
}

static inline unsigned zone_clock_confirmations(const heater_zone_clock_t *c)
{
    if (!c->count) return 0;
    int64_t lo = c->upper[0], hi = lo;
    for (unsigned i = 1; i < c->count; ++i) {
        if (c->upper[i] < lo) lo = c->upper[i];
        if (c->upper[i] > hi) hi = c->upper[i];
        if (hi - lo > 1500) return i - 1;
    }
    return c->count - 1;
}

static inline int32_t zone_clock_delta(const heater_zone_clock_t *c,
                                       uint64_t now, uint32_t sample_ms)
{
    int64_t boot = c->upper[0];
    for (unsigned i = 1; i < c->count; ++i)
        if (c->upper[i] < boot) boot = c->upper[i];
    return (int32_t)(sample_ms - (uint32_t)((int64_t)now - boot));
}
