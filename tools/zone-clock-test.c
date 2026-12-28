#include <assert.h>
#include <stdio.h>
#include "../main/heater_zone_clock.h"

int main(void)
{
    heater_zone_clock_t c = {0};
    /* Frequent repeat notifications between NODEINFOs must not starve
     * confirmation. The source booted 10 seconds before the root. */
    for (unsigned i = 0; i <= 30; ++i)
        zone_clock_observe(&c, 1, i * 1000ULL, 10 + i);
    assert(zone_clock_confirmations(&c) == 2);
    assert(zone_clock_delta(&c, 30500, 40000) == -500);

    /* 20 ppm relative drift over several days. A lifetime minimum would
     * overestimate sample age by >6 s here. */
    for (uint32_t t = 45; t <= 360000; t += 15) {
        uint64_t now = (uint64_t)t * 1000 + t / 50;
        zone_clock_observe(&c, 1, now, t + 10);
        assert(zone_clock_confirmations(&c) == 2);
        assert(zone_clock_delta(&c, now, (t + 10) * 1000) >= -1);
    }
    zone_clock_observe(&c, 1, 360027200, 360025);
    assert(zone_clock_confirmations(&c) < 2);
    zone_clock_observe(&c, 1, 360080000, 360083);
    assert(zone_clock_confirmations(&c) == 0);
    zone_clock_observe(&c, 2, 360081000, 1);
    assert(c.session == 2 && c.count == 1);
    zone_clock_observe(&c, 2, 360096000, 16);
    zone_clock_observe(&c, 2, 360111000, 31);
    assert(zone_clock_confirmations(&c) == 2);
    assert(zone_clock_delta(&c, 360112000, 30000) == -2000);
    assert(zone_clock_delta(&c, 360112000, 34000) == 2000);

    zone_clock_observe(&c, 3, 100000, 4294950);
    zone_clock_observe(&c, 3, 115000, 4294965);
    zone_clock_observe(&c, 3, 130000, 4294980);
    assert(zone_clock_confirmations(&c) == 2);
    assert(zone_clock_delta(&c, 130000, 4294966000U) == -14000);
    puts("PASS confirmations, drift, delay, outage, session change, wrap");
    return 0;
}
