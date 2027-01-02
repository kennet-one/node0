/* fleet_snapshot.c — one deep-stats publisher, N lock-free readers.
 * See fleet_snapshot.h for the architectural rationale (2026-11-27). */

#include "fleet_snapshot.h"

#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "log_http_server.h"

static const char *TAG = "fleet_snap";

static void publisher_task(void *arg);

/* Double buffer: the publisher fills the inactive slot (only ever touched by
 * the single publisher task) and flips under the copy mutex; readers copy the
 * active entry under the same short mutex. A publish never writes a buffer a
 * reader may be copying. */
static fleet_node_t (*s_snap)[FLEET_SNAPSHOT_MAX];
static uint32_t s_snap_count[2];
static uint32_t s_snap_generation;
static uint8_t s_snap_active;
static SemaphoreHandle_t s_snap_copy_lock; /* guards count/active/generation */
static bool s_started;

void fleet_snapshot_start(void)
{
    if (s_started) return;
    /* Task-only snapshots: leave internal RAM for Wi-Fi and TLS handshakes. */
    s_snap = heap_caps_calloc_prefer(2, sizeof(*s_snap), 2,
                                     MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT,
                                     MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!s_snap) {
        ESP_LOGE(TAG, "fleet buffers unavailable");
        return;
    }
    s_snap_copy_lock = xSemaphoreCreateMutex();
    if (!s_snap_copy_lock) {
        heap_caps_free(s_snap);
        s_snap = NULL;
        ESP_LOGE(TAG, "copy mutex alloc failed; snapshot disabled");
        return;
    }
    if (xTaskCreate(publisher_task, "fleet_snap", 6144, NULL, 4, NULL) != pdPASS) {
        vSemaphoreDelete(s_snap_copy_lock);
        s_snap_copy_lock = NULL;
        heap_caps_free(s_snap);
        s_snap = NULL;
        ESP_LOGE(TAG, "publisher task create failed");
    } else {
        s_started = true;
        ESP_LOGI(TAG, "fleet snapshot publisher started (250 ms cadence)");
    }
}

uint32_t fleet_snapshot_generation(void)
{
    uint32_t gen = 0;
    if (!s_snap_copy_lock) return 0;
    xSemaphoreTake(s_snap_copy_lock, portMAX_DELAY);
    gen = s_snap_generation;
    xSemaphoreGive(s_snap_copy_lock);
    return gen;
}

bool fleet_snapshot_find(const uint8_t mac[6], fleet_node_t *out)
{
    if (!mac || !out || !s_snap_copy_lock) return false;
    bool found = false;
    xSemaphoreTake(s_snap_copy_lock, portMAX_DELAY);
    uint8_t idx = s_snap_active;
    for (uint32_t i = 0; i < s_snap_count[idx]; i++) {
        if (memcmp(s_snap[idx][i].mac, mac, 6) == 0) {
            *out = s_snap[idx][i];
            found = true;
            break;
        }
    }
    xSemaphoreGive(s_snap_copy_lock);
    return found;
}

/* ---- publisher ---- */

typedef struct {
    uint8_t build_slot;
    uint32_t count;
} publish_ctx_t;

static bool publish_one(const uint8_t mac[6], const char *tag,
                        bool uptime_valid, uint32_t uptime_s, void *ctx)
{
    publish_ctx_t *p = (publish_ctx_t *)ctx;
    if (p->count >= FLEET_SNAPSHOT_MAX) return false; /* stop the walk */
    fleet_node_t *dst = &s_snap[p->build_slot][p->count];
    memset(dst, 0, sizeof(*dst));
    memcpy(dst->mac, mac, 6);
    snprintf(dst->tag, sizeof(dst->tag), "%s", tag ? tag : "");
    dst->present = true;
    dst->uptime_valid = uptime_valid;
    dst->uptime_s = uptime_s;
    /* Deep stats: non-blocking try-takes inside (rc.17 core). When the
     * reliable lock is busy (OTA relay bursts) the entry is shallow and the
     * next publish refreshes it — same degradation the direct callers had. */
    (void)mesh_v2_root_stats_for_mac(mac, &dst->stats);
    p->count++;
    return true; /* keep walking */
}

static void publisher_task(void *arg)
{
    (void)arg;
    for (;;) {
        if (s_snap_copy_lock) {
            xSemaphoreTake(s_snap_copy_lock, portMAX_DELAY);
            uint8_t build_slot = (uint8_t)(s_snap_active ^ 1);
            xSemaphoreGive(s_snap_copy_lock);

            publish_ctx_t ctx = { .build_slot = build_slot, .count = 0 };
            log_http_server_walk_nodes(publish_one, &ctx);

            xSemaphoreTake(s_snap_copy_lock, portMAX_DELAY);
            s_snap_count[build_slot] = ctx.count;
            s_snap_active = build_slot;
            s_snap_generation++;
            xSemaphoreGive(s_snap_copy_lock);
        }
        vTaskDelay(pdMS_TO_TICKS(250));
    }
}
