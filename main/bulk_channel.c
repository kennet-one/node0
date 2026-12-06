/* KM bulk channel v0 - receiver side (root).
 *
 * Children push big transfers (waveforms, later raw captures / audio
 * packets) as MESH_MPS-sized esp_mesh packets straight to the root; the
 * V2 control plane stays untouched. The latest transfer is kept in a
 * PSRAM ring and served over HTTP:
 *   GET /bulk/meta - JSON metadata (src, type, bytes, packets, crc errors)
 *   GET /bulk/data - raw payload bytes of the latest transfer
 * A seq==0 packet starts a new transfer; seq holes and CRC failures are
 * counted in the meta, never silently mixed into the ring.
 */
#include "bulk_channel.h"
#include <string.h>
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

static const char *TAG = "bulk_rx";

#define KM_BULK_RING (256 * 1024)

typedef struct {
    uint8_t  src[6];
    uint8_t  type;
    uint32_t packets;
    uint32_t bytes;
    uint32_t crc_errors;
    uint32_t seq_holes;
    uint16_t last_seq;
    int64_t  updated_us;
    bool     active;
} km_bulk_meta_t;

static uint8_t *s_ring;
static SemaphoreHandle_t s_lock;
static km_bulk_meta_t s_meta;

void km_bulk_init(void)
{
    if (s_ring) return;
    s_ring = heap_caps_malloc(KM_BULK_RING, MALLOC_CAP_SPIRAM);
    s_lock = xSemaphoreCreateMutex();
    memset(&s_meta, 0, sizeof(s_meta));
    ESP_LOGI(TAG, "bulk ring: %s", s_ring ? "256K PSRAM ok" : "ALLOC FAILED");
}

static uint32_t bulk_crc32(const uint8_t *data, size_t len)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= data[i];
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1)));
    }
    return c ^ 0xFFFFFFFFu;
}

void km_bulk_rx(const uint8_t src[6], const uint8_t *buf, size_t len)
{
    if (!s_ring || len < KM_BULK_HDR_LEN) return;
    const km_bulk_hdr_t *h = (const km_bulk_hdr_t *)buf;
    if (h->magic != KM_BULK_MAGIC) return;
    const uint8_t *payload = buf + KM_BULK_HDR_LEN;
    if (h->len > (len - KM_BULK_HDR_LEN)) return;

    if (xSemaphoreTake(s_lock, pdMS_TO_TICKS(100)) != pdTRUE) return;

    if (h->seq == 0) {
        memset(&s_meta, 0, sizeof(s_meta));
        memcpy(s_meta.src, src, 6);
        s_meta.type = h->type;
        s_meta.active = true;
        s_meta.bytes = 0;
    } else {
        if (s_meta.last_seq != h->seq - 1 && h->seq != s_meta.last_seq)
            s_meta.seq_holes++;
    }

    if (bulk_crc32(payload, h->len) != h->crc) {
        s_meta.crc_errors++;
        xSemaphoreGive(s_lock);
        ESP_LOGW(TAG, "bulk crc fail seq=%u", h->seq);
        return;
    }

    if (s_meta.bytes + h->len <= KM_BULK_RING) {
        memcpy(s_ring + s_meta.bytes, payload, h->len);
        s_meta.bytes += h->len;
        s_meta.packets++;
        s_meta.last_seq = h->seq;
        s_meta.updated_us = esp_timer_get_time();
    }
    xSemaphoreGive(s_lock);
}

size_t km_bulk_copy(uint8_t *out, size_t cap, km_bulk_info_t *info)
{
    if (!s_ring || !out) return 0;
    if (xSemaphoreTake(s_lock, pdMS_TO_TICKS(500)) != pdTRUE) return 0;
    size_t n = s_meta.bytes < cap ? s_meta.bytes : cap;
    memcpy(out, s_ring, n);
    if (info) {
        memcpy(info->src, s_meta.src, 6);
        info->type = s_meta.type;
        info->packets = s_meta.packets;
        info->bytes = s_meta.bytes;
        info->crc_errors = s_meta.crc_errors;
        info->seq_holes = s_meta.seq_holes;
        info->updated_us = s_meta.updated_us;
        info->active = s_meta.active;
    }
    xSemaphoreGive(s_lock);
    return n;
}
