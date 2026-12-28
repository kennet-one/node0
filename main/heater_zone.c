#include "heater_zone.h"
#include "heater_zone_clock.h"
#include "fleet_snapshot.h"
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include "esp_timer.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs.h"

/* Zone temperature hold window (2026-12-04, user directive: the Kheater's
 * internal AHT30 is badly positioned and reads wrong, so the zone must ride
 * through short source-link blips without handing heating to it. 10 min hold:
 * mesh session churn / OTA / source reboats (1-3 min) stay invisible; a real
 * long outage still falls back to internal after the window. Keep in sync
 * with CONFIG_KHEATER_EXTERNAL_TEMP_FRESH_MS (Kheater) — the heater expires
 * the pushed sample by the same wall-clock budget. */
#define FRESH_MS 600000U
typedef struct {
    uint32_t version, revision;
    uint8_t target[6], source[6];
    uint8_t enabled, reserved[3];
} binding_t;
typedef struct {
    binding_t binding;
    heater_zone_clock_t clock;
    uint8_t heater_mac[6];
    bool known, applied, sample_pending, invalid_sent;
    uint32_t applied_session, config_id, config_root_session, previous_id;
    uint32_t sample_session, generation;
    uint64_t epoch_ms, last_sample_ms;
    int32_t temperature;
    int32_t last_error;
    uint32_t sample_checks;
    int32_t sample_delta;
    uint8_t sample_reject;
} zone_state_t;
static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;
static zone_state_t s;
static SemaphoreHandle_t s_config_lock;
static TaskHandle_t s_task;

static uint64_t now_ms(void) { return (uint64_t)esp_timer_get_time() / 1000; }
static uint64_t wall_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}
static bool valid_mac(const uint8_t mac[6])
{
    static const uint8_t zero[6];
    return mac && !(mac[0] & 1) && memcmp(mac, zero, 6);
}
static bool parse_mac(const char *text, uint8_t out[6])
{
    if (strlen(text) != 12) return false;
    for (unsigned i = 0; i < 6; ++i) {
        unsigned value;
        if (!isxdigit((unsigned char)text[i*2]) || !isxdigit((unsigned char)text[i*2+1]) ||
            sscanf(text + i*2, "%2x", &value) != 1) return false;
        out[i] = value;
    }
    return valid_mac(out);
}
static unsigned long long mac_number(const uint8_t mac[6])
{
    unsigned long long value = 0;
    for (unsigned i = 0; i < 6; ++i) value = (value << 8) | mac[i];
    return value;
}

void heater_zone_node(const uint8_t mac[6], const char *tag, bool valid, uint32_t uptime)
{
    if (!mac) return;
    fleet_node_t fleet = {0};
    mesh_v2_root_stats_t stats = {0};
    if (fleet_snapshot_find(mac, &fleet)) stats = fleet.stats;
    uint64_t now = now_ms();
    portENTER_CRITICAL(&s_lock);
    if (tag && strcmp(tag, "Kheater") == 0) {
        memcpy(s.heater_mac, mac, 6);
        s.known = true;
    }
    if (valid && stats.route_up && s.binding.enabled && !memcmp(mac, s.binding.source, 6))
        zone_clock_observe(&s.clock, stats.node_session_id, now, uptime);
    portEXIT_CRITICAL(&s_lock);
}

void heater_zone_sensor(const uint8_t mac[6], const mesh_v2_sensor_snapshot_payload_t *packet)
{
    if (!mac || !packet || packet->count > MESH_V2_SENSOR_MAX_ENTRIES) return;
    fleet_node_t fleet = {0};
    mesh_v2_root_stats_t stats = {0};
    if (fleet_snapshot_find(mac, &fleet)) stats = fleet.stats;
    uint64_t now = now_ms(), wall = wall_ms();
    portENTER_CRITICAL(&s_lock);
    if (!s.binding.enabled || memcmp(mac, s.binding.source, 6)) {
        portEXIT_CRITICAL(&s_lock);
        return;
    }
    const heater_zone_clock_t *a = &s.clock;
    unsigned confirmations = zone_clock_confirmations(a);
    bool trustworthy = confirmations >= 2 && a->session == stats.node_session_id &&
        stats.route_up && stats.reliable_ready && stats.ack_age_ms < 15000 &&
        stats.rtt_ms <= 1000 && now - a->updated_ms < 30000 && wall >= 1700000000000ULL;
    s.sample_checks++;
    s.sample_reject = !a->count ? 1 : confirmations < 2 ? 2 : !trustworthy ? 3 : 0;
    int64_t sample_mono = 0;
    if (trustworthy) {
        /* Resolve the 32-bit sample uptime near the current uptime (wrap every 49 days). */
        int32_t delta = zone_clock_delta(a, now, packet->sample_uptime_ms);
        s.sample_delta = delta;
        sample_mono = (int64_t)now + delta - 5000; /* conservative clock/transport allowance */
        trustworthy = delta <= 1000 && delta > -(int32_t)(FRESH_MS - 5000);
        if (!trustworthy) s.sample_reject = 4;
    }
    for (uint8_t i = 0; i < packet->count; ++i) {
        const mesh_v2_sensor_entry_t *e = &packet->entries[i];
        if (e->metric_id != MESH_V2_SENSOR_METRIC_TEMPERATURE_C) continue;
        if (s.sample_session == stats.node_session_id && s.last_sample_ms &&
            (int32_t)(packet->generation - s.generation) <= 0) break;
        bool valid = trustworthy && (e->status & MESH_V2_SENSOR_STATUS_VALID) &&
            !(e->status & (MESH_V2_SENSOR_STATUS_STALE | MESH_V2_SENSOR_STATUS_ERROR)) &&
            e->scale10 >= -4 && e->scale10 <= 2;
        int64_t value = valid ? e->value : 0;
        if (valid) {
            for (int shift = e->scale10 + 2; shift > 0; --shift) value *= 10;
            for (int shift = e->scale10 + 2; shift < 0; ++shift) value /= 10;
        }
        valid = valid && value >= -4000 && value <= 8000;
        if (trustworthy && !valid) s.sample_reject = 5;
        if (valid) {
            s.sample_session = stats.node_session_id;
            s.generation = packet->generation;
            s.last_sample_ms = now;
            s.temperature = (int32_t)value;
            s.epoch_ms = wall - (uint64_t)((int64_t)now - sample_mono);
            s.sample_pending = true;
            s.invalid_sent = false;
        }
        break;
    }
    portEXIT_CRITICAL(&s_lock);
}

bool heater_zone_command(const uint8_t target[6], const char *text, char *out,
                         size_t size, esp_err_t *error)
{
    if (!text || strncmp(text, "heater.source", 13)) return false;
    *error = ESP_ERR_INVALID_ARG;
    if (!s_config_lock || xSemaphoreTake(s_config_lock, pdMS_TO_TICKS(500)) != pdTRUE) {
        *error = ESP_ERR_INVALID_STATE;
        snprintf(out, size, "zone service unavailable");
        return true;
    }
    binding_t binding;
    bool known;
    portENTER_CRITICAL(&s_lock);
    binding = s.binding;
    known = (s.known && !memcmp(target, s.heater_mac, 6)) ||
        (binding.revision && !memcmp(target, binding.target, 6));
    portEXIT_CRITICAL(&s_lock);
    if (!known || !s_task) goto done;
    if (!strcmp(text, "heater.source.debug?")) {
        uint64_t now = now_ms();
        portENTER_CRITICAL(&s_lock);
        zone_state_t snapshot = s;
        portEXIT_CRITICAL(&s_lock);
        const heater_zone_clock_t *a = &snapshot.clock;
        snprintf(out, size, "HZD checks=%lu reject=%u confirmations=%u anchor_age=%lu delta=%ld pending=%u err=%ld",
            (unsigned long)snapshot.sample_checks, snapshot.sample_reject, zone_clock_confirmations(a),
            (unsigned long)(a->count ? now - a->updated_ms : UINT32_MAX),
            (long)snapshot.sample_delta, snapshot.sample_pending, (long)snapshot.last_error);
        *error = ESP_OK;
        xSemaphoreGive(s_config_lock);
        return true;
    }
    if (!strcmp(text, "heater.source?")) { *error = ESP_OK; goto done; }
    binding_t next = binding;
    if (!strcmp(text, "heater.source:internal")) {
        next.enabled = 0;
        memset(next.source, 0, 6);
    } else if (!strncmp(text, "heater.source:zone:", 19) &&
               parse_mac(text + 19, next.source) && memcmp(target, next.source, 6)) {
        next.enabled = 1;
    } else goto done;
    next.version = 1;
    memcpy(next.target, target, 6);
    if (binding.revision && next.enabled == binding.enabled &&
        !memcmp(next.source, binding.source, 6) && !memcmp(next.target, binding.target, 6)) {
        *error = ESP_OK;
        goto done;
    }
    if (binding.revision == UINT32_MAX) { *error = ESP_ERR_INVALID_STATE; goto done; }
    next.revision = binding.revision + 1;
    nvs_handle_t handle;
    *error = nvs_open("heater_zone", NVS_READWRITE, &handle);
    if (*error != ESP_OK) goto done;
    *error = nvs_set_blob(handle, "binding", &next, sizeof(next));
    if (*error == ESP_OK) *error = nvs_commit(handle);
    nvs_close(handle);
    if (*error == ESP_OK) {
        portENTER_CRITICAL(&s_lock);
        s.binding = next;
        s.applied = s.sample_pending = false;
        s.clock = (heater_zone_clock_t){0};
        s.sample_checks = s.sample_reject = 0;
        s.invalid_sent = false;
        s.last_sample_ms = 0;
        s.config_id = s.previous_id = 0;
        s.last_error = ESP_OK;
        portEXIT_CRITICAL(&s_lock);
        xTaskNotifyGive(s_task);
    }
done:
    if (*error == ESP_OK) {
        bool applied;
        int32_t last;
        portENTER_CRITICAL(&s_lock);
        binding = s.binding;
        applied = s.applied;
        last = s.last_error;
        portEXIT_CRITICAL(&s_lock);
        snprintf(out, size, "HZ1 saved=%u applied=%u rev=%08lx enabled=%u source=%012llx err=%ld",
            binding.revision != 0, applied, (unsigned long)binding.revision,
            binding.enabled, mac_number(binding.source), (long)last);
    } else snprintf(out, size, "%s", esp_err_to_name(*error));
    xSemaphoreGive(s_config_lock);
    return true;
}

bool heater_zone_snapshot(heater_zone_sample_t *out)
{
    portENTER_CRITICAL(&s_lock);
    binding_t b = s.binding;
    bool applied = s.applied;
    int32_t error = s.last_error;
    portEXIT_CRITICAL(&s_lock);
    *out = (heater_zone_sample_t){ .valid = b.revision != 0, .saved = b.revision != 0,
        .applied = applied, .revision = b.revision, .enabled = b.enabled,
        .error = error, .updated_ms = now_ms() };
    snprintf(out->source_mac, sizeof(out->source_mac), "%012llx", mac_number(b.source));
    return out->valid;
}

bool heater_zone_is_heater(const uint8_t mac[6])
{
    if (!mac) return false;
    portENTER_CRITICAL(&s_lock);
    bool match = s.binding.revision ? !memcmp(s.binding.target, mac, 6) :
        (s.known && !memcmp(s.heater_mac, mac, 6));
    portEXIT_CRITICAL(&s_lock);
    return match;
}

void heater_zone_report(const uint8_t peer[6], uint32_t node_session,
                        const heater_climate_sample_t *report)
{
    uint8_t source[6] = {0};
    if (!node_session || !report->revision ||
        (report->zone_enabled && !parse_mac(report->source_mac, source))) return;
    portENTER_CRITICAL(&s_lock);
    if (node_session == s.applied_session && !memcmp(peer, s.binding.target, 6) &&
        report->revision == s.binding.revision && report->zone_enabled == s.binding.enabled &&
        !memcmp(source, s.binding.source, 6) && !s.applied) {
        s.applied = true;
        s.config_id = s.previous_id = 0;
        s.last_error = ESP_OK;
    }
    portEXIT_CRITICAL(&s_lock);
}

void heater_zone_result(const uint8_t peer[6], uint32_t session, uint32_t id, uint8_t status)
{
    portENTER_CRITICAL(&s_lock);
    if (id && (id == s.config_id || (id == s.previous_id && status == MESH_V2_CONTROL_STATUS_OK)) &&
        session == s.config_root_session &&
        !memcmp(peer, s.binding.target, 6)) {
        s.applied = status == MESH_V2_CONTROL_STATUS_OK;
        s.last_error = s.applied ? ESP_OK : ESP_FAIL;
        s.config_id = 0;
        if (s.applied) s.previous_id = 0;
    }
    portEXIT_CRITICAL(&s_lock);
}

static void zone_task(void *arg)
{
    (void)arg;
    uint64_t last_config = 0;
    uint64_t last_source_request = 0;
    uint32_t last_revision = 0;
    for (;;) {
        (void)ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(500));
        binding_t b;
        bool applied, pending, invalid, invalid_sent;
        uint32_t node_session, source_session, generation;
        uint64_t epoch, last_sample;
        int32_t temperature;
        portENTER_CRITICAL(&s_lock);
        b = s.binding; applied = s.applied; node_session = s.applied_session;
        pending = s.sample_pending; invalid = false;
        invalid_sent = s.invalid_sent;
        source_session = s.sample_session; generation = s.generation;
        epoch = s.epoch_ms; temperature = s.temperature; last_sample = s.last_sample_ms;
        portEXIT_CRITICAL(&s_lock);
        if (!b.revision) continue;
        mesh_v2_root_stats_t target = {0}, source = {0};
        fleet_node_t fleet = {0};
        if (fleet_snapshot_find(b.target, &fleet)) target = fleet.stats;
        if (b.enabled && fleet_snapshot_find(b.source, &fleet)) source = fleet.stats;
        uint64_t now = now_ms();
        /* A shallow fleet snapshot has no session. Do not lose the in-flight
         * configuration and pending measurement for a single busy lock. */
        if (!target.node_session_id && target.route_up) continue;
        if (target.node_session_id != node_session || !target.route_up || !target.reliable_ready) {
            applied = false;
            portENTER_CRITICAL(&s_lock);
            if (s.binding.revision != b.revision) {
                portEXIT_CRITICAL(&s_lock);
                continue;
            }
            s.applied = false;
            if (target.node_session_id && target.node_session_id != node_session) {
                s.applied_session = target.node_session_id;
                s.config_id = s.previous_id = 0;
                s.sample_pending = false;
                s.invalid_sent = false;
                pending = false;
                last_config = 0;
            }
            portEXIT_CRITICAL(&s_lock);
        }
        if (!target.route_up || !target.reliable_ready) continue;
        char command[128];
        if (!applied && (b.revision != last_revision || !last_config || now - last_config >= 5000)) {
            uint32_t id = mesh_v2_root_next_command_id();
            snprintf(command, sizeof(command), "HC:%08lx:%u:%012llx",
                (unsigned long)b.revision, b.enabled, mac_number(b.source));
            portENTER_CRITICAL(&s_lock);
            if (s.binding.revision != b.revision) {
                portEXIT_CRITICAL(&s_lock);
                continue;
            }
            s.previous_id = s.config_root_session == target.root_session_id ? s.config_id : 0;
            s.config_id = id;
            s.config_root_session = target.root_session_id;
            portEXIT_CRITICAL(&s_lock);
            esp_err_t err = mesh_v2_root_send_command(b.target, id, command);
            portENTER_CRITICAL(&s_lock);
            /* A delivered result or a newer binding takes precedence over TX. */
            if (s.binding.revision == b.revision && s.config_id == id)
                s.last_error = err;
            portEXIT_CRITICAL(&s_lock);
            last_config = now; last_revision = b.revision;
            continue;
        }
        if (!applied || !b.enabled) continue;
        /* Existing typed sensor providers answer this read-only query with SENSOR.
         * Own the cadence here: an attached GUI must not be the heartbeat source. */
        if (source.route_up && source.reliable_ready &&
            (source.capabilities & MESH_V2_CAP_TYPED_SENSOR) &&
            (!last_source_request || now - last_source_request >= 5000)) {
            (void)mesh_v2_root_send_command(b.source,
                mesh_v2_root_next_command_id(), "temp_echo");
            last_source_request = now;
        }
        /* Do not revoke a still-fresh sample for a transient route/ACK flap.
         * Kheater owns the same bounded freshness deadline and falls back
         * independently if no replacement sample arrives. */
        if (last_sample && now - last_sample >= FRESH_MS) invalid = true;
        if (invalid) {
            if (invalid_sent) continue;
            snprintf(command, sizeof(command), "HX:%08lx", (unsigned long)b.revision);
        } else if (pending && source.node_session_id == source_session &&
                   source.route_up && source.reliable_ready) {
            uint64_t wall = wall_ms();
            if (wall < epoch || wall - epoch >= FRESH_MS) continue;
            snprintf(command, sizeof(command), "HT:%08lx:%08lx:%08lx:%llu:%ld",
                (unsigned long)b.revision, (unsigned long)source_session,
                (unsigned long)generation, (unsigned long long)epoch, (long)temperature);
        } else continue;
        esp_err_t err = mesh_v2_root_send_command(b.target, mesh_v2_root_next_command_id(), command);
        portENTER_CRITICAL(&s_lock);
        if (s.binding.revision == b.revision) s.last_error = err;
        if (err == ESP_OK && s.binding.revision == b.revision &&
            s.sample_session == source_session && s.generation == generation) {
            s.sample_pending = false;
            if (invalid) s.invalid_sent = true;
        }
        portEXIT_CRITICAL(&s_lock);
        if (invalid) vTaskDelay(pdMS_TO_TICKS(4500));
    }
}

esp_err_t heater_zone_init(void)
{
    if (s_task) return ESP_OK;
    if (!s_config_lock) s_config_lock = xSemaphoreCreateMutex();
    if (!s_config_lock) return ESP_ERR_NO_MEM;
    binding_t loaded = {0};
    nvs_handle_t handle;
    if (nvs_open("heater_zone", NVS_READONLY, &handle) == ESP_OK) {
        size_t length = sizeof(loaded);
        esp_err_t err = nvs_get_blob(handle, "binding", &loaded, &length);
        nvs_close(handle);
        if (err == ESP_OK && length == sizeof(loaded) && loaded.version == 1 &&
            loaded.revision && loaded.enabled <= 1 && valid_mac(loaded.target) &&
            (!loaded.enabled || (valid_mac(loaded.source) && memcmp(loaded.target, loaded.source, 6)))) {
            portENTER_CRITICAL(&s_lock);
            s.binding = loaded;
            portEXIT_CRITICAL(&s_lock);
        }
    }
    if (xTaskCreate(zone_task, "heater_zone", 4096, NULL, 4, &s_task) != pdPASS) {
        s_task = NULL;
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}
