#include "log_http_server.h"
#include "bulk_channel.h"
#include "fleet_snapshot.h"

#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>

#include "esp_log.h"
#include "esp_http_server.h"
#include "esp_https_server.h"
#include "esp_err.h"
#include "esp_flash.h"
#include "esp_app_desc.h"
#include "esp_core_dump.h"
#include "esp_memory_utils.h"
#include "esp_heap_caps.h"
#include "esp_image_format.h"
#include "esp_mac.h"
#include "esp_memory_utils.h"
#include "esp_mesh.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "esp_system.h"
#include "esp_tls.h"
#include "lwip/sockets.h"
#include "lwip/tcp.h"
#include "nvs.h"

#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/task.h"
#include "freertos/portmacro.h"
#include "freertos/semphr.h"

#include "mbedtls/md.h"

#include "mesh_proto.h"
#include "keemash_mesh_core.h"
#include "keelink_server.h"
#include "keelink_ble.h"
#include "mesh_v2_link.h"
#include "heater_climate_cache.h"
#include "mesh_sensors_cache.h"
#include "mesh_root_bcast.h"
#include "ota_v3_service.h"
#include "stack_monitor.h"

static const char *TAG = "log_http";

extern const unsigned char node0_https_servercert_pem_start[] asm("_binary_node0_https_servercert_pem_start");
extern const unsigned char node0_https_servercert_pem_end[] asm("_binary_node0_https_servercert_pem_end");
extern const unsigned char node0_https_prvtkey_pem_start[] asm("_binary_node0_https_prvtkey_pem_start");
extern const unsigned char node0_https_prvtkey_pem_end[] asm("_binary_node0_https_prvtkey_pem_end");

#if CONFIG_NODE0_KEELINK_ENABLE
static esp_err_t https_socket_open(httpd_handle_t server, int fd)
{
	(void)server;
	int enabled = 1;
	if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled)) != 0) {
		ESP_LOGW(TAG, "failed to enable TCP_NODELAY on fd=%d errno=%d", fd, errno);
		return ESP_FAIL;
	}
	return ESP_OK;
}

static void https_session_event(esp_https_server_user_cb_arg_t *event)
{
	if (!event || event->user_cb_state != HTTPD_SSL_USER_CB_SESS_CLOSE || !event->tls) return;

	int fd = -1;
	if (esp_tls_get_conn_sockfd(event->tls, &fd) == ESP_OK && fd >= 0) {
		keelink_server_session_closed(fd);
	}
}
#endif

/* ----------------- Configuration ----------------- */

#ifndef LOG_HTTP_LINES
	#define LOG_HTTP_LINES			176
#endif

#ifndef LOG_HTTP_LINE_MAX
	#define LOG_HTTP_LINE_MAX		256
#endif

#ifndef LOG_HTTP_STACK_TMP
	#define LOG_HTTP_STACK_TMP		LOG_HTTP_LINE_MAX
#endif

#ifndef WEB_POLL_MS
	#define WEB_POLL_MS			2000
#endif

#ifndef LOG_HTTP_MAX_NODES
	#define LOG_HTTP_MAX_NODES		24
#endif

#ifndef CONFIG_NODE0_OTA_PIN
	#define CONFIG_NODE0_OTA_PIN		""
#endif

#define NODE0_OTA_BUF_SIZE		4096U
#define NODE0_OTA_RECV_TIMEOUT_RETRIES	3
#define REMOTE_OTA_V2_RETRY_DELAY_MS	120U
#define REMOTE_OTA_V2_SEND_RETRIES	6
#define REMOTE_OTA_V2_ACK_TIMEOUT_MS	30000U
#define REMOTE_OTA_V2_RESYNC_TIMEOUT_MS	45000U
#define REMOTE_OTA_V2_RESYNC_POLL_MS	1000U
#define REMOTE_OTA_V2_CHUNK_SIZE	512U
/* 2026-11-27: 256 -> 1024. 4x fewer ACK/mutex/WiFi transactions per MB:
 * the per-transaction cost (tx-broker submit, root stats s_lock update per
 * ACK, esp_wifi adapter work) was starving CPU interrupts past the 800 ms
 * INT_WDT during pushes (interrupt WDT panics #28/#29). Protocol cap is
 * MESH_V2_OTA_CHUNK_MAX (1024), accepted by children since v0.9.4.
 * 2026-12-06: 1024 -> 512 + 12 ms per-chunk pace. On weak links (esp_scope
 * rtt 65-72 ms) the 1024-byte chunks = 7 reliable frames per message kept
 * the adapter mutex hot for ~30-60 s stretches until the root went RX-deaf:
 * the child kept acking, the root heard none of it, both sides hit their
 * stale windows and the whole relay died mid-image (3 failed pushes).
 * 512-byte chunks halve the burst, 12 ms lets the mesh RX task drain the
 * ack backlog between sends. Costs ~25 s per MB - acceptable. */
#if REMOTE_OTA_V2_CHUNK_SIZE > MESH_V2_OTA_CHUNK_MAX
	#error "REMOTE_OTA_V2_CHUNK_SIZE exceeds MESH_V2_OTA_CHUNK_MAX"
#endif
#define LOG_STREAM_TASK_STACK		3072U
#define LOG_STREAM_HEARTBEAT_MS		10000U
#define MESH_STREAM_TASK_STACK		6144U
#define MESH_STREAM_HEARTBEAT_MS	15000U
#define UI_STREAM_TASK_STACK		4096U
#define UI_STREAM_HEARTBEAT_MS		5000U
#define UI_TASK_REFRESH_MS		2000U
#define LOG_LEASE_TASK_STACK		2048U
#define HTTPS_MAX_OPEN_SOCKETS		6
#define UI_STATUS_JSON_MAX		16384U
#define MESH_STATUS_JSON_MAX		32768U
#define NODE_LIST_JSON_MAX		12288U
#define HTTP_TLS_WRITE_CHUNK		1024U
#define UI_CONTROL_POLL_MS		15000
#define NODE_LIST_POLL_MS		5000
#define TASKS_FAST_POLL_MS		2000
#define REMOTE_LOG_RETRY_MS		5000U
#define REMOTE_LOG_READY_REARM_MS	30000U
#define NODEINFO_STALE_MS		75000U
#define STREAM_SID_MAX			32
#define NODE_OFFLINE_MS		180000U
#define RECENT_REBOOT_WINDOW_MS		180000U

#ifndef LOG_HTTP_ENABLE_MESH_STREAM
#define LOG_HTTP_ENABLE_MESH_STREAM	0
#endif

#define STR_HELPER(x)	#x
#define STR(x)		STR_HELPER(x)

/* ----------------- State ----------------- */

static httpd_handle_t s_http_server = NULL;
static bool s_ota_validation_started;

typedef struct {
	uint32_t updated_ms;
	uint32_t command_id;
	char state[16];
	char owner[16];
	char detail[128];
} command_diag_t;

static portMUX_TYPE s_command_diag_lock = portMUX_INITIALIZER_UNLOCKED;
static command_diag_t s_command_diag;

static portMUX_TYPE s_log_lock = portMUX_INITIALIZER_UNLOCKED;
/* 2026-11-27: moved to PSRAM (45 KB of internal RAM freed — internal free
 * was down to 15 KB with a 356 B historical minimum, which starved TLS
 * session allocation under load). Copies are <=255 B inside a portMUX
 * region (~2 us, cache-line writes) — safe. Allocated in
 * log_http_server_init() before the vprintf hook installs; accessors
 * NULL-guard so a pre-init call just drops the line. */
static char (*s_lines)[LOG_HTTP_LINE_MAX];
static uint32_t s_write_idx = 0;	// absolute line cursor
static uint32_t s_total_lines = 0;
static uint8_t s_http_wire_drop_budget = 0;

typedef struct {
	httpd_req_t *req;
	uint32_t cursor;
	bool headers_sent;
	bool client_close;
	char sid[STREAM_SID_MAX];
} log_stream_state_t;

static SemaphoreHandle_t s_log_stream_mutex = NULL;
static TaskHandle_t s_log_stream_task = NULL;
static log_stream_state_t s_log_stream = {0};

typedef struct {
	httpd_req_t *req;
	uint32_t seq;
	bool headers_sent;
	bool client_close;
	char sid[STREAM_SID_MAX];
} mesh_stream_state_t;

static SemaphoreHandle_t s_mesh_stream_mutex = NULL;
static TaskHandle_t s_mesh_stream_task = NULL;
static mesh_stream_state_t s_mesh_stream = {0};
static uint32_t s_mesh_stream_seq = 1;

typedef struct {
	httpd_req_t *req;
	uint32_t seq;
	uint32_t last_task_request_ms;
	bool headers_sent;
	bool client_close;
	bool include_tasks;
	char sid[STREAM_SID_MAX];
} ui_stream_state_t;

static SemaphoreHandle_t s_ui_stream_mutex = NULL;
static TaskHandle_t s_ui_stream_task = NULL;
static ui_stream_state_t s_ui_stream = {0};
static uint32_t s_ui_stream_seq = 1;
static TaskHandle_t s_stream_lease_task = NULL;

typedef int (*vprintf_like_t)(const char *fmt, va_list ap);
static vprintf_like_t s_orig_vprintf = NULL;

// Local node.
static uint8_t s_local_mac[6] = {0};
static uint8_t s_local_ap_mac[6] = {0};
static char s_local_tag[16] = "node0";

// Selected stream, local by default.
static uint8_t s_sel_mac[6] = {0};
static char s_sel_tag[16] = "node0";

// Currently active remote stream; used to disable the previous one.
static uint8_t s_stream_mac[6] = {0};
static bool s_stream_active = false;
static bool s_stream_ready = false;
static uint32_t s_stream_selected_ms = 0;
static uint32_t s_stream_last_line_ms = 0;
static uint8_t s_last_rearm_mac[6] = {0};
static uint32_t s_last_rearm_ms = 0;
static uint32_t s_last_log_ctrl_ms = 0;
static esp_err_t s_last_log_ctrl_err = ESP_OK;
static uint32_t s_task_request_id = 1;

// Known node list.
typedef struct {
	uint8_t mac[6];
	char tag[16];
	uint32_t last_seen_ms;
	uint32_t last_route_ms;
	uint32_t topology_seen_ms;
	uint8_t parent_mac[6];
	uint8_t root_mac[6];
	uint8_t self_ap_mac[6];
	uint16_t layer;
	uint16_t max_layer;
	int8_t parent_rssi;
	uint8_t child_count;
	uint32_t capabilities;
	uint32_t v1_ok_age_ms;
	uint32_t v2_ack_age_ms;
	int32_t last_send_err;
	uint8_t recovery_phase;
	bool log_stream_enabled;
	char ota_running_label[MESH_OTA_SLOT_LABEL_MAX];
	char ota_update_label[MESH_OTA_SLOT_LABEL_MAX];
	uint32_t ota_running_size;
	uint32_t ota_update_size;
	bool diag_valid;
	uint16_t diag_flags;
	uint16_t reset_reason;
	uint32_t boot_seq;
	uint16_t parent_disconnect_count;
	uint16_t no_parent_count;
	uint16_t rootless_count;
	uint16_t soft_reconnect_count;
	uint16_t mesh_restart_count;
	uint32_t ack_stale_count;
	uint32_t tx_without_ack_count;
	uint8_t last_parent_disconnect_reason;
	uint8_t last_recovery_reason;
	int32_t last_mesh_send_err;
	uint32_t last_recovery_action_ms;
	uint32_t recent_reboot_seen_ms;
	bool uptime_valid;
	uint32_t uptime_s;
	uint32_t uptime_seen_ms;
} node_ent_t;

typedef struct {
	bool valid;
	uint32_t free_bytes;
	uint32_t min_free_bytes;
	uint32_t total_bytes;
	bool internal_valid;
	uint32_t internal_free_bytes;
	uint32_t internal_min_free_bytes;
	uint32_t internal_total_bytes;
	bool psram_valid;
	bool psram_enabled;
	uint32_t psram_free_bytes;
	uint32_t psram_min_free_bytes;
	uint32_t psram_total_bytes;
	uint32_t psram_expected_bytes;
} ram_status_t;

typedef struct {
	bool flash_valid;
	uint32_t flash_chip_bytes;
	uint32_t app_used_bytes;
	uint32_t app_partition_bytes;
	bool nvs_valid;
	uint32_t nvs_used_entries;
	uint32_t nvs_free_entries;
	uint32_t nvs_available_entries;
	uint32_t nvs_total_entries;
} persistent_status_t;

static node_ent_t s_nodes[LOG_HTTP_MAX_NODES];
static uint32_t s_nodes_count = 0;
static portMUX_TYPE s_nodes_lock = portMUX_INITIALIZER_UNLOCKED;
static portMUX_TYPE s_selection_lock = portMUX_INITIALIZER_UNLOCKED;

typedef struct {
	uint8_t mac[6];
	char tag[16];
	bool used;
	bool valid;
	bool staging_active;
	int slot_count;
	uint32_t last_request_id;
	ram_status_t ram;
	persistent_status_t persistent;
	stack_monitor_snapshot_t current;
	stack_monitor_snapshot_t staging;
} taskmon_ent_t;

static taskmon_ent_t *s_taskmon = NULL;
static portMUX_TYPE s_taskmon_lock = portMUX_INITIALIZER_UNLOCKED;

static taskmon_ent_t *taskmon_find_locked(const uint8_t mac[6], bool create);
static size_t append_fmt(char *out, size_t cap, size_t pos, const char *fmt, ...);
static size_t append_json_string(char *out, size_t cap, size_t pos, const char *s);
static void log_stream_notify(void);
static void mesh_stream_notify(void);
static void ui_stream_notify(void);
static bool parse_mac_hex(const char *s, uint8_t mac[6]);
static int ota_recv_retry(httpd_req_t *req, uint8_t *buf, size_t len);
static void copy_tag(char *dst, size_t dst_sz, const char *tag);
static void copy_packet_text(char *dst, size_t dst_sz, const char *src, size_t src_sz);
static const char *mesh_err_label(int32_t err);
static size_t append_nodes_json(char *out, size_t cap, size_t pos);
static size_t append_node_list_json(char *out, size_t cap, size_t pos);
static size_t append_node_v2_json_fields(char *out, size_t cap, size_t pos,
                                         const uint8_t mac[6], uint32_t now);
static size_t append_node_topology_json_fields(char *out, size_t cap, size_t pos,
                                               const node_ent_t *node,
                                               uint32_t now);
static size_t append_tasks_json_for_mac(char *out, size_t cap, size_t pos,
                                        const uint8_t mac[6]);
static size_t append_local_ota_json(char *out, size_t cap, size_t pos);
static size_t append_remote_ota_json_for_mac(char *out, size_t cap, size_t pos,
                                             const uint8_t mac[6]);
static void remote_ota_slot_snapshot(const uint8_t mac[6],
                                     char running_label[MESH_OTA_SLOT_LABEL_MAX],
                                     char update_label[MESH_OTA_SLOT_LABEL_MAX],
                                     uint32_t *running_size,
                                     uint32_t *update_size);
static bool query_bool_value(const char *q, const char *key);
#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
static uint32_t query_u32_value(const char *q, const char *key);
static void remote_ota_v2_debug_clear_faults(void);
static void remote_ota_v2_debug_set_route_loss_after_sends(uint32_t after_sends);
static bool remote_ota_v2_debug_should_force_route_loss(uint8_t op,
                                                        char *err,
                                                        size_t err_sz);
static bool remote_ota_v2_debug_should_interrupt_upload(uint32_t written,
                                                        uint32_t threshold,
                                                        char *err,
                                                        size_t err_sz);
#endif
static void stream_sid_from_req(httpd_req_t *req, char *sid, size_t sid_sz);
static size_t append_ui_status_json_for_mac(char *out, size_t cap, size_t pos,
                                            const uint8_t mac[6],
                                            bool include_tasks,
                                            bool include_ota);
static void remote_ota_note_topology(const uint8_t mac[6], const char *running_label,
                                     uint32_t uptime_s, bool has_diag, uint32_t boot_seq);
static bool node_boot_seq_for_mac(const uint8_t mac[6], uint32_t *boot_seq);
static esp_err_t mesh_send_log_ctrl(const uint8_t to_mac[6], bool enable);
static bool selected_remote_stream_needs_rearm(const uint8_t mac[6]);
static void selected_remote_stream_note_rearm(const uint8_t mac[6], esp_err_t err);
static esp_err_t remote_stream_rearm_for_mac(const uint8_t mac[6], bool force);
static bool stream_sid_matches(const char stored[STREAM_SID_MAX], const char *sid);
static bool remote_ota_target_from_req(httpd_req_t *req, uint8_t mac[6],
                                       char *tag, size_t tag_sz,
                                       char *err, size_t err_sz);
static void remote_ota_normalize_tag_for_mac(const uint8_t mac[6],
                                             char *tag, size_t tag_sz);
static bool node_route_current(const uint8_t mac[6]);
typedef enum {
	OTA_LINK_PENDING, OTA_LINK_UNSUPPORTED, OTA_LINK_NOT_READY, OTA_LINK_READY
} ota_link_t;
static ota_link_t remote_ota_link(const uint8_t mac[6], unsigned attempts);
static ota_link_t remote_ota_snapshot_link(const uint8_t mac[6]);
static const char *remote_ota_link_error(ota_link_t link)
{
	return link == OTA_LINK_PENDING ? "OTA session snapshot pending" :
	       link == OTA_LINK_UNSUPPORTED ? "OTA v2 not supported" :
	       "reliable OTA v2 session not ready";
}
static bool ota_v3_busy(void);
static uint32_t remote_ota_next_op_id(void);
static esp_err_t remote_ota_send_wait_v2(const uint8_t mac[6], const void *payload,
                                         size_t payload_len, uint8_t op,
                                         uint32_t op_id,
                                         mesh_v2_ota_status_payload_t *ack,
                                         char *err, size_t err_sz);
static esp_err_t remote_ota_send_abort_wait_v2(const uint8_t mac[6],
                                               uint32_t op_id,
                                               const char *reason,
                                               mesh_v2_ota_status_payload_t *ack,
                                               char *err, size_t err_sz);
static void remote_ota_send_abort_v2(const uint8_t mac[6], uint32_t op_id,
                                     const char *reason);

typedef enum {
	NODE0_OTA_IDLE = 0,
	NODE0_OTA_UPDATING,
	NODE0_OTA_SUCCESS,
	NODE0_OTA_FAILED,
	NODE0_OTA_REBOOTING,
} node0_ota_state_t;

typedef struct {
	node0_ota_state_t state;
	uint32_t total_bytes;
	uint32_t written_bytes;
	uint32_t started_ms;
	uint32_t finished_ms;
	char last_error[96];
	char last_result[96];
} node0_ota_status_t;

static SemaphoreHandle_t s_ota_mutex = NULL;
static portMUX_TYPE s_ota_state_lock = portMUX_INITIALIZER_UNLOCKED;
static node0_ota_status_t s_ota_status = {
	.state = NODE0_OTA_IDLE,
};

typedef struct {
	bool waiting;
	uint8_t mac[6];
	uint8_t op;
	uint32_t op_id;
	uint32_t expected_offset;
	mesh_v2_ota_status_payload_t ack_v2;
} remote_ota_wait_t;

typedef struct {
	node0_ota_state_t state;
	bool target_valid;
	uint8_t target_mac[6];
	char target_tag[16];
	uint32_t total_bytes;
	uint32_t written_bytes;
	uint32_t started_ms;
	uint32_t finished_ms;
	char running_label[MESH_OTA_SLOT_LABEL_MAX];
	char update_label[MESH_OTA_SLOT_LABEL_MAX];
	uint32_t running_size;
	uint32_t update_size;
	bool v2_active;
	uint32_t v2_op_id;
	uint32_t v2_chunk_size;
	uint32_t last_status_ms;
	char last_error[96];
	char last_result[96];
	char remote_message[MESH_OTA_STATUS_MSG_MAX];
	bool reboot_uptime_valid;
	uint32_t reboot_baseline_uptime_s;
	bool reboot_boot_seq_valid;
	uint32_t reboot_baseline_boot_seq;
} remote_ota_status_t;

static SemaphoreHandle_t s_remote_ota_ack_sem = NULL;
static portMUX_TYPE s_remote_ota_lock = portMUX_INITIALIZER_UNLOCKED;
static remote_ota_wait_t s_remote_ota_wait = {0};

/* ---- Async remote-op queue --------------------------------------------------
 * Slow mesh relays (remote OTA chunk waits, remote reboot ACK waits) used to run
 * inside the single httpd worker, wedging every tablet/PC poll for minutes.
 * Handlers now validate, stage the payload and enqueue; this worker owns the
 * relay. Status stays observable via /ota/remote/status. */
typedef struct {
	bool reboot;                     /* true: reboot command, false: OTA relay */
	uint8_t mac[6];
	char tag[16];
	uint8_t *buf;                    /* full image in heap (OTA only) */
	uint32_t total_len;
	bool debug_corrupt_sha;
	uint32_t debug_interrupt_after;
	uint32_t debug_route_loss_after_sends;
} remote_op_t;

static QueueHandle_t s_remote_op_queue = NULL;
static atomic_bool s_remote_op_active;

/* Reserve before enqueue: a worker can dequeue before the sender returns. */
static bool remote_op_submit(const remote_op_t *op)
{
	if (!s_remote_op_queue || atomic_exchange(&s_remote_op_active, true)) return false;
	if (xQueueSend(s_remote_op_queue, op, 0) == pdTRUE) return true;
	atomic_store(&s_remote_op_active, false);
	return false;
}

static void remote_op_relay(const remote_op_t *op);
static void remote_op_worker(void *arg);
static bool remote_op_busy(void);
static remote_ota_status_t s_remote_ota_status = {
	.state = NODE0_OTA_IDLE,
};
#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
static uint32_t s_debug_ota_v2_route_loss_after_sends = 0;
static uint32_t s_debug_ota_v2_send_count = 0;
#endif

/* ----------------- Helpers ----------------- */

static uint32_t ms_now(void)
{
	return (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
}

static uint32_t local_uptime_s(void)
{
	return (uint32_t)(esp_timer_get_time() / 1000000ULL);
}

static void log_stream_notify(void)
{
	TaskHandle_t task = s_log_stream_task;
	if (task) {
		xTaskNotifyGive(task);
	}
}

static void mesh_stream_notify(void)
{
	TaskHandle_t task = s_mesh_stream_task;
	if (task) {
		xTaskNotifyGive(task);
	}
}

static void ui_stream_notify(void)
{
	TaskHandle_t task = s_ui_stream_task;
	if (task) {
		xTaskNotifyGive(task);
	}
}

static void ui_stream_mark_changed(void)
{
	s_ui_stream_seq++;
	ui_stream_notify();
}

static void mesh_stream_mark_changed(void)
{
	s_mesh_stream_seq++;
	mesh_stream_notify();
	ui_stream_mark_changed();
}

static bool mac_eq(const uint8_t a[6], const uint8_t b[6])
{
	return memcmp(a, b, 6) == 0;
}

static void mac_copy(uint8_t dst[6], const uint8_t src[6])
{
	memcpy(dst, src, 6);
}

static bool mac_list_contains(const uint8_t list[][6], uint32_t count, const uint8_t mac[6])
{
	if (!mac) return false;

	for (uint32_t i = 0; i < count; i++) {
		if (mac_eq(list[i], mac)) return true;
	}

	return false;
}

static bool route_table_contains(const mesh_addr_t routes[], int route_count,
                                 const uint8_t mac[6])
{
	if (!routes || !mac) return false;

	for (int i = 0; i < route_count; i++) {
		if (mac_eq(routes[i].addr, mac)) return true;
	}

	return false;
}

static void note_route_table_nodes(const mesh_addr_t routes[], int route_count,
                                   uint32_t now)
{
	if (!routes || route_count <= 0) return;

	bool changed = false;
	portENTER_CRITICAL(&s_nodes_lock);
	{
		for (int i = 0; i < route_count; i++) {
			const uint8_t *mac = routes[i].addr;
			bool found = false;

			if (mac_eq(mac, s_local_mac)) {
				continue;
			}

			for (uint32_t n = 0; n < s_nodes_count; n++) {
				if (mac_eq(s_nodes[n].mac, mac)) {
					if (s_nodes[n].last_route_ms == 0 ||
					    (uint32_t)(now - s_nodes[n].last_route_ms) > NODEINFO_STALE_MS) {
						changed = true;
					}
					s_nodes[n].last_route_ms = now;
					found = true;
					break;
				}
			}

			if (!found && s_nodes_count < LOG_HTTP_MAX_NODES) {
				node_ent_t *ent = &s_nodes[s_nodes_count++];
				memset(ent, 0, sizeof(*ent));
				mac_copy(ent->mac, mac);
				copy_tag(ent->tag, sizeof(ent->tag), "mesh");
				ent->last_route_ms = now;
				changed = true;
			}
		}
	}
	portEXIT_CRITICAL(&s_nodes_lock);
	if (changed) {
		mesh_stream_mark_changed();
	}

	for (int i = 0; i < route_count; i++) {
		const uint8_t *mac = routes[i].addr;
		if (!mac_eq(mac, s_local_mac) && selected_remote_stream_needs_rearm(mac)) {
			esp_err_t err = mesh_send_log_ctrl(mac, true);
			selected_remote_stream_note_rearm(mac, err);
			if (err != ESP_OK) {
				ESP_LOGD(TAG, "LOG_CTRL route retry failed: %s",
				         esp_err_to_name(err));
			}
		}
	}
}

void log_http_server_refresh_routes(void)
{
	mesh_addr_t routes[LOG_HTTP_MAX_NODES];
	int route_count = 0;

	if (esp_mesh_get_routing_table(routes, sizeof(routes), &route_count) != ESP_OK) {
		return;
	}
	if (route_count > LOG_HTTP_MAX_NODES) route_count = LOG_HTTP_MAX_NODES;

	note_route_table_nodes(routes, route_count, ms_now());
}

void log_http_server_mesh_state_changed(void)
{
	mesh_stream_mark_changed();
	keelink_server_publish_inventory();
}

bool log_http_server_find_routable_by_tag(const char *tag, uint8_t mac[6])
{
	if (!tag || !tag[0] || !mac) return false;
	uint8_t found[6] = {0};
	uint32_t matches = 0;
	portENTER_CRITICAL(&s_nodes_lock);
	for (uint32_t i = 0; i < s_nodes_count; i++) {
		if (strncmp(s_nodes[i].tag, tag, sizeof(s_nodes[i].tag)) == 0) {
			mac_copy(found, s_nodes[i].mac);
			matches++;
		}
	}
	portEXIT_CRITICAL(&s_nodes_lock);
	if (matches != 1 || !node_route_current(found)) return false;
	mac_copy(mac, found);
	return true;
}

void log_http_server_walk_nodes(log_http_node_walk_fn fn, void *ctx)
{
	if (!fn) return;
	/* Two-phase: copy the identity tuples under the table lock, then invoke
	 * the callback OUTSIDE the critical section (the fleet-snapshot walker
	 * calls the deep stats API from its callback, which enters the core's
	 * own critical section — never nest those). */
	struct {
		uint8_t mac[6];
		char tag[16];
		bool uptime_valid;
		uint32_t uptime_s;
	} snap[LOG_HTTP_MAX_NODES];
	uint32_t count = 0;
	portENTER_CRITICAL(&s_nodes_lock);
	for (uint32_t i = 0; i < s_nodes_count && count < LOG_HTTP_MAX_NODES; i++) {
		memcpy(snap[count].mac, s_nodes[i].mac, 6);
		strncpy(snap[count].tag, s_nodes[i].tag, sizeof(snap[count].tag) - 1);
		snap[count].tag[sizeof(snap[count].tag) - 1] = '\0';
		snap[count].uptime_valid = s_nodes[i].uptime_valid;
		snap[count].uptime_s = s_nodes[i].uptime_s;
		count++;
	}
	portEXIT_CRITICAL(&s_nodes_lock);
	for (uint32_t i = 0; i < count; i++) {
		if (!fn(snap[i].mac, snap[i].tag,
		        snap[i].uptime_valid, snap[i].uptime_s, ctx)) {
			break;
		}
	}
}

void log_http_server_command_status(const char *state, const char *owner,
                                    uint32_t command_id, const char *detail)
{
	portENTER_CRITICAL(&s_command_diag_lock);
	memset(&s_command_diag, 0, sizeof(s_command_diag));
	s_command_diag.updated_ms = ms_now();
	s_command_diag.command_id = command_id;
	copy_tag(s_command_diag.state, sizeof(s_command_diag.state),
	         state ? state : "unknown");
	copy_tag(s_command_diag.owner, sizeof(s_command_diag.owner),
	         owner ? owner : "unknown");
	snprintf(s_command_diag.detail, sizeof(s_command_diag.detail), "%s",
	         detail ? detail : "");
	portEXIT_CRITICAL(&s_command_diag_lock);
	mesh_stream_mark_changed();
}

static bool node_route_current(const uint8_t mac[6])
{
	if (!mac) return false;
	if (mac_eq(mac, s_local_mac)) return true;

	mesh_addr_t routes[LOG_HTTP_MAX_NODES];
	int route_count = 0;
	if (esp_mesh_get_routing_table(routes, sizeof(routes), &route_count) != ESP_OK) {
		return false;
	}
	if (route_count > LOG_HTTP_MAX_NODES) route_count = LOG_HTTP_MAX_NODES;
	return route_table_contains(routes, route_count, mac);
}

static const char *connectivity_state_name(bool remote, bool route_ready,
                                           bool telemetry_recent, bool offline)
{
	if (!remote) return "local";
	if (offline) return "offline";
	if (route_ready && telemetry_recent) return "online";
	if (route_ready) return "route_no_telemetry";
	if (telemetry_recent) return "recent_rx_no_route";
	return "stale";
}

static uint32_t max_ms_value(uint32_t a, uint32_t b)
{
	return (a > b) ? a : b;
}

static uint32_t node_last_app_ms(const uint8_t mac[6])
{
	uint32_t last_ms = 0;

	if (!mac) return 0;
	if (mac_eq(mac, s_local_mac)) return ms_now();

	/* 2026-11-27 #28/#29: mesh_v2_root_stats_for_mac takes the reliable
	 * lock (and spins on the root stats portMUX on the other core) —
	 * calling it from the /nodes hot path DURING an OTA push starved CPU
	 * interrupts past INT_WDT (panic via node_last_app_ms). Same shallow
	 * policy as append_node_health_json_fields: skip deep stats while any
	 * OTA transfer is active; the nodes table below still provides a
	 * last-seen floor. */
	if (remote_op_busy() || ota_v3_busy()) {
		/* shallow path: fall through to the short spinlock tables */
	} else {
		mesh_v2_root_stats_t v2;
		if (mesh_v2_root_stats_for_mac(mac, &v2)) {
			last_ms = max_ms_value(last_ms, v2.last_v2_ms);
			last_ms = max_ms_value(last_ms, v2.last_tunnel_ms);
		}
	}

	portENTER_CRITICAL(&s_nodes_lock);
	{
		for (uint32_t i = 0; i < s_nodes_count; i++) {
			if (mac_eq(s_nodes[i].mac, mac)) {
				last_ms = max_ms_value(last_ms, s_nodes[i].last_seen_ms);
				last_ms = max_ms_value(last_ms, s_nodes[i].topology_seen_ms);
				break;
			}
		}
	}
	portEXIT_CRITICAL(&s_nodes_lock);

	portENTER_CRITICAL(&s_taskmon_lock);
	{
		taskmon_ent_t *ent = taskmon_find_locked(mac, false);
		if (ent && ent->valid) {
			last_ms = max_ms_value(last_ms, ent->current.updated_ms);
		}
	}
	portEXIT_CRITICAL(&s_taskmon_lock);

	portENTER_CRITICAL(&s_selection_lock);
	{
		if (s_stream_active && mac_eq(mac, s_stream_mac)) {
			last_ms = max_ms_value(last_ms, s_stream_last_line_ms);
		}
	}
	portEXIT_CRITICAL(&s_selection_lock);

	return last_ms;
}

static long timestamp_age_ms(uint32_t now, uint32_t timestamp)
{
	if (timestamp == 0) return -1;

	uint32_t age = (uint32_t)(now - timestamp);
	if (timestamp > now && (uint32_t)(timestamp - now) < 60000U) {
		age = 0;
	}
	return (long)age;
}

static long node_app_age_ms_at(const uint8_t mac[6], uint32_t now)
{
	uint32_t last_ms = node_last_app_ms(mac);
	return timestamp_age_ms(now, last_ms);
}

static bool node_has_fresh_telemetry(const uint8_t mac[6], uint32_t max_age_ms)
{
	if (!mac || mac_eq(mac, s_local_mac)) return true;

	uint32_t now = ms_now();
	long age_ms = node_app_age_ms_at(mac, now);
	return age_ms >= 0 && (uint32_t)age_ms <= max_age_ms;
}

static void mac_to_hex(const uint8_t mac[6], char out[13])
{
	snprintf(out, 13, "%02x%02x%02x%02x%02x%02x",
	         mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static void copy_tag(char *dst, size_t dst_sz, const char *tag)
{
	if (!dst || dst_sz == 0) return;

	const char *src = (tag && tag[0]) ? tag : "node";
	size_t pos = 0;
	while (src[pos] && pos < dst_sz - 1) {
		unsigned char c = (unsigned char)src[pos];
		dst[pos] = (c < 32 || c == '"' || c == '\\') ? '_' : (char)c;
		pos++;
	}
	dst[pos] = '\0';
}

static void copy_packet_text(char *dst, size_t dst_sz, const char *src, size_t src_sz)
{
	size_t n = 0;

	if (!dst || dst_sz == 0) {
		return;
	}

	if (src && src_sz > 0) {
		n = strnlen(src, src_sz);
		if (n >= dst_sz) {
			n = dst_sz - 1;
		}
		memcpy(dst, src, n);
	}
	dst[n] = '\0';
}

static const char *mesh_err_label(int32_t err)
{
	switch (err) {
	case ESP_OK:
		return "";
	case ESP_ERR_MESH_NO_ROUTE_FOUND:
		return "NO_ROUTE";
	case ESP_ERR_INVALID_STATE:
		return "INVALID_STATE";
	default:
		return "";
	}
}

static void selection_snapshot(uint8_t mac[6], char *tag, size_t tag_sz)
{
	portENTER_CRITICAL(&s_selection_lock);
	{
		if (mac) {
			mac_copy(mac, s_sel_mac);
		}
		if (tag && tag_sz > 0) {
			copy_tag(tag, tag_sz, s_sel_tag);
		}
	}
	portEXIT_CRITICAL(&s_selection_lock);
}

static bool selection_is_local(void)
{
	uint8_t selected[6];
	selection_snapshot(selected, NULL, 0);
	return mac_eq(selected, s_local_mac);
}

static uint32_t uptime_advanced_s(uint32_t uptime_s, uint32_t uptime_seen_ms, uint32_t now_ms)
{
	return uptime_s + ((uint32_t)(now_ms - uptime_seen_ms) / 1000U);
}

static bool node_uptime_for_mac(const uint8_t mac[6], uint32_t *uptime_s)
{
	if (!mac || !uptime_s) return false;

	if (mac_eq(mac, s_local_mac)) {
		*uptime_s = local_uptime_s();
		return true;
	}

	bool valid = false;
	uint32_t value = 0;
	uint32_t now = ms_now();

	portENTER_CRITICAL(&s_nodes_lock);
	{
		for (uint32_t i = 0; i < s_nodes_count; i++) {
			if (mac_eq(s_nodes[i].mac, mac) && s_nodes[i].uptime_valid) {
				valid = true;
				value = uptime_advanced_s(s_nodes[i].uptime_s, s_nodes[i].uptime_seen_ms, now);
				break;
			}
		}
	}
	portEXIT_CRITICAL(&s_nodes_lock);

	if (valid) {
		*uptime_s = value;
	}
	return valid;
}

static bool node_boot_seq_for_mac(const uint8_t mac[6], uint32_t *boot_seq)
{
	if (!mac || !boot_seq) return false;

	bool valid = false;
	uint32_t value = 0;

	portENTER_CRITICAL(&s_nodes_lock);
	{
		for (uint32_t i = 0; i < s_nodes_count; i++) {
			if (mac_eq(s_nodes[i].mac, mac) && s_nodes[i].diag_valid) {
				valid = true;
				value = s_nodes[i].boot_seq;
				break;
			}
		}
	}
	portEXIT_CRITICAL(&s_nodes_lock);

	if (valid) {
		*boot_seq = value;
	}
	return valid;
}

static ram_status_t ram_status_for_mac(const uint8_t mac[6])
{
	ram_status_t ram = {0};

	if (mac && mac_eq(mac, s_local_mac)) {
		ram.valid = true;
		ram.free_bytes = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_8BIT);
		ram.min_free_bytes = (uint32_t)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
		ram.total_bytes = (uint32_t)heap_caps_get_total_size(MALLOC_CAP_8BIT);
		ram.internal_total_bytes = (uint32_t)heap_caps_get_total_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
		ram.internal_free_bytes = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
		ram.internal_min_free_bytes = (uint32_t)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
		ram.internal_valid = ram.internal_total_bytes > 0;
		ram.psram_total_bytes = (uint32_t)heap_caps_get_total_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
		ram.psram_free_bytes = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
		ram.psram_min_free_bytes = (uint32_t)heap_caps_get_minimum_free_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
		ram.psram_valid = ram.psram_total_bytes > 0;
		ram.psram_enabled = ram.psram_valid;
		ram.psram_expected_bytes = ram.psram_total_bytes;
	}
	else if (mac) {
		portENTER_CRITICAL(&s_taskmon_lock);
		{
			taskmon_ent_t *ent = taskmon_find_locked(mac, false);
			if (ent && ent->ram.valid) {
				ram = ent->ram;
			}
		}
		portEXIT_CRITICAL(&s_taskmon_lock);
	}

	return ram;
}

static persistent_status_t persistent_status_for_mac(const uint8_t mac[6])
{
	persistent_status_t status = {0};

	if (!mac) {
		return status;
	}

	if (!mac_eq(mac, s_local_mac)) {
		portENTER_CRITICAL(&s_taskmon_lock);
		{
			taskmon_ent_t *ent = taskmon_find_locked(mac, false);
			if (ent && (ent->persistent.flash_valid || ent->persistent.nvs_valid)) {
				status = ent->persistent;
			}
		}
		portEXIT_CRITICAL(&s_taskmon_lock);
		return status;
	}

	uint32_t flash_size = 0;
	const esp_partition_t *app_partition = esp_ota_get_running_partition();
	if (esp_flash_get_size(NULL, &flash_size) == ESP_OK && app_partition) {
		status.flash_valid = true;
		status.flash_chip_bytes = flash_size;
		status.app_partition_bytes = app_partition->size;

		esp_partition_pos_t app_pos = {
			.offset = app_partition->address,
			.size = app_partition->size,
		};
		esp_image_metadata_t app_meta = {0};
		if (esp_image_get_metadata(&app_pos, &app_meta) == ESP_OK) {
			status.app_used_bytes = app_meta.image_len;
		}
	}

	nvs_stats_t nvs_stats = {0};
	if (nvs_get_stats(NULL, &nvs_stats) == ESP_OK) {
		status.nvs_valid = true;
		status.nvs_used_entries = (uint32_t)nvs_stats.used_entries;
		status.nvs_free_entries = (uint32_t)nvs_stats.free_entries;
		status.nvs_available_entries = (uint32_t)nvs_stats.available_entries;
		status.nvs_total_entries = (uint32_t)nvs_stats.total_entries;
	}

	return status;
}

static int taskmon_slot_count_for_mac(const uint8_t mac[6])
{
	int slot_count = -1;

	if (!mac) return slot_count;

	portENTER_CRITICAL(&s_taskmon_lock);
	{
		taskmon_ent_t *ent = taskmon_find_locked(mac, false);
		if (ent && ent->slot_count >= 0) {
			slot_count = ent->slot_count;
		}
	}
	portEXIT_CRITICAL(&s_taskmon_lock);

	return slot_count;
}

static uint32_t next_task_request_id(void)
{
	uint32_t id = 0;

	portENTER_CRITICAL(&s_selection_lock);
	id = s_task_request_id++;
	if (s_task_request_id == 0) {
		s_task_request_id = 1;
	}
	portEXIT_CRITICAL(&s_selection_lock);

	return id;
}

static uint32_t request_fresh_tasks_for_mac(const uint8_t mac[6])
{
	if (!mac) {
		return 0;
	}

	if (mac_eq(mac, s_local_mac)) {
		(void)stack_monitor_sample_now(NULL);
		return 0;
	}

	bool telemetry_fresh = node_has_fresh_telemetry(mac, NODEINFO_STALE_MS);
	(void)remote_stream_rearm_for_mac(mac, !telemetry_fresh);

	uint32_t request_id = next_task_request_id();
	esp_err_t last_err = ESP_ERR_INVALID_STATE;
	for (uint32_t attempt = 0; attempt < 3; attempt++) {
		last_err = mesh_v2_root_send_task_request(mac, request_id);
		if (last_err == ESP_OK) {
			return request_id;
		}
		(void)remote_stream_rearm_for_mac(mac, true);
		vTaskDelay(pdMS_TO_TICKS(120));
	}
	ESP_LOGD(TAG, "fresh task request failed for " MACSTR ": %s",
	         MAC2STR(mac), esp_err_to_name(last_err));
	return 0;
}

static bool taskmon_request_ready(const uint8_t mac[6], uint32_t request_id)
{
	bool ready = false;

	if (!mac || request_id == 0) {
		return false;
	}

	portENTER_CRITICAL(&s_taskmon_lock);
	{
		taskmon_ent_t *ent = taskmon_find_locked(mac, false);
		ready = ent && ent->valid && ent->last_request_id == request_id;
	}
	portEXIT_CRITICAL(&s_taskmon_lock);

	return ready;
}

static void wait_for_task_request(const uint8_t mac[6], uint32_t request_id,
                                  uint32_t timeout_ms)
{
	if (!mac || request_id == 0 || timeout_ms == 0) {
		return;
	}

	uint32_t start = ms_now();
	while ((uint32_t)(ms_now() - start) < timeout_ms) {
		if (taskmon_request_ready(mac, request_id)) {
			return;
		}
		vTaskDelay(pdMS_TO_TICKS(50));
	}
}

static taskmon_ent_t *taskmon_find_locked(const uint8_t mac[6], bool create)
{
	if (!s_taskmon) {
		return NULL;
	}

	taskmon_ent_t *empty = NULL;

	for (uint32_t i = 0; i < LOG_HTTP_MAX_NODES; i++) {
		if (s_taskmon[i].used && mac_eq(s_taskmon[i].mac, mac)) {
			return &s_taskmon[i];
		}
		if (!s_taskmon[i].used && !empty) {
			empty = &s_taskmon[i];
		}
	}

	if (!create || !empty) {
		return NULL;
	}

	memset(empty, 0, sizeof(*empty));
	empty->used = true;
	empty->slot_count = -1;
	mac_copy(empty->mac, mac);
	copy_tag(empty->tag, sizeof(empty->tag), "node");
	return empty;
}

static void taskmon_update_tag_locked(taskmon_ent_t *ent, const char *tag)
{
	if (ent && tag && tag[0]) {
		copy_tag(ent->tag, sizeof(ent->tag), tag);
	}
}

static void taskmon_start_locked(taskmon_ent_t *ent, const uint8_t mac[6], const char *tag)
{
	if (!ent) return;

	memset(&ent->staging, 0, sizeof(ent->staging));
	ent->staging.updated_ms = ms_now();
	ent->staging.count = 0;
	ent->staging.cpu_valid = false;
	ent->slot_count = -1;
	ent->ram.valid = false;
	ent->persistent.flash_valid = false;
	ent->persistent.nvs_valid = false;
	ent->staging_active = true;
	mac_copy(ent->mac, mac);
	taskmon_update_tag_locked(ent, tag);
}

static void taskmon_publish_locked(taskmon_ent_t *ent)
{
	if (!ent || !ent->staging_active) return;

	ent->staging.updated_ms = ms_now();
	ent->current = ent->staging;
	ent->valid = true;
	ent->staging_active = false;
}

static void taskmon_add_task_locked(taskmon_ent_t *ent, const uint8_t mac[6],
                                    const char *tag, const stack_monitor_task_info_t *task)
{
	if (!ent || !task) return;

	if (!ent->staging_active) {
		taskmon_start_locked(ent, mac, tag);
	}

	ent->staging.task_total++;
	if (ent->staging.count >= STACK_MONITOR_MAX_TASKS) {
		ent->staging.truncated = true;
		return;
	}

	ent->staging.tasks[ent->staging.count++] = *task;
	taskmon_update_tag_locked(ent, tag);
}

static void taskmon_set_cpu_locked(taskmon_ent_t *ent, const uint8_t mac[6],
                                   const char *tag, uint32_t cpu_load_x10)
{
	if (!ent) return;

	if (!ent->staging_active) {
		taskmon_start_locked(ent, mac, tag);
	}

	ent->staging.cpu_valid = true;
	ent->staging.cpu_load_x10 = cpu_load_x10;
	taskmon_update_tag_locked(ent, tag);
}

static void taskmon_set_slot_count_locked(taskmon_ent_t *ent, const uint8_t mac[6],
                                          const char *tag, int slot_count)
{
	if (!ent || slot_count < 0) return;

	mac_copy(ent->mac, mac);
	taskmon_update_tag_locked(ent, tag);
	ent->slot_count = slot_count;
}

static void taskmon_set_ram_locked(taskmon_ent_t *ent, const uint8_t mac[6],
                                   const char *tag, const ram_status_t *ram)
{
	if (!ent || !ram || !ram->valid) return;

	mac_copy(ent->mac, mac);
	taskmon_update_tag_locked(ent, tag);
	ent->ram = *ram;
}

static void taskmon_set_persistent_locked(taskmon_ent_t *ent, const uint8_t mac[6],
                                          const char *tag, const persistent_status_t *persistent)
{
	if (!ent || !persistent ||
	    (!persistent->flash_valid && !persistent->nvs_valid)) {
		return;
	}

	mac_copy(ent->mac, mac);
	taskmon_update_tag_locked(ent, tag);
	ent->persistent = *persistent;
}

static bool taskmon_get_snapshot(const uint8_t mac[6], stack_monitor_snapshot_t *out,
                                 char *tag, size_t tag_sz)
{
	bool ok = false;

	if (tag && tag_sz > 0) {
		tag[0] = '\0';
	}

	if (mac && mac_eq(mac, s_local_mac)) {
		if (tag && tag_sz > 0) {
			copy_tag(tag, tag_sz, s_local_tag);
		}
		return out ? stack_monitor_get_snapshot(out) : false;
	}

	portENTER_CRITICAL(&s_taskmon_lock);
	{
		taskmon_ent_t *ent = taskmon_find_locked(mac, false);
		if (ent) {
			if (tag && tag_sz > 0) {
				copy_tag(tag, tag_sz, ent->tag);
			}
			if (ent->valid && out) {
				*out = ent->current;
				ok = true;
			}
		}
	}
	portEXIT_CRITICAL(&s_taskmon_lock);

	return ok;
}

static bool lookup_node_tag(const uint8_t mac[6], char *tag, size_t tag_sz)
{
	if (!tag || tag_sz == 0) return false;

	if (mac_eq(mac, s_local_mac)) {
		copy_tag(tag, tag_sz, s_local_tag);
		return true;
	}

	bool found = false;
	portENTER_CRITICAL(&s_nodes_lock);
	{
		for (uint32_t i = 0; i < s_nodes_count; i++) {
			if (mac_eq(s_nodes[i].mac, mac)) {
				copy_tag(tag, tag_sz, s_nodes[i].tag);
				found = true;
				break;
			}
		}
	}
	portEXIT_CRITICAL(&s_nodes_lock);

	if (found) {
		return true;
	}

	uint8_t selected_mac[6];
	char selected_tag[16];
	selection_snapshot(selected_mac, selected_tag, sizeof(selected_tag));
	if (mac_eq(mac, selected_mac)) {
		copy_tag(tag, tag_sz, selected_tag);
		return true;
	}

	return false;
}

static const char *body_after_marker(const char *line, const char *marker)
{
	const char *p = strstr(line, marker);
	if (!p) return NULL;

	p += strlen(marker);
	if (*p == ':') p++;
	while (*p == ' ') p++;
	return p;
}

static bool parse_taskmon_task(const char *line, stack_monitor_task_info_t *task)
{
	if (!line || !task) return false;

	memset(task, 0, sizeof(*task));
	task->cpu_x10 = -1;

	const char *body = body_after_marker(line, "[STACKMON]");
	if (body && body[0] == '"') {
		char name[STACK_MONITOR_TASK_NAME_MAX] = {0};
		unsigned prio = 0;
		unsigned free_words = 0;
		unsigned free_bytes = 0;
		char cpu_token[16] = {0};
		float cpu_pct = 0.0f;

		if (sscanf(body,
		           "\"%15[^\"]\" prio=%u free=%u words (%u bytes), cpu=%15s",
		           name, &prio, &free_words, &free_bytes, cpu_token) == 5) {
			copy_tag(task->name, sizeof(task->name), name);
			task->priority = prio;
			task->free_words = free_words;
			task->free_bytes = free_bytes;
			task->cpu_x10 = (cpu_token[0] == '?') ? -1 : (int32_t)(strtof(cpu_token, NULL) * 10.0f + 0.5f);
			return true;
		}

		if (sscanf(body,
		           "\"%15[^\"]\" prio=%u free=%u words, cpu=%f%%",
		           name, &prio, &free_words, &cpu_pct) == 4) {
			copy_tag(task->name, sizeof(task->name), name);
			task->priority = prio;
			task->free_words = free_words;
			task->free_bytes = free_words * sizeof(StackType_t);
			task->cpu_x10 = (int32_t)(cpu_pct * 10.0f + 0.5f);
			return true;
		}
	}

	body = body_after_marker(line, "[STACK] task=");
	if (body && body[0] == '"') {
		char name[STACK_MONITOR_TASK_NAME_MAX] = {0};
		unsigned prio = 0;
		unsigned free_words = 0;
		unsigned free_bytes = 0;

		if (sscanf(body,
		           "\"%15[^\"]\" prio=%u free=%u words (%u bytes)",
		           name, &prio, &free_words, &free_bytes) == 4) {
			copy_tag(task->name, sizeof(task->name), name);
			task->priority = prio;
			task->free_words = free_words;
			task->free_bytes = free_bytes;
			task->cpu_x10 = -1;
			return true;
		}
	}

	return false;
}

static bool parse_taskmon_cpu(const char *line, uint32_t *cpu_load_x10)
{
	if (!line || !cpu_load_x10) return false;

	const char *p = strstr(line, "CPU: CPU load ~");
	if (!p) return false;

	float cpu_pct = 0.0f;
	if (sscanf(p, "CPU: CPU load ~ %f%%", &cpu_pct) != 1) {
		return false;
	}

	*cpu_load_x10 = (uint32_t)(cpu_pct * 10.0f + 0.5f);
	return true;
}

static bool parse_taskmon_slots(const char *line, int *slot_count)
{
	if (!line || !slot_count) return false;

	const char *p = strstr(line, "===== STACK MONITOR");
	if (!p) return false;

	p = strstr(p, "slots=");
	if (!p) return false;
	p += strlen("slots=");

	char *end = NULL;
	long value = strtol(p, &end, 10);
	if (end == p || value < 0 || value > 1024) {
		return false;
	}

	*slot_count = (int)value;
	return true;
}

static bool parse_taskmon_ram(const char *line, ram_status_t *ram)
{
	if (!line || !ram) return false;

	const char *body = body_after_marker(line, "[STACKMON]");
	const char *p = body ? body : line;
	while (*p == ' ') p++;
	if (strncmp(p, "RAM:", 4) != 0) return false;

	unsigned free_bytes = 0;
	unsigned min_free_bytes = 0;
	unsigned total_bytes = 0;
	if (sscanf(p, "RAM: free=%u min=%u total=%u bytes",
	           &free_bytes, &min_free_bytes, &total_bytes) != 3) {
		return false;
	}

	memset(ram, 0, sizeof(*ram));
	ram->valid = true;
	ram->free_bytes = free_bytes;
	ram->min_free_bytes = min_free_bytes;
	ram->total_bytes = total_bytes;
	return true;
}

static bool parse_taskmon_ramx(const char *line, ram_status_t *ram)
{
	if (!line || !ram) return false;

	const char *body = body_after_marker(line, "[STACKMON]");
	const char *p = body ? body : line;
	while (*p == ' ') p++;
	if (strncmp(p, "RAMX:", 5) != 0) return false;

	unsigned heap_free = 0;
	unsigned heap_min = 0;
	unsigned heap_total = 0;
	unsigned int_free = 0;
	unsigned int_min = 0;
	unsigned int_total = 0;
	unsigned psram_enabled = 0;
	unsigned psram_free = 0;
	unsigned psram_min = 0;
	unsigned psram_total = 0;
	unsigned psram_expected = 0;
	int parsed = sscanf(p,
	                    "RAMX: heap_free=%u heap_min=%u heap_total=%u int_free=%u int_min=%u int_total=%u psram_enabled=%u psram_free=%u psram_min=%u psram_total=%u psram_expected=%u",
	                    &heap_free, &heap_min, &heap_total,
	                    &int_free, &int_min, &int_total,
	                    &psram_enabled, &psram_free, &psram_min,
	                    &psram_total, &psram_expected);
	if (parsed != 11) {
		parsed = sscanf(p,
		                "RAMX: hf=%u hm=%u ht=%u if=%u im=%u it=%u pe=%u pf=%u pm=%u pt=%u pc=%u",
		                &heap_free, &heap_min, &heap_total,
		                &int_free, &int_min, &int_total,
		                &psram_enabled, &psram_free, &psram_min,
		                &psram_total, &psram_expected);
	}
	if (parsed != 11) {
		return false;
	}

	memset(ram, 0, sizeof(*ram));
	ram->valid = true;
	ram->free_bytes = heap_free;
	ram->min_free_bytes = heap_min;
	ram->total_bytes = heap_total;
	ram->internal_valid = int_total > 0;
	ram->internal_free_bytes = int_free;
	ram->internal_min_free_bytes = int_min;
	ram->internal_total_bytes = int_total;
	ram->psram_enabled = psram_enabled != 0;
	ram->psram_valid = psram_total > 0;
	ram->psram_free_bytes = psram_free;
	ram->psram_min_free_bytes = psram_min;
	ram->psram_total_bytes = psram_total;
	ram->psram_expected_bytes = psram_expected;
	return true;
}

static bool parse_taskmon_persistent(const char *line, persistent_status_t *persistent)
{
	if (!line || !persistent) return false;

	const char *body = body_after_marker(line, "[STACKMON]");
	const char *p = body ? body : line;
	while (*p == ' ') p++;
	if (strncmp(p, "FLASH:", 6) != 0) return false;

	unsigned chip = 0;
	unsigned app_used = 0;
	unsigned app_slot = 0;
	unsigned nvs_used = 0;
	unsigned nvs_free = 0;
	unsigned nvs_avail = 0;
	unsigned nvs_total = 0;
	if (sscanf(p,
	           "FLASH: chip=%u app_used=%u app_slot=%u nvs_used=%u nvs_free=%u nvs_avail=%u nvs_total=%u",
	           &chip, &app_used, &app_slot, &nvs_used, &nvs_free, &nvs_avail, &nvs_total) != 7) {
		return false;
	}

	memset(persistent, 0, sizeof(*persistent));
	persistent->flash_valid = true;
	persistent->flash_chip_bytes = chip;
	persistent->app_used_bytes = app_used;
	persistent->app_partition_bytes = app_slot;
	persistent->nvs_valid = true;
	persistent->nvs_used_entries = nvs_used;
	persistent->nvs_free_entries = nvs_free;
	persistent->nvs_available_entries = nvs_avail;
	persistent->nvs_total_entries = nvs_total;
	return true;
}

static bool taskmon_ingest_line(const uint8_t mac[6], const char *tag, const char *line)
{
	if (!mac || !line) return false;

	stack_monitor_task_info_t task;
	uint32_t cpu_load_x10 = 0;
	ram_status_t ram;
	persistent_status_t persistent;
	int slot_count = -1;
	bool is_end = strstr(line, "===== END STACK MONITOR") != NULL;
	bool is_start = !is_end && strstr(line, "===== STACK MONITOR") != NULL;
	bool has_task = parse_taskmon_task(line, &task);
	bool has_cpu = parse_taskmon_cpu(line, &cpu_load_x10);
	bool has_slots = parse_taskmon_slots(line, &slot_count);
	bool has_ram = parse_taskmon_ramx(line, &ram) || parse_taskmon_ram(line, &ram);
	bool has_persistent = parse_taskmon_persistent(line, &persistent);

	if (!is_start && !is_end && !has_task && !has_cpu && !has_slots &&
	    !has_ram && !has_persistent) {
		return false;
	}

	portENTER_CRITICAL(&s_taskmon_lock);
	{
		taskmon_ent_t *ent = taskmon_find_locked(mac, true);
		if (ent) {
			taskmon_update_tag_locked(ent, tag);

			if (is_start) {
				taskmon_start_locked(ent, mac, tag);
			}
			if (has_slots) {
				taskmon_set_slot_count_locked(ent, mac, tag, slot_count);
			}
			if (has_task) {
				taskmon_add_task_locked(ent, mac, tag, &task);
			}
			if (has_cpu) {
				taskmon_set_cpu_locked(ent, mac, tag, cpu_load_x10);
			}
			if (has_ram) {
				taskmon_set_ram_locked(ent, mac, tag, &ram);
			}
			if (has_persistent) {
				taskmon_set_persistent_locked(ent, mac, tag, &persistent);
			}
			if (is_end) {
				taskmon_publish_locked(ent);
			}
		}
	}
	portEXIT_CRITICAL(&s_taskmon_lock);

	return true;
}

static bool starts_with_len(const char *s, size_t len, const char *prefix)
{
	size_t plen = strlen(prefix);
	return s && len >= plen && memcmp(s, prefix, plen) == 0;
}

static const char *log_payload_start(const char *line, size_t len, size_t *out_len)
{
	const char *p = line;
	size_t l = len;

	while (l > 0 && (*p == ' ' || *p == '\t')) {
		p++;
		l--;
	}

	if (l > 2 && p[0] == '[') {
		for (size_t i = 1; i < l && i < 40; i++) {
			if (p[i] == ']') {
				size_t skip = i + 1;
				if (skip < l && p[skip] == ' ') {
					skip++;
				}
				p += skip;
				l -= skip;
				while (l > 0 && (*p == ' ' || *p == '\t')) {
					p++;
					l--;
				}
				break;
			}
		}
	}

	if (out_len) {
		*out_len = l;
	}
	return p;
}

static bool log_http_wire_status_line(const char *line, size_t len)
{
	return starts_with_len(line, len, "HTTP/1.0 ") ||
	       starts_with_len(line, len, "HTTP/1.1 ");
}

static bool log_http_wire_header_line(const char *line, size_t len)
{
	static const char *const prefixes[] = {
		"Content-Type:",
		"Content-Length:",
		"Transfer-Encoding:",
		"X-Log-Next:",
		"X-Log-Reset:",
		"Cache-Control:",
		"Connection:",
		"Server:",
		"Date:",
	};

	for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
		if (starts_with_len(line, len, prefixes[i])) {
			return true;
		}
	}
	return false;
}

static bool log_http_wire_chunk_end(const char *line, size_t len)
{
	return len == 1 && line[0] == '0';
}

static void log_buffer_clear(void)
{
	portENTER_CRITICAL(&s_log_lock);
	{
		s_write_idx = 0;
		s_total_lines = 0;
		s_http_wire_drop_budget = 0;
		if (s_lines) {
			memset(s_lines, 0,
			       (size_t)LOG_HTTP_LINES * LOG_HTTP_LINE_MAX);
		}
	}
	portEXIT_CRITICAL(&s_log_lock);
	log_stream_notify();
}

static void log_buffer_append_line(const char *line, size_t len)
{
	if (!line || len == 0 || !s_lines) return;

	// Trim trailing CR/LF.
	while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
		len--;
	}

	// Skip lines that became empty after trimming.
	if (len == 0) return;

	portENTER_CRITICAL(&s_log_lock);
	{
		size_t payload_len = 0;
		const char *payload = log_payload_start(line, len, &payload_len);
		bool drop_line = false;

		if (log_http_wire_status_line(payload, payload_len)) {
			s_http_wire_drop_budget = 10;
			drop_line = true;
		} else if (s_http_wire_drop_budget > 0 &&
		           (log_http_wire_header_line(payload, payload_len) ||
		            log_http_wire_chunk_end(payload, payload_len))) {
			s_http_wire_drop_budget--;
			drop_line = true;
		} else if (s_http_wire_drop_budget > 0) {
			s_http_wire_drop_budget = 0;
		}

		if (drop_line) {
			portEXIT_CRITICAL(&s_log_lock);
			return;
		}

		uint32_t idx = s_write_idx % LOG_HTTP_LINES;

		size_t copy_len = (len >= (LOG_HTTP_LINE_MAX - 1)) ? (LOG_HTTP_LINE_MAX - 1) : len;
		memcpy(s_lines[idx], line, copy_len);
		s_lines[idx][copy_len] = '\0';

		s_write_idx++;
		if (s_total_lines < LOG_HTTP_LINES) s_total_lines++;
	}
	portEXIT_CRITICAL(&s_log_lock);
	log_stream_notify();
}


static void log_buffer_stream_range(uint32_t from, uint32_t *out_start,
                                    uint32_t *out_next, bool *out_reset)
{
	uint32_t next = 0;
	uint32_t total = 0;
	uint32_t earliest = 0;
	bool reset = false;

	portENTER_CRITICAL(&s_log_lock);
	{
		next = s_write_idx;
		total = s_total_lines;
		earliest = (next >= total) ? (next - total) : 0;
	}
	portEXIT_CRITICAL(&s_log_lock);

	if (from < earliest || from > next) {
		reset = true;
		from = earliest;
	}

	if (out_start) *out_start = from;
	if (out_next) *out_next = next;
	if (out_reset) *out_reset = reset;
}

static uint32_t log_buffer_next_cursor(void)
{
	uint32_t next = 0;

	portENTER_CRITICAL(&s_log_lock);
	next = s_write_idx;
	portEXIT_CRITICAL(&s_log_lock);

	return next;
}

static bool log_buffer_copy_abs_line(uint32_t abs_i, char *out, size_t out_sz,
                                     size_t *out_len)
{
	if (!out || out_sz == 0 || !s_lines) return false;

	bool ok = false;
	size_t pos = 0;

	portENTER_CRITICAL(&s_log_lock);
	{
		uint32_t next = s_write_idx;
		uint32_t total = s_total_lines;
		uint32_t earliest = (next >= total) ? (next - total) : 0;

		if (abs_i >= earliest && abs_i < next) {
			uint32_t idx = abs_i % LOG_HTTP_LINES;
			const char *line = s_lines[idx];
			size_t l = strnlen(line, LOG_HTTP_LINE_MAX);
			size_t copy_len = (l < out_sz - 1) ? l : (out_sz - 1);

			memcpy(out, line, copy_len);
			pos = copy_len;

			if (pos < out_sz - 1 && (pos == 0 || out[pos - 1] != '\n')) {
				out[pos++] = '\n';
			}
			ok = true;
		}
	}
	portEXIT_CRITICAL(&s_log_lock);

	out[pos] = '\0';
	if (out_len) *out_len = pos;
	return ok;
}

static bool build_time_prefix(char *out, size_t out_sz)
{
	if (!out || out_sz == 0) return false;

	time_t now = time(NULL);
	if (now <= 0) {
		snprintf(out, out_sz, "[no-time] ");
		return true;
	}

	struct tm tm_now;
	if (!localtime_r(&now, &tm_now)) {
		snprintf(out, out_sz, "[no-time] ");
		return true;
	}

	size_t n = strftime(out, out_sz, "[%Y-%m-%d %H:%M:%S] ", &tm_now);
	if (n == 0) snprintf(out, out_sz, "[no-time] ");
	return true;
}

/* ----------------- Mesh CTRL (root -> node) ----------------- */

static esp_err_t mesh_send_log_ctrl(const uint8_t to_mac[6], bool enable)
{
	return to_mac ? mesh_v2_root_send_log_ctrl(to_mac, enable)
		      : ESP_ERR_INVALID_ARG;
}

static void select_stream_node(const uint8_t mac[6], const char *tag)
{
	if (!mac) return;

	char clean_tag[16];
	copy_tag(clean_tag, sizeof(clean_tag), tag);

	uint8_t old_stream_mac[6] = {0};
	uint8_t new_stream_mac[6] = {0};
	bool disable_old_stream = false;
	bool enable_new_stream = false;
	bool enable_local_stream = false;

	portENTER_CRITICAL(&s_selection_lock);
	{
		if (mac_eq(mac, s_sel_mac)) {
			copy_tag(s_sel_tag, sizeof(s_sel_tag), clean_tag);
			if (mac_eq(mac, s_local_mac)) {
				portEXIT_CRITICAL(&s_selection_lock);
				return;
			}
			s_stream_active = true;
			mac_copy(s_stream_mac, mac);
			mac_copy(new_stream_mac, mac);
			s_stream_ready = false;
			s_stream_selected_ms = ms_now();
			s_stream_last_line_ms = 0;
			enable_new_stream = true;
			portEXIT_CRITICAL(&s_selection_lock);
			goto selected;
		}

		if (s_stream_active) {
			disable_old_stream = true;
			mac_copy(old_stream_mac, s_stream_mac);
		}

		mac_copy(s_sel_mac, mac);
		copy_tag(s_sel_tag, sizeof(s_sel_tag), clean_tag);

		if (mac_eq(mac, s_local_mac)) {
			s_stream_active = false;
			s_stream_ready = false;
			s_stream_selected_ms = 0;
			s_stream_last_line_ms = 0;
			memset(s_stream_mac, 0, sizeof(s_stream_mac));
			memset(s_last_rearm_mac, 0, sizeof(s_last_rearm_mac));
			s_last_rearm_ms = 0;
			enable_local_stream = true;
		} else {
			s_stream_active = true;
			mac_copy(s_stream_mac, mac);
			mac_copy(new_stream_mac, mac);
			s_stream_ready = false;
			s_stream_selected_ms = ms_now();
			s_stream_last_line_ms = 0;
			enable_new_stream = true;
		}
	}
	portEXIT_CRITICAL(&s_selection_lock);

selected:
	if (disable_old_stream) {
		(void)mesh_send_log_ctrl(old_stream_mac, false);
	}

	log_buffer_clear();

	if (enable_local_stream) {
		char tprefix[40];
		char line[LOG_HTTP_LINE_MAX];
		build_time_prefix(tprefix, sizeof(tprefix));
		snprintf(line, sizeof(line),
		         "%sI (0) log_http: selected %s [%02x%02x%02x%02x%02x%02x], local log stream active",
		         tprefix,
		         clean_tag,
		         s_local_mac[0], s_local_mac[1], s_local_mac[2],
		         s_local_mac[3], s_local_mac[4], s_local_mac[5]);
		log_buffer_append_line(line, strnlen(line, sizeof(line)));
	}

	if (enable_new_stream) {
		char tprefix[40];
		char line[LOG_HTTP_LINE_MAX];
		bool route_current = node_route_current(new_stream_mac);
		bool app_fresh = node_has_fresh_telemetry(new_stream_mac, NODEINFO_STALE_MS);
		const char *reason = route_current
			? (app_fresh ? "waiting for log stream" : "route alive, telemetry stale")
			: (app_fresh ? "waiting for log stream" : "waiting for node route");
		build_time_prefix(tprefix, sizeof(tprefix));
		snprintf(line, sizeof(line),
		         "%sI (0) log_http: selected %s [%02x%02x%02x%02x%02x%02x], %s",
		         tprefix,
		         clean_tag,
		         new_stream_mac[0], new_stream_mac[1], new_stream_mac[2],
		         new_stream_mac[3], new_stream_mac[4], new_stream_mac[5],
		         reason);
		log_buffer_append_line(line, strnlen(line, sizeof(line)));
		esp_err_t err = mesh_send_log_ctrl(new_stream_mac, true);
		selected_remote_stream_note_rearm(new_stream_mac, err);
	}

	mesh_stream_mark_changed();
}

static bool selected_remote_stream_needs_rearm(const uint8_t mac[6])
{
	bool rearm = false;
	uint32_t now = ms_now();

	if (!mac) return false;
	bool app_fresh = node_has_fresh_telemetry(mac, NODEINFO_STALE_MS);

	portENTER_CRITICAL(&s_selection_lock);
	{
		if (s_stream_active &&
		    mac_eq(mac, s_sel_mac) &&
		    mac_eq(mac, s_stream_mac) &&
		    !mac_eq(mac, s_local_mac)) {
			if (s_stream_ready && !app_fresh) {
				s_stream_ready = false;
			}
			uint32_t min_ms = s_stream_ready ? REMOTE_LOG_READY_REARM_MS :
			                  REMOTE_LOG_RETRY_MS;
			bool same_mac = mac_eq(mac, s_last_rearm_mac);
			bool throttled = same_mac &&
			                 (uint32_t)(now - s_last_rearm_ms) < min_ms;
			if (!throttled) {
				rearm = true;
			}
		}
	}
	portEXIT_CRITICAL(&s_selection_lock);

	return rearm;
}

static void selected_remote_stream_note_rearm(const uint8_t mac[6], esp_err_t err)
{
	if (!mac) return;

	portENTER_CRITICAL(&s_selection_lock);
	{
		uint32_t now = ms_now();
		s_last_log_ctrl_ms = now;
		s_last_log_ctrl_err = err;
		if (err == ESP_OK) {
			mac_copy(s_last_rearm_mac, mac);
			s_last_rearm_ms = now;
		} else if (s_stream_active && mac_eq(mac, s_stream_mac)) {
			s_stream_ready = false;
		}
	}
	portEXIT_CRITICAL(&s_selection_lock);
}

static esp_err_t remote_stream_rearm_for_mac(const uint8_t mac[6], bool force)
{
	if (!mac || mac_eq(mac, s_local_mac)) {
		return ESP_ERR_INVALID_ARG;
	}

	uint32_t now = ms_now();
	bool send = force;
	if (!send) {
		portENTER_CRITICAL(&s_selection_lock);
		{
			bool same_mac = mac_eq(mac, s_last_rearm_mac);
			bool throttled = same_mac &&
			                 (uint32_t)(now - s_last_rearm_ms) < REMOTE_LOG_RETRY_MS;
			send = !throttled;
		}
		portEXIT_CRITICAL(&s_selection_lock);
	}
	if (!send) {
		return ESP_OK;
	}

	esp_err_t err = mesh_send_log_ctrl(mac, true);
	selected_remote_stream_note_rearm(mac, err);
	return err;
}

static void stream_lease_task(void *arg)
{
	(void)arg;

	for (;;) {
		vTaskDelay(pdMS_TO_TICKS(1000));

		uint8_t mac[6] = {0};
		bool active = false;
		portENTER_CRITICAL(&s_selection_lock);
		{
			active = s_stream_active && !mac_eq(s_stream_mac, s_local_mac);
			if (active) {
				mac_copy(mac, s_stream_mac);
			}
		}
		portEXIT_CRITICAL(&s_selection_lock);

		if (!active) {
			continue;
		}

		if (selected_remote_stream_needs_rearm(mac)) {
			esp_err_t err = mesh_send_log_ctrl(mac, true);
			selected_remote_stream_note_rearm(mac, err);
			if (err != ESP_OK) {
				ESP_LOGD(TAG, "LOG_CTRL retry failed: %s", esp_err_to_name(err));
			}
		}
	}
}

/* ----------------- vprintf hook for the selected local node ----------------- */

static int log_http_vprintf(const char *fmt, va_list ap)
{
	int ret = 0;

	// 1) UART
	if (s_orig_vprintf) {
		va_list ap_copy;
		va_copy(ap_copy, ap);
		ret = s_orig_vprintf(fmt, ap_copy);
		va_end(ap_copy);
	}

	// 2) Buffer local logs only while the local node is selected.
	if (!selection_is_local()) {
		return ret;
	}

	char tprefix[40];
	build_time_prefix(tprefix, sizeof(tprefix));
	size_t tlen = strnlen(tprefix, sizeof(tprefix));

	char stack_buf[LOG_HTTP_STACK_TMP];
	size_t cap = sizeof(stack_buf);

	size_t copy_t = (tlen < (cap - 1)) ? tlen : (cap - 1);
	memcpy(stack_buf, tprefix, copy_t);
	stack_buf[copy_t] = '\0';

	va_list ap_copy2;
	va_copy(ap_copy2, ap);
	int w = vsnprintf(stack_buf + copy_t, cap - copy_t, fmt, ap_copy2);
	va_end(ap_copy2);

	if (w < 0) {
		if (!taskmon_ingest_line(s_local_mac, s_local_tag, stack_buf)) {
			log_buffer_append_line(stack_buf, strnlen(stack_buf, cap));
		}
		return ret;
	}

	if ((size_t)w < (cap - copy_t)) {
		if (!taskmon_ingest_line(s_local_mac, s_local_tag, stack_buf)) {
			log_buffer_append_line(stack_buf, copy_t + (size_t)w);
		}
		return ret;
	}

	if (!taskmon_ingest_line(s_local_mac, s_local_tag, stack_buf)) {
		log_buffer_append_line(stack_buf, strnlen(stack_buf, cap));
	}
	return ret;
}

/* ----------------- Public API called from mesh RX ----------------- */

void log_http_server_node_seen_uptime(const uint8_t mac[6], const char *tag,
                                      bool uptime_valid, uint32_t uptime_s)
{
	if (!mac) return;

	uint32_t now = ms_now();
	bool recorded = false;

	portENTER_CRITICAL(&s_nodes_lock);
	{
		for (uint32_t i = 0; i < s_nodes_count; i++) {
			if (mac_eq(s_nodes[i].mac, mac)) {
				if (tag && tag[0]) {
					copy_tag(s_nodes[i].tag, sizeof(s_nodes[i].tag), tag);
				}
				s_nodes[i].last_seen_ms = now;
				if (uptime_valid) {
					s_nodes[i].uptime_valid = true;
					s_nodes[i].uptime_s = uptime_s;
					s_nodes[i].uptime_seen_ms = now;
				}
				recorded = true;
				break;
			}
		}

		if (!recorded && s_nodes_count < LOG_HTTP_MAX_NODES) {
			mac_copy(s_nodes[s_nodes_count].mac, mac);
			copy_tag(s_nodes[s_nodes_count].tag, sizeof(s_nodes[s_nodes_count].tag), tag);
			s_nodes[s_nodes_count].last_seen_ms = now;
			s_nodes[s_nodes_count].uptime_valid = uptime_valid;
			s_nodes[s_nodes_count].uptime_s = uptime_valid ? uptime_s : 0;
			s_nodes[s_nodes_count].uptime_seen_ms = now;
			s_nodes_count++;
			recorded = true;
		}
	}
	portEXIT_CRITICAL(&s_nodes_lock);

	if (uptime_valid && selected_remote_stream_needs_rearm(mac)) {
		esp_err_t err = mesh_send_log_ctrl(mac, true);
		selected_remote_stream_note_rearm(mac, err);
	}

	mesh_stream_mark_changed();
	keelink_server_publish_inventory();
}

void log_http_server_node_seen(const uint8_t mac[6], const char *tag)
{
	log_http_server_node_seen_uptime(mac, tag, false, 0);
}

void log_http_server_node_topology(const uint8_t mac[6],
                                   const mesh_v2_topology_payload_t *topology,
                                   size_t topology_len)
{
	if (!mac || !topology) return;

	uint32_t now = ms_now();
	bool recorded = false;
	char tag[MESH_V2_TAG_MAX + 1];
	copy_packet_text(tag, sizeof(tag), topology->tag, sizeof(topology->tag));
	bool has_ota_slots = topology_len >= sizeof(mesh_v2_topology_v2_payload_t);
	bool has_diag = topology_len >= offsetof(mesh_v2_topology_v3_payload_t,
	                                         last_recovery_reason);
	bool has_diag_reason = topology_len >= offsetof(mesh_v2_topology_v3_payload_t,
	                                                ack_stale_count);
	bool has_diag_counts = topology_len >= offsetof(mesh_v2_topology_v3_payload_t,
	                                                rsv);
	bool has_self_ap = topology_len >= sizeof(mesh_v2_topology_v4_payload_t);
	uint8_t self_ap_mac[6] = {0};
	char ota_running_label[MESH_OTA_SLOT_LABEL_MAX] = {0};
	char ota_update_label[MESH_OTA_SLOT_LABEL_MAX] = {0};
	uint32_t ota_running_size = 0;
	uint32_t ota_update_size = 0;
	uint16_t diag_flags = topology->diag_flags;
	uint16_t reset_reason = 0;
	uint32_t boot_seq = 0;
	uint16_t parent_disconnect_count = 0;
	uint16_t no_parent_count = 0;
	uint16_t rootless_count = 0;
	uint16_t soft_reconnect_count = 0;
	uint16_t mesh_restart_count = 0;
	uint32_t ack_stale_count = 0;
	uint32_t tx_without_ack_count = 0;
	uint8_t last_parent_disconnect_reason = 0;
	uint8_t last_recovery_reason = 0;
	int32_t last_mesh_send_err = topology->last_send_err;
	uint32_t last_recovery_action_ms = 0;

	if (has_ota_slots) {
		const mesh_v2_topology_v2_payload_t *v2 =
			(const mesh_v2_topology_v2_payload_t *)topology;
		copy_packet_text(ota_running_label, sizeof(ota_running_label),
		                 v2->ota_running_label, sizeof(v2->ota_running_label));
		copy_packet_text(ota_update_label, sizeof(ota_update_label),
		                 v2->ota_update_label, sizeof(v2->ota_update_label));
		ota_running_size = v2->ota_running_size;
		ota_update_size = v2->ota_update_size;
	}
	if (has_diag) {
		const mesh_v2_topology_v3_payload_t *v3 =
			(const mesh_v2_topology_v3_payload_t *)topology;
		diag_flags = v3->v2.base.diag_flags;
		reset_reason = v3->reset_reason;
		boot_seq = v3->boot_seq;
		parent_disconnect_count = v3->parent_disconnect_count;
		no_parent_count = v3->no_parent_count;
		rootless_count = v3->rootless_count;
		soft_reconnect_count = v3->soft_reconnect_count;
		mesh_restart_count = v3->mesh_restart_count;
		last_parent_disconnect_reason = v3->last_parent_disconnect_reason;
		last_mesh_send_err = v3->last_mesh_send_err;
		last_recovery_action_ms = v3->last_recovery_action_ms;
		if (has_diag_reason) {
			last_recovery_reason = v3->last_recovery_reason;
		}
		if (has_diag_counts) {
			ack_stale_count = v3->ack_stale_count;
			tx_without_ack_count = v3->tx_without_ack_count;
		}
	}
	if (has_self_ap) {
		const mesh_v2_topology_v4_payload_t *v4 =
			(const mesh_v2_topology_v4_payload_t *)topology;
		mac_copy(self_ap_mac, v4->self_ap_mac);
	}

	portENTER_CRITICAL(&s_nodes_lock);
	{
		for (uint32_t i = 0; i < s_nodes_count; i++) {
			if (mac_eq(s_nodes[i].mac, mac)) {
				if (tag[0]) {
					copy_tag(s_nodes[i].tag, sizeof(s_nodes[i].tag), tag);
				}
				s_nodes[i].last_seen_ms = now;
				s_nodes[i].topology_seen_ms = now;
				mac_copy(s_nodes[i].parent_mac, topology->parent_mac);
				mac_copy(s_nodes[i].root_mac, topology->root_mac);
				mac_copy(s_nodes[i].self_ap_mac, self_ap_mac);
				s_nodes[i].layer = topology->layer;
				s_nodes[i].max_layer = topology->max_layer;
				s_nodes[i].parent_rssi = topology->parent_rssi;
				s_nodes[i].child_count = topology->child_count;
				s_nodes[i].capabilities = topology->capabilities;
				s_nodes[i].v1_ok_age_ms = topology->v1_ok_age_ms;
				s_nodes[i].v2_ack_age_ms = topology->v2_ack_age_ms;
				s_nodes[i].last_send_err = last_mesh_send_err;
				s_nodes[i].recovery_phase = topology->recovery_phase;
				s_nodes[i].log_stream_enabled = topology->log_stream_enabled != 0;
				s_nodes[i].diag_valid = has_diag;
				s_nodes[i].diag_flags = diag_flags;
				s_nodes[i].reset_reason = reset_reason;
				s_nodes[i].boot_seq = boot_seq;
				s_nodes[i].parent_disconnect_count = parent_disconnect_count;
				s_nodes[i].no_parent_count = no_parent_count;
				s_nodes[i].rootless_count = rootless_count;
				s_nodes[i].soft_reconnect_count = soft_reconnect_count;
				s_nodes[i].mesh_restart_count = mesh_restart_count;
				s_nodes[i].ack_stale_count = ack_stale_count;
				s_nodes[i].tx_without_ack_count = tx_without_ack_count;
				s_nodes[i].last_parent_disconnect_reason = last_parent_disconnect_reason;
				s_nodes[i].last_recovery_reason = last_recovery_reason;
				s_nodes[i].last_mesh_send_err = last_mesh_send_err;
				s_nodes[i].last_recovery_action_ms = last_recovery_action_ms;
				if ((diag_flags & MESH_V2_TOPO_DIAG_RECENT_REBOOT) ||
				    (s_nodes[i].uptime_valid &&
				     topology->uptime_s + 10U < s_nodes[i].uptime_s)) {
					s_nodes[i].recent_reboot_seen_ms = now;
				}
				if (has_ota_slots) {
					copy_packet_text(s_nodes[i].ota_running_label,
					                 sizeof(s_nodes[i].ota_running_label),
					                 ota_running_label, sizeof(ota_running_label));
					copy_packet_text(s_nodes[i].ota_update_label,
					                 sizeof(s_nodes[i].ota_update_label),
					                 ota_update_label, sizeof(ota_update_label));
					s_nodes[i].ota_running_size = ota_running_size;
					s_nodes[i].ota_update_size = ota_update_size;
				}
				s_nodes[i].uptime_valid = true;
				s_nodes[i].uptime_s = topology->uptime_s;
				s_nodes[i].uptime_seen_ms = now;
				recorded = true;
				break;
			}
		}

		if (!recorded && s_nodes_count < LOG_HTTP_MAX_NODES) {
			node_ent_t *ent = &s_nodes[s_nodes_count++];
			memset(ent, 0, sizeof(*ent));
			mac_copy(ent->mac, mac);
			copy_tag(ent->tag, sizeof(ent->tag), tag);
			ent->last_seen_ms = now;
			ent->topology_seen_ms = now;
			mac_copy(ent->parent_mac, topology->parent_mac);
			mac_copy(ent->root_mac, topology->root_mac);
			mac_copy(ent->self_ap_mac, self_ap_mac);
			ent->layer = topology->layer;
			ent->max_layer = topology->max_layer;
			ent->parent_rssi = topology->parent_rssi;
			ent->child_count = topology->child_count;
			ent->capabilities = topology->capabilities;
			ent->v1_ok_age_ms = topology->v1_ok_age_ms;
			ent->v2_ack_age_ms = topology->v2_ack_age_ms;
			ent->last_send_err = last_mesh_send_err;
			ent->recovery_phase = topology->recovery_phase;
			ent->log_stream_enabled = topology->log_stream_enabled != 0;
			ent->diag_valid = has_diag;
			ent->diag_flags = diag_flags;
			ent->reset_reason = reset_reason;
			ent->boot_seq = boot_seq;
			ent->parent_disconnect_count = parent_disconnect_count;
			ent->no_parent_count = no_parent_count;
			ent->rootless_count = rootless_count;
			ent->soft_reconnect_count = soft_reconnect_count;
			ent->mesh_restart_count = mesh_restart_count;
			ent->ack_stale_count = ack_stale_count;
			ent->tx_without_ack_count = tx_without_ack_count;
			ent->last_parent_disconnect_reason = last_parent_disconnect_reason;
			ent->last_recovery_reason = last_recovery_reason;
			ent->last_mesh_send_err = last_mesh_send_err;
			ent->last_recovery_action_ms = last_recovery_action_ms;
			if (diag_flags & MESH_V2_TOPO_DIAG_RECENT_REBOOT) {
				ent->recent_reboot_seen_ms = now;
			}
			if (has_ota_slots) {
				copy_packet_text(ent->ota_running_label,
				                 sizeof(ent->ota_running_label),
				                 ota_running_label, sizeof(ota_running_label));
				copy_packet_text(ent->ota_update_label,
				                 sizeof(ent->ota_update_label),
				                 ota_update_label, sizeof(ota_update_label));
				ent->ota_running_size = ota_running_size;
				ent->ota_update_size = ota_update_size;
			}
			ent->uptime_valid = true;
			ent->uptime_s = topology->uptime_s;
			ent->uptime_seen_ms = now;
		}
	}
	portEXIT_CRITICAL(&s_nodes_lock);

	if (has_ota_slots)
		remote_ota_note_topology(mac, ota_running_label, topology->uptime_s, has_diag, boot_seq);
	mesh_stream_mark_changed();
	keelink_server_publish_inventory();
}

void log_http_server_task_snapshot_v2(const uint8_t mac[6],
                                      const mesh_v2_task_snapshot_payload_t *snapshot)
{
	if (!mac || !snapshot) return;

	uint32_t now = ms_now();
	char tag[MESH_V2_TAG_MAX + 1];
	copy_packet_text(tag, sizeof(tag), snapshot->tag, sizeof(snapshot->tag));
	log_http_server_node_seen_uptime(mac, tag, true, snapshot->uptime_s);

	uint16_t reported_total = snapshot->task_total;
	uint16_t stored_total = reported_total;
	if (stored_total > STACK_MONITOR_MAX_TASKS) {
		stored_total = STACK_MONITOR_MAX_TASKS;
	}

	portENTER_CRITICAL(&s_taskmon_lock);
	{
		taskmon_ent_t *ent = taskmon_find_locked(mac, true);
		if (ent) {
			taskmon_update_tag_locked(ent, tag);
			ent->slot_count = snapshot->slot_count;

			if (snapshot->task_index == 0 || !ent->staging_active) {
				memset(&ent->staging, 0, sizeof(ent->staging));
				ent->staging.updated_ms = now;
				ent->staging.cpu_valid = snapshot->cpu_valid != 0;
				ent->staging.cpu_load_x10 = snapshot->cpu_load_x10;
				ent->staging.count = stored_total;
				ent->staging.task_total = reported_total;
				ent->staging.truncated = reported_total > stored_total;
				ent->staging_active = true;
			}

			for (uint8_t i = 0; i < snapshot->task_count; i++) {
				uint16_t idx = (uint16_t)(snapshot->task_index + i);
				if (idx >= STACK_MONITOR_MAX_TASKS || idx >= stored_total) {
					continue;
				}
				const mesh_v2_task_entry_t *src = &snapshot->tasks[i];
				stack_monitor_task_info_t *dst = &ent->staging.tasks[idx];
				copy_packet_text(dst->name, sizeof(dst->name), src->name, sizeof(src->name));
				dst->priority = src->priority;
				dst->free_words = src->free_words;
				dst->free_bytes = src->free_words * sizeof(StackType_t);
				dst->cpu_x10 = src->cpu_x10;
			}

			if ((snapshot->flags & MESH_V2_TASK_SNAPSHOT_FLAG_LAST) ||
			    snapshot->task_index + snapshot->task_count >= reported_total) {
				ent->current = ent->staging;
				ent->valid = true;
				ent->staging_active = false;
				ent->last_request_id = snapshot->request_id;
			}
		}
	}
	portEXIT_CRITICAL(&s_taskmon_lock);
	ui_stream_mark_changed();
}

void log_http_server_memory_snapshot_v2(const uint8_t mac[6],
                                        const mesh_v2_memory_payload_t *snapshot)
{
	if (!mac || !snapshot) return;

	char tag[MESH_V2_TAG_MAX + 1];
	copy_packet_text(tag, sizeof(tag), snapshot->tag, sizeof(snapshot->tag));
	log_http_server_node_seen_uptime(mac, tag, true, snapshot->uptime_s);

	portENTER_CRITICAL(&s_taskmon_lock);
	{
		taskmon_ent_t *ent = taskmon_find_locked(mac, true);
		if (ent) {
			taskmon_update_tag_locked(ent, tag);
			ent->ram.valid = true;
			ent->ram.free_bytes = snapshot->heap_free;
			ent->ram.min_free_bytes = snapshot->heap_min_free;
			ent->ram.total_bytes = snapshot->heap_total;
			ent->ram.internal_valid = snapshot->internal_total > 0;
			ent->ram.internal_free_bytes = snapshot->internal_free;
			ent->ram.internal_min_free_bytes = snapshot->internal_min_free;
			ent->ram.internal_total_bytes = snapshot->internal_total;
			ent->ram.psram_valid = snapshot->psram_total > 0;
			ent->ram.psram_enabled = snapshot->psram_enabled != 0;
			ent->ram.psram_free_bytes = snapshot->psram_free;
			ent->ram.psram_min_free_bytes = snapshot->psram_min_free;
			ent->ram.psram_total_bytes = snapshot->psram_total;
			ent->ram.psram_expected_bytes = snapshot->psram_expected;

			ent->persistent.flash_valid = snapshot->flash_chip > 0 &&
			                              snapshot->app_slot > 0;
			ent->persistent.flash_chip_bytes = snapshot->flash_chip;
			ent->persistent.app_used_bytes = snapshot->app_used;
			ent->persistent.app_partition_bytes = snapshot->app_slot;
			ent->persistent.nvs_valid = snapshot->nvs_total > 0;
			ent->persistent.nvs_used_entries = snapshot->nvs_used;
			ent->persistent.nvs_free_entries = snapshot->nvs_free;
			ent->persistent.nvs_available_entries = snapshot->nvs_available;
			ent->persistent.nvs_total_entries = snapshot->nvs_total;
		}
	}
	portEXIT_CRITICAL(&s_taskmon_lock);
	ui_stream_mark_changed();
}

void log_http_server_remote_line(const uint8_t mac[6], const char *tag, const char *line)
{
	if (!mac || !line) return;
	keelink_server_publish_log(mac, tag, line);
	uint8_t selected_mac[6];
	selection_snapshot(selected_mac, NULL, 0);
	if (!mac_eq(mac, selected_mac)) return;

	portENTER_CRITICAL(&s_selection_lock);
	{
		if (s_stream_active && mac_eq(mac, s_stream_mac)) {
			s_stream_ready = true;
			s_stream_last_line_ms = ms_now();
		}
	}
	portEXIT_CRITICAL(&s_selection_lock);

	if (!taskmon_ingest_line(mac, tag, line)) {
		log_buffer_append_line(line, strnlen(line, 2048));
	}
	mesh_stream_mark_changed();
}

void log_http_server_remote_ota_status_v2(const uint8_t mac[6],
                                          const mesh_v2_ota_status_payload_t *status,
                                          size_t status_len)
{
	if (!mac || !status || status_len < sizeof(*status) ||
	    status->c.op != MESH_V2_OTA_OP_STATUS) return;

	bool give_ack = false;
	uint8_t ack_op = (uint8_t)status->c.rsv;

	portENTER_CRITICAL(&s_remote_ota_lock);
	{
		bool matches = s_remote_ota_wait.waiting &&
		               mac_eq(mac, s_remote_ota_wait.mac) &&
		               status->c.op_id == s_remote_ota_wait.op_id &&
		               ack_op == s_remote_ota_wait.op;
		/* All DATA chunks share one operation id. Ignore a delayed OK
		 * from an earlier chunk; leave forward mismatches for validation. */
		if (matches && ack_op == MESH_V2_OTA_OP_DATA &&
		    status->c.status == MESH_V2_OTA_STATUS_OK &&
		    status->c.offset < s_remote_ota_wait.expected_offset)
			matches = false;
		if (matches && s_remote_ota_status.target_valid &&
		    s_remote_ota_status.state == NODE0_OTA_UPDATING &&
		    s_remote_ota_status.v2_op_id == status->c.op_id &&
		    mac_eq(mac, s_remote_ota_status.target_mac)) {
			s_remote_ota_status.last_status_ms = ms_now();
			if (status->c.image_size > 0) {
				s_remote_ota_status.total_bytes = status->c.image_size;
			}
			s_remote_ota_status.written_bytes = status->c.offset;
			copy_packet_text(s_remote_ota_status.running_label,
			                 sizeof(s_remote_ota_status.running_label),
			                 status->running_label, sizeof(status->running_label));
			copy_packet_text(s_remote_ota_status.update_label,
			                 sizeof(s_remote_ota_status.update_label),
			                 status->update_label, sizeof(status->update_label));
			s_remote_ota_status.running_size = status->running_size;
			s_remote_ota_status.update_size = status->update_size;

			if (ack_op != MESH_V2_OTA_OP_DATA ||
			    status->c.status != MESH_V2_OTA_STATUS_OK) {
				copy_packet_text(s_remote_ota_status.remote_message,
				                 sizeof(s_remote_ota_status.remote_message),
				                 status->c.message, sizeof(status->c.message));
			}

			if (status->c.status != MESH_V2_OTA_STATUS_OK) {
				s_remote_ota_status.state = NODE0_OTA_FAILED;
				copy_packet_text(s_remote_ota_status.last_error,
				                 sizeof(s_remote_ota_status.last_error),
				                 status->c.message, sizeof(status->c.message));
			}
		}

		if (matches) {
			s_remote_ota_wait.ack_v2 = *status;
			s_remote_ota_wait.waiting = false;
			give_ack = true;
		}
	}
	portEXIT_CRITICAL(&s_remote_ota_lock);

	if (give_ack && s_remote_ota_ack_sem) {
		xSemaphoreGive(s_remote_ota_ack_sem);
	}

	if (ack_op != MESH_V2_OTA_OP_DATA || status->c.status != MESH_V2_OTA_STATUS_OK) {
		char msg[MESH_OTA_STATUS_MSG_MAX + 1];
		copy_packet_text(msg, sizeof(msg), status->c.message, sizeof(status->c.message));
		ESP_LOGI(TAG, "remote OTA v2 status from " MACSTR ": op=%u code=%u id=%lu %s",
		         MAC2STR(mac), (unsigned)ack_op, (unsigned)status->c.status,
		         (unsigned long)status->c.op_id, msg);
	}
}

/* ----------------- HTTP handlers ----------------- */

static esp_err_t http_send_buffer_parts(httpd_req_t *req, const char *data,
					 size_t len)
{
	if (!req || (!data && len != 0)) return ESP_ERR_INVALID_ARG;

	size_t offset = 0;
	while (offset < len) {
		size_t part = len - offset;
		if (part > HTTP_TLS_WRITE_CHUNK) part = HTTP_TLS_WRITE_CHUNK;
		esp_err_t err = httpd_resp_send_chunk(req, data + offset, part);
		if (err != ESP_OK) return err;
		offset += part;
	}
	return ESP_OK;
}

static esp_err_t http_send_buffer_chunked(httpd_req_t *req, const char *data,
					   size_t len)
{
	esp_err_t err = http_send_buffer_parts(req, data, len);
	if (err != ESP_OK) return err;
	return httpd_resp_send_chunk(req, NULL, 0);
}

/* ---- /nodes JSON single-flight cache -------------------------------
 * Crash 2026-11-27 08:24 (rc16): http_nodes_get and the keelink inventory
 * worker both walked mesh_v2_root_stats_for_mac (24 reliable-lock takes per
 * builder) during a child-OTA relay push and deadlocked the FreeRTOS kernel
 * (corrupted mutex wait-list walk -> interrupt WDT). Fix: ONE builder at a
 * time, readers get a cheap memcpy of the last snapshot (double buffer, swap
 * under a short lock; a build never writes the buffer a reader may copy). */
#define NODES_CACHE_TTL_MS 2500U

static char *s_nodes_cache_buf[2];
static size_t s_nodes_cache_len[2];
static SemaphoreHandle_t s_nodes_cache_build_lock; /* serializes builders */
static SemaphoreHandle_t s_nodes_cache_copy_lock;  /* active idx/len/time + copies */
static uint8_t s_nodes_cache_active;
static int64_t s_nodes_cache_time_us;
static bool s_nodes_cache_inited;

static void nodes_json_cache_init(void)
{
	if (s_nodes_cache_inited) {
		return;
	}
	s_nodes_cache_build_lock = xSemaphoreCreateMutex();
	s_nodes_cache_copy_lock = xSemaphoreCreateMutex();
	for (int i = 0; i < 2; i++) {
		s_nodes_cache_buf[i] = heap_caps_malloc(MESH_STATUS_JSON_MAX,
		                                        MALLOC_CAP_SPIRAM |
		                                        MALLOC_CAP_8BIT);
		if (!s_nodes_cache_buf[i]) {
			s_nodes_cache_buf[i] = malloc(MESH_STATUS_JSON_MAX);
		}
		if (s_nodes_cache_buf[i]) {
			s_nodes_cache_buf[i][0] = '\0';
		}
		s_nodes_cache_len[i] = 0;
	}
	if (!s_nodes_cache_build_lock || !s_nodes_cache_copy_lock ||
	    !s_nodes_cache_buf[0] || !s_nodes_cache_buf[1]) {
		ESP_LOGE(TAG, "nodes JSON cache alloc failed; /nodes builds directly");
		return;
	}
	s_nodes_cache_active = 0;
	s_nodes_cache_time_us = 0;
	s_nodes_cache_inited = true;
}

/* Copies a fresh-enough /nodes JSON into out (cap >= MESH_STATUS_JSON_MAX);
 * returns the length. Never blocks beyond a short memcpy. */
static size_t nodes_json_cached_copy(char *out, size_t cap)
{
	if (!s_nodes_cache_inited) {
		return append_nodes_json(out, cap, 0);
	}
	int64_t now = esp_timer_get_time();
	bool stale = false;

	xSemaphoreTake(s_nodes_cache_copy_lock, portMAX_DELAY);
	stale = (now - s_nodes_cache_time_us) >
	        ((int64_t)NODES_CACHE_TTL_MS * 1000);
	xSemaphoreGive(s_nodes_cache_copy_lock);

	if (stale &&
	    xSemaphoreTake(s_nodes_cache_build_lock, 0) == pdTRUE) {
		/* We are THE builder; others keep serving the stale snapshot. */
		xSemaphoreTake(s_nodes_cache_copy_lock, portMAX_DELAY);
		stale = (esp_timer_get_time() - s_nodes_cache_time_us) >
		        ((int64_t)NODES_CACHE_TTL_MS * 1000);
		uint8_t build_slot = (uint8_t)(s_nodes_cache_active ^ 1);
		xSemaphoreGive(s_nodes_cache_copy_lock);

		if (stale) {
			size_t pos = append_nodes_json(s_nodes_cache_buf[build_slot],
			                               MESH_STATUS_JSON_MAX, 0);
			if (pos > 0 && pos < MESH_STATUS_JSON_MAX - 2) {
				s_nodes_cache_len[build_slot] = pos;
				xSemaphoreTake(s_nodes_cache_copy_lock, portMAX_DELAY);
				s_nodes_cache_active = build_slot;
				s_nodes_cache_time_us = esp_timer_get_time();
				xSemaphoreGive(s_nodes_cache_copy_lock);
			}
		}
		xSemaphoreGive(s_nodes_cache_build_lock);
	}

	xSemaphoreTake(s_nodes_cache_copy_lock, portMAX_DELAY);
	uint8_t idx = s_nodes_cache_active;
	size_t len = s_nodes_cache_len[idx];
	if (len == 0 || len > cap) {
		xSemaphoreGive(s_nodes_cache_copy_lock);
		/* First call raced the very first build — build directly once. */
		return append_nodes_json(out, cap, 0);
	}
	memcpy(out, s_nodes_cache_buf[idx], len);
	xSemaphoreGive(s_nodes_cache_copy_lock);
	return len;
}

static esp_err_t http_nodes_get(httpd_req_t *req)
{
	enum { NODES_JSON_MAX = MESH_STATUS_JSON_MAX };
	char *out = (char *)heap_caps_malloc(NODES_JSON_MAX,
	                                     MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
	if (!out) out = (char *)malloc(NODES_JSON_MAX);
	if (!out) {
		return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
		                           "no memory for nodes");
	}

	size_t pos = nodes_json_cached_copy(out, NODES_JSON_MAX);
	if (pos == 0 || pos >= NODES_JSON_MAX - 2) {
		free(out);
		return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
		                           "nodes JSON truncated");
	}

	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	esp_err_t err = http_send_buffer_chunked(req, out, pos);
	free(out);
	return err;
}

static esp_err_t http_node_list_get(httpd_req_t *req)
{
	char *out = (char *)malloc(NODE_LIST_JSON_MAX);
	if (!out) {
		return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
		                           "no memory for node list");
	}
	out[0] = '\0';

	size_t pos = append_node_list_json(out, NODE_LIST_JSON_MAX, 0);
	if (pos >= NODE_LIST_JSON_MAX - 2) {
		free(out);
		return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
		                           "node list JSON truncated");
	}

	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	esp_err_t err = http_send_buffer_chunked(req, out, pos);
	free(out);
	return err;
}

static bool parse_mac_hex(const char *s, uint8_t mac[6])
{
	if (!s) return false;
	if (strlen(s) != 12) return false;

	for (int i = 0; i < 12; i++) {
		if (!isxdigit((unsigned char)s[i])) return false;
	}

	for (int i = 0; i < 6; i++) {
		unsigned v = 0;
		if (sscanf(s + i * 2, "%2x", &v) != 1) return false;
		mac[i] = (uint8_t)v;
	}
	return true;
}

static esp_err_t http_select_get(httpd_req_t *req)
{
	char mac_str[64] = {0};

	if (httpd_req_get_url_query_str(req, mac_str, sizeof(mac_str)) == ESP_OK) {
		char val[32] = {0};
		if (httpd_query_key_value(mac_str, "mac", val, sizeof(val)) == ESP_OK) {
			uint8_t mac[6];
			if (parse_mac_hex(val, mac)) {
				char tag[16] = "node";

				if (mac_eq(mac, s_local_mac)) {
					copy_tag(tag, sizeof(tag), s_local_tag);
				} else {
					portENTER_CRITICAL(&s_nodes_lock);
					for (uint32_t i = 0; i < s_nodes_count; i++) {
						if (mac_eq(s_nodes[i].mac, mac)) {
							copy_tag(tag, sizeof(tag), s_nodes[i].tag);
							break;
						}
					}
					portEXIT_CRITICAL(&s_nodes_lock);
				}

				select_stream_node(mac, tag);
			}
		}
	}

	httpd_resp_set_type(req, "text/plain");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, "OK\n", HTTPD_RESP_USE_STRLEN);
}

static esp_err_t http_clear_get(httpd_req_t *req)
{
	log_buffer_clear();
	httpd_resp_set_type(req, "text/plain");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, "OK\n", HTTPD_RESP_USE_STRLEN);
}

static esp_err_t http_log_get(httpd_req_t *req)
{
	// /log?from=123
	char q[64] = {0};
	uint32_t from = 0;

	if (httpd_req_get_url_query_str(req, q, sizeof(q)) == ESP_OK) {
		char v[32] = {0};
		if (httpd_query_key_value(q, "from", v, sizeof(v)) == ESP_OK) {
			from = (uint32_t)strtoul(v, NULL, 10);
		}
	}

	uint32_t start = 0;
	uint32_t next = 0;
	bool reset = false;
	log_buffer_stream_range(from, &start, &next, &reset);

	char hdr_next[32];
	snprintf(hdr_next, sizeof(hdr_next), "%lu", (unsigned long)next);
	httpd_resp_set_hdr(req, "X-Log-Next", hdr_next);
	httpd_resp_set_hdr(req, "X-Log-Reset", reset ? "1" : "0");

	httpd_resp_set_type(req, "text/plain");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");

	char line[LOG_HTTP_LINE_MAX + 2];
	for (uint32_t abs_i = start; abs_i < next; abs_i++) {
		size_t len = 0;
		if (!log_buffer_copy_abs_line(abs_i, line, sizeof(line), &len) || len == 0) {
			continue;
		}

		esp_err_t err = httpd_resp_send_chunk(req, line, len);
		if (err != ESP_OK) {
			return err;
		}
	}

	return httpd_resp_send_chunk(req, NULL, 0);
}

static uint32_t http_log_cursor_from_query(httpd_req_t *req, uint32_t fallback)
{
	char q[64] = {0};
	uint32_t from = fallback;

	if (httpd_req_get_url_query_str(req, q, sizeof(q)) == ESP_OK) {
		char v[32] = {0};
		if (httpd_query_key_value(q, "from", v, sizeof(v)) == ESP_OK) {
			from = (uint32_t)strtoul(v, NULL, 10);
		}
	}

	return from;
}

static uint32_t http_log_stream_cursor(httpd_req_t *req)
{
	uint32_t from = http_log_cursor_from_query(req, log_buffer_next_cursor());
	char last_id[32] = {0};
	size_t last_id_len = httpd_req_get_hdr_value_len(req, "Last-Event-ID");

	if (last_id_len > 0 && last_id_len < sizeof(last_id) &&
	    httpd_req_get_hdr_value_str(req, "Last-Event-ID", last_id, sizeof(last_id)) == ESP_OK) {
		uint32_t last = (uint32_t)strtoul(last_id, NULL, 10);
		if (last > from) {
			from = last;
		}
	}

	return from;
}

static esp_err_t http_log_stream_busy(httpd_req_t *req)
{
	httpd_resp_set_status(req, "503 Stream Busy");
	httpd_resp_set_type(req, "text/plain");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, "log stream busy\n", HTTPD_RESP_USE_STRLEN);
}

static esp_err_t log_stream_send_preamble(httpd_req_t *req)
{
	static const char preamble[] = ": node0 log stream\n\n";
	httpd_resp_set_type(req, "text/event-stream");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	httpd_resp_set_hdr(req, "Connection", "keep-alive");
	return httpd_resp_send_chunk(req, preamble, sizeof(preamble) - 1);
}

static esp_err_t log_stream_send_reset(httpd_req_t *req, uint32_t cursor)
{
	char msg[80];
	int n = snprintf(msg, sizeof(msg),
	                 "event: reset\nid: %lu\ndata: reset\n\n",
	                 (unsigned long)cursor);
	if (n < 0) {
		return ESP_FAIL;
	}
	size_t len = ((size_t)n < sizeof(msg)) ? (size_t)n : (sizeof(msg) - 1);
	return httpd_resp_send_chunk(req, msg, len);
}

static esp_err_t log_stream_send_heartbeat(httpd_req_t *req)
{
	static const char heartbeat[] = ": ping\n\n";
	return httpd_resp_send_chunk(req, heartbeat, sizeof(heartbeat) - 1);
}

static esp_err_t log_stream_send_line(httpd_req_t *req, uint32_t next_cursor,
                                      const char *line, size_t len)
{
	char out[LOG_HTTP_LINE_MAX + 80];
	int n = snprintf(out, sizeof(out), "id: %lu\ndata: ",
	                 (unsigned long)next_cursor);

	if (n < 0) {
		return ESP_FAIL;
	}

	size_t pos = ((size_t)n < sizeof(out)) ? (size_t)n : (sizeof(out) - 1);

	while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
		len--;
	}

	for (size_t i = 0; i < len && pos < sizeof(out) - 3; i++) {
		char c = line[i];
		if (c == '\n' || c == '\r') {
			c = ' ';
		}
		out[pos++] = c;
	}

	out[pos++] = '\n';
	out[pos++] = '\n';
	out[pos] = '\0';

	return httpd_resp_send_chunk(req, out, pos);
}

static void log_stream_complete(httpd_req_t *req)
{
	if (!req) {
		return;
	}

	esp_err_t err = httpd_req_async_handler_complete(req);
	if (err != ESP_OK) {
		ESP_LOGD(TAG, "log stream async complete failed: %s", esp_err_to_name(err));
	}
}

static void log_stream_request_close(const char *sid)
{
	if (!s_log_stream_mutex || !s_log_stream_task) {
		return;
	}

	bool notify = false;
	if (xSemaphoreTake(s_log_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
		if (s_log_stream.req && stream_sid_matches(s_log_stream.sid, sid)) {
			s_log_stream.client_close = true;
			notify = true;
		}
		xSemaphoreGive(s_log_stream_mutex);
	}

	if (notify) {
		xTaskNotifyGive(s_log_stream_task);
	}
}

static bool log_stream_wait_idle(uint32_t timeout_ms)
{
	uint32_t start = ms_now();

	for (;;) {
		bool idle = true;
		if (xSemaphoreTake(s_log_stream_mutex, pdMS_TO_TICKS(100)) != pdTRUE) {
			return false;
		}
		if (s_log_stream.req) {
			s_log_stream.client_close = true;
			idle = false;
		}
		xSemaphoreGive(s_log_stream_mutex);

		if (idle) {
			return true;
		}
		log_stream_notify();
		if ((uint32_t)(ms_now() - start) >= timeout_ms) {
			return false;
		}
		vTaskDelay(pdMS_TO_TICKS(40));
	}
}

static void log_stream_task(void *arg)
{
	(void)arg;
	char line[LOG_HTTP_LINE_MAX + 2];

	for (;;) {
		ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(LOG_STREAM_HEARTBEAT_MS));

		httpd_req_t *req = NULL;
		uint32_t cursor = 0;
		bool headers_sent = false;
		bool client_close = false;

		if (!s_log_stream_mutex ||
		    xSemaphoreTake(s_log_stream_mutex, pdMS_TO_TICKS(100)) != pdTRUE) {
			continue;
		}

		req = s_log_stream.req;
		cursor = s_log_stream.cursor;
		headers_sent = s_log_stream.headers_sent;
		client_close = s_log_stream.client_close;
		xSemaphoreGive(s_log_stream_mutex);

		if (!req) {
			continue;
		}

		if (client_close) {
			if (xSemaphoreTake(s_log_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
				if (s_log_stream.req == req) {
					memset(&s_log_stream, 0, sizeof(s_log_stream));
				}
				xSemaphoreGive(s_log_stream_mutex);
			}
			log_stream_complete(req);
			continue;
		}

		esp_err_t err = ESP_OK;

		if (!headers_sent) {
			err = log_stream_send_preamble(req);
			if (err == ESP_OK &&
			    xSemaphoreTake(s_log_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
				if (s_log_stream.req == req) {
					s_log_stream.headers_sent = true;
				}
				xSemaphoreGive(s_log_stream_mutex);
			}
		}

		uint32_t start = 0;
		uint32_t next = 0;
		bool reset = false;

		if (err == ESP_OK) {
			log_buffer_stream_range(cursor, &start, &next, &reset);
			if (reset) {
				err = log_stream_send_reset(req, start);
			}
		}

		if (err == ESP_OK) {
			for (uint32_t abs_i = start; abs_i < next; abs_i++) {
				size_t len = 0;
				if (!log_buffer_copy_abs_line(abs_i, line, sizeof(line), &len) || len == 0) {
					continue;
				}

				err = log_stream_send_line(req, abs_i + 1, line, len);
				if (err != ESP_OK) {
					break;
				}
			}
		}

		if (err == ESP_OK && start == next && !reset) {
			err = log_stream_send_heartbeat(req);
		}

		if (err == ESP_OK) {
			if (xSemaphoreTake(s_log_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
				if (s_log_stream.req == req) {
					s_log_stream.cursor = next;
				}
				xSemaphoreGive(s_log_stream_mutex);
			}
			continue;
		}

		if (xSemaphoreTake(s_log_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
			if (s_log_stream.req == req) {
				memset(&s_log_stream, 0, sizeof(s_log_stream));
			}
			xSemaphoreGive(s_log_stream_mutex);
		}
		log_stream_complete(req);
	}
}

static esp_err_t http_log_stream_get(httpd_req_t *req)
{
	if (!s_log_stream_mutex || !s_log_stream_task) {
		httpd_resp_set_status(req, "503 Stream Unavailable");
		httpd_resp_set_type(req, "text/plain");
		httpd_resp_set_hdr(req, "Cache-Control", "no-store");
		return httpd_resp_send(req, "log stream unavailable\n", HTTPD_RESP_USE_STRLEN);
	}

	uint32_t from = http_log_stream_cursor(req);
	char sid[STREAM_SID_MAX];
	stream_sid_from_req(req, sid, sizeof(sid));

	if (!log_stream_wait_idle(1400)) {
		return http_log_stream_busy(req);
	}

	httpd_req_t *async_req = NULL;
	esp_err_t err = httpd_req_async_handler_begin(req, &async_req);
	if (err != ESP_OK) {
		return err;
	}

	if (xSemaphoreTake(s_log_stream_mutex, pdMS_TO_TICKS(100)) != pdTRUE) {
		log_stream_complete(async_req);
		return ESP_FAIL;
	}

	if (s_log_stream.req != NULL) {
		xSemaphoreGive(s_log_stream_mutex);
		httpd_resp_set_status(async_req, "503 Stream Busy");
		httpd_resp_set_type(async_req, "text/plain");
		httpd_resp_set_hdr(async_req, "Cache-Control", "no-store");
		(void)httpd_resp_send(async_req, "log stream busy\n", HTTPD_RESP_USE_STRLEN);
		log_stream_complete(async_req);
		return ESP_OK;
	}

	s_log_stream.req = async_req;
	s_log_stream.cursor = from;
	s_log_stream.headers_sent = false;
	s_log_stream.client_close = false;
	copy_packet_text(s_log_stream.sid, sizeof(s_log_stream.sid), sid, sizeof(sid));
	xSemaphoreGive(s_log_stream_mutex);

	log_stream_notify();
	return ESP_OK;
}

static size_t append_fmt(char *out, size_t cap, size_t pos, const char *fmt, ...)
{
	if (!out || cap == 0 || pos >= cap) return pos;

	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(out + pos, cap - pos, fmt, ap);
	va_end(ap);

	if (n < 0) return pos;
	if ((size_t)n >= cap - pos) return cap - 1;
	return pos + (size_t)n;
}

static size_t append_json_string(char *out, size_t cap, size_t pos, const char *s)
{
	if (!out || cap == 0 || pos >= cap) return pos;

	if (pos < cap - 1) out[pos++] = '"';
	for (const char *p = s ? s : ""; *p && pos < cap - 1; p++) {
		unsigned char c = (unsigned char)*p;
		if (c == '"' || c == '\\') {
			if (pos + 2 >= cap) break;
			out[pos++] = '\\';
			out[pos++] = (char)c;
		} else if (c < 32) {
			out[pos++] = ' ';
		} else {
			out[pos++] = (char)c;
		}
	}
	if (pos < cap - 1) out[pos++] = '"';
	out[pos] = '\0';
	return pos;
}

static const char *ota_state_name(node0_ota_state_t state)
{
	switch (state) {
	case NODE0_OTA_IDLE: return "idle";
	case NODE0_OTA_UPDATING: return "updating";
	case NODE0_OTA_SUCCESS: return "success";
	case NODE0_OTA_FAILED: return "failed";
	case NODE0_OTA_REBOOTING: return "rebooting";
	default: return "unknown";
	}
}

static const char *ota_img_state_name(esp_ota_img_states_t state)
{
	switch (state) {
	case ESP_OTA_IMG_NEW: return "new";
	case ESP_OTA_IMG_PENDING_VERIFY: return "pending_verify";
	case ESP_OTA_IMG_VALID: return "valid";
	case ESP_OTA_IMG_INVALID: return "invalid";
	case ESP_OTA_IMG_ABORTED: return "aborted";
	case ESP_OTA_IMG_UNDEFINED: return "undefined";
	default: return "unknown";
	}
}

static bool ota_enabled(void)
{
	return CONFIG_NODE0_OTA_PIN[0] != '\0';
}

static void ota_status_begin(uint32_t total_bytes)
{
	node0_ota_status_t status = {0};
	status.state = NODE0_OTA_UPDATING;
	status.total_bytes = total_bytes;
	status.started_ms = ms_now();
	strncpy(status.last_result, "upload started", sizeof(status.last_result) - 1);

	portENTER_CRITICAL(&s_ota_state_lock);
	s_ota_status = status;
	portEXIT_CRITICAL(&s_ota_state_lock);
}

static void ota_status_progress(uint32_t written_bytes)
{
	portENTER_CRITICAL(&s_ota_state_lock);
	s_ota_status.written_bytes = written_bytes;
	portEXIT_CRITICAL(&s_ota_state_lock);
}

static void ota_status_finish(node0_ota_state_t state, const char *msg)
{
	portENTER_CRITICAL(&s_ota_state_lock);
	s_ota_status.state = state;
	s_ota_status.finished_ms = ms_now();
	if (state == NODE0_OTA_FAILED) {
		strncpy(s_ota_status.last_error, msg ? msg : "OTA failed",
		        sizeof(s_ota_status.last_error) - 1);
		s_ota_status.last_error[sizeof(s_ota_status.last_error) - 1] = '\0';
	} else {
		strncpy(s_ota_status.last_result, msg ? msg : "OK",
		        sizeof(s_ota_status.last_result) - 1);
		s_ota_status.last_result[sizeof(s_ota_status.last_result) - 1] = '\0';
	}
	portEXIT_CRITICAL(&s_ota_state_lock);
}

static bool remote_ota_supported_tag(const char *tag)
{
	return tag && (strcmp(tag, "choinka") == 0 ||
	               strcmp(tag, "kPowerLed") == 0 ||
	               strcmp(tag, "lampk") == 0 ||
	               strcmp(tag, "humidifier") == 0 ||
	               strcmp(tag, "Kheater") == 0 ||
	               strcmp(tag, "esp_mixer") == 0 ||
	               strcmp(tag, "esp_scope") == 0 ||
	               strcmp(tag, "garland") == 0);
}

static bool remote_ota_is_choinka_mac(const uint8_t mac[6])
{
	static const uint8_t choinka_mac[6] = {
		0x08, 0xa6, 0xf7, 0x65, 0xce, 0xa0
	};

	return mac && mac_eq(mac, choinka_mac);
}

static void remote_ota_normalize_tag_for_mac(const uint8_t mac[6],
                                             char *tag,
                                             size_t tag_sz)
{
	if (!tag || tag_sz == 0) return;
	if (!remote_ota_supported_tag(tag) && remote_ota_is_choinka_mac(mac)) {
		copy_tag(tag, tag_sz, "choinka");
	}
}

static void remote_ota_status_begin(const uint8_t mac[6], const char *tag,
                                    uint32_t total_bytes)
{
	remote_ota_status_t status;
	memset(&status, 0, sizeof(status));
	status.state = NODE0_OTA_UPDATING;
	status.target_valid = true;
	mac_copy(status.target_mac, mac);
	copy_tag(status.target_tag, sizeof(status.target_tag), tag);
	status.total_bytes = total_bytes;
	status.started_ms = ms_now();
	strncpy(status.last_result, "remote upload started",
	        sizeof(status.last_result) - 1);
	uint32_t uptime_s = 0;
	if (node_uptime_for_mac(mac, &uptime_s)) {
		status.reboot_uptime_valid = true;
		status.reboot_baseline_uptime_s = uptime_s;
	}
	uint32_t boot_seq = 0;
	if (node_boot_seq_for_mac(mac, &boot_seq)) {
		status.reboot_boot_seq_valid = true;
		status.reboot_baseline_boot_seq = boot_seq;
	}

	portENTER_CRITICAL(&s_remote_ota_lock);
	s_remote_ota_status = status;
	portEXIT_CRITICAL(&s_remote_ota_lock);
}

static void remote_ota_status_progress(uint32_t written_bytes)
{
	portENTER_CRITICAL(&s_remote_ota_lock);
	s_remote_ota_status.written_bytes = written_bytes;
	s_remote_ota_status.last_status_ms = ms_now();
	portEXIT_CRITICAL(&s_remote_ota_lock);
}

static void remote_ota_status_mark_v2(uint32_t op_id, uint32_t chunk_size)
{
	portENTER_CRITICAL(&s_remote_ota_lock);
	s_remote_ota_status.v2_active = true;
	s_remote_ota_status.v2_op_id = op_id;
	s_remote_ota_status.v2_chunk_size = chunk_size;
	portEXIT_CRITICAL(&s_remote_ota_lock);
}

static void remote_ota_status_finish(node0_ota_state_t state, const char *msg)
{
	portENTER_CRITICAL(&s_remote_ota_lock);
	s_remote_ota_status.state = state;
	s_remote_ota_status.finished_ms = ms_now();
	if (state == NODE0_OTA_FAILED) {
		strncpy(s_remote_ota_status.last_error, msg ? msg : "remote OTA failed",
		        sizeof(s_remote_ota_status.last_error) - 1);
		s_remote_ota_status.last_error[sizeof(s_remote_ota_status.last_error) - 1] = '\0';
	} else {
		strncpy(s_remote_ota_status.last_result, msg ? msg : "OK",
		        sizeof(s_remote_ota_status.last_result) - 1);
		s_remote_ota_status.last_result[sizeof(s_remote_ota_status.last_result) - 1] = '\0';
	}
	portEXIT_CRITICAL(&s_remote_ota_lock);
}

static bool remote_ota_reboot_observed(const remote_ota_status_t *status,
                                       const char *running_label,
                                       uint32_t uptime_s,
                                       bool boot_seq_valid,
                                       uint32_t boot_seq)
{
	/* A restart during PREPARE is not the reboot into the committed image.
	 * Compare the COMMIT ack's slot pair with this topology, never cached data. */
	if (!status || !running_label || !running_label[0] ||
	    !status->running_label[0] || strcmp(status->update_label, running_label) ||
	    !strcmp(status->running_label, running_label)) return false;

	if (status->reboot_boot_seq_valid && boot_seq_valid)
		return boot_seq != status->reboot_baseline_boot_seq;

	/* Older topology has A/B labels but no boot identifier. */
	return uptime_s <= 30U || (status->reboot_uptime_valid &&
	       status->reboot_baseline_uptime_s > 5U &&
	       uptime_s < status->reboot_baseline_uptime_s - 5U);
}

static void remote_ota_note_topology(const uint8_t mac[6], const char *running_label,
                                     uint32_t uptime_s, bool has_diag, uint32_t boot_seq)
{
	char result[96];
	snprintf(result, sizeof(result),
	         "remote OTA booted, uptime %lus",
	         (unsigned long)uptime_s);

	portENTER_CRITICAL(&s_remote_ota_lock);
	if (s_remote_ota_status.target_valid &&
	    mac_eq(mac, s_remote_ota_status.target_mac) &&
	    s_remote_ota_status.state == NODE0_OTA_REBOOTING &&
	    remote_ota_reboot_observed(&s_remote_ota_status, running_label,
	                               uptime_s, has_diag, boot_seq)) {
		s_remote_ota_status.state = NODE0_OTA_SUCCESS;
		s_remote_ota_status.finished_ms = ms_now();
		strncpy(s_remote_ota_status.last_result, result,
		        sizeof(s_remote_ota_status.last_result) - 1);
		s_remote_ota_status.last_result[sizeof(s_remote_ota_status.last_result) - 1] = '\0';
		s_remote_ota_status.last_error[0] = '\0';
	}
	portEXIT_CRITICAL(&s_remote_ota_lock);
}

static size_t append_node_v2_json_fields(char *out, size_t cap, size_t pos,
                                         const uint8_t mac[6], uint32_t now)
{
	mesh_v2_root_stats_t st;
	/* Deep root stats take the reliable-layer lock; during an OTA relay push
	 * two concurrent /nodes-family builders deadlocked the FreeRTOS kernel
	 * at the recursive-mutex event list (interrupt WDT crash 2026-11-27
	 * 08:24, http_nodes_get vs keelink publish_inventory_snapshot). Serve
	 * shallow data while any OTA transfer is active — mirrors the guard
	 * in append_node_health_json_fields. */
	/* Arch pass phase 2: read the fleet snapshot instead of walking the
	 * reliable lock (single publisher at 250 ms; this builder is now fully
	 * lock-free). */
	fleet_node_t fleet_entry = {0};
	bool has_v2 = mac && fleet_snapshot_find(mac, &fleet_entry);
	if (has_v2) st = fleet_entry.stats;
	long v2_age_ms = -1;
	long v2_ack_tx_age_ms = -1;

	pos = append_fmt(out, cap, pos, ",\"proto\":");
	if (mac && mac_eq(mac, s_local_mac)) {
		pos = append_json_string(out, cap, pos, "local");
	} else {
		pos = append_json_string(out, cap, pos,
		                         (has_v2 && st.reliable_ready) ? "lossless" :
		                         (has_v2 && st.tunnel_seen) ? "tunnel" :
		                         (has_v2 ? "v2" : "v1"));
	}

	if (!has_v2) {
		return append_fmt(out, cap, pos,
		                  ",\"v2_session\":0,\"expected_seq\":0,"
		                  "\"gap_count\":0,\"replay_count\":0,"
		                  "\"lost_count\":0,\"last_v2_ms\":0,"
		                  "\"last_tunnel_ms\":0,\"v2_age_ms\":-1,\"v2_ack_tx_age_ms\":-1,"
		                  "\"v2_ack_err\":0,\"v2_ack_err_name\":\"\","
		                  "\"tunnel_age_ms\":-1,\"rel_log_age_ms\":-1,\"has_gap\":false,"
		                  "\"reliable_ready\":false,\"root_session\":0,"
		                  "\"node_session\":0,\"tx_unacked\":0,\"reorder_depth\":0,"
		                  "\"rto_ms\":0,\"retry_count\":0,\"ack_age_ms\":-1,"
		                  "\"rtt_ms\":0,\"ping_valid\":false,\"ping_ms\":0,"
		                  "\"ping_age_ms\":-1,\"ping_timeout_count\":0,"
		                  "\"overflow_count\":0,\"lost_reason\":0,"
		                  "\"loss_active\":false,"
		                  "\"capabilities\":0,\"route_up\":false,"
		                  "\"route_down_age_ms\":0,\"duplicate_tag_count\":0,"
		                  "\"time_superseded_count\":0");
	}

	if (st.last_v2_ms != 0) {
		v2_age_ms = timestamp_age_ms(now, st.last_v2_ms);
	}
	if (st.last_ack_tx_ms != 0) {
		v2_ack_tx_age_ms = timestamp_age_ms(now, st.last_ack_tx_ms);
	}
	long tunnel_age_ms = timestamp_age_ms(now, st.last_tunnel_ms);
	long rel_log_age_ms = timestamp_age_ms(now, st.last_rel_log_ms);

	pos = append_fmt(out, cap, pos,
	                 ",\"v2_session\":%lu,\"expected_seq\":%lu,"
	                 "\"gap_count\":%lu,\"replay_count\":%lu,"
	                 "\"lost_count\":%lu,\"last_v2_ms\":%lu,"
	                 "\"last_tunnel_ms\":%lu,\"v2_age_ms\":%ld,\"v2_ack_tx_age_ms\":%ld,"
	                 "\"v2_ack_err\":%ld,\"v2_ack_err_name\":",
	                 (unsigned long)st.session_id,
	                 (unsigned long)st.expected_seq,
	                 (unsigned long)st.gap_count,
	                 (unsigned long)st.replay_count,
	                 (unsigned long)st.lost_count,
	                 (unsigned long)st.last_v2_ms,
	                 (unsigned long)st.last_tunnel_ms,
	                 v2_age_ms,
	                 v2_ack_tx_age_ms,
	                 (long)st.last_ack_err);
	pos = append_json_string(out, cap, pos, mesh_err_label(st.last_ack_err));
	return append_fmt(out, cap, pos,
	                  ",\"tunnel_age_ms\":%ld,\"rel_log_age_ms\":%ld,\"has_gap\":%s,"
	                  "\"reliable_ready\":%s,\"root_session\":%lu,"
	                  "\"node_session\":%lu,\"tx_unacked\":%lu,"
	                  "\"reorder_depth\":%lu,\"rto_ms\":%lu,"
	                  "\"retry_count\":%lu,\"ack_age_ms\":%ld,"
	                  "\"rtt_ms\":%lu,\"ping_valid\":%s,\"ping_ms\":%lu,"
	                  "\"ping_age_ms\":%ld,\"ping_timeout_count\":%lu,"
	                  "\"overflow_count\":%lu,"
	                  "\"lost_reason\":%u,\"loss_active\":%s,\"capabilities\":%lu,"
	                  "\"route_up\":%s,\"route_down_age_ms\":%lu,"
	                  "\"duplicate_tag_count\":%lu,\"time_superseded_count\":%lu",
	                  tunnel_age_ms,
	                  rel_log_age_ms,
	                  st.has_gap ? "true" : "false",
	                  st.reliable_ready ? "true" : "false",
	                  (unsigned long)st.root_session_id,
	                  (unsigned long)st.node_session_id,
	                  (unsigned long)st.tx_unacked,
	                  (unsigned long)st.reorder_depth,
	                  (unsigned long)st.rto_ms,
	                  (unsigned long)st.retry_count,
	                  st.ack_age_ms == UINT32_MAX ? -1L : (long)st.ack_age_ms,
	                  (unsigned long)st.rtt_ms,
	                  st.ping_valid ? "true" : "false",
	                  (unsigned long)st.ping_ms,
	                  st.ping_age_ms == UINT32_MAX ? -1L : (long)st.ping_age_ms,
	                  (unsigned long)st.ping_timeout_count,
	                  (unsigned long)st.overflow_count,
	                  (unsigned)st.lost_reason,
	                  st.has_gap ? "true" : "false",
	                  (unsigned long)st.capabilities,
	                  st.route_up ? "true" : "false",
	                  (unsigned long)st.route_down_age_ms,
	                  (unsigned long)st.duplicate_tag_count,
	                  (unsigned long)st.time_superseded_count);
}

static size_t append_node_health_json_fields(char *out, size_t cap, size_t pos,
                                             const uint8_t mac[6],
                                             bool route_seen,
                                             uint32_t last_route_ms,
                                             uint32_t last_nodeinfo_ms,
                                             uint32_t now)
{
	fleet_node_t fleet_entry = {0};
	bool has_v2 = mac && fleet_snapshot_find(mac, &fleet_entry);
	bool remote = mac && !mac_eq(mac, s_local_mac);
	bool has_nodeinfo = last_nodeinfo_ms != 0;
	bool has_route_history = last_route_ms != 0;
	uint32_t app_last_ms = node_last_app_ms(mac);
	long route_age_ms = timestamp_age_ms(now, last_route_ms);
	long nodeinfo_age_ms = timestamp_age_ms(now, last_nodeinfo_ms);
	long telemetry_age_ms = node_app_age_ms_at(mac, now);

	bool fresh_telemetry = remote
		? (telemetry_age_ms >= 0 && (uint32_t)telemetry_age_ms <= NODEINFO_STALE_MS)
		: true;
	bool telemetry_ready = !remote || (route_seen && fresh_telemetry);
	bool app_stale = remote && !fresh_telemetry;
	bool stale = app_stale;
	bool link_seen = route_seen || fresh_telemetry;
	bool offline = remote && !link_seen && stale &&
		(!has_route_history || (uint32_t)route_age_ms > NODE_OFFLINE_MS);
	const char *connectivity_state = connectivity_state_name(
		remote, route_seen, fresh_telemetry, offline);
	const char *stream_state = remote ? "idle" : "local";
	long log_ctrl_age_ms = -1;
	long remote_line_age_ms = -1;
	long last_remote_app_ms = app_last_ms ? (long)app_last_ms : -1;
	int last_log_ctrl_err = 0;
	int32_t last_send_err = 0;
	uint8_t recovery_phase = 0;

	if (remote) {
		portENTER_CRITICAL(&s_nodes_lock);
		{
			for (uint32_t i = 0; i < s_nodes_count; i++) {
				if (mac_eq(mac, s_nodes[i].mac)) {
					last_send_err = s_nodes[i].last_send_err;
					recovery_phase = s_nodes[i].recovery_phase;
					break;
				}
			}
		}
		portEXIT_CRITICAL(&s_nodes_lock);

		portENTER_CRITICAL(&s_selection_lock);
		{
			if (s_stream_active && mac_eq(mac, s_stream_mac)) {
				stream_state = (s_stream_ready && !app_stale) ? "ready" :
				               route_seen ? "telemetry_stale" :
				               fresh_telemetry ? "waiting_log" :
				               "waiting_route";
				log_ctrl_age_ms = timestamp_age_ms(now, s_last_log_ctrl_ms);
				remote_line_age_ms = timestamp_age_ms(now, s_stream_last_line_ms);
				last_log_ctrl_err = (int)s_last_log_ctrl_err;
			}
		}
		portEXIT_CRITICAL(&s_selection_lock);
	}

	const char *node_source = "selected";
	if (!remote) {
		node_source = "local";
	} else if (route_seen && has_v2) {
		node_source = "route+v2";
	} else if (route_seen && has_nodeinfo) {
		node_source = "route+nodeinfo";
	} else if (route_seen) {
		node_source = "route";
	} else if (has_v2) {
		node_source = "v2";
	} else if (has_nodeinfo) {
		node_source = "nodeinfo";
	}

	pos = append_fmt(out, cap, pos,
	                  ",\"route_seen\":%s,\"route_table_seen\":%s,\"link_seen\":%s,"
	                  "\"route_age_ms\":%ld,\"nodeinfo_age_ms\":%ld,"
	                  "\"telemetry_fresh\":%s,\"telemetry_recent\":%s,"
	                  "\"telemetry_ready\":%s,\"telemetry_age_ms\":%ld,"
	                  "\"app_stale\":%s,\"last_remote_app_ms\":%ld,\"node_source\":",
	                  route_seen ? "true" : "false",
	                  route_seen ? "true" : "false",
	                  link_seen ? "true" : "false",
	                  route_age_ms,
	                  nodeinfo_age_ms,
	                  fresh_telemetry ? "true" : "false",
	                  fresh_telemetry ? "true" : "false",
	                  telemetry_ready ? "true" : "false",
	                  telemetry_age_ms,
	                  app_stale ? "true" : "false",
	                  last_remote_app_ms);
	pos = append_json_string(out, cap, pos, node_source);
	pos = append_fmt(out, cap, pos, ",\"connectivity_state\":");
	pos = append_json_string(out, cap, pos, connectivity_state);
	pos = append_fmt(out, cap, pos,
	                  ",\"stream_state\":");
	pos = append_json_string(out, cap, pos, stream_state);
	pos = append_fmt(out, cap, pos,
	                  ",\"log_ctrl_age_ms\":%ld,\"remote_line_age_ms\":%ld,"
	                  "\"last_log_ctrl_err\":%d,\"last_log_ctrl_err_name\":",
	                  log_ctrl_age_ms,
	                  remote_line_age_ms,
	                  last_log_ctrl_err);
	pos = append_json_string(out, cap, pos, mesh_err_label((int32_t)last_log_ctrl_err));
	pos = append_fmt(out, cap, pos,
	                  ",\"last_send_err\":%ld,\"last_send_err_name\":",
	                  (long)last_send_err);
	pos = append_json_string(out, cap, pos, mesh_err_label(last_send_err));
	return append_fmt(out, cap, pos,
	                  ",\"recovery_phase\":%u,\"stale\":%s,\"offline\":%s",
	                  (unsigned)recovery_phase,
	                  stale ? "true" : "false",
	                  offline ? "true" : "false");
}

static size_t append_node_topology_json_fields(char *out, size_t cap, size_t pos,
                                               const node_ent_t *node,
                                               uint32_t now)
{
	if (!node || node->topology_seen_ms == 0) {
		return append_fmt(out, cap, pos,
		                  ",\"topology_valid\":false,\"topology_age_ms\":-1,"
		                  "\"parent_mac\":\"\",\"root_mac\":\"\",\"self_ap_mac\":\"\","
		                  "\"layer\":0,\"max_layer\":0,\"parent_rssi\":-127,"
		                  "\"child_count\":0,\"topology_capabilities\":0,"
		                  "\"v1_ok_age_ms\":-1,\"v2_ack_age_ms\":-1,"
		                  "\"last_remote_send_err\":0,\"last_remote_send_err_name\":\"\","
		                  "\"remote_recovery_phase\":0,"
		                  "\"remote_log_stream_enabled\":false,"
		                  "\"ota_running_label\":\"\",\"ota_update_label\":\"\","
		                  "\"ota_running_size\":0,\"ota_update_size\":0,"
		                  "\"diag_valid\":false,\"diag_flags\":0,"
		                  "\"reset_reason\":0,\"boot_seq\":0,"
		                  "\"parent_disconnect_count\":0,\"no_parent_count\":0,"
		                  "\"rootless_count\":0,\"soft_reconnect_count\":0,"
		                  "\"mesh_restart_count\":0,"
		                  "\"ack_stale_count\":0,\"tx_without_ack_count\":0,"
		                  "\"last_parent_disconnect_reason\":0,"
		                  "\"last_recovery_reason\":0,"
		                  "\"last_mesh_send_err\":0,\"last_mesh_send_err_name\":\"\","
		                  "\"last_recovery_action_ms\":0,"
		                  "\"recent_reboot\":false");
	}

	long age_ms = timestamp_age_ms(now, node->topology_seen_ms);
	bool recent_reboot = node->recent_reboot_seen_ms != 0 &&
	                     (uint32_t)(now - node->recent_reboot_seen_ms) <=
	                     RECENT_REBOOT_WINDOW_MS;
	pos = append_fmt(out, cap, pos,
	                 ",\"topology_valid\":true,\"topology_age_ms\":%ld,"
	                 "\"parent_mac\":\"%02x%02x%02x%02x%02x%02x\","
	                 "\"root_mac\":\"%02x%02x%02x%02x%02x%02x\","
	                 "\"self_ap_mac\":\"%02x%02x%02x%02x%02x%02x\","
	                 "\"layer\":%u,\"max_layer\":%u,\"parent_rssi\":%d,"
	                 "\"child_count\":%u,\"topology_capabilities\":%lu,"
	                 "\"v1_ok_age_ms\":%ld,\"v2_ack_age_ms\":%ld,"
	                 "\"last_remote_send_err\":%ld,\"last_remote_send_err_name\":",
	                 age_ms,
	                 node->parent_mac[0], node->parent_mac[1], node->parent_mac[2],
	                 node->parent_mac[3], node->parent_mac[4], node->parent_mac[5],
	                 node->root_mac[0], node->root_mac[1], node->root_mac[2],
	                 node->root_mac[3], node->root_mac[4], node->root_mac[5],
	                 node->self_ap_mac[0], node->self_ap_mac[1],
	                 node->self_ap_mac[2], node->self_ap_mac[3],
	                 node->self_ap_mac[4], node->self_ap_mac[5],
	                 (unsigned)node->layer,
	                 (unsigned)node->max_layer,
	                 (int)node->parent_rssi,
	                 (unsigned)node->child_count,
	                 (unsigned long)node->capabilities,
	                 node->v1_ok_age_ms == UINT32_MAX ? -1L : (long)node->v1_ok_age_ms,
	                 node->v2_ack_age_ms == UINT32_MAX ? -1L : (long)node->v2_ack_age_ms,
	                 (long)node->last_send_err);
	pos = append_json_string(out, cap, pos, mesh_err_label(node->last_send_err));
	pos = append_fmt(out, cap, pos,
	                 ",\"remote_recovery_phase\":%u,"
	                 "\"remote_log_stream_enabled\":%s,"
	                 "\"ota_running_label\":",
	                 (unsigned)node->recovery_phase,
	                 node->log_stream_enabled ? "true" : "false");
	pos = append_json_string(out, cap, pos, node->ota_running_label);
	pos = append_fmt(out, cap, pos, ",\"ota_update_label\":");
	pos = append_json_string(out, cap, pos, node->ota_update_label);
	pos = append_fmt(out, cap, pos,
	                 ",\"ota_running_size\":%lu,\"ota_update_size\":%lu,"
	                 "\"diag_valid\":%s,\"diag_flags\":%u,"
	                 "\"reset_reason\":%u,\"boot_seq\":%lu,"
	                 "\"parent_disconnect_count\":%u,"
	                 "\"no_parent_count\":%u,"
	                 "\"rootless_count\":%u,"
	                 "\"soft_reconnect_count\":%u,"
	                 "\"mesh_restart_count\":%u,"
	                 "\"ack_stale_count\":%lu,"
	                 "\"tx_without_ack_count\":%lu,"
	                 "\"last_parent_disconnect_reason\":%u,"
	                 "\"last_recovery_reason\":%u,"
	                 "\"last_mesh_send_err\":%ld,"
	                 "\"last_mesh_send_err_name\":",
	                 (unsigned long)node->ota_running_size,
	                 (unsigned long)node->ota_update_size,
	                 node->diag_valid ? "true" : "false",
	                 (unsigned)node->diag_flags,
	                 (unsigned)node->reset_reason,
	                 (unsigned long)node->boot_seq,
	                 (unsigned)node->parent_disconnect_count,
	                 (unsigned)node->no_parent_count,
	                 (unsigned)node->rootless_count,
	                 (unsigned)node->soft_reconnect_count,
	                 (unsigned)node->mesh_restart_count,
	                 (unsigned long)node->ack_stale_count,
	                 (unsigned long)node->tx_without_ack_count,
	                 (unsigned)node->last_parent_disconnect_reason,
	                 (unsigned)node->last_recovery_reason,
	                 (long)node->last_mesh_send_err);
	pos = append_json_string(out, cap, pos, mesh_err_label(node->last_mesh_send_err));
	return append_fmt(out, cap, pos,
	                  ",\"last_recovery_action_ms\":%lu,"
	                  "\"recent_reboot\":%s",
	                  (unsigned long)node->last_recovery_action_ms,
	                  recent_reboot ? "true" : "false");
}

static size_t append_nodes_json(char *out, size_t cap, size_t pos)
{
	enum { NODE_JSON_MARGIN = 512 };
	uint32_t local_uptime = local_uptime_s();
	uint8_t selected_mac[6];
	char selected_tag[16];
	static const uint8_t zero_mac[6] = {0};
	uint8_t emitted[LOG_HTTP_MAX_NODES + 2][6];
	uint32_t emitted_count = 0;
	mesh_addr_t routes[LOG_HTTP_MAX_NODES];
	int route_count = 0;
	uint32_t now = ms_now();

	selection_snapshot(selected_mac, selected_tag, sizeof(selected_tag));

	if (esp_mesh_get_routing_table(routes, sizeof(routes), &route_count) != ESP_OK) {
		route_count = 0;
	}
	if (route_count > LOG_HTTP_MAX_NODES) route_count = LOG_HTTP_MAX_NODES;
	note_route_table_nodes(routes, route_count, now);

	pos = append_fmt(out, cap, pos,
	                 "{\"selected_mac\":\"%02x%02x%02x%02x%02x%02x\",\"selected_tag\":",
	                 selected_mac[0], selected_mac[1], selected_mac[2],
	                 selected_mac[3], selected_mac[4], selected_mac[5]);
	pos = append_json_string(out, cap, pos, selected_tag);
	pos = append_fmt(out, cap, pos,
	                 ",\"local_mac\":\"%02x%02x%02x%02x%02x%02x\","
	                 "\"local_ap_mac\":\"%02x%02x%02x%02x%02x%02x\","
	                 "\"route_table_count\":%d,\"nodes\":[",
	                 s_local_mac[0], s_local_mac[1], s_local_mac[2],
	                 s_local_mac[3], s_local_mac[4], s_local_mac[5],
	                 s_local_ap_mac[0], s_local_ap_mac[1], s_local_ap_mac[2],
	                 s_local_ap_mac[3], s_local_ap_mac[4], s_local_ap_mac[5],
	                 route_count);

	pos = append_fmt(out, cap, pos,
	                 "{\"mac\":\"%02x%02x%02x%02x%02x%02x\",\"tag\":",
	                 s_local_mac[0], s_local_mac[1], s_local_mac[2],
	                 s_local_mac[3], s_local_mac[4], s_local_mac[5]);
	pos = append_json_string(out, cap, pos, s_local_tag);
	pos = append_fmt(out, cap, pos,
	                 ",\"uptime_valid\":true,\"uptime_s\":%lu",
	                 (unsigned long)local_uptime);
	pos = append_node_v2_json_fields(out, cap, pos, s_local_mac, now);
	node_ent_t local_node;
	memset(&local_node, 0, sizeof(local_node));
	mac_copy(local_node.mac, s_local_mac);
	mac_copy(local_node.self_ap_mac, s_local_ap_mac);
	copy_tag(local_node.tag, sizeof(local_node.tag), s_local_tag);
	local_node.topology_seen_ms = now;
	local_node.layer = 1;
	local_node.max_layer = CONFIG_MESH_MAX_LAYER;
	local_node.parent_rssi = 0;
	local_node.diag_valid = true;
	local_node.reset_reason = (uint16_t)esp_reset_reason();
	local_node.capabilities = MESH_V2_CAP_TUNNEL | MESH_V2_CAP_RELAY |
	                          MESH_V2_CAP_TOPOLOGY | MESH_V2_CAP_RELIABLE_E2E |
	                          MESH_V2_CAP_SACK | MESH_V2_CAP_FRAGMENT |
	                          MESH_V2_CAP_TYPED_CONTROL | MESH_V2_CAP_TYPED_MEMORY;
	pos = append_node_topology_json_fields(out, cap, pos, &local_node, now);
	pos = append_node_health_json_fields(out, cap, pos, s_local_mac,
	                                     true, now, now, now);
	pos = append_fmt(out, cap, pos, "}");
	mac_copy(emitted[emitted_count++], s_local_mac);

	bool sel_in_list = mac_eq(selected_mac, s_local_mac);

	portENTER_CRITICAL(&s_nodes_lock);
	{
		for (uint32_t i = 0; i < s_nodes_count; i++) {
			if (pos + NODE_JSON_MARGIN >= cap) break;
			if (mac_eq(s_nodes[i].mac, s_local_mac)) continue;
			if (mac_list_contains(emitted, emitted_count, s_nodes[i].mac)) continue;

			if (mac_eq(s_nodes[i].mac, selected_mac)) sel_in_list = true;

			bool uptime_valid = s_nodes[i].uptime_valid;
			uint32_t uptime_s = uptime_valid
				? uptime_advanced_s(s_nodes[i].uptime_s, s_nodes[i].uptime_seen_ms, now)
				: 0;
			bool route_seen = route_table_contains(routes, route_count, s_nodes[i].mac);

			pos = append_fmt(out, cap, pos,
			                 ",{\"mac\":\"%02x%02x%02x%02x%02x%02x\",\"tag\":",
			                 s_nodes[i].mac[0], s_nodes[i].mac[1], s_nodes[i].mac[2],
			                 s_nodes[i].mac[3], s_nodes[i].mac[4], s_nodes[i].mac[5]);
			pos = append_json_string(out, cap, pos, s_nodes[i].tag);
			pos = append_fmt(out, cap, pos,
			                 ",\"uptime_valid\":%s,\"uptime_s\":%lu",
			                 uptime_valid ? "true" : "false",
			                 (unsigned long)uptime_s);
			pos = append_node_v2_json_fields(out, cap, pos, s_nodes[i].mac, now);
			pos = append_node_topology_json_fields(out, cap, pos, &s_nodes[i], now);
			pos = append_node_health_json_fields(out, cap, pos, s_nodes[i].mac,
			                                     route_seen,
			                                     s_nodes[i].last_route_ms,
			                                     s_nodes[i].last_seen_ms,
			                                     now);
			pos = append_fmt(out, cap, pos, "}");
			if (emitted_count < LOG_HTTP_MAX_NODES + 2) {
				mac_copy(emitted[emitted_count++], s_nodes[i].mac);
			}
		}
	}
	portEXIT_CRITICAL(&s_nodes_lock);

	if (!sel_in_list && !mac_eq(selected_mac, zero_mac) && pos + NODE_JSON_MARGIN < cap) {
		bool route_seen = route_table_contains(routes, route_count, selected_mac);
		pos = append_fmt(out, cap, pos,
		                 ",{\"mac\":\"%02x%02x%02x%02x%02x%02x\",\"tag\":",
		                 selected_mac[0], selected_mac[1], selected_mac[2],
		                 selected_mac[3], selected_mac[4], selected_mac[5]);
		pos = append_json_string(out, cap, pos, selected_tag);
		pos = append_fmt(out, cap, pos,
		                 ",\"uptime_valid\":false,\"uptime_s\":0");
		pos = append_node_v2_json_fields(out, cap, pos, selected_mac, now);
		pos = append_node_topology_json_fields(out, cap, pos, NULL, now);
		pos = append_node_health_json_fields(out, cap, pos, selected_mac,
		                                     route_seen, 0, 0, now);
		pos = append_fmt(out, cap, pos, "}");
	}

	return append_fmt(out, cap, pos, "]}");
}

typedef struct {
	uint8_t mac[6];
	char tag[16];
	uint32_t last_route_ms;
	uint32_t last_seen_ms;
	uint32_t topology_seen_ms;
	uint8_t parent_mac[6];
	uint8_t self_ap_mac[6];
	uint16_t layer;
	int8_t parent_rssi;
} node_list_snapshot_t;

static size_t append_node_list_entry(char *out, size_t cap, size_t pos,
                                     const node_list_snapshot_t *node,
                                     const mesh_addr_t routes[], int route_count,
                                     uint32_t now, bool local)
{
	mesh_v2_root_stats_t st;
	memset(&st, 0, sizeof(st));
	fleet_node_t fleet_entry = {0};
	bool has_v2 = !local && fleet_snapshot_find(node->mac, &fleet_entry);
	if (has_v2) st = fleet_entry.stats; else memset(&st, 0, sizeof(st));
	bool route_seen = local || route_table_contains(routes, route_count, node->mac);
	uint32_t app_last_ms = local ? now : node_last_app_ms(node->mac);
	long telemetry_age_ms = local ? 0 : timestamp_age_ms(now, app_last_ms);
	long route_age_ms = local ? 0 : timestamp_age_ms(now, node->last_route_ms);
	bool telemetry_fresh = local ||
		(telemetry_age_ms >= 0 && (uint32_t)telemetry_age_ms <= NODEINFO_STALE_MS);
	bool app_stale = !local && !telemetry_fresh;
	bool offline = !local && !route_seen && app_stale &&
		(node->last_route_ms == 0 ||
		 (route_age_ms >= 0 && (uint32_t)route_age_ms > NODE_OFFLINE_MS));
	bool telemetry_ready = local || (route_seen && telemetry_fresh);
	const char *connectivity_state = connectivity_state_name(
		!local, route_seen, telemetry_fresh, offline);
	/* lost_reason is historical; a new in-flight frame is not a new loss. */
	bool loss_active = has_v2 && st.has_gap;
	const char *proto = local ? "local" :
		(has_v2 && st.reliable_ready) ? "lossless" :
		(has_v2 && st.tunnel_seen) ? "tunnel" :
		has_v2 ? "v2" : "v1";

	pos = append_fmt(out, cap, pos,
	                 "{\"mac\":\"%02x%02x%02x%02x%02x%02x\",\"tag\":",
	                 node->mac[0], node->mac[1], node->mac[2],
	                 node->mac[3], node->mac[4], node->mac[5]);
	pos = append_json_string(out, cap, pos, node->tag);
	pos = append_fmt(out, cap, pos, ",\"proto\":");
	pos = append_json_string(out, cap, pos, proto);
	pos = append_fmt(out, cap, pos,
	                 ",\"route_table_seen\":%s,\"telemetry_fresh\":%s,"
	                 "\"telemetry_recent\":%s,\"telemetry_ready\":%s,"
	                 "\"telemetry_age_ms\":%ld,\"connectivity_state\":",
	                 route_seen ? "true" : "false",
	                 telemetry_fresh ? "true" : "false",
	                 telemetry_fresh ? "true" : "false",
	                 telemetry_ready ? "true" : "false",
	                 telemetry_age_ms);
	pos = append_json_string(out, cap, pos, connectivity_state);
	pos = append_fmt(out, cap, pos,
	                 ",\"app_stale\":%s,\"stale\":%s,\"offline\":%s,"
	                 "\"has_gap\":%s,\"loss_active\":%s,"
	                 "\"reliable_ready\":%s,"
	                 "\"gap_count\":%lu,\"replay_count\":%lu,"
	                 "\"lost_count\":%lu,\"tx_unacked\":%lu,"
	                 "\"reorder_depth\":%lu,\"retry_count\":%lu,"
	                 "\"overflow_count\":%lu,\"rtt_ms\":%lu,\"rto_ms\":%lu,"
	                 "\"ack_age_ms\":%ld,\"ping_valid\":%s,"
	                 "\"ping_ms\":%lu,\"ping_age_ms\":%ld,"
	                 "\"ping_timeout_count\":%lu,"
	                 "\"parent_mac\":\"%02x%02x%02x%02x%02x%02x\","
	                 "\"self_ap_mac\":\"%02x%02x%02x%02x%02x%02x\","
	                 "\"layer\":%u,\"parent_rssi\":%d}",
	                 app_stale ? "true" : "false",
	                 app_stale ? "true" : "false",
	                 offline ? "true" : "false",
	                 (has_v2 && st.has_gap) ? "true" : "false",
	                 loss_active ? "true" : "false",
	                 (has_v2 && st.reliable_ready) ? "true" : "false",
	                 (unsigned long)(has_v2 ? st.gap_count : 0),
	                 (unsigned long)(has_v2 ? st.replay_count : 0),
	                 (unsigned long)(has_v2 ? st.lost_count : 0),
	                 (unsigned long)(has_v2 ? st.tx_unacked : 0),
	                 (unsigned long)(has_v2 ? st.reorder_depth : 0),
	                 (unsigned long)(has_v2 ? st.retry_count : 0),
	                 (unsigned long)(has_v2 ? st.overflow_count : 0),
	                 (unsigned long)(has_v2 ? st.rtt_ms : 0),
	                 (unsigned long)(has_v2 ? st.rto_ms : 0),
	                 (has_v2 && st.ack_age_ms != UINT32_MAX) ?
	                     (long)st.ack_age_ms : -1L,
	                 (has_v2 && st.ping_valid) ? "true" : "false",
	                 (unsigned long)(has_v2 ? st.ping_ms : 0),
	                 (has_v2 && st.ping_age_ms != UINT32_MAX) ?
	                     (long)st.ping_age_ms : -1L,
	                 (unsigned long)(has_v2 ? st.ping_timeout_count : 0),
	                 node->parent_mac[0], node->parent_mac[1],
	                 node->parent_mac[2], node->parent_mac[3],
	                 node->parent_mac[4], node->parent_mac[5],
	                 node->self_ap_mac[0], node->self_ap_mac[1],
	                 node->self_ap_mac[2], node->self_ap_mac[3],
	                 node->self_ap_mac[4], node->self_ap_mac[5],
	                 (unsigned)node->layer,
	                 (int)node->parent_rssi);
	return pos;
}

static size_t append_node_list_json(char *out, size_t cap, size_t pos)
{
	enum { NODE_LIST_MARGIN = 640 };
	static const uint8_t zero_mac[6] = {0};
	uint8_t selected_mac[6];
	char selected_tag[16];
	mesh_addr_t routes[LOG_HTTP_MAX_NODES];
	int route_count = 0;
	uint32_t now = ms_now();

	selection_snapshot(selected_mac, selected_tag, sizeof(selected_tag));
	if (esp_mesh_get_routing_table(routes, sizeof(routes), &route_count) != ESP_OK) {
		route_count = 0;
	}
	if (route_count > LOG_HTTP_MAX_NODES) route_count = LOG_HTTP_MAX_NODES;
	note_route_table_nodes(routes, route_count, now);

	node_list_snapshot_t *nodes =
		(node_list_snapshot_t *)calloc(LOG_HTTP_MAX_NODES, sizeof(*nodes));
	uint32_t node_count = 0;
	if (nodes) {
		portENTER_CRITICAL(&s_nodes_lock);
		node_count = s_nodes_count;
		if (node_count > LOG_HTTP_MAX_NODES) node_count = LOG_HTTP_MAX_NODES;
		for (uint32_t i = 0; i < node_count; i++) {
			mac_copy(nodes[i].mac, s_nodes[i].mac);
			copy_tag(nodes[i].tag, sizeof(nodes[i].tag), s_nodes[i].tag);
			nodes[i].last_route_ms = s_nodes[i].last_route_ms;
			nodes[i].last_seen_ms = s_nodes[i].last_seen_ms;
			nodes[i].topology_seen_ms = s_nodes[i].topology_seen_ms;
			mac_copy(nodes[i].parent_mac, s_nodes[i].parent_mac);
			mac_copy(nodes[i].self_ap_mac, s_nodes[i].self_ap_mac);
			nodes[i].layer = s_nodes[i].layer;
			nodes[i].parent_rssi = s_nodes[i].parent_rssi;
		}
		portEXIT_CRITICAL(&s_nodes_lock);
	}

	pos = append_fmt(out, cap, pos,
	                 "{\"selected_mac\":\"%02x%02x%02x%02x%02x%02x\","
	                 "\"selected_tag\":",
	                 selected_mac[0], selected_mac[1], selected_mac[2],
	                 selected_mac[3], selected_mac[4], selected_mac[5]);
	pos = append_json_string(out, cap, pos, selected_tag);
	pos = append_fmt(out, cap, pos,
	                 ",\"local_mac\":\"%02x%02x%02x%02x%02x%02x\","
	                 "\"local_ap_mac\":\"%02x%02x%02x%02x%02x%02x\","
	                 "\"route_table_count\":%d,\"nodes\":[",
	                 s_local_mac[0], s_local_mac[1], s_local_mac[2],
	                 s_local_mac[3], s_local_mac[4], s_local_mac[5],
	                 s_local_ap_mac[0], s_local_ap_mac[1], s_local_ap_mac[2],
	                 s_local_ap_mac[3], s_local_ap_mac[4], s_local_ap_mac[5],
	                 route_count);

	node_list_snapshot_t local_node = {0};
	mac_copy(local_node.mac, s_local_mac);
	mac_copy(local_node.self_ap_mac, s_local_ap_mac);
	copy_tag(local_node.tag, sizeof(local_node.tag), s_local_tag);
	local_node.layer = 1;
	local_node.parent_rssi = 0;
	pos = append_node_list_entry(out, cap, pos, &local_node,
	                             routes, route_count, now, true);

	bool selected_emitted = mac_eq(selected_mac, s_local_mac);
	for (uint32_t i = 0; i < node_count; i++) {
		if (pos + NODE_LIST_MARGIN >= cap) break;
		if (mac_eq(nodes[i].mac, s_local_mac)) continue;
		if (mac_eq(nodes[i].mac, selected_mac)) selected_emitted = true;
		pos = append_fmt(out, cap, pos, ",");
		pos = append_node_list_entry(out, cap, pos, &nodes[i],
		                             routes, route_count, now, false);
	}

	if (!selected_emitted && !mac_eq(selected_mac, zero_mac) &&
	    pos + NODE_LIST_MARGIN < cap) {
		node_list_snapshot_t selected_node = {0};
		mac_copy(selected_node.mac, selected_mac);
		copy_tag(selected_node.tag, sizeof(selected_node.tag), selected_tag);
		pos = append_fmt(out, cap, pos, ",");
		pos = append_node_list_entry(out, cap, pos, &selected_node,
		                             routes, route_count, now, false);
	}

	free(nodes);
	return append_fmt(out, cap, pos, "]}");
}

size_t log_http_server_node_list_json(char *out, size_t capacity)
{
	if (!out || capacity == 0) return 0;
	size_t len = append_node_list_json(out, capacity, 0);
	if (len >= capacity) {
		out[capacity - 1] = '\0';
		return 0;
	}
	return len;
}

size_t log_http_server_graph_nodes(log_http_graph_node_t *out, size_t capacity)
{
	if (!out || capacity == 0) return 0;

	mesh_addr_t routes[LOG_HTTP_MAX_NODES];
	int route_count = 0;
	uint32_t now = ms_now();
	if (esp_mesh_get_routing_table(routes, sizeof(routes), &route_count) != ESP_OK) {
		route_count = 0;
	}
	if (route_count > LOG_HTTP_MAX_NODES) route_count = LOG_HTTP_MAX_NODES;
	note_route_table_nodes(routes, route_count, now);

	size_t count = 0;
	mac_copy(out[count].mac, s_local_mac);
	copy_tag(out[count].tag, sizeof(out[count].tag), s_local_tag);
	out[count].online = true;
	count++;

	portENTER_CRITICAL(&s_nodes_lock);
	for (uint32_t i = 0; i < s_nodes_count && count < capacity; i++) {
		if (mac_eq(s_nodes[i].mac, s_local_mac)) continue;
		mac_copy(out[count].mac, s_nodes[i].mac);
		copy_tag(out[count].tag, sizeof(out[count].tag), s_nodes[i].tag);
		out[count].online = route_table_contains(routes, route_count,
			s_nodes[i].mac);
		count++;
	}
	portEXIT_CRITICAL(&s_nodes_lock);

	for (size_t i = 1; i < count; i++) {
		mesh_v2_root_stats_t stats = {0};
		if (mesh_v2_root_stats_for_mac(out[i].mac, &stats)) {
			out[i].boot_session = stats.node_session_id;
		}
	}
	return count;
}

static size_t append_local_ota_json(char *out, size_t cap, size_t pos)
{
	node0_ota_status_t status;

	portENTER_CRITICAL(&s_ota_state_lock);
	status = s_ota_status;
	portEXIT_CRITICAL(&s_ota_state_lock);

	const esp_partition_t *running = esp_ota_get_running_partition();
	const esp_partition_t *update = esp_ota_get_next_update_partition(NULL);
	const esp_app_desc_t *app = esp_app_get_description();

	esp_ota_img_states_t img_state = ESP_OTA_IMG_UNDEFINED;
	bool img_state_valid = running &&
		esp_ota_get_state_partition(running, &img_state) == ESP_OK;

	pos = append_fmt(out, cap, pos,
	                 "{\"enabled\":%s,\"busy\":%s,\"state\":\"%s\","
	                 "\"written_bytes\":%lu,\"total_bytes\":%lu,"
	                 "\"running_label\":",
	                 ota_enabled() ? "true" : "false",
	                 status.state == NODE0_OTA_UPDATING ? "true" : "false",
	                 ota_state_name(status.state),
	                 (unsigned long)status.written_bytes,
	                 (unsigned long)status.total_bytes);
	pos = append_json_string(out, cap, pos, running ? running->label : "");
	pos = append_fmt(out, cap, pos,
	                 ",\"running_address\":%lu,\"running_size\":%lu,"
	                 "\"update_label\":",
	                 (unsigned long)(running ? running->address : 0),
	                 (unsigned long)(running ? running->size : 0));
	pos = append_json_string(out, cap, pos, update ? update->label : "");
	pos = append_fmt(out, cap, pos,
	                 ",\"update_size\":%lu,\"rollback_state\":",
	                 (unsigned long)(update ? update->size : 0));
	pos = append_json_string(out, cap, pos,
	                         img_state_valid ? ota_img_state_name(img_state) : "unknown");
	pos = append_fmt(out, cap, pos, ",\"project_name\":");
	pos = append_json_string(out, cap, pos, app ? app->project_name : "");
	pos = append_fmt(out, cap, pos, ",\"version\":");
	pos = append_json_string(out, cap, pos, app ? app->version : "");
	pos = append_fmt(out, cap, pos, ",\"last_result\":");
	pos = append_json_string(out, cap, pos, status.last_result);
	pos = append_fmt(out, cap, pos, ",\"last_error\":");
	pos = append_json_string(out, cap, pos, status.last_error);
	return append_fmt(out, cap, pos, "}");
}

static void remote_ota_slot_snapshot(const uint8_t mac[6],
                                     char running_label[MESH_OTA_SLOT_LABEL_MAX],
                                     char update_label[MESH_OTA_SLOT_LABEL_MAX],
                                     uint32_t *running_size,
                                     uint32_t *update_size)
{
	if (running_label) memset(running_label, 0, MESH_OTA_SLOT_LABEL_MAX);
	if (update_label) memset(update_label, 0, MESH_OTA_SLOT_LABEL_MAX);
	if (running_size) *running_size = 0;
	if (update_size) *update_size = 0;
	if (!mac) return;

	bool found_node_slots = false;
	remote_ota_status_t status;

	portENTER_CRITICAL(&s_nodes_lock);
	{
		for (uint32_t i = 0; i < s_nodes_count; i++) {
			if (!mac_eq(mac, s_nodes[i].mac)) continue;
			found_node_slots = s_nodes[i].ota_running_label[0] ||
			                   s_nodes[i].ota_update_label[0] ||
			                   s_nodes[i].ota_running_size != 0 ||
			                   s_nodes[i].ota_update_size != 0;
			if (running_label) {
				copy_packet_text(running_label, MESH_OTA_SLOT_LABEL_MAX,
				                 s_nodes[i].ota_running_label,
				                 sizeof(s_nodes[i].ota_running_label));
			}
			if (update_label) {
				copy_packet_text(update_label, MESH_OTA_SLOT_LABEL_MAX,
				                 s_nodes[i].ota_update_label,
				                 sizeof(s_nodes[i].ota_update_label));
			}
			if (running_size) *running_size = s_nodes[i].ota_running_size;
			if (update_size) *update_size = s_nodes[i].ota_update_size;
			break;
		}
	}
	portEXIT_CRITICAL(&s_nodes_lock);

	if (found_node_slots) {
		return;
	}

	portENTER_CRITICAL(&s_remote_ota_lock);
	status = s_remote_ota_status;
	portEXIT_CRITICAL(&s_remote_ota_lock);

	if (status.target_valid && mac_eq(mac, status.target_mac) &&
	    (status.running_label[0] || status.update_label[0] ||
	     status.running_size != 0 || status.update_size != 0)) {
		if (running_label) {
			copy_packet_text(running_label, MESH_OTA_SLOT_LABEL_MAX,
			                 status.running_label, sizeof(status.running_label));
		}
		if (update_label) {
			copy_packet_text(update_label, MESH_OTA_SLOT_LABEL_MAX,
			                 status.update_label, sizeof(status.update_label));
		}
		if (running_size) *running_size = status.running_size;
		if (update_size) *update_size = status.update_size;
	}
}

static uint32_t node_table_capabilities_for_mac(const uint8_t mac[6]);

static size_t append_remote_ota_status(char *out, size_t cap, size_t pos,
                                       const uint8_t mac[6], const char *tag,
                                       bool target_ok, const char *target_err)
{
	/* A route can precede NODEINFO. Never authorize by route or cached tag alone. */
	bool route_ready = target_ok && node_route_current(mac);
	bool telemetry_recent = target_ok && node_has_fresh_telemetry(mac, NODEINFO_STALE_MS);
	bool telemetry_ready = route_ready && telemetry_recent;
	bool known = target_ok && remote_ota_supported_tag(tag);
	bool pending_tag = target_ok && (!tag[0] || !strcmp(tag, "mesh") || !strcmp(tag, "node"));
	ota_link_t link = known && route_ready ? remote_ota_snapshot_link(mac) : OTA_LINK_PENDING;
	bool v2_supported = link == OTA_LINK_READY || link == OTA_LINK_NOT_READY ||
	                    (known && link == OTA_LINK_PENDING &&
	                     (node_table_capabilities_for_mac(mac) & MESH_V2_CAP_OTA));
	bool v2_ready = route_ready && known && link == OTA_LINK_READY;
	bool supported = v2_ready && s_remote_op_queue && s_remote_ota_ack_sem;
	const char *fallback_reason = "";
	if (target_ok && !supported) {
		if (!route_ready) fallback_reason = "target route not ready";
		else if (pending_tag) fallback_reason = "waiting for node identity";
		else if (!known) fallback_reason = "unsupported OTA target";
		else if (!v2_ready) fallback_reason = remote_ota_link_error(link);
		else fallback_reason = "remote OTA unavailable";
		target_err = fallback_reason;
	}

	char mac_hex[13] = {0};
	mac_to_hex(mac, mac_hex);

	remote_ota_status_t status;
	portENTER_CRITICAL(&s_remote_ota_lock);
	status = s_remote_ota_status;
	portEXIT_CRITICAL(&s_remote_ota_lock);

	bool target_match = target_ok &&
	                    status.target_valid &&
	                    mac_eq(mac, status.target_mac);
	node0_ota_state_t state = target_match ? status.state : NODE0_OTA_IDLE;
	uint32_t total = target_match ? status.total_bytes : 0;
	uint32_t written = target_match ? status.written_bytes : 0;
	const char *last_result = target_match ? status.last_result : "";
	const char *last_error = target_match ? status.last_error : "";
	const char *effective_error = (!supported && target_ok &&
	                              state != NODE0_OTA_FAILED && state != NODE0_OTA_UPDATING)
		? target_err : (target_ok ? last_error : target_err);
	const char *remote_message = target_match ? status.remote_message : "";
	const char *mode = target_match && status.v2_active ? "v2" : "auto";
	uint32_t op_id = target_match ? status.v2_op_id : 0;
	uint32_t chunk_size = target_match && status.v2_chunk_size ?
	                      status.v2_chunk_size : REMOTE_OTA_V2_CHUNK_SIZE;
	long last_status_age_ms = target_match ?
	                          timestamp_age_ms(ms_now(), status.last_status_ms) : -1;
	char running_label[MESH_OTA_SLOT_LABEL_MAX] = {0};
	char update_label[MESH_OTA_SLOT_LABEL_MAX] = {0};
	uint32_t running_size = 0;
	uint32_t update_size = 0;
	remote_ota_slot_snapshot(mac, running_label, update_label,
	                         &running_size, &update_size);

	pos = append_fmt(out, cap, pos,
	                 "{\"enabled\":%s,\"supported\":%s,\"busy\":%s,"
	                 "\"state\":\"%s\",\"written_bytes\":%lu,\"total_bytes\":%lu,"
	                 "\"target_mac\":\"%s\",\"route_ready\":%s,"
	                 "\"telemetry_recent\":%s,\"telemetry_ready\":%s,"
	                 "\"target_tag\":",
	                 ota_enabled() ? "true" : "false",
	                 supported ? "true" : "false",
	                 state == NODE0_OTA_UPDATING ? "true" : "false",
	                 ota_state_name(state),
	                 (unsigned long)written,
	                 (unsigned long)total,
	                 mac_hex,
	                 route_ready ? "true" : "false",
	                 telemetry_recent ? "true" : "false",
	                 telemetry_ready ? "true" : "false");
	pos = append_json_string(out, cap, pos, target_ok ? tag : "");
	pos = append_fmt(out, cap, pos, ",\"running_label\":");
	pos = append_json_string(out, cap, pos, running_label);
	pos = append_fmt(out, cap, pos,
	                 ",\"running_size\":%lu,\"update_label\":",
	                 (unsigned long)running_size);
	pos = append_json_string(out, cap, pos, update_label);
	pos = append_fmt(out, cap, pos,
	                 ",\"update_size\":%lu,\"last_result\":",
	                 (unsigned long)update_size);
	pos = append_json_string(out, cap, pos, last_result);
	pos = append_fmt(out, cap, pos, ",\"last_error\":");
	pos = append_json_string(out, cap, pos, effective_error);
	pos = append_fmt(out, cap, pos, ",\"remote_message\":");
	pos = append_json_string(out, cap, pos, remote_message);
	pos = append_fmt(out, cap, pos,
	                 ",\"mode\":");
	pos = append_json_string(out, cap, pos, mode);
	pos = append_fmt(out, cap, pos,
	                 ",\"v2_supported\":%s,\"v2_ready\":%s,\"session_pending\":%s,"
	                 "\"op_id\":%lu,\"chunk_size\":%lu,"
	                 "\"offset\":%lu,\"image_size\":%lu,"
	                 "\"last_status_age_ms\":%ld,\"fallback_reason\":",
	                 v2_supported ? "true" : "false",
	                 v2_ready ? "true" : "false",
	                 route_ready && (pending_tag || (known && link == OTA_LINK_PENDING)) ? "true" : "false",
	                 (unsigned long)op_id,
	                 (unsigned long)chunk_size,
	                 (unsigned long)written,
	                 (unsigned long)total,
	                 last_status_age_ms);
	pos = append_json_string(out, cap, pos, fallback_reason);
	pos = append_fmt(out, cap, pos, "}");
	return pos;
}

static size_t append_remote_ota_json_for_mac(char *out, size_t cap, size_t pos,
                                             const uint8_t mac[6])
{
	uint8_t target_mac[6] = {0};
	char tag[16] = "node";
	char target_err[96] = "target node is unknown";

	if (mac) {
		mac_copy(target_mac, mac);
	}

	bool target_ok = mac && !mac_eq(target_mac, s_local_mac) &&
	                 lookup_node_tag(target_mac, tag, sizeof(tag));
	if (!target_ok && mac_eq(target_mac, s_local_mac)) {
		strncpy(target_err, "target is local node0", sizeof(target_err) - 1);
		target_err[sizeof(target_err) - 1] = '\0';
	}
	if (target_ok) {
		remote_ota_normalize_tag_for_mac(target_mac, tag, sizeof(tag));
	}
	return append_remote_ota_status(out, cap, pos, target_mac, tag, target_ok, target_err);
}

static size_t append_ram_json_fields(char *out, size_t cap, size_t pos,
                                     const ram_status_t *ram)
{
	ram_status_t empty = {0};
	if (!ram) ram = &empty;

	return append_fmt(out, cap, pos,
	                  "\"ram_valid\":%s,"
	                  "\"ram_free_bytes\":%lu,\"ram_min_free_bytes\":%lu,"
	                  "\"ram_total_bytes\":%lu,"
	                  "\"ram_internal_valid\":%s,"
	                  "\"ram_internal_free_bytes\":%lu,"
	                  "\"ram_internal_min_free_bytes\":%lu,"
	                  "\"ram_internal_total_bytes\":%lu,"
	                  "\"ram_psram_valid\":%s,"
	                  "\"ram_psram_enabled\":%s,"
	                  "\"ram_psram_free_bytes\":%lu,"
	                  "\"ram_psram_min_free_bytes\":%lu,"
	                  "\"ram_psram_total_bytes\":%lu,"
	                  "\"ram_psram_expected_bytes\":%lu",
	                  ram->valid ? "true" : "false",
	                  (unsigned long)ram->free_bytes,
	                  (unsigned long)ram->min_free_bytes,
	                  (unsigned long)ram->total_bytes,
	                  ram->internal_valid ? "true" : "false",
	                  (unsigned long)ram->internal_free_bytes,
	                  (unsigned long)ram->internal_min_free_bytes,
	                  (unsigned long)ram->internal_total_bytes,
	                  ram->psram_valid ? "true" : "false",
	                  ram->psram_enabled ? "true" : "false",
	                  (unsigned long)ram->psram_free_bytes,
	                  (unsigned long)ram->psram_min_free_bytes,
	                  (unsigned long)ram->psram_total_bytes,
	                  (unsigned long)ram->psram_expected_bytes);
}

static size_t append_tasks_json_for_mac(char *out, size_t cap, size_t pos,
                                        const uint8_t mac[6])
{
	uint8_t target_mac[6];
	if (mac) {
		mac_copy(target_mac, mac);
	} else {
		selection_snapshot(target_mac, NULL, 0);
	}

	stack_monitor_snapshot_t snap;
	char tag[16] = {0};
	bool valid = taskmon_get_snapshot(target_mac, &snap, tag, sizeof(tag));
	if (tag[0] == '\0' && !lookup_node_tag(target_mac, tag, sizeof(tag))) {
		copy_tag(tag, sizeof(tag), "node");
	}

	char mac_hex[13];
	mac_to_hex(target_mac, mac_hex);
	int slot_count = mac_eq(target_mac, s_local_mac)
		? STACK_MONITOR_MAX_TASKS
		: taskmon_slot_count_for_mac(target_mac);
	uint32_t uptime_s = 0;
	bool uptime_valid = node_uptime_for_mac(target_mac, &uptime_s);
	bool route_ready = node_route_current(target_mac);
	bool telemetry_recent = mac_eq(target_mac, s_local_mac) ||
		                      node_has_fresh_telemetry(target_mac, NODEINFO_STALE_MS);
	ram_status_t ram = ram_status_for_mac(target_mac);
	persistent_status_t persistent = persistent_status_for_mac(target_mac);

	if (!valid) {
		pos = append_fmt(out, cap, pos,
		                 "{\"valid\":false,\"mac\":\"%s\",\"tag\":",
		                 mac_hex);
		pos = append_json_string(out, cap, pos, tag);
		pos = append_fmt(out, cap, pos,
		                 ",\"updated_ms\":0,\"age_ms\":0,\"fresh\":false,"
		                 "\"route_ready\":%s,\"telemetry_recent\":%s,"
		                 "\"cpu_valid\":false,\"cpu_load_x10\":0,"
		                 "\"slot_count\":%d,\"task_total\":0,"
		                 "\"task_truncated\":false,\"uptime_valid\":%s,"
		                 "\"uptime_s\":%lu,",
		                 route_ready ? "true" : "false",
		                 telemetry_recent ? "true" : "false",
		                 slot_count,
		                 uptime_valid ? "true" : "false",
		                 (unsigned long)uptime_s);
		pos = append_ram_json_fields(out, cap, pos, &ram);
		return append_fmt(out, cap, pos,
		                  ",\"flash_valid\":%s,"
		                  "\"flash_chip_bytes\":%lu,\"app_used_bytes\":%lu,"
		                  "\"app_partition_bytes\":%lu,"
		                  "\"nvs_valid\":%s,\"nvs_used_entries\":%lu,"
		                  "\"nvs_free_entries\":%lu,\"nvs_available_entries\":%lu,"
		                  "\"nvs_total_entries\":%lu,\"tasks\":[]}",
		                  persistent.flash_valid ? "true" : "false",
		                  (unsigned long)persistent.flash_chip_bytes,
		                  (unsigned long)persistent.app_used_bytes,
		                  (unsigned long)persistent.app_partition_bytes,
		                  persistent.nvs_valid ? "true" : "false",
		                  (unsigned long)persistent.nvs_used_entries,
		                  (unsigned long)persistent.nvs_free_entries,
		                  (unsigned long)persistent.nvs_available_entries,
		                  (unsigned long)persistent.nvs_total_entries);
	}

	uint32_t now = ms_now();
	uint32_t age_ms = (now >= snap.updated_ms) ? (now - snap.updated_ms) : 0;
	bool snapshot_fresh = route_ready && telemetry_recent &&
		                  age_ms <= NODEINFO_STALE_MS;

	pos = append_fmt(out, cap, pos,
	                 "{\"valid\":true,\"mac\":\"%s\",\"tag\":",
	                 mac_hex);
	pos = append_json_string(out, cap, pos, tag);
	pos = append_fmt(out, cap, pos,
	                 ",\"updated_ms\":%lu,\"age_ms\":%lu,\"fresh\":%s,"
	                 "\"route_ready\":%s,\"telemetry_recent\":%s,"
	                 "\"cpu_valid\":%s,\"cpu_load_x10\":%lu,"
	                 "\"slot_count\":%d,\"task_total\":%lu,"
	                 "\"task_truncated\":%s,\"uptime_valid\":%s,"
	                 "\"uptime_s\":%lu,",
	                 (unsigned long)snap.updated_ms,
	                 (unsigned long)age_ms,
	                 snapshot_fresh ? "true" : "false",
	                 route_ready ? "true" : "false",
	                 telemetry_recent ? "true" : "false",
	                 snap.cpu_valid ? "true" : "false",
	                 (unsigned long)snap.cpu_load_x10,
	                 slot_count,
	                 (unsigned long)(snap.task_total ? snap.task_total : snap.count),
	                 snap.truncated ? "true" : "false",
	                 uptime_valid ? "true" : "false",
	                 (unsigned long)uptime_s);
	pos = append_ram_json_fields(out, cap, pos, &ram);
	pos = append_fmt(out, cap, pos,
	                 ",\"flash_valid\":%s,"
	                 "\"flash_chip_bytes\":%lu,\"app_used_bytes\":%lu,"
	                 "\"app_partition_bytes\":%lu,"
	                 "\"nvs_valid\":%s,\"nvs_used_entries\":%lu,"
	                 "\"nvs_free_entries\":%lu,\"nvs_available_entries\":%lu,"
	                 "\"nvs_total_entries\":%lu,\"tasks\":[",
	                 persistent.flash_valid ? "true" : "false",
	                 (unsigned long)persistent.flash_chip_bytes,
	                 (unsigned long)persistent.app_used_bytes,
	                 (unsigned long)persistent.app_partition_bytes,
	                 persistent.nvs_valid ? "true" : "false",
	                 (unsigned long)persistent.nvs_used_entries,
	                 (unsigned long)persistent.nvs_free_entries,
	                 (unsigned long)persistent.nvs_available_entries,
	                 (unsigned long)persistent.nvs_total_entries);

	for (uint32_t i = 0; i < snap.count && i < STACK_MONITOR_MAX_TASKS; i++) {
		const stack_monitor_task_info_t *t = &snap.tasks[i];
		if (i > 0) pos = append_fmt(out, cap, pos, ",");
		pos = append_fmt(out, cap, pos, "{\"name\":");
		pos = append_json_string(out, cap, pos, t->name);
		pos = append_fmt(out, cap, pos,
		                 ",\"prio\":%lu,\"free_words\":%lu,\"cpu_x10\":%ld}",
		                 (unsigned long)t->priority,
		                 (unsigned long)t->free_words,
		                 (long)t->cpu_x10);
	}

	return append_fmt(out, cap, pos, "]}");
}

static bool remote_ota_target_from_req(httpd_req_t *req, uint8_t mac[6],
                                       char *tag, size_t tag_sz,
                                       char *err, size_t err_sz)
{
	if (!mac || !tag || tag_sz == 0) {
		snprintf(err, err_sz, "bad target");
		return false;
	}

	selection_snapshot(mac, tag, tag_sz);

	char q[160] = {0};
	esp_err_t query_err = req ?
		httpd_req_get_url_query_str(req, q, sizeof(q)) :
		ESP_ERR_NOT_FOUND;
	if (query_err != ESP_OK && query_err != ESP_ERR_NOT_FOUND) {
		snprintf(err, err_sz, "target query too long");
		return false;
	}
	if (query_err == ESP_OK) {
		char v[32] = {0};
		if (httpd_query_key_value(q, "mac", v, sizeof(v)) == ESP_OK) {
			uint8_t parsed[6];
			if (!parse_mac_hex(v, parsed)) {
				snprintf(err, err_sz, "bad target MAC");
				return false;
			}
			mac_copy(mac, parsed);
			if (!lookup_node_tag(mac, tag, tag_sz)) {
				copy_tag(tag, tag_sz, "node");
			}
		}
	}

	if (mac_eq(mac, s_local_mac)) {
		snprintf(err, err_sz, "target is local node0");
		return false;
	}

	if (!lookup_node_tag(mac, tag, tag_sz)) {
		snprintf(err, err_sz, "target node is unknown");
		return false;
	}

	return true;
}

static uint32_t remote_ota_next_op_id(void)
{
	static uint32_t op_id = 0;
	if (op_id == 0) {
		op_id = esp_random();
		if (op_id == 0) {
			op_id = 1;
		}
	}
	op_id++;
	if (op_id == 0) {
		op_id = 1;
	}
	return op_id;
}

static bool remote_ota_mode_from_req(httpd_req_t *req, char *err, size_t err_sz)
{
	char q[96] = {0};
	if (!req || httpd_req_get_url_query_str(req, q, sizeof(q)) != ESP_OK) {
		return true;
	}
	char v[12] = {0};
	if (httpd_query_key_value(q, "mode", v, sizeof(v)) != ESP_OK || v[0] == '\0') {
		return true;
	}
	if (strcmp(v, "auto") == 0) {
		return true;
	}
	if (strcmp(v, "v2") == 0) {
		return true;
	}
	snprintf(err, err_sz, "bad OTA mode");
	return false;
}

static uint32_t node_table_capabilities_for_mac(const uint8_t mac[6])
{
	uint32_t caps = 0;
	if (!mac) {
		return 0;
	}

	portENTER_CRITICAL(&s_nodes_lock);
		for (uint32_t i = 0; i < s_nodes_count; i++) {
			if (mac_eq(s_nodes[i].mac, mac)) {
				caps = s_nodes[i].capabilities;
				break;
			}
		}
	portEXIT_CRITICAL(&s_nodes_lock);
	return caps;
}

static ota_link_t remote_ota_classify(const uint8_t mac[6], const mesh_v2_root_stats_t *st)
{
	if (!st->root_session_id && !st->node_session_id) return OTA_LINK_PENDING;
	uint32_t caps = st->capabilities | node_table_capabilities_for_mac(mac);
	if (!(caps & MESH_V2_CAP_OTA)) return OTA_LINK_UNSUPPORTED;
	return st->reliable_ready && st->route_up ? OTA_LINK_READY : OTA_LINK_NOT_READY;
}

static ota_link_t remote_ota_link(const uint8_t mac[6], unsigned attempts)
{
	/* A busy reliable lock returns shallow stats with no session IDs.
	 * Yield between try-reads; never wait on the core mutex from httpd. */
	for (unsigned i = 0; i < attempts; ++i) {
		if (i) vTaskDelay(1);
		mesh_v2_root_stats_t st = {0};
		if (!mesh_v2_root_stats_for_mac(mac, &st)) continue;
		ota_link_t link = remote_ota_classify(mac, &st);
		if (link != OTA_LINK_PENDING) return link;
	}
	return OTA_LINK_PENDING;
}

static ota_link_t remote_ota_snapshot_link(const uint8_t mac[6])
{
	fleet_node_t node;
	if (fleet_snapshot_find(mac, &node)) {
		ota_link_t link = remote_ota_classify(mac, &node.stats);
		if (link != OTA_LINK_PENDING) return link;
	}
	if (remote_op_busy() || ota_v3_busy()) return OTA_LINK_PENDING;
	return remote_ota_link(mac, 5);
}

static void remote_ota_clear_wait(void)
{
	portENTER_CRITICAL(&s_remote_ota_lock);
	s_remote_ota_wait.waiting = false;
	portEXIT_CRITICAL(&s_remote_ota_lock);
}

static bool remote_ota_v2_wait_ready_for_retry(const uint8_t mac[6])
{
	uint32_t start = ms_now();
	for (;;) {
		if (node_route_current(mac) && remote_ota_link(mac, 1) == OTA_LINK_READY) {
			return true;
		}
		if ((uint32_t)(ms_now() - start) >= REMOTE_OTA_V2_RESYNC_TIMEOUT_MS) {
			return false;
		}
		vTaskDelay(pdMS_TO_TICKS(REMOTE_OTA_V2_RESYNC_POLL_MS));
	}
}

#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
static void remote_ota_v2_debug_clear_faults(void)
{
	portENTER_CRITICAL(&s_remote_ota_lock);
	s_debug_ota_v2_route_loss_after_sends = 0;
	s_debug_ota_v2_send_count = 0;
	portEXIT_CRITICAL(&s_remote_ota_lock);
}

static void remote_ota_v2_debug_set_route_loss_after_sends(uint32_t after_sends)
{
	portENTER_CRITICAL(&s_remote_ota_lock);
	s_debug_ota_v2_route_loss_after_sends = after_sends;
	s_debug_ota_v2_send_count = 0;
	portEXIT_CRITICAL(&s_remote_ota_lock);
}

static bool remote_ota_v2_debug_should_force_route_loss(uint8_t op,
                                                        char *err,
                                                        size_t err_sz)
{
	uint32_t send_count = 0;
	bool force = false;

	portENTER_CRITICAL(&s_remote_ota_lock);
	if (s_debug_ota_v2_route_loss_after_sends > 0) {
		s_debug_ota_v2_send_count++;
		send_count = s_debug_ota_v2_send_count;
		if (send_count > s_debug_ota_v2_route_loss_after_sends) {
			force = true;
			s_debug_ota_v2_route_loss_after_sends = 0;
		}
	}
	portEXIT_CRITICAL(&s_remote_ota_lock);

	if (!force) {
		return false;
	}

	snprintf(err, err_sz, "debug route/session loss mid-upload");
	ESP_LOGW(TAG, "remote OTA v2 debug: forcing route/session loss op=%u send=%lu",
	         (unsigned)op, (unsigned long)send_count);
	return true;
}

static bool remote_ota_v2_debug_should_interrupt_upload(uint32_t written,
                                                        uint32_t threshold,
                                                        char *err,
                                                        size_t err_sz)
{
	if (threshold == 0 || written < threshold) {
		return false;
	}

	snprintf(err, err_sz, "OTA upload interrupted (debug after %lu bytes)",
	         (unsigned long)threshold);
	ESP_LOGW(TAG, "remote OTA v2 debug: interrupting browser upload at %lu/%lu bytes",
	         (unsigned long)written, (unsigned long)threshold);
	return true;
}
#endif

static bool parse_hex_bytes(const char *text, uint8_t *bytes, size_t length)
{
	if (!text || !bytes || strlen(text) != length * 2U) return false;
	for (size_t i = 0; i < length; ++i) {
		unsigned value = 0;
		if (!isxdigit((unsigned char)text[i * 2U]) ||
		    !isxdigit((unsigned char)text[i * 2U + 1U]) ||
		    sscanf(text + i * 2U, "%2x", &value) != 1)
			return false;
		bytes[i] = (uint8_t)value;
	}
	return true;
}

static void format_hex_bytes(const uint8_t *bytes, size_t length,
	char *text, size_t text_size)
{
	static const char digits[] = "0123456789abcdef";
	if (!text || text_size == 0U) return;
	if (!bytes || text_size < length * 2U + 1U) {
		text[0] = '\0';
		return;
	}
	for (size_t i = 0; i < length; ++i) {
		text[i * 2U] = digits[bytes[i] >> 4U];
		text[i * 2U + 1U] = digits[bytes[i] & 0x0fU];
	}
	text[length * 2U] = '\0';
}

static esp_err_t remote_ota_send_wait_v2(const uint8_t mac[6], const void *payload,
                                         size_t payload_len, uint8_t op,
                                         uint32_t op_id,
                                         mesh_v2_ota_status_payload_t *ack,
                                         char *err, size_t err_sz)
{
	if (!s_remote_ota_ack_sem) {
		snprintf(err, err_sz, "remote OTA ACK semaphore unavailable");
		return ESP_ERR_INVALID_STATE;
	}
	if (!mac || !payload || payload_len == 0 || op_id == 0) {
		snprintf(err, err_sz, "bad remote OTA v2 request");
		return ESP_ERR_INVALID_ARG;
	}

	uint32_t expected_offset = 0;
	if (op == MESH_V2_OTA_OP_DATA) {
		const mesh_v2_ota_data_payload_t *data = payload;
		if (payload_len < offsetof(mesh_v2_ota_data_payload_t, data))
			return ESP_ERR_INVALID_SIZE;
		expected_offset = data->c.offset + data->c.len;
	}
	esp_err_t last_err = ESP_ERR_TIMEOUT;

	for (uint32_t attempt = 1; attempt <= REMOTE_OTA_V2_SEND_RETRIES; attempt++) {
		while (xSemaphoreTake(s_remote_ota_ack_sem, 0) == pdTRUE) {
		}

		portENTER_CRITICAL(&s_remote_ota_lock);
		memset(&s_remote_ota_wait, 0, sizeof(s_remote_ota_wait));
		s_remote_ota_wait.waiting = true;
		mac_copy(s_remote_ota_wait.mac, mac);
		s_remote_ota_wait.op = op;
		s_remote_ota_wait.op_id = op_id;
		s_remote_ota_wait.expected_offset = expected_offset;
		portEXIT_CRITICAL(&s_remote_ota_lock);

#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
		if (remote_ota_v2_debug_should_force_route_loss(op, err, err_sz)) {
			remote_ota_clear_wait();
			return ESP_ERR_INVALID_STATE;
		}
#endif

		esp_err_t send_err = mesh_v2_root_send_ota_payload(mac, payload, payload_len);
		if (send_err != ESP_OK) {
			remote_ota_clear_wait();
			last_err = send_err;
			snprintf(err, err_sz, "mesh v2 send failed: %s", esp_err_to_name(send_err));
			if (send_err == ESP_ERR_INVALID_STATE ||
			    send_err == ESP_ERR_MESH_NO_ROUTE_FOUND ||
			    !node_route_current(mac)) {
				if (!remote_ota_v2_wait_ready_for_retry(mac)) {
					snprintf(err, err_sz, "mesh v2 route/session not ready after retry wait");
					break;
				}
			} else {
				vTaskDelay(pdMS_TO_TICKS(REMOTE_OTA_V2_RETRY_DELAY_MS));
			}
			continue;
		}

		if (xSemaphoreTake(s_remote_ota_ack_sem,
		                   pdMS_TO_TICKS(REMOTE_OTA_V2_ACK_TIMEOUT_MS)) == pdTRUE) {
			last_err = ESP_OK;
			break;
		}

		remote_ota_clear_wait();
		last_err = ESP_ERR_TIMEOUT;
		snprintf(err, err_sz, "remote OTA v2 ACK timeout op=%u id=%lu try=%lu/%u",
		         (unsigned)op, (unsigned long)op_id, (unsigned long)attempt,
		         (unsigned)REMOTE_OTA_V2_SEND_RETRIES);
		if (!remote_ota_v2_wait_ready_for_retry(mac)) {
			snprintf(err, err_sz, "remote OTA v2 ACK timeout and route/session did not recover");
			break;
		}
	}

	if (last_err != ESP_OK) {
		return last_err;
	}

	mesh_v2_ota_status_payload_t got;
	portENTER_CRITICAL(&s_remote_ota_lock);
	got = s_remote_ota_wait.ack_v2;
	portEXIT_CRITICAL(&s_remote_ota_lock);

	if (ack) {
		*ack = got;
	}

	if (got.c.status != MESH_V2_OTA_STATUS_OK) {
		char msg[MESH_OTA_STATUS_MSG_MAX + 1];
		copy_packet_text(msg, sizeof(msg), got.c.message, sizeof(got.c.message));
		snprintf(err, err_sz, "remote OTA v2 error: %s", msg[0] ? msg : "unknown");
		return ESP_FAIL;
	}

	return ESP_OK;
}

static esp_err_t remote_ota_send_abort_wait_v2(const uint8_t mac[6],
                                               uint32_t op_id,
                                               const char *reason,
                                               mesh_v2_ota_status_payload_t *ack,
                                               char *err, size_t err_sz)
{
	if (!mac || op_id == 0) {
		if (err && err_sz) {
			snprintf(err, err_sz, "bad remote OTA v2 abort request");
		}
		return ESP_ERR_INVALID_ARG;
	}
	mesh_v2_ota_abort_payload_t p;
	memset(&p, 0, sizeof(p));
	p.c.op = MESH_V2_OTA_OP_ABORT;
	p.c.op_id = op_id;
	if (reason) {
		strncpy(p.c.message, reason, sizeof(p.c.message) - 1);
		p.c.message[sizeof(p.c.message) - 1] = '\0';
	}
	return remote_ota_send_wait_v2(mac, &p, sizeof(p),
	                               MESH_V2_OTA_OP_ABORT, op_id,
	                               ack, err, err_sz);
}

static void remote_ota_send_abort_v2(const uint8_t mac[6], uint32_t op_id,
                                     const char *reason)
{
	char abort_err[64] = "";
	(void)remote_ota_send_abort_wait_v2(mac, op_id, reason, NULL,
	                                    abort_err, sizeof(abort_err));
}

static esp_err_t http_json_error(httpd_req_t *req, const char *status, const char *msg)
{
	char out[192];
	size_t pos = append_fmt(out, sizeof(out), 0, "{\"ok\":false,\"error\":");
	pos = append_json_string(out, sizeof(out), pos, msg ? msg : "error");
	pos = append_fmt(out, sizeof(out), pos, "}");

	httpd_resp_set_status(req, status ? status : "500 Internal Server Error");
	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, out, HTTPD_RESP_USE_STRLEN);
}

static esp_err_t http_json_ok(httpd_req_t *req, const char *msg)
{
	char out[192];
	size_t pos = append_fmt(out, sizeof(out), 0, "{\"ok\":true,\"message\":");
	pos = append_json_string(out, sizeof(out), pos, msg ? msg : "OK");
	pos = append_fmt(out, sizeof(out), pos, "}");

	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, out, HTTPD_RESP_USE_STRLEN);
}

static bool ota_check_pin(httpd_req_t *req)
{
	char pin[64] = {0};
	if (!ota_enabled()) {
		return false;
	}
	if (httpd_req_get_hdr_value_str(req, "X-OTA-PIN", pin, sizeof(pin)) != ESP_OK) {
		return false;
	}
	return strcmp(pin, CONFIG_NODE0_OTA_PIN) == 0;
}

bool log_http_server_admin_pin_valid(httpd_req_t *req)
{
	return ota_check_pin(req);
}

/* Only on an explicit authenticated request. A retained dump can predate
 * the current boot or firmware; never return memory, register data or logs. */
static esp_err_t http_admin_crash_summary(httpd_req_t *req)
{
#if CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH
	esp_err_t err = esp_core_dump_image_check();
	if (err == ESP_ERR_NOT_FOUND)
		return http_json_error(req, "404 Not Found", "no stored crash");
	if (err != ESP_OK)
		return http_json_error(req, "500 Internal Server Error", "crash integrity check failed");

	esp_core_dump_summary_t dump = {0};
	if (esp_core_dump_get_summary(&dump) != ESP_OK || !dump.exc_tcb)
		return http_json_error(req, "500 Internal Server Error", "crash summary unavailable");

	dump.exc_task[sizeof(dump.exc_task) - 1] = '\0';
	for (char *p = dump.exc_task; *p; ++p) {
		if ((unsigned char)*p > 126) *p = '?';
	}
	char *sha = (char *)dump.app_elf_sha256;
	sha[sizeof(dump.app_elf_sha256) - 1] = '\0';
	if (strspn(sha, "0123456789abcdefABCDEF") != strlen(sha)) sha[0] = '\0';
	char out[640];
	size_t pos = append_fmt(out, sizeof(out), 0, "{\"ok\":true,\"stored_elf_prefix\":");
	pos = append_json_string(out, sizeof(out), pos, sha);
	pos = append_fmt(out, sizeof(out), pos, ",\"running_elf_prefix\":");
	pos = append_json_string(out, sizeof(out), pos, esp_app_get_elf_sha256_str());
	pos = append_fmt(out, sizeof(out), pos, ",\"task\":");
	pos = append_json_string(out, sizeof(out), pos, dump.exc_task);
	pos = append_fmt(out, sizeof(out), pos,
	                 ",\"pc\":\"0x%08lx\",\"cause\":%lu,\"corrupted\":%s,\"backtrace\":[",
	                 (unsigned long)dump.exc_pc, (unsigned long)dump.ex_info.exc_cause,
	                 dump.exc_bt_info.corrupted ? "true" : "false");
	const esp_core_dump_bt_info_t *bt = &dump.exc_bt_info;
	for (size_t i = 0; i < bt->depth && i < sizeof(bt->bt) / sizeof(bt->bt[0]); ++i) {
		if (!esp_ptr_executable((const void *)(uintptr_t)bt->bt[i])) break;
		pos = append_fmt(out, sizeof(out), pos, "%s\"0x%08lx\"",
		                 i ? "," : "", (unsigned long)bt->bt[i]);
	}
	pos = append_fmt(out, sizeof(out), pos, "]}");
	if (pos >= sizeof(out) - 1)
		return http_json_error(req, "500 Internal Server Error", "crash summary too large");
	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, out, pos);
#else
	return http_json_error(req, "404 Not Found", "flash crash storage disabled");
#endif
}

static esp_err_t http_admin_check_post(httpd_req_t *req)
{
	if (!ota_enabled()) {
		return http_json_error(req, "403 Forbidden",
		                       "admin disabled: set CONFIG_NODE0_OTA_PIN");
	}

	if (!ota_check_pin(req)) {
		return http_json_error(req, "403 Forbidden", "bad OTA PIN");
	}

	char query[16];
	if (httpd_req_get_url_query_str(req, query, sizeof(query)) == ESP_OK &&
	    strcmp(query, "crash=1") == 0)
		return http_admin_crash_summary(req);
	return http_json_ok(req, "admin unlocked");
}

static const char *ota_v3_phase_name(keemash_fabric_v2_OtaPhase phase)
{
	switch (phase) {
	case keemash_fabric_v2_OtaPhase_OTA_PHASE_VALIDATING: return "validating";
	case keemash_fabric_v2_OtaPhase_OTA_PHASE_STAGING: return "staging";
	case keemash_fabric_v2_OtaPhase_OTA_PHASE_CACHED: return "cached";
	case keemash_fabric_v2_OtaPhase_OTA_PHASE_WAITING_ROUTE: return "waiting_route";
	case keemash_fabric_v2_OtaPhase_OTA_PHASE_TRANSFERRING: return "transferring";
	case keemash_fabric_v2_OtaPhase_OTA_PHASE_VERIFYING: return "verifying";
	case keemash_fabric_v2_OtaPhase_OTA_PHASE_REBOOTING: return "rebooting";
	case keemash_fabric_v2_OtaPhase_OTA_PHASE_BOOT_VALIDATING: return "boot_validating";
	case keemash_fabric_v2_OtaPhase_OTA_PHASE_COMPLETE: return "complete";
	case keemash_fabric_v2_OtaPhase_OTA_PHASE_ROLLED_BACK: return "rolled_back";
	case keemash_fabric_v2_OtaPhase_OTA_PHASE_OUTCOME_UNKNOWN: return "outcome_unknown";
	case keemash_fabric_v2_OtaPhase_OTA_PHASE_ABORTED: return "aborted";
	case keemash_fabric_v2_OtaPhase_OTA_PHASE_FAILED: return "failed";
	default: return "idle";
	}
}

static bool ota_v3_busy(void)
{
	ota_v3_service_status_t status;
	ota_v3_service_status(&status);
	return status.ready && status.active;
}

static bool ota_v3_read_u32_header(httpd_req_t *req, const char *name,
	uint32_t *value, bool required)
{
	char text[24] = {0};
	if (httpd_req_get_hdr_value_str(req, name, text, sizeof(text)) != ESP_OK)
		return !required;
	char *end = NULL;
	errno = 0;
	unsigned long parsed = strtoul(text, &end, 10);
	if (errno != 0 || !end || *end != '\0' || parsed > UINT32_MAX)
		return false;
	*value = (uint32_t)parsed;
	return true;
}

static bool ota_v3_artifact_from_query(httpd_req_t *req,
	uint8_t artifact_id[KEEMASH_OTA_V3_SHA256_LEN])
{
	char query[160] = {0};
	char hex[KEEMASH_OTA_V3_SHA256_LEN * 2U + 1U] = {0};
	return httpd_req_get_url_query_str(req, query, sizeof(query)) == ESP_OK &&
		httpd_query_key_value(query, "artifact", hex, sizeof(hex)) == ESP_OK &&
		parse_hex_bytes(hex, artifact_id, KEEMASH_OTA_V3_SHA256_LEN);
}

static esp_err_t http_ota_v3_status_get(httpd_req_t *req)
{
	ota_v3_service_status_t status;
	ota_v3_service_status(&status);
	char artifact[KEEMASH_OTA_V3_SHA256_LEN * 2U + 1U];
	char mac[13];
	format_hex_bytes(status.artifact_id, sizeof(status.artifact_id),
		artifact, sizeof(artifact));
	format_hex_bytes(status.target_mac, sizeof(status.target_mac), mac,
		sizeof(mac));
	char out[768];
	size_t pos = append_fmt(out, sizeof(out), 0,
		"{\"ready\":%s,\"active\":%s,\"phase\":",
		status.ready ? "true" : "false",
		status.active ? "true" : "false");
	pos = append_json_string(out, sizeof(out), pos,
		ota_v3_phase_name(status.phase));
	pos = append_fmt(out, sizeof(out), pos,
		",\"phase_id\":%u,\"status\":%lu,\"target_mac\":",
		(unsigned)status.phase, (unsigned long)status.status);
	pos = append_json_string(out, sizeof(out), pos, mac);
	pos = append_fmt(out, sizeof(out), pos, ",\"artifact\":");
	pos = append_json_string(out, sizeof(out), pos, artifact);
	pos = append_fmt(out, sizeof(out), pos,
		",\"operation_id\":\"%016llx%016llx\",\"project\":",
		(unsigned long long)status.operation_id.high,
		(unsigned long long)status.operation_id.low);
	pos = append_json_string(out, sizeof(out), pos, status.project_name);
	pos = append_fmt(out, sizeof(out), pos, ",\"version\":");
	pos = append_json_string(out, sizeof(out), pos, status.firmware_version);
	pos = append_fmt(out, sizeof(out), pos,
		",\"raw_offset\":%lu,\"raw_size\":%lu,"
		"\"encoded_offset\":%lu,\"encoded_size\":%lu,"
		"\"retries\":%lu,\"resumes\":%lu,\"message\":",
		(unsigned long)status.raw_offset, (unsigned long)status.raw_size,
		(unsigned long)status.encoded_offset,
		(unsigned long)status.encoded_size,
		(unsigned long)status.retries,
		(unsigned long)status.resume_count);
	pos = append_json_string(out, sizeof(out), pos, status.message);
	pos = append_fmt(out, sizeof(out), pos, "}");
	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, out, pos);
}

static esp_err_t http_ota_v3_vault_get(httpd_req_t *req)
{
	char *out = malloc(3072U);
	if (!out) return http_json_error(req, "500 Internal Server Error",
		"no memory for vault response");
	size_t pos = append_fmt(out, 3072U, 0, "{\"artifacts\":[");
	size_t count = 0U;
	for (size_t i = 0; i < OTA_V3_VAULT_MAX_ENTRIES; ++i) {
		ota_v3_vault_entry_t entry;
		keemash_ota_v3_signed_fields_t fields;
		esp_err_t err = ota_v3_service_vault_entry(i, &entry, &fields);
		if (err == ESP_ERR_NOT_FOUND) break;
		if (err != ESP_OK) continue;
		char artifact[KEEMASH_OTA_V3_SHA256_LEN * 2U + 1U];
		format_hex_bytes(entry.sha256, sizeof(entry.sha256), artifact,
			sizeof(artifact));
		if (count++) pos = append_fmt(out, 3072U, pos, ",");
		pos = append_fmt(out, 3072U, pos, "{\"artifact\":");
		pos = append_json_string(out, 3072U, pos, artifact);
		pos = append_fmt(out, 3072U, pos, ",\"project\":");
		pos = append_json_string(out, 3072U, pos, fields.project_name);
		pos = append_fmt(out, 3072U, pos, ",\"version\":");
		pos = append_json_string(out, 3072U, pos, fields.firmware_version);
		pos = append_fmt(out, 3072U, pos,
			",\"chip\":");
		pos = append_json_string(out, 3072U, pos, fields.chip_target);
		pos = append_fmt(out, 3072U, pos,
			",\"package_size\":%lu,\"raw_size\":%lu,"
			"\"encoded_size\":%lu}", (unsigned long)entry.size,
			(unsigned long)fields.raw_size,
			(unsigned long)fields.encoded_size);
	}
	pos = append_fmt(out, 3072U, pos, "],\"count\":%u}", (unsigned)count);
	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	esp_err_t err = httpd_resp_send(req, out, pos);
	free(out);
	return err;
}

static esp_err_t http_ota_v3_stage_post(httpd_req_t *req)
{
	if (!ota_check_pin(req))
		return http_json_error(req, "403 Forbidden", "bad OTA PIN");
	if (!s_ota_mutex || xSemaphoreTake(s_ota_mutex, 0) != pdTRUE)
		return http_json_error(req, "409 Conflict", "OTA already running");
	esp_err_t result = ESP_FAIL;
	char error[112] = "OTA v3 stage failed";
	uint8_t *buffer = NULL;
	bool abort_stage = false;
	do {
		if (ota_v3_busy()) {
			snprintf(error, sizeof(error), "OTA v3 deployment already running");
			break;
		}
		char artifact_hex[KEEMASH_OTA_V3_SHA256_LEN * 2U + 1U] = {0};
		uint8_t artifact_id[KEEMASH_OTA_V3_SHA256_LEN];
		if (httpd_req_get_hdr_value_str(req, "X-Artifact-SHA256",
			artifact_hex, sizeof(artifact_hex)) != ESP_OK ||
		    !parse_hex_bytes(artifact_hex, artifact_id, sizeof(artifact_id))) {
			snprintf(error, sizeof(error), "missing or invalid artifact SHA-256");
			break;
		}
		uint32_t upload_offset = 0U;
		uint32_t package_size = 0U;
		if (!ota_v3_read_u32_header(req, "X-Upload-Offset",
			&upload_offset, false) ||
		    !ota_v3_read_u32_header(req, "X-Artifact-Size",
			&package_size, upload_offset != 0U)) {
			snprintf(error, sizeof(error), "invalid OTA v3 size or offset header");
			break;
		}
		if (package_size == 0U) package_size = req->content_len;
		if (req->content_len == 0U || upload_offset > package_size ||
		    req->content_len != package_size - upload_offset) {
			snprintf(error, sizeof(error), "OTA v3 upload length mismatch");
			break;
		}
		uint32_t resume_offset = 0U;
		result = ota_v3_service_stage_begin(artifact_id, package_size,
			&resume_offset);
		if (result != ESP_OK) {
			snprintf(error, sizeof(error), "vault begin: %s",
				esp_err_to_name(result));
			break;
		}
		if (upload_offset != resume_offset) {
			snprintf(error, sizeof(error), "resume offset is %lu",
				(unsigned long)resume_offset);
			result = ESP_ERR_INVALID_ARG;
			break;
		}
		buffer = malloc(OTA_V3_VAULT_MAX_CHUNK);
		if (!buffer) {
			result = ESP_ERR_NO_MEM;
			snprintf(error, sizeof(error), "no memory for OTA v3 upload");
			break;
		}
		uint32_t offset = upload_offset;
		while (offset < package_size) {
			size_t wanted = package_size - offset;
			if (wanted > OTA_V3_VAULT_MAX_CHUNK)
				wanted = OTA_V3_VAULT_MAX_CHUNK;
			int received = ota_recv_retry(req, buffer, wanted);
			if (received <= 0) {
				result = ESP_ERR_TIMEOUT;
				snprintf(error, sizeof(error),
					"upload interrupted; resume from committed checkpoint");
				break;
			}
			result = ota_v3_service_stage_write(offset, buffer,
				(size_t)received);
			if (result != ESP_OK) {
				abort_stage = true;
				snprintf(error, sizeof(error), "vault write: %s",
					esp_err_to_name(result));
				break;
			}
			offset += (uint32_t)received;
		}
		if (offset != package_size) break;
		keemash_ota_v3_signed_fields_t fields = {0};
		result = ota_v3_service_stage_finish(&fields);
		if (result != ESP_OK) {
			abort_stage = true;
			snprintf(error, sizeof(error), "artifact verification: %s",
				esp_err_to_name(result));
			break;
		}
		char out[384];
		size_t pos = append_fmt(out, sizeof(out), 0,
			"{\"ok\":true,\"artifact\":");
		pos = append_json_string(out, sizeof(out), pos, artifact_hex);
		pos = append_fmt(out, sizeof(out), pos, ",\"project\":");
		pos = append_json_string(out, sizeof(out), pos, fields.project_name);
		pos = append_fmt(out, sizeof(out), pos, ",\"version\":");
		pos = append_json_string(out, sizeof(out), pos, fields.firmware_version);
		pos = append_fmt(out, sizeof(out), pos,
			",\"chip\":");
		pos = append_json_string(out, sizeof(out), pos, fields.chip_target);
		pos = append_fmt(out, sizeof(out), pos,
			",\"raw_size\":%lu,\"encoded_size\":%lu}",
			(unsigned long)fields.raw_size,
			(unsigned long)fields.encoded_size);
		free(buffer);
		xSemaphoreGive(s_ota_mutex);
		httpd_resp_set_type(req, "application/json");
		httpd_resp_set_hdr(req, "Cache-Control", "no-store");
		return httpd_resp_send(req, out, pos);
	} while (0);
	if (abort_stage) (void)ota_v3_service_stage_abort();
	free(buffer);
	xSemaphoreGive(s_ota_mutex);
	return http_json_error(req,
		result == ESP_ERR_TIMEOUT ? "408 Request Timeout" : "400 Bad Request",
		error);
}

static esp_err_t http_ota_v3_deploy_post(httpd_req_t *req)
{
	if (!ota_check_pin(req))
		return http_json_error(req, "403 Forbidden", "bad OTA PIN");
	char query[160] = {0};
	char target_hex[32] = {0};
	if (httpd_req_get_url_query_str(req, query, sizeof(query)) != ESP_OK ||
	    httpd_query_key_value(query, "mac", target_hex,
		    sizeof(target_hex)) != ESP_OK ||
	    strlen(target_hex) != 12U)
		return http_json_error(req, "400 Bad Request",
			"explicit target MAC required");
	uint8_t target_mac[6];
	char target_tag[16];
	char error[96] = {0};
	if (!remote_ota_target_from_req(req, target_mac, target_tag,
		sizeof(target_tag), error, sizeof(error)))
		return http_json_error(req, "400 Bad Request", error);
	uint8_t artifact_id[KEEMASH_OTA_V3_SHA256_LEN];
	if (!ota_v3_artifact_from_query(req, artifact_id))
		return http_json_error(req, "400 Bad Request", "bad artifact id");
	if (!node_route_current(target_mac))
		return http_json_error(req, "409 Conflict", "target route not ready");
	if (!mesh_v2_root_peer_lossless(target_mac, MESH_V2_CAP_OTA_V3))
		return http_json_error(req, "409 Conflict", "target OTA v3 not ready");
	keemash_ota_v3_signed_fields_t fields = {0};
	esp_err_t result = ota_v3_service_artifact_info(artifact_id, &fields);
	if (result != ESP_OK)
		return http_json_error(req, "404 Not Found", "artifact not cached");
	if (strcmp(fields.project_name, target_tag) != 0)
		return http_json_error(req, "409 Conflict",
			"artifact project does not match target");
	if (!s_ota_mutex || xSemaphoreTake(s_ota_mutex, 0) != pdTRUE)
		return http_json_error(req, "409 Conflict", "OTA already running");
	result = ota_v3_service_deploy(target_mac, target_tag, artifact_id);
	xSemaphoreGive(s_ota_mutex);
	if (result != ESP_OK)
		return http_json_error(req, "409 Conflict", esp_err_to_name(result));
	return http_json_ok(req, "OTA v3 deployment queued");
}

static esp_err_t http_ota_v3_cancel_post(httpd_req_t *req)
{
	if (!ota_check_pin(req))
		return http_json_error(req, "403 Forbidden", "bad OTA PIN");
	char query[160] = {0};
	char operation_hex[33] = {0};
	if (httpd_req_get_url_query_str(req, query, sizeof(query)) == ESP_OK &&
	    httpd_query_key_value(query, "operation", operation_hex,
		    sizeof(operation_hex)) == ESP_OK) {
		uint8_t operation_id[16];
		uint8_t artifact_id[KEEMASH_OTA_V3_SHA256_LEN];
		uint8_t target_mac[6];
		char target_tag[16];
		char error[96] = {0};
		if (!parse_hex_bytes(operation_hex, operation_id,
				 sizeof(operation_id)) ||
		    !ota_v3_artifact_from_query(req, artifact_id) ||
		    !remote_ota_target_from_req(req, target_mac, target_tag,
				 sizeof(target_tag), error, sizeof(error)))
			return http_json_error(req, "400 Bad Request",
				"invalid abort target or operation");
		if (!node_route_current(target_mac) ||
		    !mesh_v2_root_peer_lossless(target_mac,
			MESH_V2_CAP_OTA_V3))
			return http_json_error(req, "409 Conflict",
				"target OTA v3 route not ready");
		esp_err_t err = ota_v3_service_abort_operation(target_mac,
			artifact_id, operation_id);
		return err == ESP_OK ?
			http_json_ok(req, "OTA v3 abort queued") :
			http_json_error(req, "409 Conflict", esp_err_to_name(err));
	}
	esp_err_t err = ota_v3_service_cancel("cancelled by admin");
	return err == ESP_OK ? http_json_ok(req, "OTA v3 cancel requested") :
		http_json_error(req, "409 Conflict", esp_err_to_name(err));
}

static esp_err_t wait_peer_command_result(const uint8_t peer[6], uint32_t command_id,
					  mesh_v2_command_result_t *result,
					  uint32_t timeout_ms)
{
	uint32_t start = ms_now();
	for (;;) {
		if (mesh_v2_root_command_result_for_peer(peer, command_id, result) &&
		    result && result->seen)
			return ESP_OK;
		if ((uint32_t)(ms_now() - start) >= timeout_ms)
			return ESP_ERR_TIMEOUT;
		vTaskDelay(pdMS_TO_TICKS(20));
	}
}

#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
static bool parse_status_exec_count(const char *text, uint32_t *out)
{
	const char *p = text ? strstr(text, "exec=") : NULL;
	if (!p || !out) return false;
	p += 5;
	if (!isdigit((unsigned char)*p)) return false;
	*out = (uint32_t)strtoul(p, NULL, 10);
	return true;
}

static esp_err_t wait_command_result(const uint8_t peer[6], uint32_t command_id,
                                     mesh_v2_command_result_t *result,
                                     uint32_t timeout_ms,
                                     uint32_t *latency_ms)
{
	uint32_t start = ms_now();
	for (;;) {
		if (mesh_v2_root_command_result_for_peer(peer, command_id, result) &&
		    result && result->seen) {
			if (latency_ms) *latency_ms = (uint32_t)(ms_now() - start);
			return ESP_OK;
		}
		if ((uint32_t)(ms_now() - start) >= timeout_ms) {
			if (latency_ms) *latency_ms = (uint32_t)(ms_now() - start);
			return ESP_ERR_TIMEOUT;
		}
		vTaskDelay(pdMS_TO_TICKS(20));
	}
}

static uint32_t next_debug_command_id(void)
{
	static uint32_t s_id = 0xC3300000UL;
	s_id++;
	if (s_id == 0) s_id = 0xC3300000UL;
	return s_id;
}

static esp_err_t http_lossless_debug_post(httpd_req_t *req)
{
	if (!ota_enabled()) {
		return http_json_error(req, "403 Forbidden",
		                       "debug disabled: set CONFIG_NODE0_OTA_PIN");
	}
	if (!ota_check_pin(req)) {
		return http_json_error(req, "403 Forbidden", "bad OTA PIN");
	}

	char q[128] = {0};
	char case_name[32] = "core";
	uint8_t mac[6] = {0};
	bool have_mac = false;
	selection_snapshot(mac, NULL, 0);
	if (!mac_eq(mac, s_local_mac)) {
		have_mac = true;
	}
	if (httpd_req_get_url_query_str(req, q, sizeof(q)) == ESP_OK) {
		char v[64] = {0};
		if (httpd_query_key_value(q, "case", v, sizeof(v)) == ESP_OK && v[0]) {
			strncpy(case_name, v, sizeof(case_name) - 1);
			case_name[sizeof(case_name) - 1] = '\0';
		}
		if (httpd_query_key_value(q, "mac", v, sizeof(v)) == ESP_OK) {
			uint8_t parsed[6];
			if (!parse_mac_hex(v, parsed)) {
				return http_json_error(req, "400 Bad Request", "bad mac");
			}
			mac_copy(mac, parsed);
			have_mac = true;
		}
	}
	if (!have_mac) {
		have_mac = mesh_v2_root_find_ready_by_tag("choinka", mac);
	}

	keemash_rel_debug_result_t core = {0};
	bool run_core = strcmp(case_name, "core") == 0 || strcmp(case_name, "all") == 0 ||
	                strcmp(case_name, "seq_wrap") == 0 ||
	                strcmp(case_name, "session_reset") == 0 ||
	                strcmp(case_name, "fragment_timeout") == 0 ||
	                strcmp(case_name, "retry_exhausted") == 0 ||
	                strcmp(case_name, "log_stress") == 0 ||
	                strcmp(case_name, "parallel") == 0 ||
	                strcmp(case_name, "parallel_channels") == 0 ||
	                strcmp(case_name, "final_data") == 0 ||
	                strcmp(case_name, "lost_final_data") == 0 ||
	                strcmp(case_name, "final_ack") == 0 ||
	                strcmp(case_name, "lost_final_ack") == 0 ||
	                strcmp(case_name, "route_resume") == 0 ||
	                strcmp(case_name, "source_auth") == 0 ||
	                strcmp(case_name, "route_timeout") == 0 ||
	                strcmp(case_name, "time_latest") == 0;
	uint32_t mask = 0;
	if (strcmp(case_name, "seq_wrap") == 0) mask = KEEMASH_REL_DEBUG_CASE_SEQ_WRAP;
	else if (strcmp(case_name, "session_reset") == 0) mask = KEEMASH_REL_DEBUG_CASE_SESSION_RESET;
	else if (strcmp(case_name, "fragment_timeout") == 0) mask = KEEMASH_REL_DEBUG_CASE_FRAGMENT_TIMEOUT;
	else if (strcmp(case_name, "retry_exhausted") == 0) mask = KEEMASH_REL_DEBUG_CASE_RETRY_EXHAUSTED;
	else if (strcmp(case_name, "log_stress") == 0) mask = KEEMASH_REL_DEBUG_CASE_LOG_STRESS;
	else if (strcmp(case_name, "parallel") == 0 ||
	         strcmp(case_name, "parallel_channels") == 0) {
		mask = KEEMASH_REL_DEBUG_CASE_PARALLEL_CHANNELS;
	}
	else if (strcmp(case_name, "final_data") == 0 ||
	         strcmp(case_name, "lost_final_data") == 0) {
		mask = KEEMASH_REL_DEBUG_CASE_FINAL_DATA;
	}
	else if (strcmp(case_name, "final_ack") == 0 ||
	         strcmp(case_name, "lost_final_ack") == 0) {
		mask = KEEMASH_REL_DEBUG_CASE_FINAL_ACK;
	}
	else if (strcmp(case_name, "route_resume") == 0) mask = KEEMASH_REL_DEBUG_CASE_ROUTE_RESUME;
	else if (strcmp(case_name, "source_auth") == 0) mask = KEEMASH_REL_DEBUG_CASE_SOURCE_AUTH;
	else if (strcmp(case_name, "route_timeout") == 0) mask = KEEMASH_REL_DEBUG_CASE_ROUTE_TIMEOUT;
	else if (strcmp(case_name, "time_latest") == 0) mask = KEEMASH_REL_DEBUG_CASE_TIME_LATEST;
	else mask = KEEMASH_REL_DEBUG_CASE_ALL;

	if (run_core) {
		esp_err_t err = keemash_rel_debug_run_selftest(mask, &core);
		if (err != ESP_OK) {
			return http_json_error(req, "500 Internal Server Error",
			                       esp_err_to_name(err));
		}
	}

	bool run_dedupe = strcmp(case_name, "dedupe") == 0 || strcmp(case_name, "all") == 0;
	bool dedupe_pass = false;
	mesh_v2_command_result_t result = {0};
	uint32_t command_id = 0;
	esp_err_t dedupe_err = ESP_OK;
	if (run_dedupe) {
		if (!have_mac || mac_eq(mac, s_local_mac)) {
			dedupe_err = ESP_ERR_INVALID_STATE;
		} else {
			command_id = ms_now() | 0xD0000000UL;
			dedupe_err = mesh_v2_root_send_command(mac, command_id, "@dbg:dedupe");
			if (dedupe_err == ESP_OK) {
				dedupe_err = mesh_v2_root_send_command(mac, command_id, "@dbg:dedupe");
			}
			for (uint8_t i = 0; dedupe_err == ESP_OK && i < 50; i++) {
				vTaskDelay(pdMS_TO_TICKS(100));
				if (mesh_v2_root_command_result_for_peer(mac, command_id, &result) &&
				    result.seen_count >= 2) {
					break;
				}
			}
			dedupe_pass = result.seen && result.seen_count >= 2 &&
			              !result.text_changed &&
			              strstr(result.text, "debug action count=") != NULL;
			if (!dedupe_pass && dedupe_err == ESP_OK) dedupe_err = ESP_ERR_TIMEOUT;
		}
	}

	bool run_status = strcmp(case_name, "choinka_status") == 0 ||
	                  strcmp(case_name, "status") == 0 ||
	                  strcmp(case_name, "real_command") == 0 ||
	                  strcmp(case_name, "control_stress") == 0;
	uint32_t status_count = run_status ? query_u32_value(q, "count") : 0;
	if (run_status && status_count == 0) {
		status_count = strcmp(case_name, "control_stress") == 0 ? 1000 : 1;
	}
	if (status_count > 1000) status_count = 1000;

	esp_err_t status_err = ESP_OK;
	bool status_pass = !run_status;
	bool status_duplicate_pass = false;
	uint32_t status_sent = 0;
	uint32_t status_ok = 0;
	uint32_t status_timeout = 0;
	uint32_t status_unsupported = 0;
	uint32_t status_mismatch = 0;
	uint32_t status_max_latency_ms = 0;
	uint32_t status_first_exec = 0;
	uint32_t status_last_exec = 0;
	char status_first_text[MESH_V2_CONTROL_TEXT_MAX + 1] = "";
	char status_last_text[MESH_V2_CONTROL_TEXT_MAX + 1] = "";
	mesh_v2_root_stats_t status_stats = {0};
	bool status_has_stats = false;

	if (run_status) {
		if (!have_mac || mac_eq(mac, s_local_mac)) {
			status_err = ESP_ERR_INVALID_STATE;
		} else if (!node_route_current(mac) || !mesh_v2_root_tunnel_ready_for_mac(mac)) {
			status_err = ESP_ERR_MESH_NO_ROUTE_FOUND;
		} else {
			uint32_t dup_id = next_debug_command_id();
			mesh_v2_command_result_t dup_result = {0};
			uint32_t dup_latency = 0;
			status_err = mesh_v2_root_send_command(mac, dup_id, "choinka.status");
			if (status_err == ESP_OK) {
				status_err = wait_command_result(mac, dup_id, &dup_result, 2000, &dup_latency);
			}
			if (status_err == ESP_OK) {
				status_err = mesh_v2_root_send_command(mac, dup_id, "choinka.status");
			}
			uint32_t dup_wait_start = ms_now();
			while (status_err == ESP_OK) {
				if (mesh_v2_root_command_result_for_peer(mac, dup_id, &dup_result) &&
				    dup_result.seen_count >= 2) {
					break;
				}
				if ((uint32_t)(ms_now() - dup_wait_start) >= 2000) {
					status_err = ESP_ERR_TIMEOUT;
					break;
				}
				vTaskDelay(pdMS_TO_TICKS(20));
			}
			uint32_t dup_exec = 0;
			status_duplicate_pass = status_err == ESP_OK &&
			                        dup_result.status == MESH_V2_CONTROL_STATUS_OK &&
			                        dup_result.seen_count >= 2 &&
			                        !dup_result.text_changed &&
			                        parse_status_exec_count(dup_result.text, &dup_exec);
			if (!status_duplicate_pass && status_err == ESP_OK) {
				status_err = ESP_FAIL;
			}
			if (status_err == ESP_OK) {
				uint32_t expected_exec = dup_exec + 1;
				for (uint32_t i = 0; i < status_count; i++) {
					uint32_t id = next_debug_command_id();
					mesh_v2_command_result_t got = {0};
					uint32_t latency = 0;
					esp_err_t err = mesh_v2_root_send_command(mac, id, "choinka.status");
					if (err != ESP_OK) {
						status_err = err;
						break;
					}
					status_sent++;
				err = wait_command_result(mac, id, &got, 2000, &latency);
					if (latency > status_max_latency_ms) {
						status_max_latency_ms = latency;
					}
					if (err == ESP_ERR_TIMEOUT) {
						status_timeout++;
						status_err = err;
						break;
					}
					if (err != ESP_OK) {
						status_err = err;
						break;
					}
					if (got.status == MESH_V2_CONTROL_STATUS_UNSUPPORTED) {
						status_unsupported++;
						status_err = ESP_ERR_NOT_SUPPORTED;
						break;
					}
					uint32_t exec = 0;
					if (got.status != MESH_V2_CONTROL_STATUS_OK ||
					    !parse_status_exec_count(got.text, &exec) ||
					    exec != expected_exec) {
						status_mismatch++;
						status_err = ESP_FAIL;
						break;
					}
					if (status_ok == 0) {
						status_first_exec = exec;
						strncpy(status_first_text, got.text, sizeof(status_first_text) - 1);
						status_first_text[sizeof(status_first_text) - 1] = '\0';
					}
					status_last_exec = exec;
					strncpy(status_last_text, got.text, sizeof(status_last_text) - 1);
					status_last_text[sizeof(status_last_text) - 1] = '\0';
					status_ok++;
					expected_exec++;
				}
			}
			status_has_stats = mesh_v2_root_stats_for_mac(mac, &status_stats);
			status_pass = status_err == ESP_OK &&
			              status_duplicate_pass &&
			              status_sent == status_count &&
			              status_ok == status_count &&
			              status_timeout == 0 &&
			              status_unsupported == 0 &&
			              status_mismatch == 0 &&
			              status_has_stats &&
			              status_stats.lost_count == 0 &&
			              status_stats.overflow_count == 0 &&
			              status_stats.tx_unacked == 0 &&
			              status_stats.reorder_depth == 0;
		}
	}

	char mac_hex[13] = "";
	if (have_mac) mac_to_hex(mac, mac_hex);
	bool overall_pass = (!run_core || core.pass) &&
	                    (!run_dedupe || dedupe_pass) &&
	                    (!run_status || status_pass);
	char out[3072];
	size_t pos = append_fmt(out, sizeof(out), 0,
		"{\"ok\":%s,\"pass\":%s,\"case\":",
		overall_pass ? "true" : "false",
		overall_pass ? "true" : "false");
	pos = append_json_string(out, sizeof(out), pos, case_name);
	pos = append_fmt(out, sizeof(out), pos,
		",\"core_run\":%s,\"core_pass\":%s,"
		"\"cases_run\":%lu,\"cases_passed\":%lu,\"failed_mask\":%lu,"
		"\"lost_count\":%lu,\"overflow_count\":%lu,"
		"\"replay_count\":%lu,\"retry_count\":%lu,"
		"\"delivered_control\":%lu,\"delivered_log\":%lu,"
		"\"delivered_task\":%lu,\"delivered_memory\":%lu,"
		"\"stress_frames\":%lu,\"session_reset_root_passes\":%lu,"
		"\"session_reset_node_passes\":%lu,"
		"\"final_data_passes\":%lu,\"final_ack_passes\":%lu,"
		"\"control_starvation_max_lag\":%lu,\"max_tx_unacked\":%lu,"
		"\"max_reorder_depth\":%lu,\"message\":",
		run_core ? "true" : "false",
		(!run_core || core.pass) ? "true" : "false",
		(unsigned long)core.cases_run,
		(unsigned long)core.cases_passed,
		(unsigned long)core.failed_mask,
		(unsigned long)core.lost_count,
		(unsigned long)core.overflow_count,
		(unsigned long)core.replay_count,
		(unsigned long)core.retry_count,
		(unsigned long)core.delivered_control,
		(unsigned long)core.delivered_log,
		(unsigned long)core.delivered_task,
		(unsigned long)core.delivered_memory,
		(unsigned long)core.stress_frames,
		(unsigned long)core.session_reset_root_passes,
		(unsigned long)core.session_reset_node_passes,
		(unsigned long)core.final_data_passes,
		(unsigned long)core.final_ack_passes,
		(unsigned long)core.control_starvation_max_lag,
		(unsigned long)core.max_tx_unacked,
		(unsigned long)core.max_reorder_depth);
	pos = append_json_string(out, sizeof(out), pos, run_core ? core.message : "not run");
	pos = append_fmt(out, sizeof(out), pos,
		",\"dedupe_run\":%s,\"dedupe_pass\":%s,\"dedupe_err\":%d,"
		"\"dedupe_target\":\"%s\",\"command_id\":%lu,"
		"\"result_seen\":%s,\"result_seen_count\":%lu,"
		"\"result_status\":%u,\"result_text_changed\":%s,\"result_text\":",
		run_dedupe ? "true" : "false",
		(!run_dedupe || dedupe_pass) ? "true" : "false",
		(int)dedupe_err,
		mac_hex,
		(unsigned long)command_id,
		result.seen ? "true" : "false",
		(unsigned long)result.seen_count,
		(unsigned)result.status, result.text_changed ? "true" : "false");
	pos = append_json_string(out, sizeof(out), pos, result.text);
	pos = append_fmt(out, sizeof(out), pos,
		",\"status_run\":%s,\"status_pass\":%s,\"status_duplicate_pass\":%s,"
		"\"status_err\":%d,\"status_count\":%lu,\"status_sent\":%lu,"
		"\"status_ok\":%lu,\"status_timeout\":%lu,"
		"\"status_unsupported\":%lu,\"status_mismatch\":%lu,"
		"\"status_max_latency_ms\":%lu,\"status_first_exec\":%lu,"
		"\"status_last_exec\":%lu,\"status_has_stats\":%s,"
		"\"status_lost\":%lu,\"status_overflow\":%lu,"
		"\"status_tx_unacked\":%lu,\"status_reorder_depth\":%lu,"
		"\"status_first_text\":",
		run_status ? "true" : "false",
		(!run_status || status_pass) ? "true" : "false",
		status_duplicate_pass ? "true" : "false",
		(int)status_err,
		(unsigned long)status_count,
		(unsigned long)status_sent,
		(unsigned long)status_ok,
		(unsigned long)status_timeout,
		(unsigned long)status_unsupported,
		(unsigned long)status_mismatch,
		(unsigned long)status_max_latency_ms,
		(unsigned long)status_first_exec,
		(unsigned long)status_last_exec,
		status_has_stats ? "true" : "false",
		(unsigned long)status_stats.lost_count,
		(unsigned long)status_stats.overflow_count,
		(unsigned long)status_stats.tx_unacked,
		(unsigned long)status_stats.reorder_depth);
	pos = append_json_string(out, sizeof(out), pos, status_first_text);
	pos = append_fmt(out, sizeof(out), pos, ",\"status_last_text\":");
	pos = append_json_string(out, sizeof(out), pos, status_last_text);
	pos = append_fmt(out, sizeof(out), pos, "}");

	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, out, HTTPD_RESP_USE_STRLEN);
}

static void ota_v2_debug_common(mesh_v2_ota_common_payload_t *c,
                                uint8_t op, uint32_t op_id,
                                uint32_t image_size, uint32_t offset,
                                uint32_t len, const char *project,
                                const char *version,
                                const uint8_t sha[MESH_V2_OTA_SHA256_LEN])
{
	if (!c) return;
	memset(c, 0, sizeof(*c));
	c->op = op;
	c->op_id = op_id;
	c->image_size = image_size;
	c->offset = offset;
	c->len = len;
	if (project) {
		strncpy(c->project_name, project, sizeof(c->project_name) - 1);
		c->project_name[sizeof(c->project_name) - 1] = '\0';
	}
	if (version) {
		strncpy(c->version, version, sizeof(c->version) - 1);
		c->version[sizeof(c->version) - 1] = '\0';
	}
	if (sha) {
		memcpy(c->sha256, sha, MESH_V2_OTA_SHA256_LEN);
	}
}

static bool ota_v2_debug_status_is_error(const mesh_v2_ota_status_payload_t *ack,
                                         const char *needle)
{
	if (!ack || ack->c.status != MESH_V2_OTA_STATUS_ERROR) {
		return false;
	}
	if (!needle || needle[0] == '\0') {
		return true;
	}
	char msg[MESH_OTA_STATUS_MSG_MAX + 1];
	copy_packet_text(msg, sizeof(msg), ack->c.message, sizeof(ack->c.message));
	return strstr(msg, needle) != NULL;
}

static esp_err_t http_ota_v2_debug_post(httpd_req_t *req)
{
	if (!ota_enabled()) {
		return http_json_error(req, "403 Forbidden",
		                       "debug disabled: set CONFIG_NODE0_OTA_PIN");
	}
	if (!ota_check_pin(req)) {
		return http_json_error(req, "403 Forbidden", "bad OTA PIN");
	}

	char case_name[32] = "wrong_project";
	char q[128] = {0};
	if (httpd_req_get_url_query_str(req, q, sizeof(q)) == ESP_OK) {
		char v[32] = {0};
		if (httpd_query_key_value(q, "case", v, sizeof(v)) == ESP_OK && v[0]) {
			strncpy(case_name, v, sizeof(case_name) - 1);
			case_name[sizeof(case_name) - 1] = '\0';
		}
	}

	uint8_t target_mac[6] = {0};
	char target_tag[16] = "node";
	char err_msg[96] = "OTA v2 debug failed";
	if (!remote_ota_target_from_req(req, target_mac, target_tag, sizeof(target_tag),
	                                err_msg, sizeof(err_msg))) {
		return http_json_error(req, "400 Bad Request", err_msg);
	}
	remote_ota_normalize_tag_for_mac(target_mac, target_tag, sizeof(target_tag));
	if (!node_route_current(target_mac)) {
		return http_json_error(req, "409 Conflict", "target route not ready");
	}
	if (remote_ota_link(target_mac, 16) != OTA_LINK_READY) {
		return http_json_error(req, "409 Conflict", "target OTA v2 not ready");
	}
	if (!s_ota_mutex) {
		return http_json_error(req, "500 Internal Server Error", "OTA mutex unavailable");
	}
	if (xSemaphoreTake(s_ota_mutex, 0) != pdTRUE) {
		return http_json_error(req, "409 Conflict", "OTA already running");
	}

	const char *version = "debug";
	uint32_t op_id = remote_ota_next_op_id();
	esp_err_t err = ESP_FAIL;
	bool pass = false;
	bool remote_started = false;
	mesh_v2_ota_status_payload_t ack = {0};
	mesh_v2_ota_status_payload_t ack2 = {0};
	mesh_v2_ota_status_payload_t ack3 = {0};
	mesh_v2_ota_status_payload_t ack4 = {0};
	uint8_t bad_sha[MESH_V2_OTA_SHA256_LEN];
	memset(bad_sha, 0xA5, sizeof(bad_sha));

	if (strcmp(case_name, "wrong_project") == 0) {
		mesh_v2_ota_prepare_payload_t prepare;
		ota_v2_debug_common(&prepare.c, MESH_V2_OTA_OP_PREPARE, op_id,
		                    4096, 0, REMOTE_OTA_V2_CHUNK_SIZE,
		                    "wrong_project", version, NULL);
		err = remote_ota_send_wait_v2(target_mac, &prepare, sizeof(prepare),
		                              MESH_V2_OTA_OP_PREPARE, op_id,
		                              &ack, err_msg, sizeof(err_msg));
		pass = err != ESP_OK && ota_v2_debug_status_is_error(&ack, "wrong project");
	} else if (strcmp(case_name, "oversized_prepare") == 0 ||
	           strcmp(case_name, "oversized") == 0) {
		mesh_v2_ota_prepare_payload_t prepare;
		ota_v2_debug_common(&prepare.c, MESH_V2_OTA_OP_PREPARE, op_id,
		                    UINT32_MAX, 0, REMOTE_OTA_V2_CHUNK_SIZE,
		                    target_tag, version, NULL);
		err = remote_ota_send_wait_v2(target_mac, &prepare, sizeof(prepare),
		                              MESH_V2_OTA_OP_PREPARE, op_id,
		                              &ack, err_msg, sizeof(err_msg));
		pass = err != ESP_OK && ota_v2_debug_status_is_error(&ack, "image too large");
	} else if (strcmp(case_name, "abort_after_prepare") == 0 ||
	           strcmp(case_name, "abort") == 0) {
		mesh_v2_ota_prepare_payload_t prepare;
		ota_v2_debug_common(&prepare.c, MESH_V2_OTA_OP_PREPARE, op_id,
		                    1, 0, 1, target_tag, version, NULL);
		err = remote_ota_send_wait_v2(target_mac, &prepare, sizeof(prepare),
		                              MESH_V2_OTA_OP_PREPARE, op_id,
		                              &ack, err_msg, sizeof(err_msg));
		if (err == ESP_OK) {
			remote_started = true;
			mesh_v2_ota_abort_payload_t abort_p;
			ota_v2_debug_common(&abort_p.c, MESH_V2_OTA_OP_ABORT, op_id,
			                    0, 0, 0, NULL, NULL, NULL);
			err = remote_ota_send_wait_v2(target_mac, &abort_p, sizeof(abort_p),
			                              MESH_V2_OTA_OP_ABORT, op_id,
			                              &ack2, err_msg, sizeof(err_msg));
			remote_started = false;
		}
		pass = err == ESP_OK && ack.c.status == MESH_V2_OTA_STATUS_OK &&
		       ack2.c.status == MESH_V2_OTA_STATUS_OK;
	} else if (strcmp(case_name, "duplicate_data") == 0 ||
	           strcmp(case_name, "duplicate_chunk") == 0) {
		const uint32_t image_size = 32;
		mesh_v2_ota_prepare_payload_t prepare;
		ota_v2_debug_common(&prepare.c, MESH_V2_OTA_OP_PREPARE, op_id,
		                    image_size, 0, image_size, target_tag, version, NULL);
		err = remote_ota_send_wait_v2(target_mac, &prepare, sizeof(prepare),
		                              MESH_V2_OTA_OP_PREPARE, op_id,
		                              &ack, err_msg, sizeof(err_msg));
		if (err == ESP_OK) {
			remote_started = true;
			mesh_v2_ota_data_payload_t *data_p =
				(mesh_v2_ota_data_payload_t *)calloc(1, sizeof(*data_p));
			if (!data_p) {
				err = ESP_ERR_NO_MEM;
				snprintf(err_msg, sizeof(err_msg), "no memory for debug OTA data");
			} else {
				ota_v2_debug_common(&data_p->c, MESH_V2_OTA_OP_DATA,
				                    op_id, image_size, 0, image_size,
				                    NULL, NULL, NULL);
				data_p->data[0] = ESP_IMAGE_HEADER_MAGIC;
				data_p->data[1] = 1;
				data_p->data[2] = 0;
				data_p->data[3] = 0;
				for (uint32_t i = 4; i < image_size; i++) {
					data_p->data[i] = (uint8_t)(0xC0U + i);
				}
				size_t data_len = offsetof(mesh_v2_ota_data_payload_t, data) +
				                  image_size;
				err = remote_ota_send_wait_v2(target_mac, data_p, data_len,
				                              MESH_V2_OTA_OP_DATA, op_id,
				                              &ack2, err_msg, sizeof(err_msg));
				if (err == ESP_OK) {
					err = remote_ota_send_wait_v2(target_mac, data_p, data_len,
					                              MESH_V2_OTA_OP_DATA, op_id,
					                              &ack3, err_msg, sizeof(err_msg));
				}
				free(data_p);
			}
		}
		if (remote_started) {
			esp_err_t abort_err = remote_ota_send_abort_wait_v2(
				target_mac, op_id, "debug duplicate cleanup",
				&ack4, err_msg, sizeof(err_msg));
			if (abort_err != ESP_OK) {
				err = abort_err;
			}
			remote_started = false;
		}
		char dup_msg[MESH_OTA_STATUS_MSG_MAX + 1];
		copy_packet_text(dup_msg, sizeof(dup_msg), ack3.c.message,
		                 sizeof(ack3.c.message));
		pass = err == ESP_OK &&
		       ack.c.status == MESH_V2_OTA_STATUS_OK &&
		       ack2.c.status == MESH_V2_OTA_STATUS_OK &&
		       ack2.c.offset == image_size &&
		       ack3.c.status == MESH_V2_OTA_STATUS_OK &&
		       ack3.c.offset == image_size &&
		       strstr(dup_msg, "duplicate chunk OK") != NULL &&
		       ack4.c.status == MESH_V2_OTA_STATUS_OK;
	} else if (strcmp(case_name, "invalid_image") == 0) {
		mesh_v2_ota_prepare_payload_t prepare;
		ota_v2_debug_common(&prepare.c, MESH_V2_OTA_OP_PREPARE, op_id,
		                    4, 0, 4, target_tag, version, NULL);
		err = remote_ota_send_wait_v2(target_mac, &prepare, sizeof(prepare),
		                              MESH_V2_OTA_OP_PREPARE, op_id,
		                              &ack, err_msg, sizeof(err_msg));
		if (err == ESP_OK) {
			remote_started = true;
			mesh_v2_ota_data_payload_t *data_p =
				(mesh_v2_ota_data_payload_t *)calloc(1, sizeof(*data_p));
			if (!data_p) {
				err = ESP_ERR_NO_MEM;
				snprintf(err_msg, sizeof(err_msg), "no memory for debug OTA data");
			} else {
				ota_v2_debug_common(&data_p->c, MESH_V2_OTA_OP_DATA,
				                    op_id, 4, 0, 4, NULL, NULL, NULL);
				data_p->data[0] = 0xDE;
				data_p->data[1] = 0xAD;
				data_p->data[2] = 0xBE;
				data_p->data[3] = 0xEF;
				size_t data_len = offsetof(mesh_v2_ota_data_payload_t, data) + 4;
				err = remote_ota_send_wait_v2(target_mac, data_p, data_len,
				                              MESH_V2_OTA_OP_DATA, op_id,
				                              &ack2, err_msg, sizeof(err_msg));
				free(data_p);
			}
		}
		if (err == ESP_OK) {
			mesh_v2_ota_commit_payload_t commit;
			ota_v2_debug_common(&commit.c, MESH_V2_OTA_OP_COMMIT, op_id,
			                    4, 4, 4, NULL, NULL, bad_sha);
			err = remote_ota_send_wait_v2(target_mac, &commit, sizeof(commit),
			                              MESH_V2_OTA_OP_COMMIT, op_id,
			                              &ack3, err_msg, sizeof(err_msg));
			remote_started = false;
		}
		pass = err != ESP_OK &&
		       ack.c.status == MESH_V2_OTA_STATUS_OK &&
		       ota_v2_debug_status_is_error(&ack2, "OTA write/hash");
	} else {
		xSemaphoreGive(s_ota_mutex);
		return http_json_error(req, "400 Bad Request", "bad OTA v2 debug case");
	}

	if (remote_started) {
		remote_ota_send_abort_v2(target_mac, op_id, "debug cleanup");
	}

	xSemaphoreGive(s_ota_mutex);

	char mac_hex[13] = "";
	mac_to_hex(target_mac, mac_hex);
	char msg1[MESH_OTA_STATUS_MSG_MAX + 1] = "";
	char msg2[MESH_OTA_STATUS_MSG_MAX + 1] = "";
	char msg3[MESH_OTA_STATUS_MSG_MAX + 1] = "";
	char msg4[MESH_OTA_STATUS_MSG_MAX + 1] = "";
	copy_packet_text(msg1, sizeof(msg1), ack.c.message, sizeof(ack.c.message));
	copy_packet_text(msg2, sizeof(msg2), ack2.c.message, sizeof(ack2.c.message));
	copy_packet_text(msg3, sizeof(msg3), ack3.c.message, sizeof(ack3.c.message));
	copy_packet_text(msg4, sizeof(msg4), ack4.c.message, sizeof(ack4.c.message));

	char out[960];
	size_t pos = append_fmt(out, sizeof(out), 0,
		"{\"ok\":%s,\"pass\":%s,\"case\":",
		pass ? "true" : "false", pass ? "true" : "false");
	pos = append_json_string(out, sizeof(out), pos, case_name);
	pos = append_fmt(out, sizeof(out), pos,
		",\"target\":\"%s\",\"tag\":", mac_hex);
	pos = append_json_string(out, sizeof(out), pos, target_tag);
	pos = append_fmt(out, sizeof(out), pos,
		",\"op_id\":%lu,\"err\":%d,\"err_name\":",
		(unsigned long)op_id, (int)err);
	pos = append_json_string(out, sizeof(out), pos, esp_err_to_name(err));
	pos = append_fmt(out, sizeof(out), pos,
		",\"prepare_status\":%u,\"prepare_message\":",
		(unsigned)ack.c.status);
	pos = append_json_string(out, sizeof(out), pos, msg1);
	pos = append_fmt(out, sizeof(out), pos,
		",\"data_or_abort_status\":%u,\"data_or_abort_message\":",
		(unsigned)ack2.c.status);
	pos = append_json_string(out, sizeof(out), pos, msg2);
	pos = append_fmt(out, sizeof(out), pos,
		",\"commit_status\":%u,\"commit_message\":",
		(unsigned)ack3.c.status);
	pos = append_json_string(out, sizeof(out), pos, msg3);
	pos = append_fmt(out, sizeof(out), pos,
		",\"abort_status\":%u,\"abort_message\":",
		(unsigned)ack4.c.status);
	pos = append_json_string(out, sizeof(out), pos, msg4);
	const char *debug_error = pass ? "" : err_msg;
	pos = append_fmt(out, sizeof(out), pos, ",\"error\":");
	pos = append_json_string(out, sizeof(out), pos, debug_error);
	pos = append_fmt(out, sizeof(out), pos, "}");

	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, out, HTTPD_RESP_USE_STRLEN);
}
#endif
static int ota_recv_retry(httpd_req_t *req, uint8_t *buf, size_t len)
{
	if (!req || !buf || len == 0) {
		return -1;
	}

	for (int tries = 0; tries < NODE0_OTA_RECV_TIMEOUT_RETRIES; tries++) {
		int r = httpd_req_recv(req, (char *)buf, len);
		if (r != HTTPD_SOCK_ERR_TIMEOUT) {
			return r;
		}
	}

	return HTTPD_SOCK_ERR_TIMEOUT;
}

static bool ota_validate_first_chunk(const uint8_t *data, size_t len,
                                     esp_app_desc_t *new_desc,
                                     const char *expected_project,
                                     char *err, size_t err_len)
{
	if (!data || !new_desc) {
		snprintf(err, err_len, "missing OTA data");
		return false;
	}

	if (len < sizeof(esp_image_header_t)) {
		snprintf(err, err_len, "image too small");
		return false;
	}

	const esp_image_header_t *image_header = (const esp_image_header_t *)data;
	if (image_header->magic != ESP_IMAGE_HEADER_MAGIC) {
		snprintf(err, err_len, "invalid ESP image magic");
		return false;
	}

	const size_t desc_off = sizeof(esp_image_header_t) + sizeof(esp_image_segment_header_t);
	if (len < desc_off + sizeof(esp_app_desc_t)) {
		snprintf(err, err_len, "image descriptor missing");
		return false;
	}

	memcpy(new_desc, data + desc_off, sizeof(*new_desc));
	if (new_desc->magic_word != ESP_APP_DESC_MAGIC_WORD) {
		snprintf(err, err_len, "invalid app descriptor");
		return false;
	}

	const esp_app_desc_t *running = esp_app_get_description();
	if (!expected_project || expected_project[0] == '\0') {
		expected_project = running ? running->project_name : "";
	}
	if (strncmp(new_desc->project_name, expected_project,
	            sizeof(new_desc->project_name)) != 0) {
		char got[33] = {0};
		char expected[33] = {0};
		memcpy(got, new_desc->project_name, sizeof(new_desc->project_name));
		strncpy(expected, expected_project[0] ? expected_project : "unknown",
		        sizeof(expected) - 1);
		snprintf(err, err_len, "wrong project: %s, expected %s", got, expected);
		return false;
	}

	return true;
}

static esp_err_t ota_sha256_start(mbedtls_md_context_t *ctx)
{
	if (!ctx) return ESP_ERR_INVALID_ARG;
	const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
	if (!info) return ESP_ERR_INVALID_ARG;
	mbedtls_md_init(ctx);
	int ret = mbedtls_md_setup(ctx, info, 0);
	if (ret == 0) {
		ret = mbedtls_md_starts(ctx);
	}
	if (ret != 0) {
		mbedtls_md_free(ctx);
		return ESP_FAIL;
	}
	return ESP_OK;
}

static esp_err_t ota_sha256_update(mbedtls_md_context_t *ctx,
                                   const uint8_t *data, size_t len)
{
	if (!ctx || !data || len == 0) return ESP_ERR_INVALID_ARG;
	return mbedtls_md_update(ctx, data, len) == 0 ? ESP_OK : ESP_FAIL;
}

static esp_err_t ota_sha256_finish(mbedtls_md_context_t *ctx,
                                   uint8_t out[MESH_V2_OTA_SHA256_LEN])
{
	if (!ctx || !out) return ESP_ERR_INVALID_ARG;
	int ret = mbedtls_md_finish(ctx, out);
	mbedtls_md_free(ctx);
	return ret == 0 ? ESP_OK : ESP_FAIL;
}

static void ota_restart_task(void *arg)
{
	(void)arg;
	vTaskDelay(pdMS_TO_TICKS(1200));
	esp_restart();
}

static esp_err_t http_reboot_post(httpd_req_t *req)
{
	if (!ota_enabled()) {
		return http_json_error(req, "403 Forbidden",
		                       "reboot disabled: set CONFIG_NODE0_OTA_PIN");
	}

	if (!ota_check_pin(req)) {
		return http_json_error(req, "403 Forbidden", "bad OTA PIN");
	}

	if (s_ota_mutex && xSemaphoreTake(s_ota_mutex, 0) != pdTRUE) {
		return http_json_error(req, "409 Conflict", "OTA already running");
	}
	if (s_ota_mutex) {
		xSemaphoreGive(s_ota_mutex);
	}

	ESP_LOGW(TAG, "manual reboot requested from web UI");
	BaseType_t task_ok = xTaskCreate(ota_restart_task, "web_reboot", 2048, NULL, 5, NULL);
	if (task_ok != pdPASS) {
		return http_json_error(req, "500 Internal Server Error",
		                       "failed to create reboot task");
	}

	return http_json_ok(req, "rebooting node0");
}

static esp_err_t http_reboot_remote_post(httpd_req_t *req)
{
	if (!ota_enabled()) {
		return http_json_error(req, "403 Forbidden",
		                       "reboot disabled: set CONFIG_NODE0_OTA_PIN");
	}
	if (!ota_check_pin(req)) {
		return http_json_error(req, "403 Forbidden", "bad OTA PIN");
	}
	if (remote_op_busy()) {
		return http_json_error(req, "409 Conflict",
		                       "remote OTA/reboot already running");
	}

	uint8_t target_mac[6] = {0};
	char target_tag[16] = "node";
	char err_msg[96] = "remote reboot failed";
	remote_op_t op;
	memset(&op, 0, sizeof(op));

	do {
		if (!remote_ota_target_from_req(req, target_mac, target_tag,
		                                sizeof(target_tag), err_msg,
		                                sizeof(err_msg))) {
			break;
		}
		remote_ota_normalize_tag_for_mac(target_mac, target_tag,
		                                 sizeof(target_tag));
		if (!remote_ota_supported_tag(target_tag)) {
			snprintf(err_msg, sizeof(err_msg),
			         "remote reboot unsupported for %s", target_tag);
			break;
		}
		if (!node_route_current(target_mac)) {
			snprintf(err_msg, sizeof(err_msg), "target route not ready");
			break;
		}
		if (!node_has_fresh_telemetry(target_mac, NODEINFO_STALE_MS)) {
			(void)remote_stream_rearm_for_mac(target_mac, true);
		}

		memcpy(op.mac, target_mac, 6);
		copy_tag(op.tag, sizeof(op.tag), target_tag);
		op.reboot = true;

		if (!remote_op_submit(&op)) {
			snprintf(err_msg, sizeof(err_msg), "remote op queue busy");
			break;
		}
		ESP_LOGI(TAG, "remote reboot queued for " MACSTR " (%s)",
		         MAC2STR(target_mac), target_tag);
		return http_json_ok(req, "remote reboot queued");
	} while (0);

	ESP_LOGW(TAG, "remote reboot failed: %s", err_msg);
	return http_json_error(req, "400 Bad Request", err_msg);
}

static esp_err_t http_ota_status_get(httpd_req_t *req)
{
	enum { OTA_STATUS_JSON_MAX = 1024 };
	char out[OTA_STATUS_JSON_MAX];
	node0_ota_status_t status;

	portENTER_CRITICAL(&s_ota_state_lock);
	status = s_ota_status;
	portEXIT_CRITICAL(&s_ota_state_lock);

	const esp_partition_t *running = esp_ota_get_running_partition();
	const esp_partition_t *update = esp_ota_get_next_update_partition(NULL);
	const esp_app_desc_t *app = esp_app_get_description();

	esp_ota_img_states_t img_state = ESP_OTA_IMG_UNDEFINED;
	bool img_state_valid = running &&
		esp_ota_get_state_partition(running, &img_state) == ESP_OK;

	size_t pos = 0;
	pos = append_fmt(out, sizeof(out), pos,
	                 "{\"enabled\":%s,\"busy\":%s,\"state\":\"%s\","
	                 "\"written_bytes\":%lu,\"total_bytes\":%lu,"
	                 "\"running_label\":",
	                 ota_enabled() ? "true" : "false",
	                 status.state == NODE0_OTA_UPDATING ? "true" : "false",
	                 ota_state_name(status.state),
	                 (unsigned long)status.written_bytes,
	                 (unsigned long)status.total_bytes);
	pos = append_json_string(out, sizeof(out), pos, running ? running->label : "");
	pos = append_fmt(out, sizeof(out), pos,
	                 ",\"running_address\":%lu,\"running_size\":%lu,"
	                 "\"update_label\":",
	                 (unsigned long)(running ? running->address : 0),
	                 (unsigned long)(running ? running->size : 0));
	pos = append_json_string(out, sizeof(out), pos, update ? update->label : "");
	pos = append_fmt(out, sizeof(out), pos,
	                 ",\"update_size\":%lu,\"rollback_state\":",
	                 (unsigned long)(update ? update->size : 0));
	pos = append_json_string(out, sizeof(out), pos,
	                         img_state_valid ? ota_img_state_name(img_state) : "unknown");
	pos = append_fmt(out, sizeof(out), pos, ",\"project_name\":");
	pos = append_json_string(out, sizeof(out), pos, app ? app->project_name : "");
	pos = append_fmt(out, sizeof(out), pos, ",\"version\":");
	pos = append_json_string(out, sizeof(out), pos, app ? app->version : "");
	pos = append_fmt(out, sizeof(out), pos, ",\"last_result\":");
	pos = append_json_string(out, sizeof(out), pos, status.last_result);
	pos = append_fmt(out, sizeof(out), pos, ",\"last_error\":");
	pos = append_json_string(out, sizeof(out), pos, status.last_error);
	pos = append_fmt(out, sizeof(out), pos, "}");

	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, out, HTTPD_RESP_USE_STRLEN);
}

static esp_err_t http_ota_post(httpd_req_t *req)
{
	if (!ota_enabled()) {
		ota_status_finish(NODE0_OTA_FAILED, "OTA disabled: set CONFIG_NODE0_OTA_PIN");
		return http_json_error(req, "403 Forbidden", "OTA disabled: set CONFIG_NODE0_OTA_PIN");
	}

	if (!ota_check_pin(req)) {
		ota_status_finish(NODE0_OTA_FAILED, "bad OTA PIN");
		return http_json_error(req, "403 Forbidden", "bad OTA PIN");
	}

	if (!s_ota_mutex) {
		return http_json_error(req, "500 Internal Server Error", "OTA mutex unavailable");
	}
	if (xSemaphoreTake(s_ota_mutex, 0) != pdTRUE) {
		return http_json_error(req, "409 Conflict", "OTA already running");
	}
	if (ota_v3_busy()) {
		xSemaphoreGive(s_ota_mutex);
		return http_json_error(req, "409 Conflict",
			"OTA v3 deployment already running");
	}

	esp_ota_handle_t ota_handle = 0;
	const esp_partition_t *update_partition = NULL;
	uint8_t *buf = NULL;
	bool ota_started = false;
	esp_err_t result = ESP_FAIL;
	char err_msg[96] = "OTA failed";

	do {
		size_t total_len = req->content_len;
		if (total_len == 0) {
			snprintf(err_msg, sizeof(err_msg), "missing Content-Length");
			break;
		}

		update_partition = esp_ota_get_next_update_partition(NULL);
		if (!update_partition) {
			snprintf(err_msg, sizeof(err_msg), "no OTA update partition");
			break;
		}
		if (total_len > update_partition->size) {
			snprintf(err_msg, sizeof(err_msg), "image too large for %s", update_partition->label);
			break;
		}

		buf = (uint8_t *)malloc(NODE0_OTA_BUF_SIZE);
		if (!buf) {
			snprintf(err_msg, sizeof(err_msg), "no memory for OTA buffer");
			break;
		}

		const size_t validate_need =
			sizeof(esp_image_header_t) +
			sizeof(esp_image_segment_header_t) +
			sizeof(esp_app_desc_t);
		size_t first_want = total_len < NODE0_OTA_BUF_SIZE ? total_len : NODE0_OTA_BUF_SIZE;
		size_t first_have = 0;
		while (first_have < first_want && first_have < validate_need) {
			int r = ota_recv_retry(req, buf + first_have, first_want - first_have);
			if (r <= 0) {
				break;
			}
			first_have += (size_t)r;
		}
		if (first_have == 0) {
			snprintf(err_msg, sizeof(err_msg), "failed to read OTA image");
			break;
		}

		esp_app_desc_t new_desc = {0};
		if (!ota_validate_first_chunk(buf, first_have, &new_desc, NULL,
		                              err_msg, sizeof(err_msg))) {
			break;
		}

		ESP_LOGI(TAG, "OTA upload: project=%s version=%s size=%lu target=%s",
		         new_desc.project_name, new_desc.version,
		         (unsigned long)total_len, update_partition->label);

		ota_status_begin((uint32_t)total_len);

		result = esp_ota_begin(update_partition, total_len, &ota_handle);
		if (result != ESP_OK) {
			snprintf(err_msg, sizeof(err_msg), "esp_ota_begin: %s", esp_err_to_name(result));
			break;
		}
		ota_started = true;

		result = esp_ota_write(ota_handle, buf, first_have);
		if (result != ESP_OK) {
			snprintf(err_msg, sizeof(err_msg), "esp_ota_write: %s", esp_err_to_name(result));
			break;
		}

		size_t written = first_have;
		ota_status_progress((uint32_t)written);

		while (written < total_len) {
			size_t to_read = total_len - written;
			if (to_read > NODE0_OTA_BUF_SIZE) to_read = NODE0_OTA_BUF_SIZE;

			int r = ota_recv_retry(req, buf, to_read);
			if (r <= 0) {
				snprintf(err_msg, sizeof(err_msg), "OTA upload interrupted");
				break;
			}

			result = esp_ota_write(ota_handle, buf, r);
			if (result != ESP_OK) {
				snprintf(err_msg, sizeof(err_msg), "esp_ota_write: %s", esp_err_to_name(result));
				break;
			}

			written += (size_t)r;
			ota_status_progress((uint32_t)written);
		}

		if (written != total_len) {
			result = ESP_FAIL;
			break;
		}

		result = esp_ota_end(ota_handle);
		ota_started = false;
		ota_handle = 0;
		if (result != ESP_OK) {
			snprintf(err_msg, sizeof(err_msg), "esp_ota_end: %s", esp_err_to_name(result));
			break;
		}

		result = esp_ota_set_boot_partition(update_partition);
		if (result != ESP_OK) {
			snprintf(err_msg, sizeof(err_msg), "set boot partition: %s", esp_err_to_name(result));
			break;
		}

		snprintf(err_msg, sizeof(err_msg), "OTA OK, rebooting into %s", update_partition->label);
		ota_status_finish(NODE0_OTA_REBOOTING, err_msg);
		ESP_LOGI(TAG, "%s", err_msg);

		BaseType_t task_ok = xTaskCreate(ota_restart_task, "ota_reboot", 2048, NULL, 5, NULL);
		if (task_ok != pdPASS) {
			ESP_LOGW(TAG, "failed to create OTA reboot task; reboot manually");
		}

		free(buf);
		xSemaphoreGive(s_ota_mutex);
		return http_json_ok(req, err_msg);
	} while (0);

	if (ota_started) {
		esp_ota_abort(ota_handle);
	}
	if (buf) {
		free(buf);
	}

	ota_status_finish(NODE0_OTA_FAILED, err_msg);
	ESP_LOGW(TAG, "OTA failed: %s", err_msg);
	xSemaphoreGive(s_ota_mutex);
	return http_json_error(req, "400 Bad Request", err_msg);
}

static esp_err_t remote_ota_send_chunks_v2_from_buffer(const uint8_t mac[6],
                                                       const uint8_t *buf,
                                                       size_t len,
                                                       uint32_t total_len,
                                                       uint32_t op_id,
                                                       uint32_t *written,
                                                       char *err, size_t err_sz)
{
	if (!buf || !written || op_id == 0) {
		snprintf(err, err_sz, "bad remote OTA v2 chunk buffer");
		return ESP_ERR_INVALID_ARG;
	}

	mesh_v2_ota_data_payload_t *p =
		(mesh_v2_ota_data_payload_t *)malloc(sizeof(*p));
	if (!p) {
		snprintf(err, err_sz, "no memory for OTA v2 chunk");
		return ESP_ERR_NO_MEM;
	}

	size_t pos = 0;
	esp_err_t ret = ESP_OK;
	while (pos < len) {
		/* Pace the chunk loop: back-to-back ACK->send cycles keep the
		 * esp_wifi adapter mutex hot and starve the mesh RX task
		 * (interrupt WDT panics 2026-11-27 #26/#27). 2 ms was not
		 * enough on weak links: 2026-12-06 esp_scope pushes went
		 * RX-deaf after 30-60 s of flow and died at their stale
		 * windows (root kept TX-ing, heard no acks). 12 ms per chunk
		 * drains the ack backlog between sends and costs ~25 s per
		 * 1 MB push. 2026-12-06 later: the real killer for weak links
		 * proved to be ~2 min radio blackouts (bidirectional, no wifi
		 * events) - the child now rides them out (480 s stale window)
		 * and the pace mainly buys flow rate between blackouts, so
		 * 12 -> 3 ms. */
		vTaskDelay(pdMS_TO_TICKS(3));
		size_t remain = len - pos;
		uint32_t chunk_len = (uint32_t)(remain > REMOTE_OTA_V2_CHUNK_SIZE
		                                ? REMOTE_OTA_V2_CHUNK_SIZE
		                                : remain);
		if (chunk_len > total_len - *written) {
			snprintf(err, err_sz, "remote OTA v2 chunk exceeds image size");
			ret = ESP_ERR_INVALID_SIZE;
			break;
		}

		memset(p, 0, sizeof(*p));
		p->c.op = MESH_V2_OTA_OP_DATA;
		p->c.op_id = op_id;
		p->c.image_size = total_len;
		p->c.offset = *written;
		p->c.len = chunk_len;
		memcpy(p->data, buf + pos, chunk_len);

		mesh_v2_ota_status_payload_t ack;
		ret = remote_ota_send_wait_v2(
			mac,
			p,
			offsetof(mesh_v2_ota_data_payload_t, data) + chunk_len,
			MESH_V2_OTA_OP_DATA,
			op_id,
			&ack,
			err,
			err_sz);
		if (ret != ESP_OK) {
			break;
		}

		uint32_t expected = *written + chunk_len;
		if (ack.c.offset != expected) {
			snprintf(err, err_sz, "remote OTA v2 offset mismatch %lu/%lu",
			         (unsigned long)ack.c.offset, (unsigned long)expected);
			ret = ESP_FAIL;
			break;
		}

		*written = ack.c.offset;
		remote_ota_status_progress(*written);
		pos += chunk_len;
	}

	free(p);
	return ret;
}

static esp_err_t http_ota_remote_status_get(httpd_req_t *req)
{
	enum { OTA_STATUS_JSON_MAX = 1400 };
	char out[OTA_STATUS_JSON_MAX];
	char target_err[96] = {0};
	uint8_t mac[6] = {0};
	char tag[16] = "node";
	bool target_ok = remote_ota_target_from_req(req, mac, tag, sizeof(tag),
	                                            target_err, sizeof(target_err));
	if (target_ok) {
		remote_ota_normalize_tag_for_mac(mac, tag, sizeof(tag));
	}
	size_t pos = append_remote_ota_status(out, sizeof(out), 0, mac, tag, target_ok, target_err);
	if (pos >= sizeof(out) - 1) return http_json_error(req, "500 Internal Server Error", "OTA status too large");
	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, out, HTTPD_RESP_USE_STRLEN);
}

/* Runs on the remote-op worker task (never on httpd). Mirrors the former
 * inline handler relay, but reads chunks from the staged full-image buffer
 * instead of the HTTP socket, so the client connection is long gone. */
static void remote_op_relay(const remote_op_t *op)
{
	char err_msg[96] = "remote op failed";
	esp_err_t result = ESP_FAIL;
	bool remote_started = false;
	bool sha_started = false;
	mbedtls_md_context_t sha_ctx;
	uint32_t v2_op_id = 0;
	uint8_t sha[MESH_V2_OTA_SHA256_LEN] = {0};

	if (!op->reboot) remote_ota_status_begin(op->mac, op->tag, op->total_len);
	do {
		if (!node_route_current(op->mac)) {
			snprintf(err_msg, sizeof(err_msg), "target route not ready");
			break;
		}
		if (!node_has_fresh_telemetry(op->mac, NODEINFO_STALE_MS)) {
			(void)remote_stream_rearm_for_mac(op->mac, true);
		}

		if (op->reboot) {
			if (!mesh_v2_root_peer_advertises_lossless(op->mac,
					MESH_V2_CAP_TYPED_CONTROL)) {
				snprintf(err_msg, sizeof(err_msg),
				         "target reliable CONTROL session not ready");
				break;
			}
			uint32_t command_id = mesh_v2_root_next_command_id();
			mesh_v2_command_result_t command_result = {0};
			result = mesh_v2_root_send_command(op->mac, command_id,
			                                   "system.reboot");
			if (result == ESP_OK)
				result = wait_peer_command_result(op->mac, command_id,
				                                   &command_result, 1000);
			if (result != ESP_OK) {
				snprintf(err_msg, sizeof(err_msg),
				         "reliable reboot result timeout: %s",
				         esp_err_to_name(result));
				break;
			}
			if (command_result.status != MESH_V2_CONTROL_STATUS_OK) {
				snprintf(err_msg, sizeof(err_msg),
				         "reliable reboot rejected: %.48s",
				         command_result.text);
				result = ESP_FAIL;
				break;
			}
			snprintf(err_msg, sizeof(err_msg),
			         "remote reboot accepted, %s rebooting", op->tag);
			ESP_LOGI(TAG, "%s via reliable CONTROL id=%lu (worker)", err_msg,
			         (unsigned long)command_id);
			break;
		}

		/* ---- OTA relay from the staged buffer ---- */
#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
		if (op->debug_route_loss_after_sends > 0) {
			remote_ota_v2_debug_set_route_loss_after_sends(
				op->debug_route_loss_after_sends);
			ESP_LOGW(TAG, "remote OTA v2 debug: route/session loss after %lu sends",
			         (unsigned long)op->debug_route_loss_after_sends);
		}
#endif
		v2_op_id = remote_ota_next_op_id();
		remote_ota_status_mark_v2(v2_op_id, REMOTE_OTA_V2_CHUNK_SIZE);

		result = ota_sha256_start(&sha_ctx);
		if (result != ESP_OK) {
			snprintf(err_msg, sizeof(err_msg), "sha256 init failed");
			break;
		}
		sha_started = true;

		mesh_v2_ota_prepare_payload_t prepare;
		memset(&prepare, 0, sizeof(prepare));
		prepare.c.op = MESH_V2_OTA_OP_PREPARE;
		prepare.c.op_id = v2_op_id;
		prepare.c.image_size = op->total_len;
		prepare.c.len = REMOTE_OTA_V2_CHUNK_SIZE;
		{
			/* project/version from the staged image header: the app descriptor
			 * sits AFTER esp_image_header_t + first esp_image_segment_header_t,
			 * not at image offset 0 (that passed "23a3f28" as project). */
			esp_app_desc_t desc = {0};
			const size_t desc_off = sizeof(esp_image_header_t) +
			                        sizeof(esp_image_segment_header_t);
			if ((size_t)op->total_len < desc_off + sizeof(desc)) {
				snprintf(err_msg, sizeof(err_msg), "image too small for app desc");
				result = ESP_FAIL;
				break;
			}
			memcpy(&desc, op->buf + desc_off, sizeof(desc));
			copy_packet_text(prepare.c.project_name, sizeof(prepare.c.project_name),
			                 desc.project_name, sizeof(desc.project_name));
			copy_packet_text(prepare.c.version, sizeof(prepare.c.version),
			                 desc.version, sizeof(desc.version));
		}

		mesh_v2_ota_status_payload_t ack_v2;
		remote_started = true;
		result = remote_ota_send_wait_v2(op->mac, &prepare, sizeof(prepare),
		                                 MESH_V2_OTA_OP_PREPARE, v2_op_id,
		                                 &ack_v2, err_msg, sizeof(err_msg));
		if (result != ESP_OK) break;

		result = ota_sha256_update(&sha_ctx, op->buf, op->total_len);
		if (result != ESP_OK) {
			snprintf(err_msg, sizeof(err_msg), "sha256 update failed");
			break;
		}

		{
			uint32_t written = 0;
			result = remote_ota_send_chunks_v2_from_buffer(
				op->mac, op->buf, op->total_len, op->total_len,
				v2_op_id, &written, err_msg, sizeof(err_msg));
#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
			if (result == ESP_OK &&
			    remote_ota_v2_debug_should_interrupt_upload(
				    written, op->debug_interrupt_after, err_msg, sizeof(err_msg))) {
				result = ESP_FAIL;
			}
#endif
			if (result == ESP_OK && written != op->total_len) {
				snprintf(err_msg, sizeof(err_msg), "remote OTA v2 incomplete");
				result = ESP_FAIL;
			}
		}
		if (result != ESP_OK) break;

		result = ota_sha256_finish(&sha_ctx, sha);
		sha_started = false;
		if (result != ESP_OK) {
			snprintf(err_msg, sizeof(err_msg), "sha256 finish failed");
			break;
		}

		mesh_v2_ota_commit_payload_t commit;
		memset(&commit, 0, sizeof(commit));
		commit.c.op = MESH_V2_OTA_OP_COMMIT;
		commit.c.op_id = v2_op_id;
		commit.c.image_size = op->total_len;
		commit.c.offset = op->total_len;
		commit.c.len = op->total_len;
		memcpy(commit.c.sha256, sha, sizeof(sha));
#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
		if (op->debug_corrupt_sha) {
			commit.c.sha256[0] ^= 0x5AU;
			ESP_LOGW(TAG, "remote OTA v2 debug: corrupting COMMIT sha256");
		}
#endif
		result = remote_ota_send_wait_v2(op->mac, &commit, sizeof(commit),
		                                 MESH_V2_OTA_OP_COMMIT, v2_op_id,
		                                 &ack_v2, err_msg, sizeof(err_msg));
		if (result != ESP_OK) break;

		snprintf(err_msg, sizeof(err_msg), "remote OTA v2 OK, %s rebooting", op->tag);
		ESP_LOGI(TAG, "%s", err_msg);
	} while (0);

	if (sha_started) {
		mbedtls_md_free(&sha_ctx);
	}

#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
	remote_ota_v2_debug_clear_faults();
#endif
	if (result != ESP_OK && remote_started && v2_op_id != 0) {
		remote_ota_send_abort_v2(op->mac, v2_op_id, err_msg);
	}
	if (!op->reboot) {
		remote_ota_status_finish(result == ESP_OK ? NODE0_OTA_REBOOTING
		                                          : NODE0_OTA_FAILED, err_msg);
	}
	if (result != ESP_OK) {
		ESP_LOGW(TAG, "remote op failed: %s", err_msg);
	}
}

static void remote_op_worker(void *arg)
{
	(void)arg;
	for (;;) {
		remote_op_t op;
		if (xQueueReceive(s_remote_op_queue, &op, portMAX_DELAY) != pdTRUE) {
			continue;
		}
		/* serialize against the local /ota self-flash handler */
		if (xSemaphoreTake(s_ota_mutex, portMAX_DELAY) == pdTRUE) {
			remote_op_relay(&op);
			xSemaphoreGive(s_ota_mutex);
		}
		if (op.buf) {
			free(op.buf);
		}
		atomic_store(&s_remote_op_active, false);
	}
}

static bool remote_op_busy(void)
{
	return atomic_load(&s_remote_op_active);
}

static esp_err_t http_ota_remote_post(httpd_req_t *req)
{
	if (!ota_enabled()) {
		return http_json_error(req, "403 Forbidden",
		                       "OTA disabled: set CONFIG_NODE0_OTA_PIN");
	}

	if (!ota_check_pin(req)) {
		return http_json_error(req, "403 Forbidden", "bad OTA PIN");
	}
	if (!s_remote_op_queue || !s_remote_ota_ack_sem)
		return http_json_error(req, "503 Service Unavailable", "remote OTA unavailable");
	if (remote_op_busy()) {
		return http_json_error(req, "409 Conflict",
		                       "remote OTA/reboot already running");
	}
	if (ota_v3_busy()) {
		return http_json_error(req, "409 Conflict",
		                       "OTA v3 deployment already running");
	}

	uint8_t target_mac[6] = {0};
	char target_tag[16] = "node";
	char err_msg[96] = "remote OTA failed";
	uint8_t *buf = NULL;
	remote_op_t op;
	memset(&op, 0, sizeof(op));

#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
	remote_ota_v2_debug_clear_faults();
#endif
	{
#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
		char debug_q[192] = {0};
		if (httpd_req_get_url_query_str(req, debug_q, sizeof(debug_q)) == ESP_OK) {
			op.debug_corrupt_sha = query_bool_value(debug_q, "debug_corrupt_sha");
			op.debug_interrupt_after = query_u32_value(debug_q, "debug_interrupt_after");
			op.debug_route_loss_after_sends =
				query_u32_value(debug_q, "debug_route_loss_after_sends");
		}
#endif

		do {
			if (!remote_ota_mode_from_req(req, err_msg, sizeof(err_msg))) {
				break;
			}
			if (!remote_ota_target_from_req(req, target_mac, target_tag,
			                                sizeof(target_tag),
			                                err_msg, sizeof(err_msg))) {
				break;
			}
			remote_ota_normalize_tag_for_mac(target_mac, target_tag,
			                                 sizeof(target_tag));
			if (!remote_ota_supported_tag(target_tag)) {
				snprintf(err_msg, sizeof(err_msg),
				         "remote OTA unsupported for %s", target_tag);
				break;
			}
			if (!node_route_current(target_mac)) {
				snprintf(err_msg, sizeof(err_msg), "target route not ready");
				break;
			}
			ota_link_t link = remote_ota_link(target_mac, 16);
			if (link == OTA_LINK_PENDING)
				return http_json_error(req, "503 Service Unavailable", remote_ota_link_error(link));
			if (link != OTA_LINK_READY || !node_route_current(target_mac)) {
				snprintf(err_msg, sizeof(err_msg), "target OTA v2 not ready");
				break;
			}

			size_t total_len = req->content_len;
			if (total_len == 0 || total_len > 0x200000U) {
				snprintf(err_msg, sizeof(err_msg), "bad Content-Length");
				break;
			}

			/* Stage the whole image first (PSRAM for >16 KB); the relay then
			 * runs on the worker task and this handler returns at once. */
			buf = (uint8_t *)malloc(total_len);
			if (!buf) {
				snprintf(err_msg, sizeof(err_msg), "no memory for OTA buffer");
				break;
			}
			size_t have = 0;
			while (have < total_len) {
				int r = ota_recv_retry(req, buf + have, total_len - have);
				if (r <= 0) {
					snprintf(err_msg, sizeof(err_msg),
					         "failed to read OTA image");
					break;
				}
				have += (size_t)r;
			}
			if (have != total_len) {
				break;
			}

			esp_app_desc_t new_desc = {0};
			if (!ota_validate_first_chunk(buf, have, &new_desc, target_tag,
			                              err_msg, sizeof(err_msg))) {
				break;
			}

			ESP_LOGI(TAG, "remote OTA upload -> " MACSTR
			         " tag=%s project=%s version=%s size=%lu (queued)",
			         MAC2STR(target_mac), target_tag, new_desc.project_name,
			         new_desc.version, (unsigned long)total_len);

			if (node_has_fresh_telemetry(target_mac, NODEINFO_STALE_MS) == false) {
				(void)remote_stream_rearm_for_mac(target_mac, true);
			}

			memcpy(op.mac, target_mac, 6);
			copy_tag(op.tag, sizeof(op.tag), target_tag);
			op.buf = buf;
			op.total_len = (uint32_t)total_len;
			op.reboot = false;

			if (!remote_op_submit(&op)) {
				snprintf(err_msg, sizeof(err_msg),
				         "remote op queue busy");
				break;
			}
			/* ownership passed to the worker */
			buf = NULL;

			return http_json_ok(req,
			                   "remote OTA v2 queued; poll /ota/remote/status?mac=");
		} while (0);
	}

#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
	remote_ota_v2_debug_clear_faults();
#endif
	if (buf) {
		free(buf);
	}
	/* Only the worker owns the state of an accepted operation. */
	ESP_LOGW(TAG, "remote OTA failed: %s", err_msg);
	return http_json_error(req, "400 Bad Request", err_msg);
}
static void ota_mark_running_app_valid_if_pending(void)
{
#ifdef CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE
	const esp_partition_t *running = esp_ota_get_running_partition();
	esp_ota_img_states_t state = ESP_OTA_IMG_UNDEFINED;

	if (!running) return;
	if (esp_ota_get_state_partition(running, &state) != ESP_OK) return;
	if (state != ESP_OTA_IMG_PENDING_VERIFY) return;

	esp_err_t err = esp_ota_mark_app_valid_cancel_rollback();
	if (err == ESP_OK) {
		ESP_LOGI(TAG, "OTA rollback: running app marked valid");
	} else {
		ESP_LOGE(TAG, "OTA rollback: mark valid failed: %s", esp_err_to_name(err));
	}
#endif
}

void log_http_server_network_ready(void)
{
	(void)keelink_server_network_ready();
	if (s_ota_validation_started) return;
	s_ota_validation_started = true;
	/* Mesh, router IP and HTTPS are the rollback health gate. BLE is optional. */
	ota_mark_running_app_valid_if_pending();
}

static esp_err_t http_tasks_get(httpd_req_t *req)
{
	enum { TASKS_JSON_MAX = 4096 };
	char out[TASKS_JSON_MAX];
	out[0] = '\0';

	uint8_t mac[6];
	selection_snapshot(mac, NULL, 0);

	char q[64] = {0};
	bool fresh = false;
	if (httpd_req_get_url_query_str(req, q, sizeof(q)) == ESP_OK) {
		char v[32] = {0};
		if (httpd_query_key_value(q, "mac", v, sizeof(v)) == ESP_OK) {
			uint8_t parsed[6];
			if (parse_mac_hex(v, parsed)) {
				mac_copy(mac, parsed);
			}
		}
		fresh = query_bool_value(q, "fresh");
	}

	if (fresh) {
		uint32_t request_id = request_fresh_tasks_for_mac(mac);
		wait_for_task_request(mac, request_id, 2000);
	}

	stack_monitor_snapshot_t snap;
	char tag[16] = {0};
	bool valid = taskmon_get_snapshot(mac, &snap, tag, sizeof(tag));
	if (tag[0] == '\0') {
		if (!lookup_node_tag(mac, tag, sizeof(tag))) {
			copy_tag(tag, sizeof(tag), "node");
		}
	}

	char mac_hex[13];
	mac_to_hex(mac, mac_hex);
	int slot_count = mac_eq(mac, s_local_mac) ? STACK_MONITOR_MAX_TASKS : taskmon_slot_count_for_mac(mac);
	uint32_t uptime_s = 0;
	bool uptime_valid = node_uptime_for_mac(mac, &uptime_s);
	bool route_ready = node_route_current(mac);
	bool telemetry_recent = mac_eq(mac, s_local_mac) ||
		                      node_has_fresh_telemetry(mac, NODEINFO_STALE_MS);
	ram_status_t ram = ram_status_for_mac(mac);
	persistent_status_t persistent = persistent_status_for_mac(mac);

	size_t pos = 0;

	if (!valid) {
		pos = append_fmt(out, TASKS_JSON_MAX, pos,
		                 "{\"valid\":false,\"mac\":\"%s\",\"tag\":",
		                 mac_hex);
		pos = append_json_string(out, TASKS_JSON_MAX, pos, tag);
		pos = append_fmt(out, TASKS_JSON_MAX, pos,
		                 ",\"updated_ms\":0,\"age_ms\":0,\"fresh\":false,"
		                 "\"route_ready\":%s,\"telemetry_recent\":%s,"
		                 "\"cpu_valid\":false,\"cpu_load_x10\":0,"
		                 "\"slot_count\":%d,\"task_total\":0,"
		                 "\"task_truncated\":false,\"uptime_valid\":%s,"
		                 "\"uptime_s\":%lu,",
		                 route_ready ? "true" : "false",
		                 telemetry_recent ? "true" : "false",
		                 slot_count,
		                 uptime_valid ? "true" : "false",
		                 (unsigned long)uptime_s);
		pos = append_ram_json_fields(out, TASKS_JSON_MAX, pos, &ram);
		pos = append_fmt(out, TASKS_JSON_MAX, pos,
		                 ",\"flash_valid\":%s,"
		                 "\"flash_chip_bytes\":%lu,\"app_used_bytes\":%lu,"
		                 "\"app_partition_bytes\":%lu,"
		                 "\"nvs_valid\":%s,\"nvs_used_entries\":%lu,"
		                 "\"nvs_free_entries\":%lu,\"nvs_available_entries\":%lu,"
		                 "\"nvs_total_entries\":%lu,\"tasks\":[]}",
		                 persistent.flash_valid ? "true" : "false",
		                 (unsigned long)persistent.flash_chip_bytes,
		                 (unsigned long)persistent.app_used_bytes,
		                 (unsigned long)persistent.app_partition_bytes,
		                 persistent.nvs_valid ? "true" : "false",
		                 (unsigned long)persistent.nvs_used_entries,
		                 (unsigned long)persistent.nvs_free_entries,
		                 (unsigned long)persistent.nvs_available_entries,
		                 (unsigned long)persistent.nvs_total_entries);
	} else {
		uint32_t now = ms_now();
		uint32_t age_ms = (now >= snap.updated_ms) ? (now - snap.updated_ms) : 0;
		bool snapshot_fresh = route_ready && telemetry_recent &&
			                  age_ms <= NODEINFO_STALE_MS;

		pos = append_fmt(out, TASKS_JSON_MAX, pos,
		                 "{\"valid\":true,\"mac\":\"%s\",\"tag\":",
		                 mac_hex);
		pos = append_json_string(out, TASKS_JSON_MAX, pos, tag);
		pos = append_fmt(out, TASKS_JSON_MAX, pos,
		                 ",\"updated_ms\":%lu,\"age_ms\":%lu,\"fresh\":%s,"
		                 "\"route_ready\":%s,\"telemetry_recent\":%s,"
		                 "\"cpu_valid\":%s,\"cpu_load_x10\":%lu,"
		                 "\"slot_count\":%d,\"task_total\":%lu,"
		                 "\"task_truncated\":%s,\"uptime_valid\":%s,"
		                 "\"uptime_s\":%lu,",
		                 (unsigned long)snap.updated_ms,
		                 (unsigned long)age_ms,
		                 snapshot_fresh ? "true" : "false",
		                 route_ready ? "true" : "false",
		                 telemetry_recent ? "true" : "false",
		                 snap.cpu_valid ? "true" : "false",
		                 (unsigned long)snap.cpu_load_x10,
		                 slot_count,
		                 (unsigned long)(snap.task_total ? snap.task_total : snap.count),
		                 snap.truncated ? "true" : "false",
		                 uptime_valid ? "true" : "false",
		                 (unsigned long)uptime_s);
		pos = append_ram_json_fields(out, TASKS_JSON_MAX, pos, &ram);
		pos = append_fmt(out, TASKS_JSON_MAX, pos,
		                 ",\"flash_valid\":%s,"
		                 "\"flash_chip_bytes\":%lu,\"app_used_bytes\":%lu,"
		                 "\"app_partition_bytes\":%lu,"
		                 "\"nvs_valid\":%s,\"nvs_used_entries\":%lu,"
		                 "\"nvs_free_entries\":%lu,\"nvs_available_entries\":%lu,"
		                 "\"nvs_total_entries\":%lu,\"tasks\":[",
		                 persistent.flash_valid ? "true" : "false",
		                 (unsigned long)persistent.flash_chip_bytes,
		                 (unsigned long)persistent.app_used_bytes,
		                 (unsigned long)persistent.app_partition_bytes,
		                 persistent.nvs_valid ? "true" : "false",
		                 (unsigned long)persistent.nvs_used_entries,
		                 (unsigned long)persistent.nvs_free_entries,
		                 (unsigned long)persistent.nvs_available_entries,
		                 (unsigned long)persistent.nvs_total_entries);

		for (uint32_t i = 0; i < snap.count && i < STACK_MONITOR_MAX_TASKS; i++) {
			const stack_monitor_task_info_t *t = &snap.tasks[i];
			if (i > 0) pos = append_fmt(out, TASKS_JSON_MAX, pos, ",");
			pos = append_fmt(out, TASKS_JSON_MAX, pos, "{\"name\":");
			pos = append_json_string(out, TASKS_JSON_MAX, pos, t->name);
			pos = append_fmt(out, TASKS_JSON_MAX, pos,
			                 ",\"prio\":%lu,\"free_words\":%lu,\"cpu_x10\":%ld}",
			                 (unsigned long)t->priority,
			                 (unsigned long)t->free_words,
			                 (long)t->cpu_x10);
		}
		pos = append_fmt(out, TASKS_JSON_MAX, pos, "]}");
	}

	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, out, HTTPD_RESP_USE_STRLEN);
}

static bool query_bool_value(const char *q, const char *key)
{
	char v[12] = {0};
	if (!q || !key) return false;
	if (httpd_query_key_value(q, key, v, sizeof(v)) != ESP_OK) return false;
	return strcmp(v, "1") == 0 ||
	       strcmp(v, "true") == 0 ||
	       strcmp(v, "yes") == 0 ||
	       strcmp(v, "on") == 0;
}

#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
static uint32_t query_u32_value(const char *q, const char *key)
{
	char v[16] = {0};
	if (!q || !key) return 0;
	if (httpd_query_key_value(q, key, v, sizeof(v)) != ESP_OK) return 0;
	return (uint32_t)strtoul(v, NULL, 10);
}
#endif

static void stream_sid_from_req(httpd_req_t *req, char *sid, size_t sid_sz)
{
	char q[96] = {0};
	char raw[64] = {0};

	if (!sid || sid_sz == 0) {
		return;
	}

	copy_packet_text(sid, sid_sz, "nosid", 5);
	if (!req || httpd_req_get_url_query_str(req, q, sizeof(q)) != ESP_OK ||
	    httpd_query_key_value(q, "sid", raw, sizeof(raw)) != ESP_OK) {
		return;
	}

	size_t out = 0;
	for (size_t i = 0; raw[i] != '\0' && out + 1 < sid_sz; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (isalnum(c) || c == '_' || c == '-') {
			sid[out++] = (char)c;
		}
	}
	sid[out] = '\0';
	if (out == 0) {
		copy_packet_text(sid, sid_sz, "nosid", 5);
	}
}

static bool stream_sid_matches(const char stored[STREAM_SID_MAX], const char *sid)
{
	if (!sid) {
		return true;
	}
	if (sid[0] == '\0') {
		return true;
	}
	if (strcmp(sid, "nosid") == 0) {
		return stored[0] == '\0' || strcmp(stored, "nosid") == 0;
	}
	return stored[0] != '\0' && strcmp(stored, sid) == 0;
}

static size_t append_health_json(char *out, size_t cap, size_t pos)
{
	bool log_active = false;
	bool ui_active = false;
	bool mesh_active = false;
	bool remote_stream = false;
	bool remote_ready = false;
	uint32_t now = ms_now();
	uint8_t selected_mac[6] = {0};
	uint32_t selected_ms = 0;
	uint32_t last_line_ms = 0;
	uint32_t last_rearm_ms = 0;
	uint32_t last_log_ctrl_ms = 0;
	esp_err_t last_log_ctrl_err = ESP_OK;

	if (s_log_stream_mutex &&
	    xSemaphoreTake(s_log_stream_mutex, pdMS_TO_TICKS(20)) == pdTRUE) {
		log_active = s_log_stream.req != NULL;
		xSemaphoreGive(s_log_stream_mutex);
	}
	if (s_ui_stream_mutex &&
	    xSemaphoreTake(s_ui_stream_mutex, pdMS_TO_TICKS(20)) == pdTRUE) {
		ui_active = s_ui_stream.req != NULL;
		xSemaphoreGive(s_ui_stream_mutex);
	}
	if (s_mesh_stream_mutex &&
	    xSemaphoreTake(s_mesh_stream_mutex, pdMS_TO_TICKS(20)) == pdTRUE) {
		mesh_active = s_mesh_stream.req != NULL;
		xSemaphoreGive(s_mesh_stream_mutex);
	}

	portENTER_CRITICAL(&s_selection_lock);
	{
		mac_copy(selected_mac, s_sel_mac);
		remote_stream = s_stream_active && !mac_eq(s_stream_mac, s_local_mac);
		remote_ready = s_stream_ready;
		selected_ms = s_stream_selected_ms;
		last_line_ms = s_stream_last_line_ms;
		last_rearm_ms = s_last_rearm_ms;
		last_log_ctrl_ms = s_last_log_ctrl_ms;
		last_log_ctrl_err = s_last_log_ctrl_err;
	}
	portEXIT_CRITICAL(&s_selection_lock);

	long selected_age = timestamp_age_ms(now, selected_ms);
	long line_age = timestamp_age_ms(now, last_line_ms);
	long rearm_age = timestamp_age_ms(now, last_rearm_ms);
	long ctrl_age = timestamp_age_ms(now, last_log_ctrl_ms);
	long app_age = remote_stream ? node_app_age_ms_at(selected_mac, now) : -1;
	size_t internal_free = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
	size_t internal_min = heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
	size_t internal_largest = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
	size_t psram_free = heap_caps_get_free_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
	size_t psram_min = heap_caps_get_minimum_free_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
	keemash_mesh_tx_broker_stats_t tx = {0};
	mesh_v2_link_tx_stats(&tx);

	pos = append_fmt(out, cap, pos,
	                 "{\"log_sse\":%s,\"ui_sse\":%s,\"mesh_sse\":%s,"
	                 "\"remote_stream\":%s,\"remote_stream_ready\":%s,"
	                 "\"remote_selected_age_ms\":%ld,\"remote_line_age_ms\":%ld,"
	                 "\"log_ctrl_age_ms\":%ld,\"last_log_ctrl_age_ms\":%ld,"
	                 "\"last_log_ctrl_err\":%d,\"last_log_ctrl_err_name\":",
	                 log_active ? "true" : "false",
	                 ui_active ? "true" : "false",
	                 mesh_active ? "true" : "false",
	                 remote_stream ? "true" : "false",
	                 remote_ready ? "true" : "false",
	                 selected_age,
	                 line_age,
	                 rearm_age,
	                 ctrl_age,
	                 (int)last_log_ctrl_err);
	pos = append_json_string(out, cap, pos, mesh_err_label((int32_t)last_log_ctrl_err));
	pos = append_fmt(out, cap, pos,
	                 ",\"remote_app_age_ms\":%ld,"
	                 "\"heap_internal_free\":%lu,\"heap_internal_min\":%lu,"
	                 "\"heap_internal_largest\":%lu,"
	                 "\"heap_psram_free\":%lu,\"heap_psram_min\":%lu,"
	                 "\"mesh_tx_pending\":%lu,\"mesh_tx_accepted\":%lu,"
	                 "\"mesh_tx_completed\":%lu,\"mesh_tx_rejected_full\":%lu,"
	                 "\"mesh_tx_high_watermark\":%lu,\"mesh_tx_rejected_reserved\":%lu,"
	                 "\"mesh_tx_rejected_size\":%lu,"
	                 "\"mesh_tx_transport_errors\":%lu,\"mesh_tx_last_err\":%ld}",
	                 app_age,
	                 (unsigned long)internal_free,
	                 (unsigned long)internal_min,
	                 (unsigned long)internal_largest,
	                 (unsigned long)psram_free,
	                 (unsigned long)psram_min,
	                 (unsigned long)tx.pending,
	                 (unsigned long)tx.accepted,
	                 (unsigned long)tx.completed,
	                 (unsigned long)tx.rejected_full,
	                 (unsigned long)tx.high_watermark,
	                 (unsigned long)tx.rejected_reserved,
	                 (unsigned long)tx.rejected_size,
	                 (unsigned long)tx.transport_errors,
	                 (long)tx.last_transport_err);
	return pos;
}

static size_t append_ui_status_json_for_mac(char *out, size_t cap, size_t pos,
                                            const uint8_t mac[6],
                                            bool include_tasks,
                                            bool include_ota)
{
	pos = append_fmt(out, cap, pos, "{\"nodes\":");
	pos = append_node_list_json(out, cap, pos);
	pos = append_fmt(out, cap, pos, ",\"tasks\":");
	if (include_tasks) {
		pos = append_tasks_json_for_mac(out, cap, pos, mac);
	} else {
		pos = append_fmt(out, cap, pos, "null");
	}

	pos = append_fmt(out, cap, pos, ",\"ota\":");
	if (include_ota) {
		if (mac_eq(mac, s_local_mac)) {
			pos = append_local_ota_json(out, cap, pos);
		} else {
			pos = append_remote_ota_json_for_mac(out, cap, pos, mac);
		}
	} else {
		pos = append_fmt(out, cap, pos, "null");
	}

	pos = append_fmt(out, cap, pos, ",\"health\":");
	pos = append_health_json(out, cap, pos);
	command_diag_t command;
	portENTER_CRITICAL(&s_command_diag_lock);
	command = s_command_diag;
	portEXIT_CRITICAL(&s_command_diag_lock);
	pos = append_fmt(out, cap, pos, ",\"last_command\":{\"state\":");
	pos = append_json_string(out, cap, pos, command.state);
	pos = append_fmt(out, cap, pos, ",\"owner\":");
	pos = append_json_string(out, cap, pos, command.owner);
	pos = append_fmt(out, cap, pos, ",\"command_id\":%lu,\"detail\":",
	                 (unsigned long)command.command_id);
	pos = append_json_string(out, cap, pos, command.detail);
	pos = append_fmt(out, cap, pos, ",\"age_ms\":%ld}",
	                 timestamp_age_ms(ms_now(), command.updated_ms));
	return append_fmt(out, cap, pos, "}");
}

static esp_err_t http_ui_status_get(httpd_req_t *req)
{
	uint8_t mac[6];
	selection_snapshot(mac, NULL, 0);

	char q[96] = {0};
	bool include_tasks = false;
	bool include_ota = false;
	bool fresh_tasks = false;

	if (httpd_req_get_url_query_str(req, q, sizeof(q)) == ESP_OK) {
		char v[32] = {0};
		if (httpd_query_key_value(q, "mac", v, sizeof(v)) == ESP_OK) {
			uint8_t parsed[6];
			if (parse_mac_hex(v, parsed)) {
				mac_copy(mac, parsed);
			}
		}
		include_tasks = query_bool_value(q, "tasks");
		include_ota = query_bool_value(q, "ota") || include_tasks;
		fresh_tasks = query_bool_value(q, "fresh");
	}

	if (include_tasks && fresh_tasks) {
		uint32_t request_id = request_fresh_tasks_for_mac(mac);
		wait_for_task_request(mac, request_id, 2000);
	}

	char *out = (char *)malloc(UI_STATUS_JSON_MAX);
	if (!out) {
		return http_json_error(req, "500 Internal Server Error",
		                       "no memory for UI status");
	}

	size_t pos = 0;
	out[0] = '\0';
	pos = append_ui_status_json_for_mac(out, UI_STATUS_JSON_MAX, pos, mac,
	                                    include_tasks, include_ota);

	if (pos >= UI_STATUS_JSON_MAX - 2) {
		free(out);
		return http_json_error(req, "500 Internal Server Error",
		                       "UI status JSON truncated");
	}

	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	esp_err_t err = http_send_buffer_chunked(req, out, pos);
	free(out);
	return err;
}

static size_t append_mesh_status_json(char *out, size_t cap, size_t pos, uint32_t seq)
{
	pos = append_fmt(out, cap, pos,
	                 "{\"type\":\"mesh_status\",\"seq\":%lu,\"now_ms\":%lu,\"mesh\":",
	                 (unsigned long)seq,
	                 (unsigned long)ms_now());
	pos = append_nodes_json(out, cap, pos);
	return append_fmt(out, cap, pos, "}");
}

static esp_err_t http_mesh_status_get(httpd_req_t *req)
{
	char *out = (char *)heap_caps_malloc(MESH_STATUS_JSON_MAX,
	                                    MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
	if (!out) out = (char *)malloc(MESH_STATUS_JSON_MAX);
	if (!out) {
		return http_json_error(req, "500 Internal Server Error",
		                       "no memory for mesh status");
	}

	size_t pos = append_mesh_status_json(out, MESH_STATUS_JSON_MAX, 0, s_mesh_stream_seq);
	if (pos >= MESH_STATUS_JSON_MAX - 2) {
		free(out);
		return http_json_error(req, "500 Internal Server Error",
		                       "mesh status JSON truncated");
	}

	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	esp_err_t err = http_send_buffer_chunked(req, out, pos);
	free(out);
	return err;
}

#if LOG_HTTP_ENABLE_MESH_STREAM
static esp_err_t mesh_stream_send_preamble(httpd_req_t *req)
{
	static const char preamble[] = ": node0 mesh stream\n\n";
	httpd_resp_set_type(req, "text/event-stream");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	httpd_resp_set_hdr(req, "Connection", "keep-alive");
	return httpd_resp_send_chunk(req, preamble, strlen(preamble));
}

static esp_err_t mesh_stream_send_snapshot(httpd_req_t *req, uint32_t seq)
{
	char *json = (char *)malloc(MESH_STATUS_JSON_MAX);
	if (!json) {
		return ESP_ERR_NO_MEM;
	}

	size_t pos = append_mesh_status_json(json, MESH_STATUS_JSON_MAX, 0, seq);
	if (pos >= MESH_STATUS_JSON_MAX - 2) {
		free(json);
		return ESP_ERR_NO_MEM;
	}

	char header[48];
	int n = snprintf(header, sizeof(header),
	                 "event: mesh\nid: %lu\ndata: ",
	                 (unsigned long)seq);
	if (n < 0 || (size_t)n >= sizeof(header)) {
		free(json);
		return ESP_FAIL;
	}

	esp_err_t err = httpd_resp_send_chunk(req, header, (size_t)n);
	if (err == ESP_OK) {
		err = http_send_buffer_parts(req, json, pos);
	}
	if (err == ESP_OK) {
		err = httpd_resp_send_chunk(req, "\n\n", 2);
	}
	free(json);
	return err;
}

static esp_err_t mesh_stream_send_heartbeat(httpd_req_t *req)
{
	static const char heartbeat[] = ": ping\n\n";
	return httpd_resp_send_chunk(req, heartbeat, sizeof(heartbeat) - 1);
}

static void mesh_stream_complete(httpd_req_t *req)
{
	if (!req) {
		return;
	}
	esp_err_t err = httpd_req_async_handler_complete(req);
	if (err != ESP_OK) {
		ESP_LOGD(TAG, "mesh stream async complete failed: %s", esp_err_to_name(err));
	}
}
#endif

static void mesh_stream_request_close(const char *sid)
{
	if (!s_mesh_stream_mutex || !s_mesh_stream_task) {
		return;
	}

	bool notify = false;
	if (xSemaphoreTake(s_mesh_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
		if (s_mesh_stream.req && stream_sid_matches(s_mesh_stream.sid, sid)) {
			s_mesh_stream.client_close = true;
			notify = true;
		}
		xSemaphoreGive(s_mesh_stream_mutex);
	}

	if (notify) {
		xTaskNotifyGive(s_mesh_stream_task);
	}
}

#if LOG_HTTP_ENABLE_MESH_STREAM
static void mesh_stream_task(void *arg)
{
	(void)arg;

	for (;;) {
		httpd_req_t *req = NULL;
		bool headers_sent = false;
		bool client_close = false;
		uint32_t last_sent_seq = 0;
		uint32_t current_seq = s_mesh_stream_seq;

		if (!s_mesh_stream_mutex ||
		    xSemaphoreTake(s_mesh_stream_mutex, pdMS_TO_TICKS(100)) != pdTRUE) {
			ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(MESH_STREAM_HEARTBEAT_MS));
			continue;
		}
		req = s_mesh_stream.req;
		headers_sent = s_mesh_stream.headers_sent;
		client_close = s_mesh_stream.client_close;
		last_sent_seq = s_mesh_stream.seq;
		current_seq = s_mesh_stream_seq;
		xSemaphoreGive(s_mesh_stream_mutex);

		if (!req) {
			ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
			continue;
		}

		if (client_close) {
			if (xSemaphoreTake(s_mesh_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
				if (s_mesh_stream.req == req) {
					memset(&s_mesh_stream, 0, sizeof(s_mesh_stream));
				}
				xSemaphoreGive(s_mesh_stream_mutex);
			}
			mesh_stream_complete(req);
			continue;
		}

		esp_err_t err = ESP_OK;
		if (!headers_sent) {
			err = mesh_stream_send_preamble(req);
			if (err == ESP_OK &&
			    xSemaphoreTake(s_mesh_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
				if (s_mesh_stream.req == req) {
					s_mesh_stream.headers_sent = true;
				}
				xSemaphoreGive(s_mesh_stream_mutex);
			}
		}

		bool sent_snapshot = false;
		if (err == ESP_OK && (!headers_sent || last_sent_seq != current_seq)) {
			err = mesh_stream_send_snapshot(req, current_seq);
			sent_snapshot = (err == ESP_OK);
		} else if (err == ESP_OK) {
			err = mesh_stream_send_heartbeat(req);
		}

		if (err == ESP_OK) {
			if (xSemaphoreTake(s_mesh_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
				if (s_mesh_stream.req == req && sent_snapshot) {
					s_mesh_stream.seq = current_seq;
				}
				xSemaphoreGive(s_mesh_stream_mutex);
			}
			ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(MESH_STREAM_HEARTBEAT_MS));
			continue;
		}

		if (xSemaphoreTake(s_mesh_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
			if (s_mesh_stream.req == req) {
				memset(&s_mesh_stream, 0, sizeof(s_mesh_stream));
			}
			xSemaphoreGive(s_mesh_stream_mutex);
		}
		mesh_stream_complete(req);
	}
}
#endif

#if LOG_HTTP_ENABLE_MESH_STREAM
static esp_err_t http_mesh_stream_busy(httpd_req_t *req)
{
	httpd_resp_set_status(req, "503 Stream Busy");
	httpd_resp_set_type(req, "text/plain");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, "mesh stream busy\n", HTTPD_RESP_USE_STRLEN);
}

static esp_err_t http_mesh_stream_get(httpd_req_t *req)
{
	if (!s_mesh_stream_mutex || !s_mesh_stream_task) {
		httpd_resp_set_status(req, "503 Stream Unavailable");
		httpd_resp_set_type(req, "text/plain");
		httpd_resp_set_hdr(req, "Cache-Control", "no-store");
		return httpd_resp_send(req, "mesh stream unavailable\n", HTTPD_RESP_USE_STRLEN);
	}

	char sid[STREAM_SID_MAX];
	stream_sid_from_req(req, sid, sizeof(sid));

	if (xSemaphoreTake(s_mesh_stream_mutex, pdMS_TO_TICKS(100)) != pdTRUE) {
		return http_mesh_stream_busy(req);
	}
	bool busy = (s_mesh_stream.req != NULL);
	xSemaphoreGive(s_mesh_stream_mutex);
	if (busy) {
		return http_mesh_stream_busy(req);
	}

	httpd_req_t *async_req = NULL;
	esp_err_t err = httpd_req_async_handler_begin(req, &async_req);
	if (err != ESP_OK) {
		return err;
	}

	if (xSemaphoreTake(s_mesh_stream_mutex, pdMS_TO_TICKS(100)) != pdTRUE) {
		mesh_stream_complete(async_req);
		return ESP_FAIL;
	}
	if (s_mesh_stream.req != NULL) {
		xSemaphoreGive(s_mesh_stream_mutex);
		mesh_stream_complete(async_req);
		return ESP_OK;
	}
	s_mesh_stream.req = async_req;
	s_mesh_stream.seq = 0;
	s_mesh_stream.headers_sent = false;
	s_mesh_stream.client_close = false;
	copy_packet_text(s_mesh_stream.sid, sizeof(s_mesh_stream.sid), sid, sizeof(sid));
	xSemaphoreGive(s_mesh_stream_mutex);

	mesh_stream_notify();
	return ESP_OK;
}
#endif

static esp_err_t ui_stream_send_preamble(httpd_req_t *req)
{
	static const char preamble[] = ": node0 ui stream\n\n";
	httpd_resp_set_type(req, "text/event-stream");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	httpd_resp_set_hdr(req, "Connection", "keep-alive");
	return httpd_resp_send_chunk(req, preamble, sizeof(preamble) - 1);
}

static esp_err_t ui_stream_send_heartbeat(httpd_req_t *req)
{
	static const char heartbeat[] = ": ping\n\n";
	return httpd_resp_send_chunk(req, heartbeat, sizeof(heartbeat) - 1);
}

static esp_err_t ui_stream_send_snapshot(httpd_req_t *req, uint32_t seq)
{
	uint8_t mac[6];
	selection_snapshot(mac, NULL, 0);

	char *json = (char *)malloc(UI_STATUS_JSON_MAX);
	if (!json) {
		return ESP_ERR_NO_MEM;
	}

	size_t pos = append_ui_status_json_for_mac(json, UI_STATUS_JSON_MAX, 0, mac,
	                                           true, true);
	if (pos >= UI_STATUS_JSON_MAX - 2) {
		free(json);
		return ESP_ERR_NO_MEM;
	}

	char header[64];
	int n = snprintf(header, sizeof(header), "event: ui\nid: %lu\ndata: ",
	                 (unsigned long)seq);
	if (n < 0) {
		free(json);
		return ESP_FAIL;
	}

	esp_err_t err = httpd_resp_send_chunk(req, header, (size_t)n);
	if (err == ESP_OK) {
		err = http_send_buffer_parts(req, json, pos);
	}
	if (err == ESP_OK) {
		static const char tail[] = "\n\n";
		err = httpd_resp_send_chunk(req, tail, sizeof(tail) - 1);
	}

	free(json);
	return err;
}

static void ui_stream_complete(httpd_req_t *req)
{
	if (!req) {
		return;
	}
	esp_err_t err = httpd_req_async_handler_complete(req);
	if (err != ESP_OK) {
		ESP_LOGD(TAG, "ui stream async complete failed: %s", esp_err_to_name(err));
	}
}

static void ui_stream_request_close(const char *sid)
{
	if (!s_ui_stream_mutex || !s_ui_stream_task) {
		return;
	}

	bool notify = false;
	if (xSemaphoreTake(s_ui_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
		if (s_ui_stream.req && stream_sid_matches(s_ui_stream.sid, sid)) {
			s_ui_stream.client_close = true;
			notify = true;
		}
		xSemaphoreGive(s_ui_stream_mutex);
	}

	if (notify) {
		xTaskNotifyGive(s_ui_stream_task);
	}
}

static bool ui_stream_wait_idle(uint32_t timeout_ms)
{
	uint32_t start = ms_now();

	for (;;) {
		bool idle = true;
		if (xSemaphoreTake(s_ui_stream_mutex, pdMS_TO_TICKS(100)) != pdTRUE) {
			return false;
		}
		if (s_ui_stream.req) {
			s_ui_stream.client_close = true;
			idle = false;
		}
		xSemaphoreGive(s_ui_stream_mutex);

		if (idle) {
			return true;
		}
		ui_stream_notify();
		if ((uint32_t)(ms_now() - start) >= timeout_ms) {
			return false;
		}
		vTaskDelay(pdMS_TO_TICKS(40));
	}
}

static void ui_stream_task(void *arg)
{
	(void)arg;

	for (;;) {
		httpd_req_t *req = NULL;
		bool headers_sent = false;
		bool client_close = false;
		bool include_tasks = false;
		uint32_t last_sent_seq = 0;
		uint32_t last_task_request_ms = 0;
		uint32_t current_seq = s_ui_stream_seq;

		if (!s_ui_stream_mutex ||
		    xSemaphoreTake(s_ui_stream_mutex, pdMS_TO_TICKS(100)) != pdTRUE) {
			ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(UI_STREAM_HEARTBEAT_MS));
			continue;
		}
		req = s_ui_stream.req;
		headers_sent = s_ui_stream.headers_sent;
		client_close = s_ui_stream.client_close;
		include_tasks = s_ui_stream.include_tasks;
		last_sent_seq = s_ui_stream.seq;
		last_task_request_ms = s_ui_stream.last_task_request_ms;
		current_seq = s_ui_stream_seq;
		xSemaphoreGive(s_ui_stream_mutex);

		if (!req) {
			ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
			continue;
		}

		if (client_close) {
			if (xSemaphoreTake(s_ui_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
				if (s_ui_stream.req == req) {
					memset(&s_ui_stream, 0, sizeof(s_ui_stream));
				}
				xSemaphoreGive(s_ui_stream_mutex);
			}
			ui_stream_complete(req);
			continue;
		}

		uint32_t now = ms_now();
		if (include_tasks &&
		    (last_task_request_ms == 0 ||
		     (uint32_t)(now - last_task_request_ms) >= UI_TASK_REFRESH_MS)) {
			uint8_t task_mac[6];
			selection_snapshot(task_mac, NULL, 0);
			(void)request_fresh_tasks_for_mac(task_mac);
			if (xSemaphoreTake(s_ui_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
				if (s_ui_stream.req == req) {
					s_ui_stream.last_task_request_ms = now;
				}
				xSemaphoreGive(s_ui_stream_mutex);
			}
			last_task_request_ms = now;
			ui_stream_mark_changed();
			current_seq = s_ui_stream_seq;
		}

		esp_err_t err = ESP_OK;
		if (!headers_sent) {
			err = ui_stream_send_preamble(req);
			if (err == ESP_OK &&
			    xSemaphoreTake(s_ui_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
				if (s_ui_stream.req == req) {
					s_ui_stream.headers_sent = true;
				}
				xSemaphoreGive(s_ui_stream_mutex);
			}
		}

		bool sent_snapshot = false;
		if (err == ESP_OK && (!headers_sent || last_sent_seq != current_seq)) {
			err = ui_stream_send_snapshot(req, current_seq);
			sent_snapshot = (err == ESP_OK);
		} else if (err == ESP_OK) {
			err = ui_stream_send_heartbeat(req);
		}

		if (err == ESP_OK) {
			if (xSemaphoreTake(s_ui_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
				if (s_ui_stream.req == req && sent_snapshot) {
					s_ui_stream.seq = current_seq;
				}
				xSemaphoreGive(s_ui_stream_mutex);
			}
			uint32_t wait_ms = UI_STREAM_HEARTBEAT_MS;
			if (include_tasks && last_task_request_ms != 0) {
				uint32_t elapsed =
					(uint32_t)(ms_now() - last_task_request_ms);
				if (elapsed >= UI_TASK_REFRESH_MS) {
					wait_ms = 1;
				} else {
					uint32_t until_refresh =
						UI_TASK_REFRESH_MS - elapsed;
					if (until_refresh < wait_ms) {
						wait_ms = until_refresh;
					}
				}
			}
			ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(wait_ms));
			continue;
		}

		if (xSemaphoreTake(s_ui_stream_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
			if (s_ui_stream.req == req) {
				memset(&s_ui_stream, 0, sizeof(s_ui_stream));
			}
			xSemaphoreGive(s_ui_stream_mutex);
		}
		ui_stream_complete(req);
	}
}

static esp_err_t http_ui_stream_busy(httpd_req_t *req)
{
	httpd_resp_set_status(req, "503 Stream Busy");
	httpd_resp_set_type(req, "text/plain");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, "ui stream busy\n", HTTPD_RESP_USE_STRLEN);
}

static esp_err_t http_ui_stream_get(httpd_req_t *req)
{
	if (!s_ui_stream_mutex || !s_ui_stream_task) {
		httpd_resp_set_status(req, "503 Stream Unavailable");
		httpd_resp_set_type(req, "text/plain");
		httpd_resp_set_hdr(req, "Cache-Control", "no-store");
		return httpd_resp_send(req, "ui stream unavailable\n", HTTPD_RESP_USE_STRLEN);
	}

	char sid[STREAM_SID_MAX];
	stream_sid_from_req(req, sid, sizeof(sid));
	bool include_tasks = false;
	char query[96] = {0};
	if (httpd_req_get_url_query_str(req, query, sizeof(query)) == ESP_OK) {
		include_tasks = query_bool_value(query, "tasks");
	}

	if (!ui_stream_wait_idle(1400)) {
		return http_ui_stream_busy(req);
	}

	httpd_req_t *async_req = NULL;
	esp_err_t err = httpd_req_async_handler_begin(req, &async_req);
	if (err != ESP_OK) {
		return err;
	}

	if (xSemaphoreTake(s_ui_stream_mutex, pdMS_TO_TICKS(100)) != pdTRUE) {
		ui_stream_complete(async_req);
		return ESP_FAIL;
	}
	if (s_ui_stream.req != NULL) {
		xSemaphoreGive(s_ui_stream_mutex);
		httpd_resp_set_status(async_req, "503 Stream Busy");
		httpd_resp_set_type(async_req, "text/plain");
		httpd_resp_set_hdr(async_req, "Cache-Control", "no-store");
		(void)httpd_resp_send(async_req, "ui stream busy\n", HTTPD_RESP_USE_STRLEN);
		ui_stream_complete(async_req);
		return ESP_OK;
	}
	s_ui_stream.req = async_req;
	s_ui_stream.seq = 0;
	s_ui_stream.last_task_request_ms = 0;
	s_ui_stream.headers_sent = false;
	s_ui_stream.client_close = false;
	s_ui_stream.include_tasks = include_tasks;
	copy_packet_text(s_ui_stream.sid, sizeof(s_ui_stream.sid), sid, sizeof(sid));
	xSemaphoreGive(s_ui_stream_mutex);

	ui_stream_notify();
	return ESP_OK;
}

static esp_err_t http_stream_close_post(httpd_req_t *req)
{
	char q[96] = {0};
	char which[8] = "all";
	char sid[STREAM_SID_MAX];

	if (httpd_req_get_url_query_str(req, q, sizeof(q)) == ESP_OK) {
		(void)httpd_query_key_value(q, "which", which, sizeof(which));
	}
	stream_sid_from_req(req, sid, sizeof(sid));

	bool close_all = strcmp(which, "all") == 0;
	if (close_all || strcmp(which, "log") == 0) {
		log_stream_request_close(sid);
	}
	if (close_all || strcmp(which, "mesh") == 0) {
		mesh_stream_request_close(sid);
	}
	if (close_all || strcmp(which, "ui") == 0) {
		ui_stream_request_close(sid);
	}

	httpd_resp_set_type(req, "text/plain");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, "OK\n", HTTPD_RESP_USE_STRLEN);
}

static esp_err_t http_root_get(httpd_req_t *req)
{
	static const char html[] =
		"<!doctype html>\n"
		"<html><head><meta charset='utf-8'>\n"
		"<meta name='viewport' content='width=device-width, initial-scale=1'>\n"
		"<title>keeMASH logs</title>\n"
		"<style>\n"
		"body{font-family:monospace;background:#111;color:#ddd;margin:0;padding:0;height:100vh;overflow:hidden}\n"
		"#top{height:42px;padding:8px 10px;box-sizing:border-box;background:#1b1b1b;display:flex;gap:10px;align-items:center}\n"
		"#main{display:flex;height:calc(100vh - 42px);min-height:0}\n"
		"#logPane{position:relative;flex:1;min-width:0;min-height:0}\n"
		"#log{height:100%;overflow:auto;padding:10px;white-space:pre;box-sizing:border-box}\n"
		".logMode{display:inline-flex;align-items:center;justify-content:center;width:26px;height:26px;border:1px solid #444;border-radius:999px;background:#141414;color:#aaa;box-shadow:inset 0 1px 0 rgba(255,255,255,.05),0 1px 4px rgba(0,0,0,.3)}\n"
		".streamDot{width:9px;height:9px;border-radius:50%;background:#777;box-shadow:0 0 8px #777}\n"
		".streamLive{border-color:#15633a;color:#7dffb2}.streamLive .streamDot{background:#00ff7f;box-shadow:0 0 12px #00ff7f}\n"
		".streamPoll{border-color:#76611a;color:#ffd666}.streamPoll .streamDot{background:#ffcc00;box-shadow:0 0 10px #ffcc00}\n"
		".streamRetry{border-color:#1f5d80;color:#7fd7ff}.streamRetry .streamDot{background:#39bfff;box-shadow:0 0 12px #39bfff}\n"
		".streamErr{border-color:#743030;color:#ff8a8a}.streamErr .streamDot{background:#ff4d4d;box-shadow:0 0 10px #ff4d4d}\n"
		".streamOff{border-color:#333;color:#888}.streamOff .streamDot{background:#666;box-shadow:none}\n"
		"#tasks{display:none;width:370px;overflow:auto;border-left:1px solid #333;background:#151515;padding:10px;box-sizing:border-box}\n"
		"body.showTasks #tasks{display:block}\n"
		"#mesh{display:none;width:370px;overflow:auto;border-left:1px solid #333;background:#12171a;padding:10px;box-sizing:border-box}\n"
		"body.showMesh #mesh{display:block}\n"
		".ln{white-space:pre;margin:0;padding:0}\n"
		"button,select{font-family:monospace;font-size:14px;background:#24282d;color:#e8edf2;border:1px solid #3a424a;border-radius:7px;min-height:28px;box-sizing:border-box}\n"
		"button{padding:4px 10px;cursor:pointer;box-shadow:inset 0 1px 0 rgba(255,255,255,.06),0 1px 3px rgba(0,0,0,.25);transition:background .12s,border-color .12s,color .12s,transform .08s}\n"
		"button:hover:not(:disabled){background:#2f3740;border-color:#52606c;color:#fff}\n"
		"button:active:not(:disabled){transform:translateY(1px)}\n"
		"button:disabled{opacity:.45;cursor:not-allowed;box-shadow:none}\n"
		".topActive{color:#caffdf;background:#103724;border-color:#1d6e44}\n"
		".topActive:hover:not(:disabled){background:#145236;border-color:#25a765;color:#fff}\n"
		"select{padding:3px 8px;min-width:130px;background:#191d21;color:#dfe6ee}\n"
		".taskTop{display:grid;grid-template-columns:minmax(0,1fr) auto;grid-template-areas:'title mac' 'identity age' 'ota ota';gap:4px 10px;align-items:center;margin-bottom:10px;color:#eee}\n"
		".taskTitle{grid-area:title;white-space:nowrap}\n"
		".taskIdentity{grid-area:identity;display:flex;align-items:baseline;gap:8px;min-width:0}\n"
		".taskNode{color:#00ff7f;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}\n"
		".taskUptime{color:#aaa;white-space:nowrap;flex:0 0 auto}\n"
		".taskAge{grid-area:age;text-align:right;color:#aaa;font-size:11px;white-space:nowrap}\n"
		".taskMac{grid-area:mac;text-align:right;color:#ddd;font-size:11px;white-space:nowrap}\n"
		".otaBox{grid-area:ota;margin-top:3px;text-align:right}\n"
		".otaAction{display:flex;justify-content:flex-end;align-items:center;gap:6px}\n"
		".otaBtn{font-size:12px;min-height:25px;padding:3px 9px;text-transform:uppercase;color:#caffdf;background:#103724;border-color:#1d6e44}\n"
		".otaBtn:hover:not(:disabled){background:#145236;border-color:#25a765;color:#fff}\n"
		".rebootBtn{font-size:12px;min-height:25px;padding:3px 9px;text-transform:uppercase;color:#ffd8c7;background:#3a1d14;border-color:#7b3a25}\n"
		".rebootBtn:hover:not(:disabled){background:#5a2618;border-color:#d4663c;color:#fff}\n"
		".otaSlot{display:inline-flex;align-items:center;min-height:23px;padding:2px 7px;border:1px solid #3d4750;border-radius:999px;background:#191d21;color:#b9c4ce;font-size:11px}\n"
		".otaSlotA{border-color:#18784d;color:#88ffb6;background:#10271d}\n"
		".otaSlotB{border-color:#2b6594;color:#8bd0ff;background:#101f2b}\n"
		".otaSlotUnknown{border-color:#444;color:#888;background:#171717}\n"
		"#otaStatus{margin-top:4px;color:#aaa;max-width:180px;white-space:normal}\n"
		"#otaProg{width:140px;height:8px;margin-top:4px;display:none}\n"
		".cpu{color:#9ad;margin-bottom:8px}\n"
		".ram{color:#adb;margin:-4px 0 8px}\n"
		".flash{color:#dba;margin:-4px 0 8px}\n"
		".meshTop{display:flex;justify-content:space-between;align-items:center;margin-bottom:9px;color:#eef}\n"
		".meshTree{font-size:12px;line-height:1.35}\n"
		".meshItem{border-left:1px solid #33414a;margin-left:8px;padding:4px 0 4px 10px}\n"
		".meshName{color:#8bd0ff;font-weight:bold}.meshLocal .meshName{color:#00ff7f}\n"
		".meshMeta{color:#aab;font-size:11px}.meshBad{color:#ff8a8a}.meshWarn{color:#ffd666}\n"
		"table{width:100%;border-collapse:collapse;font-size:12px}\n"
		"th,td{border-bottom:1px solid #2c2c2c;padding:3px 4px;text-align:right;white-space:nowrap}\n"
		"th:first-child,td:first-child{text-align:left;max-width:150px;overflow:hidden;text-overflow:ellipsis}\n"
		".warn{color:#ffcc00}.bad{color:#ff4d4d}\n"
		".lvI{color:#00ff7f}\n"
		".lvW{color:#ffcc00}\n"
		".lvE{color:#ff4d4d}\n"
		".lvD{color:#66a3ff}\n"
		".lvV{color:#aaaaaa}\n"
		".ts{color:#66a3ff}\n"
		"@media(max-width:760px){#tasks,#mesh{position:fixed;right:0;top:42px;bottom:0;width:90vw;z-index:5;box-shadow:-8px 0 20px #000}}\n"
		"</style></head>\n"
		"<body>\n"
		"<div id='top'>\n"
		"<button id='freezeBtn' onclick='toggleFreeze()'>freeze: <span id=\"fz\">OFF</span></button>\n"
		"<button onclick='clearServer()'>clear</button>\n"
		"<button id='tasksBtn' onclick='toggleTasks()'>tasks: <span id=\"tm\">OFF</span></button>\n"
		"<button id='adminBtn' onclick='toggleAdmin()'>admin</button>\n"
		"<button id='meshBtn' onclick='toggleMesh()'>mesh: <span id=\"mm\">OFF</span></button>\n"
		"<select id='nodeSel'></select>\n"
		"<span id='logMode' class='logMode streamOff' title='log transport'><span class='streamDot'></span></span>\n"
		"<span id='st'>...</span>\n"
		"</div>\n"
		"<div id='main'>\n"
		"<div id='logPane'><div id='log'></div></div>\n"
		"<div id='mesh'><div class='meshTop'><b>Mesh tree</b><span id='meshState'>...</span></div><div id='meshTree' class='meshTree'>waiting for mesh</div></div>\n"
		"<div id='tasks'><div class='taskTop'><b class='taskTitle'>Task manager</b><div id='taskMac' class='taskMac'>...</div><div class='taskIdentity'><span id='taskNode' class='taskNode'></span><span id='taskUp' class='taskUptime'>up ?</span></div><div id='taskAge' class='taskAge'>...</div><div class='otaBox'><div class='otaAction'><button id='otaBtn' class='otaBtn' onclick='startOta()' disabled>update</button><button id='rebootBtn' class='rebootBtn' onclick='startReboot()' disabled>reboot</button><span id='otaSlot' class='otaSlot otaSlotUnknown'>A/B ?</span></div><div id='otaStatus'></div><progress id='otaProg' max='100' value='0'></progress></div></div><div id='taskCpu' class='cpu'>CPU ? / tasks ?/?</div><div id='taskRam' class='ram'>RAM int ? / PSRAM ?</div><div id='taskFlash' class='flash'>FLASH ? / app slot ? / NVS ?</div><div id='taskTable'></div></div>\n"
		"</div>\n"
		"<script>\n"
		"const pageSid=(Date.now().toString(36)+'-'+Math.random().toString(36).slice(2,10)).replace(/[^a-zA-Z0-9_-]/g,'');\n"
		"let freeze=false;\n"
		"let tasksVisible=false;\n"
		"let meshVisible=false;\n"
		"let cursor=0;\n"
		"let lastNodes='';\n"
		"let lastGoodNodes=[];\n"
		"const nodeDirectory=new Map();\n"
		"let pendingNodeSync=null;\n"
		"let pendingNodeKey='';\n"
		"let lastTasks='';\n"
		"let selectedMac='';\n"
		"let localMac='';\n"
		"let localApMac='';\n"
		"let otaEnabled=false;\n"
		"let otaSupported=false;\n"
		"let otaBusy=false;\n"
		"let rebootBusy=false;\n"
		"let adminPin='';\n"
		"let adminUnlocked=false;\n"
		"let otaStatusText='';\n"
		"let otaSlotText='A/B ?';\n"
		"let otaSlotClass='otaSlotUnknown';\n"
		"let logBusy=false;\n"
		"let nodesBusy=false;\n"
		"let tasksBusyReq=false;\n"
		"let otaStatusBusy=false;\n"
		"let controlPollBusy=false;\n"
		"let activeFetch=false;\n"
		"let logStream=null;\n"
		"let meshStream=null;\n"
		"let uiStream=null;\n"
		"let logStreamReady=false;\n"
		"let logStreamErrors=0;\n"
		"let meshStreamErrors=0;\n"
		"let uiStreamErrors=0;\n"
		"let pollFallbackUntil=0;\n"
		"let reselectBusy=false;\n"
		"let selectionBusy=false;\n"
		"function setTopActive(id,on){const b=document.getElementById(id);if(b)b.className=on?'topActive':''}\n"
		"function toggleFreeze(){freeze=!freeze;document.getElementById('fz').textContent=freeze?'ON':'OFF';setTopActive('freezeBtn',freeze)}\n"
		"function toggleTasks(){tasksVisible=!tasksVisible;document.body.classList.toggle('showTasks',tasksVisible);document.getElementById('tm').textContent=tasksVisible?'ON':'OFF';setTopActive('tasksBtn',tasksVisible);if(tasksVisible){clearTasksPanel();loadTasks(true);loadOtaStatus();loadUiStatus(true)}restartUiStream()}\n"
		"function updateAdminUi(){const b=document.getElementById('adminBtn');if(!b)return;b.textContent=adminUnlocked?'admin: ON':'admin';b.className=adminUnlocked?'topActive':''}\n"
		"function clearAdmin(){adminPin='';adminUnlocked=false;updateAdminUi();updateOtaUi()}\n"
		"async function toggleAdmin(){\n"
		"  if(adminUnlocked){clearAdmin();return;}\n"
		"  const pin=prompt('Admin PIN');\n"
		"  if(!pin)return;\n"
		"  try{const r=await fetch('/admin/check',{method:'POST',cache:'no-store',headers:{'X-OTA-PIN':pin}});let msg=await r.text();try{const j=JSON.parse(msg);msg=j.message||j.error||msg}catch(e){};if(!r.ok)throw new Error(msg||r.status);adminPin=pin;adminUnlocked=true;updateAdminUi();updateOtaUi();otaSetStatus(msg||'admin unlocked',false,0)}catch(e){clearAdmin();alert('Admin unlock failed: '+(e&&e.message?e.message:e))}\n"
		"}\n"
		"function toggleMesh(){meshVisible=!meshVisible;document.body.classList.toggle('showMesh',meshVisible);document.getElementById('mm').textContent=meshVisible?'ON':'OFF';setTopActive('meshBtn',meshVisible);if(meshVisible){loadMeshStatus('poll');startUiStream()}else document.getElementById('meshState').textContent='off'}\n"
		"function esc(s){s=String(s||'');return s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')}\n"
		"function pct(x){return x<0?'?':(x/10).toFixed(1)+'%'}\n"
		"function stackCls(w){if(w<128)return 'bad';if(w<256)return 'warn';return ''}\n"
		"function taskCountText(displayed,total,slots){let known=Number(total);if(!Number.isFinite(known)||known<displayed)known=(slots>=displayed?slots:displayed);return displayed+'/'+known}\n"
		"function pad2(n){return String(n).padStart(2,'0')}\n"
		"function fmtUptime(valid,sec){if(!valid)return 'up ?';sec=Math.max(0,Math.floor(Number(sec)||0));const d=Math.floor(sec/86400);sec%=86400;const h=Math.floor(sec/3600);sec%=3600;const m=Math.floor(sec/60);const s=sec%60;return 'up '+(d>0?d+'d ':'')+pad2(h)+':'+pad2(m)+':'+pad2(s)}\n"
		"function fmtKbNum(bytes){return Math.round((Number(bytes)||0)/1024)}\n"
		"function fmtKb(bytes){return fmtKbNum(bytes)+' KB'}\n"
		"function fmtMb(bytes){return Math.round((Number(bytes)||0)/1048576)+' MB'}\n"
		"function fmtUsedKb(free,total){free=Number(free)||0;total=Number(total)||0;if(total<=0)return '?';return fmtKb(Math.max(0,total-free))+'/'+fmtKb(total)+' used'}\n"
		"function fmtRamPool(label,valid,free,total){return valid&&Number(total)>0?label+' '+fmtUsedKb(free,total):label+' ?'}\n"
		"function fmtRam(j){if(!j.ram_valid)return 'RAM int ? / PSRAM ?';const iv=!!j.ram_internal_valid;const pv=!!j.ram_psram_valid;let s=iv?fmtRamPool('RAM int',true,j.ram_internal_free_bytes,j.ram_internal_total_bytes):fmtRamPool('RAM',true,j.ram_free_bytes,j.ram_total_bytes);if(pv)return s+' / '+fmtRamPool('PSRAM',true,j.ram_psram_free_bytes,j.ram_psram_total_bytes);if(iv){const cap=Number(j.ram_psram_expected_bytes)||0;return s+' / PSRAM inactive / cap '+(cap>0?fmtKb(cap):'?')}return s+' / PSRAM ?'}\n"
		"function fmtFlash(j){if(!j.flash_valid)return 'FLASH ? / app slot ? / NVS ?';const chip=Number(j.flash_chip_bytes)||0;const app=Number(j.app_used_bytes)||0;const slot=Number(j.app_partition_bytes)||0;const pct=slot>0?Math.round(app*100/slot)+'%':'?';const flash='FLASH '+fmtMb(chip)+' chip / app slot '+fmtKbNum(app)+'/'+fmtKbNum(slot)+' KB ('+pct+')';const nvs=j.nvs_valid?'NVS '+j.nvs_used_entries+'/'+j.nvs_total_entries+' used':'NVS ?';return flash+' / '+nvs}\n"
		"async function fetchTimeout(url,ms){\n"
		"  ms=Math.max(ms||0,12000);\n"
		"  const opt={cache:'no-store'};let timer=null;\n"
		"  if(window.AbortController){const c=new AbortController();opt.signal=c.signal;timer=setTimeout(()=>c.abort(),ms);}\n"
		"  try{return await fetch(url,opt);}finally{if(timer)clearTimeout(timer);}\n"
		"}\n"
		"async function controlFetch(url,ms){const start=Date.now();while(activeFetch){if(Date.now()-start>Math.max(ms||0,3000))throw new Error('fetch busy');await new Promise(r=>setTimeout(r,50));}activeFetch=true;try{return await fetchTimeout(url,ms)}finally{activeFetch=false}}\n"
		"function setLogMode(cls,text){const el=document.getElementById('logMode');if(el){el.className='logMode '+cls;el.title='log transport: '+(text||'off')}}\n"
		"function appendLogText(text,reset){const el=document.getElementById('log');if(reset)el.innerHTML='';if(text&&text.length>0)el.insertAdjacentHTML('beforeend',renderChunk(text));if(!freeze)el.scrollTop=el.scrollHeight}\n"
		"function notifyStreamClose(which){try{const url='/stream/close?which='+(which||'all')+'&sid='+encodeURIComponent(pageSid);if(navigator.sendBeacon){navigator.sendBeacon(url,'');return;}fetch(url,{method:'POST',cache:'no-store',keepalive:true}).catch(()=>{})}catch(e){}}\n"
		"function stopLogStream(notify){if(notify)notifyStreamClose('log');if(logStream){logStream.close();logStream=null;}logStreamReady=false;}\n"
		"function stopMeshStream(notify){if(notify)notifyStreamClose('mesh');if(meshStream){meshStream.close();meshStream=null;}document.getElementById('meshState').textContent='off'}\n"
		"function stopUiStream(notify){if(notify)notifyStreamClose('ui');if(uiStream){uiStream.close();uiStream=null;}}\n"
		"function restartUiStream(){stopUiStream(true);setTimeout(()=>{if(!otaBusy)startUiStream()},120)}\n"
		"function otaSlotName(label){if(label==='ota_0')return 'A';if(label==='ota_1')return 'B';return '?'}\n"
		"function otaSlotClassFor(label){if(label==='ota_0')return 'otaSlotA';if(label==='ota_1')return 'otaSlotB';return 'otaSlotUnknown'}\n"
		"function setOtaSlot(text,cls){otaSlotText=text||'A/B ?';otaSlotClass=cls||'otaSlotUnknown';const el=document.getElementById('otaSlot');if(el){el.textContent=otaSlotText;el.className='otaSlot '+otaSlotClass}}\n"
		"function updateOtaSlotFromStatus(j){const a=otaSlotName(j.running_label);const n=otaSlotName(j.update_label);if(a==='?'&&n==='?')setOtaSlot('A/B ?','otaSlotUnknown');else setOtaSlot(a+' active / '+n+' next',otaSlotClassFor(j.running_label))}\n"
		"function rememberedNode(){try{return localStorage.getItem('logSelectedMac')||''}catch(e){return ''}}\n"
		"function rememberedNodeTag(){try{return localStorage.getItem('logSelectedTag')||'node'}catch(e){return 'node'}}\n"
		"function genericNodeTag(tag){tag=String(tag||'').trim().toLowerCase();return !tag||tag==='node'||tag==='mesh'}\n"
		"function nodeTagKey(mac){return 'meshNodeTag-'+String(mac||'').toLowerCase()}\n"
		"function cachedNodeTag(mac){try{return localStorage.getItem(nodeTagKey(mac))||''}catch(e){return ''}}\n"
		"function cacheNodeTag(mac,tag){if(!mac||genericNodeTag(tag))return;try{localStorage.setItem(nodeTagKey(mac),tag)}catch(e){}}\n"
		"let nodeDirectoryLoaded=false;\n"
		"function ensureNodeDirectory(){if(nodeDirectoryLoaded)return;nodeDirectoryLoaded=true;try{const saved=JSON.parse(localStorage.getItem('meshNodeDirectory')||'[]');for(const n of saved){if(n&&n.mac)nodeDirectory.set(String(n.mac).toLowerCase(),{mac:String(n.mac).toLowerCase(),tag:String(n.tag||'node')})}}catch(e){}}\n"
		"function saveNodeDirectory(){try{const saved=Array.from(nodeDirectory.values()).map(n=>({mac:n.mac,tag:stableNodeTag(n)}));localStorage.setItem('meshNodeDirectory',JSON.stringify(saved))}catch(e){}}\n"
		"function stableNodeTag(n){const mac=String(n&&n.mac||'').toLowerCase();let tag=String(n&&n.tag||'').trim();if(!genericNodeTag(tag)){cacheNodeTag(mac,tag);return tag}const cached=cachedNodeTag(mac);if(cached)return cached;if(mac&&localMac&&mac===localMac)return 'node0';return mac?'node '+mac.slice(-4):'node'}\n"
		"function rememberNode(mac,tag){try{if(mac)localStorage.setItem('logSelectedMac',mac);if(tag)localStorage.setItem('logSelectedTag',tag);cacheNodeTag(mac,tag)}catch(e){}}\n"
		"function nodeInList(nodes,mac){return !!(mac&&(nodes||[]).some(n=>n.mac===mac))}\n"
		"async function reselectNode(mac){if(!mac||reselectBusy)return;reselectBusy=true;try{await controlFetch('/select?mac='+encodeURIComponent(mac),6000);lastNodes='';await loadUiStatus();}catch(e){}finally{reselectBusy=false}}\n"
		"function nodeStateLabel(n){if(n.loss_active)return 'lost';if(n.has_gap)return 'gap';const s=n.connectivity_state||'';if(s==='recent_rx_no_route')return 'route lost';if(s==='route_no_telemetry')return 'route';if(s==='offline')return 'offline';if(s==='stale')return 'stale';return n.proto==='lossless'?'lossless':(n.proto==='tunnel'?'tunnel':(n.proto==='v2'?'v2':(n.proto==='v1'?'v1':'')))}\n"
		"function mergeNodeSnapshot(nodes){ensureNodeDirectory();for(const raw of (nodes||[])){if(!raw||!raw.mac)continue;const mac=String(raw.mac).toLowerCase();const old=nodeDirectory.get(mac)||{};const merged=Object.assign({},old,raw,{mac:mac});merged.tag=stableNodeTag(merged);nodeDirectory.set(mac,merged)}saveNodeDirectory();return Array.from(nodeDirectory.values())}\n"
		"function nodeListKey(nodes,cur,waiting){return (cur||'')+'|'+(waiting?'1':'0')+'|'+(nodes||[]).map(n=>(n.mac||'')+'\\t'+stableNodeTag(n)).join('\\n')}\n"
		"function syncNodeOptions(s,nodes,rememberedMissing,remembered,rememberedTag,allowRemove){\n"
		"  const desired=[];\n"
		"  for(const n of nodes){if(n&&n.mac){const tag=stableNodeTag(n);desired.push({mac:n.mac,tag:tag,label:tag})}}\n"
		"  if(rememberedMissing){const tag=genericNodeTag(rememberedTag)?(cachedNodeTag(remembered)||('node '+remembered.slice(-4))):rememberedTag;desired.push({mac:remembered,tag:tag,label:tag});}\n"
		"  const existing=new Map(Array.from(s.options).map(o=>[o.value,o]));\n"
		"  for(const n of desired){let o=existing.get(n.mac);if(!o){o=document.createElement('option');o.value=n.mac;s.appendChild(o);existing.set(n.mac,o)}o.dataset.tag=n.tag;if(o.textContent!==n.label)o.textContent=n.label}\n"
		"  if(!allowRemove)return;\n"
		"  const keep=new Set(desired.map(n=>n.mac));\n"
		"  for(const o of Array.from(s.options)){if(!keep.has(o.value))o.remove()}\n"
		"  for(const n of desired){const o=existing.get(n.mac);if(o)s.appendChild(o)}\n"
		"}\n"
		"function applyNodes(j,raw,force){\n"
		"  if(!j)return;\n"
		"  const s=document.getElementById('nodeSel');\n"
		"  localMac=j.local_mac||localMac;localApMac=j.local_ap_mac||localApMac;let incoming=j.nodes||[];ensureNodeDirectory();let nodes=incoming.length?mergeNodeSnapshot(incoming):Array.from(nodeDirectory.values());if(!nodes.length)nodes=lastGoodNodes;if(nodes.length)lastGoodNodes=nodes.slice(0);const serverCur=j.selected_mac;const prev=s.value;let cur=(selectionBusy?(selectedMac||prev):serverCur)||prev||selectedMac;const remembered=rememberedNode();const rememberedTag=rememberedNodeTag();\n"
		"  const rememberedMissing=remembered&&remembered!==serverCur&&!nodeInList(nodes,remembered);\n"
		"  if(!selectionBusy&&remembered&&remembered!==serverCur&&nodeInList(nodes,remembered)){cur=remembered;if(!reselectBusy)setTimeout(()=>reselectNode(remembered),0)}\n"
		"  else if(!selectionBusy&&rememberedMissing){cur=remembered}\n"
		"  const key=nodeListKey(nodes,cur,rememberedMissing);const focused=document.activeElement===s&&!force;if(key===lastNodes&&!pendingNodeSync)return;if(focused&&key===pendingNodeKey)return;\n"
		"  selectedMac=cur||selectedMac;syncNodeOptions(s,nodes,rememberedMissing,remembered,rememberedTag,!focused);\n"
		"  if(focused){pendingNodeSync={j:j,raw:raw};pendingNodeKey=key}else{pendingNodeSync=null;pendingNodeKey='';lastNodes=key}\n"
		"  s.value=cur||prev;selectedMac=s.value||selectedMac;updateOtaUi();\n"
		"}\n"
		"function flushNodeOptions(){if(!pendingNodeSync)return;const p=pendingNodeSync;pendingNodeSync=null;pendingNodeKey='';lastNodes='';applyNodes(p.j,p.raw,true)}\n"
		"function errName(e){e=Number(e)||0;if(e===16399)return 'NO_ROUTE';if(e===259)return 'INVALID_STATE';return e?String(e):''}\n"
		"function recReasonName(r){r=Number(r)||0;const m=['','ack stale','tx/noack','rootless','no parent','parent disc','soft reconnect','mesh restart'];return m[r]||String(r)}\n"
		"function meshNodeMeta(n){const parts=[];parts.push(n.proto||'v1');if(n.layer)parts.push('L'+n.layer);if(typeof n.parent_rssi==='number'&&n.parent_rssi>-120)parts.push(n.parent_rssi+' dBm');if(n.mac!==localMac){const pingFresh=!!n.ping_valid&&!n.offline;parts.push(pingFresh?'ping '+Number(n.ping_ms)+' ms':'ping ?')}if(n.reliable_ready){parts.push(Number(n.rtt_ms)>0?'rtt '+Number(n.rtt_ms)+' ms':'rtt ?');parts.push(Number(n.rto_ms)>0?'rto '+Number(n.rto_ms)+' ms':'rto ?');parts.push('tx '+(n.tx_unacked||0));if(typeof n.rel_log_age_ms==='number'&&n.rel_log_age_ms>=0&&n.rel_log_age_ms<15000)parts.push('log v2');if(n.reorder_depth)parts.push('reorder '+n.reorder_depth);if(n.retry_count)parts.push('retry '+n.retry_count);if(n.overflow_count)parts.push('overflow '+n.overflow_count)}if(n.loss_active)parts.push('explicit lost '+n.lost_reason);else if(n.has_gap)parts.push('gap');else if(n.replay_count)parts.push('replayed');if(!n.loss_active&&n.lost_count)parts.push('lost history '+n.lost_count);parts.push('g/l/r '+(n.gap_count||0)+'/'+(n.lost_count||0)+'/'+(n.replay_count||0));if(n.diag_valid){if(n.boot_seq)parts.push('boot '+n.boot_seq);if(n.reset_reason)parts.push('rst '+n.reset_reason);const rc=(n.soft_reconnect_count||0)+(n.mesh_restart_count||0);if(rc)parts.push('reconnects '+rc);if(n.rootless_count)parts.push('rootless '+n.rootless_count);if(n.ack_stale_count)parts.push('ack stale '+n.ack_stale_count);if(n.tx_without_ack_count)parts.push('tx/noack '+n.tx_without_ack_count);const reason=recReasonName(n.last_recovery_reason);if(reason)parts.push(reason);const err=errName(n.last_mesh_send_err||n.last_remote_send_err||n.v2_ack_err||0);if(err)parts.push('err '+err)}if(n.recent_reboot)parts.push('recent reboot');const cs=n.connectivity_state||'';if(cs==='recent_rx_no_route'){const age=Number(n.telemetry_age_ms);parts.push('route lost');if(Number.isFinite(age)&&age>=0)parts.push('telemetry '+Math.floor(age/1000)+'s old')}else if(cs==='route_no_telemetry')parts.push('route · telemetry stale');else if(cs==='stale')parts.push('stale');else if(cs==='offline')parts.push('offline');return parts.join(' · ')}\n"
		"function renderMeshNode(n,byParent){let cls='meshItem '+(n.mac===localMac?'meshLocal ':'')+(n.offline?'meshBad ':(n.app_stale||n.stale)?'meshWarn ':'');let html='<div class=\"'+cls+'\"><div><span class=\"meshName\">'+esc(n.tag||'node')+'</span> <span class=\"meshMeta\">'+esc(n.mac||'')+'</span></div><div class=\"meshMeta\">'+esc(meshNodeMeta(n))+'</div>';const kids=byParent[n.mac]||[];for(const k of kids){html+=renderMeshNode(k,byParent)}return html+'</div>'}\n"
		"function meshStatusLabel(nodes){let online=0,stale=0,offline=0;for(const n of (nodes||[])){const s=n.connectivity_state||'';if(s==='offline'||n.offline)offline++;else if(s&&s!=='online'&&s!=='local')stale++;else if(n.app_stale||n.stale||!n.telemetry_fresh)stale++;else online++}return online+' online · '+stale+' stale · '+offline+' offline'}\n"
		"function applyMeshStatus(j,mode){const tree=document.getElementById('meshTree');const st=document.getElementById('meshState');const m=j&&j.mesh?j.mesh:j;if(!m||!m.nodes){tree.textContent='waiting for mesh';st.textContent='waiting for telemetry';return;}applyNodes(m,JSON.stringify(m));localApMac=m.local_ap_mac||localApMac;const nodes=(m.nodes||[]).map(raw=>nodeDirectory.get(String(raw.mac||'').toLowerCase())||raw);const byParent={},aliases={};let root=nodes.find(n=>n.mac===m.local_mac)||nodes[0];for(const n of nodes){if(n.mac)aliases[n.mac]=n;if(n.self_ap_mac)aliases[n.self_ap_mac]=n}if(root&&localApMac)aliases[localApMac]=root;for(const n of nodes){if(n===root)continue;const parent=n.parent_mac?aliases[n.parent_mac]:null;const owner=parent&&parent!==n?parent:root;if(owner)(byParent[owner.mac]=byParent[owner.mac]||[]).push(n)}tree.innerHTML=root?renderMeshNode(root,byParent):'waiting for route';st.textContent=meshStatusLabel(nodes)}\n"
		"async function loadMeshStatus(mode){const st=document.getElementById('meshState');try{if(!st.textContent||st.textContent==='...')st.textContent=mode||'poll';const r=await controlFetch('/mesh/status',6000);applyMeshStatus(await r.json(),mode||'poll')}catch(e){if(!st.textContent.includes('online'))st.textContent='retry'}}\n"
		"function applyUiStatus(j,mode){if(!j)return;applyNodes(j.nodes,JSON.stringify(j.nodes));if(tasksVisible&&j.tasks)applyTasks(j.tasks,selectedMac||'',JSON.stringify(j.tasks));if(tasksVisible&&j.ota)applyOta(j.ota);if(meshVisible&&j.nodes)applyMeshStatus(j.nodes,mode||'live')}\n"
		"function startUiStream(){if(uiStream||otaBusy)return;if(!window.EventSource){loadUiStatus();return;}try{uiStream=new EventSource('/ui/stream?sid='+encodeURIComponent(pageSid)+'&tasks='+(tasksVisible?'1':'0'))}catch(e){uiStream=null;loadUiStatus();return;}uiStream.addEventListener('ui',e=>{try{uiStreamErrors=0;applyUiStatus(JSON.parse(e.data||'{}'),'live')}catch(x){}});uiStream.onopen=()=>{uiStreamErrors=0};uiStream.onerror=()=>{uiStreamErrors++;stopUiStream(false);const st=document.getElementById('meshState');if(meshVisible&&!st.textContent.includes('online'))st.textContent='retry';const d=Math.min(30000,2000*uiStreamErrors);setTimeout(()=>{loadUiStatus();if(!otaBusy)startUiStream()},d)}}\n"
		"function startMeshStream(){startUiStream();if(meshVisible)loadMeshStatus('poll')}\n"
		"function applyOta(j){\n"
		"  if(!j)return;\n"
		"  const local=isLocalSelected();otaEnabled=!!j.enabled;otaSupported=local||!!j.supported;\n"
		"  if(local){updateOtaSlotFromStatus(j);otaStatusText=otaEnabled?'':'PIN not set';}\n"
		"  else{const hasSlot=!!(j.running_label||j.update_label||j.running_size||j.update_size);if(otaSupported||hasSlot)updateOtaSlotFromStatus(j);else setOtaSlot('A/B ?','otaSlotUnknown');const mode='OTA v2';if(!otaSupported)otaStatusText=j.last_error||'';else if(j.busy&&j.total_bytes>0)otaStatusText='remote '+mode+' '+Math.round((j.written_bytes||0)*100/j.total_bytes)+'%';else if(j.state==='failed')otaStatusText=j.last_error||'remote failed';else if(j.state==='success'||j.state==='rebooting')otaStatusText=j.last_result||j.state;else otaStatusText='';}\n"
		"  updateOtaUi();\n"
		"}\n"
		"function applyTasks(j,mac,raw){\n"
		"  if(!j)return;\n"
		"  if(mac!==selectedMac||(j.mac&&String(j.mac).toLowerCase()!==selectedMac))return;\n"
		"  const txt=raw||JSON.stringify(j);if(txt===lastTasks)return;lastTasks=txt;\n"
		"  const box=document.getElementById('taskTable');const up=fmtUptime(j.uptime_valid,j.uptime_s);\n"
		"  setTaskHeader(j.tag||'node',j.mac||mac,'no data',up);document.getElementById('taskRam').textContent=fmtRam(j);document.getElementById('taskFlash').textContent=fmtFlash(j);\n"
		"  if(!j.valid){box.textContent=j.route_ready===false?'waiting for node route':'waiting for STACKMON';document.getElementById('taskCpu').textContent='CPU ? / tasks ?/?';return;}\n"
		"  const tasks=j.tasks||[];const slots=typeof j.slot_count==='number'?j.slot_count:-1;const total=typeof j.task_total==='number'?j.task_total:-1;tasks.sort((a,b)=>(b.cpu_x10-a.cpu_x10)||(a.free_words-b.free_words));\n"
		"  let rows='';for(const t of tasks){const cls=stackCls(t.free_words);rows+='<tr'+(cls?' class='+cls:'')+'><td>'+esc(t.name)+'</td><td>'+t.prio+'</td><td>'+pct(t.cpu_x10)+'</td><td>'+t.free_words+'</td></tr>';}\n"
		"  document.getElementById('taskCpu').textContent='CPU '+(j.cpu_valid?pct(j.cpu_load_x10):'?')+' / tasks '+taskCountText(tasks.length,total,slots);let age=Math.floor((j.age_ms||0)/1000)+'s ago';if(j.route_ready===false)age='route lost · '+age;else if(j.fresh===false)age='stale · '+age;setTaskHeader(j.tag||'node',j.mac||mac,age,up);\n"
		"  box.innerHTML='<table><thead><tr><th>task</th><th>prio</th><th>cpu</th><th>free words</th></tr></thead><tbody>'+rows+'</tbody></table>';\n"
		"}\n"
		"function startLogStream(){\n"
		"  if(otaBusy||logStream)return;\n"
		"  if(!window.EventSource){setLogMode('streamPoll','poll');return;}\n"
		"  setLogMode('streamRetry','stream');\n"
		"  try{logStream=new EventSource('/log/stream?from='+cursor+'&sid='+encodeURIComponent(pageSid));}catch(e){setLogMode('streamPoll','poll');pollFallbackUntil=Date.now()+15000;return;}\n"
		"  logStream.onopen=()=>{logStreamReady=true;logStreamErrors=0;setLogMode('streamLive','stream');document.getElementById('st').textContent='LIVE'};\n"
		"  logStream.onmessage=(e)=>{if(e.lastEventId)cursor=parseInt(e.lastEventId)||cursor;appendLogText((e.data||'')+'\\n',false);document.getElementById('st').textContent='LIVE'};\n"
		"  logStream.addEventListener('reset',(e)=>{if(e.lastEventId)cursor=parseInt(e.lastEventId)||0;appendLogText('',true);setLogMode('streamLive','stream')});\n"
		"  logStream.onerror=()=>{logStreamReady=false;logStreamErrors++;setLogMode(logStreamErrors>=2?'streamPoll':'streamRetry',logStreamErrors>=2?'poll':'retry');document.getElementById('st').textContent='RETRY';stopLogStream(false);pollFallbackUntil=Date.now()+8000;tick();const d=Math.min(12000,1200*logStreamErrors);setTimeout(()=>{if(!otaBusy&&Date.now()>pollFallbackUntil-1000){pollFallbackUntil=0;startLogStream()}},d)};\n"
		"}\n"
		"function setTaskHeader(tag,mac,age,up){document.getElementById('taskNode').textContent=tag||'';document.getElementById('taskUp').textContent=up||'up ?';document.getElementById('taskMac').textContent=mac||'...';document.getElementById('taskAge').textContent=age||'...'}\n"
		"function clearTasksPanel(){lastTasks='';setTaskHeader('',selectedMac,'...','up ?');document.getElementById('taskCpu').textContent='CPU ? / tasks ?/?';document.getElementById('taskRam').textContent='RAM int ? / PSRAM ?';document.getElementById('taskFlash').textContent='FLASH ? / app slot ? / NVS ?';document.getElementById('taskTable').textContent='waiting for STACKMON'}\n"
		"function isLocalSelected(){return !!(localMac&&selectedMac&&localMac===selectedMac)}\n"
		"function selectedNodeTag(){const s=document.getElementById('nodeSel');const o=s&&s.selectedOptions&&s.selectedOptions[0];return o?(o.dataset.tag||o.textContent||'node'):'node'}\n"
		"function selectedOtaTarget(){return isLocalSelected()?'node0':(selectedNodeTag()||'node')}\n"
		"function otaFileKey(){return 'ota-bin-'+(isLocalSelected()?'node0':(selectedMac||selectedNodeTag()||'remote'))}\n"
		"function updateOtaUi(){\n"
		"  const b=document.getElementById('otaBtn');const rb=document.getElementById('rebootBtn');const s=document.getElementById('otaStatus');const local=isLocalSelected();\n"
		"  if(!b||!rb||!s)return;\n"
		"  if(!local&&!otaSupported){b.disabled=true;rb.disabled=true;s.textContent=otaStatusText||'';setOtaSlot(otaSlotText,otaSlotClass);return;}\n"
		"  if(!otaEnabled){b.disabled=true;rb.disabled=true;s.textContent='PIN not set';setOtaSlot(otaSlotText,otaSlotClass);return;}\n"
		"  const rebootSupported=local||otaSupported;\n"
		"  b.disabled=otaBusy||rebootBusy||!adminUnlocked||!otaSupported;rb.disabled=otaBusy||rebootBusy||!adminUnlocked||!rebootSupported;s.textContent=otaSupported&&adminUnlocked?(otaStatusText||''):'';setOtaSlot(otaSlotText,otaSlotClass);\n"
		"}\n"
		"function otaSetStatus(text,showProg,pctVal){\n"
		"  otaStatusText=text||'';\n"
		"  const p=document.getElementById('otaProg');\n"
		"  if(p){p.style.display=showProg?'inline-block':'none';if(typeof pctVal==='number')p.value=Math.max(0,Math.min(100,pctVal));}\n"
		"  updateOtaUi();\n"
		"}\n"
		"function idbReq(req){return new Promise((resolve,reject)=>{req.onsuccess=()=>resolve(req.result);req.onerror=()=>reject(req.error)})}\n"
		"function otaDb(){return new Promise((resolve,reject)=>{const r=indexedDB.open('node0OtaDb',1);r.onupgradeneeded=()=>r.result.createObjectStore('files');r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error)})}\n"
		"async function otaGetHandle(){try{const db=await otaDb();return await idbReq(db.transaction('files','readonly').objectStore('files').get(otaFileKey()))}catch(e){return null}}\n"
		"async function otaSaveHandle(h){try{const db=await otaDb();await idbReq(db.transaction('files','readwrite').objectStore('files').put(h,otaFileKey()))}catch(e){}}\n"
		"function chooseFileInput(){return new Promise(resolve=>{const i=document.createElement('input');i.type='file';i.accept='.bin,application/octet-stream';i.onchange=()=>{const f=i.files&&i.files[0];if(f)localStorage.setItem('otaLastFile-'+otaFileKey(),JSON.stringify({name:f.name,size:f.size,mtime:f.lastModified}));resolve(f||null)};i.click()})}\n"
		"async function chooseOtaFile(){\n"
		"  if(window.showOpenFilePicker&&window.indexedDB){\n"
		"    const old=await otaGetHandle();\n"
		"    if(old){try{let perm=await old.queryPermission({mode:'read'});if(perm!=='granted')perm=await old.requestPermission({mode:'read'});if(perm==='granted'){const f=await old.getFile();if(confirm('Use saved firmware file for '+selectedOtaTarget()+': '+f.name+'?\\nCancel to choose another file.'))return f;}}catch(e){}}\n"
		"    try{const hs=await showOpenFilePicker({multiple:false,types:[{description:'ESP-IDF firmware',accept:{'application/octet-stream':['.bin']}}]});if(hs&&hs[0]){await otaSaveHandle(hs[0]);return await hs[0].getFile();}}catch(e){return null;}\n"
		"  }\n"
		"  return chooseFileInput();\n"
		"}\n"
		"function safeHeader(s){return String(s||'').replace(/[^\\x20-\\x7e]/g,'?').slice(0,80)}\n"
		"async function loadOtaStatus(){\n"
		"  if(otaBusy||!tasksVisible||otaStatusBusy)return;\n"
		"  const local=isLocalSelected();\n"
		"  otaStatusBusy=true;\n"
		"  try{const url=local?'/ota/status':'/ota/remote/status?mac='+encodeURIComponent(selectedMac||'');const r=await controlFetch(url,6000);applyOta(await r.json());}catch(e){otaEnabled=false;otaSupported=false;otaStatusText='OTA status error';setOtaSlot('A/B ?','otaSlotUnknown');updateOtaUi();}finally{otaStatusBusy=false;}\n"
		"}\n"
		"async function startOta(){\n"
		"  if(otaBusy)return;\n"
		"  const local=isLocalSelected();const target=selectedOtaTarget();\n"
		"  await loadOtaStatus();\n"
		"  if(!local&&!otaSupported){return;}\n"
		"  if(!otaEnabled){alert('OTA is disabled. Set CONFIG_NODE0_OTA_PIN locally and rebuild.');return;}\n"
		"  if(!adminUnlocked||!adminPin){alert('Unlock admin first.');return;}\n"
		"  const file=await chooseOtaFile();\n"
		"  if(!file)return;\n"
		"  if(!file.name.toLowerCase().endsWith('.bin')&&!confirm('Selected file is not .bin. Continue anyway?'))return;\n"
		"  if(!confirm('Upload '+file.name+' ('+fmtKb(file.size)+') to '+target+' and reboot?'))return;\n"
		"  notifyStreamClose('all');stopLogStream();stopMeshStream();stopUiStream();\n"
		"  otaBusy=true;lastNodes='';lastTasks='';otaSetStatus('OTA uploading 0%',true,0);\n"
		"  const xhr=new XMLHttpRequest();\n"
		"  xhr.open('POST',local?'/ota':'/ota/remote?mac='+encodeURIComponent(selectedMac||''));\n"
		"  xhr.setRequestHeader('Content-Type','application/octet-stream');\n"
		"  xhr.setRequestHeader('X-OTA-PIN',adminPin);\n"
		"  xhr.setRequestHeader('X-OTA-Filename',safeHeader(file.name));\n"
		"  xhr.upload.onprogress=(e)=>{if(e.lengthComputable){const pct=Math.round(e.loaded*100/e.total);otaSetStatus((!local&&pct>=100)?'OTA relaying to mesh...':'OTA uploading '+pct+'%',true,pct)}};\n"
		"  xhr.onload=()=>{let msg=xhr.responseText||'';try{const j=JSON.parse(msg);msg=j.message||j.error||msg}catch(e){};if(xhr.status>=200&&xhr.status<300){otaSetStatus(msg||'OTA OK, rebooting',false,100);if(local){adminPin='';adminUnlocked=false;updateAdminUi();setTimeout(()=>location.reload(),9000)}else{otaBusy=false;updateOtaUi();setTimeout(()=>{loadNodes();startUiStream();startLogStream();},3000)}}else{otaBusy=false;if(xhr.status===403){clearAdmin();alert('Admin expired or bad PIN. Unlock admin again.')}otaSetStatus('OTA failed: '+(msg||xhr.status),false,0);startUiStream();startLogStream()}};\n"
		"  xhr.onerror=()=>{otaBusy=false;otaSetStatus('OTA network error',false,0);startUiStream();startLogStream()};\n"
		"  xhr.send(file);\n"
		"}\n"
		"async function startReboot(){\n"
		"  if(otaBusy||rebootBusy)return;\n"
		"  const local=isLocalSelected();const target=selectedOtaTarget();\n"
		"  await loadOtaStatus();\n"
		"  if(!local&&!otaSupported){return;}\n"
		"  if(!otaEnabled){alert('Reboot is disabled. Set CONFIG_NODE0_OTA_PIN locally and rebuild.');return;}\n"
		"  if(!adminUnlocked||!adminPin){alert('Unlock admin first.');return;}\n"
		"  if(!confirm('Reboot '+target+' now?'))return;\n"
		"  notifyStreamClose('all');stopLogStream();stopMeshStream();stopUiStream();\n"
		"  rebootBusy=true;otaBusy=true;otaSetStatus('rebooting '+target+'...',false,0);\n"
		"  const url=local?'/reboot':'/reboot/remote?mac='+encodeURIComponent(selectedMac||'');\n"
		"  try{const r=await fetch(url,{method:'POST',cache:'no-store',headers:{'X-OTA-PIN':adminPin}});let msg=await r.text();try{const j=JSON.parse(msg);msg=j.message||j.error||msg}catch(e){};if(!r.ok){if(r.status===403){clearAdmin();alert('Admin expired or bad PIN. Unlock admin again.')}throw new Error(msg||r.status)}otaSetStatus(msg||('rebooting '+target),false,100);if(local){adminPin='';adminUnlocked=false;updateAdminUi();setTimeout(()=>location.reload(),9000)}else{otaBusy=false;rebootBusy=false;updateOtaUi();setTimeout(()=>{loadNodes();startUiStream();startLogStream();},3000)}}catch(e){rebootBusy=false;otaBusy=false;otaSetStatus('reboot failed: '+(e&&e.message?e.message:e),false,0);startUiStream();startLogStream()}\n"
		"}\n"
		"function lvlClassByRest(rest){\n"
		"  if(!rest||rest.length===0) return '';\n"
		"  const c=rest[0];\n"
		"  if(c==='I') return 'lvI';\n"
		"  if(c==='W') return 'lvW';\n"
		"  if(c==='E') return 'lvE';\n"
		"  if(c==='D') return 'lvD';\n"
		"  if(c==='V') return 'lvV';\n"
		"  return '';\n"
		"}\n"
		"function renderChunk(text){\n"
		"  const lines=text.split('\\n');\n"
		"  let out='';\n"
		"  for(let raw of lines){\n"
		"    if(raw===undefined||raw===null) continue;\n"
		"    raw=raw.replace(/\\r/g,'');\n"
		"    if(raw.trim().length===0) continue; // drop fake empty chunk lines\n"
		"\n"
		"    let ts='';\n"
		"    let rest=raw;\n"
		"    if(raw[0]==='['){\n"
		"      const k=raw.indexOf(']');\n"
		"      if(k>0 && k<40){\n"
		"        ts=raw.slice(0,k+1);\n"
		"        rest=raw.slice(k+1).trimStart();\n"
		"      }\n"
		"    }\n"
		"\n"
		"    const cls=lvlClassByRest(rest);\n"
		"    if(ts){\n"
		"      out+=`<div class=\"ln ${cls}\"><span class=\"ts\">${esc(ts)}</span> ${esc(rest)}</div>`;\n"
		"    }else{\n"
		"      out+=`<div class=\"ln ${cls}\">${esc(rest)}</div>`;\n"
		"    }\n"
		"  }\n"
		"  return out;\n"
		"}\n"
		"async function tick(){\n"
		"  if(otaBusy||logBusy)return;\n"
		"  if(window.EventSource&&Date.now()>pollFallbackUntil){if(!logStream)startLogStream();if(logStream)return;}\n"
		"  logBusy=true;\n"
		"  try{\n"
		"    setLogMode('streamPoll','poll');\n"
		"    const r=await controlFetch('/log?from='+cursor,7000);\n"
		"    const next=r.headers.get('X-Log-Next');\n"
		"    const reset=r.headers.get('X-Log-Reset');\n"
		"    const t=await r.text();\n"
		"    appendLogText(t,reset==='1');\n"
		"    if(next) cursor=parseInt(next);\n"
		"    document.getElementById('st').textContent='OK';\n"
		"  }catch(e){setLogMode('streamErr','error');document.getElementById('st').textContent='ERR'}finally{logBusy=false;}\n"
		"}\n"
		"async function loadNodes(force){\n"
		"  if(otaBusy||nodesBusy||selectionBusy)return;\n"
		"  if(!force&&uiStream&&uiStream.readyState===EventSource.OPEN&&lastGoodNodes.length)return;\n"
		"  nodesBusy=true;\n"
		"  try{\n"
		"    const r=await controlFetch('/node-list',6000);\n"
		"    const txt=await r.text();\n"
		"    applyNodes(JSON.parse(txt),txt);\n"
		"  }catch(e){}finally{nodesBusy=false;}\n"
		"}\n"
		"async function onNodeSel(){\n"
		"  const s=document.getElementById('nodeSel');\n"
		"  const mac=s.value;\n"
		"  if(!mac||mac===selectedMac){rememberNode(mac,selectedNodeTag());return;}\n"
		"  selectionBusy=true;\n"
		"  selectedMac=mac;\n"
		"  rememberNode(mac,selectedNodeTag());\n"
		"  otaEnabled=false;otaSupported=false;otaStatusText='';setOtaSlot('A/B ?','otaSlotUnknown');\n"
		"  clearTasksPanel();\n"
		"  updateOtaUi();\n"
		"  stopLogStream(true);\n"
		"  cursor=0;\n"
		"  document.getElementById('log').innerHTML='';\n"
		"  try{await controlFetch('/select?mac='+mac,6000);}catch(e){}\n"
		"  logStreamErrors=0;pollFallbackUntil=Date.now()+2500;await tick();setTimeout(()=>{pollFallbackUntil=0;startLogStream()},900);\n"
		"  selectionBusy=false;lastNodes='';\n"
		"  if(tasksVisible){loadTasks(true);loadOtaStatus();loadUiStatus(true)}\n"
		"}\n"
		"async function clearServer(){\n"
		"  cursor=0;\n"
		"  try{await controlFetch('/clear',6000);}catch(e){}\n"
		"  document.getElementById('log').innerHTML='';\n"
		"  logStreamErrors=0;\n"
		"}\n"
		"async function loadTasks(fresh){\n"
		"  if(!tasksVisible||otaBusy||tasksBusyReq) return;\n"
		"  if(uiStream&&!fresh) return;\n"
		"  tasksBusyReq=true;\n"
		"  try{\n"
		"    const mac=selectedMac||document.getElementById('nodeSel').value||'';\n"
		"    let url='/tasks'+(mac?'?mac='+encodeURIComponent(mac):'');if(fresh)url+=(url.indexOf('?')>=0?'&':'?')+'fresh=1';\n"
		"    const r=await controlFetch(url,6000);\n"
		"    const txt=await r.text();\n"
		"    applyTasks(JSON.parse(txt),mac,txt);\n"
		"  }catch(e){document.getElementById('taskCpu').textContent='CPU ? / tasks ?/?';document.getElementById('taskRam').textContent='RAM int ? / PSRAM ?';document.getElementById('taskFlash').textContent='FLASH ? / app slot ? / NVS ?'}finally{tasksBusyReq=false;}\n"
		"}\n"
		"async function loadUiStatus(fresh){\n"
		"  if(controlPollBusy||otaBusy||selectionBusy||uiStream)return;\n"
		"  const s=document.getElementById('nodeSel');\n"
		"  controlPollBusy=true;\n"
		"  try{\n"
		"    const mac=selectedMac||s.value||'';const detail=tasksVisible?'1':'0';\n"
		"    const url='/ui/status?tasks='+detail+'&ota='+detail+(fresh?'&fresh=1':'')+(mac?'&mac='+encodeURIComponent(mac):'');\n"
		"    const r=await controlFetch(url,7000);const txt=await r.text();const j=JSON.parse(txt);\n"
		"    applyNodes(j.nodes,JSON.stringify(j.nodes));\n"
		"    if(tasksVisible){applyTasks(j.tasks,mac,JSON.stringify(j.tasks));applyOta(j.ota);}\n"
		"  }catch(e){}finally{controlPollBusy=false;}\n"
		"}\n"
		"async function controlPoll(){await loadUiStatus()}\n"
		"document.getElementById('nodeSel').addEventListener('change',(e)=>{\n"
		"  if(!e.isTrusted) return;\n"
		"  onNodeSel();\n"
		"});\n"
		"document.getElementById('nodeSel').addEventListener('blur',flushNodeOptions);\n"
		"window.addEventListener('pagehide',()=>{adminPin='';adminUnlocked=false;notifyStreamClose('all');stopLogStream();stopMeshStream();stopUiStream()});\n"
		"selectedMac=rememberedNode()||selectedMac;\n"
		"function taskLinkMac(hash){const match=/^#tasks=([0-9a-f]{12})$/i.exec(hash||'');return match?match[1].toLowerCase():''}\n"
		"const taskLinkTarget=taskLinkMac(location.hash);if(taskLinkTarget){selectedMac=taskLinkTarget;rememberNode(taskLinkTarget,cachedNodeTag(taskLinkTarget)||'node');tasksVisible=true;document.body.classList.add('showTasks');document.getElementById('tm').textContent='ON';setTopActive('tasksBtn',true);clearTasksPanel()}\n"
		"updateAdminUi();\n"
		"pollFallbackUntil=Date.now()+16000;\n"
		"setInterval(tick," STR(WEB_POLL_MS) ");\n"
		"setInterval(()=>loadTasks(false)," STR(TASKS_FAST_POLL_MS) ");\n"
		"setInterval(()=>loadNodes(false)," STR(NODE_LIST_POLL_MS) ");\n"
		"setInterval(controlPoll," STR(UI_CONTROL_POLL_MS) ");\n"
		"loadNodes(true).finally(()=>loadUiStatus(!!taskLinkTarget).finally(()=>{startUiStream();setTimeout(tick,350)}));\n"
		"</script>\n"
		"</body></html>\n";

	httpd_resp_set_type(req, "text/html");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, html, HTTPD_RESP_USE_STRLEN);
}

static void url_decode(char *s)
{
	char *w = s;
	for (char *r = s; *r; r++) {
		if (*r == '%' && r[1] && r[2]) {
			int hi = (r[1] >= '0' && r[1] <= '9') ? r[1] - '0' : (r[1] | 32) - 'a' + 10;
			int lo = (r[2] >= '0' && r[2] <= '9') ? r[2] - '0' : (r[2] | 32) - 'a' + 10;
			*w++ = (char)(hi * 16 + lo);
			r += 2;
		} else if (*r == '+') {
			*w++ = ' ';
		} else {
			*w++ = *r;
		}
	}
	*w = 0;
}

/* One-shot mesh command: GET /cmd?tag=lampk&cmd=lam
 * Open to the LAN (the kiosk tablet and desktop live there; the PC agent API
 * on 8088 is already open on this network). OTA/admin endpoints stay PIN-
 * protected. Every command is logged with its peer fd for audit.
 * Replies {"ok":true,"id":N} once queued to the node. */
static esp_err_t http_cmd_get(httpd_req_t *req)
{
	int fd = httpd_req_to_sockfd(req);
	ESP_LOGI(TAG, "cmd from fd=%d", fd);
	char q[256] = {0};
	char tag[24] = {0}, cmd[80] = {0};
	if (httpd_req_get_url_query_str(req, q, sizeof(q)) != ESP_OK) {
		return http_json_error(req, "400 Bad Request", "missing query");
	}
	if (httpd_query_key_value(q, "tag", tag, sizeof(tag)) != ESP_OK ||
	    httpd_query_key_value(q, "cmd", cmd, sizeof(cmd)) != ESP_OK) {
		return http_json_error(req, "400 Bad Request", "need tag & cmd");
	}
	url_decode(tag);
	url_decode(cmd);
	uint32_t id = 0;
	esp_err_t err = mesh_root_submit_owner_command_ex(tag, cmd, &id);
	if (err != ESP_OK) {
		return http_json_error(req, "502 Bad Gateway", esp_err_to_name(err));
	}
	char body[96];
	snprintf(body, sizeof(body), "{\"ok\":true,\"id\":%lu}", (unsigned long)id);
	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	return httpd_resp_send(req, body, HTTPD_RESP_USE_STRLEN);
}

static esp_err_t http_sensors_get(httpd_req_t *req)
{
	enum { SENSORS_JSON_MAX = 4096 };
	char *buf = heap_caps_malloc(SENSORS_JSON_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
	if (!buf) buf = malloc(SENSORS_JSON_MAX);
	if (!buf) {
		httpd_resp_set_status(req, "503 Unavailable");
		httpd_resp_set_type(req, "application/json");
		return httpd_resp_send(req, "{\"ok\":false,\"error\":\"no mem\"}", HTTPD_RESP_USE_STRLEN);
	}
	int n = mesh_sensors_cache_json(buf, SENSORS_JSON_MAX);
	if (n <= 0) {
		free(buf);
		httpd_resp_set_status(req, "503 Unavailable");
		httpd_resp_set_type(req, "application/json");
		return httpd_resp_send(req, "{\"ok\":false,\"error\":\"no data\"}", HTTPD_RESP_USE_STRLEN);
	}
	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	esp_err_t err = httpd_resp_send(req, buf, (ssize_t)n);
	free(buf);
	return err;
}

static esp_err_t http_climate_get(httpd_req_t *req)
{
	/* Full body: serve climate cache snapshot as JSON. Uses heap buffer so the
	 * 12 KB httpd stack stays light. */
	enum { CLIMATE_JSON_MAX = 1024 };
	char *buf = heap_caps_malloc(CLIMATE_JSON_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
	if (!buf) buf = malloc(CLIMATE_JSON_MAX);
	if (!buf) {
		httpd_resp_set_status(req, "503 Unavailable");
		httpd_resp_set_type(req, "application/json");
		return httpd_resp_send(req, "{\"ok\":false,\"error\":\"no mem\"}", HTTPD_RESP_USE_STRLEN);
	}
	int n = heater_climate_cache_json(buf, CLIMATE_JSON_MAX);
	if (n <= 0) {
		free(buf);
		httpd_resp_set_status(req, "503 Unavailable");
		httpd_resp_set_type(req, "application/json");
		return httpd_resp_send(req, "{\"ok\":false,\"error\":\"not ready\"}", HTTPD_RESP_USE_STRLEN);
	}
	httpd_resp_set_type(req, "application/json");
	httpd_resp_set_hdr(req, "Cache-Control", "no-store");
	esp_err_t err = httpd_resp_send(req, buf, (ssize_t)n);
	free(buf);
	return err;
}

static esp_err_t http_bulk_meta_get(httpd_req_t *req)
{
	km_bulk_info_t info;
	uint8_t *tmp = heap_caps_malloc(256 * 1024, MALLOC_CAP_SPIRAM);
	if (!tmp) {
		httpd_resp_set_type(req, "application/json");
		return httpd_resp_send(req, "{\"ok\":false,\"error\":\"no ring\"}",
		                       HTTPD_RESP_USE_STRLEN);
	}
	size_t n = km_bulk_copy(tmp, 256 * 1024, &info);
	free(tmp);
	char out[512];
	snprintf(out, sizeof(out),
	         "{\"ok\":true,\"type\":%u,\"bytes\":%lu,\"packets\":%lu,"
	         "\"crc_errors\":%lu,\"seq_holes\":%lu,\"active\":%u,"
	         "\"src\":\"%02x%02x%02x%02x%02x%02x\",\"age_ms\":%lld,"
	         "\"sampled\":%lu}",
	         (unsigned)info.type, (unsigned long)info.bytes,
	         (unsigned long)info.packets, (unsigned long)info.crc_errors,
	         (unsigned long)info.seq_holes, (unsigned)info.active,
	         info.src[0], info.src[1], info.src[2], info.src[3],
	         info.src[4], info.src[5],
	         (esp_timer_get_time() - info.updated_us) / 1000,
	         (unsigned long)n);
	httpd_resp_set_type(req, "application/json");
	return httpd_resp_send(req, out, HTTPD_RESP_USE_STRLEN);
}

static esp_err_t http_bulk_data_get(httpd_req_t *req)
{
	uint8_t *tmp = heap_caps_malloc(256 * 1024, MALLOC_CAP_SPIRAM);
	if (!tmp)
		return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, NULL);
	km_bulk_info_t info;
	size_t n = km_bulk_copy(tmp, 256 * 1024, &info);
	httpd_resp_set_type(req, "application/octet-stream");
	char len_hdr[32];
	snprintf(len_hdr, sizeof(len_hdr), "%lu", (unsigned long)info.bytes);
	httpd_resp_set_hdr(req, "X-Bulk-Bytes", len_hdr);
	esp_err_t err = httpd_resp_send(req, (const char *)tmp, n);
	free(tmp);
	return err;
}

static esp_err_t register_log_http_handlers(httpd_handle_t server)
{
	httpd_uri_t uri_root = {
		.uri		= "/",
		.method		= HTTP_GET,
		.handler	= http_root_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_log = {
		.uri		= "/log",
		.method		= HTTP_GET,
		.handler	= http_log_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_log_stream = {
		.uri		= "/log/stream",
		.method		= HTTP_GET,
		.handler	= http_log_stream_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_tasks = {
		.uri		= "/tasks",
		.method		= HTTP_GET,
		.handler	= http_tasks_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_climate = {
		.uri		= "/climate",
		.method		= HTTP_GET,
		.handler	= http_climate_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_sensors = {
		.uri		= "/sensors",
		.method		= HTTP_GET,
		.handler	= http_sensors_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_cmd = {
		.uri		= "/cmd",
		.method		= HTTP_GET,
		.handler	= http_cmd_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_ui_status = {
		.uri		= "/ui/status",
		.method		= HTTP_GET,
		.handler	= http_ui_status_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_ui_stream = {
		.uri		= "/ui/stream",
		.method		= HTTP_GET,
		.handler	= http_ui_stream_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_mesh_status = {
		.uri		= "/mesh/status",
		.method		= HTTP_GET,
		.handler	= http_mesh_status_get,
		.user_ctx	= NULL
	};

#if LOG_HTTP_ENABLE_MESH_STREAM
	httpd_uri_t uri_mesh_stream = {
		.uri		= "/mesh/stream",
		.method		= HTTP_GET,
		.handler	= http_mesh_stream_get,
		.user_ctx	= NULL
	};
#endif

	httpd_uri_t uri_stream_close = {
		.uri		= "/stream/close",
		.method		= HTTP_POST,
		.handler	= http_stream_close_post,
		.user_ctx	= NULL
	};

#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
	httpd_uri_t uri_lossless_debug = {
		.uri		= "/debug/lossless/run",
		.method		= HTTP_POST,
		.handler	= http_lossless_debug_post,
		.user_ctx	= NULL
	};
	httpd_uri_t uri_ota_v2_debug = {
		.uri		= "/debug/ota-v2/run",
		.method		= HTTP_POST,
		.handler	= http_ota_v2_debug_post,
		.user_ctx	= NULL
	};
#endif
	httpd_uri_t uri_admin_check = {
		.uri		= "/admin/check",
		.method		= HTTP_POST,
		.handler	= http_admin_check_post,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_reboot = {
		.uri		= "/reboot",
		.method		= HTTP_POST,
		.handler	= http_reboot_post,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_reboot_remote = {
		.uri		= "/reboot/remote",
		.method		= HTTP_POST,
		.handler	= http_reboot_remote_post,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_nodes = {
		.uri		= "/nodes",
		.method		= HTTP_GET,
		.handler	= http_nodes_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_node_list = {
		.uri		= "/node-list",
		.method		= HTTP_GET,
		.handler	= http_node_list_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_select = {
		.uri		= "/select",
		.method		= HTTP_GET,
		.handler	= http_select_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_clear = {
		.uri		= "/clear",
		.method		= HTTP_GET,
		.handler	= http_clear_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_ota_status = {
		.uri		= "/ota/status",
		.method		= HTTP_GET,
		.handler	= http_ota_status_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_ota = {
		.uri		= "/ota",
		.method		= HTTP_POST,
		.handler	= http_ota_post,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_ota_remote_status = {
		.uri		= "/ota/remote/status",
		.method		= HTTP_GET,
		.handler	= http_ota_remote_status_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_ota_remote = {
		.uri		= "/ota/remote",
		.method		= HTTP_POST,
		.handler	= http_ota_remote_post,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_ota_v3_status = {
		.uri		= "/ota/v3/status",
		.method		= HTTP_GET,
		.handler	= http_ota_v3_status_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_ota_v3_vault = {
		.uri		= "/ota/v3/vault",
		.method		= HTTP_GET,
		.handler	= http_ota_v3_vault_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_ota_v3_stage = {
		.uri		= "/ota/v3/stage",
		.method		= HTTP_POST,
		.handler	= http_ota_v3_stage_post,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_ota_v3_deploy = {
		.uri		= "/ota/v3/deploy",
		.method		= HTTP_POST,
		.handler	= http_ota_v3_deploy_post,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_ota_v3_cancel = {
		.uri		= "/ota/v3/cancel",
		.method		= HTTP_POST,
		.handler	= http_ota_v3_cancel_post,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_bulk_meta = {
		.uri		= "/bulk/meta",
		.method		= HTTP_GET,
		.handler	= http_bulk_meta_get,
		.user_ctx	= NULL
	};

	httpd_uri_t uri_bulk_data = {
		.uri		= "/bulk/data",
		.method		= HTTP_GET,
		.handler	= http_bulk_data_get,
		.user_ctx	= NULL
	};

	esp_err_t err = httpd_register_uri_handler(server, &uri_root);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_log);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_log_stream);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_bulk_meta);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_bulk_data);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_tasks);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_climate);
	if (err != ESP_OK) {
		/* Non-fatal: failed /climate registration must not abort server start
		 * (return err -> log_http_server_init fail -> ESP_ERROR_CHECK abort -> rollback). */
		ESP_LOGW(TAG, "register /climate failed: %s", esp_err_to_name(err));
		err = ESP_OK;
	}
	err = httpd_register_uri_handler(server, &uri_sensors);
	if (err != ESP_OK) {
		ESP_LOGW(TAG, "register /sensors failed: %s", esp_err_to_name(err));
		err = ESP_OK;
	}
	err = httpd_register_uri_handler(server, &uri_cmd);
	if (err != ESP_OK) {
		ESP_LOGW(TAG, "register /cmd failed: %s", esp_err_to_name(err));
		err = ESP_OK;
	}
	err = httpd_register_uri_handler(server, &uri_ui_status);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_ui_stream);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_mesh_status);
	if (err != ESP_OK) return err;
#if LOG_HTTP_ENABLE_MESH_STREAM
	err = httpd_register_uri_handler(server, &uri_mesh_stream);
	if (err != ESP_OK) return err;
#endif
	err = httpd_register_uri_handler(server, &uri_stream_close);
	if (err != ESP_OK) return err;
#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
	err = httpd_register_uri_handler(server, &uri_lossless_debug);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_ota_v2_debug);
	if (err != ESP_OK) return err;
#endif
	err = httpd_register_uri_handler(server, &uri_admin_check);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_reboot);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_reboot_remote);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_nodes);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_node_list);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_select);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_clear);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_ota_status);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_ota);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_ota_remote_status);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_ota_remote);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_ota_v3_status);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_ota_v3_vault);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_ota_v3_stage);
	if (err != ESP_OK) return err;
	err = httpd_register_uri_handler(server, &uri_ota_v3_deploy);
	if (err != ESP_OK) return err;
	return httpd_register_uri_handler(server, &uri_ota_v3_cancel);
}


/* ----------------- Public API ----------------- */

esp_err_t log_http_server_init(void)
{
	esp_wifi_get_mac(WIFI_IF_STA, s_local_mac);
	esp_wifi_get_mac(WIFI_IF_AP, s_local_ap_mac);

	if (!s_lines) {
		s_lines = heap_caps_calloc(LOG_HTTP_LINES, LOG_HTTP_LINE_MAX,
		                           MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
		if (!s_lines) {
			/* Fall back to internal rather than losing the log. */
			s_lines = heap_caps_calloc(LOG_HTTP_LINES,
			                           LOG_HTTP_LINE_MAX,
			                           MALLOC_CAP_INTERNAL |
			                           MALLOC_CAP_8BIT);
		}
		if (!s_lines) {
			ESP_LOGE(TAG, "log line buffer allocation failed; /log disabled");
		} else {
			ESP_LOGI(TAG, "log line buffer: %u x %u bytes in %s RAM",
			         (unsigned)LOG_HTTP_LINES,
			         (unsigned)LOG_HTTP_LINE_MAX,
			         esp_ptr_external_ram(s_lines) ? "external" : "internal");
		}
	}

	if (!s_taskmon) {
		s_taskmon = heap_caps_calloc(LOG_HTTP_MAX_NODES,
		                              sizeof(*s_taskmon),
		                              MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
		if (!s_taskmon) {
			s_taskmon = heap_caps_calloc(LOG_HTTP_MAX_NODES,
			                              sizeof(*s_taskmon),
			                              MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
		}
		if (!s_taskmon) {
			ESP_LOGE(TAG, "task snapshot storage allocation failed; Task Manager disabled");
		} else {
			ESP_LOGI(TAG, "task snapshot storage: %u bytes in %s RAM",
			         (unsigned)(LOG_HTTP_MAX_NODES * sizeof(*s_taskmon)),
			         esp_ptr_external_ram(s_taskmon) ? "external" : "internal");
		}
	}

	strncpy(s_local_tag, "node0", sizeof(s_local_tag) - 1);
	s_local_tag[sizeof(s_local_tag) - 1] = '\0';

	nodes_json_cache_init();

	portENTER_CRITICAL(&s_selection_lock);
	mac_copy(s_sel_mac, s_local_mac);
	copy_tag(s_sel_tag, sizeof(s_sel_tag), s_local_tag);
	portEXIT_CRITICAL(&s_selection_lock);

	// vprintf hook
	s_orig_vprintf = (vprintf_like_t)esp_log_set_vprintf(&log_http_vprintf);
	s_ota_mutex = xSemaphoreCreateMutex();
	if (!s_ota_mutex) {
		ESP_LOGW(TAG, "OTA mutex allocation failed; web OTA disabled");
	}
	s_remote_ota_ack_sem = xSemaphoreCreateBinary();
	s_remote_op_queue = xQueueCreate(1, sizeof(remote_op_t));
	if (s_remote_op_queue && (!s_ota_mutex ||
	    xTaskCreate(remote_op_worker, "remote_op", 8192, NULL, 5, NULL) != pdPASS)) {
		vQueueDelete(s_remote_op_queue);
		s_remote_op_queue = NULL;
	}
	if (!s_remote_op_queue) ESP_LOGE(TAG, "remote op worker unavailable");
	if (!s_remote_ota_ack_sem) {
		ESP_LOGW(TAG, "remote OTA ACK semaphore allocation failed; remote OTA disabled");
	}
	s_log_stream_mutex = xSemaphoreCreateMutex();
	if (!s_log_stream_mutex) {
		ESP_LOGW(TAG, "log stream mutex allocation failed; /log/stream disabled");
	} else if (xTaskCreate(log_stream_task, "log_stream", LOG_STREAM_TASK_STACK,
	                       NULL, 4, &s_log_stream_task) != pdPASS) {
		ESP_LOGW(TAG, "log stream task allocation failed; /log/stream disabled");
		s_log_stream_task = NULL;
		vSemaphoreDelete(s_log_stream_mutex);
		s_log_stream_mutex = NULL;
	}

#if LOG_HTTP_ENABLE_MESH_STREAM
	s_mesh_stream_mutex = xSemaphoreCreateMutex();
	if (!s_mesh_stream_mutex) {
		ESP_LOGW(TAG, "mesh stream mutex allocation failed; /mesh/stream disabled");
	} else if (xTaskCreate(mesh_stream_task, "mesh_stream", MESH_STREAM_TASK_STACK,
	                       NULL, 4, &s_mesh_stream_task) != pdPASS) {
		ESP_LOGW(TAG, "mesh stream task allocation failed; /mesh/stream disabled");
		s_mesh_stream_task = NULL;
		vSemaphoreDelete(s_mesh_stream_mutex);
		s_mesh_stream_mutex = NULL;
	}
#else
	ESP_LOGI(TAG, "/mesh/stream debug task disabled; mesh UI uses /ui/stream");
#endif

	s_ui_stream_mutex = xSemaphoreCreateMutex();
	if (!s_ui_stream_mutex) {
		ESP_LOGW(TAG, "ui stream mutex allocation failed; /ui/stream disabled");
	} else if (xTaskCreate(ui_stream_task, "ui_stream", UI_STREAM_TASK_STACK,
	                       NULL, 4, &s_ui_stream_task) != pdPASS) {
		ESP_LOGW(TAG, "ui stream task allocation failed; /ui/stream disabled");
		s_ui_stream_task = NULL;
		vSemaphoreDelete(s_ui_stream_mutex);
		s_ui_stream_mutex = NULL;
	}

	if (!s_stream_lease_task &&
	    xTaskCreate(stream_lease_task, "log_lease", LOG_LEASE_TASK_STACK, NULL, 4,
	                &s_stream_lease_task) != pdPASS) {
		ESP_LOGW(TAG, "log lease task allocation failed; remote log retry disabled");
		s_stream_lease_task = NULL;
	}

	ESP_LOGI(TAG, "log_http_server_init: vprintf hook installed");
	return ESP_OK;
}

esp_err_t log_http_server_start(void)
{
	if (s_http_server) return ESP_OK;

	httpd_ssl_config_t config = HTTPD_SSL_CONFIG_DEFAULT();
	config.httpd.lru_purge_enable = true;
	config.httpd.stack_size = 12288;
	config.httpd.max_open_sockets = HTTPS_MAX_OPEN_SOCKETS;
#if CONFIG_NODE0_LOSSLESS_DEBUG_ENABLE
	config.httpd.max_uri_handlers = 40;
#else
	config.httpd.max_uri_handlers = 40;
#endif
	config.httpd.backlog_conn = 2;
	config.httpd.recv_wait_timeout = 3;
	config.httpd.send_wait_timeout = 3;
	/* Keep-alive ON: with MBEDTLS_DYNAMIC_BUFFER every poll handshake
	 * transiently needs a 16 KB contiguous in-buffer; the largest free block
	 * is ~31 KB, so two concurrent handshakes make the second alloc fail and
	 * the psa fail-path crashes (StoreProhibited in esp_mbedtls_mem_free,
	 * psa_crypto.c psa_fail_key_creation). Reusing one session per client
	 * removes the handshake spikes; an idle session costs only a small ctx
	 * (BLE is off, internal min ~54 KB, max 6 sockets). */
	config.httpd.keep_alive_enable = true;
	config.httpd.keep_alive_idle = 10;
	config.httpd.keep_alive_interval = 5;
	config.httpd.keep_alive_count = 3;
	config.tls_handshake_timeout_ms = 4000;
	config.port_secure = CONFIG_NODE0_HTTPS_PORT;
	config.servercert = node0_https_servercert_pem_start;
	config.servercert_len = node0_https_servercert_pem_end - node0_https_servercert_pem_start;
	config.prvtkey_pem = node0_https_prvtkey_pem_start;
	config.prvtkey_len = node0_https_prvtkey_pem_end - node0_https_prvtkey_pem_start;
#if CONFIG_NODE0_KEELINK_ENABLE
	config.httpd.open_fn = https_socket_open;
	config.user_cb = https_session_event;
#endif

	esp_log_level_set("esp_https_server", ESP_LOG_WARN);

	esp_err_t err = httpd_ssl_start(&s_http_server, &config);
	if (err != ESP_OK) {
		ESP_LOGE(TAG, "httpd_ssl_start failed: %s", esp_err_to_name(err));
		return err;
	}
	keelink_ble_note_boot_checkpoint(96);

	err = register_log_http_handlers(s_http_server);
	if (err != ESP_OK) {
		ESP_LOGE(TAG, "register HTTPS handlers failed: %s", esp_err_to_name(err));
		httpd_ssl_stop(s_http_server);
		s_http_server = NULL;
		return err;
	}
	keelink_ble_note_boot_checkpoint(97);
#if CONFIG_NODE0_KEELINK_ENABLE
	err = keelink_server_register(s_http_server);
	if (err != ESP_OK) {
		ESP_LOGE(TAG, "register KeeLink handlers failed: %s", esp_err_to_name(err));
		httpd_ssl_stop(s_http_server);
		s_http_server = NULL;
		return err;
	}
	keelink_ble_note_boot_checkpoint(98);
#endif

	ESP_LOGI(TAG, "HTTPS log server started on port %d", CONFIG_NODE0_HTTPS_PORT);
	return ESP_OK;
}
