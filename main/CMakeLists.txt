set(NODE0_HTTPS_CERT "certs/node0_https_servercert.pem")
set(NODE0_HTTPS_KEY "certs/node0_https_prvtkey.pem")

if(NOT EXISTS "${CMAKE_CURRENT_LIST_DIR}/${NODE0_HTTPS_CERT}" OR
   NOT EXISTS "${CMAKE_CURRENT_LIST_DIR}/${NODE0_HTTPS_KEY}")
    message(FATAL_ERROR "Missing node0 HTTPS cert/key in main/certs. Generate node0_https_servercert.pem and node0_https_prvtkey.pem before building.")
endif()

idf_component_register(SRCS "mesh_main.c" "bulk_channel.c" "km_mesh_netif.c"
                        "fleet_snapshot.c"
                        "mbedtls_alloc.c"
                        "mesh_root_bcast.c"
                        "heater_zone.c"
                        "heater_climate_cache.c"
                        "mesh_sensors_cache.c"
                        "mesh_v2_link.c"
                        "keelink_server.c"
                        "keelink_ble.c"
                        "log_http_server.c"
                        "mesh_time_sync.c"
                        "ota_v3_vault.c"
                        "ota_v3_vault_verify.c"
                        "ota_v3_service.c"
                        "stack_monitor.c"
                        "time_sync.c"
                    PRIV_REQUIRES keemash_mesh_core mdns esp_wifi esp_netif esp_driver_gpio esp_http_server esp_https_server driver nvs_flash heap app_update esp_app_format spi_flash bootloader_support mbedtls bt espcoredump
                    INCLUDE_DIRS "." "include"
                    EMBED_TXTFILES "${NODE0_HTTPS_CERT}"
                                   "${NODE0_HTTPS_KEY}")
