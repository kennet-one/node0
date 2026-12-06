#pragma once
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KM_BULK_MAGIC   0x4B4D6231u   /* "KMb1" */
#define KM_BULK_HDR_LEN 13

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint8_t  type;
    uint16_t seq;
    uint16_t len;
    uint32_t crc;
} km_bulk_hdr_t;

typedef struct {
    uint8_t  src[6];
    uint8_t  type;
    uint32_t packets;
    uint32_t bytes;
    uint32_t crc_errors;
    uint32_t seq_holes;
    int64_t  updated_us;
    uint8_t  active;
} km_bulk_info_t;

void km_bulk_init(void);
void km_bulk_rx(const uint8_t src[6], const uint8_t *buf, size_t len);
size_t km_bulk_copy(uint8_t *out, size_t cap, km_bulk_info_t *info);

#ifdef __cplusplus
}
#endif
