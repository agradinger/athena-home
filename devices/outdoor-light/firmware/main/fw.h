/*
 * Firmware update from the app (README "Update (OTA)"): the ops fw.status, fw.fetch, fw.begin, fw.chunk, fw.end and
 * fw.cancel, and the one lock every update takes (also the web upload, web_api.c).
 *
 * - fw.fetch: the light downloads the signed manifest and image itself over Wi-Fi (fw_task, created on demand, only
 *   once HTTPS runs) from CONFIG_OUTDOOR_LIGHT_FW_URL; the address never comes from the request.
 * - fw.begin / fw.chunk / fw.end: the app sends the image over direct Bluetooth (OPS_VIA_BLE only, "ble_only"
 *   otherwise), piece by piece; the transfer belongs to the phone that began it and ends after FW_IDLE_MS without a
 *   piece (checked on every access to the update state).
 * - Both check the manifest's signature (main/fw_key.c), project, seq (only higher) and size before writing, and the
 *   written slot's SHA-256 against the signed one before switching the boot partition.
 *
 * State in RAM only (no NVS). The ops run in olp_worker; the download runs in its own task. Nothing here logs op
 * arguments, image data or key material.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "cJSON.h"
#include "ops.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Who holds the update lock. */
typedef enum {
    FW_BY_NONE = 0,
    FW_BY_WEB,   /**< the web upload (/api/ota) */
    FW_BY_FETCH, /**< fw.fetch: the download over Wi-Fi */
    FW_BY_BLE,   /**< fw.begin..fw.end over direct Bluetooth */
} fw_owner_t;

/** The ECDSA P-256 public key the published images are signed with (uncompressed, 65 bytes; main/fw_key.c). */
extern const uint8_t FW_SIGNING_KEY[65];

/** Create the lock. Call once in ops_init() (before Bluetooth, the gateway links and the web server). */
void fw_init(void);

/**
 * Take the update lock for who. A Bluetooth transfer idle for FW_IDLE_MS is aborted first.
 * @return false if another update holds it
 */
bool fw_claim(fw_owner_t who);

/** Give the lock back (only if who holds it). */
void fw_release(fw_owner_t who);

/** An update runs (any owner): Wi-Fi changes, Rename and Reset answer "busy". */
bool fw_busy(void);

/* The op handlers (ops.c s_handlers[]); same contract as the other ops (ops_run()). */
bool fw_op_status(const cJSON *args, ops_ctx_t *ctx, cJSON **data, ops_error_t *err);
bool fw_op_fetch(const cJSON *args, ops_ctx_t *ctx, cJSON **data, ops_error_t *err);
bool fw_op_begin(const cJSON *args, ops_ctx_t *ctx, cJSON **data, ops_error_t *err);
bool fw_op_chunk(const cJSON *args, ops_ctx_t *ctx, cJSON **data, ops_error_t *err);
bool fw_op_end(const cJSON *args, ops_ctx_t *ctx, cJSON **data, ops_error_t *err);
bool fw_op_cancel(const cJSON *args, ops_ctx_t *ctx, cJSON **data, ops_error_t *err);

#ifdef __cplusplus
}
#endif
