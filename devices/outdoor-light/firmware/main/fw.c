#include "fw.h"

#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "esp_app_desc.h"
#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_timer.h"
#include "lamp_auth.h"
#include "lamp_crypto.h"
#include "lamp_fw.h"
#include "lamp_phone.h"
#include "net.h"
#include "web.h"

#define FETCH_STACK 8192          /* TLS handshake, flash writes: internal RAM (xTaskCreate), only while downloading */
#define FETCH_PRIO 2              /* below olp_worker (3) and the web servers */
#define HTTP_TIMEOUT_MS 15000
#define MANIFEST_MAX 1024         /* the manifest is about 300 bytes */
#define BLOCK 4096                /* download and hash pieces */
#define DONE_RESTART_MS 2000      /* after a download: time for the app to read "done" before the restart */
#define URL_MAX 192
#define MANIFEST_FILE "outdoor-light.json"
#define CHUNK_B64_MAX (FW_CHUNK_MAX / 3 * 4)

static const char *TAG = "fw";

#define BUSY_TEXT "Another update is running. Please wait until it is finished"
#define NO_WIFI_TEXT "The light has no Wi-Fi connection. Update it over Bluetooth, next to the light"
#define BLE_ONLY_TEXT "Updating over Bluetooth works only next to the light or through a gateway's Bluetooth relay"
#define BAD_MANIFEST_TEXT "The update description is not valid. Please check for updates again"
#define BAD_SIGNATURE_TEXT "The update's signature is not valid. Nothing was changed"
#define BAD_IMAGE_TEXT "The update does not match its signature. Nothing was changed"
#define NOT_NEWER_TEXT "The light already runs this version or a newer one"
#define PROJECT_TEXT "This update is for another device"
#define SIZE_TEXT "The update is too large for this light"
#define NO_TRANSFER_TEXT "No update is running. Please start it again"
#define OFFSET_TEXT "The light lost its place in the update. Please start it again"
#define INCOMPLETE_TEXT "The update is not complete yet"
#define PIECE_TEXT "A part of the update could not be read. Please start it again"
#define SAVE_TEXT "Could not save the update. Nothing was changed. Please try again"
#define DOWNLOAD_TEXT "The light could not download the update. Please try again"
#define CHANGED_TEXT "The published update changed meanwhile. Please check for updates again"
#define CANCELLED_TEXT "The update was cancelled. Nothing was changed"
#define IDLE_TEXT "The update over Bluetooth stopped: no data for 2 minutes. Nothing was changed"
#define LOW_MEMORY_TEXT "The light is low on memory. Please try again"
#define NO_VERIFY_TEXT "This firmware cannot check update signatures. Nothing was changed; update it from the PC"
#define DONE_TEXT "Update installed. The light restarts and is back in a moment."

typedef enum {
    ST_IDLE,
    ST_DOWNLOAD, /* fw.fetch: downloading */
    ST_RECEIVE,  /* fw.begin..fw.end: receiving over Bluetooth */
    ST_VERIFY,   /* checking the written image */
    ST_DONE,     /* boot partition switched, restart pending */
    ST_FAILED,   /* the last update failed (s_err_*) */
} fw_state_t;

static const char *const s_state_names[] = { "idle", "download", "receive", "verify", "done", "failed" };

/* Everything below is guarded by s_lock. */
static StaticSemaphore_t s_lock_buf;
static SemaphoreHandle_t s_lock;
static fw_owner_t s_owner;
static fw_state_t s_state;
static unsigned s_percent;
static unsigned s_tenth;        /* fw_progress_step() */
static const char *s_err_code;  /* static strings, set with ST_FAILED */
static const char *s_err_msg;

/* The Bluetooth transfer (s_owner FW_BY_BLE). */
static struct {
    fw_xfer_t x;
    fw_manifest_t m;
    uint8_t phone[PHONE_ID_LEN];
    esp_ota_handle_t handle;
    const esp_partition_t *part;
} s_ble;

static atomic_bool s_cancel; /* fw.cancel during a download */

static int64_t now_ms(void)
{
    return esp_timer_get_time() / 1000;
}

static void lock(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
}

static void unlock(void)
{
    xSemaphoreGive(s_lock);
}

static bool fail(ops_error_t *err, const char *code, const char *message)
{
    err->code = code;
    err->message = message;
    return false;
}

void fw_init(void)
{
    if (s_lock == NULL) {
        s_lock = xSemaphoreCreateMutexStatic(&s_lock_buf); /* static: cannot fail */
    }
}

/* ---------------------------------------------------------------- state (caller holds s_lock) */

static void set_state_locked(fw_state_t st, unsigned percent)
{
    s_state = st;
    s_percent = percent;
    if (st != ST_FAILED) {
        s_err_code = NULL;
        s_err_msg = NULL;
    }
    ops_notify(OPS_EV_FW);
}

static void set_failed_locked(const char *code, const char *message)
{
    s_err_code = code;
    s_err_msg = message;
    set_state_locked(ST_FAILED, s_percent);
    ESP_LOGW(TAG, "update failed: %s", code);
}

/* A progress step: an event at most every 10 %. */
static void set_progress_locked(unsigned percent)
{
    s_percent = percent;
    if (fw_progress_step(&s_tenth, percent)) {
        ops_notify(OPS_EV_FW);
    }
}

/* End the Bluetooth transfer: the written part is dropped, the boot partition stays. code NULL: cancelled (idle). */
static void ble_abort_locked(const char *code, const char *message)
{
    if (s_ble.handle != 0) {
        esp_ota_abort(s_ble.handle);
    }
    memset(&s_ble, 0, sizeof(s_ble));
    s_owner = FW_BY_NONE;
    if (code != NULL) {
        set_failed_locked(code, message);
    } else {
        set_state_locked(ST_IDLE, 0);
        ESP_LOGI(TAG, "update over Bluetooth cancelled");
    }
}

/* A Bluetooth transfer without a piece for FW_IDLE_MS ends here (checked on every access). */
static void expire_locked(void)
{
    if (s_owner == FW_BY_BLE && fw_xfer_expired(&s_ble.x, now_ms())) {
        ble_abort_locked("timeout", IDLE_TEXT);
    }
}

bool fw_claim(fw_owner_t who)
{
    if (who == FW_BY_NONE) {
        return false;
    }
    lock();
    expire_locked();
    const bool ok = s_owner == FW_BY_NONE;
    if (ok) {
        s_owner = who;
    }
    unlock();
    return ok;
}

void fw_release(fw_owner_t who)
{
    lock();
    if (s_owner == who) {
        s_owner = FW_BY_NONE;
    }
    unlock();
}

bool fw_busy(void)
{
    lock();
    expire_locked();
    const bool busy = s_owner != FW_BY_NONE;
    unlock();
    return busy;
}

/* ---------------------------------------------------------------- manifest and image checks */

/* The fields of a manifest object; FW_ERR_FIELDS (m zeroed) for anything malformed. */
static fw_check_t manifest_from_json(const cJSON *j, fw_manifest_t *m)
{
    if (!cJSON_IsObject(j)) {
        return fw_manifest_parse(NULL, m);
    }
    fw_manifest_in_t in;
    memset(&in, 0, sizeof(in));
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(j, "fw");
    in.has_fw = cJSON_IsNumber(v);
    in.fw = in.has_fw ? v->valuedouble : 0;
    v = cJSON_GetObjectItemCaseSensitive(j, "seq");
    in.has_seq = cJSON_IsNumber(v);
    in.seq = in.has_seq ? v->valuedouble : 0;
    v = cJSON_GetObjectItemCaseSensitive(j, "size");
    in.has_size = cJSON_IsNumber(v);
    in.size = in.has_size ? v->valuedouble : 0;
    v = cJSON_GetObjectItemCaseSensitive(j, "project");
    in.project = cJSON_IsString(v) ? v->valuestring : NULL;
    v = cJSON_GetObjectItemCaseSensitive(j, "version");
    in.version = cJSON_IsString(v) ? v->valuestring : NULL;
    v = cJSON_GetObjectItemCaseSensitive(j, "sha256");
    in.sha256 = cJSON_IsString(v) ? v->valuestring : NULL;
    v = cJSON_GetObjectItemCaseSensitive(j, "sig");
    in.sig = cJSON_IsString(v) ? v->valuestring : NULL;
    return fw_manifest_parse(&in, m);
}

/* Signature first (FW_SIGNING_KEY), then project, size and seq against this light. */
static bool manifest_ok(const fw_manifest_t *m, const esp_partition_t *part, ops_error_t *err)
{
    char msg[FW_SIGNED_MSG_MAX];
    const size_t n = fw_signed_message(m, msg, sizeof(msg));
    uint8_t hash[CRYPTO_SHA256_LEN];
    if (n == 0 || crypto_sha256(msg, n, hash) != ESP_OK) {
        return fail(err, "internal", LOW_MEMORY_TEXT);
    }
    const esp_err_t e = crypto_ecdsa_p256_verify(FW_SIGNING_KEY, hash, m->sig);
    if (e != ESP_OK) {
        if (e == ESP_ERR_INVALID_RESPONSE) {
            return fail(err, "bad_signature", BAD_SIGNATURE_TEXT);
        }
        /* the key in fw_key.c or ECDSA in this build is broken: no retry helps, this is not low memory */
        return e == ESP_ERR_NO_MEM ? fail(err, "internal", LOW_MEMORY_TEXT) : fail(err, "no_verify", NO_VERIFY_TEXT);
    }
    const esp_app_desc_t *app = esp_app_get_description();
    switch (fw_manifest_accept(m, app->project_name, app->version, (uint32_t)part->size)) {
    case FW_OK:
        return true;
    case FW_ERR_NOT_NEWER:
        return fail(err, "not_newer", NOT_NEWER_TEXT);
    case FW_ERR_SIZE:
        return fail(err, "bad_request", SIZE_TEXT);
    case FW_ERR_PROJECT:
    default:
        return fail(err, "bad_request", PROJECT_TEXT);
    }
}

/* SHA-256 of the first size bytes of the partition, read back from flash. */
static esp_err_t slot_sha256(const esp_partition_t *part, uint32_t size, uint8_t out[CRYPTO_SHA256_LEN])
{
    uint8_t *buf = heap_caps_malloc(BLOCK, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    crypto_sha256_t h;
    esp_err_t e = buf != NULL ? crypto_sha256_begin(&h) : ESP_ERR_NO_MEM;
    for (uint32_t off = 0; e == ESP_OK && off < size; off += BLOCK) {
        const size_t n = size - off < BLOCK ? size - off : BLOCK;
        e = esp_partition_read(part, off, buf, n);
        if (e == ESP_OK) {
            e = crypto_sha256_update(&h, buf, n);
        } else {
            crypto_sha256_abort(&h);
        }
    }
    if (e == ESP_OK) {
        e = crypto_sha256_finish(&h, out);
    }
    heap_caps_free(buf);
    return e;
}

/* esp_ota_end (the handle ends either way), the slot's SHA-256 against the signed one, then the boot partition. */
static bool install(esp_ota_handle_t handle, const esp_partition_t *part, const fw_manifest_t *m, ops_error_t *err)
{
    esp_err_t e = esp_ota_end(handle); /* checks the image's own checksum and hash */
    if (e == ESP_ERR_OTA_VALIDATE_FAILED) {
        return fail(err, "bad_signature", BAD_IMAGE_TEXT);
    }
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "finishing the image: %s", esp_err_to_name(e));
        return fail(err, "internal", SAVE_TEXT);
    }
    uint8_t got[CRYPTO_SHA256_LEN];
    e = slot_sha256(part, m->size, got);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "reading the image back: %s", esp_err_to_name(e));
        return fail(err, "internal", SAVE_TEXT);
    }
    if (!auth_ct_equal(got, m->sha256, sizeof(got))) {
        return fail(err, "bad_signature", BAD_IMAGE_TEXT); /* the boot partition stays */
    }
    e = esp_ota_set_boot_partition(part);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "switching the boot partition: %s", esp_err_to_name(e));
        return fail(err, "internal", SAVE_TEXT);
    }
    ESP_LOGI(TAG, "new firmware checked and activated in %s", part->label);
    return true;
}

/* The common start rule of fw.fetch and fw.begin (ops_run() already refused a pending restart). */
static bool may_start(ops_error_t *err)
{
    if (ops_update_unconfirmed()) {
        return fail(err, "busy", OPS_UNCONFIRMED_TEXT);
    }
    if (ops_restart_pending()) {
        return fail(err, "busy", "The light is restarting. Please wait a moment");
    }
    return true;
}

/* ---------------------------------------------------------------- download over Wi-Fi */

static esp_http_client_handle_t http_open(const char *url, int64_t *length, ops_error_t *err)
{
    const esp_http_client_config_t cfg = {
        .url = url,
        .timeout_ms = HTTP_TIMEOUT_MS,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .buffer_size = 1024,
    };
    esp_http_client_handle_t c = esp_http_client_init(&cfg);
    if (c == NULL) {
        fail(err, "internal", LOW_MEMORY_TEXT);
        return NULL;
    }
    esp_err_t e = esp_http_client_open(c, 0);
    if (e == ESP_OK) {
        *length = esp_http_client_fetch_headers(c);
        const int status = esp_http_client_get_status_code(c);
        if (*length < 0 || status != 200) {
            ESP_LOGW(TAG, "download: HTTP status %d", status);
            e = ESP_FAIL;
        }
    } else {
        ESP_LOGW(TAG, "download: %s", esp_err_to_name(e));
    }
    if (e != ESP_OK) {
        esp_http_client_cleanup(c);
        fail(err, "download_failed", DOWNLOAD_TEXT);
        return NULL;
    }
    return c;
}

/* CONFIG_OUTDOOR_LIGHT_FW_URL + name: only https:// and a base ending in '/' (menuconfig). */
static bool make_url(char *url, size_t size, const char *name, ops_error_t *err)
{
    static const char base[] = CONFIG_OUTDOOR_LIGHT_FW_URL;
    const size_t n = sizeof(base) - 1;
    if (n < 9 || strncmp(base, "https://", 8) != 0 || base[n - 1] != '/') {
        ESP_LOGE(TAG, "CONFIG_OUTDOOR_LIGHT_FW_URL must start with https:// and end with /");
        return fail(err, "internal", DOWNLOAD_TEXT);
    }
    const int len = snprintf(url, size, "%s%s", base, name);
    return (len > 0 && (size_t)len < size) || fail(err, "internal", DOWNLOAD_TEXT);
}

/* The manifest (at most MANIFEST_MAX bytes, NUL-terminated in buf). */
static bool get_manifest(char *buf, size_t *len, ops_error_t *err)
{
    char url[URL_MAX];
    if (!make_url(url, sizeof(url), MANIFEST_FILE, err)) {
        return false;
    }
    int64_t length = 0;
    esp_http_client_handle_t c = http_open(url, &length, err);
    if (c == NULL) {
        return false;
    }
    bool ok = length <= MANIFEST_MAX; /* 0: chunked or unknown, read up to the limit */
    size_t got = 0;
    while (ok) {
        const int n = esp_http_client_read(c, buf + got, (int)(MANIFEST_MAX + 1 - got));
        if (n < 0) {
            ok = false;
        } else if (n == 0) {
            break;
        } else {
            got += (size_t)n;
            ok = got <= MANIFEST_MAX;
        }
    }
    esp_http_client_cleanup(c);
    if (!ok || got == 0 || (length > 0 && (int64_t)got != length)) {
        return fail(err, "download_failed", DOWNLOAD_TEXT);
    }
    buf[got] = '\0';
    *len = got;
    return true;
}

/* Download, check and activate. On failure err is set and the boot partition is unchanged. */
static bool fetch_run(uint32_t seq, ops_error_t *err)
{
    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    if (part == NULL) {
        return fail(err, "internal", SAVE_TEXT);
    }
    char *body = heap_caps_malloc(MANIFEST_MAX + 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (body == NULL) {
        return fail(err, "internal", LOW_MEMORY_TEXT);
    }
    size_t len = 0;
    bool ok = get_manifest(body, &len, err);
    fw_manifest_t m;
    memset(&m, 0, sizeof(m));
    if (ok) {
        cJSON *j = cJSON_ParseWithLength(body, len);
        ok = manifest_from_json(j, &m) == FW_OK || fail(err, "bad_request", BAD_MANIFEST_TEXT);
        cJSON_Delete(j);
    }
    heap_caps_free(body);
    if (ok && m.seq != seq) {
        ok = fail(err, "bad_request", CHANGED_TEXT); /* the app checked another manifest */
    }
    ok = ok && manifest_ok(&m, part, err);
    if (!ok) {
        return false;
    }
    if (atomic_load(&s_cancel)) {
        return fail(err, NULL, CANCELLED_TEXT);
    }

    char name[FW_PROJECT_MAX + 16];
    snprintf(name, sizeof(name), "%s-r%" PRIu32 ".bin", m.project, m.seq); /* the project is this light's own */
    char url[URL_MAX];
    if (!make_url(url, sizeof(url), name, err)) {
        return false;
    }
    int64_t length = 0;
    esp_http_client_handle_t c = http_open(url, &length, err);
    if (c == NULL) {
        return false;
    }
    if (length != (int64_t)m.size) {
        esp_http_client_cleanup(c);
        return fail(err, "download_failed", DOWNLOAD_TEXT);
    }
    uint8_t *buf = heap_caps_malloc(BLOCK, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    esp_ota_handle_t h = 0;
    esp_err_t e = buf != NULL ? esp_ota_begin(part, OTA_WITH_SEQUENTIAL_WRITES, &h) : ESP_ERR_NO_MEM;
    if (e != ESP_OK) {
        heap_caps_free(buf);
        esp_http_client_cleanup(c);
        return fail(err, "internal", e == ESP_ERR_NO_MEM ? LOW_MEMORY_TEXT : SAVE_TEXT);
    }
    uint32_t got = 0;
    while (ok && got < m.size) {
        if (atomic_load(&s_cancel)) {
            ok = fail(err, NULL, CANCELLED_TEXT);
            break;
        }
        const uint32_t want = m.size - got < BLOCK ? m.size - got : BLOCK;
        const int n = esp_http_client_read(c, (char *)buf, (int)want);
        if (n <= 0) {
            ok = fail(err, "download_failed", DOWNLOAD_TEXT);
            break;
        }
        e = esp_ota_write(h, buf, (size_t)n);
        if (e != ESP_OK) {
            ESP_LOGE(TAG, "writing the image: %s", esp_err_to_name(e));
            ok = fail(err, "internal", SAVE_TEXT);
            break;
        }
        got += (uint32_t)n;
        lock();
        set_progress_locked(fw_percent(got, m.size));
        unlock();
    }
    heap_caps_free(buf);
    esp_http_client_cleanup(c); /* the socket and TLS memory go before the check */
    if (!ok) {
        esp_ota_abort(h);
        return false;
    }
    lock();
    set_state_locked(ST_VERIFY, 100);
    unlock();
    return install(h, part, &m, err);
}

static void fetch_task(void *arg)
{
    const uint32_t seq = (uint32_t)(uintptr_t)arg;
    ops_error_t e = { 0 };
    const bool ok = fetch_run(seq, &e);
    lock();
    if (ok) {
        set_state_locked(ST_DONE, 100); /* the lock stays taken: nothing else starts before the restart */
    } else {
        s_owner = FW_BY_NONE;
        if (e.code == NULL) {
            set_state_locked(ST_IDLE, 0); /* cancelled */
            ESP_LOGI(TAG, "download cancelled");
        } else {
            set_failed_locked(e.code, e.message);
        }
    }
    unlock();
    if (ok) {
        vTaskDelay(pdMS_TO_TICKS(DONE_RESTART_MS));
        ops_restart_later();
    }
    vTaskDelete(NULL);
}

/* ---------------------------------------------------------------- ops */

/* {} -> {version, seq, unconfirmed, state, progress, error?} */
bool fw_op_status(const cJSON *args, ops_ctx_t *ctx, cJSON **data, ops_error_t *err)
{
    (void)args;
    (void)ctx;
    const esp_app_desc_t *app = esp_app_get_description();
    lock();
    expire_locked();
    const fw_state_t st = s_state;
    const unsigned percent = s_percent;
    const char *code = s_err_code;
    const char *msg = s_err_msg;
    unlock();
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || cJSON_AddStringToObject(o, "version", app->version) == NULL ||
        cJSON_AddNumberToObject(o, "seq", fw_version_seq(app->version)) == NULL ||
        cJSON_AddBoolToObject(o, "unconfirmed", ops_update_unconfirmed()) == NULL ||
        cJSON_AddStringToObject(o, "state", s_state_names[st]) == NULL ||
        cJSON_AddNumberToObject(o, "progress", percent) == NULL) {
        cJSON_Delete(o);
        return fail(err, "internal", LOW_MEMORY_TEXT);
    }
    if (st == ST_FAILED && code != NULL) {
        cJSON *e = cJSON_AddObjectToObject(o, "error");
        if (e == NULL || cJSON_AddStringToObject(e, "code", code) == NULL ||
            cJSON_AddStringToObject(e, "message", msg != NULL ? msg : code) == NULL) {
            cJSON_Delete(o);
            return fail(err, "internal", LOW_MEMORY_TEXT);
        }
    }
    *data = o;
    return true;
}

/* {seq} -> {message} at once; fw_task downloads, checks and restarts. Only with Wi-Fi and once HTTPS runs. */
bool fw_op_fetch(const cJSON *args, ops_ctx_t *ctx, cJSON **data, ops_error_t *err)
{
    if (!may_start(err)) {
        return false;
    }
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(args, "seq");
    const double d = cJSON_IsNumber(v) ? v->valuedouble : 0;
    if (!(d >= 1 && d <= 4294967295.0) || (double)(uint32_t)d != d) {
        return fail(err, "bad_request", "The update request is not valid. Please check for updates again");
    }
    const uint32_t seq = (uint32_t)d;
    if (seq <= fw_version_seq(esp_app_get_description()->version)) {
        return fail(err, "not_newer", NOT_NEWER_TEXT);
    }
    net_status_t st;
    net_get_status(&st);
    if (net_in_setup() || st.ip[0] == '\0' || !web_is_running()) {
        return fail(err, "no_wifi", NO_WIFI_TEXT);
    }
    cJSON *o = cJSON_CreateObject();
    if (o == NULL ||
        cJSON_AddStringToObject(o, "message", "The light is downloading the update. It restarts when it is installed.") ==
            NULL) {
        cJSON_Delete(o);
        return fail(err, "internal", LOW_MEMORY_TEXT);
    }
    lock();
    expire_locked();
    if (s_owner != FW_BY_NONE) {
        unlock();
        cJSON_Delete(o);
        return fail(err, "busy", BUSY_TEXT);
    }
    s_owner = FW_BY_FETCH;
    atomic_store(&s_cancel, false);
    s_tenth = 0;
    if (xTaskCreate(fetch_task, "fw_fetch", FETCH_STACK, (void *)(uintptr_t)seq, FETCH_PRIO, NULL) != pdPASS) {
        s_owner = FW_BY_NONE;
        unlock();
        cJSON_Delete(o);
        return fail(err, "internal", LOW_MEMORY_TEXT);
    }
    set_state_locked(ST_DOWNLOAD, 0); /* before the task can report: it waits for the lock */
    unlock();
    ESP_LOGI(TAG, "download started (%s)", ctx->transport == OPS_VIA_LAN ? "gateway" : "Bluetooth");
    *data = o;
    return true;
}

static bool direct_ble(const ops_ctx_t *ctx, ops_error_t *err)
{
    if (ctx->transport != OPS_VIA_BLE) {
        return fail(err, "ble_only", BLE_ONLY_TEXT);
    }
    if (ctx->phone_id == NULL) {
        return fail(err, "auth_required", "A paired session is required");
    }
    return true;
}

static bool reply_offset(cJSON **data, ops_error_t *err, bool with_chunk, uint32_t offset)
{
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || (with_chunk && cJSON_AddNumberToObject(o, "chunk", FW_CHUNK_MAX) == NULL) ||
        cJSON_AddNumberToObject(o, "offset", offset) == NULL) {
        cJSON_Delete(o);
        return fail(err, "internal", LOW_MEMORY_TEXT);
    }
    *data = o;
    return true;
}

/* {manifest} -> {chunk, offset}: a new transfer at 0, or the same manifest from the same phone at its offset. */
bool fw_op_begin(const cJSON *args, ops_ctx_t *ctx, cJSON **data, ops_error_t *err)
{
    if (!direct_ble(ctx, err) || !may_start(err)) {
        return false;
    }
    fw_manifest_t m;
    if (manifest_from_json(cJSON_GetObjectItemCaseSensitive(args, "manifest"), &m) != FW_OK) {
        return fail(err, "bad_request", BAD_MANIFEST_TEXT);
    }
    lock();
    expire_locked();
    if (s_owner == FW_BY_BLE && s_ble.x.active && memcmp(s_ble.phone, ctx->phone_id, PHONE_ID_LEN) == 0 &&
        fw_manifest_same(&s_ble.m, &m)) {
        s_ble.x.last_ms = now_ms(); /* resume */
        const uint32_t offset = s_ble.x.offset;
        unlock();
        ESP_LOGI(TAG, "update over Bluetooth resumed");
        return reply_offset(data, err, true, offset);
    }
    if (s_owner != FW_BY_NONE) {
        unlock();
        return fail(err, "busy", BUSY_TEXT);
    }
    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    if (part == NULL) {
        unlock();
        return fail(err, "internal", SAVE_TEXT);
    }
    if (!manifest_ok(&m, part, err)) {
        unlock();
        return false;
    }
    esp_ota_handle_t h = 0;
    const esp_err_t e = esp_ota_begin(part, OTA_WITH_SEQUENTIAL_WRITES, &h);
    if (e != ESP_OK) {
        unlock();
        ESP_LOGE(TAG, "starting the image: %s", esp_err_to_name(e));
        return fail(err, "internal", SAVE_TEXT);
    }
    s_owner = FW_BY_BLE;
    memset(&s_ble, 0, sizeof(s_ble));
    fw_xfer_start(&s_ble.x, m.size, now_ms());
    s_ble.m = m;
    memcpy(s_ble.phone, ctx->phone_id, PHONE_ID_LEN);
    s_ble.handle = h;
    s_ble.part = part;
    s_tenth = 0;
    set_state_locked(ST_RECEIVE, 0);
    unlock();
    ESP_LOGI(TAG, "update over Bluetooth started");
    return reply_offset(data, err, true, 0);
}

/* The transfer of this phone, or an error. Caller holds s_lock. */
static bool own_transfer_locked(const ops_ctx_t *ctx, ops_error_t *err)
{
    expire_locked();
    if (s_owner != FW_BY_BLE || !s_ble.x.active) {
        return fail(err, s_owner == FW_BY_NONE ? "bad_offset" : "busy",
                    s_owner == FW_BY_NONE ? NO_TRANSFER_TEXT : BUSY_TEXT);
    }
    if (memcmp(s_ble.phone, ctx->phone_id, PHONE_ID_LEN) != 0) {
        return fail(err, "busy", BUSY_TEXT);
    }
    return true;
}

/* {off, data} -> {offset} */
bool fw_op_chunk(const cJSON *args, ops_ctx_t *ctx, cJSON **data, ops_error_t *err)
{
    if (!direct_ble(ctx, err)) {
        return false;
    }
    const cJSON *off_j = cJSON_GetObjectItemCaseSensitive(args, "off");
    const cJSON *data_j = cJSON_GetObjectItemCaseSensitive(args, "data");
    const double d = cJSON_IsNumber(off_j) ? off_j->valuedouble : -1;
    const size_t b64_len = cJSON_IsString(data_j) ? strlen(data_j->valuestring) : 0;
    if (!(d >= 0 && d <= 4294967295.0) || (double)(uint32_t)d != d || b64_len == 0 || b64_len > CHUNK_B64_MAX) {
        return fail(err, "bad_request", PIECE_TEXT);
    }
    uint8_t *buf = heap_caps_malloc(FW_CHUNK_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (buf == NULL) {
        return fail(err, "internal", LOW_MEMORY_TEXT);
    }
    size_t n = 0;
    if (!auth_b64url_decode(data_j->valuestring, b64_len, buf, FW_CHUNK_MAX, &n)) {
        heap_caps_free(buf);
        return fail(err, "bad_request", PIECE_TEXT);
    }
    lock();
    bool ok = own_transfer_locked(ctx, err);
    if (ok) {
        switch (fw_xfer_check(&s_ble.x, (uint32_t)d, n)) {
        case FW_XFER_OK:
            break;
        case FW_XFER_BAD_OFFSET:
            ok = fail(err, "bad_offset", OFFSET_TEXT);
            break;
        case FW_XFER_INACTIVE:
            ok = fail(err, "bad_offset", NO_TRANSFER_TEXT);
            break;
        case FW_XFER_BAD_LEN:
        default:
            ok = fail(err, "bad_request", PIECE_TEXT);
            break;
        }
    }
    uint32_t offset = 0;
    if (ok) {
        const esp_err_t e = esp_ota_write(s_ble.handle, buf, n);
        if (e != ESP_OK) {
            ESP_LOGE(TAG, "writing the image: %s", esp_err_to_name(e));
            ble_abort_locked("internal", SAVE_TEXT);
            ok = fail(err, "internal", SAVE_TEXT);
        } else {
            fw_xfer_advance(&s_ble.x, n, now_ms());
            offset = s_ble.x.offset;
            set_progress_locked(fw_percent(offset, s_ble.x.size));
        }
    }
    unlock();
    heap_caps_free(buf);
    return ok && reply_offset(data, err, false, offset);
}

/* {} -> {message, restart}: complete, matches the signed hash, boot partition switched; the light restarts. */
bool fw_op_end(const cJSON *args, ops_ctx_t *ctx, cJSON **data, ops_error_t *err)
{
    (void)args;
    if (!direct_ble(ctx, err)) {
        return false;
    }
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || cJSON_AddStringToObject(o, "message", DONE_TEXT) == NULL ||
        cJSON_AddTrueToObject(o, "restart") == NULL) {
        cJSON_Delete(o);
        return fail(err, "internal", LOW_MEMORY_TEXT);
    }
    lock();
    if (!own_transfer_locked(ctx, err)) {
        unlock();
        cJSON_Delete(o);
        return false;
    }
    if (!fw_xfer_complete(&s_ble.x)) {
        unlock();
        cJSON_Delete(o);
        return fail(err, "bad_offset", INCOMPLETE_TEXT);
    }
    set_state_locked(ST_VERIFY, 100);
    const esp_ota_handle_t h = s_ble.handle;
    s_ble.handle = 0; /* install() ends it either way */
    const bool ok = install(h, s_ble.part, &s_ble.m, err);
    if (ok) {
        fw_xfer_stop(&s_ble.x); /* no idle limit any more; the lock stays taken until the restart */
        set_state_locked(ST_DONE, 100);
    } else {
        ble_abort_locked(err->code, err->message);
    }
    unlock();
    if (!ok) {
        cJSON_Delete(o);
        return false;
    }
    ctx->restart_after_reply = true;
    *data = o;
    return true;
}

/* {} -> {message}: aborts a transfer or a download; nothing changes. */
bool fw_op_cancel(const cJSON *args, ops_ctx_t *ctx, cJSON **data, ops_error_t *err)
{
    (void)args;
    (void)ctx;
    const char *msg = "No update is running.";
    lock();
    expire_locked();
    if (s_state == ST_DONE) {
        unlock();
        return fail(err, "busy", "The update is installed already. The light restarts");
    }
    if (s_state == ST_VERIFY) {
        unlock();
        return fail(err, "busy", "The light is checking the update right now. Please wait a moment");
    }
    if (s_owner == FW_BY_BLE) {
        ble_abort_locked(NULL, NULL);
        msg = CANCELLED_TEXT ".";
    } else if (s_owner == FW_BY_FETCH) {
        atomic_store(&s_cancel, true); /* fetch_task stops at its next piece */
        msg = "Cancelling the download. Nothing is changed.";
    }
    unlock();
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || cJSON_AddStringToObject(o, "message", msg) == NULL) {
        cJSON_Delete(o);
        return fail(err, "internal", LOW_MEMORY_TEXT);
    }
    *data = o;
    return true;
}
