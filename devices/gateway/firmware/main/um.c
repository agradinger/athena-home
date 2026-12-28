#include "um.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "nvs.h"
#include "sdkconfig.h"
#include "gatt.h"
#include "gw_core.h"
#include "gw_crypto.h"
#include "gw_um.h"
#include "pw_lock.h"
#include "setup.h"

#define NVS_NS "um"
#define K_IDK "idk"
#define K_SK "sk"
#define K_KDIR "kdir"
#define K_SALT "salt"
#define K_ITER "iter"
#define K_SEQ "seq"
#define K_USERS "users"
#define K_DEVS "devs"
#define K_CERT "cert"
#define K_ACERT "acert"
#define K_PK "pk"
#define K_DIR "dir"
#define K_LOCK "lock_f"

#define TIME_VALID 1735689600u /* 2025-01-01: before it the clock is not set */
#define BOX_CT_MAX 1200        /* a request box: {name, password, pk_phone} with JSON escapes, plus the tag */
#define BOX_PT_MAX (BOX_CT_MAX - UM_TAG_LEN)
#define REPLY_PT_MAX 2900      /* a reply's plaintext: sealed and base64url it stays within one 4096-byte message */
#define PK_B64_SIZE 96
#define TOKEN_B64_SIZE 232
#define CERT_B64_SIZE 208
#define KBOX_B64_SIZE 176
#define BENCH_PW "athena-um-bench"
#define LOCKED_SETUP "Unplug the gateway, plug it in again, then set up users within 10 minutes."

static const char *TAG = "um";

/* The authority's state (phase 1: the only gateway with a user management). Under s_lock. */
typedef struct {
    bool have;
    uint8_t sk[UM_KEY_LEN];
    uint8_t pk[UM_PK_LEN];
    uint8_t kid[UM_KID_LEN];
    uint8_t kdir[UM_KEY_LEN];
    uint8_t salt[UM_SALT_LEN];
    uint32_t iter;
    uint32_t seq;
    gw_um_users_t users;
    gw_um_devs_t devs;
    uint8_t cert[UM_CERT_LEN];
    uint8_t dir[UM_DIR_MAX];
    size_t dir_len;
    pw_lock_t lock;
} um_state_t;

static SemaphoreHandle_t s_lock;
static SemaphoreHandle_t s_kdf; /* one PBKDF2 at a time */
static um_state_t s_um;
static gw_um_users_t s_tmp_users; /* a change is built here and saved before it counts; under s_lock */
static gw_um_devs_t s_tmp_devs;
static uint8_t s_blob[GW_UM_DEVS_BLOB_MAX > GW_UM_USERS_BLOB_MAX ? GW_UM_DEVS_BLOB_MAX : GW_UM_USERS_BLOB_MAX];
static uint8_t s_signed[UM_SIGNED_MAX]; /* under s_lock */
static uint8_t s_idk[UM_KEY_LEN];       /* set once by gw_um_start, never changed (um_reset keeps it) */
static uint8_t s_idk_pub[UM_PK_LEN];
static uint8_t s_gw_id[UM_GW_ID_LEN];
static bool s_started;
static struct {
    uint32_t gen;
    gw_um_nonce_t n;
} s_nonce[GW_GATT_SLOTS]; /* under s_lock */

static void lock(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
}

static void unlock(void)
{
    xSemaphoreGive(s_lock);
}

static int64_t now_ms(void)
{
    return esp_timer_get_time() / 1000;
}

static uint32_t now_s(void)
{
    const time_t t = time(NULL);
    return t > 0 && (uint64_t)t <= UINT32_MAX ? (uint32_t)t : 0;
}

bool gw_um_time_ok(void)
{
    return now_s() >= TIME_VALID;
}

static void set_err(gw_um_err_t *err, const char *code, const char *message)
{
    err->code = code;
    err->message = message;
    err->retry_s = 0;
}

static void add_b64(cJSON *o, const char *name, const uint8_t *data, size_t len)
{
    char *s = malloc(gw_b64url_len(len) + 1);
    if (s != NULL) {
        gw_b64url_encode(data, len, s);
        cJSON_AddStringToObject(o, name, s);
        free(s);
    }
}

/* A base64url string member of o: exactly len bytes, or 1..max bytes when len is 0. @return the length, 0 if not */
static size_t b64_member(const cJSON *o, const char *name, uint8_t *out, size_t len, size_t max)
{
    const cJSON *v = cJSON_IsObject(o) ? cJSON_GetObjectItemCaseSensitive(o, name) : NULL;
    if (!cJSON_IsString(v) || v->valuestring == NULL) {
        return 0;
    }
    const size_t n = gw_b64url_decode(v->valuestring, strlen(v->valuestring), out, len != 0 ? len : max);
    if (n == SIZE_MAX || n == 0 || (len != 0 && n != len)) {
        return 0;
    }
    return n;
}

static const char *str_member(const cJSON *o, const char *name)
{
    const cJSON *v = cJSON_IsObject(o) ? cJSON_GetObjectItemCaseSensitive(o, name) : NULL;
    return cJSON_IsString(v) ? v->valuestring : NULL;
}

static const char *role_name(uint8_t role)
{
    return um_role_is_admin(role) ? "admin" : "user";
}

static bool role_parse(const char *s, uint8_t *role)
{
    if (s != NULL && strcmp(s, "admin") == 0) {
        *role = UM_ROLE_ADMIN;
        return true;
    }
    if (s != NULL && strcmp(s, "user") == 0) {
        *role = UM_ROLE_USER;
        return true;
    }
    return false;
}

static bool id_parse(const char *s, uint8_t id[UM_ID_LEN])
{
    return s != NULL && strlen(s) == 2 * UM_ID_LEN && um_id_unhex(s, id);
}

/* ---------------------------------------------------------------- NVS */

static esp_err_t nvs_get_exact(nvs_handle_t h, const char *key, void *out, size_t len)
{
    size_t n = len;
    const esp_err_t err = nvs_get_blob(h, key, out, &n);
    if (err == ESP_OK && n != len) {
        return ESP_ERR_INVALID_SIZE;
    }
    return err;
}

/* Erase every key of the namespace but idk. Caller holds s_lock. */
static esp_err_t erase_um_locked(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    static const char *const KEYS[] = { K_SK, K_KDIR, K_SALT, K_ITER, K_SEQ, K_USERS, K_DEVS,
                                        K_CERT, K_ACERT, K_PK, K_DIR, K_LOCK };
    for (size_t i = 0; i < sizeof(KEYS) / sizeof(KEYS[0]); i++) {
        const esp_err_t e = nvs_erase_key(h, KEYS[i]);
        if (e != ESP_OK && e != ESP_ERR_NVS_NOT_FOUND && err == ESP_OK) {
            err = e;
        }
    }
    const esp_err_t c = nvs_commit(h);
    nvs_close(h);
    return err != ESP_OK ? err : c;
}

/* Save the users blob, then the directory, then the seq (a restart in between leaves an older directory with the new
 * users: the next change makes a newer one). Caller holds s_lock. */
static esp_err_t save_users_dir_locked(const gw_um_users_t *users, const uint8_t *dir, size_t dir_len, uint32_t seq)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    const size_t n = gw_um_users_encode(users, s_blob, sizeof(s_blob));
    err = n > 0 ? nvs_set_blob(h, K_USERS, s_blob, n) : ESP_ERR_INVALID_STATE;
    gw_wipe(s_blob, sizeof(s_blob));
    if (err == ESP_OK && dir != NULL) {
        err = nvs_set_blob(h, K_DIR, dir, dir_len);
    }
    if (err == ESP_OK && dir != NULL) {
        err = nvs_set_u32(h, K_SEQ, seq);
    }
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err;
}

static esp_err_t save_devs_locked(const gw_um_devs_t *devs)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    const size_t n = gw_um_devs_encode(devs, s_blob, sizeof(s_blob));
    err = n > 0 ? nvs_set_blob(h, K_DEVS, s_blob, n) : ESP_ERR_INVALID_STATE;
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err;
}

/* The failure count when a lock begins, 0 (erased) after a success. */
static void save_lock_locked(uint16_t fails)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = fails > 0 ? nvs_set_u16(h, K_LOCK, fails) : nvs_erase_key(h, K_LOCK);
        if (err == ESP_ERR_NVS_NOT_FOUND) {
            err = ESP_OK;
        }
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        nvs_close(h);
    }
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "failure lock not saved: %s", esp_err_to_name(err));
    }
}

/* ---------------------------------------------------------------- signing (caller holds s_lock) */

static esp_err_t sign_locked(const char *label, const uint8_t *body, size_t body_len, uint8_t sig[UM_SIG_LEN])
{
    const size_t n = um_signed_input(label, body, body_len, s_signed, sizeof(s_signed));
    if (n == 0) {
        return ESP_ERR_INVALID_SIZE;
    }
    uint8_t hash[UM_HASH_LEN];
    esp_err_t err = gw_sha256(s_signed, n, hash);
    if (err == ESP_OK) {
        err = gw_ecdsa_sign(s_um.sk, hash, sig);
    }
    return err;
}

static esp_err_t verify_locked(const char *label, const uint8_t *body, size_t body_len, const uint8_t sig[UM_SIG_LEN])
{
    const size_t n = um_signed_input(label, body, body_len, s_signed, sizeof(s_signed));
    if (n == 0) {
        return ESP_ERR_INVALID_SIZE;
    }
    uint8_t hash[UM_HASH_LEN];
    esp_err_t err = gw_sha256(s_signed, n, hash);
    if (err == ESP_OK) {
        err = gw_ecdsa_verify(s_um.pk, hash, sig);
    }
    return err;
}

/* The directory of users with seq into out (UM_DIR_MAX bytes). */
static esp_err_t dir_build_locked(const gw_um_users_t *users, uint32_t seq, uint8_t *out, size_t *out_len)
{
    um_dir_gw_t gw;
    memcpy(gw.gw_id, s_gw_id, UM_GW_ID_LEN);
    uint8_t h[UM_HASH_LEN];
    esp_err_t err = gw_sha256(s_idk_pub, UM_PK_LEN, h);
    memcpy(gw.pkh, h, UM_PKH_LEN);
    um_dir_plain_t *plain = malloc(sizeof(*plain));
    uint8_t *pt = malloc(UM_DIR_PLAIN_MAX);
    uint8_t *ct = malloc(UM_DIR_PLAIN_MAX + UM_TAG_LEN);
    size_t plen = 0;
    if (plain == NULL || pt == NULL || ct == NULL) {
        err = ESP_ERR_NO_MEM;
    } else if (err == ESP_OK && (!gw_um_dir_plain(users, &gw, 1, plain) ||
                                 (plen = um_dir_plain_encode(plain, pt, UM_DIR_PLAIN_MAX)) == 0)) {
        err = ESP_ERR_INVALID_STATE;
    }
    um_dir_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    uint8_t header[UM_DIR_HDR_LEN];
    if (err == ESP_OK) {
        memcpy(hdr.kid, s_um.kid, UM_KID_LEN);
        hdr.seq = seq;
        hdr.issued = now_s();
        memcpy(hdr.salt, s_um.salt, UM_SALT_LEN);
        hdr.iter = s_um.iter;
        hdr.ct_len = (uint16_t)(plen + UM_TAG_LEN);
        err = gw_random(hdr.iv, UM_IV_LEN);
    }
    if (err == ESP_OK && um_dir_header(&hdr, header, sizeof(header)) != UM_DIR_HDR_LEN) {
        err = ESP_ERR_INVALID_STATE;
    }
    if (err == ESP_OK) {
        err = gw_gcm_seal(s_um.kdir, hdr.iv, header, sizeof(header), pt, plen, ct, UM_DIR_PLAIN_MAX + UM_TAG_LEN);
    }
    const uint8_t zero[UM_SIG_LEN] = { 0 };
    size_t len = 0;
    if (err == ESP_OK && (len = um_dir_assemble(&hdr, ct, plen + UM_TAG_LEN, zero, out, UM_DIR_MAX)) == 0) {
        err = ESP_ERR_INVALID_SIZE;
    }
    if (err == ESP_OK) {
        err = sign_locked(UM_L_DIR, out, len - UM_SIG_LEN, out + len - UM_SIG_LEN);
    }
    if (plain != NULL) {
        gw_wipe(plain, sizeof(*plain));
    }
    if (pt != NULL) {
        gw_wipe(pt, UM_DIR_PLAIN_MAX);
    }
    free(plain);
    free(pt);
    free(ct);
    *out_len = err == ESP_OK ? len : 0;
    return err;
}

/* Make users the current users with a new directory (seq + 1), saved first. */
static esp_err_t commit_users_locked(const gw_um_users_t *users)
{
    uint8_t *dir = malloc(UM_DIR_MAX);
    if (dir == NULL) {
        return ESP_ERR_NO_MEM;
    }
    size_t len = 0;
    const uint32_t seq = s_um.seq + 1;
    esp_err_t err = seq != 0 ? dir_build_locked(users, seq, dir, &len) : ESP_ERR_INVALID_STATE;
    if (err == ESP_OK) {
        err = save_users_dir_locked(users, dir, len, seq);
    }
    if (err == ESP_OK) {
        s_um.users = *users;
        memcpy(s_um.dir, dir, len);
        s_um.dir_len = len;
        s_um.seq = seq;
        ESP_LOGI(TAG, "directory %" PRIu32 ": %u users", seq, (unsigned)users->count);
    } else {
        ESP_LOGE(TAG, "directory not saved: %s", esp_err_to_name(err));
    }
    free(dir);
    return err;
}

/* A signed token for user i bound to pk_phone, base64url into out (TOKEN_B64_SIZE). */
static esp_err_t token_make_locked(int i, const uint8_t pk_phone[UM_PK_LEN], char out[TOKEN_B64_SIZE])
{
    um_token_t t;
    uint8_t jti[UM_JTI_LEN];
    uint8_t body[UM_TOKEN_BODY_LEN];
    uint8_t raw[UM_TOKEN_LEN];
    esp_err_t err = gw_random(jti, sizeof(jti));
    if (err == ESP_OK && !gw_um_token_fill(&s_um.users, i, s_um.kid, now_s(), jti, pk_phone, &t)) {
        err = ESP_ERR_INVALID_STATE;
    }
    if (err == ESP_OK && um_token_body(&t, body, sizeof(body)) != UM_TOKEN_BODY_LEN) {
        err = ESP_ERR_INVALID_STATE;
    }
    if (err == ESP_OK) {
        err = sign_locked(UM_L_TOKEN, body, sizeof(body), t.sig);
    }
    if (err == ESP_OK && um_token_encode(&t, raw, sizeof(raw)) != UM_TOKEN_LEN) {
        err = ESP_ERR_INVALID_STATE;
    }
    if (err == ESP_OK) {
        gw_b64url_encode(raw, sizeof(raw), out);
    }
    return err;
}

/* This gateway's certificate (its idk), signed by sk_um. */
static esp_err_t cert_make_locked(uint8_t out[UM_CERT_LEN])
{
    um_cert_t c;
    memset(&c, 0, sizeof(c));
    memcpy(c.kid, s_um.kid, UM_KID_LEN);
    memcpy(c.gw_id, s_gw_id, UM_GW_ID_LEN);
    memcpy(c.pk, s_idk_pub, UM_PK_LEN);
    c.iat = now_s();
    uint8_t body[UM_CERT_LEN];
    esp_err_t err = um_cert_encode(&c, body, sizeof(body)) == UM_CERT_LEN ? ESP_OK : ESP_ERR_INVALID_STATE;
    if (err == ESP_OK) {
        err = sign_locked(UM_L_CERT, body, UM_CERT_BODY_LEN, c.sig);
    }
    if (err == ESP_OK && um_cert_encode(&c, out, UM_CERT_LEN) != UM_CERT_LEN) {
        err = ESP_ERR_INVALID_STATE;
    }
    return err;
}

/* K_dir sealed to pk_to (k_dir_box, UM_KBOX_LEN bytes). */
static esp_err_t kbox_make_locked(const uint8_t pk_to[UM_PK_LEN], uint8_t out[UM_KBOX_LEN])
{
    uint8_t e[UM_KEY_LEN];
    um_kbox_t b;
    uint8_t z[UM_KEY_LEN];
    uint8_t salt[UM_KBOX_SALT_LEN];
    uint8_t k[UM_KEY_LEN];
    esp_err_t err = gw_p256_generate(e, b.pk_e);
    if (err == ESP_OK) {
        err = gw_ecdh(e, pk_to, z);
    }
    gw_wipe(e, sizeof(e));
    if (err == ESP_OK) {
        um_kbox_salt(b.pk_e, pk_to, salt);
        err = gw_hkdf_sha256(z, sizeof(z), salt, sizeof(salt), UM_L_KDIR, k);
    }
    gw_wipe(z, sizeof(z));
    if (err == ESP_OK) {
        err = gw_random(b.iv, UM_IV_LEN);
    }
    if (err == ESP_OK) {
        err = gw_gcm_seal(k, b.iv, s_um.kid, UM_KID_LEN, s_um.kdir, UM_KEY_LEN, b.ct, sizeof(b.ct));
    }
    gw_wipe(k, sizeof(k));
    if (err == ESP_OK && um_kbox_encode(&b, out, UM_KBOX_LEN) != UM_KBOX_LEN) {
        err = ESP_ERR_INVALID_STATE;
    }
    return err;
}

/* ---------------------------------------------------------------- start */

static void kid_of(const uint8_t pk[UM_PK_LEN], uint8_t kid[UM_KID_LEN])
{
    uint8_t h[UM_HASH_LEN];
    if (gw_sha256(pk, UM_PK_LEN, h) == ESP_OK) {
        memcpy(kid, h, UM_KID_LEN);
    } else {
        memset(kid, 0, UM_KID_LEN);
    }
}

/* Load the authority's state; false (nothing kept) if any part is missing or does not fit. */
static bool load_um_locked(nvs_handle_t h)
{
    um_state_t *u = &s_um;
    uint8_t pk[UM_PK_LEN];
    size_t n = sizeof(s_blob);
    bool ok = nvs_get_exact(h, K_SK, u->sk, UM_KEY_LEN) == ESP_OK && gw_p256_public(u->sk, u->pk) == ESP_OK &&
              nvs_get_exact(h, K_PK, pk, UM_PK_LEN) == ESP_OK && memcmp(pk, u->pk, UM_PK_LEN) == 0 &&
              nvs_get_exact(h, K_KDIR, u->kdir, UM_KEY_LEN) == ESP_OK &&
              nvs_get_exact(h, K_SALT, u->salt, UM_SALT_LEN) == ESP_OK &&
              nvs_get_u32(h, K_ITER, &u->iter) == ESP_OK && u->iter >= 1 && u->iter <= UM_ITER_MAX &&
              nvs_get_u32(h, K_SEQ, &u->seq) == ESP_OK && u->seq >= 1 &&
              nvs_get_exact(h, K_CERT, u->cert, UM_CERT_LEN) == ESP_OK &&
              nvs_get_blob(h, K_USERS, s_blob, &n) == ESP_OK && gw_um_users_decode(&u->users, s_blob, n);
    gw_wipe(s_blob, sizeof(s_blob));
    if (ok) {
        kid_of(u->pk, u->kid);
        u->dir_len = sizeof(u->dir);
        ok = nvs_get_blob(h, K_DIR, u->dir, &u->dir_len) == ESP_OK;
        um_dir_hdr_t hdr;
        um_dir_view_t view;
        ok = ok && um_dir_parse(u->dir, u->dir_len, &hdr, &view) && memcmp(hdr.kid, u->kid, UM_KID_LEN) == 0 &&
             verify_locked(UM_L_DIR, u->dir, view.body_len, view.sig) == ESP_OK;
        if (ok && hdr.seq != u->seq) {
            ESP_LOGW(TAG, "directory %" PRIu32 " but seq %" PRIu32 " stored: the next change makes a newer one",
                     hdr.seq, u->seq);
            u->seq = hdr.seq > u->seq ? hdr.seq : u->seq;
        }
    }
    if (ok) {
        n = sizeof(s_blob);
        const esp_err_t e = nvs_get_blob(h, K_DEVS, s_blob, &n);
        if (e == ESP_ERR_NVS_NOT_FOUND) {
            gw_um_devs_init(&u->devs);
        } else if (e != ESP_OK || !gw_um_devs_decode(&u->devs, s_blob, n)) {
            ESP_LOGW(TAG, "device list unreadable: starts empty");
            gw_um_devs_init(&u->devs);
        }
        uint16_t fails = 0;
        if (nvs_get_u16(h, K_LOCK, &fails) == ESP_OK && fails > 0) {
            const uint32_t s = pw_lock_restore(&u->lock, fails, now_ms());
            ESP_LOGW(TAG, "%u failed sign-ins before the restart: locked for %" PRIu32 " s", fails, s);
        }
    }
    if (!ok) {
        gw_wipe(u, sizeof(*u));
        gw_um_users_init(&u->users);
        gw_um_devs_init(&u->devs);
    }
    return ok;
}

esp_err_t gw_um_start(const uint8_t gw_id[UM_GW_ID_LEN])
{
    ESP_RETURN_ON_FALSE(!s_started && gw_id != NULL, ESP_ERR_INVALID_STATE, TAG, "start");
    s_lock = xSemaphoreCreateMutex();
    s_kdf = xSemaphoreCreateMutex();
    ESP_RETURN_ON_FALSE(s_lock != NULL && s_kdf != NULL, ESP_ERR_NO_MEM, TAG, "locks");
    memcpy(s_gw_id, gw_id, UM_GW_ID_LEN);
    gw_um_users_init(&s_um.users);
    gw_um_devs_init(&s_um.devs);

    nvs_handle_t h;
    ESP_RETURN_ON_ERROR(nvs_open(NVS_NS, NVS_READWRITE, &h), TAG, "nvs");
    esp_err_t err = nvs_get_exact(h, K_IDK, s_idk, UM_KEY_LEN);
    if (err == ESP_OK && gw_p256_public(s_idk, s_idk_pub) != ESP_OK) {
        err = ESP_ERR_INVALID_STATE;
    }
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        err = gw_p256_generate(s_idk, s_idk_pub);
        if (err == ESP_OK) {
            err = nvs_set_blob(h, K_IDK, s_idk, UM_KEY_LEN);
        }
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        if (err == ESP_OK) {
            ESP_LOGI(TAG, "identity key created");
        }
    }
    if (err != ESP_OK) {
        nvs_close(h);
        gw_wipe(s_idk, sizeof(s_idk));
        ESP_LOGE(TAG, "identity key: %s (no user management on this gateway)", esp_err_to_name(err));
        return err;
    }
    lock();
    size_t len = 0;
    const bool any = nvs_get_blob(h, K_SK, NULL, &len) == ESP_OK;
    s_um.have = any && load_um_locked(h);
    if (any && !s_um.have) {
        ESP_LOGE(TAG, "the user management is unreadable: none until um_reset (nothing was erased)");
    } else if (s_um.have) {
        char kid[2 * UM_KID_LEN + 1];
        um_id_hex(s_um.kid, kid);
        ESP_LOGI(TAG, "authority %s: directory %" PRIu32 ", %u users, %u devices", kid, s_um.seq,
                 (unsigned)s_um.users.count, (unsigned)s_um.devs.count);
    } else {
        ESP_LOGI(TAG, "no user management");
    }
    unlock();
    nvs_close(h);
    s_started = true;
    return ESP_OK;
}

/* ---------------------------------------------------------------- hello */

void gw_um_hello(cJSON *d)
{
    if (!s_started || d == NULL) {
        return;
    }
    add_b64(d, "idk", s_idk_pub, UM_PK_LEN);
    cJSON_AddBoolToObject(d, "time_ok", gw_um_time_ok());
    lock();
    if (s_um.have) {
        cJSON *um = cJSON_AddObjectToObject(d, "um");
        if (um != NULL) {
            char kid[2 * UM_KID_LEN + 1];
            um_id_hex(s_um.kid, kid);
            cJSON_AddStringToObject(um, "kid", kid);
            add_b64(um, "pk", s_um.pk, UM_PK_LEN);
            add_b64(um, "cert", s_um.cert, UM_CERT_LEN);
            add_b64(um, "auth_cert", s_um.cert, UM_CERT_LEN); /* phase 1: the authority certifies itself */
            cJSON_AddNumberToObject(um, "seq", s_um.seq);
        }
    }
    unlock();
}

bool gw_um_dir_b64(char *out, size_t size, uint32_t *seq)
{
    if (!s_started || out == NULL) {
        return false;
    }
    lock();
    const bool ok = s_um.have && s_um.dir_len > 0 && gw_b64url_len(s_um.dir_len) + 1 <= size;
    if (ok) {
        gw_b64url_encode(s_um.dir, s_um.dir_len, out);
        if (seq != NULL) {
            *seq = s_um.seq;
        }
    }
    unlock();
    return ok;
}

/* ---------------------------------------------------------------- nonce */

/* Take the nonce of (slot, gen): always used up. */
static bool nonce_take(int slot, uint32_t gen, uint8_t out[UM_NONCE_LEN])
{
    lock();
    const bool mine = s_nonce[slot].gen == gen;
    const bool ok = gw_um_nonce_take(&s_nonce[slot].n, now_ms(), out) && mine;
    unlock();
    return ok;
}

static cJSON *op_nonce(int slot, uint32_t gen, gw_um_err_t *err)
{
    uint8_t n[UM_NONCE_LEN];
    if (gw_random(n, sizeof(n)) != ESP_OK) {
        set_err(err, "busy", "The gateway is busy. Please try again in a moment.");
        return NULL;
    }
    lock();
    s_nonce[slot].gen = gen;
    gw_um_nonce_set(&s_nonce[slot].n, n, now_ms());
    unlock();
    cJSON *d = cJSON_CreateObject();
    if (d != NULL) {
        add_b64(d, "nonce", n, sizeof(n));
    }
    gw_wipe(n, sizeof(n));
    return d;
}

/* ---------------------------------------------------------------- boxes */

typedef struct {
    uint8_t k_g2p[UM_KEY_LEN];
    const char *aad;
} reply_key_t;

/* Open a request box {pk_e, iv, ct} with the keys from ikm and salt; the plaintext (terminated) into pt. */
static bool box_open(const cJSON *box, const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
                     const char *l_p2g, const char *l_g2p, const char *aad, char *pt, size_t pt_size,
                     reply_key_t *rk)
{
    uint8_t iv[UM_IV_LEN];
    uint8_t *ct = malloc(BOX_CT_MAX);
    size_t ct_len = 0;
    bool ok = ct != NULL && b64_member(box, "iv", iv, UM_IV_LEN, 0) == UM_IV_LEN &&
              (ct_len = b64_member(box, "ct", ct, 0, BOX_CT_MAX)) > UM_TAG_LEN && ct_len - UM_TAG_LEN < pt_size;
    uint8_t k[UM_KEY_LEN];
    if (ok) {
        ok = gw_hkdf_sha256(ikm, ikm_len, salt, salt_len, l_p2g, k) == ESP_OK &&
             gw_hkdf_sha256(ikm, ikm_len, salt, salt_len, l_g2p, rk->k_g2p) == ESP_OK;
    }
    if (ok) {
        ok = gw_gcm_open(k, iv, (const uint8_t *)aad, strlen(aad), ct, ct_len, (uint8_t *)pt, pt_size - 1) == ESP_OK;
    }
    gw_wipe(k, sizeof(k));
    free(ct);
    if (ok) {
        pt[ct_len - UM_TAG_LEN] = '\0';
        rk->aad = aad;
    } else {
        gw_wipe(rk->k_g2p, sizeof(rk->k_g2p));
    }
    return ok;
}

/* {box: {pk_e, iv, ct}} of um.setup or um.login: Z = ECDH(idk, pk_e), salt nonce || pk_e || idk. */
static bool box_open_login(const cJSON *args, const uint8_t nonce[UM_NONCE_LEN], const char *op, char *pt,
                           size_t pt_size, reply_key_t *rk)
{
    const cJSON *box = cJSON_IsObject(args) ? cJSON_GetObjectItemCaseSensitive(args, "box") : NULL;
    uint8_t pk_e[UM_PK_LEN];
    if (b64_member(box, "pk_e", pk_e, UM_PK_LEN, 0) != UM_PK_LEN || !um_pk_format_ok(pk_e, UM_PK_LEN)) {
        return false;
    }
    uint8_t z[UM_KEY_LEN];
    uint8_t salt[UM_BOX_SALT_LEN];
    bool ok = gw_ecdh(s_idk, pk_e, z) == ESP_OK;
    if (ok) {
        um_box_salt(nonce, pk_e, s_idk_pub, salt);
        ok = box_open(box, z, sizeof(z), salt, sizeof(salt), UM_L_BOX_P2G, UM_L_BOX_G2P, op, pt, pt_size, rk);
    }
    gw_wipe(z, sizeof(z));
    return ok;
}

/* Seal a reply plaintext object into {box: {iv, ct}}; takes ownership of inner and wipes it. NULL on failure. */
static cJSON *box_seal(reply_key_t *rk, cJSON *inner)
{
    char *json = inner != NULL ? cJSON_PrintUnformatted(inner) : NULL;
    cJSON_Delete(inner);
    cJSON *d = NULL;
    const size_t len = json != NULL ? strlen(json) : 0;
    uint8_t iv[UM_IV_LEN];
    uint8_t *ct = json != NULL && len <= REPLY_PT_MAX ? malloc(len + UM_TAG_LEN) : NULL;
    if (ct != NULL && gw_random(iv, sizeof(iv)) == ESP_OK &&
        gw_gcm_seal(rk->k_g2p, iv, (const uint8_t *)rk->aad, strlen(rk->aad), (const uint8_t *)json, len, ct,
                    len + UM_TAG_LEN) == ESP_OK) {
        d = cJSON_CreateObject();
        cJSON *box = d != NULL ? cJSON_AddObjectToObject(d, "box") : NULL;
        if (box != NULL) {
            add_b64(box, "iv", iv, sizeof(iv));
            add_b64(box, "ct", ct, len + UM_TAG_LEN);
        }
    } else if (json != NULL && len > REPLY_PT_MAX) {
        ESP_LOGE(TAG, "reply of %u bytes is too long", (unsigned)len);
    }
    if (json != NULL) {
        gw_wipe(json, len);
        cJSON_free(json);
    }
    free(ct);
    gw_wipe(rk->k_g2p, sizeof(rk->k_g2p));
    return d;
}

/* The plaintext as a JSON object; NULL if it is not one. */
static cJSON *parse_pt(const char *pt)
{
    cJSON *o = cJSON_Parse(pt);
    if (!cJSON_IsObject(o)) {
        cJSON_Delete(o);
        return NULL;
    }
    return o;
}

/* Wipe every string in a parsed plaintext (passwords), then free it. */
static void delete_secret(cJSON *o)
{
    if (o == NULL) {
        return;
    }
    for (cJSON *c = o->child; c != NULL; c = c->next) {
        if (cJSON_IsString(c) && c->valuestring != NULL) {
            gw_wipe(c->valuestring, strlen(c->valuestring));
        } else if (cJSON_IsObject(c)) {
            for (cJSON *g = c->child; g != NULL; g = g->next) {
                if (cJSON_IsString(g) && g->valuestring != NULL) {
                    gw_wipe(g->valuestring, strlen(g->valuestring));
                }
            }
        }
    }
    cJSON_Delete(o);
}

/* ---------------------------------------------------------------- PBKDF2 */

/* One PBKDF2 with the given salt and iter; false (err busy) while another one runs. */
static bool verifier_of(const char *password, const uint8_t salt[UM_SALT_LEN], uint32_t iter,
                        uint8_t out[UM_VERIFIER_LEN], gw_um_err_t *err)
{
    if (xSemaphoreTake(s_kdf, 0) != pdTRUE) {
        set_err(err, "busy", "The gateway is busy. Please try again in a moment.");
        return false;
    }
    const esp_err_t e = gw_pbkdf2_sha256(password, strlen(password), salt, UM_SALT_LEN, iter, out, UM_VERIFIER_LEN);
    xSemaphoreGive(s_kdf);
    if (e != ESP_OK) {
        set_err(err, "busy", "The gateway is busy. Please try again in a moment.");
        return false;
    }
    return true;
}

static cJSON *user_json(const gw_um_user_t *u)
{
    cJSON *o = cJSON_CreateObject();
    if (o != NULL) {
        char id[2 * UM_ID_LEN + 1];
        um_id_hex(u->id, id);
        cJSON_AddStringToObject(o, "id", id);
        cJSON_AddStringToObject(o, "name", u->name);
        cJSON_AddStringToObject(o, "role", role_name(u->role));
    }
    return o;
}

static void add_dir_locked(cJSON *o)
{
    add_b64(o, "dir", s_um.dir, s_um.dir_len);
}

/* um.login, um.setup: the phone's own connection at GW_MIN_RSSI or better (gw_um_near), else too_far. */
static bool phone_near(int slot, uint32_t gen, gw_um_err_t *err)
{
    int8_t rssi = 0;
    const bool have = gw_gatt_rssi(slot, gen, &rssi);
    if (gw_um_near(have, rssi)) {
        return true;
    }
    if (have) {
        ESP_LOGI(TAG, "slot %d: sign-in refused, phone at %d dBm (min %d)", slot, rssi, GW_MIN_RSSI);
    } else {
        ESP_LOGI(TAG, "slot %d: sign-in refused, phone's RSSI unknown", slot);
    }
    set_err(err, "too_far", "Hold the phone closer to the gateway to sign in.");
    return false;
}

/* ---------------------------------------------------------------- um.setup */

static cJSON *op_setup(int slot, uint32_t gen, const cJSON *args, gw_um_err_t *err)
{
    lock();
    const bool have = s_um.have;
    unlock();
    if (have) {
        set_err(err, "um_exists", "Users are already set up on this gateway. Sign in instead.");
        return NULL;
    }
    if (!gw_um_time_ok()) {
        set_err(err, "no_time", "The gateway does not know the time yet. Check its Wi-Fi and try again in a minute.");
        return NULL;
    }
    gw_setup_err_t se;
    if (!gw_setup_gate(slot, gen, LOCKED_SETUP, &se)) { /* the setup window, and the phone's RSSI as phone_near() */
        set_err(err, se.code, se.message);
        return NULL;
    }
    uint8_t nonce[UM_NONCE_LEN];
    if (!nonce_take(slot, gen, nonce)) {
        set_err(err, "bad_nonce", "Please try again.");
        return NULL;
    }
    char *pt = malloc(BOX_PT_MAX + 1);
    reply_key_t rk;
    if (pt == NULL) {
        set_err(err, "busy", "The gateway is busy. Please try again in a moment.");
        return NULL;
    }
    if (!box_open_login(args, nonce, "um.setup", pt, BOX_PT_MAX + 1, &rk)) {
        free(pt);
        set_err(err, "bad_box", "The gateway could not read the request. Please try again.");
        return NULL;
    }
    cJSON *in = parse_pt(pt);
    gw_wipe(pt, BOX_PT_MAX + 1);
    free(pt);
    const char *name = str_member(in, "name");
    const char *password = str_member(in, "password");
    uint8_t pk_phone[UM_PK_LEN];
    if (name == NULL || !gw_um_name_ok(name) || password == NULL || !gw_um_password_ok(password) ||
        b64_member(in, "pk_phone", pk_phone, UM_PK_LEN, 0) != UM_PK_LEN || !um_pk_format_ok(pk_phone, UM_PK_LEN)) {
        delete_secret(in);
        gw_wipe(&rk, sizeof(rk));
        set_err(err, "bad_request", "Enter a name (up to 32 characters) and a password (up to 128).");
        return NULL;
    }
    /* the new keys and the first verifier, outside the lock */
    uint8_t salt[UM_SALT_LEN];
    uint8_t verifier[UM_VERIFIER_LEN];
    uint8_t sk[UM_KEY_LEN];
    uint8_t pk[UM_PK_LEN];
    uint8_t kdir[UM_KEY_LEN];
    uint8_t uid[UM_ID_LEN];
    const uint32_t iter = CONFIG_ATHENA_GW_UM_ITER;
    bool ok = gw_random(salt, sizeof(salt)) == ESP_OK && gw_random(kdir, sizeof(kdir)) == ESP_OK &&
              gw_random(uid, sizeof(uid)) == ESP_OK && gw_p256_generate(sk, pk) == ESP_OK;
    if (!ok) {
        set_err(err, "busy", "The gateway is busy. Please try again in a moment.");
    } else {
        ok = verifier_of(password, salt, iter, verifier, err);
    }
    char user_name[GW_UM_NAME_MAX + 1];
    strlcpy(user_name, name, sizeof(user_name));
    delete_secret(in);

    cJSON *inner = NULL;
    if (ok) {
        lock();
        if (s_um.have) {
            set_err(err, "um_exists", "Users are already set up on this gateway. Sign in instead.");
            ok = false;
        }
        if (ok) {
            um_state_t *u = &s_um;
            memcpy(u->sk, sk, sizeof(sk));
            memcpy(u->pk, pk, sizeof(pk));
            kid_of(pk, u->kid);
            memcpy(u->kdir, kdir, sizeof(kdir));
            memcpy(u->salt, salt, sizeof(salt));
            u->iter = iter;
            u->seq = 0;
            gw_um_users_init(&s_tmp_users);
            gw_um_devs_init(&u->devs);
            pw_lock_reset(&u->lock);
            ok = gw_um_user_add(&s_tmp_users, uid, user_name, UM_ROLE_ADMIN, verifier) == GW_UM_OK &&
                 cert_make_locked(u->cert) == ESP_OK;
            nvs_handle_t h;
            esp_err_t e = ok ? nvs_open(NVS_NS, NVS_READWRITE, &h) : ESP_ERR_INVALID_STATE;
            if (e == ESP_OK) {
                e = nvs_set_blob(h, K_SK, u->sk, UM_KEY_LEN);
                if (e == ESP_OK) {
                    e = nvs_set_blob(h, K_PK, u->pk, UM_PK_LEN);
                }
                if (e == ESP_OK) {
                    e = nvs_set_blob(h, K_KDIR, u->kdir, UM_KEY_LEN);
                }
                if (e == ESP_OK) {
                    e = nvs_set_blob(h, K_SALT, u->salt, UM_SALT_LEN);
                }
                if (e == ESP_OK) {
                    e = nvs_set_u32(h, K_ITER, u->iter);
                }
                if (e == ESP_OK) {
                    e = nvs_set_blob(h, K_CERT, u->cert, UM_CERT_LEN);
                }
                if (e == ESP_OK) {
                    e = nvs_set_blob(h, K_ACERT, u->cert, UM_CERT_LEN);
                }
                if (e == ESP_OK) {
                    e = nvs_commit(h);
                }
                nvs_close(h);
            }
            ok = e == ESP_OK && commit_users_locked(&s_tmp_users) == ESP_OK; /* users, directory 1, seq */
            if (ok) {
                u->have = true;
                char tok[TOKEN_B64_SIZE];
                inner = cJSON_CreateObject();
                ok = inner != NULL && token_make_locked(0, pk_phone, tok) == ESP_OK;
                if (ok) {
                    cJSON_AddStringToObject(inner, "token", tok);
                    cJSON_AddItemToObject(inner, "user", user_json(&u->users.u[0]));
                    add_dir_locked(inner);
                    char kid[2 * UM_KID_LEN + 1];
                    um_id_hex(u->kid, kid);
                    cJSON_AddStringToObject(inner, "kid", kid);
                    add_b64(inner, "pk", u->pk, UM_PK_LEN);
                }
                gw_wipe(tok, sizeof(tok));
                ESP_LOGI(TAG, "user management set up: this gateway is the authority");
            } else {
                ESP_LOGE(TAG, "user management not saved: %s", esp_err_to_name(e));
                (void)erase_um_locked();
                gw_wipe(u, sizeof(*u));
                gw_um_users_init(&u->users);
                gw_um_devs_init(&u->devs);
                set_err(err, "busy", "The gateway could not save the users. Please try again.");
            }
            gw_wipe(&s_tmp_users, sizeof(s_tmp_users));
        }
        unlock();
    }
    gw_wipe(sk, sizeof(sk));
    gw_wipe(kdir, sizeof(kdir));
    gw_wipe(verifier, sizeof(verifier));
    if (!ok) {
        cJSON_Delete(inner);
        gw_wipe(&rk, sizeof(rk));
        return NULL;
    }
    cJSON *d = box_seal(&rk, inner);
    if (d == NULL) {
        set_err(err, "busy", "The gateway is busy. Please try again in a moment.");
    }
    return d;
}

/* ---------------------------------------------------------------- um.login */

static cJSON *op_login(int slot, uint32_t gen, const cJSON *args, gw_um_err_t *err)
{
    lock();
    const bool have = s_um.have;
    unlock();
    if (!have) {
        set_err(err, "no_um", "No users are set up on this gateway. Use the gateway where you set them up.");
        return NULL;
    }
    if (!gw_um_time_ok()) {
        set_err(err, "no_time", "The gateway does not know the time yet. Check its Wi-Fi and try again in a minute.");
        return NULL;
    }
    if (!phone_near(slot, gen, err)) {
        return NULL;
    }
    uint8_t nonce[UM_NONCE_LEN];
    if (!nonce_take(slot, gen, nonce)) {
        set_err(err, "bad_nonce", "Please try again.");
        return NULL;
    }
    char *pt = malloc(BOX_PT_MAX + 1);
    reply_key_t rk;
    if (pt == NULL) {
        set_err(err, "busy", "The gateway is busy. Please try again in a moment.");
        return NULL;
    }
    if (!box_open_login(args, nonce, "um.login", pt, BOX_PT_MAX + 1, &rk)) {
        free(pt);
        set_err(err, "bad_box", "The gateway could not read the request. Please try again.");
        return NULL;
    }
    cJSON *in = parse_pt(pt);
    gw_wipe(pt, BOX_PT_MAX + 1);
    free(pt);
    const char *password = str_member(in, "password");
    uint8_t pk_phone[UM_PK_LEN];
    if (password == NULL || !gw_um_password_ok(password) ||
        b64_member(in, "pk_phone", pk_phone, UM_PK_LEN, 0) != UM_PK_LEN || !um_pk_format_ok(pk_phone, UM_PK_LEN)) {
        delete_secret(in);
        gw_wipe(&rk, sizeof(rk));
        set_err(err, "bad_request", "Enter your password (up to 128 characters).");
        return NULL;
    }
    uint8_t salt[UM_SALT_LEN];
    lock();
    const uint32_t left = pw_lock_remaining_s(&s_um.lock, now_ms());
    memcpy(salt, s_um.salt, sizeof(salt));
    const uint32_t iter = s_um.iter;
    unlock();
    if (left > 0) {
        delete_secret(in);
        gw_wipe(&rk, sizeof(rk));
        set_err(err, "locked", "Too many wrong passwords. Please wait up to 15 minutes and try again.");
        err->retry_s = left;
        return NULL;
    }
    uint8_t verifier[UM_VERIFIER_LEN];
    bool ok = verifier_of(password, salt, iter, verifier, err);
    delete_secret(in);
    cJSON *inner = NULL;
    if (ok) {
        lock();
        const int i = s_um.have ? gw_um_verifier_find(&s_um.users, verifier) : -1;
        if (i < 0) {
            const uint32_t s = pw_lock_fail(&s_um.lock, now_ms());
            if (s > 0) {
                save_lock_locked(s_um.lock.fails);
                ESP_LOGW(TAG, "sign-in: wrong password, locked for %" PRIu32 " s", s);
            } else {
                ESP_LOGI(TAG, "sign-in: wrong password");
            }
            set_err(err, "wrong_password", "Wrong password. Please try again.");
            ok = false;
        } else {
            if (s_um.lock.fails > 0) {
                pw_lock_reset(&s_um.lock);
                save_lock_locked(0);
            }
            char tok[TOKEN_B64_SIZE];
            inner = cJSON_CreateObject();
            ok = inner != NULL && token_make_locked(i, pk_phone, tok) == ESP_OK;
            if (ok) {
                cJSON_AddStringToObject(inner, "token", tok);
                cJSON_AddItemToObject(inner, "user", user_json(&s_um.users.u[i]));
                add_dir_locked(inner);
                ESP_LOGI(TAG, "sign-in ok, role %s", role_name(s_um.users.u[i].role));
            } else {
                set_err(err, "busy", "The gateway is busy. Please try again in a moment.");
            }
            gw_wipe(tok, sizeof(tok));
        }
        unlock();
    }
    gw_wipe(verifier, sizeof(verifier));
    if (!ok) {
        cJSON_Delete(inner);
        gw_wipe(&rk, sizeof(rk));
        return NULL;
    }
    cJSON *d = box_seal(&rk, inner);
    if (d == NULL) {
        set_err(err, "busy", "The gateway is busy. Please try again in a moment.");
    }
    return d;
}

/* ---------------------------------------------------------------- tokens */

/* Parse a token string and check format, kid and signature (bad_token). Its age is the need's check
 * (gw_um_token_check): renew takes an expired token, every other use answers "expired". Caller holds s_lock. */
static const char *token_read_locked(const char *b64, um_token_t *t, uint8_t raw[UM_TOKEN_LEN])
{
    if (b64 == NULL || gw_b64url_decode(b64, strlen(b64), raw, UM_TOKEN_LEN) != UM_TOKEN_LEN ||
        !um_token_parse(raw, UM_TOKEN_LEN, t) || memcmp(t->kid, s_um.kid, UM_KID_LEN) != 0 ||
        verify_locked(UM_L_TOKEN, raw, UM_TOKEN_BODY_LEN, t->sig) != ESP_OK) {
        return "bad_token";
    }
    return NULL;
}

static const char *tok_message(const char *code)
{
    if (code == NULL) {
        return "";
    }
    if (strcmp(code, "expired") == 0 || strcmp(code, "auth_required") == 0) {
        return "Please sign in again.";
    }
    if (strcmp(code, "forbidden") == 0) {
        return "Only an admin can do this.";
    }
    return "The sign-in is not valid. Please sign in again.";
}

const char *gw_um_route_auth(int slot, uint32_t gen, const char *dev, const char *via, const cJSON *auth,
                             const char **message)
{
    *message = "";
    if (!s_started || slot < 0 || slot >= GW_GATT_SLOTS) {
        *message = "No users are set up on this gateway. Use the gateway where you set them up.";
        return "no_um";
    }
    lock();
    const bool have = s_um.have;
    unlock();
    if (!have) {
        *message = "No users are set up on this gateway. Use the gateway where you set them up.";
        return "no_um";
    }
    if (!gw_um_time_ok()) {
        *message = "The gateway does not know the time yet. Check its Wi-Fi and try again in a minute.";
        return "no_time";
    }
    uint8_t nonce[UM_NONCE_LEN];
    if (!nonce_take(slot, gen, nonce)) {
        *message = "Please try again.";
        return "bad_nonce";
    }
    const char *tok_s = str_member(auth, "token");
    uint8_t mac[UM_HASH_LEN];
    if (tok_s == NULL || b64_member(auth, "mac", mac, sizeof(mac), 0) != sizeof(mac)) {
        *message = "The gateway could not use this request. Update the app or the gateway.";
        return "bad_request";
    }
    um_token_t t;
    uint8_t raw[UM_TOKEN_LEN];
    lock();
    const char *code = token_read_locked(tok_s, &t, raw);
    if (code == NULL) {
        code = gw_tok_code(gw_um_token_check(&s_um.users, &t, s_um.kid, now_s(), GW_TOK_ADMIN, NULL));
    }
    unlock();
    if (code != NULL) {
        *message = tok_message(code);
        return code;
    }
    uint8_t z[UM_KEY_LEN];
    uint8_t k[UM_KEY_LEN];
    uint8_t th[UM_HASH_LEN];
    uint8_t input[UM_ROUTE_INPUT_MAX];
    uint8_t want[UM_HASH_LEN];
    size_t n = 0;
    bool ok = gw_ecdh(s_idk, t.pk_phone, z) == ESP_OK &&
              gw_hkdf_sha256(z, sizeof(z), nonce, sizeof(nonce), UM_L_ROUTE, k) == ESP_OK &&
              gw_sha256(raw, sizeof(raw), th) == ESP_OK &&
              (n = um_route_mac_input(dev, strlen(dev), via, th, input, sizeof(input))) > 0 &&
              gw_hmac_sha256(k, sizeof(k), input, n, want) == ESP_OK && um_ct_equal(want, mac, sizeof(mac));
    gw_wipe(z, sizeof(z));
    gw_wipe(k, sizeof(k));
    gw_wipe(want, sizeof(want));
    if (!ok) {
        *message = "The gateway could not check the request. Please try again.";
        return "bad_mac";
    }
    return NULL;
}

/* ---------------------------------------------------------------- um.call */

typedef struct {
    um_token_t t;
    uint8_t raw[UM_TOKEN_LEN];
} call_ctx_t;

static cJSON *ok_reply(cJSON *data)
{
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || data == NULL) {
        cJSON_Delete(o);
        cJSON_Delete(data);
        return NULL;
    }
    cJSON_AddTrueToObject(o, "ok");
    cJSON_AddItemToObject(o, "data", data);
    return o;
}

static cJSON *err_reply(const char *code, const char *message)
{
    cJSON *o = cJSON_CreateObject();
    cJSON *e = cJSON_CreateObject();
    if (o == NULL || e == NULL) {
        cJSON_Delete(o);
        cJSON_Delete(e);
        return NULL;
    }
    cJSON_AddFalseToObject(o, "ok");
    cJSON_AddStringToObject(e, "code", code);
    cJSON_AddStringToObject(e, "message", message);
    cJSON_AddItemToObject(o, "error", e);
    ESP_LOGI(TAG, "um.call: %s", code);
    return o;
}

static const char *res_message(gw_um_res_t r, bool device)
{
    switch (r) {
    case GW_UM_FULL:
        return device ? "At most 16 lights." : "At most 8 users. Remove one first.";
    case GW_UM_TAKEN:
        return "Another user already has this password.";
    case GW_UM_NOT_FOUND:
        return "This user no longer exists.";
    case GW_UM_LAST_ADMIN:
        return "There must always be one admin. Make another user an admin first.";
    default:
        return "The gateway could not use this request. Update the app or the gateway.";
    }
}

/* The caller's user with need, or an error reply. Caller holds s_lock. */
static cJSON *need_locked(const call_ctx_t *c, gw_tok_need_t need, int *idx)
{
    const char *code = gw_tok_code(gw_um_token_check(&s_um.users, &c->t, s_um.kid, now_s(), need, idx));
    return code != NULL ? err_reply(code, tok_message(code)) : NULL;
}

static cJSON *call_renew(const call_ctx_t *c)
{
    lock();
    int i = -1;
    cJSON *r = need_locked(c, GW_TOK_RENEW, &i);
    if (r == NULL) {
        char tok[TOKEN_B64_SIZE];
        cJSON *d = cJSON_CreateObject();
        if (d != NULL && token_make_locked(i, c->t.pk_phone, tok) == ESP_OK) {
            cJSON_AddStringToObject(d, "token", tok);
            cJSON_AddItemToObject(d, "user", user_json(&s_um.users.u[i]));
            add_dir_locked(d);
            r = ok_reply(d);
        } else {
            cJSON_Delete(d);
            r = err_reply("busy", "The gateway is busy. Please try again in a moment.");
        }
        gw_wipe(tok, sizeof(tok));
    }
    unlock();
    return r;
}

static cJSON *call_user_list(const call_ctx_t *c)
{
    lock();
    cJSON *r = need_locked(c, GW_TOK_ADMIN, NULL);
    if (r == NULL) {
        cJSON *d = cJSON_CreateObject();
        cJSON *list = d != NULL ? cJSON_AddArrayToObject(d, "users") : NULL;
        for (size_t i = 0; list != NULL && i < s_um.users.count; i++) {
            cJSON_AddItemToArray(list, user_json(&s_um.users.u[i]));
        }
        if (list != NULL) {
            r = ok_reply(d);
        } else {
            cJSON_Delete(d);
        }
    }
    unlock();
    return r;
}

static cJSON *call_user_add(const call_ctx_t *c, const cJSON *args)
{
    const char *name = str_member(args, "name");
    const char *password = str_member(args, "password");
    uint8_t role = 0;
    if (name == NULL || !gw_um_name_ok(name) || password == NULL || !gw_um_password_ok(password) ||
        !role_parse(str_member(args, "role"), &role)) {
        return err_reply("bad_request", "Enter a name (up to 32 characters), a password (up to 128) and a role.");
    }
    uint8_t salt[UM_SALT_LEN];
    lock();
    cJSON *r = need_locked(c, GW_TOK_ADMIN, NULL);
    const bool full = s_um.users.count >= UM_USERS_MAX;
    memcpy(salt, s_um.salt, sizeof(salt));
    const uint32_t iter = s_um.iter;
    unlock();
    if (r != NULL) {
        return r;
    }
    if (full) {
        return err_reply("full", res_message(GW_UM_FULL, false));
    }
    uint8_t v[UM_VERIFIER_LEN];
    uint8_t id[UM_ID_LEN];
    gw_um_err_t e;
    if (gw_random(id, sizeof(id)) != ESP_OK || !verifier_of(password, salt, iter, v, &e)) {
        return err_reply("busy", "The gateway is busy. Please try again in a moment.");
    }
    lock();
    r = need_locked(c, GW_TOK_ADMIN, NULL); /* again: the directory may have changed meanwhile */
    if (r == NULL) {
        s_tmp_users = s_um.users;
        const gw_um_res_t res = gw_um_user_add(&s_tmp_users, id, name, role, v);
        if (res != GW_UM_OK) {
            r = err_reply(gw_um_res_code(res), res_message(res, false));
        } else if (commit_users_locked(&s_tmp_users) != ESP_OK) {
            r = err_reply("busy", "The gateway could not save. Please try again.");
        } else {
            cJSON *d = cJSON_CreateObject();
            const int i = gw_um_user_find(&s_um.users, id);
            if (d != NULL && i >= 0) {
                cJSON_AddItemToObject(d, "user", user_json(&s_um.users.u[i]));
                add_dir_locked(d);
            }
            r = ok_reply(d);
        }
        gw_wipe(&s_tmp_users, sizeof(s_tmp_users));
    }
    unlock();
    gw_wipe(v, sizeof(v));
    return r;
}

static cJSON *call_user_rename(const call_ctx_t *c, const cJSON *args)
{
    uint8_t id[UM_ID_LEN];
    const char *name = str_member(args, "name");
    if (!id_parse(str_member(args, "id"), id) || name == NULL || !gw_um_name_ok(name)) {
        return err_reply("bad_request", "Enter a name (up to 32 characters).");
    }
    lock();
    cJSON *r = need_locked(c, GW_TOK_ADMIN, NULL);
    if (r == NULL) {
        s_tmp_users = s_um.users;
        const gw_um_res_t res = gw_um_user_rename(&s_tmp_users, id, name);
        if (res != GW_UM_OK) {
            r = err_reply(gw_um_res_code(res), res_message(res, false));
        } else if (save_users_dir_locked(&s_tmp_users, NULL, 0, 0) != ESP_OK) {
            r = err_reply("busy", "The gateway could not save. Please try again.");
        } else {
            s_um.users = s_tmp_users; /* a label only: no new directory */
            cJSON *d = cJSON_CreateObject();
            if (d != NULL) {
                cJSON_AddItemToObject(d, "user", user_json(&s_um.users.u[gw_um_user_find(&s_um.users, id)]));
            }
            r = ok_reply(d);
        }
        gw_wipe(&s_tmp_users, sizeof(s_tmp_users));
    }
    unlock();
    return r;
}

static cJSON *call_user_set_password(const call_ctx_t *c, const cJSON *args)
{
    uint8_t id[UM_ID_LEN];
    const char *password = str_member(args, "password");
    if (!id_parse(str_member(args, "id"), id) || password == NULL || !gw_um_password_ok(password)) {
        return err_reply("bad_request", "Enter a password (up to 128 characters).");
    }
    uint8_t salt[UM_SALT_LEN];
    int i = -1;
    lock();
    cJSON *r = need_locked(c, GW_TOK_USE, &i);
    if (r == NULL && memcmp(s_um.users.u[i].id, id, UM_ID_LEN) != 0 && !um_role_is_admin(s_um.users.u[i].role)) {
        r = err_reply("forbidden", tok_message("forbidden"));
    }
    if (r == NULL && gw_um_user_find(&s_um.users, id) < 0) {
        r = err_reply("not_found", res_message(GW_UM_NOT_FOUND, false));
    }
    memcpy(salt, s_um.salt, sizeof(salt));
    const uint32_t iter = s_um.iter;
    unlock();
    if (r != NULL) {
        return r;
    }
    uint8_t v[UM_VERIFIER_LEN];
    gw_um_err_t e;
    if (!verifier_of(password, salt, iter, v, &e)) {
        return err_reply("busy", "The gateway is busy. Please try again in a moment.");
    }
    lock();
    r = need_locked(c, GW_TOK_USE, &i);
    if (r == NULL && memcmp(s_um.users.u[i].id, id, UM_ID_LEN) != 0 && !um_role_is_admin(s_um.users.u[i].role)) {
        r = err_reply("forbidden", tok_message("forbidden"));
    }
    if (r == NULL) {
        const bool self = memcmp(s_um.users.u[i].id, id, UM_ID_LEN) == 0;
        s_tmp_users = s_um.users;
        const gw_um_res_t res = gw_um_user_set_password(&s_tmp_users, id, v);
        if (res != GW_UM_OK) {
            r = err_reply(gw_um_res_code(res), res_message(res, false));
        } else if (commit_users_locked(&s_tmp_users) != ESP_OK) {
            r = err_reply("busy", "The gateway could not save. Please try again.");
        } else {
            cJSON *d = cJSON_CreateObject();
            if (d != NULL) {
                add_dir_locked(d);
                char tok[TOKEN_B64_SIZE];
                const int me = gw_um_user_find(&s_um.users, id);
                /* the caller stays signed in on this phone; every other phone of that user must sign in again */
                if (self && me >= 0 && token_make_locked(me, c->t.pk_phone, tok) == ESP_OK) {
                    cJSON_AddStringToObject(d, "token", tok);
                }
                gw_wipe(tok, sizeof(tok));
            }
            r = ok_reply(d);
        }
        gw_wipe(&s_tmp_users, sizeof(s_tmp_users));
    }
    unlock();
    gw_wipe(v, sizeof(v));
    return r;
}

static cJSON *call_user_set_role(const call_ctx_t *c, const cJSON *args)
{
    uint8_t id[UM_ID_LEN];
    uint8_t role = 0;
    if (!id_parse(str_member(args, "id"), id) || !role_parse(str_member(args, "role"), &role)) {
        return err_reply("bad_request", "Pick a role: user or admin.");
    }
    lock();
    cJSON *r = need_locked(c, GW_TOK_ADMIN, NULL);
    if (r == NULL) {
        s_tmp_users = s_um.users;
        bool changed = false;
        const gw_um_res_t res = gw_um_user_set_role(&s_tmp_users, id, role, &changed);
        if (res != GW_UM_OK) {
            r = err_reply(gw_um_res_code(res), res_message(res, false));
        } else if (changed && commit_users_locked(&s_tmp_users) != ESP_OK) {
            r = err_reply("busy", "The gateway could not save. Please try again.");
        } else {
            cJSON *d = cJSON_CreateObject();
            const int i = gw_um_user_find(&s_um.users, id);
            if (d != NULL && i >= 0) {
                cJSON_AddItemToObject(d, "user", user_json(&s_um.users.u[i]));
                add_dir_locked(d);
            }
            r = ok_reply(d);
        }
        gw_wipe(&s_tmp_users, sizeof(s_tmp_users));
    }
    unlock();
    return r;
}

static cJSON *call_user_remove(const call_ctx_t *c, const cJSON *args)
{
    uint8_t id[UM_ID_LEN];
    if (!id_parse(str_member(args, "id"), id)) {
        return err_reply("bad_request", "Pick a user and try again.");
    }
    lock();
    cJSON *r = need_locked(c, GW_TOK_ADMIN, NULL);
    if (r == NULL) {
        s_tmp_users = s_um.users;
        const gw_um_res_t res = gw_um_user_remove(&s_tmp_users, id);
        if (res != GW_UM_OK) {
            r = err_reply(gw_um_res_code(res), res_message(res, false));
        } else if (commit_users_locked(&s_tmp_users) != ESP_OK) {
            r = err_reply("busy", "The gateway could not save. Please try again.");
        } else {
            cJSON *d = cJSON_CreateObject();
            if (d != NULL) {
                add_dir_locked(d);
            }
            r = ok_reply(d);
        }
        gw_wipe(&s_tmp_users, sizeof(s_tmp_users));
    }
    unlock();
    return r;
}

static cJSON *call_device_add(const call_ctx_t *c, const cJSON *args)
{
    const char *dev = str_member(args, "dev");
    const char *name = str_member(args, "name");
    uint8_t pk_d[UM_PK_LEN];
    if (dev == NULL || name == NULL || b64_member(args, "pk_d", pk_d, UM_PK_LEN, 0) != UM_PK_LEN ||
        !um_pk_format_ok(pk_d, UM_PK_LEN)) {
        return err_reply("bad_request", "The light's details are incomplete. Please try again.");
    }
    lock();
    cJSON *r = need_locked(c, GW_TOK_ADMIN, NULL);
    if (r == NULL) {
        s_tmp_devs = s_um.devs;
        uint8_t box[UM_KBOX_LEN];
        const gw_um_res_t res = gw_um_dev_add(&s_tmp_devs, dev, name, pk_d);
        if (res != GW_UM_OK) {
            r = err_reply(gw_um_res_code(res), res_message(res, true));
        } else if (kbox_make_locked(pk_d, box) != ESP_OK) {
            r = err_reply("bad_request", "The light's key is not valid.");
        } else if (save_devs_locked(&s_tmp_devs) != ESP_OK) {
            r = err_reply("busy", "The gateway could not save. Please try again.");
        } else {
            s_um.devs = s_tmp_devs;
            cJSON *d = cJSON_CreateObject();
            if (d != NULL) {
                add_b64(d, "k_dir_box", box, sizeof(box));
                add_dir_locked(d);
            }
            r = ok_reply(d);
            ESP_LOGI(TAG, "device added: %u devices", (unsigned)s_um.devs.count);
        }
        gw_wipe(box, sizeof(box));
    }
    unlock();
    return r;
}

static cJSON *call_device_list(const call_ctx_t *c)
{
    lock();
    cJSON *r = need_locked(c, GW_TOK_USE, NULL);
    if (r == NULL) {
        cJSON *d = cJSON_CreateObject();
        cJSON *list = d != NULL ? cJSON_AddArrayToObject(d, "devices") : NULL;
        size_t budget = REPLY_PT_MAX - 64; /* {"ok":true,"data":{"devices":[...],"more":true}} */
        for (size_t i = 0; list != NULL && i < s_um.devs.count; i++) {
            const gw_um_dev_t *v = &s_um.devs.d[i];
            const size_t cost = 2 * strlen(v->dev) + 2 * strlen(v->name) + gw_b64url_len(UM_PK_LEN) + 32;
            if (cost > budget) {
                cJSON_AddTrueToObject(d, "more");
                break;
            }
            budget -= cost;
            cJSON *o = cJSON_CreateObject();
            if (o == NULL) {
                break;
            }
            cJSON_AddStringToObject(o, "dev", v->dev);
            cJSON_AddStringToObject(o, "name", v->name);
            add_b64(o, "pk_d", v->pk, UM_PK_LEN);
            cJSON_AddItemToArray(list, o);
        }
        if (list != NULL) {
            r = ok_reply(d);
        } else {
            cJSON_Delete(d);
        }
    }
    unlock();
    return r;
}

static cJSON *op_call(int slot, uint32_t gen, const cJSON *args, gw_um_err_t *err)
{
    lock();
    const bool have = s_um.have;
    unlock();
    if (!have) {
        set_err(err, "no_um", "No users are set up on this gateway. Use the gateway where you set them up.");
        return NULL;
    }
    if (!gw_um_time_ok()) {
        set_err(err, "no_time", "The gateway does not know the time yet. Check its Wi-Fi and try again in a minute.");
        return NULL;
    }
    uint8_t nonce[UM_NONCE_LEN];
    if (!nonce_take(slot, gen, nonce)) {
        set_err(err, "bad_nonce", "Please try again.");
        return NULL;
    }
    call_ctx_t *c = calloc(1, sizeof(*c));
    if (c == NULL) {
        set_err(err, "busy", "The gateway is busy. Please try again in a moment.");
        return NULL;
    }
    lock();
    const char *code = token_read_locked(str_member(args, "token"), &c->t, c->raw);
    unlock();
    if (code != NULL) {
        free(c);
        set_err(err, code, tok_message(code));
        return NULL;
    }
    const cJSON *box = cJSON_IsObject(args) ? cJSON_GetObjectItemCaseSensitive(args, "box") : NULL;
    uint8_t pk_e[UM_PK_LEN];
    uint8_t ikm[UM_CALL_IKM_LEN];
    uint8_t z1[UM_KEY_LEN];
    uint8_t z2[UM_KEY_LEN];
    uint8_t th[UM_HASH_LEN];
    uint8_t salt[UM_CALL_SALT_LEN];
    char *pt = malloc(BOX_PT_MAX + 1);
    reply_key_t rk;
    bool ok = pt != NULL && b64_member(box, "pk_e", pk_e, UM_PK_LEN, 0) == UM_PK_LEN &&
              um_pk_format_ok(pk_e, UM_PK_LEN) && gw_ecdh(s_idk, c->t.pk_phone, z1) == ESP_OK &&
              gw_ecdh(s_idk, pk_e, z2) == ESP_OK && gw_sha256(c->raw, UM_TOKEN_LEN, th) == ESP_OK;
    if (ok) {
        um_call_ikm(z1, z2, ikm);
        um_call_salt(nonce, pk_e, s_idk_pub, th, salt);
        ok = box_open(box, ikm, sizeof(ikm), salt, sizeof(salt), UM_L_CALL_P2G, UM_L_CALL_G2P, "um.call", pt,
                      BOX_PT_MAX + 1, &rk);
    }
    gw_wipe(z1, sizeof(z1));
    gw_wipe(z2, sizeof(z2));
    gw_wipe(ikm, sizeof(ikm));
    if (!ok) {
        free(pt);
        free(c);
        set_err(err, "bad_box", "The gateway could not read the request. Please try again.");
        return NULL;
    }
    cJSON *in = parse_pt(pt);
    gw_wipe(pt, BOX_PT_MAX + 1);
    free(pt);
    const char *op = str_member(in, "op");
    const cJSON *a = cJSON_GetObjectItemCaseSensitive(in, "args");
    cJSON *inner;
    if (op == NULL) {
        inner = err_reply("bad_request", "The gateway could not use this request. Update the app or the gateway.");
    } else if (strcmp(op, "renew") == 0) {
        inner = call_renew(c);
    } else if (strcmp(op, "user.list") == 0) {
        inner = call_user_list(c);
    } else if (strcmp(op, "user.add") == 0) {
        inner = call_user_add(c, a);
    } else if (strcmp(op, "user.rename") == 0) {
        inner = call_user_rename(c, a);
    } else if (strcmp(op, "user.set_password") == 0) {
        inner = call_user_set_password(c, a);
    } else if (strcmp(op, "user.set_role") == 0) {
        inner = call_user_set_role(c, a);
    } else if (strcmp(op, "user.remove") == 0) {
        inner = call_user_remove(c, a);
    } else if (strcmp(op, "device.add") == 0) {
        inner = call_device_add(c, a);
    } else if (strcmp(op, "device.list") == 0) {
        inner = call_device_list(c);
    } else {
        inner = err_reply("bad_request", "The gateway does not know this request. Update the gateway.");
    }
    if (inner == NULL) {
        inner = err_reply("busy", "The gateway is busy. Please try again in a moment.");
    }
    if (cJSON_IsObject(a)) {
        const cJSON *pw = cJSON_GetObjectItemCaseSensitive(a, "password");
        if (cJSON_IsString(pw) && pw->valuestring != NULL) {
            gw_wipe(pw->valuestring, strlen(pw->valuestring));
        }
    }
    cJSON_Delete(in);
    free(c);
    cJSON *d = box_seal(&rk, inner);
    if (d == NULL) {
        set_err(err, "busy", "The gateway is busy. Please try again in a moment.");
    }
    return d;
}

/* ---------------------------------------------------------------- dispatch */

cJSON *gw_um_op(int slot, uint32_t gen, const char *op, const cJSON *args, gw_um_err_t *err)
{
    set_err(err, "bad_request", "Unknown op");
    if (!s_started) {
        set_err(err, "no_um", "No users are set up on this gateway. Use the gateway where you set them up.");
        return NULL;
    }
    if (op == NULL || slot < 0 || slot >= GW_GATT_SLOTS) {
        return NULL;
    }
    if (strcmp(op, "um.nonce") == 0) {
        return op_nonce(slot, gen, err);
    }
    if (strcmp(op, "um.setup") == 0) {
        return op_setup(slot, gen, args, err);
    }
    if (strcmp(op, "um.login") == 0) {
        return op_login(slot, gen, args, err);
    }
    if (strcmp(op, "um.call") == 0) {
        return op_call(slot, gen, args, err);
    }
    return NULL;
}

/* ---------------------------------------------------------------- console */

void gw_um_status_print(void)
{
    if (!s_started) {
        printf("User management: not started (no identity key)\n");
        return;
    }
    lock();
    if (!s_um.have) {
        printf("User management: none\n");
    } else {
        char kid[2 * UM_KID_LEN + 1];
        um_id_hex(s_um.kid, kid);
        printf("User management: authority\nkid: %s\ndirectory seq: %" PRIu32 "\n", kid, s_um.seq);
        printf("users: %u (admins: %u)\ndevices: %u\ngateways: 1\niterations: %" PRIu32 "\n",
               (unsigned)s_um.users.count, (unsigned)gw_um_admins(&s_um.users), (unsigned)s_um.devs.count,
               s_um.iter);
        printf("failure lock: %u fails, %" PRIu32 " s left\n", (unsigned)s_um.lock.fails,
               pw_lock_remaining_s(&s_um.lock, now_ms()));
    }
    unlock();
    printf("clock: %s\n", gw_um_time_ok() ? "valid" : "not set");
}

esp_err_t gw_um_reset(void)
{
    if (!s_started) {
        return ESP_ERR_INVALID_STATE;
    }
    lock();
    const esp_err_t err = erase_um_locked();
    gw_wipe(&s_um, sizeof(s_um));
    gw_um_users_init(&s_um.users);
    gw_um_devs_init(&s_um.devs);
    gw_wipe(s_nonce, sizeof(s_nonce));
    unlock();
    ESP_LOGW(TAG, "user management erased (um_reset): %s", esp_err_to_name(err));
    return err;
}

esp_err_t gw_um_bench(uint32_t iter, uint32_t *ms)
{
    if (iter == 0 || iter > UM_ITER_MAX || ms == NULL || s_kdf == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (xSemaphoreTake(s_kdf, 0) != pdTRUE) {
        return ESP_ERR_INVALID_STATE;
    }
    const uint8_t salt[UM_SALT_LEN] = { 0 };
    uint8_t out[UM_VERIFIER_LEN];
    const int64_t start = esp_timer_get_time();
    const esp_err_t err = gw_pbkdf2_sha256(BENCH_PW, strlen(BENCH_PW), salt, sizeof(salt), iter, out, sizeof(out));
    const int64_t took = esp_timer_get_time() - start;
    xSemaphoreGive(s_kdf);
    gw_wipe(out, sizeof(out));
    *ms = (uint32_t)(took / 1000);
    return err;
}
