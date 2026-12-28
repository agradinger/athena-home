#include "trust.h"

#include <string.h>
#include <time.h>

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "auth.h"
#include "lamp_auth.h"
#include "lamp_crypto.h"
#include "lamp_um.h"
#include "settings.h"

#define SD_TRIES 8                      /* a random scalar is a valid key with overwhelming probability */
#define DIR_B64_MAX (UM_DIR_MAX * 4 / 3 + 4)
#define TOKEN_B64_MAX (UM_TOKEN_LEN * 4 / 3 + 4)
#define KBOX_B64_MAX (UM_KBOX_LEN * 4 / 3 + 4)
#define LOGIN_B64_MAX (UM_LOGIN_BOX_MAX * 4 / 3 + 4)

static const char *TAG = "trust";

static SemaphoreHandle_t s_lock;
static trust_state_t s_state;
static uint8_t s_pk_um[UM_PK_LEN];
static uint8_t s_kid[UM_KID_LEN];
static crypto_ecdh_key_t s_sd;          /* S_d, imported while pending or trusted */
static uint8_t s_pk_d[UM_PK_LEN];
static uint8_t s_kdir[UM_KEY_LEN];
static uint8_t s_dir_raw[UM_DIR_MAX];  /* the stored directory */
static size_t s_dir_len;
static um_dir_hdr_t s_hdr;
static um_dir_plain_t s_plain;
static um_dir_plain_t s_plain_new; /* a directory being taken (dir_take_locked): static, not on the caller's stack */
static um_time_t s_time;
static um_grants_t s_grants;            /* the phones this light remembers (README "Grants") */
/* work buffers, only used under s_lock */
static uint8_t s_signed[UM_SIGNED_MAX];
static uint8_t s_in[UM_DIR_MAX];
static uint8_t s_pt[UM_DIR_PLAIN_MAX];

static void lock(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
}

static void unlock(void)
{
    xSemaphoreGive(s_lock);
}

static int64_t uptime_s(void)
{
    return esp_timer_get_time() / 1000000;
}

/* ---------------------------------------------------------------- time (caller holds the lock) */

static uint32_t now_locked(void)
{
    return um_time_estimate(&s_time, uptime_s(), auth_time_valid(), (uint32_t)time(NULL));
}

static void time_save_locked(void)
{
    uint32_t v = 0;
    if (!um_time_save_due(&s_time, uptime_s(), &v)) {
        return;
    }
    const esp_err_t err = settings_set_u32(SETTINGS_NS_UM, SETTINGS_KEY_UM_FLOOR, v);
    if (err == ESP_OK) {
        um_time_saved(&s_time, v);
    } else {
        ESP_LOGW(TAG, "saving the time floor: %s", esp_err_to_name(err));
    }
}

/* A signed time (a checked token's iat, a checked directory's issued) or the SNTP time. */
static void time_raise_locked(uint32_t v)
{
    if (um_time_raise(&s_time, v, uptime_s())) {
        time_save_locked();
    }
}

void trust_time_tick(void)
{
    if (s_lock == NULL || !auth_time_valid()) {
        return;
    }
    lock();
    if (s_state != TRUST_NONE) {
        time_raise_locked((uint32_t)time(NULL));
        time_save_locked(); /* also when the floor ran on by itself */
    }
    unlock();
}

/* ---------------------------------------------------------------- grants (caller holds the lock) */

static void grants_save_locked(const char *why)
{
    uint8_t blob[UM_GRANTS_BLOB_MAX];
    const size_t n = um_grants_encode(&s_grants, blob, sizeof(blob));
    const esp_err_t err = n > 0 ? settings_set_blob(SETTINGS_NS_UM, SETTINGS_KEY_UM_GRANTS, blob, n) : ESP_ERR_INVALID_SIZE;
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "saving the grants (%s): %s", why, esp_err_to_name(err));
    }
}

/* SHA-256(pk_phone)[0..16]. */
static bool pkh_of(const uint8_t pk_phone[UM_PK_LEN], uint8_t pkh[UM_GRANT_PKH_LEN])
{
    uint8_t h[CRYPTO_SHA256_LEN];
    if (crypto_sha256(pk_phone, UM_PK_LEN, h) != ESP_OK) {
        return false;
    }
    memcpy(pkh, h, UM_GRANT_PKH_LEN);
    return true;
}

/* A session of this phone and user opened the light: create or refresh its grant (written only when due). */
static void grant_note_locked(const uint8_t pkh[UM_GRANT_PKH_LEN], const uint8_t user[UM_ID_LEN], uint32_t gen)
{
    const bool known = um_grant_find(&s_grants, pkh) >= 0;
    if (um_grant_note(&s_grants, pkh, user, gen, now_locked())) {
        grants_save_locked(known ? "refreshed" : "new");
        if (!known) {
            ESP_LOGI(TAG, "a phone is remembered now (%u grants)", (unsigned)s_grants.n);
        }
    }
}

/* ---------------------------------------------------------------- helpers (caller holds the lock) */

static bool b64_arg(const char *in, size_t max_chars, uint8_t *out, size_t out_size, size_t *out_len)
{
    if (in == NULL) {
        return false;
    }
    const size_t n = strnlen(in, max_chars + 1);
    return n > 0 && n <= max_chars && auth_b64url_decode(in, n, out, out_size, out_len);
}

/* ECDSA P-256 of pk_um over SHA-256(label || body). */
static esp_err_t verify_locked(const char *label, const uint8_t *body, size_t body_len, const uint8_t sig[UM_SIG_LEN])
{
    const size_t n = um_signed_input(label, body, body_len, s_signed, sizeof(s_signed));
    if (n == 0) {
        return ESP_ERR_INVALID_SIZE;
    }
    uint8_t hash[CRYPTO_SHA256_LEN];
    esp_err_t err = crypto_sha256(s_signed, n, hash);
    if (err == ESP_OK) {
        err = crypto_ecdsa_p256_verify(s_pk_um, hash, sig);
    }
    return err;
}

/* Decrypt a parsed directory with key into s_pt and parse its plaintext. */
static bool dir_open_locked(const uint8_t key[UM_KEY_LEN], const um_dir_hdr_t *h, const um_dir_view_t *v,
                            um_dir_plain_t *out)
{
    const size_t pt_len = v->ct_len - UM_TAG_LEN;
    bool ok = crypto_gcm_open(key, h->iv, v->header, UM_DIR_HDR_LEN, v->ct, v->ct_len, s_pt, sizeof(s_pt)) == ESP_OK &&
              um_dir_plain_parse(s_pt, pt_len, out);
    crypto_wipe(s_pt, sizeof(s_pt));
    if (!ok) {
        crypto_wipe(out, sizeof(*out));
    }
    return ok;
}

static void kid_of(const uint8_t pk[UM_PK_LEN], uint8_t kid[UM_KID_LEN])
{
    uint8_t h[CRYPTO_SHA256_LEN];
    if (crypto_sha256(pk, UM_PK_LEN, h) != ESP_OK) {
        memset(h, 0, sizeof(h));
    }
    memcpy(kid, h, UM_KID_LEN);
}

static void forget_locked(void)
{
    crypto_ecdh_destroy(&s_sd);
    crypto_wipe(s_pk_um, sizeof(s_pk_um));
    crypto_wipe(s_kid, sizeof(s_kid));
    crypto_wipe(s_pk_d, sizeof(s_pk_d));
    crypto_wipe(s_kdir, sizeof(s_kdir));
    crypto_wipe(s_dir_raw, sizeof(s_dir_raw));
    crypto_wipe(&s_hdr, sizeof(s_hdr));
    crypto_wipe(&s_plain, sizeof(s_plain));
    um_grants_init(&s_grants);
    s_dir_len = 0;
    s_state = TRUST_NONE;
}

/* ---------------------------------------------------------------- init */

esp_err_t trust_init(void)
{
    if (s_lock == NULL) {
        s_lock = xSemaphoreCreateMutex();
        if (s_lock == NULL) {
            return ESP_ERR_NO_MEM;
        }
    }
    lock();
    forget_locked();
    uint32_t floor = 0;
    if (settings_get_u32(SETTINGS_NS_UM, SETTINGS_KEY_UM_FLOOR, &floor) != ESP_OK) {
        floor = 0;
    }
    um_time_boot(&s_time, floor);

    uint8_t sd[UM_KEY_LEN];
    size_t pk_len = sizeof(s_pk_um);
    size_t sd_len = sizeof(sd);
    const bool have = settings_get_blob(SETTINGS_NS_UM, SETTINGS_KEY_UM_PK, s_pk_um, &pk_len) == ESP_OK &&
                      pk_len == UM_PK_LEN && um_pk_format_ok(s_pk_um, pk_len) &&
                      settings_get_blob(SETTINGS_NS_UM, SETTINGS_KEY_UM_SD, sd, &sd_len) == ESP_OK &&
                      sd_len == UM_KEY_LEN && crypto_ecdh_import(sd, &s_sd, s_pk_d) == ESP_OK;
    crypto_wipe(sd, sizeof(sd));
    if (!have) {
        forget_locked();
        unlock();
        ESP_LOGI(TAG, "untrusted (no user management)");
        return ESP_OK;
    }
    kid_of(s_pk_um, s_kid);
    s_state = TRUST_PENDING;

    size_t k_len = sizeof(s_kdir);
    size_t d_len = sizeof(s_dir_raw);
    if (settings_get_blob(SETTINGS_NS_UM, SETTINGS_KEY_UM_KDIR, s_kdir, &k_len) == ESP_OK && k_len == UM_KEY_LEN &&
        settings_get_blob(SETTINGS_NS_UM, SETTINGS_KEY_UM_DIR, s_dir_raw, &d_len) == ESP_OK) {
        um_dir_view_t v;
        if (um_dir_parse(s_dir_raw, d_len, &s_hdr, &v) && memcmp(s_hdr.kid, s_kid, UM_KID_LEN) == 0 &&
            dir_open_locked(s_kdir, &s_hdr, &v, &s_plain)) {
            s_dir_len = d_len;
            s_state = TRUST_TRUSTED;
        } else {
            ESP_LOGE(TAG, "stored user directory unreadable: the light waits for um.join again");
            crypto_wipe(s_kdir, sizeof(s_kdir));
            crypto_wipe(&s_hdr, sizeof(s_hdr));
        }
    }
    if (s_state == TRUST_TRUSTED) {
        time_raise_locked(s_hdr.issued);
        uint8_t blob[UM_GRANTS_BLOB_MAX];
        size_t g_len = sizeof(blob);
        if (settings_get_blob(SETTINGS_NS_UM, SETTINGS_KEY_UM_GRANTS, blob, &g_len) == ESP_OK &&
            !um_grants_decode(&s_grants, blob, g_len)) {
            ESP_LOGW(TAG, "stored grants unreadable: none kept");
        }
        if (um_grants_prune(&s_grants, &s_plain) > 0) {
            grants_save_locked("pruned");
        }
        ESP_LOGI(TAG, "trusted: directory seq %u, %u users, %u grants", (unsigned)s_hdr.seq,
                 (unsigned)s_plain.n_users, (unsigned)s_grants.n);
    } else {
        ESP_LOGI(TAG, "pending: waiting for um.join");
    }
    unlock();
    return ESP_OK;
}

trust_state_t trust_state(void)
{
    if (s_lock == NULL) {
        return TRUST_NONE;
    }
    lock();
    const trust_state_t st = s_state;
    unlock();
    return st;
}

bool trust_hello(char kid_hex[2 * UM_KID_LEN + 1], uint32_t *seq)
{
    if (s_lock == NULL) {
        return false;
    }
    lock();
    const bool any = s_state != TRUST_NONE;
    if (any) {
        um_id_hex(s_kid, kid_hex);
        *seq = s_state == TRUST_TRUSTED ? s_hdr.seq : 0;
    }
    unlock();
    return any;
}

const char *trust_err_message(const char *code)
{
    if (code == NULL) {
        return "";
    }
    static const struct {
        const char *code;
        const char *text;
    } s_texts[] = {
        { "not_trusted", "This light does not belong to a user management yet" },
        { "not_joined", "This light has not joined the user management yet" },
        { "wrong_um", "This light belongs to another user management" },
        { "um_exists", "This light belongs to another user management. Reset its accounts first." },
        { "bad_signature", "The user directory is not signed by this light's user management" },
        { "bad_box", "The key of the user management does not fit this light" },
        { "bad_token", "The sign-in is not valid for this light" },
        { "expired", "The sign-in has expired. Please sign in again." },
        { "auth_required", "Please sign in again." },
        { "bad_request", "The request is not valid" },
        { "wrong_password", "No user has this password" },
        { "sign_in_required", TRUST_SIGN_IN_TEXT },
    };
    for (size_t i = 0; i < sizeof(s_texts) / sizeof(s_texts[0]); i++) {
        if (strcmp(s_texts[i].code, code) == 0) {
            return s_texts[i].text;
        }
    }
    return "Internal error, please try again";
}

/* ---------------------------------------------------------------- um.trust */

const char *trust_op_trust(const uint8_t pk_um[UM_PK_LEN], uint8_t pk_d[UM_PK_LEN], uint8_t kid[UM_KID_LEN])
{
    if (s_lock == NULL || pk_um == NULL || !um_pk_format_ok(pk_um, UM_PK_LEN)) {
        return "bad_request";
    }
    uint8_t new_kid[UM_KID_LEN];
    kid_of(pk_um, new_kid);
    lock();
    if (s_state == TRUST_TRUSTED) {
        const bool same = memcmp(new_kid, s_kid, UM_KID_LEN) == 0;
        if (same) {
            memcpy(pk_d, s_pk_d, UM_PK_LEN);
            memcpy(kid, s_kid, UM_KID_LEN);
        }
        unlock();
        return same ? NULL : "um_exists";
    }
    /* untrusted or pending: a new identity key (a different pk_um replaces the old one) */
    uint8_t sd[UM_KEY_LEN];
    uint8_t pub[UM_PK_LEN];
    crypto_ecdh_key_t key = { 0 };
    esp_err_t err = ESP_FAIL;
    for (int i = 0; i < SD_TRIES && err != ESP_OK; i++) {
        err = crypto_random(sd, sizeof(sd));
        if (err == ESP_OK) {
            err = crypto_ecdh_import(sd, &key, pub);
        }
    }
    if (err == ESP_OK) {
        err = settings_set_blob(SETTINGS_NS_UM, SETTINGS_KEY_UM_PK, pk_um, UM_PK_LEN);
    }
    if (err == ESP_OK) {
        err = settings_set_blob(SETTINGS_NS_UM, SETTINGS_KEY_UM_SD, sd, sizeof(sd));
    }
    crypto_wipe(sd, sizeof(sd));
    if (err != ESP_OK) {
        crypto_ecdh_destroy(&key);
        unlock();
        ESP_LOGE(TAG, "um.trust: %s", esp_err_to_name(err));
        return "internal";
    }
    forget_locked();
    s_sd = key;
    memcpy(s_pk_d, pub, UM_PK_LEN);
    memcpy(s_pk_um, pk_um, UM_PK_LEN);
    memcpy(s_kid, new_kid, UM_KID_LEN);
    s_state = TRUST_PENDING;
    memcpy(pk_d, s_pk_d, UM_PK_LEN);
    memcpy(kid, s_kid, UM_KID_LEN);
    unlock();
    ESP_LOGI(TAG, "pending: identity key created, waiting for um.join");
    return NULL;
}

/* ---------------------------------------------------------------- directories */

/* A newer directory of the own kid (parsed into h, v; signature not checked yet): check, decrypt, store. Caller holds
 * the lock; key is K_dir (the stored one, or the one from the k_dir_box of um.join). */
static const char *dir_take_locked(const uint8_t *raw, size_t len, const um_dir_hdr_t *h, const um_dir_view_t *v,
                                   const uint8_t key[UM_KEY_LEN], const char *bad_key_code)
{
    const size_t n = um_dir_signed(v, s_signed, sizeof(s_signed));
    uint8_t hash[CRYPTO_SHA256_LEN];
    if (n == 0 || crypto_sha256(s_signed, n, hash) != ESP_OK) {
        return "internal";
    }
    const esp_err_t verr = crypto_ecdsa_p256_verify(s_pk_um, hash, v->sig);
    if (verr == ESP_ERR_INVALID_RESPONSE || verr == ESP_ERR_INVALID_ARG) {
        return "bad_signature";
    }
    if (verr != ESP_OK) {
        ESP_LOGE(TAG, "signature check: %s", esp_err_to_name(verr));
        return "internal";
    }
    if (!dir_open_locked(key, h, v, &s_plain_new)) {
        return bad_key_code;
    }
    esp_err_t err = settings_set_blob(SETTINGS_NS_UM, SETTINGS_KEY_UM_DIR, raw, len);
    if (err != ESP_OK) {
        crypto_wipe(&s_plain_new, sizeof(s_plain_new));
        ESP_LOGE(TAG, "saving the directory: %s", esp_err_to_name(err));
        return "internal";
    }
    memcpy(s_dir_raw, raw, len);
    s_dir_len = len;
    s_hdr = *h;
    s_plain = s_plain_new;
    crypto_wipe(&s_plain_new, sizeof(s_plain_new));
    time_raise_locked(h->issued);
    const size_t dropped = um_grants_prune(&s_grants, &s_plain); /* changed or removed users lose their grants */
    if (dropped > 0) {
        grants_save_locked("pruned");
        ESP_LOGI(TAG, "%u grants dropped by the new directory", (unsigned)dropped);
    }
    return NULL;
}

/* Decode and parse a directory argument into s_in. */
static bool dir_arg_locked(const char *dir_b64, size_t *len, um_dir_hdr_t *h, um_dir_view_t *v)
{
    return b64_arg(dir_b64, DIR_B64_MAX, s_in, sizeof(s_in), len) && um_dir_parse(s_in, *len, h, v);
}

/* um.directory on a trusted light (caller holds the lock and parsed the argument). */
static const char *directory_locked(size_t len, const um_dir_hdr_t *h, const um_dir_view_t *v, uint32_t *seq,
                                    bool *changed)
{
    switch (um_dir_order(s_kid, true, s_hdr.seq, h)) {
    case UM_DIR_WRONG_KID:
        return "wrong_um";
    case UM_DIR_NOT_NEWER:
        *seq = s_hdr.seq;
        return NULL;
    case UM_DIR_NEWER:
        break;
    }
    const char *e = dir_take_locked(s_in, len, h, v, s_kdir, "bad_request");
    if (e == NULL) {
        *changed = true;
        *seq = s_hdr.seq;
        ESP_LOGI(TAG, "new user directory: seq %u, %u users", (unsigned)s_hdr.seq, (unsigned)s_plain.n_users);
    }
    return e;
}

const char *trust_op_directory(const char *dir_b64, uint32_t *seq, bool *changed)
{
    *changed = false;
    *seq = 0;
    if (s_lock == NULL) {
        return "internal";
    }
    lock();
    const char *e = NULL;
    um_dir_hdr_t h;
    um_dir_view_t v;
    size_t len = 0;
    if (s_state == TRUST_NONE) {
        e = "not_trusted";
    } else if (s_state == TRUST_PENDING) {
        e = "not_joined";
    } else if (!dir_arg_locked(dir_b64, &len, &h, &v)) {
        e = "bad_request";
    } else {
        e = directory_locked(len, &h, &v, seq, changed);
    }
    unlock();
    return e;
}

const char *trust_op_join(const char *dir_b64, const char *kbox_b64, uint32_t *seq, bool *joined, bool *changed)
{
    *joined = false;
    *changed = false;
    *seq = 0;
    if (s_lock == NULL) {
        return "internal";
    }
    lock();
    const char *e = NULL;
    um_dir_hdr_t h;
    um_dir_view_t v;
    size_t len = 0;
    if (s_state == TRUST_NONE) {
        e = "not_trusted";
    } else if (!dir_arg_locked(dir_b64, &len, &h, &v)) {
        e = "bad_request";
    } else if (s_state == TRUST_TRUSTED) {
        e = directory_locked(len, &h, &v, seq, changed); /* the box is ignored */
    } else if (memcmp(h.kid, s_kid, UM_KID_LEN) != 0) {
        e = "wrong_um";
    } else {
        /* pending: open k_dir_box with S_d, then the directory must be signed by pk_um and decrypt with that K_dir */
        uint8_t raw[UM_KBOX_LEN];
        size_t raw_len = 0;
        um_kbox_t box;
        uint8_t z[CRYPTO_ECDH_LEN];
        uint8_t salt[UM_KBOX_SALT_LEN];
        uint8_t k[UM_KEY_LEN];
        uint8_t kdir[UM_KEY_LEN];
        bool ok = b64_arg(kbox_b64, KBOX_B64_MAX, raw, sizeof(raw), &raw_len) && um_kbox_parse(raw, raw_len, &box) &&
                  crypto_ecdh_shared(&s_sd, box.pk_e, z) == ESP_OK;
        if (ok) {
            um_kbox_salt(box.pk_e, s_pk_d, salt);
            ok = crypto_hkdf_sha256(z, sizeof(z), salt, sizeof(salt), UM_L_KDIR, k) == ESP_OK &&
                 crypto_gcm_open(k, box.iv, s_kid, UM_KID_LEN, box.ct, sizeof(box.ct), kdir, sizeof(kdir)) == ESP_OK;
        }
        crypto_wipe(z, sizeof(z));
        crypto_wipe(k, sizeof(k));
        crypto_wipe(&box, sizeof(box));
        if (!ok) {
            e = "bad_box";
        } else {
            e = dir_take_locked(s_in, len, &h, &v, kdir, "bad_box");
            if (e == NULL && settings_set_blob(SETTINGS_NS_UM, SETTINGS_KEY_UM_KDIR, kdir, sizeof(kdir)) != ESP_OK) {
                e = "internal"; /* the directory alone does not make the light trusted at the next start */
            }
            if (e == NULL) {
                memcpy(s_kdir, kdir, sizeof(kdir));
                s_state = TRUST_TRUSTED;
                *joined = true;
                *changed = true;
                *seq = s_hdr.seq;
                ESP_LOGI(TAG, "trusted: joined the user management, seq %u, %u users", (unsigned)s_hdr.seq,
                         (unsigned)s_plain.n_users);
            }
        }
        crypto_wipe(kdir, sizeof(kdir));
    }
    unlock();
    return e;
}

/* ---------------------------------------------------------------- tokens */

const char *trust_token_start(const char *token_b64, const uint8_t pk_e[UM_PK_LEN], const uint8_t n_p[UM_NONCE_LEN],
                              uint8_t pk_de[UM_PK_LEN], uint8_t n_d[UM_NONCE_LEN], uint8_t k_p2d[UM_KEY_LEN],
                              uint8_t k_d2p[UM_KEY_LEN], um_token_t *tok, bool *by_grant, uint32_t *user_gen,
                              uint8_t pkh[UM_GRANT_PKH_LEN])
{
    memset(tok, 0, sizeof(*tok));
    memset(pkh, 0, UM_GRANT_PKH_LEN);
    *by_grant = false;
    *user_gen = 0;
    if (s_lock == NULL) {
        return "internal";
    }
    uint8_t raw[UM_TOKEN_LEN + 1];
    size_t raw_len = 0;
    lock();
    const trust_state_t st = s_state;
    if (st == TRUST_NONE) {
        unlock();
        return "not_trusted";
    }
    if (st == TRUST_PENDING) {
        unlock();
        return "not_joined";
    }
    if (!um_pk_format_ok(pk_e, UM_PK_LEN)) {
        unlock();
        return "bad_request";
    }
    if (!b64_arg(token_b64, TOKEN_B64_MAX, raw, sizeof(raw), &raw_len) || !um_token_parse(raw, raw_len, tok)) {
        unlock();
        return "bad_token";
    }
    if (memcmp(tok->kid, s_kid, UM_KID_LEN) != 0) {
        unlock();
        return "wrong_um";
    }
    const esp_err_t verr = verify_locked(UM_L_TOKEN, raw, UM_TOKEN_BODY_LEN, tok->sig);
    if (verr != ESP_OK) {
        unlock();
        memset(tok, 0, sizeof(*tok));
        if (verr == ESP_ERR_INVALID_RESPONSE || verr == ESP_ERR_INVALID_ARG) {
            return "bad_token";
        }
        ESP_LOGE(TAG, "token signature check: %s", esp_err_to_name(verr));
        return "internal";
    }
    time_raise_locked(tok->iat); /* a signed time */
    if (!pkh_of(tok->pk_phone, pkh)) {
        unlock();
        memset(tok, 0, sizeof(*tok));
        return "internal";
    }
    const um_tok_check_t c = um_token_admit(tok, s_kid, &s_plain, now_locked(), &s_grants, pkh, by_grant, user_gen,
                                            NULL);
    if (c != UM_TOK_OK) {
        unlock();
        memset(tok, 0, sizeof(*tok));
        return um_tok_error(c);
    }

    crypto_ecdh_key_t ed = { 0 };
    uint8_t z1[CRYPTO_ECDH_LEN];
    uint8_t z2[CRYPTO_ECDH_LEN];
    uint8_t z3[CRYPTO_ECDH_LEN];
    uint8_t ikm[UM_TOK_IKM_LEN];
    uint8_t salt[UM_TOK_SALT_LEN];
    uint8_t th[CRYPTO_SHA256_LEN];
    esp_err_t err = crypto_ecdh_generate(&ed, pk_de);
    if (err == ESP_OK) {
        err = crypto_ecdh_shared(&ed, tok->pk_phone, z1);
    }
    if (err == ESP_OK) {
        err = crypto_ecdh_shared(&ed, pk_e, z2);
    }
    if (err == ESP_OK) {
        err = crypto_ecdh_shared(&s_sd, pk_e, z3);
    }
    crypto_ecdh_destroy(&ed);
    if (err == ESP_OK) {
        err = crypto_random(n_d, UM_NONCE_LEN);
    }
    if (err == ESP_OK) {
        err = crypto_sha256(raw, UM_TOKEN_LEN, th);
    }
    if (err == ESP_OK) {
        um_tok_ikm(z1, z2, z3, ikm);
        um_tok_salt(n_p, n_d, th, salt);
        err = crypto_hkdf_sha256(ikm, sizeof(ikm), salt, sizeof(salt), UM_L_TOK_P2D, k_p2d);
    }
    if (err == ESP_OK) {
        err = crypto_hkdf_sha256(ikm, sizeof(ikm), salt, sizeof(salt), UM_L_TOK_D2P, k_d2p);
    }
    /* no grant yet: trust_grant_note() once the first sealed request proved pk_phone (a replayed token makes none) */
    unlock();
    crypto_wipe(z1, sizeof(z1));
    crypto_wipe(z2, sizeof(z2));
    crypto_wipe(z3, sizeof(z3));
    crypto_wipe(ikm, sizeof(ikm));
    crypto_wipe(raw, sizeof(raw));
    if (err != ESP_OK) {
        crypto_wipe(k_p2d, UM_KEY_LEN);
        crypto_wipe(k_d2p, UM_KEY_LEN);
        memset(tok, 0, sizeof(*tok));
        memset(pkh, 0, UM_GRANT_PKH_LEN);
        *by_grant = false;
        *user_gen = 0;
        return err == ESP_ERR_INVALID_ARG ? "bad_request" : "internal"; /* a pk_e that is no curve point */
    }
    return NULL;
}

/* ---------------------------------------------------------------- session.login */

/* Open the login box with S_d into pk_phone and password (a C string). Caller holds the lock. */
static const char *login_open_locked(const uint8_t pk_e[UM_PK_LEN], const uint8_t n_p[UM_NONCE_LEN],
                                     const char *box_b64, uint8_t box_hash[UM_HASH_LEN],
                                     uint8_t pk_phone[UM_PK_LEN], char password[UM_PW_MAX + 1])
{
    uint8_t raw[UM_LOGIN_BOX_MAX];
    size_t raw_len = 0;
    const uint8_t *iv = NULL;
    const uint8_t *ct = NULL;
    size_t ct_len = 0;
    if (!um_pk_format_ok(pk_e, UM_PK_LEN) || !b64_arg(box_b64, LOGIN_B64_MAX, raw, sizeof(raw), &raw_len) ||
        !um_login_box_split(raw, raw_len, &iv, &ct, &ct_len)) {
        return "bad_request";
    }
    uint8_t z[CRYPTO_ECDH_LEN];
    uint8_t k[UM_KEY_LEN];
    uint8_t pt[UM_LOGIN_PT_MAX];
    const char *e = NULL;
    esp_err_t err = crypto_ecdh_shared(&s_sd, pk_e, z);
    if (err != ESP_OK) {
        e = err == ESP_ERR_INVALID_ARG ? "bad_request" : "internal"; /* a pk_e that is no curve point */
    } else if (crypto_hkdf_sha256(z, sizeof(z), n_p, UM_NONCE_LEN, UM_L_LOGIN, k) != ESP_OK ||
               crypto_sha256(raw, raw_len, box_hash) != ESP_OK) {
        e = "internal";
    } else if (ct_len - UM_TAG_LEN > sizeof(pt) ||
               crypto_gcm_open(k, iv, (const uint8_t *)UM_L_LOGIN_AAD, strlen(UM_L_LOGIN_AAD), ct, ct_len, pt,
                               sizeof(pt)) != ESP_OK) {
        e = "bad_box"; /* not sealed to this light: nothing is checked, nothing counted */
    } else {
        const uint8_t *pw = NULL;
        size_t pw_len = 0;
        if (!um_login_pt_parse(pt, ct_len - UM_TAG_LEN, pk_phone, &pw, &pw_len)) {
            e = "bad_request";
        } else {
            memcpy(password, pw, pw_len);
            password[pw_len] = '\0';
        }
    }
    crypto_wipe(z, sizeof(z));
    crypto_wipe(k, sizeof(k));
    crypto_wipe(pt, sizeof(pt));
    crypto_wipe(raw, sizeof(raw));
    return e;
}

const char *trust_login_start(const uint8_t pk_e[UM_PK_LEN], const uint8_t n_p[UM_NONCE_LEN], const char *box_b64,
                              uint8_t pk_de[UM_PK_LEN], uint8_t n_d[UM_NONCE_LEN], uint8_t k_p2d[UM_KEY_LEN],
                              uint8_t k_d2p[UM_KEY_LEN], uint8_t user[UM_ID_LEN], uint32_t *gen, uint8_t *role,
                              uint32_t *retry_s, uint8_t pkh[UM_GRANT_PKH_LEN])
{
    memset(user, 0, UM_ID_LEN);
    memset(pkh, 0, UM_GRANT_PKH_LEN);
    *gen = 0;
    *role = 0;
    *retry_s = 0;
    if (s_lock == NULL) {
        return "internal";
    }
    uint8_t box_hash[UM_HASH_LEN];
    uint8_t pk_phone[UM_PK_LEN];
    char password[UM_PW_MAX + 1];
    lock();
    const char *e = s_state == TRUST_NONE      ? "not_trusted"
                    : s_state == TRUST_PENDING ? "not_joined"
                                               : login_open_locked(pk_e, n_p, box_b64, box_hash, pk_phone, password);
    unlock();
    if (e != NULL) {
        crypto_wipe(password, sizeof(password));
        return e;
    }
    /* the directory check takes the lock itself (trust_dir_copy) and runs one PBKDF2 */
    auth_um_user_t u;
    const auth_result_t res = auth_um_check(password, &u, retry_s);
    crypto_wipe(password, sizeof(password));
    switch (res) {
    case AUTH_OK:
        break;
    case AUTH_ERR_WRONG:
        crypto_wipe(&u, sizeof(u));
        return "wrong_password";
    case AUTH_ERR_LOCKED:
        crypto_wipe(&u, sizeof(u));
        return "locked";
    case AUTH_ERR_INVALID:
        crypto_wipe(&u, sizeof(u));
        return "bad_request";
    default:
        crypto_wipe(&u, sizeof(u));
        return "internal";
    }

    crypto_ecdh_key_t ed = { 0 };
    uint8_t z1[CRYPTO_ECDH_LEN];
    uint8_t z2[CRYPTO_ECDH_LEN];
    uint8_t z3[CRYPTO_ECDH_LEN];
    uint8_t ikm[UM_LOGIN_IKM_LEN];
    uint8_t salt[UM_LOGIN_SALT_LEN];
    lock();
    esp_err_t err = s_state == TRUST_TRUSTED && um_user_current(&s_plain, u.id, u.gen) ? ESP_OK : ESP_ERR_INVALID_STATE;
    if (err == ESP_OK) {
        err = crypto_ecdh_generate(&ed, pk_de);
    }
    if (err == ESP_OK) {
        err = crypto_ecdh_shared(&ed, pk_phone, z1); /* binds the phone's static key (proved by the first request) */
    }
    if (err == ESP_OK) {
        err = crypto_ecdh_shared(&ed, pk_e, z2);
    }
    if (err == ESP_OK) {
        err = crypto_ecdh_shared(&s_sd, pk_e, z3);
    }
    crypto_ecdh_destroy(&ed);
    if (err == ESP_OK) {
        err = crypto_random(n_d, UM_NONCE_LEN);
    }
    if (err == ESP_OK && !pkh_of(pk_phone, pkh)) {
        err = ESP_FAIL;
    }
    if (err == ESP_OK) {
        um_login_ikm(z1, z2, z3, ikm);
        um_login_salt(n_p, n_d, box_hash, salt);
        err = crypto_hkdf_sha256(ikm, sizeof(ikm), salt, sizeof(salt), UM_L_LOGIN_P2D, k_p2d);
    }
    if (err == ESP_OK) {
        err = crypto_hkdf_sha256(ikm, sizeof(ikm), salt, sizeof(salt), UM_L_LOGIN_D2P, k_d2p);
    }
    /* no grant yet: trust_grant_note() once the first sealed request proved pk_phone */
    unlock();
    crypto_wipe(z1, sizeof(z1));
    crypto_wipe(z2, sizeof(z2));
    crypto_wipe(z3, sizeof(z3));
    crypto_wipe(ikm, sizeof(ikm));
    if (err != ESP_OK) {
        crypto_wipe(k_p2d, UM_KEY_LEN);
        crypto_wipe(k_d2p, UM_KEY_LEN);
        crypto_wipe(&u, sizeof(u));
        memset(pkh, 0, UM_GRANT_PKH_LEN);
        if (err == ESP_ERR_INVALID_STATE) {
            return "auth_required"; /* the directory changed meanwhile */
        }
        return err == ESP_ERR_INVALID_ARG ? "bad_request" : "internal"; /* a pk_phone that is no curve point */
    }
    memcpy(user, u.id, UM_ID_LEN);
    *gen = u.gen;
    *role = u.role;
    crypto_wipe(&u, sizeof(u));
    return NULL;
}

void trust_grant_note(const uint8_t pkh[UM_GRANT_PKH_LEN], const uint8_t user[UM_ID_LEN], uint32_t gen)
{
    if (s_lock == NULL || pkh == NULL || user == NULL) {
        return;
    }
    lock();
    if (s_state == TRUST_TRUSTED && um_user_current(&s_plain, user, gen)) {
        grant_note_locked(pkh, user, gen); /* the light remembers this phone */
    }
    unlock();
}

cmd_role_t trust_token_role(const um_token_t *tok)
{
    if (s_lock == NULL || tok == NULL) {
        return CMD_ROLE_NONE;
    }
    cmd_role_t role = CMD_ROLE_NONE;
    lock();
    if (s_state == TRUST_TRUSTED) {
        (void)um_token_check(tok, s_kid, &s_plain, now_locked(), &role); /* role stays NONE unless it passes */
    }
    unlock();
    return role;
}

/* ---------------------------------------------------------------- users */

bool trust_user_current(const uint8_t id[UM_ID_LEN], uint32_t gen, uint8_t *role)
{
    if (s_lock == NULL || id == NULL) {
        return false;
    }
    lock();
    bool ok = s_state == TRUST_TRUSTED && um_user_current(&s_plain, id, gen);
    if (ok && role != NULL) {
        *role = s_plain.users[um_dir_find_user(&s_plain, id)].role;
    }
    unlock();
    return ok;
}

bool trust_user_info(const uint8_t id[UM_ID_LEN], char name[UM_NAME_MAX + 1], uint8_t *role)
{
    memset(name, 0, UM_NAME_MAX + 1);
    if (s_lock == NULL || id == NULL || role == NULL) {
        return false;
    }
    lock();
    const int i = s_state == TRUST_TRUSTED ? um_dir_find_user(&s_plain, id) : -1;
    if (i >= 0) {
        memcpy(name, s_plain.users[i].name, UM_NAME_MAX + 1);
        *role = s_plain.users[i].role;
    }
    unlock();
    return i >= 0;
}

bool trust_dir_copy(um_dir_plain_t *dir, uint8_t salt[UM_SALT_LEN], uint32_t *iter)
{
    if (s_lock == NULL) {
        return false;
    }
    lock();
    const bool ok = s_state == TRUST_TRUSTED;
    if (ok) {
        *dir = s_plain;
        memcpy(salt, s_hdr.salt, UM_SALT_LEN);
        *iter = s_hdr.iter;
    }
    unlock();
    return ok;
}
