#include "gw_crypto.h"

#include <string.h>

#include "esp_log.h"
#include "mbedtls/platform_util.h"
#include "psa/crypto.h"

#define SHA256_BLOCK 64

static const char *TAG = "gw_crypto";

void gw_wipe(void *p, size_t n)
{
    if (p != NULL && n > 0) {
        mbedtls_platform_zeroize(p, n);
    }
}

esp_err_t gw_random(void *buf, size_t len)
{
    if (buf == NULL && len > 0) {
        return ESP_ERR_INVALID_ARG;
    }
    return psa_generate_random((uint8_t *)buf, len) == PSA_SUCCESS ? ESP_OK : ESP_FAIL;
}

esp_err_t gw_sha256(const void *data, size_t len, uint8_t out[GW_CRYPTO_HASH_LEN])
{
    if ((data == NULL && len > 0) || out == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    size_t n = 0;
    const psa_status_t st = psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)data, len, out, GW_CRYPTO_HASH_LEN, &n);
    return st == PSA_SUCCESS && n == GW_CRYPTO_HASH_LEN ? ESP_OK : ESP_FAIL;
}

/* A volatile PSA key from raw bytes. */
static psa_status_t import_raw(psa_key_type_t type, size_t bits, psa_key_usage_t usage, psa_algorithm_t alg,
                               const uint8_t *k, size_t len, psa_key_id_t *id)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, type);
    if (bits > 0) {
        psa_set_key_bits(&attr, bits);
    }
    psa_set_key_usage_flags(&attr, usage);
    psa_set_key_algorithm(&attr, alg);
    const psa_status_t st = psa_import_key(&attr, k, len, id);
    psa_reset_key_attributes(&attr);
    return st;
}

esp_err_t gw_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                         uint8_t out[GW_CRYPTO_HASH_LEN])
{
    if (key == NULL || key_len == 0 || key_len > SHA256_BLOCK || (msg == NULL && msg_len > 0) || out == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_id_t id = 0;
    psa_status_t st = import_raw(PSA_KEY_TYPE_HMAC, 0, PSA_KEY_USAGE_SIGN_MESSAGE, PSA_ALG_HMAC(PSA_ALG_SHA_256), key,
                                 key_len, &id);
    size_t n = 0;
    if (st == PSA_SUCCESS) {
        st = psa_mac_compute(id, PSA_ALG_HMAC(PSA_ALG_SHA_256), msg, msg_len, out, GW_CRYPTO_HASH_LEN, &n);
        (void)psa_destroy_key(id);
    }
    if (st != PSA_SUCCESS || n != GW_CRYPTO_HASH_LEN) {
        gw_wipe(out, GW_CRYPTO_HASH_LEN);
        return ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t gw_hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len, const char *info,
                         uint8_t out[GW_CRYPTO_KEY_LEN])
{
    if (ikm == NULL || ikm_len == 0 || (salt == NULL && salt_len > 0) || info == NULL || out == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_status_t st = psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256));
    if (st == PSA_SUCCESS) {
        st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt, salt_len);
    }
    if (st == PSA_SUCCESS) {
        st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET, ikm, ikm_len);
    }
    if (st == PSA_SUCCESS) {
        st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, (const uint8_t *)info, strlen(info));
    }
    if (st == PSA_SUCCESS) {
        st = psa_key_derivation_output_bytes(&op, out, GW_CRYPTO_KEY_LEN);
    }
    psa_key_derivation_abort(&op);
    if (st != PSA_SUCCESS) {
        gw_wipe(out, GW_CRYPTO_KEY_LEN);
        return ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t gw_gcm_seal(const uint8_t key[GW_CRYPTO_KEY_LEN], const uint8_t iv[GW_CRYPTO_IV_LEN], const uint8_t *aad,
                      size_t aad_len, const uint8_t *pt, size_t pt_len, uint8_t *out, size_t out_size)
{
    if (key == NULL || iv == NULL || (aad == NULL && aad_len > 0) || (pt == NULL && pt_len > 0) || out == NULL ||
        out_size < pt_len + GW_CRYPTO_TAG_LEN) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_id_t id = 0;
    psa_status_t st = import_raw(PSA_KEY_TYPE_AES, 256, PSA_KEY_USAGE_ENCRYPT, PSA_ALG_GCM, key, GW_CRYPTO_KEY_LEN,
                                 &id);
    size_t n = 0;
    if (st == PSA_SUCCESS) {
        st = psa_aead_encrypt(id, PSA_ALG_GCM, iv, GW_CRYPTO_IV_LEN, aad, aad_len, pt, pt_len, out, out_size, &n);
        (void)psa_destroy_key(id);
    }
    return st == PSA_SUCCESS && n == pt_len + GW_CRYPTO_TAG_LEN ? ESP_OK : ESP_FAIL;
}

esp_err_t gw_gcm_open(const uint8_t key[GW_CRYPTO_KEY_LEN], const uint8_t iv[GW_CRYPTO_IV_LEN], const uint8_t *aad,
                      size_t aad_len, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_size)
{
    if (key == NULL || iv == NULL || (aad == NULL && aad_len > 0) || in == NULL || in_len < GW_CRYPTO_TAG_LEN ||
        (out == NULL && in_len > GW_CRYPTO_TAG_LEN) || out_size < in_len - GW_CRYPTO_TAG_LEN) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_id_t id = 0;
    psa_status_t st = import_raw(PSA_KEY_TYPE_AES, 256, PSA_KEY_USAGE_DECRYPT, PSA_ALG_GCM, key, GW_CRYPTO_KEY_LEN,
                                 &id);
    if (st != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    size_t n = 0;
    st = psa_aead_decrypt(id, PSA_ALG_GCM, iv, GW_CRYPTO_IV_LEN, aad, aad_len, in, in_len, out, out_size, &n);
    (void)psa_destroy_key(id);
    if (st != PSA_SUCCESS || n != in_len - GW_CRYPTO_TAG_LEN) {
        gw_wipe(out, out_size);
        return st == PSA_ERROR_INVALID_SIGNATURE ? ESP_ERR_INVALID_RESPONSE : ESP_FAIL;
    }
    return ESP_OK;
}

/* ---------------------------------------------------------------- P-256 */

#define P256_PAIR PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)
#define ECDSA_ALG PSA_ALG_ECDSA(PSA_ALG_SHA_256)

esp_err_t gw_p256_generate(uint8_t priv[GW_CRYPTO_PRIV_LEN], uint8_t pub[GW_CRYPTO_PUB_LEN])
{
    if (priv == NULL || pub == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, P256_PAIR);
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    psa_key_id_t id = 0;
    psa_status_t st = psa_generate_key(&attr, &id);
    psa_reset_key_attributes(&attr);
    size_t n = 0;
    size_t m = 0;
    if (st == PSA_SUCCESS) {
        st = psa_export_key(id, priv, GW_CRYPTO_PRIV_LEN, &n);
        if (st == PSA_SUCCESS) {
            st = psa_export_public_key(id, pub, GW_CRYPTO_PUB_LEN, &m);
        }
        (void)psa_destroy_key(id);
    }
    if (st != PSA_SUCCESS || n != GW_CRYPTO_PRIV_LEN || m != GW_CRYPTO_PUB_LEN) {
        gw_wipe(priv, GW_CRYPTO_PRIV_LEN);
        ESP_LOGE(TAG, "P-256 key: %d", (int)st);
        return ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t gw_p256_public(const uint8_t priv[GW_CRYPTO_PRIV_LEN], uint8_t pub[GW_CRYPTO_PUB_LEN])
{
    if (priv == NULL || pub == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_id_t id = 0;
    psa_status_t st = import_raw(P256_PAIR, 256, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH, priv, GW_CRYPTO_PRIV_LEN, &id);
    if (st != PSA_SUCCESS) {
        return ESP_ERR_INVALID_ARG;
    }
    size_t n = 0;
    st = psa_export_public_key(id, pub, GW_CRYPTO_PUB_LEN, &n);
    (void)psa_destroy_key(id);
    return st == PSA_SUCCESS && n == GW_CRYPTO_PUB_LEN ? ESP_OK : ESP_FAIL;
}

esp_err_t gw_ecdh(const uint8_t priv[GW_CRYPTO_PRIV_LEN], const uint8_t peer[GW_CRYPTO_PUB_LEN],
                  uint8_t z[GW_CRYPTO_KEY_LEN])
{
    if (priv == NULL || peer == NULL || z == NULL || peer[0] != 0x04) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_id_t id = 0;
    psa_status_t st = import_raw(P256_PAIR, 256, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH, priv, GW_CRYPTO_PRIV_LEN, &id);
    if (st != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    size_t n = 0;
    st = psa_raw_key_agreement(PSA_ALG_ECDH, id, peer, GW_CRYPTO_PUB_LEN, z, GW_CRYPTO_KEY_LEN, &n);
    (void)psa_destroy_key(id);
    if (st != PSA_SUCCESS || n != GW_CRYPTO_KEY_LEN) {
        gw_wipe(z, GW_CRYPTO_KEY_LEN);
        return st == PSA_ERROR_INVALID_ARGUMENT ? ESP_ERR_INVALID_ARG : ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t gw_ecdsa_sign(const uint8_t priv[GW_CRYPTO_PRIV_LEN], const uint8_t hash[GW_CRYPTO_HASH_LEN],
                        uint8_t sig[GW_CRYPTO_SIG_LEN])
{
    if (priv == NULL || hash == NULL || sig == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_id_t id = 0;
    psa_status_t st = import_raw(P256_PAIR, 256, PSA_KEY_USAGE_SIGN_HASH, ECDSA_ALG, priv, GW_CRYPTO_PRIV_LEN, &id);
    if (st != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    size_t n = 0;
    st = psa_sign_hash(id, ECDSA_ALG, hash, GW_CRYPTO_HASH_LEN, sig, GW_CRYPTO_SIG_LEN, &n);
    (void)psa_destroy_key(id);
    if (st != PSA_SUCCESS || n != GW_CRYPTO_SIG_LEN) {
        gw_wipe(sig, GW_CRYPTO_SIG_LEN);
        ESP_LOGE(TAG, "ECDSA sign: %d", (int)st);
        return ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t gw_ecdsa_verify(const uint8_t pub[GW_CRYPTO_PUB_LEN], const uint8_t hash[GW_CRYPTO_HASH_LEN],
                          const uint8_t sig[GW_CRYPTO_SIG_LEN])
{
    if (pub == NULL || hash == NULL || sig == NULL || pub[0] != 0x04) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_id_t id = 0;
    psa_status_t st = import_raw(PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1), 256, PSA_KEY_USAGE_VERIFY_HASH,
                                 ECDSA_ALG, pub, GW_CRYPTO_PUB_LEN, &id);
    if (st != PSA_SUCCESS) {
        return ESP_ERR_INVALID_ARG; /* not a point on the curve */
    }
    st = psa_verify_hash(id, ECDSA_ALG, hash, GW_CRYPTO_HASH_LEN, sig, GW_CRYPTO_SIG_LEN);
    (void)psa_destroy_key(id);
    if (st == PSA_SUCCESS) {
        return ESP_OK;
    }
    return st == PSA_ERROR_INVALID_SIGNATURE ? ESP_ERR_INVALID_RESPONSE : ESP_FAIL;
}

/* ---------------------------------------------------------------- PBKDF2 */

/* HMAC-SHA256 with precomputed inner and outer states (RFC 2104): every iteration costs two SHA-256 compressions. */
typedef struct {
    psa_hash_operation_t inner; /* state after (key ^ ipad) */
    psa_hash_operation_t outer; /* state after (key ^ opad) */
} hmac_state_t;

static psa_status_t hmac_init(hmac_state_t *h, const uint8_t *key, size_t key_len)
{
    uint8_t k[SHA256_BLOCK] = { 0 };
    uint8_t pad[SHA256_BLOCK];
    psa_status_t st = PSA_SUCCESS;
    h->inner = psa_hash_operation_init();
    h->outer = psa_hash_operation_init();
    if (key_len > SHA256_BLOCK) {
        size_t n = 0;
        st = psa_hash_compute(PSA_ALG_SHA_256, key, key_len, k, GW_CRYPTO_HASH_LEN, &n);
    } else if (key_len > 0) {
        memcpy(k, key, key_len);
    }
    for (size_t i = 0; i < SHA256_BLOCK; i++) {
        pad[i] = (uint8_t)(k[i] ^ 0x36);
    }
    if (st == PSA_SUCCESS) {
        st = psa_hash_setup(&h->inner, PSA_ALG_SHA_256);
    }
    if (st == PSA_SUCCESS) {
        st = psa_hash_update(&h->inner, pad, sizeof(pad));
    }
    for (size_t i = 0; i < SHA256_BLOCK; i++) {
        pad[i] = (uint8_t)(k[i] ^ 0x5c);
    }
    if (st == PSA_SUCCESS) {
        st = psa_hash_setup(&h->outer, PSA_ALG_SHA_256);
    }
    if (st == PSA_SUCCESS) {
        st = psa_hash_update(&h->outer, pad, sizeof(pad));
    }
    gw_wipe(k, sizeof(k));
    gw_wipe(pad, sizeof(pad));
    return st;
}

static void hmac_free(hmac_state_t *h)
{
    psa_hash_abort(&h->inner);
    psa_hash_abort(&h->outer);
}

/* out = HMAC(key, a || b) */
static psa_status_t hmac_run(const hmac_state_t *h, const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len,
                             uint8_t out[GW_CRYPTO_HASH_LEN])
{
    psa_hash_operation_t op = psa_hash_operation_init();
    uint8_t inner[GW_CRYPTO_HASH_LEN];
    size_t n = 0;
    psa_status_t st = psa_hash_clone(&h->inner, &op);
    if (st == PSA_SUCCESS && a_len > 0) {
        st = psa_hash_update(&op, a, a_len);
    }
    if (st == PSA_SUCCESS && b_len > 0) {
        st = psa_hash_update(&op, b, b_len);
    }
    if (st == PSA_SUCCESS) {
        st = psa_hash_finish(&op, inner, sizeof(inner), &n);
    }
    psa_hash_abort(&op);
    if (st == PSA_SUCCESS) {
        st = psa_hash_clone(&h->outer, &op);
    }
    if (st == PSA_SUCCESS) {
        st = psa_hash_update(&op, inner, sizeof(inner));
    }
    if (st == PSA_SUCCESS) {
        st = psa_hash_finish(&op, out, GW_CRYPTO_HASH_LEN, &n);
    }
    psa_hash_abort(&op);
    gw_wipe(inner, sizeof(inner));
    return st;
}

esp_err_t gw_pbkdf2_sha256(const void *password, size_t password_len, const uint8_t *salt, size_t salt_len,
                           uint32_t iterations, uint8_t *out, size_t out_len)
{
    if ((password == NULL && password_len > 0) || (salt == NULL && salt_len > 0) || out == NULL || out_len == 0 ||
        iterations == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    hmac_state_t h;
    uint8_t u[GW_CRYPTO_HASH_LEN];
    uint8_t t[GW_CRYPTO_HASH_LEN];
    psa_status_t st = hmac_init(&h, (const uint8_t *)password, password_len);
    size_t done = 0;
    for (uint32_t block = 1; st == PSA_SUCCESS && done < out_len; block++) {
        const uint8_t ctr[4] = { (uint8_t)(block >> 24), (uint8_t)(block >> 16), (uint8_t)(block >> 8),
                                 (uint8_t)block };
        st = hmac_run(&h, salt, salt_len, ctr, sizeof(ctr), u); /* U1 = PRF(P, S || INT(i)) */
        memcpy(t, u, sizeof(t));
        for (uint32_t i = 1; st == PSA_SUCCESS && i < iterations; i++) {
            st = hmac_run(&h, u, sizeof(u), NULL, 0, u); /* Uj = PRF(P, Uj-1) */
            for (size_t k = 0; k < sizeof(t); k++) {
                t[k] ^= u[k];
            }
        }
        const size_t n = out_len - done < sizeof(t) ? out_len - done : sizeof(t);
        memcpy(out + done, t, n);
        done += n;
    }
    hmac_free(&h);
    gw_wipe(u, sizeof(u));
    gw_wipe(t, sizeof(t));
    if (st != PSA_SUCCESS) {
        gw_wipe(out, out_len);
        ESP_LOGE(TAG, "PBKDF2 failed: %d", (int)st);
        return ESP_FAIL;
    }
    return ESP_OK;
}
