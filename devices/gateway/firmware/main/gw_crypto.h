/*
 * The gateway's crypto for the user management (../../README.md, "User management", "Boxes"), PSA (TF-PSA-Crypto of
 * ESP-IDF v6): random, SHA-256, HMAC-SHA256, HKDF-SHA256, AES-256-GCM, P-256 ECDH and ECDSA with raw 32-byte private
 * keys (the gateway keeps its keys in NVS), and PBKDF2-HMAC-SHA256 with precomputed HMAC states (as the light's
 * lamp_crypto.c: PSA's own PBKDF2 sets the HMAC key up again in every iteration and is about four times slower).
 *
 * Every function wipes its intermediate secrets. Keys live in PSA only for the length of one call.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#define GW_CRYPTO_PRIV_LEN 32
#define GW_CRYPTO_PUB_LEN 65
#define GW_CRYPTO_HASH_LEN 32
#define GW_CRYPTO_SIG_LEN 64
#define GW_CRYPTO_KEY_LEN 32
#define GW_CRYPTO_IV_LEN 12
#define GW_CRYPTO_TAG_LEN 16

/** Overwrite n bytes (not optimised away). NULL or 0 is a no-op. */
void gw_wipe(void *p, size_t n);

esp_err_t gw_random(void *buf, size_t len);

esp_err_t gw_sha256(const void *data, size_t len, uint8_t out[GW_CRYPTO_HASH_LEN]);

/** HMAC-SHA256 with a key of 1..64 bytes. */
esp_err_t gw_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                         uint8_t out[GW_CRYPTO_HASH_LEN]);

/** HKDF-SHA256, 32 bytes out. */
esp_err_t gw_hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len, const char *info,
                         uint8_t out[GW_CRYPTO_KEY_LEN]);

/** AES-256-GCM: out = ct || tag (pt_len + 16 bytes). */
esp_err_t gw_gcm_seal(const uint8_t key[GW_CRYPTO_KEY_LEN], const uint8_t iv[GW_CRYPTO_IV_LEN], const uint8_t *aad,
                      size_t aad_len, const uint8_t *pt, size_t pt_len, uint8_t *out, size_t out_size);

/** AES-256-GCM open: in = ct || tag; out gets in_len - 16 bytes. @return ESP_ERR_INVALID_RESPONSE for a bad tag */
esp_err_t gw_gcm_open(const uint8_t key[GW_CRYPTO_KEY_LEN], const uint8_t iv[GW_CRYPTO_IV_LEN], const uint8_t *aad,
                      size_t aad_len, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_size);

/** A new P-256 key pair: the raw private key (to store) and the uncompressed public key. */
esp_err_t gw_p256_generate(uint8_t priv[GW_CRYPTO_PRIV_LEN], uint8_t pub[GW_CRYPTO_PUB_LEN]);

/** The public key of a raw private key. @return ESP_ERR_INVALID_ARG if it is no valid P-256 key */
esp_err_t gw_p256_public(const uint8_t priv[GW_CRYPTO_PRIV_LEN], uint8_t pub[GW_CRYPTO_PUB_LEN]);

/** ECDH: z = x-coordinate of priv * peer. @return ESP_ERR_INVALID_ARG if peer is not a point on the curve */
esp_err_t gw_ecdh(const uint8_t priv[GW_CRYPTO_PRIV_LEN], const uint8_t peer[GW_CRYPTO_PUB_LEN],
                  uint8_t z[GW_CRYPTO_KEY_LEN]);

/** ECDSA P-256 over a SHA-256 hash: sig = r || s. */
esp_err_t gw_ecdsa_sign(const uint8_t priv[GW_CRYPTO_PRIV_LEN], const uint8_t hash[GW_CRYPTO_HASH_LEN],
                        uint8_t sig[GW_CRYPTO_SIG_LEN]);

/** @return ESP_OK if sig (r || s) is valid for hash under pub; ESP_ERR_INVALID_RESPONSE if not */
esp_err_t gw_ecdsa_verify(const uint8_t pub[GW_CRYPTO_PUB_LEN], const uint8_t hash[GW_CRYPTO_HASH_LEN],
                          const uint8_t sig[GW_CRYPTO_SIG_LEN]);

/** PBKDF2-HMAC-SHA256 (RFC 8018), out_len bytes. */
esp_err_t gw_pbkdf2_sha256(const void *password, size_t password_len, const uint8_t *salt, size_t salt_len,
                           uint32_t iterations, uint8_t *out, size_t out_len);
