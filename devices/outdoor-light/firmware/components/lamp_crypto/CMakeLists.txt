# Thin PSA / mbedTLS layer: random, SHA-256 (one-shot and streaming), PBKDF2, self-signed certificate, the OLP1 crypto
# (ECDH P-256, HKDF, HMAC, AES-256-GCM; layouts from lamp_core/lamp_olp1.h) and ECDSA P-256 verify (signed firmware).
# Needs CONFIG_MBEDTLS_X509_CREATE_C=y (certificate writing).
idf_component_register(SRCS "lamp_crypto.c" "pair_kdf.c"
                       INCLUDE_DIRS "include"
                       REQUIRES lamp_core
                       PRIV_REQUIRES mbedtls freertos log)
