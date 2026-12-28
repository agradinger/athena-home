/*
 * User management formats (devices/gateway/README.md, "User management → Formats" and "Boxes";
 * devices/outdoor-light/firmware/README.md, "User management"). Pure C, no crypto: the byte layouts, their parsers
 * and builders, the bytes every signature covers and the inputs of every key derivation and MAC. The caller does
 * SHA-256, ECDSA, ECDH, HKDF, HMAC and AES-GCM (the light: components/lamp_crypto; the gateway: PSA / mbedTLS).
 * Host tested against app/test/vectors/um-v1.json.
 *
 * Numbers are big-endian; pk = 65-byte uncompressed P-256 point; sig = 64 bytes r || s, ECDSA P-256 over SHA-256 of
 * (label || every byte before sig).
 *
 *   kid         SHA-256(pk_um)[0..8]
 *   token ATK1  ver 1 | kid 8 | user 8 | gen u32 | role u8 | iat u32 | exp u32 | jti 8 | pk_phone 65 | sig   (167)
 *   dir AUD1    ver 1 | kid 8 | seq u32 | issued u32 | salt 16 | iter u32 | iv 12 | ct_len u16 | ct | sig
 *               ct = AES-256-GCM(K_dir, iv, AAD = the 51 header bytes, plaintext) || tag
 *               plaintext = n_users u8 | n_users x (id 8 | gen u32 | role u8 | name_len u8 | name 1..32 (UTF-8) |
 *               verifier 32) | n_gw u8 | n_gw x
 *               (gw_id 6 | pkh 8)
 *   cert GWC1   ver 1 | kid 8 | gw_id 6 | pk 65 | iat u32 | sig                                                (148)
 *   k_dir_box   pk_e 65 | iv 12 | ct 48; K = HKDF(ECDH(e, pk_to), pk_e || pk_to, "athena-kdir-v1"), AAD kid (125)
 *   login box   iv 12 | ct; ct = AES-256-GCM(K, iv, AAD "session.login", pk_phone 65 | password 1..128) || tag,
 *               K = HKDF(ECDH(e_p, S_d), salt n_p, "athena-light-login-v1")                               (94..221)
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UM_KID_LEN 8
#define UM_ID_LEN 8
#define UM_JTI_LEN 8
#define UM_PK_LEN 65
#define UM_SIG_LEN 64
#define UM_HASH_LEN 32
#define UM_KEY_LEN 32
#define UM_NONCE_LEN 16
#define UM_SALT_LEN 16
#define UM_VERIFIER_LEN 32
#define UM_GW_ID_LEN 6
#define UM_PKH_LEN 8
#define UM_IV_LEN 12
#define UM_TAG_LEN 16
#define UM_USERS_MAX 8
#define UM_GWS_MAX 8
#define UM_ITER_MAX 1000000u
#define UM_TOKEN_TTL_S (90u * 24u * 3600u) /**< a token lives 90 days; exp - iat may not be more */

/* role byte: bit 0 uses the lights, bit 1 admin; only these two values are valid */
#define UM_ROLE_USER 1
#define UM_ROLE_ADMIN 3
#define UM_ROLE_BIT_ADMIN 2

#define UM_TOKEN_BODY_LEN 103
#define UM_TOKEN_LEN (UM_TOKEN_BODY_LEN + UM_SIG_LEN)
#define UM_DIR_HDR_LEN 51
#define UM_NAME_MAX 32 /**< bytes of a user's name in the directory (a label; valid UTF-8, no control characters) */
#define UM_DIR_USER_MIN (UM_ID_LEN + 4 + 1 + 1 + 1 + UM_VERIFIER_LEN)  /**< 47: a one-byte name */
#define UM_DIR_USER_MAX (UM_DIR_USER_MIN - 1 + UM_NAME_MAX)          /**< 78 */
#define UM_DIR_GW_LEN (UM_GW_ID_LEN + UM_PKH_LEN)
#define UM_DIR_PLAIN_MIN (1 + UM_DIR_USER_MIN + 1)
#define UM_DIR_PLAIN_MAX (1 + UM_USERS_MAX * UM_DIR_USER_MAX + 1 + UM_GWS_MAX * UM_DIR_GW_LEN) /**< 738 */
#define UM_DIR_MAX (UM_DIR_HDR_LEN + UM_DIR_PLAIN_MAX + UM_TAG_LEN + UM_SIG_LEN)               /**< 869 */
#define UM_CERT_BODY_LEN 84
#define UM_CERT_LEN (UM_CERT_BODY_LEN + UM_SIG_LEN)
#define UM_KBOX_LEN (UM_PK_LEN + UM_IV_LEN + UM_KEY_LEN + UM_TAG_LEN)

#define UM_L_TOKEN "athena-token-v1\n"
#define UM_L_DIR "athena-dir-v1\n"
#define UM_L_CERT "athena-gwcert-v1\n"
#define UM_L_KDIR "athena-kdir-v1"
#define UM_L_BOX_P2G "athena-um-box-v1 p2g"
#define UM_L_BOX_G2P "athena-um-box-v1 g2p"
#define UM_L_CALL_P2G "athena-um-call-v1 p2g"
#define UM_L_CALL_G2P "athena-um-call-v1 g2p"
#define UM_L_ROUTE "athena-gw-route-v1"
#define UM_L_ROUTE_MSG "athena-gw-route-v1\n"
#define UM_L_TOK_P2D "OLP1 token p2d"
#define UM_L_TOK_D2P "OLP1 token d2p"
#define UM_L_LOGIN "athena-light-login-v1"
#define UM_L_LOGIN_P2D "OLP1 login p2d"
#define UM_L_LOGIN_D2P "OLP1 login d2p"
#define UM_L_LOGIN_AAD "session.login"

#define UM_SIGNED_MAX (sizeof(UM_L_DIR) - 1 + UM_DIR_MAX - UM_SIG_LEN) /**< the longest signed input (a directory) */
#define UM_BOX_SALT_LEN (UM_NONCE_LEN + 2 * UM_PK_LEN)                 /**< um.setup / um.login: 146 */
#define UM_CALL_SALT_LEN (UM_BOX_SALT_LEN + UM_HASH_LEN)               /**< um.call: 178 */
#define UM_CALL_IKM_LEN (2 * UM_KEY_LEN)
#define UM_KBOX_SALT_LEN (2 * UM_PK_LEN)
#define UM_TOK_IKM_LEN (3 * UM_KEY_LEN)
#define UM_TOK_SALT_LEN (2 * UM_NONCE_LEN + UM_HASH_LEN)
#define UM_PW_MAX 128                                    /**< bytes of a password */
#define UM_LOGIN_PT_MIN (UM_PK_LEN + 1)
#define UM_LOGIN_PT_MAX (UM_PK_LEN + UM_PW_MAX)
#define UM_LOGIN_BOX_MIN (UM_IV_LEN + UM_LOGIN_PT_MIN + UM_TAG_LEN) /**< 94 */
#define UM_LOGIN_BOX_MAX (UM_IV_LEN + UM_LOGIN_PT_MAX + UM_TAG_LEN) /**< 221 */
#define UM_LOGIN_IKM_LEN (3 * UM_KEY_LEN)
#define UM_LOGIN_SALT_LEN (2 * UM_NONCE_LEN + UM_HASH_LEN)
#define UM_DEV_MAX 32 /**< bytes of a light id in the route MAC */
#define UM_ROUTE_INPUT_MAX (sizeof(UM_L_ROUTE_MSG) - 1 + 1 + UM_DEV_MAX + 1 + 3 + UM_HASH_LEN)

/** Valid role byte: UM_ROLE_USER or UM_ROLE_ADMIN. */
bool um_role_valid(uint8_t role);

/** A valid role with the admin bit. */
bool um_role_is_admin(uint8_t role);

/** pk is a 65-byte uncompressed point (0x04 first). Whether it is on the curve is checked by ECDH or ECDSA. */
bool um_pk_format_ok(const uint8_t *pk, size_t len);

/** label || body into out. @return its length, 0 if out is too small or an argument is NULL */
size_t um_signed_input(const char *label, const uint8_t *body, size_t body_len, uint8_t *out, size_t size);

/** Compare n bytes in constant time. */
bool um_ct_equal(const void *a, const void *b, size_t n);

/* ---------------------------------------------------------------- token ATK1 */

typedef struct {
    uint8_t kid[UM_KID_LEN];
    uint8_t user[UM_ID_LEN];
    uint32_t gen;
    uint8_t role;
    uint32_t iat;
    uint32_t exp;
    uint8_t jti[UM_JTI_LEN];
    uint8_t pk_phone[UM_PK_LEN];
    uint8_t sig[UM_SIG_LEN];
} um_token_t;

/**
 * Parse exactly UM_TOKEN_LEN bytes: version 1, a valid role, exp > iat, exp - iat <= UM_TOKEN_TTL_S, pk_phone
 * uncompressed. The signature is not checked here. @return false (t zeroed) otherwise
 */
bool um_token_parse(const uint8_t *raw, size_t len, um_token_t *t);

/** The 103 body bytes (everything but sig). @return UM_TOKEN_BODY_LEN, 0 if out is too small */
size_t um_token_body(const um_token_t *t, uint8_t *out, size_t size);

/** Body and sig. @return UM_TOKEN_LEN, 0 if out is too small */
size_t um_token_encode(const um_token_t *t, uint8_t *out, size_t size);

/** The signed bytes: UM_L_TOKEN || body. @return their length, 0 if out is too small */
size_t um_token_signed(const um_token_t *t, uint8_t *out, size_t size);

/* ---------------------------------------------------------------- directory AUD1 */

typedef struct {
    uint8_t kid[UM_KID_LEN];
    uint32_t seq;
    uint32_t issued;
    uint8_t salt[UM_SALT_LEN];
    uint32_t iter;
    uint8_t iv[UM_IV_LEN];
    uint16_t ct_len; /**< plaintext + tag */
} um_dir_hdr_t;

/** Where the parts of a directory are inside the parsed bytes. */
typedef struct {
    const uint8_t *header; /**< UM_DIR_HDR_LEN bytes: the GCM AAD */
    const uint8_t *ct;     /**< ct_len bytes: ciphertext || tag */
    size_t ct_len;
    const uint8_t *sig;    /**< UM_SIG_LEN bytes */
    size_t body_len;       /**< bytes before sig (header and ct): the signature covers UM_L_DIR || these */
} um_dir_view_t;

/**
 * Parse a directory: version 1, seq >= 1, iter 1..UM_ITER_MAX, ct_len = the bytes between header and sig, the
 * plaintext (ct_len - 16) UM_DIR_PLAIN_MIN..UM_DIR_PLAIN_MAX, at most UM_DIR_MAX bytes in all. Neither signature nor
 * ciphertext are checked here. @return false (hdr and view zeroed) otherwise
 */
bool um_dir_parse(const uint8_t *raw, size_t len, um_dir_hdr_t *hdr, um_dir_view_t *view);

/** The 51 header bytes (the GCM AAD). @return UM_DIR_HDR_LEN, 0 if out is too small */
size_t um_dir_header(const um_dir_hdr_t *h, uint8_t *out, size_t size);

/** header || ct || sig. ct_len must equal h->ct_len. @return the length, 0 if invalid or out is too small */
size_t um_dir_assemble(const um_dir_hdr_t *h, const uint8_t *ct, size_t ct_len, const uint8_t sig[UM_SIG_LEN],
                       uint8_t *out, size_t size);

/** The signed bytes of a parsed directory: UM_L_DIR || header || ct. @return their length, 0 if out is too small */
size_t um_dir_signed(const um_dir_view_t *v, uint8_t *out, size_t size);

typedef struct {
    uint8_t id[UM_ID_LEN];
    uint32_t gen;
    uint8_t role;
    char name[UM_NAME_MAX + 1]; /**< 1..UM_NAME_MAX bytes of valid UTF-8 without control characters, NUL-terminated */
    uint8_t verifier[UM_VERIFIER_LEN];
} um_dir_user_t;

typedef struct {
    uint8_t gw_id[UM_GW_ID_LEN];
    uint8_t pkh[UM_PKH_LEN]; /**< SHA-256(idk)[0..8] */
} um_dir_gw_t;

typedef struct {
    uint8_t n_users;
    um_dir_user_t users[UM_USERS_MAX];
    uint8_t n_gws;
    um_dir_gw_t gws[UM_GWS_MAX];
} um_dir_plain_t;

/** A user's name in the directory: 1..UM_NAME_MAX bytes of well-formed UTF-8 without control characters (C0, DEL,
 *  C1), the gateway's rules for a name. */
bool um_name_valid(const uint8_t *s, size_t len);

/** Parse the decrypted plaintext: 1..8 users with valid roles, valid names (um_name_valid()) and no id twice, 0..8
 *  gateways, nothing after. */
bool um_dir_plain_parse(const uint8_t *in, size_t len, um_dir_plain_t *out);

/** Encode the plaintext (same rules; a name is the NUL-terminated string in name). @return its length, 0 if invalid or
 *  out is too small */
size_t um_dir_plain_encode(const um_dir_plain_t *p, uint8_t *out, size_t size);

/** Index of the user with this id, -1 if none. */
int um_dir_find_user(const um_dir_plain_t *p, const uint8_t id[UM_ID_LEN]);

/** Index of the user with this verifier, -1 if none. Compares with every user in constant time. */
int um_dir_match_verifier(const um_dir_plain_t *p, const uint8_t verifier[UM_VERIFIER_LEN]);

/** True if the gateway (gw_id and the hash of its key) is listed. */
bool um_dir_has_gw(const um_dir_plain_t *p, const uint8_t gw_id[UM_GW_ID_LEN], const uint8_t pkh[UM_PKH_LEN]);

/* ---------------------------------------------------------------- certificate GWC1 */

typedef struct {
    uint8_t kid[UM_KID_LEN];
    uint8_t gw_id[UM_GW_ID_LEN];
    uint8_t pk[UM_PK_LEN];
    uint32_t iat;
    uint8_t sig[UM_SIG_LEN];
} um_cert_t;

/** Parse exactly UM_CERT_LEN bytes: version 1, pk uncompressed. @return false (c zeroed) otherwise */
bool um_cert_parse(const uint8_t *raw, size_t len, um_cert_t *c);

/** Body and sig. @return UM_CERT_LEN, 0 if out is too small */
size_t um_cert_encode(const um_cert_t *c, uint8_t *out, size_t size);

/** UM_L_CERT || the 84 body bytes. @return their length, 0 if out is too small */
size_t um_cert_signed(const um_cert_t *c, uint8_t *out, size_t size);

/* ---------------------------------------------------------------- k_dir_box */

typedef struct {
    uint8_t pk_e[UM_PK_LEN];
    uint8_t iv[UM_IV_LEN];
    uint8_t ct[UM_KEY_LEN + UM_TAG_LEN];
} um_kbox_t;

/** Parse exactly UM_KBOX_LEN bytes (pk_e uncompressed). */
bool um_kbox_parse(const uint8_t *raw, size_t len, um_kbox_t *b);

/** @return UM_KBOX_LEN, 0 if out is too small */
size_t um_kbox_encode(const um_kbox_t *b, uint8_t *out, size_t size);

/** HKDF salt pk_e || pk_to. */
void um_kbox_salt(const uint8_t pk_e[UM_PK_LEN], const uint8_t pk_to[UM_PK_LEN], uint8_t out[UM_KBOX_SALT_LEN]);

/* ---------------------------------------------------------------- boxes, route MAC, session.token */

/** um.setup / um.login: salt nonce || pk_e || idk (IKM = ECDH(e, idk), info UM_L_BOX_*, AAD the op name). */
void um_box_salt(const uint8_t nonce[UM_NONCE_LEN], const uint8_t pk_e[UM_PK_LEN], const uint8_t idk[UM_PK_LEN],
                 uint8_t out[UM_BOX_SALT_LEN]);

/** um.call: IKM ECDH(sk_phone, idk) || ECDH(e, idk). */
void um_call_ikm(const uint8_t z_phone[UM_KEY_LEN], const uint8_t z_e[UM_KEY_LEN], uint8_t out[UM_CALL_IKM_LEN]);

/** um.call: salt nonce || pk_e || idk || SHA-256(token) (info UM_L_CALL_*, AAD "um.call"). */
void um_call_salt(const uint8_t nonce[UM_NONCE_LEN], const uint8_t pk_e[UM_PK_LEN], const uint8_t idk[UM_PK_LEN],
                  const uint8_t token_hash[UM_HASH_LEN], uint8_t out[UM_CALL_SALT_LEN]);

/**
 * The route MAC input: UM_L_ROUTE_MSG || len(dev) u8 || dev || len(via) u8 || via || SHA-256(token).
 * (k = HKDF(ECDH(sk_phone, idk), salt nonce, UM_L_ROUTE); mac = HMAC-SHA256(k, input).)
 * dev 1..UM_DEV_MAX bytes; via "", "lan" or "ble" (NULL = "").
 * @return its length, 0 if invalid or out is too small (UM_ROUTE_INPUT_MAX always fits)
 */
size_t um_route_mac_input(const char *dev, size_t dev_len, const char *via, const uint8_t token_hash[UM_HASH_LEN],
                          uint8_t *out, size_t size);

/** session.token: IKM ECDH(e_d, pk_phone) || ECDH(e_d, pk_e) || ECDH(S_d, pk_e). */
void um_tok_ikm(const uint8_t z1[UM_KEY_LEN], const uint8_t z2[UM_KEY_LEN], const uint8_t z3[UM_KEY_LEN],
                uint8_t out[UM_TOK_IKM_LEN]);

/** session.token: salt n_p || n_d || SHA-256(token) (info UM_L_TOK_P2D / UM_L_TOK_D2P). */
void um_tok_salt(const uint8_t n_p[UM_NONCE_LEN], const uint8_t n_d[UM_NONCE_LEN],
                 const uint8_t token_hash[UM_HASH_LEN], uint8_t out[UM_TOK_SALT_LEN]);

/* ---------------------------------------------------------------- session.login (the light) */

/**
 * Split a login box: iv (the first 12 bytes) and ct (plaintext + tag), UM_LOGIN_BOX_MIN..UM_LOGIN_BOX_MAX bytes.
 * @return false (iv and ct NULL) otherwise
 */
bool um_login_box_split(const uint8_t *raw, size_t len, const uint8_t **iv, const uint8_t **ct, size_t *ct_len);

/**
 * Read the opened plaintext pk_phone 65 | password: pk_phone uncompressed, the password 1..UM_PW_MAX bytes without a
 * NUL. pw points into pt. @return false otherwise
 */
bool um_login_pt_parse(const uint8_t *pt, size_t len, uint8_t pk_phone[UM_PK_LEN], const uint8_t **pw,
                       size_t *pw_len);

/** pk_phone | password (same rules). @return its length, 0 if invalid or out is too small */
size_t um_login_pt_encode(const uint8_t pk_phone[UM_PK_LEN], const uint8_t *pw, size_t pw_len, uint8_t *out,
                          size_t size);

/** session.login: IKM ECDH(e_d, pk_phone) || ECDH(e_d, pk_e) || ECDH(S_d, pk_e) (pk_phone from the box: the
 *  phone proves its static key with the first sealed request, as for session.token). */
void um_login_ikm(const uint8_t z1[UM_KEY_LEN], const uint8_t z2[UM_KEY_LEN], const uint8_t z3[UM_KEY_LEN],
                  uint8_t out[UM_LOGIN_IKM_LEN]);

/** session.login: salt n_p || n_d || SHA-256(box bytes) (info UM_L_LOGIN_P2D / UM_L_LOGIN_D2P). */
void um_login_salt(const uint8_t n_p[UM_NONCE_LEN], const uint8_t n_d[UM_NONCE_LEN],
                   const uint8_t box_hash[UM_HASH_LEN], uint8_t out[UM_LOGIN_SALT_LEN]);

/** 16 lowercase hex digits of an 8-byte id or kid; out needs 17 bytes (terminated). */
void um_id_hex(const uint8_t id[UM_ID_LEN], char out[2 * UM_ID_LEN + 1]);

/** Exactly 16 hex digits (either case) into 8 bytes. @return false otherwise */
bool um_id_unhex(const char *in, uint8_t out[UM_ID_LEN]);

#ifdef __cplusplus
}
#endif
