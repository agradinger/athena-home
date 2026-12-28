#include "um_format.h"

#include <string.h>

#define VERSION 1

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

bool um_role_valid(uint8_t role)
{
    return role == UM_ROLE_USER || role == UM_ROLE_ADMIN;
}

bool um_role_is_admin(uint8_t role)
{
    return um_role_valid(role) && (role & UM_ROLE_BIT_ADMIN) != 0;
}

bool um_pk_format_ok(const uint8_t *pk, size_t len)
{
    return pk != NULL && len == UM_PK_LEN && pk[0] == 0x04;
}

size_t um_signed_input(const char *label, const uint8_t *body, size_t body_len, uint8_t *out, size_t size)
{
    if (label == NULL || body == NULL || out == NULL) {
        return 0;
    }
    const size_t l = strlen(label);
    if (size < l + body_len) {
        return 0;
    }
    memcpy(out, label, l);
    memcpy(out + l, body, body_len);
    return l + body_len;
}

bool um_ct_equal(const void *a, const void *b, size_t n)
{
    const volatile uint8_t *x = (const volatile uint8_t *)a;
    const volatile uint8_t *y = (const volatile uint8_t *)b;
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) {
        diff |= (uint8_t)(x[i] ^ y[i]);
    }
    return diff == 0;
}

/* ---------------------------------------------------------------- token */

bool um_token_parse(const uint8_t *raw, size_t len, um_token_t *t)
{
    if (t == NULL) {
        return false;
    }
    memset(t, 0, sizeof(*t));
    if (raw == NULL || len != UM_TOKEN_LEN || raw[0] != VERSION) {
        return false;
    }
    um_token_t tmp;
    size_t o = 1;
    memcpy(tmp.kid, raw + o, UM_KID_LEN);
    o += UM_KID_LEN;
    memcpy(tmp.user, raw + o, UM_ID_LEN);
    o += UM_ID_LEN;
    tmp.gen = get32(raw + o);
    o += 4;
    tmp.role = raw[o++];
    tmp.iat = get32(raw + o);
    o += 4;
    tmp.exp = get32(raw + o);
    o += 4;
    memcpy(tmp.jti, raw + o, UM_JTI_LEN);
    o += UM_JTI_LEN;
    memcpy(tmp.pk_phone, raw + o, UM_PK_LEN);
    o += UM_PK_LEN;
    memcpy(tmp.sig, raw + o, UM_SIG_LEN);
    if (!um_role_valid(tmp.role) || tmp.exp <= tmp.iat || tmp.exp - tmp.iat > UM_TOKEN_TTL_S ||
        !um_pk_format_ok(tmp.pk_phone, UM_PK_LEN)) {
        return false;
    }
    *t = tmp;
    return true;
}

size_t um_token_body(const um_token_t *t, uint8_t *out, size_t size)
{
    if (t == NULL || out == NULL || size < UM_TOKEN_BODY_LEN) {
        return 0;
    }
    size_t o = 0;
    out[o++] = VERSION;
    memcpy(out + o, t->kid, UM_KID_LEN);
    o += UM_KID_LEN;
    memcpy(out + o, t->user, UM_ID_LEN);
    o += UM_ID_LEN;
    put32(out + o, t->gen);
    o += 4;
    out[o++] = t->role;
    put32(out + o, t->iat);
    o += 4;
    put32(out + o, t->exp);
    o += 4;
    memcpy(out + o, t->jti, UM_JTI_LEN);
    o += UM_JTI_LEN;
    memcpy(out + o, t->pk_phone, UM_PK_LEN);
    o += UM_PK_LEN;
    return o;
}

size_t um_token_encode(const um_token_t *t, uint8_t *out, size_t size)
{
    if (size < UM_TOKEN_LEN || um_token_body(t, out, size) != UM_TOKEN_BODY_LEN) {
        return 0;
    }
    memcpy(out + UM_TOKEN_BODY_LEN, t->sig, UM_SIG_LEN);
    return UM_TOKEN_LEN;
}

size_t um_token_signed(const um_token_t *t, uint8_t *out, size_t size)
{
    uint8_t body[UM_TOKEN_BODY_LEN];
    if (um_token_body(t, body, sizeof(body)) != UM_TOKEN_BODY_LEN) {
        return 0;
    }
    return um_signed_input(UM_L_TOKEN, body, sizeof(body), out, size);
}

/* ---------------------------------------------------------------- directory */

bool um_dir_parse(const uint8_t *raw, size_t len, um_dir_hdr_t *hdr, um_dir_view_t *view)
{
    if (hdr == NULL || view == NULL) {
        return false;
    }
    memset(hdr, 0, sizeof(*hdr));
    memset(view, 0, sizeof(*view));
    if (raw == NULL || len < UM_DIR_HDR_LEN + UM_DIR_PLAIN_MIN + UM_TAG_LEN + UM_SIG_LEN || len > UM_DIR_MAX ||
        raw[0] != VERSION) {
        return false;
    }
    um_dir_hdr_t h;
    size_t o = 1;
    memcpy(h.kid, raw + o, UM_KID_LEN);
    o += UM_KID_LEN;
    h.seq = get32(raw + o);
    o += 4;
    h.issued = get32(raw + o);
    o += 4;
    memcpy(h.salt, raw + o, UM_SALT_LEN);
    o += UM_SALT_LEN;
    h.iter = get32(raw + o);
    o += 4;
    memcpy(h.iv, raw + o, UM_IV_LEN);
    o += UM_IV_LEN;
    h.ct_len = (uint16_t)((raw[o] << 8) | raw[o + 1]);
    o += 2;
    if (h.seq == 0 || h.iter == 0 || h.iter > UM_ITER_MAX || (size_t)h.ct_len != len - UM_DIR_HDR_LEN - UM_SIG_LEN) {
        return false;
    }
    *hdr = h;
    view->header = raw;
    view->ct = raw + UM_DIR_HDR_LEN;
    view->ct_len = h.ct_len;
    view->body_len = len - UM_SIG_LEN;
    view->sig = raw + view->body_len;
    return true;
}

size_t um_dir_header(const um_dir_hdr_t *h, uint8_t *out, size_t size)
{
    if (h == NULL || out == NULL || size < UM_DIR_HDR_LEN) {
        return 0;
    }
    size_t o = 0;
    out[o++] = VERSION;
    memcpy(out + o, h->kid, UM_KID_LEN);
    o += UM_KID_LEN;
    put32(out + o, h->seq);
    o += 4;
    put32(out + o, h->issued);
    o += 4;
    memcpy(out + o, h->salt, UM_SALT_LEN);
    o += UM_SALT_LEN;
    put32(out + o, h->iter);
    o += 4;
    memcpy(out + o, h->iv, UM_IV_LEN);
    o += UM_IV_LEN;
    out[o++] = (uint8_t)(h->ct_len >> 8);
    out[o++] = (uint8_t)h->ct_len;
    return o;
}

size_t um_dir_assemble(const um_dir_hdr_t *h, const uint8_t *ct, size_t ct_len, const uint8_t sig[UM_SIG_LEN],
                       uint8_t *out, size_t size)
{
    if (h == NULL || ct == NULL || sig == NULL || out == NULL || ct_len != h->ct_len ||
        ct_len < UM_DIR_PLAIN_MIN + UM_TAG_LEN || ct_len > UM_DIR_PLAIN_MAX + UM_TAG_LEN) {
        return 0;
    }
    const size_t len = UM_DIR_HDR_LEN + ct_len + UM_SIG_LEN;
    if (size < len || um_dir_header(h, out, size) != UM_DIR_HDR_LEN) {
        return 0;
    }
    memcpy(out + UM_DIR_HDR_LEN, ct, ct_len);
    memcpy(out + UM_DIR_HDR_LEN + ct_len, sig, UM_SIG_LEN);
    return len;
}

size_t um_dir_signed(const um_dir_view_t *v, uint8_t *out, size_t size)
{
    if (v == NULL || v->header == NULL) {
        return 0;
    }
    return um_signed_input(UM_L_DIR, v->header, v->body_len, out, size);
}

bool um_dir_plain_parse(const uint8_t *in, size_t len, um_dir_plain_t *out)
{
    if (out == NULL) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (in == NULL || len < UM_DIR_PLAIN_MIN) {
        return false;
    }
    um_dir_plain_t p;
    memset(&p, 0, sizeof(p));
    size_t o = 0;
    p.n_users = in[o++];
    if (p.n_users < 1 || p.n_users > UM_USERS_MAX || len < o + (size_t)p.n_users * UM_DIR_USER_LEN + 1) {
        return false;
    }
    for (size_t i = 0; i < p.n_users; i++) {
        um_dir_user_t *u = &p.users[i];
        memcpy(u->id, in + o, UM_ID_LEN);
        o += UM_ID_LEN;
        u->gen = get32(in + o);
        o += 4;
        u->role = in[o++];
        memcpy(u->verifier, in + o, UM_VERIFIER_LEN);
        o += UM_VERIFIER_LEN;
        if (!um_role_valid(u->role)) {
            return false;
        }
        for (size_t j = 0; j < i; j++) {
            if (memcmp(p.users[j].id, u->id, UM_ID_LEN) == 0) {
                return false;
            }
        }
    }
    p.n_gws = in[o++];
    if (p.n_gws > UM_GWS_MAX || len != o + (size_t)p.n_gws * UM_DIR_GW_LEN) {
        return false;
    }
    for (size_t i = 0; i < p.n_gws; i++) {
        memcpy(p.gws[i].gw_id, in + o, UM_GW_ID_LEN);
        o += UM_GW_ID_LEN;
        memcpy(p.gws[i].pkh, in + o, UM_PKH_LEN);
        o += UM_PKH_LEN;
    }
    *out = p;
    return true;
}

size_t um_dir_plain_encode(const um_dir_plain_t *p, uint8_t *out, size_t size)
{
    if (p == NULL || out == NULL || p->n_users < 1 || p->n_users > UM_USERS_MAX || p->n_gws > UM_GWS_MAX) {
        return 0;
    }
    const size_t len = 1 + (size_t)p->n_users * UM_DIR_USER_LEN + 1 + (size_t)p->n_gws * UM_DIR_GW_LEN;
    if (size < len) {
        return 0;
    }
    for (size_t i = 0; i < p->n_users; i++) {
        if (!um_role_valid(p->users[i].role)) {
            return 0;
        }
        for (size_t j = 0; j < i; j++) {
            if (memcmp(p->users[j].id, p->users[i].id, UM_ID_LEN) == 0) {
                return 0;
            }
        }
    }
    size_t o = 0;
    out[o++] = p->n_users;
    for (size_t i = 0; i < p->n_users; i++) {
        const um_dir_user_t *u = &p->users[i];
        memcpy(out + o, u->id, UM_ID_LEN);
        o += UM_ID_LEN;
        put32(out + o, u->gen);
        o += 4;
        out[o++] = u->role;
        memcpy(out + o, u->verifier, UM_VERIFIER_LEN);
        o += UM_VERIFIER_LEN;
    }
    out[o++] = p->n_gws;
    for (size_t i = 0; i < p->n_gws; i++) {
        memcpy(out + o, p->gws[i].gw_id, UM_GW_ID_LEN);
        o += UM_GW_ID_LEN;
        memcpy(out + o, p->gws[i].pkh, UM_PKH_LEN);
        o += UM_PKH_LEN;
    }
    return o;
}

int um_dir_find_user(const um_dir_plain_t *p, const uint8_t id[UM_ID_LEN])
{
    if (p == NULL || id == NULL) {
        return -1;
    }
    for (size_t i = 0; i < p->n_users && i < UM_USERS_MAX; i++) {
        if (memcmp(p->users[i].id, id, UM_ID_LEN) == 0) {
            return (int)i;
        }
    }
    return -1;
}

int um_dir_match_verifier(const um_dir_plain_t *p, const uint8_t verifier[UM_VERIFIER_LEN])
{
    if (p == NULL || verifier == NULL) {
        return -1;
    }
    int found = -1;
    for (size_t i = 0; i < p->n_users && i < UM_USERS_MAX; i++) {
        /* every user is compared, so the time does not depend on which one matches */
        const bool eq = um_ct_equal(p->users[i].verifier, verifier, UM_VERIFIER_LEN);
        if (eq && found < 0) {
            found = (int)i;
        }
    }
    return found;
}

bool um_dir_has_gw(const um_dir_plain_t *p, const uint8_t gw_id[UM_GW_ID_LEN], const uint8_t pkh[UM_PKH_LEN])
{
    if (p == NULL || gw_id == NULL || pkh == NULL) {
        return false;
    }
    for (size_t i = 0; i < p->n_gws && i < UM_GWS_MAX; i++) {
        if (memcmp(p->gws[i].gw_id, gw_id, UM_GW_ID_LEN) == 0 && memcmp(p->gws[i].pkh, pkh, UM_PKH_LEN) == 0) {
            return true;
        }
    }
    return false;
}

/* ---------------------------------------------------------------- certificate */

bool um_cert_parse(const uint8_t *raw, size_t len, um_cert_t *c)
{
    if (c == NULL) {
        return false;
    }
    memset(c, 0, sizeof(*c));
    if (raw == NULL || len != UM_CERT_LEN || raw[0] != VERSION || !um_pk_format_ok(raw + 15, UM_PK_LEN)) {
        return false;
    }
    size_t o = 1;
    memcpy(c->kid, raw + o, UM_KID_LEN);
    o += UM_KID_LEN;
    memcpy(c->gw_id, raw + o, UM_GW_ID_LEN);
    o += UM_GW_ID_LEN;
    memcpy(c->pk, raw + o, UM_PK_LEN);
    o += UM_PK_LEN;
    c->iat = get32(raw + o);
    o += 4;
    memcpy(c->sig, raw + o, UM_SIG_LEN);
    return true;
}

static size_t cert_body(const um_cert_t *c, uint8_t *out, size_t size)
{
    if (c == NULL || out == NULL || size < UM_CERT_BODY_LEN) {
        return 0;
    }
    size_t o = 0;
    out[o++] = VERSION;
    memcpy(out + o, c->kid, UM_KID_LEN);
    o += UM_KID_LEN;
    memcpy(out + o, c->gw_id, UM_GW_ID_LEN);
    o += UM_GW_ID_LEN;
    memcpy(out + o, c->pk, UM_PK_LEN);
    o += UM_PK_LEN;
    put32(out + o, c->iat);
    o += 4;
    return o;
}

size_t um_cert_encode(const um_cert_t *c, uint8_t *out, size_t size)
{
    if (size < UM_CERT_LEN || cert_body(c, out, size) != UM_CERT_BODY_LEN) {
        return 0;
    }
    memcpy(out + UM_CERT_BODY_LEN, c->sig, UM_SIG_LEN);
    return UM_CERT_LEN;
}

size_t um_cert_signed(const um_cert_t *c, uint8_t *out, size_t size)
{
    uint8_t body[UM_CERT_BODY_LEN];
    if (cert_body(c, body, sizeof(body)) != UM_CERT_BODY_LEN) {
        return 0;
    }
    return um_signed_input(UM_L_CERT, body, sizeof(body), out, size);
}

/* ---------------------------------------------------------------- k_dir_box */

bool um_kbox_parse(const uint8_t *raw, size_t len, um_kbox_t *b)
{
    if (b == NULL) {
        return false;
    }
    memset(b, 0, sizeof(*b));
    if (raw == NULL || len != UM_KBOX_LEN || !um_pk_format_ok(raw, UM_PK_LEN)) {
        return false;
    }
    memcpy(b->pk_e, raw, UM_PK_LEN);
    memcpy(b->iv, raw + UM_PK_LEN, UM_IV_LEN);
    memcpy(b->ct, raw + UM_PK_LEN + UM_IV_LEN, sizeof(b->ct));
    return true;
}

size_t um_kbox_encode(const um_kbox_t *b, uint8_t *out, size_t size)
{
    if (b == NULL || out == NULL || size < UM_KBOX_LEN) {
        return 0;
    }
    memcpy(out, b->pk_e, UM_PK_LEN);
    memcpy(out + UM_PK_LEN, b->iv, UM_IV_LEN);
    memcpy(out + UM_PK_LEN + UM_IV_LEN, b->ct, sizeof(b->ct));
    return UM_KBOX_LEN;
}

void um_kbox_salt(const uint8_t pk_e[UM_PK_LEN], const uint8_t pk_to[UM_PK_LEN], uint8_t out[UM_KBOX_SALT_LEN])
{
    memcpy(out, pk_e, UM_PK_LEN);
    memcpy(out + UM_PK_LEN, pk_to, UM_PK_LEN);
}

/* ---------------------------------------------------------------- boxes, route MAC, session.token */

void um_box_salt(const uint8_t nonce[UM_NONCE_LEN], const uint8_t pk_e[UM_PK_LEN], const uint8_t idk[UM_PK_LEN],
                 uint8_t out[UM_BOX_SALT_LEN])
{
    memcpy(out, nonce, UM_NONCE_LEN);
    memcpy(out + UM_NONCE_LEN, pk_e, UM_PK_LEN);
    memcpy(out + UM_NONCE_LEN + UM_PK_LEN, idk, UM_PK_LEN);
}

void um_call_ikm(const uint8_t z_phone[UM_KEY_LEN], const uint8_t z_e[UM_KEY_LEN], uint8_t out[UM_CALL_IKM_LEN])
{
    memcpy(out, z_phone, UM_KEY_LEN);
    memcpy(out + UM_KEY_LEN, z_e, UM_KEY_LEN);
}

void um_call_salt(const uint8_t nonce[UM_NONCE_LEN], const uint8_t pk_e[UM_PK_LEN], const uint8_t idk[UM_PK_LEN],
                  const uint8_t token_hash[UM_HASH_LEN], uint8_t out[UM_CALL_SALT_LEN])
{
    um_box_salt(nonce, pk_e, idk, out);
    memcpy(out + UM_BOX_SALT_LEN, token_hash, UM_HASH_LEN);
}

size_t um_route_mac_input(const char *dev, size_t dev_len, const char *via, const uint8_t token_hash[UM_HASH_LEN],
                          uint8_t *out, size_t size)
{
    if (via == NULL) {
        via = "";
    }
    const size_t via_len = strlen(via);
    if (dev == NULL || dev_len < 1 || dev_len > UM_DEV_MAX || token_hash == NULL || out == NULL ||
        (via_len != 0 && strcmp(via, "lan") != 0 && strcmp(via, "ble") != 0)) {
        return 0;
    }
    const size_t l = sizeof(UM_L_ROUTE_MSG) - 1;
    const size_t len = l + 1 + dev_len + 1 + via_len + UM_HASH_LEN;
    if (size < len) {
        return 0;
    }
    size_t o = 0;
    memcpy(out, UM_L_ROUTE_MSG, l);
    o += l;
    out[o++] = (uint8_t)dev_len;
    memcpy(out + o, dev, dev_len);
    o += dev_len;
    out[o++] = (uint8_t)via_len;
    memcpy(out + o, via, via_len);
    o += via_len;
    memcpy(out + o, token_hash, UM_HASH_LEN);
    o += UM_HASH_LEN;
    return o;
}

void um_tok_ikm(const uint8_t z1[UM_KEY_LEN], const uint8_t z2[UM_KEY_LEN], const uint8_t z3[UM_KEY_LEN],
                uint8_t out[UM_TOK_IKM_LEN])
{
    memcpy(out, z1, UM_KEY_LEN);
    memcpy(out + UM_KEY_LEN, z2, UM_KEY_LEN);
    memcpy(out + 2 * UM_KEY_LEN, z3, UM_KEY_LEN);
}

void um_tok_salt(const uint8_t n_p[UM_NONCE_LEN], const uint8_t n_d[UM_NONCE_LEN],
                 const uint8_t token_hash[UM_HASH_LEN], uint8_t out[UM_TOK_SALT_LEN])
{
    memcpy(out, n_p, UM_NONCE_LEN);
    memcpy(out + UM_NONCE_LEN, n_d, UM_NONCE_LEN);
    memcpy(out + 2 * UM_NONCE_LEN, token_hash, UM_HASH_LEN);
}

void um_id_hex(const uint8_t id[UM_ID_LEN], char out[2 * UM_ID_LEN + 1])
{
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0; i < UM_ID_LEN; i++) {
        out[2 * i] = HEX[id[i] >> 4];
        out[2 * i + 1] = HEX[id[i] & 0x0f];
    }
    out[2 * UM_ID_LEN] = '\0';
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

bool um_id_unhex(const char *in, uint8_t out[UM_ID_LEN])
{
    if (in == NULL || out == NULL) {
        return false;
    }
    uint8_t tmp[UM_ID_LEN];
    for (size_t i = 0; i < UM_ID_LEN; i++) {
        const int hi = hex_value(in[2 * i]);
        const int lo = hi < 0 ? -1 : hex_value(in[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        tmp[i] = (uint8_t)((hi << 4) | lo);
    }
    if (in[2 * UM_ID_LEN] != '\0') {
        return false;
    }
    memcpy(out, tmp, UM_ID_LEN);
    return true;
}
