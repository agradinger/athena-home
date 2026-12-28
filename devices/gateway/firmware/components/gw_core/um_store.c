#include "gw_um.h"

#include <string.h>

#include "gw_core.h"

static void wipe(void *p, size_t n)
{
    volatile uint8_t *b = (volatile uint8_t *)p;
    while (n-- > 0) {
        *b++ = 0;
    }
}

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

const char *gw_um_res_code(gw_um_res_t r)
{
    switch (r) {
    case GW_UM_OK:
        return NULL;
    case GW_UM_FULL:
        return "full";
    case GW_UM_TAKEN:
        return "password_taken";
    case GW_UM_NOT_FOUND:
        return "not_found";
    case GW_UM_LAST_ADMIN:
        return "last_admin";
    default:
        return "bad_request";
    }
}

bool gw_um_password_ok(const char *pw)
{
    if (pw == NULL) {
        return false;
    }
    size_t n = 0;
    while (n <= GW_UM_PW_MAX && pw[n] != '\0') {
        n++;
    }
    return n >= 1 && n <= GW_UM_PW_MAX;
}

bool gw_um_name_ok(const char *name)
{
    return gw_text_valid(name, GW_UM_NAME_MAX);
}

void gw_um_users_init(gw_um_users_t *s)
{
    if (s != NULL) {
        wipe(s, sizeof(*s));
    }
}

int gw_um_user_find(const gw_um_users_t *s, const uint8_t id[UM_ID_LEN])
{
    if (s == NULL || id == NULL) {
        return -1;
    }
    for (size_t i = 0; i < s->count && i < UM_USERS_MAX; i++) {
        if (memcmp(s->u[i].id, id, UM_ID_LEN) == 0) {
            return (int)i;
        }
    }
    return -1;
}

int gw_um_verifier_find(const gw_um_users_t *s, const uint8_t verifier[UM_VERIFIER_LEN])
{
    if (s == NULL || verifier == NULL) {
        return -1;
    }
    int found = -1;
    for (size_t i = 0; i < s->count && i < UM_USERS_MAX; i++) {
        /* every user is compared, so the time does not depend on which one matches */
        const bool eq = um_ct_equal(s->u[i].verifier, verifier, UM_VERIFIER_LEN);
        if (eq && found < 0) {
            found = (int)i;
        }
    }
    return found;
}

size_t gw_um_admins(const gw_um_users_t *s)
{
    size_t n = 0;
    for (size_t i = 0; s != NULL && i < s->count && i < UM_USERS_MAX; i++) {
        n += um_role_is_admin(s->u[i].role) ? 1 : 0;
    }
    return n;
}

/* Another user than `self` (-1: any) has this verifier. */
static bool taken(const gw_um_users_t *s, const uint8_t verifier[UM_VERIFIER_LEN], int self)
{
    bool hit = false;
    for (size_t i = 0; i < s->count && i < UM_USERS_MAX; i++) {
        const bool eq = um_ct_equal(s->u[i].verifier, verifier, UM_VERIFIER_LEN);
        hit = hit || (eq && (int)i != self);
    }
    return hit;
}

static void set_name(char out[GW_UM_NAME_MAX + 1], const char *name)
{
    const size_t n = strlen(name);
    memcpy(out, name, n);
    memset(out + n, 0, GW_UM_NAME_MAX + 1 - n);
}

gw_um_res_t gw_um_user_add(gw_um_users_t *s, const uint8_t id[UM_ID_LEN], const char *name, uint8_t role,
                           const uint8_t verifier[UM_VERIFIER_LEN])
{
    if (s == NULL || id == NULL || verifier == NULL || !gw_um_name_ok(name) || !um_role_valid(role) ||
        s->count > UM_USERS_MAX || gw_um_user_find(s, id) >= 0) {
        return GW_UM_INVALID;
    }
    if (s->count == UM_USERS_MAX) {
        return GW_UM_FULL;
    }
    if (taken(s, verifier, -1)) {
        return GW_UM_TAKEN;
    }
    gw_um_user_t *u = &s->u[s->count];
    memset(u, 0, sizeof(*u));
    memcpy(u->id, id, UM_ID_LEN);
    u->gen = 1;
    u->pw_gen = 1;
    u->role = role;
    set_name(u->name, name);
    memcpy(u->verifier, verifier, UM_VERIFIER_LEN);
    s->count++;
    return GW_UM_OK;
}

gw_um_res_t gw_um_user_rename(gw_um_users_t *s, const uint8_t id[UM_ID_LEN], const char *name)
{
    if (!gw_um_name_ok(name)) {
        return GW_UM_INVALID;
    }
    const int i = gw_um_user_find(s, id);
    if (i < 0) {
        return s == NULL || id == NULL ? GW_UM_INVALID : GW_UM_NOT_FOUND;
    }
    set_name(s->u[i].name, name);
    return GW_UM_OK;
}

gw_um_res_t gw_um_user_set_password(gw_um_users_t *s, const uint8_t id[UM_ID_LEN],
                                    const uint8_t verifier[UM_VERIFIER_LEN])
{
    if (s == NULL || id == NULL || verifier == NULL) {
        return GW_UM_INVALID;
    }
    const int i = gw_um_user_find(s, id);
    if (i < 0) {
        return GW_UM_NOT_FOUND;
    }
    if (taken(s, verifier, i)) {
        return GW_UM_TAKEN;
    }
    if (s->u[i].gen == UINT32_MAX) {
        return GW_UM_INVALID; /* never wraps: a wrapped gen would make old tokens count again */
    }
    s->u[i].gen++;
    s->u[i].pw_gen = s->u[i].gen;
    memcpy(s->u[i].verifier, verifier, UM_VERIFIER_LEN);
    return GW_UM_OK;
}

gw_um_res_t gw_um_user_set_role(gw_um_users_t *s, const uint8_t id[UM_ID_LEN], uint8_t role, bool *changed)
{
    if (changed != NULL) {
        *changed = false;
    }
    if (s == NULL || id == NULL || !um_role_valid(role)) {
        return GW_UM_INVALID;
    }
    const int i = gw_um_user_find(s, id);
    if (i < 0) {
        return GW_UM_NOT_FOUND;
    }
    if (s->u[i].role == role) {
        return GW_UM_OK;
    }
    if (um_role_is_admin(s->u[i].role) && !um_role_is_admin(role) && gw_um_admins(s) <= 1) {
        return GW_UM_LAST_ADMIN;
    }
    if (s->u[i].gen == UINT32_MAX) {
        return GW_UM_INVALID;
    }
    s->u[i].role = role;
    s->u[i].gen++;
    if (changed != NULL) {
        *changed = true;
    }
    return GW_UM_OK;
}

gw_um_res_t gw_um_user_remove(gw_um_users_t *s, const uint8_t id[UM_ID_LEN])
{
    if (s == NULL || id == NULL) {
        return GW_UM_INVALID;
    }
    const int i = gw_um_user_find(s, id);
    if (i < 0) {
        return GW_UM_NOT_FOUND;
    }
    if (um_role_is_admin(s->u[i].role) && gw_um_admins(s) <= 1) {
        return GW_UM_LAST_ADMIN;
    }
    memmove(&s->u[i], &s->u[i + 1], (s->count - (size_t)i - 1) * sizeof(s->u[0]));
    s->count--;
    wipe(&s->u[s->count], sizeof(s->u[0]));
    return GW_UM_OK;
}

size_t gw_um_users_encode(const gw_um_users_t *s, uint8_t *out, size_t size)
{
    if (s == NULL || out == NULL || s->count > UM_USERS_MAX) {
        return 0;
    }
    size_t len = 2;
    for (size_t i = 0; i < s->count; i++) {
        if (!gw_um_name_ok(s->u[i].name) || !um_role_valid(s->u[i].role)) {
            return 0;
        }
        len += UM_ID_LEN + 4 + 4 + 1 + 1 + strlen(s->u[i].name) + UM_VERIFIER_LEN;
    }
    if (size < len) {
        return 0;
    }
    size_t o = 0;
    out[o++] = GW_UM_BLOB_VERSION;
    out[o++] = s->count;
    for (size_t i = 0; i < s->count; i++) {
        const gw_um_user_t *u = &s->u[i];
        memcpy(out + o, u->id, UM_ID_LEN);
        o += UM_ID_LEN;
        put32(out + o, u->gen);
        o += 4;
        put32(out + o, u->pw_gen);
        o += 4;
        out[o++] = u->role;
        const size_t n = strlen(u->name);
        out[o++] = (uint8_t)n;
        memcpy(out + o, u->name, n);
        o += n;
        memcpy(out + o, u->verifier, UM_VERIFIER_LEN);
        o += UM_VERIFIER_LEN;
    }
    return o;
}

bool gw_um_users_decode(gw_um_users_t *s, const uint8_t *in, size_t len)
{
    if (s == NULL) {
        return false;
    }
    gw_um_users_init(s);
    if (in == NULL || len < 2 || in[0] != GW_UM_BLOB_VERSION || in[1] > UM_USERS_MAX) {
        return false;
    }
    gw_um_users_t tmp;
    gw_um_users_init(&tmp);
    size_t o = 2;
    for (size_t i = 0; i < in[1]; i++) {
        gw_um_user_t *u = &tmp.u[i];
        if (len < o + UM_ID_LEN + 4 + 4 + 1 + 1) {
            gw_um_users_init(&tmp);
            return false;
        }
        memcpy(u->id, in + o, UM_ID_LEN);
        o += UM_ID_LEN;
        u->gen = get32(in + o);
        o += 4;
        u->pw_gen = get32(in + o);
        o += 4;
        u->role = in[o++];
        const size_t n = in[o++];
        if (n < 1 || n > GW_UM_NAME_MAX || len < o + n + UM_VERIFIER_LEN) {
            gw_um_users_init(&tmp);
            return false;
        }
        memcpy(u->name, in + o, n);
        u->name[n] = '\0';
        o += n;
        memcpy(u->verifier, in + o, UM_VERIFIER_LEN);
        o += UM_VERIFIER_LEN;
        const bool dup = gw_um_user_find(&tmp, u->id) >= 0; /* tmp.count is i: only the earlier users */
        if (dup || u->gen < 1 || u->pw_gen < 1 || u->pw_gen > u->gen || !um_role_valid(u->role) ||
            strlen(u->name) != n || !gw_um_name_ok(u->name)) {
            gw_um_users_init(&tmp);
            return false;
        }
        tmp.count = (uint8_t)(i + 1);
    }
    if (o != len) {
        gw_um_users_init(&tmp);
        return false;
    }
    *s = tmp;
    gw_um_users_init(&tmp);
    return true;
}

bool gw_um_dir_plain(const gw_um_users_t *s, const um_dir_gw_t *gws, size_t n_gws, um_dir_plain_t *out)
{
    if (out == NULL) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (s == NULL || s->count < 1 || s->count > UM_USERS_MAX || n_gws > UM_GWS_MAX || (n_gws > 0 && gws == NULL)) {
        return false;
    }
    out->n_users = s->count;
    for (size_t i = 0; i < s->count; i++) {
        memcpy(out->users[i].id, s->u[i].id, UM_ID_LEN);
        out->users[i].gen = s->u[i].gen;
        out->users[i].role = s->u[i].role;
        /* the name for the lights (session.login answers it): at most UM_NAME_MAX bytes, cut at a UTF-8 boundary */
        const size_t nl = gw_utf8_cut(s->u[i].name, strnlen(s->u[i].name, sizeof(s->u[i].name)), UM_NAME_MAX);
        memcpy(out->users[i].name, s->u[i].name, nl);
        out->users[i].name[nl] = '\0';
        memcpy(out->users[i].verifier, s->u[i].verifier, UM_VERIFIER_LEN);
    }
    out->n_gws = (uint8_t)n_gws;
    for (size_t i = 0; i < n_gws; i++) {
        out->gws[i] = gws[i];
    }
    return true;
}

/* ---------------------------------------------------------------- devices */

void gw_um_devs_init(gw_um_devs_t *s)
{
    if (s != NULL) {
        memset(s, 0, sizeof(*s));
    }
}

static void copy_text(char *out, size_t cap, const char *s)
{
    const size_t n = strlen(s);
    memcpy(out, s, n);
    memset(out + n, 0, cap - n);
}

gw_um_res_t gw_um_dev_add(gw_um_devs_t *s, const char *dev, const char *name, const uint8_t pk[UM_PK_LEN])
{
    if (s == NULL || !gw_text_valid(dev, GW_UM_DEV_MAX) || !gw_text_valid(name, GW_UM_DEV_NAME_MAX) ||
        !um_pk_format_ok(pk, UM_PK_LEN) || s->count > GW_UM_DEVS_MAX) {
        return GW_UM_INVALID;
    }
    size_t i = 0;
    while (i < s->count && strcmp(s->d[i].dev, dev) != 0) {
        i++;
    }
    if (i == s->count) {
        if (s->count == GW_UM_DEVS_MAX) {
            return GW_UM_FULL;
        }
        s->count++;
    }
    copy_text(s->d[i].dev, sizeof(s->d[i].dev), dev);
    copy_text(s->d[i].name, sizeof(s->d[i].name), name);
    memcpy(s->d[i].pk, pk, UM_PK_LEN);
    return GW_UM_OK;
}

size_t gw_um_devs_encode(const gw_um_devs_t *s, uint8_t *out, size_t size)
{
    if (s == NULL || out == NULL || s->count > GW_UM_DEVS_MAX) {
        return 0;
    }
    size_t len = 2;
    for (size_t i = 0; i < s->count; i++) {
        if (!gw_text_valid(s->d[i].dev, GW_UM_DEV_MAX) || !gw_text_valid(s->d[i].name, GW_UM_DEV_NAME_MAX)) {
            return 0;
        }
        len += 1 + strlen(s->d[i].dev) + 1 + strlen(s->d[i].name) + UM_PK_LEN;
    }
    if (size < len) {
        return 0;
    }
    size_t o = 0;
    out[o++] = GW_UM_BLOB_VERSION;
    out[o++] = s->count;
    for (size_t i = 0; i < s->count; i++) {
        const size_t dn = strlen(s->d[i].dev);
        out[o++] = (uint8_t)dn;
        memcpy(out + o, s->d[i].dev, dn);
        o += dn;
        const size_t nn = strlen(s->d[i].name);
        out[o++] = (uint8_t)nn;
        memcpy(out + o, s->d[i].name, nn);
        o += nn;
        memcpy(out + o, s->d[i].pk, UM_PK_LEN);
        o += UM_PK_LEN;
    }
    return o;
}

bool gw_um_devs_decode(gw_um_devs_t *s, const uint8_t *in, size_t len)
{
    if (s == NULL) {
        return false;
    }
    gw_um_devs_init(s);
    if (in == NULL || len < 2 || in[0] != GW_UM_BLOB_VERSION || in[1] > GW_UM_DEVS_MAX) {
        return false;
    }
    gw_um_devs_t tmp;
    gw_um_devs_init(&tmp);
    size_t o = 2;
    for (size_t i = 0; i < in[1]; i++) {
        char dev[GW_UM_DEV_MAX + 1];
        char name[GW_UM_DEV_NAME_MAX + 1];
        if (len < o + 1) {
            return false;
        }
        const size_t dn = in[o++];
        if (dn < 1 || dn > GW_UM_DEV_MAX || len < o + dn + 1) {
            return false;
        }
        memcpy(dev, in + o, dn);
        dev[dn] = '\0';
        o += dn;
        const size_t nn = in[o++];
        if (nn < 1 || nn > GW_UM_DEV_NAME_MAX || len < o + nn + UM_PK_LEN) {
            return false;
        }
        memcpy(name, in + o, nn);
        name[nn] = '\0';
        o += nn;
        const uint8_t count_before = tmp.count;
        if (strlen(dev) != dn || strlen(name) != nn || gw_um_dev_add(&tmp, dev, name, in + o) != GW_UM_OK ||
            tmp.count == count_before) {
            return false; /* invalid, or the same dev twice */
        }
        o += UM_PK_LEN;
    }
    if (o != len) {
        return false;
    }
    *s = tmp;
    return true;
}

/* ---------------------------------------------------------------- tokens */

gw_tok_t gw_um_token_check(const gw_um_users_t *s, const um_token_t *t, const uint8_t kid[UM_KID_LEN], uint32_t now,
                           gw_tok_need_t need, int *index)
{
    if (index != NULL) {
        *index = -1;
    }
    if (s == NULL || t == NULL || kid == NULL || memcmp(t->kid, kid, UM_KID_LEN) != 0) {
        return GW_TOK_BAD;
    }
    if (need != GW_TOK_RENEW && now >= t->exp) {
        return GW_TOK_EXPIRED; /* renew takes any age: revocation is by gen, not by time */
    }
    const int i = gw_um_user_find(s, t->user);
    if (i < 0) {
        return GW_TOK_NO_USER;
    }
    const uint32_t least = need == GW_TOK_RENEW ? s->u[i].pw_gen : s->u[i].gen;
    if (t->gen < least) {
        return GW_TOK_OLD;
    }
    if (need == GW_TOK_ADMIN && !um_role_is_admin(s->u[i].role)) {
        return GW_TOK_FORBIDDEN;
    }
    if (index != NULL) {
        *index = i;
    }
    return GW_TOK_OK;
}

const char *gw_tok_code(gw_tok_t r)
{
    switch (r) {
    case GW_TOK_OK:
        return NULL;
    case GW_TOK_BAD:
        return "bad_token";
    case GW_TOK_EXPIRED:
        return "expired";
    case GW_TOK_FORBIDDEN:
        return "forbidden";
    default:
        return "auth_required";
    }
}

bool gw_um_token_fill(const gw_um_users_t *s, int i, const uint8_t kid[UM_KID_LEN], uint32_t now,
                      const uint8_t jti[UM_JTI_LEN], const uint8_t pk_phone[UM_PK_LEN], um_token_t *t)
{
    if (t == NULL) {
        return false;
    }
    memset(t, 0, sizeof(*t));
    if (s == NULL || i < 0 || (size_t)i >= s->count || kid == NULL || jti == NULL ||
        !um_pk_format_ok(pk_phone, UM_PK_LEN) || now > UINT32_MAX - UM_TOKEN_TTL_S) {
        return false;
    }
    memcpy(t->kid, kid, UM_KID_LEN);
    memcpy(t->user, s->u[i].id, UM_ID_LEN);
    t->gen = s->u[i].gen;
    t->role = s->u[i].role;
    t->iat = now;
    t->exp = now + UM_TOKEN_TTL_S;
    memcpy(t->jti, jti, UM_JTI_LEN);
    memcpy(t->pk_phone, pk_phone, UM_PK_LEN);
    return true;
}

/* ---------------------------------------------------------------- nonce */

void gw_um_nonce_set(gw_um_nonce_t *s, const uint8_t n[UM_NONCE_LEN], int64_t now_ms)
{
    if (s == NULL || n == NULL) {
        return;
    }
    memcpy(s->n, n, UM_NONCE_LEN);
    s->ms = now_ms;
    s->valid = true;
}

bool gw_um_near(bool have_rssi, int rssi)
{
    return have_rssi && rssi >= GW_MIN_RSSI;
}

bool gw_um_nonce_take(gw_um_nonce_t *s, int64_t now_ms, uint8_t out[UM_NONCE_LEN])
{
    if (s == NULL || out == NULL) {
        return false;
    }
    const bool ok = s->valid && now_ms >= s->ms && now_ms - s->ms < GW_UM_NONCE_MS;
    if (ok) {
        memcpy(out, s->n, UM_NONCE_LEN);
    }
    wipe(s, sizeof(*s));
    return ok;
}
