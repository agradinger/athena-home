#include "lamp_um.h"

#include <string.h>

/* ---------------------------------------------------------------- time floor */

void um_time_boot(um_time_t *t, uint32_t stored)
{
    if (t == NULL) {
        return;
    }
    t->stored = stored;
    t->floor = stored;
    t->floor_up_s = 0;
}

uint32_t um_time_offline(const um_time_t *t, int64_t up_s)
{
    if (t == NULL) {
        return 0;
    }
    const int64_t elapsed = up_s > t->floor_up_s ? up_s - t->floor_up_s : 0;
    const int64_t v = (int64_t)t->floor + elapsed;
    return v > (int64_t)UINT32_MAX ? UINT32_MAX : (uint32_t)v;
}

uint32_t um_time_estimate(const um_time_t *t, int64_t up_s, bool sntp_valid, uint32_t sntp_now)
{
    /* never below the floor: an SNTP time older than a signed time seen before does not wind the clock back */
    const uint32_t off = um_time_offline(t, up_s);
    return sntp_valid && sntp_now > off ? sntp_now : off;
}

bool um_time_raise(um_time_t *t, uint32_t v, int64_t up_s)
{
    if (t == NULL || v < UM_TIME_MIN || v <= um_time_offline(t, up_s)) {
        return false;
    }
    t->floor = v;
    t->floor_up_s = up_s;
    return true;
}

bool um_time_save_due(const um_time_t *t, int64_t up_s, uint32_t *value)
{
    if (t == NULL) {
        return false;
    }
    const uint32_t e = um_time_offline(t, up_s);
    const bool due = e >= UM_TIME_MIN && (t->stored == 0 || (uint64_t)e >= (uint64_t)t->stored + UM_FLOOR_SAVE_STEP_S);
    if (due && value != NULL) {
        *value = e;
    }
    return due;
}

void um_time_saved(um_time_t *t, uint32_t value)
{
    if (t != NULL) {
        t->stored = value;
    }
}

bool um_time_token_ok(uint32_t estimate, uint32_t exp)
{
    return estimate < exp;
}

/* ---------------------------------------------------------------- roles */

cmd_role_t um_role_cmd(uint8_t role)
{
    if (!um_role_valid(role)) {
        return CMD_ROLE_NONE;
    }
    return um_role_is_admin(role) ? CMD_ROLE_ADMIN : CMD_ROLE_USER;
}

bool um_role_auth(uint8_t role, auth_role_t *out)
{
    if (out == NULL || !um_role_valid(role)) {
        return false;
    }
    *out = um_role_is_admin(role) ? AUTH_ROLE_ADMIN : AUTH_ROLE_USER;
    return true;
}

/* ---------------------------------------------------------------- directory */

um_dir_order_t um_dir_order(const uint8_t own_kid[UM_KID_LEN], bool have, uint32_t stored_seq,
                            const um_dir_hdr_t *h)
{
    if (own_kid == NULL || h == NULL || memcmp(own_kid, h->kid, UM_KID_LEN) != 0) {
        return UM_DIR_WRONG_KID;
    }
    if (have && h->seq <= stored_seq) {
        return UM_DIR_NOT_NEWER;
    }
    return UM_DIR_NEWER;
}

/* ---------------------------------------------------------------- tokens */

um_tok_check_t um_token_check(const um_token_t *t, const uint8_t own_kid[UM_KID_LEN], const um_dir_plain_t *dir,
                              uint32_t estimate, cmd_role_t *role)
{
    if (role != NULL) {
        *role = CMD_ROLE_NONE;
    }
    if (t == NULL || own_kid == NULL || memcmp(t->kid, own_kid, UM_KID_LEN) != 0) {
        return UM_TOK_WRONG_KID;
    }
    if (!um_time_token_ok(estimate, t->exp)) {
        return UM_TOK_EXPIRED;
    }
    const int i = um_dir_find_user(dir, t->user);
    if (i < 0) {
        return UM_TOK_NO_USER;
    }
    if (t->gen < dir->users[i].gen) {
        return UM_TOK_OLD_GEN;
    }
    const cmd_role_t r = um_role_cmd(dir->users[i].role);
    if (r == CMD_ROLE_NONE) {
        return UM_TOK_NO_USER; /* a parsed directory has only valid roles */
    }
    if (role != NULL) {
        *role = r;
    }
    return UM_TOK_OK;
}

const char *um_tok_error(um_tok_check_t c)
{
    switch (c) {
    case UM_TOK_OK:
        return NULL;
    case UM_TOK_WRONG_KID:
        return "wrong_um";
    case UM_TOK_EXPIRED:
        return "expired";
    default:
        return "auth_required";
    }
}

/* ---------------------------------------------------------------- password lookup */

um_pw_t um_pw_check(pw_lock_t *lock, int64_t now_ms, const um_dir_plain_t *dir,
                    const uint8_t verifier[UM_VERIFIER_LEN], int *index, uint32_t *lock_s)
{
    if (index != NULL) {
        *index = -1;
    }
    if (lock_s != NULL) {
        *lock_s = 0;
    }
    const uint32_t remaining = pw_lock_remaining_s(lock, now_ms);
    if (remaining > 0) {
        if (lock_s != NULL) {
            *lock_s = remaining;
        }
        return UM_PW_LOCKED;
    }
    const int i = um_dir_match_verifier(dir, verifier);
    if (i < 0) {
        const uint32_t secs = pw_lock_fail(lock, now_ms);
        if (lock_s != NULL) {
            *lock_s = secs;
        }
        return UM_PW_WRONG;
    }
    pw_lock_reset(lock);
    if (index != NULL) {
        *index = i;
    }
    return UM_PW_OK;
}

bool um_user_current(const um_dir_plain_t *dir, const uint8_t id[UM_ID_LEN], uint32_t gen)
{
    const int i = um_dir_find_user(dir, id);
    return i >= 0 && dir->users[i].gen <= gen;
}

size_t um_web_prune(auth_sess_table_t *t, const um_dir_plain_t *dir)
{
    if (t == NULL) {
        return 0;
    }
    size_t removed = 0;
    size_t i = 0;
    while (i < t->count && i < AUTH_SESS_MAX) {
        const auth_sess_t *s = &t->items[i];
        if (s->um && um_user_current(dir, s->user, s->user_gen)) {
            i++;
            continue;
        }
        /* removing by hash keeps the table's own rules (order, wiping the freed slot) */
        uint8_t h[AUTH_HASH_LEN];
        memcpy(h, s->token_hash, AUTH_HASH_LEN);
        if (!auth_sess_remove_hash(t, h)) {
            i++; /* cannot happen: the hash is in the table */
            continue;
        }
        removed++;
    }
    return removed;
}
