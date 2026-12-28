/*
 * Host tests of the gateway's user management, route choice, pairing gate and push records (gw_um.h, gw_relay.h)
 * and of shared/components/um_format as the gateway uses it, against app/test/vectors/um-v1.json (TEST keys and TEST
 * passwords only): the directory plaintext the authority builds, the tokens it fills and checks, the route MAC input.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "gw_core.h"
#include "gw_relay.h"
#include "gw_um.h"
#include "um_format.h"
#include "unity.h"

/* ---------------------------------------------------------------- vectors (um-v1.json) */

static const char *V_KID =
    "9abce8d1de545e47";
static const char *V_KID_OTHER =
    "bc2f8d45be24c4ee";
static const char *V_GW_ID =
    "a0b1c2d3e4f5";
static const char *V_PKH =
    "e680404407320fdb";
static const char *V_PK_PHONE =
    "044aa4184c98d8a43fd289f6631551441174b031cb6e079d2a2c28a03cddbcbc8f50203e94666504ec89b99c444bdbda"
    "52a8b5cd20271bf3d4c5d27010fd1ee00c";
static const char *V_PK_D =
    "04b5a104b6caadfa15a6fb9eb3939237284d404e9d9486b706411457a16f12e84a18bbebd97e525867075442bd530ea4"
    "d29ee7ad873a82a62e804be3c08e34c9d6";
static const char *V_TOKEN =
    "AZq86NHeVF5HsrKysrKysrIAAAAEAWlXCoBpzbGAAQIDBAUGBwgESqQYTJjYpD_SifZjFVFEEXSwMctuB50qLCigPN28vI9Q"
    "ID6UZmUE7Im5nERL29pSqLXNICcb89TF0nAQ_R7gDLc6w0-WBTWzDJdV9Zbk8rw9kKceUtKRP8O1NpyNaDQ8Sf-p8EMSOKt2"
    "OLWk0EcJ5I9dlVbl508KEm_nkibaeBM";
static const char *V_TOKEN_ADMIN =
    "AZq86NHeVF5HoaGhoaGhoaEAAAABA2lXCoBpzbGAERITFBUWFxgESqQYTJjYpD_SifZjFVFEEXSwMctuB50qLCigPN28vI9Q"
    "ID6UZmUE7Im5nERL29pSqLXNICcb89TF0nAQ_R7gDEE4tA5bkf-Q8MuPBa3XzeH4BVdUBPr9MEpGeSHfmRmWmLuY-9YR5bgj"
    "3i1yI7Voe9iswt6K0CuIsW2WRo1TztM";
static const char *V_TOKEN_OLD_GEN =
    "AZq86NHeVF5HsrKysrKysrIAAAADAWlXCoBpzbGAISIjJCUmJygESqQYTJjYpD_SifZjFVFEEXSwMctuB50qLCigPN28vI9Q"
    "ID6UZmUE7Im5nERL29pSqLXNICcb89TF0nAQ_R7gDEweRXS5wP7MwJnhXLYIGRZh79faSIfAECcaZzp40pQkA9APjRPo3ZPG"
    "6T693inSGe3jfcmpCLnAq9B1v--5QDQ";
static const char *V_TOKEN_OLDER_PW =
    "AZq86NHeVF5HsrKysrKysrIAAAACAWlXCoBpzbGAMTIzNDU2NzgESqQYTJjYpD_SifZjFVFEEXSwMctuB50qLCigPN28vI9Q"
    "ID6UZmUE7Im5nERL29pSqLXNICcb89TF0nAQ_R7gDGXVtBPIA2g7yOGWqLqLrU-_hFV5xdmmuoozQ9lKHv1yPMFJpOAHgkUZ"
    "kV4zAARyQFFj8wGmy1x5jP711-9BWpQ";
static const char *V_TOKEN_WRONG_KID =
    "AbwvjUW-JMTusrKysrKysrIAAAAEAWlXCoBpzbGAAQIDBAUGBwgESqQYTJjYpD_SifZjFVFEEXSwMctuB50qLCigPN28vI9Q"
    "ID6UZmUE7Im5nERL29pSqLXNICcb89TF0nAQ_R7gDDxAhYJ_Rb9Cp_DM7uDg_E-OwNSKSQhimpqeKLqcSiCGNohxklsDuq9q"
    "J5VcfPrET-y0CQmDhkD3QuZ66uiAwbA";
static const char *V_DIR_PLAIN =
    "03a1a1a1a1a1a1a1a100000001030c41646d696e20287465737429ae19c8c356eeb3468bef40d6edeff29e9dd1ae1479"
    "17b0190c5184c8ee761f32b2b2b2b2b2b2b2b200000004010b5573657220287465737429dc6136d9d542e3ed91a71c94"
    "b7abe5a5526381c9f511f2cb9a5b42f701e7eb4ec3c3c3c3c3c3c3c30000000201125365636f6e642075736572202874"
    "65737429e332e2c060b17977af12df18d25778193a6f64931c4c38a99dc0e1060f54d67c01a0b1c2d3e4f5e680404407"
    "320fdb";
static const char *V_ROUTE_DEV =
    "3c84279a1f60";
static const char *V_ROUTE_TOKEN_SHA =
    "bb333c9375646ff364bb18382049293c56004cbef75c2920b217a849f604a217";
static const char *V_ROUTE_IN_BLE =
    "617468656e612d67772d726f7574652d76310a0c33633834323739613166363003626c65bb333c9375646ff364bb1838"
    "2049293c56004cbef75c2920b217a849f604a217";
static const char *V_ROUTE_IN_NONE =
    "617468656e612d67772d726f7574652d76310a0c33633834323739613166363000bb333c9375646ff364bb1838204929"
    "3c56004cbef75c2920b217a849f604a217";
static const char *V_USER0_ID =
    "a1a1a1a1a1a1a1a1";
static const char *V_USER0_VER =
    "ae19c8c356eeb3468bef40d6edeff29e9dd1ae147917b0190c5184c8ee761f32";
static const char *V_USER1_ID =
    "b2b2b2b2b2b2b2b2";
static const char *V_USER1_VER =
    "dc6136d9d542e3ed91a71c94b7abe5a5526381c9f511f2cb9a5b42f701e7eb4e";
static const char *V_USER2_ID =
    "c3c3c3c3c3c3c3c3";
static const char *V_USER2_VER =
    "e332e2c060b17977af12df18d25778193a6f64931c4c38a99dc0e1060f54d67c";
static const char *V_WRONG_VER =
    "b7f7c33421a52d691c7c95d5d69242f8ac786f1bae5672637e6eaf5d438123d6";

static const uint32_t V_TOKEN_IAT = 1767312000u;
static const uint32_t V_TOKEN_EXP = 1775088000u;

/* ---------------------------------------------------------------- helpers */

static size_t hex_to(const char *hex, uint8_t *out, size_t size)
{
    const size_t n = strlen(hex) / 2;
    TEST_ASSERT_TRUE(n <= size && strlen(hex) % 2 == 0);
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        TEST_ASSERT_EQUAL(1, sscanf(hex + 2 * i, "%2x", &v));
        out[i] = (uint8_t)v;
    }
    return n;
}

static um_token_t token_of(const char *b64)
{
    uint8_t raw[UM_TOKEN_LEN + 4];
    const size_t n = gw_b64url_decode(b64, strlen(b64), raw, sizeof(raw));
    TEST_ASSERT_EQUAL_size_t(UM_TOKEN_LEN, n);
    um_token_t t;
    TEST_ASSERT_TRUE(um_token_parse(raw, n, &t));
    return t;
}

static void bytes(const char *hex, uint8_t *out, size_t n)
{
    TEST_ASSERT_EQUAL_size_t(n, hex_to(hex, out, n));
}

/* The vector's users, reached through the store's own rules: admin a1 (gen 1), user b2 (gen 4, pw_gen 3), user c3
 * (gen 2, pw_gen 1). */
static void vector_store(gw_um_users_t *s)
{
    uint8_t id[UM_ID_LEN], v[UM_VERIFIER_LEN], other[UM_VERIFIER_LEN];
    bool changed = false;
    gw_um_users_init(s);
    bytes(V_USER0_ID, id, sizeof(id));
    bytes(V_USER0_VER, v, sizeof(v));
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_add(s, id, "Admin (test)", UM_ROLE_ADMIN, v));

    bytes(V_USER1_ID, id, sizeof(id));
    memset(other, 0x77, sizeof(other));
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_add(s, id, "User (test)", UM_ROLE_USER, other));
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_set_role(s, id, UM_ROLE_ADMIN, &changed)); /* gen 2, pw_gen 1 */
    TEST_ASSERT_TRUE(changed);
    bytes(V_USER1_VER, v, sizeof(v));
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_set_password(s, id, v));                   /* gen 3, pw_gen 3 */
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_set_role(s, id, UM_ROLE_USER, &changed));  /* gen 4, pw_gen 3 */

    bytes(V_USER2_ID, id, sizeof(id));
    bytes(V_USER2_VER, v, sizeof(v));
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_add(s, id, "Second user (test)", UM_ROLE_ADMIN, v));
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_set_role(s, id, UM_ROLE_USER, &changed));  /* gen 2, pw_gen 1 */
}

/* ---------------------------------------------------------------- users */

TEST_CASE("um store: gen and pw_gen follow the rules and give the vector's directory plaintext", "[gw]")
{
    gw_um_users_t s;
    vector_store(&s);
    TEST_ASSERT_EQUAL_UINT8(3, s.count);
    TEST_ASSERT_EQUAL_UINT32(1, s.u[0].gen);
    TEST_ASSERT_EQUAL_UINT32(4, s.u[1].gen);
    TEST_ASSERT_EQUAL_UINT32(3, s.u[1].pw_gen);
    TEST_ASSERT_EQUAL_UINT32(2, s.u[2].gen);
    TEST_ASSERT_EQUAL_UINT32(1, s.u[2].pw_gen);
    TEST_ASSERT_EQUAL_size_t(1, gw_um_admins(&s));

    um_dir_gw_t gw;
    bytes(V_GW_ID, gw.gw_id, sizeof(gw.gw_id));
    bytes(V_PKH, gw.pkh, sizeof(gw.pkh));
    um_dir_plain_t p;
    TEST_ASSERT_TRUE(gw_um_dir_plain(&s, &gw, 1, &p));
    uint8_t enc[UM_DIR_PLAIN_MAX], want[UM_DIR_PLAIN_MAX];
    const size_t n = um_dir_plain_encode(&p, enc, sizeof(enc));
    TEST_ASSERT_EQUAL_size_t(hex_to(V_DIR_PLAIN, want, sizeof(want)), n);
    TEST_ASSERT_EQUAL_MEMORY(want, enc, n);
    TEST_ASSERT_FALSE(gw_um_dir_plain(&s, NULL, 1, &p));
    TEST_ASSERT_FALSE(gw_um_dir_plain(&s, &gw, UM_GWS_MAX + 1, &p));
    gw_um_users_t empty;
    gw_um_users_init(&empty);
    TEST_ASSERT_FALSE(gw_um_dir_plain(&empty, NULL, 0, &p));
}

TEST_CASE("um store: password_taken, last_admin, full, not_found, bad names and roles", "[gw]")
{
    gw_um_users_t s;
    vector_store(&s);
    uint8_t id[UM_ID_LEN], v[UM_VERIFIER_LEN], a1[UM_ID_LEN], b2[UM_ID_LEN];
    bytes(V_USER0_ID, a1, sizeof(a1));
    bytes(V_USER1_ID, b2, sizeof(b2));
    bytes(V_USER1_VER, v, sizeof(v));

    memset(id, 0x99, sizeof(id));
    TEST_ASSERT_EQUAL_INT(GW_UM_TAKEN, gw_um_user_add(&s, id, "New", UM_ROLE_USER, v));
    TEST_ASSERT_EQUAL_INT(GW_UM_TAKEN, gw_um_user_set_password(&s, a1, v)); /* b2's password */
    TEST_ASSERT_EQUAL_UINT32(1, s.u[0].gen);                               /* nothing changed */
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_set_password(&s, b2, v));    /* its own again: signs out its phones */
    TEST_ASSERT_EQUAL_UINT32(5, s.u[1].gen);
    TEST_ASSERT_EQUAL_UINT32(5, s.u[1].pw_gen);
    TEST_ASSERT_EQUAL_INT(1, gw_um_verifier_find(&s, v));

    TEST_ASSERT_EQUAL_INT(GW_UM_LAST_ADMIN, gw_um_user_remove(&s, a1));
    bool changed = true;
    TEST_ASSERT_EQUAL_INT(GW_UM_LAST_ADMIN, gw_um_user_set_role(&s, a1, UM_ROLE_USER, &changed));
    TEST_ASSERT_FALSE(changed);
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_set_role(&s, a1, UM_ROLE_ADMIN, &changed)); /* same role */
    TEST_ASSERT_FALSE(changed);
    TEST_ASSERT_EQUAL_UINT32(1, s.u[0].gen);
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_set_role(&s, b2, UM_ROLE_ADMIN, &changed));
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_set_role(&s, a1, UM_ROLE_USER, &changed)); /* two admins: fine */
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_remove(&s, a1));
    TEST_ASSERT_EQUAL_UINT8(2, s.count);
    TEST_ASSERT_EQUAL_INT(-1, gw_um_user_find(&s, a1));
    TEST_ASSERT_EQUAL_INT(0, gw_um_user_find(&s, b2));
    TEST_ASSERT_EQUAL_INT(GW_UM_NOT_FOUND, gw_um_user_remove(&s, a1));
    TEST_ASSERT_EQUAL_INT(GW_UM_NOT_FOUND, gw_um_user_set_password(&s, a1, v));
    TEST_ASSERT_EQUAL_INT(GW_UM_NOT_FOUND, gw_um_user_rename(&s, a1, "x"));
    TEST_ASSERT_EQUAL_INT(GW_UM_INVALID, gw_um_user_set_role(&s, b2, 2, &changed));
    TEST_ASSERT_EQUAL_INT(GW_UM_INVALID, gw_um_user_add(&s, b2, "Same id", UM_ROLE_USER, id));
    TEST_ASSERT_EQUAL_INT(GW_UM_INVALID, gw_um_user_add(&s, id, "", UM_ROLE_USER, id));
    TEST_ASSERT_EQUAL_INT(GW_UM_INVALID, gw_um_user_add(&s, id, "Line\nbreak", UM_ROLE_USER, id));
    TEST_ASSERT_EQUAL_INT(GW_UM_INVALID, gw_um_user_add(&s, id, "123456789012345678901234567890123", UM_ROLE_USER, id));
    TEST_ASSERT_EQUAL_INT(GW_UM_INVALID, gw_um_user_add(&s, id, "Role", 0, id));

    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_rename(&s, b2, "B \xc3\xbc"));
    TEST_ASSERT_EQUAL_STRING("B \xc3\xbc", s.u[0].name);
    TEST_ASSERT_EQUAL_UINT32(6, s.u[0].gen); /* the role change above, not the rename */

    while (s.count < UM_USERS_MAX) {
        id[0] = (uint8_t)(0x40 + s.count);
        memset(v, 0x40 + s.count, sizeof(v));
        TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_add(&s, id, "More", UM_ROLE_USER, v));
    }
    id[0] = 0x3f;
    memset(v, 0x3f, sizeof(v));
    TEST_ASSERT_EQUAL_INT(GW_UM_FULL, gw_um_user_add(&s, id, "Ninth", UM_ROLE_USER, v));

    TEST_ASSERT_EQUAL_STRING("password_taken", gw_um_res_code(GW_UM_TAKEN));
    TEST_ASSERT_EQUAL_STRING("last_admin", gw_um_res_code(GW_UM_LAST_ADMIN));
    TEST_ASSERT_EQUAL_STRING("full", gw_um_res_code(GW_UM_FULL));
    TEST_ASSERT_EQUAL_STRING("not_found", gw_um_res_code(GW_UM_NOT_FOUND));
    TEST_ASSERT_EQUAL_STRING("bad_request", gw_um_res_code(GW_UM_INVALID));
    TEST_ASSERT_NULL(gw_um_res_code(GW_UM_OK));
}

TEST_CASE("um store: passwords are 1 to 128 bytes", "[gw]")
{
    char pw[GW_UM_PW_MAX + 2];
    memset(pw, 'x', sizeof(pw));
    pw[GW_UM_PW_MAX] = '\0';
    TEST_ASSERT_TRUE(gw_um_password_ok(pw));
    pw[GW_UM_PW_MAX] = 'x';
    pw[GW_UM_PW_MAX + 1] = '\0';
    TEST_ASSERT_FALSE(gw_um_password_ok(pw));
    TEST_ASSERT_TRUE(gw_um_password_ok("a"));
    TEST_ASSERT_FALSE(gw_um_password_ok(""));
    TEST_ASSERT_FALSE(gw_um_password_ok(NULL));
}

TEST_CASE("um store: users blob round trip and rejects", "[gw]")
{
    gw_um_users_t s, back;
    vector_store(&s);
    static uint8_t buf[GW_UM_USERS_BLOB_MAX];
    const size_t len = gw_um_users_encode(&s, buf, sizeof(buf));
    TEST_ASSERT_TRUE(len > 2);
    TEST_ASSERT_TRUE(gw_um_users_decode(&back, buf, len));
    TEST_ASSERT_EQUAL_UINT8(s.count, back.count);
    for (size_t i = 0; i < s.count; i++) {
        TEST_ASSERT_EQUAL_MEMORY(s.u[i].id, back.u[i].id, UM_ID_LEN);
        TEST_ASSERT_EQUAL_UINT32(s.u[i].gen, back.u[i].gen);
        TEST_ASSERT_EQUAL_UINT32(s.u[i].pw_gen, back.u[i].pw_gen);
        TEST_ASSERT_EQUAL_UINT8(s.u[i].role, back.u[i].role);
        TEST_ASSERT_EQUAL_STRING(s.u[i].name, back.u[i].name);
        TEST_ASSERT_EQUAL_MEMORY(s.u[i].verifier, back.u[i].verifier, UM_VERIFIER_LEN);
    }
    TEST_ASSERT_EQUAL_size_t(0, gw_um_users_encode(&s, buf, len - 1));
    TEST_ASSERT_EQUAL_size_t(len, gw_um_users_encode(&s, buf, sizeof(buf)));
    TEST_ASSERT_FALSE(gw_um_users_decode(&back, buf, len - 1));
    TEST_ASSERT_EQUAL_UINT8(0, back.count);
    buf[len] = 0;
    TEST_ASSERT_FALSE(gw_um_users_decode(&back, buf, len + 1));
    buf[0] = 2;
    TEST_ASSERT_FALSE(gw_um_users_decode(&back, buf, len));
    buf[0] = 1;
    const size_t rec1 = 2 + UM_ID_LEN + 4 + 4 + 1 + 1 + strlen(s.u[0].name) + UM_VERIFIER_LEN;
    memcpy(buf + rec1, buf + 2, UM_ID_LEN); /* the second user with the first one's id */
    TEST_ASSERT_FALSE(gw_um_users_decode(&back, buf, len));
    TEST_ASSERT_EQUAL_size_t(len, gw_um_users_encode(&s, buf, sizeof(buf)));
    buf[2 + UM_ID_LEN + 8] = 2; /* role 2 */
    TEST_ASSERT_FALSE(gw_um_users_decode(&back, buf, len));
    TEST_ASSERT_EQUAL_size_t(len, gw_um_users_encode(&s, buf, sizeof(buf)));
    memset(buf + 2 + UM_ID_LEN + 4, 0xff, 4); /* pw_gen above gen */
    TEST_ASSERT_FALSE(gw_um_users_decode(&back, buf, len));
    const uint8_t none[2] = { 1, 0 };
    TEST_ASSERT_TRUE(gw_um_users_decode(&back, none, sizeof(none)));
    TEST_ASSERT_EQUAL_UINT8(0, back.count);
}

/* ---------------------------------------------------------------- devices */

TEST_CASE("um devices: add, replace by dev, 16 at most, blob round trip", "[gw]")
{
    gw_um_devs_t d, back;
    gw_um_devs_init(&d);
    uint8_t pk[UM_PK_LEN];
    bytes(V_PK_D, pk, sizeof(pk));
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_dev_add(&d, "3c84279a1f60", "Light A", pk));
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_dev_add(&d, "3c84279a1f60", "Table", pk));
    TEST_ASSERT_EQUAL_UINT8(1, d.count);
    TEST_ASSERT_EQUAL_STRING("Table", d.d[0].name);
    uint8_t bad_pk[UM_PK_LEN];
    memcpy(bad_pk, pk, sizeof(bad_pk));
    bad_pk[0] = 2;
    TEST_ASSERT_EQUAL_INT(GW_UM_INVALID, gw_um_dev_add(&d, "x", "y", bad_pk));
    TEST_ASSERT_EQUAL_INT(GW_UM_INVALID, gw_um_dev_add(&d, "", "y", pk));
    TEST_ASSERT_EQUAL_INT(GW_UM_INVALID, gw_um_dev_add(&d, "x", "", pk));
    TEST_ASSERT_EQUAL_INT(GW_UM_INVALID, gw_um_dev_add(&d, "123456789012345678901234567890123", "y", pk));
    char dev[8];
    for (int i = 1; i < GW_UM_DEVS_MAX; i++) {
        snprintf(dev, sizeof(dev), "dev%d", i);
        TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_dev_add(&d, dev, "Light", pk));
    }
    TEST_ASSERT_EQUAL_INT(GW_UM_FULL, gw_um_dev_add(&d, "dev99", "Light", pk));
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_dev_add(&d, "dev3", "Renamed", pk)); /* replacing works when full */

    static uint8_t buf[GW_UM_DEVS_BLOB_MAX];
    const size_t len = gw_um_devs_encode(&d, buf, sizeof(buf));
    TEST_ASSERT_TRUE(len > 2);
    TEST_ASSERT_TRUE(gw_um_devs_decode(&back, buf, len));
    TEST_ASSERT_EQUAL_UINT8(GW_UM_DEVS_MAX, back.count);
    TEST_ASSERT_EQUAL_STRING("Renamed", back.d[3].name);
    TEST_ASSERT_EQUAL_MEMORY(pk, back.d[15].pk, UM_PK_LEN);
    TEST_ASSERT_FALSE(gw_um_devs_decode(&back, buf, len - 1));
    TEST_ASSERT_EQUAL_UINT8(0, back.count);
    /* the same dev twice */
    gw_um_devs_t two;
    gw_um_devs_init(&two);
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_dev_add(&two, "aa", "One", pk));
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_dev_add(&two, "bb", "Two", pk));
    const size_t l2 = gw_um_devs_encode(&two, buf, sizeof(buf));
    buf[2 + 1 + 2 + 1 + 3 + UM_PK_LEN + 1] = 'a';
    buf[2 + 1 + 2 + 1 + 3 + UM_PK_LEN + 2] = 'a';
    TEST_ASSERT_FALSE(gw_um_devs_decode(&back, buf, l2));
}

/* ---------------------------------------------------------------- tokens */

TEST_CASE("um tokens: the authority fills the vector's token body and checks gen, pw_gen, role and expiry", "[gw]")
{
    gw_um_users_t s;
    vector_store(&s);
    uint8_t kid[UM_KID_LEN], jti[UM_JTI_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8 }, pk[UM_PK_LEN];
    bytes(V_KID, kid, sizeof(kid));
    bytes(V_PK_PHONE, pk, sizeof(pk));

    um_token_t t;
    TEST_ASSERT_TRUE(gw_um_token_fill(&s, 1, kid, V_TOKEN_IAT, jti, pk, &t));
    TEST_ASSERT_EQUAL_UINT32(V_TOKEN_EXP, t.exp);
    uint8_t body[UM_TOKEN_BODY_LEN], raw[UM_TOKEN_LEN + 4];
    TEST_ASSERT_EQUAL_size_t(UM_TOKEN_BODY_LEN, um_token_body(&t, body, sizeof(body)));
    TEST_ASSERT_EQUAL_size_t(UM_TOKEN_LEN, gw_b64url_decode(V_TOKEN, strlen(V_TOKEN), raw, sizeof(raw)));
    TEST_ASSERT_EQUAL_MEMORY(raw, body, UM_TOKEN_BODY_LEN);
    TEST_ASSERT_FALSE(gw_um_token_fill(&s, 3, kid, V_TOKEN_IAT, jti, pk, &t));
    TEST_ASSERT_FALSE(gw_um_token_fill(&s, 1, kid, UINT32_MAX - 10, jti, pk, &t));

    const uint32_t now = V_TOKEN_IAT + 100;
    int idx = 9;
    um_token_t user = token_of(V_TOKEN);
    TEST_ASSERT_EQUAL_INT(GW_TOK_OK, gw_um_token_check(&s, &user, kid, now, GW_TOK_USE, &idx));
    TEST_ASSERT_EQUAL_INT(1, idx);
    TEST_ASSERT_EQUAL_INT(GW_TOK_OK, gw_um_token_check(&s, &user, kid, now, GW_TOK_RENEW, &idx));
    TEST_ASSERT_EQUAL_INT(GW_TOK_FORBIDDEN, gw_um_token_check(&s, &user, kid, now, GW_TOK_ADMIN, &idx));
    TEST_ASSERT_EQUAL_INT(-1, idx);
    TEST_ASSERT_EQUAL_INT(GW_TOK_EXPIRED, gw_um_token_check(&s, &user, kid, V_TOKEN_EXP, GW_TOK_USE, &idx));
    TEST_ASSERT_EQUAL_INT(GW_TOK_OK, gw_um_token_check(&s, &user, kid, V_TOKEN_EXP - 1, GW_TOK_USE, &idx));
    TEST_ASSERT_EQUAL_INT(GW_TOK_EXPIRED, gw_um_token_check(&s, &user, kid, V_TOKEN_EXP, GW_TOK_ADMIN, &idx));
    /* renew takes an expired token of a current user, at any age (revocation is by gen) */
    TEST_ASSERT_EQUAL_INT(GW_TOK_OK, gw_um_token_check(&s, &user, kid, V_TOKEN_EXP, GW_TOK_RENEW, &idx));
    TEST_ASSERT_EQUAL_INT(1, idx);
    TEST_ASSERT_EQUAL_INT(GW_TOK_OK, gw_um_token_check(&s, &user, kid, V_TOKEN_EXP + 3u * 365u * 86400u, GW_TOK_RENEW, &idx));

    um_token_t admin = token_of(V_TOKEN_ADMIN);
    TEST_ASSERT_EQUAL_INT(GW_TOK_OK, gw_um_token_check(&s, &admin, kid, now, GW_TOK_ADMIN, &idx));
    TEST_ASSERT_EQUAL_INT(0, idx);

    /* a role change: the old token is refused, renew still works (pw_gen 3) */
    um_token_t old = token_of(V_TOKEN_OLD_GEN);
    TEST_ASSERT_EQUAL_INT(GW_TOK_OLD, gw_um_token_check(&s, &old, kid, now, GW_TOK_USE, &idx));
    TEST_ASSERT_EQUAL_INT(GW_TOK_OK, gw_um_token_check(&s, &old, kid, now, GW_TOK_RENEW, &idx));
    /* older than the last password change: renew is refused too */
    um_token_t older = token_of(V_TOKEN_OLDER_PW);
    TEST_ASSERT_EQUAL_INT(GW_TOK_OLD, gw_um_token_check(&s, &older, kid, now, GW_TOK_USE, &idx));
    TEST_ASSERT_EQUAL_INT(GW_TOK_OLD, gw_um_token_check(&s, &older, kid, now, GW_TOK_RENEW, &idx));
    TEST_ASSERT_EQUAL_INT(GW_TOK_OLD, gw_um_token_check(&s, &older, kid, V_TOKEN_EXP + 86400u, GW_TOK_RENEW, &idx));

    um_token_t wrong = token_of(V_TOKEN_WRONG_KID);
    TEST_ASSERT_EQUAL_INT(GW_TOK_BAD, gw_um_token_check(&s, &wrong, kid, now, GW_TOK_USE, &idx));

    /* an admin's role is the store's: after a demotion its old admin token is refused (gen), not used as admin */
    uint8_t b2[UM_ID_LEN];
    bytes(V_USER1_ID, b2, sizeof(b2));
    bool changed = false;
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_set_role(&s, b2, UM_ROLE_ADMIN, &changed));
    TEST_ASSERT_EQUAL_INT(GW_TOK_OLD, gw_um_token_check(&s, &user, kid, now, GW_TOK_ADMIN, &idx));
    TEST_ASSERT_EQUAL_INT(GW_UM_OK, gw_um_user_remove(&s, b2));
    TEST_ASSERT_EQUAL_INT(GW_TOK_NO_USER, gw_um_token_check(&s, &user, kid, now, GW_TOK_RENEW, &idx));
    TEST_ASSERT_EQUAL_INT(GW_TOK_NO_USER, gw_um_token_check(&s, &user, kid, V_TOKEN_EXP + 86400u, GW_TOK_RENEW, &idx));

    TEST_ASSERT_EQUAL_STRING("bad_token", gw_tok_code(GW_TOK_BAD));
    TEST_ASSERT_EQUAL_STRING("expired", gw_tok_code(GW_TOK_EXPIRED));
    TEST_ASSERT_EQUAL_STRING("auth_required", gw_tok_code(GW_TOK_NO_USER));
    TEST_ASSERT_EQUAL_STRING("auth_required", gw_tok_code(GW_TOK_OLD));
    TEST_ASSERT_EQUAL_STRING("forbidden", gw_tok_code(GW_TOK_FORBIDDEN));
    TEST_ASSERT_NULL(gw_tok_code(GW_TOK_OK));
}

TEST_CASE("um nonce: used once, valid 60 s, a new one replaces it", "[gw]")
{
    gw_um_nonce_t n;
    memset(&n, 0, sizeof(n));
    uint8_t a[UM_NONCE_LEN], b[UM_NONCE_LEN], out[UM_NONCE_LEN];
    memset(a, 0xaa, sizeof(a));
    memset(b, 0xbb, sizeof(b));
    TEST_ASSERT_FALSE(gw_um_nonce_take(&n, 0, out));
    gw_um_nonce_set(&n, a, 1000);
    TEST_ASSERT_TRUE(gw_um_nonce_take(&n, 1000 + GW_UM_NONCE_MS - 1, out));
    TEST_ASSERT_EQUAL_MEMORY(a, out, UM_NONCE_LEN);
    TEST_ASSERT_FALSE(gw_um_nonce_take(&n, 1001, out)); /* used */
    gw_um_nonce_set(&n, a, 1000);
    gw_um_nonce_set(&n, b, 2000);
    TEST_ASSERT_TRUE(gw_um_nonce_take(&n, 2000, out));
    TEST_ASSERT_EQUAL_MEMORY(b, out, UM_NONCE_LEN);
    gw_um_nonce_set(&n, a, 1000);
    TEST_ASSERT_FALSE(gw_um_nonce_take(&n, 1000 + GW_UM_NONCE_MS, out)); /* too old, and used up */
    TEST_ASSERT_FALSE(gw_um_nonce_take(&n, 1000, out));
    gw_um_nonce_set(&n, a, 5000);
    TEST_ASSERT_FALSE(gw_um_nonce_take(&n, 4999, out)); /* the clock never runs back */
}

TEST_CASE("um sign-in: only with the phone's own connection at -75 dBm or better (known)", "[gw]")
{
    TEST_ASSERT_TRUE(gw_um_near(true, GW_MIN_RSSI));
    TEST_ASSERT_TRUE(gw_um_near(true, -40));
    TEST_ASSERT_FALSE(gw_um_near(true, GW_MIN_RSSI - 1));
    TEST_ASSERT_FALSE(gw_um_near(false, -40)); /* unknown counts as too far */
}

/* ---------------------------------------------------------------- route choice, route MAC */

TEST_CASE("route: Wi-Fi first, the relay as fallback only without via and only for a heard light; its address", "[gw]")
{
    gw_via_t v = GW_VIA_BLE;
    TEST_ASSERT_TRUE(gw_via_parse(NULL, &v));
    TEST_ASSERT_EQUAL_INT(GW_VIA_ANY, v);
    TEST_ASSERT_TRUE(gw_via_parse("lan", &v));
    TEST_ASSERT_EQUAL_INT(GW_VIA_LAN, v);
    TEST_ASSERT_TRUE(gw_via_parse("ble", &v));
    TEST_ASSERT_EQUAL_INT(GW_VIA_BLE, v);
    TEST_ASSERT_FALSE(gw_via_parse("", &v));
    TEST_ASSERT_FALSE(gw_via_parse("BLE", &v));
    TEST_ASSERT_FALSE(gw_via_parse("wifi", &v));

    TEST_ASSERT_EQUAL_INT(GW_ROUTE_LAN, gw_route_first(GW_VIA_ANY, false));
    TEST_ASSERT_EQUAL_INT(GW_ROUTE_LAN, gw_route_first(GW_VIA_ANY, true));
    TEST_ASSERT_EQUAL_INT(GW_ROUTE_LAN, gw_route_first(GW_VIA_LAN, true));
    TEST_ASSERT_EQUAL_INT(GW_ROUTE_BLE, gw_route_first(GW_VIA_BLE, true));
    TEST_ASSERT_EQUAL_INT(GW_ROUTE_FAIL, gw_route_first(GW_VIA_BLE, false));

    const char *fallback[] = { "no_wifi", "not_found", "light_old", "unreachable" };
    for (size_t i = 0; i < 4; i++) {
        TEST_ASSERT_EQUAL_INT(GW_ROUTE_BLE, gw_route_after_lan(GW_VIA_ANY, fallback[i], true));
        TEST_ASSERT_EQUAL_INT(GW_ROUTE_FAIL, gw_route_after_lan(GW_VIA_ANY, fallback[i], false));
        TEST_ASSERT_EQUAL_INT(GW_ROUTE_FAIL, gw_route_after_lan(GW_VIA_LAN, fallback[i], true));
    }
    TEST_ASSERT_EQUAL_INT(GW_ROUTE_FAIL, gw_route_after_lan(GW_VIA_ANY, "busy", true));
    TEST_ASSERT_EQUAL_INT(GW_ROUTE_FAIL, gw_route_after_lan(GW_VIA_ANY, NULL, true));

    gw_lan_t lan;
    gw_lan_init(&lan);
    const uint8_t addr[6] = { 0x3c, 0x84, 0x27, 0x9a, 0x1f, 0x62 };
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_light_ble(&lan, 1000, addr, -70));
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_light_mdns(&lan, 1, 1000, "wifi-only", 9, "W", 1, true, NULL, 0));
    int8_t rssi = 0;
    TEST_ASSERT_TRUE(gw_lan_near(&lan, "3c84279a1f60", 1000 + GW_LAN_NEAR_EXPIRE_MS, &rssi));
    TEST_ASSERT_EQUAL_INT8(-70, rssi);
    TEST_ASSERT_FALSE(gw_lan_near(&lan, "3c84279a1f60", 1001 + GW_LAN_NEAR_EXPIRE_MS, &rssi));
    TEST_ASSERT_FALSE(gw_lan_near(&lan, "wifi-only", 1000, &rssi));
    TEST_ASSERT_FALSE(gw_lan_near(&lan, "unknown", 1000, &rssi));
    TEST_ASSERT_FALSE(gw_lan_near(NULL, "3c84279a1f60", 1000, &rssi));

    /* the relay connects to the light's public address: the id's last byte + 2, no carry (gw_lan_dev_from_ble back) */
    uint8_t got[6] = { 0 };
    TEST_ASSERT_TRUE(gw_ble_addr_from_dev("3c84279a1f60", got));
    TEST_ASSERT_EQUAL_MEMORY(addr, got, 6);
    const uint8_t wrap[6] = { 0x3c, 0x84, 0x27, 0x9a, 0x1f, 0x01 };
    TEST_ASSERT_TRUE(gw_ble_addr_from_dev("3C84279A1FFF", got));
    TEST_ASSERT_EQUAL_MEMORY(wrap, got, 6);
    char back[13];
    gw_lan_dev_from_ble(got, back);
    TEST_ASSERT_EQUAL_STRING("3c84279a1fff", back);
    TEST_ASSERT_FALSE(gw_ble_addr_from_dev("3c84279a1f6", got));
    TEST_ASSERT_FALSE(gw_ble_addr_from_dev("3c84279a1f600", got));
    TEST_ASSERT_FALSE(gw_ble_addr_from_dev("3c84279a1f6g", got));
    TEST_ASSERT_FALSE(gw_ble_addr_from_dev("wifi-only", got));
    TEST_ASSERT_FALSE(gw_ble_addr_from_dev(NULL, got));
}

TEST_CASE("route MAC input names dev, via and the token (vector)", "[gw]")
{
    uint8_t h[UM_HASH_LEN], in[UM_ROUTE_INPUT_MAX], want[UM_ROUTE_INPUT_MAX];
    bytes(V_ROUTE_TOKEN_SHA, h, sizeof(h));
    size_t n = um_route_mac_input(V_ROUTE_DEV, strlen(V_ROUTE_DEV), gw_via_name(GW_VIA_BLE), h, in, sizeof(in));
    TEST_ASSERT_EQUAL_size_t(hex_to(V_ROUTE_IN_BLE, want, sizeof(want)), n);
    TEST_ASSERT_EQUAL_MEMORY(want, in, n);
    n = um_route_mac_input(V_ROUTE_DEV, strlen(V_ROUTE_DEV), gw_via_name(GW_VIA_ANY), h, in, sizeof(in));
    TEST_ASSERT_EQUAL_size_t(hex_to(V_ROUTE_IN_NONE, want, sizeof(want)), n);
    TEST_ASSERT_EQUAL_MEMORY(want, in, n);
    TEST_ASSERT_EQUAL_STRING("lan", gw_via_name(GW_VIA_LAN));
}

/* ---------------------------------------------------------------- pairing gate */

TEST_CASE("pairing gate: only the op is read; unreadable is dropped without admin auth; admin route and -75 dBm on a relay", "[gw]")
{
    const int min = GW_RELAY_PAIR_MIN_RSSI;
    TEST_ASSERT_EQUAL_INT(-75, min);
    TEST_ASSERT_TRUE(gw_op_is_pairing("pair.start"));
    TEST_ASSERT_TRUE(gw_op_is_pairing("pair.confirm"));
    TEST_ASSERT_TRUE(gw_op_is_pairing("pair.anything"));
    TEST_ASSERT_FALSE(gw_op_is_pairing("pair"));
    TEST_ASSERT_FALSE(gw_op_is_pairing("Pair.start"));
    TEST_ASSERT_FALSE(gw_op_is_pairing("hello"));
    TEST_ASSERT_FALSE(gw_op_is_pairing("session.token"));
    TEST_ASSERT_FALSE(gw_op_is_pairing(NULL));

    /* the Wi-Fi route is never gated (the light answers ble_only there) */
    TEST_ASSERT_EQUAL_INT(GW_PAIR_FORWARD, gw_pair_gate(false, true, "pair.start", false, false, 0, min));
    /* not a pairing step: forwarded, whoever asks */
    TEST_ASSERT_EQUAL_INT(GW_PAIR_FORWARD, gw_pair_gate(true, true, "hello", false, false, 0, min));
    TEST_ASSERT_EQUAL_INT(GW_PAIR_FORWARD, gw_pair_gate(true, true, NULL, false, false, 0, min));
    /* a message the gateway cannot read: dropped on a relay without admin auth, forwarded on an admin route */
    TEST_ASSERT_EQUAL_INT(GW_PAIR_DROP, gw_pair_gate(true, false, "pair.start", false, false, 0, min));
    TEST_ASSERT_EQUAL_INT(GW_PAIR_DROP, gw_pair_gate(true, false, NULL, false, true, -30, min));
    TEST_ASSERT_EQUAL_INT(GW_PAIR_FORWARD, gw_pair_gate(true, false, NULL, true, false, 0, min));
    TEST_ASSERT_EQUAL_INT(GW_PAIR_FORWARD, gw_pair_gate(false, false, NULL, false, false, 0, min)); /* Wi-Fi route */
    /* pairing on a relay */
    TEST_ASSERT_EQUAL_INT(GW_PAIR_FORBIDDEN, gw_pair_gate(true, true, "pair.start", false, true, -40, min));
    TEST_ASSERT_EQUAL_INT(GW_PAIR_FORBIDDEN, gw_pair_gate(true, true, "pair.cancel", false, false, 0, min));
    TEST_ASSERT_EQUAL_INT(GW_PAIR_TOO_FAR, gw_pair_gate(true, true, "pair.start", true, false, 0, min));
    TEST_ASSERT_EQUAL_INT(GW_PAIR_TOO_FAR, gw_pair_gate(true, true, "pair.nonce", true, true, -76, min));
    TEST_ASSERT_EQUAL_INT(GW_PAIR_FORWARD, gw_pair_gate(true, true, "pair.nonce", true, true, -75, min));
    TEST_ASSERT_EQUAL_INT(GW_PAIR_FORWARD, gw_pair_gate(true, true, "pair.confirm", true, true, -30, min));
    TEST_ASSERT_EQUAL_INT(GW_PAIR_FORWARD, gw_pair_gate(true, true, "pair.start", true, true, -90, -100));

    TEST_ASSERT_EQUAL_STRING("pair_forbidden", gw_pair_gate_code(GW_PAIR_FORBIDDEN));
    TEST_ASSERT_EQUAL_STRING("too_far", gw_pair_gate_code(GW_PAIR_TOO_FAR));
    TEST_ASSERT_NULL(gw_pair_gate_code(GW_PAIR_FORWARD));
    TEST_ASSERT_NULL(gw_pair_gate_code(GW_PAIR_DROP)); /* no reply: the message has no id the gateway could read */
}

/* ---------------------------------------------------------------- push records */

TEST_CASE("push: confirmed and refused seqs stop pushes until a newer directory; failures retry", "[gw]")
{
    gw_push_t p;
    gw_push_init(&p);
    TEST_ASSERT_TRUE(gw_push_due(&p, "a", 5, false));
    TEST_ASSERT_FALSE(gw_push_due(&p, "a", 5, true)); /* a route to it is open */
    TEST_ASSERT_FALSE(gw_push_due(&p, "a", 0, false)); /* no directory */

    gw_push_note(&p, "a", 5, GW_PUSH_FAILED, 0, 100);
    TEST_ASSERT_TRUE(gw_push_due(&p, "a", 5, false));
    gw_push_note(&p, "a", 5, GW_PUSH_OK, 4, 200); /* answered a lower seq: not confirmed */
    TEST_ASSERT_TRUE(gw_push_due(&p, "a", 5, false));
    gw_push_note(&p, "a", 5, GW_PUSH_OK, 5, 300);
    TEST_ASSERT_FALSE(gw_push_due(&p, "a", 5, false));
    TEST_ASSERT_TRUE(gw_push_due(&p, "a", 6, false));
    gw_push_note(&p, "a", 6, GW_PUSH_OK, 7, 400); /* the light already had a newer one */
    TEST_ASSERT_FALSE(gw_push_due(&p, "a", 7, false));

    TEST_ASSERT_EQUAL_INT(GW_PUSH_REFUSED, gw_push_classify(false, "not_trusted"));
    TEST_ASSERT_EQUAL_INT(GW_PUSH_REFUSED, gw_push_classify(false, "wrong_um"));
    TEST_ASSERT_EQUAL_INT(GW_PUSH_REFUSED, gw_push_classify(false, "not_joined"));
    TEST_ASSERT_EQUAL_INT(GW_PUSH_REFUSED, gw_push_classify(false, "unknown_op"));
    TEST_ASSERT_EQUAL_INT(GW_PUSH_FAILED, gw_push_classify(false, "bad_signature"));
    TEST_ASSERT_EQUAL_INT(GW_PUSH_FAILED, gw_push_classify(false, "busy"));
    TEST_ASSERT_EQUAL_INT(GW_PUSH_FAILED, gw_push_classify(false, NULL));
    TEST_ASSERT_EQUAL_INT(GW_PUSH_OK, gw_push_classify(true, NULL));

    gw_push_note(&p, "b", 5, GW_PUSH_REFUSED, 0, 500);
    TEST_ASSERT_FALSE(gw_push_due(&p, "b", 5, false));
    TEST_ASSERT_TRUE(gw_push_due(&p, "b", 6, false));

    /* 16 records at most: the least recently used goes */
    char dev[8];
    for (int i = 0; i < GW_PUSH_MAX; i++) {
        snprintf(dev, sizeof(dev), "l%d", i);
        gw_push_note(&p, dev, 5, GW_PUSH_OK, 5, 1000 + i);
    }
    TEST_ASSERT_EQUAL_size_t(GW_PUSH_MAX, p.n);
    TEST_ASSERT_TRUE(gw_push_due(&p, "a", 7, false)); /* "a" (used at 400) was dropped first */
    TEST_ASSERT_TRUE(gw_push_due(&p, "b", 5, false)); /* then "b" (500) */
    TEST_ASSERT_FALSE(gw_push_due(&p, "l15", 5, false));
    gw_push_note(&p, "", 5, GW_PUSH_OK, 5, 9999); /* an invalid id is not noted */
    TEST_ASSERT_TRUE(gw_push_due(&p, "l0", 6, false));
}
