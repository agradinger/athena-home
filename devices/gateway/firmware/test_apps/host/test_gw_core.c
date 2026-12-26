/* Host tests of the pure gateway parts (components/gw_core). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "gw_core.h"
#include "unity.h"

#define MIN_MS (60LL * 1000)

TEST_CASE("gate: no Wi-Fi saved is open at any time, a saved one only 10 min after a power-on", "[gw]")
{
    TEST_ASSERT_TRUE(gw_setup_open(false, false, 100 * MIN_MS));
    TEST_ASSERT_TRUE(gw_setup_open(true, true, 0));
    TEST_ASSERT_TRUE(gw_setup_open(true, true, 10 * MIN_MS - 1));
    TEST_ASSERT_FALSE(gw_setup_open(true, true, 10 * MIN_MS));
    TEST_ASSERT_FALSE(gw_setup_open(true, false, 1000)); /* software reset, crash, watchdog: no window */
    TEST_ASSERT_FALSE(gw_setup_open(true, true, -1));
}

TEST_CASE("gate: minutes left round up and end at 0", "[gw]")
{
    TEST_ASSERT_EQUAL_INT(10, gw_setup_minutes_left(true, 0));
    TEST_ASSERT_EQUAL_INT(10, gw_setup_minutes_left(true, 1));
    TEST_ASSERT_EQUAL_INT(9, gw_setup_minutes_left(true, MIN_MS));
    TEST_ASSERT_EQUAL_INT(1, gw_setup_minutes_left(true, 10 * MIN_MS - 1));
    TEST_ASSERT_EQUAL_INT(0, gw_setup_minutes_left(true, 10 * MIN_MS));
    TEST_ASSERT_EQUAL_INT(0, gw_setup_minutes_left(false, 0));
}

TEST_CASE("gate: locked before too_far, RSSI -75 is near, unknown is too far", "[gw]")
{
    TEST_ASSERT_EQUAL_INT(GW_GATE_LOCKED, gw_gate(true, false, 0, true, -40));
    TEST_ASSERT_EQUAL_INT(GW_GATE_LOCKED, gw_gate(true, true, 10 * MIN_MS, false, 0));
    TEST_ASSERT_EQUAL_INT(GW_GATE_OK, gw_gate(true, true, 0, true, -75));
    TEST_ASSERT_EQUAL_INT(GW_GATE_TOO_FAR, gw_gate(true, true, 0, true, -76));
    TEST_ASSERT_EQUAL_INT(GW_GATE_TOO_FAR, gw_gate(false, false, 0, false, 0));
    TEST_ASSERT_EQUAL_INT(GW_GATE_OK, gw_gate(false, false, 99 * MIN_MS, true, -60));
}

TEST_CASE("text: UTF-8 without control characters, length in bytes", "[gw]")
{
    TEST_ASSERT_TRUE(gw_text_valid("Home", 32));
    TEST_ASSERT_TRUE(gw_text_valid("Wohnzimmer \xC3\xBC", 32));
    TEST_ASSERT_FALSE(gw_text_valid("", 32));
    TEST_ASSERT_FALSE(gw_text_valid("bad\xFC", 32));      /* Latin-1 */
    TEST_ASSERT_FALSE(gw_text_valid("a\nb", 32));
    TEST_ASSERT_FALSE(gw_text_valid("\xC0\x80", 32));     /* overlong */
    TEST_ASSERT_FALSE(gw_text_valid("\xED\xA0\x80", 32)); /* surrogate */
    TEST_ASSERT_FALSE(gw_text_valid("123456789", 8));
    TEST_ASSERT_FALSE(gw_text_valid(NULL, 8));
}

TEST_CASE("password: none, 8 to 63 characters, or 64 hex digits", "[gw]")
{
    char hex[65];
    memset(hex, 'a', 64);
    hex[64] = '\0';
    TEST_ASSERT_TRUE(gw_password_ok(""));
    TEST_ASSERT_TRUE(gw_password_ok("12345678"));
    TEST_ASSERT_FALSE(gw_password_ok("1234567"));
    TEST_ASSERT_TRUE(gw_password_ok(hex));
    hex[10] = 'x';
    TEST_ASSERT_FALSE(gw_password_ok(hex));
    TEST_ASSERT_FALSE(gw_password_ok(NULL));
}

TEST_CASE("base64url: round trip of every length, rejects bad input", "[gw]")
{
    uint8_t in[70];
    for (size_t i = 0; i < sizeof(in); i++) {
        in[i] = (uint8_t)(i * 37 + 11);
    }
    for (size_t len = 0; len <= sizeof(in); len++) {
        char enc[100];
        uint8_t dec[70];
        gw_b64url_encode(in, len, enc);
        TEST_ASSERT_EQUAL_size_t(gw_b64url_len(len), strlen(enc));
        TEST_ASSERT_EQUAL_size_t(len, gw_b64url_decode(enc, strlen(enc), dec, sizeof(dec)));
        if (len > 0) {
            TEST_ASSERT_EQUAL_MEMORY(in, dec, len);
        }
    }
    uint8_t out[8];
    TEST_ASSERT_EQUAL_size_t(3, gw_b64url_decode("-_-_", 4, out, sizeof(out)));
    TEST_ASSERT_EQUAL_HEX8(0xfb, out[0]);
    TEST_ASSERT_EQUAL_size_t(SIZE_MAX, gw_b64url_decode("ab+/", 4, out, sizeof(out))); /* not the url alphabet */
    TEST_ASSERT_EQUAL_size_t(SIZE_MAX, gw_b64url_decode("abc=", 4, out, sizeof(out))); /* padding */
    TEST_ASSERT_EQUAL_size_t(SIZE_MAX, gw_b64url_decode("a", 1, out, sizeof(out)));    /* bad length */
    TEST_ASSERT_EQUAL_size_t(SIZE_MAX, gw_b64url_decode("AB", 2, out, sizeof(out)));   /* trailing bits */
    TEST_ASSERT_EQUAL_size_t(SIZE_MAX, gw_b64url_decode("AAAAAAAAAAAA", 12, out, 8)); /* too long */
    TEST_ASSERT_EQUAL_size_t(1, gw_b64url_decode("AA", 2, out, sizeof(out)));
}

TEST_CASE("scan: hidden and invalid names out, each SSID once at its strongest, strongest first", "[gw]")
{
    gw_ap_t aps[6];
    memset(aps, 0, sizeof(aps));
    const struct {
        const char *ssid;
        int8_t rssi;
    } in[6] = { { "Home", -70 }, { "", -30 }, { "Office", -50 }, { "Home", -40 }, { "bad\xFC", -20 }, { "Cafe", -90 } };
    for (int i = 0; i < 6; i++) {
        strcpy(aps[i].ssid, in[i].ssid);
        aps[i].rssi = in[i].rssi;
        aps[i].secure = i != 5;
    }
    const size_t n = gw_scan_prepare(aps, 6);
    TEST_ASSERT_EQUAL_size_t(3, n);
    TEST_ASSERT_EQUAL_STRING("Home", aps[0].ssid);
    TEST_ASSERT_EQUAL_INT(-40, aps[0].rssi);
    TEST_ASSERT_EQUAL_STRING("Office", aps[1].ssid);
    TEST_ASSERT_EQUAL_STRING("Cafe", aps[2].ssid);
    TEST_ASSERT_FALSE(aps[2].secure);
    TEST_ASSERT_EQUAL_size_t(0, gw_scan_prepare(NULL, 3));
}

/* app/test/vectors/gw-wifi-v1.json: the app's base64url of the box decodes in C to the vector's bytes (salt = pk ||
 * pk_app, iv), and the gateway's encoding of pk is the string the app reads. */
static void hex_to(const char *hex, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        for (int k = 0; k < 2; k++) {
            const char c = hex[2 * i + (size_t)k];
            v = v * 16u + (unsigned)(c <= '9' ? c - '0' : c - 'a' + 10);
        }
        out[i] = (uint8_t)v;
    }
}

TEST_CASE("base64url: the gw-wifi-v1 vector box decodes to the vector's bytes", "[gw]")
{
    static const char *PK = "BDK9s29ipMD6zviOIcHSiPKkq9mVtb36eF4dIdiHPRR11x_Gy4coDXilARRnaHwLFPS8X2bYBTl_64nk1S0GZAc";
    static const char *PK_APP = "BA6NcsqZEa6aemCyKFlWmDEn-XrsqK9kFqEoiWyvRBhzyLYR6EBj8wnko8_6aVUKvVFtGGi2ukzjCjhPs2nnxDI";
    static const char *SALT = "0432bdb36f62a4c0facef88e21c1d288f2a4abd995b5bdfa785e1d21d8873d1475d71fc6cb87280d78a5011467687c0b14f4bc5f66d805397feb89e4d52d066407040e8d72ca9911ae9a7a60b2285956983127f97aeca8af6416a128896caf441873c8b611e84063f309e4a3cffa69550abd516d1868b6ba4ce30a384fb369e7c432";
    static const char *CT = "NBl9AwlfKWEjggqdL9BNrOhV1Ajs1_G-PNQN6mlpjDRhTr0l-OSw1G9fxNvDC4wh9rX0T3bXBbocp2-ugdqGByS4";
    uint8_t salt[130];
    hex_to(SALT, salt, sizeof(salt));
    uint8_t pk[65];
    uint8_t pk_app[65];
    TEST_ASSERT_EQUAL_size_t(65, gw_b64url_decode(PK, strlen(PK), pk, sizeof(pk)));
    TEST_ASSERT_EQUAL_size_t(65, gw_b64url_decode(PK_APP, strlen(PK_APP), pk_app, sizeof(pk_app)));
    TEST_ASSERT_EQUAL_MEMORY(salt, pk, 65);
    TEST_ASSERT_EQUAL_MEMORY(salt + 65, pk_app, 65);
    char enc[96];
    gw_b64url_encode(pk, sizeof(pk), enc);
    TEST_ASSERT_EQUAL_STRING(PK, enc);
    uint8_t iv[12];
    const uint8_t want_iv[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    TEST_ASSERT_EQUAL_size_t(12, gw_b64url_decode("AQIDBAUGBwgJCgsM", 16, iv, sizeof(iv)));
    TEST_ASSERT_EQUAL_MEMORY(want_iv, iv, 12);
    uint8_t ct[416];
    /* {"ssid":"Home Wi-Fi ü","pass":"correct horse 42"} is 50 bytes of UTF-8: ciphertext plus the 16-byte tag */
    TEST_ASSERT_EQUAL_size_t(50 + 16, gw_b64url_decode(CT, strlen(CT), ct, sizeof(ct)));
}

TEST_CASE("hex id: 12 lowercase hex digits", "[gw]")
{
    const uint8_t mac[6] = { 0x00, 0x1a, 0xFF, 0x09, 0xa0, 0x7B };
    char out[13];
    memset(out, 'x', sizeof(out));
    gw_hex_id(mac, out);
    TEST_ASSERT_EQUAL_STRING("001aff09a07b", out);
}

TEST_CASE("scan reuse: within 10 s after the last scan only", "[gw]")
{
    TEST_ASSERT_FALSE(gw_scan_reuse(5000, 0, false)); /* no list yet */
    TEST_ASSERT_TRUE(gw_scan_reuse(1000, 1000, true));
    TEST_ASSERT_TRUE(gw_scan_reuse(10999, 1000, true));
    TEST_ASSERT_FALSE(gw_scan_reuse(11000, 1000, true));
    TEST_ASSERT_FALSE(gw_scan_reuse(999, 1000, true)); /* clock before the last scan: scan again */
}

TEST_CASE("utf8 cut: never inside a character", "[gw]")
{
    const char *s = "ab\xC3\xBC" "c"; /* a b ü c */
    TEST_ASSERT_EQUAL_size_t(5, gw_utf8_cut(s, 5, 10));
    TEST_ASSERT_EQUAL_size_t(4, gw_utf8_cut(s, 5, 4));
    TEST_ASSERT_EQUAL_size_t(2, gw_utf8_cut(s, 5, 3)); /* would split the ü */
    TEST_ASSERT_EQUAL_size_t(2, gw_utf8_cut(s, 5, 2));
    TEST_ASSERT_EQUAL_size_t(0, gw_utf8_cut(NULL, 3, 2));
}

static gw_lan_t s_lan; /* about 4 KB: not on the test stack */

static bool add_light(const char *id, const char *name, bool olp, const char *fw)
{
    return gw_lan_add_light(&s_lan, id, strlen(id), name, name != NULL ? strlen(name) : 0, olp, fw,
                            fw != NULL ? strlen(fw) : 0);
}

TEST_CASE("lan: lights once by id, bad ids skipped, name and fw rules", "[gw]")
{
    gw_lan_init(&s_lan);
    TEST_ASSERT_TRUE(add_light("3c84279a1f60", "Balcony", true, "1.4.0"));
    TEST_ASSERT_FALSE(add_light("3c84279a1f60", "Other", false, NULL)); /* the first answer wins */
    TEST_ASSERT_FALSE(add_light("", "Empty", true, NULL));
    TEST_ASSERT_FALSE(add_light("123456789012345678901234567890123", "Long", true, NULL)); /* 33 bytes */
    TEST_ASSERT_FALSE(add_light("bad\xFF", "Bad", true, NULL));
    TEST_ASSERT_TRUE(add_light("a1", NULL, false, "bad\xFF"));
    TEST_ASSERT_TRUE(add_light("a2", "bad\xFF name", true, "123456789012345678901234567890123"));
    TEST_ASSERT_EQUAL_size_t(3, s_lan.n_lights);
    TEST_ASSERT_EQUAL_STRING("Balcony", s_lan.lights[0].name);
    TEST_ASSERT_TRUE(s_lan.lights[0].olp);
    TEST_ASSERT_EQUAL_STRING("1.4.0", s_lan.lights[0].fw);
    TEST_ASSERT_EQUAL_STRING("a1", s_lan.lights[1].name); /* no name: the id */
    TEST_ASSERT_FALSE(s_lan.lights[1].olp);
    TEST_ASSERT_EQUAL_STRING("", s_lan.lights[1].fw);    /* invalid fw dropped */
    TEST_ASSERT_EQUAL_STRING("a2", s_lan.lights[2].name); /* invalid name: the id */
    TEST_ASSERT_EQUAL_STRING("", s_lan.lights[2].fw);    /* too long */
    TEST_ASSERT_FALSE(s_lan.more);
}

TEST_CASE("lan: a long name is cut at a UTF-8 boundary", "[gw]")
{
    gw_lan_init(&s_lan);
    char name[80];
    memset(name, 'a', 63);
    memcpy(name + 63, "\xC3\xBC" "end", 6); /* the ü starts at byte 63: cut before it */
    TEST_ASSERT_TRUE(add_light("x", name, true, NULL));
    TEST_ASSERT_EQUAL_size_t(63, strlen(s_lan.lights[0].name));
    memset(name, 'b', 64);
    name[64] = '\0';
    TEST_ASSERT_TRUE(add_light("y", name, true, NULL));
    TEST_ASSERT_EQUAL_size_t(64, strlen(s_lan.lights[1].name));
}

TEST_CASE("lan: at most 16 each, then more", "[gw]")
{
    gw_lan_init(&s_lan);
    char id[8];
    for (int i = 0; i < GW_LAN_MAX; i++) {
        snprintf(id, sizeof(id), "l%d", i);
        TEST_ASSERT_TRUE(add_light(id, "n", true, NULL));
        snprintf(id, sizeof(id), "g%d", i);
        TEST_ASSERT_TRUE(gw_lan_add_peer(&s_lan, "own", id, strlen(id), "G", 1));
    }
    TEST_ASSERT_FALSE(s_lan.more);
    TEST_ASSERT_FALSE(add_light("l0", "n", true, NULL)); /* a duplicate is no overflow */
    TEST_ASSERT_FALSE(s_lan.more);
    TEST_ASSERT_FALSE(add_light("l16", "n", true, NULL));
    TEST_ASSERT_TRUE(s_lan.more);
    gw_lan_init(&s_lan);
    for (int i = 0; i <= GW_LAN_MAX; i++) {
        snprintf(id, sizeof(id), "g%d", i);
        TEST_ASSERT_EQUAL(i < GW_LAN_MAX, gw_lan_add_peer(&s_lan, "own", id, strlen(id), "G", 1));
    }
    TEST_ASSERT_EQUAL_size_t(GW_LAN_MAX, s_lan.n_peers);
    TEST_ASSERT_TRUE(s_lan.more);
}

TEST_CASE("lan: the gateway itself is never a peer, each peer once", "[gw]")
{
    gw_lan_init(&s_lan);
    TEST_ASSERT_FALSE(gw_lan_add_peer(&s_lan, "001aff09a07b", "001aff09a07b", 12, "Me", 2));
    TEST_ASSERT_TRUE(gw_lan_add_peer(&s_lan, "001aff09a07b", "001aff09a07c", 12, "Athena Gateway A07C", 19));
    TEST_ASSERT_FALSE(gw_lan_add_peer(&s_lan, "001aff09a07b", "001aff09a07c", 12, "Again", 5));
    TEST_ASSERT_TRUE(gw_lan_add_peer(&s_lan, NULL, "ff", 2, NULL, 0));
    TEST_ASSERT_EQUAL_size_t(2, s_lan.n_peers);
    TEST_ASSERT_EQUAL_STRING("Athena Gateway A07C", s_lan.peers[0].name);
    TEST_ASSERT_EQUAL_STRING("ff", s_lan.peers[1].name);
    TEST_ASSERT_FALSE(s_lan.more);
}
