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

static gw_lan_t s_lan; /* about 4.5 KB: not on the test stack */

#define T0 1000LL /* the time of the first search in the lan tests */

/* An mDNS answer of search 1 at T0: true if taken. */
static bool add_light(const char *id, const char *name, bool olp, const char *fw)
{
    return gw_lan_light_mdns(&s_lan, 1, T0, id, strlen(id), name, name != NULL ? strlen(name) : 0, olp, fw,
                             fw != NULL ? strlen(fw) : 0) != GW_LAN_SKIPPED;
}

static bool add_peer(const char *own, const char *id, const char *name)
{
    return gw_lan_peer_mdns(&s_lan, 1, T0, own, id, strlen(id), name, name != NULL ? strlen(name) : 0) !=
           GW_LAN_SKIPPED;
}

static gw_lan_res_t mdns_light(uint32_t search, int64_t now, const char *id, const char *name, bool olp, const char *fw)
{
    return gw_lan_light_mdns(&s_lan, search, now, id, strlen(id), name, name != NULL ? strlen(name) : 0, olp, fw,
                             fw != NULL ? strlen(fw) : 0);
}

static bool ble_name(const uint8_t addr[6], const char *name)
{
    return gw_lan_ble_name(&s_lan, addr, name, strlen(name));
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
    TEST_ASSERT_FALSE(gw_lan_more(&s_lan, T0));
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
        TEST_ASSERT_TRUE(add_peer("own", id, "G"));
    }
    TEST_ASSERT_FALSE(gw_lan_more(&s_lan, T0));
    TEST_ASSERT_FALSE(add_light("l0", "n", true, NULL)); /* a duplicate is no overflow */
    TEST_ASSERT_FALSE(gw_lan_more(&s_lan, T0));
    TEST_ASSERT_FALSE(add_light("l16", "n", true, NULL));
    TEST_ASSERT_TRUE(gw_lan_more(&s_lan, T0));
    gw_lan_init(&s_lan);
    for (int i = 0; i <= GW_LAN_MAX; i++) {
        snprintf(id, sizeof(id), "g%d", i);
        TEST_ASSERT_EQUAL(i < GW_LAN_MAX, add_peer("own", id, "G"));
    }
    TEST_ASSERT_EQUAL_size_t(GW_LAN_MAX, s_lan.n_peers);
    TEST_ASSERT_TRUE(gw_lan_more(&s_lan, T0));
}

TEST_CASE("lan: the gateway itself is never a peer, each peer once", "[gw]")
{
    gw_lan_init(&s_lan);
    TEST_ASSERT_FALSE(add_peer("001aff09a07b", "001aff09a07b", "Me"));
    TEST_ASSERT_TRUE(add_peer("001aff09a07b", "001aff09a07c", "Athena Gateway A07C"));
    TEST_ASSERT_FALSE(add_peer("001aff09a07b", "001aff09a07c", "Again"));
    TEST_ASSERT_TRUE(add_peer(NULL, "ff", NULL));
    TEST_ASSERT_EQUAL_size_t(2, s_lan.n_peers);
    TEST_ASSERT_EQUAL_STRING("Athena Gateway A07C", s_lan.peers[0].name);
    TEST_ASSERT_EQUAL_STRING("ff", s_lan.peers[1].name);
    TEST_ASSERT_FALSE(gw_lan_more(&s_lan, T0));
    /* a later search does not list the gateway itself either */
    TEST_ASSERT_EQUAL_INT(GW_LAN_SKIPPED, gw_lan_peer_mdns(&s_lan, 2, T0, "001aff09a07b", "001aff09a07b", 12, "Me", 2));
    TEST_ASSERT_EQUAL_size_t(2, s_lan.n_peers);
}

TEST_CASE("lan: dev from the Bluetooth address is the last byte - 2, wrapping, lowercase", "[gw]")
{
    char out[13];
    const uint8_t a[6] = { 0x3c, 0x84, 0x27, 0x9a, 0x1f, 0x03 };
    gw_lan_dev_from_ble(a, out);
    TEST_ASSERT_EQUAL_STRING("3c84279a1f01", out);
    const uint8_t b[6] = { 0x3c, 0x84, 0x27, 0x9a, 0x1f, 0x01 };
    gw_lan_dev_from_ble(b, out);
    TEST_ASSERT_EQUAL_STRING("3c84279a1fff", out); /* no carry into the byte before */
    const uint8_t c[6] = { 0xAB, 0xCD, 0xEF, 0x00, 0x10, 0x00 };
    gw_lan_dev_from_ble(c, out);
    TEST_ASSERT_EQUAL_STRING("abcdef0010fe", out);
}

static const uint8_t ADDR_60[6] = { 0x3c, 0x84, 0x27, 0x9a, 0x1f, 0x62 }; /* dev 3c84279a1f60 */
static const uint8_t ADDR_70[6] = { 0x3c, 0x84, 0x27, 0x9a, 0x1f, 0x72 }; /* dev 3c84279a1f70 */

TEST_CASE("lan: Bluetooth and mDNS of the same light are one entry", "[gw]")
{
    gw_lan_init(&s_lan);
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_light_ble(&s_lan, T0, ADDR_60, -70));
    TEST_ASSERT_EQUAL_INT(GW_LAN_UPDATED, gw_lan_light_ble(&s_lan, T0 + 400, ADDR_60, -66)); /* the next advert */
    TEST_ASSERT_EQUAL_INT(GW_LAN_UPDATED, mdns_light(1, T0 + 500, "3c84279a1f60", "Balcony", true, "1.4.0"));
    TEST_ASSERT_EQUAL_size_t(1, s_lan.n_lights);
    const gw_lan_light_t *l = &s_lan.lights[0];
    TEST_ASSERT_EQUAL_STRING("3c84279a1f60", l->dev);
    TEST_ASSERT_TRUE(l->mdns);
    TEST_ASSERT_TRUE(l->ble);
    TEST_ASSERT_EQUAL_INT(-66, l->rssi);
    TEST_ASSERT_EQUAL_INT64(T0 + 400, l->ble_ms);
    TEST_ASSERT_EQUAL_INT64(T0 + 500, l->mdns_ms);
    TEST_ASSERT_EQUAL_STRING("Balcony", l->name);
    TEST_ASSERT_TRUE(l->olp);
    /* mDNS first, then Bluetooth */
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, mdns_light(1, T0, "3c84279a1f70", "Porch", true, NULL));
    TEST_ASSERT_EQUAL_INT(GW_LAN_UPDATED, gw_lan_light_ble(&s_lan, T0, ADDR_70, -80));
    TEST_ASSERT_EQUAL_size_t(2, s_lan.n_lights);
    TEST_ASSERT_TRUE(s_lan.lights[1].mdns && s_lan.lights[1].ble);
    /* a Bluetooth-only light is named by its id and has no olp or fw */
    const uint8_t other[6] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x02 };
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_light_ble(&s_lan, T0, other, -90));
    TEST_ASSERT_EQUAL_STRING("102030405000", s_lan.lights[2].name);
    TEST_ASSERT_FALSE(s_lan.lights[2].mdns);
    TEST_ASSERT_FALSE(s_lan.lights[2].olp);
    TEST_ASSERT_EQUAL_STRING("", s_lan.lights[2].fw);
}

TEST_CASE("lan: a scan response name only renames a light heard over Bluetooth", "[gw]")
{
    gw_lan_init(&s_lan);
    TEST_ASSERT_FALSE(ble_name(ADDR_60, "Balcony")); /* never adds a light */
    TEST_ASSERT_EQUAL_size_t(0, s_lan.n_lights);
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, mdns_light(1, T0, "3c84279a1f70", NULL, true, NULL));
    TEST_ASSERT_FALSE(ble_name(ADDR_70, "Porch")); /* only on mDNS, not heard over Bluetooth */
    TEST_ASSERT_EQUAL_STRING("3c84279a1f70", s_lan.lights[0].name);
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_light_ble(&s_lan, T0, ADDR_60, -70));
    TEST_ASSERT_TRUE(ble_name(ADDR_60, "Balcony"));
    TEST_ASSERT_EQUAL_STRING("Balcony", s_lan.lights[1].name);
    TEST_ASSERT_FALSE(ble_name(ADDR_60, "Balcony"));  /* unchanged */
    TEST_ASSERT_FALSE(ble_name(ADDR_60, "bad\xFF"));  /* invalid UTF-8 */
    TEST_ASSERT_EQUAL_STRING("Balcony", s_lan.lights[1].name);
}

TEST_CASE("lan: the mDNS name beats the Bluetooth name", "[gw]")
{
    gw_lan_init(&s_lan);
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_light_ble(&s_lan, T0, ADDR_60, -70));
    TEST_ASSERT_TRUE(ble_name(ADDR_60, "Balc"));
    TEST_ASSERT_EQUAL_INT(GW_LAN_UPDATED, mdns_light(1, T0, "3c84279a1f60", "Balcony light", true, NULL));
    TEST_ASSERT_EQUAL_STRING("Balcony light", s_lan.lights[0].name);
    TEST_ASSERT_FALSE(ble_name(ADDR_60, "Balc"));
    TEST_ASSERT_EQUAL_STRING("Balcony light", s_lan.lights[0].name);
    /* an mDNS answer without a name keeps the Bluetooth name */
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_light_ble(&s_lan, T0, ADDR_70, -70));
    TEST_ASSERT_TRUE(ble_name(ADDR_70, "Porch"));
    TEST_ASSERT_EQUAL_INT(GW_LAN_UPDATED, mdns_light(1, T0, "3c84279a1f70", NULL, true, NULL));
    TEST_ASSERT_EQUAL_STRING("Porch", s_lan.lights[1].name);
    /* once the mDNS source is gone, a Bluetooth name may replace the mDNS name */
    TEST_ASSERT_EQUAL_INT(GW_LAN_UPDATED, gw_lan_light_ble(&s_lan, T0 + 60000, ADDR_60, -70));
    TEST_ASSERT_EQUAL_size_t(0, gw_lan_expire(&s_lan, T0 + GW_LAN_EXPIRE_MS + 1)); /* both still heard */
    TEST_ASSERT_EQUAL_STRING("3c84279a1f60", s_lan.lights[0].dev);
    TEST_ASSERT_FALSE(s_lan.lights[0].mdns);
    TEST_ASSERT_TRUE(ble_name(ADDR_60, "Balc"));
    TEST_ASSERT_EQUAL_STRING("Balc", s_lan.lights[0].name);
}

TEST_CASE("lan: the first answer wins within a search, a later search updates name, fw and olp", "[gw]")
{
    gw_lan_init(&s_lan);
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, mdns_light(1, T0, "a1", "Old", false, "1.0"));
    TEST_ASSERT_EQUAL_INT(GW_LAN_SKIPPED, mdns_light(1, T0 + 10, "a1", "New", true, "1.1"));
    TEST_ASSERT_EQUAL_STRING("Old", s_lan.lights[0].name);
    TEST_ASSERT_EQUAL_INT64(T0, s_lan.lights[0].mdns_ms);
    TEST_ASSERT_EQUAL_INT(GW_LAN_UPDATED, mdns_light(2, T0 + 30000, "a1", "New", true, "1.1"));
    TEST_ASSERT_EQUAL_STRING("New", s_lan.lights[0].name);
    TEST_ASSERT_EQUAL_STRING("1.1", s_lan.lights[0].fw);
    TEST_ASSERT_TRUE(s_lan.lights[0].olp);
    TEST_ASSERT_EQUAL_INT64(T0 + 30000, s_lan.lights[0].mdns_ms);
    TEST_ASSERT_EQUAL_INT(GW_LAN_UPDATED, mdns_light(3, T0 + 60000, "a1", NULL, true, NULL));
    TEST_ASSERT_EQUAL_STRING("a1", s_lan.lights[0].name); /* the name is gone: the id */
    TEST_ASSERT_EQUAL_STRING("", s_lan.lights[0].fw);
    TEST_ASSERT_EQUAL_size_t(1, s_lan.n_lights);
    /* gateways alike */
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_peer_mdns(&s_lan, 1, T0, "own", "g1", 2, "Old", 3));
    TEST_ASSERT_EQUAL_INT(GW_LAN_SKIPPED, gw_lan_peer_mdns(&s_lan, 1, T0, "own", "g1", 2, "New", 3));
    TEST_ASSERT_EQUAL_STRING("Old", s_lan.peers[0].name);
    TEST_ASSERT_EQUAL_INT(GW_LAN_UPDATED, gw_lan_peer_mdns(&s_lan, 2, T0 + 30000, "own", "g1", 2, "New", 3));
    TEST_ASSERT_EQUAL_STRING("New", s_lan.peers[0].name);
    TEST_ASSERT_EQUAL_INT64(T0 + 30000, s_lan.peers[0].seen_ms);
}

TEST_CASE("lan: mDNS sources and gateways expire after 90 s, Bluetooth sources after 160 s", "[gw]")
{
    gw_lan_init(&s_lan);
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, mdns_light(1, T0, "3c84279a1f60", "Balcony", true, "1.4.0"));
    TEST_ASSERT_EQUAL_INT(GW_LAN_UPDATED, gw_lan_light_ble(&s_lan, T0 + 10000, ADDR_60, -70));
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_peer_mdns(&s_lan, 1, T0, "own", "g1", 2, "G", 1));
    TEST_ASSERT_EQUAL_size_t(0, gw_lan_expire(&s_lan, T0 + 90000));
    TEST_ASSERT_TRUE(s_lan.lights[0].mdns);
    TEST_ASSERT_EQUAL_size_t(1, s_lan.n_peers);
    TEST_ASSERT_EQUAL_size_t(1, gw_lan_expire(&s_lan, T0 + 90001)); /* the gateway */
    TEST_ASSERT_EQUAL_size_t(0, s_lan.n_peers);
    TEST_ASSERT_EQUAL_size_t(1, s_lan.n_lights); /* still heard over Bluetooth */
    TEST_ASSERT_FALSE(s_lan.lights[0].mdns);
    TEST_ASSERT_FALSE(s_lan.lights[0].olp);
    TEST_ASSERT_EQUAL_STRING("", s_lan.lights[0].fw);
    TEST_ASSERT_TRUE(s_lan.lights[0].ble);
    TEST_ASSERT_EQUAL_INT64(160000, GW_LAN_NEAR_EXPIRE_MS);
    TEST_ASSERT_EQUAL_size_t(0, gw_lan_expire(&s_lan, T0 + 10000 + 90001)); /* Bluetooth keeps longer */
    TEST_ASSERT_EQUAL_size_t(0, gw_lan_expire(&s_lan, T0 + 10000 + 160000));
    TEST_ASSERT_TRUE(s_lan.lights[0].ble);
    TEST_ASSERT_EQUAL_size_t(1, gw_lan_expire(&s_lan, T0 + 10000 + 160001));
    TEST_ASSERT_EQUAL_size_t(0, s_lan.n_lights);
    /* the order of the rest stays */
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, mdns_light(2, T0, "a", NULL, true, NULL));
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, mdns_light(2, T0 + 5000, "b", NULL, true, NULL));
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, mdns_light(2, T0 + 5000, "c", NULL, true, NULL));
    TEST_ASSERT_EQUAL_size_t(1, gw_lan_expire(&s_lan, T0 + 90001));
    TEST_ASSERT_EQUAL_size_t(2, s_lan.n_lights);
    TEST_ASSERT_EQUAL_STRING("b", s_lan.lights[0].dev);
    TEST_ASSERT_EQUAL_STRING("c", s_lan.lights[1].dev);
}

TEST_CASE("lan: a lost Wi-Fi drops every mDNS source and gateway, Bluetooth-only lights stay", "[gw]")
{
    gw_lan_init(&s_lan);
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, mdns_light(1, T0, "a1", "Wi-Fi only", true, "1.0"));
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_light_ble(&s_lan, T0, ADDR_60, -70));
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, mdns_light(1, T0, "3c84279a1f70", "Both", true, "1.0"));
    TEST_ASSERT_EQUAL_INT(GW_LAN_UPDATED, gw_lan_light_ble(&s_lan, T0, ADDR_70, -70));
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_peer_mdns(&s_lan, 1, T0, "own", "g1", 2, "G", 1));
    TEST_ASSERT_EQUAL_size_t(2, gw_lan_drop_mdns(&s_lan)); /* a1 and g1 */
    TEST_ASSERT_EQUAL_size_t(0, s_lan.n_peers);
    TEST_ASSERT_EQUAL_size_t(2, s_lan.n_lights);
    TEST_ASSERT_EQUAL_STRING("3c84279a1f60", s_lan.lights[0].dev);
    TEST_ASSERT_EQUAL_STRING("3c84279a1f70", s_lan.lights[1].dev);
    TEST_ASSERT_FALSE(s_lan.lights[1].mdns);
    TEST_ASSERT_FALSE(s_lan.lights[1].olp);
    TEST_ASSERT_TRUE(s_lan.lights[1].ble);
    /* the next search after the Wi-Fi came back adds it again, even with the same search number */
    TEST_ASSERT_EQUAL_INT(GW_LAN_UPDATED, mdns_light(1, T0 + 1000, "3c84279a1f70", "Both", true, "1.0"));
    TEST_ASSERT_TRUE(s_lan.lights[1].mdns);
}

TEST_CASE("lan: a refused add sets more for 90 s", "[gw]")
{
    gw_lan_init(&s_lan);
    uint8_t addr[6] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x00 };
    for (int i = 0; i < GW_LAN_MAX; i++) {
        addr[4] = (uint8_t)i;
        TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_light_ble(&s_lan, T0, addr, -70));
    }
    TEST_ASSERT_FALSE(gw_lan_more(&s_lan, T0));
    addr[4] = 0x99;
    TEST_ASSERT_EQUAL_INT(GW_LAN_SKIPPED, gw_lan_light_ble(&s_lan, T0 + 5000, addr, -70));
    TEST_ASSERT_EQUAL_INT(GW_LAN_SKIPPED, mdns_light(1, T0 + 5000, "x", NULL, true, NULL)); /* lights share the cap */
    TEST_ASSERT_TRUE(gw_lan_more(&s_lan, T0 + 5000));
    TEST_ASSERT_TRUE(gw_lan_more(&s_lan, T0 + 5000 + 90000));
    TEST_ASSERT_FALSE(gw_lan_more(&s_lan, T0 + 5000 + 90001));
    addr[4] = 0;
    TEST_ASSERT_EQUAL_INT(GW_LAN_UPDATED, gw_lan_light_ble(&s_lan, T0 + 6000, addr, -70)); /* known: no overflow */
    TEST_ASSERT_EQUAL_size_t(0, gw_lan_expire(&s_lan, T0 + 90000));
    TEST_ASSERT_TRUE(gw_lan_more(&s_lan, T0 + 90000));
    TEST_ASSERT_TRUE(s_lan.more);
    TEST_ASSERT_EQUAL_size_t(0, gw_lan_expire(&s_lan, T0 + 160000)); /* Bluetooth: 160 s */
    TEST_ASSERT_FALSE(gw_lan_more(&s_lan, T0 + 160000));             /* more: 90 s */
    TEST_ASSERT_EQUAL_size_t(GW_LAN_MAX - 1, gw_lan_expire(&s_lan, T0 + 6000 + 160000)); /* all but the refreshed one */
    TEST_ASSERT_FALSE(s_lan.more);
}

TEST_CASE("lan: NULL and bad scan response names are refused without a change", "[gw]")
{
    TEST_ASSERT_EQUAL_INT(GW_LAN_SKIPPED, gw_lan_light_ble(NULL, T0, ADDR_60, -70));
    TEST_ASSERT_FALSE(gw_lan_ble_name(NULL, ADDR_60, "x", 1));
    TEST_ASSERT_FALSE(gw_lan_more(NULL, T0));
    TEST_ASSERT_EQUAL_size_t(0, gw_lan_expire(NULL, T0));
    TEST_ASSERT_EQUAL_size_t(0, gw_lan_drop_mdns(NULL));
    gw_lan_init(&s_lan);
    TEST_ASSERT_EQUAL_INT(GW_LAN_SKIPPED, gw_lan_light_ble(&s_lan, T0, NULL, -70));
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_light_ble(&s_lan, T0, ADDR_60, -128));
    TEST_ASSERT_EQUAL_INT(-128, s_lan.lights[0].rssi);
    TEST_ASSERT_FALSE(gw_lan_ble_name(&s_lan, NULL, "x", 1));
    TEST_ASSERT_FALSE(gw_lan_ble_name(&s_lan, ADDR_60, NULL, 0));
    TEST_ASSERT_FALSE(gw_lan_ble_name(&s_lan, ADDR_60, "", 0));
    TEST_ASSERT_FALSE(ble_name(ADDR_60, "tab\there")); /* a control character */
    TEST_ASSERT_EQUAL_STRING("3c84279a1f60", s_lan.lights[0].name);
    TEST_ASSERT_EQUAL_INT(GW_LAN_NAME_ID, s_lan.lights[0].name_src);
    /* a long scan response name is cut at a UTF-8 boundary (65 bytes: 63 x 'a' then a 2-byte character) */
    char longname[66];
    memset(longname, 'a', 63);
    longname[63] = (char)0xC3;
    longname[64] = (char)0xA4;
    longname[65] = '\0';
    TEST_ASSERT_TRUE(gw_lan_ble_name(&s_lan, ADDR_60, longname, 65));
    TEST_ASSERT_EQUAL_size_t(63, strlen(s_lan.lights[0].name));
    /* a Bluetooth name after the Bluetooth source expired: refused */
    TEST_ASSERT_EQUAL_size_t(0, gw_lan_expire(&s_lan, T0 + GW_LAN_NEAR_EXPIRE_MS));
    TEST_ASSERT_EQUAL_size_t(1, gw_lan_expire(&s_lan, T0 + GW_LAN_NEAR_EXPIRE_MS + 1));
    TEST_ASSERT_FALSE(ble_name(ADDR_60, "Late"));
    TEST_ASSERT_EQUAL_size_t(0, s_lan.n_lights);
}

TEST_CASE("lan: a light first heard over Bluetooth takes the first mDNS answer of a search", "[gw]")
{
    gw_lan_init(&s_lan);
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_light_ble(&s_lan, T0, ADDR_60, -70));
    TEST_ASSERT_EQUAL_INT(GW_LAN_UPDATED, mdns_light(1, T0, "3c84279a1f60", "First", true, NULL));
    TEST_ASSERT_EQUAL_INT(GW_LAN_SKIPPED, mdns_light(1, T0, "3c84279a1f60", "Second", false, NULL));
    TEST_ASSERT_EQUAL_STRING("First", s_lan.lights[0].name);
    TEST_ASSERT_TRUE(s_lan.lights[0].olp);
    /* an mDNS-only light is never renamed by a scan response of another address */
    TEST_ASSERT_FALSE(ble_name(ADDR_70, "Other"));
    TEST_ASSERT_EQUAL_size_t(1, s_lan.n_lights);
}

TEST_CASE("lan: heard since counts the lights of one scan", "[gw]")
{
    gw_lan_init(&s_lan);
    TEST_ASSERT_EQUAL_size_t(0, gw_lan_heard_since(&s_lan, T0));
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_light_ble(&s_lan, T0, ADDR_60, -70));     /* an earlier scan */
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, mdns_light(1, T0 + 30000, "a1", NULL, true, NULL)); /* mDNS only */
    TEST_ASSERT_EQUAL_INT(GW_LAN_ADDED, gw_lan_light_ble(&s_lan, T0 + 30000, ADDR_70, -70));
    TEST_ASSERT_EQUAL_size_t(1, gw_lan_heard_since(&s_lan, T0 + 30000));
    TEST_ASSERT_EQUAL_INT(GW_LAN_UPDATED, gw_lan_light_ble(&s_lan, T0 + 31000, ADDR_60, -70));
    TEST_ASSERT_EQUAL_size_t(2, gw_lan_heard_since(&s_lan, T0 + 30000));
    TEST_ASSERT_EQUAL_size_t(2, gw_lan_heard_since(&s_lan, T0));     /* a1 is not heard over Bluetooth */
    TEST_ASSERT_EQUAL_size_t(0, gw_lan_heard_since(NULL, T0));
}
