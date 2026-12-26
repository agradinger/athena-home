/*
 * Firmware update core (lamp_fw.h) against app/test/vectors/fw-sign-v1.json (node:crypto generator, TEST key):
 * version strings, the manifest fields, the signed message, accept rules, the Bluetooth transfer offsets and the idle
 * limit, progress steps, and the size of a sealed fw.chunk request. The signature itself is checked on the device
 * (test_apps/lamp_crypto, build only).
 */
#include <stdio.h>
#include <string.h>

#include "unity.h"
#include "lamp_fw.h"
#include "lamp_olp1.h"

/* ---------------------------------------------------------------- vectors (fw-sign-v1.json) */

static const struct {
    const char *v;
    uint32_t seq;
} V_VERSIONS[] = {
    { "r12-0a1b2c3", 12 },
    { "r1-abcdef0", 1 },
    { "r0-abcdef0", 0 },
    { "r012-0a1b2c3", 12 },
    { "r4294967295-0a1b2c3", 4294967295u },
    { "r4294967296-0a1b2c3", 0 },
    { "r99999999999-0a1b2c3", 0 },
    { "r12-0A1B2C3", 0 },
    { "r12-0a1b2c", 0 },
    { "r12-0a1b2c34", 0 },
    { "r12-0a1b2cg", 0 },
    { "R12-0a1b2c3", 0 },
    { "r-0a1b2c3", 0 },
    { "r+12-0a1b2c3", 0 },
    { "r12_0a1b2c3", 0 },
    { "r12-0a1b2c3 ", 0 },
    { " r12-0a1b2c3", 0 },
    { "41bd4f1-dirty", 0 },
    { "v1.0-3-g41bd4f1", 0 },
    { "", 0 },
};

static const char *V_PROJECT = "OutdoorLight";
static const char *V_VERSION = "r12-0a1b2c3";
static const char *V_SHA256 = "2d4067cb0e5bf83c17d8f3ed668fc85fa355489c57151732b947a62c5954353e";
static const char *V_SIG = "LX07htWh-LMfQWuziU4z5DDCQRrORBG3v9UjniitQbMsb79-M8mY3NOq0yDEM14GIScGDojxnmnBUcJ9sHzKvA";
static const char *V_SIG_HEX = "2d7d3b86d5a1f8b31f416bb3894e33e430c2411ace4411b7bfd5239e28ad41b3"
                               "2c6fbf7e33c998dcd3aad320c4335e062127060e88f19e69c151c27db07ccabc";
static const char *V_MSG = "OLFW1\nOutdoorLight\n12\nr12-0a1b2c3\n77\n"
                           "2d4067cb0e5bf83c17d8f3ed668fc85fa355489c57151732b947a62c5954353e\n";

static void unhex(const char *s, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        TEST_ASSERT_EQUAL(1, sscanf(s + 2 * i, "%2x", &v));
        out[i] = (uint8_t)v;
    }
}

static fw_manifest_in_t valid_in(void)
{
    fw_manifest_in_t in;
    memset(&in, 0, sizeof(in));
    in.has_fw = true;
    in.fw = 1;
    in.project = V_PROJECT;
    in.has_seq = true;
    in.seq = 12;
    in.version = V_VERSION;
    in.has_size = true;
    in.size = 77;
    in.sha256 = V_SHA256;
    in.sig = V_SIG;
    return in;
}

static void expect_fields_error(const fw_manifest_in_t *in)
{
    fw_manifest_t m;
    memset(&m, 0xa5, sizeof(m));
    TEST_ASSERT_EQUAL(FW_ERR_FIELDS, fw_manifest_parse(in, &m));
    TEST_ASSERT_EQUAL_UINT32(0, m.seq); /* zeroed on failure */
    TEST_ASSERT_EQUAL_STRING("", m.project);
}

/* ---------------------------------------------------------------- tests */

TEST_CASE("fw: version r<seq>-<sha7> strictly, anything else is seq 0", "[fw]")
{
    for (size_t i = 0; i < sizeof(V_VERSIONS) / sizeof(V_VERSIONS[0]); i++) {
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(V_VERSIONS[i].seq, fw_version_seq(V_VERSIONS[i].v), V_VERSIONS[i].v);
    }
    TEST_ASSERT_EQUAL_UINT32(0, fw_version_seq(NULL));
}

TEST_CASE("fw: manifest fields decode and build the signed message of the vectors", "[fw]")
{
    const fw_manifest_in_t in = valid_in();
    fw_manifest_t m;
    TEST_ASSERT_EQUAL(FW_OK, fw_manifest_parse(&in, &m));
    TEST_ASSERT_EQUAL_STRING(V_PROJECT, m.project);
    TEST_ASSERT_EQUAL_UINT32(12, m.seq);
    TEST_ASSERT_EQUAL_STRING(V_VERSION, m.version);
    TEST_ASSERT_EQUAL_UINT32(77, m.size);
    TEST_ASSERT_EQUAL_STRING(V_SHA256, m.sha256_hex);
    uint8_t want[FW_SIG_LEN];
    unhex(V_SHA256, want, FW_SHA256_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, m.sha256, FW_SHA256_LEN);
    unhex(V_SIG_HEX, want, FW_SIG_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, m.sig, FW_SIG_LEN);

    char msg[FW_SIGNED_MSG_MAX];
    const size_t n = fw_signed_message(&m, msg, sizeof(msg));
    TEST_ASSERT_EQUAL_UINT32(strlen(V_MSG), n);
    TEST_ASSERT_EQUAL_STRING(V_MSG, msg);
    TEST_ASSERT_EQUAL_UINT32(0, fw_signed_message(&m, msg, n)); /* no room for the NUL */
    TEST_ASSERT_EQUAL_UINT32(0, fw_signed_message(NULL, msg, sizeof(msg)));

    /* the longest possible message fits FW_SIGNED_MSG_MAX */
    fw_manifest_t big;
    memset(&big, 0, sizeof(big));
    memset(big.project, 'p', FW_PROJECT_MAX);
    memset(big.version, 'v', FW_VERSION_MAX);
    memset(big.sha256_hex, 'a', FW_SHA256_HEX_LEN);
    big.seq = 4294967295u;
    big.size = 4294967295u;
    TEST_ASSERT_EQUAL_UINT32(157, fw_signed_message(&big, msg, sizeof(msg)));
}

TEST_CASE("fw: malformed manifest fields are refused", "[fw]")
{
    fw_manifest_in_t in;

    expect_fields_error(NULL);
    in = valid_in(); in.has_fw = false; expect_fields_error(&in);
    in = valid_in(); in.fw = 2; expect_fields_error(&in);
    in = valid_in(); in.project = NULL; expect_fields_error(&in);
    in = valid_in(); in.project = ""; expect_fields_error(&in);
    in = valid_in(); in.project = "Outdoor\nLight"; expect_fields_error(&in);
    in = valid_in(); in.project = "abcdefghijklmnopqrstuvwxyz012345"; expect_fields_error(&in); /* 32 characters */
    in = valid_in(); in.has_seq = false; expect_fields_error(&in);
    in = valid_in(); in.seq = 0; in.version = "r0-0a1b2c3"; expect_fields_error(&in);
    in = valid_in(); in.seq = 12.5; expect_fields_error(&in);
    in = valid_in(); in.seq = -12; expect_fields_error(&in);
    in = valid_in(); in.seq = 13; expect_fields_error(&in); /* version says 12 */
    in = valid_in(); TEST_ASSERT_EQUAL(FW_ERR_FIELDS, fw_manifest_parse(&in, NULL));
    {
        fw_manifest_t m; /* leading zeros are the same seq (the signature covers the text as it is) */
        in = valid_in(); in.version = "r012-0a1b2c3"; TEST_ASSERT_EQUAL(FW_OK, fw_manifest_parse(&in, &m));
    }
    in = valid_in(); in.version = NULL; expect_fields_error(&in);
    in = valid_in(); in.version = "12"; expect_fields_error(&in);
    in = valid_in(); in.has_size = false; expect_fields_error(&in);
    in = valid_in(); in.size = 0; expect_fields_error(&in);
    in = valid_in(); in.size = 4294967296.0; expect_fields_error(&in);
    in = valid_in(); in.size = 77.25; expect_fields_error(&in);
    in = valid_in(); in.sha256 = NULL; expect_fields_error(&in);
    in = valid_in(); in.sha256 = "2D4067CB0E5BF83C17D8F3ED668FC85FA355489C57151732B947A62C5954353E"; expect_fields_error(&in);
    in = valid_in(); in.sha256 = "2d4067cb0e5bf83c17d8f3ed668fc85fa355489c57151732b947a62c5954353"; expect_fields_error(&in);
    in = valid_in(); in.sha256 = "2d4067cb0e5bf83c17d8f3ed668fc85fa355489c57151732b947a62c5954353ef"; expect_fields_error(&in);
    in = valid_in(); in.sha256 = "zz4067cb0e5bf83c17d8f3ed668fc85fa355489c57151732b947a62c5954353e"; expect_fields_error(&in);
    in = valid_in(); in.sig = NULL; expect_fields_error(&in);
    in = valid_in(); in.sig = "LX07htWh-LMfQWuziU4z5DDCQRrORBG3v9UjniitQbMsb79-M8mY3NOq0yDEM14GIScGDojxnmnBUcJ9sHzKvA=="; expect_fields_error(&in);
    in = valid_in(); in.sig = "LX07htWh-LMfQWuziU4z5DDCQRrORBG3v9UjniitQbMsb79-M8mY3NOq0yDEM14GIScGDojxnmnBUcJ9sHzKv"; expect_fields_error(&in);
    in = valid_in(); in.sig = "LX07htWh+LMfQWuziU4z5DDCQRrORBG3v9UjniitQbMsb79-M8mY3NOq0yDEM14GIScGDojxnmnBUcJ9sHzKvA"; expect_fields_error(&in);
    /* a non-canonical last character (leftover bits set) */
    in = valid_in(); in.sig = "LX07htWh-LMfQWuziU4z5DDCQRrORBG3v9UjniitQbMsb79-M8mY3NOq0yDEM14GIScGDojxnmnBUcJ9sHzKvB"; expect_fields_error(&in);
}

TEST_CASE("fw: accept only this project, at most the slot, and only a higher seq", "[fw]")
{
    const fw_manifest_in_t in = valid_in();
    fw_manifest_t m;
    TEST_ASSERT_EQUAL(FW_OK, fw_manifest_parse(&in, &m));
    const uint32_t slot = 0x3C0000;
    TEST_ASSERT_EQUAL(FW_OK, fw_manifest_accept(&m, "OutdoorLight", "r11-fffffff", slot));
    TEST_ASSERT_EQUAL(FW_OK, fw_manifest_accept(&m, "OutdoorLight", "41bd4f1-dirty", slot)); /* local build: seq 0 */
    TEST_ASSERT_EQUAL(FW_ERR_NOT_NEWER, fw_manifest_accept(&m, "OutdoorLight", "r12-0a1b2c3", slot));
    TEST_ASSERT_EQUAL(FW_ERR_NOT_NEWER, fw_manifest_accept(&m, "OutdoorLight", "r12-fffffff", slot));
    TEST_ASSERT_EQUAL(FW_ERR_NOT_NEWER, fw_manifest_accept(&m, "OutdoorLight", "r13-0a1b2c3", slot));
    TEST_ASSERT_EQUAL(FW_ERR_PROJECT, fw_manifest_accept(&m, "Gateway", "r1-0a1b2c3", slot));
    TEST_ASSERT_EQUAL(FW_ERR_PROJECT, fw_manifest_accept(&m, "outdoorlight", "r1-0a1b2c3", slot));
    TEST_ASSERT_EQUAL(FW_ERR_PROJECT, fw_manifest_accept(&m, NULL, "r1-0a1b2c3", slot));
    TEST_ASSERT_EQUAL(FW_OK, fw_manifest_accept(&m, "OutdoorLight", "r1-0a1b2c3", 77));
    TEST_ASSERT_EQUAL(FW_ERR_SIZE, fw_manifest_accept(&m, "OutdoorLight", "r1-0a1b2c3", 76));
    /* the project is checked before the seq: another device's image never reads "not newer" */
    TEST_ASSERT_EQUAL(FW_ERR_PROJECT, fw_manifest_accept(&m, "Gateway", "r99-0a1b2c3", slot));

    TEST_ASSERT_NULL(fw_check_code(FW_OK));
    TEST_ASSERT_EQUAL_STRING("not_newer", fw_check_code(FW_ERR_NOT_NEWER));
    TEST_ASSERT_EQUAL_STRING("bad_request", fw_check_code(FW_ERR_FIELDS));
    TEST_ASSERT_EQUAL_STRING("bad_request", fw_check_code(FW_ERR_PROJECT));
    TEST_ASSERT_EQUAL_STRING("bad_request", fw_check_code(FW_ERR_SIZE));
}

TEST_CASE("fw: the same manifest again (resume), a different one is not", "[fw]")
{
    const fw_manifest_in_t in = valid_in();
    fw_manifest_t a;
    fw_manifest_t b;
    TEST_ASSERT_EQUAL(FW_OK, fw_manifest_parse(&in, &a));
    TEST_ASSERT_EQUAL(FW_OK, fw_manifest_parse(&in, &b));
    TEST_ASSERT_TRUE(fw_manifest_same(&a, &b));
    b.sig[63] ^= 1;
    TEST_ASSERT_FALSE(fw_manifest_same(&a, &b));
    b = a;
    b.size++;
    TEST_ASSERT_FALSE(fw_manifest_same(&a, &b));
    b = a;
    b.sha256[0] ^= 1;
    TEST_ASSERT_FALSE(fw_manifest_same(&a, &b));
    TEST_ASSERT_FALSE(fw_manifest_same(&a, NULL));
}

TEST_CASE("fw: transfer offsets, piece sizes, completion and the 2-minute idle limit", "[fw]")
{
    fw_xfer_t x;
    memset(&x, 0, sizeof(x));
    TEST_ASSERT_EQUAL(FW_XFER_INACTIVE, fw_xfer_check(&x, 0, 1));
    TEST_ASSERT_EQUAL(FW_XFER_INACTIVE, fw_xfer_check(NULL, 0, 1));
    TEST_ASSERT_FALSE(fw_xfer_complete(&x));
    TEST_ASSERT_FALSE(fw_xfer_expired(&x, 1000000));

    const uint32_t size = 2 * FW_CHUNK_MAX + 100;
    fw_xfer_start(&x, size, 1000);
    TEST_ASSERT_EQUAL(FW_XFER_OK, fw_xfer_check(&x, 0, FW_CHUNK_MAX));
    TEST_ASSERT_EQUAL(FW_XFER_BAD_LEN, fw_xfer_check(&x, 0, FW_CHUNK_MAX + 1));
    TEST_ASSERT_EQUAL(FW_XFER_BAD_LEN, fw_xfer_check(&x, 0, 0));
    TEST_ASSERT_EQUAL(FW_XFER_BAD_OFFSET, fw_xfer_check(&x, 1, 10));
    fw_xfer_advance(&x, FW_CHUNK_MAX, 2000);
    TEST_ASSERT_EQUAL_UINT32(FW_CHUNK_MAX, x.offset);
    TEST_ASSERT_EQUAL(FW_XFER_BAD_OFFSET, fw_xfer_check(&x, 0, FW_CHUNK_MAX)); /* a repeated piece */
    TEST_ASSERT_EQUAL(FW_XFER_OK, fw_xfer_check(&x, FW_CHUNK_MAX, FW_CHUNK_MAX));
    fw_xfer_advance(&x, FW_CHUNK_MAX, 3000);
    TEST_ASSERT_FALSE(fw_xfer_complete(&x));
    TEST_ASSERT_EQUAL(FW_XFER_BAD_LEN, fw_xfer_check(&x, 2 * FW_CHUNK_MAX, 101)); /* beyond the image */
    TEST_ASSERT_EQUAL(FW_XFER_OK, fw_xfer_check(&x, 2 * FW_CHUNK_MAX, 100));
    fw_xfer_advance(&x, 101, 3500); /* never beyond the size */
    TEST_ASSERT_EQUAL_UINT32(2 * FW_CHUNK_MAX, x.offset);
    fw_xfer_advance(&x, 100, 4000);
    TEST_ASSERT_TRUE(fw_xfer_complete(&x));
    TEST_ASSERT_EQUAL(FW_XFER_BAD_LEN, fw_xfer_check(&x, size, 1));

    TEST_ASSERT_FALSE(fw_xfer_expired(&x, 4000 + FW_IDLE_MS - 1));
    TEST_ASSERT_TRUE(fw_xfer_expired(&x, 4000 + FW_IDLE_MS));
    fw_xfer_stop(&x);
    TEST_ASSERT_FALSE(x.active);
    TEST_ASSERT_FALSE(fw_xfer_expired(&x, 4000 + FW_IDLE_MS));
    TEST_ASSERT_EQUAL(FW_XFER_INACTIVE, fw_xfer_check(&x, 0, 1));
}

TEST_CASE("fw: percent and progress events at most every 10 %", "[fw]")
{
    TEST_ASSERT_EQUAL_UINT32(0, fw_percent(0, 0));
    TEST_ASSERT_EQUAL_UINT32(0, fw_percent(0, 1540000));
    TEST_ASSERT_EQUAL_UINT32(9, fw_percent(153999, 1540000));
    TEST_ASSERT_EQUAL_UINT32(10, fw_percent(154000, 1540000));
    TEST_ASSERT_EQUAL_UINT32(99, fw_percent(4294967294u, 4294967295u));
    TEST_ASSERT_EQUAL_UINT32(100, fw_percent(1540000, 1540000));
    TEST_ASSERT_EQUAL_UINT32(100, fw_percent(1540001, 1540000));

    unsigned last = 0;
    TEST_ASSERT_FALSE(fw_progress_step(&last, 0));
    TEST_ASSERT_FALSE(fw_progress_step(&last, 9));
    TEST_ASSERT_TRUE(fw_progress_step(&last, 10));
    TEST_ASSERT_FALSE(fw_progress_step(&last, 19));
    TEST_ASSERT_TRUE(fw_progress_step(&last, 35)); /* a jump sends one event */
    TEST_ASSERT_EQUAL_UINT32(3, last);
    TEST_ASSERT_FALSE(fw_progress_step(&last, 30));
    TEST_ASSERT_TRUE(fw_progress_step(&last, 100));
    TEST_ASSERT_FALSE(fw_progress_step(&last, 100));
    TEST_ASSERT_FALSE(fw_progress_step(NULL, 50));
}

TEST_CASE("fw: a sealed fw.chunk request of a full piece fits one 4096-byte message", "[fw]")
{
    /* the largest id and offset the app can send, and FW_CHUNK_MAX bytes as base64url (no padding: 2880 = 3 * 960) */
    static char req[4200];
    char data[FW_CHUNK_MAX / 3 * 4 + 1];
    memset(data, 'A', sizeof(data) - 1);
    data[sizeof(data) - 1] = '\0';
    const int n = snprintf(req, sizeof(req), "{\"id\":9007199254740991,\"op\":\"fw.chunk\",\"args\":{\"off\":4294967295,\"data\":\"%s\"}}",
                           data);
    TEST_ASSERT_GREATER_THAN(0, n);
    TEST_ASSERT_LESS_OR_EQUAL(4096, OLP1_HDR_LEN + n + OLP1_TAG_LEN);
    TEST_ASSERT_EQUAL(0, FW_CHUNK_MAX % 3);
}
