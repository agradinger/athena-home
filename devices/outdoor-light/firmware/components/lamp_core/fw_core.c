#include "lamp_fw.h"

#include <stdio.h>
#include <string.h>

#include "lamp_auth.h"

#define SHA7_LEN 7
#define SEQ_DIGITS_MAX 10 /* 4294967295 */
#define U32_MAX_D 4294967295.0

uint32_t fw_version_seq(const char *version)
{
    if (version == NULL || version[0] != 'r') {
        return 0;
    }
    const char *p = version + 1;
    uint64_t seq = 0;
    size_t digits = 0;
    while (*p >= '0' && *p <= '9') {
        if (++digits > SEQ_DIGITS_MAX) {
            return 0;
        }
        seq = seq * 10u + (uint64_t)(*p - '0');
        p++;
    }
    if (digits == 0 || seq > UINT32_MAX || *p != '-') {
        return 0;
    }
    p++;
    for (int i = 0; i < SHA7_LEN; i++) {
        const char c = p[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return 0; /* also the NUL of a shorter hash */
        }
    }
    return p[SHA7_LEN] == '\0' ? (uint32_t)seq : 0;
}

/* An integer 1..UINT32_MAX held in a double (cJSON numbers). */
static bool as_u32(bool has, double d, uint32_t *out)
{
    if (!has || !(d >= 1.0 && d <= U32_MAX_D)) {
        return false; /* also NaN */
    }
    const uint32_t v = (uint32_t)d;
    if ((double)v != d) {
        return false;
    }
    *out = v;
    return true;
}

/* 1..max printable ASCII characters (0x20..0x7e: no control characters, so no newline in the signed message). */
static bool copy_text(const char *in, char *out, size_t max)
{
    if (in == NULL) {
        return false;
    }
    size_t n = 0;
    for (; in[n] != '\0'; n++) {
        if (n >= max || (unsigned char)in[n] < 0x20 || (unsigned char)in[n] > 0x7e) {
            return false;
        }
    }
    if (n == 0) {
        return false;
    }
    memcpy(out, in, n);
    out[n] = '\0';
    return true;
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1; /* uppercase is refused: the hash is signed as lowercase text */
}

fw_check_t fw_manifest_parse(const fw_manifest_in_t *in, fw_manifest_t *out)
{
    if (out == NULL) {
        return FW_ERR_FIELDS;
    }
    memset(out, 0, sizeof(*out));
    fw_manifest_t m;
    memset(&m, 0, sizeof(m));
    uint32_t fw = 0;
    if (in == NULL || !as_u32(in->has_fw, in->fw, &fw) || fw != FW_MANIFEST_VERSION ||
        !copy_text(in->project, m.project, FW_PROJECT_MAX) || !as_u32(in->has_seq, in->seq, &m.seq) ||
        !copy_text(in->version, m.version, FW_VERSION_MAX) || fw_version_seq(m.version) != m.seq ||
        !as_u32(in->has_size, in->size, &m.size) || in->sha256 == NULL || in->sig == NULL) {
        return FW_ERR_FIELDS;
    }
    if (strlen(in->sha256) != FW_SHA256_HEX_LEN) {
        return FW_ERR_FIELDS;
    }
    for (int i = 0; i < FW_SHA256_LEN; i++) {
        const int hi = hex_value(in->sha256[2 * i]);
        const int lo = hex_value(in->sha256[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return FW_ERR_FIELDS;
        }
        m.sha256[i] = (uint8_t)((hi << 4) | lo);
    }
    memcpy(m.sha256_hex, in->sha256, FW_SHA256_HEX_LEN + 1);
    size_t got = 0;
    const size_t sig_len = strlen(in->sig);
    if (sig_len != FW_SIG_B64_LEN || !auth_b64url_decode(in->sig, sig_len, m.sig, sizeof(m.sig), &got) ||
        got != FW_SIG_LEN) {
        return FW_ERR_FIELDS;
    }
    *out = m;
    return FW_OK;
}

size_t fw_signed_message(const fw_manifest_t *m, char *out, size_t out_size)
{
    if (m == NULL || out == NULL || out_size == 0) {
        return 0;
    }
    const int n = snprintf(out, out_size, "OLFW1\n%s\n%lu\n%s\n%lu\n%s\n", m->project, (unsigned long)m->seq,
                           m->version, (unsigned long)m->size, m->sha256_hex);
    if (n < 0 || (size_t)n >= out_size) {
        out[0] = '\0';
        return 0;
    }
    return (size_t)n;
}

fw_check_t fw_manifest_accept(const fw_manifest_t *m, const char *own_project, const char *own_version,
                              uint32_t slot_size)
{
    if (m == NULL || own_project == NULL || strcmp(m->project, own_project) != 0) {
        return FW_ERR_PROJECT;
    }
    if (m->size > slot_size) {
        return FW_ERR_SIZE;
    }
    if (m->seq <= fw_version_seq(own_version)) {
        return FW_ERR_NOT_NEWER;
    }
    return FW_OK;
}

bool fw_manifest_same(const fw_manifest_t *a, const fw_manifest_t *b)
{
    return a != NULL && b != NULL && a->seq == b->seq && a->size == b->size && strcmp(a->project, b->project) == 0 &&
           strcmp(a->version, b->version) == 0 && memcmp(a->sha256, b->sha256, FW_SHA256_LEN) == 0 &&
           memcmp(a->sig, b->sig, FW_SIG_LEN) == 0;
}

const char *fw_check_code(fw_check_t c)
{
    switch (c) {
    case FW_OK:
        return NULL;
    case FW_ERR_NOT_NEWER:
        return "not_newer";
    case FW_ERR_FIELDS:
    case FW_ERR_PROJECT:
    case FW_ERR_SIZE:
    default:
        return "bad_request";
    }
}

/* ---------------------------------------------------------------- transfer */

void fw_xfer_start(fw_xfer_t *x, uint32_t size, int64_t now_ms)
{
    if (x != NULL) {
        x->active = true;
        x->size = size;
        x->offset = 0;
        x->last_ms = now_ms;
    }
}

void fw_xfer_stop(fw_xfer_t *x)
{
    if (x != NULL) {
        memset(x, 0, sizeof(*x));
    }
}

fw_xfer_check_t fw_xfer_check(const fw_xfer_t *x, uint32_t off, size_t len)
{
    if (x == NULL || !x->active) {
        return FW_XFER_INACTIVE;
    }
    if (off != x->offset) {
        return FW_XFER_BAD_OFFSET;
    }
    if (len == 0 || len > FW_CHUNK_MAX || len > (size_t)(x->size - x->offset)) {
        return FW_XFER_BAD_LEN;
    }
    return FW_XFER_OK;
}

void fw_xfer_advance(fw_xfer_t *x, size_t len, int64_t now_ms)
{
    if (x != NULL && x->active && len <= (size_t)(x->size - x->offset)) {
        x->offset += (uint32_t)len;
        x->last_ms = now_ms;
    }
}

bool fw_xfer_complete(const fw_xfer_t *x)
{
    return x != NULL && x->active && x->offset == x->size;
}

bool fw_xfer_expired(const fw_xfer_t *x, int64_t now_ms)
{
    return x != NULL && x->active && now_ms - x->last_ms >= FW_IDLE_MS;
}

unsigned fw_percent(uint32_t done, uint32_t total)
{
    if (total == 0) {
        return 0;
    }
    if (done >= total) {
        return 100;
    }
    return (unsigned)(((uint64_t)done * 100u) / total);
}

bool fw_progress_step(unsigned *last_tenth, unsigned percent)
{
    if (last_tenth == NULL) {
        return false;
    }
    const unsigned tenth = (percent > 100 ? 100 : percent) / 10;
    if (tenth <= *last_tenth) {
        return false;
    }
    *last_tenth = tenth;
    return true;
}
