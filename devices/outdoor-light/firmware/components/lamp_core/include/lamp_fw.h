/*
 * Firmware update from the app: the pure part (README "Update (OTA)"). Pure C.
 *
 * - Versions: CI builds "r<seq>-<sha7>"; fw_version_seq() reads seq strictly, anything else (a local build) is 0.
 * - Manifest: {"fw":1, project, seq, version, size, sha256, sig}; the caller (main/fw.c) takes the fields out of the
 *   JSON, fw_manifest_parse() checks and decodes them, fw_signed_message() builds the bytes the signature covers
 *   (ECDSA P-256 over their SHA-256, checked in main/fw.c with lamp_crypto), fw_manifest_accept() decides whether this
 *   light takes it (project, size, only a higher seq).
 * - Transfer over Bluetooth: the offset state of fw.begin / fw.chunk / fw.end and the idle limit.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FW_MANIFEST_VERSION 1
#define FW_PROJECT_MAX 31            /**< characters; esp_app_desc_t.project_name holds 31 plus NUL */
#define FW_VERSION_MAX 31            /**< characters; esp_app_desc_t.version holds 31 plus NUL */
#define FW_SHA256_LEN 32
#define FW_SHA256_HEX_LEN 64
#define FW_SIG_LEN 64                /**< raw r || s */
#define FW_SIG_B64_LEN 86            /**< base64url of 64 bytes, without padding */
#define FW_CHUNK_MAX 2880            /**< bytes per fw.chunk: 3840 base64url characters, the sealed request < 4096 */
#define FW_IDLE_MS (2 * 60 * 1000)   /**< a Bluetooth transfer without a piece for this long is aborted */
#define FW_SIGNED_MSG_MAX 192        /**< "OLFW1\n" + project + seq + version + size + hash, newlines: at most 157 */

/** A checked manifest. */
typedef struct {
    char project[FW_PROJECT_MAX + 1];
    uint32_t seq;
    char version[FW_VERSION_MAX + 1];
    uint32_t size;
    char sha256_hex[FW_SHA256_HEX_LEN + 1]; /**< lowercase, as signed */
    uint8_t sha256[FW_SHA256_LEN];
    uint8_t sig[FW_SIG_LEN];
} fw_manifest_t;

/** The manifest fields as found in the JSON. A missing or non-number field: has_* false; a missing string: NULL. */
typedef struct {
    bool has_fw;
    double fw;
    const char *project;
    bool has_seq;
    double seq;
    const char *version;
    bool has_size;
    double size;
    const char *sha256;
    const char *sig;
} fw_manifest_in_t;

typedef enum {
    FW_OK = 0,
    FW_ERR_FIELDS,    /**< "bad_request": a field is missing or malformed, or version does not match seq */
    FW_ERR_PROJECT,   /**< "bad_request": firmware of another device */
    FW_ERR_SIZE,      /**< "bad_request": larger than the update slot */
    FW_ERR_NOT_NEWER, /**< "not_newer": seq not above the running one */
} fw_check_t;

/**
 * seq of a version string "r<seq>-<sha7>": seq decimal digits (leading zeros allowed) up to 4294967295, sha7 exactly 7
 * lowercase hex digits, nothing before or after. @return seq, or 0 for anything else (NULL, a local build)
 */
uint32_t fw_version_seq(const char *version);

/**
 * Check and decode the fields: fw == 1; project 1..FW_PROJECT_MAX printable ASCII characters; seq an integer
 * 1..4294967295; version 1..FW_VERSION_MAX characters with fw_version_seq(version) == seq; size an integer
 * 1..4294967295; sha256 64 lowercase hex digits; sig base64url of exactly 64 bytes.
 * @param out  filled on FW_OK, zeroed otherwise
 * @return FW_OK or FW_ERR_FIELDS
 */
fw_check_t fw_manifest_parse(const fw_manifest_in_t *in, fw_manifest_t *out);

/**
 * The signed message: "OLFW1\n" project "\n" seq "\n" version "\n" size "\n" sha256hex "\n" (numbers decimal).
 * @return its length (a NUL follows), 0 if out is too small (FW_SIGNED_MSG_MAX always fits) or m is NULL
 */
size_t fw_signed_message(const fw_manifest_t *m, char *out, size_t out_size);

/**
 * Does this light take the (signature-checked) manifest? Checked in this order: project equal to own_project
 * (FW_ERR_PROJECT), size at most slot_size (FW_ERR_SIZE), seq above fw_version_seq(own_version) (FW_ERR_NOT_NEWER).
 */
fw_check_t fw_manifest_accept(const fw_manifest_t *m, const char *own_project, const char *own_version,
                              uint32_t slot_size);

/** True if both describe the same image (seq, version, size, project, hash and signature). */
bool fw_manifest_same(const fw_manifest_t *a, const fw_manifest_t *b);

/** Error code for the app: "bad_request", "not_newer"; NULL for FW_OK. */
const char *fw_check_code(fw_check_t c);

/* ---------------------------------------------------------------- transfer over Bluetooth */

typedef struct {
    bool active;
    uint32_t size;   /**< bytes of the image */
    uint32_t offset; /**< bytes received so far (the next fw.chunk must start here) */
    int64_t last_ms; /**< time of fw.begin or the last piece */
} fw_xfer_t;

typedef enum {
    FW_XFER_OK,
    FW_XFER_INACTIVE,   /**< no transfer running */
    FW_XFER_BAD_OFFSET, /**< "bad_offset": off is not the expected offset */
    FW_XFER_BAD_LEN,    /**< "bad_request": 0 bytes, more than FW_CHUNK_MAX, or beyond the image size */
} fw_xfer_check_t;

/** Start a transfer of size bytes (offset 0). */
void fw_xfer_start(fw_xfer_t *x, uint32_t size, int64_t now_ms);

/** End it (inactive, all zero). */
void fw_xfer_stop(fw_xfer_t *x);

/** May a piece of len bytes at off be written? Changes nothing. */
fw_xfer_check_t fw_xfer_check(const fw_xfer_t *x, uint32_t off, size_t len);

/** A piece of len bytes was written (call only after FW_XFER_OK and a successful write). */
void fw_xfer_advance(fw_xfer_t *x, size_t len, int64_t now_ms);

/** Every byte is there. */
bool fw_xfer_complete(const fw_xfer_t *x);

/** Active and no piece (or fw.begin) for FW_IDLE_MS or longer. */
bool fw_xfer_expired(const fw_xfer_t *x, int64_t now_ms);

/** done of total in whole percent, 0..100 (0 for total 0). */
unsigned fw_percent(uint32_t done, uint32_t total);

/**
 * Progress events at most every 10 %: true if percent reached a new tenth since *last_tenth (then updated).
 * Start with *last_tenth = 0 (0 % sends nothing).
 */
bool fw_progress_step(unsigned *last_tenth, unsigned percent);

#ifdef __cplusplus
}
#endif
