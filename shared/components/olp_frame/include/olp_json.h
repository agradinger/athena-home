/*
 * The nesting check every OLP1 reader runs before cJSON parses a message (cJSON recurses once per level). The light
 * (components/lamp_core cmd_json_depth_ok) and the gateway's pairing gate on the relay (devices/gateway/firmware
 * main/route.c) use this one function, so both read exactly the same messages. Pure C.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The nesting limit of OLP1 messages (requests and their args). */
#define OLP_JSON_DEPTH_MAX 8

/**
 * True if the JSON text nests arrays/objects at most max_depth levels deep. Brackets inside strings (with escapes)
 * do not count; the text is not validated otherwise.
 */
bool olp_json_depth_ok(const char *text, size_t len, int max_depth);

#ifdef __cplusplus
}
#endif
