#include "gw_relay.h"

#include <string.h>

/* ---------------------------------------------------------------- route choice */

bool gw_via_parse(const char *via, gw_via_t *out)
{
    gw_via_t v;
    if (via == NULL) {
        v = GW_VIA_ANY;
    } else if (strcmp(via, "lan") == 0) {
        v = GW_VIA_LAN;
    } else if (strcmp(via, "ble") == 0) {
        v = GW_VIA_BLE;
    } else {
        return false;
    }
    if (out != NULL) {
        *out = v;
    }
    return true;
}

const char *gw_via_name(gw_via_t via)
{
    switch (via) {
    case GW_VIA_LAN:
        return "lan";
    case GW_VIA_BLE:
        return "ble";
    default:
        return "";
    }
}

gw_route_step_t gw_route_first(gw_via_t via, bool heard)
{
    if (via == GW_VIA_BLE) {
        return heard ? GW_ROUTE_BLE : GW_ROUTE_FAIL;
    }
    return GW_ROUTE_LAN;
}

gw_route_step_t gw_route_after_lan(gw_via_t via, const char *lan_error, bool heard)
{
    if (via != GW_VIA_ANY || !heard || lan_error == NULL) {
        return GW_ROUTE_FAIL;
    }
    static const char *const FALLBACK[] = { "no_wifi", "not_found", "light_old", "unreachable" };
    for (size_t i = 0; i < sizeof(FALLBACK) / sizeof(FALLBACK[0]); i++) {
        if (strcmp(lan_error, FALLBACK[i]) == 0) {
            return GW_ROUTE_BLE;
        }
    }
    return GW_ROUTE_FAIL;
}

static int hex_digit(char c)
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

bool gw_ble_addr_from_dev(const char *dev, uint8_t addr_msb[6])
{
    if (dev == NULL || addr_msb == NULL || strlen(dev) != 12) {
        return false;
    }
    uint8_t mac[6];
    for (size_t i = 0; i < 6; i++) {
        const int hi = hex_digit(dev[2 * i]);
        const int lo = hex_digit(dev[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        mac[i] = (uint8_t)(hi << 4 | lo);
    }
    mac[5] = (uint8_t)(mac[5] + 2u);
    memcpy(addr_msb, mac, sizeof(mac));
    return true;
}

bool gw_lan_near(const gw_lan_t *lan, const char *dev, int64_t now_ms, int8_t *rssi)
{
    if (lan == NULL || dev == NULL) {
        return false;
    }
    for (size_t i = 0; i < lan->n_lights && i < GW_LAN_MAX; i++) {
        const gw_lan_light_t *l = &lan->lights[i];
        if (strcmp(l->dev, dev) == 0) {
            const bool near = l->ble && now_ms - l->ble_ms <= GW_LAN_NEAR_EXPIRE_MS;
            if (near && rssi != NULL) {
                *rssi = l->rssi;
            }
            return near;
        }
    }
    return false;
}

/* ---------------------------------------------------------------- pairing gate */

bool gw_op_is_pairing(const char *op)
{
    return op != NULL && strncmp(op, "pair.", 5) == 0;
}

gw_pair_gate_t gw_pair_gate(bool relay, bool parsed, const char *op, bool admin_route, bool have_rssi, int rssi,
                            int min_rssi)
{
    if (!relay) {
        return GW_PAIR_FORWARD;
    }
    if (!parsed) {
        return admin_route ? GW_PAIR_FORWARD : GW_PAIR_DROP; /* fail closed without a signed-in admin */
    }
    if (!gw_op_is_pairing(op)) {
        return GW_PAIR_FORWARD;
    }
    if (!admin_route) {
        return GW_PAIR_FORBIDDEN;
    }
    if (!have_rssi || rssi < min_rssi) {
        return GW_PAIR_TOO_FAR;
    }
    return GW_PAIR_FORWARD;
}

const char *gw_pair_gate_code(gw_pair_gate_t g)
{
    switch (g) {
    case GW_PAIR_FORBIDDEN:
        return "pair_forbidden";
    case GW_PAIR_TOO_FAR:
        return "too_far";
    default:
        return NULL;
    }
}

/* ---------------------------------------------------------------- directory push */

void gw_push_init(gw_push_t *p)
{
    if (p != NULL) {
        memset(p, 0, sizeof(*p));
    }
}

static int push_find(const gw_push_t *p, const char *dev)
{
    for (size_t i = 0; i < p->n && i < GW_PUSH_MAX; i++) {
        if (strcmp(p->r[i].dev, dev) == 0) {
            return (int)i;
        }
    }
    return -1;
}

bool gw_push_due(const gw_push_t *p, const char *dev, uint32_t seq, bool route_open)
{
    if (p == NULL || dev == NULL || seq == 0 || route_open) {
        return false;
    }
    const int i = push_find(p, dev);
    return i < 0 || (p->r[i].confirmed < seq && p->r[i].refused < seq);
}

gw_push_result_t gw_push_classify(bool ok, const char *error_code)
{
    if (ok) {
        return GW_PUSH_OK;
    }
    static const char *const REFUSED[] = { "not_trusted", "wrong_um", "not_joined", "unknown_op" };
    for (size_t i = 0; error_code != NULL && i < sizeof(REFUSED) / sizeof(REFUSED[0]); i++) {
        if (strcmp(error_code, REFUSED[i]) == 0) {
            return GW_PUSH_REFUSED;
        }
    }
    return GW_PUSH_FAILED;
}

void gw_push_note(gw_push_t *p, const char *dev, uint32_t seq, gw_push_result_t res, uint32_t reply_seq,
                  int64_t now_ms)
{
    if (p == NULL || !gw_text_valid(dev, GW_LAN_ID_MAX)) {
        return;
    }
    int i = push_find(p, dev);
    if (i < 0) {
        if (p->n < GW_PUSH_MAX) {
            i = (int)p->n++;
        } else {
            i = 0; /* full: replace the least recently used */
            for (size_t k = 1; k < GW_PUSH_MAX; k++) {
                if (p->r[k].used_ms < p->r[i].used_ms) {
                    i = (int)k;
                }
            }
        }
        memset(&p->r[i], 0, sizeof(p->r[i]));
        memcpy(p->r[i].dev, dev, strlen(dev));
    }
    gw_push_rec_t *r = &p->r[i];
    r->used_ms = now_ms;
    if (res == GW_PUSH_OK && reply_seq >= seq && reply_seq > r->confirmed) {
        r->confirmed = reply_seq;
    } else if (res == GW_PUSH_REFUSED && seq > r->refused) {
        r->refused = seq;
    }
}
