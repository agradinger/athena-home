#include "gw_core.h"

#include <string.h>

void gw_lan_init(gw_lan_t *lan)
{
    if (lan != NULL) {
        memset(lan, 0, sizeof(*lan));
    }
}

/* id: 1..GW_LAN_ID_MAX bytes of valid UTF-8 without control characters. */
static bool id_ok(const char *id, size_t len)
{
    return gw_text_valid_n(id, len, GW_LAN_ID_MAX);
}

/* The length of the name cut at a UTF-8 boundary to GW_LAN_NAME_MAX, or 0 if it is missing, empty or invalid. */
static size_t name_ok(const char *name, size_t len)
{
    const size_t n = name != NULL ? gw_utf8_cut(name, len, GW_LAN_NAME_MAX) : 0;
    return n > 0 && gw_text_valid_n(name, n, GW_LAN_NAME_MAX) ? n : 0;
}

/* out has room for len + 1 bytes. */
static void set_text(char *out, const char *s, size_t len)
{
    memcpy(out, s, len);
    out[len] = '\0';
}

static bool same(const char *stored, const char *id, size_t len)
{
    return strlen(stored) == len && memcmp(stored, id, len) == 0;
}

static bool fresh(int64_t now_ms, int64_t seen_ms)
{
    return now_ms - seen_ms <= GW_LAN_EXPIRE_MS;
}

static bool near_fresh(int64_t now_ms, int64_t seen_ms)
{
    return now_ms - seen_ms <= GW_LAN_NEAR_EXPIRE_MS;
}

static void refuse(gw_lan_t *lan, int64_t now_ms)
{
    lan->more = true;
    lan->more_ms = now_ms;
}

static gw_lan_light_t *find_light(gw_lan_t *lan, const char *dev, size_t len)
{
    for (size_t i = 0; i < lan->n_lights; i++) {
        if (same(lan->lights[i].dev, dev, len)) {
            return &lan->lights[i];
        }
    }
    return NULL;
}

/* A new light named by its id (no source yet), or NULL (and more) when the table is full. dev is valid. */
static gw_lan_light_t *new_light(gw_lan_t *lan, int64_t now_ms, const char *dev, size_t len)
{
    if (lan->n_lights >= GW_LAN_MAX) {
        refuse(lan, now_ms);
        return NULL;
    }
    gw_lan_light_t *l = &lan->lights[lan->n_lights++];
    memset(l, 0, sizeof(*l));
    set_text(l->dev, dev, len);
    set_text(l->name, dev, len); /* len <= GW_LAN_ID_MAX < GW_LAN_NAME_MAX */
    l->name_src = GW_LAN_NAME_ID;
    return l;
}

/* The light's mDNS source is gone: olp and fw go with it, its name may now be replaced by a Bluetooth name. */
static void drop_mdns_source(gw_lan_light_t *l)
{
    l->mdns = false;
    l->olp = false;
    l->fw[0] = '\0';
    if (l->name_src == GW_LAN_NAME_MDNS) {
        l->name_src = GW_LAN_NAME_BLE;
    }
}

gw_lan_res_t gw_lan_light_mdns(gw_lan_t *lan, uint32_t search, int64_t now_ms, const char *id, size_t id_len,
                               const char *name, size_t name_len, bool olp, const char *fw, size_t fw_len)
{
    if (lan == NULL || !id_ok(id, id_len)) {
        return GW_LAN_SKIPPED;
    }
    gw_lan_light_t *l = find_light(lan, id, id_len);
    if (l != NULL && l->mdns && l->mdns_search == search) {
        return GW_LAN_SKIPPED; /* the first answer of this search wins */
    }
    gw_lan_res_t res = GW_LAN_UPDATED;
    if (l == NULL) {
        l = new_light(lan, now_ms, id, id_len);
        if (l == NULL) {
            return GW_LAN_SKIPPED;
        }
        res = GW_LAN_ADDED;
    }
    const size_t n = name_ok(name, name_len);
    if (n > 0) {
        set_text(l->name, name, n);
        l->name_src = GW_LAN_NAME_MDNS;
    } else if (l->name_src != GW_LAN_NAME_BLE) {
        set_text(l->name, id, id_len); /* no name: the id, unless Bluetooth gave one */
        l->name_src = GW_LAN_NAME_ID;
    }
    l->olp = olp;
    if (fw != NULL && gw_text_valid_n(fw, fw_len, GW_LAN_FW_MAX)) {
        set_text(l->fw, fw, fw_len);
    } else {
        l->fw[0] = '\0';
    }
    l->mdns = true;
    l->mdns_ms = now_ms;
    l->mdns_search = search;
    return res;
}

gw_lan_res_t gw_lan_peer_mdns(gw_lan_t *lan, uint32_t search, int64_t now_ms, const char *own_id, const char *id,
                              size_t id_len, const char *name, size_t name_len)
{
    if (lan == NULL || !id_ok(id, id_len) || (own_id != NULL && same(own_id, id, id_len))) {
        return GW_LAN_SKIPPED;
    }
    gw_lan_peer_t *p = NULL;
    for (size_t i = 0; i < lan->n_peers && p == NULL; i++) {
        if (same(lan->peers[i].id, id, id_len)) {
            p = &lan->peers[i];
        }
    }
    if (p != NULL && p->search == search) {
        return GW_LAN_SKIPPED; /* the first answer of this search wins */
    }
    gw_lan_res_t res = GW_LAN_UPDATED;
    if (p == NULL) {
        if (lan->n_peers >= GW_LAN_MAX) {
            refuse(lan, now_ms);
            return GW_LAN_SKIPPED;
        }
        p = &lan->peers[lan->n_peers++];
        memset(p, 0, sizeof(*p));
        set_text(p->id, id, id_len);
        res = GW_LAN_ADDED;
    }
    const size_t n = name_ok(name, name_len);
    if (n > 0) {
        set_text(p->name, name, n);
    } else {
        set_text(p->name, id, id_len);
    }
    p->seen_ms = now_ms;
    p->search = search;
    return res;
}

void gw_lan_dev_from_ble(const uint8_t addr_msb[6], char out[13])
{
    uint8_t mac[6];
    memcpy(mac, addr_msb, sizeof(mac));
    mac[5] = (uint8_t)(mac[5] - 2u); /* the Bluetooth address is the station MAC with the last byte + 2, no carry */
    gw_hex_id(mac, out);
}

gw_lan_res_t gw_lan_light_ble(gw_lan_t *lan, int64_t now_ms, const uint8_t addr_msb[6], int8_t rssi)
{
    if (lan == NULL || addr_msb == NULL) {
        return GW_LAN_SKIPPED;
    }
    char dev[13];
    gw_lan_dev_from_ble(addr_msb, dev);
    gw_lan_light_t *l = find_light(lan, dev, 12);
    gw_lan_res_t res = GW_LAN_UPDATED;
    if (l == NULL) {
        l = new_light(lan, now_ms, dev, 12);
        if (l == NULL) {
            return GW_LAN_SKIPPED;
        }
        res = GW_LAN_ADDED;
    }
    l->ble = true;
    l->ble_ms = now_ms;
    l->rssi = rssi;
    return res;
}

bool gw_lan_ble_name(gw_lan_t *lan, const uint8_t addr_msb[6], const char *name, size_t name_len)
{
    if (lan == NULL || addr_msb == NULL) {
        return false;
    }
    char dev[13];
    gw_lan_dev_from_ble(addr_msb, dev);
    gw_lan_light_t *l = find_light(lan, dev, 12);
    if (l == NULL || !l->ble || l->name_src == GW_LAN_NAME_MDNS) {
        return false; /* never adds a light; the mDNS name wins */
    }
    const size_t n = name_ok(name, name_len);
    if (n == 0 || (l->name_src == GW_LAN_NAME_BLE && same(l->name, name, n))) {
        return false;
    }
    set_text(l->name, name, n);
    l->name_src = GW_LAN_NAME_BLE;
    return true;
}

/* Keep the lights with a source and the peers seen within GW_LAN_EXPIRE_MS, in their order. */
static size_t compact(gw_lan_t *lan, int64_t now_ms, bool drop_peers)
{
    size_t k = 0;
    for (size_t i = 0; i < lan->n_lights; i++) {
        if (lan->lights[i].mdns || lan->lights[i].ble) {
            if (k != i) {
                lan->lights[k] = lan->lights[i];
            }
            k++;
        }
    }
    size_t removed = lan->n_lights - k;
    lan->n_lights = k;
    k = 0;
    for (size_t i = 0; i < lan->n_peers; i++) {
        if (!drop_peers && fresh(now_ms, lan->peers[i].seen_ms)) {
            if (k != i) {
                lan->peers[k] = lan->peers[i];
            }
            k++;
        }
    }
    removed += lan->n_peers - k;
    lan->n_peers = k;
    return removed;
}

size_t gw_lan_expire(gw_lan_t *lan, int64_t now_ms)
{
    if (lan == NULL) {
        return 0;
    }
    for (size_t i = 0; i < lan->n_lights; i++) {
        gw_lan_light_t *l = &lan->lights[i];
        if (l->mdns && !fresh(now_ms, l->mdns_ms)) {
            drop_mdns_source(l);
        }
        if (l->ble && !near_fresh(now_ms, l->ble_ms)) {
            l->ble = false;
        }
    }
    if (lan->more && !fresh(now_ms, lan->more_ms)) {
        lan->more = false;
    }
    return compact(lan, now_ms, false);
}

size_t gw_lan_drop_mdns(gw_lan_t *lan)
{
    if (lan == NULL) {
        return 0;
    }
    for (size_t i = 0; i < lan->n_lights; i++) {
        drop_mdns_source(&lan->lights[i]);
    }
    return compact(lan, 0, true);
}

size_t gw_lan_heard_since(const gw_lan_t *lan, int64_t since_ms)
{
    size_t n = 0;
    for (size_t i = 0; lan != NULL && i < lan->n_lights; i++) {
        n += lan->lights[i].ble && lan->lights[i].ble_ms >= since_ms ? 1u : 0u;
    }
    return n;
}

bool gw_lan_more(const gw_lan_t *lan, int64_t now_ms)
{
    return lan != NULL && lan->more && fresh(now_ms, lan->more_ms);
}
