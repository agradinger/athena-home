#include "gw_core.h"

#include <string.h>

void gw_lan_init(gw_lan_t *lan)
{
    memset(lan, 0, sizeof(*lan));
}

/* id: 1..GW_LAN_ID_MAX bytes of valid UTF-8 without control characters. */
static bool id_ok(const char *id, size_t len)
{
    return gw_text_valid_n(id, len, GW_LAN_ID_MAX);
}

/* The name cut at a UTF-8 boundary, else (missing, empty, invalid) the id; out has GW_LAN_NAME_MAX + 1 bytes. */
static void copy_name(char *out, const char *name, size_t name_len, const char *id, size_t id_len)
{
    const size_t n = name != NULL ? gw_utf8_cut(name, name_len, GW_LAN_NAME_MAX) : 0;
    if (n > 0 && gw_text_valid_n(name, n, GW_LAN_NAME_MAX)) {
        memcpy(out, name, n);
        out[n] = '\0';
    } else {
        memcpy(out, id, id_len); /* id_len <= GW_LAN_ID_MAX < GW_LAN_NAME_MAX */
        out[id_len] = '\0';
    }
}

static bool same(const char *stored, const char *id, size_t len)
{
    return strlen(stored) == len && memcmp(stored, id, len) == 0;
}

bool gw_lan_add_light(gw_lan_t *lan, const char *id, size_t id_len, const char *name, size_t name_len, bool olp,
                      const char *fw, size_t fw_len)
{
    if (lan == NULL || !id_ok(id, id_len)) {
        return false;
    }
    for (size_t i = 0; i < lan->n_lights; i++) {
        if (same(lan->lights[i].dev, id, id_len)) {
            return false;
        }
    }
    if (lan->n_lights >= GW_LAN_MAX) {
        lan->more = true;
        return false;
    }
    gw_lan_light_t *l = &lan->lights[lan->n_lights++];
    memset(l, 0, sizeof(*l));
    memcpy(l->dev, id, id_len);
    copy_name(l->name, name, name_len, id, id_len);
    l->olp = olp;
    if (fw != NULL && gw_text_valid_n(fw, fw_len, GW_LAN_FW_MAX)) {
        memcpy(l->fw, fw, fw_len);
    }
    return true;
}

bool gw_lan_add_peer(gw_lan_t *lan, const char *own_id, const char *id, size_t id_len, const char *name,
                     size_t name_len)
{
    if (lan == NULL || !id_ok(id, id_len) || (own_id != NULL && same(own_id, id, id_len))) {
        return false;
    }
    for (size_t i = 0; i < lan->n_peers; i++) {
        if (same(lan->peers[i].id, id, id_len)) {
            return false;
        }
    }
    if (lan->n_peers >= GW_LAN_MAX) {
        lan->more = true;
        return false;
    }
    gw_lan_peer_t *p = &lan->peers[lan->n_peers++];
    memset(p, 0, sizeof(*p));
    memcpy(p->id, id, id_len);
    copy_name(p->name, name, name_len, id, id_len);
    return true;
}
