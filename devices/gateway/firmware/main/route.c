#include "route.h"

#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "cJSON.h"
#include "esp_app_desc.h"
#include "esp_check.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"
#include "mdns.h"
#include "gatt.h"
#include "gw_core.h"
#include "lamp_ble_frame.h"
#include "olp_lan_frame.h"
#include "setup.h"
#include "wifi.h"

#define UP_STACK 8192          /* cJSON, mDNS, the TCP connect, and ECDH with the box buffers (setup.c) */
#define LAN_STACK 4096
#define TASK_PRIO 5
#define QUEUE_DEPTH 4          /* messages of one phone waiting for its up task; more are dropped */
#define LOOKUP_MS 3000         /* mDNS: at most 3 s */
#define CONNECT_MS 3000        /* TCP connect: at most 3 s */
#define SEND_TIMEOUT_MS 1000   /* SO_SNDTIMEO and the total budget of one LAN frame */
#define TICK_MS 100            /* lan task: a closed Bluetooth connection or a broken send is seen within this */
#define KEY_TICK_MS 1000       /* up task: the key of a closed Bluetooth connection is destroyed within this */
#define OLD_ROUTE_WAIT_TICKS 10 /* gateway.route waits up to 1 s for the slot's last route to close */
#define KEEP_IDLE_S 30         /* keepalive as on the light's side */
#define KEEP_INTVL_S 10
#define KEEP_COUNT 3
#define RX_CHUNK 1460          /* one TCP segment */
#define LIGHT_ID_MAX 32        /* light id (hello.dev.id) */
#define LIGHT_NAME_MAX 64      /* light name from mDNS (the light allows 32 bytes) */
#define SERVICE "_outdoor-light"
#define GW_SERVICE "_athena-gw" /* other gateways (app_main.c) */
#define PROTO "_tcp"
#define LAN_QUERY_MS 1500       /* background search: both mDNS queries run this long */
#define LAN_DONE_MS 3000        /* ... and are surely over this long after they started */
#define LAN_JSON_BUDGET 3500    /* gateway.lan: the reply stays well below the 4096-byte message limit */
#define LAN_QUERY_RESULTS (2 * GW_LAN_MAX) /* answers per query, duplicates included: the table keeps 16 */
#define DISC_STACK 4096
#define DISC_PRIO (TASK_PRIO - 1) /* below the phones' up tasks */
#define DISC_TICK_MS 1000       /* gw_disc: expiry, the Wi-Fi state and the schedule */
#define DISC_EVERY_MS 30000     /* an mDNS round and a Bluetooth scan each this often */
#define DISC_BLE_OFFSET_MS 15000 /* the scan this long after the mDNS round */
#define DISC_SCAN_MS 3000       /* one Bluetooth scan */
#define DISC_REPORT_MS (DISC_SCAN_MS + DISC_TICK_MS) /* its count is logged this long after it started */
#define DISC_LOCK_MS 4000       /* an mDNS round waits this long for a gateway.route lookup, else it skips */
#define DISC_RAM_AFTER 20       /* searches (mDNS rounds and scans) before the one RAM log */
#define AGE_COST 16             /* JSON of "age":<seconds>, */
#define RSSI_COST 12            /* JSON of "rssi":-127, */

static const char *TAG = "route";

/* A message of a phone: [2 bytes room for the LAN header][message]. */
typedef struct {
    uint32_t gen;
    size_t len;
    uint8_t buf[];
} msg_t;

/* The route of one Bluetooth slot. fd, fd_gen, broken, sending and fd_open change under lock, which is only ever
 * held briefly (never across a send). Only the up task opens a route and sends on it, only the lan task closes it,
 * and never while a send runs (sending), so neither task uses an fd that was closed and reused meanwhile. */
typedef struct {
    SemaphoreHandle_t lock;
    int fd;               /* TCP connection to the light, -1 without route */
    uint32_t fd_gen;      /* the Bluetooth connection the route belongs to */
    bool broken;          /* close the route and end the Bluetooth connection (a send failed, or a close had to wait) */
    bool sending;         /* the up task sends on fd right now: the lan task closes it afterwards */
    atomic_bool fd_open;  /* fd >= 0, readable without the lock (slot choice) */
    atomic_bool working;  /* the up task handles a message of this slot */
    QueueHandle_t queue;  /* msg_t *, filled by the NimBLE host task */
    lan_reasm_t lan;      /* lan task only */
} slot_t;

static slot_t s_slots[GW_GATT_SLOTS];
static TaskHandle_t s_up_tasks[GW_GATT_SLOTS];
static TaskHandle_t s_lan_task;
static TaskHandle_t s_disc_task;
static const char *s_name;
static const char *s_id;     /* 12 hex digits (gw_hex_id) */
static gw_lan_t s_table;     /* the background search's table, under s_table_lock (about 4.5 KB: not on a stack) */
static SemaphoreHandle_t s_table_lock; /* held briefly only, never across an mDNS or Bluetooth call */
static uint8_t s_rx[RX_CHUNK]; /* lan task only */

/* ---------------------------------------------------------------- mDNS lookup */

typedef struct {
    bool found;
    bool has_olp;
    uint16_t port;
    bool has_ip;
    esp_ip4_addr_t ip;
    char name[LIGHT_NAME_MAX + 1];
} light_info_t;

static SemaphoreHandle_t s_lookup_lock; /* one mDNS lookup at a time: gateway.route's browse or a background round */
static SemaphoreHandle_t s_lookup_done;
static portMUX_TYPE s_lookup_mux = portMUX_INITIALIZER_UNLOCKED; /* s_lookup: up task and mDNS task */
static struct {
    bool active;
    char dev[LIGHT_ID_MAX + 1];
    light_info_t info;
} s_lookup;

/* Value of a TXT key, or NULL. */
static const char *txt_get(const mdns_result_t *r, const char *key, size_t *len)
{
    for (size_t i = 0; i < r->txt_count; i++) {
        if (r->txt[i].key != NULL && strcmp(r->txt[i].key, key) == 0) {
            *len = r->txt_value_len != NULL ? r->txt_value_len[i] : 0;
            return r->txt[i].value != NULL ? r->txt[i].value : "";
        }
    }
    return NULL;
}

/* "4280" -> 4280; 0 for anything that is not a port. */
static uint16_t parse_port(const char *s, size_t len)
{
    if (s == NULL || len == 0 || len > 5) {
        return 0;
    }
    uint32_t v = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return 0;
        }
        v = v * 10u + (uint32_t)(s[i] - '0');
    }
    return v >= 1 && v <= 65535 ? (uint16_t)v : 0;
}

/* Copy at most LIGHT_NAME_MAX bytes, cut at a UTF-8 character boundary. */
static void copy_name(char *out, const char *s, size_t len)
{
    if (len > LIGHT_NAME_MAX) {
        len = LIGHT_NAME_MAX;
        while (len > 0 && ((uint8_t)s[len] & 0xc0u) == 0x80u) {
            len--;
        }
    }
    memcpy(out, s, len);
    out[len] = '\0';
}

/* mDNS task: a browse result appeared or changed. Results may come in parts (TXT, SRV, address). */
static void browse_cb(mdns_result_t *r)
{
    if (r == NULL || r->ttl == 0 || r->txt == NULL) {
        return;
    }
    size_t id_len = 0;
    const char *id = txt_get(r, "id", &id_len);
    if (id == NULL) {
        return;
    }
    bool done = false;
    taskENTER_CRITICAL(&s_lookup_mux);
    if (s_lookup.active && id_len == strlen(s_lookup.dev) && memcmp(id, s_lookup.dev, id_len) == 0) {
        light_info_t *li = &s_lookup.info;
        li->found = true;
        size_t len = 0;
        const char *olp = txt_get(r, "olp", &len);
        li->port = parse_port(olp, len);
        li->has_olp = li->port != 0;
        const char *name = txt_get(r, "name", &len);
        if (name != NULL && len > 0) {
            copy_name(li->name, name, len);
        } else if (r->instance_name != NULL) {
            copy_name(li->name, r->instance_name, strlen(r->instance_name));
        }
        for (const mdns_ip_addr_t *a = r->addr; a != NULL; a = a->next) {
            if (a->addr.type == ESP_IPADDR_TYPE_V4) {
                li->ip = a->addr.u_addr.ip4;
                li->has_ip = true;
                break;
            }
        }
        done = !li->has_olp || li->has_ip; /* light_old needs no address */
    }
    taskEXIT_CRITICAL(&s_lookup_mux);
    if (done) {
        xSemaphoreGive(s_lookup_done);
    }
}

/* Browse _outdoor-light._tcp for at most LOOKUP_MS; stops as soon as the light with TXT id == dev is complete. */
static void lookup(const char *dev, light_info_t *out)
{
    memset(out, 0, sizeof(*out));
    xSemaphoreTake(s_lookup_lock, portMAX_DELAY);
    (void)xSemaphoreTake(s_lookup_done, 0); /* a late signal of the last lookup */
    taskENTER_CRITICAL(&s_lookup_mux);
    memset(&s_lookup.info, 0, sizeof(s_lookup.info));
    strlcpy(s_lookup.dev, dev, sizeof(s_lookup.dev));
    s_lookup.active = true;
    taskEXIT_CRITICAL(&s_lookup_mux);

    if (mdns_browse_new(SERVICE, PROTO, browse_cb) == NULL) {
        ESP_LOGW(TAG, "mDNS browse could not start");
    } else {
        (void)xSemaphoreTake(s_lookup_done, pdMS_TO_TICKS(LOOKUP_MS));
        if (mdns_browse_delete(SERVICE, PROTO) != ESP_OK) {
            ESP_LOGW(TAG, "mDNS browse could not stop");
        }
    }

    taskENTER_CRITICAL(&s_lookup_mux);
    s_lookup.active = false; /* a callback still queued in the mDNS task changes nothing from now on */
    *out = s_lookup.info;
    taskEXIT_CRITICAL(&s_lookup_mux);
    xSemaphoreGive(s_lookup_lock);
}

/* ---------------------------------------------------------------- TCP */

static void set_opt(int fd, int level, int name, int value, const char *what)
{
    if (setsockopt(fd, level, name, &value, sizeof(value)) != 0) {
        ESP_LOGW(TAG, "socket option %s: errno %d", what, errno); /* the route works without it */
    }
}

/* Connect within CONNECT_MS; returns a blocking socket with the link options, or -1. */
static int tcp_connect(esp_ip4_addr_t ip, uint16_t port)
{
    const int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) {
        ESP_LOGW(TAG, "socket: errno %d", errno);
        return -1;
    }
    struct sockaddr_in sa = { 0 };
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = ip.addr; /* both in network byte order */

    const int flags = fcntl(fd, F_GETFL, 0);
    bool ok = flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
    if (ok && connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        if (errno != EINPROGRESS) {
            ESP_LOGW(TAG, "connect: errno %d", errno);
            ok = false;
        } else {
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(fd, &wfds);
            struct timeval tv = { .tv_sec = CONNECT_MS / 1000, .tv_usec = (CONNECT_MS % 1000) * 1000 };
            const int n = select(fd + 1, NULL, &wfds, NULL, &tv);
            int soerr = 0;
            socklen_t slen = sizeof(soerr);
            if (n <= 0) {
                ESP_LOGW(TAG, "connect: %s", n == 0 ? "timeout" : "select failed");
                ok = false;
            } else if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 || soerr != 0) {
                ESP_LOGW(TAG, "connect: error %d", soerr);
                ok = false;
            }
        }
    }
    if (ok && fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) != 0) {
        ok = false; /* blocking sends with SO_SNDTIMEO; reads use MSG_DONTWAIT */
    }
    if (!ok) {
        close(fd);
        return -1;
    }
    set_opt(fd, IPPROTO_TCP, TCP_NODELAY, 1, "TCP_NODELAY");
    set_opt(fd, SOL_SOCKET, SO_KEEPALIVE, 1, "SO_KEEPALIVE");
    set_opt(fd, IPPROTO_TCP, TCP_KEEPIDLE, KEEP_IDLE_S, "TCP_KEEPIDLE");
    set_opt(fd, IPPROTO_TCP, TCP_KEEPINTVL, KEEP_INTVL_S, "TCP_KEEPINTVL");
    set_opt(fd, IPPROTO_TCP, TCP_KEEPCNT, KEEP_COUNT, "TCP_KEEPCNT");
    const struct timeval snd = { .tv_sec = SEND_TIMEOUT_MS / 1000, .tv_usec = (SEND_TIMEOUT_MS % 1000) * 1000 };
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd, sizeof(snd)) != 0) {
        ESP_LOGW(TAG, "socket option SO_SNDTIMEO: errno %d", errno); /* the send budget still ends a send */
    }
    return fd;
}

/* ---------------------------------------------------------------- control messages (up task) */

/* [0x10][JSON] to the phone of (slot, gen); takes ownership of o. */
static void send_control(int slot, uint32_t gen, cJSON *o)
{
    char *json = o != NULL ? cJSON_PrintUnformatted(o) : NULL;
    cJSON_Delete(o);
    if (json == NULL) {
        ESP_LOGE(TAG, "reply: out of memory");
        return;
    }
    const size_t jlen = strlen(json);
    uint8_t *msg = jlen + 1 <= BLE_FRAME_MSG_MAX ? malloc(jlen + 1) : NULL;
    if (msg != NULL) {
        msg[0] = GW_KIND_GATEWAY;
        memcpy(msg + 1, json, jlen);
        (void)gw_gatt_send(slot, gen, msg, jlen + 1);
        free(msg);
    } else {
        ESP_LOGE(TAG, "reply: %u bytes, not sent", (unsigned)jlen);
    }
    cJSON_free(json);
}

/* {"id":..,"ok":true,"data":data}; takes ownership of data. */
static void reply_ok(int slot, uint32_t gen, double id, cJSON *data)
{
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || data == NULL) {
        cJSON_Delete(o);
        cJSON_Delete(data);
        ESP_LOGE(TAG, "reply: out of memory");
        return;
    }
    cJSON_AddNumberToObject(o, "id", id);
    cJSON_AddTrueToObject(o, "ok");
    cJSON_AddItemToObject(o, "data", data);
    send_control(slot, gen, o);
}

/* {"id":..,"ok":false,"error":{"code","message"}}; without id when the request had none. */
static void reply_error(int slot, uint32_t gen, const double *id, const char *code, const char *message)
{
    cJSON *o = cJSON_CreateObject();
    cJSON *e = cJSON_CreateObject();
    if (o == NULL || e == NULL) {
        cJSON_Delete(o);
        cJSON_Delete(e);
        ESP_LOGE(TAG, "reply: out of memory");
        return;
    }
    if (id != NULL) {
        cJSON_AddNumberToObject(o, "id", *id);
    }
    cJSON_AddFalseToObject(o, "ok");
    cJSON_AddStringToObject(e, "code", code);
    cJSON_AddStringToObject(e, "message", message);
    cJSON_AddItemToObject(o, "error", e);
    send_control(slot, gen, o);
    ESP_LOGI(TAG, "slot %d: %s", slot, code);
}

static void op_hello(int slot, uint32_t gen, double id)
{
    cJSON *d = cJSON_CreateObject();
    if (d != NULL) {
        cJSON_AddNumberToObject(d, "proto", 1);
        cJSON_AddStringToObject(d, "id", s_id);
        cJSON_AddNumberToObject(d, "mtu", gw_gatt_mtu(slot, gen));
        cJSON_AddStringToObject(d, "name", s_name);
        cJSON_AddStringToObject(d, "fw", esp_app_get_description()->version);
        gw_setup_hello(slot, gen, d);
    }
    reply_ok(slot, gen, id, d);
}

static void op_route(int slot, uint32_t gen, double id, const cJSON *args)
{
    slot_t *s = &s_slots[slot];
    const cJSON *dev = cJSON_IsObject(args) ? cJSON_GetObjectItemCaseSensitive(args, "dev") : NULL;
    const char *d = cJSON_IsString(dev) ? dev->valuestring : NULL;
    if (d == NULL || d[0] == '\0' || strlen(d) > LIGHT_ID_MAX) {
        reply_error(slot, gen, &id, "bad_request", "dev missing or not a light id");
        return;
    }
    xSemaphoreTake(s->lock, portMAX_DELAY);
    const bool mine = s->fd >= 0 && s->fd_gen == gen;
    xSemaphoreGive(s->lock);
    if (mine) {
        reply_error(slot, gen, &id, "busy", "This Bluetooth connection already has a route");
        return;
    }
    /* the route of the slot's last connection may still be closing (the lan task needs up to one tick) */
    for (int i = 0; i < OLD_ROUTE_WAIT_TICKS && atomic_load(&s->fd_open); i++) {
        vTaskDelay(pdMS_TO_TICKS(TICK_MS));
    }
    if (gw_wifi_state() != GW_WIFI_CONNECTED) {
        reply_error(slot, gen, &id, "no_wifi", "The gateway is not connected to the Wi-Fi");
        return;
    }
    light_info_t li;
    lookup(d, &li);
    if (!li.found) {
        reply_error(slot, gen, &id, "not_found", "The gateway could not find the light on the Wi-Fi");
        return;
    }
    if (!li.has_olp) {
        reply_error(slot, gen, &id, "light_old", "The light's firmware is too old for a gateway");
        return;
    }
    if (!li.has_ip) {
        reply_error(slot, gen, &id, "unreachable", "The light's address did not come in time");
        return;
    }
    const int fd = tcp_connect(li.ip, li.port);
    if (fd < 0) {
        reply_error(slot, gen, &id, "unreachable", "The gateway could not connect to the light");
        return;
    }

    bool set = false;
    bool slot_free = false;
    xSemaphoreTake(s->lock, portMAX_DELAY);
    slot_free = s->fd < 0;
    if (slot_free && gw_gatt_current(slot, gen)) {
        s->fd = fd;
        s->fd_gen = gen;
        s->broken = false;
        atomic_store(&s->fd_open, true);
        set = true;
    }
    xSemaphoreGive(s->lock);
    if (!set) {
        close(fd);
        if (!slot_free) { /* the last connection's route did not close in time */
            reply_error(slot, gen, &id, "unreachable", "The gateway could not connect to the light");
        } /* else the phone left meanwhile */
        return;
    }
    ESP_LOGI(TAG, "slot %d: route to " IPSTR ":%u", slot, IP2STR(&li.ip), li.port);

    cJSON *data = cJSON_CreateObject();
    if (data != NULL) {
        cJSON_AddStringToObject(data, "dev", d);
        cJSON_AddStringToObject(data, "name", li.name);
    }
    reply_ok(slot, gen, id, data);
}

/* ---------------------------------------------------------------- gateway.lan */

static int64_t now_ms(void)
{
    return esp_timer_get_time() / 1000;
}

/* Whole seconds since seen_ms (never negative). */
static double age_s(int64_t now, int64_t seen_ms)
{
    return now > seen_ms ? (double)((now - seen_ms) / 1000) : 0;
}

/* Worst-case JSON length of a string (escapes) plus its key and quotes. */
static size_t json_cost(const char *s)
{
    return 2 * strlen(s) + 12;
}

/* Expire the table's old sources. Caller holds s_table_lock. */
static void table_expire_locked(int64_t now)
{
    const size_t gone = gw_lan_expire(&s_table, now);
    if (gone > 0) {
        ESP_LOGI(TAG, "background search: %u entries expired", (unsigned)gone);
    }
}

/* gateway.lan: the lights and gateways on the Wi-Fi and the lights heard over Bluetooth, from the background
 * search's table at once (no mDNS query, no wait for a lookup). */
static void op_lan(int slot, uint32_t gen, double id)
{
    if (gw_wifi_state() != GW_WIFI_CONNECTED) {
        reply_error(slot, gen, &id, "no_wifi", "The gateway is not connected to the Wi-Fi");
        return;
    }
    cJSON *d = cJSON_CreateObject();
    cJSON *lights = d != NULL ? cJSON_AddArrayToObject(d, "lights") : NULL;
    cJSON *peers = d != NULL ? cJSON_AddArrayToObject(d, "gateways") : NULL;
    cJSON *near = d != NULL ? cJSON_AddArrayToObject(d, "near") : NULL;
    bool cut = false; /* the JSON budget is used up */
    size_t budget = LAN_JSON_BUDGET;
    unsigned n_lights = 0;
    unsigned n_peers = 0;
    unsigned n_near = 0;
    xSemaphoreTake(s_table_lock, portMAX_DELAY);
    const int64_t now = now_ms();
    table_expire_locked(now);
    for (size_t i = 0; lights != NULL && !cut && i < s_table.n_lights; i++) {
        const gw_lan_light_t *l = &s_table.lights[i];
        if (!l->mdns) {
            continue;
        }
        const size_t cost = json_cost(l->dev) + json_cost(l->name) + json_cost(l->fw) + 24 + AGE_COST;
        cJSON *o = cost <= budget ? cJSON_CreateObject() : NULL;
        if (o == NULL) {
            cut = true;
            break;
        }
        budget -= cost;
        cJSON_AddStringToObject(o, "dev", l->dev);
        cJSON_AddStringToObject(o, "name", l->name);
        cJSON_AddBoolToObject(o, "olp", l->olp);
        if (l->fw[0] != '\0') {
            cJSON_AddStringToObject(o, "fw", l->fw);
        }
        cJSON_AddNumberToObject(o, "age", age_s(now, l->mdns_ms));
        cJSON_AddItemToArray(lights, o);
        n_lights++;
    }
    for (size_t i = 0; peers != NULL && !cut && i < s_table.n_peers; i++) {
        const gw_lan_peer_t *p = &s_table.peers[i];
        const size_t cost = json_cost(p->id) + json_cost(p->name) + 8 + AGE_COST;
        cJSON *o = cost <= budget ? cJSON_CreateObject() : NULL;
        if (o == NULL) {
            cut = true;
            break;
        }
        budget -= cost;
        cJSON_AddStringToObject(o, "id", p->id);
        cJSON_AddStringToObject(o, "name", p->name);
        cJSON_AddNumberToObject(o, "age", age_s(now, p->seen_ms));
        cJSON_AddItemToArray(peers, o);
        n_peers++;
    }
    for (size_t i = 0; near != NULL && !cut && i < s_table.n_lights; i++) {
        const gw_lan_light_t *l = &s_table.lights[i];
        if (!l->ble) {
            continue;
        }
        const size_t cost = json_cost(l->dev) + json_cost(l->name) + 8 + RSSI_COST + AGE_COST;
        cJSON *o = cost <= budget ? cJSON_CreateObject() : NULL;
        if (o == NULL) {
            cut = true;
            break;
        }
        budget -= cost;
        cJSON_AddStringToObject(o, "dev", l->dev);
        cJSON_AddStringToObject(o, "name", l->name);
        cJSON_AddNumberToObject(o, "rssi", l->rssi);
        cJSON_AddNumberToObject(o, "age", age_s(now, l->ble_ms));
        cJSON_AddItemToArray(near, o);
        n_near++;
    }
    const bool more = gw_lan_more(&s_table, now) || cut;
    xSemaphoreGive(s_table_lock);
    if (more && d != NULL) {
        cJSON_AddTrueToObject(d, "more");
    }
    ESP_LOGI(TAG, "slot %d: gateway.lan: %u lights, %u gateways, %u near%s", slot, n_lights, n_peers, n_near,
             more ? ", more" : "");
    if (lights == NULL || peers == NULL || near == NULL) {
        cJSON_Delete(d);
        reply_error(slot, gen, &id, "busy", "The gateway is busy. Please try again in a moment.");
        return;
    }
    reply_ok(slot, gen, id, d);
}

/* gateway.wifi.scan, .set and .forget (setup.c). A set or forget is applied after its reply went out. */
static void op_wifi(int slot, uint32_t gen, double id, const char *what, const cJSON *args)
{
    gw_setup_err_t err = { "bad_request", "Unknown op" };
    gw_setup_apply_t apply;
    memset(&apply, 0, sizeof(apply));
    cJSON *data = NULL;
    if (strcmp(what, "scan") == 0) {
        data = gw_setup_scan(&err);
    } else if (strcmp(what, "set") == 0) {
        data = gw_setup_set(slot, gen, args, &apply, &err);
    } else if (strcmp(what, "forget") == 0) {
        data = gw_setup_forget(slot, gen, &apply, &err);
    }
    if (data != NULL) {
        reply_ok(slot, gen, id, data);
    } else {
        reply_error(slot, gen, &id, err.code, err.message);
    }
    gw_setup_apply(&apply); /* wipes apply in any case */
}

static void handle_control(int slot, uint32_t gen, const uint8_t *json, size_t len)
{
    cJSON *req = cJSON_ParseWithLength((const char *)json, len);
    const cJSON *jid = cJSON_IsObject(req) ? cJSON_GetObjectItemCaseSensitive(req, "id") : NULL;
    if (!cJSON_IsNumber(jid)) {
        reply_error(slot, gen, NULL, "bad_request", "Invalid request");
        cJSON_Delete(req);
        return;
    }
    const double id = jid->valuedouble;
    const cJSON *op = cJSON_GetObjectItemCaseSensitive(req, "op");
    const cJSON *args = cJSON_GetObjectItemCaseSensitive(req, "args");
    if (cJSON_IsString(op) && strcmp(op->valuestring, "gateway.hello") == 0) {
        op_hello(slot, gen, id);
    } else if (cJSON_IsString(op) && strcmp(op->valuestring, "gateway.route") == 0) {
        op_route(slot, gen, id, args);
    } else if (cJSON_IsString(op) && strcmp(op->valuestring, "gateway.lan") == 0) {
        op_lan(slot, gen, id);
    } else if (cJSON_IsString(op) && strncmp(op->valuestring, "gateway.wifi.", 13) == 0) {
        op_wifi(slot, gen, id, op->valuestring + 13, args);
    } else {
        reply_error(slot, gen, &id, "bad_request", "Unknown op");
    }
    cJSON_Delete(req);
}

/* ---------------------------------------------------------------- forwarding to the light (up task) */

static void forward(int slot, msg_t *m)
{
    slot_t *s = &s_slots[slot];
    if (!lan_frame_header(m->len, m->buf)) {
        return;
    }
    const size_t total = LAN_FRAME_HDR_LEN + m->len;
    esp_err_t err = ESP_OK;
    int fd = -1;
    xSemaphoreTake(s->lock, portMAX_DELAY);
    if (s->fd < 0 || s->fd_gen != m->gen || s->broken) {
        err = ESP_ERR_INVALID_STATE; /* no route: dropped */
    } else {
        fd = s->fd;
        s->sending = true; /* the lan task does not close fd until the send is over */
    }
    xSemaphoreGive(s->lock);

    if (err == ESP_OK) {
        /* the send runs without the lock: a slow light never stalls the lan task (and the other phones) */
        const int64_t start = esp_timer_get_time() / 1000;
        size_t sent = 0;
        while (sent < total) {
            const ssize_t n = send(fd, m->buf + sent, total - sent, 0);
            if (n > 0) {
                sent += (size_t)n;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                err = ESP_ERR_TIMEOUT; /* SO_SNDTIMEO: the light does not take data */
                break;
            } else if (!(n < 0 && errno == EINTR)) {
                err = ESP_FAIL;
                break;
            }
            if (sent < total && esp_timer_get_time() / 1000 - start >= SEND_TIMEOUT_MS) {
                err = ESP_ERR_TIMEOUT;
                break;
            }
        }
        xSemaphoreTake(s->lock, portMAX_DELAY);
        s->sending = false;
        if (err != ESP_OK) {
            /* a partly sent frame breaks the stream: end the route, the lan task closes it */
            s->broken = true;
            (void)shutdown(fd, SHUT_RDWR);
        }
        xSemaphoreGive(s->lock);
    }
    if (err == ESP_ERR_INVALID_STATE) {
        ESP_LOGD(TAG, "slot %d: no route, %u bytes dropped", slot, (unsigned)m->len);
    } else if (err != ESP_OK) {
        ESP_LOGW(TAG, "slot %d: send of %u bytes failed (%s), closing", slot, (unsigned)m->len, esp_err_to_name(err));
    }
}

static void up_task(void *arg)
{
    const int slot = (int)(intptr_t)arg;
    slot_t *s = &s_slots[slot];
    for (;;) {
        msg_t *m = NULL;
        gw_setup_tick(slot); /* the key of a connection that is gone */
        if (xQueueReceive(s->queue, &m, pdMS_TO_TICKS(KEY_TICK_MS)) != pdTRUE || m == NULL) {
            continue;
        }
        atomic_store(&s->working, true);
        if (gw_gatt_current(slot, m->gen)) { /* else: from a connection that is gone */
            const uint8_t kind = m->buf[LAN_FRAME_HDR_LEN];
            if (kind == GW_KIND_GATEWAY) {
                handle_control(slot, m->gen, m->buf + LAN_FRAME_HDR_LEN + 1, m->len - 1);
            } else {
                forward(slot, m);
            }
        }
        free(m);
        atomic_store(&s->working, uxQueueMessagesWaiting(s->queue) > 0);
    }
}

/* ---------------------------------------------------------------- from the light (lan task) */

/* Close the slot's route (lan task). While a send runs the close waits: the route is marked broken and closed on a
 * later tick (then always ending the Bluetooth connection, which is right for every caller that ends it). */
static bool route_close(int slot, const char *why, bool end_ble)
{
    slot_t *s = &s_slots[slot];
    xSemaphoreTake(s->lock, portMAX_DELAY);
    if (s->sending) {
        if (end_ble) {
            s->broken = true;
        }
        xSemaphoreGive(s->lock);
        return false;
    }
    const int fd = s->fd;
    const uint32_t gen = s->fd_gen;
    s->fd = -1;
    s->broken = false;
    atomic_store(&s->fd_open, false);
    xSemaphoreGive(s->lock);
    if (fd < 0) {
        return true;
    }
    close(fd); /* forward() sees fd == -1 from now on and never touches fd */
    lan_reasm_reset(&s->lan);
    if (end_ble) {
        gw_gatt_end(slot, gen); /* the app connects again */
    }
    ESP_LOGI(TAG, "slot %d: route closed (%s)", slot, why);
    static bool s_ram_logged;
    if (!s_ram_logged) {
        s_ram_logged = true;
        gw_route_log_ram("after the first route closed");
    }
    return true;
}

/* Bytes from the light: every complete LAN frame goes to the phone as one message. */
static void from_light(int slot, uint32_t gen, const uint8_t *data, size_t len)
{
    slot_t *s = &s_slots[slot];
    size_t off = 0;
    while (off < len) {
        size_t used = 0;
        const lan_reasm_result_t res = lan_reasm_push(&s->lan, data + off, len - off, &used);
        off += used;
        if (res == LAN_REASM_ERROR) {
            route_close(slot, "bad frame from the light", true);
            return;
        }
        if (res != LAN_REASM_DONE) {
            return; /* all bytes taken */
        }
        size_t mlen = 0;
        const uint8_t *msg = lan_reasm_msg(&s->lan, &mlen);
        if (msg != NULL && (msg[0] == GW_KIND_PLAIN || msg[0] == GW_KIND_SEALED)) {
            (void)gw_gatt_send(slot, gen, msg, mlen); /* logs a failure; the app runs into its timeout */
        } else if (msg != NULL) {
            /* only OLP1 messages go to the phone: a light can never pose as the gateway (kind 0x10) */
            ESP_LOGW(TAG, "slot %d: unknown kind from the light, %u bytes dropped", slot, (unsigned)mlen);
        }
    }
}

static void lan_task(void *arg)
{
    (void)arg;
    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        int max_fd = -1;
        int fds[GW_GATT_SLOTS];
        uint32_t gens[GW_GATT_SLOTS];
        for (int i = 0; i < GW_GATT_SLOTS; i++) {
            slot_t *s = &s_slots[i];
            xSemaphoreTake(s->lock, portMAX_DELAY);
            fds[i] = s->fd;
            gens[i] = s->fd_gen;
            const bool broken = s->broken;
            xSemaphoreGive(s->lock);
            if (fds[i] < 0) {
                continue;
            }
            if (!gw_gatt_current(i, gens[i])) {
                route_close(i, "Bluetooth connection ended", false);
                fds[i] = -1;
            } else if (broken) {
                route_close(i, "send failed, or the light ended during a send", true);
                fds[i] = -1;
            } else {
                FD_SET(fds[i], &rfds);
                max_fd = fds[i] > max_fd ? fds[i] : max_fd;
            }
        }
        if (max_fd < 0) {
            vTaskDelay(pdMS_TO_TICKS(TICK_MS));
            continue;
        }
        struct timeval tv = { .tv_sec = 0, .tv_usec = TICK_MS * 1000 };
        const int n = select(max_fd + 1, &rfds, NULL, NULL, &tv);
        if (n < 0) {
            if (errno != EINTR) {
                ESP_LOGW(TAG, "select: errno %d", errno);
                vTaskDelay(pdMS_TO_TICKS(TICK_MS));
            }
            continue;
        }
        for (int i = 0; i < GW_GATT_SLOTS && n > 0; i++) {
            if (fds[i] < 0 || !FD_ISSET(fds[i], &rfds)) {
                continue;
            }
            const ssize_t got = recv(fds[i], s_rx, sizeof(s_rx), MSG_DONTWAIT);
            if (got > 0) {
                from_light(i, gens[i], s_rx, (size_t)got);
            } else if (got == 0) {
                route_close(i, lan_reasm_busy(&s_slots[i].lan) ? "light ended mid-message" : "light closed", true);
            } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                route_close(i, "receive failed", true);
            }
        }
    }
}

/* ---------------------------------------------------------------- background search (gw_disc task) */

static mdns_search_once_t *s_stuck[2]; /* [0] lights, [1] gateways: a query that did not end; under s_lookup_lock */
static uint32_t s_search;              /* the number of the last mDNS round */
static bool s_start_warned;            /* "could not start" is logged once until a query starts again */

/* Merge one query's answers into the table (lights: true for _outdoor-light, false for _athena-gw).
 * @return the number of answers taken */
static unsigned lan_collect(const mdns_result_t *r, bool lights, uint32_t search)
{
    unsigned taken = 0;
    for (; r != NULL; r = r->next) {
        if (r->txt == NULL) {
            continue; /* no TXT: no id */
        }
        size_t id_len = 0;
        const char *id = txt_get(r, "id", &id_len);
        if (id == NULL) {
            continue;
        }
        size_t name_len = 0;
        const char *name = txt_get(r, "name", &name_len);
        if ((name == NULL || name_len == 0) && r->instance_name != NULL) {
            name = r->instance_name;
            name_len = strlen(name);
        }
        gw_lan_res_t res;
        xSemaphoreTake(s_table_lock, portMAX_DELAY);
        if (lights) {
            size_t olp_len = 0;
            const char *olp = txt_get(r, "olp", &olp_len);
            size_t fw_len = 0;
            const char *fw = txt_get(r, "version", &fw_len);
            res = gw_lan_light_mdns(&s_table, search, now_ms(), id, id_len, name, name_len,
                                    parse_port(olp, olp_len) != 0, fw, fw_len);
        } else {
            res = gw_lan_peer_mdns(&s_table, search, now_ms(), s_id, id, id_len, name, name_len);
        }
        xSemaphoreGive(s_table_lock);
        taken += res != GW_LAN_SKIPPED ? 1u : 0u;
        if (res == GW_LAN_ADDED) {
            ESP_LOGI(TAG, "background search: %s %.*s on the Wi-Fi", lights ? "light" : "gateway", (int)id_len, id);
        }
    }
    return taken;
}

/* Wait for a query to end (it ends by itself after LAN_QUERY_MS), merge and delete it; *taken: the answers taken.
 * Returns q if it did not end: it cannot be deleted while it runs (a small leak, never a use after free) and is
 * checked again next round. */
static mdns_search_once_t *lan_finish(mdns_search_once_t *q, bool lights, uint32_t search, int64_t start_ms,
                                      unsigned *taken)
{
    mdns_result_t *res = NULL;
    const int64_t left = start_ms + LAN_DONE_MS - now_ms();
    if (!mdns_query_async_get_results(q, left > 0 ? (uint32_t)left : 0, &res, NULL)) {
        ESP_LOGW(TAG, "background search: an mDNS query did not end (kept, checked next round)");
        return q;
    }
    *taken = lan_collect(res, lights, search);
    mdns_query_results_free(res);
    if (mdns_query_async_delete(q) != ESP_OK) {
        ESP_LOGW(TAG, "background search: an mDNS query could not be deleted");
    }
    return NULL;
}

/* A query kept from an earlier round: deleted once it ended (its old answers are dropped), else kept. */
static mdns_search_once_t *stuck_check(mdns_search_once_t *q)
{
    if (q == NULL) {
        return NULL;
    }
    mdns_result_t *res = NULL;
    if (!mdns_query_async_get_results(q, 0, &res, NULL)) {
        return q; /* still running: no new query for this service */
    }
    mdns_query_results_free(res);
    if (mdns_query_async_delete(q) != ESP_OK) {
        ESP_LOGW(TAG, "background search: an mDNS query could not be deleted");
    }
    ESP_LOGI(TAG, "background search: a kept mDNS query ended");
    return NULL;
}

/* One mDNS round: both PTR queries at the same time, about LAN_QUERY_MS. Under the lookup lock, so gateway.route's
 * browse never runs alongside. @return false if it was skipped (the lock stayed busy). */
static bool disc_mdns(void)
{
    if (xSemaphoreTake(s_lookup_lock, pdMS_TO_TICKS(DISC_LOCK_MS)) != pdTRUE) {
        ESP_LOGD(TAG, "background search: the lookup stayed busy, mDNS round skipped");
        return false;
    }
    const uint32_t search = ++s_search;
    s_stuck[0] = stuck_check(s_stuck[0]);
    s_stuck[1] = stuck_check(s_stuck[1]);
    const int64_t start = now_ms();
    /* more answers than kept, so a 17th distinct one is seen and sets more */
    mdns_search_once_t *ql = s_stuck[0] == NULL ? mdns_query_async_new(NULL, SERVICE, PROTO, MDNS_TYPE_PTR,
                                                                      LAN_QUERY_MS, LAN_QUERY_RESULTS, NULL)
                                                : NULL;
    mdns_search_once_t *qg = s_stuck[1] == NULL ? mdns_query_async_new(NULL, GW_SERVICE, PROTO, MDNS_TYPE_PTR,
                                                                      LAN_QUERY_MS, LAN_QUERY_RESULTS, NULL)
                                                : NULL;
    const bool failed = (s_stuck[0] == NULL && ql == NULL) || (s_stuck[1] == NULL && qg == NULL);
    if (failed && !s_start_warned) {
        ESP_LOGW(TAG, "background search: mDNS query could not start");
    }
    s_start_warned = failed;
    unsigned n_lights = 0;
    unsigned n_peers = 0;
    if (ql != NULL) {
        s_stuck[0] = lan_finish(ql, true, search, start, &n_lights);
    }
    if (qg != NULL) {
        s_stuck[1] = lan_finish(qg, false, search, start, &n_peers);
    }
    xSemaphoreGive(s_lookup_lock);
    ESP_LOGD(TAG, "background search: mDNS round %u, %u light and %u gateway answers", (unsigned)search, n_lights,
             n_peers);
    return true;
}

/* True while any phone has a route open: no Bluetooth scan then. */
static bool any_route_open(void)
{
    for (int i = 0; i < GW_GATT_SLOTS; i++) {
        if (atomic_load(&s_slots[i].fd_open)) {
            return true;
        }
    }
    return false;
}

static void disc_task(void *arg)
{
    (void)arg;
    bool online = false;
    int64_t next_mdns = 0;
    int64_t next_ble = now_ms() + DISC_BLE_OFFSET_MS;
    unsigned searches = 0;
    bool ram_logged = false;
    int64_t scan_start = -1;    /* the running scan's start, -1 if none to report */
    bool skip_logged = false;   /* the waiting scan was logged already */
    for (;;) {
        const int64_t now = now_ms();
        const bool connected = gw_wifi_state() == GW_WIFI_CONNECTED;
        xSemaphoreTake(s_table_lock, portMAX_DELAY);
        size_t dropped = 0;
        if (connected != online && !connected) {
            dropped = gw_lan_drop_mdns(&s_table);
        }
        table_expire_locked(now);
        xSemaphoreGive(s_table_lock);
        if (dropped > 0) {
            ESP_LOGI(TAG, "background search: Wi-Fi lost, %u entries dropped", (unsigned)dropped);
        }
        if (connected && !online) {
            next_mdns = now; /* right after the Wi-Fi connects */
        }
        online = connected;

        if (scan_start >= 0 && now - scan_start >= DISC_REPORT_MS) {
            xSemaphoreTake(s_table_lock, portMAX_DELAY);
            const size_t heard = gw_lan_heard_since(&s_table, scan_start);
            xSemaphoreGive(s_table_lock);
            ESP_LOGI(TAG, "ble scan: %u lights heard", (unsigned)heard); /* a count only: no names, no addresses */
            scan_start = -1;
        }
        if (connected && now >= next_mdns) {
            searches += disc_mdns() ? 1u : 0u;
            next_mdns = now + DISC_EVERY_MS;
            next_ble = now + DISC_BLE_OFFSET_MS;
            skip_logged = false;
        } else if (now >= next_ble && any_route_open()) { /* the scan waits until no route is open */
            if (!skip_logged) {
                skip_logged = true;
                ESP_LOGI(TAG, "ble scan: skipped, a route is open (runs once it closes)");
            }
        } else if (now >= next_ble) {
            if (gw_gatt_scan(DISC_SCAN_MS)) {
                searches++;
                scan_start = now;
            }
            next_ble = now + DISC_EVERY_MS;
            skip_logged = false;
        }
        if (!ram_logged && searches >= DISC_RAM_AFTER) {
            ram_logged = true;
            gw_route_log_ram("after the 20th background search");
        }
        vTaskDelay(pdMS_TO_TICKS(DISC_TICK_MS));
    }
}

/* ---------------------------------------------------------------- NimBLE host task */

void gw_route_ble_seen(const uint8_t addr_msb[6], int8_t rssi)
{
    if (s_table_lock == NULL || addr_msb == NULL || xSemaphoreTake(s_table_lock, 0) != pdTRUE) {
        return; /* the light advertises again within 0.5 s */
    }
    const gw_lan_res_t res = gw_lan_light_ble(&s_table, now_ms(), addr_msb, rssi);
    xSemaphoreGive(s_table_lock);
    if (res == GW_LAN_ADDED) {
        char dev[13];
        gw_lan_dev_from_ble(addr_msb, dev);
        ESP_LOGI(TAG, "background search: light %s heard over Bluetooth", dev);
    }
}

void gw_route_ble_name(const uint8_t addr_msb[6], const char *name, size_t len)
{
    if (s_table_lock == NULL || addr_msb == NULL || name == NULL || xSemaphoreTake(s_table_lock, 0) != pdTRUE) {
        return;
    }
    (void)gw_lan_ble_name(&s_table, addr_msb, name, len);
    xSemaphoreGive(s_table_lock);
}

void gw_route_submit(int slot, uint32_t gen, const uint8_t *msg, size_t len)
{
    if (slot < 0 || slot >= GW_GATT_SLOTS || msg == NULL || len == 0 || len > LAN_FRAME_MSG_MAX) {
        return;
    }
    if (msg[0] != GW_KIND_GATEWAY && msg[0] != GW_KIND_PLAIN && msg[0] != GW_KIND_SEALED) {
        ESP_LOGW(TAG, "slot %d: unknown kind, %u bytes dropped", slot, (unsigned)len);
        return;
    }
    msg_t *m = malloc(sizeof(msg_t) + LAN_FRAME_HDR_LEN + len);
    if (m == NULL) {
        ESP_LOGW(TAG, "slot %d: out of memory, %u bytes dropped", slot, (unsigned)len);
        return;
    }
    m->gen = gen;
    m->len = len;
    memcpy(m->buf + LAN_FRAME_HDR_LEN, msg, len);
    atomic_store(&s_slots[slot].working, true);
    if (xQueueSend(s_slots[slot].queue, &m, 0) != pdTRUE) {
        free(m);
        ESP_LOGW(TAG, "slot %d: queue full, %u bytes dropped", slot, (unsigned)len);
    }
}

bool gw_route_slot_idle(int slot)
{
    if (slot < 0 || slot >= GW_GATT_SLOTS) {
        return false;
    }
    return !atomic_load(&s_slots[slot].fd_open) && !atomic_load(&s_slots[slot].working);
}

/* ---------------------------------------------------------------- RAM */

static void log_stack(const char *name, TaskHandle_t t)
{
    if (t != NULL) {
        ESP_LOGI(TAG, "  stack %s: %u bytes never used", name, (unsigned)uxTaskGetStackHighWaterMark(t));
    }
}

void gw_route_log_ram(const char *when)
{
    ESP_LOGI(TAG, "RAM %s: %u bytes free, lowest %u, largest block %u", when, (unsigned)esp_get_free_heap_size(),
             (unsigned)esp_get_minimum_free_heap_size(), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT));
    for (int i = 0; i < GW_GATT_SLOTS; i++) {
        char name[16];
        snprintf(name, sizeof(name), "route_up%d", i);
        log_stack(name, s_up_tasks[i]);
    }
    log_stack("route_lan", s_lan_task);
    log_stack("gw_disc", s_disc_task);
    log_stack("nimble_host", xTaskGetHandle("nimble_host"));
    log_stack("console_repl", xTaskGetHandle("console_repl"));
    log_stack("main", xTaskGetHandle("main"));
}

/* ---------------------------------------------------------------- start */

esp_err_t gw_route_start(const char *name, const char *id)
{
    ESP_RETURN_ON_FALSE(s_lookup_lock == NULL, ESP_ERR_INVALID_STATE, TAG, "already started");
    ESP_RETURN_ON_FALSE(name != NULL && id != NULL, ESP_ERR_INVALID_ARG, TAG, "name");
    s_name = name;
    s_id = id;
    s_lookup_lock = xSemaphoreCreateMutex();
    s_lookup_done = xSemaphoreCreateBinary();
    ESP_RETURN_ON_FALSE(s_lookup_lock != NULL && s_lookup_done != NULL, ESP_ERR_NO_MEM, TAG, "lookup");
    gw_lan_init(&s_table);
    s_table_lock = xSemaphoreCreateMutex();
    ESP_RETURN_ON_FALSE(s_table_lock != NULL, ESP_ERR_NO_MEM, TAG, "table");
    for (int i = 0; i < GW_GATT_SLOTS; i++) {
        slot_t *s = &s_slots[i];
        s->fd = -1;
        atomic_init(&s->fd_open, false);
        atomic_init(&s->working, false);
        lan_reasm_reset(&s->lan);
        s->lock = xSemaphoreCreateMutex();
        s->queue = xQueueCreate(QUEUE_DEPTH, sizeof(msg_t *));
        ESP_RETURN_ON_FALSE(s->lock != NULL && s->queue != NULL, ESP_ERR_NO_MEM, TAG, "slot %d", i);
        char tname[configMAX_TASK_NAME_LEN];
        snprintf(tname, sizeof(tname), "route_up%d", i);
        ESP_RETURN_ON_FALSE(xTaskCreate(up_task, tname, UP_STACK, (void *)(intptr_t)i, TASK_PRIO, &s_up_tasks[i]) ==
                                pdPASS,
                            ESP_ERR_NO_MEM, TAG, "up task %d", i);
    }
    ESP_RETURN_ON_FALSE(xTaskCreate(lan_task, "route_lan", LAN_STACK, NULL, TASK_PRIO, &s_lan_task) == pdPASS,
                        ESP_ERR_NO_MEM, TAG, "lan task");
    ESP_RETURN_ON_FALSE(xTaskCreate(disc_task, "gw_disc", DISC_STACK, NULL, DISC_PRIO, &s_disc_task) == pdPASS,
                        ESP_ERR_NO_MEM, TAG, "background search task");
    return ESP_OK;
}
