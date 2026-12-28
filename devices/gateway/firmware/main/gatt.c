#include "gatt.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "esp_check.h"
#include "esp_log.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "lamp_ble_frame.h"
#include "route.h"

#define ADV_NAME_MAX 29          /* 31 bytes scan response minus length and type of the name field */
#define ADV_ITVL_MIN 480         /* 300 ms in 0.625 ms units */
#define ADV_ITVL_MAX 800         /* 500 ms */
#define SEND_RETRY_MS 10         /* wait when the BLE buffers are full */
#define SEND_BUDGET_MS 1000      /* longest total wait per message */
#define SCAN_ITVL 160            /* scan: 100 ms in 0.625 ms units */
#define SCAN_WINDOW SCAN_ITVL    /* scan the whole time while a scan runs (the coexistence still shares with Wi-Fi) */

static const char *TAG = "gatt";

/* e42c001x-3a56-4cf2-afc4-d02c9b039f77, bytes in little-endian order */
#define GATEWAY_UUID(x) \
    BLE_UUID128_INIT(0x77, 0x9f, 0x03, 0x9b, 0x2c, 0xd0, 0xc4, 0xaf, 0xf2, 0x4c, 0x56, 0x3a, (x), 0x00, 0x2c, 0xe4)
static const ble_uuid128_t s_svc_uuid = GATEWAY_UUID(0x11);
static const ble_uuid128_t s_rx_uuid = GATEWAY_UUID(0x12);
static const ble_uuid128_t s_tx_uuid = GATEWAY_UUID(0x13);
static const ble_uuid128_t s_light_uuid = GATEWAY_UUID(0x01); /* the light's service (outdoor-light ble.c) */
static const ble_uuid128_t s_light_rx_uuid = GATEWAY_UUID(0x02);
static const ble_uuid128_t s_light_tx_uuid = GATEWAY_UUID(0x03);
#define CCCD_UUID 0x2902

/* One connected phone. Fields except reasm are shared with other tasks (gw_gatt_send() etc.): guarded by s_mux. */
typedef struct {
    bool used;
    bool subscribed;   /* TX notifications enabled */
    uint16_t handle;
    uint32_t gen;      /* changes with every connection */
    ble_reasm_t reasm; /* NimBLE host task only */
} conn_t;

static conn_t s_conns[GW_GATT_SLOTS];
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static uint32_t s_next_gen = 1;
static SemaphoreHandle_t s_tx_lock; /* one message at a time on TX, guards s_tx_pkt */
static uint8_t s_tx_pkt[BLE_FRAME_PACKET_MAX];
static uint8_t s_rx_pkt[BLE_FRAME_PACKET_MAX]; /* NimBLE host task only */
static uint16_t s_tx_handle;
static uint8_t s_own_addr_type;
static const char *s_name;
static atomic_bool s_advertising_logged;
static atomic_bool s_synced; /* the host is synced and s_own_addr_type is set: scans may start */

static int gap_event(struct ble_gap_event *event, void *arg);

/* The gateway's own connection to a light (central). state, handle and the attribute handles are shared with the
 * calling task: guarded by s_mux. reasm: NimBLE host task only. */
typedef enum {
    LIGHT_IDLE,
    LIGHT_CONNECTING, /* connect, MTU, discovery, subscribe */
    LIGHT_UP,
    LIGHT_CLOSING,
} light_state_t;

static struct {
    light_state_t state;
    uint16_t handle;
    bool have_handle;
    uint16_t svc_end;
    uint16_t rx_val;
    uint16_t tx_val;
    uint16_t tx_end;
    uint16_t cccd;
    int result;        /* the setup's result: 0 or an error; set before done is given */
    uint32_t tag;      /* the caller's number of this connection (gw_gatt_light_open) */
    ble_reasm_t reasm;
} s_light;
static SemaphoreHandle_t s_light_done; /* the setup ended (result) */
static SemaphoreHandle_t s_light_gone; /* the connection ended */
static SemaphoreHandle_t s_light_tx_lock;
static uint8_t s_light_tx_pkt[BLE_FRAME_PACKET_MAX];
static uint8_t s_light_rx_pkt[BLE_FRAME_PACKET_MAX]; /* NimBLE host task only */

/* ---------------------------------------------------------------- connections */

/* Caller holds s_mux. */
static int slot_by_handle_locked(uint16_t handle)
{
    for (int i = 0; i < GW_GATT_SLOTS; i++) {
        if (s_conns[i].used && s_conns[i].handle == handle) {
            return i;
        }
    }
    return -1;
}

static int conn_count(void)
{
    int n = 0;
    taskENTER_CRITICAL(&s_mux);
    for (int i = 0; i < GW_GATT_SLOTS; i++) {
        n += s_conns[i].used ? 1 : 0;
    }
    taskEXIT_CRITICAL(&s_mux);
    return n;
}

/* (slot, gen) still connected: its handle. Caller holds s_mux. */
static bool current_locked(int slot, uint32_t gen, uint16_t *handle)
{
    if (slot < 0 || slot >= GW_GATT_SLOTS || !s_conns[slot].used || s_conns[slot].gen != gen) {
        return false;
    }
    if (handle != NULL) {
        *handle = s_conns[slot].handle;
    }
    return true;
}

/* ---------------------------------------------------------------- advertising (NimBLE host task) */

static void advertise(void)
{
    if (conn_count() >= GW_GATT_PHONES || ble_gap_adv_active()) {
        return;
    }
    struct ble_hs_adv_fields fields;
    memset(&fields, 0, sizeof(fields));
    fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    fields.uuids128 = &s_svc_uuid;
    fields.num_uuids128 = 1;
    fields.uuids128_is_complete = 1;
    int rc = ble_gap_adv_set_fields(&fields);
    if (rc != 0) {
        ESP_LOGE(TAG, "advertising data: %d", rc);
        return;
    }

    /* the name is ASCII ("Athena Gateway XXXX") and fits; cut anyway, never past the field */
    size_t len = strlen(s_name);
    struct ble_hs_adv_fields rsp;
    memset(&rsp, 0, sizeof(rsp));
    rsp.name = (const uint8_t *)s_name;
    rsp.name_len = (uint8_t)(len > ADV_NAME_MAX ? ADV_NAME_MAX : len);
    rsp.name_is_complete = len > ADV_NAME_MAX ? 0 : 1;
    rc = ble_gap_adv_rsp_set_fields(&rsp);
    if (rc != 0) {
        ESP_LOGE(TAG, "scan response: %d", rc);
        return;
    }

    struct ble_gap_adv_params params;
    memset(&params, 0, sizeof(params));
    params.conn_mode = BLE_GAP_CONN_MODE_UND;
    params.disc_mode = BLE_GAP_DISC_MODE_GEN;
    /* slow advertising (0.625 ms units): leaves the shared radio to Wi-Fi */
    params.itvl_min = ADV_ITVL_MIN;
    params.itvl_max = ADV_ITVL_MAX;
    rc = ble_gap_adv_start(s_own_addr_type, NULL, BLE_HS_FOREVER, &params, gap_event, NULL);
    if (rc != 0 && rc != BLE_HS_EALREADY) {
        ESP_LOGE(TAG, "advertising start: %d", rc);
    } else if (!atomic_exchange(&s_advertising_logged, true)) {
        ESP_LOGI(TAG, "advertising as \"%s\"", s_name);
    }
}

/* ---------------------------------------------------------------- scan (NimBLE host task) */

typedef struct {
    bool light;          /* the light's service UUID is listed */
    const uint8_t *name; /* complete or shortened local name, not terminated */
    size_t name_len;
} adv_info_t;

/* ble_hs_adv_parse() callback for each AD structure; non-zero goes on with the next. */
static int adv_field(const struct ble_hs_adv_field *f, void *arg)
{
    adv_info_t *a = arg;
    const size_t len = f->length > 0 ? (size_t)f->length - 1 : 0; /* length counts the type byte */
    if (f->type == BLE_HS_ADV_TYPE_COMP_UUIDS128 || f->type == BLE_HS_ADV_TYPE_INCOMP_UUIDS128) {
        for (size_t i = 0; i + 16 <= len; i += 16) {
            if (memcmp(f->value + i, s_light_uuid.value, 16) == 0) {
                a->light = true;
            }
        }
    } else if (f->type == BLE_HS_ADV_TYPE_COMP_NAME || f->type == BLE_HS_ADV_TYPE_INCOMP_NAME) {
        a->name = f->value;
        a->name_len = len;
    }
    return 1;
}

/* One advertising report: a light's connectable advertisement or a scan response with a name, public addresses
 * only. The gateway never connects to what it hears here. */
static void on_disc(const struct ble_gap_disc_desc *d)
{
    if (d->addr.type != BLE_ADDR_PUBLIC || d->data == NULL ||
        (d->event_type != BLE_HCI_ADV_RPT_EVTYPE_ADV_IND && d->event_type != BLE_HCI_ADV_RPT_EVTYPE_SCAN_RSP)) {
        return;
    }
    adv_info_t a;
    memset(&a, 0, sizeof(a));
    if (ble_hs_adv_parse(d->data, d->length_data, adv_field, &a) != 0) {
        return; /* malformed */
    }
    uint8_t addr[6];
    for (int i = 0; i < 6; i++) {
        addr[i] = d->addr.val[5 - i]; /* NimBLE keeps the address least significant byte first */
    }
    if (d->event_type == BLE_HCI_ADV_RPT_EVTYPE_ADV_IND) {
        if (a.light) {
            gw_route_ble_seen(addr, d->rssi);
        }
    } else if (a.name != NULL && a.name_len > 0) {
        gw_route_ble_name(addr, (const char *)a.name, a.name_len);
    }
}

/* ---------------------------------------------------------------- GAP and GATT (NimBLE host task) */

static void on_connect(uint16_t handle)
{
    /* prefer a slot whose last route is fully closed */
    int slot = -1;
    for (int pass = 0; pass < 2 && slot < 0; pass++) {
        for (int i = 0; i < GW_GATT_SLOTS && slot < 0; i++) {
            taskENTER_CRITICAL(&s_mux);
            const bool free_slot = !s_conns[i].used;
            taskEXIT_CRITICAL(&s_mux);
            if (free_slot && (pass == 1 || gw_route_slot_idle(i))) {
                slot = i;
            }
        }
    }
    if (slot < 0 || conn_count() >= GW_GATT_PHONES) {
        ESP_LOGW(TAG, "no free connection slot, disconnecting %u", handle);
        (void)ble_gap_terminate(handle, BLE_ERR_REM_USER_CONN_TERM);
        return;
    }
    conn_t *c = &s_conns[slot];
    ble_reasm_reset(&c->reasm);
    taskENTER_CRITICAL(&s_mux);
    c->used = true;
    c->subscribed = false;
    c->handle = handle;
    c->gen = s_next_gen++;
    taskEXIT_CRITICAL(&s_mux);
    ESP_LOGI(TAG, "connected: %u, slot %d (%d of %d)", handle, slot, conn_count(), GW_GATT_PHONES);
}

static void on_disconnect(uint16_t handle, int reason)
{
    int slot;
    taskENTER_CRITICAL(&s_mux);
    slot = slot_by_handle_locked(handle);
    if (slot >= 0) {
        s_conns[slot].used = false; /* the route task sees it and closes the TCP connection */
        s_conns[slot].subscribed = false;
    }
    taskEXIT_CRITICAL(&s_mux);
    if (slot >= 0) {
        ble_reasm_reset(&s_conns[slot].reasm);
    }
    ESP_LOGI(TAG, "disconnected: %u, reason 0x%x", handle, reason);
}

static int gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status == 0) {
            on_connect(event->connect.conn_handle);
        } else {
            ESP_LOGW(TAG, "connect failed: %d", event->connect.status);
        }
        advertise(); /* legacy advertising stops on a connection: go on while a connection is free */
        return 0;
    case BLE_GAP_EVENT_DISCONNECT:
        on_disconnect(event->disconnect.conn.conn_handle, event->disconnect.reason);
        advertise();
        return 0;
    case BLE_GAP_EVENT_ADV_COMPLETE:
        advertise();
        return 0;
    case BLE_GAP_EVENT_SUBSCRIBE:
        if (event->subscribe.attr_handle == s_tx_handle) {
            taskENTER_CRITICAL(&s_mux);
            const int slot = slot_by_handle_locked(event->subscribe.conn_handle);
            if (slot >= 0) {
                s_conns[slot].subscribed = event->subscribe.cur_notify != 0;
            }
            taskEXIT_CRITICAL(&s_mux);
        }
        return 0;
    case BLE_GAP_EVENT_MTU:
        ESP_LOGI(TAG, "connection %u: MTU %u", event->mtu.conn_handle, event->mtu.value);
        return 0;
    case BLE_GAP_EVENT_DISC:
        on_disc(&event->disc);
        return 0;
    case BLE_GAP_EVENT_DISC_COMPLETE:
        ESP_LOGD(TAG, "scan done: %d", event->disc_complete.reason);
        return 0;
    default:
        return 0;
    }
}

static int rx_access(uint16_t conn_handle, uint16_t attr_handle, struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)attr_handle;
    (void)arg;
    if (ctxt->op != BLE_GATT_ACCESS_OP_WRITE_CHR) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    taskENTER_CRITICAL(&s_mux);
    const int slot = slot_by_handle_locked(conn_handle);
    const uint32_t gen = slot >= 0 ? s_conns[slot].gen : 0;
    taskEXIT_CRITICAL(&s_mux);
    if (slot < 0) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    /* reasm is only used here, on the host task; the slot cannot be freed meanwhile (same task) */
    ble_reasm_t *r = &s_conns[slot].reasm;
    const uint16_t len = OS_MBUF_PKTLEN(ctxt->om);
    if (len > sizeof(s_rx_pkt)) {
        ble_reasm_reset(r);
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }
    uint16_t got = 0;
    if (ble_hs_mbuf_to_flat(ctxt->om, s_rx_pkt, sizeof(s_rx_pkt), &got) != 0) {
        ble_reasm_reset(r);
        return BLE_ATT_ERR_UNLIKELY;
    }
    const ble_reasm_result_t res = ble_reasm_push(r, s_rx_pkt, got);
    if (res == BLE_REASM_DONE) {
        size_t mlen = 0;
        const uint8_t *msg = ble_reasm_msg(r, &mlen);
        if (msg != NULL) {
            gw_route_submit(slot, gen, msg, mlen);
        }
    } else if (res == BLE_REASM_DROPPED) {
        ESP_LOGW(TAG, "connection %u: invalid packet, message dropped", conn_handle);
    }
    return 0; /* framing errors are a protocol matter, not an ATT error */
}

static int tx_access(uint16_t conn_handle, uint16_t attr_handle, struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn_handle;
    (void)attr_handle;
    (void)ctxt;
    (void)arg;
    return BLE_ATT_ERR_READ_NOT_PERMITTED; /* notify only */
}

static const struct ble_gatt_chr_def s_chrs[] = {
    {
        .uuid = &s_rx_uuid.u,
        .access_cb = rx_access,
        .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP,
    },
    {
        .uuid = &s_tx_uuid.u,
        .access_cb = tx_access,
        .flags = BLE_GATT_CHR_F_NOTIFY,
        .val_handle = &s_tx_handle,
    },
    { 0 },
};

static const struct ble_gatt_svc_def s_svcs[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &s_svc_uuid.u,
        .characteristics = s_chrs,
    },
    { 0 },
};

static void on_sync(void)
{
    int rc = ble_hs_util_ensure_addr(0);
    if (rc == 0) {
        rc = ble_hs_id_infer_auto(0, &s_own_addr_type);
    }
    if (rc != 0) {
        ESP_LOGE(TAG, "no BLE address: %d", rc);
        return;
    }
    atomic_store(&s_synced, true);
    advertise();
}

static void on_reset(int reason)
{
    atomic_store(&s_synced, false);
    ESP_LOGW(TAG, "host reset, reason %d", reason);
}

static void host_task(void *arg)
{
    (void)arg;
    nimble_port_run(); /* returns only after nimble_port_stop() */
    nimble_port_freertos_deinit();
}

/* ---------------------------------------------------------------- light connection (NimBLE host task) */

/* End the setup with rc (0: up). On an error the state is terminal (CLOSING until the disconnect or the failed
 * connect event) and the connection is terminated. */
static void light_setup_done(int rc)
{
    uint16_t handle = 0;
    bool have = false;
    taskENTER_CRITICAL(&s_mux);
    const bool setting_up = s_light.state == LIGHT_CONNECTING;
    if (setting_up) {
        s_light.result = rc;
        s_light.state = rc == 0 ? LIGHT_UP : LIGHT_CLOSING;
        handle = s_light.handle;
        have = s_light.have_handle;
    }
    taskEXIT_CRITICAL(&s_mux);
    if (!setting_up) {
        return;
    }
    if (rc != 0 && have) {
        (void)ble_gap_terminate(handle, BLE_ERR_REM_USER_CONN_TERM);
    }
    xSemaphoreGive(s_light_done);
}

static int light_subscribed(uint16_t conn, const struct ble_gatt_error *error, struct ble_gatt_attr *attr, void *arg)
{
    (void)conn;
    (void)attr;
    (void)arg;
    light_setup_done(error->status == 0 ? 0 : error->status);
    return 0;
}

static int light_dsc(uint16_t conn, const struct ble_gatt_error *error, uint16_t chr_val_handle,
                     const struct ble_gatt_dsc *dsc, void *arg)
{
    (void)chr_val_handle;
    (void)arg;
    if (error->status == 0) {
        if (ble_uuid_cmp(&dsc->uuid.u, BLE_UUID16_DECLARE(CCCD_UUID)) == 0) {
            s_light.cccd = dsc->handle;
        }
        return 0;
    }
    if (error->status != BLE_HS_EDONE || s_light.cccd == 0) {
        light_setup_done(error->status != BLE_HS_EDONE ? error->status : BLE_HS_ENOENT);
        return 0;
    }
    static const uint8_t on[2] = { 0x01, 0x00 }; /* notifications */
    const int rc = ble_gattc_write_flat(conn, s_light.cccd, on, sizeof(on), light_subscribed, NULL);
    if (rc != 0) {
        light_setup_done(rc);
    }
    return 0;
}

static int light_chr(uint16_t conn, const struct ble_gatt_error *error, const struct ble_gatt_chr *chr, void *arg)
{
    (void)arg;
    if (error->status == 0) {
        if (s_light.tx_val != 0 && s_light.tx_end == 0 && chr->def_handle > s_light.tx_val) {
            s_light.tx_end = (uint16_t)(chr->def_handle - 1); /* the next characteristic ends TX's descriptors */
        }
        if (ble_uuid_cmp(&chr->uuid.u, &s_light_rx_uuid.u) == 0) {
            s_light.rx_val = chr->val_handle;
        } else if (ble_uuid_cmp(&chr->uuid.u, &s_light_tx_uuid.u) == 0) {
            s_light.tx_val = chr->val_handle;
        }
        return 0;
    }
    if (error->status != BLE_HS_EDONE || s_light.rx_val == 0 || s_light.tx_val == 0) {
        light_setup_done(error->status != BLE_HS_EDONE ? error->status : BLE_HS_ENOENT);
        return 0;
    }
    if (s_light.tx_end == 0) {
        s_light.tx_end = s_light.svc_end;
    }
    if (s_light.tx_end <= s_light.tx_val) {
        light_setup_done(BLE_HS_ENOENT);
        return 0;
    }
    const int rc = ble_gattc_disc_all_dscs(conn, s_light.tx_val, s_light.tx_end, light_dsc, NULL); /* NimBLE wants the value handle and starts at +1 itself */
    if (rc != 0) {
        light_setup_done(rc);
    }
    return 0;
}

static int light_svc(uint16_t conn, const struct ble_gatt_error *error, const struct ble_gatt_svc *svc, void *arg)
{
    (void)arg;
    static uint16_t s_start;
    if (error->status == 0) {
        s_start = svc->start_handle;
        s_light.svc_end = svc->end_handle;
        return 0;
    }
    if (error->status != BLE_HS_EDONE || s_light.svc_end == 0) {
        light_setup_done(error->status != BLE_HS_EDONE ? error->status : BLE_HS_ENOENT);
        return 0;
    }
    const int rc = ble_gattc_disc_all_chrs(conn, s_start, s_light.svc_end, light_chr, NULL);
    if (rc != 0) {
        light_setup_done(rc);
    }
    return 0;
}

static int light_mtu(uint16_t conn, const struct ble_gatt_error *error, uint16_t mtu, void *arg)
{
    (void)arg;
    if (error->status != 0) {
        ESP_LOGW(TAG, "light: MTU exchange %d, keeps %u", error->status, ble_att_mtu(conn));
    } else {
        ESP_LOGI(TAG, "light: MTU %u", mtu);
    }
    const int rc = ble_gattc_disc_svc_by_uuid(conn, &s_light_uuid.u, light_svc, NULL);
    if (rc != 0) {
        light_setup_done(rc);
    }
    return 0;
}

/* Messages of the light: TX notifications, reassembled. */
static void light_notify(const struct ble_gap_event *event)
{
    if (event->notify_rx.attr_handle != s_light.tx_val || event->notify_rx.om == NULL) {
        return;
    }
    const uint16_t len = OS_MBUF_PKTLEN(event->notify_rx.om);
    uint16_t got = 0;
    if (len > sizeof(s_light_rx_pkt) ||
        ble_hs_mbuf_to_flat(event->notify_rx.om, s_light_rx_pkt, sizeof(s_light_rx_pkt), &got) != 0) {
        ble_reasm_reset(&s_light.reasm);
        return;
    }
    const ble_reasm_result_t res = ble_reasm_push(&s_light.reasm, s_light_rx_pkt, got);
    if (res == BLE_REASM_DONE) {
        size_t mlen = 0;
        const uint8_t *msg = ble_reasm_msg(&s_light.reasm, &mlen);
        if (msg != NULL) {
            gw_route_light_msg(s_light.tag, msg, mlen);
        }
    } else if (res == BLE_REASM_DROPPED) {
        ESP_LOGW(TAG, "light: invalid packet, message dropped");
    }
}

/* GAP events of the light connection; arg is the tag of the connection they belong to (gw_gatt_light_open). Events
 * of an older connection never touch the current one: a late connect of it is terminated, the rest is dropped. */
static int light_event(struct ble_gap_event *event, void *arg)
{
    const uint32_t tag = (uint32_t)(uintptr_t)arg;
    taskENTER_CRITICAL(&s_mux);
    const bool current = tag == s_light.tag;
    taskEXIT_CRITICAL(&s_mux);
    if (!current) {
        if (event->type == BLE_GAP_EVENT_CONNECT && event->connect.status == 0) {
            ESP_LOGI(TAG, "light: an older connection came up, terminating");
            (void)ble_gap_terminate(event->connect.conn_handle, BLE_ERR_REM_USER_CONN_TERM);
        }
        return 0;
    }
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status != 0) {
            taskENTER_CRITICAL(&s_mux);
            s_light.have_handle = false;
            taskEXIT_CRITICAL(&s_mux);
            light_setup_done(event->connect.status);
            taskENTER_CRITICAL(&s_mux);
            s_light.state = LIGHT_IDLE;
            taskEXIT_CRITICAL(&s_mux);
            xSemaphoreGive(s_light_gone);
            return 0;
        }
        taskENTER_CRITICAL(&s_mux);
        s_light.handle = event->connect.conn_handle;
        s_light.have_handle = true;
        const bool wanted = s_light.state == LIGHT_CONNECTING; /* else a close or a timeout came first */
        taskEXIT_CRITICAL(&s_mux);
        ble_reasm_reset(&s_light.reasm);
        if (!wanted) {
            ESP_LOGI(TAG, "light: connected after it was given up, terminating");
            (void)ble_gap_terminate(event->connect.conn_handle, BLE_ERR_REM_USER_CONN_TERM);
            return 0;
        }
        {
            const int rc = ble_gattc_exchange_mtu(event->connect.conn_handle, light_mtu, NULL);
            if (rc != 0) {
                light_setup_done(rc);
            }
        }
        return 0;
    case BLE_GAP_EVENT_DISCONNECT:
        light_setup_done(BLE_HS_ENOTCONN); /* no-op unless the setup still ran */
        taskENTER_CRITICAL(&s_mux);
        s_light.state = LIGHT_IDLE;
        s_light.have_handle = false;
        taskEXIT_CRITICAL(&s_mux);
        ble_reasm_reset(&s_light.reasm);
        ESP_LOGI(TAG, "light: disconnected, reason 0x%x", event->disconnect.reason);
        gw_route_light_down(tag);
        xSemaphoreGive(s_light_gone);
        return 0;
    case BLE_GAP_EVENT_NOTIFY_RX:
        light_notify(event);
        return 0;
    case BLE_GAP_EVENT_MTU:
        return 0;
    default:
        return 0;
    }
}

/* ---------------------------------------------------------------- other tasks */

esp_err_t gw_gatt_send(int slot, uint32_t gen, const uint8_t *msg, size_t len)
{
    ESP_RETURN_ON_FALSE(msg != NULL && len > 0 && len <= BLE_FRAME_MSG_MAX, ESP_ERR_INVALID_ARG, TAG, "len");
    ESP_RETURN_ON_FALSE(s_tx_lock != NULL, ESP_ERR_INVALID_STATE, TAG, "not started");

    /* (slot, gen) is checked again after the lock and before every packet: waiting for the lock or for buffers can
     * take up to a second, and meanwhile the phone may leave and another one get the same handle */
    xSemaphoreTake(s_tx_lock, portMAX_DELAY);
    uint16_t handle = 0;
    esp_err_t err = ESP_OK;
    ble_frag_t f;
    taskENTER_CRITICAL(&s_mux);
    const bool ok = current_locked(slot, gen, &handle) && s_conns[slot].subscribed;
    taskEXIT_CRITICAL(&s_mux);
    if (!ok) {
        err = ESP_ERR_INVALID_STATE;
    } else if (!ble_frag_init(&f, msg, len, ble_frame_packet_size(ble_att_mtu(handle)))) {
        err = ESP_ERR_INVALID_ARG;
    }
    uint32_t waited_ms = 0;
    size_t n;
    while (err == ESP_OK && (n = ble_frag_next(&f, s_tx_pkt)) > 0) {
        for (;;) {
            uint16_t now = 0;
            taskENTER_CRITICAL(&s_mux);
            const bool still = current_locked(slot, gen, &now) && now == handle && s_conns[slot].subscribed;
            taskEXIT_CRITICAL(&s_mux);
            if (!still) {
                err = ESP_ERR_INVALID_STATE; /* the phone left: the rest of the message is dropped */
                break;
            }
            struct os_mbuf *om = ble_hs_mbuf_from_flat(s_tx_pkt, (uint16_t)n);
            int rc = om == NULL ? BLE_HS_ENOMEM : ble_gatts_notify_custom(handle, s_tx_handle, om); /* frees om */
            if (rc == 0) {
                break;
            }
            if (rc != BLE_HS_ENOMEM) {
                err = ESP_ERR_INVALID_STATE; /* e.g. disconnected */
                break;
            }
            if (waited_ms >= SEND_BUDGET_MS) {
                err = ESP_ERR_TIMEOUT;
                break;
            }
            vTaskDelay(pdMS_TO_TICKS(SEND_RETRY_MS));
            waited_ms += SEND_RETRY_MS;
        }
    }
    xSemaphoreGive(s_tx_lock);
    if (err != ESP_OK && ok) {
        ESP_LOGW(TAG, "connection %u: send of %u bytes failed: %s", handle, (unsigned)len, esp_err_to_name(err));
    }
    return err;
}

bool gw_gatt_current(int slot, uint32_t gen)
{
    taskENTER_CRITICAL(&s_mux);
    const bool ok = current_locked(slot, gen, NULL);
    taskEXIT_CRITICAL(&s_mux);
    return ok;
}

uint16_t gw_gatt_mtu(int slot, uint32_t gen)
{
    uint16_t handle = 0;
    taskENTER_CRITICAL(&s_mux);
    const bool ok = current_locked(slot, gen, &handle);
    taskEXIT_CRITICAL(&s_mux);
    return ok ? ble_att_mtu(handle) : 0;
}

void gw_gatt_end(int slot, uint32_t gen)
{
    uint16_t handle = 0;
    taskENTER_CRITICAL(&s_mux);
    const bool ok = current_locked(slot, gen, &handle);
    taskEXIT_CRITICAL(&s_mux);
    if (ok) {
        const int rc = ble_gap_terminate(handle, BLE_ERR_REM_USER_CONN_TERM);
        if (rc != 0 && rc != BLE_HS_ENOTCONN) {
            ESP_LOGW(TAG, "connection %u: terminate: %d", handle, rc);
        }
    }
}

bool gw_gatt_rssi(int slot, uint32_t gen, int8_t *rssi)
{
    uint16_t handle = 0;
    taskENTER_CRITICAL(&s_mux);
    const bool ok = current_locked(slot, gen, &handle);
    taskEXIT_CRITICAL(&s_mux);
    int8_t v = 0;
    /* a handle reused by the next phone meanwhile would give that phone's RSSI: checked again below */
    if (!ok || ble_gap_conn_rssi(handle, &v) != 0) {
        return false;
    }
    uint16_t now = 0;
    taskENTER_CRITICAL(&s_mux);
    const bool same = current_locked(slot, gen, &now) && now == handle;
    taskEXIT_CRITICAL(&s_mux);
    if (same) {
        *rssi = v;
    }
    return same;
}

bool gw_gatt_scan(uint32_t ms)
{
    if (!atomic_load(&s_synced) || ms == 0 || ms > (uint32_t)INT32_MAX) {
        return false;
    }
    struct ble_gap_disc_params params;
    memset(&params, 0, sizeof(params)); /* general discovery, no filter list, every report (no duplicate filter) */
    params.itvl = SCAN_ITVL;
    params.window = SCAN_WINDOW;
    params.passive = 0; /* active: the scan response carries the light's name */
    params.filter_duplicates = 0;
    const int rc = ble_gap_disc(s_own_addr_type, (int32_t)ms, &params, gap_event, NULL);
    if (rc != 0 && rc != BLE_HS_EALREADY && rc != BLE_HS_EDISABLED) {
        ESP_LOGW(TAG, "scan start: %d", rc);
    }
    return rc == 0;
}

bool gw_gatt_scanning(void)
{
    return ble_gap_disc_active() != 0;
}

esp_err_t gw_gatt_light_open(const uint8_t addr_msb[6], uint32_t timeout_ms, uint32_t tag)
{
    ESP_RETURN_ON_FALSE(addr_msb != NULL && timeout_ms > 0, ESP_ERR_INVALID_ARG, TAG, "light");
    if (!atomic_load(&s_synced) || s_light_done == NULL) {
        return ESP_ERR_INVALID_STATE;
    }
    taskENTER_CRITICAL(&s_mux);
    const bool idle = s_light.state == LIGHT_IDLE;
    if (idle) {
        s_light.state = LIGHT_CONNECTING;
        s_light.have_handle = false;
        s_light.svc_end = 0;
        s_light.rx_val = 0;
        s_light.tx_val = 0;
        s_light.tx_end = 0;
        s_light.cccd = 0;
        s_light.result = BLE_HS_ETIMEOUT;
        s_light.tag = tag;
    }
    taskEXIT_CRITICAL(&s_mux);
    if (!idle) {
        return ESP_ERR_INVALID_STATE;
    }
    (void)xSemaphoreTake(s_light_done, 0);
    (void)xSemaphoreTake(s_light_gone, 0);
    ble_addr_t peer = { .type = BLE_ADDR_PUBLIC };
    for (int i = 0; i < 6; i++) {
        peer.val[i] = addr_msb[5 - i]; /* NimBLE keeps the address least significant byte first */
    }
    const int rc = ble_gap_connect(s_own_addr_type, &peer, (int32_t)timeout_ms, NULL, light_event, (void *)(uintptr_t)tag);
    if (rc != 0) {
        taskENTER_CRITICAL(&s_mux);
        s_light.state = LIGHT_IDLE;
        taskEXIT_CRITICAL(&s_mux);
        ESP_LOGW(TAG, "light: connect: %d", rc);
        return ESP_FAIL;
    }
    if (xSemaphoreTake(s_light_done, pdMS_TO_TICKS(timeout_ms + 500)) != pdTRUE) {
        light_setup_done(BLE_HS_ETIMEOUT); /* a running setup ends here; a pending connect is cancelled below */
    }
    taskENTER_CRITICAL(&s_mux);
    const int result = s_light.result;
    const bool up = s_light.state == LIGHT_UP;
    taskEXIT_CRITICAL(&s_mux);
    if (up && result == 0) {
        return ESP_OK;
    }
    ESP_LOGW(TAG, "light: setup failed: %d", result);
    gw_gatt_light_close();
    return result == BLE_HS_ETIMEOUT ? ESP_ERR_TIMEOUT : ESP_FAIL;
}

bool gw_gatt_light_up(void)
{
    taskENTER_CRITICAL(&s_mux);
    const bool up = s_light.state == LIGHT_UP;
    taskEXIT_CRITICAL(&s_mux);
    return up;
}

bool gw_gatt_light_busy(void)
{
    taskENTER_CRITICAL(&s_mux);
    const bool busy = s_light.state != LIGHT_IDLE;
    taskEXIT_CRITICAL(&s_mux);
    return busy;
}

esp_err_t gw_gatt_light_send(const uint8_t *msg, size_t len)
{
    ESP_RETURN_ON_FALSE(msg != NULL && len > 0 && len <= BLE_FRAME_MSG_MAX, ESP_ERR_INVALID_ARG, TAG, "len");
    ESP_RETURN_ON_FALSE(s_light_tx_lock != NULL, ESP_ERR_INVALID_STATE, TAG, "not started");
    xSemaphoreTake(s_light_tx_lock, portMAX_DELAY);
    taskENTER_CRITICAL(&s_mux);
    const bool up = s_light.state == LIGHT_UP;
    const uint16_t handle = s_light.handle;
    const uint16_t rx = s_light.rx_val;
    taskEXIT_CRITICAL(&s_mux);
    esp_err_t err = up ? ESP_OK : ESP_ERR_INVALID_STATE;
    ble_frag_t f;
    if (err == ESP_OK && !ble_frag_init(&f, msg, len, ble_frame_packet_size(ble_att_mtu(handle)))) {
        err = ESP_ERR_INVALID_ARG;
    }
    uint32_t waited_ms = 0;
    size_t n;
    while (err == ESP_OK && (n = ble_frag_next(&f, s_light_tx_pkt)) > 0) {
        for (;;) {
            if (!gw_gatt_light_up()) {
                err = ESP_ERR_INVALID_STATE;
                break;
            }
            const int rc = ble_gattc_write_no_rsp_flat(handle, rx, s_light_tx_pkt, (uint16_t)n);
            if (rc == 0) {
                break;
            }
            if (rc != BLE_HS_ENOMEM && rc != BLE_HS_EBUSY) {
                err = ESP_ERR_INVALID_STATE;
                break;
            }
            if (waited_ms >= SEND_BUDGET_MS) {
                err = ESP_ERR_TIMEOUT;
                break;
            }
            vTaskDelay(pdMS_TO_TICKS(SEND_RETRY_MS));
            waited_ms += SEND_RETRY_MS;
        }
    }
    xSemaphoreGive(s_light_tx_lock);
    if (err != ESP_OK && up) {
        ESP_LOGW(TAG, "light: send of %u bytes failed: %s", (unsigned)len, esp_err_to_name(err));
    }
    return err;
}

bool gw_gatt_light_rssi(int8_t *rssi)
{
    taskENTER_CRITICAL(&s_mux);
    const bool up = s_light.state == LIGHT_UP;
    const uint16_t handle = s_light.handle;
    taskEXIT_CRITICAL(&s_mux);
    int8_t v = 0;
    if (!up || ble_gap_conn_rssi(handle, &v) != 0 || v == 127) { /* 127: not available */
        return false;
    }
    *rssi = v;
    return gw_gatt_light_up();
}

uint16_t gw_gatt_light_mtu(void)
{
    taskENTER_CRITICAL(&s_mux);
    const bool up = s_light.state == LIGHT_UP;
    const uint16_t handle = s_light.handle;
    taskEXIT_CRITICAL(&s_mux);
    return up ? ble_att_mtu(handle) : 0;
}

void gw_gatt_light_close(void)
{
    taskENTER_CRITICAL(&s_mux);
    const bool open = s_light.state != LIGHT_IDLE;
    const bool have = s_light.have_handle;
    const uint16_t handle = s_light.handle;
    if (open) {
        s_light.state = LIGHT_CLOSING; /* also for a pending connect: a late connect event terminates at once */
    }
    taskEXIT_CRITICAL(&s_mux);
    if (!open) {
        return;
    }
    if (have) {
        const int rc = ble_gap_terminate(handle, BLE_ERR_REM_USER_CONN_TERM);
        if (rc != 0 && rc != BLE_HS_ENOTCONN && rc != BLE_HS_EALREADY) {
            ESP_LOGW(TAG, "light: terminate: %d", rc);
        }
    } else if (ble_gap_conn_active()) {
        (void)ble_gap_conn_cancel(); /* the connect event follows with an error */
    }
    /* else the connect event is on its way: in CLOSING it terminates the connection, the disconnect ends here */
    if (xSemaphoreTake(s_light_gone, pdMS_TO_TICKS(1000)) != pdTRUE) {
        ESP_LOGW(TAG, "light: disconnect did not come within 1 s");
        taskENTER_CRITICAL(&s_mux);
        const bool none = s_light.state == LIGHT_CLOSING && !s_light.have_handle;
        if (none) {
            s_light.state = LIGHT_IDLE; /* nothing came and no connection is known: free; later events of it are a
                                         * connection of this tag and end themselves (not wanted, terminated) */
        }
        taskEXIT_CRITICAL(&s_mux);
    }
}

/* ---------------------------------------------------------------- start */

esp_err_t gw_gatt_start(const char *name)
{
    ESP_RETURN_ON_FALSE(s_tx_lock == NULL, ESP_ERR_INVALID_STATE, TAG, "already started");
    ESP_RETURN_ON_FALSE(name != NULL && name[0] != '\0', ESP_ERR_INVALID_ARG, TAG, "name");
    s_name = name;
    for (int i = 0; i < GW_GATT_SLOTS; i++) {
        ble_reasm_reset(&s_conns[i].reasm);
    }
    s_tx_lock = xSemaphoreCreateMutex();
    ESP_RETURN_ON_FALSE(s_tx_lock != NULL, ESP_ERR_NO_MEM, TAG, "tx lock");
    s_light_tx_lock = xSemaphoreCreateMutex();
    s_light_done = xSemaphoreCreateBinary();
    s_light_gone = xSemaphoreCreateBinary();
    ESP_RETURN_ON_FALSE(s_light_tx_lock != NULL && s_light_done != NULL && s_light_gone != NULL, ESP_ERR_NO_MEM, TAG,
                        "light locks");
    s_light.state = LIGHT_IDLE;
    ble_reasm_reset(&s_light.reasm);

    ESP_RETURN_ON_ERROR(nimble_port_init(), TAG, "nimble_port_init");
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.reset_cb = on_reset;

    ble_svc_gap_init();
    ble_svc_gatt_init();
    int rc = ble_gatts_count_cfg(s_svcs);
    if (rc == 0) {
        rc = ble_gatts_add_svcs(s_svcs);
    }
    ESP_RETURN_ON_FALSE(rc == 0, ESP_FAIL, TAG, "GATT services: %d", rc);
    rc = ble_svc_gap_device_name_set(name);
    if (rc != 0) {
        ESP_LOGW(TAG, "device name: %d", rc); /* not fatal: the scan response carries the name */
    }
    nimble_port_freertos_init(host_task);
    return ESP_OK;
}
