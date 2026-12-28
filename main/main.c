// Card Keys: ESP32 + PN532 (I2C) + relay, for MIFARE Classic 1K cards you own.
#include <stdio.h>
#include "sdkconfig.h"
#include <string.h>
#include <stdbool.h>
#include <stdlib.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "driver/i2c.h"
#include "driver/gpio.h"
#include "esp_wifi.h"
#include "esp_netif.h"
#include "esp_event.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_http_server.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "mbedtls/md.h"

#define PIN_SDA 21
#define PIN_SCL 22
#define PIN_RELAY 26
#define PIN_LED 2
#define PN532_ADDR 0x24
#define BLOCK 4       // sector 1
#define TRAILER 7
#define MAX_CARDS 40

_Static_assert(sizeof(CONFIG_CARDKEYS_WIFI_PASS) >= 9, "Wi-Fi password needs 8+ characters");

typedef struct { uint8_t len; uint8_t uid[7]; char name[21]; } card_t;
typedef enum { DOOR, ENROLL, WIPE } door_mode_t;

static card_t cards[MAX_CARDS];
static int card_count;
static uint8_t master[32];
static const uint8_t blank_key[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
static door_mode_t mode = DOOR;
static char pending_name[21];
static const char *message = "Ready. Tap a card.";
static int64_t mode_until, relay_until;
static nvs_handle_t store;
static SemaphoreHandle_t lock;

static int64_t now_ms(void) { return esp_timer_get_time() / 1000; }

// ---------- PN532 ----------
static bool pn_ready(void) {
    for (int i = 0; i < 50; i++) {
        uint8_t status = 0;
        if (i2c_master_read_from_device(I2C_NUM_0, PN532_ADDR, &status, 1, pdMS_TO_TICKS(100)) == ESP_OK && (status & 1)) return true;
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    return false;
}

// Sends one command, returns the number of reply bytes copied to out, or -1.
static int pn_command(const uint8_t *cmd, int n, uint8_t *out, int out_max) {
    uint8_t f[48] = {0x00, 0x00, 0xFF};
    uint8_t sum = 0xD4;
    f[3] = n + 1;
    f[4] = (uint8_t)(0x100 - f[3]);
    f[5] = 0xD4;
    for (int i = 0; i < n; i++) { f[6 + i] = cmd[i]; sum += cmd[i]; }
    f[6 + n] = (uint8_t)(0x100 - sum);
    f[7 + n] = 0x00;
    if (i2c_master_write_to_device(I2C_NUM_0, PN532_ADDR, f, n + 8, pdMS_TO_TICKS(100)) != ESP_OK) return -1;

    uint8_t r[40];
    if (!pn_ready() || i2c_master_read_from_device(I2C_NUM_0, PN532_ADDR, r, 7, pdMS_TO_TICKS(100)) != ESP_OK) return -1;
    static const uint8_t ack[6] = {0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00};
    if (memcmp(r + 1, ack, 6) != 0) return -1;
    if (!pn_ready() || i2c_master_read_from_device(I2C_NUM_0, PN532_ADDR, r, sizeof(r), pdMS_TO_TICKS(100)) != ESP_OK) return -1;
    int len = r[4];
    if (r[3] != 0xFF || (uint8_t)(len + r[5]) != 0 || len < 2 || len > 32 || r[6] != 0xD5 || r[7] != cmd[0] + 1) return -1;
    int got = len - 2;
    if (got > out_max) got = out_max;
    memcpy(out, r + 8, got);
    return got;
}

static bool pn_init(void) {
    i2c_config_t cfg = {
        .mode = I2C_MODE_MASTER, .sda_io_num = PIN_SDA, .scl_io_num = PIN_SCL,
        .sda_pullup_en = GPIO_PULLUP_ENABLE, .scl_pullup_en = GPIO_PULLUP_ENABLE,
        .master.clk_speed = 100000,
    };
    ESP_ERROR_CHECK(i2c_param_config(I2C_NUM_0, &cfg));
    ESP_ERROR_CHECK(i2c_driver_install(I2C_NUM_0, I2C_MODE_MASTER, 0, 0, 0));
    i2c_set_timeout(I2C_NUM_0, 0xFFFFF);   // the PN532 stretches the clock
    uint8_t out[8];
    const uint8_t version[] = {0x02};
    const uint8_t sam[] = {0x14, 0x01, 0x14, 0x01};
    const uint8_t retries[] = {0x32, 0x05, 0xFF, 0x01, 0x02};   // do not wait forever for a card
    for (int i = 0; i < 3; i++) {
        if (pn_command(version, 1, out, sizeof(out)) >= 4)
            return pn_command(sam, 4, out, sizeof(out)) >= 0 && pn_command(retries, 5, out, sizeof(out)) >= 0;
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    return false;
}

static bool select_card(uint8_t *uid, uint8_t *len) {
    const uint8_t cmd[] = {0x4A, 0x01, 0x00};
    uint8_t r[24];
    int n = pn_command(cmd, 3, r, sizeof(r));
    if (n < 6 || r[0] != 1 || r[5] < 4 || r[5] > 7 || n < 6 + r[5]) return false;
    *len = r[5];
    memcpy(uid, r + 6, r[5]);
    return true;
}

static bool exchange(const uint8_t *data, int n, uint8_t *out, int want) {
    uint8_t cmd[32] = {0x40, 0x01}, r[24];
    memcpy(cmd + 2, data, n);
    int got = pn_command(cmd, n + 2, r, sizeof(r));
    if (got < 1 + want || (r[0] & 0x3F) != 0) return false;
    if (want) memcpy(out, r + 1, want);
    return true;
}

static bool auth(const uint8_t *uid, uint8_t len, const uint8_t *key) {
    uint8_t d[12] = {0x60, BLOCK};
    memcpy(d + 2, key, 6);
    memcpy(d + 8, uid + len - 4, 4);
    return exchange(d, 12, NULL, 0);
}

static bool read_block(uint8_t block, uint8_t *out) {
    uint8_t d[] = {0x30, block};
    return exchange(d, 2, out, 16);
}

static bool write_block(uint8_t block, const uint8_t *data) {
    uint8_t d[18] = {0xA0, block};
    memcpy(d + 2, data, 16);
    return exchange(d, 18, NULL, 0);
}

static bool write_trailer(const uint8_t *key) {
    uint8_t t[16] = {0, 0, 0, 0, 0, 0, 0xFF, 0x07, 0x80, 0x69};   // factory access rules
    memcpy(t, key, 6);
    memcpy(t + 10, key, 6);
    return write_block(TRAILER, t);
}

// ---------- cards ----------
// Each card gets its own key and token, made from the secret and its ID.
static void derive(const char *label, const uint8_t *uid, uint8_t len, uint8_t *out, int n) {
    uint8_t in[16], mac[32];
    size_t l = strlen(label);
    memcpy(in, label, l);
    memcpy(in + l, uid, len);
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), master, 32, in, l + len, mac);
    memcpy(out, mac, n);
}

static int find_card(const uint8_t *uid, uint8_t len) {
    for (int i = 0; i < card_count; i++)
        if (cards[i].len == len && memcmp(cards[i].uid, uid, len) == 0) return i;
    return -1;
}

static void save_cards(void) {
    nvs_set_i32(store, "count", card_count);
    if (card_count) nvs_set_blob(store, "cards", cards, card_count * sizeof(card_t));
    nvs_commit(store);
}

static void remove_card(int i) {
    if (i < 0) return;
    memmove(&cards[i], &cards[i + 1], (card_count - i - 1) * sizeof(card_t));
    card_count--;
    save_cards();
}

static void enroll(uint8_t *uid, uint8_t len) {
    uint8_t key[6], token[16];
    derive("key", uid, len, key, 6);
    derive("tok", uid, len, token, 16);
    int i = find_card(uid, len);
    if (i < 0 && card_count >= MAX_CARDS) { message = "Card list is full."; return; }
    bool blank = auth(uid, len, blank_key);
    if (!blank && !(select_card(uid, &len) && auth(uid, len, key))) {
        message = "Not a blank card, so it was left alone.";
        return;
    }
    if (!write_block(BLOCK, token) || (blank && !write_trailer(key))) {
        message = "Write failed. Hold the card still and try again.";
        return;
    }
    if (i < 0) i = card_count++;
    memset(&cards[i], 0, sizeof(card_t));
    cards[i].len = len;
    memcpy(cards[i].uid, uid, len);
    strcpy(cards[i].name, pending_name);
    save_cards();
    message = "Card made.";
}

static void wipe_card(uint8_t *uid, uint8_t len) {
    uint8_t key[6], zero[16] = {0};
    derive("key", uid, len, key, 6);
    if (auth(uid, len, key) && write_block(BLOCK, zero) && write_trailer(blank_key)) {
        remove_card(find_card(uid, len));
        message = "Card wiped.";
    } else message = "Could not wipe: not one of your cards.";
}

static void check_door(uint8_t *uid, uint8_t len) {
    uint8_t key[6], token[16], data[16];
    derive("key", uid, len, key, 6);
    derive("tok", uid, len, token, 16);
    bool ok = find_card(uid, len) >= 0 && auth(uid, len, key)
              && read_block(BLOCK, data) && memcmp(data, token, 16) == 0;
    if (ok) relay_until = now_ms() + 3000;
    message = ok ? "Unlocked." : "Card refused.";
}

// ---------- web ----------
// Reads one field from a form body and decodes it.
static void field(const char *body, const char *name, char *out, size_t size) {
    char raw[200] = "";
    out[0] = 0;
    if (httpd_query_key_value(body, name, raw, sizeof(raw)) != ESP_OK) return;
    size_t o = 0;
    for (char *p = raw; *p && o + 1 < size; p++) {
        if (*p == '+') out[o++] = ' ';
        else if (*p == '%' && p[1] && p[2]) {
            char hex[3] = {p[1], p[2], 0};
            out[o++] = (char)strtol(hex, NULL, 16);
            p += 2;
        } else out[o++] = *p;
    }
    out[o] = 0;
}

static void hex_id(const card_t *c, char *out) {
    for (int i = 0; i < c->len; i++) sprintf(out + i * 2, "%02X", c->uid[i]);
}

static void build_status(char *out, size_t size) {
    size_t n = snprintf(out, size, "{\"msg\":\"%s\",\"cards\":[", message);
    for (int i = 0; i < card_count && n < size - 100; i++) {
        char id[15] = "", name[41];
        size_t o = 0;
        hex_id(&cards[i], id);
        for (const char *p = cards[i].name; *p; p++) {
            if (*p == '"' || *p == '\\') name[o++] = '\\';
            if ((unsigned char)*p >= 32) name[o++] = *p;
        }
        name[o] = 0;
        n += snprintf(out + n, size - n, "%s{\"uid\":\"%s\",\"name\":\"%s\"}", i ? "," : "", id, name);
    }
    snprintf(out + n, size - n, "]}");
}

static esp_err_t reply(httpd_req_t *req, const char *status, const char *json) {
    httpd_resp_set_status(req, status);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Access-Control-Allow-Origin", "*");
    return httpd_resp_sendstr(req, json);
}

static void set_mode(door_mode_t m, const char *text) {
    mode = m;
    message = text;
    mode_until = now_ms() + 20000;
}

static esp_err_t api(httpd_req_t *req) {
    static char body[400], json[4096];
    size_t have = 0;
    if (req->content_len >= sizeof(body)) return reply(req, "400 Bad Request", "{\"msg\":\"Too long\"}");
    while (have < req->content_len) {
        int got = httpd_req_recv(req, body + have, req->content_len - have);
        if (got <= 0) return ESP_FAIL;
        have += got;
    }
    body[have] = 0;
    char pin[65];
    field(body, "pin", pin, sizeof(pin));
    if (strcmp(pin, CONFIG_CARDKEYS_ADMIN_PIN) != 0) return reply(req, "403 Forbidden", "{\"msg\":\"Wrong admin password\"}");

    xSemaphoreTake(lock, portMAX_DELAY);
    strcpy(json, "{\"msg\":\"ok\"}");
    if (!strcmp(req->uri, "/status")) build_status(json, sizeof(json));
    else if (!strcmp(req->uri, "/enroll")) {
        field(body, "name", pending_name, sizeof(pending_name));
        set_mode(ENROLL, "Tap a blank card now...");
    } else if (!strcmp(req->uri, "/wipe")) set_mode(WIPE, "Tap the card to wipe...");
    else if (!strcmp(req->uri, "/remove")) {
        char want[15], id[15];
        field(body, "uid", want, sizeof(want));
        for (int i = 0; i < card_count; i++) {
            memset(id, 0, sizeof(id));
            hex_id(&cards[i], id);
            if (!strcmp(id, want)) { remove_card(i); message = "Card removed."; break; }
        }
    } else if (!strcmp(req->uri, "/unlock")) {
        relay_until = now_ms() + 3000;
        message = "Unlocked.";
    }
    esp_err_t err = reply(req, "200 OK", json);
    xSemaphoreGive(lock);
    return err;
}

extern const char page_start[] asm("_binary_index_html_start");

static esp_err_t page(httpd_req_t *req) {
    httpd_resp_set_type(req, "text/html");
    return httpd_resp_sendstr(req, page_start);
}

static void start_web(void) {
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_ap();
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    wifi_config_t ap = {.ap = {.ssid = "CardKeys", .password = CONFIG_CARDKEYS_WIFI_PASS,
                               .max_connection = 4, .authmode = WIFI_AUTH_WPA2_PSK}};
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap));
    ESP_ERROR_CHECK(esp_wifi_start());

    httpd_handle_t server = NULL;
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.stack_size = 6144;
    ESP_ERROR_CHECK(httpd_start(&server, &cfg));
    httpd_uri_t root = {.uri = "/", .method = HTTP_GET, .handler = page};
    httpd_register_uri_handler(server, &root);
    static const char *paths[] = {"/status", "/enroll", "/wipe", "/remove", "/unlock"};
    for (int i = 0; i < 5; i++) {
        httpd_uri_t u = {.uri = paths[i], .method = HTTP_POST, .handler = api};
        httpd_register_uri_handler(server, &u);
    }
}

void app_main(void) {
    gpio_reset_pin(PIN_RELAY);
    gpio_set_direction(PIN_RELAY, GPIO_MODE_OUTPUT);
    gpio_set_level(PIN_RELAY, 0);
    gpio_reset_pin(PIN_LED);
    gpio_set_direction(PIN_LED, GPIO_MODE_OUTPUT);

    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
    ESP_ERROR_CHECK(nvs_open("cardkeys", NVS_READWRITE, &store));
    lock = xSemaphoreCreateMutex();

    int32_t count = 0;
    size_t size = sizeof(cards);
    if (nvs_get_i32(store, "count", &count) == ESP_OK && count > 0 && count <= MAX_CARDS
        && nvs_get_blob(store, "cards", cards, &size) == ESP_OK) card_count = count;

    start_web();   // Wi-Fi first, so the random numbers are truly random
    size = sizeof(master);
    if (nvs_get_blob(store, "master", master, &size) != ESP_OK) {
        esp_fill_random(master, sizeof(master));
        ESP_ERROR_CHECK(nvs_set_blob(store, "master", master, sizeof(master)));
        ESP_ERROR_CHECK(nvs_commit(store));
    }
    if (!pn_init()) message = "PN532 not found. Check wiring and switches, then restart.";

    uint8_t last[7] = {0};
    int64_t seen = 0;
    while (true) {
        xSemaphoreTake(lock, portMAX_DELAY);
        if (mode != DOOR && now_ms() > mode_until) { mode = DOOR; message = "Timed out."; }
        uint8_t uid[7] = {0}, len = 0;
        if (select_card(uid, &len)) {
            bool still_there = memcmp(uid, last, 7) == 0 && now_ms() - seen < 1500 && mode == DOOR;
            memcpy(last, uid, 7);
            if (!still_there) {   // act once per tap
                if (mode == ENROLL) enroll(uid, len);
                else if (mode == WIPE) wipe_card(uid, len);
                else check_door(uid, len);
                mode = DOOR;
            }
            seen = now_ms();
        }
        bool open = now_ms() < relay_until;
        gpio_set_level(PIN_RELAY, open);
        gpio_set_level(PIN_LED, open);
        xSemaphoreGive(lock);
        vTaskDelay(pdMS_TO_TICKS(60));
    }
}
