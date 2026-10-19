/* sv2.cc test shim, Apache-2.0: stands in for the ESP-IDF header of the same name. */
/* Host shim: ESP-IDF logging onto stdio. */
#pragma once
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
typedef enum { ESP_LOG_NONE, ESP_LOG_ERROR, ESP_LOG_WARN, ESP_LOG_INFO, ESP_LOG_DEBUG, ESP_LOG_VERBOSE } esp_log_level_t;
void host_log(char level, const char *tag, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
void host_log_hex(const char *tag, const void *buf, size_t len, esp_log_level_t level);
#define ESP_LOGE(tag, ...) host_log('E', tag, __VA_ARGS__)
#define ESP_LOGW(tag, ...) host_log('W', tag, __VA_ARGS__)
#define ESP_LOGI(tag, ...) host_log('I', tag, __VA_ARGS__)
#define ESP_LOGD(tag, ...) host_log('D', tag, __VA_ARGS__)
#define ESP_LOGV(tag, ...) host_log('V', tag, __VA_ARGS__)
#define ESP_LOG_BUFFER_HEX_LEVEL(tag, buf, len, level) host_log_hex(tag, buf, len, level)
#define ESP_LOG_BUFFER_HEX(tag, buf, len) host_log_hex(tag, buf, len, ESP_LOG_INFO)
