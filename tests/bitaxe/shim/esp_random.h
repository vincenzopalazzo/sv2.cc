/* sv2.cc test shim, Apache-2.0: stands in for the ESP-IDF header of the same name. */
#pragma once
#include <stddef.h>
#include <stdint.h>
void esp_fill_random(void *buf, size_t len);
uint32_t esp_random(void);
