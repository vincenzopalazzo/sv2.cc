/* sv2.cc test shim, Apache-2.0: stands in for the ESP-IDF header of the same name. */
#pragma once
#include <stdbool.h>
static inline bool esp_psram_is_initialized(void) { return true; }
