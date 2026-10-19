/* sv2.cc test shim, Apache-2.0: stands in for the ESP-IDF header of the same name. */
#pragma once
#include <stdint.h>
int64_t esp_timer_get_time(void);
