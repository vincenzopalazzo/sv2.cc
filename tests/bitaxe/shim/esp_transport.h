/* sv2.cc test shim, Apache-2.0: stands in for the ESP-IDF header of the same name. */
/* Host shim: an esp_transport handle is a connected POSIX socket. */
#pragma once
typedef struct host_transport { int fd; } *esp_transport_handle_t;
int esp_transport_read(esp_transport_handle_t t, char *buf, int len, int timeout_ms);
int esp_transport_write(esp_transport_handle_t t, const char *buf, int len, int timeout_ms);
