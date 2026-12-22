#pragma once
#include <stdint.h>
#include "lwip/netif.h"

/* VNP1 control and packet mailboxes occupy the previously unused NET2 page 0. */
#define VNP1_MAGIC 0x31504e56u
#define VNP1_CAPACITY 1536u
#define VNP1_MODE_START 1u
#define VNP1_MODE_STOP 2u
#define VNP1_MODE_LOCK 3u
#define VNP1_STATUS_OFF 0u
#define VNP1_STATUS_LOCKED 1u
#define VNP1_STATUS_ACTIVE 2u
#define VNP1_STATUS_FAILED 3u
#define VNP1_STATUS_REVOKED 4u  /* restart or expired/different claim, unlike carrier loss */
#define VNP1_PLAINTEXT 1u
#define VNP1_WIREGUARD 2u

void vpn_netif_poll(void *net2_page, unsigned online);
void vpn_netif_pump(void);
int vpn_netif_protected(void);
int vpn_netif_active(void);
struct netif *vpn_netif_route(const ip4_addr_t *source, const ip4_addr_t *destination);
int vpn_netif_allow_wifi_frame(const uint8_t *frame, unsigned len, int outgoing);
/* The cellular route/DNS arbiter resets ordinary socket generations on changes. */
void cell_netif_vpn_changed(void);
void cell_netif_restore_after_vpn(int wifi_ready);
