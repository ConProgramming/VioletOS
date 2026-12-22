#include "cell_netif.h"
#ifdef VIOLET_NATIVE_VPN
#include "vpn_netif.h"
#endif
#include "lwip/dns.h"
#include "lwip/ip.h"
#include "lwip/ip4.h"
#include "lwip/pbuf.h"
#include "lwip/sys.h"
#include "lwip/timeouts.h"
#if LWIP_IPV6
#include "lwip/ip6.h"
#include "lwip/ip6_addr.h"
#include "lwip/nd6.h"
#endif
#include <string.h>

enum {
  ROUTE_NONE = 0,
  ROUTE_WIFI = 1,
  ROUTE_CELL = 2,
};

enum {
  PROBE_IDLE = 0,
  PROBE_INFLIGHT = 1,
  PROBE_DONE = 2,
  PROBE_FAILED = 3,
};

#define CELL_MAX_PKT 1600u
#define CELL_FAILOVER_OBS_MAX 4
#define SHARED_FLOW_SLOTS 16
#define CELL_RX_POLL_BATCH 64u

struct shared_flow {
  uint8_t used;
  uint8_t proto;
  uint16_t local_port;
  uint16_t remote_port;
  uint8_t dst_v4[4];
};

static struct netif cell_iface;
static struct cell_bearer_cfg cur_cfg;
static struct clat464_cfg clat_cfg;
static int cell_attached;
static int active_route = ROUTE_NONE;
static unsigned route_generation = 1;
static uint8_t probe_state = PROBE_IDLE;
static unsigned probe_started_ms;
static unsigned probe_gen = 1;
static ip_addr_t saved_wifi_dns[DNS_MAX_SERVERS];
static int saved_wifi_dns_valid;

static cell_l3_tx_fn io_tx;
static cell_l3_rx_pop_fn io_rx_pop;
static cell_l3_ready_fn io_ready;
static cell_failover_cb failover_obs[CELL_FAILOVER_OBS_MAX];

static uint8_t scratch_tx[CELL_MAX_PKT];
static uint8_t scratch_rx[CELL_MAX_PKT];
static uint8_t scratch_pop[CELL_MAX_PKT];
static uint8_t scratch_xlat[CELL_MAX_PKT];
static struct shared_flow shared_flows[SHARED_FLOW_SLOTS];
static uint8_t shared_flow_cursor;
static unsigned rx_frames_taken;
static unsigned tx_frames_sent;

static uint16_t rd16_u8(const uint8_t *p) {
  return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint16_t clamp_mtu(uint16_t mtu, int has_v6) {
  if (mtu == 0) return 1420;
  if (mtu > CELL_MAX_PKT) mtu = CELL_MAX_PKT;
  if (has_v6 && mtu < 1280) mtu = 1280;
  if (!has_v6 && mtu < 576) mtu = 576;
  return mtu;
}

static void ip4_from_host_u32(ip4_addr_t *dst, uint32_t host) {
  IP4_ADDR(dst, (host >> 24) & 0xffu, (host >> 16) & 0xffu,
           (host >> 8) & 0xffu, host & 0xffu);
}

static void notify_failover(void) {
  route_generation++;
  for (int i = 0; i < CELL_FAILOVER_OBS_MAX; i++) {
    if (failover_obs[i]) failover_obs[i]();
  }
}

void cell_netif_register_failover_cb(cell_failover_cb cb) {
  if (!cb) return;
  for (int i = 0; i < CELL_FAILOVER_OBS_MAX; i++) {
    if (failover_obs[i] == cb) return;
    if (!failover_obs[i]) {
      failover_obs[i] = cb;
      return;
    }
  }
}

void cell_netif_set_io(cell_l3_tx_fn tx_fn,
                       cell_l3_rx_pop_fn rx_pop_fn,
                       cell_l3_ready_fn ready_fn) {
  io_tx = tx_fn;
  io_rx_pop = rx_pop_fn;
  io_ready = ready_fn;
}

static int io_is_ready(void) {
  return io_tx != NULL && (io_ready == NULL || io_ready() != 0);
}

static void record_shared_flow(const uint8_t *v4, uint16_t len) {
  if (len < 20) return;
  uint16_t ihl = (uint16_t)((v4[0] & 0x0fu) * 4u);
  if (ihl < 20 || len < ihl) return;
  uint8_t proto = v4[9];
  const uint8_t *l4 = v4 + ihl;
  uint16_t l4_len = (uint16_t)(len - ihl);
  uint16_t sp = 0, dp = 0;
  if ((proto == 6 || proto == 17) && l4_len >= 4) {
    sp = rd16_u8(l4);
    dp = rd16_u8(l4 + 2);
  } else if (proto == 1 && l4_len >= 6) {
    sp = rd16_u8(l4 + 4);
    dp = 0;
  } else {
    return;
  }
  for (int i = 0; i < SHARED_FLOW_SLOTS; i++) {
    if (shared_flows[i].used && shared_flows[i].proto == proto &&
        shared_flows[i].local_port == sp && shared_flows[i].remote_port == dp &&
        memcmp(shared_flows[i].dst_v4, v4 + 16, 4) == 0) {
      return;
    }
  }
  struct shared_flow *slot = &shared_flows[shared_flow_cursor % SHARED_FLOW_SLOTS];
  shared_flow_cursor++;
  slot->used = 1;
  slot->proto = proto;
  slot->local_port = sp;
  slot->remote_port = dp;
  memcpy(slot->dst_v4, v4 + 16, 4);
}

static int matches_shared_flow(const struct clat464_cfg *cfg,
                               const uint8_t *v6,
                               uint16_t v6_len) {
  if (v6_len < 48) return 0;
  uint8_t src4[4];
  if (!clat464_v6_to_v4(cfg, v6 + 8, src4)) return 0;
  uint8_t nh = v6[6];
  uint16_t off = 40;
  if (nh == 44) {
    if (v6_len < 56) return 0;
    nh = v6[40];
    off = 48;
  }
  uint16_t rem = (uint16_t)(v6_len - off);
  const uint8_t *l4 = v6 + off;
  if ((nh == 6 || nh == 17) && rem >= 4) {
    uint16_t rp = rd16_u8(l4);
    uint16_t lp = rd16_u8(l4 + 2);
    for (int i = 0; i < SHARED_FLOW_SLOTS; i++) {
      if (shared_flows[i].used && shared_flows[i].proto == nh &&
          shared_flows[i].local_port == lp && shared_flows[i].remote_port == rp &&
          memcmp(shared_flows[i].dst_v4, src4, 4) == 0) {
        return 1;
      }
    }
    return 0;
  }
  if (nh == 58 && rem >= 8) {
    if (l4[0] == 129) {
      uint16_t id = rd16_u8(l4 + 4);
      for (int i = 0; i < SHARED_FLOW_SLOTS; i++) {
        if (shared_flows[i].used && shared_flows[i].proto == 1 &&
            shared_flows[i].local_port == id &&
            memcmp(shared_flows[i].dst_v4, src4, 4) == 0) {
          return 1;
        }
      }
    }
  }
  return 0;
}

static const uint8_t *pbuf_contiguous_or_copy(struct pbuf *p, uint8_t *scratch, uint16_t cap, uint16_t *out_len) {
  if (!p || p->tot_len == 0 || p->tot_len > cap)
    return NULL;
  if (p->next == NULL && p->len == p->tot_len && p->payload != NULL) {
    *out_len = p->tot_len;
    return (const uint8_t *)p->payload;
  }
  u16_t len = pbuf_copy_partial(p, scratch, p->tot_len, 0);
  if (len != p->tot_len)
    return NULL;
  *out_len = len;
  return scratch;
}

static err_t cell_ip4_output(struct netif *n, struct pbuf *p, const ip4_addr_t *ipaddr) {
  (void)ipaddr;
#ifdef VIOLET_NATIVE_VPN
  if (vpn_netif_protected()) return ERR_RTE;
#endif
  if (!cell_attached || !cur_cfg.wds_up || !io_is_ready())
    return ERR_IF;
  if (!p || p->tot_len < 20 || p->tot_len > sizeof(scratch_tx))
    return ERR_BUF;
  uint16_t len = 0;
  const uint8_t *pkt = pbuf_contiguous_or_copy(p, scratch_tx, sizeof(scratch_tx), &len);
  if (!pkt || (pkt[0] >> 4) != 4)
    return ERR_VAL;

#if LWIP_IPV6
  if (!cur_cfg.has_v4 && clat_cfg.active) {
    uint16_t v6_len = 0;
    if (clat464_4to6(&clat_cfg, pkt, len, scratch_xlat, sizeof(scratch_xlat), &v6_len) != 0)
      return ERR_VAL;
    if (clat_cfg.shared_src_v6)
      record_shared_flow(pkt, len);
    if (io_tx(cur_cfg.mux_id ? cur_cfg.mux_id : 1u, scratch_xlat, v6_len) == 0) {
      tx_frames_sent++;
      return ERR_OK;
    }
    return ERR_IF;
  }
#endif
  if (!cur_cfg.has_v4 || !n)
    return ERR_IF;
  if (io_tx(cur_cfg.mux_id ? cur_cfg.mux_id : 1u, pkt, len) == 0) {
    tx_frames_sent++;
    return ERR_OK;
  }
  return ERR_IF;
}

#if LWIP_IPV6
static err_t cell_ip6_output(struct netif *n, struct pbuf *p, const ip6_addr_t *ipaddr) {
  (void)n;
  (void)ipaddr;
#ifdef VIOLET_NATIVE_VPN
  if (vpn_netif_protected()) return ERR_RTE;
#endif
  if (!cell_attached || !cur_cfg.wds_up || !cur_cfg.has_v6 || !io_is_ready())
    return ERR_IF;
  if (!p || p->tot_len < 40 || p->tot_len > sizeof(scratch_tx))
    return ERR_BUF;
  uint16_t len = 0;
  const uint8_t *pkt = pbuf_contiguous_or_copy(p, scratch_tx, sizeof(scratch_tx), &len);
  if (!pkt || (pkt[0] >> 4) != 6)
    return ERR_VAL;
  if (io_tx(cur_cfg.mux_id ? cur_cfg.mux_id : 1u, pkt, len) == 0) {
    tx_frames_sent++;
    return ERR_OK;
  }
  return ERR_IF;
}
#endif

static err_t cell_setup(struct netif *n) {
  n->name[0] = 'c';
  n->name[1] = 'l';
  n->hwaddr_len = 0;
  /* Pure L3 point-to-point QMAP interface: no Ethernet framing, ARP, or broadcast. */
  n->flags = 0;
  n->mtu = clamp_mtu(cur_cfg.mtu, cur_cfg.has_v6);
#if LWIP_IPV6 && LWIP_ND6_ALLOW_RA_UPDATES
  n->mtu6 = n->mtu;
#endif
  n->output = cell_ip4_output;
#if LWIP_IPV6
  n->output_ip6 = cell_ip6_output;
#endif
  n->linkoutput = NULL;
  return ERR_OK;
}

static void activate_clat_prefix(const uint8_t prefix[16], uint8_t prefix_len) {
  if (!cell_attached || !cur_cfg.has_v6 || cur_cfg.has_v4)
    return;
  memset(&clat_cfg, 0, sizeof(clat_cfg));
  clat_cfg.active = 1;
  clat_cfg.prefix_len = prefix_len;
  memcpy(clat_cfg.nat64_prefix, prefix, 16);
  clat_cfg.src_v4_be = CLAT464_LOCAL_IP4_BE(192, 0, 0, 4);
  uint16_t m6 = clamp_mtu(cur_cfg.mtu, 1);
  clat_cfg.mtu = m6;

  uint8_t v4_bytes[4] = {192, 0, 0, 4};
  if (cur_cfg.v6_prefix_len == 0 || cur_cfg.v6_prefix_len <= 64) {
    clat_cfg.shared_src_v6 = 0;
    clat464_make_src_v6(cur_cfg.v6_addr, prefix, prefix_len, v4_bytes, clat_cfg.src_v6);
  } else {
    clat_cfg.shared_src_v6 = 1;
    memcpy(clat_cfg.src_v6, cur_cfg.v6_addr, 16);
  }

  ip4_addr_t ip, mask, gw;
  ip4_from_host_u32(&ip, 0xc0000004u);   /* 192.0.0.4 */
  ip4_from_host_u32(&mask, 0xfffffffcu); /* 255.255.255.252 */
  ip4_from_host_u32(&gw, 0xc0000001u);   /* 192.0.0.1 */
  netif_set_addr(&cell_iface, &ip, &mask, &gw);
  cell_iface.mtu = (u16_t)(m6 > 1280 ? (m6 - 20u) : 1260u);
#if LWIP_IPV6 && LWIP_ND6_ALLOW_RA_UPDATES
  cell_iface.mtu6 = m6;
#endif
  probe_state = PROBE_DONE;
}

#if LWIP_IPV6
static void on_ipv4only_arpa(const char *name, const ip_addr_t *addr, void *arg) {
  (void)name;
  unsigned gen = (unsigned)(uintptr_t)arg;
  if (gen != probe_gen)
    return;
  if (!addr || !IP_IS_V6(addr)) {
    probe_state = PROBE_FAILED;
    return;
  }
  uint8_t pfx[16];
  uint8_t plen = 0;
  if (clat464_prefix_from_ipv4only_arpa((const uint8_t *)ip_2_ip6(addr)->addr, &plen, pfx)) {
    activate_clat_prefix(pfx, plen);
  } else {
    probe_state = PROBE_FAILED;
  }
}

static void maybe_start_nat64_probe(void) {
  if (!cell_attached || !cur_cfg.wds_up || !cur_cfg.has_v6 || cur_cfg.has_v4)
    return;
  if (cur_cfg.pco_nat64_valid || clat_cfg.active || active_route != ROUTE_CELL)
    return;
  if (probe_state == PROBE_INFLIGHT || probe_state == PROBE_DONE)
    return;
  unsigned now = sys_now();
  if (probe_state == PROBE_FAILED && now - probe_started_ms < 2000u)
    return;
  if (ip_addr_isany_val(*dns_getserver(0)))
    return;

  probe_gen++;
  probe_state = PROBE_INFLIGHT;
  probe_started_ms = now;
  ip_addr_t res;
  err_t rc = dns_gethostbyname_addrtype("ipv4only.arpa", &res, on_ipv4only_arpa,
                                        (void *)(uintptr_t)probe_gen,
                                        LWIP_DNS_ADDRTYPE_IPV6);
  if (rc == ERR_OK) {
    on_ipv4only_arpa("ipv4only.arpa", &res, (void *)(uintptr_t)probe_gen);
  } else if (rc != ERR_INPROGRESS) {
    probe_state = PROBE_FAILED;
  }
}
#endif

static int nonzero16(const uint8_t p[16]) {
  for (int i = 0; i < 16; i++) {
    if (p[i]) return 1;
  }
  return 0;
}

static void apply_cell_dns_servers(void) {
  ip_addr_t d[2];
  ip_addr_set_zero(&d[0]);
  ip_addr_set_zero(&d[1]);
  int n = 0;

#if LWIP_IPV6
  if (cur_cfg.has_v6) {
    if (nonzero16(cur_cfg.v6_dns1)) {
      IP_SET_TYPE_VAL(d[n], IPADDR_TYPE_V6);
      memcpy(ip_2_ip6(&d[n])->addr, cur_cfg.v6_dns1, 16);
      n++;
    }
    if (n < 2 && nonzero16(cur_cfg.v6_dns2)) {
      IP_SET_TYPE_VAL(d[n], IPADDR_TYPE_V6);
      memcpy(ip_2_ip6(&d[n])->addr, cur_cfg.v6_dns2, 16);
      n++;
    }
  }
#endif
  if (n < 2 && cur_cfg.has_v4 && cur_cfg.v4_dns1_host) {
    IP_SET_TYPE_VAL(d[n], IPADDR_TYPE_V4);
    ip4_from_host_u32(ip_2_ip4(&d[n]), cur_cfg.v4_dns1_host);
    n++;
  }
  if (n < 2 && cur_cfg.has_v4 && cur_cfg.v4_dns2_host) {
    IP_SET_TYPE_VAL(d[n], IPADDR_TYPE_V4);
    ip4_from_host_u32(ip_2_ip4(&d[n]), cur_cfg.v4_dns2_host);
    n++;
  }
#if LWIP_IPV6
  if (n == 0 && cur_cfg.has_v6) {
    /* RFC 7050 / DNS64 well-known resolver fallback if bearer omitted RDNSS/PCO DNS. */
    static const uint8_t google_dns64[16] = {
      0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x64
    };
    IP_SET_TYPE_VAL(d[0], IPADDR_TYPE_V6);
    memcpy(ip_2_ip6(&d[0])->addr, google_dns64, 16);
    n = 1;
  }
#endif
  if (n == 0 && cur_cfg.has_v4) {
    IP_SET_TYPE_VAL(d[0], IPADDR_TYPE_V4);
    ip4_from_host_u32(ip_2_ip4(&d[0]), 0x08080808u);
  }
  dns_setserver(0, &d[0]);
  dns_setserver(1, &d[1]);
}

static void save_wifi_dns(void) {
  for (u8_t i = 0; i < DNS_MAX_SERVERS; i++) {
    const ip_addr_t *s = dns_getserver(i);
    saved_wifi_dns[i] = s ? *s : *IP_ADDR_ANY;
  }
  saved_wifi_dns_valid = !ip_addr_isany_val(saved_wifi_dns[0]);
}

static void restore_wifi_dns(void) {
  if (!saved_wifi_dns_valid)
    return;
  for (u8_t i = 0; i < DNS_MAX_SERVERS; i++) {
    dns_setserver(i, &saved_wifi_dns[i]);
  }
}

static void normalize_cfg(const struct cell_bearer_cfg *src, struct cell_bearer_cfg *dst) {
  memset(dst, 0, sizeof(*dst));
  if (!src) return;
  dst->wds_up = src->wds_up;
  dst->mux_id = src->mux_id ? src->mux_id : 1u;
  dst->has_v4 = src->has_v4 ? 1u : 0u;
  dst->has_v6 = src->has_v6 ? 1u : 0u;
  dst->v6_prefix_len = src->v6_prefix_len ? src->v6_prefix_len : 64u;
  dst->pco_nat64_valid = src->pco_nat64_valid ? 1u : 0u;
  dst->pco_nat64_prefix_len = src->pco_nat64_prefix_len ? src->pco_nat64_prefix_len : 96u;
  dst->mtu = clamp_mtu(src->mtu, dst->has_v6);
  dst->v4_addr_host = src->v4_addr_host;
  dst->v4_mask_host = src->v4_mask_host;
  dst->v4_gw_host = src->v4_gw_host;
  dst->v4_dns1_host = src->v4_dns1_host;
  dst->v4_dns2_host = src->v4_dns2_host;
  memcpy(dst->v6_addr, src->v6_addr, 16);
  memcpy(dst->v6_gw, src->v6_gw, 16);
  memcpy(dst->v6_dns1, src->v6_dns1, 16);
  memcpy(dst->v6_dns2, src->v6_dns2, 16);
  memcpy(dst->pco_nat64_prefix, src->pco_nat64_prefix, 16);
}

void cell_netif_close(void) {
  if (cell_attached) {
    if (netif_default == &cell_iface)
      netif_set_default(NULL);
    netif_set_link_down(&cell_iface);
    netif_set_down(&cell_iface);
    netif_remove(&cell_iface);
    cell_attached = 0;
  }
  memset(&cur_cfg, 0, sizeof(cur_cfg));
  memset(&clat_cfg, 0, sizeof(clat_cfg));
  memset(shared_flows, 0, sizeof(shared_flows));
  probe_gen++;
  probe_state = PROBE_IDLE;
  tx_frames_sent = 0;
  if (active_route == ROUTE_CELL) {
    active_route = ROUTE_NONE;
    violet_dns_flush();
    notify_failover();
  }
}

int cell_netif_apply_config(const struct cell_bearer_cfg *cfg) {
  radio_lwip_init();
  struct cell_bearer_cfg norm;
  normalize_cfg(cfg, &norm);

  if (!norm.wds_up || (!norm.has_v4 && !norm.has_v6)) {
    if (!cell_attached) return 0;
    cell_netif_close();
    return 1;
  }
  if (cell_attached && memcmp(&norm, &cur_cfg, sizeof(norm)) == 0)
    return 0;

  int was_cell_default = (active_route == ROUTE_CELL);
  if (cell_attached) {
    if (netif_default == &cell_iface)
      netif_set_default(NULL);
    netif_set_link_down(&cell_iface);
    netif_set_down(&cell_iface);
    netif_remove(&cell_iface);
    cell_attached = 0;
  }

  cur_cfg = norm;
  memset(&clat_cfg, 0, sizeof(clat_cfg));
  memset(shared_flows, 0, sizeof(shared_flows));
  probe_gen++;
  probe_state = PROBE_IDLE;
  memset(&cell_iface, 0, sizeof(cell_iface));

  ip4_addr_t ip4, mask4, gw4;
  ip4_addr_set_zero(&ip4);
  ip4_addr_set_zero(&mask4);
  ip4_addr_set_zero(&gw4);
  if (cur_cfg.has_v4 && cur_cfg.v4_addr_host) {
    ip4_from_host_u32(&ip4, cur_cfg.v4_addr_host);
    ip4_from_host_u32(&mask4, cur_cfg.v4_mask_host ? cur_cfg.v4_mask_host : 0xffffff00u);
    ip4_from_host_u32(&gw4, cur_cfg.v4_gw_host);
  }

  if (!netif_add(&cell_iface, &ip4, &mask4, &gw4, NULL, cell_setup, ip_input)) {
    memset(&cur_cfg, 0, sizeof(cur_cfg));
    return 0;
  }
  cell_attached = 1;

#if LWIP_IPV6
  if (cur_cfg.has_v6) {
    ip6_addr_t a6;
    memcpy(a6.addr, cur_cfg.v6_addr, 16);
    netif_ip6_addr_set(&cell_iface, 0, &a6);
    netif_ip6_addr_set_state(&cell_iface, 0, IP6_ADDR_PREFERRED);
  }
#endif

  netif_set_up(&cell_iface);
  netif_set_link_up(&cell_iface);

#if LWIP_IPV6
  if (cur_cfg.has_v6 && !cur_cfg.has_v4 && cur_cfg.pco_nat64_valid) {
    activate_clat_prefix(cur_cfg.pco_nat64_prefix, cur_cfg.pco_nat64_prefix_len);
  }
#endif

#ifdef VIOLET_NATIVE_VPN
  if (vpn_netif_protected()) return 1;
#endif
  if (was_cell_default) {
    netif_set_default(&cell_iface);
    apply_cell_dns_servers();
    violet_dns_flush();
    notify_failover();
#if LWIP_IPV6
    maybe_start_nat64_probe();
#endif
  }
  return 1;
}

int cell_netif_sync_route(int wifi_online, int wifi_hosting) {
  (void)wifi_hosting;
  radio_lwip_init();
#ifdef VIOLET_NATIVE_VPN
  if (vpn_netif_protected()) return 0;
#endif
  int target = wifi_online ? ROUTE_WIFI : (cell_netif_is_online() ? ROUTE_CELL : ROUTE_NONE);

  if (active_route == ROUTE_WIFI && wifi_online &&
      dns_getserver(0) && !ip_addr_isany_val(*dns_getserver(0))) {
    save_wifi_dns();
  }

  if (target == active_route) {
    if (target == ROUTE_CELL && netif_default != &cell_iface && cell_attached)
      netif_set_default(&cell_iface);
    return 0;
  }

  if (active_route == ROUTE_WIFI)
    save_wifi_dns();

  active_route = target;
  if (target == ROUTE_WIFI) {
    struct netif *wn = station_wifi_netif();
    if (wn) netif_set_default(wn);
    restore_wifi_dns();
  } else if (target == ROUTE_CELL) {
    netif_set_default(&cell_iface);
    apply_cell_dns_servers();
  } else {
    ip_addr_t zero;
    ip_addr_set_zero(&zero);
    netif_set_default(NULL);
    dns_setserver(0, &zero);
    dns_setserver(1, &zero);
  }

  violet_dns_flush();
  notify_failover();
#if LWIP_IPV6
  if (target == ROUTE_CELL)
    maybe_start_nat64_probe();
#endif
  return 1;
}

int cell_netif_rx_l3(uint8_t mux_id, const uint8_t *pkt, uint16_t len) {
#ifdef VIOLET_NATIVE_VPN
  if (vpn_netif_protected()) return -1;
#endif
  if (!cell_attached || !cur_cfg.wds_up || !pkt || len < 20 || len > CELL_MAX_PKT)
    return -1;
  uint8_t expected_mux = cur_cfg.mux_id ? cur_cfg.mux_id : 1u;
  if (mux_id != 0 && mux_id != expected_mux)
    return -1;

  uint8_t ver = (uint8_t)(pkt[0] >> 4);
  const uint8_t *in_pkt = pkt;
  uint16_t in_len = len;
  int deliver_v6 = 0;

  if (ver == 4) {
    if (!cur_cfg.has_v4)
      return -1;
    uint16_t tot = rd16_u8(pkt + 2);
    if (tot < 20 || tot > len)
      return -1;
    in_len = tot;
  } else if (ver == 6) {
#if LWIP_IPV6
    if (!cur_cfg.has_v6 || len < 40)
      return -1;
    uint16_t plen = rd16_u8(pkt + 4);
    if ((uint32_t)40u + plen > len)
      return -1;
    in_len = (uint16_t)(40u + plen);
    deliver_v6 = 1;

    if (clat_cfg.active) {
      int should_xlat = !clat_cfg.shared_src_v6
                        ? (memcmp(pkt + 24, clat_cfg.src_v6, 16) == 0)
                        : matches_shared_flow(&clat_cfg, pkt, in_len);
      if (should_xlat) {
        uint16_t v4_len = 0, ptb_mtu = 0;
        int rc = clat464_6to4(&clat_cfg, pkt, in_len, scratch_rx, sizeof(scratch_rx), &v4_len, &ptb_mtu);
        if (rc > 0) {
          if (ptb_mtu && ptb_mtu < cell_iface.mtu)
            cell_iface.mtu = ptb_mtu;
          in_pkt = scratch_rx;
          in_len = v4_len;
          deliver_v6 = 0;
        } else if (rc < 0) {
          return -1;
        }
      }
    }
#else
    return -1;
#endif
  } else {
    return -1;
  }

  struct pbuf *p = pbuf_alloc(PBUF_RAW, in_len, PBUF_POOL);
  if (!p) return -1;
  if (pbuf_take(p, in_pkt, in_len) != ERR_OK) {
    pbuf_free(p);
    return -1;
  }
#if LWIP_IPV6
  err_t in_err = deliver_v6 ? ip6_input(p, &cell_iface) : ip4_input(p, &cell_iface);
#else
  (void)deliver_v6;
  err_t in_err = ip4_input(p, &cell_iface);
#endif
  if (in_err != ERR_OK) {
    pbuf_free(p);
    return -1;
  }
  rx_frames_taken++;
  return 0;
}

void cell_netif_poll(void) {
  if (!cell_attached) {
    rx_frames_taken = 0;
    tx_frames_sent = 0;
    return;
  }
  if (io_rx_pop) {
    for (unsigned i = 0; i < CELL_RX_POLL_BATCH; i++) {
      uint8_t mux = 0;
      uint16_t len = 0;
      if (io_rx_pop(&mux, scratch_pop, sizeof(scratch_pop), &len) <= 0 || len == 0)
        break;
      (void)cell_netif_rx_l3(mux, scratch_pop, len);
    }
  }
#if LWIP_IPV6
  maybe_start_nat64_probe();
#endif
}

int cell_netif_is_attached(void) { return cell_attached; }
int cell_netif_is_online(void) { return cell_attached && cur_cfg.wds_up != 0; }
int cell_netif_is_default(void) { return cell_attached && netif_default == &cell_iface; }
int cell_netif_clat_active(void) { return cell_attached && clat_cfg.active != 0; }
int cell_netif_clat_pending(void) {
#ifdef VIOLET_NATIVE_VPN
  if (vpn_netif_protected()) return 0;
#endif
  return cell_attached && cur_cfg.wds_up && cur_cfg.has_v6 && !cur_cfg.has_v4 && !clat_cfg.active;
}
u8_t cell_netif_dns_addrtype(void) {
#if LWIP_IPV6
#ifdef VIOLET_NATIVE_VPN
  if (vpn_netif_protected()) return LWIP_DNS_ADDRTYPE_IPV4;
#endif
  if (active_route == ROUTE_CELL && cur_cfg.has_v6)
    return LWIP_DNS_ADDRTYPE_IPV6_IPV4;
  return LWIP_DNS_ADDRTYPE_IPV4;
#else
  return 0;
#endif
}
unsigned cell_netif_route_generation(void) { return route_generation; }
unsigned cell_netif_rx_frames(void) {
  unsigned n = rx_frames_taken;
  rx_frames_taken = 0;
  return n;
}
unsigned cell_netif_tx_frames(void) {
  unsigned n = tx_frames_sent;
  tx_frames_sent = 0;
  return n;
}
uint32_t cell_netif_active_ipv4_host(void) {
  if (!cell_attached || !cur_cfg.wds_up) return 0;
  if (cur_cfg.has_v4) return cur_cfg.v4_addr_host;
  if (clat_cfg.active) return clat_cfg.src_v4_be;
  return 0;
}
void cell_netif_get_clat_cfg(struct clat464_cfg *out) {
  if (out) *out = clat_cfg;
}
struct netif *cell_netif_ptr(void) { return &cell_iface; }

#ifdef VIOLET_NATIVE_VPN
void cell_netif_vpn_changed(void) {
  violet_dns_flush();
  notify_failover();
}
void cell_netif_restore_after_vpn(int wifi_ready) {
  // The VPN preserved the most recently observed Wi-Fi DNS settings.
  // Restore the correct underlay even if its route changed while protected.
  active_route = ROUTE_NONE;
  saved_wifi_dns_valid = 0;
  if (wifi_ready || cell_netif_is_online()) cell_netif_sync_route(wifi_ready, 0);
  else {
    netif_set_default(NULL);
    cell_netif_vpn_changed();
  }
}
#endif
