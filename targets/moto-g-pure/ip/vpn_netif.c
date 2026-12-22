#include "vpn_netif.h"
#include "cell_netif.h"
#include "lwip/dns.h"
#include "lwip/ip4.h"
#include "lwip/pbuf.h"
#include "lwip/udp.h"
#include <string.h>

/* All words are aligned little-endian; each seq is released by its producer,
 * and acquired by the other side before reading its payload. IPv4 config
 * words are numeric address values (192.0.2.1 == 0xc0000201). */
enum {
  MAGIC = 0x40, CMD_SEQ = 0x44, CMD_ACK = 0x48, MODE = 0x4c, STATUS = 0x50,
  LOCAL = 0x54, PEER = 0x58, DNS = 0x5c, PORT = 0x60, MTU = 0x64,
  TX_SEQ = 0x68, TX_ACK = 0x6c, TX_KIND = 0x70, TX_LEN = 0x74,
  RX_SEQ = 0x78, RX_ACK = 0x7c, RX_KIND = 0x80, RX_LEN = 0x84,
  CLAIM = 0x88, HEARTBEAT = 0x8c,
  RESOLVE_SEQ = 0x90, RESOLVE_ACK = 0x94, RESOLVE_CLAIM = 0x98,
  RESOLVE_LEN = 0x9c, RESOLVE_IP = 0xa0,
  TX_BUFFER = 0x100, RX_BUFFER = 0x700,
  RESOLVE_NAME = 0xd00, RESOLVE_MAX = 253,
};
_Static_assert(TX_BUFFER + VNP1_CAPACITY <= RX_BUFFER, "VPN mailboxes overlap");
_Static_assert(RX_BUFFER + VNP1_CAPACITY <= RESOLVE_NAME, "VPN mailboxes overlap resolver");
_Static_assert(RESOLVE_NAME + RESOLVE_MAX <= 0x1000, "VPN mailbox exceeds NET2 header page");

static uint8_t *shared;
static struct netif tunnel;
static struct udp_pcb *outer;
static ip_addr_t peer_addr;
static uint32_t local_ip, peer_ip, dns_ip, underlay_ip;
static uint16_t peer_port, outer_port, tunnel_mtu;
static int protected, configured, attached, status;
static int dns_saved;
static ip_addr_t saved_dns[DNS_MAX_SERVERS];
static uint8_t packet[VNP1_CAPACITY], rx_packet[VNP1_CAPACITY];
static uint32_t enforced_dns, claim_generation, heartbeat;
static unsigned heartbeat_ms;
static unsigned lookup_seq, lookup_claim;
extern unsigned radio_monotonic_ms(void);
extern int station_net_has_address(void);

static unsigned load_at(const uint8_t *page, unsigned offset) {
  return __atomic_load_n((const unsigned *)(page + offset), __ATOMIC_ACQUIRE);
}
static unsigned load(unsigned offset) { return load_at(shared, offset); }
static void publish(unsigned offset, unsigned value) {
  __atomic_store_n((unsigned *)(shared + offset), value, __ATOMIC_RELEASE);
}
static void set_status(unsigned value) {
  status = value;
  publish(STATUS, value);
}

/* The NET2 area is mapped before Radio starts. Gate physical traffic even
 * before the first poll has rebound the shared control page after a restart.
 * A pending start or lock immediately closes direct egress; a stop only
 * reopens it after Radio has acted and published OFF. */
int vpn_netif_protected(void) {
  const uint8_t *page = shared;
#ifndef VIOLET_VPN_HOST_TEST
  if (!page) page = (const uint8_t *)0x0b000000u;
#endif
  if (protected) return 1;
  if (!page) return 0;
  if (load_at(page, STATUS) != VNP1_STATUS_OFF) return 1;
  const unsigned mode = load_at(page, MODE);
  // The bridge writes mode before releasing its command sequence. A start or
  // lock must close egress even in that interval, or if the bridge dies there.
  if (mode == VNP1_MODE_START || mode == VNP1_MODE_LOCK) return 1;
  return load_at(page, CMD_SEQ) != load_at(page, CMD_ACK) && mode != VNP1_MODE_STOP;
}
int vpn_netif_active(void) { return status == VNP1_STATUS_ACTIVE; }

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t rd32(const uint8_t *p) {
  return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static void set_ip(ip_addr_t *out, uint32_t ip) {
  IP_ADDR4(out, ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
}
static uint32_t host_ip(const ip_addr_t *ip) { return lwip_ntohl(ip4_addr_get_u32(ip_2_ip4(ip))); }
static int unicast(uint32_t ip) {
  unsigned first = ip >> 24;
  return first != 0 && first != 127 && first < 224 && (ip & 0xfffe0000u) != 0xc6120000u;
}

/* The app-facing resolver returns per-process stand-ins. The trusted VPN
 * service needs the real A record for its dedicated outer PCB. Resolve at
 * most one explicitly requested name while ordinary Wi-Fi is still enabled;
 * never add an underlay DNS exception to the physical egress gate. */
static int lookup_allowed(unsigned seq, unsigned claim) {
  return seq == load(RESOLVE_SEQ) && claim && claim == load(RESOLVE_CLAIM) &&
      claim == load(CLAIM) && !vpn_netif_protected() &&
      load(CMD_SEQ) == load(CMD_ACK) && station_net_has_address() &&
      station_wifi_netif() && netif_default == station_wifi_netif();
}

static void lookup_done(const char *name, const ip_addr_t *addr, void *arg) {
  (void)name;
  unsigned seq = (unsigned)(uintptr_t)arg;
  if (seq != lookup_seq || seq != load(RESOLVE_SEQ)) return;
  uint32_t ip = 0;
  if (lookup_allowed(seq, lookup_claim) && addr && IP_IS_V4(addr)) {
    uint32_t candidate = host_ip(addr);
    if (unicast(candidate)) ip = candidate;
  }
  publish(RESOLVE_IP, ip);
  publish(RESOLVE_ACK, seq);
  lookup_seq = 0;
}

static void poll_lookup(int wifi_ready) {
  unsigned seq = load(RESOLVE_SEQ);
  if (seq == load(RESOLVE_ACK)) return;
  unsigned claim = load(RESOLVE_CLAIM), len = load(RESOLVE_LEN);
  if (!wifi_ready || !lookup_allowed(seq, claim) || !len || len > RESOLVE_MAX) {
    lookup_seq = 0;
    publish(RESOLVE_IP, 0);
    publish(RESOLVE_ACK, seq);
    return;
  }
  if (lookup_seq == seq && lookup_claim == claim) return;
  char name[RESOLVE_MAX + 1];
  memcpy(name, shared + RESOLVE_NAME, len);
  name[len] = 0;
  /* The privileged bridge checks the hostname grammar. Reject a raced or
   * malformed name again here before passing it to lwIP. */
  for (unsigned i = 0; i < len; i++) {
    unsigned c = (unsigned char)name[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
          (c >= '0' && c <= '9') || c == '-' || c == '.')) {
      publish(RESOLVE_IP, 0);
      publish(RESOLVE_ACK, seq);
      return;
    }
  }
  if (!lookup_allowed(seq, claim)) return;
  lookup_seq = seq;
  lookup_claim = claim;
  ip_addr_t address;
  err_t rc = dns_gethostbyname_addrtype(name, &address, lookup_done,
      (void *)(uintptr_t)seq, LWIP_DNS_ADDRTYPE_IPV4);
  if (rc == ERR_OK) lookup_done(name, &address, (void *)(uintptr_t)seq);
  else if (rc != ERR_INPROGRESS) lookup_done(name, NULL, (void *)(uintptr_t)seq);
}
static int ipv4_packet(const uint8_t *p, unsigned len) {
  if (len < 20 || (p[0] >> 4) != 4 || (p[0] & 15) < 5) return 0;
  return (p[0] & 15) * 4u <= len && rd16(p + 2) == len;
}
static int wg_packet(const uint8_t *p, unsigned len) {
  if (len < 4 || p[1] || p[2] || p[3]) return 0;
  switch (p[0]) {
    case 1: return len == 148;
    case 2: return len == 92;
    case 3: return len == 64;
    case 4: return len >= 32 && len <= (unsigned)tunnel_mtu + 48u;
    default: return 0;
  }
}

/* A second enforcement point below lwIP routing. While protected, ordinary
 * socket traffic cannot escape Wi-Fi even if a stale PCB points at its old
 * interface, a DHCP renew changes routing, or a destination matches the LAN.
 * Only ARP, DHCP client traffic and the reserved outer PCB can cross. */
int vpn_netif_allow_wifi_frame(const uint8_t *f, unsigned len, int outgoing) {
  if (!vpn_netif_protected()) return 1;
  if (len < 14) return 0;
  unsigned type = rd16(f + 12);
  if (type == 0x0806) return len >= 42 && rd16(f + 14) == 1 && rd16(f + 16) == 0x0800 &&
    f[18] == 6 && f[19] == 4 && (rd16(f + 20) == 1 || rd16(f + 20) == 2);
  if (type != 0x0800 || len < 14 + 20) return 0;
  const uint8_t *ip = f + 14;
  unsigned iplen = rd16(ip + 2), ihl = (ip[0] & 15) * 4u;
  /* Ethernet padding may exceed the IP total length. Reject fragments,
   * options and every L3 protocol except UDP to known control endpoints. */
  if (iplen > len - 14 || !ipv4_packet(ip, iplen) || ihl != 20 || ip[9] != 17 ||
      (rd16(ip + 6) & 0x3fff) != 0 || iplen < ihl + 8) return 0;
  const uint8_t *udp = ip + ihl;
  unsigned sp = rd16(udp), dp = rd16(udp + 2), ul = rd16(udp + 4);
  if (ul < 8 || ul != iplen - ihl) return 0;
  if (outgoing ? (sp == 68 && dp == 67) : (sp == 67 && dp == 68)) {
    /* A real DHCP message, not an arbitrary datagram sent to a well-known port. */
    return ul >= 248 && udp[8] == (outgoing ? 1 : 2) && rd32(udp + 8 + 236) == 0x63825363u;
  }
  if (!outer || !outer_port || !vpn_netif_active() ||
      load(MODE) != VNP1_MODE_START || load(CMD_SEQ) != load(CMD_ACK)) return 0;
  if (outgoing ? (sp != outer_port || dp != peer_port || rd32(ip + 12) != underlay_ip || rd32(ip + 16) != peer_ip)
               : (sp != peer_port || dp != outer_port || rd32(ip + 12) != peer_ip || rd32(ip + 16) != underlay_ip)) return 0;
  return wg_packet(udp + 8, ul - 8);
}

static int send_mailbox(unsigned kind, const uint8_t *bytes, unsigned len) {
  if (!shared || !len || len > VNP1_CAPACITY || load(MODE) != VNP1_MODE_START || load(CMD_SEQ) != load(CMD_ACK)) return 0;
  unsigned seq = load(TX_SEQ);
  if (seq != load(TX_ACK)) return 0;
  memcpy(shared + TX_BUFFER, bytes, len);
  publish(TX_KIND, kind);
  publish(TX_LEN, len);
  publish(TX_SEQ, seq + 1);
  return 1;
}

static err_t tunnel_output(struct netif *netif, struct pbuf *p, const ip4_addr_t *dest) {
  (void)netif;
  (void)dest;
  if (!vpn_netif_active() || !p || p->tot_len > tunnel_mtu ||
      pbuf_copy_partial(p, packet, p->tot_len, 0) != p->tot_len || !ipv4_packet(packet, p->tot_len) ||
      rd32(packet + 12) != local_ip) return ERR_RTE;
  return send_mailbox(VNP1_PLAINTEXT, packet, p->tot_len) ? ERR_OK : ERR_MEM;
}
#if LWIP_IPV6
static err_t tunnel_output6(struct netif *netif, struct pbuf *p, const ip6_addr_t *dest) {
  (void)netif;
  (void)p;
  (void)dest;
  return ERR_RTE;
}
#endif
static err_t tunnel_setup(struct netif *n) {
  n->name[0] = 'w';
  n->name[1] = 'g';
  n->mtu = tunnel_mtu;
  n->flags = 0;
  n->output = tunnel_output;
#if LWIP_IPV6
  n->output_ip6 = tunnel_output6;
#endif
  return ERR_OK;
}
struct netif *vpn_netif_route(const ip4_addr_t *source, const ip4_addr_t *destination) {
  (void)source;
  (void)destination;
  return vpn_netif_protected() && attached ? &tunnel : NULL;
}

static void outer_receive(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port) {
  (void)arg;
  if (p && vpn_netif_active() && pcb == outer && port == peer_port && ip_addr_cmp(addr, &peer_addr) &&
      p->tot_len <= sizeof(packet) && pbuf_copy_partial(p, packet, p->tot_len, 0) == p->tot_len &&
      wg_packet(packet, p->tot_len)) send_mailbox(VNP1_WIREGUARD, packet, p->tot_len);
  if (p) pbuf_free(p);
}

static void close_interfaces(void) {
  if (outer) {
    udp_remove(outer);
    outer = NULL;
  }
  outer_port = 0;
  underlay_ip = 0;
  if (attached) {
    netif_set_down(&tunnel);
    netif_set_link_down(&tunnel);
    netif_remove(&tunnel);
    attached = 0;
  }
}

static int open_interfaces(void) {
  struct netif *wifi = station_wifi_netif();
  if (!wifi || !netif_is_up(wifi) || !netif_is_link_up(wifi) || ip4_addr_isany_val(*netif_ip4_addr(wifi))) return 0;
  outer = udp_new_ip_type(IPADDR_TYPE_V4);
  if (!outer) return 0;
  if (udp_bind(outer, &wifi->ip_addr, 0) != ERR_OK || udp_connect(outer, &peer_addr, peer_port) != ERR_OK) {
    close_interfaces();
    return 0;
  }
  udp_bind_netif(outer, wifi);
  udp_recv(outer, outer_receive, NULL);
  outer_port = outer->local_port;
  underlay_ip = host_ip(&wifi->ip_addr);
  if (underlay_ip == local_ip) {
    close_interfaces();
    return 0;
  }
  memset(&tunnel, 0, sizeof(tunnel));
  ip_addr_t local;
  ip4_addr_t zero;
  ip4_addr_set_zero(&zero);
  set_ip(&local, local_ip);
  /* /0 makes this the IPv4 full-tunnel route and the route-source hook also
   * overrides any managed underlay route that lwIP happens to examine first. */
  if (!netif_add(&tunnel, ip_2_ip4(&local), &zero, &zero, NULL, tunnel_setup, ip4_input)) {
    close_interfaces();
    return 0;
  }
  attached = 1;
  netif_set_up(&tunnel);
  netif_set_link_up(&tunnel);
  return 1;
}

static void save_dns(void) {
  for (unsigned i = 0; i < DNS_MAX_SERVERS; i++) saved_dns[i] = *dns_getserver((u8_t)i);
  dns_saved = 1;
}
static void override_route(int wifi_ready) {
  ip_addr_t desired;
  set_ip(&desired, enforced_dns);
  /* DHCP is still allowed to renew Wi-Fi; preserve new resolver settings for
   * an explicit stop, then immediately restore the tunnel's resolver. */
  if (wifi_ready && !ip_addr_isany_val(*dns_getserver(0)) && !ip_addr_cmp(&desired, dns_getserver(0))) save_dns();
  enforced_dns = vpn_netif_active() ? dns_ip : 0;
  set_ip(&desired, enforced_dns);
  netif_set_default(vpn_netif_active() ? &tunnel : NULL);
  dns_setserver(0, &desired);
  set_ip(&desired, 0);
  for (unsigned i = 1; i < DNS_MAX_SERVERS; i++) dns_setserver((u8_t)i, &desired);
}

static void handle_command(unsigned seq, int wifi_ready, unsigned online) {
  unsigned mode = load(MODE);
  protected = 1;
  configured = 0;
  close_interfaces();
  /* The bridge cannot read or write packets until CMD_ACK. Reset the two
   * Radio-owned words to their peer-owned counterparts, discarding even a
   * last packet published while a previous command was being superseded. */
  publish(TX_SEQ, load(TX_ACK));
  publish(RX_ACK, load(RX_SEQ));
  if (mode == VNP1_MODE_STOP) {
    protected = 0;
    set_status(VNP1_STATUS_OFF);
    if (dns_saved && wifi_ready) {
      for (unsigned i = 0; i < DNS_MAX_SERVERS; i++) dns_setserver((u8_t)i, &saved_dns[i]);
    }
    dns_saved = 0;
    enforced_dns = 0;
    cell_netif_restore_after_vpn(wifi_ready);
  } else {
    if (!dns_saved && wifi_ready) save_dns();
    set_status(VNP1_STATUS_LOCKED);
    if (mode == VNP1_MODE_START) {
      local_ip = load(LOCAL);
      peer_ip = load(PEER);
      dns_ip = load(DNS);
      unsigned port = load(PORT), mtu = load(MTU);
      if (unicast(local_ip) && unicast(peer_ip) && unicast(dns_ip) &&
          local_ip != peer_ip && port && port <= 65535 && mtu >= 1280 && mtu <= 1420 && load(CLAIM)) {
        peer_port = (uint16_t)port;
        tunnel_mtu = (uint16_t)mtu;
        set_ip(&peer_addr, peer_ip);
        configured = 1;
        claim_generation = load(CLAIM);
        heartbeat = load(HEARTBEAT);
        heartbeat_ms = radio_monotonic_ms();
      } else set_status(VNP1_STATUS_FAILED);
    } else if (mode != VNP1_MODE_LOCK) set_status(VNP1_STATUS_FAILED);
    if (configured && wifi_ready) set_status(open_interfaces() ? VNP1_STATUS_ACTIVE : VNP1_STATUS_FAILED);
    else if (configured && online) set_status(VNP1_STATUS_FAILED);
    override_route(wifi_ready);
    cell_netif_vpn_changed();
  }
  publish(CMD_ACK, seq);
}

static void check_watchdog(void) {
  if (!configured || load(CMD_SEQ) != load(CMD_ACK)) return;
  unsigned now = radio_monotonic_ms(), next = load(HEARTBEAT);
  if (next != heartbeat) {
    heartbeat = next;
    heartbeat_ms = now;
  }
  if (load(MODE) == VNP1_MODE_START && load(CLAIM) == claim_generation && (unsigned)(now - heartbeat_ms) < 10000u) return;
  configured = 0;
  set_status(VNP1_STATUS_REVOKED);
  close_interfaces();
  publish(TX_SEQ, load(TX_ACK));
  publish(RX_ACK, load(RX_SEQ));
  override_route(station_net_has_address());
  cell_netif_vpn_changed();
}

void vpn_netif_pump(void) {
  if (!shared) return;
  check_watchdog();
  if (!vpn_netif_active() || load(MODE) != VNP1_MODE_START || load(CMD_SEQ) != load(CMD_ACK)) return;
  unsigned seq = load(RX_SEQ);
  if (seq == load(RX_ACK)) return;
  unsigned kind = load(RX_KIND), len = load(RX_LEN);
  if (len && len <= VNP1_CAPACITY) {
    /* Copy before acknowledgement: the next producer packet can immediately
     * reuse the mailbox, and lwIP's callbacks can reuse our TX scratch. */
    uint8_t *rx = rx_packet;
    memcpy(rx, shared + RX_BUFFER, len);
    publish(RX_ACK, seq);
    if (kind == VNP1_WIREGUARD && wg_packet(rx, len) && outer) {
      struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)len, PBUF_RAM);
      if (p) {
        if (pbuf_take(p, rx, (u16_t)len) == ERR_OK) {
          struct netif *wifi = station_wifi_netif();
          if (wifi && netif_is_up(wifi) && netif_is_link_up(wifi) && host_ip(&wifi->ip_addr) == underlay_ip)
            udp_sendto_if_src(outer, p, &peer_addr, peer_port, wifi, &wifi->ip_addr);
        }
        pbuf_free(p);
      }
    } else if (kind == VNP1_PLAINTEXT && len <= tunnel_mtu && ipv4_packet(rx, len) && rd32(rx + 16) == local_ip) {
      struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_POOL);
      if (p && (pbuf_take(p, rx, (u16_t)len) != ERR_OK || ip4_input(p, &tunnel) != ERR_OK)) pbuf_free(p);
    }
  } else publish(RX_ACK, seq);
}

void vpn_netif_poll(void *net2_page, unsigned online) {
  if (!shared) {
    shared = net2_page;
    const int restarting_locked = vpn_netif_protected();
    radio_lwip_init();
    if (restarting_locked) {
      protected = 1;
      set_status(VNP1_STATUS_REVOKED);
      cell_netif_vpn_changed();
    }
    publish(MAGIC, VNP1_MAGIC);
  }
  const int wifi_ready = online == 1 && station_net_has_address();
  unsigned seq = load(CMD_SEQ);
  if (seq != load(CMD_ACK)) handle_command(seq, wifi_ready, online);
  poll_lookup(wifi_ready);
  if (!protected && vpn_netif_protected()) {
    protected = 1;
    set_status(VNP1_STATUS_LOCKED);
    cell_netif_vpn_changed();
  }
  if (!protected) return;
  check_watchdog();
  if (configured) {
    struct netif *wifi = station_wifi_netif();
    if (attached && (!wifi_ready || !wifi || host_ip(&wifi->ip_addr) != underlay_ip)) {
      set_status(VNP1_STATUS_LOCKED);
      close_interfaces();
      publish(TX_SEQ, load(TX_ACK));
      publish(RX_ACK, load(RX_SEQ));
      cell_netif_vpn_changed();
    }
    if (wifi_ready && !attached) {
      set_status(open_interfaces() ? VNP1_STATUS_ACTIVE : VNP1_STATUS_FAILED);
      if (attached) cell_netif_vpn_changed();
    } else if (!wifi_ready) set_status(online ? VNP1_STATUS_FAILED : VNP1_STATUS_LOCKED);
  }
  override_route(wifi_ready);
  /* Don't leave a queued stale bridge packet blocking a later restart. */
  if (!vpn_netif_active()) {
    publish(TX_SEQ, load(TX_ACK));
    publish(RX_ACK, load(RX_SEQ));
  }
  else vpn_netif_pump();
}
