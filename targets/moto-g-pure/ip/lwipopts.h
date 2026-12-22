#pragma once
#define NO_SYS 1
#ifndef MEM_ALIGNMENT
#define MEM_ALIGNMENT 4
#endif
#if defined(VIOLET_FOGONA_WIDE_SOCKETS) || defined(FOGONA_CELL_IPV6)
#define MEM_SIZE 393216
#else
#define MEM_SIZE 24576
#endif
#define LWIP_SOCKET 0
#define LWIP_NETCONN 0
#define LWIP_STATS 0
#define LWIP_DHCP 1
#define LWIP_DNS 1
#define LWIP_DNS_SECURE 7
#ifdef FOGONA_CELL_IPV6
#define LWIP_IPV6 1
#define LWIP_ICMP6 1
#define LWIP_IPV6_FORWARD 0
#define LWIP_IPV6_FRAG 1
#define LWIP_NETIF_TX_SINGLE_PBUF 1
#define LWIP_IPV6_REASS 1
#define IPV6_FRAG_COPYHEADER 1
#define LWIP_IPV6_AUTOCONFIG 1
#define LWIP_IPV6_SEND_ROUTER_SOLICIT 0
#define LWIP_IPV6_DUP_DETECT_ATTEMPTS 0
#define LWIP_IPV6_MLD 0
#define LWIP_ND6_QUEUEING 0
#define LWIP_IPV6_SCOPES 0
#define LWIP_IPV6_NUM_ADDRESSES 3
#define LWIP_ND6_RDNSS_MAX_DNS_SERVERS 0
#else
#define LWIP_IPV6 0
#define LWIP_NETIF_TX_SINGLE_PBUF 0
#endif
#define LWIP_IPV4 1
#define LWIP_IGMP 0
#define IP_FORWARD 0
#define IP_REASSEMBLY 0
#define IP_FRAG 0
#define LWIP_RAW 0
#define TCP_MSS 1460
// The receive window is a whole slot's receive ring (sockets.c RX): received
// bytes are copied there as they arrive, so the window costs none of Radio's
// RAM, and sockets.c never offers more than the ring has room for. A window
// caps a connection at a window a round trip: 4 segments (5.8 KB) held a
// download to about 2 Mbps at a 25 ms round trip; 16 KiB allows about 5 Mbps
// there, 13 at 10 ms. On the Moto G Pure AArch64 (VIOLET_WIDE_SOCKETS) the ring
// is 64 KiB (lwIP's largest unscaled window); on the Moto G Play 2024
// (VIOLET_FOGONA_WIDE_SOCKETS) it is 256 KiB with RFC 1323 scaling.
#ifdef VIOLET_FOGONA_WIDE_SOCKETS
#define TCP_WND 262144
#elif defined(VIOLET_WIDE_SOCKETS)
#define TCP_WND 65535
#else
#define TCP_WND 16384
#endif
// lwIP's check that a whole window fits PBUF_POOL assumes received segments
// wait there for the application; sockets.c copies each into the slot's ring
// as it arrives, so only out-of-order segments wait in the pool. Those are
// capped per connection (TCP_OOSEQ_MAX_PBUFS) so that one lossy download
// cannot hold every receive buffer.
#define LWIP_DISABLE_TCP_SANITY_CHECKS 1
#if defined(VIOLET_FOGONA_WIDE_SOCKETS) || defined(FOGONA_CELL_IPV6)
#define TCP_OOSEQ_MAX_PBUFS 32
#else
#define TCP_OOSEQ_MAX_PBUFS 6
#endif
// Tell the sender which out-of-order segments arrived (SACK), so a loss on
// Wi-Fi costs one retransmission, not the rest of the window.
#define LWIP_TCP_SACK_OUT 1
// Enable RFC 1323 window scaling on Fogona (256 KiB receive window with shift 3
// advertises 32768 <= 65535, plus sends using peer's scaled window).
#ifdef VIOLET_FOGONA_WIDE_SOCKETS
#define LWIP_WND_SCALE 1
#define TCP_RCV_SCALE 3
#elif defined(FOGONA_CELL_IPV6)
#define LWIP_WND_SCALE 1
#define TCP_RCV_SCALE 0
#else
#define LWIP_WND_SCALE 0
#define TCP_RCV_SCALE 0
#endif
// What one connection may have sent and not yet acknowledged: 8 segments,
// within a lone sender's share of the heap (sockets.c, MEM_SIZE / 2); 128 segments
// on Fogona where MEM_SIZE is 384 KiB.
#if defined(VIOLET_FOGONA_WIDE_SOCKETS) || defined(FOGONA_CELL_IPV6)
#define TCP_SND_BUF (128*TCP_MSS)
#define TCP_SND_QUEUELEN 320
#else
#define TCP_SND_BUF (8*TCP_MSS)
#define TCP_SND_QUEUELEN 24
#endif
// Open apps' sockets (32 slots, sockets.c), Radio's own HTTPS connection, and
// room for connections that are closing; sockets.c lets lwIP take a closing
// one back when a connect finds none free, and the connections parked on
// listening slots until accepted (sockets.c PARKED; tools/test_net_layout.py
// checks these against the slot count).
#define MEMP_NUM_TCP_PCB 48
// Listening slots: an app's listener takes one of its slots, so no more than
// the apps' slots, and no fewer than one each for the busiest two apps.
#define MEMP_NUM_TCP_PCB_LISTEN 8
// lwIP counts connections that have not been accepted (SYN received, or
// parked by sockets.c) against the listener's backlog and drops SYNs past it.
#define TCP_LISTEN_BACKLOG 1
// A listener may take a port its last connections still hold in TIME_WAIT.
#define SO_REUSE 1
// Open apps' UDP sockets (one a slot), DNS (one for each source port it may
// use at once, DNS_MAX_SOURCE_PORTS) and DHCP, and one to spare.
#ifdef VIOLET_NATIVE_VPN
#define MEMP_NUM_UDP_PCB 39
#define LWIP_HOOK_FILENAME "vpn_netif.h"
#define LWIP_HOOK_IP4_ROUTE_SRC(src, dest) vpn_netif_route((src), (dest))
#else
#define MEMP_NUM_UDP_PCB 38
#endif
// Segments queued to send: at least one for every slot that is sending.
#if defined(VIOLET_FOGONA_WIDE_SOCKETS) || defined(FOGONA_CELL_IPV6)
#define MEMP_NUM_TCP_SEG 320
#else
#define MEMP_NUM_TCP_SEG 64
#endif
// Names lwIP may be asking for at once. A question cannot be cancelled, so
// sockets.c counts them by app (3 each, 36 for all twelve apps, 3 for the Open
// Runtime's own sockets); the last 4 are Radio's own. About 280 bytes each.
#define DNS_TABLE_SIZE 44
// Source ports those questions are spread over (each is a UDP PCB).
#define DNS_MAX_SOURCE_PORTS 4
// Every received frame, until lwIP has handled it (copied into a slot's
// ring, or queued out of order).
#if defined(VIOLET_FOGONA_WIDE_SOCKETS) || defined(FOGONA_CELL_IPV6)
#define PBUF_POOL_SIZE 96
#else
#define PBUF_POOL_SIZE 16
#endif
// The local ports lwIP picks for connections and unbound UDP sockets: the
// lower half of IANA's dynamic range. The Open Runtime picks ports for apps'
// port 0 binds and loopback from the upper half (loopback.rs EPHEMERAL), so a
// port it gives a listener is never one lwIP already handed out.
#define TCP_LOCAL_PORT_RANGE_START 0xc000
#define TCP_LOCAL_PORT_RANGE_END 0xdfff
#define TCP_ENSURE_LOCAL_PORT_RANGE(port) ((u16_t)(((port) & 0x1fff) + 0xc000))
#define UDP_LOCAL_PORT_RANGE_START 0xc000
#define UDP_LOCAL_PORT_RANGE_END 0xdfff
#define UDP_ENSURE_LOCAL_PORT_RANGE(port) ((u16_t)(((port) & 0x1fff) + 0xc000))
#define LWIP_NETIF_HOSTNAME 0
#define LWIP_NETIF_STATUS_CALLBACK 0
#define LWIP_TIMEVAL_PRIVATE 0
#define SYS_LIGHTWEIGHT_PROT 0

#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS 1
