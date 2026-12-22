/* Real lwIP 2.2.1, synthetic L3 Wi-Fi and QMAP carriers. No external sockets. */
#include "vpn_netif.h"
#include "cell_netif.h"
#include "lwip/dns.h"
#include "lwip/init.h"
#include "lwip/ip4.h"
#include "lwip/udp.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static _Alignas(4) uint8_t page[4096];
static struct netif wifi;
static int wifi_ready = 1, initialized;
static unsigned now = 1000, seed = 1234567, raw_tx, cell_tx, inner_rx;
static uint8_t wire[1600], inner[1600];
static unsigned wire_len, inner_len;
#define WORD(off) (*(unsigned *)(page + (off)))
enum { MAGIC=0x40, CMD=0x44, ACK=0x48, MODE=0x4c, STATUS=0x50, LOCAL=0x54, PEER=0x58,
       DNS=0x5c, PORT=0x60, MTU=0x64, TX_SEQ=0x68, TX_ACK=0x6c, TX_KIND=0x70, TX_LEN=0x74,
       RX_SEQ=0x78, RX_ACK=0x7c, RX_KIND=0x80, RX_LEN=0x84, CLAIM=0x88, HEARTBEAT=0x8c,
       RESOLVE_SEQ=0x90, RESOLVE_ACK=0x94, RESOLVE_CLAIM=0x98, RESOLVE_LEN=0x9c, RESOLVE_IP=0xa0,
       TX_BUFFER=0x100, RX_BUFFER=0x700, RESOLVE_NAME=0xd00 };

unsigned radio_monotonic_ms(void) { return now; }
u32_t sys_now(void) { return now; }
unsigned radio_ip_random(void) { return seed = seed * 1103515245u + 12345u; }
void radio_lwip_init(void) { if (!initialized) { lwip_init(); initialized=1; } }
struct netif *station_wifi_netif(void) { return &wifi; }
int station_net_has_address(void) { return wifi_ready; }

static unsigned get16(const uint8_t *p) { return p[0] << 8 | p[1]; }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | p[2]<<8 | p[3]; }
static void put16(uint8_t *p, unsigned n) { p[0]=n>>8; p[1]=n; }
static void put32(uint8_t *p, uint32_t n) { p[0]=n>>24; p[1]=n>>16; p[2]=n>>8; p[3]=n; }
static unsigned checksum(const uint8_t *p, unsigned n) {
  unsigned sum=0; for (unsigned i=0; i<n; i+=2) sum+=p[i]<<8 | (i+1<n?p[i+1]:0);
  while (sum>>16) sum=(sum&0xffff)+(sum>>16);
  return ~sum&0xffff;
}
static unsigned ipv4_udp(uint8_t *p, uint32_t src, uint32_t dst, unsigned sp, unsigned dp, const void *data, unsigned n) {
  unsigned len=28+n; memset(p,0,len); p[0]=0x45; p[8]=64; p[9]=17; put16(p+2,len);
  put32(p+12,src); put32(p+16,dst); put16(p+10,checksum(p,20));
  put16(p+20,sp); put16(p+22,dp); put16(p+24,8+n); memcpy(p+28,data,n); return len;
}
static void set_ip(ip_addr_t *ip, uint32_t host) { IP_ADDR4(ip,host>>24,(host>>16)&255,(host>>8)&255,host&255); }
static err_t wifi_output(struct netif *n, struct pbuf *p, const ip4_addr_t *dst) {
  (void)n; (void)dst; uint8_t f[1600]={0}; f[12]=8;
  assert(p->tot_len+14<=sizeof f);
  assert(pbuf_copy_partial(p,f+14,p->tot_len,0)==p->tot_len);
  if (!vpn_netif_allow_wifi_frame(f,14+p->tot_len,1)) return ERR_RTE;
  memcpy(wire,f+14,p->tot_len); wire_len=p->tot_len; raw_tx++; return ERR_OK;
}
static err_t wifi_setup(struct netif *n) {
  n->name[0]='t'; n->name[1]='w'; n->mtu=1500; n->output=wifi_output;
  return ERR_OK;
}
static int qmap_tx(uint8_t mux, const uint8_t *p, uint16_t n) { (void)mux; (void)p; (void)n; cell_tx++; return 0; }
static struct pbuf *payload(const void *data, unsigned n) {
  struct pbuf *p=pbuf_alloc(PBUF_TRANSPORT,n,PBUF_RAM); assert(p); assert(pbuf_take(p,data,n)==ERR_OK); return p;
}
static void udp_in(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port) {
  (void)arg; (void)pcb; (void)addr; (void)port; inner_len=p->tot_len;
  assert(pbuf_copy_partial(p,inner,inner_len,0)==inner_len); inner_rx++; pbuf_free(p);
}
static void rx(unsigned kind,const uint8_t *data,unsigned len) {
  assert(WORD(RX_SEQ)==WORD(RX_ACK)); memcpy(page+RX_BUFFER,data,len); WORD(RX_KIND)=kind; WORD(RX_LEN)=len;
  __atomic_add_fetch(&WORD(RX_SEQ),1,__ATOMIC_RELEASE); vpn_netif_pump(); assert(WORD(RX_ACK)==WORD(RX_SEQ));
}
static void command(unsigned mode,unsigned online) {
  WORD(MODE)=mode; __atomic_add_fetch(&WORD(CMD),1,__ATOMIC_RELEASE);
  vpn_netif_poll(page,online); assert(WORD(CMD)==WORD(ACK));
}
static void consume_tx(unsigned kind) { assert(WORD(TX_SEQ)!=WORD(TX_ACK)); assert(WORD(TX_KIND)==kind); WORD(TX_ACK)=WORD(TX_SEQ); }
static void configure(void) { WORD(LOCAL)=0xc633640a; WORD(PEER)=0xc0000202; WORD(DNS)=0xc6336435; WORD(PORT)=51820; WORD(MTU)=1420; WORD(CLAIM)=1; WORD(HEARTBEAT)=1; }

static void ask_peer(const char *name, unsigned claim) {
  unsigned n=strlen(name); memcpy(page+RESOLVE_NAME,name,n); WORD(RESOLVE_LEN)=n;
  WORD(RESOLVE_CLAIM)=claim; __atomic_add_fetch(&WORD(RESOLVE_SEQ),1,__ATOMIC_RELEASE);
  vpn_netif_poll(page,1);
}

static unsigned dns_answer(uint8_t *reply,uint32_t address) {
  assert(wire_len>=40 && get16(wire+22)==53 && get32(wire+16)==0xc0000235);
  uint8_t dns[512]; unsigned n=wire_len-28; assert(n+16<=sizeof dns);
  memcpy(dns,wire+28,n); put16(dns+2,0x8180); put16(dns+6,1);
  put16(dns+n,0xc00c); put16(dns+n+2,1); put16(dns+n+4,1);
  put32(dns+n+6,60); put16(dns+n+10,4); put32(dns+n+12,address);
  return ipv4_udp(reply,0xc0000235,0xc000020a,53,get16(wire+20),dns,n+16);
}

static void feed_wifi(const uint8_t *bytes,unsigned len) {
  struct pbuf *p=pbuf_alloc(PBUF_RAW,len,PBUF_POOL);
  assert(p && pbuf_take(p,bytes,len)==ERR_OK && ip4_input(p,&wifi)==ERR_OK);
}

static void test_peer_lookup(void) {
  WORD(CLAIM)=1;
  ask_peer("peer.synthetic.invalid",1); assert(WORD(RESOLVE_ACK)!=WORD(RESOLVE_SEQ) && raw_tx==1);
  uint8_t answer[600]; unsigned len=dns_answer(answer,0xc0000202);
  feed_wifi(answer,len); assert(WORD(RESOLVE_ACK)==WORD(RESOLVE_SEQ) && WORD(RESOLVE_IP)==0xc0000202);
  ask_peer("stale.synthetic.invalid",1); unsigned stale=WORD(RESOLVE_SEQ);
  uint8_t stale_answer[600]; unsigned stale_len=dns_answer(stale_answer,0xc0000203);
  WORD(RESOLVE_CLAIM)=0; vpn_netif_poll(page,1);
  assert(WORD(RESOLVE_ACK)==stale && !WORD(RESOLVE_IP));
  WORD(CLAIM)=2; ask_peer("fresh.synthetic.invalid",2); len=dns_answer(answer,0xc0000204);
  feed_wifi(stale_answer,stale_len); assert(WORD(RESOLVE_ACK)!=WORD(RESOLVE_SEQ));
  feed_wifi(answer,len); assert(WORD(RESOLVE_ACK)==WORD(RESOLVE_SEQ) && WORD(RESOLVE_IP)==0xc0000204);
  WORD(RESOLVE_CLAIM)=0;
  raw_tx=0;
  puts("PASS native IPv4 DNS bootstrap while off; canceled and stale replies cannot cross claims");
}

int main(int argc,char **argv) {
  radio_lwip_init(); ip4_addr_t a,m,g; IP4_ADDR(&a,192,0,2,10); IP4_ADDR(&m,255,255,255,0); IP4_ADDR(&g,192,0,2,1);
  assert(netif_add(&wifi,&a,&m,&g,NULL,wifi_setup,ip4_input)); netif_set_up(&wifi); netif_set_link_up(&wifi); netif_set_default(&wifi);
  ip_addr_t dns,peer,dest; set_ip(&dns,0xc0000235); dns_setserver(0,&dns); set_ip(&peer,0xc0000202); set_ip(&dest,0xc0000222);
  if (argc>1 && !strcmp(argv[1],"restart")) {
    configure(); WORD(CMD)=WORD(ACK)=1; WORD(MODE)=1; WORD(STATUS)=2;
    vpn_netif_poll(page,1); assert(WORD(STATUS)==VNP1_STATUS_REVOKED && vpn_netif_protected() && !vpn_netif_active() && !netif_default);
    ask_peer("locked.synthetic.invalid",1); assert(WORD(RESOLVE_ACK)==WORD(RESOLVE_SEQ) && !WORD(RESOLVE_IP) && !raw_tx);
    puts("PASS Radio restart retains kill switch"); return 0;
  }
  vpn_netif_poll(page,1); assert(WORD(MAGIC)==VNP1_MAGIC && WORD(STATUS)==0);
  test_peer_lookup();
  struct udp_pcb *app=udp_new_ip_type(IPADDR_TYPE_V4); assert(app && udp_bind(app,IP4_ADDR_ANY,5555)==ERR_OK); udp_recv(app,udp_in,NULL);
  const char sample[]="private synthetic data"; struct pbuf *p=payload(sample,sizeof sample);
  assert(udp_sendto(app,p,&dest,7777)==ERR_OK && raw_tx==1); pbuf_free(p);
  configure(); unsigned generation=cell_netif_route_generation();
  // A published start protects direct egress even before Radio handles it.
  WORD(MODE)=1;
  p=payload(sample,sizeof sample); assert(udp_sendto_if_src(app,p,&dest,7777,&wifi,&wifi.ip_addr)==ERR_RTE); pbuf_free(p);
  vpn_netif_poll(page,1); assert(vpn_netif_protected() && WORD(STATUS)==1);
  WORD(TX_SEQ)=9; WORD(TX_ACK)=8; WORD(RX_SEQ)=3; WORD(RX_ACK)=2; // stale packets at a command boundary
  __atomic_add_fetch(&WORD(CMD),1,__ATOMIC_RELEASE);
  vpn_netif_poll(page,1); assert(WORD(CMD)==WORD(ACK));
  assert(WORD(TX_SEQ)==WORD(TX_ACK) && WORD(RX_SEQ)==WORD(RX_ACK));
  assert(WORD(STATUS)==2 && vpn_netif_active() && netif_default!=&wifi && netif_default->mtu==1420);
  ask_peer("protected.synthetic.invalid",1);
  assert(WORD(RESOLVE_ACK)==WORD(RESOLVE_SEQ) && !WORD(RESOLVE_IP) && raw_tx==1);
  puts("PASS protected route refuses endpoint lookup without underlay DNS");
  assert(cell_netif_route_generation()!=generation && get32((const uint8_t *)&ip_2_ip4(dns_getserver(0))->addr)==WORD(DNS));
  p=payload(sample,sizeof sample); assert(udp_sendto(app,p,&dest,7777)==ERR_OK); pbuf_free(p);
  unsigned pending_seq=WORD(TX_SEQ);
  p=payload(sample,sizeof sample); assert(udp_sendto(app,p,&dest,7777)==ERR_MEM); pbuf_free(p);
  assert(WORD(TX_SEQ)==pending_seq);
  consume_tx(1); assert(WORD(TX_LEN)==28+sizeof sample && get32(page+TX_BUFFER+12)==WORD(LOCAL) && get32(page+TX_BUFFER+16)==0xc0000222);
  assert(raw_tx==1 && !memcmp(page+TX_BUFFER+28,sample,sizeof sample));
  p=payload(sample,sizeof sample); assert(udp_sendto_if_src(app,p,&dest,7777,&wifi,&wifi.ip_addr)==ERR_RTE); pbuf_free(p); assert(raw_tx==1);
  puts("PASS ordinary UDP routes into plaintext mailbox; stale physical route drops");
  uint8_t msg[1600]={1}; rx(2,msg,148); assert(raw_tx==2 && get32(wire+16)==WORD(PEER) && get16(wire+22)==51820 && wire_len==176);
  unsigned outer_port=get16(wire+20); struct udp_pcb *forgery=udp_new_ip_type(IPADDR_TYPE_V4);
  assert(forgery && udp_bind(forgery,IP4_ADDR_ANY,outer_port)!=ERR_OK); udp_remove(forgery);
  uint8_t f[1600]={0}; f[12]=8;
  msg[0]=2; unsigned len=ipv4_udp(f+14,WORD(PEER),0xc000020a,51820,outer_port,msg,92);
  assert(vpn_netif_allow_wifi_frame(f,len+14,0));
  p=pbuf_alloc(PBUF_RAW,len,PBUF_POOL); assert(p && pbuf_take(p,f+14,len)==ERR_OK && ip4_input(p,&wifi)==ERR_OK);
  consume_tx(2); assert(WORD(TX_LEN)==92 && page[TX_BUFFER]==2);
  put16(f+14+20,51821); assert(!vpn_netif_allow_wifi_frame(f,len+14,0));
  put16(f+14+20,51820); put16(f+14+6,0x2000); assert(!vpn_netif_allow_wifi_frame(f,len+14,0));
  uint8_t link[42]={0}; link[12]=8; link[13]=6; put16(link+14,1); put16(link+16,0x0800); link[18]=6; link[19]=4; put16(link+20,1);
  assert(vpn_netif_allow_wifi_frame(link,sizeof link,1)); link[13]=0xdd; link[12]=0x86; assert(!vpn_netif_allow_wifi_frame(link,sizeof link,1));
  uint8_t dhcp[300]={1}; put32(dhcp+236,0x63825363); uint8_t dhcp_wire[360]={0}; dhcp_wire[12]=8;
  unsigned dhcp_len=ipv4_udp(dhcp_wire+14,0,0xffffffffu,68,67,dhcp,sizeof dhcp);
  assert(vpn_netif_allow_wifi_frame(dhcp_wire,dhcp_len+14,1)); dhcp_wire[14+28+236]=0; assert(!vpn_netif_allow_wifi_frame(dhcp_wire,dhcp_len+14,1));
  puts("PASS raw peer-only UDP PCB, reserved source port, and encrypted ingress mailbox");
  len=ipv4_udp(msg,0xc633640b,WORD(LOCAL),6789,5555,sample,sizeof sample); rx(1,msg,len);
  assert(inner_rx==1 && inner_len==sizeof sample && !memcmp(inner,sample,sizeof sample));
  len=ipv4_udp(msg,0xc633640b,0xc000020a,6789,5555,sample,sizeof sample); rx(1,msg,len); assert(inner_rx==1);
  ip_addr_t resolved; err_t lookup=dns_gethostbyname("violet-vpn-test.invalid",&resolved,NULL,NULL); assert(lookup==ERR_INPROGRESS);
  consume_tx(1); assert(get32(page+TX_BUFFER+16)==WORD(DNS) && get16(page+TX_BUFFER+22)==53 && raw_tx==2);
  puts("PASS decrypted inner UDP injection, local destination validation, and tunnel-only DNS");
  struct cell_bearer_cfg cfg={.wds_up=CELL_WDS_V4|CELL_WDS_V6,.mux_id=1,.has_v4=1,.has_v6=1,.v4_addr_host=0xcb00710a,.v4_mask_host=0xffffff00,.mtu=1500};
  cell_netif_set_io(qmap_tx,NULL,NULL); assert(cell_netif_apply_config(&cfg));
  struct netif *cell=cell_netif_ptr(); len=ipv4_udp(msg,0xcb00710a,0xc0000202,5555,7777,sample,sizeof sample);
  p=payload(msg,len); assert(cell->output(cell,p,ip_2_ip4(&dest))==ERR_RTE); pbuf_free(p);
  assert(cell_netif_rx_l3(1,msg,len)==-1 && !cell_tx);
  #if LWIP_IPV6
  ip6_addr_t v6; ip6_addr_set_zero(&v6); memset(msg,0,40); msg[0]=0x60;
  p=payload(msg,40); assert(cell->output_ip6(cell,p,&v6)==ERR_RTE); pbuf_free(p);
  #endif
  WORD(TX_SEQ)=WORD(TX_ACK)+1; WORD(RX_SEQ)=WORD(RX_ACK)+1;
  wifi_ready=0; vpn_netif_poll(page,1); assert(WORD(STATUS)==3 && vpn_netif_protected() && !netif_default);
  assert(WORD(TX_SEQ)==WORD(TX_ACK) && WORD(RX_SEQ)==WORD(RX_ACK));
  assert(!vpn_netif_allow_wifi_frame(f,len+14,0)); wifi_ready=1; WORD(HEARTBEAT)++; vpn_netif_poll(page,1); assert(WORD(STATUS)==2);
  now+=10001; vpn_netif_poll(page,1); assert(WORD(STATUS)==VNP1_STATUS_REVOKED && !netif_default && vpn_netif_protected());
  WORD(HEARTBEAT)++; vpn_netif_poll(page,1); assert(WORD(STATUS)==VNP1_STATUS_REVOKED); // no silent restart on stale claim
  command(1,1); assert(WORD(STATUS)==2); WORD(CLAIM)++; vpn_netif_poll(page,1); assert(WORD(STATUS)==VNP1_STATUS_REVOKED && vpn_netif_protected());
  WORD(MTU)=1500; command(1,1); assert(WORD(STATUS)==3 && vpn_netif_protected());
  command(2,1); assert(WORD(STATUS)==0 && !vpn_netif_protected() && netif_default==&wifi);
  assert(get32((const uint8_t *)&ip_2_ip4(dns_getserver(0))->addr)==0xc0000235);
  p=payload(sample,sizeof sample); assert(udp_sendto(app,p,&dest,7777)==ERR_OK); pbuf_free(p); assert(raw_tx==3);
  puts("PASS cellular IPv4/IPv6 blocked, Wi-Fi loss locks, heartbeat/claim expiry locks, invalid MTU locks, explicit stop restores route and DNS");
  puts("Moto VNP1 real-lwIP host verification passed"); return 0;
}
