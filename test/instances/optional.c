/* Keep two stacks with the same DHCP client ports alive on one thread. */
#include "test.h"
#include "lwip/instance.h"
#include "lwip/autoip.h"
#include "lwip/dhcp.h"
#include "lwip/dhcp6.h"
#include "lwip/dns.h"
#include "lwip/etharp.h"
#include "lwip/ethip6.h"
#include "lwip/nd6.h"
#include "lwip/prot/dhcp6.h"
#include "lwip/prot/iana.h"
#include "lwip/prot/ip6.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
#include "netif/bridgeif.h"
#include "netif/lowpan6.h"
#include "netif/ppp/ppp_opts.h"
#include "netif/zepif.h"

static err_t
discard(struct netif *netif, struct pbuf *p)
{
  LWIP_UNUSED_ARG(netif);
  LWIP_UNUSED_ARG(p);
  return ERR_OK;
}

static err_t
ethernet_init(struct netif *netif)
{
  netif->name[0] = 'e';
  netif->name[1] = 'n';
  netif->hwaddr_len = ETH_HWADDR_LEN;
  netif->hwaddr[0] = 2;
  netif->mtu = 1500;
  netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET | NETIF_FLAG_IGMP;
  netif->output = etharp_output;
  netif->output_ip6 = ethip6_output;
  netif->linkoutput = discard;
  return ERR_OK;
}

static void
start_clients(struct netif *netif)
{
  struct udp_pcb *pcb;
  unsigned v4 = 0, v6 = 0;
  /* Restart DHCP with another ACD client already on this interface. */
  CHECK(autoip_start(netif) == ERR_OK);
  CHECK(dhcp_start(netif) == ERR_OK);
  CHECK(dhcp_start(netif) == ERR_OK);
  CHECK(dhcp6_enable_stateless(netif) == ERR_OK);
  for (pcb = udp_pcbs; pcb != NULL; pcb = pcb->next) {
    v4 += pcb->local_port == LWIP_IANA_PORT_DHCP_CLIENT;
    v6 += pcb->local_port == DHCP6_CLIENT_PORT;
  }
  CHECK(v4 == 1 && v6 == 1);
}

static void
check_detached(struct netif *netif)
{
  CHECK(netif_dhcp_data(netif) == NULL);
  CHECK(netif_dhcp6_data(netif) == NULL);
  CHECK(netif_autoip_data(netif) == NULL);
  CHECK(netif->acd_list == NULL);
}

static void
set_header(struct ip6_hdr *header, const ip6_addr_t *src, const ip6_addr_t *dest, u16_t bytes)
{
  IP6H_VTCFL_SET(header, 6, 0, 0);
  IP6H_PLEN_SET(header, bytes);
  IP6H_NEXTH_SET(header, IP6_NEXTH_NONE);
  IP6H_HOPLIM_SET(header, 1);
  ip6_addr_copy_to_packed(header->src, *src);
  ip6_addr_copy_to_packed(header->dest, *dest);
}

#if !MEMP_MEM_MALLOC
static void
test_client_retry(struct netif *netif)
{
  struct udp_pcb *used[MEMP_NUM_UDP_PCB];
  unsigned count = 0;
  while (count < MEMP_NUM_UDP_PCB && (used[count] = udp_new()) != NULL) {
    count++;
  }
  CHECK(dhcp_start(netif) == ERR_MEM);
  CHECK(netif->acd_list == NULL);
  CHECK(dhcp6_enable_stateless(netif) == ERR_MEM);
  while (count > 0) {
    udp_remove(used[--count]);
  }
}
#endif

#if LWIP_ND6_QUEUEING && !MEMP_MEM_MALLOC
static void
test_nd6_queue(struct netif *netif)
{
  void *entries[MEMP_NUM_ND6_QUEUE];
  unsigned i;
  const u8_t *hwaddr;
  ip6_addr_t dest;
  struct pbuf *p = pbuf_alloc(PBUF_IP, IP6_HLEN, PBUF_RAM);
  CHECK(p != NULL);
  netif_create_ip6_linklocal_address(netif, 1);
  netif_ip6_addr_set_state(netif, 0, IP6_ADDR_PREFERRED);
  CHECK(ip6addr_aton("fe80::1", &dest));
  ip6_addr_assign_zone(&dest, IP6_UNICAST, netif);
  set_header((struct ip6_hdr *)p->payload, netif_ip6_addr(netif, 0), &dest, 0);

  /* Repeated pool failures must leave the entire queue capacity available. */
  for (i = 0; i < MEMP_NUM_ND6_QUEUE; i++) {
    entries[i] = memp_malloc(MEMP_ND6_QUEUE);
    CHECK(entries[i] != NULL);
  }
  for (i = 0; i < MEMP_NUM_ND6_QUEUE; i++) {
    CHECK(nd6_get_next_hop_addr_or_queue(netif, p, &dest, &hwaddr) == ERR_MEM);
    CHECK(p->ref == 1);
  }
  while (i > 0) {
    memp_free(MEMP_ND6_QUEUE, entries[--i]);
  }
  CHECK(nd6_get_next_hop_addr_or_queue(netif, p, &dest, &hwaddr) == ERR_OK);
  CHECK(hwaddr == NULL && pbuf_free(p) == 0);
}
#endif

#if LWIP_TIMERS && !MEMP_MEM_MALLOC
static void
unused_timeout(void *arg)
{
  LWIP_UNUSED_ARG(arg);
  CHECK(0);
}

static void
test_driver_retry(void)
{
  struct netif zep = { 0 }, second = { 0 };
  struct zepif_init config = { 0 };
  unsigned count = 0;
  err_t err;
  while ((err = sys_timeout_try(1000, unused_timeout, NULL)) == ERR_OK) {
    CHECK(++count <= MEMP_NUM_SYS_TIMEOUT);
  }
  CHECK(err == ERR_MEM && count > 0);
  /* Driver setup must unwind its PCB and heap allocations on timer failure.
   * Both drivers are added normally below once timer slots are available. */
  CHECK(bridgeif_fdb_init(1) == NULL);
  CHECK(netif_add_noaddr(&zep, NULL, zepif_init, lowpan6_input) == NULL);
  /* With one free slot, two ZEP interfaces share the timer. Only the
   * last removal returns that slot to the owner. */
  sys_untimeout(unused_timeout, NULL);
  CHECK(netif_add_noaddr(&zep, NULL, zepif_init, lowpan6_input) == &zep);
  config.zep_src_udp_port = ZEPIF_DEFAULT_UDP_PORT + 1;
  CHECK(netif_add_noaddr(&second, &config, zepif_init, lowpan6_input) == &second);
  CHECK(netif_remove_checked(&zep) == ERR_OK);
  CHECK(sys_timeout_try(1000, unused_timeout, NULL) == ERR_MEM);
  CHECK(netif_remove_checked(&second) == ERR_OK);
  CHECK(sys_timeout_try(1000, unused_timeout, NULL) == ERR_OK);
  while (count > 0) {
    sys_untimeout(unused_timeout, NULL);
    count--;
  }
}
#endif

#if LWIP_NUM_NETIF_CLIENT_DATA
static void
test_bridge(int port_first, struct netif *foreign)
{
  struct netif bridge = { 0 }, port = { 0 };
  bridgeif_initdata_t config = BRIDGEIF_INITDATA1(1, 2, 1, ETH_ADDR(2, 0, 0, 0, 0, 1));
  struct pbuf *pending = pbuf_alloc(PBUF_LINK, 1, PBUF_RAM);
  ip4_addr_t next_hop;
  CHECK(pending != NULL);
  pbuf_put_at(pending, 0, 0x42);
  IP4_ADDR(&next_hop, 192, 0, 2, 9);
  CHECK(netif_add_noaddr(&port, NULL, ethernet_init, netif_input) == &port);
  CHECK(netif_add_noaddr(&bridge, &config, bridgeif_init, netif_input) == &bridge);
  CHECK(bridgeif_add_port(&bridge, foreign) == ERR_ARG);
  netif_set_up(&port);
  netif_set_link_up(&port);
  CHECK(etharp_query(&port, &next_hop, pending) == ERR_OK && pending->ref == 2);
  CHECK(bridgeif_add_port(&bridge, &port) == ERR_OK);
  CHECK(pbuf_free(pending) == 1);
  CHECK(port.input != netif_input && !(port.flags & NETIF_FLAG_ETHARP));
  netif_remove(port_first ? &port : &bridge);
  CHECK(port.input == netif_input && (port.flags & NETIF_FLAG_ETHARP));
  netif_remove(port_first ? &bridge : &port);
  CHECK(bridge.state == NULL);
}
#endif

static struct pbuf *
queue_first_fragment(struct netif *zep)
{
  /* IEEE 802.15.4 short addresses, FRAG1, then uncompressed IPv6.
   * The final eight bytes of a 48-byte datagram never arrive. */
  static const u8_t prefix[] = { 0x41, 0x88, 1, 0, 0, 0xff, 0xff, 1, 0, 0xc0, 48, 0, 1, 0x41 };
  struct ip6_hdr header;
  ip6_addr_t src, dest;
  struct pbuf *p = pbuf_alloc(PBUF_RAW, sizeof(prefix) + IP6_HLEN, PBUF_RAM);
  CHECK(p != NULL && pbuf_take(p, prefix, sizeof(prefix)) == ERR_OK);
  CHECK(ip6addr_aton("fe80::ff:fe00:1", &src));
  ip6_addr_set_allnodes_linklocal(&dest);
  set_header(&header, &src, &dest, 8);
  CHECK(pbuf_take_at(p, &header, IP6_HLEN, sizeof(prefix)) == ERR_OK);
  pbuf_ref(p);
  CHECK(lwip_instance_input(lwip_instance_current(), p, zep) == ERR_OK);
  CHECK(p->ref == 2);
  return p;
}

static void
test_zep(struct netif *zep)
{
  ip_addr_t dest;
  struct udp_pcb *sender = udp_new();
  struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, 1, PBUF_RAM);
  unsigned i;
  /* A dual-stack build keeps the generic IPv4 fallback on this IPv6 link. */
  CHECK(zep->output_ip6 == lowpan6_output);
  CHECK(sender != NULL && p != NULL);
  IP_ADDR4(&dest, 192, 0, 2, 9);
  pbuf_put_at(p, 0, 0x42);
  CHECK(udp_sendto_if(sender, p, &dest, 10001, zep) == ERR_IF);
  CHECK(pbuf_free(p) == 1);
  udp_remove(sender);

  /* Keep a caller reference to observe reassembly expiry in both modes. */
  p = queue_first_fragment(zep);
  for (i = 0; i < 2; ++i) {
    test_advance(LOWPAN6_TMR_INTERVAL);
#if LWIP_TIMERS
    CHECK(lwip_instance_poll(lwip_instance_current(), MEMP_NUM_SYS_TIMEOUT) == ERR_OK);
#else
    lowpan6_tmr();
#endif
    CHECK(p->ref == (i == 0 ? 2 : 1));
  }
  CHECK(pbuf_free(p) == 1);
}

void
test_optional(void)
{
  lwip_instance_t *owner = lwip_instance_current(), *peer;
  void *storage = malloc(lwip_instance_size());
  struct netif first = { 0 }, second = { 0 }, zep = { 0 };
  struct zepif_init config = { 0 };
  struct dhcp dhcp;
  struct dhcp6 dhcp6;
  struct autoip autoip;
  ip_addr_t old = *dns_getserver(0), server;
  CHECK(storage != NULL);
  IP_ADDR4(&server, 192, 0, 2, 1);
  dns_setserver(0, &server);
  CHECK(netif_add_noaddr(&first, NULL, ethernet_init, netif_input) == &first);
  netif_set_up(&first);
  dhcp_set_struct(&first, &dhcp);
  dhcp6_set_struct(&first, &dhcp6);
  autoip_set_struct(&first, &autoip);
#if !MEMP_MEM_MALLOC
  test_client_retry(&first);
#endif
  start_clients(&first);
  CHECK(netif_dhcp_data(&first) == &dhcp);
  CHECK(netif_dhcp6_data(&first) == &dhcp6);
  CHECK(netif_autoip_data(&first) == &autoip);
  lwip_instance_leave(owner);

  peer = lwip_instance_create(storage, lwip_instance_size(), NULL);
  CHECK(peer != NULL && lwip_instance_enter(peer) == ERR_OK);
  CHECK(!ip_addr_eq(dns_getserver(0), &server));
  dns_setserver(0, NULL);
#if DNS_LOCAL_HOSTLIST && DNS_LOCAL_HOSTLIST_IS_DYNAMIC
  CHECK(dns_local_addhost("client.test", &server) == ERR_OK);
#endif
  CHECK(netif_add_noaddr(&second, NULL, ethernet_init, netif_input) == &second);
  netif_set_up(&second);
  start_clients(&second);
#if LWIP_ND6_QUEUEING && !MEMP_MEM_MALLOC
  test_nd6_queue(&second);
#endif
#if LWIP_TIMERS && !MEMP_MEM_MALLOC
  test_driver_retry();
#endif
#if LWIP_NUM_NETIF_CLIENT_DATA
  test_bridge(0, &first);
  test_bridge(1, &first);
#endif
  config.zep_netif = &first;
  CHECK(netif_add_noaddr(&zep, &config, zepif_init, lowpan6_input) == NULL);
  config.zep_netif = &second;
  CHECK(netif_add_noaddr(&zep, &config, zepif_init, lowpan6_input) == &zep);
  CHECK(netif_remove_checked(&second) == ERR_USE);
  test_zep(&zep);
  CHECK(pbuf_free(queue_first_fragment(&zep)) == 0);

  /* Destroy a stack with heap clients, ND6, 6LoWPAN and ZEP still live. */
  lwip_instance_leave(peer);
  CHECK(lwip_instance_destroy(peer) == ERR_OK);
  check_detached(&second);
  CHECK(zep.state == NULL);
  free(storage);

  CHECK(lwip_instance_enter(owner) == ERR_OK);
  CHECK(ip_addr_eq(dns_getserver(0), &server));
  dns_setserver(0, &old);
  /* Explicit teardown must remove the upper link before its transport. */
  config.zep_netif = &first;
  CHECK(netif_add_noaddr(&zep, &config, zepif_init, lowpan6_input) == &zep);
  CHECK(netif_remove_checked(&first) == ERR_USE);
  {
    struct netif other = { 0 };
    struct pbuf *a, *b;
    config.zep_src_udp_port = ZEPIF_DEFAULT_UDP_PORT + 1;
    CHECK(netif_add_noaddr(&other, &config, zepif_init, lowpan6_input) == &other);
    /* Each link can have a sender using the same short address and tag. */
    a = queue_first_fragment(&zep);
    b = queue_first_fragment(&other);
    CHECK(netif_remove_checked(&zep) == ERR_OK && zep.state == NULL);
    CHECK(a->ref == 1 && b->ref == 2);
    CHECK(netif_remove_checked(&other) == ERR_OK);
    CHECK(b->ref == 1);
    pbuf_free(a);
    pbuf_free(b);
  }
  /* An explicit detach and an attached but unstarted client are both valid. */
  CHECK(autoip_stop(&first) == ERR_OK);
  autoip_remove_struct(&first);
  autoip_set_struct(&first, &autoip);
  netif_remove(&first);
  check_detached(&first);
}
