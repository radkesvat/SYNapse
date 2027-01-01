/* Driver lifetimes are independent even when custom PPP pools are shared. */
#include "test.h"
#include "lwip/instance.h"
#include "lwip/sys.h"
#include "lwip/netif.h"
#include "lwip/udp.h"
#include "netif/ppp/ppp.h"
#include "netif/ppp/pppos.h"
#include "netif/ppp/pppoe.h"
#include "netif/ppp/pppol2tp.h"

u32_t
sys_jiffies(void)
{
  return sys_now();
}
static void
link_status(ppp_pcb *pcb, int err, void *ctx)
{
  LWIP_UNUSED_ARG(pcb);
  LWIP_UNUSED_ARG(err);
  LWIP_UNUSED_ARG(ctx);
}

static u32_t
serial_send(ppp_pcb *pcb, const void *buf, u32_t n, void *ctx)
{
  LWIP_UNUSED_ARG(pcb);
  LWIP_UNUSED_ARG(buf);
  LWIP_UNUSED_ARG(ctx);
  return n;
}

static err_t
dummy(struct netif *n)
{
  n->name[0] = 'e';
  n->name[1] = 'n';
  n->hwaddr_len = 6;
  n->hwaddr[0] = 2;
  n->mtu = 1500;
  n->flags = NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET;
  return ERR_OK;
}

void
test_ppp(void)
{
  void *a = malloc(lwip_instance_size()), *b = malloc(lwip_instance_size());
  lwip_instance_t *owner, *peer;
  struct netif first = { 0 }, second = { 0 }, port = { 0 }, foreign = { 0 }, third = { 0 };
  struct udp_pcb *sock;
  ppp_pcb *serial_a, *serial_b;
  ip_addr_t l2tp;
  IP_ADDR4(&l2tp, 192, 0, 2, 1);
  CHECK(a != NULL && b != NULL);
  owner = lwip_instance_create(a, lwip_instance_size(), NULL);
  CHECK(owner && lwip_instance_enter(owner) == ERR_OK);
  serial_a = pppos_create(&first, serial_send, link_status, NULL);
  CHECK(serial_a);
  CHECK(netif_add_noaddr(&foreign, NULL, dummy, netif_input) == &foreign);
  lwip_instance_leave(owner);
  /* A live driver still needs polling while it closes. */
  CHECK(lwip_instance_quiesce(owner) == ERR_USE);
  CHECK(lwip_instance_destroy(owner) == ERR_USE);
  CHECK(lwip_instance_poll(owner, 1) == ERR_OK);
  peer = lwip_instance_create(b, lwip_instance_size(), NULL);
  CHECK(peer && lwip_instance_enter(peer) == ERR_OK);
  serial_b = pppos_create(&second, serial_send, link_status, NULL);
  CHECK(serial_b && serial_b != serial_a);
  CHECK(pppos_create(&third, serial_send, link_status, NULL) == NULL);
  CHECK(ppp_free(serial_a) == ERR_ARG);
  /* An exact binding prevents ppp_free from detaching the netif. */
  sock = udp_new();
  CHECK(sock && udp_bind(sock, IP4_ADDR_ANY, 10123) == ERR_OK);
  CHECK(udp_bind_netif_checked(sock, &second) == ERR_OK);
  CHECK(ppp_free(serial_b) == ERR_USE);
  CHECK(ppp_netif(serial_b) == &second && second.instance == peer);
  CHECK(second.generation != 0 && second.generation == sock->netif_generation);
  lwip_instance_leave(peer);
  CHECK(lwip_instance_quiesce(peer) == ERR_USE);
  CHECK(lwip_instance_enter(peer) == ERR_OK);
  udp_remove(sock);
  CHECK(ppp_free(serial_b) == ERR_OK);
  CHECK(second.instance == NULL && second.generation == 0);
  CHECK(netif_add_noaddr(&port, NULL, dummy, netif_input) == &port);
  CHECK(pppoe_create(&second, &foreign, "", "", link_status, NULL) == NULL);
  serial_b = pppoe_create(&second, &port, "", "", link_status, NULL);
  CHECK(serial_b && ppp_free(serial_b) == ERR_OK);
  CHECK(pppol2tp_create(&second, &foreign, &l2tp, 1701, NULL, 0, link_status, NULL) == NULL);
  serial_b = pppol2tp_create(&second, &port, &l2tp, 1701, NULL, 0, link_status, NULL);
  CHECK(serial_b && ppp_free(serial_b) == ERR_OK);
  lwip_instance_leave(peer);
  CHECK(lwip_instance_destroy(peer) == ERR_OK);
  free(b);
  CHECK(lwip_instance_enter(owner) == ERR_OK);
  CHECK(ppp_connect(serial_a, 1) == ERR_OK);
  CHECK(ppp_free(serial_a) == ERR_CONN);
  CHECK(ppp_close(serial_a, 0) == ERR_OK);
  CHECK(ppp_free(serial_a) == ERR_OK);
  lwip_instance_leave(owner);
  CHECK(lwip_instance_destroy(owner) == ERR_OK);
  free(a);
}
