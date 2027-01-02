/* One owner can alternate stacks without sharing protocol or timer state. */
#include "test.h"
#include "lwip/instance.h"
#include "lwip/ip.h"
#include "lwip/raw.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
#if LWIP_ALTCP
#include "lwip/altcp.h"
#include "lwip/altcp_tcp.h"
#include "lwip/apps/altcp_proxyconnect.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/stats.h"
#endif
#include <string.h>

struct stack {
  lwip_instance_t *instance;
  void *storage;
  struct netif interface;
  unsigned received;
  unsigned fired;
  unsigned removed;
};

static err_t
test_input(struct pbuf *p, struct netif *netif)
{
  struct stack *stack = netif->state;
  CHECK(stack->instance == lwip_instance_current());
  CHECK(stack == lwip_instance_user_data(lwip_instance_current()));
  CHECK(lwip_instance_input(stack->instance, p, netif) == ERR_INPROGRESS);
  CHECK(lwip_instance_poll(stack->instance, 1) == ERR_INPROGRESS);
  CHECK(lwip_instance_destroy(stack->instance) == ERR_INPROGRESS);
  CHECK(netif_remove_checked(netif) == ERR_INPROGRESS);
  ++stack->received;
  pbuf_free(p);
  return ERR_OK;
}

static err_t
init_netif(struct netif *netif)
{
  struct netif other = { 0 };
  struct pbuf *p = pbuf_alloc(PBUF_RAW, 1, PBUF_RAM);
  CHECK(p && !netif->generation);
  CHECK(lwip_instance_input(lwip_instance_current(), p, netif) == ERR_ARG);
  CHECK(pbuf_free(p) == 1);
  CHECK(netif_add_noaddr(&other, NULL, init_netif, test_input) == NULL);
  netif->name[0] = 't';
  netif->name[1] = 's';
  netif->mtu = 1500;
  return ERR_OK;
}

static err_t
fail_init(struct netif *netif)
{
  CHECK(netif->instance == lwip_instance_current());
  return ERR_IF;
}

static void
removed(struct netif *netif)
{
  struct stack *stack = netif->state;
  CHECK(netif->instance == NULL);
  CHECK(stack->instance == lwip_instance_current());
  ++stack->removed;
}

static void
changed(struct netif *netif)
{
  /* Removal could free the netif before the remaining reports are sent. */
  CHECK(netif_remove_checked(netif) == ERR_INPROGRESS);
}

static void
start(struct stack *stack)
{
  size_t bytes = lwip_instance_size();
  u8_t *storage = (u8_t *)malloc(bytes + 1);
  CHECK(storage != NULL && bytes > 0);
  stack->storage = storage;
  CHECK(!lwip_instance_create(storage, bytes - 1, stack));
  /* Deliberately offset storage. No special allocator is required. */
  stack->instance = lwip_instance_create(storage + 1, bytes, stack);
  CHECK(stack->instance != NULL && lwip_instance_current() == NULL);
  CHECK(lwip_instance_enter(stack->instance) == ERR_OK);
  CHECK(!netif_add_noaddr(&stack->interface, stack, fail_init, test_input));
  CHECK(!stack->interface.instance);
  CHECK(netif_add_noaddr(&stack->interface, stack, init_netif, test_input) != NULL);
  CHECK(!netif_add_noaddr(&stack->interface, stack, init_netif, test_input));
  netif_set_remove_callback(&stack->interface, removed);
  netif_set_status_callback(&stack->interface, changed);
  netif_set_up(&stack->interface);
  netif_set_down(&stack->interface);
  netif_set_default(&stack->interface);
  lwip_instance_leave(stack->instance);
}

static void
repeat(void *arg)
{
  struct stack *stack = arg;
  CHECK(stack->instance == lwip_instance_current());
  CHECK(lwip_instance_poll(stack->instance, 1) == ERR_INPROGRESS);
  CHECK(lwip_instance_quiesce(stack->instance) == ERR_INPROGRESS);
  ++stack->fired;
  CHECK(sys_timeout_try(0, repeat, stack) == ERR_OK);
}

static void
test_addresses(struct stack *first, struct stack *second)
{
  ip_addr_t ip, ip6;
  const char *one, *outside, *outside6;
  char text[IP4ADDR_STRLEN_MAX];
  IP_ADDR4(&ip, 192, 0, 2, 1);
  CHECK(ipaddr_aton("2001:db8::1", &ip6));
  /* Configuration and logging can format addresses before selecting a stack. */
  outside = ipaddr_ntoa(&ip);
  outside6 = ipaddr_ntoa(&ip6);
  CHECK(outside && strcmp(outside, "192.0.2.1") == 0);
  CHECK(outside6 && strcmp(outside6, "2001:DB8::1") == 0);
  CHECK(ipaddr_ntoa_r(&ip, text, sizeof(text)) == text);
  CHECK(lwip_instance_enter(first->instance) == ERR_OK);
  one = ip4addr_ntoa(ip_2_ip4(&ip));
  lwip_instance_leave(first->instance);
  CHECK(lwip_instance_enter(second->instance) == ERR_OK);
  IP_ADDR4(&ip, 192, 0, 2, 2);
  CHECK(strcmp(ipaddr_ntoa(&ip), "192.0.2.2") == 0);
  CHECK(ipaddr_aton("::1", &ip6));
  CHECK(strcmp(ip6addr_ntoa(ip_2_ip6(&ip6)), "::1") == 0);
  lwip_instance_leave(second->instance);
  CHECK(strcmp(outside, text) == 0 && strcmp(outside6, "2001:DB8::1") == 0);
  CHECK(strcmp(ipaddr_ntoa(&ip), "192.0.2.2") == 0);
  CHECK(lwip_instance_enter(first->instance) == ERR_OK);
  CHECK(one && strcmp(one, text) == 0);
  lwip_instance_leave(first->instance);
}

static void
test_timers(struct stack *first, struct stack *second)
{
  unsigned i = 0;
  CHECK(lwip_instance_enter(first->instance) == ERR_OK);
  while (sys_timeout_try(20, repeat, first) == ERR_OK) {
    CHECK(++i < MEMP_NUM_SYS_TIMEOUT);
  }
  CHECK(i && sys_timeout_try(0, repeat, first) == ERR_MEM);
  CHECK(lwip_instance_next_timeout(first->instance) == 20);
  lwip_instance_leave(first->instance);
  CHECK(lwip_instance_enter(second->instance) == ERR_OK);
  CHECK(sys_timeout_try(2, repeat, second) == ERR_OK);
  lwip_instance_leave(second->instance);
  test_advance(2);
  CHECK(lwip_instance_next_timeout(second->instance) == 0);
  CHECK(lwip_instance_poll(second->instance, 0) == ERR_ARG);
  CHECK(lwip_instance_poll(second->instance, 3) == ERR_OK);
  CHECK(second->fired == 3 && first->fired == 0);
  CHECK(lwip_instance_next_timeout(second->instance) == 0);
  CHECK(lwip_instance_enter(second->instance) == ERR_OK);
  sys_untimeout(repeat, second);
  lwip_instance_leave(second->instance);
  CHECK(lwip_instance_next_timeout(second->instance) > 0);
  CHECK(lwip_instance_next_timeout(first->instance) == 18);
  CHECK(lwip_instance_enter(first->instance) == ERR_OK);
  while (i--) {
    sys_untimeout(repeat, first);
  }
  lwip_instance_leave(first->instance);
}

#if !LWIP_SINGLE_NETIF
struct address_change {
  struct netif *changing;
  struct tcp_pcb *convert;
  struct tcp_pcb *replacement;
  ip_addr_t address;
  unsigned aborted;
};

static void
aborted(void *arg, err_t err)
{
  struct address_change *change = arg;
  CHECK(err == ERR_ABRT && ++change->aborted == 1);
  CHECK(netif_remove_checked(change->changing) == ERR_INPROGRESS);
  /* One original candidate changes shape. The newly allocated PCB may
   * reuse that candidate's slot, but must not inherit its membership. */
  change->convert = tcp_listen(change->convert);
  CHECK(change->convert);
  change->replacement = tcp_new();
  CHECK(change->replacement);
  CHECK(tcp_bind_netif_checked(change->replacement, change->changing) == ERR_IF);
  CHECK(tcp_bind(change->replacement, &change->address, 7111) == ERR_OK);
}

static void
test_address_change(struct stack *stack)
{
  struct address_change change = { 0 };
  struct netif *n = &stack->interface;
  struct netif other = { 0 };
  struct tcp_pcb *first, *second;
  struct udp_pcb *u1, *u2;
  ip_addr_t updated;
  IP_ADDR4(&change.address, 192, 0, 2, 1);
  IP_ADDR4(&updated, 192, 0, 2, 2);
  change.changing = n;
  CHECK(lwip_instance_enter(stack->instance) == ERR_OK);
  CHECK(netif_add_noaddr(&other, stack, init_netif, test_input));
  netif_set_ipaddr(n, ip_2_ip4(&change.address));
  netif_set_ipaddr(&other, ip_2_ip4(&change.address));

  u1 = udp_new();
  u2 = udp_new();
  CHECK(u1 && u2);
  CHECK(udp_bind_netif_checked(u1, n) == ERR_OK);
  CHECK(udp_bind_netif_checked(u2, &other) == ERR_OK);
  CHECK(udp_bind(u1, &change.address, 7100) == ERR_OK);
  CHECK(udp_bind(u2, &change.address, 7101) == ERR_OK);
  change.convert = tcp_new();
  CHECK(change.convert && tcp_bind(change.convert, &change.address, 7102) == ERR_OK);
  first = tcp_new();
  second = tcp_new();
  CHECK(first && second);
  CHECK(tcp_bind_netif_checked(first, n) == ERR_OK);
  CHECK(tcp_bind_netif_checked(second, &other) == ERR_OK);
  CHECK(tcp_bind(second, &change.address, 7103) == ERR_OK);
  CHECK(tcp_bind(first, &change.address, 7104) == ERR_OK);
  tcp_arg(first, &change);
  tcp_err(first, aborted);

  netif_set_ipaddr(n, ip_2_ip4(&updated));
  CHECK(change.aborted == 1 && change.convert->state == LISTEN);
  CHECK(ip_addr_eq(&change.convert->local_ip, &updated));
  CHECK(ip_addr_eq(&change.replacement->local_ip, &change.address));
  CHECK(ip_addr_eq(&second->local_ip, &change.address));
  CHECK(ip_addr_eq(&u1->local_ip, &updated));
  CHECK(ip_addr_eq(&u2->local_ip, &change.address));
  CHECK(tcp_close(change.convert) == ERR_OK);
  CHECK(tcp_close(change.replacement) == ERR_OK);
  CHECK(tcp_close(second) == ERR_OK);
  udp_remove(u1);
  udp_remove(u2);
  CHECK(netif_remove_checked(&other) == ERR_OK);
  lwip_instance_leave(stack->instance);
}
#endif

/* Exact bindings survive neither an index reuse nor an implicit change
 * to a different owner. A failed operation leaves its old binding intact. */
static void
test_bindings(struct stack *first, struct stack *second)
{
  struct netif *n = &first->interface;
  struct udp_pcb *udp;
  struct raw_pcb *raw;
  struct tcp_pcb *tcp, *listener;
  u32_t generation = n->generation;
  u8_t index = netif_get_index(n);
  CHECK(lwip_instance_enter(first->instance) == ERR_OK);
  CHECK(!netif_add_noaddr(&second->interface, first, init_netif, test_input));
  udp = udp_new();
  tcp = tcp_new();
  raw = raw_new(201);
  CHECK(udp && tcp && raw && netif_default == n);
  netif_set_default(NULL);
  CHECK(netif_get_by_index(index) == n);
#if LWIP_MULTICAST_TX_OPTIONS && !LWIP_SINGLE_NETIF
  {
    ip4_addr_t dest;
    IP4_ADDR(&dest, 224, 0, 0, 9);
    ip4_set_default_multicast_netif(&second->interface);
    CHECK(ip4_route(&dest) != &second->interface);
    ip4_set_default_multicast_netif(n);
    CHECK(ip4_route(&dest) == n);
  }
#endif
  CHECK(tcp_bind_netif_checked(tcp, n) == ERR_OK);
  CHECK(udp_bind_netif_checked(udp, n) == ERR_OK);
  CHECK(raw_bind_netif_checked(raw, n) == ERR_OK);
  CHECK(udp_bind_netif_checked(udp, &second->interface) == ERR_ARG);
  CHECK(tcp_bind_netif_checked(tcp, &second->interface) == ERR_ARG);
  CHECK(raw_bind_netif_checked(raw, &second->interface) == ERR_ARG);
  CHECK(netif_remove_checked(n) == ERR_USE);
  raw_remove(raw);
  CHECK(udp_bind(udp, IP_ADDR_ANY, 7000) == ERR_OK);
  CHECK(netif_remove_checked(n) == ERR_USE);
  udp_remove(udp);
  listener = tcp_new();
  CHECK(listener && tcp_bind_netif_checked(listener, n) == ERR_OK);
  CHECK(tcp_bind(listener, IP_ADDR_ANY, 7000) == ERR_OK);
  listener = tcp_listen(listener);
  CHECK(listener && listener->netif_generation == generation);
  CHECK(netif_remove_checked(n) == ERR_USE && first->removed == 0);
  CHECK(tcp_close(listener) == ERR_OK);
  CHECK(netif_remove_checked(n) == ERR_OK && first->removed == 1);
  CHECK(netif_add_noaddr(n, first, init_netif, test_input) == n);
  /* Force the same index to exercise the generation check. */
  n->num = (u8_t)(index - 1);
  CHECK(n->generation != generation && tcp->netif_generation == generation);
#if LWIP_MULTICAST_TX_OPTIONS && !LWIP_SINGLE_NETIF
  {
    ip4_addr_t dest;
    IP4_ADDR(&dest, 224, 0, 0, 9);
    CHECK(ip4_route(&dest) != n);
  }
#endif
  CHECK(tcp_bind(tcp, IP_ADDR_ANY, 7000) == ERR_IF);
  CHECK(tcp_bind_netif_checked(tcp, n) == ERR_OK);
  CHECK(tcp_bind(tcp, IP_ADDR_ANY, 7000) == ERR_OK);
  netif_set_remove_callback(n, removed);
  lwip_instance_leave(first->instance);
  CHECK(lwip_instance_enter(second->instance) == ERR_OK);
  CHECK(tcp_bind_netif_checked(tcp, &second->interface) == ERR_ARG);
  CHECK(netif_remove_checked(n) == ERR_ARG);
  CHECK(netif_default == &second->interface);
  lwip_instance_leave(second->instance);
}

#if LWIP_ALTCP
enum receive_case { DISCARD, GREETING, RETRY_GREETING, CLOSE_CONNECTED, ABORT_CONNECTED, EARLY_EOF };

struct receiver {
  enum receive_case action;
  struct tcp_pcb *server;
  struct tcp_pcb *client;
  unsigned connected, received;
  err_t error;
};

static err_t
accept_receiver(void *arg, struct tcp_pcb *pcb, err_t err)
{
  struct receiver *r = (struct receiver *)arg;
  CHECK(err == ERR_OK);
  tcp_nagle_disable(pcb);
  r->server = pcb;
  return ERR_OK;
}

static err_t
receive_greeting(void *arg, struct altcp_pcb *conn, struct pbuf *p, err_t err)
{
  struct receiver *r = (struct receiver *)arg;
  CHECK(err == ERR_OK && r->connected == 1 && p && p->tot_len == 5);
  CHECK(pbuf_memcmp(p, 0, "hello", 5) == 0);
  CHECK(r->client->rcv_wnd == TCP_WND_MAX(r->client) - 5);
  if (++r->received == 1 && r->action == RETRY_GREETING) {
    return ERR_MEM;
  }
  altcp_recved(conn, p->tot_len);
  pbuf_free(p);
  return ERR_OK;
}

static err_t
receiver_connected(void *arg, struct altcp_pcb *conn, err_t err)
{
  struct receiver *r = (struct receiver *)arg;
  CHECK(err == ERR_OK && ++r->connected == 1);
  if (r->action == CLOSE_CONNECTED) {
    CHECK(altcp_close(conn) == ERR_OK);
  } else if (r->action == ABORT_CONNECTED) {
    altcp_abort(conn);
    return ERR_ABRT;
  } else if (r->action != DISCARD) {
    altcp_recv(conn, receive_greeting);
  }
  return ERR_OK;
}

static void
receiver_error(void *arg, err_t err)
{
  struct receiver *r = (struct receiver *)arg;
  CHECK(!r->error && err != ERR_OK);
  r->error = err;
}

/* Use the stack's loopback interface so a declined greeting goes through
 * the same TCP redelivery path as ordinary application data. */
static void
test_altcp_receive(enum receive_case action, u16_t split)
{
  static const char reply[] = "HTTP/1.1 200 Connection Established\r\n\r\nhello";
  struct altcp_proxyconnect_config proxy = { 0 };
  struct receiver r = { 0 };
  struct stack owner = { 0 };
  struct tcp_pcb *listener;
  struct altcp_pcb *client;
  const u16_t len = sizeof(reply) - 1;
  u16_t offset = split ? (u16_t)(len - 5 - split) : 0;
  r.action = action;
  start(&owner);
  CHECK(lwip_instance_enter(owner.instance) == ERR_OK);
  IP_ADDR4(&proxy.proxy_addr, 127, 0, 0, 1);
  proxy.proxy_port = 3210;
  listener = tcp_new();
  CHECK(listener && tcp_bind(listener, &proxy.proxy_addr, proxy.proxy_port) == ERR_OK);
  listener = tcp_listen(listener);
  CHECK(listener);
  tcp_arg(listener, &r);
  tcp_accept(listener, accept_receiver);
  r.client = tcp_new();
  client = altcp_tcp_wrap(r.client);
  CHECK(client);
  if (action != DISCARD) {
    client = altcp_proxyconnect_new(&proxy, client);
    CHECK(client);
  }
  altcp_arg(client, &r);
  altcp_err(client, receiver_error);
  CHECK(altcp_connect(client, &proxy.proxy_addr, proxy.proxy_port, receiver_connected) == ERR_OK);
  CHECK(lwip_instance_poll(owner.instance, 32) == ERR_OK && r.server);
  CHECK(tcp_close(listener) == ERR_OK);
  if (action == EARLY_EOF) {
    CHECK(tcp_close(r.server) == ERR_OK);
    CHECK(lwip_instance_poll(owner.instance, 32) == ERR_OK);
    CHECK(!r.connected && r.error == ERR_CLSD);
  } else {
    if (offset) {
      CHECK(tcp_write(r.server, reply, offset, TCP_WRITE_FLAG_COPY) == ERR_OK);
      CHECK(tcp_output(r.server) == ERR_OK);
      CHECK(lwip_instance_poll(owner.instance, 32) == ERR_OK && !r.connected);
    }
    CHECK(tcp_write(r.server, reply + offset, (u16_t)(len - offset), TCP_WRITE_FLAG_COPY) == ERR_OK);
    CHECK(tcp_output(r.server) == ERR_OK);
    CHECK(lwip_instance_poll(owner.instance, 32) == ERR_OK);
    CHECK(r.connected == 1);
    if (action == RETRY_GREETING) {
      CHECK(r.received == 1 && r.client->refused_data);
      test_advance(TCP_TMR_INTERVAL);
      CHECK(lwip_instance_poll(owner.instance, 32) == ERR_OK);
      CHECK(r.received == 2 && !r.client->refused_data);
    } else {
      CHECK(r.received == (action == GREETING ? 1U : 0U));
    }
    CHECK(r.error == (action == ABORT_CONNECTED ? ERR_ABRT : ERR_OK));
    if (action != CLOSE_CONNECTED && action != ABORT_CONNECTED) {
      CHECK(r.client->rcv_wnd == TCP_WND_MAX(r.client));
      CHECK(altcp_close(client) == ERR_OK);
    }
  }
  lwip_instance_leave(owner.instance);
  CHECK(lwip_instance_destroy(owner.instance) == ERR_OK);
  free(owner.storage);
}

static void
test_altcp_shutdown(void)
{
  struct stack owner = { 0 }, other = { 0 };
  struct altcp_pcb *listener, *client;
  start(&owner);
  start(&other);
  CHECK(lwip_instance_enter(owner.instance) == ERR_OK);
  listener = altcp_new(NULL);
  CHECK(listener && altcp_bind(listener, IP_ADDR_ANY, 3210) == ERR_OK);
  CHECK(altcp_listen(listener) == listener);
  CHECK(altcp_shutdown(listener, 1, 1) == ERR_CONN);
  client = altcp_new(NULL);
  CHECK(client && altcp_bind(client, IP_ADDR_ANY, 0) == ERR_OK);
  lwip_instance_leave(owner.instance);

  /* Even with shared pools a live wrapper only pins its own stack. */
  CHECK(lwip_instance_destroy(other.instance) == ERR_OK);
  free(other.storage);
  CHECK(lwip_instance_quiesce(owner.instance) == ERR_USE);
  CHECK(lwip_instance_enter(owner.instance) == ERR_OK);
  CHECK(altcp_shutdown(client, 1, 0) == ERR_OK);
#if MEMP_STATS
  CHECK(MEMP_STATS_GET(used, MEMP_ALTCP_PCB) == 2);
#endif
  /* A successful two-sided shutdown has the same lifetime as close. */
  CHECK(altcp_shutdown(client, 1, 1) == ERR_OK);
  lwip_instance_leave(owner.instance);

  /* A failed destroy must leave the listener usable for explicit close. */
  CHECK(lwip_instance_destroy(owner.instance) == ERR_USE && !owner.removed);
  CHECK(lwip_instance_poll(owner.instance, 1) == ERR_OK);
  CHECK(lwip_instance_enter(owner.instance) == ERR_OK);
#if MEMP_STATS
  CHECK(MEMP_STATS_GET(used, MEMP_ALTCP_PCB) == 1);
  CHECK(MEMP_STATS_GET(used, MEMP_TCP_PCB_LISTEN) == 1);
#endif
  CHECK(altcp_close(listener) == ERR_OK);
#if MEMP_STATS
  CHECK(MEMP_STATS_GET(used, MEMP_ALTCP_PCB) == 0);
  CHECK(MEMP_STATS_GET(used, MEMP_TCP_PCB_LISTEN) == 0);
#endif
  lwip_instance_leave(owner.instance);
  CHECK(lwip_instance_destroy(owner.instance) == ERR_OK && owner.removed == 1);
  free(owner.storage);
}
#endif

void
test_instance(void)
{
  struct stack a = { 0 }, b = { 0 };
  struct pbuf *packet, *held;
#if LWIP_ALTCP
  test_altcp_shutdown();
  test_altcp_receive(DISCARD, 0);
  test_altcp_receive(GREETING, 0);
  test_altcp_receive(GREETING, 1);
  test_altcp_receive(GREETING, 2);
  test_altcp_receive(GREETING, 3);
  test_altcp_receive(RETRY_GREETING, 0);
  test_altcp_receive(CLOSE_CONNECTED, 0);
  test_altcp_receive(ABORT_CONNECTED, 0);
  test_altcp_receive(EARLY_EOF, 0);
#endif
  start(&a);
  start(&b);
#if LWIP_INSTANCE_SHARED_MEMORY
  CHECK(lwip_instance_shared_shutdown() == ERR_USE);
#endif
  CHECK(a.interface.generation == b.interface.generation);
  CHECK(netif_get_index(&a.interface) == netif_get_index(&b.interface));
  CHECK(lwip_instance_enter(a.instance) == ERR_OK);
  CHECK(lwip_instance_enter(a.instance) == ERR_OK);
  CHECK(lwip_instance_enter(b.instance) == ERR_USE);
  CHECK(lwip_instance_destroy(a.instance) == ERR_INPROGRESS);
  lwip_instance_leave(a.instance);
  CHECK(lwip_instance_current() == a.instance);
  packet = pbuf_alloc(PBUF_RAW, 42, PBUF_POOL);
  CHECK(packet != NULL);
  lwip_instance_leave(a.instance);
  CHECK(lwip_instance_input(a.instance, packet, &b.interface) == ERR_ARG);
#if !LWIP_INSTANCE_SHARED_MEMORY
  CHECK(lwip_instance_input(b.instance, packet, &b.interface) == ERR_ARG);
#endif
  CHECK(lwip_instance_input(a.instance, packet, &a.interface) == ERR_OK);
  CHECK(a.received == 1 && b.received == 0 && lwip_instance_current() == NULL);

  test_addresses(&a, &b);
  test_timers(&a, &b);
#if !LWIP_SINGLE_NETIF
  test_address_change(&a);
#endif
  test_bindings(&a, &b);

#if LWIP_TCP_ACK_BATCH
  CHECK(lwip_instance_enter(a.instance) == ERR_OK);
  CHECK(tcp_ack_batch_begin() == ERR_OK);
  lwip_instance_leave(a.instance);
  CHECK(lwip_instance_poll(a.instance, 1) == ERR_INPROGRESS);
  CHECK(lwip_instance_quiesce(a.instance) == ERR_INPROGRESS);
  CHECK(lwip_instance_enter(b.instance) == ERR_OK);
  CHECK(tcp_ack_batch_end() == ERR_VAL);
  CHECK(tcp_ack_batch_begin() == ERR_OK && tcp_ack_batch_end() == ERR_OK);
  lwip_instance_leave(b.instance);
  CHECK(lwip_instance_enter(a.instance) == ERR_OK);
  CHECK(tcp_ack_batch_end() == ERR_OK);
  lwip_instance_leave(a.instance);
#endif
  CHECK(lwip_instance_quiesce(a.instance) == ERR_OK);
  CHECK(lwip_instance_next_timeout(a.instance) == SYS_TIMEOUTS_SLEEPTIME_INFINITE);
  CHECK(lwip_instance_poll(a.instance, 1) == ERR_INPROGRESS);
  CHECK(lwip_instance_enter(a.instance) == ERR_OK);
#if LWIP_TCP_ACK_BATCH
  CHECK(tcp_ack_batch_begin() == ERR_INPROGRESS);
#endif
  held = pbuf_alloc(PBUF_RAW, 16, PBUF_RAM);
  CHECK(held != NULL);
  CHECK(lwip_instance_input(a.instance, held, &a.interface) == ERR_INPROGRESS);
  lwip_instance_leave(a.instance);
#if !LWIP_INSTANCE_SHARED_MEMORY
  CHECK(lwip_instance_destroy(a.instance) == ERR_INPROGRESS);
#endif
  CHECK(lwip_instance_enter(a.instance) == ERR_OK);
  CHECK(pbuf_free(held) == 1);
  lwip_instance_leave(a.instance);
  CHECK(lwip_instance_destroy(a.instance) == ERR_OK && a.removed == 2);
  CHECK(lwip_instance_enter(a.instance) == ERR_ARG);
  free(a.storage);
  CHECK(lwip_instance_poll(b.instance, 2) == ERR_OK);
#if LWIP_INSTANCE_SHARED_MEMORY
  CHECK(lwip_instance_enter(b.instance) == ERR_OK);
  held = pbuf_alloc(PBUF_RAW, 16, PBUF_POOL);
  CHECK(held != NULL);
  lwip_instance_leave(b.instance);
#endif
  CHECK(lwip_instance_destroy(b.instance) == ERR_OK && b.removed == 1);
  free(b.storage);
#if LWIP_INSTANCE_SHARED_MEMORY
  /* The owner is gone, but shared storage remains live until the last
   * externally retained packet has been released. */
  CHECK(lwip_instance_shared_shutdown() == ERR_USE);
  CHECK(pbuf_free(held) == 1);
#endif
  CHECK(lwip_instance_current() == NULL);
}
