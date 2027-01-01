/* Two independent TCP stacks connected by an in-memory IPv4 link.
 * Both run on one thread. See doc/instances.md for the owner contract. */
#include "lwip/instance.h"
#include "lwip/ip.h"
#include "lwip/sys.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include <stdio.h>
#include <stdlib.h>

#define REQUIRE(expr)                                                                                        \
  do {                                                                                                       \
    if (!(expr)) {                                                                                           \
      fprintf(stderr, "failed: %s\n", #expr);                                                                \
      exit(1);                                                                                               \
    }                                                                                                        \
  } while (0)

enum { port = 2020, mtu = 1500, burst = 8 };
struct frame {
  u16_t length;
  u8_t bytes[mtu];
};

struct endpoint {
  void *storage;
  lwip_instance_t *stack;
  struct netif interface;
  struct frame pending[burst];
  unsigned count;
  unsigned received;
  unsigned acknowledged;
};

static u32_t clock_ms;

u32_t
sys_now(void)
{
  return clock_ms;
}

/* The Unix port requests randomness. This simulation has no external peers. */
unsigned int
lwip_port_rand(void)
{
  return (unsigned int)rand();
}

/* Queue bytes in application storage. A private pbuf belongs to its
 * allocating stack. Never switch stacks or inject input from output. */
static err_t
output(struct netif *netif, struct pbuf *p, const ip4_addr_t *dest)
{
  struct endpoint *peer = netif->state;
  struct frame *frame;
  LWIP_UNUSED_ARG(dest);
  if (peer->count == burst || p->tot_len > mtu) {
    return ERR_BUF;
  }
  frame = &peer->pending[peer->count++];
  frame->length = pbuf_copy_partial(p, frame->bytes, p->tot_len, 0);
  return ERR_OK;
}

static err_t
setup(struct netif *netif)
{
  netif->name[0] = 'i';
  netif->name[1] = 'p';
  netif->mtu = mtu;
  netif->output = output;
  return ERR_OK;
}

static void
start(struct endpoint *self, struct endpoint *peer, unsigned host)
{
  ip4_addr_t address, mask;
  size_t size = lwip_instance_size();
  self->storage = malloc(size);
  self->stack = lwip_instance_create(self->storage, size, self);
  REQUIRE(self->stack && lwip_instance_enter(self->stack) == ERR_OK);
  IP4_ADDR(&address, 192, 0, 2, host);
  IP4_ADDR(&mask, 255, 255, 255, 0);
  REQUIRE(netif_add(&self->interface, &address, &mask, NULL, peer, setup, ip_input));
  netif_set_up(&self->interface);
  netif_set_link_up(&self->interface);
  lwip_instance_leave(self->stack);
}

static err_t
receive(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
  struct endpoint *self = arg;
  REQUIRE(err == ERR_OK && self == lwip_instance_user_data(lwip_instance_current()));
  if (!p) {
    return tcp_close(pcb);
  }
  self->received += p->tot_len;
  tcp_recved(pcb, p->tot_len);
  pbuf_free(p);
  return ERR_OK;
}

static err_t
sent(void *arg, struct tcp_pcb *pcb, u16_t bytes)
{
  struct endpoint *self = arg;
  LWIP_UNUSED_ARG(pcb);
  self->acknowledged += bytes;
  return ERR_OK;
}

static err_t
accept_client(void *arg, struct tcp_pcb *pcb, err_t err)
{
  REQUIRE(err == ERR_OK && pcb);
  tcp_arg(pcb, arg);
  tcp_recv(pcb, receive);
  return ERR_OK;
}

/* One bounded event-loop turn. Input and poll select the instance
 * internally. Enter here as well for the raw ACK and allocator calls. */
static void
deliver(struct endpoint *self)
{
  unsigned i;
  REQUIRE(lwip_instance_enter(self->stack) == ERR_OK);
  REQUIRE(tcp_ack_batch_begin() == ERR_OK);
  for (i = 0; i < self->count; ++i) {
    const struct frame *frame = &self->pending[i];
    struct pbuf *p = pbuf_alloc(PBUF_RAW, frame->length, PBUF_RAM);
    if (p && (pbuf_take(p, frame->bytes, frame->length) != ERR_OK ||
              lwip_instance_input(self->stack, p, &self->interface) != ERR_OK)) {
      pbuf_free(p);
    }
  }
  self->count = 0;
  REQUIRE(tcp_ack_batch_end() == ERR_OK);
  lwip_instance_leave(self->stack);
  if (lwip_instance_next_timeout(self->stack) == 0) {
    REQUIRE(lwip_instance_poll(self->stack, burst) == ERR_OK);
  }
  ++clock_ms;
}

static void
stop(struct endpoint *self)
{
  REQUIRE(lwip_instance_quiesce(self->stack) == ERR_OK);
  REQUIRE(lwip_instance_destroy(self->stack) == ERR_OK);
  free(self->storage);
}

int
main(void)
{
  static struct endpoint client, server;
  static const char data[4 * TCP_MSS] = "ACK batching";
  struct tcp_pcb *listener, *sender;
  ip_addr_t address;
  unsigned segments = 0, batches = 0;
  start(&client, &server, 1);
  start(&server, &client, 2);
  REQUIRE(lwip_instance_enter(server.stack) == ERR_OK);
  listener = tcp_new();
  REQUIRE(listener && tcp_bind(listener, IP_ADDR_ANY, port) == ERR_OK);
  listener = tcp_listen(listener);
  REQUIRE(listener);
  tcp_arg(listener, &server);
  tcp_accept(listener, accept_client);
  lwip_instance_leave(server.stack);

  REQUIRE(lwip_instance_enter(client.stack) == ERR_OK);
  sender = tcp_new();
  IP_ADDR4(&address, 192, 0, 2, 2);
  REQUIRE(sender && tcp_connect(sender, &address, port, NULL) == ERR_OK);
  lwip_instance_leave(client.stack);
  deliver(&server);
  deliver(&client);
  deliver(&server);

  REQUIRE(lwip_instance_enter(client.stack) == ERR_OK);
  tcp_arg(sender, &client);
  tcp_sent(sender, sent);
  REQUIRE(tcp_write(sender, data, sizeof(data), TCP_WRITE_FLAG_COPY) == ERR_OK);
  REQUIRE(tcp_output(sender) == ERR_OK);
  lwip_instance_leave(client.stack);

  /* The first congestion window may hold only part of the transfer.
   * Each ACK credits the sender and can release the next burst. */
  while (client.acknowledged < sizeof(data)) {
    unsigned previous = server.received;
    REQUIRE(server.count > 0);
    segments += server.count;
    deliver(&server);
    REQUIRE(server.received > previous && client.count == 1);
    deliver(&client);
    REQUIRE(client.acknowledged == server.received);
    ++batches;
  }
  REQUIRE(client.acknowledged == sizeof(data));
  printf("Two stacks, %u TCP data segments, %u cumulative ACK%s (%u bytes).\n", segments, batches,
         batches == 1 ? "" : "s", client.acknowledged);

  REQUIRE(lwip_instance_enter(client.stack) == ERR_OK);
  REQUIRE(tcp_close(sender) == ERR_OK);
  lwip_instance_leave(client.stack);
  deliver(&server);
  deliver(&client);
  deliver(&server);
  stop(&server);
  stop(&client);
  return 0;
}
