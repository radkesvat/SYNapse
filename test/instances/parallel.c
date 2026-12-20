/* Two owners run the same TCP and UDP endpoints with distinct payloads
   and timer deadlines. All traffic stays inside the test. */
#include "test.h"
#include "lwip/instance.h"
#include "lwip/ip.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
#include <pthread.h>
#include <string.h>

enum { server_port = 8080, client_port = 8081 };

struct pair {
  pthread_mutex_t lock;
  pthread_cond_t ready;
  unsigned arrivals;
  lwip_instance_t *stacks[2];
};

struct worker {
  struct pair *pair;
  u8_t index;
  u8_t tag;
  u8_t data[TCP_WND_UPDATE_THRESHOLD];
  struct netif netif;
  struct pbuf *reply;
  struct tcp_pcb *accepted;
  unsigned datagrams;
  unsigned received;
  unsigned timers;
};

/* A reusable two-party barrier, including on Unix ports without
   pthread_barrier_t. Each odd arrival waits for the next even one. */
static void
meet(struct pair *pair)
{
  unsigned arrival;
  CHECK(pthread_mutex_lock(&pair->lock) == 0);
  arrival = ++pair->arrivals;
  if (arrival & 1U) {
    while (pair->arrivals == arrival) {
      CHECK(pthread_cond_wait(&pair->ready, &pair->lock) == 0);
    }
  } else {
    CHECK(pthread_cond_signal(&pair->ready) == 0);
  }
  CHECK(pthread_mutex_unlock(&pair->lock) == 0);
}

static void
check_input(struct worker *worker)
{
  /* Hold both dispatches inside their callbacks with IP state live. */
  meet(worker->pair);
  CHECK(lwip_instance_user_data(lwip_instance_current()) == worker);
  CHECK(ip_current_netif() == &worker->netif);
}

static err_t
receive_tcp(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
  struct worker *worker = arg;
  CHECK(err == ERR_OK && pcb == worker->accepted && p != NULL);
  CHECK(worker->received + p->tot_len <= sizeof(worker->data));
  CHECK(pbuf_memcmp(p, 0, worker->data, p->tot_len) == 0);
  worker->received += p->tot_len;
  pbuf_free(p);
  return ERR_OK;
}

static err_t
accept_tcp(void *arg, struct tcp_pcb *pcb, err_t err)
{
  struct worker *worker = arg;
  CHECK(err == ERR_OK && pcb != NULL && pcb->remote_port == client_port);
  check_input(worker);
  worker->accepted = pcb;
  tcp_arg(pcb, arg);
  tcp_recv(pcb, receive_tcp);
  return ERR_OK;
}

static err_t
send_tcp(void *arg, struct tcp_pcb *pcb, err_t err)
{
  struct worker *worker = arg;
  CHECK(err == ERR_OK);
  CHECK(tcp_write(pcb, worker->data, sizeof(worker->data), TCP_WRITE_FLAG_COPY) == ERR_OK);
  return ERR_OK;
}

static void
receive_udp(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port)
{
  struct worker *worker = arg;
  ip_addr_t peer;
  IP_ADDR4(&peer, 192, 0, 2, 2);
  CHECK(port == server_port && pcb->local_port == server_port);
  check_input(worker);
  CHECK(ip_addr_eq(addr, &peer));
  CHECK(p != NULL && p->tot_len == 1 && pbuf_get_at(p, 0) == worker->tag);
  pbuf_free(p);
  ++worker->datagrams;
}

static err_t
echo_udp(struct netif *netif, struct pbuf *packet, const ip4_addr_t *dest)
{
  struct worker *worker = netif->state;
  struct ip_hdr *ip;
  CHECK(worker->reply == NULL);
  worker->reply = pbuf_clone(PBUF_RAW, PBUF_RAM, packet);
  CHECK(worker->reply != NULL && worker->reply->len >= IP_HLEN);
  ip = worker->reply->payload;
  CHECK(IPH_PROTO(ip) == IP_PROTO_UDP);
  /* Exchanging the addresses preserves both checksums. The source and
     destination ports are already equal. Deliver after output returns. */
  ip4_addr_copy(ip->dest, ip->src);
  ip4_addr_copy(ip->src, *dest);
  return ERR_OK;
}

static err_t
setup_netif(struct netif *netif)
{
  netif->name[0] = 't';
  netif->name[1] = 's';
  netif->mtu = 1500;
  netif->output = echo_udp;
  return ERR_OK;
}

static void
schedule_traffic(struct worker *worker)
{
  ip_addr_t local, peer;
  ip4_addr_t mask;
  struct udp_pcb *udp;
  struct tcp_pcb *listener, *client;
  struct pbuf *request;
  IP_ADDR4(&local, 192, 0, 2, 1);
  IP_ADDR4(&peer, 192, 0, 2, 2);
  IP4_ADDR(&mask, 255, 255, 255, 0);
  CHECK(netif_add(&worker->netif, ip_2_ip4(&local), &mask, NULL, worker, setup_netif, ip_input) != NULL);
  netif_set_default(&worker->netif);
  netif_set_up(&worker->netif);
  netif_set_link_up(&worker->netif);

  udp = udp_new();
  CHECK(udp != NULL && udp_bind(udp, &local, server_port) == ERR_OK);
  udp_recv(udp, receive_udp, worker);
  request = pbuf_alloc(PBUF_TRANSPORT, 1, PBUF_RAM);
  CHECK(request != NULL && pbuf_take(request, &worker->tag, 1) == ERR_OK);
  CHECK(udp_sendto(udp, request, &peer, server_port) == ERR_OK);
  pbuf_free(request);
  CHECK(worker->reply != NULL);

  /* TCP connects to this stack's listener through its loopback queue. */
  listener = tcp_new();
  CHECK(listener != NULL && tcp_bind(listener, &local, server_port) == ERR_OK);
  listener = tcp_listen(listener);
  CHECK(listener != NULL);
  tcp_arg(listener, worker);
  tcp_accept(listener, accept_tcp);
  client = tcp_new();
  CHECK(client != NULL && tcp_bind(client, &local, client_port) == ERR_OK);
  tcp_arg(client, worker);
  CHECK(tcp_connect(client, &local, server_port, send_tcp) == ERR_OK);
}

static void
timeout(void *arg)
{
  struct worker *worker = arg;
  CHECK(lwip_instance_user_data(lwip_instance_current()) == worker);
  ++worker->timers;
}

static void *
run(void *arg)
{
  struct worker *worker = arg;
  unsigned delay = 10 + worker->index;
  void *storage = malloc(lwip_instance_size());
  lwip_instance_t *owner, *other;
  ip4_addr_t ip;
  const char *outside;
  unsigned i;
  CHECK(storage != NULL);
  IP4_ADDR(&ip, 192, 0, 2, worker->index + 1);
  outside = ip4addr_ntoa(&ip);
  meet(worker->pair);
  CHECK(outside && strcmp(outside, worker->index ? "192.0.2.2" : "192.0.2.1") == 0);
  owner = lwip_instance_create(storage, lwip_instance_size(), worker);
  CHECK(owner != NULL && lwip_instance_enter(owner) == ERR_OK);
  worker->pair->stacks[worker->index] = owner;
  memset(worker->data, worker->tag, sizeof(worker->data));
  schedule_traffic(worker);
  sys_timeout(delay, timeout, worker);
  lwip_instance_leave(owner);
  meet(worker->pair);
  other = worker->pair->stacks[1 - worker->index];
  CHECK(lwip_instance_enter(other) == ERR_ARG);
  CHECK(lwip_instance_poll(other, 1) == ERR_ARG);
  CHECK(lwip_instance_input(other, worker->reply, &worker->netif) == ERR_ARG);
  CHECK(lwip_instance_current() == NULL);
  CHECK(lwip_instance_input(owner, worker->reply, &worker->netif) == ERR_OK);
  worker->reply = NULL;
  CHECK(worker->datagrams == 1);

  /* Consume the TCP handshake and payload one packet at a time. */
  for (i = 0; i < 16 && lwip_instance_next_timeout(owner) == 0; ++i) {
    CHECK(lwip_instance_poll(owner, 1) == ERR_OK);
  }
  CHECK(worker->received == sizeof(worker->data) && worker->timers == 0);
  CHECK(lwip_instance_next_timeout(owner) == delay);

  /* Return enough credit to trigger one explicit window update. In the
     batched build, hold both ACKs pending before either owner flushes. */
  CHECK(lwip_instance_enter(owner) == ERR_OK);
#if LWIP_TCP_ACK_BATCH
  CHECK(tcp_ack_batch_begin() == ERR_OK);
#endif
  tcp_recved32(worker->accepted, worker->received);
#if LWIP_TCP_ACK_BATCH
  CHECK(lwip_instance_next_timeout(owner) == delay);
  meet(worker->pair);
  CHECK(tcp_ack_batch_end() == ERR_OK);
#endif
  lwip_instance_leave(owner);
  CHECK(lwip_instance_next_timeout(owner) == 0);
  CHECK(lwip_instance_poll(owner, 1) == ERR_OK);
  CHECK(lwip_instance_next_timeout(owner) == delay);
  test_advance(delay);
  CHECK(lwip_instance_poll(owner, 1) == ERR_OK && worker->timers == 1);
  CHECK(lwip_instance_current() == NULL);
  /* Leave the PCBs and interface attached for protocol teardown. */
  CHECK(lwip_instance_quiesce(owner) == ERR_OK);
  CHECK(lwip_instance_destroy(owner) == ERR_OK);
  free(storage);
  return NULL;
}

void
test_parallel(void)
{
  struct pair pair = { 0 };
  struct worker workers[2] = { { .pair = &pair, .index = 0, .tag = 11 },
                               { .pair = &pair, .index = 1, .tag = 22 } };
  pthread_t threads[2];
  unsigned i;
  CHECK(pthread_mutex_init(&pair.lock, NULL) == 0);
  CHECK(pthread_cond_init(&pair.ready, NULL) == 0);
  for (i = 0; i < 2; ++i) {
    CHECK(pthread_create(&threads[i], NULL, run, &workers[i]) == 0);
  }
  for (i = 0; i < 2; ++i) {
    CHECK(pthread_join(threads[i], NULL) == 0);
  }
  CHECK(pthread_cond_destroy(&pair.ready) == 0);
  CHECK(pthread_mutex_destroy(&pair.lock) == 0);
}
