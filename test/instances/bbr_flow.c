/* SPDX-License-Identifier: BSD-3-Clause */
/* Two real TCP endpoints on an in-memory, full-duplex 2 Mbit/s link.
 * Each direction has 9 ms propagation delay and a finite FIFO of IP
 * packets. Only packet arrivals and the two stacks' own deadlines drive
 * the simulation. The receiver delays ACKs during the bulk transfer. */
#include "test.h"
#include "lwip/instance.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"

enum { port = 2020, mtu = 1000, propagation = 9000, us_per_byte = 4, segments = 3200, capacity = 32 };

struct packet {
  u64_t arrival;
  u16_t len;
  u8_t data[mtu];
};

struct link {
  u64_t busy_until;
  unsigned depth; /* shared FIFO in MTU-sized slots, zero for no loss */
};

struct endpoint {
  void *storage;
  lwip_instance_t *stack;
  struct netif netif;
  struct tcp_pcb *pcb;
  struct packet fifo[capacity];
  struct link path;
  struct link *shared;
  unsigned head, count, timer_sends;
  u32_t written, received, acknowledged, total;
  int single_mss;
};

static err_t
output(struct netif *netif, struct pbuf *p, const ip4_addr_t *destination)
{
  struct endpoint *peer = netif->state;
  struct link *link = peer->shared ? peer->shared : &peer->path;
  struct packet *packet = &peer->fifo[(peer->head + peer->count) % capacity];
  u64_t now = test_now_us();
  u64_t finish = LWIP_MAX(now, link->busy_until) + us_per_byte * p->tot_len;
  LWIP_UNUSED_ARG(destination);
  CHECK(netif->instance == lwip_instance_current());
  if (link->depth && finish - now > link->depth * mtu * us_per_byte) {
    return ERR_OK; /* dropped downstream of a successful handoff */
  }
  CHECK(peer->count < capacity && p->tot_len <= mtu);
  packet->len = pbuf_copy_partial(p, packet->data, p->tot_len, 0);
  CHECK(packet->len == p->tot_len);
  link->busy_until = finish;
  packet->arrival = finish + propagation;
  ++peer->count;
  return ERR_OK;
}

static err_t
setup(struct netif *netif)
{
  netif->name[0] = 'b';
  netif->name[1] = 'r';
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
  CHECK(self->stack && lwip_instance_enter(self->stack) == ERR_OK);
  IP4_ADDR(&address, 192, 0, 2, host);
  IP4_ADDR(&mask, 255, 255, 255, 0);
  CHECK(netif_add(&self->netif, &address, &mask, NULL, peer, setup, ip_input));
  netif_set_up(&self->netif);
  netif_set_link_up(&self->netif);
  lwip_instance_leave(self->stack);
}

/* Never run peer input from the output callback or lend it the sender's
 * pbuf. Deliver the frame in a separate turn on the destination owner. */
static void
dispatch(struct endpoint *self)
{
  struct endpoint *peer = self->netif.state;
  struct packet *packet = &self->fifo[self->head];
  if (self->count && packet->arrival == test_now_us()) {
    struct pbuf *p;
    /* Flush the last pair promptly. An unpaired delayed ACK can outlast
     * the tail-probe timer when the application stops writing. */
    int tail = peer->total > self->received && peer->total - self->received <= 2 * mtu;
    CHECK(lwip_instance_enter(self->stack) == ERR_OK);
    p = pbuf_alloc(PBUF_RAW, packet->len, PBUF_RAM);
    CHECK(p && pbuf_take(p, packet->data, packet->len) == ERR_OK);
    if (tail) {
      CHECK(tcp_ack_batch_begin() == ERR_OK);
    }
    CHECK(lwip_instance_input(self->stack, p, &self->netif) == ERR_OK);
    if (tail) {
      CHECK(tcp_ack_batch_end() == ERR_OK);
    }
    lwip_instance_leave(self->stack);
    self->head = (self->head + 1U) % capacity;
    --self->count;
  }
  if (!lwip_instance_next_timeout_us(self->stack)) {
    unsigned before = peer->count;
    CHECK(lwip_instance_poll(self->stack, 8) == ERR_OK);
    self->timer_sends += peer->count - before;
  }
}

static u64_t
next_event(struct endpoint *self)
{
  u64_t delay = lwip_instance_next_timeout_us(self->stack);
  if (self->count) {
    u64_t arrival = self->fifo[self->head].arrival;
    CHECK(arrival >= test_now_us());
    delay = LWIP_MIN(delay, arrival - test_now_us());
  }
  return delay;
}

static void
step(struct endpoint *tx, struct endpoint *rx)
{
  u64_t a = next_event(tx);
  u64_t b = next_event(rx);
  u64_t delay = LWIP_MIN(a, b);
  CHECK(delay <= 500000);
  test_advance_us((unsigned)delay);
  dispatch(tx);
  dispatch(rx);
}

static u8_t
pattern(u32_t offset)
{
  return (u8_t)(offset ^ (offset >> 8) ^ (offset >> 16));
}

static err_t
receive(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
  struct endpoint *rx = arg;
  struct pbuf *q;
  CHECK(err == ERR_OK && pcb == rx->pcb);
  if (!p) {
    return tcp_close(pcb);
  }
  for (q = p; q; q = q->next) {
    u16_t i;
    for (i = 0; i < q->len; ++i) {
      CHECK(((const u8_t *)q->payload)[i] == pattern(rx->received));
      ++rx->received;
    }
  }
  tcp_recved(pcb, p->tot_len);
  pbuf_free(p);
  return ERR_OK;
}

static err_t
accepted(void *arg, struct tcp_pcb *pcb, err_t err)
{
  struct endpoint *rx = arg;
  CHECK(err == ERR_OK && pcb);
  rx->pcb = pcb;
  tcp_arg(pcb, rx);
  tcp_recv(pcb, receive);
  return ERR_OK;
}

/* Normally fill the entire send buffer from the sent callback. The
 * single-MSS producer keeps just one segment awaiting transmission. */
static err_t
fill(void *arg, struct tcp_pcb *pcb, u16_t acked)
{
  struct endpoint *tx = arg;
  u8_t data[mtu];
  u16_t len = (u16_t)tcp_mss(pcb);
  tx->acknowledged += acked;
  CHECK(tx->acknowledged <= tx->written && len && len <= mtu);
  while (tcp_sndbuf(pcb) >= len && tx->written < tx->total && !(tx->single_mss && pcb->unsent)) {
    u16_t i;
    for (i = 0; i < len; ++i) {
      data[i] = pattern(tx->written + i);
    }
    CHECK(tcp_write(pcb, data, len, TCP_WRITE_FLAG_COPY) == ERR_OK);
    tx->written += len;
    if (tx->single_mss) {
      CHECK(tcp_output(pcb) == ERR_OK);
    }
  }
  return ERR_OK;
}

static void
connect_pair(struct endpoint *tx, struct endpoint *rx, u8_t algorithm)
{
  ip_addr_t address;
  struct tcp_pcb *listener;
  start(tx, rx, 1);
  start(rx, tx, 2);
  CHECK(lwip_instance_enter(rx->stack) == ERR_OK);
  listener = tcp_new();
  CHECK(listener && tcp_bind(listener, IP_ADDR_ANY, port) == ERR_OK);
  listener = tcp_listen(listener);
  CHECK(listener);
  tcp_arg(listener, rx);
  tcp_accept(listener, accepted);
  lwip_instance_leave(rx->stack);

  CHECK(lwip_instance_enter(tx->stack) == ERR_OK);
  tx->pcb = tcp_new();
  CHECK(tx->pcb && tcp_set_congestion_control(tx->pcb, algorithm) == ERR_OK);
  IP_ADDR4(&address, 192, 0, 2, 2);
  CHECK(tcp_connect(tx->pcb, &address, port, NULL) == ERR_OK);
  lwip_instance_leave(tx->stack);
  /* SYN, SYN-ACK and the final ACK all precede the first periodic tick. */
  step(tx, rx);
  step(tx, rx);
  step(tx, rx);
  CHECK(rx->pcb);
}

static void
observe(struct endpoint *tx, struct endpoint *rx, struct tcp_cc_info *info)
{
  step(tx, rx);
  CHECK(lwip_instance_enter(tx->stack) == ERR_OK);
  if (tx->single_mss) {
    /* Refill in the same clock tick as each paced departure. */
    CHECK(fill(tx, tx->pcb, 0) == ERR_OK);
  }
  CHECK(tcp_get_congestion_info(tx->pcb, info) == ERR_OK);
  lwip_instance_leave(tx->stack);
  CHECK(info->pacing_rate && !info->lost);
  CHECK(info->delivered == tx->acknowledged && info->delivered <= rx->received);
}

static void
restart_after_idle(struct endpoint *tx, struct endpoint *rx)
{
  struct tcp_cc_info info;
  u64_t resume = test_now_us() + 11000000U;
  unsigned turns = 0;
  /* Idle longer than the min-RTT filter. An idle sender has already
   * drained the queue, so the first new ACK should skip ProbeRTT. */
  while (test_now_us() < resume) {
    CHECK(++turns < 200);
    step(tx, rx);
  }
  CHECK(lwip_instance_enter(tx->stack) == ERR_OK);
  tx->total += 4U * tcp_mss(tx->pcb);
  CHECK(fill(tx, tx->pcb, 0) == ERR_OK);
  CHECK(tcp_output(tx->pcb) == ERR_OK);
  lwip_instance_leave(tx->stack);
  do {
    CHECK(++turns < 250);
    observe(tx, rx, &info);
    CHECK(info.mode == TCP_CC_PROBE_BW);
  } while (tx->acknowledged < tx->total);
  CHECK(info.delivered == tx->total && rx->received == tx->total && !info.in_flight);
}

static void
start_bulk(struct endpoint *tx, unsigned count)
{
  tx->total = (u32_t)tcp_mss(tx->pcb) * count;
  tcp_arg(tx->pcb, tx);
  tcp_sent(tx->pcb, fill);
  CHECK(fill(tx, tx->pcb, 0) == ERR_OK);
  CHECK(tcp_output(tx->pcb) == ERR_OK);
}

static void
start_scenario(void)
{
  /* The pacer uses microseconds, while loss detection uses milliseconds.
   * Start each independent link on a tick boundary so earlier tests cannot
   * shift the relative timing of packet arrivals and recovery deadlines. */
  test_advance_us(1000U - (unsigned)(test_now_us() % 1000U));
}

static void
transfer(u8_t algorithm, int single_mss)
{
  static const u8_t modes[] = { TCP_CC_STARTUP, TCP_CC_DRAIN, TCP_CC_PROBE_BW, TCP_CC_PROBE_RTT,
                                TCP_CC_PROBE_BW };
  struct endpoint *pair = calloc(2, sizeof(*pair));
  struct endpoint *tx = pair, *rx;
  struct tcp_cc_info info;
  unsigned phase = 0, turns = 0;
  u64_t start_us, probe_us = 0, elapsed;
  u32_t payload_rate;
  CHECK(pair);
  start_scenario();
  rx = pair + 1;
  tx->single_mss = single_mss;
  connect_pair(tx, rx, algorithm);
  CHECK(lwip_instance_enter(tx->stack) == ERR_OK);
  if (single_mss) {
    /* With timestamps the payload is 12 bytes below pcb->mss. Isolate
     * the pacer from Nagle's wait for an ACK of the previous segment. */
    tcp_nagle_disable(tx->pcb);
  }
  start_us = test_now_us();
  payload_rate = (u32_t)tcp_mss(tx->pcb) * 1000000U / (mtu * us_per_byte);
  start_bulk(tx, segments);
  CHECK(tcp_get_congestion_info(tx->pcb, &info) == ERR_OK && info.mode == TCP_CC_STARTUP);
  lwip_instance_leave(tx->stack);

  do {
    CHECK(++turns < segments * 8);
    observe(tx, rx, &info);
    elapsed = test_now_us() - start_us;
    CHECK(elapsed < 20000000);
    CHECK(info.algorithm == algorithm);
    /* A continuous supply should fill this path within a second, even
     * when the application replenishes just one segment at a time. */
    if (elapsed >= 1000000 && elapsed <= 8000000) {
      CHECK(info.mode == TCP_CC_PROBE_BW && !info.app_limited);
      CHECK(info.pacing_rate < 2U * payload_rate);
    }
    if (info.mode != modes[phase]) {
      ++phase;
      CHECK(phase < LWIP_ARRAYSIZE(modes) && info.mode == modes[phase]);
      if (info.mode == TCP_CC_PROBE_RTT) {
        probe_us = elapsed;
        CHECK(probe_us >= 9900000 && probe_us < 11000000);
        CHECK(info.cwnd <= 4 * mtu);
      } else if (probe_us) {
        CHECK(elapsed - probe_us >= 200000);
      }
    }
  } while (tx->acknowledged < tx->total);

  CHECK(rx->received == tx->total && info.in_flight == 0 && info.app_limited);
  CHECK(phase + 1U == LWIP_ARRAYSIZE(modes));
  CHECK(info.min_rtt_us >= 2 * propagation && info.min_rtt_us < 2 * propagation + 3 * mtu * us_per_byte);
  CHECK(info.bandwidth > payload_rate * 9U / 10U && info.bandwidth < payload_rate * 11U / 10U);
  CHECK((u64_t)rx->received * 1000000U / elapsed > payload_rate * 8U / 10U);
  CHECK(tx->timer_sends > segments / 4);
  restart_after_idle(tx, rx);

  CHECK(lwip_instance_enter(tx->stack) == ERR_OK);
  CHECK(tcp_close(tx->pcb) == ERR_OK);
  lwip_instance_leave(tx->stack);
  while (tx->count || rx->count) {
    CHECK(++turns < segments * 8);
    step(tx, rx);
  }
  CHECK(lwip_instance_destroy(tx->stack) == ERR_OK);
  CHECK(lwip_instance_destroy(rx->stack) == ERR_OK);
  free(tx->storage);
  free(rx->storage);
  free(pair);
}

/* Two simultaneous transfers with the same addresses on distinct
 * stacks. Only the two directions of the simulated link are shared.
 * Report verified bytes after warmup so mixed-controller fairness
 * remains visible without treating any particular split as a contract. */
static void
compete(u8_t first, u8_t second, unsigned depth)
{
  static const char *const names[] = { "classic", "bbr", "bbr3" };
  struct endpoint *e = calloc(4, sizeof(*e));
  struct link link[2] = { { 0, depth }, { 0, depth } };
  unsigned i, turns = 0, interval;
  u32_t bytes[2] = { 0, 0 };
  CHECK(e);
  start_scenario();
  connect_pair(&e[0], &e[1], first);
  connect_pair(&e[2], &e[3], second);
  for (i = 0; i < 4; ++i) {
    e[i].shared = &link[i % 2];
  }
  for (i = 0; i < 4; i += 2) {
    CHECK(lwip_instance_enter(e[i].stack) == ERR_OK);
    start_bulk(&e[i], 6000);
    lwip_instance_leave(e[i].stack);
  }
  for (interval = 0; interval < 2; ++interval) {
    u64_t end = test_now_us() + (interval ? 15000000U : 5000000U);
    while (test_now_us() < end) {
      u64_t delay = end - test_now_us();
      CHECK(++turns < 100000);
      for (i = 0; i < 4; ++i) {
        u64_t next = next_event(&e[i]);
        delay = LWIP_MIN(delay, next);
      }
      test_advance_us((unsigned)delay);
      for (i = 0; i < 4; ++i) {
        dispatch(&e[(i + 2U * (turns & 1U)) % 4]);
      }
    }
    for (i = 0; i < 2; ++i) {
      bytes[i] = e[2 * i + 1].received - bytes[i];
    }
  }
  printf("FIFO %u, %s %u B, %s %u B over 15 s\n", depth, names[first], (unsigned)bytes[0], names[second],
         (unsigned)bytes[1]);
  CHECK(bytes[0] + bytes[1] > 2500000);
  if (first == second) {
    CHECK(bytes[0] > 1000000 && bytes[1] > 1000000);
  }
  /* Destroy with queued and in-flight data, including pending timers. */
  for (i = 0; i < 4; ++i) {
    CHECK(lwip_instance_destroy(e[i].stack) == ERR_OK);
    free(e[i].storage);
  }
  free(e);
}

void
test_bbr_flow(void)
{
  transfer(TCP_CC_BBR, 0);
  transfer(TCP_CC_BBR3, 0);
  compete(TCP_CC_BBR, TCP_CC_BBR, 16);
  compete(TCP_CC_BBR3, TCP_CC_BBR3, 16);
  compete(TCP_CC_BBR, TCP_CC_BBR3, 16);
  compete(TCP_CC_BBR, TCP_CC_CLASSIC, 8);
  compete(TCP_CC_BBR3, TCP_CC_CLASSIC, 8);
  compete(TCP_CC_BBR, TCP_CC_CLASSIC, 64);
  compete(TCP_CC_BBR3, TCP_CC_CLASSIC, 64);
  transfer(TCP_CC_BBR, 1);
  transfer(TCP_CC_BBR3, 1);
}
