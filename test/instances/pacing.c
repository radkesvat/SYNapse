/* SPDX-License-Identifier: BSD-3-Clause */
/* Exercise credit arithmetic, deadline management and actual paced output
 * separately. The packet peer deliberately omits SACK and timestamps. */
#include "tcp_packet.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/tcp_pacing.h"
#include "lwip/sys.h"
#include "lwip/timeouts.h"

static void
init_pcb(struct tcp_pcb *pcb)
{
  memset(pcb, 0, sizeof(*pcb));
#if LWIP_MULTI_INSTANCE
  pcb->instance = lwip_instance_current();
#endif
  pcb->state = ESTABLISHED;
}

static void
consume(struct tcp_pcb *pcb, u32_t bytes)
{
  CHECK(tcp_pacing_allow(pcb, bytes));
  tcp_pacing_sent(pcb, bytes);
}

static void
credit(void)
{
  struct tcp_pcb pcb;
  init_pcb(&pcb);
  CHECK(tcp_pacing_allow(&pcb, 1000));
  tcp_pacing_set_rate(&pcb, 750000, 1000);
  /* A check with no successful transmission must not charge credit. */
  CHECK(tcp_pacing_allow(&pcb, 1000));
  consume(&pcb, 1000);
  CHECK(!tcp_pacing_allow(&pcb, 1000));
  CHECK(tcp_pacing_allow(&pcb, 0));
  CHECK(tcp_pacing_delay_ms(tcp_pacing_sleeptime_us()) == 2);
#ifdef TEST_CLOCK_US
  CHECK(tcp_pacing_sleeptime_us() == 1334);
#else
  CHECK(tcp_pacing_sleeptime_us() == 2000);
#endif
  /* Three more packets in four ms require carrying the fractional
   * credit after each late wake. */
  test_advance(2);
  consume(&pcb, 1000);
  CHECK(!tcp_pacing_allow(&pcb, 1000));
  test_advance(1);
  consume(&pcb, 1000);
  CHECK(!tcp_pacing_allow(&pcb, 1000));
  test_advance(1);
  consume(&pcb, 1000);
  CHECK(!tcp_pacing_allow(&pcb, 1000));

  /* Recompute an outstanding deadline without minting new credit. */
  tcp_pacing_set_rate(&pcb, 100000, 1000);
  CHECK(tcp_pacing_sleeptime_us() == 10000);
  test_advance(2);
  tcp_pacing_set_rate(&pcb, 200000, 1000);
  CHECK(tcp_pacing_sleeptime_us() == 4000);
  tcp_pacing_reset(&pcb);
  CHECK(tcp_pacing_sleeptime_us() == SYS_TIMEOUTS_SLEEPTIME_INFINITE_US);
  consume(&pcb, 1000);
  CHECK(!tcp_pacing_allow(&pcb, 1000));

  /* A late turn can spend one quantum. Disabling pacing unlinks the PCB. */
  test_advance(20);
  consume(&pcb, 1000);
  CHECK(!tcp_pacing_allow(&pcb, 1000));
  tcp_pacing_set_rate(&pcb, 0, 0);
  CHECK(tcp_pacing_sleeptime_us() == SYS_TIMEOUTS_SLEEPTIME_INFINITE_US);
  tcp_pacing_set_rate(&pcb, (u64_t)-1, 1);
  consume(&pcb, 1000);
  CHECK(!tcp_pacing_allow(&pcb, 1000));
  test_advance(2);
  consume(&pcb, 1000);
  CHECK(!tcp_pacing_allow(&pcb, 1000));
  tcp_pacing_cancel(&pcb);
}

static void
send_opportunity(void)
{
  struct tcp_pcb pcb;
  u64_t start, due;
  init_pcb(&pcb);
  tcp_pacing_set_rate(&pcb, 750000, 1000);
  consume(&pcb, 1000);
  start = tcp_now_us();
#ifdef TEST_CLOCK_US
  due = start + 1334;
#else
  due = start + 2000;
#endif
  CHECK(!tcp_pacing_missed_send(&pcb, start, 1000));
  CHECK(!tcp_pacing_missed_send(&pcb, due, 1000));
  CHECK(tcp_pacing_missed_send(&pcb, due + 1000, 1000));
  CHECK(pcb.pacing.stamp == start && !pcb.pacing.credit && !pcb.pacing.prev);
  CHECK(!tcp_pacing_allow(&pcb, 1000));
  CHECK(tcp_pacing_sleeptime_us() == due - start);
  /* A queued packet waiting for the event loop is still pending. */
  CHECK(!tcp_pacing_missed_send(&pcb, due + 1000, 1000));
  tcp_pacing_cancel(&pcb);
}

static void
late_wakeup(void)
{
  struct tcp_pcb pcb;
  init_pcb(&pcb);
  tcp_pacing_set_rate(&pcb, 1080000, 2920);
  consume(&pcb, 1448);
  consume(&pcb, 1448);
  CHECK(!tcp_pacing_allow(&pcb, 1448));
  /* A late wake has earned three payloads of credit. Only two fit the
   * quantum, even when timestamps make each payload smaller than MSS. */
  test_advance(4);
  consume(&pcb, 1448);
  consume(&pcb, 1448);
  CHECK(!tcp_pacing_allow(&pcb, 1448));
  CHECK(tcp_pacing_sleeptime_us() > 0);
  test_advance(1);
  consume(&pcb, 1448);
}

#if LWIP_TCP_CC && !defined(TEST_CLOCK_US)
static void
fractional_tick(void)
{
  static const unsigned packets[] = { 3, 2, 3, 2, 3 };
  struct tcp_pcb pcb;
  u32_t payload;
  unsigned i, j;
  init_pcb(&pcb);
  pcb.mss = 1460;
#if LWIP_TCP_TIMESTAMPS
  tcp_set_flags(&pcb, TF_TIMESTAMP);
#endif
  payload = (u32_t)tcp_mss(&pcb);
  /* Explicit burst limits stay exact. Only controller quanta adapt. */
  tcp_pacing_set_rate(&pcb, 2500U * payload, 2U * payload);
  CHECK(pcb.pacing.quantum == 2U * payload);
  /* Even one byte per second above two payloads per tick needs room
   * for an occasional third packet. An exact multiple needs no extra. */
  tcp_pacing_set_cc_rate(&pcb, 2000U * payload, 2U * pcb.mss, 65536U);
  CHECK(pcb.pacing.quantum == 2U * pcb.mss);
  tcp_pacing_set_cc_rate(&pcb, 2000U * payload + 1U, 2U * pcb.mss, 65536U);
  CHECK(pcb.pacing.quantum == 3U * payload);

  /* Spend the initial burst. A probe at 2.5 packets/ms must then
   * alternate between two and three packets on consecutive ticks. */
  tcp_pacing_set_cc_rate(&pcb, 2500U * payload, 2U * pcb.mss, 65536U);
  for (i = 0; i < LWIP_ARRAYSIZE(packets); ++i) {
    if (i) {
      test_advance(1);
    }
    for (j = 0; j < packets[i]; ++j) {
      consume(&pcb, payload);
    }
    CHECK(!tcp_pacing_allow(&pcb, payload) && tcp_pacing_sleeptime_us() == 1000);
  }
  CHECK(!pcb.pacing.credit);
  tcp_pacing_cancel(&pcb);
}
#endif

static void
arm(struct tcp_pcb *pcb, u32_t delay)
{
  if (delay) {
    tcp_pacing_set_rate(pcb, 1000000, delay);
    tcp_pacing_reset(pcb);
    consume(pcb, delay);
    CHECK(!tcp_pacing_allow(pcb, delay));
  } else {
    tcp_pacing_cancel(pcb);
  }
}

#if LWIP_TIMERS && !LWIP_TIMERS_CUSTOM
static void
notice(void *arg)
{
  unsigned *count = (unsigned *)arg;
  ++*count;
}

#if LWIP_MULTI_INSTANCE
static void
repeat(void *arg)
{
  notice(arg);
  CHECK(sys_timeout_try(0, repeat, arg) == ERR_OK);
}

static void
cancel_paced(void *arg)
{
  struct tcp_pcb *pcb = (struct tcp_pcb *)arg;
  CHECK(pcb->pacing.prev != NULL);
  tcp_pacing_cancel(pcb);
}

static void
cancel_at_deadline(void)
{
  struct tcp_pcb pcb;
  unsigned i;
  init_pcb(&pcb);
  /* The first timer cancels the waiting sender. A later tie must again
   * give the timer first choice, even without an intervening idle poll. */
  for (i = 0; i < 2; ++i) {
    arm(&pcb, 1000);
    CHECK(sys_timeout_try(1, cancel_paced, &pcb) == ERR_OK);
    test_advance(1);
    CHECK(lwip_instance_poll(lwip_instance_current(), 1) == ERR_OK);
    CHECK(!pcb.pacing.prev && lwip_instance_next_timeout_us(lwip_instance_current()) != 0);
  }
}
#else
static void
advance_clock(void *arg)
{
  LWIP_UNUSED_ARG(arg);
  test_advance(5);
}
#endif
#endif

static void
deadlines(void)
{
  enum { count = 97 };
  struct tcp_pcb *pcbs = calloc(count, sizeof(*pcbs));
  u32_t delays[count] = { 0 };
  unsigned i, j;
#if LWIP_TIMERS && !LWIP_TIMERS_CUSTOM
  unsigned fired = 0;
#if LWIP_MULTI_INSTANCE
  unsigned reserved = 0;
#endif
#endif
  CHECK(pcbs != NULL);
  for (i = 0; i < count; ++i) {
    init_pcb(&pcbs[i]);
  }
#if LWIP_TIMERS && !LWIP_TIMERS_CUSTOM
  sys_timeout(32, notice, &fired);
#if LWIP_MULTI_INSTANCE
  while (sys_timeout_try(500, notice, &fired) == ERR_OK) {
    CHECK(++reserved < MEMP_NUM_SYS_TIMEOUT);
  }
  CHECK(reserved > 0);
#endif
#endif
  /* Reorder equal deadlines, cancel internal nodes, and compare the
   * scheduler to a linear scan independently of its tree ordering. */
  for (i = 0; i < 13 * count; ++i) {
    u64_t expected = SYS_TIMEOUTS_SLEEPTIME_INFINITE_US;
    unsigned index = (i * 43) % count;
    delays[index] = (i % 5) ? (1 + (i * 11) % 31) * 1000 : 0;
    arm(&pcbs[index], delays[index]);
    for (j = 0; j < count; ++j) {
      struct tcp_pacing *p = &pcbs[j].pacing;
      if (delays[j]) {
        CHECK(p->prev && *p->prev == &pcbs[j]);
        expected = LWIP_MIN(expected, delays[j]);
      } else {
        CHECK(!p->prev && !p->next && !p->child);
      }
    }
    CHECK(tcp_pacing_sleeptime_us() == expected);
#if LWIP_TIMERS && !LWIP_TIMERS_CUSTOM
    expected = LWIP_MIN(expected, 32000);
    CHECK(sys_timeouts_sleeptime_us() == expected);
    CHECK(sys_check_timeouts() == expected / 1000);
#endif
#if LWIP_MULTI_INSTANCE
    CHECK(lwip_instance_next_timeout_us(lwip_instance_current()) == expected);
#endif
  }
  for (i = 0; i < count; ++i) {
    tcp_pacing_cancel(&pcbs[i]);
  }
  CHECK(tcp_pacing_sleeptime_us() == SYS_TIMEOUTS_SLEEPTIME_INFINITE_US);
  arm(&pcbs[0], 32000);
  arm(&pcbs[1], 32000);
  test_advance(32);
  CHECK(tcp_pacing_poll(0) == 0);
#if LWIP_TIMERS && !LWIP_TIMERS_CUSTOM
#if LWIP_MULTI_INSTANCE
  CHECK(lwip_instance_poll(lwip_instance_current(), 1) == ERR_OK);
  CHECK(fired == 1 && pcbs[0].pacing.prev && pcbs[1].pacing.prev);
  CHECK(lwip_instance_poll(lwip_instance_current(), 1) == ERR_OK);
  CHECK(lwip_instance_next_timeout(lwip_instance_current()) == 0);
  CHECK((pcbs[0].pacing.prev != NULL) != (pcbs[1].pacing.prev != NULL));
  CHECK(lwip_instance_poll(lwip_instance_current(), 1) == ERR_OK);
  while (reserved) {
    sys_untimeout(notice, &fired);
    --reserved;
  }
#else
  sys_check_timeouts();
#endif
  CHECK(fired == 1);
#else
  CHECK(tcp_pacing_poll(1) == 1 && tcp_pacing_sleeptime_us() == 0);
  CHECK(tcp_pacing_poll(4) == 1);
#endif
  CHECK(!pcbs[0].pacing.prev && !pcbs[1].pacing.prev);
  free(pcbs);
}

#if LWIP_MULTI_INSTANCE
static void
isolation(void)
{
  lwip_instance_t *owner = lwip_instance_current();
  lwip_instance_t *other;
  void *storage = malloc(lwip_instance_size());
  struct tcp_pcb first, second;
  CHECK(storage);
  init_pcb(&first);
  arm(&first, 6000);
  lwip_instance_leave(owner);
  other = lwip_instance_create(storage, lwip_instance_size(), NULL);
  CHECK(other && lwip_instance_enter(other) == ERR_OK);
  CHECK(tcp_pacing_sleeptime_us() == SYS_TIMEOUTS_SLEEPTIME_INFINITE_US);
  init_pcb(&second);
  arm(&second, 2000);
  lwip_instance_leave(other);
  CHECK(lwip_instance_next_timeout_us(other) == 2000);
  CHECK(lwip_instance_next_timeout_us(owner) == 6000);
  CHECK(lwip_instance_quiesce(other) == ERR_OK);
  test_advance(2);
  CHECK(lwip_instance_next_timeout_us(other) == SYS_TIMEOUTS_SLEEPTIME_INFINITE_US);
  CHECK(lwip_instance_enter(other) == ERR_OK);
  CHECK(tcp_pacing_poll(1) == 0 && second.pacing.prev);
  tcp_pacing_cancel(&second);
  lwip_instance_leave(other);
  CHECK(lwip_instance_destroy(other) == ERR_OK);
  free(storage);
  CHECK(lwip_instance_enter(owner) == ERR_OK);
  CHECK(tcp_pacing_sleeptime_us() == 4000);
  tcp_pacing_cancel(&first);
}
#endif

struct observer {
  unsigned sent, acks, refuse;
  u32_t next;
};

static err_t
output(struct netif *netif, struct pbuf *p, const ip4_addr_t *destination)
{
  struct observer *o = netif->state;
  struct tcp_hdr header;
  u16_t len;
  LWIP_UNUSED_ARG(destination);
  CHECK(pbuf_copy_partial(p, &header, TCP_HLEN, IP_HLEN) == TCP_HLEN);
  len = p->tot_len - IP_HLEN - TCPH_HDRLEN_BYTES(&header);
  if (len) {
    CHECK(lwip_ntohl(header.seqno) == o->next);
    if (o->refuse) {
      --o->refuse;
      return ERR_MEM;
    }
    o->next += len;
    ++o->sent;
  } else if (TCPH_FLAGS(&header) == TCP_ACK) {
    ++o->acks;
  }
  return ERR_OK;
}

static err_t
init_netif(struct netif *netif)
{
  netif->name[0] = 'p';
  netif->name[1] = 'c';
  netif->mtu = 1500;
  netif->output = output;
  return ERR_OK;
}

static void
poll_one(void)
{
#if LWIP_MULTI_INSTANCE
  CHECK(lwip_instance_poll(lwip_instance_current(), 1) == ERR_OK);
#elif LWIP_TIMERS && !LWIP_TIMERS_CUSTOM
  sys_check_timeouts();
#else
  CHECK(tcp_pacing_poll(1) == 1);
#endif
}

static void
paced_output(void)
{
  static const u8_t data[4 * TCP_MSS] = { 0 };
  struct netif netif = { 0 };
  struct observer o = { 0 };
  ip4_addr_t address, mask;
  ip_addr_t peer;
  struct tcp_pcb *pcb;
  u16_t size;
  IP_ADDR4(&peer, 10, 0, 0, 2);
  IP4_ADDR(&address, 10, 0, 0, 1);
  IP4_ADDR(&mask, 255, 255, 255, 0);
  CHECK(netif_add(&netif, &address, &mask, NULL, &o, init_netif, ip_input) != NULL);
  netif_set_up(&netif);
  netif_set_link_up(&netif);
  pcb = tcp_new();
  CHECK(pcb);
#if LWIP_TCP_CC
  CHECK(tcp_set_congestion_control(pcb, TCP_CC_CLASSIC) == ERR_OK);
#endif
  tcp_bind_netif(pcb, &netif);
  CHECK(tcp_connect(pcb, &peer, 80, NULL) == ERR_OK);
  test_tcp_input(&netif, test_tcp_packet(&netif, ip_2_ip4(&peer), pcb->local_port, 500, pcb->snd_nxt, 65535,
                                         TCP_SYN | TCP_ACK, NULL, 0, 0));
  CHECK(pcb->state == ESTABLISHED);
  size = tcp_mss(pcb);
  CHECK(size && size <= TCP_MSS);
  o.next = pcb->snd_nxt;
  o.acks = 0;
#ifdef TEST_CLOCK_US
  tcp_pacing_set_rate(pcb, size * 4000U, size);
#else
  tcp_pacing_set_rate(pcb, size * 1000U, size);
#endif
  CHECK(tcp_write(pcb, data, (u16_t)(4 * size), TCP_WRITE_FLAG_COPY) == ERR_OK);
  CHECK(tcp_output(pcb) == ERR_OK && o.sent == 1);
  /* A cumulative ACK can leave a paced sender with only unsent data.
   * A mandatory ACK must still go out immediately without losing its wake. */
  test_tcp_input(&netif, test_tcp_packet(&netif, ip_2_ip4(&peer), pcb->local_port, 501, o.next, 65535,
                                         TCP_ACK, NULL, 0, 0));
  CHECK(!pcb->unacked && pcb->unsent);
  tcp_set_flags(pcb, TF_ACK_NOW);
  CHECK(tcp_output(pcb) == ERR_OK && o.sent == 1 && o.acks == 1);
#if LWIP_TIMERS && !LWIP_TIMERS_CUSTOM
  CHECK(sys_timeouts_sleeptime() == 1);
#endif
#ifdef TEST_CLOCK_US
  CHECK(tcp_pacing_sleeptime_us() == 250);
  test_advance_us(249);
#if LWIP_MULTI_INSTANCE
  CHECK(lwip_instance_next_timeout_us(lwip_instance_current()) == 1);
#endif
  CHECK(tcp_pacing_poll(1) == 0);
  test_advance_us(1);
#else
  test_advance(1);
#endif
  o.refuse = 1;
  poll_one();
  CHECK(o.sent == 1 && !o.refuse && tcp_pacing_sleeptime_us() == 1000);
#if LWIP_TIMERS && !LWIP_TIMERS_CUSTOM
#if LWIP_MULTI_INSTANCE
  {
    /* A callback that keeps the ordinary timer list ready must not starve
     * the retry when the owner budgets just one callback per turn. */
    unsigned fired = 0;
    CHECK(sys_timeout_try(0, repeat, &fired) == ERR_OK);
    test_advance(1);
    poll_one();
    CHECK(fired == 1 && o.sent == 1 && lwip_instance_next_timeout_us(lwip_instance_current()) == 0);
    poll_one();
    CHECK(fired == 1 && o.sent == 2);
    sys_untimeout(repeat, &fired);
  }
#else
  /* The retry becomes due during an ordinary callback. Keep the dispatch
   * cutoff fixed, but return the remaining delay as of callback completion. */
  sys_timeout(0, advance_clock, NULL);
  CHECK(sys_check_timeouts() == 0);
  CHECK(o.sent == 1 && tcp_pacing_sleeptime_us() == 0);
  poll_one();
#endif
#else
  test_advance(1);
  poll_one();
#endif
  CHECK(o.sent == 2 && pcb->unsent && pcb->pacing.prev);
  tcp_abort(pcb);
  CHECK(tcp_pacing_sleeptime_us() == SYS_TIMEOUTS_SLEEPTIME_INFINITE_US);
  netif_remove(&netif);
#ifdef TEST_CLOCK_US
  test_advance_us(750);
#endif
}

void
test_pacing(void)
{
  u32_t start = sys_now();
  u64_t before;
  test_advance(0xfffffff0U - start);
  before = tcp_now_us();
  deadlines();
  CHECK(tcp_now_us() - before == 32000);
  credit();
  send_opportunity();
  late_wakeup();
#if LWIP_TCP_CC && !defined(TEST_CLOCK_US)
  fractional_tick();
#endif
#if LWIP_MULTI_INSTANCE
  isolation();
#if LWIP_TIMERS && !LWIP_TIMERS_CUSTOM
  cancel_at_deadline();
#endif
#endif
  paced_output();
}
