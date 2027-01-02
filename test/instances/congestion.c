/* SPDX-License-Identifier: BSD-3-Clause */
/* Drive actual TCP input and output, including fallback recovery when a
 * peer does not negotiate SACK. All expectations are payload byte counts. */
#include "tcp_packet.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/tcp_rack.h"
#include "lwip/sys.h"
#include "lwip/timeouts.h"

enum { local_port = 3212, remote_seq = 700, rtt_ms = 20 };

struct connection {
  struct netif netif;
  struct tcp_pcb *pcb;
  ip_addr_t peer;
  u32_t base, last_seq, first_ts, echo;
  unsigned sent, refuse;
  u16_t size, window;
  u8_t algorithm, sack;
};

static err_t
output(struct netif *netif, struct pbuf *p, const ip4_addr_t *dst)
{
  struct connection *c = netif->state;
  struct tcp_hdr header;
  LWIP_UNUSED_ARG(dst);
  CHECK(pbuf_copy_partial(p, &header, TCP_HLEN, IP_HLEN) == TCP_HLEN);
  if (p->tot_len > IP_HLEN + TCPH_HDRLEN_BYTES(&header)) {
    if (c->refuse) {
      --c->refuse;
      return ERR_MEM;
    }
    if (!c->sent++) {
      c->first_ts = sys_now();
    }
    c->last_seq = lwip_ntohl(header.seqno);
  }
  return ERR_OK;
}

static err_t
setup(struct netif *netif)
{
  netif->name[0] = 'c';
  netif->name[1] = 'c';
  netif->mtu = 1500;
  netif->output = output;
  return ERR_OK;
}

#if LWIP_TCP_SACK_IN || LWIP_TCP_TIMESTAMPS
static void
put_word(u8_t *p, u32_t v)
{
  v = lwip_htonl(v);
  memcpy(p, &v, sizeof(v));
}
#endif

static void
input(struct connection *c, u8_t flags, u32_t ackno, u32_t left, u32_t right)
{
  u8_t options[40] = { 2, 4, 3, 232 }; /* MSS 1000 */
  unsigned n = (flags & TCP_SYN) ? 4 : 0;
#if LWIP_TCP_SACK_IN
  if (c->sack && (flags & TCP_SYN)) {
    options[n++] = 1;
    options[n++] = 1;
    options[n++] = 4;
    options[n++] = 2;
  }
  if (left != right) {
    options[n++] = 1;
    options[n++] = 1;
    options[n++] = 5;
    options[n++] = 10;
    put_word(options + n, left);
    put_word(options + n + 4, right);
    n += 8;
  }
#else
  CHECK(left == right);
#endif
#if LWIP_TCP_TIMESTAMPS
  options[n++] = 1;
  options[n++] = 1;
  options[n++] = 8;
  options[n++] = 10;
  put_word(options + n, sys_now());
  put_word(options + n + 4, c->echo);
  n += 8;
#endif
  test_tcp_input(&c->netif,
                 test_tcp_packet(&c->netif, ip_2_ip4(&c->peer), local_port, remote_seq + !(flags & TCP_SYN),
                                 ackno, c->window, flags, options, (u8_t)n, 0));
}

static err_t
accepted(void *arg, struct tcp_pcb *pcb, err_t err)
{
  struct connection *c = arg;
  struct tcp_cc_info info;
  CHECK(err == ERR_OK && pcb);
  CHECK(tcp_get_congestion_control(pcb) == c->algorithm);
  CHECK(tcp_get_congestion_info(pcb, &info) == ERR_OK && info.mode == TCP_CC_STARTUP);
  CHECK(tcp_set_congestion_control(pcb, TCP_CC_CLASSIC) == ERR_OK);
  CHECK(!pcb->pacing.rate && pcb->ssthresh == TCP_SND_BUF);
  CHECK(tcp_set_congestion_control(pcb, c->algorithm) == ERR_OK);
  c->pcb = pcb;
  return ERR_OK;
}

static void
open_peer(struct connection *c, u8_t algorithm, int passive, int sack)
{
  struct tcp_pcb *pcb;
  struct tcp_cc_info info;
  ip4_addr_t address, mask;
  memset(c, 0, sizeof(*c));
  c->algorithm = algorithm;
  c->sack = (u8_t)sack;
  c->window = 65535;
  IP_ADDR4(&c->peer, 192, 0, 2, 2);
  IP4_ADDR(&address, 192, 0, 2, 1);
  IP4_ADDR(&mask, 255, 255, 255, 0);
  CHECK(netif_add(&c->netif, &address, &mask, NULL, c, setup, ip_input));
  netif_set_up(&c->netif);
  netif_set_link_up(&c->netif);
  pcb = tcp_new();
  CHECK(pcb && tcp_get_congestion_control(pcb) == TCP_DEFAULT_CC);
  CHECK(tcp_set_congestion_control(pcb, 255) == ERR_VAL);
#if !LWIP_TCP_BBR
  CHECK(tcp_set_congestion_control(pcb, TCP_CC_BBR) == ERR_VAL);
#endif
#if !LWIP_TCP_BBR3
  CHECK(tcp_set_congestion_control(pcb, TCP_CC_BBR3) == ERR_VAL);
#endif
  CHECK(tcp_get_congestion_control(pcb) == TCP_DEFAULT_CC);
  CHECK(tcp_set_congestion_control(pcb, algorithm) == ERR_OK);
  tcp_bind_netif(pcb, &c->netif);
  CHECK(tcp_bind(pcb, IP_ADDR_ANY, local_port) == ERR_OK);
  if (passive) {
    struct tcp_pcb *listener = tcp_listen(pcb);
    CHECK(listener && tcp_get_congestion_control(listener) == algorithm);
    CHECK(tcp_get_congestion_info(listener, &info) == ERR_ARG);
    tcp_arg(listener, c);
    tcp_accept(listener, accepted);
    input(c, TCP_SYN, 0, 0, 0);
    CHECK(tcp_active_pcbs && tcp_active_pcbs->state == SYN_RCVD);
    test_advance(rtt_ms);
    input(c, TCP_ACK, tcp_active_pcbs->snd_nxt, 0, 0);
    CHECK(tcp_close(listener) == ERR_OK);
    pcb = c->pcb;
  } else {
    c->pcb = pcb;
    CHECK(tcp_connect(pcb, &c->peer, 80, NULL) == ERR_OK);
    test_advance(rtt_ms);
    input(c, TCP_SYN | TCP_ACK, pcb->snd_nxt, 0, 0);
  }
  CHECK(pcb && pcb->state == ESTABLISHED && pcb->mss == 1000);
  CHECK(tcp_get_congestion_info(pcb, &info) == ERR_OK && info.algorithm == algorithm);
  if (algorithm == TCP_CC_CLASSIC) {
    CHECK(!info.mode && !info.pacing_rate);
  } else {
    CHECK(info.mode == TCP_CC_STARTUP && info.pacing_rate && info.min_rtt_us == rtt_ms * 1000U);
  }
  CHECK(!info.in_flight && !info.delivered && !info.lost);
  c->base = pcb->snd_nxt;
  c->size = (u16_t)tcp_mss(pcb);
  tcp_nagle_disable(pcb);
}

static void
stop(struct connection *c)
{
  tcp_abort(c->pcb);
  CHECK(tcp_pacing_sleeptime_us() == SYS_TIMEOUTS_SLEEPTIME_INFINITE_US);
  netif_remove(&c->netif);
}

static void
queue(struct connection *c, unsigned segments)
{
  static const u8_t data[4 * TCP_MSS] = { 0 };
  CHECK(segments <= 4);
  CHECK(tcp_write(c->pcb, data, (u16_t)(c->size * segments), TCP_WRITE_FLAG_COPY) == ERR_OK);
}

static void
flush(struct connection *c)
{
  unsigned n = 0;
  u64_t delay;
  CHECK(tcp_output(c->pcb) == ERR_OK);
  while ((delay = tcp_pacing_sleeptime_us()) != SYS_TIMEOUTS_SLEEPTIME_INFINITE_US) {
    CHECK(++n <= 8 && delay <= 100000);
#ifdef TEST_CLOCK_US
    test_advance_us((unsigned)delay);
#else
    test_advance((unsigned)((delay + 999U) / 1000U));
#endif
    CHECK(tcp_pacing_poll(1) == 1);
  }
}

static void
application_supply(u8_t algorithm)
{
  struct connection c;
  open_peer(&c, algorithm, 0, 0);
  /* Two segments can leave together, then one every two milliseconds.
   * Exercise an immediate refill with burst credit, a write before the
   * deadline and a write exactly on the deadline. */
  tcp_pacing_set_rate(c.pcb, 500U * c.size, 2U * c.size);
  queue(&c, 1);
  flush(&c);
  CHECK(c.sent == 1 && !c.pcb->cc.app_limited);
#ifdef TEST_CLOCK_US
  /* The clock can advance inside one application burst. */
  test_advance_us(10);
#endif
  queue(&c, 1);
  flush(&c);
  CHECK(c.sent == 2 && !c.pcb->cc.app_limited);
  test_advance(1);
  queue(&c, 1);
  CHECK(!c.pcb->cc.app_limited && !c.pcb->pacing.prev);
  flush(&c);
  CHECK(c.sent == 3 && !c.pcb->cc.app_limited);
  test_advance(2);
  queue(&c, 1);
  flush(&c);
  CHECK(c.sent == 4 && !c.pcb->cc.app_limited);

  /* This ACK opens the congestion window. Replenishment in the same
   * tick must not be blamed for time spent waiting for that window. */
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.pcb->snd_nxt, 0, 0);
  CHECK(!c.pcb->cc.app_limited);
  queue(&c, 1);
  flush(&c);
  CHECK(c.sent == 5 && !c.pcb->cc.app_limited);

  /* An actual pause marks the previous flight until delivery advances
   * beyond it. An ACK can discover the gap before the next write. */
  test_advance(rtt_ms);
  queue(&c, 1);
  CHECK(c.pcb->cc.app_limited == 5U * c.size);
  flush(&c);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.base + 5U * c.size, 0, 0);
  CHECK(c.pcb->cc.app_limited == 6U * c.size);
  queue(&c, 1);
  flush(&c);
  queue(&c, 4);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.base + 7U * c.size, 0, 0);
  CHECK(!c.pcb->cc.app_limited);
  stop(&c);
}

static void
window_reopens(u8_t algorithm)
{
  struct connection c;
  open_peer(&c, algorithm, 0, 0);
  c.window = c.size;
  input(&c, TCP_ACK, c.base, 0, 0);
  queue(&c, 1);
  flush(&c);
  test_advance(rtt_ms);
  c.window = 2U * c.size;
  input(&c, TCP_ACK, c.base, 0, 0);
  CHECK(!c.pcb->cc.app_limited);
  queue(&c, 1);
  flush(&c);
  CHECK(c.sent == 2 && !c.pcb->cc.app_limited);
  stop(&c);
}

static void
send_buffer_full(u8_t algorithm)
{
  struct connection c;
  open_peer(&c, algorithm, 0, 0);
  /* The path can carry more than the local send buffer. An application
   * producing whole segments must wait for ACKs to free space. */
  c.pcb->cwnd = TCP_SND_BUF + c.size;
  while (tcp_sndbuf(c.pcb) >= c.size) {
    queue(&c, 1);
    flush(&c);
  }
  CHECK(!c.pcb->unsent && !c.pcb->cc.app_limited);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.pcb->snd_nxt, 0, 0);
  CHECK(!c.pcb->cc.app_limited);
#ifdef TEST_CLOCK_US
  /* Returning from packet input to the writer takes a few microseconds. */
  test_advance_us(10);
#endif
  queue(&c, 1);
  flush(&c);
  CHECK(!c.pcb->cc.app_limited);
  stop(&c);
}

static void
initial_idle(u8_t algorithm)
{
  struct connection c;
  open_peer(&c, algorithm, 0, 0);
  /* The application can leave the very first opportunity unused too.
   * Its idle period already drained the path before the RTT window aged. */
  test_advance(11000);
  queue(&c, 4);
  CHECK(c.pcb->cc.app_limited == 1);
  flush(&c);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.pcb->snd_nxt, 0, 0);
  CHECK(c.pcb->cc.mode == TCP_CC_STARTUP && !c.pcb->cc.app_limited);
  stop(&c);
}

static void
partial_delivery(u8_t algorithm)
{
  struct connection c;
  struct tcp_cc_info info;
  open_peer(&c, algorithm, 1, 0);
  queue(&c, 2);
  c.refuse = 1;
  CHECK(tcp_output(c.pcb) == ERR_MEM && !c.sent && !c.pcb->cc.in_flight);
  flush(&c);
  CHECK(c.sent == 2 && c.pcb->cc.in_flight == 2U * c.size);
  CHECK(tcp_set_congestion_control(c.pcb, TCP_CC_CLASSIC) == ERR_USE);
  CHECK(tcp_get_congestion_control(c.pcb) == algorithm);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.base + 100, 0, 0);
  CHECK(c.pcb->cc.delivered == 100 && c.pcb->cc.in_flight == 2U * c.size - 100);
  input(&c, TCP_ACK, c.base + 100, 0, 0);
  input(&c, TCP_ACK, c.pcb->snd_nxt + 1U, 0, 0);
  CHECK(c.pcb->cc.delivered == 100);
  input(&c, TCP_ACK, c.pcb->snd_nxt, 0, 0);
  CHECK(tcp_get_congestion_info(c.pcb, &info) == ERR_OK);
  CHECK(info.delivered == 2U * c.size && !info.in_flight && info.bandwidth && !info.lost);
  /* ACKing a FIN consumes one sequence number but delivers no payload. */
  CHECK(tcp_shutdown(c.pcb, 0, 1) == ERR_OK);
  input(&c, TCP_ACK, c.pcb->snd_nxt, 0, 0);
  CHECK(c.pcb->state == FIN_WAIT_2 && c.pcb->cc.delivered == info.delivered);
  stop(&c);
}

static void
close_with_pending_output(u8_t algorithm)
{
  struct connection c;
  open_peer(&c, algorithm, 0, 0);
  queue(&c, 4);
  CHECK(tcp_output(c.pcb) == ERR_OK && c.sent && c.sent < 4 && c.pcb->pacing.prev);
  CHECK(tcp_shutdown(c.pcb, 0, 1) == ERR_OK);
  CHECK(c.pcb->state == FIN_WAIT_1 && c.pcb->pacing.prev);
  flush(&c);
  CHECK(c.sent == 4 && c.pcb->snd_nxt == c.base + 4U * c.size + 1U);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.pcb->snd_nxt, 0, 0);
  CHECK(c.pcb->state == FIN_WAIT_2 && c.pcb->cc.delivered == 4U * c.size && !c.pcb->cc.in_flight);
  stop(&c);
}

static void
fast_recovery(u8_t algorithm, int sack)
{
  struct connection c;
  const int rack = sack && LWIP_TCP_RACK;
  u64_t initial_rate;
  unsigned i;
  open_peer(&c, algorithm, 0, sack);
  initial_rate = c.pcb->pacing.rate;
  queue(&c, 4);
  flush(&c);
  CHECK(c.sent == 4);
  test_advance(rtt_ms);
  /* The first segment is missing. Each duplicate ACK reports one more
   * segment beyond the gap when the peer negotiated SACK. */
  for (i = 0; i < 3; ++i) {
    if (sack) {
      input(&c, TCP_ACK, c.base, c.base + c.size, c.base + (2U + i) * c.size);
    } else {
      input(&c, TCP_ACK, c.base, 0, 0);
    }
  }
  CHECK(c.sent == 5 && c.last_seq == c.base);
  CHECK(rack ? tcp_rack_in_recovery(c.pcb) : (c.pcb->flags & TF_INFR) != 0);
  if (algorithm != TCP_CC_CLASSIC) {
    CHECK(c.pcb->cc.in_recovery && c.pcb->cc.lost == c.size);
    CHECK(c.pcb->cc.delivered == (sack ? 3U * c.size : 0));
    CHECK(c.pcb->cc.in_flight == (sack ? 1U : 4U) * c.size);
  }
  c.echo = sys_now();
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.pcb->snd_nxt, 0, 0);
  CHECK(!(c.pcb->flags & TF_INFR) && !c.pcb->cc.in_recovery && !c.pcb->cc.in_flight);
  CHECK(c.pcb->cc.delivered == (algorithm == TCP_CC_CLASSIC ? 0 : 4U * c.size));
  if (algorithm == TCP_CC_BBR3) {
    /* Only RACK can report multiple losses in this recovery. */
    CHECK(c.pcb->cc.mode == (rack ? TCP_CC_STARTUP : TCP_CC_PROBE_BW));
    CHECK(rack ? c.pcb->pacing.rate == initial_rate : c.pcb->pacing.rate < initial_rate);
  }
  stop(&c);
}

static void
window_probe(u8_t algorithm, u32_t probe_acked)
{
  struct connection c;
  open_peer(&c, algorithm, 0, 0);
  c.window = 0;
  input(&c, TCP_ACK, c.base, 0, 0);
  queue(&c, 1);
  flush(&c);
  CHECK(!c.sent && !c.pcb->cc.in_flight && c.pcb->persist_backoff);
  c.refuse = 1;
  CHECK(tcp_zero_window_probe(c.pcb) == ERR_MEM && c.pcb->snd_nxt == c.base);
  CHECK(tcp_zero_window_probe(c.pcb) == ERR_OK && c.pcb->snd_nxt == c.base + 1U);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.base + probe_acked, 0, 0);
  CHECK(c.pcb->cc.delivered == probe_acked && !c.pcb->cc.bw && !c.pcb->cc.in_flight);
  CHECK(c.pcb->unsent && c.pcb->persist_backoff);
  c.window = c.size;
  input(&c, TCP_ACK, c.base + probe_acked, 0, 0);
  CHECK(c.sent == 2 && c.pcb->cc.in_flight == c.size - probe_acked);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.base + c.size, 0, 0);
  CHECK(c.pcb->cc.delivered == c.size && !c.pcb->cc.in_flight);
  /* The first measured send is the one after the window opens, even
   * when the peer did not accept the probe byte. */
  CHECK(c.pcb->cc.bw == (c.size - probe_acked) * 1000U / rtt_ms);
  stop(&c);
}

static err_t
credit_probe(void *arg, struct tcp_pcb *pcb, u16_t len)
{
  unsigned *total = arg;
  LWIP_UNUSED_ARG(pcb);
  *total += len;
  return ERR_OK;
}

/* ACK a single persist byte and open only one byte of space. The head
 * of the next split must contain new data, including after a second
 * accepted probe while the advertised window is still closed. */
static void
one_byte_window(u8_t algorithm)
{
  struct connection c;
  static const char message[] = "abcdef";
  unsigned i, tick, credit = 0;
  open_peer(&c, algorithm, 0, 0);
  tcp_arg(c.pcb, &credit);
  tcp_sent(c.pcb, credit_probe);
  c.window = 0;
  input(&c, TCP_ACK, c.base, 0, 0);
  CHECK(tcp_write(c.pcb, message, sizeof(message) - 1, TCP_WRITE_FLAG_COPY) == ERR_OK);
  flush(&c);
  for (i = 0; i < sizeof(message) - 1; ++i) {
    for (tick = 0; tick < 16 && c.sent == i; ++tick) {
      test_advance(TCP_SLOW_INTERVAL);
      tcp_slowtmr();
    }
    CHECK(c.sent == i + 1U && c.last_seq == c.base + i);
    test_advance(rtt_ms);
    c.window = i ? 1 : 0;
    input(&c, TCP_ACK, c.base + i + 1U, 0, 0);
    CHECK(credit == i + 1U);
    if (algorithm != TCP_CC_CLASSIC) {
      CHECK(c.pcb->cc.delivered == credit && !c.pcb->cc.lost);
    }
  }
  CHECK(!c.pcb->unsent && !c.pcb->unacked && !c.pcb->persist_backoff && !c.pcb->cc.in_flight);
  CHECK(tcp_sndbuf(c.pcb) == TCP_SND_BUF);
  stop(&c);
}

static err_t
refill_after_probe(void *arg, struct tcp_pcb *pcb, u16_t len)
{
  const u8_t byte = 2;
  CHECK(len == 1 && !pcb->unsent && !pcb->unacked && !pcb->persist_backoff);
  tcp_sent(pcb, NULL);
  if (arg) {
    queue((struct connection *)arg, 4);
    CHECK(!pcb->cc.app_limited);
    return ERR_OK;
  }
  return tcp_write(pcb, &byte, 1, TCP_WRITE_FLAG_COPY);
}

static void
last_probe_byte(u8_t algorithm, int reopen)
{
  struct connection c;
  const u8_t byte = 1;
  unsigned i, tick;
  open_peer(&c, algorithm, 0, 0);
  c.window = 0;
  input(&c, TCP_ACK, c.base, 0, 0);
  tcp_arg(c.pcb, reopen ? &c : NULL);
  tcp_sent(c.pcb, refill_after_probe);
  CHECK(tcp_write(c.pcb, &byte, 1, TCP_WRITE_FLAG_COPY) == ERR_OK);
  flush(&c);
  /* The first ACK immediately queues another byte in the sent callback.
   * Each byte must start at the initial persist interval. */
  for (i = 0; i < 2; ++i) {
    CHECK(c.pcb->persist_backoff == 1 && !c.pcb->persist_cnt);
    for (tick = 0; tick < 3; ++tick) {
      test_advance(TCP_SLOW_INTERVAL);
      tcp_slowtmr();
    }
    CHECK(c.sent == i + 1U && c.last_seq == c.base + i && c.pcb->persist_backoff > 1);
    test_advance(rtt_ms);
    if (reopen) {
      /* This same ACK drains the queue and lifts the window constraint.
       * The application supplies more data in the sent callback. */
      c.window = 65535;
      input(&c, TCP_ACK, c.base + 1U, 0, 0);
      flush(&c);
      CHECK(c.sent == 5 && c.pcb->cc.in_flight == 4U * c.size);
      test_advance(rtt_ms);
      input(&c, TCP_ACK, c.pcb->snd_nxt, 0, 0);
      CHECK(c.pcb->cc.delivered == 1U + 4U * c.size && !c.pcb->cc.in_flight);
      break;
    }
    input(&c, TCP_ACK, c.base + i + 1U, 0, 0);
    CHECK(c.pcb->cc.delivered == i + 1U && !c.pcb->cc.in_flight);
  }
  CHECK(!c.pcb->unsent && !c.pcb->unacked && !c.pcb->persist_backoff);
  test_advance(TCP_SLOW_INTERVAL);
  tcp_slowtmr();
  CHECK(c.sent == (reopen ? 5U : 2U) && !c.pcb->persist_probe);
  stop(&c);
}

static void
ack_before_pacing_timer(u8_t algorithm)
{
  struct connection c;
  open_peer(&c, algorithm, 0, 0);
  queue(&c, 4);
  CHECK(tcp_output(c.pcb) == ERR_OK && c.sent == 2 && c.pcb->pacing.prev);
  /* The ACK arrives before the event loop services a due paced send.
   * Even a second refusal must leave a wakeup with no data in flight. */
  test_advance(rtt_ms);
  c.refuse = 2;
  input(&c, TCP_ACK, c.pcb->snd_nxt, 0, 0);
  CHECK(c.refuse == 1 && c.sent == 2 && !c.pcb->unacked && c.pcb->unsent);
  CHECK(tcp_pacing_sleeptime_us() == 1000 && !tcp_pacing_poll(1));
  test_advance(1);
  CHECK(tcp_pacing_poll(1) == 1 && !c.refuse && c.sent == 2 && !c.pcb->cc.in_flight);
  CHECK(tcp_pacing_sleeptime_us() == 1000);
  test_advance(1);
  CHECK(tcp_pacing_poll(1) == 1 && c.sent == 4 && !c.pcb->unsent);
  CHECK(c.pcb->cc.in_flight == 2U * c.size && c.pcb->cc.delivered == 2U * c.size);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.pcb->snd_nxt, 0, 0);
  CHECK(c.pcb->cc.delivered == 4U * c.size && !c.pcb->cc.in_flight && !c.pcb->cc.lost);
  stop(&c);
}

#if LWIP_TCP_BBR3
static void
startup_after_timeout(void)
{
  struct connection c;
  const u8_t byte = 1;
  u64_t initial_rate;
  open_peer(&c, TCP_CC_BBR3, 0, 0);
  initial_rate = c.pcb->pacing.rate;
  CHECK(tcp_write(c.pcb, &byte, 1, TCP_WRITE_FLAG_COPY) == ERR_OK);
  flush(&c);
  test_advance(1000);
  tcp_poll(c.pcb, NULL, 4);
  c.pcb->rtime = (s16_t)(c.pcb->rto - 1);
  tcp_slowtmr();
  CHECK(c.sent == 2 && c.pcb->cc.lost == 1 && (c.pcb->flags & TF_RTO));
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.base + 1U, 0, 0);
  /* A single timeout must not lock in the one-byte repair's rate as the
   * available bandwidth. Fast retransmit is tested separately. */
  CHECK(c.pcb->cc.mode == TCP_CC_STARTUP && c.pcb->pacing.rate >= initial_rate);
  queue(&c, 2);
  flush(&c);
  CHECK(c.sent == 4 && c.pcb->cc.in_flight == 2U * c.size);
  stop(&c);
}
#endif

#if LWIP_TCP_BBR3 && LWIP_TCP_SACK_IN
/* Keep one segment in flight between writes. Application-limited delivery
 * lets the RTT estimate expire before Startup has found a plateau. */
static void
start_probe_rtt(struct connection *c)
{
  const struct tcp_bbr3 *b;
  unsigned i;
  open_peer(c, TCP_CC_BBR3, 0, 1);
  b = &c->pcb->cc.model.bbr3;
  queue(c, 1);
  flush(c);
  test_advance(rtt_ms / 2);
  for (i = 0; i < 1100; ++i) {
    queue(c, 1);
    flush(c);
    test_advance(rtt_ms / 2);
    input(c, TCP_ACK, c->pcb->lastack + c->size, 0, 0);
    if (c->pcb->cc.mode == TCP_CC_PROBE_RTT && b->probe_rtt_round_done) {
      break;
    }
  }
  CHECK(c->pcb->cc.mode == TCP_CC_PROBE_RTT && b->probe_rtt_started && b->probe_rtt_round_done);
  CHECK(!b->full_bw_reached && !b->full_bw_count && c->pcb->cc.in_flight == c->size);
}

#if LWIP_TCP_RACK
static void
probe_rtt_reneging(void)
{
  struct connection c;
  u32_t cap, prior, left, end;
  u64_t delivered;
  start_probe_rtt(&c);
  cap = c.pcb->cwnd;
  prior = c.pcb->cc.model.bbr3.prior_cwnd;
  CHECK(prior > cap);
  left = c.pcb->lastack;
  queue(&c, 1);
  flush(&c);
  end = c.pcb->snd_nxt;
  CHECK(end - left == 2U * c.size);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, left, left + c.size, end);
  CHECK(c.pcb->cc.in_recovery && c.last_seq == left);

  /* The peer discards the SACKed tail. Its eventual cumulative ACK ends
   * recovery without delivering any new bytes to the rate sampler. */
  c.echo = sys_now();
  test_advance(rtt_ms);
  input(&c, TCP_ACK, left + c.size, 0, 0);
  CHECK(c.last_seq == left + c.size && c.pcb->cc.in_recovery);
  delivered = c.pcb->cc.delivered;
  test_advance(rtt_ms);
  input(&c, TCP_ACK, end, 0, 0);
  CHECK(!c.pcb->cc.in_recovery && !c.pcb->cc.in_flight && c.pcb->cc.delivered == delivered);
  CHECK(c.pcb->cc.mode == TCP_CC_PROBE_RTT && c.pcb->cwnd <= cap);
  queue(&c, 4);
  queue(&c, 4);
  flush(&c);
  CHECK(c.pcb->cc.in_flight && c.pcb->cc.in_flight <= cap && c.pcb->unsent);
  test_advance(200);
  input(&c, TCP_ACK, c.pcb->snd_nxt, 0, 0);
  CHECK(c.pcb->cc.mode == TCP_CC_STARTUP && c.pcb->cwnd >= prior);
  stop(&c);
}
#else
static void
probe_rtt_timeout(void)
{
  struct connection c;
  u32_t left, end;
  unsigned i;
  start_probe_rtt(&c);
  queue(&c, 2);
  flush(&c);
  test_advance(rtt_ms / 2);
  input(&c, TCP_ACK, c.pcb->lastack + c.size, 0, 0);
  left = c.pcb->lastack;
  end = c.pcb->snd_nxt;
  CHECK(end - left == 2U * c.size);
  for (i = 0; i < 10 && !(c.pcb->flags & TF_RTO); ++i) {
    test_advance(TCP_SLOW_INTERVAL);
    tcp_slowtmr();
  }
  CHECK((c.pcb->flags & TF_RTO) && c.pcb->cc.lost == 2U * c.size && c.last_seq == left);

  /* A late SACK for the original tail ends ProbeRTT before the repair
   * closes the loss round. No fast retransmit or plateau occurred. */
  test_advance(rtt_ms / 2);
  input(&c, TCP_ACK, left, left + c.size, end);
  CHECK(c.pcb->cc.mode == TCP_CC_STARTUP && c.pcb->cc.in_recovery);
  test_advance(rtt_ms / 2);
  input(&c, TCP_ACK, end, 0, 0);
  CHECK(!c.pcb->cc.in_recovery && !c.pcb->cc.in_flight && c.pcb->cc.lost == 2U * c.size);
  CHECK(c.pcb->cc.mode == TCP_CC_STARTUP && !c.pcb->cc.model.bbr3.full_bw_reached);
  stop(&c);
}
#endif
#endif

static void
timeout_recovery(u8_t algorithm, int spurious)
{
  struct connection c;
  u64_t start_us;
  open_peer(&c, algorithm, 0, LWIP_TCP_SACK_IN);
  queue(&c, 3);
  start_us = tcp_now_us();
  flush(&c);
  CHECK(c.sent == 3 && !c.pcb->cc.app_limited);
  test_advance(1000);
  /* Do not retry from the periodic application poll on this same tick. */
  tcp_poll(c.pcb, NULL, 4);
  c.pcb->rtime = (s16_t)(c.pcb->rto - 1);
  c.refuse = 1;
  tcp_slowtmr();
  CHECK(c.pcb->cc.app_limited == 3U * c.size);
  CHECK(c.pcb->cc.in_recovery && c.pcb->cc.lost == 3U * c.size && c.pcb->cwnd == c.pcb->mss);
  CHECK(!c.pcb->unacked && c.pcb->unsent && !c.pcb->cc.in_flight && c.sent == 3);
  flush(&c);
  CHECK(c.sent == 4 && c.last_seq == c.base && c.pcb->cc.in_flight == c.size);
  c.echo = spurious ? c.first_ts : sys_now();
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.base + 3U * c.size, 0, 0);
  CHECK(!c.pcb->cc.in_recovery && !c.pcb->cc.in_flight && c.pcb->cc.delivered == 3U * c.size);
  CHECK(!c.pcb->unacked && !c.pcb->unsent);
  /* The first delivery covers the whole flight, including the wait for
   * the timeout and the refused retry, even if recovery is undone. */
  CHECK(c.pcb->cc.bw == c.pcb->cc.delivered * 1000000U / (tcp_now_us() - start_us));
  if (algorithm == TCP_CC_BBR3) {
    CHECK(c.pcb->cc.mode == TCP_CC_STARTUP);
  }
#if LWIP_TCP_RACK && LWIP_TCP_TIMESTAMPS
  /* The ACK covers the original flight. Only an echo older than the
   * sole retransmission is evidence of reordering. */
  CHECK((c.pcb->rack_reo_steps > 1) == spurious);
#endif
  stop(&c);
}

#if LWIP_TCP_SACK_IN
static void
start_timeout(struct connection *c, u8_t algorithm)
{
  open_peer(c, algorithm, 0, 1);
  queue(c, 4);
  flush(c);
  CHECK(c->sent == 4);
  test_advance(1000);
  tcp_poll(c->pcb, NULL, 4);
  c->pcb->rtime = (s16_t)(c->pcb->rto - 1);
  tcp_slowtmr();
  CHECK(c->sent == 5 && c->last_seq == c->base && (c->pcb->flags & TF_RTO));
  CHECK(c->pcb->unacked && c->pcb->unsent && c->pcb->cc.in_flight == c->size);
  c->echo = sys_now();
  test_advance(rtt_ms);
}

/* Only the first retry has left after RTO. A SACK for the original
 * tail must reach the sampler even while the tail is queued for retry. */
static void
sack_after_timeout(u8_t algorithm)
{
  struct connection c;
  u32_t end;
  start_timeout(&c, algorithm);
  end = c.pcb->snd_nxt;
  input(&c, TCP_ACK, c.base + c.size, c.base + 2U * c.size, end);
  flush(&c);
  CHECK(c.pcb->cc.delivered == 3U * c.size && c.pcb->cc.in_flight == c.size);
  CHECK(c.sent == 6 && c.last_seq == c.base + c.size);
  CHECK(c.pcb->rack_sacked_out == 2 && c.pcb->rack_sacked_bytes == 2U * c.size);
  CHECK(c.pcb->snd_buf == TCP_SND_BUF - 3U * c.size && !c.pcb->unsent);
  input(&c, TCP_ACK, c.base + c.size, c.base + 2U * c.size, end);
  CHECK(c.pcb->cc.delivered == 3U * c.size && c.pcb->cc.in_flight == c.size && c.sent == 6);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, end, 0, 0);
  CHECK(c.pcb->cc.delivered == 4U * c.size && !c.pcb->cc.in_flight && c.sent == 6);
  CHECK(!c.pcb->cc.in_recovery && !(c.pcb->flags & TF_RTO));
  CHECK(!c.pcb->rack_sacked_out && !c.pcb->rack_sacked_bytes);
  CHECK(!c.pcb->unacked && !c.pcb->unsent && !c.pcb->snd_queuelen && c.pcb->snd_buf == TCP_SND_BUF);
  stop(&c);
}

/* One block covers a successful retry on unacked and an original on
 * unsent. The latter must not wait for more window or pacing credit. */
static void
sack_across_queues(u8_t algorithm)
{
  struct connection c;
  u32_t end;
  start_timeout(&c, algorithm);
  end = c.pcb->snd_nxt;
  c.window = (u16_t)(2U * c.size);
  input(&c, TCP_ACK, c.base + c.size, 0, 0);
  flush(&c);
  CHECK(c.sent == 7 && c.pcb->cc.in_flight == 2U * c.size);
  CHECK(c.pcb->unsent && !c.pcb->unsent->next);
  input(&c, TCP_ACK, c.base + c.size, c.base + 2U * c.size, end);
  CHECK(c.pcb->rack_sacked_out == 2 && c.pcb->cc.delivered == 3U * c.size);
  CHECK(!c.pcb->unsent && c.sent == 7 && c.pcb->cc.in_flight == c.size);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, end, 0, 0);
  CHECK(!c.pcb->cc.in_flight && c.pcb->cc.delivered == 4U * c.size && !c.pcb->rack_sacked_bytes);
  stop(&c);
}

/* A refused retry leaves all remaining segments on unsent. Check both
 * a cumulative ACK of the originals and a peer that discards the tail. */
static void
sack_while_retry_blocked(u8_t algorithm, int renege)
{
  struct connection c;
  u32_t end;
  start_timeout(&c, algorithm);
  end = c.pcb->snd_nxt;
  c.refuse = 1;
  input(&c, TCP_ACK, c.base + c.size, c.base + 2U * c.size, end);
  CHECK(!c.refuse && c.sent == 5 && !c.pcb->unacked && c.pcb->unsent);
  CHECK(c.pcb->rack_sacked_out == 2 && c.pcb->cc.delivered == 3U * c.size && !c.pcb->cc.in_flight);
  test_advance(rtt_ms);
  if (renege) {
    input(&c, TCP_ACK, c.base + 2U * c.size, 0, 0);
    flush(&c);
    CHECK(!c.pcb->rack_sacked_out && !c.pcb->rack_sacked_bytes);
    CHECK(c.pcb->cc.delivered == 4U * c.size && c.pcb->cc.in_flight == 2U * c.size);
    CHECK(c.sent == 7 && c.last_seq == end - c.size);
    test_advance(rtt_ms);
  }
  input(&c, TCP_ACK, end, 0, 0);
  CHECK(!c.pcb->cc.in_flight && c.pcb->cc.delivered == 4U * c.size);
  CHECK(!c.pcb->rack_sacked_out && !c.pcb->rack_sacked_bytes && !c.pcb->snd_queuelen);
  stop(&c);
}

/* A second RTO invalidates the first timeout's SACK information, but
 * must not truncate recovery or let the sampler count those bytes twice. */
static void
sack_repeated_timeout(u8_t algorithm, int refuse)
{
  struct connection c;
  u32_t end, ackno;
  start_timeout(&c, algorithm);
  end = c.pcb->snd_nxt;
  c.window = c.size;
  c.refuse = refuse;
  ackno = c.base + (refuse ? c.size : 0U);
  input(&c, TCP_ACK, ackno, c.base + 2U * c.size, end);
  CHECK(!c.refuse && c.sent == 5 && c.pcb->rack_sacked_out == 2);
  CHECK((c.pcb->unacked == NULL) == refuse);
  CHECK(c.pcb->unsent && c.pcb->unsent->next && tcp_seg_sacked(c.pcb->unsent->next));
  test_advance(1000);
  c.pcb->rtime = (s16_t)(c.pcb->rto - 1);
  tcp_slowtmr();
  CHECK(c.sent == 6 && c.last_seq == ackno && c.pcb->cc.in_flight == c.size);
  CHECK(!c.pcb->rack_sacked_out && !c.pcb->rack_sacked_bytes);
  CHECK(c.pcb->unsent && c.pcb->unsent->next && !tcp_seg_sacked(c.pcb->unsent->next));
  CHECK(c.pcb->rto_end == end && c.pcb->cwnd == c.pcb->mss);
  c.window = 65535;
  c.echo = sys_now();
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.base + c.size, c.base + 2U * c.size, end);
  flush(&c);
  CHECK((c.pcb->flags & TF_RTO) && c.pcb->cc.in_recovery);
  CHECK(c.pcb->cc.delivered == 3U * c.size && c.pcb->cc.in_flight == c.size);
  CHECK(c.pcb->rack_sacked_out == 2 && c.sent == (refuse ? 6U : 7U));
  test_advance(rtt_ms);
  input(&c, TCP_ACK, end, 0, 0);
  CHECK(!c.pcb->cc.in_recovery && !c.pcb->cc.in_flight && c.pcb->cc.delivered == 4U * c.size);
  stop(&c);
}

static void
sack_at_cumulative_ack(u8_t algorithm)
{
  struct connection c;
  u32_t end, next;
  start_timeout(&c, algorithm);
  end = c.pcb->snd_nxt;
  next = c.base + c.size;
  /* The cumulative ACK says this very byte is missing. A block
   * starting here cannot credit the retry or any of its successors. */
  c.window = 0;
  input(&c, TCP_ACK, next, next, end);
  CHECK(!c.pcb->rack_sacked_out && !c.pcb->rack_sacked_bytes);
  CHECK(c.pcb->cc.delivered == c.size && c.sent == 5 && !c.pcb->unacked && c.pcb->unsent);
  c.window = 65535;
  input(&c, TCP_ACK, next, next + c.size, end);
  flush(&c);
  CHECK(c.sent == 6 && c.last_seq == next && c.pcb->cc.delivered == 3U * c.size);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, end, 0, 0);
  CHECK(!c.pcb->cc.in_flight && c.pcb->cc.delivered == 4U * c.size);
  stop(&c);
}

static void
sack_split_retry(u8_t algorithm)
{
  struct connection c;
  const u16_t split = 400;
  u32_t end, next;
  start_timeout(&c, algorithm);
  end = c.pcb->snd_nxt;
  next = c.base + c.size;
  /* The first block only partly covers segment 2. Once split to fit a
   * smaller window, the same block covers the entire remainder. */
  c.window = 0;
  input(&c, TCP_ACK, next, next + split, end);
  CHECK(c.sent == 5 && c.pcb->cc.delivered == 3U * c.size && c.pcb->persist_backoff);
  CHECK(c.pcb->rack_sacked_out == 2 && !tcp_seg_sacked(c.pcb->unsent));
  CHECK(tcp_split_unsent_seg(c.pcb, split) == ERR_OK);
  c.window = split;
  input(&c, TCP_ACK, next, next + split, end);
  CHECK(c.sent == 6 && c.last_seq == next && c.pcb->cc.in_flight == split);
  CHECK(!c.pcb->unsent && c.pcb->rack_sacked_out == 3);
  CHECK(c.pcb->cc.delivered == 4U * c.size - split && c.pcb->rack_sacked_bytes == 3U * c.size - split);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, end, 0, 0);
  CHECK(!c.pcb->cc.in_flight && c.pcb->cc.delivered == 4U * c.size && !c.pcb->rack_sacked_bytes);
  stop(&c);
}

static void
sack_last_hole(u8_t algorithm)
{
  struct connection c;
  const u8_t byte = 1;
  u32_t end;
  start_timeout(&c, algorithm);
  end = c.pcb->snd_nxt;
  tcp_nagle_enable(c.pcb);
  input(&c, TCP_ACK, c.base + c.size, c.base + 2U * c.size, end - c.size);
  flush(&c);
  CHECK(c.sent == 7 && c.last_seq == end - c.size);
  CHECK(c.pcb->cc.delivered == 2U * c.size && c.pcb->cc.in_flight == 2U * c.size);
  /* The exception for previously sent data must not release a short
   * fresh write just because recovery is still in progress. */
  CHECK(tcp_write(c.pcb, &byte, 1, TCP_WRITE_FLAG_COPY) == ERR_OK);
  CHECK(tcp_output(c.pcb) == ERR_OK && c.sent == 7 && c.pcb->unsent);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, end, 0, 0);
  flush(&c);
  CHECK(c.sent == 8 && c.last_seq == end && c.pcb->cc.in_flight == 1);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, end + 1U, 0, 0);
  CHECK(!c.pcb->cc.in_flight && c.pcb->cc.delivered == 4U * c.size + 1U);
  stop(&c);
}

static void
sack_delivery(u8_t algorithm, int renege)
{
  struct connection c;
  u32_t end;
  open_peer(&c, algorithm, 0, 1);
  queue(&c, 4);
  flush(&c);
  end = c.pcb->snd_nxt;
  CHECK(c.sent == 4 && tcp_sack_active(c.pcb));
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.base, c.base + c.size, end);
  CHECK(c.pcb->cc.delivered == 3U * c.size && c.pcb->cc.in_flight == c.size);
#if LWIP_TCP_RACK
  CHECK(c.pcb->cc.in_recovery && c.pcb->cc.lost == c.size && c.last_seq == c.base);
  CHECK(c.sent == 5 && !c.pcb->rack_prr_out);
#endif
  input(&c, TCP_ACK, c.base, c.base + c.size, end);
  CHECK(c.pcb->cc.delivered == 3U * c.size);
  c.echo = c.first_ts;
  test_advance(rtt_ms);
  if (renege) {
    input(&c, TCP_ACK, c.base + c.size, 0, 0);
    CHECK(!c.pcb->rack_sacked_bytes && c.pcb->cc.delivered == 4U * c.size);
    test_advance(rtt_ms);
  }
  input(&c, TCP_ACK, end, 0, 0);
  CHECK(!c.pcb->cc.in_recovery && !c.pcb->cc.in_flight && c.pcb->cc.delivered == 4U * c.size);
#if LWIP_TCP_RACK && LWIP_TCP_TIMESTAMPS
  CHECK(c.pcb->rack_reo_steps > 1);
#endif
  stop(&c);
}
#endif

#if LWIP_TCP_RACK
static void
reordering_timeout(u8_t algorithm)
{
  struct connection c;
  u32_t delay;
  open_peer(&c, algorithm, 0, 1);
  queue(&c, 2);
  flush(&c);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.base, c.base + c.size, c.pcb->snd_nxt);
  CHECK(c.pcb->cc.delivered == c.size && !c.pcb->cc.lost);
  delay = tcp_rack_next_delay(c.pcb, sys_now());
  CHECK(delay && delay <= rtt_ms);
  test_advance(delay);
  CHECK(tcp_rack_on_timer(c.pcb));
  CHECK(c.pcb->cc.in_recovery && c.pcb->cc.lost == c.size && !c.pcb->cc.in_flight);
  c.refuse = 1;
  CHECK(tcp_output(c.pcb) == ERR_MEM && tcp_rack_output_pending(c.pcb));
  CHECK(!c.pcb->cc.in_flight && c.pcb->cc.retry_credit);
  flush(&c);
  CHECK(c.sent == 3 && c.last_seq == c.base && c.pcb->cc.in_flight == c.size);
  CHECK(!c.pcb->cc.retry_credit && !c.pcb->rack_prr_out);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.pcb->snd_nxt, 0, 0);
  CHECK(!c.pcb->cc.in_recovery && !c.pcb->cc.in_flight && c.pcb->cc.delivered == 2U * c.size);
  CHECK(c.pcb->cc.lost == c.size && !c.pcb->cc.pending_loss);
  stop(&c);
}

static void
tail_probe(u8_t algorithm)
{
  struct connection c;
  u32_t delay;
  open_peer(&c, algorithm, 0, 1);
  c.window = 2U * c.size;
  input(&c, TCP_ACK, c.base, 0, 0);
  queue(&c, 2);
  flush(&c);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.base + c.size, 0, 0);
  CHECK(!c.pcb->cc.app_limited);
  delay = tcp_rack_next_delay(c.pcb, sys_now());
  CHECK(delay && delay < 1000);
  test_advance(delay);
  CHECK(tcp_rack_on_timer(c.pcb));
  CHECK(c.pcb->cc.app_limited == 2U * c.size);
  flush(&c);
  CHECK(c.sent == 3 && !c.pcb->cc.lost && c.pcb->cc.in_flight == 2U * c.size);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.pcb->snd_nxt, 0, 0);
  CHECK(!c.pcb->cc.in_flight && !c.pcb->cc.lost && c.pcb->cc.delivered == 2U * c.size);
  queue(&c, 1);
  flush(&c);
  test_advance(rtt_ms);
  input(&c, TCP_ACK, c.pcb->snd_nxt, 0, 0);
  CHECK(c.pcb->cc.lost == c.size && !c.pcb->cc.in_flight && c.pcb->cc.delivered == 3U * c.size);
  stop(&c);
}
#endif

/* Keep the interface busy until half an RTT before the slow tick that
 * would have expired a flight timed from the first refusal. */
static void
refused_first_send(u8_t algorithm)
{
  struct connection c;
  unsigned i, wait;
  open_peer(&c, algorithm, 1, 0);
  tcp_poll(c.pcb, NULL, 255);
  queue(&c, 1);
  CHECK(c.pcb->rto > 1 && !c.pcb->rttest);
  wait = (unsigned)c.pcb->rto * TCP_SLOW_INTERVAL - rtt_ms / 2;
  c.refuse = wait;
  CHECK(tcp_output(c.pcb) == ERR_MEM);
  for (i = 1; i <= wait; ++i) {
    test_advance(1);
    if (i % TCP_SLOW_INTERVAL == 0) {
      tcp_slowtmr();
    }
    CHECK(tcp_pacing_poll(1) == 1);
  }
  CHECK(c.sent == 1 && c.pcb->cc.in_flight == c.size);
  CHECK(c.pcb->rttest == tcp_ticks && c.pcb->rtseq == c.base);
  test_advance(rtt_ms / 2);
  tcp_slowtmr();
  CHECK(c.sent == 1 && !c.pcb->cc.lost && !c.pcb->cc.in_recovery && c.pcb->rtime == 1);

  /* Neither refusing nor accepting a later write can restart that flight. */
  queue(&c, 1);
  c.refuse = 1;
  CHECK(tcp_output(c.pcb) == ERR_MEM && c.pcb->rtime == 1);
  test_advance(1);
  CHECK(tcp_pacing_poll(1) == 1 && c.sent == 2 && c.pcb->rtime == 1);
  stop(&c);
}

/* An unpaced sender still needs a bounded retry when no application poll
 * is due. A local timeout must not collapse its initial congestion window. */
static void
unpaced_local_retry(void)
{
  struct connection c;
  tcpwnd_size_t cwnd;
  s16_t rto, tick;
  /* The active SYN must start at a nonzero tick to exercise its RTT sample. */
  test_advance(TCP_SLOW_INTERVAL);
  tcp_slowtmr();
  open_peer(&c, TCP_CC_CLASSIC, 0, 0);
  CHECK(!c.pcb->rttest);
  tcp_poll(c.pcb, NULL, 255);
  queue(&c, 1);
  cwnd = c.pcb->cwnd;
  rto = c.pcb->rto;
  c.refuse = 2;
  CHECK(tcp_output(c.pcb) == ERR_MEM);
  for (tick = 0; tick < rto; ++tick) {
    test_advance(TCP_SLOW_INTERVAL);
    tcp_slowtmr();
  }
  CHECK(!c.sent && !c.refuse && c.pcb->nrtx == 1 && !(c.pcb->flags & TF_RTO));
  CHECK(c.pcb->cwnd == cwnd);
  CHECK(tcp_output(c.pcb) == ERR_OK && c.sent == 1);
  CHECK(!c.pcb->nrtx && !c.pcb->rtime && c.pcb->rto == rto);
  CHECK(c.pcb->rttest == tcp_ticks && c.pcb->rtseq == c.base);
  stop(&c);
}

static void
switch_after_refusal(u8_t initial, u8_t replacement)
{
  struct connection c;
  const u8_t byte = 1;
  open_peer(&c, initial, 0, 0);
  CHECK(tcp_write(c.pcb, &byte, 1, TCP_WRITE_FLAG_COPY) == ERR_OK);
  c.refuse = 1;
  CHECK(tcp_output(c.pcb) == ERR_MEM && tcp_pacing_sleeptime_us() == 1000 && !c.sent);
#ifdef TEST_CLOCK_US
  test_advance_us(400);
#endif
  CHECK(tcp_set_congestion_control(c.pcb, replacement) == ERR_OK);
  CHECK(tcp_get_congestion_control(c.pcb) == replacement);
#ifdef TEST_CLOCK_US
  CHECK(tcp_pacing_sleeptime_us() == 600);
  test_advance_us(600);
#else
  CHECK(tcp_pacing_sleeptime_us() == 1000);
  test_advance(1);
#endif
  CHECK(tcp_pacing_poll(1) == 1 && c.sent == 1 && !c.pcb->unsent && c.last_seq == c.base);
  CHECK(tcp_pacing_sleeptime_us() == SYS_TIMEOUTS_SLEEPTIME_INFINITE_US);
  stop(&c);
}

static void
exercise(u8_t algorithm)
{
  refused_first_send(algorithm);
  switch_after_refusal(algorithm, TCP_CC_CLASSIC);
  application_supply(algorithm);
  window_reopens(algorithm);
  send_buffer_full(algorithm);
  initial_idle(algorithm);
  partial_delivery(algorithm);
  close_with_pending_output(algorithm);
  fast_recovery(algorithm, 0);
  window_probe(algorithm, 1);
  window_probe(algorithm, 0);
  one_byte_window(algorithm);
  last_probe_byte(algorithm, 0);
  last_probe_byte(algorithm, 1);
  ack_before_pacing_timer(algorithm);
  timeout_recovery(algorithm, 0);
#if LWIP_TCP_RACK && LWIP_TCP_TIMESTAMPS
  timeout_recovery(algorithm, 1);
#endif
#if LWIP_TCP_SACK_IN
  sack_after_timeout(algorithm);
  sack_across_queues(algorithm);
  sack_while_retry_blocked(algorithm, 0);
  sack_while_retry_blocked(algorithm, 1);
  sack_repeated_timeout(algorithm, 0);
  sack_repeated_timeout(algorithm, 1);
  sack_at_cumulative_ack(algorithm);
  sack_split_retry(algorithm);
  sack_last_hole(algorithm);
  sack_delivery(algorithm, 0);
  sack_delivery(algorithm, 1);
#endif
#if LWIP_TCP_RACK
  reordering_timeout(algorithm);
  tail_probe(algorithm);
#endif
}

void
test_congestion(void)
{
  unpaced_local_retry();
#if LWIP_TCP_BBR && LWIP_TCP_BBR3
  switch_after_refusal(TCP_CC_BBR, TCP_CC_BBR3);
  switch_after_refusal(TCP_CC_BBR3, TCP_CC_BBR);
#endif
  fast_recovery(TCP_CC_CLASSIC, 0);
  one_byte_window(TCP_CC_CLASSIC);
#if LWIP_TCP_BBR
  exercise(TCP_CC_BBR);
#endif
#if LWIP_TCP_BBR3
  exercise(TCP_CC_BBR3);
#if LWIP_TCP_SACK_IN
  fast_recovery(TCP_CC_BBR3, 1);
#if LWIP_TCP_RACK
  probe_rtt_reneging();
#else
  probe_rtt_timeout();
#endif
#endif
  startup_after_timeout();
#endif
}
