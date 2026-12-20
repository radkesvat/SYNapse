/* SPDX-License-Identifier: BSD-3-Clause */
/* Exercise the sampler independently of either controller. Make the
 * observations at the same boundaries as transmission and ACK input. */
#include "test.h"
#include "lwip/instance.h"
#include "lwip/priv/tcp_priv.h"
#include <string.h>

struct flight {
  struct tcp_pcb pcb;
  struct tcp_seg seg[4];
  struct tcp_hdr hdr[4];
  struct tcp_rate_sample rs;
  struct tcp_cc_loss loss;
  unsigned acks, losses, restarts;
};

static void
observe_ack(struct tcp_pcb *pcb, const struct tcp_rate_sample *rs)
{
  struct flight *f = pcb->callback_arg;
  CHECK(rs == &f->rs);
  ++f->acks;
}

static void
observe_event(struct tcp_pcb *pcb, enum tcp_cc_event event, u64_t now)
{
  struct flight *f = pcb->callback_arg;
  CHECK(now == tcp_now_us());
  if (event == TCP_CC_TX_START) {
    ++f->restarts;
  }
}

static void
observe_loss(struct tcp_pcb *pcb, const struct tcp_cc_loss *loss)
{
  struct flight *f = pcb->callback_arg;
  CHECK(pcb->cc.in_recovery);
  f->loss = *loss;
  ++f->losses;
}

static const struct tcp_cc_ops observer = { NULL, observe_ack, observe_event, observe_loss };

static void
start(struct flight *f)
{
  memset(f, 0, sizeof(*f));
#if LWIP_MULTI_INSTANCE
  f->pcb.instance = lwip_instance_current();
#endif
  f->pcb.callback_arg = f;
  f->pcb.mss = 6000;
  f->pcb.cwnd = 12000;
  f->pcb.cc.ops = &observer;
  f->pcb.snd_nxt = f->pcb.lastack = 0xfffff000U;
}

static void
send_new(struct flight *f, unsigned i, u16_t len)
{
  struct tcp_seg *s = &f->seg[i];
  s->tcphdr = &f->hdr[i];
  s->tcphdr->seqno = lwip_htonl(f->pcb.snd_nxt);
  s->len = len;
  if (!i) {
    f->pcb.unacked = s;
  } else {
    f->seg[i - 1].next = s;
  }
  tcp_rate_sent(&f->pcb, s, tcp_now_us());
  f->pcb.snd_nxt += len;
}

/* ACK the indicated new prefix and optionally one out-of-order segment. */
static void
deliver(struct flight *f, unsigned bytes, struct tcp_seg *sack)
{
  tcp_rate_ack_begin(&f->pcb, &f->rs, f->pcb.lastack + bytes);
  if (sack) {
    tcp_rate_sacked(&f->pcb, &f->rs, sack);
  }
  f->pcb.lastack += bytes;
  tcp_rate_ack_end(&f->pcb, &f->rs);
}

static void
compressed_ack(void)
{
  struct flight f;
  start(&f);
  f.pcb.cc.delivered = 0xfffff000U;
  send_new(&f, 0, 1000);
  send_new(&f, 1, 6000);
  test_advance(9);
  deliver(&f, 1000, NULL);
  CHECK(f.rs.acked == 1000 && f.rs.delivered == 1000 && f.rs.interval_us == 9000);
  test_advance(1);
  send_new(&f, 2, 6000);
  test_advance(1);
  deliver(&f, 12000, NULL);
  /* The 2 ms ACK train cannot make 10 ms of sends look five times faster.
   * Both the byte counter snapshot and TCP sequence cross 32-bit wrap. */
  CHECK(f.rs.prior_delivered == (u64_t)0xfffff000U + 1000);
  CHECK(f.rs.acked == 12000 && f.rs.delivered == 12000 && f.rs.cwnd_limited);
  CHECK(f.rs.interval_us == 10000 && f.rs.rate == 1200000 && f.rs.rtt_us == 1000);
  CHECK(f.rs.tx_in_flight == 12000 && f.rs.prior_in_flight == 12000 && !f.rs.in_flight);
  CHECK(f.pcb.cc.delivered == (u64_t)0xfffff000U + 13000);
}

static void
window_before_loss(void)
{
  struct flight f;
  start(&f);
  send_new(&f, 0, 6000);
  send_new(&f, 1, 6000);
  /* The window filled without another write. Loss detection reduces
   * the flight before the next ACK, which reports no new delivery. */
  test_advance(20);
  tcp_cc_recovery_start(&f.pcb, &f.seg[0]);
  deliver(&f, 0, NULL);
  CHECK(!f.rs.acked && f.rs.new_lost == 6000);
  test_advance(1);
  deliver(&f, 12000, NULL);
  CHECK(f.rs.prior_in_flight == 6000 && f.rs.cwnd_limited);
}

static void
partial_and_selective(void)
{
  struct flight f;
  start(&f);
  send_new(&f, 0, 1000);
  test_advance(1);
  send_new(&f, 1, 1200);
  test_advance(2);
  send_new(&f, 2, 300);
  test_advance(3);
  deliver(&f, 400, &f.seg[1]);
  CHECK(f.rs.acked == 1600 && f.rs.rtt_us == 5000 && f.rs.tx_in_flight == 2200);
  CHECK(f.rs.in_flight == 900 && f.acks == 1);
  deliver(&f, 0, &f.seg[1]);
  CHECK(f.acks == 1 && f.pcb.cc.delivered == 1600 && f.pcb.cc.in_flight == 900);
  test_advance(2);
  deliver(&f, 850, NULL);
  CHECK(f.rs.acked == 600 && f.rs.delivered == 2200 && f.rs.in_flight == 300);
  deliver(&f, 1250, NULL);
  CHECK(f.rs.acked == 300 && f.rs.delivered == 2500 && !f.rs.in_flight);
  CHECK(f.acks == 3 && f.pcb.cc.delivered == 2500);
}

static void
loss_and_requeue(void)
{
  struct flight f;
  struct tcp_pcb *pcb = &f.pcb;
  start(&f);
  pcb->cc.lost = 0xfffffffeU;
  tcp_rate_mark_app_limited(pcb);
  send_new(&f, 0, 1000);
  send_new(&f, 1, 1000);
  test_advance(20);
  deliver(&f, 250, &f.seg[1]);
  CHECK(f.rs.app_limited && !pcb->cc.app_limited);
  tcp_cc_rto(pcb);
  CHECK(f.losses == 1 && f.loss.lost == 750 && f.loss.bytes == 750);
  CHECK(f.loss.app_limited && f.loss.tx_in_flight == 1000 && !pcb->cc.in_flight);
  CHECK(pcb->cc.lost == (u64_t)0xfffffffeU + 750);
  /* A failed retry leaves the original in unsent. An ACK for that
   * original can arrive before the first successful retransmission. */
  pcb->unsent = pcb->unacked;
  pcb->unacked = NULL;
  test_advance(1);
  deliver(&f, 750, NULL);
  CHECK(f.rs.new_lost == 750 && f.rs.lost == 750 && f.rs.acked == 750);
  CHECK(pcb->cc.delivered == 2000 && !pcb->cc.in_recovery);
  /* An RTO discarded the SACK mark. Splitting and retrying those bytes
   * occupies flight space again, but cannot supply another rate sample. */
  f.seg[2].tcphdr = &f.hdr[2];
  f.hdr[2].seqno = lwip_htonl(pcb->lastack + 500);
  f.seg[1].next = &f.seg[2];
  tcp_rate_split(&f.seg[1], &f.seg[2], 500);
  f.seg[1].len = f.seg[2].len = 500;
  tcp_rate_sent(pcb, &f.seg[1], tcp_now_us());
  tcp_rate_sent(pcb, &f.seg[2], tcp_now_us());
  CHECK(pcb->cc.in_flight == 1000);
  test_advance(20);
  deliver(&f, 1000, NULL);
  CHECK(f.acks == 2 && !pcb->cc.in_flight && pcb->cc.delivered == 2000);
}

static void
invalid_and_idle(void)
{
  struct flight f;
  start(&f);
  send_new(&f, 0, 100);
  deliver(&f, 100, NULL);
  CHECK(f.acks == 1 && !f.rs.rate && !f.rs.rtt_us);
  f.pcb.cc.min_rtt_us = 10000;
  test_advance(30000);
  tcp_rate_mark_app_limited(&f.pcb);
  send_new(&f, 1, 200);
  CHECK(f.restarts == 1);
  test_advance(10);
  tcp_cc_recovery_start(&f.pcb, &f.seg[1]);
  tcp_rate_sent(&f.pcb, &f.seg[1], tcp_now_us());
  CHECK(f.restarts == 1 && f.losses == 1 && f.loss.app_limited);
  test_advance(1);
  deliver(&f, 200, NULL);
  /* The ACK could have been for the original transmission. */
  CHECK(!f.rs.rate && !f.rs.rtt_us && f.rs.new_lost == 200 && f.rs.lost == 0);
  CHECK(f.rs.acked == 200 && f.rs.app_limited && f.pcb.cc.delivered == 300);
  send_new(&f, 2, 500);
  test_advance(20);
  deliver(&f, 500, NULL);
  CHECK(!f.rs.app_limited && f.rs.rate == 25000 && f.rs.rtt_us == 20000);
}

static void
mixed_delivery(void)
{
  struct flight f;
  start(&f);
  send_new(&f, 0, 1000);
  send_new(&f, 1, 1000);
  test_advance(5);
  tcp_cc_recovery_start(&f.pcb, &f.seg[0]);
  tcp_rate_sent(&f.pcb, &f.seg[0], tcp_now_us());
  test_advance(15);
  deliver(&f, 2000, NULL);
  /* The retransmission supplies delivery context, the other segment
   * supplies an unambiguous RTT. */
  CHECK(f.rs.rtt_us == 20000 && f.rs.sent_us == f.rs.now_us - 15000);
  CHECK(f.rs.acked == 2000 && !f.rs.in_flight && f.rs.rate == 100000);
}

static void
loss_during_ack(void)
{
  struct flight f;
  start(&f);
  f.pcb.cc.min_rtt_us = 10000;
  send_new(&f, 0, 1000);
  send_new(&f, 1, 1000);
  test_advance(20);
  tcp_rate_ack_begin(&f.pcb, &f.rs, f.pcb.lastack);
  tcp_rate_sacked(&f.pcb, &f.rs, &f.seg[1]);
  /* The clock can advance between ACK input and RACK's loss scan. The
   * controller must never observe time moving backwards after a loss. */
  test_advance(1);
  tcp_cc_recovery_start(&f.pcb, &f.seg[0]);
  tcp_rate_ack_end(&f.pcb, &f.rs);
  CHECK(f.rs.now_us >= f.loss.now_us);
  CHECK(f.rs.interval_us == 20000 && f.rs.rtt_us == 20000);
  CHECK(f.rs.new_lost == 1000 && f.rs.lost == 1000 && !f.rs.in_flight);
  /* The SACK and loss emptied the flight estimate. The retry still
   * spans 21 ms of sends, longer than the 11 ms between ACKs. */
  tcp_rate_sent(&f.pcb, &f.seg[0], tcp_now_us());
  test_advance(10);
  deliver(&f, 2000, NULL);
  CHECK(f.rs.acked == 1000 && !f.rs.rtt_us && !f.rs.in_flight);
  CHECK(f.rs.interval_us == 21000 && f.rs.rate == 47619);
}

void
test_rate(void)
{
  compressed_ack();
  window_before_loss();
  partial_and_selective();
  loss_and_requeue();
  invalid_and_idle();
  loss_during_ack();
  mixed_delivery();
}
