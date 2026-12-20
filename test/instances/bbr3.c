/* SPDX-License-Identifier: BSD-3-Clause */
/* Deterministic controller traces based on draft-ietf-ccwg-bbr-07,
 * Appendix A. Drive the model from connection setup with the same
 * delivery, recovery and loss callbacks used by the TCP sender. */
#include "test.h"
#include "lwip/instance.h"
#include "lwip/priv/tcp_priv.h"
#include <string.h>

#if LWIP_TCP_BBR3

enum { mss = 1000, rtt = 10000, rate = 1000000, bdp = 10000 };

struct flow {
  struct tcp_pcb pcb;
  struct tcp_rate_sample rs;
};

static void
start(struct flow *f, u32_t initial_rtt)
{
  memset(f, 0, sizeof(*f));
#if LWIP_MULTI_INSTANCE
  f->pcb.instance = lwip_instance_current();
#endif
#if LWIP_TCP_SACK_IN
  f->pcb.flags |= TF_SACK;
#endif
  f->pcb.mss = mss;
  f->pcb.cwnd = bdp;
  f->pcb.cc.ops = &tcp_bbr3_ops;
  f->pcb.cc.initial_rtt_us = initial_rtt;
  tcp_bbr3_ops.init(&f->pcb, 0);
  f->rs.acked = bdp;
  f->rs.rtt_us = rtt;
  f->rs.interval_us = rtt;
  f->rs.rate = rate;
}

static void
ack(struct flow *f, u32_t elapsed, int next_round)
{
  struct tcp_rate_sample *rs = &f->rs;
  struct tcp_cc *cc = &f->pcb.cc;
  rs->now_us += elapsed;
  rs->tx_in_flight = rs->prior_in_flight = rs->in_flight + rs->acked;
  if (next_round) {
    rs->prior_delivered = cc->delivered;
  }
  cc->delivered += rs->acked;
  cc->in_flight = rs->in_flight;
  rs->delivered = (u32_t)(cc->delivered - rs->prior_delivered);
  tcp_bbr3_ops.ack(&f->pcb, rs);
  rs->new_lost = rs->lost = 0;
}

static void
event(struct flow *f, enum tcp_cc_event type)
{
  tcp_bbr3_ops.event(&f->pcb, type, f->rs.now_us);
  if (type != TCP_CC_TX_START) {
    f->pcb.cc.in_recovery = type == TCP_CC_RECOVERY_START || type == TCP_CC_RTO;
  }
}

static void
lost(struct flow *f, u32_t bytes, u32_t flight)
{
  struct tcp_cc_loss loss;
  f->pcb.cc.lost += bytes;
  f->rs.new_lost += bytes;
  f->rs.lost += bytes;
  loss.now_us = f->rs.now_us;
  loss.bytes = bytes;
  loss.tx_in_flight = flight;
  loss.lost = f->rs.lost;
  loss.app_limited = f->rs.app_limited;
  tcp_bbr3_ops.loss(&f->pcb, &loss);
}

/* A.1, A.3. Three full rounds of insufficient growth after the baseline. */
static void
drain(struct flow *f)
{
  struct tcp_bbr3 *b = &f->pcb.cc.model.bbr3;
  unsigned i;
  start(f, rtt);
  CHECK(f->pcb.pacing.rate == 2770000);
#ifdef TEST_CLOCK_US
  CHECK(f->pcb.pacing.quantum == 2770);
#else
  CHECK(f->pcb.pacing.quantum == 3 * mss);
#endif
  for (i = 0; i < 4; ++i) {
    f->rs.in_flight = i * 5000;
    CHECK(f->pcb.cc.mode == TCP_CC_STARTUP);
    ack(f, rtt, 1);
    CHECK(b->full_bw_count == i && f->pcb.cc.bw == rate);
  }
  CHECK(b->full_bw_reached && f->pcb.cc.mode == TCP_CC_DRAIN);
  CHECK(f->pcb.pacing.rate == 495000 && f->pcb.pacing.quantum == 2 * mss);
}

static void
cruise(struct flow *f)
{
  drain(f);
  f->rs.in_flight = bdp;
  ack(f, rtt, 1);
  CHECK(f->pcb.cc.mode == TCP_CC_PROBE_BW && f->pcb.cc.model.bbr3.phase == BBR3_CRUISE);
  CHECK(f->pcb.pacing.rate == 990000);
}

static void
probe_up(struct flow *f)
{
  struct tcp_bbr3 *b = &f->pcb.cc.model.bbr3;
  CHECK(b->probe_wait >= 2000000 && b->probe_wait < 3000000);
  ack(f, b->probe_wait, 1);
  CHECK(b->phase == BBR3_REFILL);
  ack(f, rtt, 1);
  CHECK(b->phase == BBR3_UP && b->check_probe_loss);
}

static void
startup_and_drain(void)
{
  struct flow f;
  struct tcp_bbr3 *b = &f.pcb.cc.model.bbr3;
  unsigned i;
  start(&f, 0);
  CHECK(f.pcb.pacing.rate == 27700000);
  ack(&f, rtt, 1);
  CHECK(f.pcb.cc.min_rtt_us == rtt && f.pcb.pacing.rate == 2770000);
  f.rs.app_limited = 1;
  f.rs.rate = rate / 2;
  for (i = 0; i < 6; ++i) {
    ack(&f, rtt, 1);
  }
  CHECK(f.pcb.cc.mode == TCP_CC_STARTUP && f.pcb.cc.bw == rate);
  f.rs.rate = 2 * rate;
  ack(&f, rtt, 1);
  CHECK(f.pcb.cc.bw == 2 * rate && f.pcb.pacing.rate == 5484600);
  f.rs.app_limited = 0;
  f.rs.rate = 0;
  ack(&f, rtt, 1);
  CHECK(!b->full_bw_count);

  /* A.4, A.9. Bounded waits when the queue refuses to drain. */
  drain(&f);
  for (i = 0; i < 3; ++i) {
    CHECK(f.pcb.cc.mode == TCP_CC_DRAIN);
    ack(&f, rtt, 1);
  }
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_BW && b->phase == BBR3_DOWN);
  CHECK(f.pcb.pacing.rate == 891000);
  probe_up(&f);
  CHECK(f.pcb.pacing.rate == 1237500);

  /* A.5, A.8. A plateau in UP sends the flow through DOWN to CRUISE. */
  for (i = 0; i < 3; ++i) {
    CHECK(b->phase == BBR3_UP);
    ack(&f, rtt, 1);
  }
  CHECK(b->phase == BBR3_DOWN);
  f.rs.in_flight = bdp;
  ack(&f, rtt, 1);
  CHECK(b->phase == BBR3_CRUISE);
}

static void
loss_in_startup(void)
{
  struct flow f;
  unsigned i;
  /* Declaring the whole flight lost on timeout provides no count of
   * independent fast-recovery losses, even with SACK negotiated. */
  start(&f, rtt);
  ack(&f, rtt, 1);
  event(&f, TCP_CC_RTO);
  f.rs.in_flight = 15000;
  for (i = 0; i < 6; ++i) {
    lost(&f, mss, 20000);
  }
  ack(&f, rtt, 1);
  CHECK(f.pcb.cc.mode == TCP_CC_STARTUP && !f.pcb.cc.model.bbr3.full_bw_reached);
  event(&f, TCP_CC_RECOVERY_END);

  /* A.2, A.18. Even an application-limited sender respects high loss. */
  start(&f, rtt);
  f.rs.app_limited = 1;
  ack(&f, rtt, 1);
  event(&f, TCP_CC_RECOVERY_START);
  f.rs.in_flight = 15000;
  for (i = 0; i < 6; ++i) {
    lost(&f, mss, 20000);
  }
  ack(&f, rtt, 1);
  CHECK(f.pcb.cc.mode == TCP_CC_DRAIN && f.pcb.cc.model.bbr3.inflight_longterm == bdp);
  event(&f, TCP_CC_UNDO);
  CHECK(f.pcb.cc.mode == TCP_CC_STARTUP && !f.pcb.cc.model.bbr3.full_bw_reached);
  CHECK(f.pcb.cc.model.bbr3.inflight_longterm == (u32_t)-1);

  /* Classic fast recovery ends before the ACK reaches BBR. */
#if LWIP_TCP_SACK_IN
  f.pcb.flags &= (tcpflags_t)~TF_SACK;
#endif
  event(&f, TCP_CC_RECOVERY_START);
  lost(&f, 100, 20000);
  f.rs.lost = 0; /* sampled send was the repair */
  event(&f, TCP_CC_RECOVERY_END);
  ack(&f, rtt, 1);
  CHECK(f.pcb.cc.mode == TCP_CC_DRAIN);
}

static void
probe_rtt(void)
{
  struct flow f;
  struct tcp_bbr3 *b = &f.pcb.cc.model.bbr3;
  /* A.10. A higher first sample must not double the probe window. */
  cruise(&f);
  ack(&f, 5000000, 1);
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_BW);
  f.rs.rtt_us = 2 * rtt;
  f.rs.in_flight = bdp / 2 + 1;
  ack(&f, 5000000, 1);
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_RTT && f.pcb.cwnd == bdp / 2);
  CHECK(!b->probe_rtt_started && f.pcb.cc.app_limited);
  f.rs.in_flight = bdp / 2;
  f.rs.acked = mss;
  f.rs.app_limited = 1;
  ack(&f, rtt, 1);
  CHECK(b->probe_rtt_started);
  ack(&f, 200000, 0);
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_RTT && !b->probe_rtt_round_done);
  ack(&f, rtt, 1);
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_BW && b->phase == BBR3_CRUISE);
  CHECK(f.pcb.cwnd > bdp / 2 && f.pcb.cc.min_rtt_us == 2 * rtt);

  /* A.11. The idle gap drained the queue already. */
  f.rs.now_us += 11000000;
  event(&f, TCP_CC_TX_START);
  CHECK(b->idle_restart && f.pcb.pacing.rate == 990000);
  ack(&f, rtt, 1);
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_BW && !b->idle_restart);

  /* A.20. With no plateau, resume Startup after the time and round gates. */
  start(&f, rtt);
  f.rs.app_limited = 1;
  ack(&f, rtt, 1);
  ack(&f, 10000000, 1);
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_RTT);
  ack(&f, 199999, 1);
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_RTT && b->probe_rtt_round_done);
  ack(&f, 1, 0);
  CHECK(f.pcb.cc.mode == TCP_CC_STARTUP);
}

static void
probe_loss_and_undo(void)
{
  struct flow f;
  struct tcp_bbr3 *b = &f.pcb.cc.model.bbr3;
  u32_t before;
  unsigned i;
  /* A.6, A.7, A.22. Application-limited rounds can leave REFILL but do
   * not establish a bandwidth plateau or lower the long-term bound. */
  cruise(&f);
  f.rs.rate = rate / 4;
  f.rs.app_limited = 1;
  probe_up(&f);
  for (i = 0; i < 4; ++i) {
    ack(&f, rtt, 1);
  }
  CHECK(b->phase == BBR3_UP && f.pcb.cc.bw == rate);
  event(&f, TCP_CC_RECOVERY_START);
  lost(&f, mss, 12000);
  CHECK(b->phase == BBR3_DOWN && b->inflight_longterm == (u32_t)-1);

  /* A.18, A.19. Both kinds of spurious recovery undo the probe cut.
   * In a 12000-byte flight the loss threshold lies 224 bytes into
   * the lost segment, well before its end. */
  for (i = 0; i < 2; ++i) {
    cruise(&f);
    probe_up(&f);
    before = f.pcb.cwnd;
    event(&f, i ? TCP_CC_RTO : TCP_CC_RECOVERY_START);
    lost(&f, mss, 12000);
    CHECK(b->phase == BBR3_DOWN && b->inflight_longterm == 11224);
    CHECK(f.pcb.cwnd == (i ? mss : 11224));
    event(&f, TCP_CC_UNDO);
    CHECK(b->phase == BBR3_REFILL && b->inflight_longterm == (u32_t)-1);
    CHECK(f.pcb.cwnd == before);
  }
}

static void
probe_loss_threshold(int sack)
{
  struct flow f;
  const int rack = sack && LWIP_TCP_RACK;
  u32_t bytes;
  /* At and below 2% only an active RACK detector can keep probing.
   * Without it the first loss ends the probe, even with SACK. */
  for (bytes = 239; bytes <= 241; ++bytes) {
    cruise(&f);
#if LWIP_TCP_SACK_IN
    if (!sack) {
      f.pcb.flags &= (tcpflags_t)~TF_SACK;
    }
#endif
    probe_up(&f);
    event(&f, TCP_CC_RECOVERY_START);
    lost(&f, bytes, 12000);
    if (rack && bytes <= 240) {
      CHECK(f.pcb.cc.model.bbr3.phase == BBR3_UP && f.pcb.cc.model.bbr3.check_probe_loss);
    } else {
      CHECK(f.pcb.cc.model.bbr3.phase == BBR3_DOWN && !f.pcb.cc.model.bbr3.check_probe_loss);
    }
  }
}

static void
probe_compressed_acks(void)
{
  struct flow f;
  struct tcp_bbr3 *b = &f.pcb.cc.model.bbr3;
  cruise(&f);
  b->inflight_longterm = 5 * mss;
  f.rs.acked = mss;
  f.rs.in_flight = 0;
  probe_up(&f);
  CHECK(f.pcb.cwnd == 5 * mss && b->probe_up_acked_per_inc == 5 * mss);

  /* The first ACK sees a full window. Two more segments are acknowledged
   * before the pacer can replace any of the five original segments. */
  f.rs.cwnd_limited = 1;
  f.rs.in_flight = 4 * mss;
  ack(&f, rtt, 1);
  CHECK(b->inflight_longterm == 5 * mss);
  f.rs.cwnd_limited = 0;
  f.rs.acked = 2 * mss;
  f.rs.in_flight = 2 * mss;
  ack(&f, 0, 0);
  CHECK(b->inflight_longterm == 6 * mss && f.pcb.cwnd == 6 * mss);

  /* The next ACK covers a later send. This round never filled its window. */
  f.rs.acked = 3 * mss;
  f.rs.in_flight = 0;
  ack(&f, rtt, 1);
  CHECK(b->inflight_longterm == 6 * mss && f.pcb.cwnd == 6 * mss);
}

static void
probe_growth_and_loss(void)
{
  struct flow f;
  struct tcp_bbr3 *b = &f.pcb.cc.model.bbr3;
  u32_t previous;
  unsigned i;
  cruise(&f);
  probe_up(&f);
  event(&f, TCP_CC_RECOVERY_START);
  lost(&f, mss, 12000);
  CHECK(b->phase == BBR3_DOWN && b->inflight_longterm == 11224);
  lost(&f, mss, 5000);
  CHECK(b->inflight_longterm == 11224); /* one cut per probe */
  event(&f, TCP_CC_RECOVERY_END);
  f.rs.in_flight = 0;
  ack(&f, rtt, 1);
  CHECK(b->phase == BBR3_CRUISE && f.pcb.cwnd == 9541);
  /* The first probe after high loss stops at the risky flight. The
   * residual 224 bytes cannot fit another full-sized segment. */
  f.rs.acked = 9000;
  probe_up(&f);
  f.rs.acked = b->inflight_longterm / mss * mss;
  f.rs.cwnd_limited = 1;
  ack(&f, rtt, 1);
  f.rs.cwnd_limited = 0;
  CHECK(b->phase == BBR3_DOWN && b->prev_probe_precautionary);
  ack(&f, rtt, 1);
  CHECK(b->phase == BBR3_REFILL);
  ack(&f, rtt, 1);
  CHECK(b->phase == BBR3_UP);
  /* A.15. A successful cautious probe permits an increasing slope.
   * Hitting the inflight bound does not count as a bandwidth plateau. */
  f.rs.cwnd_limited = 1;
  for (i = 0; i < 4; ++i) {
    previous = b->inflight_longterm;
    f.rs.acked = previous;
    ack(&f, rtt, 1);
    CHECK(b->phase == BBR3_UP && b->inflight_longterm >= previous + (mss << i));
  }
  f.rs.rate *= 10;
  ack(&f, rtt, 1);
  CHECK(f.pcb.cc.bw == 10 * rate && f.pcb.pacing.rate == 12375000);
  /* A.21. Another loss reduces an existing limit. */
  previous = b->inflight_longterm;
  event(&f, TCP_CC_RECOVERY_START);
  lost(&f, mss, 6000);
  CHECK(b->phase == BBR3_DOWN && b->inflight_longterm < previous);
  CHECK(b->inflight_longterm >= (u64_t)previous * 7 / 10);
}

static void
shortterm_and_max_filter(void)
{
  struct flow f;
  struct tcp_bbr3 *b = &f.pcb.cc.model.bbr3;
  unsigned i;
  /* A.16, A.17. Loss adjusts short-term bounds once per loss round,
   * while the two-cycle max filter remembers the previous capacity. */
  cruise(&f);
  ack(&f, rtt, 1);
  f.rs.acked = mss;
  f.rs.rate = rate / 10;
  ack(&f, rtt, 1);
  event(&f, TCP_CC_RECOVERY_START);
  lost(&f, mss, bdp);
  ack(&f, rtt, 0);
  CHECK(b->bw_shortterm == (u64_t)-1);
  ack(&f, rtt, 1);
  CHECK(f.pcb.cc.bw == 700000 && b->inflight_shortterm == 21000);
  CHECK(b->bw_previous == rate && b->bw_current == rate / 10);
  event(&f, TCP_CC_UNDO);
  CHECK(f.pcb.cc.bw == rate && b->inflight_shortterm == (u32_t)-1);
  event(&f, TCP_CC_RECOVERY_START);
  lost(&f, mss, bdp);
  ack(&f, rtt, 1);
  event(&f, TCP_CC_RECOVERY_END);
  CHECK(b->bw_shortterm == 700000);
  probe_up(&f);
  CHECK(b->bw_shortterm == (u64_t)-1 && f.pcb.cc.bw == rate);
  for (i = 0; i < 3; ++i) {
    ack(&f, rtt, 1);
  }
  CHECK(b->phase == BBR3_DOWN && f.pcb.cc.bw == rate);
  ack(&f, rtt, 1);
  CHECK(f.pcb.cc.bw == rate / 10 && b->bw_previous == rate / 10);
}

static void
aggregation_and_small_bdp(void)
{
  struct flow f;
  struct tcp_bbr3 *b = &f.pcb.cc.model.bbr3;
  unsigned i;
  /* A.12, A.13. Remember one round in Startup and ten thereafter. */
  start(&f, rtt);
  ack(&f, rtt, 1);
  f.rs.acked = 16000;
  ack(&f, rtt, 1);
  CHECK(b->extra_acked == 16000 && f.pcb.cwnd > 2 * bdp);
  f.rs.acked = bdp;
  ack(&f, 2 * rtt, 1);
  CHECK(b->extra_acked == bdp);
  cruise(&f);
  f.rs.acked = 16000;
  ack(&f, rtt, 1);
  CHECK(b->extra_acked == 16000 && f.pcb.cwnd == 36000);
  f.rs.acked = bdp;
  for (i = 0; i < 9; ++i) {
    ack(&f, 2 * rtt, 1);
    CHECK(b->extra_acked == 16000);
  }
  ack(&f, 2 * rtt, 1);
  CHECK(b->extra_acked == bdp);

  /* A.14. A tiny BDP still leaves room for delayed ACKs. */
  start(&f, rtt);
  f.rs.rate = mss;
  f.rs.acked = mss;
  f.rs.interval_us = 1000000;
  for (i = 0; i < 4; ++i) {
    ack(&f, 1000000, 1);
  }
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_BW && f.pcb.cwnd >= 4 * mss);
  CHECK(f.pcb.pacing.rate == 990 && f.pcb.pacing.quantum == 2 * mss);
  ack(&f, 7000000, 1);
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_RTT && f.pcb.cwnd == 4 * mss);
}

static void
arithmetic_limits(void)
{
  struct flow f;
  u64_t peak = (u64_t)LWIP_UINT32_MAX * 1000000U;
  /* The sampler can represent up to UINT32_MAX bytes per microsecond.
   * Exercise the model independently at the limits of its input types. */
  start(&f, rtt);
  f.rs.rate = peak;
  f.rs.interval_us = 1;
  f.rs.acked = LWIP_UINT32_MAX;
  ack(&f, rtt, 1);
  CHECK(f.pcb.cc.bw == peak && f.pcb.cwnd == TCPWND_MAX);
  CHECK(f.pcb.pacing.rate == peak / 10000U * 277U * 99U);
  CHECK(f.pcb.pacing.quantum == 65536U);
  f.rs.acked = mss;
  ack(&f, rtt, 1);
  CHECK(f.pcb.cwnd == TCPWND_MAX && f.pcb.cc.delivered > LWIP_UINT32_MAX);
}

void
test_bbr3(void)
{
  startup_and_drain();
  loss_in_startup();
  probe_rtt();
  probe_loss_and_undo();
  probe_loss_threshold(0);
#if LWIP_TCP_SACK_IN
  probe_loss_threshold(1);
#endif
  probe_growth_and_loss();
  probe_compressed_acks();
  shortterm_and_max_filter();
  aggregation_and_small_bdp();
  arithmetic_limits();
}

#endif /* LWIP_TCP_BBR3 */
