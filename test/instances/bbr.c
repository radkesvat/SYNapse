/* SPDX-License-Identifier: BSD-3-Clause */
/* Deterministic BBRv1 model tests. A sample may span a different interval
 * from the time between ACKs, as with compressed ACKs or multiple flights. */
#include "test.h"
#include "lwip/instance.h"
#include "lwip/priv/tcp_priv.h"
#include <string.h>

#if LWIP_TCP_BBR
struct bbr_test {
  struct tcp_pcb pcb;
  struct tcp_rate_sample rs;
};

static void
start(struct bbr_test *f, u32_t rtt)
{
  memset(f, 0, sizeof(*f));
#if LWIP_MULTI_INSTANCE
  f->pcb.instance = lwip_instance_current();
#endif
  f->pcb.mss = 1000;
  f->pcb.cwnd = 10000;
  f->pcb.cc.ops = &tcp_bbr_ops;
  f->pcb.cc.initial_rtt_us = rtt;
  tcp_bbr_ops.init(&f->pcb, 0);
  f->rs.acked = 10000;
  f->rs.rate = 100000;
  f->rs.interval_us = 100000;
  f->rs.rtt_us = 100000;
}

static void
ack(struct bbr_test *f, u32_t elapsed, int next_round)
{
  struct tcp_rate_sample *rs = &f->rs;
  struct tcp_cc *cc = &f->pcb.cc;
  rs->now_us += elapsed;
  rs->prior_in_flight = rs->in_flight + rs->acked + rs->new_lost;
  if (next_round) {
    rs->prior_delivered = cc->delivered;
  }
  cc->delivered += rs->acked;
  cc->lost += rs->new_lost;
  cc->in_flight = rs->in_flight;
  rs->delivered = (u32_t)(cc->delivered - rs->prior_delivered);
  tcp_bbr_ops.ack(&f->pcb, rs);
}

static void
event(struct bbr_test *f, enum tcp_cc_event type)
{
  tcp_bbr_ops.event(&f->pcb, type, f->rs.now_us);
  if (type != TCP_CC_TX_START) {
    f->pcb.cc.in_recovery = type == TCP_CC_RECOVERY_START || type == TCP_CC_RTO;
  }
}

static void
rate_filter_and_startup(void)
{
  struct bbr_test f;
  struct tcp_bbr *bbr = &f.pcb.cc.model.bbr;
  unsigned i;
  start(&f, 0);
  CHECK(f.pcb.cc.mode == TCP_CC_STARTUP && f.pcb.cc.bw == 0);
  CHECK(f.pcb.pacing.rate == (u64_t)10000000 * 739 * 99 / 25600);
  /* The model allows 27 MSS. A millisecond tick earns 28.58 MSS. */
#ifdef TEST_CLOCK_US
  CHECK(f.pcb.pacing.quantum == 27000);
#else
  CHECK(f.pcb.pacing.quantum == 29000);
#endif
  ack(&f, 100000, 1);
  CHECK(bbr->round == 1 && f.pcb.cc.min_rtt_us == 100000);
  CHECK(f.pcb.pacing.rate == (u64_t)100000 * 739 * 99 / 25600);
  CHECK(f.pcb.pacing.quantum == 2000 && f.pcb.cwnd == 20000);

  f.rs.acked = 1000;
  f.rs.rate = 90000;
  ack(&f, 1000, 0);
  CHECK(bbr->round == 1 && bbr->full_bw_count == 0);
  f.rs.rate = 0;
  ack(&f, 1000, 1);
  CHECK(bbr->round == 1 && f.pcb.cc.bw == 100000);
  f.rs.app_limited = 1;
  f.rs.rate = 10000;
  for (i = 0; i < 15; ++i) {
    ack(&f, 100000, 1);
  }
  CHECK(f.pcb.cc.bw == 100000 && bbr->full_bw_count == 0);
  f.rs.rate = 200000;
  ack(&f, 100000, 1);
  CHECK(f.pcb.cc.bw == 200000 && f.pcb.cc.mode == TCP_CC_STARTUP);
  f.rs.app_limited = 0;
  f.rs.rate = 100000;
  for (i = 0; i < 10; ++i) {
    ack(&f, 100000, 1);
    CHECK(f.pcb.cc.bw == 200000);
  }
  ack(&f, 100000, 1);
  CHECK(f.pcb.cc.bw == 100000);
}

static void
fill_pipe(struct bbr_test *f)
{
  start(f, 100000);
  ack(f, 100000, 1);
  f->rs.in_flight = 10000;
  ack(f, 100000, 1);
  f->rs.in_flight = 20000;
  ack(f, 100000, 1);
  CHECK(f->pcb.cc.mode == TCP_CC_STARTUP);
  ack(f, 100000, 1);
  CHECK(f->pcb.cc.mode == TCP_CC_DRAIN && f->pcb.ssthresh == 16000);
  CHECK(f->pcb.pacing.rate == (u64_t)100000 * 88 * 99 / 25600);
  CHECK(f->pcb.pacing.quantum == 1000);
  f->rs.in_flight = 10000;
  ack(f, 100000, 1);
  CHECK(f->pcb.cc.mode == TCP_CC_PROBE_BW && f->pcb.cc.model.bbr.cycle != 1);
}

static void
gain_cycle_and_idle(void)
{
  struct bbr_test f;
  struct tcp_bbr *bbr = &f.pcb.cc.model.bbr;
  unsigned i;
  fill_pipe(&f);
  for (i = 0; bbr->cycle && i < 7; ++i) {
    CHECK(f.pcb.pacing.rate == 99000);
    ack(&f, 100001, 1);
  }
  CHECK(bbr->cycle == 0 && f.pcb.pacing.rate == 123750);
  f.rs.in_flight = 0;
  ack(&f, 100001, 1); /* elapsed, but still below the probe target */
  CHECK(bbr->cycle == 0);
  f.rs.in_flight = 16000;
  ack(&f, 5000, 1);
  CHECK(bbr->cycle == 1 && f.pcb.pacing.rate == 74250);
  f.rs.in_flight = 0;
  ack(&f, 1000, 1); /* drain can finish early */
  CHECK(bbr->cycle == 2 && f.pcb.pacing.rate == 99000);
  for (i = 0; i < 6; ++i) {
    ack(&f, 100001, 1);
  }
  CHECK(bbr->cycle == 0);
  f.rs.new_lost = 1000;
  ack(&f, 100001, 1); /* loss ends an upward probe even at low flight */
  CHECK(bbr->cycle == 1);
  f.rs.new_lost = 0;
  f.rs.now_us += 11000000;
  event(&f, TCP_CC_TX_START);
  CHECK(f.pcb.pacing.rate == 99000 && bbr->ack_epoch_bytes == 0 && bbr->idle_restart);
  ack(&f, 100000, 1);
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_BW && !bbr->idle_restart);
}

static void
aggregation(void)
{
  struct bbr_test f;
  struct tcp_bbr *bbr = &f.pcb.cc.model.bbr;
  unsigned i;
  fill_pipe(&f);
  /* A compressed delivery can add at most 100 ms of the measured rate. */
  f.rs.acked = 18000;
  ack(&f, 200000, 1);
  CHECK(bbr->extra[bbr->extra_slot] == 18000);
  CHECK(f.pcb.cwnd == (bbr->cycle == 0 ? 36000 : 34000));
  f.rs.acked = 2000;
  for (i = 0; i < 10; ++i) {
    ack(&f, 100000, 1);
  }
  CHECK(bbr->extra[0] == 2000 && bbr->extra[1] == 2000);
  CHECK(f.pcb.cwnd == (bbr->cycle == 0 ? 28000 : 26000));
}

static void
probe_rtt(void)
{
  struct bbr_test f;
  struct tcp_bbr *bbr = &f.pcb.cc.model.bbr;
  fill_pipe(&f);
  f.rs.acked = 1000;
  f.rs.rtt_us = 120000;
  f.rs.delayed_ack = 1;
  ack(&f, 10000000, 1);
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_RTT && f.pcb.cwnd == 4000);
  CHECK(!bbr->probe_rtt_started && f.pcb.cc.min_rtt_us == 100000 && f.pcb.cc.app_limited);
  f.rs.in_flight = 3000;
  f.rs.rtt_us = 90000;
  f.rs.delayed_ack = 0;
  ack(&f, 100000, 1);
  CHECK(bbr->probe_rtt_started && f.pcb.cc.min_rtt_us == 90000);
  ack(&f, 200001, 0);
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_RTT); /* still need a round */
  ack(&f, 1000, 1);
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_BW && f.pcb.cwnd > 4000);

  ack(&f, 10000001, 1);
  ack(&f, 199999, 1);
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_RTT && bbr->probe_rtt_round_done);
  ack(&f, 2, 0);
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_BW);

  start(&f, 100000);
  f.rs.app_limited = 1;
  ack(&f, 10000001, 1);
  CHECK(f.pcb.cc.mode == TCP_CC_PROBE_RTT);
  f.rs.now_us += 300000;
  event(&f, TCP_CC_TX_START);
  CHECK(f.pcb.cc.mode == TCP_CC_STARTUP && f.pcb.cwnd == 10000);
}

static void
recovery(void)
{
  struct bbr_test f;
  struct tcp_bbr *bbr = &f.pcb.cc.model.bbr;
  start(&f, 100000);
  ack(&f, 100000, 1);
  event(&f, TCP_CC_RECOVERY_START);
  f.rs.acked = 2000;
  f.rs.new_lost = 2000;
  f.rs.in_flight = 6000;
  ack(&f, 100000, 1);
  CHECK(f.pcb.cwnd == 8000 && bbr->packet_conservation && bbr->prior_cwnd == 20000);
  f.rs.new_lost = 0;
  ack(&f, 1000, 0);
  CHECK(f.pcb.cwnd == 8000 && bbr->packet_conservation);
  ack(&f, 100000, 1);
  CHECK(f.pcb.cwnd == 10000 && !bbr->packet_conservation);
  event(&f, TCP_CC_UNDO);
  CHECK(f.pcb.cwnd == 20000 && !bbr->lt_sampling && !bbr->full_bw);
  event(&f, TCP_CC_RTO);
  CHECK(f.pcb.cwnd == f.pcb.mss && bbr->lt_sampling);
  event(&f, TCP_CC_RECOVERY_END);
  CHECK(f.pcb.cwnd == 20000);
  f.rs.acked = 1000;
  f.rs.new_lost = 5000; /* RTO losses first reported on the recovery exit ACK */
  ack(&f, 100000, 1);
  CHECK(f.pcb.cwnd == 21000);
}

static void
policer(void)
{
  struct bbr_test f;
  struct tcp_bbr *bbr = &f.pcb.cc.model.bbr;
  unsigned i;
  start(&f, 100000);
  f.rs.rate = 125000; /* peak is higher than sustained throughput */
  f.rs.new_lost = 2000;
  for (i = 0; i < 7; ++i) {
    ack(&f, 100000, 1);
    CHECK(!bbr->lt_limited);
  }
  ack(&f, 100000, 1);
  CHECK(bbr->lt_limited && f.pcb.cc.bw == 100000 && f.pcb.pacing.rate == 99000);
  f.rs.new_lost = 0;
  for (i = 0; i < 47; ++i) {
    ack(&f, 100000, 1);
    CHECK(bbr->lt_limited);
  }
  ack(&f, 100000, 1);
  CHECK(!bbr->lt_limited && f.pcb.cc.bw == 125000);
  f.rs.new_lost = 2000;
  ack(&f, 100000, 1);
  CHECK(bbr->lt_sampling);
  f.rs.app_limited = 1;
  ack(&f, 100000, 1);
  CHECK(!bbr->lt_sampling);
}

static void
large_samples(void)
{
  struct bbr_test f;
  unsigned i;
  start(&f, 0xffffffffU);
  f.rs.rtt_us = 0;
  f.rs.rate = (u64_t)0xffffffffU * 1000000U;
  f.rs.acked = 0xffffffffU;
  ack(&f, 1, 1);
  CHECK(f.pcb.pacing.rate == f.rs.rate / 100 * 739 * 99 / 256);
  CHECK(f.pcb.pacing.quantum == 65000 && f.pcb.cwnd == (tcpwnd_size_t)-1);
  for (i = 0; i < 3; ++i) {
    ack(&f, 1, 1);
  }
  CHECK(f.pcb.ssthresh == (tcpwnd_size_t)-1 && f.pcb.cwnd == (tcpwnd_size_t)-1);
}

void
test_bbr(void)
{
  rate_filter_and_startup();
  gain_cycle_and_idle();
  aggregation();
  probe_rtt();
  recovery();
  policer();
  large_samples();
}
#endif /* LWIP_TCP_BBR */
