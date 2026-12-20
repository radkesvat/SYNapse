/* SPDX-License-Identifier: BSD-3-Clause */
/**
 * @file
 * BBRv1 congestion control for SYNapse.
 *
 * Algorithm reference: google/bbr, commit 674859761ded9f32690c7bdaf22ef585531452ed,
 * net/ipv4/tcp_bbr.c (GPL-2.0 OR BSD-3-Clause), by Van Jacobson,
 * Neal Cardwell, Yuchung Cheng and Soheil Hassas Yeganeh.
 *
 * This implementation measures payload bytes and uses the TCP sender's
 * actual pacing quantum. All state, including the filters, lives on the PCB.
 */
#include "lwip/opt.h"

#if LWIP_TCP && LWIP_TCP_BBR
#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/tcp_cc.h"

#define BBR_GAIN_ONE 256U
#define BBR_GAIN_STARTUP 739U /* 2 / ln(2), rounded up in Q8 */
#define BBR_GAIN_DRAIN 88U    /* reciprocal of startup gain */
#define BBR_GAIN_UP 320U
#define BBR_GAIN_DOWN 192U
#define BBR_BW_ROUNDS 10U
#define BBR_MIN_RTT_WINDOW_US 10000000U
#define BBR_PROBE_RTT_US 200000U
#define BBR_MIN_SEGMENTS 4U
#define BBR_ACK_WINDOW_ROUNDS 5U

/* Saturate to the widest TCP window before scaling a rate by an interval.
 * A short ACK interval followed by a very long RTT can overflow even u64_t. */
static u32_t
bbr_bytes(u64_t rate, u32_t us, u32_t gain, int round_up)
{
  const u32_t scale = BBR_GAIN_ONE * 1000000U;
  u64_t duration = (u64_t)us * gain;
  /* At rates below 4 GiB/s and gain-adjusted intervals below one
   * second we can skip the variable 64-bit division on the ACK path. */
  if ((rate > 0xffffffffU || duration > scale) && duration && rate > (u64_t)0xffffffffU * scale / duration) {
    return 0xffffffffU;
  }
  return (u32_t)((rate * duration + (round_up ? scale - 1U : 0U)) / scale);
}

/* Apply a 1% pacing margin. The sampler's maximum rate is UINT32_MAX
 * bytes per microsecond. Split the product to preserve all significant bits. */
static u64_t
bbr_pacing_rate(u64_t bw, u32_t gain)
{
  const u32_t scale = BBR_GAIN_ONE * 100U;
  u32_t factor = gain * 99U;
  u64_t rate = (bw / scale) * factor + (bw % scale) * factor / scale;
  return LWIP_MAX(rate, 1U);
}

static void
bbr_pace(struct tcp_pcb *pcb, u64_t rate)
{
  /* The model rounds down to whole MSS units. The pacer accounts for
   * clock granularity within the same segment and byte limits. */
  u32_t bytes = (u32_t)LWIP_MIN(rate / 1024U, 65535U);
  u32_t segments = LWIP_MAX(bytes / pcb->mss, rate < 150000U ? 1U : 2U);
  u32_t max_segments = LWIP_MIN(127U, 65535U / pcb->mss);
  segments = LWIP_MIN(segments, max_segments);
  tcp_pacing_set_cc_rate(pcb, rate, segments * pcb->mss, max_segments * pcb->mss);
}

static void
bbr_initial_rate(struct tcp_pcb *pcb)
{
  u32_t rtt = pcb->cc.min_rtt_us ? pcb->cc.min_rtt_us : 1000U;
  u64_t rate = (u64_t)pcb->cwnd * 1000000U / rtt;
  bbr_pace(pcb, bbr_pacing_rate(rate, BBR_GAIN_STARTUP));
}

/* A three-candidate running maximum keeps the cost independent of the
 * number of ACKs in a round. Seed younger candidates at a quarter and
 * half of the bandwidth window so an old peak can age out gracefully. */
static void
bbr_record_rate(struct tcp_bbr *bbr, u64_t rate)
{
  unsigned i = 0;
  while (i < 3 && bbr->bw[i] > rate) {
    ++i;
  }
  if (bbr->round - bbr->bw_round[2] > BBR_BW_ROUNDS) {
    i = 0;
  } else if (bbr->round - bbr->bw_round[0] > BBR_BW_ROUNDS / 4U && bbr->bw_round[1] == bbr->bw_round[0]) {
    i = LWIP_MIN(i, 1U);
  } else if (bbr->round - bbr->bw_round[0] > BBR_BW_ROUNDS / 2U && bbr->bw_round[2] == bbr->bw_round[1]) {
    i = LWIP_MIN(i, 2U);
  }
  for (; i < 3; ++i) {
    bbr->bw[i] = rate;
    bbr->bw_round[i] = bbr->round;
  }
  while (bbr->round - bbr->bw_round[0] > BBR_BW_ROUNDS) {
    for (i = 0; i < 2; ++i) {
      bbr->bw[i] = bbr->bw[i + 1U];
      bbr->bw_round[i] = bbr->bw_round[i + 1U];
    }
    bbr->bw[2] = rate;
    bbr->bw_round[2] = bbr->round;
  }
}

static void
bbr_enter_probe_bw(struct tcp_pcb *pcb, u64_t now)
{
  struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  pcb->cc.mode = TCP_CC_PROBE_BW;
  /* Disperse probes across flows. Never start in the low-gain phase. */
  bbr->cycle = (u8_t)((8U - tcp_cc_rand(pcb) % 7U) & 7U);
  bbr->phase_stamp = now;
}

static void
bbr_reset_policer(struct tcp_bbr *bbr)
{
  bbr->lt_sampling = 0;
  bbr->lt_limited = 0;
  bbr->lt_rounds = 0;
  bbr->lt_bw = 0;
}

static void
bbr_start_interval(struct tcp_pcb *pcb, u64_t now)
{
  struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  bbr->lt_stamp = now;
  bbr->lt_delivered = pcb->cc.delivered;
  bbr->lt_lost = pcb->cc.lost;
  bbr->lt_rounds = 0;
  bbr->lt_sampling = 1;
}

/* Compare two consecutive loss-delimited intervals. A stable rate under
 * heavy loss suggests a token bucket whose burst allowance is exhausted. */
static void
bbr_check_policer(struct tcp_pcb *pcb, u64_t now, int round_start, int loss, int app_limited)
{
  struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  u64_t elapsed, delivered, lost, rate, diff;

  if (bbr->lt_limited) {
    if (round_start && pcb->cc.mode == TCP_CC_PROBE_BW && ++bbr->lt_rounds >= 48U) {
      bbr_reset_policer(bbr);
      bbr_enter_probe_bw(pcb, now);
    }
    return;
  }
  if (app_limited) {
    bbr_reset_policer(bbr);
    return;
  }
  if (!bbr->lt_sampling) {
    if (!loss) {
      return;
    }
    bbr_start_interval(pcb, now);
  }
  if (round_start) {
    ++bbr->lt_rounds;
  }
  elapsed = now - bbr->lt_stamp;
  if (bbr->lt_rounds > 16U || elapsed > 0xffffffffU) {
    bbr_reset_policer(bbr);
    return;
  }
  if (!loss || bbr->lt_rounds < 4U || elapsed < 1000U) {
    return;
  }
  delivered = pcb->cc.delivered - bbr->lt_delivered;
  lost = pcb->cc.lost - bbr->lt_lost;
  if (delivered > (u64_t)-1 / 1000000U || lost > (u64_t)-1 / BBR_GAIN_ONE) {
    bbr_reset_policer(bbr);
    return;
  }
  /* Require at least 50 lost per 256 delivered (about 20%). */
  if (!delivered || lost * BBR_GAIN_ONE < delivered * 50U) {
    return;
  }
  rate = delivered * 1000000U / elapsed;
  diff = rate > bbr->lt_bw ? rate - bbr->lt_bw : bbr->lt_bw - rate;
  if (bbr->lt_bw && (diff <= bbr->lt_bw / 8U || bbr_pacing_rate(diff, BBR_GAIN_ONE) <= 500U)) {
    bbr->lt_limited = 1;
    bbr->lt_bw = (bbr->lt_bw + rate) / 2U;
    bbr->lt_rounds = 0;
  } else {
    bbr->lt_bw = rate;
    bbr_start_interval(pcb, now);
  }
}

/* Two staggered five-round windows remember bursts of ACKs above the
 * expected delivery rate. Restart the epoch whenever delivery catches up. */
static void
bbr_measure_aggregation(struct tcp_pcb *pcb, const struct tcp_rate_sample *rs, int round_start)
{
  struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  u64_t elapsed = rs->now_us - bbr->ack_epoch_stamp;
  u64_t count = (u64_t)bbr->ack_epoch_bytes + rs->acked;
  u32_t expected, extra;

  if (round_start && ++bbr->extra_age == BBR_ACK_WINDOW_ROUNDS) {
    bbr->extra_age = 0;
    bbr->extra_slot ^= 1U;
    bbr->extra[bbr->extra_slot] = 0;
  }
  expected = bbr_bytes(pcb->cc.bw, (u32_t)LWIP_MIN(elapsed, 0xffffffffU), BBR_GAIN_ONE, 0);
  if (bbr->ack_epoch_bytes <= expected || count >= ((u64_t)pcb->mss << 20) || count > 0xffffffffU) {
    bbr->ack_epoch_stamp = rs->now_us;
    bbr->ack_epoch_bytes = 0;
    expected = 0;
  }
  bbr->ack_epoch_bytes += rs->acked;
  extra = LWIP_MIN(bbr->ack_epoch_bytes - expected, pcb->cwnd);
  if (extra > bbr->extra[bbr->extra_slot]) {
    bbr->extra[bbr->extra_slot] = extra;
  }
}

static u32_t
bbr_gain(const struct tcp_pcb *pcb)
{
  const struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  switch (pcb->cc.mode) {
  case TCP_CC_STARTUP:
    return BBR_GAIN_STARTUP;
  case TCP_CC_DRAIN:
    return BBR_GAIN_DRAIN;
  case TCP_CC_PROBE_BW:
    if (!bbr->lt_limited) {
      if (bbr->cycle == 0) {
        return BBR_GAIN_UP;
      }
      if (bbr->cycle == 1) {
        return BBR_GAIN_DOWN;
      }
    }
    break;
  default:
    break;
  }
  return BBR_GAIN_ONE;
}

/* Add three send quanta of headroom and round to an even number of
 * segments for delayed ACKs. During an upward probe, reserve an extra
 * pair of segments so small BDP paths can still see an increase. */
static u64_t
bbr_target(const struct tcp_pcb *pcb, u64_t rate, u32_t gain, u32_t extra)
{
  const struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  u32_t pair = (u32_t)2 * pcb->mss;
  u64_t target = pcb->cc.min_rtt_us ? bbr_bytes(rate, pcb->cc.min_rtt_us, gain, 1) : bbr->initial_cwnd;
  target += (u64_t)3 * pcb->pacing.quantum + extra;
  target = ((target + pair - 1U) / pair) * pair;
  if (pcb->cc.mode == TCP_CC_PROBE_BW && bbr->cycle == 0) {
    target += pair;
  }
  return target;
}

static void
bbr_cycle(struct tcp_pcb *pcb, const struct tcp_rate_sample *rs)
{
  struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  u32_t gain = bbr_gain(pcb);
  int advance = rs->now_us - bbr->phase_stamp > pcb->cc.min_rtt_us;
  /* Pacing holds bytes in unsent until departure. Only actual sends
   * count toward prior_in_flight, so there is no lower-layer queue of
   * future departures to subtract. */
  if (gain > BBR_GAIN_ONE) {
    advance = advance && (rs->new_lost || rs->prior_in_flight >= bbr_target(pcb, bbr->bw[0], gain, 0));
  } else if (gain < BBR_GAIN_ONE) {
    advance = advance || rs->prior_in_flight <= bbr_target(pcb, bbr->bw[0], BBR_GAIN_ONE, 0);
  }
  if (advance) {
    bbr->cycle = (u8_t)((bbr->cycle + 1U) & 7U);
    bbr->phase_stamp = rs->now_us;
  }
}

static void
bbr_check_startup(struct tcp_pcb *pcb, const struct tcp_rate_sample *rs, int round_start)
{
  struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  /* Three non-app-limited rounds without 25% growth fill the pipe.
   * We can skip draining when the flight already fits the path. */
  if (!bbr->full_bw_reached && round_start && !rs->app_limited) {
    if (bbr->bw[0] >= bbr->full_bw + bbr->full_bw / 4U) {
      bbr->full_bw = bbr->bw[0];
      bbr->full_bw_count = 0;
    } else if (++bbr->full_bw_count >= 3U) {
      bbr->full_bw_reached = 1;
    }
  }
  if (pcb->cc.mode == TCP_CC_STARTUP && bbr->full_bw_reached) {
    pcb->cc.mode = TCP_CC_DRAIN;
    pcb->ssthresh = tcp_cc_window(bbr_target(pcb, bbr->bw[0], BBR_GAIN_ONE, 0));
  }
  if (pcb->cc.mode == TCP_CC_DRAIN && rs->in_flight <= bbr_target(pcb, bbr->bw[0], BBR_GAIN_ONE, 0)) {
    bbr_enter_probe_bw(pcb, rs->now_us);
  }
}

static void
bbr_save_window(struct tcp_pcb *pcb)
{
  struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  if (pcb->cc.in_recovery || pcb->cc.mode == TCP_CC_PROBE_RTT) {
    bbr->prior_cwnd = LWIP_MAX(bbr->prior_cwnd, pcb->cwnd);
  } else {
    bbr->prior_cwnd = pcb->cwnd;
  }
}

static void
bbr_restore_window(struct tcp_pcb *pcb)
{
  const struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  pcb->cwnd = tcp_cc_window(LWIP_MAX(bbr->prior_cwnd, pcb->cwnd));
}

/* An idle restart can complete an expired probe without waiting for
 * another ACK. A continuously busy flow also needs a full round at the
 * four-segment limit. */
static void
bbr_finish_probe_rtt(struct tcp_pcb *pcb, u64_t now)
{
  struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  if (bbr->probe_rtt_started && now - bbr->phase_stamp >= BBR_PROBE_RTT_US) {
    bbr->min_rtt_stamp = now;
    bbr_restore_window(pcb);
    if (bbr->full_bw_reached) {
      bbr_enter_probe_bw(pcb, now);
    } else {
      pcb->cc.mode = TCP_CC_STARTUP;
    }
  }
}

static void
bbr_update_rtt(struct tcp_pcb *pcb, const struct tcp_rate_sample *rs, int round_start)
{
  struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  int expired = pcb->cc.min_rtt_us && rs->now_us - bbr->min_rtt_stamp > BBR_MIN_RTT_WINDOW_US;

  if (rs->rtt_us &&
      (!pcb->cc.min_rtt_us || rs->rtt_us < pcb->cc.min_rtt_us || (expired && !rs->delayed_ack))) {
    pcb->cc.min_rtt_us = rs->rtt_us;
    bbr->min_rtt_stamp = rs->now_us;
  }
  if (expired && !bbr->idle_restart && pcb->cc.mode != TCP_CC_PROBE_RTT) {
    bbr_save_window(pcb);
    pcb->cc.mode = TCP_CC_PROBE_RTT;
    bbr->probe_rtt_started = 0;
    bbr->probe_rtt_round_done = 0;
  }
  if (pcb->cc.mode == TCP_CC_PROBE_RTT) {
    tcp_rate_mark_app_limited(pcb);
    if (!bbr->probe_rtt_started) {
      if (rs->in_flight <= (u32_t)BBR_MIN_SEGMENTS * pcb->mss) {
        bbr->probe_rtt_started = 1;
        bbr->phase_stamp = rs->now_us;
        bbr->next_round_delivered = pcb->cc.delivered;
      }
    } else {
      if (round_start) {
        bbr->probe_rtt_round_done = 1;
      }
      if (bbr->probe_rtt_round_done) {
        bbr_finish_probe_rtt(pcb, rs->now_us);
      }
    }
  }
  if (rs->acked) {
    bbr->idle_restart = 0;
  }
}

static u64_t
bbr_grow_window(struct tcp_pcb *pcb, const struct tcp_rate_sample *rs, u64_t cwnd)
{
  const struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  u32_t gain = BBR_GAIN_STARTUP;
  u32_t extra = 0;
  u64_t target;

  if (pcb->cc.mode == TCP_CC_PROBE_BW) {
    gain = 2U * BBR_GAIN_ONE;
  } else if (pcb->cc.mode == TCP_CC_PROBE_RTT) {
    gain = BBR_GAIN_ONE;
  }
  if (bbr->full_bw_reached) {
    /* Bound the aggregation allowance to 100 ms of delivery. */
    u32_t burst = LWIP_MAX(bbr->extra[0], bbr->extra[1]);
    extra = (u32_t)LWIP_MIN(burst, pcb->cc.bw / 10U);
  }
  target = bbr_target(pcb, pcb->cc.bw, gain, extra);
  if (bbr->full_bw_reached) {
    cwnd = LWIP_MIN(cwnd + rs->acked, target);
  } else if (cwnd < target || pcb->cc.delivered < bbr->initial_cwnd) {
    cwnd += rs->acked;
  }
  return LWIP_MAX(cwnd, (u32_t)BBR_MIN_SEGMENTS * pcb->mss);
}

static void
bbr_update_window(struct tcp_pcb *pcb, const struct tcp_rate_sample *rs)
{
  struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  u64_t cwnd = pcb->cwnd;

  if (rs->acked) {
    if (rs->new_lost) {
      cwnd = cwnd > rs->new_lost ? cwnd - rs->new_lost : pcb->mss;
    }
    /* SYNapse signals the recovery exit before delivering the ACK sample.
     * Charge any timer losses to the old window, then restore its floor. */
    if (bbr->recovery_done) {
      cwnd = LWIP_MAX(cwnd, bbr->prior_cwnd);
      bbr->recovery_done = 0;
    }
    /* Conserve packets for the first round, allowing the ACK to release
     * only as much data as it just delivered. Resume growth thereafter. */
    if (bbr->recovery_start) {
      bbr->recovery_start = 0;
      bbr->packet_conservation = 1;
      bbr->next_round_delivered = pcb->cc.delivered;
      cwnd = (u64_t)rs->in_flight + rs->acked;
    }
    if (bbr->packet_conservation) {
      cwnd = LWIP_MAX(cwnd, (u64_t)rs->in_flight + rs->acked);
    } else {
      cwnd = bbr_grow_window(pcb, rs, cwnd);
    }
  }
  if (pcb->cc.mode == TCP_CC_PROBE_RTT) {
    cwnd = LWIP_MIN(cwnd, (u32_t)BBR_MIN_SEGMENTS * pcb->mss);
  }
  pcb->cwnd = tcp_cc_window(LWIP_MAX(cwnd, pcb->mss));
}

static void
bbr_init(struct tcp_pcb *pcb, u64_t now)
{
  struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  pcb->cc.mode = TCP_CC_STARTUP;
  pcb->cc.min_rtt_us = pcb->cc.initial_rtt_us;
  bbr->initial_cwnd = pcb->cwnd;
  bbr->next_round_delivered = pcb->cc.delivered;
  bbr->min_rtt_stamp = now;
  bbr->ack_epoch_stamp = now;
  pcb->ssthresh = (tcpwnd_size_t)-1;
  bbr_initial_rate(pcb);
}

static void
bbr_ack(struct tcp_pcb *pcb, const struct tcp_rate_sample *rs)
{
  struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  int first_rtt = !pcb->cc.min_rtt_us && rs->rtt_us;
  int round_start = rs->acked && rs->rate && rs->prior_delivered >= bbr->next_round_delivered;
  u64_t rate;

  if (!rs->acked && !rs->new_lost) {
    return;
  }
  /* A round starts when an ACK covers a send made after the last
   * boundary. Never count wall-clock ticks or duplicate ACKs as rounds. */
  if (round_start) {
    ++bbr->round;
    bbr->next_round_delivered = pcb->cc.delivered;
    bbr->packet_conservation = 0;
  }
  if (rs->rate || rs->new_lost) {
    bbr_check_policer(pcb, rs->now_us, round_start, rs->new_lost != 0, rs->app_limited);
  }
  if (rs->rate && (!rs->app_limited || rs->rate >= bbr->bw[0])) {
    bbr_record_rate(bbr, rs->rate);
  }
  pcb->cc.bw = bbr->lt_limited ? bbr->lt_bw : bbr->bw[0];
  if (rs->rate && rs->acked) {
    bbr_measure_aggregation(pcb, rs, round_start);
  }
  if (pcb->cc.mode == TCP_CC_PROBE_BW) {
    bbr_cycle(pcb, rs);
  }
  bbr_check_startup(pcb, rs, round_start);
  bbr_update_rtt(pcb, rs, round_start);

  if (first_rtt) {
    bbr_initial_rate(pcb);
  }
  rate = bbr_pacing_rate(pcb->cc.bw, bbr_gain(pcb));
  if (bbr->full_bw_reached || rate > pcb->pacing.rate) {
    bbr_pace(pcb, rate);
  }
  bbr_update_window(pcb, rs);
}

static void
bbr_event(struct tcp_pcb *pcb, enum tcp_cc_event event, u64_t now)
{
  struct tcp_bbr *bbr = &pcb->cc.model.bbr;
  switch (event) {
  case TCP_CC_TX_START:
    bbr->idle_restart = 1;
    bbr->ack_epoch_stamp = now;
    bbr->ack_epoch_bytes = 0;
    if (pcb->cc.mode == TCP_CC_PROBE_BW) {
      bbr_pace(pcb, bbr_pacing_rate(pcb->cc.bw, BBR_GAIN_ONE));
    } else if (pcb->cc.mode == TCP_CC_PROBE_RTT) {
      bbr_finish_probe_rtt(pcb, now);
    }
    break;
  case TCP_CC_RECOVERY_START:
    bbr_save_window(pcb);
    bbr->recovery_start = 1;
    bbr->recovery_done = 0;
    break;
  case TCP_CC_RTO:
    bbr_save_window(pcb);
    bbr->recovery_start = 0;
    bbr->recovery_done = 0;
    bbr->packet_conservation = 0;
    bbr->full_bw = 0;
    bbr_check_policer(pcb, now, 1, 1, 0);
    pcb->cwnd = pcb->mss;
    break;
  case TCP_CC_UNDO:
  case TCP_CC_RECOVERY_END:
    if (event == TCP_CC_UNDO) {
      bbr->full_bw = 0;
      bbr->full_bw_count = 0;
      bbr_reset_policer(bbr);
      pcb->cc.bw = bbr->bw[0];
    }
    if (pcb->cc.mode != TCP_CC_PROBE_RTT) {
      bbr_restore_window(pcb);
      bbr->recovery_done = !bbr->recovery_start;
    }
    bbr->recovery_start = 0;
    bbr->packet_conservation = 0;
    break;
  default:
    LWIP_ASSERT("unexpected congestion control event", 0);
    break;
  }
}

const struct tcp_cc_ops tcp_bbr_ops = { bbr_init, bbr_ack, bbr_event, NULL };

#endif /* LWIP_TCP && LWIP_TCP_BBR */
