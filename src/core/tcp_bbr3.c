/* SPDX-License-Identifier: BSD-3-Clause */
/**
 * @file
 * BBRv3 for TCP, following draft-ietf-ccwg-bbr-07 sections 5.2 to 5.6.
 *
 * The rate sampler delivers bytes once, at cumulative ACK or SACK time.
 * Loss feedback also carries the flight size at the *lost* transmission,
 * which can be quite different from the flight at loss detection time.
 */

#include "lwip/opt.h"

#if LWIP_TCP && LWIP_TCP_BBR3

#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/tcp_cc.h"
#include "lwip/priv/tcp_rack.h"

#define BBR3_UNBOUNDED LWIP_UINT32_MAX
#define BBR3_BW_UNBOUNDED ((u64_t) - 1)
#define BBR3_RTT_WINDOW_US 10000000U
#define BBR3_PROBE_RTT_US 200000U
#define BBR3_LOSS_DENOM 50U /* loss threshold of 2 percent */
#define BBR3_PLATEAU_ROUNDS 3U
#define BBR3_STARTUP_LOSSES 6U

enum bbr3_undo { BBR3_UNDO_NONE, BBR3_UNDO_STARTUP, BBR3_UNDO_UP };

static u32_t
bbr3_bytes(u64_t bytes)
{
  return (u32_t)LWIP_MIN(bytes, BBR3_UNBOUNDED);
}

/* Bound the product before multiplication on long ACK gaps or fast paths. */
static u32_t
bbr3_volume(u64_t rate, u64_t us)
{
  if ((us > BBR3_UNBOUNDED || rate > BBR3_UNBOUNDED) && us && rate > (u64_t)BBR3_UNBOUNDED * 1000000U / us) {
    return BBR3_UNBOUNDED;
  }
  return bbr3_bytes(rate * us / 1000000U);
}

static u64_t
bbr3_max_bw(const struct tcp_bbr3 *b)
{
  return LWIP_MAX(b->bw_current, b->bw_previous);
}

static u32_t
bbr3_bdp(const struct tcp_pcb *pcb, u64_t bw)
{
  if (!pcb->cc.min_rtt_us || !bw) {
    return pcb->cc.model.bbr3.initial_cwnd;
  }
  return bbr3_volume(bw, pcb->cc.min_rtt_us);
}

static u32_t
bbr3_target_inflight(const struct tcp_pcb *pcb)
{
  u32_t bdp = bbr3_bdp(pcb, pcb->cc.bw);
  return LWIP_MIN(bdp, pcb->cwnd);
}

static u32_t
bbr3_headroom_cap(const struct tcp_pcb *pcb)
{
  u32_t limit = pcb->cc.model.bbr3.inflight_longterm;
  u32_t headroom;
  if (limit == BBR3_UNBOUNDED) {
    return limit;
  }
  headroom = (u32_t)((u64_t)limit * 15U / 100U);
  headroom = LWIP_MAX(headroom, pcb->mss);
  return LWIP_MAX(limit - LWIP_MIN(limit, headroom), 4U * pcb->mss);
}

static int
bbr3_probing(const struct tcp_pcb *pcb)
{
  u8_t phase = pcb->cc.model.bbr3.phase;
  return pcb->cc.mode == TCP_CC_STARTUP ||
         (pcb->cc.mode == TCP_CC_PROBE_BW && (phase == BBR3_REFILL || phase == BBR3_UP));
}

/* Section 5.6. Gains are exact hundredths, applied to byte rates. A rate
 * sample cannot exceed a 32-bit flight delivered in one microsecond. */
static void
bbr3_set_rate(struct tcp_pcb *pcb, u64_t rate)
{
  u32_t quantum = (u32_t)LWIP_MIN(rate / 1000U, 65536U);
  quantum = LWIP_MAX(quantum, 2U * pcb->mss);
  tcp_pacing_set_cc_rate(pcb, LWIP_MAX(rate, 1U), quantum, 65536U);
}

static void
bbr3_initial_rate(struct tcp_pcb *pcb)
{
  u32_t rtt = pcb->cc.min_rtt_us ? pcb->cc.min_rtt_us : 1000U;
  bbr3_set_rate(pcb, (u64_t)pcb->cc.model.bbr3.initial_cwnd * 2770000U / rtt);
}

static void
bbr3_update_rate(struct tcp_pcb *pcb)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  u32_t gain = 100;
  u64_t rate;
  pcb->cc.bw = LWIP_MIN(bbr3_max_bw(b), b->bw_shortterm);
  if (!pcb->cc.bw) {
    return;
  }
  if (pcb->cc.mode == TCP_CC_STARTUP) {
    gain = 277;
  } else if (pcb->cc.mode == TCP_CC_DRAIN) {
    gain = 50;
  } else if (pcb->cc.mode == TCP_CC_PROBE_BW && !b->idle_restart) {
    if (b->phase == BBR3_DOWN) {
      gain = 90;
    } else if (b->phase == BBR3_UP) {
      gain = 125;
    }
  }
  /* Apply the 1% margin without losing precision or overflowing the
   * intermediate product at the highest representable sample rates. */
  gain *= 99U;
  rate = (pcb->cc.bw / 10000U) * gain + (pcb->cc.bw % 10000U) * gain / 10000U;
  if (b->full_bw_reached || rate > pcb->pacing.rate) {
    bbr3_set_rate(pcb, rate);
  }
}

static u32_t
bbr3_inflight(const struct tcp_pcb *pcb, u64_t bytes)
{
  u32_t budget = LWIP_MAX(4U * pcb->mss, 3U * pcb->pacing.quantum);
  bytes = LWIP_MAX(bytes, budget);
  if (pcb->cc.mode == TCP_CC_PROBE_BW && pcb->cc.model.bbr3.phase == BBR3_UP) {
    bytes += 2U * pcb->mss;
  }
  return bbr3_bytes(bytes);
}

static u32_t
bbr3_probe_rtt_cwnd(const struct tcp_pcb *pcb)
{
  u32_t half = bbr3_bdp(pcb, pcb->cc.bw) / 2U;
  half = LWIP_MIN(half, pcb->cc.model.bbr3.probe_rtt_cwnd);
  return LWIP_MAX(half, 4U * pcb->mss);
}

static void
bbr3_update_cwnd(struct tcp_pcb *pcb, u32_t acked)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  u32_t cap = b->inflight_shortterm;
  u32_t gain = 200;
  u64_t cwnd = pcb->cwnd;
  u64_t target;

  if (pcb->cc.mode == TCP_CC_PROBE_RTT) {
    gain = 50;
  } else if (pcb->cc.mode == TCP_CC_PROBE_BW && b->phase == BBR3_UP) {
    gain = 225;
  }
  target = pcb->cc.min_rtt_us ? (u64_t)bbr3_bdp(pcb, pcb->cc.bw) * gain / 100U : b->initial_cwnd;
  target = bbr3_inflight(pcb, target + b->extra_acked);
  if (b->full_bw_reached) {
    cwnd = LWIP_MIN(cwnd + acked, target);
  } else if (cwnd < target || pcb->cc.delivered < b->initial_cwnd) {
    cwnd += acked;
  }

  if (pcb->cc.mode == TCP_CC_PROBE_RTT || (pcb->cc.mode == TCP_CC_PROBE_BW && b->phase == BBR3_CRUISE)) {
    u32_t headroom = bbr3_headroom_cap(pcb);
    cap = LWIP_MIN(cap, headroom);
    if (pcb->cc.mode == TCP_CC_PROBE_RTT) {
      u32_t probe = bbr3_probe_rtt_cwnd(pcb);
      cap = LWIP_MIN(cap, probe);
    }
  } else if (pcb->cc.mode != TCP_CC_STARTUP) {
    cap = LWIP_MIN(cap, b->inflight_longterm);
  }
  cwnd = LWIP_MIN(cwnd, cap);
  pcb->cwnd = tcp_cc_window(LWIP_MAX(cwnd, 4U * pcb->mss));
}

static void
bbr3_save_cwnd(struct tcp_pcb *pcb)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  if (!pcb->cc.in_recovery && pcb->cc.mode != TCP_CC_PROBE_RTT) {
    b->prior_cwnd = pcb->cwnd;
  } else {
    b->prior_cwnd = LWIP_MAX(b->prior_cwnd, pcb->cwnd);
  }
}

static void
bbr3_restore_cwnd(struct tcp_pcb *pcb)
{
  pcb->cwnd = tcp_cc_window(LWIP_MAX(pcb->cwnd, pcb->cc.model.bbr3.prior_cwnd));
}

/* Section 5.5.9. Only rescan the history when a maximum ages out. */
static void
bbr3_ack_aggregation(struct tcp_pcb *pcb, const struct tcp_rate_sample *rs, int round_start)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  u32_t expected = bbr3_volume(pcb->cc.bw, rs->now_us - b->ack_epoch_stamp);
  u32_t extra;
  if (b->ack_epoch_bytes <= expected || rs->acked > BBR3_UNBOUNDED - b->ack_epoch_bytes) {
    b->ack_epoch_stamp = rs->now_us;
    b->ack_epoch_bytes = expected = 0;
  }
  b->ack_epoch_bytes += rs->acked;
  extra = LWIP_MIN(b->ack_epoch_bytes - expected, pcb->cwnd);
  if (round_start) {
    unsigned i;
    if (b->full_bw_reached) {
      b->extra_slot = (u8_t)((b->extra_slot + 1U) % LWIP_ARRAYSIZE(b->extra));
    }
    if (b->extra[b->extra_slot] == b->extra_acked) {
      b->extra_acked = 0;
      if (b->full_bw_reached) {
        for (i = 0; i < LWIP_ARRAYSIZE(b->extra); ++i) {
          if (i != b->extra_slot) {
            b->extra_acked = LWIP_MAX(b->extra_acked, b->extra[i]);
          }
        }
      }
    }
    b->extra[b->extra_slot] = 0;
  }
  b->extra[b->extra_slot] = LWIP_MAX(b->extra[b->extra_slot], extra);
  b->extra_acked = LWIP_MAX(b->extra_acked, extra);
}

static void
bbr3_reset_shortterm(struct tcp_bbr3 *b)
{
  b->inflight_shortterm = BBR3_UNBOUNDED;
  b->bw_shortterm = BBR3_BW_UNBOUNDED;
}

/* Section 5.5.10.3. Loss rounds start on the first loss. They run
 * independently of the delivery rounds used to advance the state machine. */
static void
bbr3_lower_bounds(struct tcp_pcb *pcb)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  u64_t rate;
  u32_t inflight;
  if (bbr3_probing(pcb)) {
    return;
  }
  if (b->bw_shortterm == BBR3_BW_UNBOUNDED) {
    b->bw_shortterm = bbr3_max_bw(b);
  }
  if (b->inflight_shortterm == BBR3_UNBOUNDED) {
    b->inflight_shortterm = pcb->cwnd;
  }
  rate = b->bw_shortterm * 7U / 10U;
  rate = LWIP_MAX(rate, 1U);
  inflight = (u32_t)((u64_t)b->inflight_shortterm * 7U / 10U);
  b->bw_shortterm = LWIP_MAX(rate, b->bw_latest);
  b->inflight_shortterm = LWIP_MAX(inflight, b->inflight_latest);
}

/* Sections 5.3.1.3 and 5.5.10.2 assume selective ACKs enable detection
 * of multiple losses per round. In SYNapse only RACK can do that.
 * Classic fast retransmit reports one hole even with a SACK scoreboard. */
static int
bbr3_excess_loss(const struct tcp_pcb *pcb, u32_t lost, u32_t inflight)
{
#if !LWIP_TCP_RACK
  LWIP_UNUSED_ARG(pcb);
#endif
  return lost && (!tcp_rack_active(pcb) || lost > inflight / BBR3_LOSS_DENOM);
}

static int
bbr3_startup_loss(const struct tcp_pcb *pcb, const struct tcp_rate_sample *rs)
{
  u8_t events = pcb->cc.model.bbr3.loss_events;
  /* The first advancing ACK ends classic fast recovery before this
   * callback. It can cover the repair itself, so use the recorded loss. */
  if (!tcp_rack_active(pcb)) {
    return events != 0;
  }
  return pcb->cc.in_recovery && events >= BBR3_STARTUP_LOSSES &&
         bbr3_excess_loss(pcb, rs->lost, rs->tx_in_flight);
}

/* Sections 5.3.1 and 5.3.3 use the same test for a bandwidth plateau.
 * A round without a usable sample says nothing about path capacity. */
static void
bbr3_check_plateau(struct tcp_bbr3 *b, const struct tcp_rate_sample *rs)
{
  if (!rs->app_limited && rs->rate && b->full_bw_count < BBR3_PLATEAU_ROUNDS) {
    if (rs->rate * 4U >= b->full_bw * 5U) {
      b->full_bw = rs->rate;
      b->full_bw_count = 0;
    } else {
      ++b->full_bw_count;
    }
  }
}

/* Section 5.5.1. A phase transition can start a fresh packet-timed
 * round independently of the normal ACK-driven round counter. */
static void
bbr3_start_round(struct tcp_pcb *pcb)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  b->next_round_delivered = pcb->cc.delivered;
  b->cwnd_limited_in_round = 0;
}

/* Section 5.3.3. Start the wall clock and Reno coexistence clock together.
 * The stopping flag retains the probe context until its feedback arrives. */
static void
bbr3_down(struct tcp_pcb *pcb, u64_t now)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  u32_t random = tcp_cc_rand(pcb);
  pcb->cc.mode = TCP_CC_PROBE_BW;
  b->phase = BBR3_DOWN;
  b->bw_latest = 0;
  b->inflight_latest = 0;
  b->loss_events = 0;
  b->rounds_since_probe = (u8_t)(random & 1U);
  b->probe_wait = 2000000U + ((random >> 1) % 1000000U);
  b->cycle_stamp = now;
  b->probe_stopping = 1;
  bbr3_start_round(pcb);
}

static void
bbr3_refill(struct tcp_pcb *pcb)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  pcb->cc.mode = TCP_CC_PROBE_BW;
  b->phase = BBR3_REFILL;
  bbr3_reset_shortterm(b);
  b->probe_up_rounds = 0;
  b->probe_up_acked = 0;
  b->prev_probe_precautionary = 0;
  b->probe_stopping = 0;
  bbr3_start_round(pcb);
}

static void
bbr3_raise_slope(struct tcp_pcb *pcb)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  u32_t interval = (u32_t)pcb->cwnd >> b->probe_up_rounds;
  b->probe_up_acked_per_inc = LWIP_MAX(interval, pcb->mss);
  if (b->probe_up_rounds < 30U) {
    ++b->probe_up_rounds;
  }
}

static void
bbr3_raise_limit(struct tcp_pcb *pcb, const struct tcp_rate_sample *rs, int round_start)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  if (b->inflight_longterm == BBR3_UNBOUNDED || bbr3_excess_loss(pcb, rs->lost, rs->tx_in_flight)) {
    return;
  }
  b->inflight_longterm = LWIP_MAX(b->inflight_longterm, rs->tx_in_flight);
  if (pcb->cc.mode == TCP_CC_PROBE_BW && b->phase == BBR3_UP && b->cwnd_limited_in_round &&
      pcb->cwnd >= b->inflight_longterm) {
    u64_t total = (u64_t)b->probe_up_acked + rs->acked;
    u64_t increments = total / b->probe_up_acked_per_inc;
    b->probe_up_acked = (u32_t)(total % b->probe_up_acked_per_inc);
    b->inflight_longterm = bbr3_bytes(b->inflight_longterm + increments * pcb->mss);
    if (round_start) {
      bbr3_raise_slope(pcb);
    }
  }
}

static void
bbr3_probe_bw(struct tcp_pcb *pcb, const struct tcp_rate_sample *rs, int round_start)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  int at_limit =
      b->inflight_longterm != BBR3_UNBOUNDED && b->cwnd_limited_in_round && pcb->cwnd >= b->inflight_longterm;
  if (b->probe_stopping && round_start) {
    b->probe_stopping = b->check_probe_loss = 0;
    if (pcb->cc.mode == TCP_CC_PROBE_BW) {
      if (!rs->app_limited && b->bw_current) {
        b->bw_previous = b->bw_current;
        b->bw_current = 0;
      }
      if (b->prev_probe_precautionary && !b->prev_probe_too_high) {
        bbr3_refill(pcb);
        return;
      }
    }
  }

  /* Test the flight before this ACK. A byte limit can also block the
   * next full segment with less than one MSS of space remaining. */
  if (pcb->cc.mode == TCP_CC_PROBE_BW && b->phase == BBR3_UP && b->prev_probe_too_high &&
      (at_limit || rs->prior_in_flight >= b->inflight_longterm)) {
    b->prev_probe_precautionary = 1;
    b->prev_probe_too_high = 0;
    bbr3_down(pcb, rs->now_us);
    return;
  }
  bbr3_raise_limit(pcb, rs, round_start);
  if (pcb->cc.mode != TCP_CC_PROBE_BW) {
    return;
  }

  if (b->phase == BBR3_DOWN || b->phase == BBR3_CRUISE) {
    u32_t target = bbr3_target_inflight(pcb);
    u32_t rounds = target / pcb->mss + (target % pcb->mss != 0);
    if (rs->now_us - b->cycle_stamp >= b->probe_wait ||
        b->rounds_since_probe >= LWIP_MIN(LWIP_MAX(rounds, 1U), 63U)) {
      bbr3_refill(pcb);
    } else if (b->phase == BBR3_DOWN && rs->in_flight <= bbr3_headroom_cap(pcb) &&
               rs->in_flight <= bbr3_inflight(pcb, bbr3_bdp(pcb, bbr3_max_bw(b)))) {
      b->phase = BBR3_CRUISE;
    }
  } else if (b->phase == BBR3_REFILL) {
    if (round_start) {
      b->phase = BBR3_UP;
      b->check_probe_loss = 1;
      b->full_bw_count = 0;
      b->full_bw = rs->rate;
      bbr3_raise_slope(pcb);
    }
  } else if (at_limit) {
    b->full_bw = rs->rate;
    b->full_bw_count = 0;
  } else if (b->full_bw_count >= BBR3_PLATEAU_ROUNDS) {
    b->prev_probe_too_high = 0;
    bbr3_down(pcb, rs->now_us);
  }
}

static void
bbr3_update_phase(struct tcp_pcb *pcb, const struct tcp_rate_sample *rs, int round_start, int loss_round)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  if (round_start && bbr3_probing(pcb)) {
    bbr3_check_plateau(b, rs);
  }
  if (pcb->cc.mode == TCP_CC_STARTUP) {
    if (b->full_bw_count < BBR3_PLATEAU_ROUNDS && loss_round && bbr3_startup_loss(pcb, rs)) {
      u32_t bdp = bbr3_bdp(pcb, bbr3_max_bw(b));
      b->inflight_longterm = LWIP_MAX(bdp, b->inflight_latest);
      b->undo_state = BBR3_UNDO_STARTUP;
      b->full_bw_count = BBR3_PLATEAU_ROUNDS;
    }
    if (b->full_bw_count < BBR3_PLATEAU_ROUNDS) {
      return;
    }
    b->full_bw_reached = 1;
    b->drain_rounds = 0;
    pcb->cc.mode = TCP_CC_DRAIN;
  } else if (pcb->cc.mode == TCP_CC_DRAIN && round_start) {
    ++b->drain_rounds;
  }
  if (pcb->cc.mode == TCP_CC_DRAIN) {
    if (rs->in_flight > bbr3_inflight(pcb, bbr3_bdp(pcb, bbr3_max_bw(b))) && b->drain_rounds < 3U) {
      return;
    }
    bbr3_down(pcb, rs->now_us);
    /* This ACK ends Drain. Wait for a later round to age the max filter. */
    round_start = 0;
  }
  if (b->full_bw_reached) {
    bbr3_probe_bw(pcb, rs, round_start);
  }
}

/* Section 5.3.4. Keep the old BDP bound throughout the probe even when
 * the first fresh RTT sample includes substantial queueing delay. */
static void
bbr3_exit_probe_rtt(struct tcp_pcb *pcb, u64_t now)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  b->min_rtt_stamp = now;
  bbr3_restore_cwnd(pcb);
  bbr3_reset_shortterm(b);
  if (b->full_bw_reached) {
    bbr3_down(pcb, now);
    b->phase = BBR3_CRUISE;
  } else {
    pcb->cc.mode = TCP_CC_STARTUP;
  }
}

static void
bbr3_update_rtt(struct tcp_pcb *pcb, const struct tcp_rate_sample *rs, int round_start)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  int expired = rs->now_us - b->min_rtt_stamp > BBR3_RTT_WINDOW_US;
  int first = !pcb->cc.min_rtt_us;
  int enter = expired && !b->idle_restart && pcb->cc.mode != TCP_CC_PROBE_RTT;
  if (enter) {
    b->probe_rtt_cwnd = bbr3_bdp(pcb, pcb->cc.bw) / 2U;
  }
  if (rs->rtt_us && (first || expired || rs->rtt_us < pcb->cc.min_rtt_us)) {
    pcb->cc.min_rtt_us = rs->rtt_us;
    b->min_rtt_stamp = rs->now_us;
    if (first && !b->full_bw_reached) {
      /* Replace the 1 ms initialization fallback with a real observation. */
      bbr3_initial_rate(pcb);
    }
  }
  if (enter) {
    bbr3_save_cwnd(pcb);
    pcb->cc.mode = TCP_CC_PROBE_RTT;
    b->probe_stopping = 1;
    b->probe_rtt_started = 0;
    bbr3_start_round(pcb);
  }
  if (pcb->cc.mode == TCP_CC_PROBE_RTT) {
    tcp_rate_mark_app_limited(pcb);
    if (!b->probe_rtt_started && rs->in_flight <= bbr3_probe_rtt_cwnd(pcb)) {
      b->probe_rtt_started = 1;
      b->probe_rtt_round_done = 0;
      b->probe_rtt_stamp = rs->now_us;
      bbr3_start_round(pcb);
    } else if (b->probe_rtt_started) {
      if (round_start) {
        b->probe_rtt_round_done = 1;
      }
      if (b->probe_rtt_round_done && rs->now_us - b->probe_rtt_stamp >= BBR3_PROBE_RTT_US) {
        bbr3_exit_probe_rtt(pcb, rs->now_us);
      }
    }
  }
  if (rs->delivered) {
    b->idle_restart = 0;
  }
}

/* Section 5.5.10.2. Solve for the prefix of this segment at which loss
 * crossed 1/50 of the flight. Earlier losses can already exceed the
 * threshold, and the sender may have marked more than one lost segment. */
static u32_t
bbr3_inflight_at_loss(const struct tcp_cc_loss *loss)
{
  u32_t prior = loss->tx_in_flight - LWIP_MIN(loss->tx_in_flight, loss->bytes);
  u32_t lost = loss->lost - LWIP_MIN(loss->lost, loss->bytes);
  if (lost <= prior / BBR3_LOSS_DENOM) {
    u32_t prefix = (prior - lost * BBR3_LOSS_DENOM) / (BBR3_LOSS_DENOM - 1U);
    prior += LWIP_MIN(prefix, loss->tx_in_flight - prior);
  }
  return prior;
}

static void
bbr3_loss(struct tcp_pcb *pcb, const struct tcp_cc_loss *loss)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  /* Section 5.3.1.3 counts only fast-recovery losses for the Startup
   * exit. ProbeRTT can interrupt Startup and return to it before the
   * loss round ends. Keep timeout losses in the sampler in both modes. */
  if (!b->full_bw_reached && b->in_timeout) {
    return;
  }
  if (!b->loss_events) {
    b->loss_round_delivered = pcb->cc.delivered;
  }
  if (b->loss_events < BBR3_STARTUP_LOSSES) {
    ++b->loss_events;
  }
  if (!b->check_probe_loss || !bbr3_excess_loss(pcb, loss->lost, loss->tx_in_flight)) {
    return;
  }
  b->prev_probe_too_high = 1;
  b->check_probe_loss = 0;
  if (!loss->app_limited) {
    u32_t beta = (u32_t)((u64_t)bbr3_target_inflight(pcb) * 7U / 10U);
    u32_t flight = bbr3_inflight_at_loss(loss);
    b->inflight_longterm = LWIP_MAX(beta, flight);
  }
  if (pcb->cc.mode == TCP_CC_PROBE_BW && b->phase == BBR3_UP) {
    b->undo_state = BBR3_UNDO_UP;
    bbr3_down(pcb, loss->now_us);
    /* A timer can signal loss without a following ACK. */
    bbr3_update_rate(pcb);
    if (pcb->cwnd > pcb->mss) {
      bbr3_update_cwnd(pcb, 0);
    }
  }
}

/* Section 5.5.11. Restore only bounds cut by this episode. More recent
 * evidence of a higher safe sending rate or window remains valid. */
static void
bbr3_undo(struct tcp_pcb *pcb)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  b->loss_events = 0;
  b->loss_round_delivered = pcb->cc.delivered;
  b->full_bw_count = 0;
  b->full_bw = 0;
  b->bw_shortterm = LWIP_MAX(b->bw_shortterm, b->undo_bw_shortterm);
  b->inflight_shortterm = LWIP_MAX(b->inflight_shortterm, b->undo_inflight_shortterm);
  b->inflight_longterm = LWIP_MAX(b->inflight_longterm, b->undo_inflight_longterm);
  if (b->undo_state == BBR3_UNDO_STARTUP) {
    b->full_bw_reached = 0;
    if (pcb->cc.mode != TCP_CC_PROBE_RTT) {
      pcb->cc.mode = TCP_CC_STARTUP;
    }
  } else if (b->undo_state == BBR3_UNDO_UP && pcb->cc.mode != TCP_CC_PROBE_RTT) {
    b->prev_probe_too_high = 0;
    bbr3_refill(pcb);
  }
  b->undo_state = BBR3_UNDO_NONE;
  bbr3_update_rate(pcb);
}

static void
bbr3_event(struct tcp_pcb *pcb, enum tcp_cc_event event, u64_t now)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  switch (event) {
  case TCP_CC_RECOVERY_START:
  case TCP_CC_RTO:
    bbr3_save_cwnd(pcb);
    b->undo_state = BBR3_UNDO_NONE;
    b->undo_bw_shortterm = b->bw_shortterm;
    b->undo_inflight_shortterm = b->inflight_shortterm;
    b->undo_inflight_longterm = b->inflight_longterm;
    b->in_timeout = event == TCP_CC_RTO;
    if (b->in_timeout) {
      if (!b->full_bw_reached) {
        b->loss_events = 0;
      }
      pcb->cwnd = pcb->mss;
    }
    break;
  case TCP_CC_RECOVERY_END:
  case TCP_CC_UNDO:
    b->in_timeout = 0;
    /* A covering ACK can have no new delivery credit and skip the cwnd
     * update. Leave restoration to ProbeRTT exit while its cap applies. */
    if (pcb->cc.mode != TCP_CC_PROBE_RTT) {
      bbr3_restore_cwnd(pcb);
    }
    if (event == TCP_CC_UNDO) {
      bbr3_undo(pcb);
    }
    break;
  case TCP_CC_TX_START:
    b->idle_restart = 1;
    b->ack_epoch_stamp = now;
    b->ack_epoch_bytes = 0;
    if (pcb->cc.mode == TCP_CC_PROBE_RTT && b->probe_rtt_started &&
        now - b->probe_rtt_stamp >= BBR3_PROBE_RTT_US) {
      bbr3_exit_probe_rtt(pcb, now);
    }
    if (pcb->cc.mode == TCP_CC_PROBE_BW) {
      bbr3_update_rate(pcb);
    }
    break;
  default:
    LWIP_ASSERT("unexpected congestion control event", 0);
    break;
  }
}

static void
bbr3_init(struct tcp_pcb *pcb, u64_t now)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  pcb->cc.mode = TCP_CC_STARTUP;
  pcb->cc.min_rtt_us = pcb->cc.initial_rtt_us;
  b->initial_cwnd = pcb->cwnd;
  b->min_rtt_stamp = b->ack_epoch_stamp = now;
  b->inflight_longterm = BBR3_UNBOUNDED;
  bbr3_reset_shortterm(b);
  bbr3_initial_rate(pcb);
}

/* Section 5.2.3. Update both round clocks before the estimators. Samples
 * on a loss-round boundary contribute to both adjacent delivery maxima. */
static void
bbr3_ack(struct tcp_pcb *pcb, const struct tcp_rate_sample *rs)
{
  struct tcp_bbr3 *b = &pcb->cc.model.bbr3;
  int round_start = rs->delivered && rs->prior_delivered >= b->next_round_delivered;
  int loss_round = rs->delivered && rs->prior_delivered >= b->loss_round_delivered;

  if (!rs->acked) {
    return;
  }
  b->bw_latest = LWIP_MAX(b->bw_latest, rs->rate);
  b->inflight_latest = LWIP_MAX(b->inflight_latest, rs->delivered);
  if (round_start) {
    bbr3_start_round(pcb);
    if (b->rounds_since_probe < 63U) {
      ++b->rounds_since_probe;
    }
  }
  /* Section 2.2. Compressed ACKs can drain the window before the
   * sender refills it. Include the first ACK of each delivery round. */
  b->cwnd_limited_in_round |= rs->cwnd_limited;
  if (rs->rate && (!rs->app_limited || rs->rate >= bbr3_max_bw(b))) {
    b->bw_current = LWIP_MAX(b->bw_current, rs->rate);
  }
  if (loss_round) {
    b->loss_round_delivered = pcb->cc.delivered;
    if (b->loss_events) {
      bbr3_lower_bounds(pcb);
    }
  }
  bbr3_ack_aggregation(pcb, rs, round_start);
  bbr3_update_phase(pcb, rs, round_start, loss_round);
  bbr3_update_rtt(pcb, rs, round_start);
  if (loss_round) {
    b->bw_latest = rs->rate;
    b->inflight_latest = rs->delivered;
    b->loss_events = 0;
  }
  bbr3_update_rate(pcb);
  bbr3_update_cwnd(pcb, rs->acked);
}

const struct tcp_cc_ops tcp_bbr3_ops = { bbr3_init, bbr3_ack, bbr3_event, bbr3_loss };

#endif /* LWIP_TCP && LWIP_TCP_BBR3 */
