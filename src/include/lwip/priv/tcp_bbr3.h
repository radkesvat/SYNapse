/* SPDX-License-Identifier: BSD-3-Clause */
/**
 * @file
 * Per-sender BBRv3 model. Rates are bytes per second, volumes are bytes,
 * and all absolute times and durations are in microseconds.
 */

#ifndef LWIP_HDR_PRIV_TCP_BBR3_H
#define LWIP_HDR_PRIV_TCP_BBR3_H

#include "lwip/opt.h"

#if LWIP_TCP && LWIP_TCP_BBR3

enum tcp_bbr3_phase { BBR3_DOWN, BBR3_CRUISE, BBR3_REFILL, BBR3_UP };

struct tcp_bbr3 {
  u64_t bw_current, bw_previous; /* maxima of two successive ProbeBW cycles */
  u64_t bw_shortterm, undo_bw_shortterm;
  u64_t full_bw, bw_latest;
  u64_t next_round_delivered, loss_round_delivered;
  u64_t cycle_stamp, min_rtt_stamp, probe_rtt_stamp;
  u64_t ack_epoch_stamp;
  u32_t ack_epoch_bytes, extra_acked;
  u32_t extra[10]; /* per packet-timed round, only one slot used in Startup */
  u32_t initial_cwnd, prior_cwnd, probe_rtt_cwnd;
  u32_t inflight_latest, inflight_shortterm, inflight_longterm;
  u32_t undo_inflight_shortterm, undo_inflight_longterm;
  u32_t probe_wait, probe_up_acked, probe_up_acked_per_inc;
  u8_t phase; /* enum tcp_bbr3_phase, only meaningful in TCP_CC_PROBE_BW */
  u8_t undo_state;
  u8_t extra_slot;
  u8_t full_bw_count, full_bw_reached;
  u8_t loss_events, in_timeout, drain_rounds;
  u8_t rounds_since_probe, probe_up_rounds;
  u8_t check_probe_loss, probe_stopping;
  u8_t prev_probe_too_high, prev_probe_precautionary;
  u8_t probe_rtt_started, probe_rtt_round_done;
  u8_t idle_restart;
  u8_t cwnd_limited_in_round;
};

#endif /* LWIP_TCP && LWIP_TCP_BBR3 */
#endif /* LWIP_HDR_PRIV_TCP_BBR3_H */
