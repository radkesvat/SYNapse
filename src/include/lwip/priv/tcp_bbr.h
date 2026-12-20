/* SPDX-License-Identifier: BSD-3-Clause */
/**
 * @file
 * BBRv1 per-sender state. Rates are payload bytes/s, volumes are bytes,
 * and timestamps are monotonic microseconds.
 */
#ifndef LWIP_HDR_PRIV_TCP_BBR_H
#define LWIP_HDR_PRIV_TCP_BBR_H

#include "lwip/opt.h"

#if LWIP_TCP && LWIP_TCP_BBR

struct tcp_bbr {
  u64_t bw[3]; /* running peak and two younger candidates */
  u64_t full_bw, next_round_delivered;
  u64_t min_rtt_stamp, phase_stamp;
  u64_t ack_epoch_stamp;
  u64_t lt_stamp, lt_delivered, lt_lost, lt_bw; /* long-term policer detector */
  u32_t round, bw_round[3];
  u32_t initial_cwnd, prior_cwnd;
  u32_t ack_epoch_bytes, extra[2];
  u8_t extra_age, extra_slot;
  u8_t full_bw_count, full_bw_reached;
  u8_t cycle, idle_restart;
  u8_t probe_rtt_started, probe_rtt_round_done;
  u8_t lt_rounds, lt_sampling, lt_limited;
  u8_t recovery_start, packet_conservation, recovery_done;
};

#endif /* LWIP_TCP && LWIP_TCP_BBR */
#endif /* LWIP_HDR_PRIV_TCP_BBR_H */
