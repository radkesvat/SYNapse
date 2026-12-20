/* SPDX-License-Identifier: BSD-3-Clause */
/**
 * @file
 * Delivery accounting for TCP senders. All volumes are payload bytes.
 */
#ifndef LWIP_HDR_PRIV_TCP_RATE_H
#define LWIP_HDR_PRIV_TCP_RATE_H

#include "lwip/opt.h"

#if LWIP_TCP && LWIP_TCP_CC

#ifdef __cplusplus
extern "C" {
#endif

struct tcp_pcb;
struct tcp_seg;

/* Snapshot on the most recent successful transmission. Use differences
 * from sent_us for the two interval starts. Keep the credited prefix
 * independently of the SACK scoreboard, which can be discarded on RTO. */
struct tcp_rate_tx {
  u64_t sent_us;
  u32_t delivered; /* low word of the cumulative delivered counter */
  u32_t lost;
  u32_t tx_in_flight;
  u32_t send_elapsed_us;
  u32_t ack_elapsed_us;
  u16_t credited;
  u8_t flags;
};

/* A single ACK can deliver multiple segments. Only the newest transmission
 * supplies the interval, but all newly delivered data counts towards it.
 * A zero rate or RTT signals that this observation is unavailable. */
struct tcp_rate_sample {
  u64_t now_us;
  u64_t rate; /* bytes/s */
  u64_t prior_delivered;
  u32_t delivered; /* over the sampling interval */
  u32_t interval_us;
  u32_t acked;    /* newly delivered by this ACK, including new SACKs */
  u32_t lost;     /* since the sampled send */
  u32_t new_lost; /* since the previous ACK */
  u32_t rtt_us;
  u32_t tx_in_flight;
  u32_t prior_in_flight;
  u32_t in_flight;
  u8_t app_limited;
  u8_t cwnd_limited;
  u8_t delayed_ack;

  /* Scratch used only while assembling the sample, before freeing data. */
  u64_t sent_us;
  u32_t end_seq;
};

struct tcp_cc_loss {
  u64_t now_us;
  u32_t bytes;
  u32_t tx_in_flight;
  u32_t lost;
  u8_t app_limited;
};

void tcp_rate_mark_app_limited(struct tcp_pcb *pcb);
void tcp_rate_check_app_limited(struct tcp_pcb *pcb, u64_t now_us);
void tcp_rate_sent(struct tcp_pcb *pcb, struct tcp_seg *seg, u64_t now_us);
void tcp_rate_persist(struct tcp_pcb *pcb, struct tcp_seg *seg);
void tcp_rate_split(struct tcp_seg *head, struct tcp_seg *tail, u16_t split);
void tcp_rate_ack_begin(struct tcp_pcb *pcb, struct tcp_rate_sample *rs, u32_t ackno);
void tcp_rate_sacked(struct tcp_pcb *pcb, struct tcp_rate_sample *rs, struct tcp_seg *seg);
void tcp_rate_ack_end(struct tcp_pcb *pcb, struct tcp_rate_sample *rs);
void tcp_rate_lost(struct tcp_pcb *pcb, struct tcp_seg *seg, u64_t now_us);
void tcp_rate_report_loss(struct tcp_pcb *pcb, struct tcp_cc_loss *loss);

#ifdef __cplusplus
}
#endif
#endif /* LWIP_TCP && LWIP_TCP_CC */
#endif /* LWIP_HDR_PRIV_TCP_RATE_H */
