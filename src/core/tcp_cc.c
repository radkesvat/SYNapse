/* SPDX-License-Identifier: BSD-3-Clause */
/**
 * @file
 * Selection, lifecycle and recovery of model-based TCP senders.
 */
#include "lwip/opt.h"

#if LWIP_TCP && LWIP_TCP_CC

#include "lwip/priv/instance.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/tcp_rack.h"
#include <string.h>

/* A NULL operations table leaves all classic TCP policy in its original
 * paths. No mutable registry or dynamically allocated controller state. */
static const struct tcp_cc_ops *
tcp_cc_lookup(u8_t id)
{
  switch (id) {
#if LWIP_TCP_BBR
  case TCP_CC_BBR:
    return &tcp_bbr_ops;
#endif
#if LWIP_TCP_BBR3
  case TCP_CC_BBR3:
    return &tcp_bbr3_ops;
#endif
  default:
    return NULL;
  }
}

tcpwnd_size_t
tcp_cc_window(u64_t bytes)
{
  return (tcpwnd_size_t)LWIP_MIN(bytes, TCPWND_MAX);
}

u32_t
tcp_cc_rand(struct tcp_pcb *pcb)
{
#ifdef LWIP_RAND
  LWIP_UNUSED_ARG(pcb);
  return LWIP_RAND();
#else
  /* Randomize probe phases even on ports without a random source. */
  u32_t x = pcb->cc.seed;
  if (!x) {
    x = (pcb->snd_nxt ^ pcb->rcv_nxt ^ ((u32_t)pcb->local_port << 16) ^ pcb->remote_port) | 1U;
  }
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  pcb->cc.seed = x;
  return x;
#endif
}

static void
tcp_cc_init(struct tcp_pcb *pcb, u64_t now)
{
  pcb->cc.ops = tcp_cc_lookup(pcb->cc_id);
  if (tcp_cc_active(pcb)) {
    pcb->cc.ops->init(pcb, now);
  }
}

/* Called after MSS negotiation and initial window selection. The RTT of
 * a retransmitted SYN or SYN-ACK is ambiguous even when it is very short. */
void
tcp_cc_established(struct tcp_pcb *pcb)
{
  u64_t now = tcp_now_us();
  u64_t elapsed = now - pcb->cc.first_sent_us;
  if (pcb->cc.syn_sends == 1 && elapsed <= LWIP_UINT32_MAX) {
    pcb->cc.initial_rtt_us = (u32_t)elapsed;
  }
  tcp_cc_init(pcb, now);
}

/**
 * @ingroup tcp_raw
 * Choose the controller before sending any payload. A listener passes the
 * selection to future children. An accept or connected callback may still
 * override it, including if tcp_write() has queued data during the handshake.
 * Returns ERR_VAL for an unavailable controller or ERR_USE if too late.
 */
err_t
tcp_set_congestion_control(struct tcp_pcb *pcb, u8_t algorithm)
{
  LWIP_ASSERT_CORE_LOCKED();
  LWIP_ASSERT_OWNER(pcb);
  if (pcb == NULL) {
    return ERR_ARG;
  }
  if (algorithm != TCP_CC_CLASSIC && tcp_cc_lookup(algorithm) == NULL) {
    return ERR_VAL;
  }
  if (pcb->cc_id == algorithm) {
    return ERR_OK;
  }
  if (pcb->state > ESTABLISHED || (pcb->state != LISTEN && pcb->cc.data_sent)) {
    return ERR_USE;
  }
  pcb->cc_id = algorithm;
  if (pcb->state == ESTABLISHED) {
    u32_t rtt = pcb->cc.initial_rtt_us;
    tcp_pacing_set_rate(pcb, 0, 0);
    memset(&pcb->cc, 0, sizeof(pcb->cc));
    pcb->cc.initial_rtt_us = rtt;
    pcb->ssthresh = TCP_SND_BUF;
    tcp_cc_init(pcb, tcp_now_us());
  }
  return ERR_OK;
}

/** @ingroup tcp_raw
 * Return the selected TCP_CC_* algorithm, including on a listener. */
u8_t
tcp_get_congestion_control(const struct tcp_pcb *pcb)
{
  LWIP_ASSERT_CORE_LOCKED();
  LWIP_ASSERT_OWNER(pcb);
  LWIP_ASSERT("tcp_get_congestion_control: invalid PCB", pcb != NULL);
  return pcb->cc_id;
}

/** @ingroup tcp_raw
 * Snapshot a sender on its owner. Classic TCP only reports the algorithm
 * and congestion window. A listener has no measurements. */
err_t
tcp_get_congestion_info(const struct tcp_pcb *pcb, struct tcp_cc_info *info)
{
  LWIP_ASSERT_CORE_LOCKED();
  LWIP_ASSERT_OWNER(pcb);
  if (pcb == NULL || info == NULL || pcb->state == LISTEN) {
    return ERR_ARG;
  }
  info->algorithm = pcb->cc_id;
  info->cwnd = pcb->cwnd;
  info->mode = pcb->cc.mode;
  info->delivered = pcb->cc.delivered;
  info->lost = pcb->cc.lost;
  info->bandwidth = pcb->cc.bw;
  info->pacing_rate = pcb->pacing.rate;
  info->send_quantum = pcb->pacing.quantum;
  info->min_rtt_us = pcb->cc.min_rtt_us;
  info->in_flight = pcb->cc.in_flight;
  info->in_recovery = pcb->cc.in_recovery;
  info->app_limited = pcb->cc.app_limited != 0;
  return ERR_OK;
}

static void
tcp_cc_enter(struct tcp_pcb *pcb, enum tcp_cc_event event, u64_t now)
{
  if (!pcb->cc.in_recovery || event == TCP_CC_RTO) {
    pcb->cc.ops->event(pcb, event, now);
    pcb->cc.in_recovery = 1;
    /* Timer-driven recovery can begin with the entire window occupied.
     * Permit the first repair to elicit feedback even in that case. */
    pcb->cc.retry_credit = 1;
  }
}

void
tcp_cc_recovery_start(struct tcp_pcb *pcb, struct tcp_seg *seg)
{
  u64_t now = tcp_now_us();
  tcp_cc_enter(pcb, TCP_CC_RECOVERY_START, now);
  tcp_rate_lost(pcb, seg, now);
}

void
tcp_cc_recovery_end(struct tcp_pcb *pcb, enum tcp_cc_event event)
{
  if (pcb->cc.in_recovery) {
    pcb->cc.ops->event(pcb, event, tcp_now_us());
    if (event == TCP_CC_UNDO) {
      /* Retain cumulative declaration statistics, but do not feed a
       * disproved timer loss back to the controller on the same ACK. */
      pcb->cc.pending_loss = 0;
    }
    pcb->cc.in_recovery = 0;
    pcb->cc.retry_credit = 0;
  }
}

#if LWIP_TCP_RACK
/* A later ACK can provide evidence of loss after the probe has already
 * been delivered. Its repair needs no additional retransmission. */
void
tcp_cc_probe_repaired(struct tcp_pcb *pcb)
{
  struct tcp_cc_loss *loss = &pcb->cc.probe;
  if (loss->bytes) {
    loss->now_us = tcp_now_us();
    tcp_cc_enter(pcb, TCP_CC_RECOVERY_START, loss->now_us);
    tcp_rate_report_loss(pcb, loss);
    loss->bytes = 0;
    tcp_cc_recovery_end(pcb, TCP_CC_RECOVERY_END);
  }
}
#endif

void
tcp_cc_rto(struct tcp_pcb *pcb)
{
  struct tcp_seg *seg;
  u64_t now = tcp_now_us();
  tcp_rate_check_app_limited(pcb, now);
  tcp_cc_enter(pcb, TCP_CC_RTO, now);
  for (seg = pcb->unacked; seg != NULL; seg = seg->next) {
    tcp_rate_lost(pcb, seg, now);
  }
  tcp_pacing_reset(pcb);
}

/* Enforce the advertised sequence edge even for retries. The congestion
 * limit uses actual bytes in flight, so selectively delivered data and
 * outstanding losses do not consume credit. */
int
tcp_cc_sendable(struct tcp_pcb *pcb, const struct tcp_seg *seg)
{
  u32_t start = lwip_ntohl(seg->tcphdr->seqno);
  u32_t end = start + seg->len;
  u32_t len = seg->len;
  if (end - pcb->lastack > pcb->snd_wnd) {
    return 0;
  }
#if LWIP_TCP_RACK
  if (tcp_rack_is_probe(pcb, seg)) {
    return 1;
  }
#endif
  if (TCP_SEQ_LT(start, pcb->snd_nxt) && pcb->cc.retry_credit) {
    return 1;
  }
  if (TCP_SEQ_LT(start, pcb->lastack)) {
    len = end - pcb->lastack;
  }
  if (len && (u64_t)pcb->cc.in_flight + len > pcb->cwnd) {
    pcb->cc.cwnd_limited = 1;
    return 0;
  }
  return 1;
}

#endif /* LWIP_TCP && LWIP_TCP_CC */
