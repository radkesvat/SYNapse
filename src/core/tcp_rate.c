/* SPDX-License-Identifier: BSD-3-Clause */
/**
 * @file
 * TCP delivery-rate sampling (draft-ietf-ccwg-bbr-07, section 4).
 *
 * A send records both ends of a measurement interval. Delivery selects
 * the latest newly delivered transmission. The longer of the send and ACK
 * intervals limits the sample, including when ACKs arrive compressed.
 */
#include "lwip/opt.h"

#if LWIP_TCP && LWIP_TCP_CC
#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/tcp_rack.h"
#include <string.h>

#define RATE_SENT 0x01U
#define RATE_IN_FLIGHT 0x02U
#define RATE_RETRANSMIT 0x04U
#define RATE_APP_LIMITED 0x08U
#define RATE_PROBE_COPY 0x10U
#define RATE_PERSIST 0x20U

/* A partial ACK does not remove a tcp_seg. Count only the data above
 * snd_una on its next transmission. SYN and FIN are never payload. */
static u32_t
rate_prefix(const struct tcp_seg *seg, u32_t ackno)
{
  u32_t seq = lwip_ntohl(seg->tcphdr->seqno);
  return TCP_SEQ_GT(ackno, seq) ? LWIP_MIN(ackno - seq, seg->len) : 0;
}

void
tcp_rate_mark_app_limited(struct tcp_pcb *pcb)
{
  u64_t until = pcb->cc.delivered + pcb->cc.in_flight;
  pcb->cc.app_limited = until ? until : 1;
}

/* Section 4.1.2.4. Look back before a write, ACK or recovery timer
 * changes the send queue, flight, windows or pacing rate. A queue that
 * just drained (or a window just opened by this ACK) is not evidence
 * that a full-sized packet could already have left. */
void
tcp_rate_check_app_limited(struct tcp_pcb *pcb, u64_t now_us)
{
  u32_t payload;
  if (pcb->unsent || pcb->pacing.prev) {
    return;
  }
#if LWIP_TCP_RACK
  /* Fast retransmit and RTO use unsent. RACK keeps retries on unacked. */
  if (tcp_rack_output_pending(pcb)) {
    return;
  }
#endif
  payload = (u32_t)tcp_mss(pcb);
  /* ACKs may open a window or release local send space. Start measuring
   * application delay only once that constraint lifts, preserving credit.
   * An ACK that leaves an already open sender idle must not reset the gap. */
  if (tcp_sndbuf(pcb) < payload || tcp_sndqueuelen(pcb) >= TCP_SND_QUEUELEN ||
      (u64_t)pcb->cc.in_flight + payload > pcb->cwnd ||
      (u64_t)(pcb->snd_nxt - pcb->lastack) + payload > pcb->snd_wnd) {
    tcp_pacing_update_credit(pcb, now_us);
    return;
  }
  if (tcp_pacing_missed_send(pcb, now_us, payload)) {
    tcp_rate_mark_app_limited(pcb);
  }
}

static u32_t
rate_elapsed(u64_t now, u64_t then)
{
  return (u32_t)LWIP_MIN(now - then, LWIP_UINT32_MAX);
}

/* Commit this snapshot only once the interface has accepted the packet.
 * Take the time just before the handoff so driver work counts toward RTT. */
void
tcp_rate_sent(struct tcp_pcb *pcb, struct tcp_seg *seg, u64_t now_us)
{
  struct tcp_cc *cc = &pcb->cc;
  struct tcp_rate_tx *tx = &seg->rate;
  u32_t len;
  u8_t flags = RATE_SENT | RATE_IN_FLIGHT;
  if (TCPH_FLAGS(seg->tcphdr) & TCP_SYN) {
    cc->first_sent_us = now_us;
    if (cc->syn_sends < 2) {
      ++cc->syn_sends;
    }
  }
  if (!seg->len) {
    return;
  }
  cc->data_sent = 1;
  if (!tcp_cc_active(pcb)) {
    return;
  }
  len = seg->len - rate_prefix(seg, pcb->lastack);
  if (!len) {
    return;
  }
  if (tx->flags & RATE_SENT) {
    flags |= RATE_RETRANSMIT;
    cc->retry_credit = 0;
  }
#if LWIP_TCP_RACK
  if (tcp_rack_is_probe(pcb, seg) && (tx->flags & RATE_IN_FLIGHT)) {
    /* Keep both copies in flight until the first delivery. Save the
     * original context for a later ACK that confirms a probe repair. */
    flags |= RATE_PROBE_COPY;
    cc->probe.bytes = len;
    cc->probe.tx_in_flight = tx->tx_in_flight;
    cc->probe.lost = tx->lost;
    cc->probe.app_limited = (tx->flags & RATE_APP_LIMITED) != 0;
  }
#endif
  /* tcp_output advances snd_nxt after this snapshot. Loss can reduce
   * in_flight to zero while earlier sends still await a cumulative ACK.
   * A lone persist probe advances snd_nxt without starting a sample. */
  if (pcb->lastack == pcb->snd_nxt || (tx->flags & RATE_PERSIST)) {
    /* A sender can be idle since establishment, before its first data ACK. */
    if (cc->app_limited && !(flags & RATE_RETRANSMIT)) {
      cc->ops->event(pcb, TCP_CC_TX_START, now_us);
    }
    cc->first_sent_us = cc->delivered_us = now_us;
  }
  if (cc->app_limited) {
    flags |= RATE_APP_LIMITED;
  }
  cc->in_flight += len;
  if (cc->in_flight >= pcb->cwnd) {
    cc->cwnd_limited = 1;
  }
  tx->sent_us = now_us;
  tx->delivered = (u32_t)cc->delivered;
  tx->lost = (u32_t)cc->lost;
  tx->tx_in_flight = cc->in_flight;
  tx->send_elapsed_us = rate_elapsed(now_us, cc->first_sent_us);
  tx->ack_elapsed_us = rate_elapsed(now_us, cc->delivered_us);
  tx->flags = flags;
}

/* A one-byte persist probe may itself be acknowledged. It supplies no
 * useful rate or flight measurement while the peer window is closed. */
void
tcp_rate_persist(struct tcp_pcb *pcb, struct tcp_seg *seg)
{
  pcb->cc.data_sent = 1;
  if (!(seg->rate.flags & RATE_SENT)) {
    seg->rate.flags = RATE_SENT | RATE_PERSIST;
  }
}

void
tcp_rate_split(struct tcp_seg *head, struct tcp_seg *tail, u16_t split)
{
  if (head->rate.flags & RATE_SENT) {
    tail->rate = head->rate;
    tail->rate.credited = head->rate.credited > split ? (u16_t)(head->rate.credited - split) : 0;
    head->rate.credited = LWIP_MIN(head->rate.credited, split);
  }
}

/* Remove flight bytes on the first observation of loss or delivery. A
 * later ACK can still credit delivery of a segment already marked lost. */
static void
rate_remove_flight(struct tcp_pcb *pcb, struct tcp_seg *seg, u32_t bytes, int complete)
{
  if (seg->rate.flags & RATE_IN_FLIGHT) {
    if (seg->rate.flags & RATE_PROBE_COPY) {
      bytes *= 2;
    }
    LWIP_ASSERT("TCP flight underflow", bytes <= pcb->cc.in_flight);
    pcb->cc.in_flight -= LWIP_MIN(bytes, pcb->cc.in_flight);
    if (complete) {
      seg->rate.flags &= (u8_t) ~(RATE_IN_FLIGHT | RATE_PROBE_COPY);
    }
  }
}

void
tcp_rate_report_loss(struct tcp_pcb *pcb, struct tcp_cc_loss *loss)
{
  pcb->cc.lost += loss->bytes;
  pcb->cc.pending_loss += loss->bytes;
  loss->lost = (u32_t)pcb->cc.lost - loss->lost;
  if (pcb->cc.ops->loss) {
    pcb->cc.ops->loss(pcb, loss);
  }
}

void
tcp_rate_lost(struct tcp_pcb *pcb, struct tcp_seg *seg, u64_t now_us)
{
  struct tcp_cc_loss loss;
  if (!(seg->rate.flags & RATE_IN_FLIGHT)) {
    return;
  }
  loss.bytes = seg->len - rate_prefix(seg, pcb->lastack);
  loss.now_us = now_us;
  loss.tx_in_flight = seg->rate.tx_in_flight;
  loss.lost = seg->rate.lost;
  loss.app_limited = (seg->rate.flags & RATE_APP_LIMITED) != 0;
  rate_remove_flight(pcb, seg, loss.bytes, 1);
  tcp_rate_report_loss(pcb, &loss);
}

/* Process a delivered prefix, either from an advancing cumulative ACK or
 * from SACK covering the whole segment. A retransmission of reneged data
 * still occupies flight space, even though its delivery was counted once. */
static void
rate_delivered(struct tcp_pcb *pcb, struct tcp_rate_sample *rs, struct tcp_seg *seg, u32_t prefix)
{
  struct tcp_rate_tx *tx = &seg->rate;
  u32_t previous = rate_prefix(seg, pcb->lastack);
  u32_t end = lwip_ntohl(seg->tcphdr->seqno) + prefix;
  u32_t bytes, age;
  if (!(tx->flags & RATE_SENT) || prefix <= previous) {
    return;
  }
  rate_remove_flight(pcb, seg, prefix - previous, prefix == seg->len);
  if (prefix <= tx->credited) {
    return;
  }
  bytes = prefix - tx->credited;
  tx->credited = (u16_t)prefix;
  pcb->cc.delivered += bytes;
  rs->acked += bytes;
  if (tx->flags & RATE_PERSIST) {
    return;
  }
  /* A single ACK can cover a newer retry and an older original. Karn's
   * rule excludes the retry from RTT estimation, not the original. */
  age = rate_elapsed(rs->now_us, tx->sent_us);
  if (!(tx->flags & RATE_RETRANSMIT) && age && age != LWIP_UINT32_MAX && (!rs->rtt_us || age < rs->rtt_us)) {
    rs->rtt_us = age;
  }
  if (!rs->tx_in_flight || tx->sent_us > rs->sent_us ||
      (tx->sent_us == rs->sent_us && TCP_SEQ_GT(end, rs->end_seq))) {
    u64_t ack_interval = (u64_t)age + tx->ack_elapsed_us;
    /* At most a TCP window can be delivered beyond an unacknowledged
     * transmission. Reconstruct the full counter across low-word wrap. */
    u32_t delta = (u32_t)pcb->cc.delivered - tx->delivered;
    rs->prior_delivered = pcb->cc.delivered - delta;
    rs->sent_us = tx->sent_us;
    rs->end_seq = end;
    rs->interval_us = (u32_t)LWIP_MIN(LWIP_MAX(ack_interval, tx->send_elapsed_us), LWIP_UINT32_MAX);
    /* A long wait before a retry can hide an ACK too early for that
     * retry. Keep the delivery credit and discard the rate sample. */
    if ((tx->flags & RATE_RETRANSMIT) && (!age || age < pcb->cc.min_rtt_us)) {
      rs->interval_us = 0;
    }
    rs->tx_in_flight = tx->tx_in_flight;
    rs->lost = tx->lost; /* converted to a delta after loss detection */
    rs->app_limited = (tx->flags & RATE_APP_LIMITED) != 0;
  }
}

static void
rate_ack_queue(struct tcp_pcb *pcb, struct tcp_rate_sample *rs, struct tcp_seg *seg, u32_t ackno)
{
  for (; seg && TCP_SEQ_LT(lwip_ntohl(seg->tcphdr->seqno), ackno); seg = seg->next) {
    rate_delivered(pcb, rs, seg, rate_prefix(seg, ackno));
  }
}

void
tcp_rate_ack_begin(struct tcp_pcb *pcb, struct tcp_rate_sample *rs, u32_t ackno)
{
  memset(rs, 0, sizeof(*rs));
  rs->now_us = tcp_now_us();
  tcp_rate_check_app_limited(pcb, rs->now_us);
  rs->prior_in_flight = pcb->cc.in_flight;
  rs->cwnd_limited = pcb->cc.cwnd_limited || pcb->cc.in_flight >= pcb->cwnd;
  if (ackno != pcb->lastack) {
    rate_ack_queue(pcb, rs, pcb->unacked, ackno);
    /* Timeout and failed fast retransmissions can leave sent data here. */
    rate_ack_queue(pcb, rs, pcb->unsent, ackno);
  }
}

void
tcp_rate_sacked(struct tcp_pcb *pcb, struct tcp_rate_sample *rs, struct tcp_seg *seg)
{
  rate_delivered(pcb, rs, seg, seg->len);
}

/* Complete once RACK has seen the ACK and declared any new losses.
 * A duplicate ACK with no delivery does not advance a packet-timed round. */
void
tcp_rate_ack_end(struct tcp_pcb *pcb, struct tcp_rate_sample *rs)
{
  struct tcp_cc *cc = &pcb->cc;
  if (cc->in_recovery && !tcp_rack_in_recovery(pcb) && !(pcb->flags & (TF_RTO | TF_INFR))) {
    tcp_cc_recovery_end(pcb, TCP_CC_RECOVERY_END);
  }
  if (!rs->acked && !cc->pending_loss) {
    return;
  }
  if (rs->tx_in_flight) {
    cc->first_sent_us = rs->sent_us;
    cc->delivered_us = rs->now_us;
    rs->lost = (u32_t)cc->lost - rs->lost;
    rs->delivered = (u32_t)(cc->delivered - rs->prior_delivered);
    if (rs->interval_us && rs->interval_us != LWIP_UINT32_MAX && rs->interval_us >= cc->min_rtt_us) {
      rs->rate = (u64_t)rs->delivered * 1000000U / rs->interval_us;
    } else {
      rs->interval_us = 0;
    }
    rs->delayed_ack = rs->app_limited && rs->acked <= pcb->mss && !cc->in_flight;
  }
  if (cc->delivered > cc->app_limited) {
    cc->app_limited = 0;
  }
  rs->new_lost = cc->pending_loss;
  if (rs->new_lost) {
    /* A loss callback can start a new phase during this ACK. Keep the
     * arrival time for sampling but advance the controller clock past
     * that callback before it measures time in the new phase. */
    rs->now_us = tcp_now_us();
  }
  rs->in_flight = cc->in_flight;
  cc->pending_loss = 0;
  /* Preserve the send-side observation across loss-only reports.
   * The controller decides when its packet-timed round ends. */
  if (rs->acked) {
    cc->cwnd_limited = 0;
  }
  cc->ops->ack(pcb, rs);
}
#endif /* LWIP_TCP && LWIP_TCP_CC */
