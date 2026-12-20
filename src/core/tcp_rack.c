/**
 * @file
 * Sender SACK scoreboard (RFC 2018), time-based loss detection and tail
 * loss probes (RFC 8985), with proportional rate reduction (RFC 6937).
 *
 * A SACK marks complete, previously transmitted segments on either send
 * queue. Only a cumulative ACK frees them. RACK retries from unacked,
 * while timeout recovery moves outstanding segments back to unsent.
 */

#include "lwip/opt.h"

#if LWIP_TCP && LWIP_TCP_SACK_IN

#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/tcp_rack.h"
#if LWIP_TCP_RACK
#include "lwip/sys.h"
#include "lwip/timeouts.h"
#endif

/* Both queue walks contribute to the same ACK. In particular, take
 * one snapshot of the RACK marker before observing any of its ranges. */
struct rack_ack_delivery {
  u32_t ackno;
#if LWIP_TCP_CC
  struct tcp_rate_sample *sample;
#endif
#if LWIP_TCP_RACK
  const struct tcp_seg *newest;
  u32_t now;
  u32_t delivered;
  u32_t fack_before;
  int fack_valid;
#endif
};

static u32_t
rack_seg_end(const struct tcp_seg *seg)
{
  return lwip_ntohl(seg->tcphdr->seqno) + TCP_TCPLEN(seg);
}

int
tcp_sack_active(const struct tcp_pcb *pcb)
{
  return (pcb->flags & TF_SACK) != 0;
}

static void
sack_clear_marks(struct tcp_pcb *pcb, u8_t mask)
{
  struct tcp_seg *seg;
  for (seg = pcb->unacked; seg != NULL; seg = seg->next) {
    seg->rack_flags &= (u8_t)~mask;
  }
  /* Only the previously transmitted prefix of unsent can carry marks. */
  for (seg = pcb->unsent; seg && TCP_SEQ_LT(lwip_ntohl(seg->tcphdr->seqno), pcb->snd_nxt); seg = seg->next) {
    seg->rack_flags &= (u8_t)~mask;
  }
  pcb->rack_sacked_out = 0;
  pcb->rack_sacked_bytes = 0;
}

#if LWIP_TCP_RACK

#define TCP_RACK_DUPTHRESH 3U

static int
rack_has(const struct tcp_pcb *pcb, u16_t mask)
{
  return (pcb->rack_state & mask) != 0;
}

int
tcp_rack_active(const struct tcp_pcb *pcb)
{
  return tcp_sack_active(pcb);
}

int
tcp_rack_in_recovery(const struct tcp_pcb *pcb)
{
  return rack_has(pcb, TCP_RACK_RECOVERY);
}

static int
rack_probe_pending(const struct tcp_pcb *pcb)
{
  return rack_has(pcb, TCP_RACK_PROBED) && pcb->rack_probe_bytes == 0;
}

int
tcp_rack_is_probe(const struct tcp_pcb *pcb, const struct tcp_seg *seg)
{
  return rack_probe_pending(pcb) && rack_seg_end(seg) == pcb->rack_probe_end_seq;
}

/* Within a flight, send time and TCP sequence numbers are both wrapping
 * 32-bit counters. Break ties between sends in the same millisecond by end
 * sequence. Clear the time marker when the flight drains. */
static int
rack_sent_after(u32_t time, u32_t end, u32_t prior_time, u32_t prior_end)
{
  return TCP_SEQ_GT(time, prior_time) || (time == prior_time && TCP_SEQ_GT(end, prior_end));
}

/* RFC 8985 section 6.2. Compare to the forward ACK on entry to avoid
 * classifying two ranges reported by the same ACK as reordering. */
static void
rack_on_delivered(struct tcp_pcb *pcb, const struct tcp_seg *seg, struct rack_ack_delivery *ack,
                  int cumulative)
{
  u32_t end = rack_seg_end(seg);
  u32_t rtt = ack->now - seg->rack_xmit_ms;

  if (ack->fack_valid && !(seg->rack_flags & TCP_SEG_RETRANS) && TCP_SEQ_LT(end, ack->fack_before)) {
    pcb->rack_state |= TCP_RACK_REORDERED;
  }
  if (!rack_has(pcb, TCP_RACK_FACK_VALID) || TCP_SEQ_GT(end, pcb->rack_fack)) {
    pcb->rack_fack = end;
    pcb->rack_state |= TCP_RACK_FACK_VALID;
  }

  if (seg->rack_flags & TCP_SEG_RETRANS) {
    /* The timestamp echo identifies the segment that advanced the left
     * edge. It cannot disambiguate a SACK of a different segment. */
#if LWIP_TCP_TIMESTAMPS
    if (cumulative && rack_has(pcb, TCP_RACK_ECR_VALID) && TCP_SEQ_LT(pcb->rack_ts_ecr, seg->rack_xmit_ms)) {
      return;
    }
#else
    LWIP_UNUSED_ARG(cumulative);
#endif
    if (rtt < pcb->rack_min_rtt_ms) {
      return;
    }
  } else {
    /* Only first transmissions can update path RTT or supply the fresh
     * sample that permits another tail loss probe. */
    u32_t sample = LWIP_MAX(rtt, 1U);
    if (!pcb->rack_min_rtt_ms || sample < pcb->rack_min_rtt_ms) {
      pcb->rack_min_rtt_ms = sample;
    }
    pcb->rack_srtt_ms =
        pcb->rack_srtt_ms == 0 ? sample : (u32_t)((7U * (u64_t)pcb->rack_srtt_ms + sample) / 8U);
    pcb->rack_state |= TCP_RACK_PROBE_FRESH_RTT;
  }

  if (ack->newest == NULL ||
      rack_sent_after(seg->rack_xmit_ms, end, ack->newest->rack_xmit_ms, rack_seg_end(ack->newest))) {
    ack->newest = seg;
  }
}

#if LWIP_TCP_TIMESTAMPS
/* An echo older than the first recovery retransmission can prove the
 * original arrived. Only its first covering ACK may undo the response. */
static void
rack_check_undo(struct tcp_pcb *pcb, u32_t ackno)
{
  if (!rack_has(pcb, TCP_RACK_UNDO_PENDING) || ackno == pcb->lastack ||
      TCP_SEQ_LT(ackno, pcb->rack_undo_end_seq)) {
    return;
  }
  pcb->rack_state &= (u16_t)~TCP_RACK_UNDO_PENDING;
  if (pcb->rack_lost_bytes || !rack_has(pcb, TCP_RACK_ECR_VALID) ||
      !TCP_SEQ_LT(pcb->rack_ts_ecr, pcb->rack_retrans_stamp)) {
    return;
  }
#if LWIP_TCP_CC
  if (tcp_cc_active(pcb)) {
    tcp_cc_recovery_end(pcb, TCP_CC_UNDO);
  } else
#endif
  {
    pcb->cwnd = LWIP_MAX(pcb->cwnd, pcb->rack_undo_cwnd);
    pcb->ssthresh = LWIP_MAX(pcb->ssthresh, pcb->rack_undo_ssthresh);
  }
  pcb->rack_state &= (u16_t) ~(TCP_RACK_RECOVERY | TCP_RACK_STAMPED);
  pcb->rack_state |= TCP_RACK_REORDERED;
  pcb->rack_prr_credit = 0;
  pcb->rack_reo_steps = (u8_t)LWIP_MIN(LWIP_MAX(pcb->rack_reo_steps, 1U) + 1U, TCP_RACK_REO_STEPS_MAX);
}
#endif /* LWIP_TCP_TIMESTAMPS */

static void
rack_finish_delivery(struct tcp_pcb *pcb, const struct rack_ack_delivery *ack)
{
  u32_t ackno = ack->ackno;
  pcb->rack_delivered = ack->delivered;
  if (ack->newest != NULL) {
    u32_t xmit_ms = ack->newest->rack_xmit_ms;
    u32_t end = rack_seg_end(ack->newest);
    /* Late delivery refreshes RTT without moving the time marker back. */
    pcb->rack_rtt_ms = LWIP_MAX(ack->now - xmit_ms, 1U);
    if (!rack_has(pcb, TCP_RACK_SAMPLED) ||
        rack_sent_after(xmit_ms, end, pcb->rack_xmit_ms, pcb->rack_end_seq)) {
      pcb->rack_xmit_ms = xmit_ms;
      pcb->rack_end_seq = end;
      pcb->rack_state |= TCP_RACK_SAMPLED;
    }
  }
  if (ackno != pcb->lastack) {
    pcb->rack_progress_ms = ack->now;
  }
  /* If output refused a probe, delivery feedback can retire it before a
   * retry. A SACKed tail cannot be a retry candidate and must not keep
   * ordinary sends waiting on a probe that can never leave. */
  if (rack_probe_pending(pcb) && (ackno != pcb->lastack || pcb->rack_sacked_out)) {
    pcb->rack_state &= (u16_t)~TCP_RACK_PROBED;
  }
#if LWIP_TCP_TIMESTAMPS
  rack_check_undo(pcb, ackno);
#endif
}

#endif /* LWIP_TCP_RACK */

static void
sack_update_queue(struct tcp_pcb *pcb, struct tcp_seg *seg, const struct tcp_sack_blocks *sacks,
                  struct rack_ack_delivery *ack)
{
  u32_t ackno = ack->ackno;
  u8_t i;
  for (; seg != NULL && TCP_SEQ_LEQ(rack_seg_end(seg), ackno); seg = seg->next) {
    u32_t len = TCP_TCPLEN(seg);
    if (seg->rack_flags & TCP_SEG_SACKED) {
      if (pcb->rack_sacked_out != 0) {
        --pcb->rack_sacked_out;
      }
      pcb->rack_sacked_bytes -= len;
#if LWIP_TCP_RACK
      /* PRR already counted these bytes when the SACK first arrived. */
      ack->delivered -= LWIP_MIN(ack->delivered, len);
#endif
      continue;
    }
#if LWIP_TCP_RACK
    if (seg->rack_flags & TCP_SEG_LOST) {
      pcb->rack_lost_bytes -= len;
    }
    if (seg->rack_flags & TCP_SEG_SENT) {
      rack_on_delivered(pcb, seg, ack, 1);
    }
#endif
  }

#if LWIP_TCP_RACK
  if (seg && (seg->rack_flags & TCP_SEG_SACKED)) {
    u32_t start = lwip_ntohl(seg->tcphdr->seqno);
    if (TCP_SEQ_LT(start, ackno)) {
      ack->delivered -= LWIP_MIN(ack->delivered, ackno - start);
    }
  }
#endif

  for (i = 0; i < sacks->count; ++i) {
    u32_t left = sacks->edges[2U * i];
    u32_t right = sacks->edges[2U * i + 1U];
    struct tcp_seg *s;
    /* A SACK needs a gap after the cumulative ACK. Unsigned offsets
     * compare both edges across sequence wrap. Leave the raw blocks
     * available for DSACK and reneging checks without giving credit. */
    if (left == ackno || left - ackno >= right - ackno || right - ackno > pcb->snd_nxt - ackno) {
      continue;
    }
    for (s = seg; s != NULL; s = s->next) {
      u32_t start = lwip_ntohl(s->tcphdr->seqno);
      u32_t len = TCP_TCPLEN(s);
      if (TCP_SEQ_GEQ(start, right)) {
        break;
      }
      if ((s->rack_flags & TCP_SEG_SACKED) || TCP_SEQ_LT(start, left) || TCP_SEQ_GT(start + len, right)) {
        continue;
      }
      s->rack_flags |= TCP_SEG_SACKED;
#if LWIP_TCP_CC
      if (ack->sample != NULL) {
        tcp_rate_sacked(pcb, ack->sample, s);
      }
#endif
      if (pcb->rack_sacked_out < 0xffffU) {
        ++pcb->rack_sacked_out;
      }
      pcb->rack_sacked_bytes += len;
#if LWIP_TCP_RACK
      if (s->rack_flags & TCP_SEG_LOST) {
        pcb->rack_lost_bytes -= len;
        s->rack_flags &= (u8_t)~TCP_SEG_LOST;
      }
      ack->delivered += len;
      if (s->rack_flags & TCP_SEG_SENT) {
        rack_on_delivered(pcb, s, ack, 0);
      }
#endif
    }
  }
}

#if LWIP_TCP_CC
/* Keep the scoreboard usable without collecting a rate sample. */
void
tcp_rack_on_ack(struct tcp_pcb *pcb, u32_t ackno, const struct tcp_sack_blocks *sacks)
{
  tcp_rack_on_ack_sample(pcb, ackno, sacks, NULL);
}
#endif

/* Called before normal ACK processing unlinks segments from either queue.
 * The caller validates ackno against the original [lastack, snd_nxt]. */
#if LWIP_TCP_CC
void
tcp_rack_on_ack_sample(struct tcp_pcb *pcb, u32_t ackno, const struct tcp_sack_blocks *sacks,
                       struct tcp_rate_sample *sample)
#else
void
tcp_rack_on_ack(struct tcp_pcb *pcb, u32_t ackno, const struct tcp_sack_blocks *sacks)
#endif
{
  struct rack_ack_delivery ack;
  if (!tcp_sack_active(pcb)) {
    return;
  }
  ack.ackno = ackno;
#if LWIP_TCP_CC
  ack.sample = sample;
#endif
#if LWIP_TCP_RACK
  ack.newest = NULL;
  ack.now = sys_now();
  ack.delivered = ackno - pcb->lastack;
  ack.fack_before = pcb->rack_fack;
  ack.fack_valid = rack_has(pcb, TCP_RACK_FACK_VALID);
#endif

  sack_update_queue(pcb, pcb->unacked, sacks, &ack);
  /* Timeout and failed fast retries can leave sent data on unsent.
   * The right-edge check in sack_update_queue excludes new writes and
   * segments that extend past the highest byte actually sent. */
  if (pcb->unsent && TCP_SEQ_LT(lwip_ntohl(pcb->unsent->tcphdr->seqno), pcb->snd_nxt)) {
    sack_update_queue(pcb, pcb->unsent, sacks, &ack);
  }
#if LWIP_TCP_RACK
  rack_finish_delivery(pcb, &ack);
#endif
}

#if LWIP_TCP_RACK

/* Bytes in flight exclude data already marked SACKed or lost. A probe
 * copy continues to count until a cumulative ACK covers it. */
static u32_t
rack_pipe(const struct tcp_pcb *pcb)
{
  u32_t flight = pcb->snd_nxt - pcb->lastack;
  u32_t gone = pcb->rack_sacked_bytes + pcb->rack_lost_bytes;
  return flight - LWIP_MIN(flight, gone) + pcb->rack_probe_bytes;
}

/* Multiply before dividing to preserve small RTTs after a spurious loss. */
static u32_t
rack_reorder_window(const struct tcp_pcb *pcb)
{
  u32_t steps;
  u64_t window;
  if (!rack_has(pcb, TCP_RACK_REORDERED) &&
      (rack_has(pcb, TCP_RACK_RECOVERY) || pcb->rack_sacked_out >= TCP_RACK_DUPTHRESH)) {
    return 0;
  }
  steps = pcb->rack_reo_steps ? pcb->rack_reo_steps : 1U;
  window = (u64_t)pcb->rack_min_rtt_ms * steps / 4U;
  return (u32_t)LWIP_MIN(window, pcb->rack_srtt_ms);
}

static tcpwnd_size_t
rack_window(u32_t bytes)
{
#if LWIP_WND_SCALE
  return bytes;
#else
  return (tcpwnd_size_t)LWIP_MIN(bytes, 0xffffU);
#endif
}

static tcpwnd_size_t
rack_reduced_threshold(const struct tcp_pcb *pcb)
{
  u32_t half_window = LWIP_MIN(pcb->cwnd, pcb->snd_wnd) / 2U;
  return rack_window(LWIP_MAX(half_window, (u32_t)2 * pcb->mss));
}

/* The unacked list is sorted by sequence, not by transmit time. An older
 * segment above a newly delivered retry may also have been lost. The send
 * edge at the time of the retry bounds how far we need to scan. */
static u32_t
rack_scan_end(const struct tcp_pcb *pcb)
{
  u32_t end = pcb->rack_end_seq;
  if (!rack_has(pcb, TCP_RACK_SAMPLED)) {
    return pcb->lastack;
  }
  if (end - pcb->lastack > pcb->snd_nxt - pcb->lastack) {
    end = pcb->lastack;
  }
  if (rack_has(pcb, TCP_RACK_RETRANS_BOUND_VALID) && TCP_SEQ_GT(pcb->rack_retransmit_high_seq, end)) {
    end = pcb->rack_retransmit_high_seq;
  }
  return end;
}

static int
rack_loss_candidate(const struct tcp_pcb *pcb, const struct tcp_seg *seg)
{
  return (seg->rack_flags & TCP_SEG_SENT) && !(seg->rack_flags & (TCP_SEG_SACKED | TCP_SEG_LOST)) &&
         rack_sent_after(pcb->rack_xmit_ms, pcb->rack_end_seq, seg->rack_xmit_ms, rack_seg_end(seg));
}

static u32_t
rack_delay(u32_t now, u32_t sent, u32_t interval)
{
  u32_t elapsed = now - sent;
  return elapsed >= interval ? 0 : interval - elapsed;
}

/* Notify the controller about each loss, including losses first found
 * by a timer or during an existing recovery. */
static void
rack_mark_lost(struct tcp_pcb *pcb, struct tcp_seg *seg)
{
  seg->rack_flags |= TCP_SEG_LOST;
  pcb->rack_lost_bytes += TCP_TCPLEN(seg);
#if LWIP_TCP_CC
  if (tcp_cc_active(pcb)) {
    tcp_cc_recovery_start(pcb, seg);
  }
#endif
}

/* Mark losses without moving segments between queues. */
static int
rack_detect_loss(struct tcp_pcb *pcb, u32_t now)
{
  struct tcp_seg *seg;
  u32_t scan_end = rack_scan_end(pcb);
  u32_t interval = pcb->rack_rtt_ms + rack_reorder_window(pcb);
  /* A partial ACK can leave a segment starting below lastack without a
   * valid time marker. In that case the scan must remain empty. */
  for (seg = pcb->unacked; scan_end != pcb->lastack && seg != NULL; seg = seg->next) {
    if (TCP_SEQ_GEQ(lwip_ntohl(seg->tcphdr->seqno), scan_end)) {
      break;
    }
    if (rack_loss_candidate(pcb, seg) && !rack_delay(now, seg->rack_xmit_ms, interval)) {
      rack_mark_lost(pcb, seg);
    }
  }
  if (!pcb->rack_lost_bytes || tcp_rack_in_recovery(pcb)) {
    return 0;
  }

#if LWIP_TCP_TIMESTAMPS
  pcb->rack_undo_cwnd = pcb->cwnd;
  pcb->rack_undo_ssthresh = pcb->ssthresh;
#endif
  pcb->rack_recover = pcb->snd_nxt;
  if (!tcp_cc_active(pcb)) {
    pcb->ssthresh = rack_reduced_threshold(pcb);
  }
  pcb->rack_recover_fs = LWIP_MAX(pcb->snd_nxt - pcb->lastack, 1U);
  pcb->rack_prr_delivered = 0;
  pcb->rack_prr_out = 0;
  pcb->rack_state |= TCP_RACK_RECOVERY;
  pcb->rack_state &= (u16_t) ~(TCP_RACK_STAMPED | TCP_RACK_UNDO_PENDING | TCP_RACK_PROBE_UNRESOLVED);
  if (rack_probe_pending(pcb)) {
    pcb->rack_state &= (u16_t)~TCP_RACK_PROBED;
  }
  return 1;
}

static void
rack_update_recovery_window(struct tcp_pcb *pcb, int entered)
{
  u32_t pipe = rack_pipe(pcb);
  if (entered || pcb->rack_delivered != 0) {
    s64_t send_count;
    pcb->rack_prr_delivered += pcb->rack_delivered;
    if (pipe > pcb->ssthresh) {
      u64_t target =
          ((u64_t)pcb->rack_prr_delivered * pcb->ssthresh + pcb->rack_recover_fs - 1U) / pcb->rack_recover_fs;
      send_count = (s64_t)target - pcb->rack_prr_out;
    } else {
      s64_t owed = (s64_t)pcb->rack_prr_delivered - pcb->rack_prr_out;
      s64_t limit = LWIP_MAX(owed, (s64_t)pcb->rack_delivered) + pcb->mss;
      send_count = LWIP_MIN((s64_t)(pcb->ssthresh - pipe), limit);
    }
    /* Ensure the first retry can elicit feedback even if a reordering
     * deadline initiated recovery without delivering any new bytes. */
    pcb->rack_prr_credit = (u32_t)LWIP_MAX(send_count, pcb->rack_prr_out == 0 ? pcb->mss : 0);
  }
  pcb->cwnd = rack_window(pipe + pcb->rack_prr_credit);
}

/* Once the ACK covers a tail probe, retire the extra copy from pipe. Keep
 * the congestion decision pending until duplicate delivery is confirmed or
 * the cumulative ACK progresses past the probe. */
static int
rack_settle_probe(struct tcp_pcb *pcb, int duplicate_ack, const struct tcp_sack_blocks *sacks)
{
  int dsack, advanced, delivered_twice;
  if (!rack_has(pcb, TCP_RACK_PROBED | TCP_RACK_PROBE_UNRESOLVED) ||
      TCP_SEQ_LT(pcb->lastack, pcb->rack_probe_end_seq)) {
    return 0;
  }
  pcb->rack_state &= (u16_t)~TCP_RACK_PROBED;
  pcb->rack_probe_bytes = 0;
  if (!rack_has(pcb, TCP_RACK_PROBE_UNRESOLVED)) {
    return 0;
  }

  dsack = sacks->count != 0 && TCP_SEQ_LT(sacks->edges[0], sacks->edges[1]) &&
          TCP_SEQ_LEQ(sacks->edges[1], pcb->lastack) &&
          TCP_SEQ_LEQ(sacks->edges[0], pcb->rack_probe_start_seq) &&
          TCP_SEQ_GEQ(sacks->edges[1], pcb->rack_probe_end_seq);
  advanced = TCP_SEQ_GT(pcb->lastack, pcb->rack_probe_end_seq);
  delivered_twice = dsack || (!advanced && duplicate_ack && sacks->count == 0);
  if (delivered_twice || advanced) {
    pcb->rack_state &= (u16_t)~TCP_RACK_PROBE_UNRESOLVED;
  }
  return advanced && !delivered_twice;
}

/* RACK also retries an outstanding head if the peer reports the whole
 * segment starting at the very byte it says is missing. This is a loss
 * signal only. Never feed that range to the delivery sampler. */
static int
rack_head_reported(const struct tcp_pcb *pcb, const struct tcp_seg *head, const struct tcp_sack_blocks *sacks)
{
  u8_t i;
  if (!sacks || !sacks->count || head != pcb->unacked || (head->rack_flags & TCP_SEG_LOST) ||
      lwip_ntohl(head->tcphdr->seqno) != pcb->lastack) {
    return 0;
  }
  for (i = 0; i < sacks->count; ++i) {
    u32_t len = sacks->edges[2U * i + 1U] - pcb->lastack;
    if (sacks->edges[2U * i] == pcb->lastack && len >= TCP_TCPLEN(head) &&
        len <= pcb->snd_nxt - pcb->lastack) {
      return 1;
    }
  }
  return 0;
}

#endif /* LWIP_TCP_RACK */

/* TCP receivers may discard data they previously reported. If the
 * cumulative ACK stops at a SACKed segment, forget the scoreboard. RACK
 * retries that head immediately, classic TCP keeps its normal loss signals. */
static void
sack_check_reneging(struct tcp_pcb *pcb, const struct tcp_sack_blocks *sacks)
{
  struct tcp_seg *head = pcb->unacked;
  if (pcb->unsent && TCP_SEQ_LEQ(lwip_ntohl(pcb->unsent->tcphdr->seqno), pcb->lastack)) {
    head = pcb->unsent;
  }
  if (!head || TCP_SEQ_GT(lwip_ntohl(head->tcphdr->seqno), pcb->lastack)) {
    return;
  }
#if LWIP_TCP_RACK
  if (!tcp_seg_sacked(head) && !rack_head_reported(pcb, head, sacks)) {
#else
  LWIP_UNUSED_ARG(sacks);
  if (!tcp_seg_sacked(head)) {
#endif
    return;
  }
  sack_clear_marks(pcb, TCP_SEG_SACKED);
#if LWIP_TCP_RACK
  /* A head on unsent is already queued for retry. */
  if (head == pcb->unacked) {
    rack_mark_lost(pcb, head);
  }
#endif
}

void
tcp_rack_after_ack(struct tcp_pcb *pcb, int duplicate_ack, const struct tcp_sack_blocks *sacks)
{
#if LWIP_TCP_RACK
  int probe_repaired_loss, was_recovering, entered;
#endif
  if (!tcp_sack_active(pcb)) {
    return;
  }
#if LWIP_TCP_RACK
  probe_repaired_loss = rack_settle_probe(pcb, duplicate_ack, sacks);
  was_recovering = tcp_rack_in_recovery(pcb);
  if (was_recovering && TCP_SEQ_GEQ(pcb->lastack, pcb->rack_recover)) {
    pcb->rack_state &= (u16_t) ~(TCP_RACK_RECOVERY | TCP_RACK_STAMPED | TCP_RACK_UNDO_PENDING);
    pcb->rack_prr_credit = 0;
#if LWIP_TCP_CC
    if (tcp_cc_active(pcb)) {
      if (!(pcb->flags & TF_RTO)) {
        tcp_cc_recovery_end(pcb, TCP_CC_RECOVERY_END);
      }
    } else
#endif
    {
      pcb->cwnd = pcb->ssthresh;
    }
  }
  if (rack_has(pcb, TCP_RACK_RETRANS_BOUND_VALID) &&
      TCP_SEQ_GEQ(pcb->lastack, pcb->rack_retransmit_high_seq)) {
    pcb->rack_state &= (u16_t)~TCP_RACK_RETRANS_BOUND_VALID;
  }
  sack_check_reneging(pcb, sacks);
  entered = rack_detect_loss(pcb, sys_now());
  if (tcp_rack_in_recovery(pcb)) {
    if (!tcp_cc_active(pcb)) {
      rack_update_recovery_window(pcb, entered);
    }
  } else if (probe_repaired_loss && !was_recovering) {
#if LWIP_TCP_CC
    if (tcp_cc_active(pcb)) {
      tcp_cc_probe_repaired(pcb);
    } else
#endif
    {
      pcb->ssthresh = rack_reduced_threshold(pcb);
      pcb->cwnd = pcb->ssthresh;
      pcb->bytes_acked = 0;
    }
  }
  if (pcb->lastack == pcb->snd_nxt && !pcb->unacked) {
    pcb->rack_state &= (u16_t)~TCP_RACK_SAMPLED;
  }
  pcb->rack_delivered = 0;
#else
  LWIP_UNUSED_ARG(duplicate_ack);
  sack_check_reneging(pcb, sacks);
#endif
}

#if LWIP_TCP_RACK
/* A tail loss leaves no later delivered segment as evidence. One probe
 * after two smoothed RTTs may elicit an ACK before ordinary RTO recovery.
 * A fresh, unambiguous RTT sample is required between probes. */
static u32_t
rack_probe_delay(const struct tcp_pcb *pcb, u32_t now)
{
  if (rack_has(pcb, TCP_RACK_PROBED | TCP_RACK_RECOVERY | TCP_RACK_PROBE_UNRESOLVED) ||
      !rack_has(pcb, TCP_RACK_PROBE_FRESH_RTT) || pcb->rack_sacked_out != 0 || (pcb->flags & TF_RTO) ||
      pcb->nrtx != 0 || !pcb->snd_wnd) {
    return SYS_TIMEOUTS_SLEEPTIME_INFINITE;
  }
  return rack_delay(now, pcb->rack_progress_ms, LWIP_MAX(2U * pcb->rack_srtt_ms, 10U));
}

/* Do not scan for the tail on each ordinary transmission. Only a probe
 * which is actually due needs the final segment. */
static const struct tcp_seg *
rack_probe_candidate(const struct tcp_pcb *pcb)
{
  const struct tcp_seg *last = pcb->unacked;
  while (last->next != NULL) {
    last = last->next;
  }
  if (last->p->ref != 1 || rack_seg_end(last) - pcb->lastack > pcb->snd_wnd) {
    return NULL;
  }
  return last;
}

u32_t
tcp_rack_next_delay(const struct tcp_pcb *pcb, u32_t now)
{
  u32_t delay, scan_end;
  if (!tcp_rack_active(pcb) || pcb->unacked == NULL || !pcb->snd_wnd) {
    return SYS_TIMEOUTS_SLEEPTIME_INFINITE;
  }
  delay = rack_probe_delay(pcb, now);
  if (!delay) {
    if (rack_probe_candidate(pcb)) {
      return 0;
    }
    /* A busy buffer or a window shrink can withhold an expired probe.
     * Revisit on the next fast tick or ACK, without a zero-delay loop. */
    delay = SYS_TIMEOUTS_SLEEPTIME_INFINITE;
  }
  scan_end = rack_scan_end(pcb);
  if (scan_end != pcb->lastack) {
    const struct tcp_seg *seg;
    u32_t interval = pcb->rack_rtt_ms + rack_reorder_window(pcb);
    for (seg = pcb->unacked; seg != NULL; seg = seg->next) {
      if (TCP_SEQ_GEQ(lwip_ntohl(seg->tcphdr->seqno), scan_end)) {
        break;
      }
      if (rack_loss_candidate(pcb, seg)) {
        u32_t wait = rack_delay(now, seg->rack_xmit_ms, interval);
        delay = LWIP_MIN(delay, wait);
      }
    }
  }
  return delay;
}

int
tcp_rack_on_timer(struct tcp_pcb *pcb)
{
  u32_t now;
  if (!tcp_rack_active(pcb) || pcb->unacked == NULL) {
    return 0;
  }
#if LWIP_TCP_CC
  if (tcp_cc_active(pcb)) {
    tcp_rate_check_app_limited(pcb, tcp_now_us());
  }
#endif
  now = sys_now();
  sack_check_reneging(pcb, NULL);
  if (rack_detect_loss(pcb, now) && !tcp_cc_active(pcb)) {
    rack_update_recovery_window(pcb, 1);
  }
  if (!tcp_rack_output_pending(pcb) && !rack_probe_delay(pcb, now)) {
    const struct tcp_seg *last = rack_probe_candidate(pcb);
    if (last != NULL) {
      pcb->rack_probe_start_seq = lwip_ntohl(last->tcphdr->seqno);
      pcb->rack_probe_end_seq = rack_seg_end(last);
      pcb->rack_state |= TCP_RACK_PROBED;
    }
  }
  return tcp_rack_output_pending(pcb);
}

int
tcp_rack_output_pending(const struct tcp_pcb *pcb)
{
  return pcb->rack_lost_bytes != 0 || rack_probe_pending(pcb);
}

int
tcp_rack_retry_pending(const struct tcp_pcb *pcb, const struct tcp_seg *seg)
{
  return !(seg->rack_flags & TCP_SEG_SACKED) &&
         ((seg->rack_flags & TCP_SEG_LOST) || tcp_rack_is_probe(pcb, seg));
}
#endif /* LWIP_TCP_RACK */

int
tcp_rack_sendable(const struct tcp_pcb *pcb, const struct tcp_seg *seg, u32_t wnd)
{
  u32_t start = lwip_ntohl(seg->tcphdr->seqno);
  u32_t end = rack_seg_end(seg);
  if ((pcb->flags & TF_RTO) && pcb->rack_sacked_bytes && !tcp_rack_in_recovery(pcb)) {
    /* tcp_output accounts for SACKed bytes as it passes them. Using
     * snd_nxt for pipe here would also charge every retry still queued. */
    return end - pcb->lastack <= wnd;
  }
#if LWIP_TCP_RACK
  if (tcp_rack_active(pcb) && (pcb->rack_sacked_bytes || pcb->rack_lost_bytes ||
                               rack_has(pcb, TCP_RACK_RECOVERY | TCP_RACK_PROBED))) {
    if (end - pcb->lastack > pcb->snd_wnd) {
      return 0;
    }
    if (tcp_rack_is_probe(pcb, seg)) {
      return 1;
    }
    if (tcp_rack_in_recovery(pcb)) {
      return TCP_TCPLEN(seg) <= pcb->rack_prr_credit;
    }
    return rack_pipe(pcb) + TCP_TCPLEN(seg) <= pcb->cwnd;
  }
#else
  /* The classic fast recovery window already accounts for dupacks. Only
   * discount SACKed bytes when admitting fresh data outside recovery. */
  if (tcp_sack_active(pcb) && pcb->rack_sacked_bytes && !(pcb->flags & (TF_INFR | TF_RTO)) &&
      TCP_SEQ_GEQ(start, pcb->snd_nxt)) {
    u32_t flight = end - pcb->lastack;
    return flight <= pcb->snd_wnd && flight - LWIP_MIN(flight, pcb->rack_sacked_bytes) <= pcb->cwnd;
  }
#endif
  return start - pcb->lastack + seg->len <= wnd;
}

#if LWIP_TCP_RACK
void
tcp_rack_on_transmit(struct tcp_pcb *pcb, struct tcp_seg *seg, u32_t now)
{
  u32_t len = TCP_TCPLEN(seg);
  int sent_before = (seg->rack_flags & TCP_SEG_SENT) != 0;
  if (len && tcp_rack_active(pcb) && TCP_SEQ_LT(rack_seg_end(seg), pcb->snd_nxt)) {
    /* Called before snd_nxt advances. A split retry may have a new segment
     * descriptor, so use sequence space to identify older bytes. */
    pcb->rack_retransmit_high_seq = pcb->snd_nxt;
    pcb->rack_state |= TCP_RACK_RETRANS_BOUND_VALID;
  }
  if (len && !sent_before) {
    pcb->rack_progress_ms = now;
  }
  if (len && sent_before) {
#if LWIP_TCP_TIMESTAMPS
    /* A timeout retransmits from unsent. For a model-based controller
     * only undo that timeout if one ACK covers the whole old flight
     * before a second retry, with an echo older than the first retry. */
    int timeout = tcp_cc_active(pcb) && tcp_rack_active(pcb) && (pcb->flags & TF_RTO);
    if (tcp_rack_in_recovery(pcb) || timeout) {
      u32_t end = rack_seg_end(seg);
      int first = timeout ? (pcb->unacked == NULL && seg == pcb->unsent) : seg == pcb->unacked;
      if (!rack_has(pcb, TCP_RACK_STAMPED) && (pcb->flags & TF_TIMESTAMP) && (seg->flags & TF_SEG_OPTS_TS) &&
          !(seg->rack_flags & TCP_SEG_RETRANS) && first &&
          TCP_SEQ_BETWEEN(pcb->lastack, lwip_ntohl(seg->tcphdr->seqno), end - 1U)) {
        pcb->rack_retrans_stamp = now;
        pcb->rack_undo_end_seq = timeout ? pcb->rto_end : end;
        pcb->rack_state |= TCP_RACK_UNDO_PENDING;
      } else {
        pcb->rack_state &= (u16_t)~TCP_RACK_UNDO_PENDING;
      }
      pcb->rack_state |= TCP_RACK_STAMPED;
    }
#endif
    seg->rack_flags |= TCP_SEG_RETRANS;
  }
  if (seg->rack_flags & TCP_SEG_LOST) {
    pcb->rack_lost_bytes -= len;
  }
  if (tcp_rack_is_probe(pcb, seg)) {
    pcb->rack_probe_bytes = len;
    pcb->rack_state &= (u16_t)~TCP_RACK_PROBE_FRESH_RTT;
    pcb->rack_state |= TCP_RACK_PROBE_UNRESOLVED;
  }
  if (tcp_rack_in_recovery(pcb) && !tcp_cc_active(pcb)) {
    pcb->rack_prr_out += len;
    pcb->rack_prr_credit -= LWIP_MIN(pcb->rack_prr_credit, len);
  }
  seg->rack_flags &= (u8_t)~TCP_SEG_LOST;
  seg->rack_flags |= TCP_SEG_SENT;
  seg->rack_xmit_ms = now;
}
#endif /* LWIP_TCP_RACK */

void
tcp_rack_on_rto(struct tcp_pcb *pcb)
{
#if LWIP_TCP_RACK
  sack_clear_marks(pcb, TCP_SEG_SACKED | TCP_SEG_LOST);
  pcb->rack_lost_bytes = 0;
  pcb->rack_prr_credit = 0;
  pcb->rack_state &= (u16_t) ~(TCP_RACK_RECOVERY | TCP_RACK_STAMPED | TCP_RACK_UNDO_PENDING |
                               TCP_RACK_SAMPLED | TCP_RACK_RETRANS_BOUND_VALID);
#else
  sack_clear_marks(pcb, TCP_SEG_SACKED);
#endif
}

#if LWIP_TCP_RACK
void
tcp_rack_on_rto_commit(struct tcp_pcb *pcb)
{
  pcb->rack_state &= (u16_t) ~(TCP_RACK_PROBED | TCP_RACK_PROBE_UNRESOLVED);
  pcb->rack_probe_bytes = 0;
}
#endif

#endif /* LWIP_TCP && LWIP_TCP_SACK_IN */
