/**
 * @file
 * Sender SACK scoreboard (RFC 2018). A SACK marks complete segments on
 * the ordinary unacked list. Only a cumulative ACK frees them.
 */

#include "lwip/opt.h"

#if LWIP_TCP && LWIP_TCP_SACK_IN

#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/tcp_rack.h"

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
  pcb->rack_sacked_out = 0;
  pcb->rack_sacked_bytes = 0;
}

/* Called before normal ACK processing unlinks cumulatively ACKed segments.
 * The caller validates ackno against the original [lastack, snd_nxt]. */
void
tcp_rack_on_ack(struct tcp_pcb *pcb, u32_t ackno, const struct tcp_sack_blocks *sacks)
{
  struct tcp_seg *seg;
  u8_t i;
  if (!tcp_sack_active(pcb)) {
    return;
  }

  for (seg = pcb->unacked; seg != NULL && TCP_SEQ_LEQ(rack_seg_end(seg), ackno); seg = seg->next) {
    u32_t len = TCP_TCPLEN(seg);
    if (seg->rack_flags & TCP_SEG_SACKED) {
      if (pcb->rack_sacked_out != 0) {
        --pcb->rack_sacked_out;
      }
      pcb->rack_sacked_bytes -= len;
    }
  }

  for (i = 0; i < sacks->count; ++i) {
    u32_t left = sacks->edges[2U * i];
    u32_t right = sacks->edges[2U * i + 1U];
    struct tcp_seg *s;
    /* Unsigned offsets also reject blocks spanning the cumulative ACK
     * across sequence wrap. */
    if ((left - ackno >= right - ackno) || (right - ackno > pcb->snd_nxt - ackno)) {
      continue;
    }
    /* A contradictory report beginning at the ACK has no preceding gap.
     * Classic fast retransmit can move that very head to unsent before
     * reneging is checked. Never move a SACK mark along with it. */
    if (left == ackno) {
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
      if (pcb->rack_sacked_out < 0xffffU) {
        ++pcb->rack_sacked_out;
      }
      pcb->rack_sacked_bytes += len;
    }
  }
}

/* TCP receivers may discard data they previously reported. If the
 * cumulative ACK stops at a SACKed segment, forget the scoreboard. */
static void
sack_check_reneging(struct tcp_pcb *pcb)
{
  struct tcp_seg *head = pcb->unacked;
  if (!head || !(head->rack_flags & TCP_SEG_SACKED) ||
      TCP_SEQ_GT(lwip_ntohl(head->tcphdr->seqno), pcb->lastack)) {
    return;
  }
  sack_clear_marks(pcb, TCP_SEG_SACKED);
}

void
tcp_rack_after_ack(struct tcp_pcb *pcb, int duplicate_ack, const struct tcp_sack_blocks *sacks)
{
  if (!tcp_sack_active(pcb)) {
    return;
  }
  LWIP_UNUSED_ARG(duplicate_ack);
  LWIP_UNUSED_ARG(sacks);
  sack_check_reneging(pcb);
}

int
tcp_rack_sendable(const struct tcp_pcb *pcb, const struct tcp_seg *seg, u32_t wnd)
{
  u32_t start = lwip_ntohl(seg->tcphdr->seqno);
  u32_t end = rack_seg_end(seg);
  /* The classic fast recovery window already accounts for dupacks. Only
   * discount SACKed bytes when admitting fresh data outside recovery. */
  if (tcp_sack_active(pcb) && pcb->rack_sacked_bytes && !(pcb->flags & (TF_INFR | TF_RTO)) &&
      TCP_SEQ_GEQ(start, pcb->snd_nxt)) {
    u32_t flight = end - pcb->lastack;
    return flight <= pcb->snd_wnd && flight - LWIP_MIN(flight, pcb->rack_sacked_bytes) <= pcb->cwnd;
  }
  return start - pcb->lastack + seg->len <= wnd;
}

void
tcp_rack_on_rto(struct tcp_pcb *pcb)
{
  sack_clear_marks(pcb, TCP_SEG_SACKED);
}

#endif /* LWIP_TCP && LWIP_TCP_SACK_IN */
