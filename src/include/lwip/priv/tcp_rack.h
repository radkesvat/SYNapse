/**
 * @file
 * Sender SACK scoreboard.
 * Internal to the TCP implementation. All mutable state belongs to a PCB
 * or one of its segments.
 */

#ifndef LWIP_HDR_PRIV_TCP_RACK_H
#define LWIP_HDR_PRIV_TCP_RACK_H

#include "lwip/opt.h"

#if LWIP_TCP

#ifdef __cplusplus
extern "C" {
#endif

struct tcp_pcb;
struct tcp_seg;

#if LWIP_TCP_SACK_IN

/* A single TCP header can carry at most four SACK ranges. This scratch
 * exists only during input, independently of the number of open PCBs. */
struct tcp_sack_blocks {
  u32_t edges[8];
  u8_t count;
};

/* tcp_seg.rack_flags */
#define TCP_SEG_SACKED 0x01U /* the peer reported this entire segment */

int tcp_sack_active(const struct tcp_pcb *pcb);

/* The first hook reads the original unacked list. The second runs after
 * cumulative ACK processing. Call the pair only for an admitted ACK. */
void tcp_rack_on_ack(struct tcp_pcb *pcb, u32_t ackno, const struct tcp_sack_blocks *sacks);
void tcp_rack_after_ack(struct tcp_pcb *pcb, int duplicate_ack, const struct tcp_sack_blocks *sacks);
void tcp_rack_on_rto(struct tcp_pcb *pcb);
int tcp_rack_sendable(const struct tcp_pcb *pcb, const struct tcp_seg *seg, u32_t wnd);

#define TCP_RACK_SENDABLE(pcb, seg, wnd) tcp_rack_sendable((pcb), (seg), (wnd))

#else /* LWIP_TCP_SACK_IN */

#define TCP_RACK_SENDABLE(pcb, seg, wnd)                                                                     \
  (lwip_ntohl((seg)->tcphdr->seqno) - (pcb)->lastack + (seg)->len <= (wnd))

#endif /* LWIP_TCP_SACK_IN */

#ifdef __cplusplus
}
#endif

#endif /* LWIP_TCP */
#endif /* LWIP_HDR_PRIV_TCP_RACK_H */
