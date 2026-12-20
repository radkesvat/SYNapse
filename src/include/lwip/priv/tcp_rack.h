/**
 * @file
 * Sender SACK scoreboard and time-based TCP loss recovery.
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
struct tcp_rate_sample;

#if LWIP_TCP_SACK_IN

/* A single TCP header can carry at most four SACK ranges. This scratch
 * exists only during input, independently of the number of open PCBs. */
struct tcp_sack_blocks {
  u32_t edges[8];
  u8_t count;
};

/* tcp_seg.rack_flags */
#define TCP_SEG_SACKED 0x01U /* the peer reported this entire segment */
#define tcp_seg_sacked(seg) (((seg)->rack_flags & TCP_SEG_SACKED) != 0)

int tcp_sack_active(const struct tcp_pcb *pcb);

/* The first hook reads both send queues. The second runs after
 * cumulative ACK processing. Call the pair only for an admitted ACK. */
void tcp_rack_on_ack(struct tcp_pcb *pcb, u32_t ackno, const struct tcp_sack_blocks *sacks);
#if LWIP_TCP_CC
void tcp_rack_on_ack_sample(struct tcp_pcb *pcb, u32_t ackno, const struct tcp_sack_blocks *sacks,
                            struct tcp_rate_sample *sample);
#endif
void tcp_rack_after_ack(struct tcp_pcb *pcb, int duplicate_ack, const struct tcp_sack_blocks *sacks);
void tcp_rack_on_rto(struct tcp_pcb *pcb);
int tcp_rack_sendable(const struct tcp_pcb *pcb, const struct tcp_seg *seg, u32_t wnd);

#define TCP_RACK_SENDABLE(pcb, seg, wnd) tcp_rack_sendable((pcb), (seg), (wnd))

#else /* LWIP_TCP_SACK_IN */

#define tcp_seg_sacked(seg) 0
#define TCP_RACK_SENDABLE(pcb, seg, wnd)                                                                     \
  (lwip_ntohl((seg)->tcphdr->seqno) - (pcb)->lastack + (seg)->len <= (wnd))

#endif /* LWIP_TCP_SACK_IN */

#if LWIP_TCP_RACK

#define TCP_SEG_LOST 0x02U    /* marked lost, awaiting a successful retry */
#define TCP_SEG_RETRANS 0x04U /* retransmitted at least once */
#define TCP_SEG_SENT 0x08U    /* transmit time is valid, including zero */

/* tcp_pcb.rack_state */
#define TCP_RACK_SAMPLED 0x01U              /* valid delivery-order marker for this flight */
#define TCP_RACK_REORDERED 0x02U            /* reordering seen on this connection */
#define TCP_RACK_RECOVERY 0x04U             /* in a loss-recovery episode */
#define TCP_RACK_STAMPED 0x08U              /* first successful retransmission seen this recovery */
#define TCP_RACK_ECR_VALID 0x10U            /* the current ACK carried a timestamp echo */
#define TCP_RACK_FACK_VALID 0x20U           /* rack_fack is valid */
#define TCP_RACK_PROBED 0x40U               /* tail probe queued or in flight */
#define TCP_RACK_UNDO_PENDING 0x80U         /* waiting for the ACK of the first recovery retry */
#define TCP_RACK_PROBE_UNRESOLVED 0x100U    /* a sent probe might have repaired a loss */
#define TCP_RACK_PROBE_FRESH_RTT 0x200U     /* accepted an RTT sample since the last probe */
#define TCP_RACK_RETRANS_BOUND_VALID 0x400U /* rack_retransmit_high_seq is valid */
#define TCP_RACK_ACK_WND_VALID 0x800U       /* rack_ack_wnd is valid */

#define TCP_RACK_REO_STEPS_MAX 16U

int tcp_rack_active(const struct tcp_pcb *pcb);
int tcp_rack_in_recovery(const struct tcp_pcb *pcb);

/* Update history and charge recovery credit only for successful output.
 * RTO preparation resets the scoreboard, commit retires outstanding probes. */
void tcp_rack_on_transmit(struct tcp_pcb *pcb, struct tcp_seg *seg, u32_t now);
void tcp_rack_on_rto_commit(struct tcp_pcb *pcb);

/* Earliest loss/probe deadline in milliseconds, or SYS_TIMEOUTS_SLEEPTIME_INFINITE.
 * The timer hook returns nonzero when tcp_output() should try a recovery send. */
u32_t tcp_rack_next_delay(const struct tcp_pcb *pcb, u32_t now);
int tcp_rack_on_timer(struct tcp_pcb *pcb);

int tcp_rack_output_pending(const struct tcp_pcb *pcb);
int tcp_rack_retry_pending(const struct tcp_pcb *pcb, const struct tcp_seg *seg);
int tcp_rack_is_probe(const struct tcp_pcb *pcb, const struct tcp_seg *seg);

#else /* LWIP_TCP_RACK */

#define tcp_rack_active(pcb) 0
#define tcp_rack_in_recovery(pcb) 0

#endif /* LWIP_TCP_RACK */

#ifdef __cplusplus
}
#endif

#endif /* LWIP_TCP */
#endif /* LWIP_HDR_PRIV_TCP_RACK_H */
