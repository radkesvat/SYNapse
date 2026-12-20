/* SPDX-License-Identifier: BSD-3-Clause */
/**
 * @file
 * Per-connection TCP pacing. All operations run in the owning stack.
 */
#ifndef LWIP_HDR_PRIV_TCP_PACING_H
#define LWIP_HDR_PRIV_TCP_PACING_H

#include "lwip/opt.h"

#ifdef __cplusplus
extern "C" {
#endif

#if (LWIP_TCP && LWIP_TCP_PACING) || defined(__DOXYGEN__)

struct tcp_pcb;

struct tcp_pacing {
  u64_t rate;    /* payload bytes per second, zero disables pacing */
  u64_t credit;  /* millionths of a byte */
  u64_t stamp;   /* last credit update, microseconds */
  u64_t due;     /* absolute wakeup, microseconds */
  u32_t quantum; /* maximum burst, bytes */
  u32_t pending; /* bytes requested at the previous pacing deferral */
  u32_t spent;   /* payload sent at stamp, for the per-tick burst limit */
  struct tcp_pcb *child;
  struct tcp_pcb *next;
  struct tcp_pcb **prev; /* link to this PCB, NULL when detached */
};

u64_t tcp_now_us(void);
void tcp_pacing_set_rate(struct tcp_pcb *pcb, u64_t bytes_per_sec, u32_t quantum_bytes);
#if LWIP_TCP_CC
void tcp_pacing_set_cc_rate(struct tcp_pcb *pcb, u64_t rate, u32_t quantum, u32_t max_quantum);
#endif
int tcp_pacing_missed_send(const struct tcp_pcb *pcb, u64_t now, u32_t bytes);
void tcp_pacing_update_credit(struct tcp_pcb *pcb, u64_t now);

/* Check only otherwise sendable data. Charge on successful output only.
 * Cancel on each new output attempt and before freeing or purging a PCB.
 * Reset also discards outstanding debt, e.g. on retransmission timeout. */
int tcp_pacing_allow(struct tcp_pcb *pcb, u32_t bytes);
void tcp_pacing_sent(struct tcp_pcb *pcb, u32_t bytes);
void tcp_pacing_retry(struct tcp_pcb *pcb);
void tcp_pacing_cancel(struct tcp_pcb *pcb);
void tcp_pacing_reset(struct tcp_pcb *pcb);

/* The scheduler snapshots time once per polling turn. */
u64_t tcp_pacing_delay(u64_t now);
u32_t tcp_pacing_delay_ms(u64_t delay);
unsigned tcp_pacing_run(u64_t now, unsigned budget);

#else
#define tcp_pacing_allow(pcb, bytes) 1
#define tcp_pacing_sent(pcb, bytes) LWIP_UNUSED_ARG(pcb)
#define tcp_pacing_cancel(pcb) LWIP_UNUSED_ARG(pcb)
#define tcp_pacing_reset(pcb) LWIP_UNUSED_ARG(pcb)
#endif

#ifdef __cplusplus
}
#endif
#endif /* LWIP_HDR_PRIV_TCP_PACING_H */
