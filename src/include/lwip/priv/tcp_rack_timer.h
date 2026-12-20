/**
 * @file
 * Internal TCP loss and tail-probe deadlines.
 */
#ifndef LWIP_HDR_PRIV_TCP_RACK_TIMER_H
#define LWIP_HDR_PRIV_TCP_RACK_TIMER_H

#include "lwip/opt.h"

#ifdef __cplusplus
extern "C" {
#endif

#if LWIP_TCP && LWIP_TCP_RACK && LWIP_TIMERS && !LWIP_TIMERS_CUSTOM
#define TCP_RACK_PRECISE_TIMERS 1

struct tcp_pcb;

/* Refresh after a change to the outstanding flight. Unlink before freeing
 * the segment queue or returning the PCB to its pool. */
void tcp_rack_timer_update(struct tcp_pcb *pcb);
void tcp_rack_timer_cancel(struct tcp_pcb *pcb);
int tcp_rack_timer_fallback(const struct tcp_pcb *pcb);

#if !NO_SYS && LWIP_TCPIP_CORE_LOCKING
/* Only a caller holding the core lock can install or wake the sleeper. */
void tcp_rack_timer_wait(void (*notify)(void));
#endif

#else
#define TCP_RACK_PRECISE_TIMERS 0
#define tcp_rack_timer_update(pcb) LWIP_UNUSED_ARG(pcb)
#define tcp_rack_timer_cancel(pcb) LWIP_UNUSED_ARG(pcb)
#define tcp_rack_timer_fallback(pcb) 1
#endif

#ifdef __cplusplus
}
#endif
#endif /* LWIP_HDR_PRIV_TCP_RACK_TIMER_H */
