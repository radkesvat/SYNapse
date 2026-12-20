/* SPDX-License-Identifier: BSD-3-Clause */
/**
 * @file
 * Internal TCP congestion controller interface. The transport owns the
 * queues, peer window and loss detection. The selected controller owns
 * the congestion window and the pacing policy, including during recovery.
 */
#ifndef LWIP_HDR_PRIV_TCP_CC_H
#define LWIP_HDR_PRIV_TCP_CC_H

#include "lwip/opt.h"

#if LWIP_TCP && LWIP_TCP_CC
#include "lwip/tcpbase.h"
#include "lwip/priv/tcp_rate.h"
#if LWIP_TCP_BBR
#include "lwip/priv/tcp_bbr.h"
#endif
#if LWIP_TCP_BBR3
#include "lwip/priv/tcp_bbr3.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

enum tcp_cc_event {
  TCP_CC_TX_START,       /* resume after an application-limited idle period */
  TCP_CC_RECOVERY_START, /* before the first loss of a recovery episode */
  TCP_CC_RTO,
  TCP_CC_RECOVERY_END,
  TCP_CC_UNDO /* spurious recovery, in place of RECOVERY_END */
};

struct tcp_cc_ops {
  void (*init)(struct tcp_pcb *pcb, u64_t now_us);
  void (*ack)(struct tcp_pcb *pcb, const struct tcp_rate_sample *rs);
  void (*event)(struct tcp_pcb *pcb, enum tcp_cc_event event, u64_t now_us);
  void (*loss)(struct tcp_pcb *pcb, const struct tcp_cc_loss *loss);
};

#if LWIP_TCP_BBR
extern const struct tcp_cc_ops tcp_bbr_ops;
#endif
#if LWIP_TCP_BBR3
extern const struct tcp_cc_ops tcp_bbr3_ops;
#endif

struct tcp_cc {
  const struct tcp_cc_ops *ops;
  u64_t delivered;
  u64_t lost;
  u64_t first_sent_us;
  u64_t delivered_us;
  u64_t app_limited; /* delivered threshold, 0 when not application-limited */
  u64_t bw;          /* controller's bandwidth estimate in bytes/s */
  u32_t min_rtt_us;
  u32_t initial_rtt_us;
  u32_t in_flight;
  u32_t pending_loss;
#if LWIP_TCP_RACK
  /* The probe's original may be declared lost after its segment is freed. */
  struct tcp_cc_loss probe;
#endif
#ifndef LWIP_RAND
  u32_t seed;
#endif
  u8_t mode;
  u8_t in_recovery;
  u8_t retry_credit;
  u8_t cwnd_limited;
  u8_t syn_sends;
  u8_t data_sent;
#if LWIP_TCP_BBR || LWIP_TCP_BBR3
  union {
#if LWIP_TCP_BBR
    struct tcp_bbr bbr;
#endif
#if LWIP_TCP_BBR3
    struct tcp_bbr3 bbr3;
#endif
  } model;
#endif
};

#define tcp_cc_active(pcb) ((pcb)->cc.ops != NULL)

tcpwnd_size_t tcp_cc_window(u64_t bytes);
u32_t tcp_cc_rand(struct tcp_pcb *pcb);
void tcp_cc_established(struct tcp_pcb *pcb);
void tcp_cc_recovery_start(struct tcp_pcb *pcb, struct tcp_seg *seg);
#if LWIP_TCP_RACK
void tcp_cc_probe_repaired(struct tcp_pcb *pcb);
#endif
void tcp_cc_recovery_end(struct tcp_pcb *pcb, enum tcp_cc_event event);
void tcp_cc_rto(struct tcp_pcb *pcb);
int tcp_cc_sendable(struct tcp_pcb *pcb, const struct tcp_seg *seg);

#ifdef __cplusplus
}
#endif

#else /* LWIP_TCP && LWIP_TCP_CC */
#define tcp_cc_active(pcb) 0
#endif
#endif /* LWIP_HDR_PRIV_TCP_CC_H */
