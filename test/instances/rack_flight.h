/* Model one segment outstanding while the link driver holds a reference.
 * Its probe becomes due but cannot send or spin on refusal. */
#ifndef SYNAPSE_TEST_RACK_FLIGHT_H
#define SYNAPSE_TEST_RACK_FLIGHT_H

#include "lwip/instance.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/tcp_rack.h"
#include "lwip/priv/tcp_rack_timer.h"
#include "lwip/sys.h"
#include "lwip/timeouts.h"

struct rack_flight {
  struct tcp_pcb pcb;
  struct tcp_seg seg;
  struct tcp_hdr hdr;
  u8_t payload[100];
  struct pbuf p;
  u32_t delay;
};

static void
rack_arm(struct rack_flight *f, u32_t delay)
{
  struct tcp_pcb *pcb = &f->pcb;
  f->delay = delay;
  if (!delay) {
    tcp_rack_timer_cancel(pcb);
    return;
  }
#if LWIP_MULTI_INSTANCE
  pcb->instance = lwip_instance_current();
#endif
  pcb->state = ESTABLISHED;
  pcb->flags = TF_SACK;
  pcb->lastack = 10;
  pcb->snd_nxt = pcb->lastack + sizeof(f->payload);
  pcb->snd_wnd = 200;
  pcb->unacked = &f->seg;
  f->hdr.seqno = lwip_htonl(pcb->lastack);
  TCPH_HDRLEN_FLAGS_SET(&f->hdr, TCP_HLEN / 4, TCP_ACK);
  f->seg.tcphdr = &f->hdr;
  f->seg.p = &f->p;
  f->p.payload = &f->hdr;
  f->p.tot_len = f->p.len = TCP_HLEN + sizeof(f->payload);
  f->p.ref = 2;
  f->seg.len = sizeof(f->payload);
  f->seg.rack_flags = TCP_SEG_SENT;
  pcb->rack_state = TCP_RACK_PROBE_FRESH_RTT;
  pcb->rack_srtt_ms = 40;
  /* A 40 ms SRTT permits a probe after 80 ms. Advance the last send
   * into the past so that its remaining delay is the requested value. */
  pcb->rack_progress_ms = sys_now() + delay - 80;
  f->seg.rack_xmit_ms = pcb->rack_progress_ms;
  tcp_rack_timer_update(pcb);
}

#endif
