/**
 * @file
 * Stack-internal timers implementation.
 * This file includes timer callbacks for stack-internal timers as well as
 * functions to set up or stop timers and check for expired timers.
 *
 */

/*
 * Copyright (c) 2001-2004 Swedish Institute of Computer Science.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT
 * SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY
 * OF SUCH DAMAGE.
 *
 * This file is part of the lwIP TCP/IP stack.
 *
 * Author: Adam Dunkels <adam@sics.se>
 *         Simon Goldschmidt
 *
 */

#include "lwip/opt.h"

#include "lwip/timeouts.h"
#include "lwip/priv/instance.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/tcp_pacing.h"
#include "lwip/priv/tcp_rack_timer.h"
#if TCP_RACK_PRECISE_TIMERS
#include "lwip/priv/tcp_rack.h"
#endif

#include "lwip/def.h"
#include "lwip/memp.h"
#include "lwip/priv/tcpip_priv.h"

#include "lwip/ip4_frag.h"
#include "lwip/etharp.h"
#include "lwip/dhcp.h"
#include "lwip/acd.h"
#include "lwip/igmp.h"
#include "lwip/dns.h"
#include "lwip/nd6.h"
#include "lwip/ip6_frag.h"
#include "lwip/mld6.h"
#include "lwip/dhcp6.h"
#include "lwip/sys.h"
#include "lwip/pbuf.h"

#if LWIP_DEBUG_TIMERNAMES
#define HANDLER(x) x, #x
#else /* LWIP_DEBUG_TIMERNAMES */
#define HANDLER(x) x
#endif /* LWIP_DEBUG_TIMERNAMES */

#define LWIP_MAX_TIMEOUT  0x7fffffff

/* Check if timer's expiry time is greater than time and care about u32_t wraparounds */
#define TIME_LESS_THAN(t, compare_to) ( (((u32_t)((t)-(compare_to))) > LWIP_MAX_TIMEOUT) ? 1 : 0 )

/** This array contains all stack-internal cyclic timers. To get the number of
 * timers, use LWIP_ARRAYSIZE() */
const struct lwip_cyclic_timer lwip_cyclic_timers[] = {
#if LWIP_TCP
  /* The TCP timer is a special case: it does not have to run always and
     is triggered to start from TCP using tcp_timer_needed() */
  {TCP_TMR_INTERVAL, HANDLER(tcp_tmr)},
#endif /* LWIP_TCP */
#if LWIP_IPV4
#if IP_REASSEMBLY
  {IP_TMR_INTERVAL, HANDLER(ip_reass_tmr)},
#endif /* IP_REASSEMBLY */
#if LWIP_ARP
  {ARP_TMR_INTERVAL, HANDLER(etharp_tmr)},
#endif /* LWIP_ARP */
#if LWIP_DHCP
  {DHCP_COARSE_TIMER_MSECS, HANDLER(dhcp_coarse_tmr)},
  {DHCP_FINE_TIMER_MSECS, HANDLER(dhcp_fine_tmr)},
#endif /* LWIP_DHCP */
#if LWIP_ACD
  {ACD_TMR_INTERVAL, HANDLER(acd_tmr)},
#endif /* LWIP_ACD */
#if LWIP_IGMP
  {IGMP_TMR_INTERVAL, HANDLER(igmp_tmr)},
#endif /* LWIP_IGMP */
#endif /* LWIP_IPV4 */
#if LWIP_DNS
  {DNS_TMR_INTERVAL, HANDLER(dns_tmr)},
#endif /* LWIP_DNS */
#if LWIP_IPV6
  {ND6_TMR_INTERVAL, HANDLER(nd6_tmr)},
#if LWIP_IPV6_REASS
  {IP6_REASS_TMR_INTERVAL, HANDLER(ip6_reass_tmr)},
#endif /* LWIP_IPV6_REASS */
#if LWIP_IPV6_MLD
  {MLD6_TMR_INTERVAL, HANDLER(mld6_tmr)},
#endif /* LWIP_IPV6_MLD */
#if LWIP_IPV6_DHCP6
  {DHCP6_TIMER_MSECS, HANDLER(dhcp6_tmr)},
#endif /* LWIP_IPV6_DHCP6 */
#endif /* LWIP_IPV6 */
};
const int lwip_num_cyclic_timers = LWIP_ARRAYSIZE(lwip_cyclic_timers);

#if LWIP_TIMERS && !LWIP_TIMERS_CUSTOM

#if TCP_RACK_PRECISE_TIMERS
/* Keep one deadline per connection without reserving any SYS_TIMEOUT pool
 * entries. A complete binary heap provides O(1) next deadline and O(log n)
 * cancellation/rearming, independent of how many idle PCBs are registered. */
struct rack_heap {
  struct tcp_pcb *root;
  size_t count;
  u32_t offset; /* sys_restart_timeouts() rebases all heap keys together */
  u8_t coarse_timer;
};
#endif

#if LWIP_MULTI_INSTANCE
struct timeouts_state {
  struct sys_timeo *head;
  u32_t due;
#if TCP_RACK_PRECISE_TIMERS
  struct rack_heap rack;
#endif
#if LWIP_TCP
  int tcp_active;
#endif
#if LWIP_TCP && LWIP_TCP_PACING
  u64_t pacing_deferred_at;
#endif
#if LWIP_INSTANCE_SHARED_MEMORY
  /* A busy neighbor must never consume the space reserved for this
   * stack's cyclic timers, even when packet memory is shared. */
  struct sys_timeo storage[MEMP_NUM_SYS_TIMEOUT];
  struct sys_timeo *available;
#endif
};
LWIP_INSTANCE_MODULE(timeouts, struct timeouts_state);
#define TIMEOUTS_STATE LWIP_INSTANCE_STATE(timeouts, struct timeouts_state)
#define next_timeout (TIMEOUTS_STATE.head)
#define current_timeout_due_time (TIMEOUTS_STATE.due)
#define tcpip_tcp_timer_active (TIMEOUTS_STATE.tcp_active)
#if TCP_RACK_PRECISE_TIMERS
#define rack_timers (TIMEOUTS_STATE.rack)
#endif
#else
static struct sys_timeo *next_timeout;
static u32_t current_timeout_due_time;
#if LWIP_TCP
static int tcpip_tcp_timer_active;
#endif
#if TCP_RACK_PRECISE_TIMERS
static struct rack_heap rack_timers;
#endif
#endif

enum timeout_source { TIMEOUT_NONE, TIMEOUT_LIST, TIMEOUT_RACK, TIMEOUT_PACING };

/* Compare absolute times before rounding overdue entries to zero. The
 * ordinary queue wins ties, including the periodic TCP timer. */
static enum timeout_source
next_deadline(u32_t *due)
{
  const struct sys_timeo *head = next_timeout;
#if TCP_RACK_PRECISE_TIMERS
  const struct rack_heap *heap = &rack_timers;
  if (heap->root != NULL) {
    *due = heap->root->rack_timer_due + heap->offset;
    if (head == NULL || TIME_LESS_THAN(*due, head->time)) {
      return TIMEOUT_RACK;
    }
  }
#endif
  if (head == NULL) {
    return TIMEOUT_NONE;
  }
  *due = head->time;
  return TIMEOUT_LIST;
}

#if TCP_SENDER_TIMER_WAKEUP
/* The TCP/IP thread can be blocked in its mailbox while another caller
 * holds the core lock. Record the deadline it used, including no deadline. */
static void (*sender_wakeup)(void);
static u32_t sender_wait_until;
static int sender_wait_forever;

u32_t
tcp_sender_timer_wait(void (*notify)(void))
{
  u32_t delay = 0;
  if (notify != NULL) {
    delay = sys_timeouts_sleeptime();
    sender_wait_forever = delay == SYS_TIMEOUTS_SLEEPTIME_INFINITE;
    if (delay && !sender_wait_forever) {
      sender_wait_until = sys_now() + delay;
    }
  }
  sender_wakeup = delay ? notify : NULL;
  return delay;
}

void
tcp_sender_timer_changed(void)
{
  if (sender_wakeup != NULL) {
    /* Compare the actual deadlines. Reconstructing one from a relative
     * delay and a later clock sample can hide an earlier timeout. */
    u32_t due;
    int earlier = next_deadline(&due) != TIMEOUT_NONE &&
                  (sender_wait_forever || TIME_LESS_THAN(due, sender_wait_until));
#if LWIP_TCP && LWIP_TCP_PACING
    if (!earlier) {
      /* The pacer can use a separate clock. Sample the mailbox clock
       * first so elapsed time cannot postpone a necessary wake. */
      u32_t now = sys_now();
      u32_t delay = tcp_pacing_delay_ms(tcp_pacing_sleeptime_us());
      earlier = delay != SYS_TIMEOUTS_SLEEPTIME_INFINITE &&
                (sender_wait_forever || TIME_LESS_THAN(now + delay, sender_wait_until));
    }
#endif
    if (earlier) {
      sender_wakeup();
      sender_wakeup = NULL;
    }
  }
}
#endif

#if TCP_RACK_PRECISE_TIMERS
/* With the root at index 1, each bit below the leading 1 selects a child.
 * Only insertion and removal need an index, to find the last position. */
static struct tcp_pcb *
rack_at(const struct rack_heap *heap, size_t index)
{
  struct tcp_pcb *pcb = heap->root;
  size_t bit = 1;
  while (bit <= index / 2) {
    bit <<= 1;
  }
  while ((bit >>= 1) != 0) {
    pcb = pcb->rack_timer_child[(index & bit) != 0];
  }
  return pcb;
}

static void
rack_replace(struct rack_heap *heap, struct tcp_pcb *old, struct tcp_pcb *replacement)
{
  struct tcp_pcb *parent = old->rack_timer_parent;
  if (parent == NULL) {
    heap->root = replacement;
  } else {
    parent->rack_timer_child[parent->rack_timer_child[1] == old] = replacement;
  }
  if (replacement != NULL) {
    replacement->rack_timer_parent = parent;
  }
}

static void
rack_adopt(struct tcp_pcb *to, const struct tcp_pcb *from)
{
  unsigned i;
  for (i = 0; i < 2; i++) {
    struct tcp_pcb *child = from->rack_timer_child[i];
    to->rack_timer_child[i] = child;
    if (child != NULL) {
      child->rack_timer_parent = to;
    }
  }
}

/* Exchange places with the parent without moving or copying any PCB. */
static void
rack_lift(struct rack_heap *heap, struct tcp_pcb *pcb)
{
  struct tcp_pcb *parent = pcb->rack_timer_parent;
  unsigned side = parent->rack_timer_child[1] == pcb;
  struct tcp_pcb *sibling = parent->rack_timer_child[!side];
  rack_replace(heap, parent, pcb);
  rack_adopt(parent, pcb);
  pcb->rack_timer_child[side] = parent;
  parent->rack_timer_parent = pcb;
  pcb->rack_timer_child[!side] = sibling;
  if (sibling != NULL) {
    sibling->rack_timer_parent = pcb;
  }
}

static void
rack_reorder(struct rack_heap *heap, struct tcp_pcb *pcb)
{
  while (pcb->rack_timer_parent != NULL &&
         TIME_LESS_THAN(pcb->rack_timer_due, pcb->rack_timer_parent->rack_timer_due)) {
    rack_lift(heap, pcb);
  }
  while (pcb->rack_timer_child[0] != NULL) {
    struct tcp_pcb *child = pcb->rack_timer_child[0];
    struct tcp_pcb *right = pcb->rack_timer_child[1];
    if (right != NULL && TIME_LESS_THAN(right->rack_timer_due, child->rack_timer_due)) {
      child = right;
    }
    if (!TIME_LESS_THAN(child->rack_timer_due, pcb->rack_timer_due)) {
      break;
    }
    rack_lift(heap, child);
  }
}

static int
rack_pending(const struct rack_heap *heap, const struct tcp_pcb *pcb)
{
  return pcb->rack_timer_parent != NULL || pcb == heap->root;
}

/* Manual tcp_fasttmr() calls still service RACK. During scheduled TCP
 * maintenance, a precise expiry spends its own poll budget unit. */
int
tcp_rack_timer_fallback(const struct tcp_pcb *pcb)
{
  const struct rack_heap *heap;
  if (pcb->unacked == NULL || !tcp_rack_active(pcb)) {
    return 0;
  }
  heap = &rack_timers;
  return !heap->coarse_timer || !rack_pending(heap, pcb);
}

void
tcp_rack_timer_cancel(struct tcp_pcb *pcb)
{
  struct rack_heap *heap = &rack_timers;
  struct tcp_pcb *last;
  LWIP_ASSERT_OWNER(pcb);
  if (!rack_pending(heap, pcb)) {
    return;
  }
  last = rack_at(heap, heap->count);
  heap->count--;
  rack_replace(heap, last, NULL);
  if (pcb != last) {
    rack_replace(heap, pcb, last);
    rack_adopt(last, pcb);
    rack_reorder(heap, last);
  }
  pcb->rack_timer_parent = NULL;
  pcb->rack_timer_child[0] = pcb->rack_timer_child[1] = NULL;
}

void
tcp_rack_timer_update(struct tcp_pcb *pcb)
{
  struct rack_heap *heap;
  u32_t now, delay, due;
  LWIP_ASSERT_OWNER(pcb);
  /* SACK permission can only be negotiated during the handshake. */
  if (!tcp_rack_active(pcb)) {
    return;
  }
  if (pcb->unacked == NULL || !pcb->snd_wnd) {
    tcp_rack_timer_cancel(pcb);
    return;
  }
  now = sys_now();
  delay = tcp_rack_next_delay(pcb, now);
  if (delay == SYS_TIMEOUTS_SLEEPTIME_INFINITE) {
    tcp_rack_timer_cancel(pcb);
    return;
  }
  heap = &rack_timers;
  due = now + LWIP_MIN(delay, LWIP_UINT32_MAX / 4);
  if (!rack_pending(heap, pcb)) {
    if (++heap->count == 1) {
      heap->root = pcb;
    } else {
      struct tcp_pcb *parent = rack_at(heap, heap->count / 2);
      pcb->rack_timer_parent = parent;
      parent->rack_timer_child[heap->count & 1] = pcb;
    }
  } else if (pcb->rack_timer_due == due - heap->offset) {
    return;
  }
  pcb->rack_timer_due = due - heap->offset;
  rack_reorder(heap, pcb);
#if TCP_SENDER_TIMER_WAKEUP
  tcp_sender_timer_changed();
#endif
}
#endif /* TCP_RACK_PRECISE_TIMERS */

#if LWIP_INSTANCE_SHARED_MEMORY
static struct sys_timeo *
timeout_alloc(void)
{
  struct timeouts_state *state = &TIMEOUTS_STATE;
  struct sys_timeo *item = state->available;
  if (item != NULL) {
    state->available = item->next;
  }
  return item;
}

static void
timeout_free(struct sys_timeo *item)
{
  struct timeouts_state *state = &TIMEOUTS_STATE;
  item->next = state->available;
  state->available = item;
}
#else
#define timeout_alloc() ((struct sys_timeo *)memp_malloc(MEMP_SYS_TIMEOUT))
#define timeout_free(item) memp_free(MEMP_SYS_TIMEOUT, (item))
#endif

#if LWIP_TESTMODE
struct sys_timeo**
sys_timeouts_get_next_timeout(void)
{
  return &next_timeout;
}
#endif

#if LWIP_TCP
/**
 * Timer callback function that calls tcp_tmr() and reschedules itself.
 *
 * @param arg unused argument
 */
static void
tcpip_tcp_timer(void *arg)
{
  LWIP_UNUSED_ARG(arg);

  /* call TCP timer handler */
#if TCP_RACK_PRECISE_TIMERS
  rack_timers.coarse_timer = 1;
#endif
  tcp_tmr();
#if TCP_RACK_PRECISE_TIMERS
  rack_timers.coarse_timer = 0;
#endif
  /* timer still needed? */
  if (tcp_active_pcbs || tcp_tw_pcbs) {
    /* restart timer */
    sys_timeout(TCP_TMR_INTERVAL, tcpip_tcp_timer, NULL);
  } else {
    /* disable timer */
    tcpip_tcp_timer_active = 0;
  }
}

/**
 * Called from TCP_REG when registering a new PCB:
 * the reason is to have the TCP timer only running when
 * there are active (or time-wait) PCBs.
 */
void
tcp_timer_needed(void)
{
  LWIP_ASSERT_CORE_LOCKED();

  /* timer is off but needed again? */
  if (!tcpip_tcp_timer_active && (tcp_active_pcbs || tcp_tw_pcbs)) {
    /* enable and start timer */
    tcpip_tcp_timer_active = 1;
    sys_timeout(TCP_TMR_INTERVAL, tcpip_tcp_timer, NULL);
  }
}
#endif /* LWIP_TCP */

static err_t
#if LWIP_DEBUG_TIMERNAMES
sys_timeout_abs(u32_t abs_time, sys_timeout_handler handler, void *arg, const char *handler_name)
#else /* LWIP_DEBUG_TIMERNAMES */
sys_timeout_abs(u32_t abs_time, sys_timeout_handler handler, void *arg)
#endif
{
  struct sys_timeo *timeout, *t;

  timeout = timeout_alloc();
  if (timeout == NULL) {
    return ERR_MEM;
  }

  timeout->next = NULL;
  timeout->h = handler;
  timeout->arg = arg;
  timeout->time = abs_time;

#if LWIP_DEBUG_TIMERNAMES
  timeout->handler_name = handler_name;
  LWIP_DEBUGF(TIMERS_DEBUG, ("sys_timeout: %p abs_time=%"U32_F" handler=%s arg=%p\n",
                             (void *)timeout, abs_time, handler_name, (void *)arg));
#endif /* LWIP_DEBUG_TIMERNAMES */

  if (next_timeout == NULL || TIME_LESS_THAN(timeout->time, next_timeout->time)) {
    timeout->next = next_timeout;
    next_timeout = timeout;
#if TCP_SENDER_TIMER_WAKEUP
    /* A caller under the core lock can start TCP maintenance while the
     * TCP/IP thread is waiting for a later deadline or no deadline. */
    tcp_sender_timer_changed();
#endif
  } else {
    for (t = next_timeout; t != NULL; t = t->next) {
      if ((t->next == NULL) || TIME_LESS_THAN(timeout->time, t->next->time)) {
        timeout->next = t->next;
        t->next = timeout;
        break;
      }
    }
  }
  return ERR_OK;
}

#if LWIP_MULTI_INSTANCE
err_t
sys_timeout_try(u32_t msecs, sys_timeout_handler handler, void *arg)
{
  LWIP_ASSERT_CORE_LOCKED();
  if (!handler || (msecs > LWIP_UINT32_MAX / 4)) {
    return ERR_ARG;
  }
  if (lwip_instance_releasing()) {
    return ERR_CLSD;
  }
  return sys_timeout_abs((u32_t)(sys_now() + msecs), handler, arg
#if LWIP_DEBUG_TIMERNAMES
                         ,
                         "sys_timeout_try"
#endif
  );
}
#endif

/**
 * Timer callback function that calls cyclic->handler() and reschedules itself.
 *
 * @param arg unused argument
 */
#if !LWIP_TESTMODE
static
#endif
void
lwip_cyclic_timer(void *arg)
{
  u32_t now;
  u32_t next_timeout_time;
  err_t err;
  const struct lwip_cyclic_timer *cyclic = (const struct lwip_cyclic_timer *)arg;

#if LWIP_DEBUG_TIMERNAMES
  LWIP_DEBUGF(TIMERS_DEBUG, ("tcpip: %s()\n", cyclic->handler_name));
#endif
  cyclic->handler();

  now = sys_now();
  next_timeout_time = (u32_t)(current_timeout_due_time + cyclic->interval_ms);  /* overflow handled by TIME_LESS_THAN macro */
  if (TIME_LESS_THAN(next_timeout_time, now)) {
    /* timer would immediately expire again -> "overload" -> restart without any correction */
#if LWIP_DEBUG_TIMERNAMES
    err = sys_timeout_abs((u32_t)(now + cyclic->interval_ms), lwip_cyclic_timer, arg, cyclic->handler_name);
#else
    err = sys_timeout_abs((u32_t)(now + cyclic->interval_ms), lwip_cyclic_timer, arg);
#endif

  } else {
    /* correct cyclic interval with handler execution delay and sys_check_timeouts jitter */
#if LWIP_DEBUG_TIMERNAMES
    err = sys_timeout_abs(next_timeout_time, lwip_cyclic_timer, arg, cyclic->handler_name);
#else
    err = sys_timeout_abs(next_timeout_time, lwip_cyclic_timer, arg);
#endif
  }
  LWIP_ASSERT("sys_timeout: pool MEMP_SYS_TIMEOUT is empty", err == ERR_OK);
  LWIP_UNUSED_ARG(err);
}

/** Initialize this module */
void sys_timeouts_init(void)
{
  size_t i;
#if LWIP_INSTANCE_SHARED_MEMORY
  struct timeouts_state *state = &TIMEOUTS_STATE;
  for (i = 0; i < LWIP_ARRAYSIZE(state->storage); ++i) {
    timeout_free(&state->storage[i]);
  }
#endif
  /* Skip the on-demand TCP timer. Minimal ports may have no cyclic timers. */
  for (i = (LWIP_TCP ? 1 : 0); i < (size_t)lwip_num_cyclic_timers; i++) {
    /* we have to cast via size_t to get rid of const warning
      (this is OK as cyclic_timer() casts back to const* */
    sys_timeout(lwip_cyclic_timers[i].interval_ms, lwip_cyclic_timer, LWIP_CONST_CAST(void *, &lwip_cyclic_timers[i]));
  }
}

/**
 * Create a one-shot timer (aka timeout). Timeouts are processed in the
 * following cases:
 * - while waiting for a message using sys_timeouts_mbox_fetch()
 * - by calling sys_check_timeouts() (NO_SYS==1 only)
 *
 * @param msecs time in milliseconds after that the timer should expire
 * @param handler callback function to call when msecs have elapsed
 * @param arg argument to pass to the callback function
 */
#if LWIP_DEBUG_TIMERNAMES
void
sys_timeout_debug(u32_t msecs, sys_timeout_handler handler, void *arg, const char *handler_name)
#else /* LWIP_DEBUG_TIMERNAMES */
void
sys_timeout(u32_t msecs, sys_timeout_handler handler, void *arg)
#endif /* LWIP_DEBUG_TIMERNAMES */
{
  u32_t next_timeout_time;
  err_t err;

  LWIP_ASSERT_CORE_LOCKED();

  LWIP_ASSERT("Timeout time too long, max is LWIP_UINT32_MAX/4 msecs", msecs <= (LWIP_UINT32_MAX / 4));

  next_timeout_time = (u32_t)(sys_now() + msecs); /* overflow handled by TIME_LESS_THAN macro */

#if LWIP_DEBUG_TIMERNAMES
  err = sys_timeout_abs(next_timeout_time, handler, arg, handler_name);
#else
  err = sys_timeout_abs(next_timeout_time, handler, arg);
#endif
  LWIP_ASSERT("sys_timeout: pool MEMP_SYS_TIMEOUT is empty", err == ERR_OK);
  LWIP_UNUSED_ARG(err);
}

/**
 * Go through timeout list (for this task only) and remove the first matching
 * entry (subsequent entries remain untouched), even though the timeout has not
 * triggered yet.
 *
 * @param handler callback function that would be called by the timeout
 * @param arg callback argument that would be passed to handler
*/
void
sys_untimeout(sys_timeout_handler handler, void *arg)
{
  struct sys_timeo *prev_t, *t;

  LWIP_ASSERT_CORE_LOCKED();

  if (next_timeout == NULL) {
    return;
  }

  for (t = next_timeout, prev_t = NULL; t != NULL; prev_t = t, t = t->next) {
    if ((t->h == handler) && (t->arg == arg)) {
      /* We have a match */
      /* Unlink from previous in list */
      if (prev_t == NULL) {
        next_timeout = t->next;
      } else {
        prev_t->next = t->next;
      }
      timeout_free(t);
      return;
    }
  }
  return;
}

static void
check_timeouts(unsigned *remaining)
{
  u32_t now;
#if LWIP_TCP && LWIP_TCP_PACING
  u64_t now_us;
#endif

  LWIP_ASSERT_CORE_LOCKED();

  /* Process only timers expired at the start of the function. */
  now = sys_now();
#if LWIP_TCP && LWIP_TCP_PACING
  now_us = tcp_now_us();
#endif

  while (remaining == NULL || *remaining != 0) {
    struct sys_timeo *tmptimeout;
    sys_timeout_handler handler;
    enum timeout_source source;
    u32_t due;
    void *arg;

    PBUF_CHECK_FREE_OOSEQ();

    source = next_deadline(&due);
    if (source != TIMEOUT_NONE && TIME_LESS_THAN(now, due)) {
      source = TIMEOUT_NONE;
    }
#if LWIP_TCP && LWIP_TCP_PACING
    if (source == TIMEOUT_NONE || remaining != NULL) {
      int pace = tcp_pacing_delay(now_us) == 0;
#if LWIP_MULTI_INSTANCE
      if (remaining != NULL) {
        /* Give the next turn to a send that was already due at the
         * previous tie. The timer may have canceled or serviced it.
         * A later send must not inherit that priority. */
        struct timeouts_state *state = &TIMEOUTS_STATE;
        if (pace && source != TIMEOUT_NONE &&
            (!state->pacing_deferred_at || tcp_pacing_delay(state->pacing_deferred_at) != 0)) {
          state->pacing_deferred_at = now_us;
          pace = 0;
        } else {
          state->pacing_deferred_at = 0;
        }
      }
#endif
      if (pace) {
        source = TIMEOUT_PACING;
      }
    }
#endif
    if (source == TIMEOUT_NONE) {
      return;
    }
    if (remaining != NULL) {
      --*remaining;
    }
#if LWIP_TCP && LWIP_TCP_PACING
    if (source == TIMEOUT_PACING) {
      tcp_pacing_run(now_us, 1);
      continue;
    }
#endif
#if TCP_RACK_PRECISE_TIMERS
    if (source == TIMEOUT_RACK) {
      struct tcp_pcb *pcb = rack_timers.root;
      int retry;
      /* No timer link or saved queue position may survive output. Update the
       * next deadline first, then let successful sends refresh it as usual. */
      tcp_rack_timer_cancel(pcb);
      retry = tcp_rack_on_timer(pcb);
      tcp_rack_timer_update(pcb);
      if (retry) {
        tcp_output(pcb);
      }
      LWIP_TCPIP_THREAD_ALIVE();
      continue;
    }
#endif
    /* Timeout has expired */
    tmptimeout = next_timeout;
    next_timeout = tmptimeout->next;
    handler = tmptimeout->h;
    arg = tmptimeout->arg;
    current_timeout_due_time = tmptimeout->time;
#if LWIP_DEBUG_TIMERNAMES
    if (handler != NULL) {
      LWIP_DEBUGF(TIMERS_DEBUG, ("sct calling h=%s t=%"U32_F" arg=%p\n",
                                 tmptimeout->handler_name, sys_now() - tmptimeout->time, arg));
    }
#endif /* LWIP_DEBUG_TIMERNAMES */
    timeout_free(tmptimeout);
    if (handler != NULL) {
      handler(arg);
    }
    LWIP_TCPIP_THREAD_ALIVE();
  }
}

/**
 * @ingroup lwip_nosys
 * Handle timeouts for NO_SYS==1 (i.e. without using
 * tcpip_thread/sys_timeouts_mbox_fetch(). Uses sys_now() to call timeout
 * handler functions when timeouts expire.
 *
 * Must be called periodically from your main loop.
 *
 * @return milliseconds left after running callbacks. A timeout that became
 * due during a callback requests another turn (zero). If no timeouts are
 * enqueued, returns 0xffffffff.
 */
u32_t
sys_check_timeouts(void)
{
  check_timeouts(NULL);
  return sys_timeouts_sleeptime();
}

#if LWIP_MULTI_INSTANCE
unsigned
lwip_timeouts_poll(unsigned budget)
{
  unsigned remaining = budget;
  check_timeouts(&remaining);
  return budget - remaining;
}

void
lwip_timeouts_cleanup(void)
{
#if TCP_RACK_PRECISE_TIMERS
  LWIP_ASSERT("RACK deadlines still active after TCP shutdown",
              rack_timers.root == NULL && rack_timers.count == 0);
#endif
  while (next_timeout != NULL) {
    struct sys_timeo *item = next_timeout;
    next_timeout = item->next;
    timeout_free(item);
  }
}
#endif

/** Rebase the timeout times to the current time.
 * This is necessary if sys_check_timeouts() hasn't been called for a long
 * time (e.g. while saving energy) to prevent all timer functions of that
 * period being called.
 */
void
sys_restart_timeouts(void)
{
  u32_t now;
  u32_t base;
  struct sys_timeo *t;

  /* Pacing credit follows elapsed time across sleep. Its burst limit
   * still applies, so these one-shot sends require no rebasing. */
  if (next_deadline(&base) == TIMEOUT_NONE) {
    return;
  }

  now = sys_now();
#if TCP_RACK_PRECISE_TIMERS
  rack_timers.offset += now - base;
#endif

  for (t = next_timeout; t != NULL; t = t->next) {
    t->time = (t->time - base) + now;
  }
#if TCP_SENDER_TIMER_WAKEUP
  tcp_sender_timer_changed();
#endif
}

/** Return the time left before the next timeout is due. If no timeouts are
 * enqueued, returns 0xffffffff
 */
static u32_t
timer_sleeptime(void)
{
  u32_t now, due;

  LWIP_ASSERT_CORE_LOCKED();

  if (next_deadline(&due) == TIMEOUT_NONE) {
    return SYS_TIMEOUTS_SLEEPTIME_INFINITE;
  }
  now = sys_now();
  if (TIME_LESS_THAN(due, now)) {
    return 0;
  } else {
    u32_t ret = (u32_t)(due - now);
    LWIP_ASSERT("invalid sleeptime", ret <= LWIP_MAX_TIMEOUT);
    return ret;
  }
}

#if LWIP_TCP && LWIP_TCP_PACING
u64_t
sys_timeouts_sleeptime_us(void)
{
  u32_t delay = timer_sleeptime();
  u64_t pacing = tcp_pacing_sleeptime_us();
  return delay == SYS_TIMEOUTS_SLEEPTIME_INFINITE ? pacing : LWIP_MIN((u64_t)delay * 1000U, pacing);
}
#endif

u32_t
sys_timeouts_sleeptime(void)
{
#if LWIP_TCP && LWIP_TCP_PACING
  return tcp_pacing_delay_ms(sys_timeouts_sleeptime_us());
#else
  return timer_sleeptime();
#endif
}

#else /* LWIP_TIMERS && !LWIP_TIMERS_CUSTOM */
/* Satisfy the TCP code which calls this function */
void
tcp_timer_needed(void)
{
}
#endif /* LWIP_TIMERS && !LWIP_TIMERS_CUSTOM */
