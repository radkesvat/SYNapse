/* SPDX-License-Identifier: BSD-3-Clause */
/**
 * @file
 * Sender pacing for TCP. No timeout-pool entries, allocations or worker
 * handoffs are needed when a connection has to wait for pacing credit.
 */
#include "lwip/opt.h"

#if LWIP_TCP && LWIP_TCP_PACING

#include "lwip/priv/tcp_pacing.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/tcp_rack_timer.h"
#include "lwip/priv/instance.h"
#include "lwip/timeouts.h"
#include "lwip/sys.h"

#ifdef LWIP_HOOK_FILENAME
#include LWIP_HOOK_FILENAME
#endif

struct pacing_state {
  struct tcp_pcb *root;
#ifndef LWIP_HOOK_TCP_NOW_US
  u64_t clock_ms;
#endif
};

#if LWIP_MULTI_INSTANCE
LWIP_INSTANCE_MODULE(pacing, struct pacing_state);
#define PACER LWIP_INSTANCE_STATE(pacing, struct pacing_state)
#else
static struct pacing_state pacer;
#define PACER pacer
#endif

u64_t
tcp_now_us(void)
{
#ifdef LWIP_HOOK_TCP_NOW_US
  return LWIP_HOOK_TCP_NOW_US();
#else
  /* Extend the wrapping port clock per owner. Sample at least once per
   * sys_now() wrap while timers or measured flights are active. */
  struct pacing_state *state = &PACER;
  state->clock_ms += (u32_t)(sys_now() - (u32_t)state->clock_ms);
  return state->clock_ms * 1000U;
#endif
}

/* An intrusive pairing heap gives constant-time insertion and minimum,
 * with amortized logarithmic removal. The previous link points to the
 * parent's first child, a sibling's next pointer, or the stack root. */
static struct tcp_pcb *
pacing_meld(struct tcp_pcb *a, struct tcp_pcb *b)
{
  if (a == NULL) {
    return b;
  }
  if (b == NULL) {
    return a;
  }
  if (a->pacing.due > b->pacing.due) {
    struct tcp_pcb *swap = a;
    a = b;
    b = swap;
  }
  b->pacing.next = a->pacing.child;
  if (b->pacing.next != NULL) {
    b->pacing.next->pacing.prev = &b->pacing.next;
  }
  a->pacing.child = b;
  b->pacing.prev = &a->pacing.child;
  return a;
}

static struct tcp_pcb *
pacing_merge_children(struct tcp_pcb *child)
{
  struct tcp_pcb *pairs = NULL;
  struct tcp_pcb *root = NULL;
  /* Pair adjacent siblings left to right, then fold right to left.
   * Reuse the sibling links so a large flight cannot exhaust the stack. */
  while (child != NULL) {
    struct tcp_pcb *a = child;
    struct tcp_pcb *b = a->pacing.next;
    child = b != NULL ? b->pacing.next : NULL;
    a = pacing_meld(a, b);
    a->pacing.next = pairs;
    pairs = a;
  }
  while (pairs != NULL) {
    struct tcp_pcb *a = pairs;
    pairs = a->pacing.next;
    a->pacing.next = NULL;
    root = pacing_meld(a, root);
  }
  return root;
}

void
tcp_pacing_cancel(struct tcp_pcb *pcb)
{
  struct tcp_pacing *p = &pcb->pacing;
  LWIP_ASSERT_OWNER(pcb);
  if (p->prev != NULL) {
    struct pacing_state *state = &PACER;
    *p->prev = p->next;
    if (p->next != NULL) {
      p->next->pacing.prev = p->prev;
    }
    if (p->child != NULL) {
      state->root = pacing_meld(state->root, pacing_merge_children(p->child));
      state->root->pacing.prev = &state->root;
    }
    p->prev = NULL;
    p->next = p->child = NULL;
  }
}

static void
pacing_schedule(struct tcp_pcb *pcb, u64_t due)
{
  struct pacing_state *state = &PACER;
  struct tcp_pacing *p = &pcb->pacing;
  if (p->prev != NULL) {
    if (p->due == due) {
      return;
    }
    tcp_pacing_cancel(pcb);
  }
  p->due = due;
  state->root = pacing_meld(state->root, pcb);
  state->root->pacing.prev = &state->root;
#if TCP_SENDER_TIMER_WAKEUP
  if (state->root == pcb) {
    tcp_sender_timer_changed();
  }
#endif
}

#define PACING_COST(bytes) ((u64_t)(bytes) * 1000000U)

/* Elapsed microseconds times bytes per second measures credit exactly in
 * millionths of a byte. A scheduled wake may round up to the next tick.
 * Preserve less than a packet of such excess across sends, but never
 * accumulate a catch-up burst over an idle interval. */
static void
pacing_refill(struct tcp_pacing *p, u64_t now, u32_t bytes)
{
  u64_t elapsed = now - p->stamp;
  u64_t limit = PACING_COST(LWIP_MAX(p->quantum, bytes));
  u64_t slack = p->pending ? PACING_COST(p->pending) - 1U : 0;
  p->stamp = now;
  if (elapsed) {
    p->spent = 0;
  }
  if (p->credit > limit + slack || (elapsed && elapsed > (limit + slack - p->credit) / p->rate)) {
    p->credit = limit;
  } else {
    p->credit += elapsed * p->rate;
  }
}

/* Rounding credit can be carried into the next clock tick but cannot
 * authorize a larger burst on this one. Always allow one whole packet. */
static int
pacing_burst_full(const struct tcp_pacing *p, u32_t bytes)
{
  return p->spent && (u64_t)p->spent + bytes > p->quantum;
}

/* Round a positive credit deficit up to a whole microsecond. */
static u64_t
pacing_wait(u64_t deficit, u64_t rate)
{
  return 1 + (deficit - 1) / rate;
}

static u64_t
pacing_round_delay(u64_t delay)
{
#ifdef LWIP_HOOK_TCP_NOW_US
  return delay;
#else
  /* The first observable send opportunity is a millisecond tick. */
  return ((delay + 999U) / 1000U) * 1000U;
#endif
}

/* Allow a burst to be supplied by successive writes. Previously earned
 * credit may let another packet leave immediately, even though no send
 * interval has elapsed. Count a missed opportunity only when the empty
 * queue has had time to earn a full packet of fresh credit. */
int
tcp_pacing_missed_send(const struct tcp_pcb *pcb, u64_t now, u32_t bytes)
{
  const struct tcp_pacing *p = &pcb->pacing;
  if (!bytes || p->prev || now <= p->stamp) {
    return 0;
  }
  return !p->rate || now - p->stamp > pacing_round_delay(pacing_wait(PACING_COST(bytes), p->rate));
}

/* Bring the credit balance forward without consuming it. An ACK can
 * open a window even when it delivers no data and leaves the rate alone. */
void
tcp_pacing_update_credit(struct tcp_pcb *pcb, u64_t now)
{
  struct tcp_pacing *p = &pcb->pacing;
  if (p->credit == (u64_t)-1) {
    /* Preserve the initial allowance until the packet size is known. */
    p->stamp = now;
  } else if (p->rate) {
    pacing_refill(p, now, p->pending);
  }
}

static void
pacing_defer(struct tcp_pcb *pcb, u64_t now, u32_t bytes)
{
  struct tcp_pacing *p = &pcb->pacing;
  u64_t cost = PACING_COST(bytes);
  u64_t delay = p->credit < cost ? pacing_wait(cost - p->credit, p->rate) : 0;
  if (!delay && pacing_burst_full(p, bytes)) {
    delay = 1;
  }
  p->pending = bytes;
  pacing_schedule(pcb, now + delay);
}

static void
pacing_reset_credit(struct tcp_pacing *p)
{
  p->pending = 0;
  p->spent = 0;
  /* A fresh connection may send a whole packet even if the configured
   * quantum is smaller. The first eligibility check supplies that size. */
  p->credit = (u64_t)-1;
  p->stamp = tcp_now_us();
}

void
tcp_pacing_reset(struct tcp_pcb *pcb)
{
  tcp_pacing_cancel(pcb);
  pacing_reset_credit(&pcb->pacing);
}

void
tcp_pacing_set_rate(struct tcp_pcb *pcb, u64_t bytes_per_sec, u32_t quantum_bytes)
{
  struct tcp_pacing *p = &pcb->pacing;
  LWIP_ASSERT_OWNER(pcb);
  if (p->rate == bytes_per_sec && p->quantum == quantum_bytes) {
    return;
  }
  if (!p->rate || !bytes_per_sec) {
    /* A scheduled wake with no pending credit request is a local output
     * retry. Keep its original deadline across controller changes. */
    if (p->pending) {
      tcp_pacing_cancel(pcb);
    }
    pacing_reset_credit(p);
    p->rate = bytes_per_sec;
    p->quantum = quantum_bytes;
    return;
  }
  /* Account for the previous rate up to the transition. A changed rate
   * can advance or postpone a queued send even without another ACK. */
  tcp_pacing_update_credit(pcb, tcp_now_us());
  p->rate = bytes_per_sec;
  p->quantum = quantum_bytes;
  if (p->prev != NULL && p->pending) {
    pacing_defer(pcb, p->stamp, p->pending);
  }
}

#if LWIP_TCP_CC
/* On a millisecond clock a fractional packet per tick needs room for
 * one more full payload on some ticks. Keep the controller's burst cap
 * and let the existing byte credit determine when it can be spent. */
void
tcp_pacing_set_cc_rate(struct tcp_pcb *pcb, u64_t rate, u32_t quantum, u32_t max_quantum)
{
#ifndef LWIP_HOOK_TCP_NOW_US
  /* Match tcp_write's one-byte minimum when options consume the MSS. */
  u32_t payload = (u32_t)LWIP_MAX(tcp_mss(pcb), 1);
  u32_t bytes = (u32_t)((LWIP_MIN(rate, (u64_t)max_quantum * 1000U) + 999U) / 1000U);
  u32_t rounded = ((bytes + payload - 1U) / payload) * payload;
  quantum = LWIP_MAX(quantum, LWIP_MIN(rounded, max_quantum));
#else
  LWIP_UNUSED_ARG(max_quantum);
#endif
  tcp_pacing_set_rate(pcb, rate, quantum);
}
#endif

int
tcp_pacing_allow(struct tcp_pcb *pcb, u32_t bytes)
{
  struct tcp_pacing *p = &pcb->pacing;
  LWIP_ASSERT_OWNER(pcb);
  if (bytes && p->rate) {
    pacing_refill(p, tcp_now_us(), bytes);
    if (p->credit < PACING_COST(bytes) || pacing_burst_full(p, bytes)) {
      pacing_defer(pcb, p->stamp, bytes);
      return 0;
    }
    tcp_pacing_cancel(pcb);
    p->pending = 0;
  }
  return 1;
}

void
tcp_pacing_retry(struct tcp_pcb *pcb)
{
  /* ACK processing can take over a paced send before its deadline is
   * polled. A transient refusal then needs the same wakeup as a refusal
   * in the timer callback, even if the ACK drained the entire flight. */
  if (pcb->pacing.rate && pcb->pacing.prev == NULL) {
    pcb->pacing.pending = 0;
    pacing_schedule(pcb, tcp_now_us() + 1000U);
  }
}

void
tcp_pacing_sent(struct tcp_pcb *pcb, u32_t bytes)
{
  struct tcp_pacing *p = &pcb->pacing;
  LWIP_ASSERT_OWNER(pcb);
  if (bytes && p->rate) {
    u64_t cost = PACING_COST(bytes);
    p->credit = p->credit > cost ? p->credit - cost : 0;
    p->spent += bytes;
  }
}

u64_t
tcp_pacing_delay(u64_t now)
{
  const struct tcp_pcb *root = PACER.root;
  if (root == NULL) {
    return SYS_TIMEOUTS_SLEEPTIME_INFINITE_US;
  }
  if (root->pacing.due <= now) {
    return 0;
  }
  return pacing_round_delay(root->pacing.due - now);
}

u32_t
tcp_pacing_delay_ms(u64_t delay)
{
  if (delay == SYS_TIMEOUTS_SLEEPTIME_INFINITE_US) {
    return SYS_TIMEOUTS_SLEEPTIME_INFINITE;
  }
  /* Always round up a positive delay so millisecond loops can sleep. */
  delay = (delay + 999U) / 1000U;
  return (u32_t)LWIP_MIN(delay, LWIP_UINT32_MAX / 2);
}

u64_t
tcp_pacing_sleeptime_us(void)
{
  LWIP_ASSERT_CORE_LOCKED();
  return tcp_pacing_delay(tcp_now_us());
}

unsigned
tcp_pacing_run(u64_t now, unsigned budget)
{
  struct pacing_state *state = &PACER;
  unsigned count = 0;
  while (count < budget && state->root != NULL && state->root->pacing.due <= now) {
    struct tcp_pcb *pcb = state->root;
    tcp_pacing_cancel(pcb);
    ++count;
    tcp_output(pcb);
    LWIP_TCPIP_THREAD_ALIVE();
  }
  return count;
}

unsigned
tcp_pacing_poll(unsigned budget)
{
  unsigned count;
  LWIP_ASSERT_CORE_LOCKED();
#if LWIP_TCP_ACK_BATCH
  if (tcp_ack_batch_active()) {
    return 0;
  }
#endif
#if LWIP_MULTI_INSTANCE
  if (!lwip_instance_dispatch_begin()) {
    return 0;
  }
#endif
  count = tcp_pacing_run(tcp_now_us(), budget);
#if LWIP_MULTI_INSTANCE
  lwip_instance_dispatch_end();
#endif
  return count;
}

#endif /* LWIP_TCP && LWIP_TCP_PACING */
