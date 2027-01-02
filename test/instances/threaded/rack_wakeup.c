/* A sender holding the core lock schedules an earlier TCP deadline while
 * the TCP/IP thread is waiting in the actual Unix mailbox. Linker wrappers
 * let this test control the clock and join the normally permanent thread. */
#include "../test.h"
#include "lwip/tcpip.h"
#include "lwip/priv/tcp_rack_timer.h"
#ifdef TEST_CONNECT_WAKEUP
#include "lwip/priv/tcp_priv.h"
#include "lwip/timeouts.h"
#elif LWIP_TCP_PACING
#include "lwip/tcp.h"
#else
#include "../rack_flight.h"
#endif
#include <pthread.h>
#include <semaphore.h>

static int finite_wait;
static u32_t now = 0xfffffffcU;
static int ticking;
static unsigned wakes;
static sem_t entered;
static pthread_t worker;
static lwip_thread_fn start;
static sys_mbox_t *mailbox;

#ifdef TEST_CONNECT_WAKEUP
#define FIRST_DELAY TCP_TMR_INTERVAL
static unsigned sent;

static err_t
output(struct netif *netif, struct pbuf *p, const ip4_addr_t *destination)
{
  LWIP_UNUSED_ARG(netif);
  LWIP_UNUSED_ARG(p);
  LWIP_UNUSED_ARG(destination);
  ++sent;
  return ERR_OK;
}

static err_t
init_netif(struct netif *netif)
{
  netif->name[0] = 't';
  netif->name[1] = 'c';
  netif->mtu = 1500;
  netif->output = output;
  return ERR_OK;
}
#else
#define FIRST_DELAY 10U
#endif

u32_t
__wrap_sys_now(void)
{
  return ticking ? now++ : now;
}

static void *
run(void *arg)
{
  start(arg);
  abort();
}

sys_thread_t
__wrap_sys_thread_new(const char *name, lwip_thread_fn fn, void *arg, int stacksize, int priority)
{
  LWIP_UNUSED_ARG(name);
  LWIP_UNUSED_ARG(stacksize);
  LWIP_UNUSED_ARG(priority);
  start = fn;
  CHECK(pthread_create(&worker, NULL, run, arg) == 0);
  return (sys_thread_t)(void *)&worker;
}

u32_t __real_sys_arch_mbox_fetch(sys_mbox_t *box, void **msg, u32_t timeout);

u32_t
__wrap_sys_arch_mbox_fetch(sys_mbox_t *box, void **msg, u32_t timeout)
{
  static unsigned waits;
  ++waits;
  if (waits == 1) {
    CHECK(timeout == (finite_wait ? 1000U : 0U));
    CHECK(sem_post(&entered) == 0);
    /* The wake must be a message. The CTest timeout bounds a missing wake. */
    CHECK(__real_sys_arch_mbox_fetch(box, msg, 0) != SYS_ARCH_TIMEOUT);
    return 0;
  }
  if (waits == 2) {
    CHECK(timeout == FIRST_DELAY);
    now += timeout;
    return SYS_ARCH_TIMEOUT;
  }
#ifdef TEST_CONNECT_WAKEUP
  /* The peer is silent. TCP maintenance must run and rearm. */
  CHECK(waits == 3 && timeout == TCP_TMR_INTERVAL);
#else
  /* Neither a blocked probe nor an expired pacing deadline should leave
   * work queued or cause a zero-timeout loop. */
  CHECK(waits == 3 && timeout == (finite_wait ? 990U : 0U));
#endif
  mailbox = box;
  pthread_exit(NULL);
}

static void
unexpected(void *arg)
{
  LWIP_UNUSED_ARG(arg);
  abort();
}

static void
record_wake(void)
{
  ++wakes;
}

static void
check_changed_deadline(u32_t delay)
{
  wakes = 0;
  sys_timeout(1000, unexpected, NULL);
  CHECK(tcp_sender_timer_wait(record_wake) == 1000);
  /* Reuse the same timer slot while the worker keeps its original wait.
   * The clock may advance between calculating the relative wait and
   * comparing the deadline with the one already in use. */
  sys_untimeout(unexpected, NULL);
  ticking = 1;
  sys_timeout(delay, unexpected, &wakes);
  ticking = 0;
  CHECK(wakes == (delay < 1000U));
  tcp_sender_timer_wait(NULL);
  sys_untimeout(unexpected, &wakes);
}

static void
ready(void *arg)
{
  LWIP_UNUSED_ARG(arg);
  if (finite_wait) {
    sys_timeout(1000, unexpected, NULL);
  }
}

int
main(int argc, char **argv)
{
#ifdef TEST_CONNECT_WAKEUP
  struct netif netif = { 0 };
  struct tcp_pcb *pcb;
  ip4_addr_t address, mask;
  ip_addr_t peer;
#elif LWIP_TCP_PACING
  struct tcp_pcb pcb = { 0 };
#else
  struct rack_flight f = { 0 };
#endif
  LWIP_UNUSED_ARG(argv);
  finite_wait = argc > 1;
  CHECK(sem_init(&entered, 0, 0) == 0);
  tcpip_init(ready, NULL);
  CHECK(sem_wait(&entered) == 0);
  LOCK_TCPIP_CORE();
#ifdef TEST_CONNECT_WAKEUP
  /* The first active PCB starts the ordinary TCP timer, before RACK or
   * pacing could schedule any sender-specific deadline. */
  IP4_ADDR(&address, 192, 0, 2, 1);
  IP4_ADDR(&mask, 255, 255, 255, 0);
  IP_ADDR4(&peer, 192, 0, 2, 2);
  CHECK(netif_add(&netif, &address, &mask, NULL, NULL, init_netif, tcpip_input));
  netif_set_up(&netif);
  netif_set_link_up(&netif);
  pcb = tcp_new();
  CHECK(pcb);
  CHECK(tcp_connect(pcb, &peer, 80, NULL) == ERR_OK);
  CHECK(sent == 1 && pcb->state == SYN_SENT && pcb->rtime == 0);
#elif LWIP_TCP_PACING
  /* A queued sender with no SACK negotiation and no unacked segments.
   * Change its rate while the initial mailbox wake is still pending. */
  pcb.state = ESTABLISHED;
  tcp_pacing_set_rate(&pcb, 2000, 100);
  CHECK(tcp_pacing_allow(&pcb, 100));
  tcp_pacing_sent(&pcb, 100);
  CHECK(!tcp_pacing_allow(&pcb, 100));
  CHECK(sys_timeouts_sleeptime() == 50);
  tcp_pacing_set_rate(&pcb, 10000, 100);
#else
  rack_arm(&f, 50);
  rack_arm(&f, 10);
#endif
  CHECK(sys_timeouts_sleeptime() == FIRST_DELAY);
  UNLOCK_TCPIP_CORE();

  CHECK(pthread_join(worker, NULL) == 0);
  LOCK_TCPIP_CORE();
  tcp_sender_timer_wait(NULL);
  CHECK(sys_arch_mbox_tryfetch(mailbox, NULL) == SYS_MBOX_EMPTY);
  if (finite_wait) {
    sys_untimeout(unexpected, NULL);
  }
#ifdef TEST_CONNECT_WAKEUP
  CHECK(pcb->rtime == 1 && sent == 1);
  tcp_abort(pcb);
  netif_remove(&netif);
  now += TCP_TMR_INTERVAL;
  sys_check_timeouts();
#endif
  CHECK(sys_timeouts_sleeptime() == SYS_TIMEOUTS_SLEEPTIME_INFINITE);
  check_changed_deadline(999);
  check_changed_deadline(1000);
  check_changed_deadline(1001);
  UNLOCK_TCPIP_CORE();
  sys_mbox_free(mailbox);
  sys_mbox_set_invalid(mailbox);
  sys_mutex_free(&lock_tcpip_core);
  sys_mutex_set_invalid(&lock_tcpip_core);
  CHECK(sem_destroy(&entered) == 0);
  return 0;
}
