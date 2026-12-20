/* A sender holding the core lock schedules an earlier RACK deadline while
 * the TCP/IP thread is waiting in the actual Unix mailbox. Linker wrappers
 * let this test control the clock and join the normally permanent thread. */
#include "../test.h"
#include "../rack_flight.h"
#include "lwip/tcpip.h"
#include <pthread.h>
#include <semaphore.h>

static int finite_wait;
static u32_t now = 0xfffffffcU;
static sem_t entered;
static pthread_t worker;
static lwip_thread_fn start;
static sys_mbox_t *mailbox;

u32_t
__wrap_sys_now(void)
{
  return now;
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
    CHECK(timeout == 10);
    now += timeout;
    return SYS_ARCH_TIMEOUT;
  }
  /* The driver still held the segment at expiry, so the thread can sleep
   * again without waiting for another probe or a zero-timeout loop. */
  CHECK(waits == 3 && timeout == (finite_wait ? 990U : 0U));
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
  struct rack_flight f = { 0 };
  LWIP_UNUSED_ARG(argv);
  finite_wait = argc > 1;
  CHECK(sem_init(&entered, 0, 0) == 0);
  tcpip_init(ready, NULL);
  CHECK(sem_wait(&entered) == 0);
  LOCK_TCPIP_CORE();
  rack_arm(&f, 50);
  rack_arm(&f, 10);
  CHECK(sys_timeouts_sleeptime() == 10);
  UNLOCK_TCPIP_CORE();

  CHECK(pthread_join(worker, NULL) == 0);
  LOCK_TCPIP_CORE();
  tcp_rack_timer_wait(NULL);
  CHECK(sys_arch_mbox_tryfetch(mailbox, NULL) == SYS_MBOX_EMPTY);
  if (finite_wait) {
    sys_untimeout(unexpected, NULL);
  }
  CHECK(sys_timeouts_sleeptime() == SYS_TIMEOUTS_SLEEPTIME_INFINITE);
  UNLOCK_TCPIP_CORE();
  sys_mbox_free(mailbox);
  sys_mbox_set_invalid(mailbox);
  sys_mutex_free(&lock_tcpip_core);
  sys_mutex_set_invalid(&lock_tcpip_core);
  CHECK(sem_destroy(&entered) == 0);
  return 0;
}
