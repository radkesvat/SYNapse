/* Minimal NO_SYS port for the Unix test executables. */
#include "test.h"
#include "lwip/init.h"
#include "lwip/instance.h"
#include "lwip/sys.h"
#if LWIP_INSTANCE_SHARED_MEMORY
#include "lwip/memp.h"
#include "lwip/stats.h"
#include <pthread.h>
#endif

#ifdef TEST_CLOCK_US
static _Thread_local u64_t clock_us;

u64_t
test_now_us(void)
{
  return clock_us;
}

void
test_advance_us(unsigned us)
{
  clock_us += us;
}

u32_t
sys_now(void)
{
  return (u32_t)(clock_us / 1000U);
}

void
test_advance(unsigned ms)
{
  clock_us += (u64_t)ms * 1000U;
}
#else
static _Thread_local u32_t now;

u32_t
sys_now(void)
{
  return now;
}

void
test_advance(unsigned ms)
{
  now += ms;
}
#endif

/* Deterministic port and probe choices, independent of thread scheduling. */
static _Thread_local unsigned int seed = 1;

unsigned int
lwip_port_rand(void)
{
  seed = 1664525U * seed + 1013904223U;
  return seed;
}

#if LWIP_INSTANCE_SHARED_MEMORY
static pthread_mutex_t pool_lock = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local sys_prot_t depth;

sys_prot_t
sys_arch_protect(void)
{
  if (!depth) {
    CHECK(pthread_mutex_lock(&pool_lock) == 0);
  }
  return depth++;
}

void
sys_arch_unprotect(sys_prot_t previous)
{
  CHECK(depth && previous == depth - 1);
  if (!--depth) {
    CHECK(pthread_mutex_unlock(&pool_lock) == 0);
  }
}
#endif

int
main(void)
{
#ifdef TEST_BBR_FLOW
  const char *run_seed = getenv("SYNAPSE_BBR_SEED");
  if (run_seed != NULL) {
    seed = (unsigned int)strtoul(run_seed, NULL, 10);
  }
#endif
#if LWIP_MULTI_INSTANCE
  void *storage;
  lwip_instance_t *instance;
#if LWIP_INSTANCE_SHARED_MEMORY
  unsigned i;
  CHECK(lwip_instance_shared_init() == ERR_OK);
#endif
  storage = malloc(lwip_instance_size());
  CHECK(storage != NULL);
  instance = lwip_instance_create(storage, lwip_instance_size(), NULL);
  CHECK(instance != NULL && lwip_instance_enter(instance) == ERR_OK);
#else
  lwip_init();
#endif
#ifdef TEST_TCP_CC
#if LWIP_TCP_PACING
  test_pacing();
#endif
#if LWIP_TCP_BBR
  test_bbr();
#endif
#if LWIP_TCP_BBR3
  test_bbr3();
#endif
#if LWIP_TCP_CC
  test_rate();
  test_congestion();
#endif
#elif defined(TEST_TCP_RECOVERY)
#if LWIP_TCP_RACK && LWIP_TIMERS && !LWIP_TIMERS_CUSTOM
  test_rack_timer();
#endif
  test_sender();
#else
  test_ack();
#if LWIP_MULTI_INSTANCE && !LWIP_INSTANCE_SHARED_MEMORY
  test_allocator();
#endif
#if LWIP_INSTANCE_EXTRA_NETIFS
  test_optional();
#endif
#endif
#if LWIP_MULTI_INSTANCE
  lwip_instance_leave(instance);
  CHECK(lwip_instance_destroy(instance) == ERR_OK);
  free(storage);
#ifdef TEST_BBR_FLOW
  test_bbr_flow();
#endif
#ifdef TEST_TCP_RECOVERY
#if LWIP_TCP_RACK && LWIP_TIMERS && !LWIP_TIMERS_CUSTOM
  test_rack_isolation();
#endif
#elif !defined(TEST_TCP_CC)
  test_instance();
  test_parallel();
#if PPP_SUPPORT
  test_ppp();
#endif
#endif
#if LWIP_INSTANCE_SHARED_MEMORY
  CHECK(lwip_stats.mem.used == 0);
  for (i = 0; i < MEMP_MAX; ++i) {
    CHECK(MEMP_STATS_GET(used, i) == 0);
  }
  CHECK(lwip_instance_shared_shutdown() == ERR_OK);
  CHECK(pthread_mutex_destroy(&pool_lock) == 0);
#endif
#endif
  return 0;
}
