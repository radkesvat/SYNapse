/* Minimal NO_SYS port for the Unix test executables. */
#include "test.h"
#include "lwip/init.h"
#include "lwip/sys.h"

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

unsigned int
lwip_port_rand(void)
{
  /* Deterministic port choices, independent of thread scheduling. */
  static _Thread_local unsigned int seed = 1;
  seed = 1664525U * seed + 1013904223U;
  return seed;
}

int
main(void)
{
  lwip_init();
  test_ack();
  return 0;
}
