/* Validate queue mutations independently of the end-to-end wire tests. */
#include "test.h"
#include "lwip/priv/tcp_rack_timer.h"

#if TCP_RACK_PRECISE_TIMERS
#include "rack_flight.h"

enum { connections = 63 };

/* Check against a linear minimum, including duplicate keys and deadlines
 * on opposite sides of the wrap. A detached PCB has no links left. */
static void
check_queue(struct rack_flight *flights, u32_t ordinary)
{
  unsigned i, roots = 0;
  u32_t expected = ordinary;
  for (i = 0; i < connections; ++i) {
    const struct tcp_pcb *pcb = &flights[i].pcb;
    const struct tcp_pcb *parent = pcb->rack_timer_parent;
    if (!flights[i].delay) {
      CHECK(!parent && !pcb->rack_timer_child[0] && !pcb->rack_timer_child[1]);
    } else {
      expected = LWIP_MIN(expected, flights[i].delay);
      if (parent) {
        CHECK(parent->rack_timer_child[0] == pcb || parent->rack_timer_child[1] == pcb);
        CHECK(((const struct rack_flight *)parent)->delay <= flights[i].delay);
      } else {
        ++roots;
      }
    }
  }
  CHECK(roots == (expected != ordinary));
  CHECK(sys_timeouts_sleeptime() == expected);
  CHECK(sys_check_timeouts() == expected);
}

static void
notice(void *arg)
{
  unsigned *count = (unsigned *)arg;
  ++*count;
}

void
test_rack_timer(void)
{
  struct rack_flight *f = calloc(connections, sizeof(*f));
  unsigned i, fired = 0;
  u32_t start = sys_now(), ordinary;
#if LWIP_MULTI_INSTANCE
  unsigned reserved = 0;
#endif
  CHECK(f != NULL);
  test_advance(0xfffffff0U - start);
  ordinary = sys_timeouts_sleeptime();
  CHECK(ordinary > 80);
  for (i = 0; i < connections; ++i) {
    rack_arm(&f[i], 80 - i);
    check_queue(f, ordinary);
  }
  for (i = 0; i < 10 * connections; ++i) {
    rack_arm(&f[(i * 17) % connections], i % 4 ? 1 + (i * 13) % 80 : 0);
    check_queue(f, ordinary);
  }
  for (i = 0; i < connections; ++i) {
    rack_arm(&f[i], 0);
    check_queue(f, ordinary);
  }

  /* The final cumulative ACK and a closed window both disarm a probe. */
  rack_arm(&f[0], 20);
  f[0].pcb.unacked = NULL;
  f[0].pcb.lastack = f[0].pcb.snd_nxt;
  tcp_rack_timer_update(&f[0].pcb);
  CHECK(sys_timeouts_sleeptime() == ordinary);
  rack_arm(&f[0], 20);
  f[0].pcb.snd_wnd = 0;
  tcp_rack_timer_update(&f[0].pcb);
  CHECK(sys_timeouts_sleeptime() == ordinary);

  sys_timeout(16, notice, &fired);
#if LWIP_MULTI_INSTANCE
  /* The ordinary timer pool is full before any recovery timers are armed. */
  while (sys_timeout_try(500, notice, &fired) == ERR_OK) {
    CHECK(++reserved < MEMP_NUM_SYS_TIMEOUT);
  }
  CHECK(reserved && sys_timeout_try(1, notice, &fired) == ERR_MEM);
#endif
  rack_arm(&f[0], 14);
  rack_arm(&f[1], 20);
  rack_arm(&f[2], 20);
  CHECK(sys_timeouts_sleeptime() == 14);

  /* Rebase the earliest deadline and its neighbors across wrap, then
   * restore the original time domain for the ordinary cyclic timers. */
  test_advance(100);
  sys_restart_timeouts();
  CHECK(sys_timeouts_sleeptime() == 0);
  test_advance(0xfffffffeU - sys_now());
  sys_restart_timeouts();
  CHECK(sys_check_timeouts() == 2 && !fired);
  test_advance(2);
  CHECK(sys_check_timeouts() == 4 && fired == 1);
  test_advance(4);
#if LWIP_MULTI_INSTANCE
  CHECK(lwip_instance_poll(lwip_instance_current(), 1) == ERR_OK);
  CHECK(sys_timeouts_sleeptime() == 0);
  CHECK(lwip_instance_poll(lwip_instance_current(), 1) == ERR_OK);
  while (reserved) {
    sys_untimeout(notice, &fired);
    --reserved;
  }
#else
  sys_check_timeouts();
#endif
  CHECK(sys_timeouts_sleeptime() == (ordinary == SYS_TIMEOUTS_SLEEPTIME_INFINITE ? ordinary : ordinary - 20));
  CHECK(fired == 1);
  test_advance(start - sys_now());
  free(f);
}
#endif
