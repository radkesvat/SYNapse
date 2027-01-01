/* Use the size classes from contrib/examples/example_app/lwippools.h. */
#include "test.h"
#include "lwip/def.h"
#include "lwip/instance.h"
#include "lwip/mem.h"
#include "lwip/stats.h"
#include "lwip/sys.h"

static void
check_totals(size_t used, size_t peak)
{
  struct stats_mem mem;
  SYS_ARCH_GET(lwip_instance_shared_stats()->mem, mem);
  CHECK(mem.used == used && mem.max == peak);
}

void
test_pools(lwip_instance_t *first)
{
  static const mem_size_t sizes[] = { 1536, 1024, 512, 512, 256, 256 };
  void *storage = malloc(lwip_instance_size());
  lwip_instance_t *stacks[2] = { first, lwip_instance_create(storage, lwip_instance_size(), NULL) };
  void *held[2][8 * LWIP_ARRAYSIZE(sizes)];
  unsigned s, i;
  CHECK(stacks[1] != NULL);

  /* Eight rounds of 4 KiB per instance. Every individual request fits in 16 bits. */
  for (s = 0; s < 2; ++s) {
    CHECK(lwip_instance_enter(stacks[s]) == ERR_OK);
    for (i = 0; i < LWIP_ARRAYSIZE(held[s]); ++i) {
      held[s][i] = mem_malloc(sizes[i % LWIP_ARRAYSIZE(sizes)]);
      CHECK(held[s][i] != NULL);
    }
    check_totals(32768U * (s + 1), 32768U * (s + 1));
    if (s == 1) {
      void *extra = mem_calloc(1, 256);
      CHECK(extra != NULL);
      check_totals(65792, 65792);
      mem_free(extra);
      check_totals(65536, 65792);
    }
    lwip_instance_leave(stacks[s]);
  }
  for (s = 0; s < 2; ++s) {
    CHECK(lwip_instance_enter(stacks[s]) == ERR_OK);
    for (i = 0; i < LWIP_ARRAYSIZE(held[s]); ++i) {
      mem_free(held[s][i]);
    }
    check_totals(32768U * (1 - s), 65792);
    lwip_instance_leave(stacks[s]);
  }
  CHECK(lwip_instance_destroy(stacks[1]) == ERR_OK);
  free(storage);
}
