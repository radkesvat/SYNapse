/* Exercise the ordinary allocator APIs inside a newly selected stack. */
#include "test.h"
#include "lwip/instance.h"
#include "lwip/memp.h"
#include "lwip/pbuf.h"
#include <string.h>

#if LWIP_SUPPORT_CUSTOM_PBUF
struct driver_buffer {
  struct pbuf_custom custom;
  unsigned released;
  u8_t data[LWIP_MEM_ALIGN_BUFFER(32)];
};

static void
release_driver_buffer(struct pbuf *p)
{
  struct driver_buffer *driver = (struct driver_buffer *)p;
#if LWIP_MULTI_INSTANCE && !LWIP_INSTANCE_SHARED_MEMORY
  CHECK(driver->custom.instance == lwip_instance_current());
#endif
  ++driver->released;
}

static void
test_driver_buffer(void)
{
  struct driver_buffer driver;
  struct pbuf *p;
  memset(&driver, 0, sizeof(driver));
  driver.custom.custom_free_function = release_driver_buffer;
  p = pbuf_alloced_custom(PBUF_RAW, 32, PBUF_REF, &driver.custom, LWIP_MEM_ALIGN(driver.data), 32);
  CHECK(p != NULL);
  pbuf_ref(p);
  CHECK(pbuf_free(p) == 0 && driver.released == 0);
#if LWIP_MULTI_INSTANCE && !LWIP_INSTANCE_SHARED_MEMORY
  CHECK(lwip_instance_pbuf_busy());
#endif
  CHECK(pbuf_free(p) == 1 && driver.released == 1);
#if LWIP_MULTI_INSTANCE && !LWIP_INSTANCE_SHARED_MEMORY
  CHECK(!lwip_instance_pbuf_busy());
#endif
}
#endif

#if LWIP_TCP && !MEMP_MEM_MALLOC
static void
test_fixed_pool(void)
{
  void *segments[MEMP_NUM_TCP_SEG];
  unsigned i;
  for (i = 0; i < MEMP_NUM_TCP_SEG; i++) {
    segments[i] = memp_malloc(MEMP_TCP_SEG);
    CHECK(segments[i] != NULL);
    CHECK((mem_ptr_t)segments[i] % MEM_ALIGNMENT == 0);
    memset(segments[i], (int)(i & 255U), memp_pools[MEMP_TCP_SEG]->size);
  }
  CHECK(memp_malloc(MEMP_TCP_SEG) == NULL);
#if MEMP_STATS
  CHECK(MEMP_STATS_GET(used, MEMP_TCP_SEG) == MEMP_NUM_TCP_SEG);
#endif
  while (i != 0) {
    --i;
    CHECK(*(u8_t *)segments[i] == (u8_t)i);
    memp_free(MEMP_TCP_SEG, segments[i]);
  }
#if MEMP_STATS
  CHECK(MEMP_STATS_GET(used, MEMP_TCP_SEG) == 0);
#endif
}
#endif

void
test_allocator(void)
{
  struct pbuf *head, *tail;
  unsigned i;
  u8_t *block = (u8_t *)mem_calloc(11, 7);
  CHECK(block != NULL && ((mem_ptr_t)block % MEM_ALIGNMENT) == 0);
  for (i = 0; i < 77; i++) {
    CHECK(block[i] == 0);
  }
  memset(block, 0x5a, 77);
  CHECK(mem_trim(block, 32) == block);
  CHECK(block[31] == 0x5a);
  head = pbuf_alloc_reference(block, 32, PBUF_REF);
  CHECK(head != NULL && head->payload == block);
  CHECK(pbuf_free(head) == 1 && block[31] == 0x5a);
  mem_free(block);
#if LWIP_MULTI_INSTANCE && !LWIP_INSTANCE_SHARED_MEMORY
  CHECK(mem_calloc((mem_size_t)-1, 2) == NULL);
#if MEM_USE_POOLS || MEM_CUSTOM_ALLOCATOR
  CHECK(mem_malloc((mem_size_t)-1) == NULL);
#endif
#endif

  head = pbuf_alloc(PBUF_RAW, 32, PBUF_RAM);
  tail = pbuf_alloc(PBUF_RAW, 16, PBUF_POOL);
  CHECK(head != NULL && tail != NULL);
  pbuf_chain(head, tail);
  CHECK(head->tot_len == 48 && tail->ref == 2);
  CHECK(pbuf_free(head) == 1 && tail->ref == 1);
  CHECK(pbuf_free(tail) == 1);
#if LWIP_TCP && !MEMP_MEM_MALLOC
  test_fixed_pool();
#endif
#if LWIP_SUPPORT_CUSTOM_PBUF
  test_driver_buffer();
#endif
}
