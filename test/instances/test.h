#ifndef SYNAPSE_TEST_INSTANCES_H
#define SYNAPSE_TEST_INSTANCES_H

#include <stdio.h>
#include <stdlib.h>

/* Keep both the operation and its check in optimized builds. */
#define CHECK(expr)                                                                                          \
  do {                                                                                                       \
    if (!(expr)) {                                                                                           \
      fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr);                                             \
      abort();                                                                                               \
    }                                                                                                        \
  } while (0)

void test_ack(void);
void test_sender(void);
void test_rack_timer(void);
void test_rack_isolation(void);
void test_optional(void);
void test_ppp(void);
void test_allocator(void);
struct lwip_instance;
void test_pools(struct lwip_instance *first);
void test_instance(void);
void test_parallel(void);
void test_advance(unsigned ms);
void test_advance_us(unsigned us);
void test_pacing(void);
void test_bbr(void);
void test_bbr3(void);
void test_rate(void);
void test_congestion(void);
void test_bbr_flow(void);

#endif
