/* A cooperative scheduler supplies a slot per task without compiler TLS. */
#include "test.h"
#include "lwip/instance.h"
#include "lwip/ip_addr.h"
#include "lwip/sys.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include <string.h>

lwip_instance_t *worker_slots[2];
unsigned current_worker;

u32_t
sys_now(void)
{
  return 0;
}

unsigned int
lwip_port_rand(void)
{
  return 42;
}

int
main(void)
{
  lwip_instance_t *stacks[2];
  void *storage[2];
  ip_addr_t address;
  char text[IPADDR_STRLEN_MAX];
  unsigned i;
  IP_ADDR4(&address, 192, 0, 2, 1);
  CHECK(ipaddr_ntoa(&address) == NULL);
  CHECK(ipaddr_ntoa_r(&address, text, sizeof(text)) == text);

  for (i = 0; i < 2; ++i) {
    current_worker = i;
    storage[i] = malloc(lwip_instance_size());
    stacks[i] = lwip_instance_create(storage[i], lwip_instance_size(), NULL);
    CHECK(stacks[i] && lwip_instance_enter(stacks[i]) == ERR_OK);
    CHECK(worker_slots[i] == stacks[i]);
    CHECK(strcmp(ipaddr_ntoa(&address), text) == 0);
    CHECK(tcp_ack_batch_begin() == ERR_OK);
    CHECK(tcp_ack_batch_end() == ERR_OK);
    lwip_instance_leave(stacks[i]);
    CHECK(worker_slots[i] == NULL);
  }
  for (i = 0; i < 2; ++i) {
    current_worker = i;
    CHECK(lwip_instance_enter(stacks[1 - i]) == ERR_ARG);
    CHECK(lwip_instance_destroy(stacks[1 - i]) == ERR_ARG);
    CHECK(lwip_instance_current() == NULL);
    CHECK(lwip_instance_poll(stacks[i], 1) == ERR_OK);
    CHECK(lwip_instance_next_timeout(stacks[i]) == SYS_TIMEOUTS_SLEEPTIME_INFINITE);
  }
  for (i = 0; i < 2; ++i) {
    current_worker = i;
    CHECK(lwip_instance_destroy(stacks[i]) == ERR_OK);
    free(storage[i]);
  }
  return 0;
}
