/**
 * @file
 * Owner-driven raw stacks. All protocol storage belongs to an instance,
 * even when a port multiplexes several stacks on one thread. Only the
 * selection and address formatting outside a scope use thread-local storage.
 */
#include "lwip/opt.h"

#if LWIP_MULTI_INSTANCE
#include "lwip/priv/instance.h"
#if LWIP_ALTCP
#include "lwip/priv/altcp_priv.h"
#endif
#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/tcp_pacing.h"
#include "lwip/netif.h"
#include "lwip/mem.h"
#include "lwip/memp.h"
#include "lwip/stats.h"
#include "lwip/udp.h"
#include "lwip/timeouts.h"
#include "lwip/sys.h"
#include "lwip/dns.h"
#if PPP_SUPPORT
#include "netif/ppp/ppp_impl.h"
#endif
#if LWIP_INSTANCE_EXTRA_NETIFS && LWIP_IPV6
#include "netif/lowpan6.h"
#endif
#include <string.h>

struct lwip_instance {
  lwip_instance_t **owner;
  void *user_data;
  unsigned depth;
  u8_t dispatching;
  u8_t quiesced;
  u8_t releasing;
  u8_t loopback_first;
  void *modules[LWIP_MODULE_COUNT];
};

#ifndef LWIP_INSTANCE_SLOT
static LWIP_INSTANCE_THREAD_LOCAL lwip_instance_t *selected;
#define LWIP_INSTANCE_SLOT() selected
#endif

LWIP_INSTANCE_MODULE(strings, struct lwip_instance_strings);

static const struct lwip_instance_module *const modules[] = {
#define LWIP_MODULE(name) &lwip_module_##name,
#include "lwip/priv/instance_modules.h"
#undef LWIP_MODULE
};

#if LWIP_INSTANCE_SHARED_MEMORY
/* Pool initialization and finalization are exclusive. The only shared
 * update during the lifetime of a stack is its registration count. */
static unsigned live_instances;
static u8_t shared_ready;

err_t
lwip_instance_shared_init(void)
{
  if (shared_ready || LWIP_INSTANCE_SLOT() != NULL) {
    return ERR_USE;
  }
  stats_init();
  mem_init();
  memp_init();
#if PPP_SUPPORT
  ppp_init();
#endif
  shared_ready = 1;
  return ERR_OK;
}

err_t
lwip_instance_shared_shutdown(void)
{
  if (!shared_ready || live_instances != 0 || LWIP_INSTANCE_SLOT() != NULL) {
    return ERR_USE;
  }
#if MEMP_STATS
  {
    unsigned i;
    for (i = 0; i < MEMP_MAX; ++i) {
      if (MEMP_STATS_GET(used, i) != 0) {
        return ERR_USE;
      }
    }
  }
#endif
#if MEM_STATS
  if (lwip_instance_shared_stats()->mem.used != 0) {
    return ERR_USE;
  }
#endif
  shared_ready = 0;
  return ERR_OK;
}
#endif

lwip_instance_t *
lwip_instance_current(void)
{
  return LWIP_INSTANCE_SLOT();
}

/* IP address conversion is also useful before creating any stack. A port
 * with a custom selection slot and no TLS can always use the _r APIs. */
struct lwip_instance_strings *
lwip_instance_addr_buffers(void)
{
  lwip_instance_t *instance = LWIP_INSTANCE_SLOT();
  if (instance != NULL) {
    return (struct lwip_instance_strings *)instance->modules[LWIP_MODULE_strings];
  }
#ifdef LWIP_INSTANCE_THREAD_LOCAL
  {
    static LWIP_INSTANCE_THREAD_LOCAL struct lwip_instance_strings outside;
    return &outside;
  }
#else
  return NULL;
#endif
}

void *
lwip_instance_user_data(const lwip_instance_t *instance)
{
  return instance != NULL ? instance->user_data : NULL;
}

void
lwip_instance_assert_current(void)
{
  if (LWIP_INSTANCE_SLOT() == NULL) {
    LWIP_PLATFORM_ASSERT("raw API requires a selected lwIP instance");
  }
}

void *
lwip_instance_state(enum lwip_module_id id)
{
  lwip_instance_t *instance = LWIP_INSTANCE_SLOT();
  if ((instance == NULL) || ((unsigned)id >= LWIP_MODULE_COUNT)) {
    LWIP_PLATFORM_ASSERT("lwIP module requires a selected instance and a valid module ID");
  }
  return instance->modules[id];
}

err_t
lwip_instance_enter(lwip_instance_t *instance)
{
  lwip_instance_t **slot = &LWIP_INSTANCE_SLOT();
  if (instance == NULL || instance->owner != slot) {
    return ERR_ARG;
  }
  if ((*slot != NULL && *slot != instance) || instance->depth == UINT_MAX) {
    return ERR_USE;
  }
  *slot = instance;
  ++instance->depth;
  return ERR_OK;
}

void
lwip_instance_leave(lwip_instance_t *instance)
{
  if (instance == NULL || LWIP_INSTANCE_SLOT() != instance || !instance->depth) {
    LWIP_PLATFORM_ASSERT("unbalanced lwIP instance scope");
    return;
  }
  if (--instance->depth == 0) {
    LWIP_INSTANCE_SLOT() = NULL;
  }
}

/* The allocation may start anywhere. Module addresses must meet native
 * alignment even when MEM_ALIGNMENT is only 1 (e.g. packed packet data). */
union instance_alignment {
  void *pointer;
  long double number;
#if LWIP_HAVE_INT64
  u64_t integer;
#endif
};
#define INSTANCE_ALIGN LWIP_MAX(sizeof(union instance_alignment), MEM_ALIGNMENT)

static size_t
aligned_size(size_t size)
{
  return ((size + INSTANCE_ALIGN - 1) / INSTANCE_ALIGN) * INSTANCE_ALIGN;
}

size_t
lwip_instance_size(void)
{
  unsigned i;
  size_t size = aligned_size(sizeof(lwip_instance_t)) + INSTANCE_ALIGN - 1;
  for (i = 0; i < LWIP_MODULE_COUNT; ++i) {
    size_t bytes = aligned_size(modules[i]->size);
    if (bytes < modules[i]->size || size > (size_t)-1 - bytes) {
      return 0;
    }
    size += bytes;
  }
  return size;
}

lwip_instance_t *
lwip_instance_create(void *storage, size_t size, void *user_data)
{
  size_t required = lwip_instance_size();
  size_t offset;
  lwip_instance_t *instance;
  unsigned i;
  if (!storage || !required || size < required || LWIP_INSTANCE_SLOT() != NULL) {
    return NULL;
  }
#if LWIP_INSTANCE_SHARED_MEMORY
  if (!shared_ready) {
    return NULL;
  }
#endif
  offset = (INSTANCE_ALIGN - ((mem_ptr_t)storage % INSTANCE_ALIGN)) % INSTANCE_ALIGN;
  instance = (lwip_instance_t *)(void *)((u8_t *)storage + offset);
  memset(instance, 0, required - (INSTANCE_ALIGN - 1));
  instance->owner = &LWIP_INSTANCE_SLOT();
  instance->user_data = user_data;
  offset = aligned_size(sizeof(*instance));
  for (i = 0; i < LWIP_MODULE_COUNT; ++i) {
    instance->modules[i] = (u8_t *)instance + offset;
    offset += aligned_size(modules[i]->size);
  }
  if (lwip_instance_enter(instance) != ERR_OK) {
    return NULL;
  }
  for (i = 0; i < LWIP_MODULE_COUNT; ++i) {
    if (modules[i]->init != NULL) {
      modules[i]->init(instance->modules[i]);
    }
  }
  lwip_instance_start();
  lwip_instance_leave(instance);
#if LWIP_INSTANCE_SHARED_MEMORY
  SYS_ARCH_LOCKED(++live_instances);
#endif
  return instance;
}

int
lwip_instance_releasing(void)
{
  return LWIP_INSTANCE_SLOT()->releasing;
}

int
lwip_instance_can_dispatch(void)
{
  lwip_instance_t *instance = LWIP_INSTANCE_SLOT();
  return instance != NULL && !instance->dispatching && !instance->quiesced;
}

int
lwip_instance_dispatch_begin(void)
{
  if (!lwip_instance_can_dispatch()) {
    return 0;
  }
  LWIP_INSTANCE_SLOT()->dispatching = 1;
  return 1;
}

void
lwip_instance_dispatch_end(void)
{
  LWIP_ASSERT("balanced dispatch", LWIP_INSTANCE_SLOT()->dispatching);
  LWIP_INSTANCE_SLOT()->dispatching = 0;
}

err_t
lwip_instance_input(lwip_instance_t *instance, struct pbuf *packet, struct netif *input)
{
  err_t err = lwip_instance_enter(instance);
  if (err != ERR_OK) {
    return err;
  }
  if (!packet || !input || input->instance != instance || !input->generation || input->removing ||
      !input->input) {
    err = ERR_ARG;
  }
#if !LWIP_INSTANCE_SHARED_MEMORY
  if (err == ERR_OK) {
    const struct pbuf *p;
    for (p = packet; p != NULL; p = p->next) {
      if (!lwip_instance_pbuf_owns(p)) {
        err = ERR_ARG;
        break;
      }
    }
  }
#endif
  if (err == ERR_OK) {
    if (!lwip_instance_dispatch_begin()) {
      err = ERR_INPROGRESS;
    } else {
      input->mutating |= LWIP_NETIF_INPUT;
      err = input->input(packet, input);
      input->mutating &= (u8_t)~LWIP_NETIF_INPUT;
      lwip_instance_dispatch_end();
    }
  }
  lwip_instance_leave(instance);
  return err;
}

err_t
lwip_instance_poll(lwip_instance_t *instance, unsigned budget)
{
  err_t err;
  if (!budget) {
    return ERR_ARG;
  }
  err = lwip_instance_enter(instance);
  if (err != ERR_OK) {
    return err;
  }
#if LWIP_TCP && LWIP_TCP_ACK_BATCH
  if (tcp_ack_batch_active()) {
    lwip_instance_leave(instance);
    return ERR_INPROGRESS;
  }
#endif
  if (!lwip_instance_dispatch_begin()) {
    lwip_instance_leave(instance);
    return ERR_INPROGRESS;
  }
  /* Both sources can reschedule themselves immediately. Alternate first
   * choice so that even a caller processing one item per turn progresses. */
#if ENABLE_LOOPBACK
  if (instance->loopback_first) {
    budget -= lwip_loopback_poll(budget);
  }
#endif
#if LWIP_TIMERS
  if (budget) {
    budget -= lwip_timeouts_poll(budget);
  }
#elif LWIP_TCP && LWIP_TCP_PACING
  budget -= tcp_pacing_run(tcp_now_us(), budget);
#endif
#if ENABLE_LOOPBACK
  if (budget && !instance->loopback_first) {
    lwip_loopback_poll(budget);
  }
  instance->loopback_first = !instance->loopback_first;
#endif
  lwip_instance_dispatch_end();
  lwip_instance_leave(instance);
  return ERR_OK;
}

static int
loopback_pending(void)
{
#if ENABLE_LOOPBACK
  struct netif *netif;
  NETIF_FOREACH(netif)
  {
    if (netif->loop_first != NULL) {
      return 1;
    }
  }
#endif
  return 0;
}

#if LWIP_TCP && LWIP_TCP_PACING
u64_t
lwip_instance_next_timeout_us(lwip_instance_t *instance)
{
  u64_t delay = SYS_TIMEOUTS_SLEEPTIME_INFINITE_US;
  if (lwip_instance_enter(instance) == ERR_OK) {
    if (!instance->quiesced) {
#if LWIP_TIMERS
      delay = loopback_pending() ? 0 : sys_timeouts_sleeptime_us();
#else
      delay = loopback_pending() ? 0 : tcp_pacing_sleeptime_us();
#endif
    }
    lwip_instance_leave(instance);
  }
  return delay;
}
#endif

u32_t
lwip_instance_next_timeout(lwip_instance_t *instance)
{
#if LWIP_TCP && LWIP_TCP_PACING
  return tcp_pacing_delay_ms(lwip_instance_next_timeout_us(instance));
#else
  u32_t delay = SYS_TIMEOUTS_SLEEPTIME_INFINITE;
  if (lwip_instance_enter(instance) == ERR_OK) {
    if (!instance->quiesced) {
      if (loopback_pending()) {
        delay = 0;
      }
#if LWIP_TIMERS
      else {
        delay = sys_timeouts_sleeptime();
      }
#endif
    }
    lwip_instance_leave(instance);
  }
  return delay;
#endif
}

err_t
lwip_instance_quiesce(lwip_instance_t *instance)
{
  err_t err = lwip_instance_enter(instance);
  if (err != ERR_OK) {
    return err;
  }
  if (instance->depth != 1 || instance->dispatching
#if LWIP_TCP && LWIP_TCP_ACK_BATCH
      || tcp_ack_batch_active()
#endif
  ) {
    err = ERR_INPROGRESS;
#if LWIP_ALTCP
  } else if (altcp_instance_busy()) {
    /* A raw listener close cannot release the layers that own it. */
    err = ERR_USE;
#endif
#if PPP_SUPPORT
  } else if (ppp_instance_busy()) {
    /* Closing a PPP link may still need input and timers. */
    err = ERR_USE;
#endif
  } else {
    instance->quiesced = 1;
  }
  lwip_instance_leave(instance);
  return err;
}

static void
release_protocols(void)
{
  struct netif *netif;
#if LWIP_IPV4 && IP_REASSEMBLY
  lwip_ip4_reass_cleanup();
#endif
#if LWIP_IPV6 && LWIP_IPV6_REASS
  lwip_ip6_reass_cleanup();
#endif
#if LWIP_INSTANCE_EXTRA_NETIFS && LWIP_IPV6
  lowpan6_cleanup();
#endif
#if LWIP_TCP
  while (tcp_active_pcbs || tcp_tw_pcbs || tcp_bound_pcbs) {
    struct tcp_pcb *pcb = tcp_active_pcbs ? tcp_active_pcbs : (tcp_tw_pcbs ? tcp_tw_pcbs : tcp_bound_pcbs);
    tcp_abandon(pcb, 0);
  }
  while (tcp_listen_pcbs.pcbs) {
    if (tcp_close(tcp_listen_pcbs.pcbs) != ERR_OK) {
      LWIP_PLATFORM_ASSERT("could not release TCP listener");
    }
  }
#endif
  /* DHCP clients hold a shared PCB within their instance. Release the
   * clients before reclaiming UDP and detaching their interfaces. */
  NETIF_FOREACH(netif)
  {
    lwip_netif_cleanup(netif);
  }
#if LWIP_DNS && DNS_LOCAL_HOSTLIST && DNS_LOCAL_HOSTLIST_IS_DYNAMIC
  dns_local_removehost(NULL, NULL);
#endif
#if LWIP_UDP
  while (udp_pcbs != NULL) {
    udp_remove(udp_pcbs);
  }
#endif
#if LWIP_RAW
  lwip_raw_cleanup();
#endif
  while (netif_list != NULL) {
    if (netif_remove_checked(netif_list) != ERR_OK) {
      LWIP_PLATFORM_ASSERT("could not detach instance interface");
    }
  }
#if LWIP_TIMERS
  lwip_timeouts_cleanup();
#endif
#if LWIP_TCP && LWIP_TCP_PACING
  LWIP_ASSERT("pacing deadline after TCP shutdown",
              tcp_pacing_sleeptime_us() == SYS_TIMEOUTS_SLEEPTIME_INFINITE_US);
#endif
}

err_t
lwip_instance_destroy(lwip_instance_t *instance)
{
  err_t err = lwip_instance_quiesce(instance);
  if (err != ERR_OK) {
    return err;
  }
  err = lwip_instance_enter(instance);
  if (err != ERR_OK) {
    return err;
  }
  if (!instance->releasing) {
    instance->releasing = 1;
    release_protocols();
  }
#if !LWIP_INSTANCE_SHARED_MEMORY
  if (lwip_instance_mem_busy()) {
    lwip_instance_leave(instance);
    return ERR_INPROGRESS;
  }
#endif
  lwip_instance_leave(instance);
  instance->owner = NULL;
#if LWIP_INSTANCE_SHARED_MEMORY
  SYS_ARCH_LOCKED(--live_instances);
#endif
  return ERR_OK;
}

#endif /* LWIP_MULTI_INSTANCE */
