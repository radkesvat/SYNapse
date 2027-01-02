/**
 * @file
 * Internal state for optional raw stack instances.
 */
#ifndef LWIP_HDR_PRIV_INSTANCE_H
#define LWIP_HDR_PRIV_INSTANCE_H

#include "lwip/instance.h"
#if LWIP_MULTI_INSTANCE
#include "lwip/ip_addr.h"
#include "lwip/pbuf.h"
#include "netif/ppp/ppp_opts.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Keep types private to their modules. The immutable descriptors let
 * instance_create lay them out together in one caller-owned region. */
struct lwip_instance_module {
  size_t size;
  void (*init)(void *);
};
enum lwip_module_id {
#define LWIP_MODULE(name) LWIP_MODULE_##name,
#include "lwip/priv/instance_modules.h"
#undef LWIP_MODULE
  LWIP_MODULE_COUNT
};

#define LWIP_MODULE(name) extern const struct lwip_instance_module lwip_module_##name;
#include "lwip/priv/instance_modules.h"
#undef LWIP_MODULE

#define LWIP_INSTANCE_MODULE_INIT(name, type, fn)                                                            \
  const struct lwip_instance_module lwip_module_##name = { sizeof(type), fn }
#define LWIP_INSTANCE_MODULE(name, type) LWIP_INSTANCE_MODULE_INIT(name, type, NULL)
#define LWIP_INSTANCE_STATE(name, type) (*(type *)lwip_instance_state(LWIP_MODULE_##name))
void *lwip_instance_state(enum lwip_module_id id);

/* Keep non-reentrant formatters independent across selected stacks. */
struct lwip_instance_strings {
#if LWIP_IPV4
  char v4[IP4ADDR_STRLEN_MAX];
#endif
#if LWIP_IPV6
  char v6[IP6ADDR_STRLEN_MAX];
#endif
#if PPP_SUPPORT && PPP_IPV6_SUPPORT
  char eui[20];
  char link_local[26];
#endif
#if PPP_SUPPORT && CCP_SUPPORT
  char method[64];
#endif
};
#define LWIP_INSTANCE_STRINGS LWIP_INSTANCE_STATE(strings, struct lwip_instance_strings)
struct lwip_instance_strings *lwip_instance_addr_buffers(void);

/* Raw calls which cannot return an error must still catch foreign
 * ownership in release builds. Never change selection implicitly. */
#define LWIP_ASSERT_OWNER(object)                                                                            \
  do {                                                                                                       \
    if (((object) != NULL) && ((object)->instance != lwip_instance_current())) {                             \
      LWIP_PLATFORM_ASSERT("object belongs to a different lwIP instance");                                   \
    }                                                                                                        \
  } while (0)

/* An interface can be in several different operations at once. For
 * example link-up may start DHCP and thus a new address change. */
#define LWIP_NETIF_ADDRESS 0x01
#define LWIP_NETIF_STATUS 0x02
#define LWIP_NETIF_LINK 0x04
#define LWIP_NETIF_INPUT 0x08
#define LWIP_NETIF_ADDED 0x10
#define LWIP_NETIF_CLEANUP 0x20

err_t lwip_netif_bind(const struct netif *netif, u8_t *index, u32_t *generation);
int lwip_netif_binding_valid(u8_t index, u32_t generation);

#define LWIP_PCB_BOUND(pcb) ((pcb)->netif_idx != NETIF_NO_INDEX)
#define LWIP_PCB_ON_NETIF(pcb, netif)                                                                        \
  (((pcb)->netif_idx == netif_get_index(netif)) && ((pcb)->netif_generation == (netif)->generation))
#define LWIP_PCB_BINDING_VALID(pcb) lwip_netif_binding_valid((pcb)->netif_idx, (pcb)->netif_generation)

void lwip_instance_start(void);
int lwip_instance_can_dispatch(void);
int lwip_instance_dispatch_begin(void);
void lwip_instance_dispatch_end(void);
int lwip_instance_releasing(void);

#if LWIP_TIMERS
unsigned lwip_timeouts_poll(unsigned budget);
void lwip_timeouts_cleanup(void);
#endif
unsigned lwip_loopback_poll(unsigned budget);
void lwip_netif_cleanup(struct netif *netif);
#if LWIP_INSTANCE_EXTRA_NETIFS && LWIP_IPV6
void lwip_lowpan6_cleanup_netif(const struct netif *netif);
#endif
#if LWIP_IPV4 && IP_REASSEMBLY
void lwip_ip4_reass_cleanup(void);
#endif
#if LWIP_IPV6 && LWIP_IPV6_REASS
void lwip_ip6_reass_cleanup(void);
#endif
#if LWIP_RAW
void lwip_raw_cleanup(void);
#endif

#ifdef __cplusplus
}
#endif
#else
#define LWIP_ASSERT_OWNER(object)
#endif /* LWIP_MULTI_INSTANCE */
#endif /* LWIP_HDR_PRIV_INSTANCE_H */
