#ifndef SYNAPSE_TEST_LWIPOPTS_H
#define SYNAPSE_TEST_LWIPOPTS_H

#define NO_SYS 1
#define LWIP_NETCONN 0
#define LWIP_SOCKET 0
#define LWIP_IPV4 1
#define LWIP_IPV6 1
#define LWIP_RAW 1
#define LWIP_NETIF_LOOPBACK 1
#define MEMP_NUM_SYS_TIMEOUT 64
#define MEMP_NUM_UDP_PCB 24

#define TCP_MSS 1460
#if defined(TEST_TCP_RECOVERY) || defined(TEST_TCP_CC)
/* Keep a twelve-segment flight plus new data pending during recovery. */
#define TCP_SND_BUF (16 * TCP_MSS)
#else
#define TCP_SND_BUF (4 * TCP_MSS)
#endif
#ifndef LWIP_WND_SCALE
#define LWIP_WND_SCALE 1
#endif
#if LWIP_WND_SCALE
#define TCP_WND 262144
#define TCP_RCV_SCALE 7
#else
#define TCP_WND 65535
#endif
#ifndef LWIP_TCP_SACK_OUT
#define LWIP_TCP_SACK_OUT 1
#endif
#define TCP_QUEUE_OOSEQ LWIP_TCP_SACK_OUT
#define MEMP_NUM_TCP_SEG 64
#define PBUF_POOL_SIZE 192
#define MEM_ALIGNMENT 8
#define MEM_SIZE 65536

/* Shared instances use libc unless the test supplies malloc pools.
   The port's sys_arch_protect() lock protects all shared fixed pools. */
#if !defined(MEM_USE_POOLS) || !MEM_USE_POOLS
#define MEM_LIBC_MALLOC LWIP_INSTANCE_SHARED_MEMORY
#endif
#define SYS_LIGHTWEIGHT_PROT LWIP_INSTANCE_SHARED_MEMORY
#define MEM_STATS 1

#ifdef TEST_CLOCK_US
#include <stdint.h>
uint64_t test_now_us(void);
#define LWIP_HOOK_TCP_NOW_US() test_now_us()
#endif

#ifdef TEST_CUSTOM_SLOT
struct lwip_instance;
extern struct lwip_instance *worker_slots[2];
extern unsigned current_worker;
#define LWIP_INSTANCE_SLOT() worker_slots[current_worker]
#endif

#if LWIP_MULTI_INSTANCE
#define LWIP_NETIF_REMOVE_CALLBACK 1
#define LWIP_NETIF_STATUS_CALLBACK 1
#define LWIP_NETIF_EXT_STATUS_CALLBACK 1
#endif

#if defined(LWIP_INSTANCE_EXTRA_NETIFS) && LWIP_INSTANCE_EXTRA_NETIFS
#ifndef LWIP_NUM_NETIF_CLIENT_DATA
#define LWIP_NUM_NETIF_CLIENT_DATA 2
#endif
#define LWIP_IGMP 1
#define LWIP_DHCP 1
#define LWIP_AUTOIP 1
#define LWIP_DNS 1
#define DNS_LOCAL_HOSTLIST 1
#define DNS_LOCAL_HOSTLIST_IS_DYNAMIC 1
#define LWIP_IPV6_DHCP6 1
#endif

#endif
