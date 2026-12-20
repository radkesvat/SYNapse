/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef SYNAPSE_BBR_TEST_OPTS_H
#define SYNAPSE_BBR_TEST_OPTS_H

#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define LWIP_NETCONN 0
#define LWIP_SOCKET 0
#define LWIP_ARP 0
#define LWIP_ETHERNET 0
#define LWIP_UDP 0
#define MEM_LIBC_MALLOC 1
#define MEMP_MEM_MALLOC 1
#define MEM_ALIGNMENT 8

#define TCP_MSS 1460
#define LWIP_WND_SCALE 1
#define TCP_RCV_SCALE 3
#define TCP_WND (256 * 1024)
#define TCP_SND_BUF (256 * 1024)
#define TCP_SNDLOWAT 32768
#define LWIP_TCP_BBR 1
#define LWIP_TCP_BBR3 1

#include <stdint.h>
uint64_t monotonic_us(void);

#ifndef BBR_TEST_MINIMAL
#define LWIP_TCP_TIMESTAMPS 1
#define LWIP_TCP_SACK_IN 1
#define LWIP_TCP_SACK_OUT 1
#define LWIP_TCP_RACK 1
#define LWIP_HOOK_TCP_NOW_US() monotonic_us()
#endif

#endif
