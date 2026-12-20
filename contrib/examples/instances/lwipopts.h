#ifndef SYNAPSE_EXAMPLE_LWIPOPTS_H
#define SYNAPSE_EXAMPLE_LWIPOPTS_H

#define NO_SYS 1
#define LWIP_NETCONN 0
#define LWIP_SOCKET 0
#define LWIP_MULTI_INSTANCE 1
#define LWIP_TCP_ACK_BATCH 1

/* One event loop and two private heaps. Drivers run on the same thread. */
#define SYS_LIGHTWEIGHT_PROT 0
#define MEM_SIZE 32768
#define TCP_WND (8 * TCP_MSS)
#define TCP_SND_BUF (4 * TCP_MSS)
#define LWIP_ARP 0
#define LWIP_ETHERNET 0
#define LWIP_UDP 0

#endif
