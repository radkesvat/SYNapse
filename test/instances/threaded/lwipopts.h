/* The TCP/IP thread can sleep indefinitely until the first deadline. */
#ifndef SYNAPSE_TEST_THREADED_LWIPOPTS_H
#define SYNAPSE_TEST_THREADED_LWIPOPTS_H

#define NO_SYS 0
#define LWIP_SOCKET 0
#define LWIP_NETCONN 0
#define LWIP_TCPIP_CORE_LOCKING 1
#ifndef LWIP_TCP_RACK
#define LWIP_TCP_RACK 1
#endif
#define LWIP_TCP_SACK_IN LWIP_TCP_RACK
#define MEM_ALIGNMENT 8
#define LWIP_UDP 0
#define LWIP_ARP 0
#define LWIP_ETHERNET 0
#define IP_REASSEMBLY 0
#define IP_FRAG 0

#endif
