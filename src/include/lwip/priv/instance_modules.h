/* Included for each use of the module list. Keep the conditions identical
 * to those around state definitions in the owning translation units. */
LWIP_MODULE(netif)
LWIP_MODULE(ip)
LWIP_MODULE(strings)
#if LWIP_TCP
LWIP_MODULE(tcp)
LWIP_MODULE(tcp_in)
#if LWIP_TCP_PACING
LWIP_MODULE(pacing)
#endif
#if LWIP_TCP_ACK_BATCH
LWIP_MODULE(ack)
#endif
#endif
#if LWIP_ALTCP
LWIP_MODULE(altcp)
#endif
#if LWIP_UDP
LWIP_MODULE(udp)
#endif
#if LWIP_RAW
LWIP_MODULE(raw)
#endif
#if LWIP_TIMERS
LWIP_MODULE(timeouts)
#endif
#if LWIP_STATS
LWIP_MODULE(stats)
#endif
#if !LWIP_INSTANCE_SHARED_MEMORY
LWIP_MODULE(memp)
#if !MEM_USE_POOLS
LWIP_MODULE(mem)
#endif
#endif
#if (LWIP_TCP && TCP_QUEUE_OOSEQ && PBUF_POOL_FREE_OOSEQ) ||                                                 \
    (!LWIP_INSTANCE_SHARED_MEMORY && LWIP_SUPPORT_CUSTOM_PBUF)
LWIP_MODULE(pbuf)
#endif
#if LWIP_IPV4
LWIP_MODULE(ip4)
#if IP_REASSEMBLY
LWIP_MODULE(ip4_frag)
#endif
#if LWIP_DHCP
LWIP_MODULE(dhcp)
#endif
#if LWIP_ARP
LWIP_MODULE(etharp)
#endif
#endif
#if LWIP_IPV6
LWIP_MODULE(nd6)
#if LWIP_IPV6_REASS || LWIP_IPV6_FRAG
LWIP_MODULE(ip6_frag)
#endif
#if LWIP_IPV6_DHCP6
LWIP_MODULE(dhcp6)
#endif
#endif
#if LWIP_DNS
LWIP_MODULE(dns)
#endif
#if PPP_SUPPORT
LWIP_MODULE(ppp)
LWIP_MODULE(magic)
#if PPPOE_SUPPORT
LWIP_MODULE(pppoe)
#endif
#endif
#if LWIP_INSTANCE_EXTRA_NETIFS
#if LWIP_NUM_NETIF_CLIENT_DATA
LWIP_MODULE(bridgeif)
#endif
#if LWIP_IPV6
LWIP_MODULE(lowpan6)
LWIP_MODULE(lowpan6_ble)
#if LWIP_UDP
LWIP_MODULE(zepif)
#endif
#endif
#endif
