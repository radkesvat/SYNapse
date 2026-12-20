/* Raw IPv4 peer shared by the receive ACK and sender recovery tests. */
#ifndef SYNAPSE_TEST_TCP_PACKET_H
#define SYNAPSE_TEST_TCP_PACKET_H

#include "test.h"
#include "lwip/inet_chksum.h"
#include "lwip/ip.h"
#include "lwip/tcp.h"
#include "lwip/prot/tcp.h"
#if LWIP_MULTI_INSTANCE
#include "lwip/instance.h"
#endif
#include <string.h>

static struct pbuf *
test_tcp_packet(const struct netif *netif, const ip4_addr_t *peer, u16_t local_port, u32_t seq, u32_t ack,
                u16_t window, u8_t flags, const u8_t *options, u8_t option_bytes, u16_t bytes)
{
  u16_t header = TCP_HLEN + option_bytes;
  struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)(IP_HLEN + header + bytes), PBUF_RAM);
  struct ip_hdr *ip;
  struct tcp_hdr *tcp;
  CHECK((p != NULL) && (p->len == p->tot_len));
  memset(p->payload, 0, p->len);
  ip = (struct ip_hdr *)p->payload;
  IPH_VHL_SET(ip, 4, IP_HLEN / 4);
  IPH_LEN_SET(ip, lwip_htons(p->len));
  IPH_TTL_SET(ip, 64);
  IPH_PROTO_SET(ip, IP_PROTO_TCP);
  ip4_addr_copy(ip->src, *peer);
  ip4_addr_copy(ip->dest, *netif_ip4_addr(netif));
  IPH_CHKSUM_SET(ip, inet_chksum(ip, IP_HLEN));
  CHECK(pbuf_remove_header(p, IP_HLEN) == 0);
  tcp = (struct tcp_hdr *)p->payload;
  tcp->src = PP_HTONS(80);
  tcp->dest = lwip_htons(local_port);
  tcp->seqno = lwip_htonl(seq);
  tcp->ackno = lwip_htonl(ack);
  tcp->wnd = lwip_htons(window);
  TCPH_HDRLEN_FLAGS_SET(tcp, header / 4, flags);
  if (option_bytes) {
    memcpy(tcp + 1, options, option_bytes);
  }
  tcp->chksum = inet_chksum_pseudo(p, IP_PROTO_TCP, p->len, peer, netif_ip4_addr(netif));
  CHECK(pbuf_add_header(p, IP_HLEN) == 0);
  return p;
}

static void
test_tcp_input(struct netif *netif, struct pbuf *p)
{
#if LWIP_MULTI_INSTANCE
  CHECK(lwip_instance_input(lwip_instance_current(), p, netif) == ERR_OK);
#else
  CHECK(netif->input(p, netif) == ERR_OK);
#endif
}

#endif
