/* SPDX-License-Identifier: BSD-3-Clause */
/* One NO_SYS TCP sender. File descriptor 0 is a bidirectional Unix
 * SOCK_SEQPACKET endpoint carrying one IPv4 packet per message. */
#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/sys.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include <inttypes.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CHECK(test)                                                                                          \
  do {                                                                                                       \
    if (!(test)) {                                                                                           \
      fprintf(stderr, "sender.c:%d: %s\n", __LINE__, #test);                                                 \
      exit(1);                                                                                               \
    }                                                                                                        \
  } while (0)

enum { mtu = 1500, block_size = 32768 };
static int connected, confirmed;

uint64_t
monotonic_us(void)
{
  struct timespec ts;
  CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
  return (uint64_t)ts.tv_sec * 1000000U + (uint64_t)ts.tv_nsec / 1000U;
}

u32_t
sys_now(void)
{
  return (u32_t)(monotonic_us() / 1000U);
}

unsigned int
lwip_port_rand(void)
{
  return (unsigned int)rand();
}

static err_t
output(struct netif *netif, struct pbuf *p, const ip4_addr_t *dest)
{
  unsigned char packet[mtu];
  LWIP_UNUSED_ARG(netif);
  LWIP_UNUSED_ARG(dest);
  CHECK(p->tot_len <= mtu && pbuf_copy_partial(p, packet, p->tot_len, 0) == p->tot_len);
  CHECK(write(STDIN_FILENO, packet, p->tot_len) == p->tot_len);
  return ERR_OK;
}

static err_t
setup(struct netif *netif)
{
  netif->name[0] = 'i';
  netif->name[1] = 'p';
  netif->mtu = mtu;
  netif->output = output;
  return ERR_OK;
}

static err_t
ready(void *arg, struct tcp_pcb *pcb, err_t err)
{
  LWIP_UNUSED_ARG(arg);
  LWIP_UNUSED_ARG(pcb);
  CHECK(err == ERR_OK);
  connected = 1;
  return ERR_OK;
}

static void
failed(void *arg, err_t err)
{
  LWIP_UNUSED_ARG(arg);
  fprintf(stderr, "TCP connection failed (%d)\n", err);
  exit(1);
}

static err_t
receipt(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
  LWIP_UNUSED_ARG(arg);
  CHECK(err == ERR_OK && p && p->tot_len == 1 && pbuf_get_at(p, 0) == '!');
  tcp_recved(pcb, 1);
  pbuf_free(p);
  confirmed = 1;
  return ERR_OK;
}

static void
wait_input(struct netif *netif)
{
  struct pollfd fd = { STDIN_FILENO, POLLIN, 0 };
  u64_t delay = sys_timeouts_sleeptime_us();
  struct timespec timeout = { 0, (long)LWIP_MIN(delay, 500000U) * 1000L };
  int n = ppoll(&fd, 1, &timeout, NULL);
  CHECK(n >= 0);
  if (n) {
    unsigned char packet[mtu];
    ssize_t len = read(fd.fd, packet, sizeof(packet));
    struct pbuf *p;
    CHECK(len > 0);
    p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_RAM);
    CHECK(p && pbuf_take(p, packet, (u16_t)len) == ERR_OK);
    CHECK(netif->input(p, netif) == ERR_OK);
  }
}

int
main(int argc, char **argv)
{
  static unsigned char block[block_size];
  struct netif netif;
  struct tcp_pcb *pcb;
  struct tcp_cc_info stats;
  ip4_addr_t local, mask;
  ip_addr_t peer;
  unsigned i, modes = 0, queued = 0, length;
  u8_t algorithm;

  CHECK(argc == 3 && (!strcmp(argv[1], "bbr") || !strcmp(argv[1], "bbr3")));
  algorithm = !strcmp(argv[1], "bbr") ? TCP_CC_BBR : TCP_CC_BBR3;
  length = (unsigned)strtoul(argv[2], NULL, 10);
  CHECK(length && length % block_size == 0);
  for (i = 0; i < block_size; ++i) {
    block[i] = (u8_t)((i * 2654435761U) >> 24);
  }

  lwip_init();
  IP4_ADDR(&local, 192, 0, 2, 2);
  IP4_ADDR(&mask, 255, 255, 255, 252);
  IP_ADDR4(&peer, 192, 0, 2, 1);
  CHECK(netif_add(&netif, &local, &mask, NULL, NULL, setup, ip_input));
  netif_set_up(&netif);
  netif_set_link_up(&netif);
  pcb = tcp_new();
  CHECK(pcb && tcp_set_congestion_control(pcb, algorithm) == ERR_OK);
  tcp_err(pcb, failed);
  tcp_recv(pcb, receipt);
  CHECK(tcp_connect(pcb, &peer, 9000, ready) == ERR_OK);

  while (!confirmed) {
    sys_check_timeouts();
    if (connected) {
      if (queued < length && tcp_sndbuf(pcb) >= block_size) {
        do {
          /* A repeated or skipped whole block must also fail verification. */
          unsigned index = queued / block_size;
          block[0] = (u8_t)(index >> 8);
          block[1] = (u8_t)index;
          CHECK(tcp_write(pcb, block, block_size, TCP_WRITE_FLAG_COPY) == ERR_OK);
          queued += block_size;
        } while (queued < length && tcp_sndbuf(pcb) >= block_size);
        CHECK(tcp_output(pcb) == ERR_OK);
      }
      CHECK(tcp_get_congestion_info(pcb, &stats) == ERR_OK);
      modes |= 1U << stats.mode;
    }
    wait_input(&netif);
  }
  CHECK(tcp_get_congestion_info(pcb, &stats) == ERR_OK);
  CHECK(stats.algorithm == algorithm && stats.delivered == length && !stats.in_flight);
  CHECK(stats.bandwidth && stats.pacing_rate && stats.min_rtt_us);
  printf("bw_Bps=%" PRIu64 " min_rtt_us=%u pacing_Bps=%" PRIu64 " cwnd_B=%u lost_B=%" PRIu64 " modes=%#x\n",
         stats.bandwidth, stats.min_rtt_us, stats.pacing_rate, stats.cwnd, stats.lost, modes);
  CHECK(tcp_close(pcb) == ERR_OK);
  return 0;
}
