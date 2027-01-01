/* Exercise real TCP input and output on a bound /32 interface. No host
   network, wall-clock timer or application-specific hooks are involved. */
#include "tcp_packet.h"
#include "lwip/memp.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/timeouts.h"

enum { link_mtu = 1420, link_mss = link_mtu - IP_HLEN - TCP_HLEN, local_port = 3210 };

struct endpoint {
  struct netif netif;
  struct tcp_pcb *pcb;
  ip_addr_t peer;
  u32_t next;
  u32_t received;
  unsigned sent;
  u32_t ack;
  u16_t window;
  u16_t payload;
  u8_t flags;
  int hold_credit;
  int refuse;
  int checking_flush;
  u32_t sack_left;
  u32_t sack_right;
};

static err_t
capture(struct netif *netif, struct pbuf *p, const ip4_addr_t *dst)
{
  struct endpoint *e = netif->state;
  struct tcp_hdr hdr;
  LWIP_UNUSED_ARG(dst);
#if LWIP_TCP_ACK_BATCH
  if (e->checking_flush) {
    CHECK(tcp_ack_batch_begin() == ERR_INPROGRESS);
    CHECK(tcp_ack_batch_end() == ERR_INPROGRESS);
#if LWIP_MULTI_INSTANCE
    CHECK(lwip_instance_poll(lwip_instance_current(), 1) == ERR_INPROGRESS);
#endif
  }
#endif
  CHECK(p->tot_len <= link_mtu);
  CHECK(pbuf_copy_partial(p, &hdr, TCP_HLEN, IP_HLEN) == TCP_HLEN);
  e->sent++;
  e->ack = lwip_ntohl(hdr.ackno);
  e->window = lwip_ntohs(hdr.wnd);
  e->payload = (u16_t)(p->tot_len - IP_HLEN - TCPH_HDRLEN_BYTES(&hdr));
  e->flags = TCPH_FLAGS(&hdr);
  e->sack_left = e->sack_right = 0;
  if ((e->flags == TCP_ACK) && (TCPH_HDRLEN_BYTES(&hdr) > TCP_HLEN)) {
    /* Only the gap test elicits an option on an ACK and it has one SACK. */
    u32_t opt[3];
    CHECK(TCPH_HDRLEN_BYTES(&hdr) == TCP_HLEN + sizeof(opt));
    CHECK(pbuf_copy_partial(p, opt, sizeof(opt), IP_HLEN + TCP_HLEN) == sizeof(opt));
    CHECK(lwip_ntohl(opt[0]) == 0x0101050aUL);
    e->sack_left = lwip_ntohl(opt[1]);
    e->sack_right = lwip_ntohl(opt[2]);
  }
  return e->refuse ? ERR_IF : ERR_OK;
}

static err_t
setup_netif(struct netif *netif)
{
  netif->name[0] = 'a';
  netif->name[1] = 'k';
  netif->mtu = link_mtu;
  netif->output = capture;
  return ERR_OK;
}

static err_t
receive(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
  struct endpoint *e = arg;
  CHECK((err == ERR_OK) && (pcb == e->pcb) && (p != NULL));
#if LWIP_TCP_ACK_BATCH
  if (tcp_ack_batch_active()) {
    CHECK(tcp_ack_batch_end() == ERR_INPROGRESS);
  }
#endif
  e->received += p->tot_len;
  if (!e->hold_credit) {
    tcp_recved(pcb, p->tot_len);
  }
  pbuf_free(p);
  return ERR_OK;
}

static void
inject(struct endpoint *e, u32_t seq, u32_t ack, u8_t flags, u16_t bytes)
{
  /* MSS 1460, window scaling, SACK permitted, end of options. */
  static const u8_t options[] = { 2, 4, 5, 180, 3, 3, 7, 1, 4, 2, 0, 0 };
  u8_t option_bytes = (flags & TCP_SYN) ? sizeof(options) : 0;
  struct pbuf *p = test_tcp_packet(&e->netif, ip_2_ip4(&e->peer), local_port, seq, ack, 65535, flags, options,
                                   option_bytes, bytes);
  test_tcp_input(&e->netif, p);
}

static void
data(struct endpoint *e, u16_t bytes)
{
  inject(e, e->next, e->pcb->lastack, TCP_ACK, bytes);
  e->next += bytes;
}

static void
receive_bytes(struct endpoint *e, u32_t bytes)
{
  while (bytes != 0) {
    u16_t amount = (u16_t)LWIP_MIN(bytes, link_mss);
    data(e, amount);
    bytes -= amount;
  }
}

static void
open_connection(struct endpoint *e)
{
  e->pcb = tcp_new();
  CHECK(e->pcb != NULL);
  tcp_bind_netif(e->pcb, &e->netif);
  CHECK(tcp_bind(e->pcb, IP_ADDR_ANY, local_port) == ERR_OK);
  tcp_arg(e->pcb, e);
  tcp_recv(e->pcb, receive);
  CHECK(tcp_connect(e->pcb, &e->peer, 80, NULL) == ERR_OK);
  CHECK(e->flags == TCP_SYN);
  e->next = 0xfffff000U;
  inject(e, e->next, e->pcb->snd_nxt, TCP_SYN | TCP_ACK, 0);
  e->next++;
  CHECK((e->pcb->state == ESTABLISHED) && (e->pcb->mss == link_mss));
  CHECK((e->flags == TCP_ACK) && (e->ack == e->next));
  e->sent = 0;
  e->received = 0;
}

static void
passive_mss(struct endpoint *e)
{
  struct tcp_pcb *listener = tcp_new();
  CHECK(listener != NULL);
  tcp_bind_netif(listener, &e->netif);
  CHECK(tcp_bind(listener, IP_ADDR_ANY, local_port) == ERR_OK);
  listener = tcp_listen(listener);
  CHECK(listener != NULL);
  inject(e, 100, 0, TCP_SYN, 0);
  CHECK((e->flags == (TCP_SYN | TCP_ACK)) && (tcp_active_pcbs != NULL));
  CHECK(tcp_active_pcbs->mss == link_mss);
  /* A repeated SYN offers more than the MTU allows. */
  inject(e, 100, 0, TCP_SYN, 0);
  CHECK((tcp_active_pcbs->state == SYN_RCVD) && (tcp_active_pcbs->mss == link_mss));
  tcp_abort(tcp_active_pcbs);
  CHECK(tcp_close(listener) == ERR_OK);
}

#if LWIP_TCP_SACK_OUT && !MEMP_MEM_MALLOC
static void
sack_retention(struct endpoint *e)
{
  void *entries[MEMP_NUM_TCP_SEG];
  unsigned count = 0;
  open_connection(e);
  while (count < MEMP_NUM_TCP_SEG) {
    entries[count] = memp_malloc(MEMP_TCP_SEG);
    if (entries[count] == NULL) {
      break;
    }
    count++;
  }
  CHECK(count != 0);
  inject(e, e->next + 32, e->pcb->lastack, TCP_ACK, 32);
  CHECK((e->sent == 1) && (e->ack == e->next) && (e->sack_right == 0) && (e->pcb->ooseq == NULL));
  memp_free(MEMP_TCP_SEG, entries[--count]);
  inject(e, e->next + 32, e->pcb->lastack, TCP_ACK, 32);
  CHECK((e->sent == 2) && (e->sack_left == e->next + 32) && (e->sack_right == e->next + 64));
  /* The retained segment consumes the only free slot. A refused prepend
     must leave the previously advertised range unchanged. */
  inject(e, e->next + 16, e->pcb->lastack, TCP_ACK, 16);
  CHECK((e->sent == 3) && (e->sack_left == e->next + 32) && (e->sack_right == e->next + 64));
  while (count != 0) {
    memp_free(MEMP_TCP_SEG, entries[--count]);
  }
#if LWIP_TCP_ACK_BATCH
  CHECK(tcp_ack_batch_begin() == ERR_OK);
  data(e, 16);
  CHECK((e->sent == 4) && (e->ack == e->next));
  data(e, 16);
  e->next += 32;
  CHECK((e->sent == 5) && (e->ack == e->next) && (e->received == 64));
  CHECK((tcp_ack_batch_end() == ERR_OK) && (e->sent == 5));
#endif
  tcp_abort(e->pcb);
}
#endif

#if LWIP_TCP_ACK_BATCH
static void
piggyback_and_retry(struct endpoint *e)
{
  u32_t advertised;
  open_connection(e);
  CHECK(tcp_ack_batch_begin() == ERR_OK);
  data(e, 256);
  CHECK(tcp_write(e->pcb, "a", 1, TCP_WRITE_FLAG_COPY) == ERR_OK);
  CHECK(tcp_output(e->pcb) == ERR_OK);
  CHECK((e->sent == 1) && (e->payload == 1) && (e->ack == e->next));
  CHECK((tcp_ack_batch_end() == ERR_OK) && (e->sent == 1));
  advertised = e->pcb->rcv_advertised_edge;

  /* Nagle holds the second short write. The ACK still has to leave even
     if the previous output and a fast-timer retry both failed. */
  CHECK(tcp_write(e->pcb, "b", 1, TCP_WRITE_FLAG_COPY) == ERR_OK);
  CHECK(tcp_ack_batch_begin() == ERR_OK);
  data(e, 256);
  CHECK(e->sent == 1);
  e->refuse = 1;
  CHECK(tcp_ack_batch_end() == ERR_OK);
  CHECK((e->sent == 2) && (e->payload == 0) && (e->ack == e->next));
  tcp_fasttmr();
  CHECK((e->sent == 3) && (e->pcb->flags & TF_ACK_DELAY));
  CHECK(e->pcb->rcv_advertised_edge == advertised);
  e->refuse = 0;
  tcp_fasttmr();
  CHECK((e->sent == 4) && (e->payload == 0) && (e->ack == e->next) && (e->pcb->unsent != NULL));
  tcp_fasttmr();
  CHECK(e->sent == 4);
  tcp_nagle_disable(e->pcb);
  CHECK(tcp_ack_batch_begin() == ERR_OK);
  data(e, 256);
  CHECK((e->sent == 5) && (e->payload == 1) && (e->ack == e->next) && (e->pcb->unsent == NULL));
  CHECK((tcp_ack_batch_end() == ERR_OK) && (e->sent == 5));
  tcp_abort(e->pcb);
}
#endif

static void
wide_credit(struct endpoint *e)
{
  unsigned i;
  open_connection(e);
  e->hold_credit = 1;
  for (i = 0; i < 64; ++i) {
    data(e, link_mss);
  }
  CHECK((e->sent == 32) && (e->received > 65535));
#if LWIP_TCP_ACK_BATCH
  CHECK(tcp_ack_batch_begin() == ERR_OK);
  tcp_recved(e->pcb, TCP_WND_UPDATE_THRESHOLD);
  tcp_recved32(e->pcb, e->received - TCP_WND_UPDATE_THRESHOLD);
  CHECK(e->sent == 32);
  CHECK(tcp_ack_batch_end() == ERR_OK);
#else
  tcp_recved32(e->pcb, e->received);
#endif
  CHECK((e->sent == 33) && (e->window == (TCP_WND >> TCP_RCV_SCALE)));
  tcp_abort(e->pcb);

#if LWIP_TCP_ACK_BATCH
  open_connection(e);
  CHECK(tcp_ack_batch_begin() == ERR_OK);
  receive_bytes(e, TCP_WND - 127);
  CHECK(tcp_ack_batch_end() == ERR_OK);
  CHECK((e->sent == 1) && (e->window == 0) && (e->received > 65535));
  CHECK(tcp_ack_batch_begin() == ERR_OK);
  tcp_recved32(e->pcb, e->received);
  /* At scale 7, 127 bytes still advertised zero. Reopen immediately. */
  CHECK((e->sent == 2) && (e->window == (TCP_WND >> TCP_RCV_SCALE)));
  CHECK((tcp_ack_batch_end() == ERR_OK) && (e->sent == 2));
  tcp_abort(e->pcb);
#endif
  e->hold_credit = 0;
}

static void
advance_tcp_timer(void)
{
  test_advance(TCP_TMR_INTERVAL);
#if !LWIP_TIMERS || LWIP_TIMERS_CUSTOM
  tcp_fasttmr();
#elif LWIP_MULTI_INSTANCE
  CHECK(lwip_instance_poll(lwip_instance_current(), 64) == ERR_OK);
#else
  sys_check_timeouts();
#endif
}

/* Reopening a closed window requests an immediate ACK even during a batch.
   The interface can refuse either a pure ACK or one carrying queued data. */
static void
retry_window_update(struct endpoint *e, int piggyback)
{
  unsigned before;
  open_connection(e);
  tcp_poll(e->pcb, NULL, 8); /* Keep slow polling from masking a missed fast timer. */
  e->hold_credit = 1;
  receive_bytes(e, TCP_WND);
  advance_tcp_timer();
  CHECK(e->window == 0 && e->ack == e->next);
  before = e->sent;
#if LWIP_TCP_ACK_BATCH
  CHECK(tcp_ack_batch_begin() == ERR_OK);
#endif
  if (piggyback) {
    CHECK(tcp_write(e->pcb, "z", 1, TCP_WRITE_FLAG_COPY) == ERR_OK);
  }
  e->refuse = 1;
  tcp_recved32(e->pcb, e->received);
  CHECK(e->sent == before + 1 && e->payload == piggyback);
#if LWIP_TCP_ACK_BATCH
  CHECK(tcp_ack_batch_end() == ERR_OK && e->sent == before + 1);
#endif
  advance_tcp_timer();
  CHECK(e->sent == before + 2 && e->payload == piggyback);
  e->refuse = 0;
  advance_tcp_timer();
  CHECK(e->sent == before + 3 && e->payload == piggyback);
  CHECK((e->flags & TCP_ACK) && e->ack == e->next && e->window == (TCP_WND >> TCP_RCV_SCALE));
  CHECK(!(e->pcb->flags & (TF_ACK_NOW | TF_ACK_DELAY)));
  advance_tcp_timer();
  CHECK(e->sent == before + 3);
  e->hold_credit = 0;
  tcp_abort(e->pcb);
}

void
test_ack(void)
{
  struct endpoint e = { 0 };
  ip4_addr_t ip, mask, gateway;
  unsigned i;
  IP_ADDR4(&e.peer, 203, 0, 113, 1);
  IP4_ADDR(&ip, 192, 0, 2, 1);
  IP4_ADDR(&mask, 255, 255, 255, 255);
  ip4_addr_set_zero(&gateway);
  CHECK(netif_add(&e.netif, &ip, &mask, &gateway, &e, setup_netif, ip_input) != NULL);
  netif_set_up(&e.netif);
  netif_set_link_up(&e.netif);

  passive_mss(&e);
  open_connection(&e);
  for (i = 0; i < 8; ++i) {
    data(&e, link_mss);
  }
  CHECK((e.sent == 4) && (e.ack == e.next));
#if LWIP_TCP_ACK_BATCH
  CHECK(tcp_ack_batch_end() == ERR_VAL);
  CHECK(tcp_ack_batch_begin() == ERR_OK);
  CHECK(tcp_ack_batch_begin() == ERR_INPROGRESS);
  for (i = 0; i < 8; ++i) {
    data(&e, link_mss);
  }
  CHECK((e.sent == 4) && (e.received == 16 * link_mss));
  e.checking_flush = 1;
  CHECK(tcp_ack_batch_end() == ERR_OK);
  e.checking_flush = 0;
  CHECK((e.sent == 5) && (e.ack == e.next) && (e.window == (TCP_WND >> TCP_RCV_SCALE)));
  tcp_fasttmr();
  CHECK(e.sent == 5);
  CHECK(tcp_ack_batch_begin() == ERR_OK);
  data(&e, 64);
#endif
  tcp_abort(e.pcb);
#if LWIP_TCP_ACK_BATCH
  /* The just-aborted PCB was queued. No late flush may use it. */
  i = e.sent;
  CHECK((tcp_ack_batch_end() == ERR_OK) && (e.sent == i));
  piggyback_and_retry(&e);
#endif
  wide_credit(&e);
  retry_window_update(&e, 0);
  retry_window_update(&e, 1);
#if LWIP_TCP_SACK_OUT && !MEMP_MEM_MALLOC
  sack_retention(&e);
#endif
  netif_remove(&e.netif);
}
