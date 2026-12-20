/* Exercise the TCP sender with real IPv4 handshakes, controlled loss and a
 * deterministic port clock. Every outgoing packet is observed before the
 * simulated peer decides which ranges to acknowledge. */
#include "tcp_packet.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/tcp_rack.h"
#include "lwip/sys.h"
#include "lwip/timeouts.h"
#include <stdbool.h>
#include <stdint.h>

enum { segments = 12, rtt_ms = 100, local_port = 1234 };

struct record {
  u32_t seq, ack, sent_at;
  u16_t len;
  u8_t flags;
  bool sack_permitted;
};

struct fixture {
  struct netif netif;
  ip_addr_t peer;
  struct tcp_pcb *pcb;
  u32_t origin, peer_next, peer_ts, seglen;
  u32_t refused_seq;
  u16_t peer_window;
  bool timestamps, sack_permitted, refuse_next_output, split_option;
  struct record sent[32];
  unsigned outputs;
};

static void
advance_to(u32_t target)
{
  test_advance(target - sys_now());
}

static err_t
output(struct netif *netif, struct pbuf *p, const ip4_addr_t *destination)
{
  struct fixture *f = netif->state;
  struct tcp_hdr header;
  u8_t options[40];
  u16_t len;
  LWIP_UNUSED_ARG(destination);
#if LWIP_MULTI_INSTANCE
  CHECK(netif->instance == lwip_instance_current());
#endif
  CHECK(p->tot_len <= netif->mtu);
  CHECK(pbuf_copy_partial(p, &header, TCP_HLEN, IP_HLEN) == TCP_HLEN);
  if (f->refuse_next_output) {
    f->refuse_next_output = false;
    f->refused_seq = lwip_ntohl(header.seqno);
    return ERR_MEM;
  }
  CHECK(f->outputs < LWIP_ARRAYSIZE(f->sent));
  struct record *r = &f->sent[f->outputs++];
  r->seq = lwip_ntohl(header.seqno);
  r->ack = lwip_ntohl(header.ackno);
  r->flags = TCPH_FLAGS(&header);
  r->sent_at = sys_now();
  r->sack_permitted = false;
  CHECK(TCPH_HDRLEN_BYTES(&header) >= TCP_HLEN);
  CHECK(IP_HLEN + TCPH_HDRLEN_BYTES(&header) <= p->tot_len);
  r->len = p->tot_len - IP_HLEN - TCPH_HDRLEN_BYTES(&header);
  len = TCPH_HDRLEN_BYTES(&header) - TCP_HLEN;
  CHECK(len <= sizeof(options));
  CHECK(pbuf_copy_partial(p, options, len, IP_HLEN + TCP_HLEN) == len);
  bool have_timestamp = false;
  for (unsigned i = 0; i < len && options[i] != 0;) {
    if (options[i] == 1) {
      ++i;
      continue;
    }
    CHECK(i + 1 < len && options[i + 1] >= 2 && i + options[i + 1] <= len);
    if (options[i] == 4) {
      CHECK(options[i + 1] == 2 && !r->sack_permitted);
      r->sack_permitted = true;
    }
    if (options[i] == 8) {
      u32_t tsval;
      CHECK(options[i + 1] == 10 && !have_timestamp);
      memcpy(&tsval, &options[i + 2], sizeof(tsval));
      CHECK(lwip_ntohl(tsval) == r->sent_at);
      have_timestamp = true;
    }
    i += options[i + 1];
  }
  if (r->len) {
    CHECK(have_timestamp == f->timestamps);
  }
  return ERR_OK;
}

static err_t
init_netif(struct netif *netif)
{
  netif->name[0] = 'r';
  netif->name[1] = 'k';
  netif->mtu = 1500;
  netif->output = output;
  return ERR_OK;
}

static err_t
accepted(void *arg, struct tcp_pcb *pcb, err_t err)
{
  struct fixture *f = arg;
  CHECK(err == ERR_OK && pcb && f->pcb == pcb);
  return ERR_OK;
}

static void
option_word(u8_t *dst, u32_t n)
{
  n = lwip_htonl(n);
  memcpy(dst, &n, sizeof(n));
}

/* The peer echoes timestamps only when negotiated. SACKs contain pairs
 * of absolute TCP sequence numbers. */
static void
inject(struct fixture *f, u8_t flags, u32_t ackno, u32_t echo, const u32_t *sack, unsigned count,
       u8_t bad_length, u16_t bytes)
{
  u8_t options[40] = { 0 };
  unsigned n = 0;
  if (f->timestamps) {
    options[n++] = 1;
    options[n++] = 1;
    options[n++] = 8;
    options[n++] = 10;
    option_word(options + n, ++f->peer_ts);
    option_word(options + n + 4, echo);
    n += 8;
  }
  if (flags & TCP_SYN) {
    CHECK(count == 0 && !bad_length);
    if (f->sack_permitted) {
      options[n++] = 1;
      options[n++] = 1;
      options[n++] = 4;
      options[n++] = 2;
    }
  } else if (count || bad_length) {
    CHECK(count <= (f->timestamps ? 3U : 4U));
    options[n++] = 1;
    options[n++] = 1;
    options[n++] = 5;
    options[n++] = bad_length ? bad_length : (u8_t)(2 + 8 * count);
    if (bad_length) {
      n += 8;
    } else {
      for (unsigned i = 0; i < 2 * count; ++i) {
        option_word(options + n, sack[i]);
        n += 4;
      }
    }
  }
  CHECK(!(n % 4) && n <= sizeof(options));
  struct pbuf *p = test_tcp_packet(&f->netif, ip_2_ip4(&f->peer), local_port, f->peer_next, ackno,
                                   f->peer_window, flags, options, (u8_t)n, bytes);
  if (f->split_option) {
    /* The first SACK edge straddles the two pbufs. */
    CHECK(count > 0 && !bytes && !bad_length);
    u16_t tail_len = 8U * count - 2U;
    struct pbuf *tail = pbuf_alloc(PBUF_RAW, tail_len, PBUF_RAM);
    CHECK(tail);
    CHECK(pbuf_copy_partial(p, tail->payload, tail_len, p->tot_len - tail_len) == tail_len);
    pbuf_realloc(p, p->tot_len - tail_len);
    pbuf_cat(p, tail);
    f->split_option = false;
  }
  test_tcp_input(&f->netif, p);
  f->peer_next += bytes + ((flags & TCP_SYN) != 0);
}

static void
ack(struct fixture *f, u32_t ackno, u32_t echo, const u32_t *sack, unsigned count)
{
  inject(f, TCP_ACK, ackno, echo, sack, count, 0, 0);
}

enum handshake { PASSIVE, ACTIVE, REJECTED_SYN_ACK, DUPLICATE_SYN };

/* Options on a rejected SYN-ACK or a repeated SYN must not enable an
 * unnegotiated SACK scoreboard, window scale or timestamp-based undo. */
static void
ignored_offer(struct fixture *f, bool active)
{
  static const u8_t options[] = { 1, 1, 4, 2, 3, 3, 5, 1, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0 };
  struct tcp_pcb *pcb = f->pcb;
  const u32_t seq = active ? f->peer_next : f->peer_next - 1U;
  const u32_t ackno = active ? pcb->snd_nxt + 1U : 0;
  const u8_t flags = active ? TCP_SYN | TCP_ACK : TCP_SYN;
  struct pbuf *p = test_tcp_packet(&f->netif, ip_2_ip4(&f->peer), local_port, seq, ackno, f->peer_window,
                                   flags, options, sizeof(options), 0);
  test_tcp_input(&f->netif, p);
  CHECK(pcb->state == (active ? SYN_SENT : SYN_RCVD) && !tcp_sack_active(pcb));
#if LWIP_WND_SCALE
  CHECK(!(pcb->flags & TF_WND_SCALE));
#endif
#if LWIP_TCP_TIMESTAMPS
  CHECK(!(pcb->flags & TF_TIMESTAMP));
#endif
}

static void
open_peer(struct fixture *f, enum handshake mode, bool sack, bool timestamps, u32_t path_rtt)
{
  ip4_addr_t address, mask;
  memset(f, 0, sizeof(*f));
  f->peer_window = UINT16_MAX;
  f->peer_next = 5000;
  f->timestamps = timestamps;
  f->sack_permitted = sack;
  IP_ADDR4(&f->peer, 10, 0, 0, 2);
  IP4_ADDR(&address, 10, 0, 0, 1);
  IP4_ADDR(&mask, 255, 255, 255, 0);
  CHECK(netif_add(&f->netif, &address, &mask, NULL, f, init_netif, ip_input) != NULL);
  netif_set_up(&f->netif);
  netif_set_link_up(&f->netif);
  struct tcp_pcb *pcb = tcp_new();
  CHECK(pcb);
  tcp_bind_netif(pcb, &f->netif);
  CHECK(tcp_bind(pcb, IP_ADDR_ANY, local_port) == ERR_OK);
  if (mode == ACTIVE || mode == REJECTED_SYN_ACK) {
    f->pcb = pcb;
    CHECK(tcp_connect(pcb, &f->peer, 80, NULL) == ERR_OK);
    CHECK(f->outputs == 1 && f->sent[0].flags == TCP_SYN && f->sent[0].sack_permitted);
    test_advance(path_rtt);
    if (mode == REJECTED_SYN_ACK) {
      ignored_offer(f, true);
    }
    inject(f, TCP_SYN | TCP_ACK, pcb->snd_nxt, f->sent[0].sent_at, NULL, 0, 0, 0);
  } else {
    struct tcp_pcb *listener = tcp_listen(pcb);
    CHECK(listener);
    tcp_arg(listener, f);
    tcp_accept(listener, accepted);
    inject(f, TCP_SYN, 0, 0, NULL, 0, 0, 0);
    CHECK(f->outputs == 1 && f->sent[0].flags == (TCP_SYN | TCP_ACK) && f->sent[0].sack_permitted == sack);
    f->pcb = tcp_active_pcbs;
    CHECK(f->pcb && f->pcb->state == SYN_RCVD);
    if (mode == DUPLICATE_SYN) {
      ignored_offer(f, false);
      CHECK(f->outputs == 2 && !f->sent[1].sack_permitted);
    }
    test_advance(path_rtt);
    ack(f, f->pcb->snd_nxt, f->sent[0].sent_at, NULL, 0);
    CHECK(tcp_close(listener) == ERR_OK);
  }
  CHECK(f->pcb->state == ESTABLISHED);
  CHECK(tcp_sack_active(f->pcb) == (int)sack);
  CHECK(((f->pcb->flags & TF_SACK) != 0) == sack);
  CHECK(tcp_rack_active(f->pcb) == (LWIP_TCP_RACK && sack));
#if LWIP_TCP_TIMESTAMPS
  CHECK(((f->pcb->flags & TF_TIMESTAMP) != 0) == timestamps);
#endif
  tcp_nagle_disable(f->pcb);
  f->outputs = 0;
  f->origin = sys_now();
}

static struct fixture *
start_with_options(bool sack, bool timestamps, u32_t path_rtt)
{
  static struct fixture f;
  open_peer(&f, PASSIVE, sack, timestamps, path_rtt);
  return &f;
}

static struct fixture *
start(bool sack)
{
  return start_with_options(sack, LWIP_TCP_TIMESTAMPS, rtt_ms);
}

static void
stop(struct fixture *f)
{
  tcp_abort(f->pcb);
  f->pcb = NULL;
  netif_remove(&f->netif);
}

/* Sends full segments at the current clock and verifies the newly recorded output. */
static u32_t
send_segments(struct fixture *f, unsigned count)
{
  static const u8_t data[segments * TCP_MSS];
  f->seglen = tcp_mss(f->pcb);
  const u32_t seq = f->pcb->snd_nxt;
  const unsigned first_output = f->outputs;
  CHECK(count <= segments);
  CHECK(tcp_write(f->pcb, data, (u16_t)(count * f->seglen), TCP_WRITE_FLAG_COPY) == ERR_OK);
  CHECK(tcp_output(f->pcb) == ERR_OK);
  CHECK(f->outputs == first_output + count);
  for (unsigned i = 0; i < count; ++i) {
    const struct record *sent = &f->sent[first_output + i];
    CHECK(sent->len == f->seglen && sent->seq == seq + i * f->seglen);
  }
  return seq;
}

static u32_t
send_burst(struct fixture *f)
{
  f->pcb->cwnd = (tcpwnd_size_t)(64U * f->pcb->mss);
  f->outputs = 0;
  const u32_t seq = send_segments(f, segments);
  f->outputs = 0;
  return seq;
}

static u32_t
seg_start(const struct fixture *f, u32_t base, unsigned index)
{
  return base + index * f->seglen;
}

static unsigned
data_retransmissions(const struct fixture *f, u32_t seq)
{
  unsigned n = 0;
  for (unsigned i = 0; i < f->outputs; ++i) {
    n += f->sent[i].len != 0 && f->sent[i].seq == seq;
  }
  return n;
}

#if LWIP_TCP_RACK
/* The first ACK establishes minimum and smoothed RTT. */
static void
first_sample(struct fixture *f, u32_t base, u32_t tsval)
{
  advance_to(f->origin + rtt_ms);
  ack(f, seg_start(f, base, 1), tsval, NULL, 0);
  CHECK(f->pcb->rack_min_rtt_ms == rtt_ms && f->pcb->rack_srtt_ms == rtt_ms);
}

static void
sack_range(struct fixture *f, u32_t base, unsigned hole, unsigned from, unsigned to, u32_t tsval)
{
  const u32_t block[2] = { seg_start(f, base, from), seg_start(f, base, to) };
  ack(f, seg_start(f, base, hole), tsval, block, 1);
}

static void
first_delayed_ack_does_not_learn_reordering(void)
{
  struct fixture *f = start(true);
  /* Model a data flight without a forward ACK marker, as after an active open. */
  f->pcb->rack_state &= (u16_t)~TCP_RACK_FACK_VALID;
  f->pcb->rack_fack = 0;
  f->pcb->lastack = f->pcb->snd_nxt = f->pcb->snd_lbb = f->pcb->snd_wl2 = 0x90000000U;
  const u32_t base = send_segments(f, 3);
  advance_to(f->origin + rtt_ms);
  ack(f, seg_start(f, base, 2), f->origin, NULL, 0);
  CHECK((f->pcb->rack_state & (TCP_RACK_FACK_VALID | TCP_RACK_REORDERED)) == TCP_RACK_FACK_VALID);
  CHECK(f->pcb->rack_fack == seg_start(f, base, 2));
  stop(f);
}

static void
older_send_can_update_delivery_rtt(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_segments(f, 3);
  advance_to(f->origin + 10);
  CHECK(send_segments(f, 1) == seg_start(f, base, 3));
  f->outputs = 0;

  /* Of these two SACK blocks, the first has the newer transmission. */
  const u32_t blocks[] = { seg_start(f, base, 3), seg_start(f, base, 4), seg_start(f, base, 1),
                           seg_start(f, base, 2) };
  advance_to(f->origin + 110);
  ack(f, base, 0, blocks, 2);
  CHECK(f->pcb->rack_rtt_ms == 100 && f->pcb->rack_xmit_ms == f->origin + 10);
  CHECK(f->outputs == 0);

  /* The older delivery raises RTT to 125 ms without changing the send-order marker.
       The first packet therefore has 125 + 25 ms to arrive. */
  advance_to(f->origin + 125);
  sack_range(f, base, 0, 1, 4, 0);
  CHECK(f->pcb->rack_rtt_ms == 125 && f->pcb->rack_xmit_ms == f->origin + 10);
  CHECK(f->pcb->rack_end_seq == seg_start(f, base, 4) && f->outputs == 0);
  advance_to(f->origin + 149);
  tcp_fasttmr();
  CHECK(f->outputs == 0);
  advance_to(f->origin + 150);
  tcp_fasttmr();
  CHECK(data_retransmissions(f, base) == 1);
  stop(f);
}

/* Reordering is learned, after which a later hole with three SACKed segments above it waits for
   the reordering window instead of being fast retransmitted. */
static void
reordering_is_not_loss(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_burst(f);
  const u32_t tsval = 0;
  first_sample(f, base, tsval);
  /* Segment 2 is SACKed before segment 1 arrives. The next ACK covers both. */
  advance_to(f->origin + rtt_ms + 1);
  sack_range(f, base, 1, 2, 3, tsval);
  advance_to(f->origin + rtt_ms + 3);
  ack(f, seg_start(f, base, 3), tsval, NULL, 0);
  CHECK((f->pcb->rack_state & TCP_RACK_REORDERED) != 0);
  CHECK(f->outputs == 0 || data_retransmissions(f, seg_start(f, base, 1)) == 0);
  const tcpwnd_size_t cwnd = f->pcb->cwnd;
  /* Segment 3 is late and 4..6 are SACKed. Classic lwIP retransmits on the third duplicate. */
  f->outputs = 0;
  for (unsigned top = 5; top <= 7; ++top) {
    advance_to(f->origin + rtt_ms + top);
    sack_range(f, base, 3, 4, top, tsval);
  }
  CHECK(f->pcb->rack_sacked_out == 3 && data_retransmissions(f, seg_start(f, base, 3)) == 0);
  CHECK((f->pcb->rack_state & TCP_RACK_RECOVERY) == 0 && f->pcb->cwnd >= cwnd);
  /* The late arrival inside the window costs no retransmission or reduction. */
  advance_to(f->origin + rtt_ms + 10);
  ack(f, seg_start(f, base, 7), tsval, NULL, 0);
  CHECK(data_retransmissions(f, seg_start(f, base, 3)) == 0 && f->pcb->rack_sacked_out == 0);
  stop(f);
}

/* Without reordering evidence and with three or more SACKed segments the reordering window is
   zero (RFC 8985 6.2): both holes are lost on the ACK that SACKs past them, and the episode
   keeps a single reduction through the partial ACK that repairs the first hole. */
static void
two_holes_one_reduction(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_burst(f);
  first_sample(f, base, 0);
  const tcpwnd_size_t before = f->pcb->cwnd;
  const u32_t blocks[4] = { seg_start(f, base, 2), seg_start(f, base, 5), seg_start(f, base, 6),
                            seg_start(f, base, 9) };
  advance_to(f->origin + rtt_ms + 2);
  f->outputs = 0;
  ack(f, seg_start(f, base, 1), 0, blocks, 2);
  CHECK(f->pcb->rack_sacked_out == 6);
  CHECK(data_retransmissions(f, seg_start(f, base, 1)) == 1 &&
        data_retransmissions(f, seg_start(f, base, 5)) == 1);
  CHECK(data_retransmissions(f, seg_start(f, base, 9)) == 0 && (f->pcb->rack_state & TCP_RACK_RECOVERY));
  CHECK((f->pcb->rack_state & TCP_RACK_UNDO_PENDING) == 0);
  const tcpwnd_size_t ssthresh = f->pcb->ssthresh;
  CHECK(ssthresh == LWIP_MAX(LWIP_MIN(before, f->pcb->snd_wnd) / 2, 2U * f->pcb->mss));
  const u32_t retransmitted_ts = f->sent[0].sent_at;
  advance_to(f->origin + 2 * rtt_ms + 3);
  ack(f, seg_start(f, base, 5), retransmitted_ts, blocks + 2, 1);
  CHECK(f->pcb->ssthresh == ssthresh && (f->pcb->rack_state & TCP_RACK_RECOVERY) != 0);
  advance_to(f->origin + 2 * rtt_ms + 4);
  ack(f, seg_start(f, base, segments), retransmitted_ts, NULL, 0);
  CHECK((f->pcb->rack_state & TCP_RACK_RECOVERY) == 0 && f->pcb->ssthresh == ssthresh);
  stop(f);
}

static void
recovery_spends_allowance_on_retransmissions(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_burst(f);
  first_sample(f, base, 0);
  f->pcb->cwnd = (tcpwnd_size_t)(segments * f->seglen);

  /* Three losses and three SACKed segments leave five in flight. Recovery halves the
       window to six segments, so only the earliest retry can go out on this ACK. */
  const u32_t first_retry_seq = seg_start(f, base, 1);
  f->refuse_next_output = true;
  advance_to(f->origin + rtt_ms + 1);
  sack_range(f, base, 1, 4, 7, 0);
  CHECK(!f->refuse_next_output && f->refused_seq == first_retry_seq && f->outputs == 0);
  CHECK(tcp_output(f->pcb) == ERR_OK);
  CHECK(f->outputs == 1 && data_retransmissions(f, first_retry_seq) == 1);
  CHECK(tcp_output(f->pcb) == ERR_OK && f->outputs == 1);

  /* Repeating the SACK and running a fast tick cannot replenish the spent credit. */
  const u32_t retransmitted_ts = f->sent[0].sent_at;
  sack_range(f, base, 1, 4, 7, retransmitted_ts);
  CHECK(f->outputs == 1);
  advance_to(retransmitted_ts + TCP_TMR_INTERVAL);
  tcp_fasttmr();
  CHECK(f->outputs == 1);

  /* The first retry's ACK also reveals older sends above its sequence, freeing
       flight space for four retries within the accumulated delivery credit. */
  f->outputs = 0;
  advance_to(retransmitted_ts + TCP_TMR_INTERVAL + rtt_ms);
  ack(f, seg_start(f, base, 2), retransmitted_ts, NULL, 0);
  const unsigned expected[] = { 2, 3, 7, 8 };
  CHECK(f->outputs == LWIP_ARRAYSIZE(expected));
  for (unsigned i = 0; i < LWIP_ARRAYSIZE(expected); ++i) {
    CHECK(f->sent[i].seq == seg_start(f, base, expected[i]) && f->sent[i].len == f->seglen);
  }
  CHECK(f->pcb->rack_prr_credit == f->pcb->mss - f->seglen);

  /* If ACKs stop, RTO requeues the first outstanding sequence ahead of later data. */
  f->outputs = 0;
  f->pcb->rto = 1;
  tcp_slowtmr();
  CHECK(f->pcb->nrtx == 1 && f->outputs == 1);
  CHECK(data_retransmissions(f, seg_start(f, base, 2)) == 1);
  stop(f);
}

static void
recovery_waits_for_peer_window(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_burst(f);
  first_sample(f, base, 0);

  /* Advance the cumulative ACK so lwIP accepts the window shrink. Six losses and
       three SACKed segments leave one segment in flight, with send credit available. */
  f->peer_window = 0;
  advance_to(f->origin + rtt_ms + 1);
  sack_range(f, base, 2, 8, 11, 0);
  CHECK(f->pcb->snd_wnd == 0 && f->outputs == 0);

  /* A fast tick after the tail probe deadline still cannot send ordinary data. */
  advance_to(f->origin + 3 * rtt_ms + 2);
  tcp_fasttmr();
  CHECK(f->outputs == 0);

  f->peer_window = UINT16_MAX;
  sack_range(f, base, 2, 8, 11, 0);
  CHECK(f->pcb->snd_wnd != 0 && data_retransmissions(f, seg_start(f, base, 2)) == 1);
  stop(f);
}

/* One SACKed segment keeps a reordering window of min_rtt / 4.
 * The timer marks the hole once that window has expired. */
static void
timer_marks_expired_hole(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_burst(f);
  first_sample(f, base, 0);
  /* Allow the first retry even with flight size above the recovery threshold. */
  f->pcb->cwnd = (tcpwnd_size_t)((segments - 1) * f->seglen);
  advance_to(f->origin + rtt_ms + 1);
  f->outputs = 0;
  sack_range(f, base, 1, 2, 3, 0);
  CHECK(f->outputs == 0 || data_retransmissions(f, seg_start(f, base, 1)) == 0);
  /* The retransmission becomes eligible after the 101 ms RTT plus a 25 ms reordering window. */
  advance_to(f->origin + rtt_ms + 1 + rtt_ms / 4 - 1);
  f->outputs = 0;
  tcp_fasttmr();
  CHECK(data_retransmissions(f, seg_start(f, base, 1)) == 0);
  advance_to(f->origin + rtt_ms + 1 + rtt_ms / 4);
  tcp_fasttmr();
  CHECK(data_retransmissions(f, seg_start(f, base, 1)) == 1 && (f->pcb->rack_state & TCP_RACK_RECOVERY));
  stop(f);
}

static const struct tcp_sack_blocks none = { 0 };

static void
loss_scan_uses_latest_send_time(void)
{
  const u32_t origin = sys_now();
  /* A retry ends at sequence zero. Its following segments are still outstanding. */
  const u32_t retry_start = UINT32_MAX - 99U;
  struct tcp_hdr retry_header = { .seqno = lwip_htonl(retry_start) };
  struct tcp_hdr next_header = { .seqno = lwip_htonl(0) };
  struct tcp_hdr older_header = { .seqno = lwip_htonl(100) };
  struct tcp_hdr fresh_header = { .seqno = lwip_htonl(200) };

  struct tcp_seg fresh = { .tcphdr = &fresh_header, .len = 100 };
  struct tcp_seg older = {
    .tcphdr = &older_header, .len = 100, .rack_xmit_ms = origin + 190, .rack_flags = TCP_SEG_SENT
  };
  struct tcp_seg next = { .next = &older,
                          .tcphdr = &next_header,
                          .len = 100,
                          .rack_xmit_ms = origin + 190,
                          .rack_flags = TCP_SEG_SENT };
  struct tcp_seg retry = { .next = &next,
                           .tcphdr = &retry_header,
                           .len = 100,
                           .rack_xmit_ms = origin + 190,
                           .rack_flags = TCP_SEG_SENT };
  struct tcp_pcb pcb = { .flags = TF_SACK,
                         .lastack = retry_start,
                         .snd_nxt = 200,
                         .cwnd = 400,
                         .mss = 100,
                         .snd_wnd = 400,
                         .unacked = &retry,
                         .rack_min_rtt_ms = 20,
                         .rack_srtt_ms = 25 };

#if LWIP_MULTI_INSTANCE
  pcb.instance = lwip_instance_current();
#endif
  tcp_rack_on_transmit(&pcb, &retry, origin + 200);
  tcp_rack_on_transmit(&pcb, &next, origin + 210);
  tcp_rack_on_transmit(&pcb, &fresh, origin + 211);
  older.next = &fresh;
  pcb.snd_nxt = 300;
  CHECK((pcb.rack_state & TCP_RACK_RETRANS_BOUND_VALID) != 0);
  CHECK(pcb.rack_retransmit_high_seq == 200);

  /* Removing the delivered retry must leave the scan able to reach the older
       transmission, even though the next queue entry was retransmitted later. */
  advance_to(origin + 225);
  tcp_rack_on_ack(&pcb, 0, &none);
  pcb.lastack = 0;
  pcb.unacked = &next;
  tcp_rack_after_ack(&pcb, 0, &none);
  CHECK((older.rack_flags & TCP_SEG_LOST) != 0 && pcb.rack_lost_bytes == older.len);
  CHECK(((next.rack_flags | fresh.rack_flags) & TCP_SEG_LOST) == 0);
  CHECK((pcb.rack_state & TCP_RACK_RECOVERY) != 0);

  advance_to(origin + 250);
  tcp_rack_on_ack(&pcb, 200, &none);
  pcb.lastack = 200;
  pcb.unacked = &fresh;
  tcp_rack_after_ack(&pcb, 0, &none);
  CHECK((pcb.rack_state & TCP_RACK_RETRANS_BOUND_VALID) == 0);
  CHECK(pcb.rack_lost_bytes == 0 && (fresh.rack_flags & TCP_SEG_LOST) == 0);
}

#if LWIP_TCP_TIMESTAMPS
static void
ack_of_retry_consumes_undo_decision(void)
{
  const u32_t origin = sys_now();
  const u32_t first = UINT32_MAX - 49U;
  struct tcp_hdr header = { .seqno = lwip_htonl(first) };
  struct tcp_seg retry = { .tcphdr = &header,
                           .len = 100,
                           .flags = TF_SEG_OPTS_TS,
                           .rack_xmit_ms = origin + 100,
                           .rack_flags = TCP_SEG_SENT };
  struct tcp_pcb pcb = { .flags = TF_SACK | TF_TIMESTAMP,
                         .lastack = first,
                         .snd_nxt = first + retry.len,
                         .unacked = &retry,
                         .rack_state = TCP_RACK_RECOVERY };

#if LWIP_MULTI_INSTANCE
  pcb.instance = lwip_instance_current();
#endif
  tcp_rack_on_transmit(&pcb, &retry, origin + 200);
  CHECK((pcb.rack_state & TCP_RACK_UNDO_PENDING) != 0 && pcb.rack_undo_end_seq == pcb.snd_nxt);
  pcb.rack_ts_ecr = origin + 200;
  pcb.rack_state |= TCP_RACK_ECR_VALID;
  advance_to(origin + 300);
  tcp_rack_on_ack(&pcb, first + retry.len / 2U, &none);
  CHECK((pcb.rack_state & TCP_RACK_UNDO_PENDING) != 0);
  pcb.lastack = first + retry.len / 2U;
  tcp_rack_on_ack(&pcb, pcb.snd_nxt, &none);
  CHECK((pcb.rack_state & TCP_RACK_UNDO_PENDING) == 0);
  CHECK((pcb.rack_state & (TCP_RACK_RECOVERY | TCP_RACK_STAMPED)) == (TCP_RACK_RECOVERY | TCP_RACK_STAMPED));
}

/* An older echo identifies delivery of the original segment. */
static void
spurious_recovery_is_undone(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_burst(f);
  first_sample(f, base, 0);
  advance_to(f->origin + rtt_ms + 1);
  sack_range(f, base, 1, 2, 3, 0);
  advance_to(f->origin + rtt_ms + 2);
  ack(f, seg_start(f, base, 3), f->origin, NULL, 0);
  CHECK((f->pcb->rack_state & TCP_RACK_REORDERED) != 0);

  const tcpwnd_size_t cwnd = f->pcb->cwnd;
  const tcpwnd_size_t ssthresh = f->pcb->ssthresh;
  const u32_t sack_time = f->origin + rtt_ms + 3;
  advance_to(sack_time);
  f->outputs = 0;
  sack_range(f, base, 3, 4, 7, 0);
  CHECK(f->outputs == 0);
  advance_to(sack_time + rtt_ms / 4);
  tcp_fasttmr();
  CHECK(data_retransmissions(f, seg_start(f, base, 3)) == 1 && (f->pcb->rack_state & TCP_RACK_RECOVERY));
  const u32_t retransmitted_ts = f->sent[0].sent_at;
  CHECK(retransmitted_ts == sack_time + rtt_ms / 4);
  CHECK((f->pcb->rack_state & TCP_RACK_UNDO_PENDING) != 0 && f->pcb->rack_retrans_stamp == retransmitted_ts);
  /* The late original fills the hole and the receiver echoes its older timestamp. */
  advance_to(retransmitted_ts + 1);
  ack(f, seg_start(f, base, 7), f->origin, NULL, 0);
  CHECK((f->pcb->rack_state & (TCP_RACK_RECOVERY | TCP_RACK_REORDERED)) == TCP_RACK_REORDERED);
  CHECK(f->pcb->cwnd >= cwnd && f->pcb->ssthresh == ssthresh);

  /* The first undo widens the original 25 ms window to 50 ms. */
  const u32_t later_sack = retransmitted_ts + 2;
  advance_to(later_sack);
  f->outputs = 0;
  sack_range(f, base, 7, 8, 11, 0);
  advance_to(later_sack + rtt_ms / 4);
  tcp_fasttmr();
  CHECK(f->outputs == 0);
  advance_to(later_sack + rtt_ms / 2);
  tcp_fasttmr();
  CHECK(data_retransmissions(f, seg_start(f, base, 7)) == 1);
  stop(f);
}

static void
timestamp_undo_widens_short_reordering_window(void)
{
  struct fixture *f = start_with_options(true, true, 2);
  const u32_t base = send_burst(f);
  advance_to(f->origin + 2);
  ack(f, seg_start(f, base, 1), f->origin, NULL, 0);
  CHECK(f->pcb->rack_min_rtt_ms == 2);

  sack_range(f, base, 1, 2, 3, 0);
  CHECK(data_retransmissions(f, seg_start(f, base, 1)) == 1);
  CHECK((f->pcb->rack_state & TCP_RACK_UNDO_PENDING) != 0);
  advance_to(f->origin + 3);
  ack(f, seg_start(f, base, 3), f->origin, NULL, 0);
  CHECK((f->pcb->rack_state & (TCP_RACK_RECOVERY | TCP_RACK_REORDERED)) == TCP_RACK_REORDERED);
  CHECK(f->pcb->rack_min_rtt_ms == 2 && f->pcb->rack_reo_steps == 2);

  /* A 4 ms delivery sample plus (2 ms * 2) / 4 gives a 5 ms loss deadline. */
  advance_to(f->origin + 4);
  f->outputs = 0;
  sack_range(f, base, 3, 4, 5, 0);
  CHECK(data_retransmissions(f, seg_start(f, base, 3)) == 0);
  advance_to(f->origin + 5);
  tcp_fasttmr();
  CHECK(data_retransmissions(f, seg_start(f, base, 3)) == 1);
  stop(f);
}

#endif /* LWIP_TCP_TIMESTAMPS */

/* A SACK for the segment at snd_una without a cumulative ACK means the receiver dropped data it
   reported: resend the head instead of waiting for the retransmission timeout. */
static void
reneging_resends_the_head(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_burst(f);
  first_sample(f, base, 0);
  advance_to(f->origin + rtt_ms + 1);
  f->outputs = 0;
  sack_range(f, base, 1, 1, 4, 0);
  CHECK(data_retransmissions(f, seg_start(f, base, 1)) == 1);
  CHECK(f->pcb->rack_sacked_out == 0 && f->pcb->rack_sacked_bytes == 0);
  stop(f);
}

/* After two smoothed RTTs without an ACK, probe the highest segment once. */
static void
tail_loss_probe(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_burst(f);
  first_sample(f, base, 0);
  /* The remaining flight uses the whole congestion window. */
  f->pcb->cwnd = (tcpwnd_size_t)((segments - 1) * f->seglen);
  advance_to(f->origin + rtt_ms + 2 * rtt_ms - 10);
  f->outputs = 0;
  tcp_fasttmr();
  CHECK(f->outputs == 0);
  advance_to(f->origin + rtt_ms + 2 * rtt_ms + 1);
  tcp_fasttmr();
  CHECK(data_retransmissions(f, seg_start(f, base, segments - 1)) == 1 && f->outputs == 1);
  CHECK(f->pcb->rack_probe_bytes == f->seglen);
  const u32_t probe_ts = f->sent[0].sent_at;
  advance_to(probe_ts + rtt_ms);
  ack(f, seg_start(f, base, 2), f->origin, NULL, 0);
  CHECK((f->pcb->rack_state & TCP_RACK_PROBED) != 0);
  advance_to(probe_ts + rtt_ms + 2 * f->pcb->rack_srtt_ms + 1);
  tcp_fasttmr();
  CHECK(f->outputs == 1);
  ack(f, seg_start(f, base, segments), probe_ts, NULL, 0);
  CHECK((f->pcb->rack_state & TCP_RACK_PROBED) == 0);
  CHECK(f->pcb->rack_probe_bytes == 0);
  stop(f);
}

static u32_t
probe_single_tail(struct fixture *f, u32_t base)
{
  first_sample(f, base, f->origin);
  f->outputs = 0;
  const u32_t probe_time = f->origin + 3 * rtt_ms;
  advance_to(probe_time);
  tcp_fasttmr();
  CHECK(f->outputs == 1 && f->sent[0].seq == seg_start(f, base, 1));
  CHECK(f->pcb->rack_probe_bytes == f->seglen);
  return probe_time;
}

enum probe_feedback {
  PROBE_NO_DUPLICATE,
  PROBE_ACK_PAST_END,
  PROBE_WINDOW_CHANGED,
  PROBE_DUPLICATE_ACK_AFTER_WINDOW_CHANGED,
  PROBE_DUPLICATE_ACK,
  PROBE_DUPLICATE_SACK
};

static void
tail_probe_congestion_response(enum probe_feedback feedback)
{
  struct fixture *f = start(true);
  const u32_t base = send_segments(f, 2);
  const u32_t probe_end = seg_start(f, base, 2);
  const u32_t probe_ts = probe_single_tail(f, base);

  const tcpwnd_size_t threshold = f->pcb->ssthresh;
  if (feedback != PROBE_ACK_PAST_END) {
    advance_to(probe_ts + rtt_ms);
    ack(f, probe_end, probe_ts, NULL, 0);
    CHECK(f->pcb->lastack == probe_end && f->pcb->rack_probe_bytes == 0);
    CHECK((f->pcb->rack_state & TCP_RACK_PROBE_UNRESOLVED) != 0 && f->pcb->ssthresh == threshold);
  }

  if (feedback == PROBE_WINDOW_CHANGED || feedback == PROBE_DUPLICATE_ACK_AFTER_WINDOW_CHANGED) {
    advance_to(probe_ts + rtt_ms + 1);
    f->peer_window = 32000;
    ack(f, probe_end, f->origin, NULL, 0);
    CHECK(f->pcb->snd_wnd == UINT16_MAX);
    CHECK((f->pcb->rack_state & TCP_RACK_PROBE_UNRESOLVED) != 0);
  }

  const bool duplicate_reported = feedback == PROBE_DUPLICATE_ACK || feedback == PROBE_DUPLICATE_SACK ||
                                  feedback == PROBE_DUPLICATE_ACK_AFTER_WINDOW_CHANGED;
  if (duplicate_reported) {
    const u32_t duplicate[] = { seg_start(f, base, 1), probe_end };
    const unsigned blocks = feedback == PROBE_DUPLICATE_SACK ? 1U : 0U;
    advance_to(probe_ts + rtt_ms + 2);
    ack(f, probe_end, f->origin, blocks != 0 ? duplicate : NULL, blocks);
    CHECK((f->pcb->rack_state & TCP_RACK_PROBE_UNRESOLVED) == 0);
  }

  const tcpwnd_size_t previous_cwnd = f->pcb->cwnd;
  const u32_t later_send = probe_ts + rtt_ms + 3;
  advance_to(later_send);
  CHECK(send_segments(f, 1) == probe_end);
  advance_to(later_send + rtt_ms);
  ack(f, seg_start(f, base, 3), later_send, NULL, 0);
  CHECK((f->pcb->rack_state & TCP_RACK_PROBE_UNRESOLVED) == 0);
  CHECK(f->pcb->rack_probe_bytes == 0);
  if (!duplicate_reported) {
    CHECK(f->pcb->ssthresh < threshold && f->pcb->cwnd < previous_cwnd);
  } else {
    CHECK(f->pcb->ssthresh == threshold && f->pcb->cwnd >= previous_cwnd);
  }
  const tcpwnd_size_t settled_threshold = f->pcb->ssthresh;
  advance_to(later_send + rtt_ms + 1);
  CHECK(send_segments(f, 1) == seg_start(f, base, 3));
  advance_to(later_send + 2 * rtt_ms + 1);
  ack(f, seg_start(f, base, 4), later_send + rtt_ms + 1, NULL, 0);
  CHECK(f->pcb->ssthresh == settled_threshold);
  stop(f);
}

static void
new_data_restarts_probe_deadline(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_segments(f, 2);
  first_sample(f, base, f->origin);
  const u32_t new_send_time = f->origin + 3 * rtt_ms - 1;
  advance_to(new_send_time);
  const u32_t tail = send_segments(f, 1);
  f->outputs = 0;

  /* The previous ACK's deadline just passed, but the tail was sent 2 ms ago. */
  advance_to(new_send_time + 2);
  tcp_fasttmr();
  CHECK(f->outputs == 0);
  advance_to(new_send_time + 2 * rtt_ms - 1);
  tcp_fasttmr();
  CHECK(f->outputs == 0);
  advance_to(new_send_time + 2 * rtt_ms);
  tcp_fasttmr();
  CHECK(f->outputs == 1 && data_retransmissions(f, tail) == 1);
  stop(f);
}

static void
probe_needs_fresh_rtt_sample(bool timestamps)
{
  struct fixture *f = start_with_options(true, timestamps, rtt_ms);
  const u32_t base = send_segments(f, 2);
  const u32_t probe_ts = probe_single_tail(f, base);
  const u32_t probe_end = seg_start(f, base, 2);
  /* An old echo rejects the sample. Without timestamps, elapsed time can
       provide RACK timing evidence while leaving the delivered copy unknown. */
  const u32_t delay = timestamps ? 1 : rtt_ms + 20;
  advance_to(probe_ts + delay);
  ack(f, probe_end, f->origin, NULL, 0);
  if (!timestamps) {
    CHECK(f->pcb->rack_rtt_ms == delay);
  }
  CHECK(f->pcb->rack_min_rtt_ms == rtt_ms && f->pcb->rack_srtt_ms == rtt_ms);
  CHECK((f->pcb->rack_state & TCP_RACK_PROBE_FRESH_RTT) == 0);
  /* Confirm both copies arrived so an unresolved probe cannot block the next test. */
  const u32_t duplicate[] = { seg_start(f, base, 1), probe_end };
  advance_to(probe_ts + delay + 1);
  ack(f, probe_end, f->origin, duplicate, 1);
  CHECK((f->pcb->rack_state & TCP_RACK_PROBE_UNRESOLVED) == 0);

  const u32_t send_time = probe_ts + delay + 2;
  advance_to(send_time);
  CHECK(send_segments(f, 1) == probe_end);
  f->outputs = 0;
  advance_to(send_time + 3 * rtt_ms);
  tcp_fasttmr();
  CHECK(f->outputs == 0);
  ack(f, seg_start(f, base, 3), send_time, NULL, 0);
  CHECK(f->pcb->rack_srtt_ms > rtt_ms);

  /* A new sample makes a subsequent probe eligible. */
  const u32_t new_send_time = send_time + 3 * rtt_ms + 1;
  advance_to(new_send_time);
  const u32_t tail = send_segments(f, 1);
  f->outputs = 0;
  advance_to(new_send_time + 2 * f->pcb->rack_srtt_ms);
  tcp_fasttmr();
  CHECK(f->outputs == 1 && data_retransmissions(f, tail) == 1);
  stop(f);
}

static void
single_segment_probe_falls_back_to_rto(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_burst(f);
  const u32_t tail_seq = seg_start(f, base, segments - 1);
  const u32_t ack_time = f->origin + rtt_ms;
  advance_to(ack_time);
  ack(f, tail_seq, f->origin, NULL, 0);
  CHECK(f->pcb->rack_srtt_ms == rtt_ms);
  CHECK(f->pcb->unacked != NULL && f->pcb->unacked->next == NULL);
  CHECK(f->pcb->unsent == NULL);

  /* Allow multiple fast ticks before the ordinary RTO expires. */
  const unsigned rto_ticks = 3;
  f->pcb->rto = (s16_t)rto_ticks;
  advance_to(ack_time + TCP_TMR_INTERVAL);
  tcp_tmr();
  CHECK(data_retransmissions(f, tail_seq) == 1 && f->pcb->nrtx == 0);

  advance_to(ack_time + 2 * TCP_TMR_INTERVAL);
  tcp_tmr();
  CHECK(data_retransmissions(f, tail_seq) == 1 && f->pcb->nrtx == 0);

  for (unsigned tick = 3; tick <= 2 * rto_ticks + 1 && f->pcb->nrtx == 0; ++tick) {
    advance_to(ack_time + tick * TCP_TMR_INTERVAL);
    tcp_tmr();
  }
  CHECK(f->pcb->nrtx == 1 && data_retransmissions(f, tail_seq) == 2);
  CHECK((f->pcb->rack_state & (TCP_RACK_PROBED | TCP_RACK_PROBE_UNRESOLVED)) == 0);
  stop(f);
}

static void
delivery_at_clock_boundary(void)
{
  const struct {
    u32_t sent_at, acked_at, expected_rtt;
  } timings[] = { { 0, 0, 1 }, { UINT32_MAX - 9U, 0, 10 } };
  for (unsigned i = 0; i < LWIP_ARRAYSIZE(timings); ++i) {
    struct fixture *f = start(true);
    advance_to(timings[i].sent_at);
    const u32_t base = send_segments(f, 1);
    CHECK(f->sent[0].sent_at == timings[i].sent_at);
    advance_to(timings[i].acked_at);
    ack(f, seg_start(f, base, 1), timings[i].sent_at, NULL, 0);
    CHECK(f->pcb->unacked == NULL && f->pcb->rack_min_rtt_ms == timings[i].expected_rtt);
    CHECK(f->pcb->rack_rtt_ms == timings[i].expected_rtt);
    stop(f);
  }
}

/* A partial ACK can advance snd_una into the first segment without
 * establishing a delivery timestamp. Zero cannot serve as that marker. */
static void
partial_first_ack_across_wrap(void)
{
  struct fixture peer;
  advance_to(0xfffffff0U - rtt_ms);
  open_peer(&peer, ACTIVE, true, false, rtt_ms);
  const u32_t base = send_segments(&peer, 1);
  test_advance(rtt_ms);
  peer.outputs = 0;
  ack(&peer, base + peer.seglen / 2, 0, NULL, 0);
  CHECK(peer.pcb->lastack == base + peer.seglen / 2 && peer.pcb->unacked);
  CHECK(!(peer.pcb->rack_state & TCP_RACK_SAMPLED) && !tcp_rack_in_recovery(peer.pcb));
  CHECK(!peer.outputs && !peer.pcb->rack_lost_bytes);
  ack(&peer, base + peer.seglen, 0, NULL, 0);
  CHECK(!peer.pcb->unacked && peer.pcb->rack_min_rtt_ms == rtt_ms);
  stop(&peer);
}

static void
stale_delivery_marker_does_not_survive_long_idle(void)
{
  struct fixture *f = start(true);
  const u32_t first = send_segments(f, 1);
  const u32_t first_ack = f->origin + rtt_ms;
  first_sample(f, first, f->origin);
  CHECK(f->pcb->unacked == NULL);

  const u32_t later_send = first_ack + (UINT32_MAX / 2U + 1U);
  advance_to(later_send);
  const u32_t later = send_segments(f, 4);
  f->outputs = 0;
  advance_to(later_send + 150);
  ack(f, seg_start(f, later, 1), later_send, NULL, 0);
  CHECK(f->outputs == 0 && f->pcb->rack_lost_bytes == 0);
  CHECK(f->pcb->rack_xmit_ms == later_send && f->pcb->rack_end_seq == seg_start(f, later, 1));
  stop(f);
}

static void
rejected_ack_leaves_recovery_intact(void)
{
  struct fixture *f = start(true);
  struct tcp_pcb *pcb = f->pcb;
  const u32_t base = send_burst(f);
  first_sample(f, base, 0);
  pcb->cwnd = (tcpwnd_size_t)(segments * f->seglen);

  advance_to(f->origin + rtt_ms + 1);
  sack_range(f, base, 1, 4, 7, 0);
  CHECK(f->outputs == 1 && data_retransmissions(f, seg_start(f, base, 1)) == 1);
  CHECK(tcp_rack_in_recovery(pcb));
#if LWIP_TCP_TIMESTAMPS
  CHECK((pcb->rack_state & TCP_RACK_STAMPED) != 0);
#endif
  CHECK(pcb->rack_sacked_out == 3 && pcb->rack_lost_bytes == 2 * f->seglen);

  const u32_t retry_ts = f->sent[0].sent_at;
  const struct tcp_pcb before = *pcb;
  f->outputs = 0;
  advance_to(retry_ts + 1);
  /* A future cumulative ACK must not supply delivery or trigger timestamp undo. */
  ack(f, before.snd_nxt + 1U, retry_ts - 1U, NULL, 0);
  CHECK(f->outputs == 1 && f->sent[0].len == 0 && (f->sent[0].flags & TCP_ACK));
  CHECK(pcb->lastack == before.lastack && pcb->unacked == before.unacked);
  CHECK(pcb->rack_sacked_out == before.rack_sacked_out);
  CHECK(pcb->rack_sacked_bytes == before.rack_sacked_bytes);
  CHECK(pcb->rack_lost_bytes == before.rack_lost_bytes);
  CHECK(pcb->rack_progress_ms == before.rack_progress_ms && pcb->rack_fack == before.rack_fack);
  CHECK(pcb->rack_xmit_ms == before.rack_xmit_ms && pcb->rack_end_seq == before.rack_end_seq);
  CHECK(pcb->rack_rtt_ms == before.rack_rtt_ms && pcb->rack_srtt_ms == before.rack_srtt_ms);
  CHECK(pcb->rack_delivered == before.rack_delivered && pcb->rack_prr_delivered == before.rack_prr_delivered);
  CHECK(pcb->rack_prr_credit == before.rack_prr_credit && pcb->rack_prr_out == before.rack_prr_out);
  CHECK((pcb->rack_state & ~TCP_RACK_ECR_VALID) == (before.rack_state & ~TCP_RACK_ECR_VALID));
  CHECK(pcb->rack_reo_steps == before.rack_reo_steps);
  CHECK(pcb->cwnd == before.cwnd && pcb->ssthresh == before.ssthresh);
  CHECK(pcb->rtime == before.rtime && pcb->rto == before.rto && pcb->nrtx == before.nrtx);

  /* New SACK information with a stale cumulative ACK cannot change recovery. */
  const u32_t fresh_sack[2] = { seg_start(f, base, 7), seg_start(f, base, 8) };
  f->outputs = 0;
  advance_to(retry_ts + 2);
  ack(f, base, retry_ts, fresh_sack, 1);
  CHECK(f->outputs == 0 && pcb->lastack == before.lastack);
  CHECK(pcb->rack_sacked_out == before.rack_sacked_out);
  CHECK(pcb->rack_progress_ms == before.rack_progress_ms);
  CHECK(pcb->rack_prr_credit == before.rack_prr_credit);

  /* A repeated, in-range cumulative ACK with that same SACK still grants credit. */
  advance_to(retry_ts + 3);
  ack(f, before.lastack, retry_ts, fresh_sack, 1);
  CHECK(pcb->lastack == before.lastack && pcb->rack_sacked_out == before.rack_sacked_out + 1);
  CHECK(pcb->rack_prr_delivered == before.rack_prr_delivered + f->seglen);
  CHECK(f->outputs == 1 && data_retransmissions(f, seg_start(f, base, 2)) == 1);
  stop(f);
}

#endif /* LWIP_TCP_RACK */

/* Without SACK the classic third duplicate ACK still retransmits the head. */
static void
without_sack_keeps_fast_retransmit(void)
{
  struct fixture *f = start(false);
  const u32_t base = send_burst(f);
  advance_to(f->origin + rtt_ms);
  ack(f, seg_start(f, base, 1), 0, NULL, 0);
  f->outputs = 0;
  for (unsigned i = 0; i < 3; ++i) {
    advance_to(f->origin + rtt_ms + 1 + i);
    ack(f, seg_start(f, base, 1), 0, NULL, 0);
  }
  tcp_output(f->pcb);
  CHECK(data_retransmissions(f, seg_start(f, base, 1)) == 1);
  stop(f);
}

/* Explicitly exercise active as well as passive negotiation, including
 * peers that send a SACK block without having advertised permission. */
static void
negotiation(void)
{
  for (int permit = 0; permit <= 1; ++permit) {
    struct fixture f;
    open_peer(&f, REJECTED_SYN_ACK, permit != 0, false, rtt_ms);
    const u32_t base = send_segments(&f, 3);
    const u32_t block[] = { seg_start(&f, base, 1), seg_start(&f, base, 2) };
    test_advance(rtt_ms);
    ack(&f, base, 0, block, 1);
    CHECK(f.pcb->rack_sacked_out == (u16_t)permit);
    CHECK(f.pcb->rack_sacked_bytes == (permit ? f.seglen : 0));
    CHECK(((f.pcb->unacked->next->rack_flags & TCP_SEG_SACKED) != 0) == (permit != 0));
    stop(&f);
  }
  struct fixture peer;
  open_peer(&peer, DUPLICATE_SYN, false, false, rtt_ms);
  stop(&peer);
}

/* Four ranges fit without timestamps. Repeated, overlapping and partial
 * reports must count each fully reported segment exactly once. */
static void
scoreboard(void)
{
  struct fixture *f = start_with_options(true, false, rtt_ms);
  f->pcb->lastack = f->pcb->snd_nxt = f->pcb->snd_lbb = f->pcb->snd_wl2 = UINT32_MAX - 900U;
  const u32_t base = send_burst(f);
  const u32_t blocks[] = { seg_start(f, base, 1), seg_start(f, base, 2),      seg_start(f, base, 1),
                           seg_start(f, base, 3), seg_start(f, base, 3) + 1U, seg_start(f, base, 4),
                           seg_start(f, base, 4), seg_start(f, base, 5) };
  f->split_option = true;
  test_advance(rtt_ms);
  ack(f, base, 0, blocks, 4);
  CHECK(f->pcb->rack_sacked_out == 3 && f->pcb->rack_sacked_bytes == 3 * f->seglen);
  ack(f, base, 0, blocks, 4);
  CHECK(f->pcb->rack_sacked_out == 3 && f->pcb->rack_sacked_bytes == 3 * f->seglen);
  ack(f, seg_start(f, base, 3), 0, NULL, 0);
  CHECK(f->pcb->rack_sacked_out == 1 && f->pcb->rack_sacked_bytes == f->seglen);
  ack(f, f->pcb->snd_nxt, 0, NULL, 0);
  CHECK(!f->pcb->unacked && !f->pcb->rack_sacked_out && !f->pcb->rack_sacked_bytes);
  stop(f);
}

/* Only bytes in flight can count. A stale ACK, malformed length, empty
 * range or range across snd_una cannot release a byte of send credit. */
static void
invalid_ranges(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_burst(f);
  const u32_t next = seg_start(f, base, 1);
  test_advance(rtt_ms);
  ack(f, next, 0, NULL, 0);
  const u32_t valid[] = { seg_start(f, base, 2), seg_start(f, base, 3) };
  const u32_t invalid[][2] = { { base, next },
                               { base, valid[1] },
                               { valid[1], valid[0] },
                               { valid[0], valid[0] },
                               { valid[0], f->pcb->snd_nxt + 1U } };
  ack(f, base, 0, valid, 1);
  ack(f, f->pcb->snd_nxt + 1U, 0, valid, 1);
  /* The next admitted ACK cannot inherit either rejected packet's blocks. */
  ack(f, next, 0, NULL, 0);
  CHECK(!f->pcb->rack_sacked_out && !f->pcb->rack_sacked_bytes);
  inject(f, TCP_ACK, next, 0, NULL, 0, 9, 0);
  inject(f, TCP_ACK, next, 0, NULL, 0, 11, 0);
  inject(f, TCP_ACK, next, 0, NULL, 0, 18, 0);
  for (unsigned i = 0; i < LWIP_ARRAYSIZE(invalid); ++i) {
    ack(f, next, 0, invalid[i], 1);
    CHECK(!f->pcb->rack_sacked_out && !f->pcb->rack_sacked_bytes);
  }
  stop(f);
}

static void
timeout_first_retry(struct fixture *f, u32_t base)
{
  f->outputs = 0;
  test_advance(1000);
  tcp_poll(f->pcb, NULL, 4);
  f->pcb->rtime = (s16_t)(f->pcb->rto - 1);
  tcp_slowtmr();
  CHECK((f->pcb->flags & TF_RTO) && f->outputs == 1 && f->sent[0].seq == base);
  CHECK(f->pcb->unacked && f->pcb->unsent);
}

/* ACK 1 opens two segments of congestion credit. The next two holes
 * straddle a SACK block, and the second block reaches the old send edge. */
static void
timeout_retries_only_holes(void)
{
  struct fixture *f = start(true);
  f->pcb->lastack = f->pcb->snd_nxt = f->pcb->snd_lbb = f->pcb->snd_wl2 = UINT32_MAX - 4000U;
  f->pcb->cwnd = (tcpwnd_size_t)(8U * f->pcb->mss);
  const u32_t base = send_segments(f, 6);
  const u32_t end = f->pcb->snd_nxt;
  const u32_t blocks[] = { seg_start(f, base, 5), end, seg_start(f, base, 2), seg_start(f, base, 4) };
  timeout_first_retry(f, base);
  test_advance(rtt_ms);
  ack(f, seg_start(f, base, 1), f->sent[0].sent_at, blocks, 2);
  CHECK(f->pcb->rack_sacked_out == 3 && f->pcb->rack_sacked_bytes == 3U * f->seglen);
  CHECK(f->outputs == 3 && f->sent[1].seq == seg_start(f, base, 1) &&
        f->sent[2].seq == seg_start(f, base, 4));
  CHECK(!f->pcb->unsent && f->pcb->snd_nxt == end);
  const struct tcp_seg *s = f->pcb->unacked;
  for (unsigned i = 1; i < 6; ++i) {
    CHECK(s && lwip_ntohl(s->tcphdr->seqno) == seg_start(f, base, i));
    CHECK(tcp_seg_sacked(s) == (i != 1 && i != 4));
#if LWIP_TCP_RACK
    if (tcp_seg_sacked(s)) {
      CHECK(s->rack_xmit_ms == f->origin && !(s->rack_flags & TCP_SEG_RETRANS));
    }
#endif
    s = s->next;
  }
  CHECK(!s);
  test_advance(rtt_ms);
  ack(f, end, f->sent[2].sent_at, NULL, 0);
  CHECK(!f->pcb->rack_sacked_out && !f->pcb->rack_sacked_bytes && !(f->pcb->flags & TF_RTO));
  CHECK(!f->pcb->unacked && !f->pcb->unsent && !f->pcb->snd_queuelen);
  stop(f);
}

static void
timeout_sacked_tail_needs_ack(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_segments(f, 3);
  const u32_t tail[] = { seg_start(f, base, 1), f->pcb->snd_nxt };
  timeout_first_retry(f, base);
  test_advance(rtt_ms);
  /* No retry is needed for either queued segment. Neither can carry
   * the pending ACK, so the stack must send it separately. */
  tcp_set_flags(f->pcb, TF_ACK_NOW);
  ack(f, base, 0, tail, 1);
  CHECK(f->pcb->rack_sacked_out == 2 && !f->pcb->unsent);
  CHECK(f->outputs == 2 && !f->sent[1].len && f->sent[1].flags == TCP_ACK);
  CHECK(!(f->pcb->flags & TF_ACK_NOW));
  stop(f);
}

static void
timeout_sack_tail(struct fixture *f, u32_t base, u32_t tail, u32_t end)
{
  test_advance(rtt_ms);
  f->peer_window = 0;
  const u32_t blocks[] = { tail, end, tail + 1U, end, tail, end };
  ack(f, seg_start(f, base, 1), f->sent[0].sent_at, blocks, 3);
  CHECK(f->outputs == 1 && !f->pcb->unacked && f->pcb->persist_backoff);
  CHECK(f->pcb->rack_sacked_out == 1 && f->pcb->rack_sacked_bytes == end - tail);
}

/* Preserve the transmitted extent of a short tail behind a gap. A new
 * write or FIN can arrive on either side of the SACK for that tail. */
static void
timeout_new_tail(bool fin, bool sack_first)
{
  struct fixture *f = start(true);
  const u8_t data[97] = { 0 };
  f->pcb->cwnd = (tcpwnd_size_t)(6U * f->pcb->mss);
  const u32_t base = send_segments(f, 3);
  const u32_t tail = f->pcb->snd_nxt;
  CHECK(tcp_write(f->pcb, data, sizeof(data), TCP_WRITE_FLAG_COPY) == ERR_OK);
  CHECK(tcp_output(f->pcb) == ERR_OK && f->outputs == 4);
  const u32_t end = f->pcb->snd_nxt;
  timeout_first_retry(f, base);
  if (sack_first) {
    timeout_sack_tail(f, base, tail, end);
  }
  CHECK(f->pcb->unsent && f->pcb->unsent->next);
  struct tcp_seg *s = f->pcb->unsent->next->next;
  CHECK(s && tcp_seg_sacked(s) == sack_first && !s->next);
  if (fin) {
    CHECK(tcp_shutdown(f->pcb, 0, 1) == ERR_OK);
  } else {
    CHECK(tcp_write(f->pcb, data, sizeof(data), TCP_WRITE_FLAG_COPY) == ERR_OK);
  }
  if (!sack_first) {
    timeout_sack_tail(f, base, tail, end);
  }
  CHECK(tcp_seg_sacked(s));
  CHECK(s->len == sizeof(data) && !(TCPH_FLAGS(s->tcphdr) & TCP_FIN));
  CHECK(s->next && !tcp_seg_sacked(s->next) && lwip_ntohl(s->next->tcphdr->seqno) == end);
  /* The new tail is outside the transmitted range. */
  const u32_t invalid[] = { end, f->pcb->snd_lbb };
  ack(f, seg_start(f, base, 1), f->sent[0].sent_at, invalid, 1);
  CHECK(f->outputs == 1 && f->pcb->rack_sacked_out == 1 && !tcp_seg_sacked(s->next));
  f->peer_window = UINT16_MAX;
  ack(f, end, f->sent[0].sent_at, NULL, 0);
  CHECK(f->outputs == 2 && f->sent[1].seq == end);
  CHECK(f->sent[1].len == (fin ? 0U : sizeof(data)) && !!(f->sent[1].flags & TCP_FIN) == fin);
  CHECK(!f->pcb->rack_sacked_out && !f->pcb->rack_sacked_bytes && !f->pcb->unsent);
  stop(f);
}

#if !LWIP_TCP_RACK
/* A contradictory SACK at snd_una can arrive on the same ACK that moves
 * the head to unsent. None of the rejected marks may survive that move. */
static void
reneging_during_fast_retransmit(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_segments(f, 4);
  const u32_t block[] = { base, seg_start(f, base, 2) };
  test_advance(rtt_ms);
  ack(f, base, 0, NULL, 0);
  ack(f, base, 0, NULL, 0);
  f->refuse_next_output = true;
  ack(f, base, 0, block, 1);
  CHECK(!f->refuse_next_output && f->refused_seq == base && f->pcb->unsent);
  CHECK(!(f->pcb->unsent->rack_flags & TCP_SEG_SACKED));
  CHECK(!f->pcb->rack_sacked_out && !f->pcb->rack_sacked_bytes);
  CHECK(tcp_rexmit_rto_prepare(f->pcb) == ERR_OK);
  CHECK(lwip_ntohl(f->pcb->unsent->tcphdr->seqno) == base);
  CHECK(!(f->pcb->unsent->rack_flags & TCP_SEG_SACKED));
  tcp_rexmit_rto_commit(f->pcb);
  stop(f);
}

/* A SACK can make room for a new segment before the cumulative ACK
 * advances. Without RACK the third duplicate ACK still triggers recovery. */
static void
sack_without_rack(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_segments(f, 3);
  const u32_t block[] = { seg_start(f, base, 1), seg_start(f, base, 2) };
  const u8_t extra[TCP_MSS] = { 0 };
  f->pcb->cwnd = (tcpwnd_size_t)(3 * f->seglen);
  f->outputs = 0;
  CHECK(tcp_write(f->pcb, extra, (u16_t)f->seglen, TCP_WRITE_FLAG_COPY) == ERR_OK);
  CHECK(tcp_output(f->pcb) == ERR_OK && !f->outputs);
  test_advance(rtt_ms);
  ack(f, base, 0, block, 1);
  CHECK(f->pcb->rack_sacked_out == 1 && f->pcb->rack_sacked_bytes == f->seglen);
  CHECK(f->outputs == 1 && f->sent[0].seq == seg_start(f, base, 3));
  ack(f, base, 0, block, 1);
  CHECK(data_retransmissions(f, base) == 0);
  ack(f, base, 0, block, 1);
  CHECK(data_retransmissions(f, base) == 1 && (f->pcb->flags & TF_INFR));
  CHECK(f->pcb->rack_sacked_out == 1);
  CHECK(tcp_rexmit_rto_prepare(f->pcb) == ERR_OK);
  CHECK(!f->pcb->rack_sacked_out && !f->pcb->rack_sacked_bytes);
  for (struct tcp_seg *s = f->pcb->unsent; s; s = s->next) {
    CHECK(!(s->rack_flags & TCP_SEG_SACKED));
  }
  tcp_rexmit_rto_commit(f->pcb);
  stop(f);
}
#endif

#if LWIP_TCP_RACK
/* A delayed SACK can make a refused probe unnecessary before it is sent. */
static void
sack_after_refused_probe(void)
{
  struct fixture *f = start(true);
  const u32_t base = send_segments(f, 4);
  first_sample(f, base, f->origin);
  f->outputs = 0;
  f->refuse_next_output = true;
  test_advance(2 * rtt_ms);
  tcp_fasttmr();
  CHECK(!f->refuse_next_output && f->refused_seq == seg_start(f, base, 3));
  CHECK(!f->outputs && tcp_rack_output_pending(f->pcb) && !f->pcb->rack_probe_bytes);
  sack_range(f, base, 1, 3, 4, f->origin);
  CHECK(f->pcb->rack_sacked_out == 1 && !f->pcb->rack_lost_bytes);
  CHECK(!tcp_rack_output_pending(f->pcb) && !(f->pcb->rack_state & TCP_RACK_PROBED));
  CHECK(tcp_output(f->pcb) == ERR_OK && !f->outputs);
  stop(f);
}

/* A partially retransmitted segment carries history only for the bytes
 * previously sent. A failed RTO preparation must leave history untouched. */
static void
retry_history(void)
{
  struct fixture *f = start(true);
  const u8_t history = TCP_SEG_SENT | TCP_SEG_RETRANS;
  send_segments(f, 1);
  test_advance(1);
  CHECK(tcp_rexmit(f->pcb) == ERR_OK && tcp_output(f->pcb) == ERR_OK);
  const u32_t retry_time = sys_now();
  CHECK(f->pcb->unacked->rack_flags == history && f->pcb->unacked->rack_xmit_ms == retry_time);
  struct pbuf *busy = f->pcb->unacked->p;
  pbuf_ref(busy);
  CHECK(tcp_rexmit_rto_prepare(f->pcb) != ERR_OK);
  CHECK(f->pcb->unacked->rack_flags == history && f->pcb->unacked->rack_xmit_ms == retry_time);
  CHECK(!pbuf_free(busy));
  CHECK(tcp_rexmit_rto_prepare(f->pcb) == ERR_OK);
  CHECK(tcp_split_unsent_seg(f->pcb, 200) == ERR_OK);
  struct tcp_seg *rest = f->pcb->unsent->next;
  CHECK(f->pcb->unsent->len == 200 && f->pcb->unsent->rack_flags == history);
  CHECK(rest && rest->len == f->seglen - 200 && !rest->next);
  CHECK(rest->rack_flags == history && rest->rack_xmit_ms == retry_time);
  stop(f);

  /* After a timeout, append previously unsent data and split there. */
  f = start(true);
  const u8_t bytes[200] = { 0 };
  CHECK(tcp_write(f->pcb, bytes, sizeof(bytes), TCP_WRITE_FLAG_COPY) == ERR_OK);
  CHECK(tcp_output(f->pcb) == ERR_OK);
  CHECK(tcp_rexmit_rto_prepare(f->pcb) == ERR_OK);
  CHECK(tcp_write(f->pcb, bytes, sizeof(bytes), TCP_WRITE_FLAG_COPY) == ERR_OK);
  CHECK(!f->pcb->unsent->next && f->pcb->unsent->len == 2 * sizeof(bytes));
  CHECK(tcp_split_unsent_seg(f->pcb, sizeof(bytes)) == ERR_OK);
  rest = f->pcb->unsent->next;
  CHECK(f->pcb->unsent->rack_flags == TCP_SEG_SENT && f->pcb->unsent->rack_xmit_ms == sys_now());
  CHECK(rest && rest->len == sizeof(bytes) && !rest->rack_flags && !rest->rack_xmit_ms);
  stop(f);
}

#if LWIP_TCP_ACK_BATCH
static void
ack_batch_during_recovery(void)
{
  struct fixture *f = start_with_options(true, false, rtt_ms);
  const u32_t base = send_burst(f);
  first_sample(f, base, 0);
  test_advance(1);
  sack_range(f, base, 1, 2, 5, 0);
  CHECK(tcp_rack_in_recovery(f->pcb));
  f->outputs = 0;
  CHECK(tcp_ack_batch_begin() == ERR_OK);
  const u32_t ackno = f->pcb->lastack;
  inject(f, TCP_ACK, ackno, 0, NULL, 0, 0, 1);
  CHECK(!f->outputs);
  inject(f, TCP_ACK, ackno, 0, NULL, 0, 0, 1);
  /* The second in-order segment still elicits the ordinary immediate ACK. */
  CHECK(f->outputs == 1 && !f->sent[0].len && f->sent[0].flags == TCP_ACK);
  CHECK(f->sent[0].ack == f->peer_next);
  CHECK(tcp_ack_batch_end() == ERR_OK && f->outputs == 1);
  stop(f);
}
#endif

#if LWIP_TIMERS && !LWIP_TIMERS_CUSTOM
static u32_t
next_wake(void)
{
#if LWIP_MULTI_INSTANCE
  return lwip_instance_next_timeout(lwip_instance_current());
#else
  return sys_timeouts_sleeptime();
#endif
}

static void
poll_one(void)
{
#if LWIP_MULTI_INSTANCE
  CHECK(lwip_instance_poll(lwip_instance_current(), 1) == ERR_OK);
#else
  sys_check_timeouts();
#endif
}

/* The event loop waits only for the reordering allowance, even when the
 * next regular TCP fast timer is hundreds of milliseconds away. */
static void
reordering_deadline(void)
{
  struct fixture *f = start_with_options(true, false, 12);
  const u32_t base = send_segments(f, 3);
  f->outputs = 0;
  test_advance(12);
  sack_range(f, base, 1, 2, 3, 0);
  CHECK(!f->outputs && next_wake() == 3);
  test_advance(2);
  poll_one();
  CHECK(!f->outputs && next_wake() == 1);
  test_advance(1);
  CHECK(next_wake() == 0);
#if LWIP_MULTI_INSTANCE && LWIP_TCP_ACK_BATCH
  CHECK(tcp_ack_batch_begin() == ERR_OK);
  CHECK(lwip_instance_poll(lwip_instance_current(), 1) == ERR_INPROGRESS);
  CHECK(!f->outputs && next_wake() == 0);
  CHECK(tcp_ack_batch_end() == ERR_OK);
#endif
  poll_one();
  CHECK(f->outputs == 1 && data_retransmissions(f, seg_start(f, base, 1)) == 1);
  CHECK(tcp_rack_in_recovery(f->pcb) && next_wake() != 0);
  stop(f);
}

static void
probe_deadline(void)
{
  struct fixture *f = start_with_options(true, false, 8);
  const u32_t base = send_segments(f, 2);
  const u32_t tail = seg_start(f, base, 1);
  test_advance(8);
  ack(f, tail, 0, NULL, 0);
  f->outputs = 0;
  CHECK(next_wake() == 16);
  test_advance(15);
  poll_one();
  CHECK(!f->outputs && next_wake() == 1);

  /* Refusal leaves the pending retry uncharged without a zero-delay loop. */
  f->refuse_next_output = true;
  test_advance(1);
  poll_one();
  CHECK(!f->outputs && !f->refuse_next_output && f->refused_seq == tail);
  CHECK(!f->pcb->rack_probe_bytes && next_wake() > 0);
  CHECK(tcp_output(f->pcb) == ERR_OK && f->outputs == 1);
  CHECK(f->pcb->rack_probe_bytes == f->seglen && f->sent[0].seq == tail);
  test_advance(16);
  poll_one();
  CHECK(f->outputs == 1);
  stop(f);
}

static void
cancel_probe(void)
{
  struct fixture *f = start_with_options(true, false, 8);
  send_segments(f, 2);
  f->outputs = 0;
  test_advance(8);
  ack(f, f->pcb->snd_nxt - f->seglen, 0, NULL, 0);
  CHECK(next_wake() == 16);
  struct pbuf *busy = f->pcb->unacked->p;
  pbuf_ref(busy);
  CHECK(tcp_rexmit_rto_prepare(f->pcb) != ERR_OK && next_wake() == 16);
  CHECK(!pbuf_free(busy));
  test_advance(1);
  ack(f, f->pcb->snd_nxt, 0, NULL, 0);
  CHECK(!f->pcb->unacked && next_wake() > 15);
  test_advance(15);
  poll_one();
  CHECK(!f->outputs);
  send_segments(f, 1);
  CHECK(next_wake() == 16);
  stop(f);
  CHECK(next_wake() > 16);
}

#if LWIP_MULTI_INSTANCE
/* Two workers can share an external tuple while keeping distinct loss
 * deadlines. Destroying one with pending output leaves the other live. */
void
test_rack_isolation(void)
{
  struct fixture f[2];
  void *storage[2];
  lwip_instance_t *stacks[2];
  u32_t tails[2];
  const unsigned path_rtt[] = { 20, 5 };
  for (unsigned i = 0; i < 2; ++i) {
    storage[i] = malloc(lwip_instance_size());
    CHECK(storage[i]);
    stacks[i] = lwip_instance_create(storage[i], lwip_instance_size(), &f[i]);
    CHECK(stacks[i] && lwip_instance_enter(stacks[i]) == ERR_OK);
    open_peer(&f[i], PASSIVE, true, false, path_rtt[i]);
    const u32_t base = send_segments(&f[i], 2);
    tails[i] = seg_start(&f[i], base, 1);
    test_advance(path_rtt[i]);
    ack(&f[i], tails[i], 0, NULL, 0);
    f[i].outputs = 0;
    lwip_instance_leave(stacks[i]);
  }
  CHECK(lwip_instance_next_timeout(stacks[0]) == 30);
  CHECK(lwip_instance_next_timeout(stacks[1]) == 10);
  test_advance(10);
  CHECK(lwip_instance_poll(stacks[0], 1) == ERR_OK && !f[0].outputs);
  CHECK(lwip_instance_poll(stacks[1], 1) == ERR_OK);
  CHECK(f[1].outputs == 1 && f[1].sent[0].seq == tails[1] && !f[0].outputs);
  CHECK(lwip_instance_destroy(stacks[1]) == ERR_OK);
  free(storage[1]);
  CHECK(lwip_instance_next_timeout(stacks[0]) == 20);
  test_advance(20);
  CHECK(lwip_instance_poll(stacks[0], 1) == ERR_OK);
  CHECK(f[0].outputs == 1 && f[0].sent[0].seq == tails[0]);
  CHECK(lwip_instance_destroy(stacks[0]) == ERR_OK);
  free(storage[0]);
}
#endif
#endif /* LWIP_TIMERS && !LWIP_TIMERS_CUSTOM */
#endif /* LWIP_TCP_RACK */

void
test_sender(void)
{
#if LWIP_TCP_RACK && LWIP_TIMERS && !LWIP_TIMERS_CUSTOM
  /* Observe the short deadlines before the first cyclic maintenance wake. */
  cancel_probe();
  reordering_deadline();
  probe_deadline();
#endif
  negotiation();
  scoreboard();
  invalid_ranges();
  timeout_retries_only_holes();
  timeout_sacked_tail_needs_ack();
  timeout_new_tail(false, true);
  timeout_new_tail(true, true);
  timeout_new_tail(false, false);
  timeout_new_tail(true, false);
  without_sack_keeps_fast_retransmit();
#if LWIP_TCP_RACK
  first_delayed_ack_does_not_learn_reordering();
  older_send_can_update_delivery_rtt();
  reordering_is_not_loss();
  two_holes_one_reduction();
  recovery_spends_allowance_on_retransmissions();
  recovery_waits_for_peer_window();
  timer_marks_expired_hole();
  loss_scan_uses_latest_send_time();
  retry_history();
  sack_after_refused_probe();
#if LWIP_TCP_TIMESTAMPS
  ack_of_retry_consumes_undo_decision();
  spurious_recovery_is_undone();
  timestamp_undo_widens_short_reordering_window();
  probe_needs_fresh_rtt_sample(true);
#endif
#if LWIP_TCP_ACK_BATCH
  ack_batch_during_recovery();
#endif
  reneging_resends_the_head();
  tail_loss_probe();
  tail_probe_congestion_response(PROBE_NO_DUPLICATE);
  tail_probe_congestion_response(PROBE_ACK_PAST_END);
  tail_probe_congestion_response(PROBE_WINDOW_CHANGED);
  tail_probe_congestion_response(PROBE_DUPLICATE_ACK_AFTER_WINDOW_CHANGED);
  tail_probe_congestion_response(PROBE_DUPLICATE_ACK);
  tail_probe_congestion_response(PROBE_DUPLICATE_SACK);
  new_data_restarts_probe_deadline();
  probe_needs_fresh_rtt_sample(false);
  single_segment_probe_falls_back_to_rto();
  rejected_ack_leaves_recovery_intact();
  delivery_at_clock_boundary();
  partial_first_ack_across_wrap();
  stale_delivery_marker_does_not_survive_long_idle();
#else
  sack_without_rack();
  reneging_during_fast_retransmit();
#endif
}
