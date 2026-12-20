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
 * unnegotiated SACK scoreboard, window scale or timestamps. */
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

void
test_sender(void)
{
  negotiation();
  scoreboard();
  invalid_ranges();
  without_sack_keeps_fast_retransmit();
  sack_without_rack();
  reneging_during_fast_retransmit();
}
