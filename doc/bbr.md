# TCP congestion control and pacing

BBR is a sender-side choice. To test a download, enable it on the endpoint that sends the file. The receiver can use any compatible TCP stack. Each direction of a connection makes its own congestion control decisions.

SYNapse keeps classic TCP as the default. Start with one BBR connection, verify pacing on your port, then compare goodput, delay under load and competing flows before changing the default.

## Build options

Set options in `lwipopts.h` and rebuild the stack and all callers together. To offer both controllers while leaving the default unchanged, use

```c
#define LWIP_TCP_BBR        1
#define LWIP_TCP_BBR3       1
#define TCP_DEFAULT_CC      TCP_CC_CLASSIC

/* Recommended for more precise loss feedback and recovery. */
#define LWIP_TCP_SACK_IN    1
#define LWIP_TCP_RACK       1
#define LWIP_TCP_TIMESTAMPS 1
```

| Algorithm | Compile option | Raw API ID | Socket name |
| --- | --- | --- | --- |
| Classic TCP | Always available with TCP | `TCP_CC_CLASSIC` | `classic` |
| BBRv1 | `LWIP_TCP_BBR` | `TCP_CC_BBR` | `bbr` |
| BBRv3 | `LWIP_TCP_BBR3` | `TCP_CC_BBR3` | `bbr3` |

Both BBR options default to zero. Either enables `LWIP_TCP_CC` and `LWIP_TCP_PACING` automatically. They require `LWIP_TCP` and 64-bit integer types (`LWIP_HAVE_INT64`). Set `TCP_DEFAULT_CC` to a compiled-in ID to select the initial algorithm for new PCBs. This also applies to connections created through Netconn and sockets.

The supplied [CMake](../src/Filelists.cmake) and [Make](../src/Filelists.mk) lists include all sources. If you maintain a manual source list, add `tcp_cc.c`, `tcp_rate.c`, `tcp_pacing.c`, `tcp_bbr.c` and `tcp_bbr3.c` from [src/core](../src/core). When `LWIP_TCP_SACK_IN=1` as shown above, also add `tcp_rack.c`. It implements the sender SACK scoreboard even when RACK is off.

Disabled controllers compile out. The implementation uses integer arithmetic and requires no kernel, external controller library or runtime allocation for controller state.

## Selecting a sender

In the raw API, call `tcp_set_congestion_control()` on the owning stack under the usual core locking rules. For example, an application that already owns a new PCB can use

```c
#include "lwip/tcp.h"

err_t
connect_bbr3(struct tcp_pcb *pcb, const ip_addr_t *peer, u16_t port,
             tcp_connected_fn connected)
{
  err_t err = tcp_set_congestion_control(pcb, TCP_CC_BBR3);
  if (err != ERR_OK) {
    return err;
  }
  return tcp_connect(pcb, peer, port, connected);
}
```

- A choice made before `tcp_listen()` survives conversion to a listener. Changing a listener affects future children. Each child inherits the selection when its SYN arrives.
- The connected or accept callback may override the choice before sending payload. Selecting the current ID is a no-op. A change after the first successful payload transmission or during closing returns `ERR_USE`. An unknown or disabled controller returns `ERR_VAL` and leaves the previous choice intact.
- Read the ID with `tcp_get_congestion_control(pcb)`. Use a valid PCB, including a listener.

With lwIP sockets, set the name before connecting or on the listener. Ports providing external socket headers need a `TCP_CONGESTION` option in those headers.

```c
#include "lwip/sockets.h"

int
select_bbr(int fd)
{
  const char name[] = "bbr";
  return lwip_setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, name, sizeof(name));
}
```

The terminating NUL is optional on set. `lwip_getsockopt()` returns the name with its NUL and sets the result length accordingly. An eight-byte buffer fits every name. A short read buffer returns `EINVAL`, an unknown name returns `ENOENT`, and changing a busy sender returns `EBUSY`.

## Driving the pacer

A successful `tcp_output()` may leave data queued until its pacing deadline. Always service timers even if every previously sent byte has been acknowledged. The pacer schedules one deadline per waiting PCB, independent of RACK, SACK negotiation and `MEMP_NUM_SYS_TIMEOUT`.

Keep servicing stack timers during graceful close. `tcp_close()` or `tcp_shutdown(pcb, 0, 1)` can succeed while paced data and its trailing FIN still await transmission. After `tcp_close()` succeeds, the application must stop using the PCB. The stack cancels any remaining pacing deadline when it purges or frees the PCB.

If the interface refuses paced data with `ERR_MEM`, `ERR_BUF` or `ERR_WOULDBLOCK`, the sender keeps its credit and schedules another attempt in one millisecond. This also covers output triggered by ACK processing. A direct caller of `tcp_output()` still receives the error.

Switching controllers before the first successful payload send preserves that retry deadline. The retransmission interval for a new flight starts when the interface accepts its first segment.

The default clock extends the wrapping millisecond `sys_now()` on each stack. For finer timing, supply a fresh monotonic 64-bit microsecond clock in `lwipopts.h` or the file selected by `LWIP_HOOK_FILENAME`. Keep providing `sys_now()` for TCP's millisecond timers. A typical port declaration is

```c
#include <stdint.h>
uint64_t monotonic_us(void);
#define LWIP_HOOK_TCP_NOW_US() monotonic_us()
```

With the default millisecond clock, both controllers round one tick's pacing allowance up to whole payload segments within their burst limits. The calculation uses `tcp_mss(pcb)`, including the space taken by negotiated timestamps. The sender still earns credit at the requested byte rate. For example, at 2.5 full segments per millisecond, a busy sender can alternate between two and three segments per tick after the initial burst.

A microsecond clock helps only if the event loop can wake promptly. At 100 Mbit/s, one 1,460-byte payload represents about 117 microseconds. A millisecond-only port may release several segments at a time or fall below the requested rate. Check the actual departure spacing after any driver buffering or offload.

| Port | Next delay | Service |
| --- | --- | --- |
| Single stack with built-in timers | `sys_timeouts_sleeptime_us()` | `sys_check_timeouts()` |
| Owner-driven instances | `lwip_instance_next_timeout_us(stack)` | `lwip_instance_poll(stack, budget)` |
| Single stack with custom or disabled timers | `tcp_pacing_sleeptime_us()` | `tcp_pacing_poll(budget)` in addition to the port's usual protocol timers |
| TCP/IP thread with built-in timers | Mailbox wait in milliseconds | Automatic, including wakeup for earlier deadlines under the core lock |

Include [lwip/timeouts.h](../src/include/lwip/timeouts.h) for the timer APIs and [lwip/instance.h](../src/include/lwip/instance.h) for instances. Microsecond queries return a relative delay. Zero means due now and `SYS_TIMEOUTS_SLEEPTIME_INFINITE_US` means no wake requested. The existing millisecond queries round positive pacing delays up. Recheck after stack work, including input and writes. The [Linux test sender](../test/bbr/sender.c) shows a `ppoll()` loop.

A positive poll budget limits the number of due callbacks per turn. Each paced output attempt spends one unit and may send a bounded group of segments. Poll on the owner, outside packet input and ACK batches. `tcp_pacing_poll()` returns the number of attempts. With `LWIP_TIMERS=0`, instance polling still services pacing, and the port remains responsible for calling the other protocol timers.

## Measurements and recovery

Call `tcp_get_congestion_info(pcb, &info)` with a `struct tcp_cc_info` on the owning stack. It returns `ERR_ARG` for a listener or null argument. Classic TCP reports its algorithm and congestion window. For a BBR sender, the additional fields show the following.

| Fields | Meaning |
| --- | --- |
| `mode` | `TCP_CC_STARTUP`, `TCP_CC_DRAIN`, `TCP_CC_PROBE_BW` or `TCP_CC_PROBE_RTT`. Inactive before establishment. |
| `bandwidth`, `pacing_rate` | Estimated delivery rate and requested send rate in payload bytes/s. The latter can exceed the former while probing. |
| `min_rtt_us` | Minimum RTT estimate in microseconds. Zero means no usable measurement yet. |
| `cwnd`, `in_flight`, `send_quantum` | Congestion limit, estimated flight size and burst budget, all in bytes. |
| `delivered`, `lost` | Cumulative payload bytes newly acknowledged or declared lost. Loss declarations include retries later found spurious. |
| `app_limited`, `in_recovery` | Whether the sender has marked a gap in application supply or is recovering from loss. ProbeRTT also marks samples application-limited. |

[The sampler](../src/core/tcp_rate.c) records successful transmissions. It divides delivered bytes by the longer of the send and ACK intervals to limit inflation from compressed ACKs. A selectively acknowledged range is credited once, including across a later cumulative ACK, a split retry or a discarded SACK scoreboard. SYN and FIN consume sequence space without increasing delivery. RTT sampling excludes ambiguous retransmissions.

During an upward bandwidth probe, BBRv3 remembers whether the sender filled its congestion window at any point in the packet-timed round. When ACKs arrive together, later ACKs in the same round can still contribute to growing the long-term flight limit, even if the pacer has yet to refill the window. A new round starts with a fresh observation.

A zero-window probe can deliver a new byte without producing a rate or RTT sample. If the ACK empties the send queue, TCP stops the persist timer before calling the application's sent callback. Data queued by that callback starts a fresh persist interval if the peer's window remains closed.

A timeout can reduce `in_flight` to zero while the original packets are still on the way. A retry preserves the sampling timestamps from the most recent delivery or, before the first delivery, from the first send. If the ACK arrives less than one minimum RTT after the retry selected for the sample, the sender credits the delivered bytes and skips the rate estimate.

After a timeout, [new SACK reports](instances.md#reading-delivery-reports) can credit original transmissions still waiting for retry. For example, suppose four 1,000-byte segments were sent and the first was retried. An ACK of segment 1 with a SACK of segments 3 and 4 brings the delivered count to 3,000 bytes. After the sender retries segment 2, it has 1,000 bytes in flight and has sent six data packets in total. The final cumulative ACK brings the count to 4,000 bytes.

The sampler checks for a gap in application supply before a write, ACK or recovery timer changes the sender's state. It checks both windows, send buffer space, queue limits and pending retransmissions. To allow for successive writes in one burst, SYNapse waits until the empty sender has had time to earn a full payload segment of fresh pacing credit. Refilling on the first eligible tick keeps the sample usable for Startup. A genuine gap marks samples until delivery advances past the outstanding flight. See [draft section 4.1.2.4](https://datatracker.ietf.org/doc/html/draft-ietf-ccwg-bbr-07#section-4.1.2.4).

[Loss detection](instances.md#tcp-loss-recovery) still uses RACK and tail probes when enabled and negotiated. Without SACK, cumulative ACKs and classic fast retransmit still work. BBR controls its own congestion window in either case. It retains the peer's advertised window, timeout backoff and the transport's retransmission queues. With RACK and TCP timestamps, an older echo on a covering ACK can undo a spurious first retry. A timeout undo additionally requires coverage of the original flight before another retransmission.

BBRv3 uses the connection's active loss detector to choose its loss thresholds. With RACK, a loss rate above 2% ends an upward bandwidth probe. Leaving [Startup due to loss](https://datatracker.ietf.org/doc/html/draft-ietf-ccwg-bbr-07#section-5.3.1.3) also requires at least six fast-recovery loss events in a round. Classic fast retransmit reports just one missing segment per recovery episode, so one loss suffices to leave Startup or end an upward probe. This applies even when the sender uses SACK to track delivery.

A retransmission timeout still records lost bytes and reduces the congestion window. Timeout losses do not count toward leaving Startup, even when ProbeRTT interrupts Startup and the timeout occurs during the probe.

When recovery finishes or is undone during ProbeRTT, BBRv3 keeps the probe's window cap until the probe ends. This also covers a cumulative ACK that completes recovery without any new delivery credit, for example after the peer discarded data it had already reported in a SACK.

## Memory and validation

The PCB contains one shared sampler and pacer plus a union sized for the largest enabled model. Segment snapshots live in `struct tcp_seg`, including descriptors used for out-of-order receive queues. All full PCBs in a BBR-enabled build pay the storage cost even when a particular connection selects classic TCP.

For example, with the x86-64 Unix [instance test configuration](../test/instances/lwipopts.h) in a single stack, `LWIP_TCP_SACK_IN=1` and `LWIP_TCP_RACK=1`, enabling both controllers increases `sizeof(struct tcp_pcb)` from 424 to 808 bytes and `sizeof(struct tcp_seg)` from 32 to 64 bytes. With both controllers and their supporting options disabled, these fields are absent.

Check the sizes on your target and set `MEM_ALIGNMENT` to satisfy the alignment requirements of both pointers and `u64_t`. Some 32-bit targets require eight-byte alignment for 64-bit integers.

Size `TCP_SND_BUF`, `TCP_SND_QUEUELEN`, segment pools and the peer's scaled receive window for your bandwidth-delay product. At 100 Mbit/s and 100 ms RTT, one bandwidth-delay product is 1,250,000 bytes. The stock two-MSS send buffer can limit a transfer long before congestion control does.

Run the deterministic tests from the project root.

```sh
cmake -S test/instances -B build/instances
cmake --build build/instances
(cd build/instances && ctest --output-on-failure)
```

The suite includes [sampling](../test/instances/rate.c), [pacing](../test/instances/pacing.c), [packet-level recovery](../test/instances/congestion.c), [v1](../test/instances/bbr.c) and [v3](../test/instances/bbr3.c) controller traces, and a [two-stack transfer](../test/instances/bbr_flow.c) through ProbeRTT and idle restart.

The transfer test compares a full send buffer with immediate replenishment one segment at a time. The latter uses `tcp_nagle_disable(pcb)` to isolate pacing. In this test, negotiated timestamps make `tcp_mss(pcb)` 12 bytes smaller than `pcb->mss`. The current Nagle check can hold a lone write of that size until an ACK arrives. If your application sends one segment at a time, check the effect of Nagle separately using the raw API or the `TCP_NODELAY` socket option.

### Linux interoperability

The optional [Linux comparison](../test/bbr/README.md) verifies a byte stream under delay, loss and capacity changes. After building its sender, exercise a path where the 256 KiB send buffer limits throughput by running

```sh
python3 test/bbr/interop.py build/bbr/bbr_sender --mib 10 --mbps 100 --delay-ms 220
```

At 440 ms RTT, sending 10 MiB takes about 40 round trips (17.6 seconds) just to cycle through the send buffer. The test accounts for both the link rate and the time it takes ACKs to free buffer space. In this example, each sender has 64.12 seconds overall and an idle timeout of 11.32 seconds. Only newly verified bytes refresh the idle timeout.

### Sharing a bottleneck

The `bbr_both` test runs two transfers over a simulated 2 Mbit/s link with 9 ms of propagation delay each way. It prints verified bytes per flow over 15 seconds after a five-second warmup. The FIFO depth is in 1,000-byte slots. For each pairing with classic TCP, divide the BBR flow's verified bytes by the sum of both flows' verified bytes to get its share of goodput.

These are the minimum and maximum shares across seeds 1 through 32 on x86-64 Linux. GCC 11.4 and Clang 19.1 Release builds produced identical byte counts within each revision.

| Revision | FIFO slots | BBRv1 vs classic | BBRv3 vs classic |
| --- | ---: | ---: | ---: |
| `030c4b1b` | 8 | 95.1–100% | 90.6–92.3% |
| `1010bca8` | 8 | 95.1–100% | 86.5–92.0% |
| `030c4b1b` | 64 | 37.9–39.9% | 36.6–36.8% |
| `1010bca8` | 64 | 37.9–39.8% | 35.1–36.8% |

At `1010bca8` with eight slots, the queue dropped every classic TCP retry against BBRv1 during the measurement interval for seeds 13 and 26. With 64 slots, classic TCP took the larger share against both controllers.

To reproduce a revision's measurements, run the complete executable once per seed from that checkout.

```sh
for cc in gcc clang; do
  out="build/bbr-flow-$cc"
  cmake -S test/instances -B "$out" -DCMAKE_C_COMPILER="$cc" -DCMAKE_BUILD_TYPE=Release
  cmake --build "$out" --target bbr_both
  for seed in $(seq 1 32); do
    printf '%s seed %s\n' "$cc" "$seed"
    SYNAPSE_BBR_SEED=$seed "$out/bbr_both"
  done
done
```

Each simulation starts on a millisecond tick boundary. The executable seeds its random number generator once, so changing earlier tests can shift later probe phases. These ranges describe the complete workload at each revision. Measure coexistence on your own paths before choosing a system-wide default.

## Algorithm references

- [BBRv1](../src/core/tcp_bbr.c) follows [Google TCP BBR at 6748597](https://github.com/google/bbr/blob/674859761ded9f32690c7bdaf22ef585531452ed/net/ipv4/tcp_bbr.c), including ACK aggregation and long-term policer detection. SYNapse uses byte windows, its own initial congestion window and an explicit pacing quantum.
- [BBRv3](../src/core/tcp_bbr3.c) targets [IETF draft-ietf-ccwg-bbr-07](https://datatracker.ietf.org/doc/html/draft-ietf-ccwg-bbr-07), an experimental Internet-Draft. It uses the draft's ten-second minimum RTT window for ProbeRTT eligibility. [Google's comparison build](https://github.com/google/bbr/blob/674859761ded9f32690c7bdaf22ef585531452ed/net/ipv4/tcp_bbr3.c#L183-L191) has a separate five-second probe window. SYNapse uses loss feedback and does not add ECN negotiation.
- Both controllers measure at the IP handoff and use [software pacing](../src/core/tcp_pacing.c) with a bounded byte budget. The driver and downstream queues can change the spacing seen on the wire.
