<h1 align="center">SYNapse</h1>

<p align="center">
  <strong>A lightweight TCP/IP stack in C for bare-metal and RTOS applications.</strong><br>
  <em>Even pull requests get an ACK.</em>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#firmware-integration">Firmware integration</a> ·
  <a href="#workers-and-ack-batches">Workers and ACK batches</a> ·
  <a href="#tcp-loss-recovery">Loss recovery</a> ·
  <a href="#tcp-congestion-control">BBR</a> ·
  <a href="#performance">Performance</a> ·
  <a href="#contributing">Contributing</a>
</p>

SYNapse is a fork of [lwIP](https://github.com/lwip-tcpip/lwip), independently maintained by [@radkesvat](https://github.com/radkesvat). It keeps lwIP's C APIs and `lwipopts.h` configuration model while reworking how TCP handles bursts of traffic, tight receive windows, and failed sends.

Build for IPv4, IPv6, or both. Enable just the services your device needs, from DHCP and DNS to [MQTT](contrib/examples/mqtt) and [HTTP](contrib/examples/httpd).

## Inside the TCP stack

**What if the link drops just as your device sends an ACK?** Even if the first retry fails, SYNapse keeps the ACK pending. When the link comes back, the next TCP fast timer tick sends it without waiting for another packet from the peer. [See the regression test.](https://github.com/radkesvat/SYNapse/blob/998df611307e83483ea363620244dd683c3a93a0/test/unit/tcp/test_tcp_state.c#L254-L289)

| TCP scenario | What SYNapse does |
| --- | --- |
| A burst of in-order data arrives | An [explicit ACK batch](#workers-and-ack-batches) lets one cumulative ACK cover several segments. Outgoing data can carry the ACK. |
| An ACK reports a gap | With [RACK enabled](#tcp-loss-recovery), TCP compares send times and allows for reordering before retransmitting missing data. |
| ACKs stop near the end of a flight | A tail loss probe can request feedback before the retransmission timeout. The built-in timers track the probe's own deadline. |
| A fast retransmit fails | At the next retransmission timeout, TCP [retries the missing segment first](https://github.com/radkesvat/SYNapse/blob/998df611307e83483ea363620244dd683c3a93a0/test/unit/tcp/test_tcp.c#L833-L882). |
| The peer advertises a smaller window | TCP can [split queued data](https://github.com/radkesvat/SYNapse/blob/998df611307e83483ea363620244dd683c3a93a0/test/unit/tcp/test_tcp.c#L2196-L2241) without losing bytes or sending `FIN` too early. |
| TCP timestamps leave little room for data | [`tcp_write()` accounts for option padding](https://github.com/radkesvat/SYNapse/blob/998df611307e83483ea363620244dd683c3a93a0/test/unit/tcp/test_tcp.c#L2250-L2313) when sizing the payload. |

## Quick start

Run the unit tests on Ubuntu. They use a simulated network interface, so you can start without a board.

```sh
sudo apt install git build-essential check cmake
git clone https://github.com/radkesvat/SYNapse.git
cd SYNapse
make -C contrib/ports/unix/check check
```

Build the Linux example from the repository root. The copy step preserves any existing `lwipcfg.h`.

```sh
cfg=contrib/examples/example_app/lwipcfg.h
test -f "$cfg" || cp "$cfg.example" "$cfg"
cmake -S . -B build
cmake --build build --target example_app
```

The example builds in `build/contrib/ports/unix/example_app/`. Review the [network settings](contrib/examples/example_app/lwipcfg.h.example) before running it.

## Firmware integration

Already using lwIP? Point `LWIP_DIR` at this checkout and start with your existing port, network driver, and `lwipopts.h`. Rebuild and run your board tests before switching over.

- **Bare metal** — Set `NO_SYS=1`, `LWIP_SOCKET=0` and `LWIP_NETCONN=0`. Use the callback API and call `sys_check_timeouts()` from your main loop when using built-in timers. See the [sample loop](doc/NO_SYS_SampleCode.c).
- **RTOS** — Set `NO_SYS=0`, provide a `sys_arch` port, and use [Netconn](src/include/lwip/api.h) or [BSD-style sockets](src/include/lwip/sockets.h) from application tasks.

For CMake projects, [BUILDING](BUILDING) shows how to link `lwipcore` and set your include paths. The [configuration reference](src/include/lwip/opt.h) lists the defaults you can override.

## Workers and ACK batches

Both features default to off. Enable either one in `lwipopts.h` and rebuild the stack and its callers together.

| Option | How to use it |
| --- | --- |
| `LWIP_MULTI_INSTANCE=1` | With the `NO_SYS=1` callback API, create a stack per worker or alternate several on one event loop. Each owns its protocol state, interfaces, timers and, by default, memory pools. |
| `LWIP_TCP_ACK_BATCH=1` | Call `tcp_ack_batch_begin()` and `tcp_ack_batch_end()` around one bounded receive burst. Ordinary in-order ACKs can share an output packet. Control, loss recovery and closed-window handling remain live. |

Try the [two-stack example](contrib/examples/instances/main.c) on Unix. By default, it sends four TCP segments in one burst across an in-memory link. If the initial congestion window is smaller, the transfer takes several bursts. After each burst the sender checks that one cumulative ACK covers all bytes received so far. The same build runs the [parallel worker tests](test/instances/parallel.c).

```sh
cmake -S test/instances -B build/instances
cmake --build build/instances
./build/instances/instance_example
ctest --test-dir build/instances --output-on-failure
```

See the [integration guide](doc/instances.md) for owner scopes, packet ownership, timer deadlines, shared memory and teardown. The usual `lwip_init()` and `tcpip_init()` entry points remain available in single-stack builds.

## TCP loss recovery

These features work with a single stack or independent instances. All three default to off. To enable them together, set the following options in `lwipopts.h` and rebuild the stack and its callers.

```c
#define LWIP_TCP_SACK_OUT 1  /* Report out-of-order bytes retained locally. */
#define LWIP_TCP_SACK_IN  1  /* Track ranges the peer has received. */
#define LWIP_TCP_RACK     1  /* Detect loss by send time and probe a silent tail. */
```

Peers without SACK permission keep classic fast retransmit. With SACK, RACK uses a reordering allowance and limits recovery sends to the available credit and peer window. Negotiated TCP timestamps can help undo a spurious recovery.

The [recovery guide](doc/instances.md#tcp-loss-recovery) covers memory, timing and fallback behavior. The [packet tests](test/instances/rack.c) run with the worker tests above.

## TCP congestion control

SYNapse supports **BBRv1** and **BBRv3** as optional TCP senders. Both estimate delivery rate and minimum RTT, pace data and control the amount in flight. You can use them with an ordinary TCP peer. Classic TCP remains the default.

Enable either or both in `lwipopts.h` and rebuild the stack and all callers.

```c
#define LWIP_TCP_BBR  1
#define LWIP_TCP_BBR3 1
```

Select a controller with `tcp_set_congestion_control(pcb, TCP_CC_BBR3)` before sending data, or set the `TCP_CONGESTION` socket option to `"bbr3"`. Listeners pass their choice to new connections. Set `TCP_DEFAULT_CC` to change the build default.

See the [BBR guide](doc/bbr.md) for timer integration, memory costs, measurements and tests. A high-resolution clock and timely wakeups matter on fast links. The [Linux interoperability test](test/bbr) exercises both senders over a local link with controlled capacity, delay and loss.

## Performance

To measure receive throughput, set `LWIP_LWIPERF_APP` to `1` in the example's `lwipcfg.h` and rebuild. With the [lwiperf server](contrib/examples/lwiperf/lwiperf_example.c) running, use **iperf 2** on a second machine. Replace `192.0.2.10` with the target's IP address.

```sh
iperf -c 192.0.2.10 -p 5001 -t 30 -i 5
```

For a fair comparison with upstream lwIP, keep the board, driver, compiler flags, TCP window, and buffer sizes the same. To measure ACK batching, bracket receive bursts in the driver and compare against the same workload without the calls. Count ACK-only packets per MiB received alongside throughput and CPU usage.

## Contributing

I review pull requests here on GitHub. If you're bringing over a patch from lwIP, keep the original author credit and link to the upstream discussion.

- [Report a bug](https://github.com/radkesvat/SYNapse/issues/new) with your target, configuration, and the smallest example that reproduces it. A failing test on its own is welcome.
- [Open a pull request](https://github.com/radkesvat/SYNapse/compare) with the change and how you tested it. For performance work, include before-and-after measurements and the setup you used.

## Credits and license

Adam Dunkels created lwIP at the Swedish Institute of Computer Science. SYNapse builds on the work of the lwIP community and is maintained independently.

See [COPYING](COPYING) for the original BSD license. Some components carry additional notices and acknowledgments in their source files.
