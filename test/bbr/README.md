# Linux TCP interoperability smoke test

This optional test sends a deterministic byte stream to a real Linux TCP receiver. The same SYNapse binary selects BBRv1 and BBRv3 on separate connections using `tcp_set_congestion_control()`. The receiver verifies every byte before sending a receipt. The SYNapse sender checks its delivery counters and requires valid bandwidth, minimum RTT and pacing measurements.

## Run

Build from the repository root with CMake and a C11 compiler.

```sh
cmake -S test/bbr -B build/bbr -DCMAKE_BUILD_TYPE=Release
cmake --build build/bbr -j
python3 test/bbr/interop.py build/bbr/bbr_sender
```

The Python driver uses the standard library, iproute2's `ip` command and an available `/dev/net/tun`. It needs permission to create network namespaces and configure TUN interfaces. On systems allowing unprivileged user namespaces, you can prefix the Python commands with `unshare --user --map-root-user`.

The driver enters a fresh network namespace before creating each TUN. It exchanges IPv4 packets over a local Unix socket with the SYNapse sender. The optional Linux sender uses a second namespace and TUN. The interfaces are temporary and have no external routes. The test makes no host network configuration changes.

For a port with only millisecond timing and cumulative ACKs, build a second test sender without SACK, RACK and TCP timestamps. Both models run with their usual window and buffer sizes.

```sh
cmake -S test/bbr -B build/bbr-minimal -DBBR_TEST_MINIMAL=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build/bbr-minimal -j
python3 test/bbr/interop.py build/bbr-minimal/bbr_sender --drop 31
```

## Compare runs

The default path carries 1 MiB at 10 Mbit/s per direction with 5 ms one-way delay. Add `--linux` for a native Linux TCP sender using the kernel's `bbr` algorithm. This requires `bbr` to be listed in `/proc/sys/net/ipv4/tcp_available_congestion_control` and the kernel to support BBR diagnostics through `TCP_CC_INFO`. Check the kernel version before interpreting that comparison.

```sh
# Drop the 31st data packet once on each run and require retransmitted data.
python3 test/bbr/interop.py build/bbr/bbr_sender --linux --drop 31

# Keep each sender busy beyond the ten-second minimum RTT window.
python3 test/bbr/interop.py build/bbr/bbr_sender --mib 3 --mbps 2

# Check how the millisecond pacer responds to a faster link.
python3 test/bbr/interop.py build/bbr-minimal/bbr_sender --mib 8 --mbps 15 --step-mbps 100

# Halve forward capacity midstream with 0.5% random loss and a 16-packet FIFO.
python3 test/bbr/interop.py build/bbr/bbr_sender --linux --mbps 10 --step-mbps 5 \
    --loss-percent 0.5 --seed 13 --queue-packets 16
```

All impairments are optional. The forward rate changes when the first data packet starting in the second half of the byte stream arrives at the bridge. Packets already queued keep their scheduled times. The reverse rate stays at `--mbps`. With a rate change, `first_Mbps` and `second_Mbps` split receiver goodput at the first read reaching halfway. Both include transient effects.

In the 15 to 100 Mbit/s example, rounding the millisecond burst allowance up to whole payloads raised median second-half goodput from 21.48 to 63.69 Mbit/s for BBRv1 and from 21.23 to 60.83 Mbit/s for BBRv3. These are three runs per configuration on one Linux host with `BBR_TEST_MINIMAL=ON`. The [pacing tests](../instances/pacing.c) check the packet counts and byte credit independently of host timing.

`--queue-packets` counts waiting packets and the packet in service, excluding propagation. A full queue rejects arrivals before serialization (`queue_drops`). Random and fixed losses consume capacity (`loss_drops`). The seed resets for each sender, with one draw per forward data packet including retransmissions. Identical seeds reproduce the draws, while scheduling and segmentation can change the affected bytes, queue occupancy and total drops.

The driver schedules packets in FIFO order using IP packet sizes, the requested rate and the propagation delay. Goodput measures verified payload from the first outbound data packet to the final read on Linux. `retransmit_B` counts outbound payload beyond the stream length, including any duplicate copies. `bw_Bps` and `min_rtt_us` are the sender's final path estimates.

SYNapse also reports the final pacing rate, congestion window and cumulative bytes declared lost. The `modes` bit mask records observed states. Startup is `0x2`, Drain is `0x4`, ProbeBW is `0x8` and ProbeRTT is `0x10`. Drain can finish within one ACK.

Use these runs to check interoperability and recovery. The Python bridge, CPU scheduling, initial congestion windows, ACK behavior and the 256 KiB SYNapse send buffer all affect the measured rates. The test has no goodput threshold.
