# SPDX-License-Identifier: BSD-3-Clause
"""Bridge a SYNapse or Linux BBR sender to a Linux receiver on private TUNs."""
import argparse
from collections import deque
from contextlib import ExitStack
import ctypes
import errno
import fcntl
import heapq
import os
from pathlib import Path
import random
import select
import socket
import struct
import subprocess
from time import monotonic

PEER = ("192.0.2.1", 9000)
SENDER_WINDOW = 256 * 1024  # TCP_SND_BUF in test/bbr/lwipopts.h


def transfer_timeouts(args, size):
    """Return idle and overall time limits in seconds for each sender."""
    rtt = 2 * args.delay_ms / 1000
    slowest = min(args.mbps, args.step_mbps or args.mbps)
    serialization = size * 8 / (slowest * 1e6)
    # Even a fast link needs another RTT to free each send buffer's worth
    # of credit. Allow time for connection setup, ramp-up and recovery.
    windows = (size + SENDER_WINDOW - 1) // SENDER_WINDOW
    idle = 10 + 3 * rtt
    return idle, idle + 3 * max(serialization, windows * rtt)


class Link:
    """FIFO serialization. A packet leaves this queue before propagation."""

    def __init__(self, mbps, depth=0):
        self.mbps = mbps
        self.depth = depth
        self.departures = deque()
        self.drops = 0

    def enqueue(self, length, now):
        while self.departures and self.departures[0] <= now:
            self.departures.popleft()
        if self.depth and len(self.departures) >= self.depth:
            self.drops += 1
            return None
        start = self.departures[-1] if self.departures else now
        self.departures.append(start + length * 8 / (self.mbps * 1e6))
        return self.departures[-1]


def tun(stack, host):
    # Never configure a link unless the calling thread has entered a NEW
    # network namespace. Existing descriptors retain their original network.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(0x40000000):  # CLONE_NEWNET
        raise OSError(ctypes.get_errno(), "unshare(CLONE_NEWNET) failed")
    fd = os.open("/dev/net/tun", os.O_RDWR)
    stack.callback(os.close, fd)
    # TUNSETIFF, IFF_TUN | IFF_NO_PI. No offload headers or persistent device.
    fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH22x", b"syn0", 0x1001))
    subprocess.run(["ip", "addr", "add", f"192.0.2.{host}/30", "dev", "syn0"], check=True)
    subprocess.run(["ip", "link", "set", "syn0", "mtu", "1500", "up"], check=True)
    return fd


def stop(child):
    if child.poll() is None:
        child.kill()
    child.wait()
    child.stdout.close()


def run(args, name, data, stack):
    rx = tun(stack, 1)
    listener = stack.enter_context(socket.socket())
    listener.bind(PEER)
    listener.listen(1)
    server = listener
    client = None
    if name == "linux":
        tx = tun(stack, 2)
        available = Path("/proc/sys/net/ipv4/tcp_available_congestion_control").read_text()
        if "bbr" not in available.split():
            raise RuntimeError("Linux bbr is not already available in this namespace")
        client = stack.enter_context(socket.socket())
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, b"bbr")
        client.setblocking(False)
        if client.connect_ex(PEER) != errno.EINPROGRESS:
            raise RuntimeError("Linux sender could not start a connection")
    else:
        wire, endpoint = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        tx = stack.enter_context(wire).fileno()
        with endpoint:
            child = subprocess.Popen([args.sender, name, str(len(data))], stdin=endpoint,
                                     stdout=subprocess.PIPE, text=True)
        stack.callback(stop, child)

    # Draw once per outbound data packet, even when the FIFO is full.
    # Each sender starts at the same position in the random sequence.
    rng = random.Random(args.seed)
    links = {tx: Link(args.mbps, args.queue_packets), rx: Link(args.mbps)}
    queue = []
    sent = received = packets = payload = loss_drops = 0
    start = middle = end = stats = None
    idle, total = transfer_timeouts(args, len(data))
    now = monotonic()
    idle_deadline = now + idle
    deadline = now + total
    while stats is None:
        now = monotonic()
        if now >= deadline:
            raise TimeoutError(f"{name} exceeded {total:.2f} s total after {received} verified bytes")
        if now >= idle_deadline:
            raise TimeoutError(f"{name} stalled after {received} verified bytes")
        while queue and queue[0][0] <= now:
            _, dest, packet = heapq.heappop(queue)
            if os.write(dest, packet) != len(packet):
                raise RuntimeError("short packet write")

        readers = [tx, rx]
        if received < len(data):
            readers.append(server)
        if client:
            readers.append(client)
        writers = [client] if client and sent < len(data) else []
        wake = min(deadline, idle_deadline)
        if queue:
            wake = min(wake, queue[0][0])
        readable, writable, _ = select.select(readers, writers, [], max(0, wake - monotonic()))
        if writable:
            sent += client.send(data[sent:])
        if server in readable:
            if server is listener:
                server = stack.enter_context(listener.accept()[0])
            else:
                chunk = server.recv(65536)
                if not chunk or chunk != data[received:received + len(chunk)]:
                    raise RuntimeError(f"short or corrupt stream at byte {received}")
                received += len(chunk)
                # Only verified progress extends the idle deadline. Retries
                # and control traffic cannot keep a stalled stream alive.
                verified_at = monotonic()
                idle_deadline = verified_at + idle
                if args.step_mbps and middle is None and received >= len(data) // 2:
                    middle = verified_at
                    first_bytes = received
                if received == len(data):
                    end = verified_at
                    server.sendall(b"!")  # both senders must receive this receipt
        if client in readable:
            if client.recv(1) != b"!":
                raise RuntimeError("missing receiver confirmation")
            cc = client.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 16)
            if cc.rstrip(b"\0") != b"bbr":
                raise RuntimeError(f"Linux sender used {cc!r}")
            # Linux TCP_CC_INFO (26), first fields of struct tcp_bbr_info.
            info = client.getsockopt(socket.IPPROTO_TCP, 26, 20)
            lo, hi, rtt = struct.unpack_from("=III", info)
            stats = f"bw_Bps={lo + (hi << 32)} min_rtt_us={rtt}"
            break

        for source in (rx, tx):
            if source not in readable:
                continue
            packet = os.read(source, 65535)
            if not packet and source == tx and not client:
                stats = child.communicate(timeout=2)[0].strip()
                if child.returncode:
                    raise RuntimeError(f"{name} sender exited with {child.returncode}: {stats}")
                break
            if packet[0] >> 4 != 4 or packet[9] != 6:
                continue
            now = monotonic()
            drop = False
            if source == tx:
                ip_len = (packet[0] & 15) * 4
                size = len(packet) - ip_len - (packet[ip_len + 12] >> 4) * 4
                if size:
                    seq = struct.unpack_from("!I", packet, ip_len + 4)[0]
                    if start is None:
                        start, first_seq = now, seq
                    # Measure the midpoint in stream bytes. Retries must
                    # neither bring the change forward nor reverse it.
                    if args.step_mbps and (seq - first_seq) % (1 << 32) >= len(data) // 2:
                        links[tx].mbps = args.step_mbps
                    packets += 1
                    payload += size
                    drop = rng.random() < args.loss_percent / 100 or packets == args.drop
            finish = links[source].enqueue(len(packet), now)
            if finish is None:
                continue
            if drop:  # Unlike queue overflow, link loss consumes capacity.
                loss_drops += 1
                continue
            due = finish + args.delay_ms / 1000
            heapq.heappush(queue, (due, rx if source == tx else tx, packet))

    if received != len(data) or packets < args.drop or payload < received:
        raise RuntimeError("transfer or requested drop did not complete")
    if (args.drop or loss_drops) and payload == received:
        raise RuntimeError("no retransmitted data after dropping a packet")
    if args.step_mbps:
        before = 8 * first_bytes / (middle - start) / 1e6
        after = 8 * (received - first_bytes) / (end - middle) / 1e6
        stats += f" first_Mbps={before:.2f} second_Mbps={after:.2f}"
    if args.drop or args.loss_percent or args.queue_packets:
        stats += f" loss_drops={loss_drops} queue_drops={links[tx].drops}"
    goodput = 8 * received / (end - start) / 1e6
    print(f"{name} verified_B={received} goodput_Mbps={goodput:.2f} "
          f"retransmit_B={payload - received} {stats}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sender", help="path to the compiled bbr_sender")
    parser.add_argument("--linux", action="store_true", help="also run a native Linux bbr sender")
    parser.add_argument("--mib", type=int, default=1, help="payload size in MiB")
    parser.add_argument("--mbps", type=int, default=10, help="IP rate in Mbit/s per direction")
    parser.add_argument("--delay-ms", type=int, default=5, help="one-way propagation delay")
    parser.add_argument("--drop", type=int, default=0, help="drop data packet N once, 0 disables")
    parser.add_argument("--loss-percent", type=float, default=0, help="random data loss in percent")
    parser.add_argument("--seed", type=int, default=1, help="random loss seed, reset per sender")
    parser.add_argument("--step-mbps", type=int, help="forward rate after half the stream, in Mbit/s")
    parser.add_argument("--queue-packets", type=int, default=0, help="forward FIFO depth, 0 is unlimited")
    args = parser.parse_args()
    if not 1 <= args.mib <= 64 or args.mbps <= 0 or min(args.delay_ms, args.drop) < 0:
        parser.error("use 1..64 MiB, positive speed, nonnegative delay and packet number")
    if args.step_mbps is not None and args.step_mbps <= 0:
        parser.error("--step-mbps must be positive")
    if not 0 <= args.loss_percent < 100 or args.queue_packets < 0:
        parser.error("use a loss percentage in [0, 100) and nonnegative queue depth")
    if "tun" not in Path("/proc/misc").read_text().split():
        parser.error("the Linux TUN driver must already be available")
    block = bytes((i * 2654435761 >> 24) & 255 for i in range(32768))
    data = memoryview(bytearray(block) * (32 * args.mib))
    for index in range(32 * args.mib):
        struct.pack_into("!H", data, index * len(block), index)
    for name in ["bbr", "bbr3"] + (["linux"] if args.linux else []):
        with ExitStack() as stack:
            run(args, name, data, stack)


if __name__ == "__main__":
    main()
