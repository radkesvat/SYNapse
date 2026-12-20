# ACK batching

Enable `LWIP_TCP_ACK_BATCH=1` with TCP. Use the [TCP raw API](../src/include/lwip/tcp.h) from the owning context. In a threaded single-stack build, run the entire burst on the TCP/IP thread or under the core lock.

1. Call `tcp_ack_batch_begin()` and check for `ERR_OK` before starting the burst.
2. Process a bounded number of packets. Keep processing output normally. Return application receive credit only after consuming the bytes.
3. Pair a successful begin with `tcp_ack_batch_end()` on every exit path, before polling timers or yielding to the event loop. End attempts all pending ACKs. It returns `ERR_VAL` without an open batch. Nested begin and recursive flush return `ERR_INPROGRESS`.

Each eligible established connection queues at most one ACK. Output uses the current cumulative sequence and window. A successful piggyback or immediate ACK satisfies that intent. Control traffic, duplicates, out-of-order data, SACK and recovery retain their normal response paths. Progress into an existing gap requests an immediate ACK. Disconnecting or purging a PCB unlinks it before reuse.

`tcp_recved32(pcb, bytes)` returns a full delivery's receive credit in one window-update decision, including deliveries above 65,535 bytes with scaling. The original `tcp_recved()` accepts 16 bits. Neither function starts a batch. A significant update bypasses batching when the last successful wire advertisement is unknown or closed. The stack accounts for the transmitted 16-bit field and negotiated scaling. A failed output leaves ACK intent for the normal fast timer. Successful batch completion reports that the attempts ran, without implying peer delivery.

Ports implementing additional TCP recovery can veto batching with `LWIP_HOOK_TCP_ACK_BATCH_BLOCKED(pcb)`. A port may set `LWIP_HOOK_TCP_WND_UPDATE_THRESHOLD(pcb)` to tune standalone credit updates when the peer has ample advertised space. See the [packet-level tests](../test/instances/ack.c).
