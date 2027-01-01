# Independent stacks, ACK batching and TCP loss recovery

A **stack instance** owns a raw lwIP stack. A **worker** is the execution context that creates and drives it. A worker can alternate among instances, and separate workers can run their own instances concurrently. SYNapse creates no worker threads or event loops.

The [two-stack example](../contrib/examples/instances/main.c) uses two endpoints on one thread. The [parallel test](../test/instances/parallel.c) uses the same TCP and UDP addresses and ports on two threads. Both run entirely in memory.

## Choose a configuration

For private stacks driven by a main loop, start with these settings in `lwipopts.h`.

```c
#define NO_SYS 1
#define LWIP_SOCKET 0
#define LWIP_NETCONN 0
#define LWIP_MULTI_INSTANCE 1
#define SYS_LIGHTWEIGHT_PROT 0
```

Use `SYS_LIGHTWEIGHT_PROT=0` only if each stack, its buffers and its allocator are accessed solely by its owner. Keep the port's usual protection if it also handles shared resources. Set `MEM_ALIGNMENT` for the CPU, including pointer alignment. Multi-instance builds use pointer size as the default on compilers that report it.

Build the library and every caller with the same options. The [CMake](../src/Filelists.cmake) and [Make](../src/Filelists.mk) source lists include `src/core/instance.c` and `src/core/tcp_rack.c`. Include both if you maintain your own list. For BBR builds, also include the [controller, sampling and pacing sources](bbr.md#build-options). Include [lwip/instance.h](../src/include/lwip/instance.h) in the driver.

The threaded Netconn and socket APIs continue to use a single stack. Multiple instances require raw callbacks, owner-driven loopback, and the built-in timer implementation or `LWIP_TIMERS=0`. Choose timer support to match the [optional drivers](#optional-drivers). Keep `LWIP_NETIF_API`, `LWIP_TIMERS_CUSTOM` and `LWIP_NETIF_LOOPBACK_MULTITHREADING` disabled.

## Create and select a stack

1. On the owner, reserve `lwip_instance_size()` bytes of writable, disjoint storage for each stack. The size includes alignment space and depends on the enabled protocols and pool sizes.
2. With no stack selected, call `lwip_instance_create(storage, bytes, user_data)`. It initializes the stack and returns an opaque handle, or `NULL` for invalid storage, a nested creation or missing shared initialization. Keep the storage at the same address until destruction succeeds. The user pointer remains application-owned.
3. Call `lwip_instance_enter(stack)` before using raw APIs, globals such as `netif_list`, or private allocators. Pair every successful entry with one `lwip_instance_leave(stack)`. Ordinary callbacks already run in the correct scope. Use `lwip_instance_user_data(lwip_instance_current())` to recover driver state.

A scope may nest on the same instance. Selecting a different instance while one is entered returns `ERR_USE`. A foreign worker gets `ERR_ARG`. Failed entry leaves the current selection unchanged. Keep the creating worker alive until destruction and stop other users before reclaiming storage.

By default, a thread-local pointer selects the stack. All protocol state belongs to the instance. A single-context port can define `LWIP_INSTANCE_THREAD_LOCAL` to expand to nothing. A scheduler with its own local storage can instead define `LWIP_INSTANCE_SLOT()` as a stable, initially null lvalue of type `struct lwip_instance *`. The address of that slot identifies the owner for the entire stack lifetime. Give each worker a distinct slot. Never change slots inside a scope. The [cooperative scheduler test](../test/instances/slot.c) shows two owners on a single thread using [port-supplied slots](../test/instances/lwipopts.h).

Convenience formatters such as `ip4addr_ntoa()` reuse a buffer per address family on the selected instance. Outside a scope they use thread-local buffers so callers can format addresses before startup. Ports that supply `LWIP_INSTANCE_SLOT()` without `LWIP_INSTANCE_THREAD_LOCAL` get `NULL` outside a scope. The caller-buffer `_r` variants work in every case and keep the result across subsequent calls.

## Attach interfaces and drive input

Zero-initialize each `struct netif` before first use. Call `netif_add()` inside the owner scope with the appropriate input callback, for example `ip_input` for IP packets or `netif_input` for Ethernet. Publish the interface to the driver only after the add succeeds.

An interface index can be reused. A checked TCP, UDP or RAW bind validates the selected instance and current attachment before changing the PCB. Use `tcp_bind_netif_checked()`, `udp_bind_netif_checked()` or `raw_bind_netif_checked()` when failure must be visible. Pass `NULL` to detach a binding. The ordinary void APIs remain available. On a delayed handoff, check the saved attachment generation as well as the owner before injecting newly queued work. Keep the target alive until the handoff is settled.

Pass a complete pbuf chain to `lwip_instance_input(stack, packet, netif)`. It selects the stack, dispatches through the registered input callback and restores the previous scope. On `ERR_OK`, the callback has consumed the packet. On an error the caller still owns it. A private packet must be released in its original scope. Never pass a private pbuf into a different stack. To connect two stacks, copy bytes to an application queue in the output callback and deliver them later on the destination owner.

The application owns packet steering. If several workers share a device or external address, keep packets for a flow on its owner and coordinate wire tuples across workers. A port can supply `LWIP_HOOK_IP4_ID()` and `LWIP_HOOK_IP6_FRAG_ID()` to generate shared host-order packet identifiers. Otherwise the stacks maintain independent sequences. Supply safe port implementations of time, randomness and application hooks for your concurrency model.

## Timers and loopback

Read `lwip_instance_next_timeout(stack)` after input and other stack work. A result of zero requests another turn. `SYS_TIMEOUTS_SLEEPTIME_INFINITE` from `lwip/timeouts.h` means no wake is needed. A quiesced instance or a failed selection also returns that sentinel. Use a monotonic millisecond clock for `sys_now()`.

At the deadline call `lwip_instance_poll(stack, budget)` with a positive budget. Each due timer callback or loopback packet spends one unit. The stack alternates which source gets first choice, so even a budget of one allows both to progress. A callback can queue more work. Recheck the deadline and let the event loop run other ready owners before the next turn.

Input and polling reject recursive dispatch with `ERR_INPROGRESS`. Polling also refuses to run during an ACK batch. Use these entry points for packet and timer dispatch. Direct calls into the lower-level IP or timer functions bypass the event-loop contract.

With [TCP pacing](bbr.md#driving-the-pacer), use `lwip_instance_next_timeout_us()` for microsecond deadlines. Each paced output attempt spends one poll budget unit. When a regular timer or RACK deadline and a paced send are both due, the timer runs first. A still-due paced send gets the next timer opportunity, even across polls with a budget of one. The millisecond API includes these deadlines and rounds positive delays up.

Reserve space for internal timers as well as application timers in `MEMP_NUM_SYS_TIMEOUT`. Each stack has its own timer capacity, including with shared memory. `sys_timeout_try()` returns `ERR_MEM` without registering a callback when that capacity is exhausted. Cancel with `sys_untimeout()` before releasing callback arguments. If you disable built-in timers, drive the protocol timers yourself.

In a single-stack main loop, `sys_check_timeouts()` processes work due at entry. Its returned millisecond delay includes time spent in callbacks. Zero requests another turn. In a threaded build with core locking, inserting an earlier deadline wakes the TCP/IP thread, including when a new connection starts the first TCP maintenance timer.

## ACK batching

Enable `LWIP_TCP_ACK_BATCH=1` with TCP. The option works independently of multiple instances. Use the [TCP raw API](../src/include/lwip/tcp.h) from the owning context. In a threaded single-stack build, run the entire burst on the TCP/IP thread or under the core lock.

1. Call `tcp_ack_batch_begin()` and check for `ERR_OK` before starting the burst.
2. Process a bounded number of packets. Keep processing output normally. Return application receive credit only after consuming the bytes.
3. Pair a successful begin with `tcp_ack_batch_end()` on every exit path, before polling timers or yielding to the event loop. End attempts all pending ACKs. It returns `ERR_VAL` without an open batch. Nested begin and recursive flush return `ERR_INPROGRESS`.

Each eligible established connection queues at most one ACK. Output uses the current cumulative sequence and window. A successful piggyback or immediate ACK satisfies that intent. Control traffic, duplicates, out-of-order data, SACK and recovery retain their normal response paths. Progress into an existing gap requests an immediate ACK. Disconnecting or purging a PCB unlinks it before reuse.

`tcp_recved32(pcb, bytes)` returns a full delivery's receive credit in one window-update decision, including deliveries above 65,535 bytes with scaling. The original `tcp_recved()` accepts 16 bits. Neither function starts a batch. A significant update bypasses batching when the last successful wire advertisement is unknown or closed. The stack accounts for the transmitted 16-bit field and negotiated scaling. A failed output leaves ACK intent for the normal fast timer. Successful batch completion reports that the attempts ran, without implying peer delivery.

Ports implementing additional TCP recovery can veto batching with `LWIP_HOOK_TCP_ACK_BATCH_BLOCKED(pcb)`. A port may set `LWIP_HOOK_TCP_WND_UPDATE_THRESHOLD(pcb)` to tune standalone credit updates when the peer has ample advertised space. See the [packet-level tests](../test/instances/ack.c).

## TCP loss recovery

The same options work in single-stack builds, with or without a TCP/IP thread, and in owner-driven instances. Enable the parts your application needs in `lwipopts.h`.

| Option | Behavior and cost |
| --- | --- |
| `LWIP_TCP_SACK_OUT` | Report received ranges that remain in the out-of-order queue. Requires `TCP_QUEUE_OOSEQ`. Each connection stores up to `LWIP_TCP_MAX_SACK_NUM` ranges. |
| `LWIP_TCP_SACK_IN` | Use incoming selective acknowledgements to track fully delivered segments. Adds per-connection counters and a flag byte per segment. The parser shares space for four ranges across the stack. |
| `LWIP_TCP_RACK` | Use transmission times for loss detection, proportional rate reduction (PRR) and tail loss probes. Requires `LWIP_TCP_SACK_IN` and 64-bit integer types. Adds per-connection recovery and deadline state and a send timestamp per segment. |

Each option defaults to zero. The two SACK directions can be enabled independently. Either one advertises SACK permission on an active open. A passive open returns permission only when the peer offered it. A peer without SACK keeps classic duplicate-ACK recovery. With sender SACK alone the stack can discount selectively delivered data when admitting new sends outside classic recovery.

### Queued writes and window changes

A write accepted in `SYN_SENT` waits for the handshake. The sender applies the negotiated MSS and options as each queued segment reaches the head. Splitting keeps PSH and FIN on the final piece. If the interface refuses a fast retransmission, that segment may head the unsent queue while later bytes are still in flight. A new write or FIN always follows the last buffered byte, even with SACK disabled.

The peer can acknowledge a one-byte zero-window probe while the rest of the segment stays queued. The sender returns credit for that byte and uses the next unacknowledged byte for the next probe or window split. Negotiated timestamps also apply to persist and keepalive probes. See the [send-queue tests](../test/unit/tcp/test_tcp.c) and [congestion tests](../test/instances/congestion.c).

### Reading delivery reports

The sender accepts a cumulative ACK between the oldest outstanding byte and the send edge, inclusive. A repeated ACK can report new ranges. A SACK marks only whole segments that have already been sent. The sender keeps their storage until a cumulative ACK covers them because the receiver may discard out-of-order data. If a cumulative ACK stops at a segment previously reported delivered, the sender discards the stale marks.

A retransmission timeout clears the old SACK marks and requeues the outstanding segments for retry. Following [RFC 6675 §5.1](https://www.rfc-editor.org/rfc/rfc6675.html#section-5.1), the sender uses fresh SACK reports immediately. It checks both `unacked` and the previously transmitted part of `unsent`. When output reaches a SACKed retry, it moves that segment back to `unacked` without sending a packet or spending congestion or pacing credit.

With sender SACK active, new writes and FIN stay separate from a requeued tail beyond a gap. This preserves the original segment boundary even if the SACK arrives after the write. A further timeout clears the marks on both queues and sets the recovery boundary to the end of the entire transmitted range.

RACK checks whether newer transmissions have arrived while older ones are still missing. It waits for the reordering allowance before declaring a loss. RACK retries stay on the unacknowledged queue. Classic TCP uses PRR credit during RACK recovery. [BBR senders](bbr.md) use the selected controller’s congestion window and pacer during recovery. Only successful output consumes send credit and updates send history. With `LWIP_TCP_TIMESTAMPS=1`, negotiated timestamp echoes can identify a spurious first retry and restore the previous congestion window. Loss detection also works without wire timestamps. During recovery, SYNapse automatically excludes the connection from ACK batching.

### Scheduling recovery

RACK needs a monotonic millisecond clock from `sys_now()` even when TCP timestamps are disabled. With built-in timers, each connection can own one pending deadline for a reordering check or tail loss probe. The stack orders those deadlines separately from the fixed timeout pool. Recovery uses no `MEMP_NUM_SYS_TIMEOUT` entries. Releasing a connection unlinks it before its storage can be reused.

An eligible tail probe waits for twice the smoothed RTT, with a 10 ms floor. For example, with a 10 ms RTT and no further traffic the probe is due in 20 ms, even if the next TCP maintenance tick is much later. A successful new send or a cumulative ACK restarts the delay. A further probe requires a fresh RTT sample. Without one, the ordinary retransmission timeout remains available.

Owner-driven loops should recheck `lwip_instance_next_timeout()` after stack work and call `lwip_instance_poll()` at the reported deadline. Each recovery expiry consumes one budget unit. Single-stack main loops can use `sys_timeouts_sleeptime()` and `sys_check_timeouts()`. Delayed event-loop service still delays output. Ports with disabled or custom timers retain checks on `tcp_fasttmr()` at their own timer cadence. ACK-driven detection runs during input in every configuration.

See the [sender implementation](../src/core/tcp_rack.c), [packet cases](../test/instances/rack.c) and [deadline queue tests](../test/instances/rack_timer.c).

## Optional drivers

Enable `LWIP_INSTANCE_EXTRA_NETIFS=1` and include the matching sources for the bridge or 6LoWPAN drivers. In addition to core and application timers, reserve the following resources per stack.

| Driver | Requirements |
| --- | --- |
| Bridge | Reserve a free `LWIP_NUM_NETIF_CLIENT_DATA` slot. The default forwarding database in `bridgeif_fdb.c` requires timers and one timeout per bridge. A port with timers disabled can supply its own database. |
| ZEP over UDP | With timers enabled, reserve one timeout shared by all ZEP interfaces. With `LWIP_TIMERS=0`, call `lowpan6_tmr()` once per `LOWPAN6_TMR_INTERVAL` on the owner. Remove ZEP interfaces before the transport interface to which they are bound. |
| PPP | Enable timers and shared memory for the custom pools. Feed PPPoS input from the owner loop with `PPP_INPROC_IRQ_SAFE=0`. The PPP options parser, notifier and global statistics modes require a single stack. |

See the [optional interface cases](../test/instances/optional.c) and [PPP lifetime tests](../test/instances/ppp.c). Review port-specific mutable globals separately.

## Memory and shutdown

By default, the built-in heap and fixed pools live in the instance allocation. `lwippools.h` entries participate in those private pools. File-scope pools declared by an application with `LWIP_MEMPOOL_DECLARE` remain the application's responsibility. Keep `LWIP_ALLOW_MEM_FREE_FROM_OTHER_CONTEXT` off for private memory. A private built-in heap supplies its own backing and cannot use `LWIP_RAM_HEAP_POINTER`.

To share allocation capacity, set `LWIP_INSTANCE_SHARED_MEMORY=1` and `SYS_LIGHTWEIGHT_PROT=1` with protected `MEM_USE_POOLS` or a thread-safe custom allocator such as `MEM_LIBC_MALLOC`. Provide nested, cross-worker exclusion for `sys_arch_protect()` and `sys_arch_unprotect()`. Call `lwip_instance_shared_init()` once after initializing protection and before starting workers. Portable protocol state stays private. A shared buffer may outlive an instance only if its payload and finalizer also have independent lifetimes. With statistics enabled, use `lwip_instance_shared_stats()` for shared allocator counters and protect concurrent reads.

If `LWIP_ALTCP=1`, keep the handle to each outermost ALTCP connection and listener. Services that create their own listeners need a stop operation that closes them. A raw PCB cleanup cannot release a stack of wrappers. When `tcp_listen()` succeeds, it transfers the raw PCB's extension arguments to the listener. Their destruction callbacks run on final release.

For shutdown, follow this order.

1. Stop new submissions and finish active callbacks and ACK batches. Close ALTCP connections and listeners through their outermost layer. Continue input and polling until graceful closes finish. For each PPP link, close the link, release any TCP listener, UDP or RAW PCB bound to its PPP interface and call `ppp_free()`. Keep the underlying transport attached until this succeeds. If `ppp_free()` returns `ERR_USE`, release the remaining bindings and retry.
2. Outside all scopes call `lwip_instance_quiesce(stack)`. It stops input and polling. An active scope or batch returns `ERR_INPROGRESS`. Live ALTCP wrappers or PPP links return `ERR_USE` and leave polling available. The same checks apply to direct destruction.
3. Enter for owner cleanup. Detach application callbacks, release unregistered PCBs and return retained private buffers. Close exact listeners and UDP or RAW PCBs before `netif_remove_checked()`. It returns `ERR_USE` if they remain, or `ERR_INPROGRESS` during a conflicting interface operation. Leave the scope.
4. Call `lwip_instance_destroy(stack)` on its owner. Destruction releases registered protocol state and may run cleanup callbacks. Keep the driver and callback arguments alive. If private allocations remain, enter to release them, leave and retry after `ERR_INPROGRESS`. Free or reuse the caller's storage only after `ERR_OK`.
5. With shared memory, finish all workers and release every retained buffer before `lwip_instance_shared_shutdown()`. It refuses live instances and outstanding allocations visible to enabled counters. The caller must track any resources outside those counters. Finalize allocator protection last.
