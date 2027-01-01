/**
 * @file
 * Independent raw API stacks for caller-driven event loops.
 */
#ifndef LWIP_HDR_INSTANCE_H
#define LWIP_HDR_INSTANCE_H
#include "lwip/opt.h"
#if LWIP_MULTI_INSTANCE || defined(__DOXYGEN__)
#include "lwip/err.h"

#ifdef __cplusplus
extern "C" {
#endif

struct netif;
struct pbuf;

/**
 * @defgroup lwip_instances Independent stack instances
 * @ingroup lwip_nosys
 * Enable LWIP_MULTI_INSTANCE and NO_SYS for owner-driven raw stacks.
 * The creating worker owns the instance for its full lifetime. Workers
 * may run concurrently or alternate stacks on a single event loop.
 * See doc/instances.md and contrib/examples/instances/main.c.
 * @{
 */

/** Opaque handle into storage provided by the caller. */
typedef struct lwip_instance lwip_instance_t;

/* A single-context port may define LWIP_INSTANCE_THREAD_LOCAL to be empty. */
#if !defined(LWIP_INSTANCE_SLOT) && !defined(LWIP_INSTANCE_THREAD_LOCAL)
#if defined(_MSC_VER)
#define LWIP_INSTANCE_THREAD_LOCAL __declspec(thread)
#elif defined(__cplusplus) && (__cplusplus >= 201103L)
#define LWIP_INSTANCE_THREAD_LOCAL thread_local
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
#define LWIP_INSTANCE_THREAD_LOCAL _Thread_local
#elif defined(__GNUC__)
#define LWIP_INSTANCE_THREAD_LOCAL __thread
#else
#error "Provide LWIP_INSTANCE_THREAD_LOCAL for this port"
#endif
#endif

#if LWIP_INSTANCE_SHARED_MEMORY || defined(__DOXYGEN__)
/** For LWIP_INSTANCE_SHARED_MEMORY, call once after initializing the
 * port's protection primitive and before starting any workers. */
err_t lwip_instance_shared_init(void);

/** Call exclusively after stopping workers and releasing shared buffers.
 * Returns ERR_USE if a stack or a tracked allocation is still live. */
err_t lwip_instance_shared_shutdown(void);
#endif

/** Required storage in bytes, including alignment slack. */
size_t lwip_instance_size(void);

/** Create a stack on the current worker with no other stack selected.
 * Keep the disjoint, writable storage at a fixed address until destruction
 * succeeds. Returns NULL on invalid storage, a nested creation or missing
 * shared initialization. The application owns the user pointer. */
lwip_instance_t *lwip_instance_create(void *storage, size_t size, void *user_data);

/** Get the application pointer, or NULL for a NULL instance. */
void *lwip_instance_user_data(const lwip_instance_t *instance);

/** Enter a scope for ordinary raw API calls. Same-stack scopes can nest.
 * ERR_ARG (wrong owner) and ERR_USE (another stack selected or nesting
 * limit reached) leave the selection unchanged. */
err_t lwip_instance_enter(lwip_instance_t *instance);

/** Leave exactly one successfully entered scope. */
void lwip_instance_leave(lwip_instance_t *instance);

/** Return the selected stack, or NULL outside a scope. */
lwip_instance_t *lwip_instance_current(void);

/** Select the stack and dispatch a packet through the registered interface
 * input callback. The caller releases the packet on error. */
err_t lwip_instance_input(lwip_instance_t *instance, struct pbuf *packet, struct netif *input);

/** Select the stack and process up to budget timer callbacks or loopback
 * packets. Use a positive budget. Finish ACK batches before polling. */
err_t lwip_instance_poll(lwip_instance_t *instance, unsigned budget);

/** Milliseconds until the next poll. Zero requests another turn.
 * SYS_TIMEOUTS_SLEEPTIME_INFINITE means no wake is needed, the stack
 * has quiesced or selection failed. */
u32_t lwip_instance_next_timeout(lwip_instance_t *instance);

#if (LWIP_TCP && LWIP_TCP_PACING) || defined(__DOXYGEN__)
/** Like lwip_instance_next_timeout(), in microseconds, including pacing
 * deadlines. Returns SYS_TIMEOUTS_SLEEPTIME_INFINITE_US for no wakeup.
 * Service the deadline with lwip_instance_poll() as usual. */
u64_t lwip_instance_next_timeout_us(lwip_instance_t *instance);
#endif

/** Stop input and polling outside all scopes and batches. Close each ALTCP
 * connection and listener through its outermost layer and free PPP links
 * first. Live wrappers or links return ERR_USE and leave polling available.
 * A quiesced stack can still be entered for owner cleanup. */
err_t lwip_instance_quiesce(lwip_instance_t *instance);

/** Quiesce and release protocol state. On ERR_INPROGRESS after quiescence,
 * release outstanding private allocations in an owner scope and retry.
 * Reuse the caller's storage only after ERR_OK. */
err_t lwip_instance_destroy(lwip_instance_t *instance);

/** @} */

#ifdef __cplusplus
}
#endif
#endif /* LWIP_MULTI_INSTANCE */
#endif /* LWIP_HDR_INSTANCE_H */
