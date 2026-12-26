#include "ngx_stream_mruby_core.h"
#include "ngx_stream_mruby_module.h"
#include "ngx_stream_mruby_async.h"
#include "../http/ngx_http_mruby_gc_roots.h"

#include <mruby/array.h>
#include <mruby/error.h>
#include <mruby/irep.h>
#include <mruby/opcode.h>
#include <mruby/proc.h>
#include <mruby/data.h>
#include <mruby/string.h>
#include <mruby/hash.h>
#include <mruby/variable.h>
#include <mruby/class.h>
#include "mruby/internal.h"

typedef struct {
  mrb_state *mrb;
  mrb_value *fiber;
  ngx_stream_session_t *s;
  ngx_int_t stream_status;
} ngx_stream_mrb_reentrant_t;

// The fiber of a stream handler, allocated from the connection pool. slot is
// its slot in the GC root holder of the mrb_state (ngx_http_mruby_gc_roots.h),
// or NGX_MRB_GC_ROOTS_NONE. The fiber takes the slot once, when it is created in
// ngx_stream_mrb_start_fiber, and releases it once: when it ends (normally or
// with an exception) or when the connection pool is destroyed while it is still
// suspended. ctx->fiber_proc and re->fiber point to the first member, so a
// mrb_value * to the fiber is also an ngx_stream_mrb_fiber_t *. A stream
// session owns the cleanup of each fiber; GC-root state is tracked on the
// fiber that was registered, not on a shared session flag.
typedef struct {
  mrb_value fiber;
  mrb_state *mrb;
  mrb_int slot;
  ngx_stream_mruby_ctx_t *ctx;
} ngx_stream_mrb_fiber_t;

static void ngx_stream_mrb_fiber_cleanup(void *data);
static void ngx_stream_mrb_wait_read_handler(ngx_event_t *rev);
static void ngx_stream_mrb_cleanup_pending_operation(ngx_stream_mruby_ctx_t *ctx);

static void ngx_stream_mrb_fiber_unregister(mrb_value *fiber_proc)
{
  ngx_stream_mrb_fiber_t *f = (ngx_stream_mrb_fiber_t *)fiber_proc;

  ngx_mrb_gc_roots_remove(f->mrb, f->slot);
  f->slot = NGX_MRB_GC_ROOTS_NONE;
}

// Whether the fiber has ended: ngx_stream_mrb_run_fiber released its slot.
static ngx_flag_t ngx_stream_mrb_fiber_ended(mrb_value *fiber_proc)
{
  return ((ngx_stream_mrb_fiber_t *)fiber_proc)->slot == NGX_MRB_GC_ROOTS_NONE;
}

// The connection gets back the read handler that it had before the code
// started to wait (see ngx_stream_mrb_wait_read_handler). A later phase that
// set a read handler of its own keeps it.
static void ngx_stream_mrb_restore_read_handler(ngx_stream_session_t *s, ngx_stream_mruby_ctx_t *ctx)
{
  if (ctx->read_handler != NULL) {
    if (s->connection->read->handler == ngx_stream_mrb_wait_read_handler) {
      s->connection->read->handler = ctx->read_handler;
    }
    ctx->read_handler = NULL;
  }
}

/*
 * Nginx::Stream::Async.sleep arms its timer before it calls Fiber.yield, and
 * Fiber.yield can raise there, for example in a block that a method written
 * in C calls ("can't cross C function boundary"). The sleep then calls
 * ngx_stream_mrb_async_wait_failed, which cancels the timer of the sleep of
 * the fiber here, without a notice, and gives the connection its read
 * handler back: nothing is left to resume. A handler that rescues the
 * exception goes on without the wait, or ends, and the session goes on to
 * its next phase. ngx_stream_mrb_fiber_end calls this too when the fiber
 * ends, for a timer that is still set then, which Nginx::Stream::Async.__sleep
 * can arm without the Fiber.yield of the sleep, and logs the notice "the
 * handler ended before its timer, the timer is cancelled". The timer of
 * another fiber of the session (a datagram of a UDP session that arrived
 * while the first one waits) stays. Returns whether a timer was cancelled.
 */
static ngx_flag_t ngx_stream_mrb_cancel_sleep(ngx_stream_session_t *s, ngx_stream_mruby_ctx_t *ctx,
                                              mrb_value *fiber_proc)
{
  ngx_stream_mrb_reentrant_t *re;

  if (!ctx->sleep.timer_set) {
    return 0;
  }
  re = ctx->sleep.data;
  if (re == NULL || re->fiber != fiber_proc) {
    return 0;
  }
  ngx_stream_mrb_cleanup_pending_operation(ctx);
  ngx_stream_mrb_restore_read_handler(s, ctx);
  return 1;
}

static void ngx_stream_mrb_fiber_end(ngx_stream_session_t *s, ngx_stream_mruby_ctx_t *ctx, mrb_value *fiber_proc)
{
  if (ngx_stream_mrb_cancel_sleep(s, ctx, fiber_proc)) {
    ngx_log_error(NGX_LOG_NOTICE, s->connection->log, 0,
                  "%s NOTICE %s:%d: the handler ended before its timer, the timer is cancelled", MODULE_NAME, __func__,
                  __LINE__);
  }
}

static mrb_value ngx_stream_mrb_run_fiber(mrb_state *mrb, mrb_value *fiber_proc, mrb_value *result)
{
  mrb_value aliving = mrb_false_value();
  mrb_value handler_result = mrb_nil_value();
  ngx_stream_mruby_ctx_t *ctx;
  ngx_stream_mruby_internal_ctx_t *ictx;
  ngx_mrb_match_state_t *outer_ms;

  ictx = mrb->ud;
  ctx = ngx_stream_mrb_get_module_ctx(mrb, ictx->s);
  ctx->fiber_proc = fiber_proc;

  // the fiber runs with $~, Regexp.last_match and $? of its session
  // (ngx_http_mruby_match_state.h)
  ctx->match_state.pool = ictx->s->connection->pool;
  outer_ms = ngx_mrb_match_state_enter(mrb, &ctx->match_state);
  handler_result = mrb_fiber_resume(mrb, *fiber_proc, 0, NULL);
  // handler_result is kept in the arena when ngx_mrb_match_state_leave
  // allocates
  ngx_mrb_match_state_leave(mrb, &ctx->match_state, outer_ms, &handler_result);
  if (mrb->exc) {
    ngx_log_error(NGX_LOG_NOTICE, ictx->s->connection->log, 0, "%s NOTICE %s:%d: fiber got the raise, leave the fiber",
                  MODULE_NAME, __func__, __LINE__);
    ngx_stream_mrb_fiber_unregister(fiber_proc);
    ngx_stream_mrb_fiber_end(ictx->s, ctx, fiber_proc);
    return mrb_false_value();
  }

  aliving = mrb_fiber_alive_p(mrb, *fiber_proc);

  if (!mrb_test(aliving)) {
    ngx_stream_mrb_fiber_unregister(fiber_proc);
    ngx_stream_mrb_fiber_end(ictx->s, ctx, fiber_proc);
    if (result != NULL) {
      *result = handler_result;
    }
  }

  return aliving;
}

mrb_value ngx_stream_mrb_start_fiber(ngx_stream_session_t *s, mrb_state *mrb, struct RProc *rproc, mrb_value *result)
{
  struct RProc *handler_proc;
  mrb_value *fiber_proc;
  ngx_stream_mrb_fiber_t *f;
  ngx_stream_mruby_ctx_t *ctx;
  ngx_pool_cleanup_t *cln;

  ctx = ngx_stream_mrb_get_module_ctx(mrb, s);
  ctx->async_handler_result = result;
  ctx->mrb = mrb;

  handler_proc = rproc;
  handler_proc->upper = NULL;
  handler_proc->e.target_class = mrb->object_class;

  // Each fiber owns its GC registration until it finishes or the session
  // ends. The connection-pool cleanup cancels a pending sleep and drops
  // the registration before the pool is destroyed.
  f = ngx_pcalloc(s->connection->pool, sizeof(ngx_stream_mrb_fiber_t));
  cln = ngx_pool_cleanup_add(s->connection->pool, 0);
  if (f == NULL || cln == NULL) {
    ngx_log_error(NGX_LOG_ERR, s->connection->log, 0, "%s ERROR %s:%d: failed to allocate the fiber", MODULE_NAME,
                  __func__, __LINE__);
    return mrb_false_value();
  }
  f->mrb = mrb;
  f->slot = NGX_MRB_GC_ROOTS_NONE;
  f->ctx = ctx;
  fiber_proc = &f->fiber;

  ngx_mrb_gc_check_memory(mrb);
  *fiber_proc = mrb_fiber_new(mrb, rproc);
  if (mrb->exc) {
    ngx_log_error(NGX_LOG_NOTICE, s->connection->log, 0,
                  "%s NOTICE %s:%d: preparing fiber got the raise, leave the fiber", MODULE_NAME, __func__, __LINE__);
    return mrb_false_value();
  }

  // Keep the fiber from GC while it can be resumed. Registered once here, per
  // fiber; ngx_stream_mrb_run_fiber drops it when the fiber ends, and
  // ngx_stream_mrb_fiber_cleanup when the connection pool is destroyed first.
  f->slot = ngx_mrb_gc_roots_add(mrb, *fiber_proc);
  cln->handler = ngx_stream_mrb_fiber_cleanup;
  cln->data = f;

  return ngx_stream_mrb_run_fiber(mrb, fiber_proc, result);
}

/*
 * A UDP session sends to its client through the listening socket, and a
 * worker that shuts down has closed its listening sockets. When the code of
 * a UDP session goes on after a wait in such a worker, what a later phase
 * sends to the client is dropped. The session takes its phases as it does
 * without the shutdown, and nothing counts as sent.
 */
static ngx_chain_t *ngx_stream_mrb_drop_send_chain(ngx_connection_t *c, ngx_chain_t *in, off_t limit)
{
  ngx_log_error(NGX_LOG_INFO, c->log, 0, "%s INFO %s:%d: no reply to the UDP client on shutdown", MODULE_NAME, __func__,
                __LINE__);
  return ngx_chain_update_sent(in, NGX_MAX_OFF_T_VALUE);
}

static ssize_t ngx_stream_mrb_drop_send(ngx_connection_t *c, u_char *buf, size_t size)
{
  ngx_log_error(NGX_LOG_INFO, c->log, 0, "%s INFO %s:%d: no reply to the UDP client on shutdown", MODULE_NAME, __func__,
                __LINE__);
  return size;
}

static void ngx_stream_mrb_drop_udp_reply_on_shutdown(ngx_connection_t *c)
{
  if (ngx_exiting && c->type == SOCK_DGRAM) {
    c->send = ngx_stream_mrb_drop_send;
    c->send_chain = ngx_stream_mrb_drop_send_chain;
  }
}

static ngx_int_t ngx_stream_mrb_post_fiber(ngx_stream_mrb_reentrant_t *re, ngx_stream_mruby_ctx_t *ctx)
{
  int ai;
  ngx_int_t rc;
  ai = mrb_gc_arena_save(re->mrb);

  ngx_stream_mruby_internal_ctx_t *ictx = re->mrb->ud;
  // re->s is the current session only until this function returns
  ngx_stream_session_t *prev_s = ictx->s;
  ictx->s = re->s;
  ictx->stream_status = re->stream_status;

  if (re->fiber != NULL) {
    if (mrb_test(ngx_stream_mrb_run_fiber(re->mrb, re->fiber, ctx->async_handler_result))) {
      mrb_gc_arena_restore(re->mrb, ai);
      ictx->s = prev_s;
      return NGX_DONE;
    } else {
      // ngx_stream_mrb_run_fiber has dropped the finished fiber from the GC root
      re->fiber = NULL;
    }

    if (re->mrb->exc) {
      ngx_stream_mruby_raise_error(re->mrb, mrb_obj_value(re->mrb->exc), re->s);
      // all sessions of the stream {} block share this mrb_state: clear the
      // exception and restore the arena as ngx_stream_mruby_handler does, or
      // ngx_stream_mrb_start_fiber finds the exception in the next session
      // and aborts that session with it
      re->mrb->exc = NULL;
      mrb_gc_arena_restore(re->mrb, ai);
      ictx->s = prev_s;
      return NGX_ABORT;
    }

  } else {
    ngx_log_error(NGX_LOG_NOTICE, re->s->connection->log, 0, "%s NOTICE %s:%d: unexpected error, fiber missing",
                  MODULE_NAME, __func__, __LINE__);
    ictx->s = prev_s;
    return NGX_ABORT;
  }

  mrb_gc_arena_restore(re->mrb, ai);
  ictx->s = prev_s;

  /*
   * The result of the code of this session, taken before the later phases
   * run. They can run the code of another session, which sets
   * ictx->stream_status: the directive pass starts a session of another
   * server on the same connection. They can also end the connection, and re,
   * ctx and the session are in its pool, so nothing reads them after the
   * phases.
   */
  rc = ictx->stream_status;
  ngx_stream_mrb_drop_udp_reply_on_shutdown(re->s->connection);
  if (rc == NGX_DECLINED) {
    re->s->phase_handler++;
    ngx_stream_core_run_phases(re->s);
  }
  return rc;
}

/*
 * The read handler of a TCP connection while its code waits in
 * Nginx::Stream::Async.sleep. nginx keeps the read side of the connection
 * armed during the access phase on a listen with proxy_protocol, and calls its
 * read handler when worker_shutdown_timeout expires. The bytes that the client
 * sends during the wait stay unread, for the phase that comes after the code
 * (proxy_pass reads them), as ngx_http_block_reading leaves the bytes of an
 * HTTP request: they run neither the phases (which would start the code
 * again) nor nginx's reader of the PROXY header. With the event methods that
 * report a read event until the bytes are read (select, poll), the read event
 * is removed until the code resumes. When nginx has set c->close, the session
 * ends; the cleanup of the fiber cancels the timer of the sleep.
 */
static void ngx_stream_mrb_wait_read_handler(ngx_event_t *rev)
{
  ngx_connection_t *c = rev->data;
  ngx_stream_session_t *s = c->data;

  if (c->close) {
    ngx_log_error(NGX_LOG_INFO, c->log, 0, "%s INFO %s:%d: the session ends during the wait of its code", MODULE_NAME,
                  __func__, __LINE__);
    ngx_stream_finalize_session(s, NGX_STREAM_OK);
    return;
  }

  if ((ngx_event_flags & NGX_USE_LEVEL_EVENT) && rev->active) {
    if (ngx_del_event(rev, NGX_READ_EVENT, 0) != NGX_OK) {
      ngx_stream_finalize_session(s, NGX_STREAM_INTERNAL_SERVER_ERROR);
    }
  }
}

static void ngx_stream_mrb_timer_handler(ngx_event_t *ev)
{
  ngx_stream_mrb_reentrant_t *re;
  ngx_stream_mruby_ctx_t *ctx;
  ngx_stream_session_t *s;
  ngx_stream_core_main_conf_t *cmcf;
  ngx_int_t rc;

  re = ev->data;
  // re is allocated from the connection pool, which the finalization below
  // destroys
  s = re->s;
  ctx = ngx_stream_mrb_get_module_ctx(NULL, s);

  // the code resumes: the connection gets back the read handler that it had
  // before the wait (ngx_stream_mrb_async_sleep sets it again if the code
  // waits again). A later phase that set a read handler of its own, after
  // code that armed the timer without waiting, keeps it.
  ngx_stream_mrb_restore_read_handler(s, ctx);

  // ngx_stream_mrb_fiber_end, when the fiber ends, and
  // ngx_stream_mrb_async_wait_failed, when the Fiber.yield of the sleep
  // raises, cancel the timer of the sleep, so this check is only a guard: the
  // timer resumes only a fiber that waits for it
  if (re->fiber != NULL && ngx_stream_mrb_fiber_ended(re->fiber)) {
    ngx_log_error(NGX_LOG_NOTICE, s->connection->log, 0,
                  "%s NOTICE %s:%d: the handler ended before its timer, nothing to resume", MODULE_NAME, __func__,
                  __LINE__);
    return;
  }

  rc = ngx_stream_mrb_post_fiber(re, ctx);

  /*
   * The checker of the access phase (ngx_stream_core_generic_phase) got the
   * NGX_DONE of ngx_stream_mruby_handler when the fiber first waited, so the
   * result of the code after the sleep is handled here, as that checker
   * handles the result of a handler that does not wait.
   * ngx_stream_mrb_post_fiber has run the phases for NGX_DECLINED already, and
   * NGX_DONE means that the fiber waits again.
   */
  if (rc == NGX_DECLINED || rc == NGX_DONE || rc == NGX_AGAIN) {
    return;
  }

  if (rc == NGX_OK) {
    cmcf = ngx_stream_get_module_main_conf(s, ngx_stream_core_module);
    s->phase_handler = cmcf->phase_engine.handlers[s->phase_handler].next;
    ngx_stream_core_run_phases(s);
    return;
  }

  if (rc == NGX_ERROR) {
    rc = NGX_STREAM_INTERNAL_SERVER_ERROR;
  }

  ngx_stream_finalize_session(s, rc);
}

static void ngx_stream_mrb_cleanup_pending_operation(ngx_stream_mruby_ctx_t *ctx)
{
  if (ctx->cleanup) {
    ctx->cleanup(ctx);
    ctx->cleanup = NULL;
  }
}

static void ngx_stream_mrb_async_sleep_cleanup(void *data)
{
  ngx_stream_mruby_ctx_t *ctx = (ngx_stream_mruby_ctx_t *)data;

  if (ctx->sleep.timer_set) {
    ngx_del_timer(&ctx->sleep);
  }
}

// Runs from the per-fiber connection pool cleanup registered in
// ngx_stream_mrb_start_fiber, when the connection pool is destroyed with the
// fiber still suspended (a worker shutting down or a configuration reload, or a
// connection timeout, or another datagram of the same UDP session ending it).
// It cancels a pending Async.sleep timer (through the sleep cleanup) so the
// timer does not fire on the freed pool and read freed memory, and it drops the
// fiber from the GC root so it does not stay protected for the worker's life
// after the session is gone. A client that closes during a TCP sleep does not
// reach the freed-timer path: nginx defers the close until the handler resumes.
// The pool runs the cleanups before it frees ctx, the fiber struct and the
// sleep event; cancelling the single ctx->sleep timer again from another
// fiber's cleanup of the same session is idempotent.
static void ngx_stream_mrb_fiber_cleanup(void *data)
{
  ngx_stream_mrb_fiber_t *f = (ngx_stream_mrb_fiber_t *)data;

  ngx_stream_mrb_cleanup_pending_operation(f->ctx);
  ngx_stream_mrb_fiber_unregister(&f->fiber);
}

static mrb_value ngx_stream_mrb_async_sleep(mrb_state *mrb, mrb_value self)
{
  mrb_int timer;
  u_char *p;
  ngx_stream_mrb_reentrant_t *re;
  ngx_stream_mruby_ctx_t *ctx;
  ngx_stream_mruby_internal_ctx_t *ictx;
  ngx_stream_session_t *s;

  mrb_get_args(mrb, "i", &timer);

  if (timer <= 0) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "value of the timer must be a positive number");
  }

  s = ngx_stream_mrb_get_session_or_raise(mrb);
  ictx = mrb->ud;
  p = ngx_palloc(s->connection->pool, sizeof(ngx_event_t) + sizeof(ngx_stream_mrb_reentrant_t));
  re = (ngx_stream_mrb_reentrant_t *)(p + sizeof(ngx_event_t));
  re->mrb = mrb;

  re->s = s;
  re->stream_status = ictx->stream_status;

  ctx = ngx_stream_mrb_get_module_ctx(mrb, s);
  // The fiber remains a GC root from ngx_stream_mrb_start_fiber until it
  // finishes or the connection-pool cleanup cancels it.
  re->fiber = ctx->fiber_proc;

  ctx->sleep.handler = ngx_stream_mrb_timer_handler;
  ctx->sleep.data = re;
  ctx->sleep.log = ngx_cycle->log;

  ngx_stream_mrb_cleanup_pending_operation(ctx);
  ctx->cleanup = ngx_stream_mrb_async_sleep_cleanup;

  // A TCP connection reads nothing while the code waits
  // (ngx_stream_mrb_wait_read_handler). A UDP session keeps its read handler;
  // ngx_stream_mruby_handler leaves its pending sleep in place when nginx
  // delivers another datagram of the same session.
  if (s->connection->type == SOCK_STREAM && s->connection->read->handler != ngx_stream_mrb_wait_read_handler) {
    ctx->read_handler = s->connection->read->handler;
    s->connection->read->handler = ngx_stream_mrb_wait_read_handler;
  }

  ngx_add_timer(&ctx->sleep, (ngx_msec_t)timer);
  return self;
}

/*
 * Nginx::Stream::Async.sleep calls this when its Fiber.yield raised, before
 * it raises the exception again: the wait did not begin. The timer of that
 * sleep is cancelled, and the connection gets its read handler back, as when
 * the fiber ends (ngx_stream_mrb_fiber_end). A later Fiber.yield that waits
 * for nothing then leaves the session as it does without the failed sleep.
 */
static mrb_value ngx_stream_mrb_async_wait_failed(mrb_state *mrb, mrb_value self)
{
  ngx_stream_mruby_internal_ctx_t *ictx = mrb->ud;
  ngx_stream_mruby_ctx_t *ctx;

  if (ictx == NULL || ictx->s == NULL) {
    return self;
  }
  ctx = ngx_stream_mrb_get_module_ctx(NULL, ictx->s);
  if (ctx != NULL && ctx->fiber_proc != NULL) {
    ngx_stream_mrb_cancel_sleep(ictx->s, ctx, ctx->fiber_proc);
  }
  return self;
}

void ngx_stream_mrb_async_class_init(mrb_state *mrb, struct RClass *class)
{
  struct RClass *class_nginx_async = mrb_define_class_under(mrb, class, "Async", mrb->object_class);
  mrb_define_class_method(mrb, class_nginx_async, "__sleep", ngx_stream_mrb_async_sleep, MRB_ARGS_REQ(1));
  mrb_define_class_method(mrb, class_nginx_async, "__wait_failed", ngx_stream_mrb_async_wait_failed, MRB_ARGS_NONE());
}
