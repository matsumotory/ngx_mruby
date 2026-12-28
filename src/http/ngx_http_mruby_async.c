/*
// ngx_http_mruby_async.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_http_mruby_async.h"

#include "ngx_http_mruby_core.h"
#include "ngx_http_mruby_gc_roots.h"
#include "ngx_http_mruby_module.h"
#include "ngx_http_mruby_request.h"
#include "ngx_http_mruby_var.h"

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
#include <mruby/internal.h>

// no header of nginx declares it
extern ngx_module_t ngx_http_copy_filter_module;

typedef struct {
  mrb_state *mrb;
  mrb_value *fiber;
  ngx_http_request_t *r;
  ngx_uint_t fiber_prev_status;
  ngx_http_request_t *sr;
  // the number that the fiber had in armed when this timer or subrequest
  // was armed (ngx_mrb_fiber_waits_for)
  ngx_uint_t armed;
} ngx_mrb_reentrant_t;

typedef struct {
  ngx_mrb_reentrant_t *re;
  ngx_str_t *uri;
  // the post handler has run for the end of the subrequest
  ngx_flag_t done;
} ngx_mrb_async_http_ctx_t;

/*
 * The fiber of a handler, allocated from the request pool. slot is its slot in
 * the GC root holder of the mrb_state (ngx_http_mruby_gc_roots.h), or
 * NGX_MRB_GC_ROOTS_NONE. The fiber takes the slot once, when it yields for the
 * first time, and releases it once: when it ends, normally or with an
 * exception, or when the request pool is destroyed while the fiber is still
 * suspended. Most fibers end without a yield and take none.
 * ctx->fiber_proc and re->fiber point to the first member. kind is the handler that runs the fiber, also
 * when a timer or a subrequest resumes it. armed counts the timers and
 * subrequests that the handler armed; the last one is what the fiber waits
 * for when it yields. armed_sleep says whether that one is a timer, timer is
 * the event of the last timer, and yielded is the value of armed at the last
 * yield of the fiber. When the Fiber.yield of a sleep or a subrequest raises,
 * the fiber waits for none of them (ngx_mrb_async_wait_failed). phase_handler,
 * ignores_events and ctx are for an mruby_set handler that waits
 * (ngx_mrb_fiber_holds_request). So are result and set_var_target: the
 * handlers after it can run while it waits, another mruby_set handler among
 * them.
 */
typedef struct {
  mrb_value fiber;
  mrb_state *mrb;
  mrb_int slot;
  ngx_http_mruby_handler_kind_t kind;
  ngx_uint_t armed;
  ngx_flag_t armed_sleep;
  ngx_event_t *timer;
  ngx_uint_t yielded;
  // r->phase_handler of the phase handler that waits for this fiber,
  // NGX_MRB_NO_PHASE_WAITS, or NGX_CONF_UNSET when it is not known
  ngx_int_t phase_handler;
  // the write event handler that ignores events was installed for this fiber
  ngx_flag_t ignores_events;
  // the module context of the location whose handler runs the fiber
  ngx_http_mruby_ctx_t *ctx;
  // r->header_sent when the fiber yielded for the first time
  ngx_flag_t header_sent;
  // r->error_page when the handler started
  ngx_flag_t error_page;
  // the fiber is that of an mruby_set handler that nginx does not wait for
  // (ngx_mrb_fiber_holds_request)
  ngx_flag_t detached;
  // where the value of the code goes when the fiber ends, and the variable of
  // an mruby_set handler, which gets it after a sleep
  mrb_value *result;
  ngx_str_t set_var_target;
  // the local URI of Nginx.redirect, until the handler has ended, or NULL
  ngx_http_mruby_redirect_t *redirect;
} ngx_mrb_fiber_t;

#define NGX_MRB_NO_PHASE_WAITS -2

// Whether Nginx::Async may suspend the fiber of this kind of handler. nginx
// resumes it for mruby_set and the post_read, server_rewrite, rewrite,
// access and content handlers (see ngx_http_mruby_handler_kind_t).
static ngx_flag_t ngx_mrb_handler_can_wait(ngx_http_mruby_handler_kind_t kind)
{
  switch (kind) {
  case NGX_HTTP_MRUBY_HANDLER_SET:
  case NGX_HTTP_MRUBY_HANDLER_POST_READ:
  case NGX_HTTP_MRUBY_HANDLER_SERVER_REWRITE:
  case NGX_HTTP_MRUBY_HANDLER_REWRITE:
  case NGX_HTTP_MRUBY_HANDLER_ACCESS:
  case NGX_HTTP_MRUBY_HANDLER_CONTENT:
    return 1;
  default:
    return 0;
  }
}

// Makes nginx evaluate $request_body and $request_body_file again at their next
// use when it has kept "no value" of them, which is the value of a time before
// nginx has read the body, or of a subrequest without a body, which shares the
// variables of the request that made it.
static ngx_inline void ngx_mrb_forget_missing_body(ngx_http_request_t *r, ngx_http_mruby_main_conf_t *mmcf)
{
  ngx_uint_t i;

  for (i = 0; i < mmcf->body_variables; i++) {
    if (r->variables[mmcf->body_indexes[i]].not_found) {
      ngx_http_mruby_forget_variable(r, mmcf->body_indexes[i]);
    }
  }
}

/*
 * Makes nginx evaluate the variables again whose values the code of a handler
 * can have read too early. nginx keeps the value of a variable that something
 * in the configuration refers to, and the later handlers, an upstream and the
 * access log would get that value.
 * - The body: proxy_pass, for example, may read it after the handler.
 * - The address of the client: nginx's realip module replaces that of the peer
 *   in the post_read phase, after the handlers of ngx_mruby, which are
 *   registered later, and in the preaccess phase of a location with a
 *   set_real_ip_from of its own. A redirect, error_page or try_files can lead
 *   to such a location after any handler, until the response header is sent.
 */
static void ngx_mrb_forget_early_values(ngx_http_request_t *r, ngx_http_mruby_main_conf_t *mmcf)
{
  ngx_uint_t i;

  ngx_mrb_forget_missing_body(r, mmcf);

  if (mmcf->address_variables != 0 && !r->main->header_sent) {
    for (i = 0; i < mmcf->address_variables; i++) {
      ngx_http_mruby_forget_variable(r, mmcf->address_indexes[i]);
    }
  }
}

// The name of a handler that cannot wait, for messages.
static const char *ngx_mrb_handler_kind_name(ngx_http_mruby_handler_kind_t kind)
{
  switch (kind) {
  case NGX_HTTP_MRUBY_HANDLER_LOG:
    return "a log handler";
  case NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER:
    return "a header filter";
  case NGX_HTTP_MRUBY_HANDLER_BODY_FILTER:
    return "a body filter";
  default:
    return "a context without a request handler";
  }
}

/*
 * Returns the current request, or raises a RuntimeError when there is no
 * current request or the handler that runs now cannot wait, as an mruby_set
 * handler that has called Nginx.redirect with a local URI.
 * Nginx::Async.sleep and Nginx::Async::HTTP.sub_request call it before they
 * arm a timer or post a subrequest, so a refused call leaves nothing behind
 * that could touch the request later.
 */
static ngx_http_request_t *ngx_mrb_async_request(mrb_state *mrb, const char *method)
{
  ngx_http_request_t *r;
  ngx_http_mruby_ctx_t *ctx;

  r = ngx_mrb_get_request_or_raise(mrb);
  ctx = ngx_mrb_http_get_module_ctx(mrb, r);
  if (ctx->async_subrequest_resuming) {
    mrb_raisef(mrb, E_RUNTIME_ERROR, "%s is not available while the response of a subrequest resumes the handler",
               method);
  }
  if (!ngx_mrb_handler_can_wait(ctx->handler_kind)) {
    mrb_raisef(mrb, E_RUNTIME_ERROR, "%s is not available in %s", method, ngx_mrb_handler_kind_name(ctx->handler_kind));
  }
  // nginx goes on with the directives after mruby_set while the handler waits,
  // and one of them could answer the request in the place of the other location
  if (ctx->handler_kind == NGX_HTTP_MRUBY_HANDLER_SET && ngx_mrb_async_redirect_deferred(ctx)) {
    mrb_raisef(mrb, E_RUNTIME_ERROR,
               "%s is not available in an mruby_set handler after Nginx.redirect with a local URI", method);
  }

  return r;
}

static void ngx_mrb_fiber_unregister(mrb_value *fiber_proc)
{
  ngx_mrb_fiber_t *f = (ngx_mrb_fiber_t *)fiber_proc;

  ngx_mrb_gc_roots_remove(f->mrb, f->slot);
  f->slot = NGX_MRB_GC_ROOTS_NONE;
}

static void ngx_mrb_fiber_cleanup(void *data)
{
  ngx_mrb_fiber_unregister(data);
}

/*
 * Whether the fiber waits for the timer or the subrequest of re:
 * - it has yielded, so its slot keeps it from the GC, and it has not ended;
 * - re is the last timer or subrequest that its handler armed.
 * Nginx::Async.sleep and Nginx::Async::HTTP.sub_request arm the timer or post
 * the subrequest before they call Fiber.yield, and Fiber.yield can raise
 * there, for example in a block that a method written in C calls ("can't
 * cross C function boundary"). They then call ngx_mrb_async_wait_failed,
 * which deletes the timer of the sleep and moves armed past the number of
 * the wait, so the timer does not expire. The subrequest still runs to its
 * end. When the handler has ended, with that exception or after it rescued
 * it, ngx_mrb_run_fiber has released the slot, and the end of the subrequest
 * does not resume the fiber. A timer that Nginx::Async.__sleep armed without
 * the Fiber.yield of Nginx::Async.sleep can still expire after the handler
 * has ended, and is treated in the same way. A handler that rescues the
 * exception goes on, and can wait for another timer or subrequest: then only
 * that timer or subrequest resumes it.
 * When an mruby_set handler has ended the request (ngx_mrb_async_end_request),
 * the handlers that still wait have ended with it.
 */
static ngx_flag_t ngx_mrb_fiber_ended(ngx_mrb_reentrant_t *re)
{
  ngx_mrb_fiber_t *f = (ngx_mrb_fiber_t *)re->fiber;

  return f->slot == NGX_MRB_GC_ROOTS_NONE || f->ctx->async_request_ended;
}

static ngx_flag_t ngx_mrb_fiber_waits_for(ngx_mrb_reentrant_t *re)
{
  return !ngx_mrb_fiber_ended(re) && ((ngx_mrb_fiber_t *)re->fiber)->armed == re->armed;
}

/*
 * For ngx_mrb_fiber_waits_for: the timer (sleep) or subrequest re of the request
 * r is the last one that the handler of the fiber armed.
 */
static void ngx_mrb_fiber_arm(ngx_mrb_reentrant_t *re, ngx_http_request_t *r, ngx_event_t *timer)
{
  ngx_mrb_fiber_t *f = (ngx_mrb_fiber_t *)re->fiber;

  re->fiber_prev_status = r->headers_out.status;
  if (f == NULL) {
    re->armed = 0;
    return;
  }
  re->armed = ++f->armed;
  f->armed_sleep = timer != NULL;
  f->timer = timer;
}

/*
 * Nginx.redirect with a local URI. The internal redirect is made when the
 * handler has ended (ngx_mrb_internal_redirect), and this keeps what it needs.
 * Made inside the call, it would run the phases of the other location inside
 * the Ruby code of the handler: no handler of that location could wait, and
 * nginx would get the result of this handler as well.
 *
 * The first call of a handler counts. A log handler runs when the response is
 * out and the request is about to be freed, and an mruby_set handler that
 * nginx does not wait for while its request is elsewhere, so neither can end
 * with an internal redirect. The output filters have a redirect of their own
 * (ngx_mrb_filter_redirect).
 */
void ngx_mrb_async_defer_redirect(mrb_state *mrb, ngx_http_request_t *r, ngx_str_t *uri)
{
  ngx_http_mruby_ctx_t *ctx = ngx_mrb_http_get_module_ctx(mrb, r);
  ngx_mrb_fiber_t *f = (ngx_mrb_fiber_t *)ctx->fiber_proc;
  ngx_http_mruby_redirect_t *redirect;

  if (ctx->handler_kind == NGX_HTTP_MRUBY_HANDLER_NONE || f == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx.redirect with a local URI is not available without a running handler fiber");
  }
  if (!ngx_mrb_handler_can_wait(ctx->handler_kind)) {
    mrb_raisef(mrb, E_RUNTIME_ERROR, "Nginx.redirect with a local URI is not available in %s",
               ngx_mrb_handler_kind_name(ctx->handler_kind));
  }
  if (f->detached) {
    mrb_raise(mrb, E_RUNTIME_ERROR,
              "Nginx.redirect with a local URI is not available in an mruby_set handler that nginx does not wait for");
  }
  if (f->redirect != NULL) {
    return;
  }

  redirect = ngx_palloc(r->pool, sizeof(ngx_http_mruby_redirect_t));
  if (redirect == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  redirect->uri = *uri;
  redirect->args = r->args;
  f->redirect = redirect;
}

// Whether the handler whose fiber ran last has called Nginx.redirect with a
// local URI.
ngx_flag_t ngx_mrb_async_redirect_deferred(ngx_http_mruby_ctx_t *ctx)
{
  return ctx->fiber_proc != NULL && ((ngx_mrb_fiber_t *)ctx->fiber_proc)->redirect != NULL;
}

// The internal redirect of the handler that has ended, or NULL. It is given
// once.
ngx_http_mruby_redirect_t *ngx_mrb_async_take_redirect(ngx_http_mruby_ctx_t *ctx)
{
  ngx_mrb_fiber_t *f = (ngx_mrb_fiber_t *)ctx->fiber_proc;
  ngx_http_mruby_redirect_t *redirect;

  if (f == NULL) {
    return NULL;
  }

  redirect = f->redirect;
  f->redirect = NULL;
  return redirect;
}

mrb_value ngx_mrb_start_fiber(ngx_http_request_t *r, mrb_state *mrb, struct RProc *rproc, mrb_value *result,
                              ngx_http_mruby_handler_kind_t kind)
{
  struct RProc *handler_proc;
  mrb_value *fiber_proc;
  ngx_mrb_fiber_t *f;
  ngx_pool_cleanup_t *cln;
  ngx_http_mruby_ctx_t *ctx;

  ctx = ngx_mrb_http_get_module_ctx(mrb, r);
  // no fiber of an earlier handler when this one does not start
  ctx->fiber_proc = NULL;

  handler_proc = rproc;
  handler_proc->upper = NULL;
  handler_proc->e.target_class = mrb->object_class;

  f = ngx_pcalloc(r->pool, sizeof(ngx_mrb_fiber_t));
  cln = ngx_pool_cleanup_add(r->pool, 0);
  if (f == NULL || cln == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: failed to allocate the fiber", MODULE_NAME,
                  __func__, __LINE__);
    // ngx_mrb_run reads a fiber that is not alive and has no exception as a
    // finished handler; with this status ngx_mrb_finalize_rputs returns 500,
    // as it does after an exception
    r->headers_out.status = NGX_HTTP_INTERNAL_SERVER_ERROR;
    return mrb_false_value();
  }
  f->mrb = mrb;
  f->slot = NGX_MRB_GC_ROOTS_NONE;
  f->kind = kind;
  f->phase_handler = NGX_CONF_UNSET;
  f->error_page = r->error_page;
  f->ctx = ctx;
  f->result = result;
  if (kind == NGX_HTTP_MRUBY_HANDLER_SET) {
    f->set_var_target = ctx->set_var_target;
  }
  fiber_proc = &f->fiber;

  ngx_mrb_gc_check_memory(mrb);
  *fiber_proc = mrb_fiber_new(mrb, rproc);
  if (mrb->exc) {
    ngx_log_error(NGX_LOG_NOTICE, r->connection->log, 0,
                  "%s NOTICE %s:%d: preparing fiber got the raise, leave the fiber", MODULE_NAME, __func__, __LINE__);
    return mrb_false_value();
  }

  cln->handler = ngx_mrb_fiber_cleanup;
  cln->data = f;

  return ngx_mrb_run_fiber(mrb, fiber_proc, result);
}

static mrb_value ngx_mrb_fiber_resume_body(mrb_state *mrb, void *fiber_proc)
{
  return mrb_fiber_resume(mrb, *(mrb_value *)fiber_proc, 0, NULL);
}

mrb_value ngx_mrb_run_fiber(mrb_state *mrb, mrb_value *fiber_proc, mrb_value *result)
{
  ngx_http_request_t *r = ngx_mrb_get_request();
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  mrb_value aliving = mrb_false_value();
  mrb_value handler_result = mrb_nil_value();
  ngx_http_mruby_ctx_t *ctx;
  ngx_mrb_fiber_t *f = (ngx_mrb_fiber_t *)fiber_proc;
  ngx_http_mruby_handler_kind_t outer_kind;
  ngx_mrb_match_state_t *ms, *outer_ms;
  mrb_bool raised;

  ctx = ngx_mrb_http_get_module_ctx(mrb, r);
  ctx->fiber_proc = fiber_proc;

  // The set directive of nginx or a subrequest, for example, may have read the
  // variables of the body before nginx had read it.
  ngx_mrb_forget_missing_body(r, mmcf);

  // Nginx::Async reads the kind of the handler whose fiber runs now. The kind
  // that was set before comes back when this fiber ends or yields, so Ruby
  // code that runs for the request outside a handler fiber sees
  // NGX_HTTP_MRUBY_HANDLER_NONE, for example the to_s that ngx_mrb_run calls
  // on the result of mruby_set.
  outer_kind = ctx->handler_kind;
  ctx->handler_kind = f->kind;
  // The fiber runs with $~, Regexp.last_match and $? of its request, and they
  // go back to the request when it ends or yields. ms stays the record of
  // this context also when the fiber gives the request a new one.
  ms = &ctx->match_state;
  ms->pool = r->pool;
  outer_ms = ngx_mrb_match_state_enter(mrb, ms);
  // mruby passes an exception that ends a fiber resumed from C by longjmp to
  // the innermost mrb_vm_exec or mrb_protect_error, if one runs (mrb->jmp is
  // set); otherwise it returns with mrb->exc set. When this fiber runs inside
  // another one, that longjmp would leave through the nginx functions between
  // the two, and nginx would not finish the request. ngx_mruby runs no
  // handler inside another one: Nginx.redirect waits for the end of the
  // handler. mrb_protect_error stops the exception here all the same; it
  // clears mrb->exc, which the callers read, so set it again. A handler that
  // nginx runs directly needs no protection, and skips its cost.
  if (mrb->jmp == NULL) {
    handler_result = mrb_fiber_resume(mrb, *fiber_proc, 0, NULL);
  } else {
    handler_result = mrb_protect_error(mrb, ngx_mrb_fiber_resume_body, fiber_proc, &raised);
    if (raised) {
      mrb->exc = mrb_obj_ptr(handler_result);
    }
  }
  // handler_result is kept in the arena, until the caller restores it, when
  // ngx_mrb_match_state_leave allocates
  ngx_mrb_match_state_leave(mrb, ms, outer_ms, &handler_result);
  ctx->handler_kind = outer_kind;

  ngx_mrb_forget_early_values(r, mmcf);

  if (mrb->exc) {
    ngx_log_error(NGX_LOG_NOTICE, r->connection->log, 0, "%s NOTICE %s:%d: fiber got the raise, leave the fiber",
                  MODULE_NAME, __func__, __LINE__);
    ngx_mrb_fiber_unregister(fiber_proc);
    return mrb_false_value();
  }

  aliving = mrb_fiber_alive_p(mrb, *fiber_proc);

  if (mrb_test(aliving) && !ngx_mrb_handler_can_wait(f->kind)) {
    // Only a direct Fiber.yield gets here, since Nginx::Async raises in this
    // handler. Nothing would resume the fiber, so it is dropped from the GC
    // root, and the handler ends as a finished one with status 500, which
    // ngx_mrb_finalize_rputs returns as it does after an exception.
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                  "%s ERROR %s:%d: %s yielded its fiber, but nginx cannot resume it there", MODULE_NAME, __func__,
                  __LINE__, ngx_mrb_handler_kind_name(f->kind));
    ngx_mrb_fiber_unregister(fiber_proc);
    r->headers_out.status = NGX_HTTP_INTERNAL_SERVER_ERROR;
    r->headers_out.status_line.len = 0;
    return mrb_false_value();
  }

  if (mrb_test(aliving) && f->redirect != NULL && f->yielded == f->armed) {
    // A direct Fiber.yield after Nginx.redirect with a local URI, which waits
    // for no sleep and no subrequest: nothing would resume the fiber, and the
    // handler ends here with the internal redirect.
    ngx_mrb_fiber_unregister(fiber_proc);
    return mrb_false_value();
  }

  if (!mrb_test(aliving)) {
    ngx_mrb_fiber_unregister(fiber_proc);
    if (result != NULL) {
      *result = handler_result;
    }
    return aliving;
  }

  // The fiber yields to the sleep that it armed last: tell
  // ngx_mrb_run_request and Nginx.rputs that a sleep suspended the handler
  // (async_sleep_pending). A sleep whose Fiber.yield raised, and that the
  // handler rescued, did not suspend it. The module context is read again, in
  // case the fiber gave the request a new one.
  if (f->armed_sleep && f->yielded != f->armed) {
    ctx = ngx_mrb_http_get_module_ctx(NULL, r);
    if (ctx != NULL) {
      ctx->async_sleep_pending = 1;
    }
  }
  f->yielded = f->armed;

  if (f->slot == NGX_MRB_GC_ROOTS_NONE) {
    // The first yield. While the fiber ran, the GC marked it as the running
    // context, and the GC arena holds it until ngx_mrb_run_request restores the
    // arena. From here the slot keeps it, until the fiber ends
    // (ngx_mrb_fiber_unregister) or the pool cleanup when the request ends
    // first.
    f->slot = ngx_mrb_gc_roots_add(mrb, *fiber_proc);
    f->header_sent = r->header_sent;
  }

  return aliving;
}

/*
 * The write event handler of a request while nginx waits for a handler of a
 * phase before the content phase, or for an mruby_set handler: in
 * Nginx::Async.sleep, and, in a post_read or access handler and in a handler
 * that slept before, in Nginx::Async::HTTP.sub_request. nginx leaves
 * ngx_http_core_run_phases there, which would run the handler again from its
 * start, with a second fiber beside the one that waits: for a write event of
 * the connection, when nginx posts a subrequest again because it became the
 * active request of the connection (ngx_http_postpone_filter), and when a
 * subrequest of an earlier handler, whose end resumed that handler, is
 * finalized and wakes its parent. The timer or the end of the subrequest
 * resumes the handler, and ngx_mrb_post_fiber puts ngx_http_core_run_phases
 * back first. This is a function of its own, not
 * ngx_http_request_empty_handler, so that ngx_mrb_post_fiber can tell the
 * wait from what another module installed.
 */
static void ngx_mrb_async_wait_event_handler(ngx_http_request_t *r)
{
  ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "mruby handler waits in Nginx::Async");
}

static void ngx_mrb_async_ignore_events(ngx_http_request_t *r, ngx_mrb_fiber_t *f)
{
  r->write_event_handler = ngx_mrb_async_wait_event_handler;
  f->ignores_events = 1;
}

/*
 * ngx_mrb_run_request calls this when the fiber of a handler of a phase before
 * the content phase, or of an mruby_set handler, has yielded to
 * Nginx::Async.sleep or, with subrequest set, to
 * Nginx::Async::HTTP.sub_request, before it returns to nginx.
 *
 * - The checkers of the rewrite phases finalize the request with the NGX_AGAIN
 *   of a subrequest, which installs ngx_http_writer; the checkers of the
 *   post_read and access phases leave the request as it is.
 * - nginx goes on with the request after the NGX_AGAIN of an mruby_set
 *   handler (NDK has no case for it), so no phase waits for that fiber. After
 *   the NGX_DONE of a sleep, the handler of the rewrite module waits.
 *
 * A handler that runs inside another mruby call (mrb->jmp is set) would not
 * change the write event handler: the calling handler goes on after the call,
 * and nginx finalizes the request with its result.
 */
void ngx_mrb_async_handler_waits(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_flag_t subrequest)
{
  ngx_mrb_fiber_t *f = (ngx_mrb_fiber_t *)ctx->fiber_proc;

  if (subrequest) {
    if (f->kind == NGX_HTTP_MRUBY_HANDLER_SET) {
      f->phase_handler = NGX_MRB_NO_PHASE_WAITS;
      return;
    }
    if (f->kind != NGX_HTTP_MRUBY_HANDLER_POST_READ && f->kind != NGX_HTTP_MRUBY_HANDLER_ACCESS) {
      return;
    }
  }

  f->phase_handler = r->phase_handler;
  if (f->mrb->jmp == NULL) {
    ngx_mrb_async_ignore_events(r, f);
  }
}

static void ngx_mrb_async_http_next_subrequest(ngx_http_request_t *r);
static void ngx_mrb_async_http_wait_next_subrequest(ngx_http_request_t *r);

// The write event handler of r, or the one that ngx_mrb_async_http_next_subrequest is
// in the place of. Without the module context, a handler has sent its response since
// then, and nginx has to send what is left of it.
static ngx_http_event_handler_pt ngx_mrb_async_write_event_handler(ngx_http_request_t *r)
{
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);

  if (r->write_event_handler != ngx_mrb_async_http_next_subrequest) {
    return r->write_event_handler;
  }

  return ctx != NULL && ctx->async_write_event_handler != NULL ? ctx->async_write_event_handler
                                                               : ngx_mrb_async_http_wait_next_subrequest;
}

/*
 * Whether nginx waits for the fiber of the handler, so that the end of the
 * handler decides how the request goes on. nginx waits for every handler that
 * is not an mruby_set handler. An mruby_set handler can end the request with a
 * status during that wait, though: the request then has its response, or has
 * gone to the location of an error_page, where it has another module context,
 * and the end of the other handler decides nothing. nginx goes on without an
 * mruby_set handler that waits for a subrequest. Of several mruby_set handlers
 * of one location that sleep, the first that ends decides: the request then
 * stands at another phase handler, or is finalized, which replaces the write
 * event handler, or has gone to another location. The write event handler of a
 * subrequest can stay, but nginx has marked it for the log then.
 */
static ngx_flag_t ngx_mrb_fiber_holds_request(ngx_http_request_t *r, ngx_mrb_fiber_t *f)
{
  if (f->kind != NGX_HTTP_MRUBY_HANDLER_SET) {
    return r->header_sent == f->header_sent && f->ctx == ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  }
  if (f->phase_handler == NGX_CONF_UNSET) {
    return 1;
  }

  return !r->logged && f->phase_handler == r->phase_handler &&
         f->ctx == ngx_http_get_module_ctx(r, ngx_http_mruby_module) &&
         (!f->ignores_events || ngx_mrb_async_write_event_handler(r) == ngx_mrb_async_wait_event_handler);
}

// Whether nginx answers for the status of the request
// (ngx_http_finalize_request).
static ngx_flag_t ngx_mrb_async_status_answers(ngx_int_t status)
{
  return status >= NGX_HTTP_SPECIAL_RESPONSE || status == NGX_HTTP_CREATED || status == NGX_HTTP_NO_CONTENT;
}

/*
 * The text in chain when it is the response for the status of the request, as the
 * output of a content handler is (ngx_mrb_finalize_rputs). NULL without a text,
 * and when a status that was set after it, which marks the last buffer, takes its
 * place: one for which nginx answers, Nginx::OK or Nginx::DECLINED.
 */
static ngx_mrb_rputs_chain_list_t *ngx_mrb_async_text(ngx_http_request_t *r, ngx_mrb_rputs_chain_list_t *chain)
{
  ngx_int_t status = (ngx_int_t)r->headers_out.status;

  if (chain != NULL && (*chain->last)->buf->last_buf &&
      (status < NGX_HTTP_CONTINUE || ngx_mrb_async_status_answers(status))) {
    return NULL;
  }

  return chain;
}

// The text of the mruby_set handlers in ctx, or NULL. Two contexts can have the same
// list (ngx_mrb_post_fiber), which stays when each handler has taken its text back.
static ngx_mrb_rputs_chain_list_t *ngx_mrb_async_set_text(ngx_http_mruby_ctx_t *ctx)
{
  ngx_mrb_rputs_chain_list_t *text = ctx->set_rputs_chain;

  return text != NULL && text->out != NULL ? text : NULL;
}

/*
 * Called when the code of an mruby_set handler has ended or begins to wait. last is
 * the end of the output in the module context before the code ran, or NULL.
 *
 * What the code wrote stays in the module context for the next handler that sends
 * output. An mruby_set handler that nginx does not wait for ends the request with
 * it as well (ngx_mrb_async_end_request), and by then a handler of a later phase can
 * have added a part of its own output. So the mruby_set handlers have a copy of
 * their text. The tag of a buffer, in both, is the handler that wrote it.
 */
ngx_int_t ngx_mrb_async_keep_text(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_chain_t **last)
{
  ngx_mrb_rputs_chain_list_t *text;
  ngx_chain_t *cl, *link;
  ngx_buf_t *b;

  if (ctx->rputs_chain == NULL) {
    return NGX_OK;
  }
  ngx_mrb_rputs_chain_uncount(r, ctx->rputs_chain);
  cl = last != NULL ? (*last)->next : ctx->rputs_chain->out;
  if (cl == NULL || ngx_mrb_async_text(r, ctx->rputs_chain) == NULL) {
    return NGX_OK;
  }

  text = ctx->set_rputs_chain;
  if (text == NULL) {
    text = ngx_pcalloc(r->pool, sizeof(ngx_mrb_rputs_chain_list_t));
    if (text == NULL) {
      return NGX_ERROR;
    }
  }
  for (/* void */; cl != NULL; cl = cl->next) {
    link = ngx_alloc_chain_link(r->pool);
    b = ngx_alloc_buf(r->pool);
    if (link == NULL || b == NULL) {
      return NGX_ERROR;
    }
    cl->buf->tag = ctx->fiber_proc;
    *b = *cl->buf;
    b->last_buf = 0;
    link->buf = b;
    link->next = NULL;
    text->last = text->out == NULL ? &text->out : &(*text->last)->next;
    *text->last = link;
    text->length += b->last - b->pos;
    ctx->set_rputs_chain = text;
  }

  return NGX_OK;
}

/*
 * Called after the code of f has run, for the mruby_set handlers of the request r that
 * still wait: takes the mark of a status away from their text, and, with drop set, what
 * f has written.
 *
 * When that leaves no text, the end of another handler does not make a response of what
 * the module context still has of it: the mark of a status goes there, as when the code
 * of f has not waited. A later handler that writes output sends that text before it.
 */
static void ngx_mrb_async_leave_text(ngx_http_request_t *r, ngx_mrb_fiber_t *f, ngx_flag_t drop)
{
  ngx_mrb_rputs_chain_list_t *text = f->ctx->set_rputs_chain;
  ngx_mrb_rputs_chain_list_t *chain = f->ctx->rputs_chain;
  ngx_chain_t **next;
  ngx_buf_t *b;

  if (text == NULL) {
    return;
  }

  for (next = &text->out; *next != NULL; /* void */) {
    b = (*next)->buf;
    b->last_buf = 0;
    if (b->tag == NULL) {
      b->tag = f;
    }
    if (drop && b->tag == f) {
      text->length -= b->last - b->pos;
      *next = (*next)->next;
    } else {
      text->last = next;
      next = &(*next)->next;
    }
  }
  if (text->out == NULL && chain != NULL && (*chain->last)->buf->tag != NULL &&
      f->ctx == ngx_http_get_module_ctx(r, ngx_http_mruby_module)) {
    (*chain->last)->buf->last_buf = 1;
  }
}

/*
 * What a handler that a subrequest resumed leaves to nginx happens in one of the
 * write event handlers below. The handler runs inside nginx's finalization of
 * the subrequest (ngx_mrb_async_http_sub_request_done), and nginx posts the
 * request at the end of it, so they run when the subrequest is gone. Until then
 * the subrequest is in r->postponed, and as a rule the active request of the
 * connection, and what the request sends stands behind it. nginx expects that of
 * a subrequest, but not of a main request: the answers of its own filters, the
 * switch to another protocol, the next subrequest and the next request of the
 * connection need the main request to be the active one.
 *
 * So a main request also waits here for its other subrequests in r->postponed,
 * such as those of mruby_set handlers. When it is the active request, the first
 * of them becomes the active one, as in nginx's postpone filter, but stays in
 * r->postponed until it is finalized. nginx posts the request again then. When
 * that subrequest has subrequests of its own, the first of these comes before it:
 * one that has ended while it was not active stays in the way of its parent until
 * then.
 */
static ngx_flag_t ngx_mrb_async_waits_for_subrequests(ngx_http_request_t *r)
{
  ngx_http_postponed_request_t *pr = r->postponed;
  ngx_http_request_t *sr;

  if (pr == NULL || pr->request == NULL) {
    return 0;
  }
  if (r->connection->data != r) {
    return r == r->main;
  }
  sr = pr->request;
  while (sr->postponed != NULL && sr->postponed->request != NULL) {
    sr = sr->postponed->request;
  }
  r->connection->data = sr;
  if (ngx_http_post_request(sr, NULL) != NGX_OK) {
    ngx_http_finalize_request(r, NGX_ERROR);
  }

  return 1;
}

/*
 * For a request that goes on after the wait of a handler. While a rewrite or content
 * handler waits for a subrequest, nginx ends the request when the client closes the
 * connection (ngx_http_set_write_handler). An upstream that goes on without the client,
 * as with proxy_ignore_client_abort, leaves the read event handler as it finds it. The
 * response that a handler has written still needs it: nginx sends the rest in
 * ngx_http_writer, which installs none.
 */
static void ngx_mrb_async_leave_client(ngx_http_request_t *r)
{
  if (r->read_event_handler == ngx_http_test_reading) {
    r->read_event_handler = ngx_http_block_reading;
  }
}

// Ends the request r with the result rc of a handler that has waited. nginx may have
// no response for it.
static void ngx_mrb_async_finalize_request(ngx_http_request_t *r, ngx_int_t rc)
{
  ngx_mrb_close_unanswered(r, NGX_HTTP_MRUBY_HANDLER_CONTENT, rc);
  ngx_http_finalize_request(r, rc);
}

// For a handler that lets the request go on.
static void ngx_mrb_async_phases_event_handler(ngx_http_request_t *r)
{
  if (ngx_mrb_async_waits_for_subrequests(r)) {
    return;
  }
  ngx_mrb_async_leave_client(r);
  r->write_event_handler = ngx_http_core_run_phases;
  ngx_http_core_run_phases(r);
}

/*
 * For a response that takes the place of another one, whose header a body filter holds
 * back while a thread reads the file of its body. What nginx's copy filter still has of
 * that file does not go out, neither as the body of the response nor in front of it, and
 * neither do the fields that describe the file. The thread has ended when this runs.
 */
static void ngx_mrb_async_drop_file(ngx_http_request_t *r)
{
  if (r->header_sent || !(r->buffered & NGX_HTTP_COPY_BUFFERED)) {
    return;
  }

  ngx_http_set_ctx(r, NULL, ngx_http_copy_filter_module);
  r->buffered &= ~NGX_HTTP_COPY_BUFFERED;

  ngx_http_clear_accept_ranges(r);
  ngx_http_clear_last_modified(r);
  ngx_http_clear_etag(r);
  // from gzip_static
  if (r->headers_out.content_encoding != NULL) {
    r->headers_out.content_encoding->hash = 0;
    r->headers_out.content_encoding = NULL;
  }
}

/*
 * Whether another response can still take the place of the one that the main request r
 * has begun, because nothing of it has gone out:
 * - an output body filter of ngx_mruby holds the header until it has the body; or
 * - the body stands behind the subrequest that is the active request of the connection,
 *   in r->postponed, and nginx's write filter has the header, which waits there for the
 *   body (postpone_output). A header longer than that goes out, and so does each one of
 *   HTTP/2 and HTTP/3.
 * Another subrequest whose response goes to the client, such as a part of slice, would
 * send the header, and a part of the response, with it. That of auth_request has no
 * response, and stays in r->postponed when it ends before the active one.
 */
static ngx_flag_t ngx_mrb_async_response_waits(ngx_http_request_t *r)
{
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);
  ngx_http_postponed_request_t *pr;
  ngx_buf_t *b;

  if (r != r->main || (r->buffered & NGX_HTTP_MRUBY_REDIRECT_BUFFERED)) {
    return 0;
  }
  for (pr = r->postponed; pr != NULL; pr = pr->next) {
    if (pr->request != NULL && !pr->request->subrequest_in_memory && !pr->request->header_only) {
      return 0;
    }
  }
  if (!r->header_sent) {
    return mlcf->body_filter_handler != NULL;
  }
  if (r->http_version >= NGX_HTTP_VERSION_20 || r->out == NULL) {
    return 0;
  }

  b = r->out->buf;
  return r->header_size != 0 && b->pos == b->start && (size_t)(b->last - b->pos) == r->header_size;
}

// Drops what the request r has written behind its subrequests, which stay.
static void ngx_mrb_async_drop_postponed(ngx_http_request_t *r)
{
  ngx_http_postponed_request_t **pr = &r->postponed;

  while (*pr != NULL) {
    if ((*pr)->request == NULL) {
      *pr = (*pr)->next;
    } else {
      pr = &(*pr)->next;
    }
  }
}

/*
 * Drops the module contexts of a response that another one takes the place of, as nginx
 * does for its own (ngx_http_filter_finalize_request). Those of the modules below stay:
 * they are of the request, and variables that the access log can have, such as
 * $realip_remote_addr, read them. The modules are found by their names, because not every
 * nginx has them.
 */
static void ngx_mrb_async_drop_response_contexts(ngx_http_request_t *r)
{
  static const char *kept[] = {"ngx_http_realip_module",      "ngx_http_proxy_module", "ngx_http_fastcgi_module",
                               "ngx_http_secure_link_module", "ngx_http_json_module",  NULL};
  ngx_module_t **module;
  const char **name;

  for (module = ngx_cycle->modules; *module != NULL; module++) {
    if ((*module)->type != NGX_HTTP_MODULE || r->ctx[(*module)->ctx_index] == NULL) {
      continue;
    }
    for (name = kept; *name != NULL && ngx_strcmp(*name, (*module)->name) != 0; name++) {
    }
    if (*name == NULL) {
      r->ctx[(*module)->ctx_index] = NULL;
    }
  }
}

/*
 * Takes the response of ngx_mrb_async_response_waits back, but for the fields of its
 * header (ngx_mrb_drop_response_header). The request is as it was before nginx has sent
 * the header: the filters start again for the next response, and have no module context.
 * No thread reads a file for them any more.
 */
static void ngx_mrb_async_take_back(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx)
{
  ngx_connection_t *c = r->connection;

  ngx_mrb_async_drop_response_contexts(r);
  ngx_http_set_ctx(r, ctx, ngx_http_mruby_module);
  ctx->phase = NGX_HTTP_MRUBY_FILTER_START;
  ctx->body = NULL;
  ctx->last = NULL;
  ctx->body_length = 0;
  ctx->body_size = 0;
  ctx->body_missing = 0;
  ctx->body_replaced = 0;
  ctx->header_passed = 0;
  ctx->last_buf_due = 0;

  r->out = NULL;
  r->header_size = 0;
  r->header_sent = 0;
  r->err_status = 0;
  r->chunked = 0;
  r->expect_trailers = 0;
  r->allow_ranges = 0;
#if (NGX_HTTP_GZIP)
  r->gzip_vary = 0;
#endif
  r->buffered = 0;
  c->buffered &= ~(NGX_HTTP_WRITE_BUFFERED | NGX_HTTP_GZIP_BUFFERED);

  // nginx has started send_timeout for this response, and the time of the subrequest is
  // not a part of the sending (ngx_mrb_async_http_stop_send_timeout)
  if (c->write->timer_set) {
    ngx_del_timer(c->write);
  }
  c->write->timedout = 0;
}

// For a handler that ends the request with a status, for which nginx answers, and
// for an mruby_set handler that ends it (ngx_mrb_async_end_request), whose output
// is the response for NGX_HTTP_OK. The module context has both. A new context
// means that something else has answered the request during the wait for the
// other subrequests.
static void ngx_mrb_async_status_event_handler(ngx_http_request_t *r)
{
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  ngx_event_t *wev = r->connection->write;
  ngx_int_t rc = ctx != NULL ? ctx->async_ended_status : NGX_OK;

  if (ctx != NULL && ctx->async_takes_back) {
    ngx_mrb_async_drop_postponed(r);
  }
  // nginx calls this again at the end of the subrequest, and when a thread has
  // read the file of a response in its cache
  if (ngx_mrb_async_waits_for_subrequests(r) || r->aio) {
    return;
  }
  if (ctx != NULL && ctx->async_takes_back) {
    ctx->async_takes_back = 0;
    ngx_mrb_async_take_back(r, ctx);
  }
  ngx_mrb_async_leave_client(r);
  ngx_mrb_async_drop_file(r);

  // limit_req and auth_delay hold the request back with this mark until their
  // timer clears it, and nginx writes nothing to the client as long as it is set
  if (r == r->main && !r->header_sent && wev->delayed) {
    wev->delayed = 0;
    if (wev->timer_set) {
      ngx_del_timer(wev);
    }
  }
  // nginx 1.26 has posted the request twice when two of its subrequests ended together
  r->write_event_handler = ngx_http_request_empty_handler;
  if (rc == NGX_HTTP_OK) {
    rc = ngx_mrb_finalize_rputs(r, ctx, NGX_HTTP_MRUBY_HANDLER_CONTENT);
  }
  ngx_mrb_async_finalize_request(r, rc);
}

/*
 * A content handler ends the request r without a response, for Nginx::DONE. The
 * caller calls the write event handler, or nginx does so after the subrequest that
 * resumed the handler. An mruby_set handler can still wait for a subrequest, which
 * has a reference to the request, and can answer it: the request ends when no
 * subrequest is left, and drops the reference of the content handler then. When r is
 * a subrequest itself, such as an include or the copy of the mirror module, only r
 * ends, because the request that made it waits for that.
 */
static void ngx_mrb_async_end_unanswered(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx)
{
  ctx->async_ended_status = r == r->main ? NGX_DONE : NGX_OK;
  r->write_event_handler = ngx_mrb_async_status_event_handler;
}

/*
 * The result for the checker of the content phase when a content handler has ended
 * with Nginx::DONE, or has yielded its fiber, without a wait of its own. For NGX_DONE,
 * the checker drops a reference to the main request, the only one when no mruby_set
 * handler waits for a subrequest.
 */
ngx_int_t ngx_mrb_async_content_done(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx)
{
  if (r != r->main) {
    return NGX_OK;
  }
  if (r->postponed != NULL) {
    r->main->count++;
    ngx_mrb_async_end_unanswered(r, ctx);
  }

  return NGX_DONE;
}

static ngx_int_t ngx_mrb_async_http_sub_request_ended(ngx_http_request_t *sr, void *data, ngx_int_t rc);

/*
 * For an mruby_set handler that ends the request when nginx closes the connection.
 * nginx runs a post_action first, except for 444. With the mark of a connection that
 * it cannot write to, it closes the connection after that, and sends nothing of what
 * is left of the response, also in the location of auth_request. Only a handler that
 * waits for this subrequest goes on, and answers.
 */
static void ngx_mrb_async_close_event_handler(ngx_http_request_t *r)
{
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);

  // nginx calls this again when a thread has read the file. Before that, the post_action
  // does not go on, and nginx starts it for 444 as well.
  if (r->aio) {
    return;
  }
  if (ctx != NULL && ctx->async_ended_status == NGX_HTTP_CLOSE) {
    ngx_http_finalize_request(r, NGX_HTTP_CLOSE);
    return;
  }
  if (!ngx_mrb_ends_with(r, ngx_mrb_async_http_sub_request_ended)) {
    r->connection->error = 1;
  }
  ngx_http_finalize_request(r, NGX_ERROR);
}

// For a handler that called Nginx.redirect, in the same way.
static void ngx_mrb_async_redirect_event_handler(ngx_http_request_t *r)
{
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);

  if (ngx_mrb_async_waits_for_subrequests(r)) {
    return;
  }
  ngx_mrb_async_leave_client(r);
  if (ctx == NULL || ctx->redirect == NULL) {
    ngx_mrb_async_finalize_request(r, NGX_OK);
    return;
  }
  ngx_mrb_internal_redirect(r, ctx, ctx->redirect);
  ngx_http_finalize_request(r, NGX_DONE);
}

/*
 * Whether a response to the request r has started, so that the one for the result
 * rc takes its place only when nothing of it has gone out (ngx_mrb_async_response_waits):
 * its header is out, or nginx has the header of an upstream, after which it sends no
 * error page either (ngx_http_upstream_finalize_request).
 *
 * mruby_output_body_filter holds the header back until it has the body. As long as
 * it has nothing of the body, nothing is in the way of the page for a status. The
 * output of the handler would go out with what the header says about the body of the
 * upstream. While a thread reads the file of the body, or that of a cached response,
 * the filter has not been called for the body yet, and nothing is in the way of either
 * (ngx_mrb_async_drop_file).
 */
static ngx_flag_t ngx_mrb_async_response_started(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_int_t rc)
{
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);
  ngx_http_upstream_t *u = r->upstream;

  if (r->header_sent) {
    return 1;
  }
  if (ctx->phase == NGX_HTTP_MRUBY_FILTER_READ) {
    return rc == NGX_HTTP_OK || ctx->last != ctx->body;
  }
  if (r->buffered & NGX_HTTP_COPY_BUFFERED) {
    return 0;
  }

  return u != NULL && u->cleanup != NULL && u->header_sent && (rc == NGX_HTTP_OK || mlcf->body_filter_handler == NULL);
}

/*
 * The result with which an mruby_set handler that nginx does not wait for ends
 * the request r:
 * - NGX_HTTP_OK when the text of the mruby_set handlers is the response
 *   (ngx_mrb_async_text).
 * - The status that the request has when nginx answers for it, 500 for another one
 *   below 300, as from a content handler without output, and NGX_ERROR for a value
 *   of nginx such as Nginx::ERROR.
 * - NGX_DECLINED when the request goes on: without a text and a status, and for
 *   Nginx::OK and Nginx::DECLINED.
 */
static ngx_int_t ngx_mrb_async_detached_result(ngx_http_request_t *r, ngx_mrb_rputs_chain_list_t *text)
{
  ngx_int_t status = (ngx_int_t)r->headers_out.status;

  if (text != NULL) {
    return NGX_HTTP_OK;
  }
  if (status < 0) {
    return status == NGX_DECLINED ? NGX_DECLINED : NGX_ERROR;
  }
  if (ngx_mrb_async_status_answers(status)) {
    return status;
  }
  // In the location of a post_action, the status is that of the response, which the client has.
  if (status < NGX_HTTP_CONTINUE || (r == r->main && r->post_action)) {
    return NGX_DECLINED;
  }

  ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                "%s ERROR %s:%d: nginx has no response for the status %i of an mruby_set handler, return 500",
                MODULE_NAME, __func__, __LINE__, status);
  return NGX_HTTP_INTERNAL_SERVER_ERROR;
}

/*
 * Stops what nginx does for the request r elsewhere, before
 * ngx_mrb_async_end_request ends the request:
 * - The upstream. It holds the only reference to the request, and nginx drops
 *   that when it closes the connection with the upstream, in the cleanup of the
 *   request at the latest. ngx_http_finalize_request drops one as well. So this
 *   takes one more and calls the cleanup, as ngx_http_upstream_create does for a
 *   request that goes to a second upstream.
 * - The wait for the lock of a cache (proxy_cache_lock), which keeps nginx from
 *   freeing the request.
 * - The reading of the body, at whose end nginx would connect to the upstream.
 *   The connection closes after the response then.
 */
static void ngx_mrb_async_stop_request(ngx_http_request_t *r)
{
  ngx_http_upstream_t *u = r->upstream;
  ngx_http_request_body_t *rb = r->request_body;

  if (u != NULL && u->cleanup != NULL) {
    r->main->count++;
    (*u->cleanup)(r);
  }

#if (NGX_HTTP_CACHE)
  if (r->cache != NULL && r->cache->waiting) {
    if (r->cache->wait_event.timer_set) {
      ngx_del_timer(&r->cache->wait_event);
    }
    r->cache->waiting = 0;
    r->main->blocked--;
  }
#endif

  if (r == r->main && rb != NULL && rb->rest > 0) {
    rb->post_handler = ngx_http_request_empty_handler;
    r->read_event_handler = ngx_http_block_reading;
    if (r->connection->read->timer_set) {
      ngx_del_timer(r->connection->read);
    }
    r->keepalive = 0;
    r->lingering_close = 1;
  }
}

/*
 * Ends the request r with the result rc of an mruby_set handler that nginx did
 * not wait for (ngx_mrb_async_detached_result), or with the 500 of its
 * exception. nginx is elsewhere with the request, and can wait there for an
 * upstream, for example, or for a handler of a later phase. That handler does
 * not run any more: its end would take the place of the result, and its output
 * is not a part of the response.
 *
 * ngx_mrb_async_status_event_handler makes the response: here after a sleep, and
 * otherwise when nginx has finalized the subrequest that resumed the handler.
 * When another response has started, its header before the code went on is in saved if
 * nothing of it has gone out: the result takes its place. Without saved, for 444 and for
 * an error, which has no response, ngx_mrb_async_close_event_handler closes the
 * connection instead, in the same way.
 */
static void ngx_mrb_async_end_request(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_mrb_fiber_t *f,
                                      ngx_int_t rc, ngx_http_headers_out_t *saved, ngx_flag_t after_sleep)
{
  ngx_flag_t started = ngx_mrb_async_response_started(r, ctx, rc);
  ngx_flag_t closes = rc == NGX_ERROR || (started && (saved == NULL || rc == NGX_HTTP_CLOSE));

  if (rc != NGX_HTTP_OK) {
    r->headers_out.status = NGX_HTTP_INTERNAL_SERVER_ERROR;
  }
  ctx->async_request_ended = 1;
  f->ctx->async_request_ended = 1;

  // the request had ended without a response, and gets one now
  if (ctx->closes_unanswered && !closes) {
    r->keepalive = 1;
  }
  ngx_mrb_async_stop_request(r);

  // A body filter holds the header of the upstream, which the page of a status takes
  // the place of.
  if (!closes) {
    ngx_mrb_drop_upstream_header(r);
    if (started) {
      ngx_mrb_drop_response_header(r, saved);
      // an error of the location has used the one error_page of a request, also when none
      // of them was for its status
      r->error_page = f->error_page;
      ctx->async_takes_back = 1;
    }
    // nor is the page one of the parts from which the slice module puts a response
    // together: the filter would compare its length with that of a part
    ctx->body_slices = 0;
    if (r == r->main) {
      r->subrequest_ranges = 0;
    }
  }

  // nginx does not wait any more for the body that a filter reads. The filter starts
  // again for the page of a status.
  if (ctx->phase == NGX_HTTP_MRUBY_FILTER_READ) {
    r->connection->buffered &= ~0x08;
    ctx->phase = NGX_HTTP_MRUBY_FILTER_START;
    ctx->body = NULL;
    ctx->last = NULL;
  }
  if (closes && r->background) {
    // The mirror module has made this copy of a request, whose response the
    // client does not get: only the copy ends.
    rc = NGX_OK;
    closes = 0;
  }
  // $status in the access log, as for a status that nginx answers for
  // (ngx_http_special_response_handler)
  if (closes && rc >= NGX_HTTP_OK) {
    r->err_status = rc;
  }

  if (ctx->rputs_chain != NULL) {
    ngx_mrb_rputs_chain_uncount(r, ctx->rputs_chain);
  }
  ctx->rputs_chain = rc == NGX_HTTP_OK ? f->ctx->set_rputs_chain : NULL;
  ctx->async_ended_status = rc;
  r->write_event_handler = closes ? ngx_mrb_async_close_event_handler : ngx_mrb_async_status_event_handler;
  if (after_sleep) {
    r->write_event_handler(r);
  }
}

static ngx_int_t ngx_mrb_post_fiber(ngx_mrb_reentrant_t *re, ngx_http_mruby_ctx_t *ctx)
{
  ngx_int_t rc = NGX_OK;
  ngx_mrb_fiber_t *f;
  ngx_http_mruby_redirect_t *redirect = NULL;
  ngx_mrb_rputs_chain_list_t *chain, *text = NULL;
  ngx_chain_t **last;
  ngx_uint_t armed, status;
  ngx_flag_t alive, holds, sleep_pending, ignored = 0;
  ngx_http_request_t *r, *prev_r;
  ngx_http_headers_out_t header, *saved = NULL;
  ngx_http_mruby_handler_kind_t kind = NGX_HTTP_MRUBY_HANDLER_NONE;
  mrb_value value, *fiber_proc;
  int ai;

  ai = mrb_gc_arena_save(re->mrb);

  // re->r is the current request only until this function returns (see ngx_mrb_run())
  prev_r = ngx_mrb_get_request();
  fiber_proc = ctx->fiber_proc;

  if (re->fiber != NULL) {
    // the handler that runs the fiber, for ngx_mrb_finalize_rputs below; read
    // before re->fiber is cleared
    f = (ngx_mrb_fiber_t *)re->fiber;
    kind = f->kind;
    holds = ngx_mrb_fiber_holds_request(re->r, f);
    f->detached = !holds && kind == NGX_HTTP_MRUBY_HANDLER_SET;
    if (holds) {
      // This handler moves the request on. The end of another one leaves it to
      // ngx_mrb_async_http_next_subrequest.
      re->r->write_event_handler = ngx_mrb_async_write_event_handler(re->r);
    }
    ngx_mrb_push_request(re->r);
    status = re->r->headers_out.status;
    re->r->headers_out.status = re->fiber_prev_status;

    // The wait is over: the handlers of the later phases, which can run
    // below, wait through the write event handler of the phases. The end of
    // an mruby_set handler that nginx does not wait for leaves the wait of
    // another handler as it is.
    if (holds && re->r->write_event_handler == ngx_mrb_async_wait_event_handler) {
      re->r->write_event_handler = ngx_http_core_run_phases;
      ignored = 1;
    }
    armed = f->armed;

    // The output in the context, and the mark of a sleep, for which Nginx.rputs
    // raises, are those of other handlers when nginx does not wait for this one.
    // An mruby_set handler has the text of the mruby_set handlers of its location
    // instead, or of the one where the request is now.
    sleep_pending = ctx->async_sleep_pending;
    chain = ctx->rputs_chain;
    last = chain != NULL ? chain->last : NULL;
    if (!holds) {
      if (f->detached) {
        text = ngx_mrb_async_set_text(f->ctx);
        if (text == NULL) {
          text = ngx_mrb_async_set_text(ctx);
        }
      }
      ctx->rputs_chain = text;
      ctx->async_sleep_pending = 0;
    }
    if (f->detached && ngx_mrb_async_response_waits(re->r) && ngx_mrb_save_response_header(re->r, &header) == NGX_OK) {
      saved = &header;
    }
    alive = mrb_test(ngx_mrb_run_fiber(re->mrb, re->fiber, f->result));
    if (!holds) {
      if (ctx->rputs_chain != NULL) {
        ngx_mrb_rputs_chain_uncount(re->r, ctx->rputs_chain);
      }
      if (f->detached) {
        f->ctx->set_rputs_chain = ctx->rputs_chain;
        text = ngx_mrb_async_text(re->r, ctx->rputs_chain);
      }
      ctx->rputs_chain = chain;
      ctx->async_sleep_pending = sleep_pending;
      if (f->detached && alive) {
        ngx_mrb_async_leave_text(re->r, f, text == NULL);
      }
      // the handler that ran last before, for
      // ngx_mrb_async_http_keep_next_subrequest
      ctx->fiber_proc = fiber_proc;
    } else if (alive && re->sr != NULL) {
      // Only a direct Fiber.yield gets here, since Nginx::Async raises in a
      // handler that a subrequest resumes. Nothing would resume the fiber: the
      // handler ends with 500, as one that nginx cannot resume at all
      // (ngx_mrb_run_fiber).
      ngx_log_error(NGX_LOG_ERR, re->r->connection->log, 0,
                    "%s ERROR %s:%d: the handler yielded its fiber after its subrequest, but nothing resumes it there",
                    MODULE_NAME, __func__, __LINE__);
      ngx_mrb_fiber_unregister(re->fiber);
      alive = 0;
      rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
    } else if (alive && kind == NGX_HTTP_MRUBY_HANDLER_SET && ngx_mrb_async_keep_text(re->r, ctx, last) != NGX_OK) {
      ngx_mrb_fiber_unregister(re->fiber);
      alive = 0;
      rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
    } else if (kind == NGX_HTTP_MRUBY_HANDLER_SET && ngx_mrb_async_text(re->r, ctx->rputs_chain) == NULL) {
      ngx_mrb_async_leave_text(re->r, f, 1);
    }
    if (alive) {
      // can resume the fiber and wait the epoll timer
      // The handler waits for another sleep or for a subrequest.
      if (ignored && f->armed != armed) {
        ngx_mrb_async_ignore_events(re->r, f);
      }
      if (!holds) {
        re->r->headers_out.status = status;
      }
      mrb_gc_arena_restore(re->mrb, ai);
      ngx_mrb_push_request(prev_r);
      return holds ? NGX_DONE : NGX_DECLINED;
    } else {
      // can not resume the fiber, the fiber was finished (ngx_mrb_run_fiber
      // has unregistered it)
      re->fiber = NULL;
      if (holds) {
        redirect = f->redirect;
        // The request goes on, or ends, below or in the caller. The end of a subrequest
        // leaves that to the write event handlers above.
        if (re->sr == NULL) {
          ngx_mrb_async_leave_client(re->r);
        }
      }
    }

    if (re->mrb->exc) {
      ngx_mrb_raise_error(re->mrb, mrb_obj_value(re->mrb->exc), re->r);
      // all requests share this mrb_state: clear the exception as ngx_mrb_run
      // does (ngx_mrb_state_clean), or the next ngx_mrb_start_fiber fails
      // with it
      re->mrb->exc = NULL;
      rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
    } else if (re->sr == NULL && f->set_var_target.len > 1 && f->ctx == ctx) {
      // the variable of an mruby_set handler, unless an internal redirect has
      // sent the request to another location since, which only happens to one
      // that nginx does not wait for
      if (f->set_var_target.data[0] != '$') {
        ngx_log_error(NGX_LOG_NOTICE, re->r->connection->log, 0,
                      "%s NOTICE %s:%d: invalid variable name error name: %s", MODULE_NAME, __func__, __LINE__,
                      f->set_var_target.data);
        rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
      } else if (!ngx_mrb_var_to_string(re->mrb, *f->result, &value)) {
        // a value whose to_s is missing, raises or does not return a String
        // ends the handler as an exception after the wait does: logged, and
        // the request gets 500
        ngx_mrb_raise_error(re->mrb, value, re->r);
        rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
      } else if (ngx_mrb_set_var_target_is_args(&f->set_var_target) &&
                 ngx_mrb_has_control_char((u_char *)RSTRING_PTR(value), RSTRING_LEN(value))) {
        // $args is written to r->args, which nginx sends on the request line to
        // an upstream, so a CR, an LF or a NUL in it is rejected, as
        // Nginx::Request#args= does. This runs in an nginx timer, where
        // mrb->jmp is NULL, so it does not raise: it logs and the request gets
        // 500, as a value that cannot be converted to a String does above.
        ngx_mrb_raise_error(re->mrb, ngx_mrb_args_control_char_error(re->mrb), re->r);
        rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
      } else {
        // Delete the leading dollar (f->set_var_target.data + 1)
        ngx_mrb_var_set_vector(re->mrb, mrb_top_self(re->mrb), (char *)f->set_var_target.data + 1,
                               f->set_var_target.len - 1, value, re->r);
      }
    }

    // Nginx.redirect with a local URI: the other location answers, also when
    // the handler raised after the call, and this handler has no result. The
    // end of a subrequest leaves the redirect to
    // ngx_mrb_async_redirect_event_handler.
    if (redirect != NULL) {
      mrb_gc_arena_restore(re->mrb, ai);
      ngx_mrb_push_request(prev_r);
      if (re->sr != NULL) {
        ctx->redirect = redirect;
        re->r->write_event_handler = ngx_mrb_async_redirect_event_handler;
      } else {
        ngx_mrb_internal_redirect(re->r, ctx, redirect);
        ngx_http_finalize_request(re->r, NGX_DONE);
      }
      return NGX_DONE;
    }

    // A handler that nginx does not wait for does not move the request on: the
    // request is elsewhere, and a phase handler there can wait. An mruby_set
    // handler still ends the request with an exception, a status or its output.
    // Otherwise it leaves the status as it is, too. The callers finalize nothing
    // for NGX_DECLINED.
    if (!holds) {
      mrb_gc_arena_restore(re->mrb, ai);
      ngx_mrb_push_request(prev_r);
      if (rc == NGX_OK) {
        rc = f->detached ? ngx_mrb_async_detached_result(re->r, text) : NGX_DECLINED;
        if (rc == NGX_DECLINED && f->detached) {
          ngx_mrb_async_leave_text(re->r, f, 1);
        }
      }
      r = re->r;
      if (rc == NGX_DECLINED || !f->detached || r->done) {
        r->headers_out.status = status;
      }
      if (rc == NGX_DECLINED || !f->detached) {
        return NGX_DECLINED;
      }
      // nginx is done with the subrequest r, such as an include of a page: the request
      // of the client ends, unless the location has answered with the status of another
      // handler. A copy that the mirror module makes has ended alone.
      if (r->done && r != r->main && !r->background && f->ctx->async_ended_status == 0) {
        r = r->main;
        ctx = ngx_mrb_http_get_module_ctx(NULL, r);
        saved = NULL;
      }
      if (!r->done && ctx != NULL) {
        ngx_mrb_async_end_request(r, ctx, f, rc, saved, re->sr == NULL || r != re->r);
      }
      return NGX_DECLINED;
    }

    // ngx_mrb_finalize_rputs would replace a 500 set above with the status
    // the handler had set before it failed; the response for that 500 does
    // not contain the output of the handler
    if (rc == NGX_OK) {
      rc = ngx_mrb_finalize_rputs(re->r, ctx, kind);
    } else if (ctx->rputs_chain != NULL) {
      ngx_mrb_rputs_chain_uncount(re->r, ctx->rputs_chain);
    }
    if (kind == NGX_HTTP_MRUBY_HANDLER_SET && ngx_mrb_async_status_answers(rc)) {
      ctx->async_ended_status = rc;
    }
  } else {
    ngx_log_error(NGX_LOG_NOTICE, re->r->connection->log, 0, "%s NOTICE %s:%d: unexpected error, fiber missing",
                  MODULE_NAME, __func__, __LINE__);
    rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
  }

  mrb_gc_arena_restore(re->mrb, ai);
  ngx_mrb_push_request(prev_r);

  // a rewrite handler that declines after its sleep goes on to the next
  // phase, so the status stays as it was for the handlers after it; so does
  // that of a response that is out and ends the request
  // (ngx_mrb_finalize_rputs returns NGX_HTTP_OK), which the log phase reads,
  // and that of the response of a header filter
  if (rc != NGX_OK && rc != NGX_DECLINED && !(rc == NGX_HTTP_OK && re->r->header_sent) && !re->r->filter_finalize) {
    re->r->headers_out.status = NGX_HTTP_INTERNAL_SERVER_ERROR;
  }

  if (rc == NGX_DECLINED) {
    re->r->phase_handler++;
    if (re->sr != NULL) {
      re->r->write_event_handler = ngx_mrb_async_phases_event_handler;
      return rc;
    }
    // A later phase handler that waits, such as auth_request, waits through
    // the write event handler of the phases, as after the NGX_DECLINED of a
    // content handler (ngx_http_finalize_request).
    re->r->write_event_handler = ngx_http_core_run_phases;
    ngx_http_core_run_phases(re->r);
  } else if (rc == NGX_DONE && re->sr == NULL) {
    // Nginx::DONE. A handler of another phase than the content phase keeps the request
    // with it.
    if (kind == NGX_HTTP_MRUBY_HANDLER_CONTENT) {
      ngx_mrb_async_end_unanswered(re->r, ctx);
      re->r->write_event_handler(re->r);
    } else {
      ngx_mrb_keep_unanswered(re->r);
    }
  }
  return rc;
}

static void ngx_mrb_timer_handler(ngx_event_t *ev)
{
  ngx_mrb_reentrant_t *re;
  ngx_http_mruby_ctx_t *ctx;
  ngx_connection_t *c;
  ngx_int_t rc = NGX_OK;

  re = ev->data;
  // the handler ended before the timer, or waits for a later one or for none
  // (see ngx_mrb_fiber_waits_for); nothing waits for this timer
  if (re->fiber != NULL && !ngx_mrb_fiber_waits_for(re)) {
    ngx_log_error(NGX_LOG_NOTICE, re->r->connection->log, 0, "%s NOTICE %s:%d: %s", MODULE_NAME, __func__, __LINE__,
                  ngx_mrb_fiber_ended(re) ? "the handler ended before its timer, nothing to resume"
                                          : "the handler does not wait for this timer, nothing to resume");
    return;
  }
  // re is allocated from the request pool, which the finalization below can
  // destroy
  c = re->r->connection;
  ctx = ngx_mrb_http_get_module_ctx(NULL, re->r);

  if (ctx == NULL) {
    rc = NGX_ERROR;
  }
  rc = ngx_mrb_post_fiber(re, ctx);

  if (rc != NGX_DECLINED && rc != NGX_DONE) {
    ngx_mrb_async_finalize_request(re->r, rc);
  }

  // This timer runs outside ngx_http_request_handler, which runs the posted
  // requests after the handlers of a request, so it runs them itself, as
  // nginx's ngx_http_file_cache_lock_wait_handler does. Every outcome above
  // can post requests:
  // - the finalization: the parent of a finalized subrequest, or, when the
  //   response was already sent, the request that ngx_http_terminate_request
  //   posts to close the connection;
  // - NGX_DONE: the resumed fiber called Nginx::Async::HTTP.sub_request, or
  //   Nginx.redirect, and a handler of the other location called it;
  // - NGX_DECLINED: ngx_mrb_post_fiber ran the next phases, and a handler
  //   there called it.
  // Without this, the subrequest started only at the next event of the
  // connection, and the client got no response until it closed the
  // connection. When the request was freed above, c->destroyed is set and
  // the call returns at once: ngx_http_free_request sets it, also when the
  // connection is kept alive (ngx_http_set_keepalive), and
  // ngx_http_close_connection sets it when the connection was closed. A
  // pipelined request that ngx_http_set_keepalive started clears it again,
  // and its list of posted requests is empty. c points into nginx's array of
  // connections, which stays allocated.
  ngx_http_run_posted_requests(c);
}

static void ngx_mrb_async_sleep_cleanup(void *data)
{
  ngx_event_t *ev = (ngx_event_t *)data;

  if (ev->timer_set) {
    ngx_del_timer(ev);
    return;
  }
}

static mrb_value ngx_mrb_async_sleep(mrb_state *mrb, mrb_value self)
{
  mrb_int timer;
  u_char *p;
  ngx_event_t *ev;
  ngx_mrb_reentrant_t *re;
  ngx_http_cleanup_t *cln;
  ngx_http_request_t *r;
  ngx_http_mruby_ctx_t *ctx;

  mrb_get_args(mrb, "i", &timer);

  if (timer <= 0) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "value of the timer must be a positive number");
  }

  r = ngx_mrb_async_request(mrb, "Nginx::Async.sleep");
  p = ngx_palloc(r->pool, sizeof(ngx_event_t) + sizeof(ngx_mrb_reentrant_t));
  re = (ngx_mrb_reentrant_t *)(p + sizeof(ngx_event_t));
  re->mrb = mrb;
  re->r = r;
  re->sr = NULL;

  ctx = ngx_mrb_http_get_module_ctx(mrb, r);
  re->fiber = ctx->fiber_proc;

  ev = (ngx_event_t *)p;
  ngx_mrb_fiber_arm(re, r, ev);
  ngx_memzero(ev, sizeof(ngx_event_t));
  ev->handler = ngx_mrb_timer_handler;
  ev->data = re;
  ev->log = ngx_cycle->log;

  ngx_add_timer(ev, (ngx_msec_t)timer);

  cln = ngx_http_cleanup_add(r, 0);
  if (cln == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_http_cleanup_add failed");
  }

  cln->handler = ngx_mrb_async_sleep_cleanup;
  cln->data = ev;

  // ngx_mrb_run_fiber sets async_sleep_pending when the fiber yields to this
  // timer

  return self;
}

/*
 * Nginx::Async.sleep and Nginx::Async::HTTP.sub_request call this when their
 * Fiber.yield raised, before they raise the exception again: the wait that
 * they armed did not begin, and the fiber waits for nothing until its
 * handler arms another timer or subrequest. armed moves past the number of
 * that wait, so that its timer or subrequest is not the last one that the
 * handler armed (ngx_mrb_fiber_waits_for), and the timer is deleted. A
 * subrequest runs to its end, which resumes nothing.
 * After a failed sleep, a later Fiber.yield that waits for nothing leaves
 * the request as the same Fiber.yield does without the failed wait: a
 * content handler's request is finalized at once without a response, and a
 * rewrite handler's request stays open without a response. After a failed
 * subrequest, the end of the subrequest sets the write event handler of the
 * parent to ngx_mrb_async_http_wait_next_subrequest, which finalizes the
 * parent without a response once it has no other subrequest: the request of
 * a content handler or of a rewrite handler then ends when the subrequest
 * ends, and that of a rewrite handler does not stay open.
 */
static mrb_value ngx_mrb_async_wait_failed(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r;
  ngx_http_mruby_ctx_t *ctx;
  ngx_mrb_fiber_t *f;

  r = ngx_mrb_get_request();
  if (r == NULL) {
    return self;
  }
  ctx = ngx_mrb_http_get_module_ctx(NULL, r);
  if (ctx == NULL || ctx->fiber_proc == NULL) {
    return self;
  }
  f = (ngx_mrb_fiber_t *)ctx->fiber_proc;
  if (f->armed_sleep && f->timer != NULL && f->timer->timer_set) {
    ngx_del_timer(f->timer);
  }
  f->armed++;
  f->armed_sleep = 0;
  f->timer = NULL;

  return self;
}

static mrb_value build_response_headers_to_hash(mrb_state *mrb, ngx_http_headers_out_t headers_out)
{
  ngx_list_part_t *part;
  ngx_table_elt_t *header;
  ngx_uint_t i;
  mrb_value hash, key, value;
  int ai;

  hash = mrb_hash_new(mrb);
  part = &(headers_out.headers.part);
  header = part->elts;

  ai = mrb_gc_arena_save(mrb);
  for (i = 0; /* void */; i++) {
    if (i >= part->nelts) {
      if (part->next == NULL) {
        mrb_gc_arena_restore(mrb, ai);
        break;
      }
      part = part->next;
      header = part->elts;
      i = 0;
    }
    key = mrb_str_new(mrb, (const char *)header[i].key.data, header[i].key.len);
    value = mrb_str_new(mrb, (const char *)header[i].value.data, header[i].value.len);
    mrb_hash_set(mrb, hash, key, value);
    mrb_gc_arena_restore(mrb, ai);
  }

  return hash;
}

// response for sub_request
/*
 * The status of the response of the subrequest sr, which nginx finalizes with
 * rc, as lua-nginx-module takes it (ngx_http_lua_post_subrequest): the status
 * of the subrequest's response header; without one, because the subrequest
 * ended before it (an upstream that cannot be connected to or does not answer
 * in time, a "return 404;", a handler that raises), the status in rc: 200 for
 * NGX_OK, rc for a status from 100 up, and 500 for NGX_ERROR and the other
 * values below 100.
 */
static ngx_uint_t ngx_mrb_async_http_sub_response_status(ngx_http_request_t *sr, ngx_int_t rc)
{
  if (sr->headers_out.status != 0) {
    return sr->headers_out.status;
  }

  if (rc == NGX_OK) {
    return NGX_HTTP_OK;
  }

  if (rc >= NGX_HTTP_CONTINUE) {
    return (ngx_uint_t)rc;
  }

  return NGX_HTTP_INTERNAL_SERVER_ERROR;
}

/*
 * The write event handler of a parent whose handler waits for a later
 * subrequest, after an earlier one ended (see
 * ngx_mrb_async_http_sub_request_done), and of a subrequest whose handler
 * waits for one of its own (ngx_mrb_async_http_subrequest_waits). When nginx
 * has made the parent the active request of the connection, the subrequest at
 * the head of r->postponed becomes the active one and is posted, as nginx's
 * postpone filter does, but it stays in r->postponed: a subrequest that has
 * ended while it was not active then finalizes, and the one that the handler
 * waits for ends as the first subrequest of a handler does.
 * ngx_http_finalize_request with NGX_AGAIN installs ngx_http_writer again, as
 * it did when the handler returned NGX_AGAIN, without a change of the
 * reference count. ngx_http_writer would take the subrequest out of
 * r->postponed and then finalize the parent, without a response, while the
 * handler waits.
 *
 * The wait can also be over when nginx runs the parent, which it posts at the
 * end of each subrequest. The response of the handler is at the head of
 * r->postponed then, and goes out here, as from ngx_http_writer: nginx has no
 * other event for the parent.
 */
static void ngx_mrb_async_http_wait_next_subrequest(ngx_http_request_t *r)
{
  ngx_http_postponed_request_t *pr = r->postponed;

  if (pr != NULL && r->connection->data == r) {
    if (pr->request == NULL) {
      ngx_http_finalize_request(r, ngx_http_output_filter(r, NULL));
      return;
    }
    r->connection->data = pr->request;
    if (ngx_http_post_request(pr->request, NULL) != NGX_OK) {
      ngx_http_finalize_request(r, NGX_ERROR);
      return;
    }
  }
  if (pr == NULL) {
    // no subrequest is left, and the handler waits for nothing
    ngx_mrb_async_finalize_request(r, NGX_AGAIN);
    return;
  }
  ngx_http_finalize_request(r, NGX_AGAIN);
}

/*
 * ngx_mrb_run_request calls this when a rewrite or content handler of the
 * subrequest r waits for a subrequest of its own, and returns the result to
 * nginx. An SSI page with two includes has the second one beside the first,
 * and nginx makes it the active request of the connection when the first has
 * ended. With NGX_AGAIN of the handler, the checkers of these phases install
 * ngx_http_writer, which would then take the subrequest that the handler waits
 * for out of r->postponed and finalize r, without a response, before the
 * handler ends. This does what the checkers do, and leaves r to
 * ngx_mrb_async_http_wait_next_subrequest. The checkers do nothing more for
 * NGX_DONE but drop a reference in the content phase, which is taken first.
 *
 * ngx_http_subrequest made the subrequest of a main request the active one, or
 * put it behind one that is, so ngx_http_writer does not finalize a main
 * request, and its handlers return NGX_AGAIN.
 *
 * A request in the background has no subrequest in r->postponed
 * (ngx_mrb_async_http_background_parent), and NGX_AGAIN would finalize it.
 */
ngx_int_t ngx_mrb_async_http_subrequest_waits(ngx_http_request_t *r, ngx_http_mruby_handler_kind_t kind)
{
  if (kind == NGX_HTTP_MRUBY_HANDLER_CONTENT) {
    r->main->count++;
  }
  if (r->background) {
    r->write_event_handler = ngx_http_request_empty_handler;
    return NGX_DONE;
  }
  ngx_http_finalize_request(r, NGX_AGAIN);
  r->write_event_handler = ngx_mrb_async_http_wait_next_subrequest;

  return NGX_DONE;
}

/*
 * The write event handler of a request in the background, such as the copy
 * that the mirror module makes, whose rewrite or content handler has ended
 * after its subrequest. nginx takes a subrequest that has ended out of
 * r->postponed when it makes the parent the active request of the connection,
 * and a request in the background never is: it would keep the request and its
 * connection. So the subrequest runs in the background as well, outside
 * r->postponed; its response is in memory. nginx does not wake the parent of
 * such a subrequest, and does not run ngx_http_writer for it:
 * ngx_mrb_async_http_sub_request_ended posts the parent, and this finalizes
 * it.
 */
static void ngx_mrb_async_http_background_parent(ngx_http_request_t *r)
{
  ngx_http_finalize_request(r, NGX_OK);
}

/*
 * Leaves the parent r of a subrequest that ends to the later subrequest that a
 * rewrite or content handler of r waits for, if one does. A request in the
 * background ignores events while its handler waits
 * (ngx_mrb_async_http_subrequest_waits).
 */
static void ngx_mrb_async_http_keep_next_subrequest(ngx_http_request_t *r)
{
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  ngx_mrb_fiber_t *f;

  if (ctx == NULL || ctx->fiber_proc == NULL || ctx->async_request_ended || r->background) {
    return;
  }

  // the last handler that ran, when it has yielded to a subrequest
  f = (ngx_mrb_fiber_t *)ctx->fiber_proc;
  if (f->slot != NGX_MRB_GC_ROOTS_NONE && f->armed != 0 && !f->armed_sleep &&
      (f->kind == NGX_HTTP_MRUBY_HANDLER_SERVER_REWRITE || f->kind == NGX_HTTP_MRUBY_HANDLER_REWRITE ||
       f->kind == NGX_HTTP_MRUBY_HANDLER_CONTENT)) {
    r->write_event_handler = ngx_mrb_async_http_wait_next_subrequest;
  }
}

/*
 * nginx starts send_timeout for the connection when a rewrite or content
 * handler returns NGX_AGAIN for its subrequest (ngx_http_set_write_handler),
 * although the main request sends nothing until the handler ends. The time of
 * the subrequest is not a part of the sending: when it is over, this stops the
 * timer, and takes back that it has expired. Otherwise ngx_http_writer would
 * end the request without its response, or in the middle of it, as if the
 * client did not read. nginx starts the timer again when a part of the response
 * waits for the client. When the header is out, or when an include waited, the
 * timer can be the one of a response that is being sent. While nginx delays the
 * request, for limit_req or auth_delay, it is the timer of that delay: the
 * subrequest is one of an mruby_set handler then, for which nginx has not waited.
 */
static void ngx_mrb_async_http_stop_send_timeout(ngx_http_request_t *r)
{
  ngx_event_t *wev = r->connection->write;

  if (r != r->main || r->header_sent || wev->delayed) {
    return;
  }
  if (wev->timer_set) {
    ngx_del_timer(wev);
  }
  wev->timedout = 0;
}

static ngx_int_t ngx_mrb_async_http_sub_request_done(ngx_http_request_t *sr, void *data, ngx_int_t rc)
{
  ngx_mrb_async_http_ctx_t *actx = data;
  ngx_mrb_reentrant_t *re = actx->re;
  ngx_http_mruby_ctx_t *ctx;
  ngx_mrb_fiber_t *f;
  ngx_buf_t *buffer = NULL;
  size_t body_len = 0;
  ngx_http_mruby_handler_kind_t kind = NGX_HTTP_MRUBY_HANDLER_NONE;
  ngx_flag_t detached;

  // nginx runs the post handler of a subrequest that ends while another
  // subrequest of its parent is the active request of the connection, and
  // again when it finalizes the subrequest later
  // (ngx_http_request_finalizer). That can happen when the handler waits for
  // a later subrequest after one whose Fiber.yield raised (see
  // ngx_mrb_fiber_waits_for). The first run has resumed the handler or left
  // the subrequest alone. The second resumes nothing; while the handler
  // still waits, it sets the write event handler of the parent below, as
  // the end of a subrequest that the handler does not wait for does.
  if (actx->done && (re->fiber == NULL || ngx_mrb_fiber_ended(re))) {
    ngx_mrb_async_http_keep_next_subrequest(sr->parent);
    return rc;
  }

  re->sr = sr;
  re->r = sr->parent;

  // read mruby context of parent request_rec
  ctx = ngx_mrb_http_get_module_ctx(NULL, sr->parent);
  if (ctx == NULL) {
    return NGX_ERROR;
  }

  // The handler ended before the subrequest (see ngx_mrb_fiber_waits_for),
  // and nginx has finalized the parent with the status of that end, or the
  // handler waits for a later timer or subrequest, or for none because the
  // Fiber.yield of this subrequest raised (ngx_mrb_async_wait_failed). The
  // subrequest ends as it would without a post handler, and leaves the
  // response and the module context of the parent to what the handler waits
  // for.
  if (re->fiber != NULL && (actx->done || !ngx_mrb_fiber_waits_for(re))) {
    if (ngx_mrb_fiber_ended(re)) {
      ctx->sub_response_more = 0;
      ngx_log_error(NGX_LOG_NOTICE, sr->connection->log, 0,
                    "%s NOTICE %s:%d: the handler ended before its subrequest, nothing to resume", MODULE_NAME,
                    __func__, __LINE__);
    } else {
      // nginx runs the write event handler of the parent after this
      // subrequest. The handler of the parent returned NGX_AGAIN for this
      // subrequest, so that is ngx_http_writer, which would finalize the
      // parent, without a response, while the handler waits. When the
      // handler waits for a sleep, the timer drives the parent from here, as
      // ngx_mrb_post_fiber does after a sleep. When it waits for a later
      // subrequest, ngx_mrb_async_http_wait_next_subrequest leaves the
      // parent to the end of that subrequest. When it waits for nothing, the
      // same function finalizes the parent after the last subrequest, as
      // ngx_http_writer would, and the parent ends without a response (see
      // ngx_mrb_async_wait_failed). nginx does not wait for an mruby_set
      // handler that waited for a subrequest, so the parent is elsewhere, and
      // keeps the write event handler that it has there.
      f = (ngx_mrb_fiber_t *)re->fiber;
      if (re->r->background || !ngx_mrb_fiber_holds_request(re->r, f)) {
        ngx_mrb_async_http_keep_next_subrequest(re->r);
      } else if (!f->armed_sleep) {
        re->r->write_event_handler = ngx_mrb_async_http_wait_next_subrequest;
      } else if (f->kind == NGX_HTTP_MRUBY_HANDLER_CONTENT) {
        re->r->write_event_handler = ngx_http_request_empty_handler;
      } else {
        ngx_mrb_async_ignore_events(re->r, f);
      }
      ngx_log_error(NGX_LOG_NOTICE, sr->connection->log, 0,
                    "%s NOTICE %s:%d: the handler does not wait for this subrequest, nothing to resume", MODULE_NAME,
                    __func__, __LINE__);
    }
    actx->done = 1;
    return rc;
  }
  actx->done = 1;

  ngx_log_debug1(NGX_LOG_DEBUG_HTTP, sr->parent->connection->log, 0, "http_sub_request done s:%ui",
                 sr->parent->headers_out.status);

  ctx->sub_response_more = 0;

  // Set the whole response in the parent's module context before its fiber
  // resumes, so that nothing of the response of an earlier subrequest stays:
  // the status, the headers the subrequest set (also without a response
  // header), and the body it has in memory. A subrequest that ended before a
  // response header has an empty body, so the body is read only for a
  // subrequest that reached a response.
  //
  // The body is in sr->out, for a subrequest with an upstream as for one
  // without: nginx passes the body of a subrequest in memory through the
  // output filters, and its postpone filter copies it into one buffer of
  // subrequest_output_buffer_size (ngx_http_postpone_filter_in_memory).
  // The upstream's own buffer holds only what nginx read last: an upstream
  // with proxy_buffering on reads the rest of a body into the same buffer or
  // into others, and one with proxy_buffering off empties it after it has
  // passed each part on.
  ctx->sub_response_status = ngx_mrb_async_http_sub_response_status(sr, rc);
  ctx->sub_response_headers = sr->headers_out;
  ctx->sub_response_body = NULL;
  ctx->sub_response_body_length = 0;

  if ((sr->headers_out.status != 0 || rc == NGX_OK) && sr->out) {
    buffer = sr->out->buf;
  }

  if (buffer != NULL && buffer->pos != buffer->last) {
    body_len = buffer->last - buffer->pos;
    ctx->sub_response_body = ngx_palloc(re->r->pool, body_len);
    if (ctx->sub_response_body == NULL) {
      // the parent's handler is resumed with an empty body
      ngx_log_error(NGX_LOG_ERR, sr->connection->log, 0, "%s ERROR %s:%d: failed to allocate the body of the subrequest",
                    MODULE_NAME, __func__, __LINE__);
    } else {
      ngx_memcpy(ctx->sub_response_body, buffer->pos, body_len);
      ctx->sub_response_body_length = body_len;
    }
  }

  // ngx_mrb_post_fiber clears re->fiber when the handler ends
  f = (ngx_mrb_fiber_t *)re->fiber;
  if (f != NULL) {
    kind = f->kind;
  }

  // The subrequest has ended. The postpone filter can post it once more, when
  // the handler writes its response below: nginx 1.28 and older would run the
  // phases of the subrequest again then, and end the request with their result.
  sr->write_event_handler = ngx_http_request_empty_handler;

  ngx_mrb_async_http_stop_send_timeout(re->r);
  if (sr->background && kind != NGX_HTTP_MRUBY_HANDLER_SET &&
      re->r->write_event_handler == ngx_http_request_empty_handler) {
    re->r->write_event_handler = ngx_mrb_async_http_background_parent;
  }

  // While the fiber resumes here, a Nginx::Async.sleep or
  // Nginx::Async::HTTP.sub_request from it raises (ngx_mrb_async_request),
  // because nginx runs this from inside the finalization of the subrequest.
  ctx->async_subrequest_resuming = 1;
  rc = ngx_mrb_post_fiber(re, ctx);
  ctx->async_subrequest_resuming = 0;
  // Nginx.redirect: nginx posts the parent after this subrequest. The redirect
  // can also be that of a handler which has ended before this mruby_set handler,
  // whose status counts then.
  detached = f != NULL && f->detached;
  if (ctx->redirect != NULL && !detached) {
    return NGX_DONE;
  }
  // nginx answers for these statuses (ngx_http_finalize_request), with the
  // location of an error_page, for example, whose handlers can wait: that is
  // left to after this subrequest too, as the end of an mruby_set handler that
  // nginx does not wait for is (ngx_mrb_async_end_request).
  if (ngx_mrb_async_status_answers(rc) && !re->r->header_sent) {
    ctx->async_ended_status = rc;
    re->r->write_event_handler = ngx_mrb_async_status_event_handler;
    return NGX_DONE;
  }
  // Nginx::DONE, as when the handler has not waited: a content handler ends the
  // request, and those of the other phases keep it with them. nginx still needs the
  // request for the end of this subrequest, and runs the write event handler after
  // that. A request that is a subrequest itself ends in both cases.
  if (rc == NGX_DONE) {
    if (kind == NGX_HTTP_MRUBY_HANDLER_CONTENT || re->r != re->r->main) {
      ngx_mrb_async_end_unanswered(re->r, ctx);
    } else {
      re->r->write_event_handler = ngx_http_request_empty_handler;
    }
    return rc;
  }
  // An mruby_set handler that slept before the subrequest ends the request, as
  // it does when it ends after the sleep: no phase handler takes its result.
  if (rc != NGX_DECLINED && (rc != NGX_OK || kind == NGX_HTTP_MRUBY_HANDLER_SET)) {
    ngx_mrb_async_finalize_request(re->r, rc);
    return NGX_DONE;
  }

  // The handler let the request go on: ngx_mrb_async_phases_event_handler runs
  // the next phases. After an mruby_set handler that nginx did not wait for, the
  // request is in a later phase. When a handler there waits for a subrequest of
  // its own and the checker of its phase installed ngx_http_writer (see
  // ngx_mrb_async_handler_waits), nginx runs that for the parent after this
  // subrequest, and it would finalize the parent before that handler ends.
  if (rc == NGX_DECLINED) {
    ngx_mrb_async_http_keep_next_subrequest(re->r);
    return rc;
  }

  // A server rewrite or rewrite handler that waited in Nginx::Async.sleep
  // before the subrequest, and whose output, written before the sleep, is the
  // response: ngx_mrb_finalize_rputs has sent it, and dropped the module
  // context. nginx runs the write event handler of the parent after this
  // subrequest, and that is the one of the phases here (ngx_mrb_post_fiber put
  // it back), which would run the handler again. The request ends here, as the
  // checker of these phases ends it after a handler that did not wait.
  if (kind != NGX_HTTP_MRUBY_HANDLER_CONTENT && re->r->write_event_handler == ngx_http_core_run_phases &&
      ngx_http_get_module_ctx(re->r, ngx_http_mruby_module) != ctx) {
    ngx_http_finalize_request(re->r, rc);
    return NGX_DONE;
  }

  // The handler ended without output and without a status. nginx runs the
  // write event handler of the parent after this subrequest. When that is the
  // one of the phases (ngx_mrb_post_fiber put it back for an access or
  // post_read handler, and for a handler that waited in Nginx::Async.sleep
  // before the subrequest), the checker calls the handler again from
  // ngx_mrb_async_phases_event_handler: it takes the result from there
  // (ngx_mrb_run_request), and the code does not run again.
  if (rc == NGX_OK && kind != NGX_HTTP_MRUBY_HANDLER_CONTENT &&
      re->r->write_event_handler == ngx_http_core_run_phases &&
      ngx_http_get_module_ctx(re->r, ngx_http_mruby_module) == ctx) {
    ctx->async_ended_kind = kind;
    re->r->write_event_handler = ngx_mrb_async_phases_event_handler;
  }

  return rc;
}

/*
 * The write event handler of a parent that has another subrequest in
 * r->postponed when one of its subrequests ends: of a second mruby_set handler,
 * for example, for which nginx does not wait, or of nginx's slice module. The
 * next one becomes the active request of the connection here, after the part of
 * the response that stands before it, and is in r->postponed until it is
 * finalized. nginx's postpone filter takes it out of there, after which
 * ngx_http_writer can finalize the parent before the subrequest has ended.
 * Without another subrequest, the write event handler that the parent had runs.
 * Until then this one stays: the next subrequest can be one of nginx, such as
 * that of auth_request, whose end installs nothing.
 */
static void ngx_mrb_async_http_next_subrequest(ngx_http_request_t *r)
{
  ngx_connection_t *c = r->connection;
  ngx_http_postponed_request_t *pr = r->postponed;

  if (c->data == r && pr != NULL && pr->request == NULL) {
    if (ngx_http_output_filter(r, NULL) == NGX_ERROR) {
      ngx_http_finalize_request(r, NGX_ERROR);
      return;
    }
    if (c->data != r) {
      if (r->postponed == NULL || r->postponed->request != c->data) {
        pr = ngx_palloc(r->pool, sizeof(ngx_http_postponed_request_t));
        if (pr == NULL) {
          ngx_http_finalize_request(r, NGX_ERROR);
          return;
        }
        pr->request = c->data;
        pr->out = NULL;
        pr->next = r->postponed;
        r->postponed = pr;
      }
      return;
    }
  }

  if (!ngx_mrb_async_waits_for_subrequests(r)) {
    r->write_event_handler = ngx_mrb_async_write_event_handler(r);
    r->write_event_handler(r);
  }
}

// Installs ngx_mrb_async_http_next_subrequest for the parent of sr, which ends,
// unless nginx closes the parent (ngx_http_terminate_request). nginx takes sr
// out of r->postponed when it is the active request of the connection; otherwise
// sr stays there as well, until nginx finalizes it a second time.
static void ngx_mrb_async_http_keep_subrequests(ngx_http_request_t *sr)
{
  ngx_http_request_t *r = sr->parent;
  ngx_http_postponed_request_t *pr;
  ngx_http_ephemeral_t *e;
  ngx_http_mruby_ctx_t *ctx;

  for (pr = r->postponed; pr != NULL; pr = pr->next) {
    if (pr->request != NULL && (pr->request != sr || r->connection->data != sr)) {
      break;
    }
  }
  if (pr == NULL) {
    return;
  }
  e = ngx_http_ephemeral(r->main);
  if (r->main->posted_requests == &e->terminal_posted_request) {
    return;
  }

  ctx = ngx_mrb_http_get_module_ctx(NULL, r);
  if (ctx != NULL && !ctx->async_request_ended) {
    ctx->async_write_event_handler = r->write_event_handler;
    r->write_event_handler = ngx_mrb_async_http_next_subrequest;
  }
}

/*
 * nginx gives a read event of the connection to its active request. While the
 * subrequest of an mruby_set handler is that one, nginx can be reading the body
 * of the main request, for proxy_pass for example. The main request looks at the
 * connection again when the subrequest has ended, for a part of the body that has
 * arrived in the meantime and for client_body_timeout. A request that reads nothing
 * does not: ngx_http_test_reading, which nginx sets while a rewrite or content
 * handler waits, only sees whether the client has closed the connection.
 */
static void ngx_mrb_async_http_read_again(ngx_http_request_t *r)
{
  if (r == r->main && r->read_event_handler != ngx_http_block_reading &&
      r->read_event_handler != ngx_http_request_empty_handler && r->read_event_handler != ngx_http_test_reading) {
    ngx_post_event(r->connection->read, &ngx_posted_events);
  }
}

// The post handler of the subrequest. nginx wakes the parent after it, except
// for a subrequest in the background (ngx_mrb_async_http_background_parent).
static ngx_int_t ngx_mrb_async_http_sub_request_ended(ngx_http_request_t *sr, void *data, ngx_int_t rc)
{
  sr->parent->write_event_handler = ngx_mrb_async_write_event_handler(sr->parent);
  rc = ngx_mrb_async_http_sub_request_done(sr, data, rc);
  ngx_mrb_async_http_keep_subrequests(sr);
  ngx_mrb_async_http_read_again(sr->parent);

  if (sr->background && !sr->parent->done && ngx_http_post_request(sr->parent, NULL) != NGX_OK) {
    return NGX_ERROR;
  }
  // nginx leaves the end of a subrequest that is not the active request of the
  // connection to its parent. One that has ended for good, and has gone to the log for
  // that, does nothing more, as an include that has answered while its handler slept:
  // the subrequest ends as one in the background.
  if (sr->parent->logged) {
    sr->background = 1;
  }

  return rc;
}

// The delay of a subrequest in the background (ngx_mrb_async_http_background_run)
typedef struct {
  ngx_event_t timer;
  ngx_http_request_t *sr;
} ngx_mrb_async_http_delay_t;

static void ngx_mrb_async_http_background_run(ngx_http_request_t *sr, ngx_http_event_handler_pt handler);

static void ngx_mrb_async_http_delay_cleanup(void *data)
{
  ngx_mrb_async_http_delay_t *delay = data;

  if (delay->timer.timer_set) {
    ngx_del_timer(&delay->timer);
  }
}

static void ngx_mrb_async_http_delay_handler(ngx_event_t *ev)
{
  ngx_mrb_async_http_delay_t *delay = ev->data;
  ngx_http_request_t *sr = delay->sr;
  ngx_connection_t *c = sr->connection;

  ngx_http_set_log_request(c->log, sr);
  ngx_mrb_async_http_background_run(sr, sr->write_event_handler);
  ngx_http_run_posted_requests(c);
}

/*
 * Runs a subrequest in the background with handler: ngx_http_core_run_phases, or its
 * write event handler after a delay. limit_req delays a request with the timer of the
 * write event of the connection, which wakes the active request of the connection. A
 * subrequest in the background never is that one, and gets a timer of its own instead.
 * The write event is afterwards what it was before: its delay and its timer can be
 * those of limit_req, limit_rate or send_timeout for the active request.
 */
static void ngx_mrb_async_http_background_run(ngx_http_request_t *sr, ngx_http_event_handler_pt handler)
{
  ngx_event_t *wev = sr->connection->write;
  ngx_flag_t timer_set = wev->timer_set, delayed = wev->delayed;
  ngx_msec_t key = wev->timer.key;
  ngx_http_cleanup_t *cln;
  ngx_mrb_async_http_delay_t *delay;

  // the request and its connection stay until the end of this function
  sr->main->count++;

  if (timer_set) {
    ngx_del_timer(wev);
  }
  wev->delayed = 0;

  handler(sr);

  if (wev->delayed && wev->timer_set) {
    cln = ngx_http_cleanup_add(sr, sizeof(ngx_mrb_async_http_delay_t));
    if (cln != NULL) {
      delay = cln->data;
      ngx_memzero(delay, sizeof(ngx_mrb_async_http_delay_t));
      delay->timer.handler = ngx_mrb_async_http_delay_handler;
      delay->timer.data = delay;
      delay->timer.log = sr->connection->log;
      delay->sr = sr;
      cln->handler = ngx_mrb_async_http_delay_cleanup;
      ngx_add_timer(&delay->timer, wev->timer.key - ngx_current_msec);
    } else {
      ngx_http_finalize_request(sr, NGX_HTTP_INTERNAL_SERVER_ERROR);
    }
  }

  wev->delayed = delayed;
  if (wev->timer_set) {
    ngx_del_timer(wev);
  }
  if (timer_set) {
    ngx_add_timer(wev, key - ngx_current_msec);
  }

  ngx_http_finalize_request(sr, NGX_DONE);
}

/*
 * The first handler of the preaccess phase. For the subrequest of a request in the
 * background (ngx_mrb_async_http_background_parent), it runs the rest of the phases,
 * from limit_req on. Nothing in nginx makes a subrequest with both flags. After an
 * error_page, an X-Accel-Redirect or a redirect, the subrequest passes this phase again.
 */
ngx_int_t ngx_mrb_async_http_background_handler(ngx_http_request_t *r)
{
  if (!r->background || !r->subrequest_in_memory) {
    return NGX_DECLINED;
  }

  r->phase_handler++;
  ngx_mrb_async_http_background_run(r, ngx_http_core_run_phases);

  return NGX_DONE;
}

static mrb_value ngx_mrb_async_http_sub_request(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_reentrant_t *re;
  ngx_http_request_t *r, *sr;
  ngx_http_post_subrequest_t *ps;
  ngx_str_t *uri;
  ngx_mrb_async_http_ctx_t *actx;
  ngx_http_mruby_ctx_t *ctx;
  ngx_mrb_no_body_t no_body;
  mrb_value path, query_params;
  ngx_str_t *args = NULL;
  ngx_uint_t flags;
  int argc;

  argc = mrb_get_args(mrb, "S|S", &path, &query_params);

  r = ngx_mrb_async_request(mrb, "Nginx::Async::HTTP.sub_request");

  // A content handler that waited in Nginx::Async.sleep runs from its timer,
  // and its write event handler ignores events (see ngx_mrb_run_request).
  // When the subrequest ended, nginx would run that handler for the request,
  // and nothing would finalize it.
  ctx = ngx_mrb_http_get_module_ctx(mrb, r);
  if (ctx->handler_kind == NGX_HTTP_MRUBY_HANDLER_CONTENT && ctx->async_content_waiting) {
    mrb_raise(mrb, E_RUNTIME_ERROR,
              "Nginx::Async::HTTP.sub_request is not available after Nginx::Async.sleep in a content handler");
  }

  uri = ngx_pcalloc(r->pool, sizeof(ngx_str_t));
  if (uri == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_pcalloc failed on ngx_mrb_async_http_sub_request");
  }

  uri->len = RSTRING_LEN(path);
  if (uri->len == 0) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "http_sub_request path len is 0");
  }
  ngx_mrb_reject_nul_in_path(mrb, (const u_char *)RSTRING_PTR(path), uri->len);

  uri->data = (u_char *)ngx_palloc(r->pool, RSTRING_LEN(path));
  ngx_memcpy(uri->data, RSTRING_PTR(path), uri->len);

  if (argc == 2) {
    /* The query becomes the subrequest's arguments, which nginx appends to the
     * request line it sends to an upstream, a CRLF-delimited line, so a CR, an
     * LF or a NUL in it is rejected before it is stored. */
    ngx_mrb_reject_control_chars(mrb, (const u_char *)RSTRING_PTR(query_params), (size_t)RSTRING_LEN(query_params),
                                 "the query must not contain CR, LF or NUL");
    args = ngx_pcalloc(r->pool, sizeof(ngx_str_t));
    args->len = RSTRING_LEN(query_params);
    args->data = (u_char *)ngx_palloc(r->pool, RSTRING_LEN(query_params));
    ngx_memcpy(args->data, RSTRING_PTR(query_params), args->len);
  }

  re = (ngx_mrb_reentrant_t *)ngx_palloc(r->pool, sizeof(ngx_mrb_reentrant_t));
  re->mrb = mrb;
  re->sr = NULL;
  re->fiber = ctx->fiber_proc;
  ngx_mrb_fiber_arm(re, r, NULL);

  actx = (ngx_mrb_async_http_ctx_t *)ngx_palloc(r->pool, sizeof(ngx_mrb_async_http_ctx_t));
  actx->uri = uri;
  actx->re = re;
  actx->done = 0;

  ps = ngx_palloc(r->pool, sizeof(ngx_http_post_subrequest_t));
  if (ps == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_palloc failed for http_sub_request post subrequest");
  }

  ps->handler = ngx_mrb_async_http_sub_request_ended;
  ps->data = actx;

  ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_sub_request send to %V", actx->uri);

  // the subrequest of a request in the background runs there as well
  // (ngx_mrb_async_http_background_parent)
  flags = NGX_HTTP_SUBREQUEST_IN_MEMORY;
  if (r->background) {
    flags |= NGX_HTTP_SUBREQUEST_BACKGROUND;
  }

  /* The subrequest is a GET without a body. ngx_http_subrequest sets its method,
   * but gives it the headers and the body of the request that makes it: it gets
   * those of a request without a body instead. */
  if (ngx_mrb_no_body_prepare(r, ps, &no_body) != NGX_OK) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate the headers of the subrequest");
  }

  if (ngx_http_subrequest(r, actx->uri, args, &sr, no_body.post_subrequest, flags) != NGX_OK) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_http_subrequest failed for http_sub_rquest method");
  }

  ngx_mrb_no_body_set(sr, &no_body);

  ctx->sub_response_more = 1;

  return self;
}

static mrb_value ngx_mrb_async_http_last_response(mrb_state *mrb, mrb_value self)
{
  struct RClass *response_class, *http_class, *async_class, *ngx_class;
  ngx_http_request_t *r;
  ngx_http_mruby_ctx_t *ctx;
  mrb_value sub_response_instance;

  r = ngx_mrb_get_request_or_raise(mrb);
  ctx = ngx_mrb_http_get_module_ctx(mrb, r);

  mrb_value headers = build_response_headers_to_hash(mrb, ctx->sub_response_headers);
  mrb_value status = mrb_fixnum_value(ctx->sub_response_status);
  mrb_value body = mrb_str_new(mrb, (char *)ctx->sub_response_body, ctx->sub_response_body_length);

  ngx_class = mrb_class_get_id(mrb, NGX_HTTP_MRUBY_SYM(mrb, NGINX));
  async_class =
      (struct RClass *)mrb_class_ptr(mrb_const_get(mrb, mrb_obj_value(ngx_class), NGX_HTTP_MRUBY_SYM(mrb, ASYNC)));
  http_class =
      (struct RClass *)mrb_class_ptr(mrb_const_get(mrb, mrb_obj_value(async_class), NGX_HTTP_MRUBY_SYM(mrb, HTTP)));
  response_class =
      (struct RClass *)mrb_class_ptr(mrb_const_get(mrb, mrb_obj_value(http_class), NGX_HTTP_MRUBY_SYM(mrb, RESPONSE)));
  sub_response_instance = mrb_class_new_instance(mrb, 0, 0, response_class);

  mrb_iv_set(mrb, sub_response_instance, NGX_HTTP_MRUBY_SYM(mrb, IV_HEADERS), headers);
  mrb_iv_set(mrb, sub_response_instance, NGX_HTTP_MRUBY_SYM(mrb, IV_STATUS), status);
  mrb_iv_set(mrb, sub_response_instance, NGX_HTTP_MRUBY_SYM(mrb, IV_BODY), body);
  return sub_response_instance;
}

void ngx_mrb_async_class_init(mrb_state *mrb, struct RClass *class)
{
  struct RClass *class_async, *class_async_http;

  class_async = mrb_define_class_under(mrb, class, "Async", mrb->object_class);
  mrb_define_class_method(mrb, class_async, "__sleep", ngx_mrb_async_sleep, MRB_ARGS_REQ(1));
  mrb_define_class_method(mrb, class_async, "__wait_failed", ngx_mrb_async_wait_failed, MRB_ARGS_NONE());

  class_async_http = mrb_define_class_under(mrb, class_async, "HTTP", mrb->object_class);
  mrb_define_class_method(mrb, class_async_http, "__sub_request", ngx_mrb_async_http_sub_request, MRB_ARGS_ARG(1, 1));
  mrb_define_class_method(mrb, class_async_http, "last_response", ngx_mrb_async_http_last_response, MRB_ARGS_NONE());
}
