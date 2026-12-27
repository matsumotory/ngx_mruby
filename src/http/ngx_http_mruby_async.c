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

// The data of the timer of Nginx::Async.sleep: the record (through its
// fiber) and the request that it runs for
typedef struct {
  mrb_value *fiber;
  ngx_http_request_t *r;
} ngx_mrb_reentrant_t;

// The data of the post handler of a subrequest: the subrequest (sr), the
// record that waits for it (record), done once the first call of the post
// handler copied the response, and the next one of those that the record left
typedef struct ngx_mrb_async_http_ctx_s ngx_mrb_async_http_ctx_t;
struct ngx_mrb_async_http_ctx_s {
  ngx_str_t *uri;
  ngx_http_request_t *sr;
  ngx_http_mrb_fiber_t *record;
  ngx_mrb_async_http_ctx_t *next;
  unsigned done : 1;
};

/*
 * The record of a handler's fiber, allocated from the request pool for each
 * run of a handler (the common part is in src/common/ngx_mruby_fiber.h).
 * ctx->fiber_proc and re->fiber point to its first member, the fiber.
 *
 * - kind is the handler that runs the fiber, also when a timer or a
 *   subrequest resumes it.
 * - sleep is the data of the resume of Nginx::Async.sleep, for the one timer
 *   of the record; the record keeps it because it waits for one timer or one
 *   subrequest at a time. sleep.r is the request that the record runs for,
 *   from the start of the run.
 * - posted is the entry of the posted request of the wake, allocated at the
 *   first wait (ngx_http_mrb_fiber_prepare_wait), so that a run that never
 *   waits does not carry it.
 * - result is the result that the code set (Nginx.return,
 *   Nginx.send_header, Nginx.status_code=, Nginx.redirect with a URL), when
 *   has_result is set: the result of a handler is its own, not one that an
 *   earlier handler of the request stored (Q6 of section 9 of
 *   docs/proposals/core-stabilization.md).
 * - status is the status that the code set last with Nginx.return,
 *   Nginx.send_header or Nginx.status_code=, as the code gave it, or 0 when
 *   it set none; Nginx.redirect with a URL resets it to 0. Unlike result, a
 *   200 that such a call answers with 500 when the handler has no output
 *   stays 200. The caller of ngx_mrb_finalize_rputs passes it, so that a
 *   status set before the output is sent with it (decision 6 of
 *   docs/proposals/core-alpha1.md).
 * - sub_request is the data of the post handler of the subrequest that the
 *   record waits for, or NULL, and left is the first one of the subrequests
 *   that it does not wait for (ngx_http_mrb_fiber_leave_subrequest).
 * - set_var_target is the variable of the directive of an mruby_set handler,
 *   which gets the value of the code after a wait, and next_set the next one
 *   of the handlers of the same script that wait (ctx->wait is the first).
 *   nginx goes on with the script while they wait.
 * - set_refusal: the code of an mruby_set handler made a call that could
 *   answer or end the request on v2 and raises there on v3
 *   (ngx_http_mrb_fiber_mark_set_refusal).
 *
 * Every wait ends through the wake and nginx's phase checker: the timer only
 * marks the record READY and posts the request with posted, and the end of a
 * subrequest only marks it READY (nginx wakes the parent itself). No timer
 * and no post handler resumes a fiber (section 2.9 of
 * docs/proposals/core-alpha1.md).
 *
 * Only a wait that began ends it, and only the one that the record began
 * last. Nginx::Async.sleep arms its timer and Nginx::Async::HTTP.sub_request
 * posts its subrequest before their Fiber.yield, which raises in a block
 * that a method written in C calls; the code can rescue that, wait again or
 * call Fiber.yield itself. Such a wait did not begin: when its Fiber.yield
 * raises, Nginx::Async.__abandon_wait deletes its timer and takes the record
 * from its subrequest (ngx_mrb_async_abandon_wait). Each wait also does both
 * for an earlier one (ngx_http_mrb_fiber_prepare_wait), for code that calls
 * __sleep or __sub_request without the Fiber.yield, and the timer is deleted
 * when the fiber ends.
 */
struct ngx_http_mrb_fiber_s {
  ngx_mrb_fiber_t base;
  ngx_http_mruby_handler_kind_t kind;
  // next to kind, in the space that the alignment of sleep leaves;
  // has_response: the post handler of a subrequest copied the response, and
  // the next resume passes it to the fiber
  // after_redirect: the code wrote output or set a status after
  // Nginx.redirect, which are not sent
  unsigned has_result : 1;
  unsigned has_response : 1;
  unsigned after_redirect : 1;
  unsigned set_refusal : 1;
  ngx_mrb_reentrant_t sleep;
  ngx_http_posted_request_t *posted;
  // the local URI of Nginx.redirect, which takes effect when the handler
  // ends (ngx_http_mrb_fiber_redirect), or NULL (Q2 of section 9 of the
  // proposal)
  ngx_str_t *redirect;
  ngx_int_t result;
  ngx_int_t status;
  // the Nginx::Async::HTTP::Response that sub_request returned, kept in
  // response_slot of the GC root holder until the fiber ends, so that
  // Nginx::Async::HTTP.last_response returns the same object (4.7 of the
  // proposal)
  mrb_value response;
  mrb_int response_slot;
  ngx_mrb_async_http_ctx_t *sub_request;
  ngx_mrb_async_http_ctx_t *left;
  ngx_str_t *set_var_target;
  ngx_http_mrb_fiber_t *next_set;
};

// The data of ngx_mrb_async_http_response_body
typedef struct {
  ngx_http_mruby_ctx_t *ctx;
  ngx_http_mrb_fiber_t *record;
} ngx_mrb_async_http_response_t;

static ngx_mrb_fiber_outcome_t ngx_mrb_run_fiber(mrb_state *mrb, mrb_value *fiber_proc, mrb_value *result);
static void ngx_http_mrb_wait_handler(ngx_http_request_t *r);
static mrb_value ngx_mrb_async_http_response_body(mrb_state *mrb, void *data);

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
 *   in the post_read phase, before the handlers of ngx_mruby
 *   (ngx_http_mruby_handler_init), and in the preaccess phase of a location
 *   with a set_real_ip_from of its own. A redirect, error_page or try_files
 *   can lead to such a location after any handler, until the response header
 *   is sent.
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

/*
 * Returns the execution context of the request, or raises a RuntimeError when
 * there is no request, when no handler fiber runs (Ruby code that runs for
 * the request outside the fiber of its handler, such as the to_s of the
 * result of mruby_set), when the handler that runs cannot wait, or when
 * nginx could not call the handler again after the wait: the handler runs
 * inside the Ruby call of another handler (an outer context has a record of
 * its own), or its module context is no longer the one its fiber runs with
 * (an internal redirect replaced it). ngx_mruby makes neither happen since
 * Nginx.redirect raises where it would redirect inside the Ruby call; the
 * last two checks keep every wait on the path of the wake (section 2.9 of
 * docs/proposals/core-alpha1.md). Nginx::Async.sleep and
 * Nginx::Async::HTTP.sub_request call it before they arm a timer or post a
 * subrequest, so a refused call leaves nothing behind that could touch the
 * request later.
 */
static ngx_mrb_exec_t *ngx_mrb_async_request(mrb_state *mrb, const char *method)
{
  ngx_mrb_exec_t *exec, *outer;
  ngx_http_mruby_ctx_t *ctx;

  exec = ngx_mrb_exec_require(mrb, NGX_MRB_EXEC_HTTP_REQUEST, method);
  if (exec->record == NULL) {
    mrb_raisef(mrb, E_RUNTIME_ERROR, "%s is not available in %s", method,
               ngx_mrb_exec_kind_name(NGX_HTTP_MRUBY_HANDLER_NONE));
  }
  if (!ngx_mrb_handler_can_wait(exec->kind)) {
    ngx_mrb_exec_raise(mrb, exec, NGX_MRB_EXEC_HTTP_WAIT, method);
  }

  for (outer = exec->prev; outer != NULL; outer = outer->prev) {
    if (outer->record != NULL) {
      mrb_raisef(mrb, E_RUNTIME_ERROR, "%s is not available in a handler that runs inside another handler", method);
    }
  }

  ctx = ngx_http_get_module_ctx((ngx_http_request_t *)exec->on, ngx_http_mruby_module);
  if (ctx == NULL || (ngx_http_mrb_fiber_t *)ctx->fiber_proc != exec->record) {
    mrb_raisef(mrb, E_RUNTIME_ERROR, "%s is not available after an internal redirect replaced the module context",
               method);
  }

  return exec;
}

// Frees the slot of the response that sub_request returned, once
static void ngx_http_mrb_fiber_drop_response(ngx_http_mrb_fiber_t *f)
{
  if (f->response_slot != NGX_MRB_GC_ROOTS_NONE) {
    ngx_mrb_gc_roots_remove(f->base.mrb, f->response_slot);
    f->response_slot = NGX_MRB_GC_ROOTS_NONE;
    f->response = mrb_nil_value();
  }
}

// The owner hook of a record: a request cleanup of the main request, which
// nginx runs when it terminates the request and before it frees the request
// pool. It deletes a pending timer, so that the timer never fires on a freed
// pool, and frees the slot of a fiber that still waits and the slot of the
// response that sub_request returned.
static void ngx_http_mrb_fiber_owner_cleanup(void *data)
{
  ngx_http_mrb_fiber_drop_response(data);
  ngx_mrb_fiber_cancel(data);
}

// The delay of a subrequest in the background (ngx_http_mrb_run_in_background)
typedef struct {
  ngx_event_t timer;
  ngx_http_request_t *sr;
} ngx_http_mrb_delay_t;

static void ngx_http_mrb_run_in_background(ngx_http_request_t *sr, ngx_http_event_handler_pt handler);

static void ngx_http_mrb_delay_cleanup(void *data)
{
  ngx_http_mrb_delay_t *delay = data;

  if (delay->timer.timer_set) {
    ngx_del_timer(&delay->timer);
  }
}

static void ngx_http_mrb_delay_handler(ngx_event_t *ev)
{
  ngx_http_mrb_delay_t *delay = ev->data;
  ngx_http_request_t *sr = delay->sr;
  ngx_connection_t *c = sr->connection;

  ngx_http_set_log_request(c->log, sr);
  ngx_http_mrb_run_in_background(sr, sr->write_event_handler);
  ngx_http_run_posted_requests(c);
}

// Makes the timer of an event of the connection what it was: not set, or with this key
static void ngx_http_mrb_restore_timer(ngx_event_t *ev, ngx_flag_t set, ngx_msec_t key)
{
  if (ev->timer_set && (!set || ev->timer.key != key)) {
    ngx_del_timer(ev);
  }
  if (set && !ev->timer_set) {
    ngx_add_timer(ev, key - ngx_current_msec);
  }
}

/*
 * Runs a subrequest in the background with handler: ngx_http_core_run_phases, or its
 * write event handler after a delay. The events of the connection wake the active
 * request of the connection, which a subrequest in the background never is, and the
 * timers of these events are those of the active request. So they are afterwards what
 * they were before:
 * - limit_req delays a request with the timer of the write event. The subrequest gets
 *   a timer of its own instead. The write event can have a timer already, that of
 *   limit_rate or of send_timeout.
 * - An upstream deletes the timer of the read event when it starts, which can be that
 *   of the request body, which the active request reads (client_body_timeout). The timer
 *   of a body that nginx discards stays deleted: a subrequest that runs on after the
 *   response does not end with it. So it does when nginx has come to the end of that
 *   body (ngx_http_block_reading): the connection takes its next request.
 */
static void ngx_http_mrb_run_in_background(ngx_http_request_t *sr, ngx_http_event_handler_pt handler)
{
  ngx_event_t *rev = sr->connection->read, *wev = sr->connection->write;
  ngx_flag_t read_timer, write_timer = wev->timer_set, delayed = wev->delayed;
  ngx_msec_t read_key, write_key = wev->timer.key;
  ngx_http_cleanup_t *cln;
  ngx_http_mrb_delay_t *delay;

  ngx_http_mrb_check_body(sr->main);
  read_timer = rev->timer_set;
  read_key = rev->timer.key;

  // the request and its connection stay until the end of this function
  sr->main->count++;

  if (write_timer) {
    ngx_del_timer(wev);
  }
  wev->delayed = 0;

  handler(sr);

  if (wev->delayed && wev->timer_set) {
    cln = ngx_http_cleanup_add(sr, sizeof(ngx_http_mrb_delay_t));
    if (cln != NULL) {
      delay = cln->data;
      ngx_memzero(delay, sizeof(ngx_http_mrb_delay_t));
      delay->timer.handler = ngx_http_mrb_delay_handler;
      delay->timer.data = delay;
      delay->timer.log = sr->connection->log;
      delay->sr = sr;
      cln->handler = ngx_http_mrb_delay_cleanup;
      ngx_add_timer(&delay->timer, wev->timer.key - ngx_current_msec);
    } else {
      ngx_http_finalize_request(sr, NGX_HTTP_INTERNAL_SERVER_ERROR);
    }
  }

  wev->delayed = delayed;
  ngx_http_mrb_restore_timer(wev, write_timer, write_key);
  if (sr->main->read_event_handler != ngx_http_discarded_request_body_handler &&
      sr->main->read_event_handler != ngx_http_block_reading) {
    ngx_http_mrb_restore_timer(rev, read_timer, read_key);
  }

  ngx_http_finalize_request(sr, NGX_DONE);
}

// Whether a subrequest that a handler of the main request r, or of a subrequest of it,
// has left still runs. The records of the handlers are in the cleanups of r.
static ngx_flag_t ngx_http_mrb_has_left_subrequest(ngx_http_request_t *r)
{
  ngx_http_cleanup_t *cln;
  ngx_mrb_async_http_ctx_t *left;

  for (cln = r->cleanup; cln != NULL; cln = cln->next) {
    if (cln->handler != ngx_http_mrb_fiber_owner_cleanup) {
      continue;
    }
    for (left = ((ngx_http_mrb_fiber_t *)cln->data)->left; left != NULL; left = left->next) {
      if (!left->sr->done) {
        return 1;
      }
    }
  }

  return 0;
}

// The content handler of a request that a handler has left a subrequest of: it calls the
// one of the location, and then looks after the body, for a request that waits for its
// response from there on.
static ngx_int_t ngx_http_mrb_content_handler(ngx_http_request_t *r)
{
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  ngx_int_t rc;

  if (ctx == NULL || ctx->left_content_handler == NULL) {
    return NGX_HTTP_INTERNAL_SERVER_ERROR;
  }
  r->content_handler = ctx->left_content_handler;
  rc = r->content_handler(r);
  ngx_http_mrb_check_body(r);

  return rc;
}

// Has nginx call the content handler of the location of the main request r in
// ngx_http_mrb_content_handler. nginx sets that of another location again. Once the
// content phase has begun, the handler stays: the modules that make a clone of the request
// give it to the clone.
static void ngx_http_mrb_wrap_content_handler(ngx_http_request_t *r)
{
  ngx_http_core_main_conf_t *cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
  ngx_http_mruby_ctx_t *ctx;

  if (r->content_handler == NULL || r->content_handler == ngx_http_mrb_content_handler ||
      cmcf->phase_engine.handlers[r->phase_handler].checker == ngx_http_core_content_phase) {
    return;
  }
  ctx = ngx_mrb_http_get_module_ctx(NULL, r);
  if (ctx != NULL) {
    ctx->left_content_handler = r->content_handler;
    r->content_handler = ngx_http_mrb_content_handler;
  }
}

/*
 * The first handler of the preaccess phase. For a subrequest of
 * Nginx::Async::HTTP.sub_request in the background, it runs the rest of the phases,
 * from limit_req on: a subrequest of a handler that does not wait for it
 * (ngx_http_mrb_fiber_leave_subrequest), or of a request that runs in the background
 * itself, such as the copy that the mirror module makes. Nothing in nginx makes a
 * subrequest with both flags. After an error_page, an X-Accel-Redirect or a redirect,
 * the subrequest passes this phase again.
 *
 * For another request, it only looks after the body (ngx_http_mrb_leave_body), now and
 * after the content handler.
 */
ngx_int_t ngx_http_mrb_background_handler(ngx_http_request_t *r)
{
  if (!r->background || !r->subrequest_in_memory) {
    ngx_http_mrb_check_body(r->main);
    if (r->cleanup != NULL && r == r->main && ngx_http_mrb_has_left_subrequest(r)) {
      ngx_http_mrb_wrap_content_handler(r);
    }
    return NGX_DECLINED;
  }

  r->phase_handler++;
  ngx_http_mrb_run_in_background(r, ngx_http_core_run_phases);

  return NGX_DONE;
}

/*
 * The first handler of the server_rewrite and rewrite phases, in a configuration with
 * post_action. A request goes to the location of its post_action through one of these
 * two phases, after its response and also when it ends without one, and no header
 * filter runs there.
 */
ngx_int_t ngx_http_mrb_post_action_handler(ngx_http_request_t *r)
{
  if (r->post_action && r == r->main) {
    ngx_http_mrb_leave_body(r);
  }

  return NGX_DECLINED;
}

// Whether the main request r, in the location of its post_action, has a body that no
// handler has read and of which a part has still to come. One that is complete in the
// buffer of the header needs nothing: nginx reads or discards it at once.
static ngx_flag_t ngx_http_mrb_post_action_has_body(ngx_http_request_t *r)
{
  if (!r->post_action || r->request_body != NULL || r->header_in == NULL) {
    return 0;
  }
#if (NGX_HTTP_V2)
  if (r->stream) {
    return 0;
  }
#endif

  return r->headers_in.chunked || r->headers_in.content_length_n > (off_t)(r->header_in->last - r->header_in->pos);
}

/*
 * A subrequest that a handler has left (ngx_http_mrb_fiber_leave_subrequest) runs to its
 * end, also after the response of the request. It does not depend on the rest of the
 * request body, on the time in which that comes, or on what the client does then: while
 * such a subrequest runs, the rest of a body that no handler has read stays in the
 * connection.
 *
 * When nginx reads that rest to discard it, this ends the reading and returns the
 * reference to the request that goes with it. The request gets an r->request_body, with
 * which nginx does not read or discard a body, neither now nor in the location of a
 * post_action. The body has a rest, so it is not complete for the code of a later
 * handler (Nginx::Request#body_json, for example), and a proxy_pass after this sends one
 * of the length 0.
 *
 * nginx closes the connection after the last subrequest, as it does after a response to
 * a request whose body it has not read (lingering_close), and the response has
 * "Connection: close" when its header is not out yet. All of this is about HTTP/1.x,
 * where the next request comes after the body on the same connection.
 */
void ngx_http_mrb_leave_body(ngx_http_request_t *r)
{
  ngx_event_t *rev = r->connection->read;

  if (!r->discard_body && r->read_event_handler != ngx_http_discarded_request_body_handler &&
      !ngx_http_mrb_post_action_has_body(r)) {
    return;
  }
  if (!ngx_http_mrb_has_left_subrequest(r)) {
    return;
  }

  ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http mruby leaves the rest of the request body");

  if (r->discard_body) {
    r->discard_body = 0;
    r->count--;
  }
  if (r->read_event_handler == ngx_http_discarded_request_body_handler) {
    r->read_event_handler = ngx_http_block_reading;
  }

  r->headers_in.content_length_n = 0;
  if (r->request_body == NULL) {
    r->request_body = ngx_pcalloc(r->pool, sizeof(ngx_http_request_body_t));
  }
  if (r->request_body != NULL) {
    r->request_body->rest = 1;
  } else {
    // without memory for it, the request goes on as one without a body
    r->headers_in.chunked = 0;
  }

  r->keepalive = 0;
  r->lingering_close = 1;
  r->lingering_time = 0;
  // the timer of the body: nothing else reads from the client meanwhile
  if (rev->timer_set) {
    ngx_del_timer(rev);
  }
  rev->timedout = 0;
}

// The first write event handler of a subrequest that a handler left
static void ngx_http_mrb_background_start(ngx_http_request_t *sr)
{
  // the code of the handler has ended, or waits
  ngx_http_mrb_check_body(sr->main);
  ngx_http_handler(sr);
}

/*
 * Takes the record from the subrequest whose wait did not begin, and lets that
 * subrequest run to its end in the background, as the copy that the mirror module
 * makes. nginx has not run it yet: its call is one of the handler that runs now.
 * In r->postponed, as nginx made it, it would come before the response of the
 * request, and it could be the active request of the connection, which gets the
 * events of the client; at its end, nginx would wake the request, whose handler
 * does not wait for it. Nobody gets the body of its response, so nginx sends none
 * (header_only), as for that copy.
 */
static void ngx_http_mrb_fiber_leave_subrequest(ngx_http_mrb_fiber_t *f)
{
  ngx_http_request_t *sr, *r;
  ngx_http_postponed_request_t **p;
  ngx_mrb_async_http_ctx_t *left = f->sub_request;

  if (left == NULL) {
    return;
  }
  sr = left->sr;
  f->sub_request = NULL;
  if (sr == NULL) {
    return;
  }

  // that of a request in the background is outside r->postponed already
  if (!sr->background) {
    r = sr->parent;
    for (p = &r->postponed; *p != NULL; p = &(*p)->next) {
      if ((*p)->request == sr) {
        *p = (*p)->next;
        break;
      }
    }
    if (r->connection->data == sr) {
      r->connection->data = r;
    }
    sr->background = 1;
  }
  sr->header_only = 1;
  sr->write_event_handler = ngx_http_mrb_background_start;
  left->next = f->left;
  f->left = left;
  ngx_http_mrb_check_body(sr->main);
  ngx_http_mrb_wrap_content_handler(sr->main);
}

/*
 * Prepares the first and every later wait of the fiber that runs now, before
 * the wait is armed: the owner hook once, then the slot in the GC root
 * holder. Returns the record, or raises without arming anything.
 */
static ngx_http_mrb_fiber_t *ngx_http_mrb_fiber_prepare_wait(mrb_state *mrb, ngx_http_request_t *r,
                                                             ngx_http_mruby_ctx_t *ctx)
{
  ngx_http_mrb_fiber_t *f = (ngx_http_mrb_fiber_t *)ctx->fiber_proc;
  ngx_http_cleanup_t *cln;

  // Only the fiber that runs now can wait. Ruby code that runs for the
  // record after its fiber ended (the inspect of its exception, for example)
  // finds it in another state.
  if (f == NULL || f->base.state != NGX_MRB_FIBER_RUNNING) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx::Async is not available without a running handler fiber");
  }

  if (!f->base.hooked) {
    cln = ngx_http_cleanup_add(r, 0);
    if (cln == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_http_cleanup_add failed");
    }
    cln->handler = ngx_http_mrb_fiber_owner_cleanup;
    cln->data = &f->base;
    f->base.hooked = 1;
  }

  // the entry of the posted request of the wake (ngx_http_mrb_fiber_wake),
  // once per record
  if (f->posted == NULL) {
    f->posted = ngx_palloc(r->pool, sizeof(ngx_http_posted_request_t));
    if (f->posted == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate the posted request of the wait");
    }
  }

  if (ngx_mrb_fiber_hold(&f->base) != NGX_OK) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to keep the fiber of the handler from the GC");
  }

  // what an earlier wait that did not begin left, when the code called
  // __sleep or __sub_request without the Fiber.yield (a Fiber.yield that
  // raises calls __abandon_wait): its timer, and its subrequest, whose post
  // handler then leaves the record alone
  ngx_mrb_fiber_delete_timer(&f->base);
  ngx_http_mrb_fiber_leave_subrequest(f);

  return f;
}

// Whether exc is the SystemExit of exit, which the core gem mruby-exit defines
static ngx_flag_t ngx_http_mrb_exception_is_exit(mrb_state *mrb, mrb_value exc)
{
  mrb_value c, object = mrb_obj_value(mrb->object_class);
  mrb_sym name = mrb_intern_check_cstr(mrb, "SystemExit");

  if (name == 0 || !mrb_const_defined(mrb, object, name)) {
    return 0;
  }
  c = mrb_const_get(mrb, object, name);
  return mrb_class_p(c) && mrb_obj_is_kind_of(mrb, exc, mrb_class_ptr(c));
}

// Logs the exception of a fiber that raised. The execution context that ran
// before the fiber comes back first, as when the exception was logged after
// the fiber returned: the inspect of the exception is Ruby code that runs
// outside the handler fiber.
static void ngx_http_mrb_fiber_log_raise(mrb_state *mrb, mrb_value exc, void *data)
{
  ngx_mrb_exec_t *exec = data;

  ngx_mrb_exec_pop(mrb, exec);
  // exit ended the worker on v2, with the requests that it served. Whether a
  // search with a regular expression takes too many steps depends on the value
  // that the code looks at, so a client could keep the code from its answer.
  if (exec->kind == NGX_HTTP_MRUBY_HANDLER_SET &&
      (ngx_http_mrb_exception_is_exit(mrb, exc) || ngx_mrb_is_search_limit_error(mrb, exc))) {
    ngx_http_mrb_fiber_mark_set_refusal(exec);
  }
  ngx_mrb_raise_error(mrb, exc, exec->on);
}

ngx_mrb_fiber_outcome_t ngx_mrb_start_fiber(ngx_http_request_t *r, mrb_state *mrb, struct RProc *rproc,
                                            mrb_value *result, ngx_http_mruby_handler_kind_t kind,
                                            ngx_http_mrb_fiber_t **record)
{
  ngx_http_mrb_fiber_t *f;
  ngx_http_mruby_ctx_t *ctx;

  *record = NULL;
  // a failed allocation is logged, not raised: the caller may run outside
  // Ruby code (mrb->jmp is NULL), where a raise would abort the process
  ctx = ngx_mrb_http_get_module_ctx(NULL, r);
  if (ctx == NULL) {
    return NGX_MRB_FIBER_RAISED;
  }
  ctx->async_handler_result = result;

  f = ctx->event_fiber;
  if (kind == NGX_HTTP_MRUBY_HANDLER_EVENT_FILTER && f != NULL &&
      (f->base.state == NGX_MRB_FIBER_DONE || f->base.state == NGX_MRB_FIBER_FAILED)) {
    // the record of the last run of the event filter, which ended with it
    // (Nginx::Async raises in an event filter, so no run waits)
    ngx_memzero(f, sizeof(ngx_http_mrb_fiber_t));
  } else {
    f = ngx_pcalloc(r->pool, sizeof(ngx_http_mrb_fiber_t));
    if (f == NULL) {
      // the handler ends as after an exception, with 500
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: failed to allocate the fiber", MODULE_NAME,
                    __func__, __LINE__);
      return NGX_MRB_FIBER_RAISED;
    }
    if (kind == NGX_HTTP_MRUBY_HANDLER_EVENT_FILTER) {
      ctx->event_fiber = f;
    }
  }
  ngx_mrb_fiber_init(&f->base, mrb, NGX_MRB_FIBER_HTTP);
  f->kind = kind;
  if (kind == NGX_HTTP_MRUBY_HANDLER_SET) {
    f->set_var_target = ctx->set_var_target;
  }
  f->sleep.r = r;
  f->response = mrb_nil_value();
  f->response_slot = NGX_MRB_GC_ROOTS_NONE;
  *record = f;

  // The RProc of the code is prepared once, when the code is compiled
  // (ngx_http_mruby_prepare_proc). The fiber takes its slot in the GC root
  // holder at its first wait (ngx_http_mrb_fiber_prepare_wait); a handler
  // that never waits takes none and adds no cleanup.
  ngx_mrb_gc_check_memory(mrb);
  f->base.fiber = mrb_fiber_new(mrb, rproc);
  if (mrb->exc) {
    ngx_log_error(NGX_LOG_NOTICE, r->connection->log, 0,
                  "%s NOTICE %s:%d: preparing fiber got the raise, leave the fiber", MODULE_NAME, __func__, __LINE__);
    f->base.state = NGX_MRB_FIBER_FAILED;
    ngx_mrb_raise_error(mrb, mrb_obj_value(mrb->exc), r);
    mrb->exc = NULL;
    return NGX_MRB_FIBER_RAISED;
  }

  return ngx_mrb_run_fiber(mrb, &f->base.fiber, result);
}

static ngx_mrb_fiber_outcome_t ngx_mrb_run_fiber(mrb_state *mrb, mrb_value *fiber_proc, mrb_value *result)
{
  ngx_http_mrb_fiber_t *f = (ngx_http_mrb_fiber_t *)fiber_proc;
  ngx_http_request_t *r = f->sleep.r;
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  mrb_value handler_result = mrb_nil_value();
  ngx_http_mruby_ctx_t *ctx;
  ngx_mrb_fiber_outcome_t outcome;
  ngx_mrb_exec_t exec;
  mrb_value arg;
  const mrb_value *argp;
  mrb_bool raised = FALSE;
  ngx_mrb_async_http_response_t response;

  // a failed allocation is logged, not raised: the caller may run outside
  // Ruby code (mrb->jmp is NULL), where a raise would abort the process
  ctx = ngx_mrb_http_get_module_ctx(NULL, r);
  if (ctx == NULL) {
    return NGX_MRB_FIBER_RAISED;
  }
  ctx->fiber_proc = fiber_proc;

  // The set directive of nginx or a subrequest, for example, may have read the
  // variables of the body before nginx had read it.
  ngx_mrb_forget_missing_body(r, mmcf);

  // The execution context of the fiber, with its record: Nginx::Async,
  // Nginx.return and Nginx.redirect read it. The context that ran before
  // comes back when this fiber ends or yields, so Ruby code that runs for the
  // request outside a handler fiber sees no record, for example the to_s
  // that ngx_mrb_run calls on the result of mruby_set.
  exec.kind = f->kind;
  exec.on = r;
  exec.srv_conf = NULL;
  exec.record = f;
  exec.log = r->connection->log;
  ngx_mrb_exec_push(mrb, &exec);
  // The response of the subrequest that the fiber waited for is what its
  // Fiber.yield returns, so Nginx::Async::HTTP.sub_request returns it
  argp = NULL;
  if (f->has_response) {
    f->has_response = 0;
    ngx_http_mrb_fiber_drop_response(f);
    response.ctx = ctx;
    response.record = f;
    arg = ngx_mrb_protect(mrb, ngx_mrb_async_http_response_body, &response, &raised);
    if (raised) {
      ngx_mrb_raise_error(mrb, arg, r);
      mrb->exc = NULL;
      arg = mrb_nil_value();
    }
    argp = &arg;
  }

  outcome = ngx_mrb_fiber_resume(&f->base, argp, &handler_result, ngx_http_mrb_fiber_log_raise, &exec);
  ngx_mrb_exec_pop(mrb, &exec);

  ngx_mrb_forget_early_values(r, mmcf);

  if (outcome != NGX_MRB_FIBER_WAITS) {
    ngx_http_mrb_fiber_drop_response(f);
  }

  if (outcome == NGX_MRB_FIBER_REFUSED) {
    // the record has ended: the handler ends as after an exception, with 500
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: the fiber is not resumed: its handler has ended",
                  MODULE_NAME, __func__, __LINE__);
    return NGX_MRB_FIBER_RAISED;
  }

  if (outcome == NGX_MRB_FIBER_RAISED) {
    ngx_log_error(NGX_LOG_NOTICE, r->connection->log, 0, "%s NOTICE %s:%d: fiber got the raise, leave the fiber",
                  MODULE_NAME, __func__, __LINE__);
    return outcome;
  }

  if (outcome == NGX_MRB_FIBER_WAITS && !ngx_mrb_handler_can_wait(f->kind)) {
    // Only a direct Fiber.yield gets here, since Nginx::Async raises in this
    // handler. Nothing would resume the fiber, so it holds no slot in the GC
    // root.
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                  "%s ERROR %s:%d: %s yielded its fiber, but nginx cannot resume it there", MODULE_NAME, __func__,
                  __LINE__, ngx_mrb_exec_kind_name(f->kind));
    ngx_mrb_fiber_release(&f->base);
    f->base.state = NGX_MRB_FIBER_FAILED;
    if (f->kind == NGX_HTTP_MRUBY_HANDLER_EVENT_FILTER) {
      // The header is out, and $status stays that of it, as after an
      // exception. With the parameter change, the filter has to know that its
      // code did not run to its end; without it, the two are the same.
      return NGX_MRB_FIBER_RAISED;
    }
    if (f->kind == NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER || f->kind == NGX_HTTP_MRUBY_HANDLER_BODY_FILTER) {
      // the response does not go out, as after an exception
      return NGX_MRB_FIBER_RAISED;
    }
    // the handler ends as a finished one with status 500, which
    // ngx_mrb_finalize_rputs returns as it does after an exception
    r->headers_out.status = NGX_HTTP_INTERNAL_SERVER_ERROR;
    r->headers_out.status_line.len = 0;
    f->result = NGX_HTTP_INTERNAL_SERVER_ERROR;
    f->has_result = 1;
    return NGX_MRB_FIBER_RETURNED;
  }

  if (outcome == NGX_MRB_FIBER_RETURNED && result != NULL) {
    *result = handler_result;
  }

  return outcome;
}

/*
 * The wake (section 4.4 of docs/proposals/core-stabilization.md): the record
 * becomes READY, and the request is posted, so that nginx calls its write
 * event handler, ngx_http_mrb_wait_handler, as for any request that is not
 * the active one of its connection. The entry of the posted request is kept
 * in the record: ngx_http_post_request would allocate one from the pool for
 * each call without it. The timer runs outside ngx_http_request_handler, so
 * it runs the posted requests of the connection itself, as nginx's
 * ngx_http_file_cache_lock_wait_handler does.
 */
static void ngx_http_mrb_fiber_wake(ngx_http_mrb_fiber_t *f)
{
  ngx_http_request_t *r = f->sleep.r;

  if (f->base.state != NGX_MRB_FIBER_WAITING) {
    // not reached: the owner hook deletes the timer of a cancelled record,
    // and a record waits for one timer at a time
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: the timer fired for a fiber that does not wait",
                  MODULE_NAME, __func__, __LINE__);
    return;
  }

  f->base.state = NGX_MRB_FIBER_READY;
  ngx_http_post_request(r, f->posted);
  ngx_http_run_posted_requests(r->connection);
}

typedef struct {
  ngx_http_request_t *r;
  const u_char *name;
  size_t len;
  mrb_value value;
} ngx_http_mrb_set_assign_t;

// For ngx_mrb_protect: the assignment at the end of an mruby_set handler
static mrb_value ngx_http_mrb_set_assign(mrb_state *mrb, void *userdata)
{
  ngx_http_mrb_set_assign_t *assign = userdata;

  return ngx_mrb_var_assign(mrb, assign->r, assign->name, assign->len, assign->value);
}

/*
 * The fiber of an mruby_set handler is resumed here, not by its handler: the
 * handler runs inside the script of the rewrite module, which starts the
 * script from its first directive each time nginx calls it, so a second call
 * would run the directives before the mruby_set again. When the code
 * returns, its value is assigned to the variable and the phases go on with
 * the next handler, as nginx does when the rewrite module's handler returns
 * NGX_DECLINED; the directives of the same script after the mruby_set ran
 * before the sleep, without the value. When another mruby_set among them
 * waits too, the phases go on when the last of these handlers has ended, so
 * that the later phases read the variable of each. A status that the code set
 * with Nginx.return does not end the handler, as without a wait. An exception
 * answers 500: no phase checker is left to end the request, because the
 * rewrite module's handler returned already.
 */
static void ngx_http_mrb_resume_set(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_http_mrb_fiber_t *f)
{
  mrb_state *mrb = f->base.mrb;
  ngx_http_mrb_fiber_t **p;
  ngx_mrb_exec_t exec;
  ngx_mrb_fiber_outcome_t outcome;
  ngx_http_mrb_set_assign_t assign;
  mrb_bool failed;
  mrb_value exc;
  mrb_value value = mrb_nil_value();
  ngx_int_t rc = NGX_DECLINED;
  int ai;

  ai = mrb_gc_arena_save(mrb);
  exec.kind = NGX_HTTP_MRUBY_HANDLER_SET;
  exec.on = r;
  exec.srv_conf = NULL;
  exec.record = NULL;
  exec.log = r->connection->log;
  ngx_mrb_exec_push(mrb, &exec);

  for (p = &ctx->wait; *p != f; p = &(*p)->next_set) { /* void */
  }
  *p = f->next_set;
  ctx->sub_response_more = 0;
  ctx->async_sleep_pending = 0;
  outcome = ngx_mrb_run_fiber(mrb, &f->base.fiber, &value);

  if (outcome == NGX_MRB_FIBER_WAITS) {
    // Nginx::Async::HTTP.sub_request raises in an mruby_set handler, so the
    // fiber waits for its timer
    if (ctx->async_sleep_pending) {
      ngx_http_mrb_fiber_wait_on_nginx(r, ctx, f);
    }
    rc = NGX_DONE;
  } else if (outcome == NGX_MRB_FIBER_RAISED) {
    // ngx_mrb_fiber_resume has logged the exception and cleared mrb->exc
    rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
  } else if (f->set_var_target->len > 1 && f->set_var_target->data[0] == '$') {
    // the value of the ended fiber is in no frame any more
    mrb_gc_protect(mrb, value);
    // the name of the variable without the leading dollar
    assign.r = r;
    assign.name = f->set_var_target->data + 1;
    assign.len = f->set_var_target->len - 1;
    assign.value = value;
    // no Ruby code runs here: an exception of the assignment (the
    // conversion of the value to a String) comes back as the result
    exc = ngx_mrb_protect(mrb, ngx_http_mrb_set_assign, &assign, &failed);
    if (failed) {
      ngx_mrb_raise_error(mrb, exc, r);
      mrb->exc = NULL;
      rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
  } else {
    ngx_log_error(NGX_LOG_NOTICE, r->connection->log, 0, "%s NOTICE %s:%d: invalid variable name error name: %V",
                  MODULE_NAME, __func__, __LINE__, f->set_var_target);
    rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
  }

  mrb_gc_arena_restore(mrb, ai);
  ngx_mrb_exec_pop(mrb, &exec);

  if (rc == NGX_DECLINED) {
    if (ctx->wait != NULL) {
      return;
    }
    r->phase_handler++;
    r->write_event_handler = ngx_http_core_run_phases;
    ngx_http_core_run_phases(r);
  } else if (rc != NGX_DONE) {
    // the code of the others does not go on: the request ends
    for (f = ctx->wait; f != NULL; f = f->next_set) {
      ngx_http_mrb_fiber_drop_wait(f);
    }
    ctx->wait = NULL;
    ngx_http_finalize_request(r, rc);
  }
}

// Runs what waits, for ngx_http_mrb_wait_handler
static void ngx_http_mrb_resume(ngx_http_request_t *r)
{
  ngx_http_mruby_ctx_t *ctx;
  ngx_http_mrb_fiber_t *f;

  // A "return" in the location, for example, has ended this subrequest while an
  // mruby_set handler slept. nginx leaves this handler set when the subrequest
  // runs in the background, as the copy that the mirror module makes, and the
  // subrequest does not go on. The request of a client goes on in the location of
  // its post_action, where nginx has set done as well.
  if (r->background && r->done) {
    return;
  }

  ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  f = ctx != NULL ? ctx->wait : NULL;

  // of the mruby_set handlers that wait, the one that was woken
  while (f != NULL && f->base.state == NGX_MRB_FIBER_WAITING && f->next_set != NULL) {
    f = f->next_set;
  }

  if (f != NULL && f->base.state == NGX_MRB_FIBER_WAITING) {
    return;
  }

  if (f == NULL || f->base.state != NGX_MRB_FIBER_READY) {
    // nginx does not call the write event handler of a request that it
    // terminated, and nothing but the handler's call clears the record while
    // this handler is set
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                  "%s ERROR %s:%d: the request waits, but no handler of it is ready to resume", MODULE_NAME, __func__,
                  __LINE__);
    if (ctx != NULL) {
      ctx->wait = NULL;
    }
    ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
    return;
  }

  if (f->kind == NGX_HTTP_MRUBY_HANDLER_SET) {
    ngx_http_mrb_resume_set(r, ctx, f);
    return;
  }

  r->write_event_handler = ngx_http_core_run_phases;
  ngx_http_core_run_phases(r);
}

/*
 * The write event handler of a request whose handler waits for nginx to call
 * it again. It ignores events while the record waits, as
 * ngx_http_limit_req_module does while it delays a request, so that nginx
 * does not run the phases, and the handler, again. After the wake it runs the
 * phases from the handler that waits, whose checker calls it again
 * (ngx_http_mrb_fiber_call_again); an mruby_set handler is resumed here.
 */
static void ngx_http_mrb_wait_handler(ngx_http_request_t *r)
{
  ngx_connection_t *c = r->connection;

  ngx_http_mrb_resume(r);

  // nginx can have freed the request
  if (!c->destroyed) {
    r = c->data;
    ngx_http_mrb_check_body(r->main);
  }
}

void ngx_http_mrb_fiber_wait_on_nginx(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_http_mrb_fiber_t *f)
{
  if (f->kind == NGX_HTTP_MRUBY_HANDLER_SET) {
    f->next_set = ctx->wait;
  }
  ctx->wait = f;
  r->write_event_handler = ngx_http_mrb_wait_handler;
  ngx_http_mrb_check_body(r->main);

  if (f->kind == NGX_HTTP_MRUBY_HANDLER_CONTENT) {
    // The checker of the content phase finalizes the request with the
    // NGX_DONE that the handler returns, which drops one reference to the
    // request (ngx_http_finalize_connection). Take that reference first, as
    // nginx's own handlers do before they return NGX_DONE, so that the
    // request stays until nginx calls the handler again, after the timer or
    // after the subrequest.
    r->main->count++;
  }
}

void ngx_http_mrb_fiber_drop_wait(ngx_http_mrb_fiber_t *f)
{
  ngx_mrb_fiber_delete_timer(&f->base);
  ngx_mrb_fiber_release(&f->base);
  ngx_http_mrb_fiber_drop_response(f);
  f->base.state = NGX_MRB_FIBER_FAILED;
}

ngx_int_t ngx_http_mrb_fiber_call_again(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx,
                                        ngx_http_mruby_handler_kind_t kind, mrb_value *result,
                                        ngx_http_mrb_fiber_t **record, ngx_mrb_fiber_outcome_t *outcome)
{
  ngx_http_mrb_fiber_t *f = ctx->wait;

  if (kind == NGX_HTTP_MRUBY_HANDLER_SET) {
    // ngx_http_mrb_resume_set resumes these handlers. Another mruby_set of the
    // script starts its code; the one that waits does not start again.
    while (f != NULL && f->set_var_target != ctx->set_var_target) {
      f = f->next_set;
    }
    if (f == NULL) {
      return NGX_DECLINED;
    }
    r->write_event_handler = ngx_http_mrb_wait_handler;
    return NGX_DONE;
  }

  if (f == NULL || f->kind != kind || f->sleep.r != r) {
    return NGX_DECLINED;
  }

  switch (f->base.state) {
  case NGX_MRB_FIBER_WAITING:
    // nginx ran the phases while the record waits: the handler waits on, and
    // its code does not start again
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "%s INFO %s:%d: the handler waits; its code is not run again",
                  MODULE_NAME, __func__, __LINE__);
    r->write_event_handler = ngx_http_mrb_wait_handler;
    if (kind == NGX_HTTP_MRUBY_HANDLER_CONTENT) {
      r->main->count++;
    }
    return NGX_DONE;

  case NGX_MRB_FIBER_READY:
    ctx->wait = NULL;
    *record = f;
    *outcome = ngx_mrb_run_fiber(f->base.mrb, &f->base.fiber, result);
    return NGX_OK;

  default:
    ctx->wait = NULL;
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: the handler of the request has ended",
                  MODULE_NAME, __func__, __LINE__);
    return NGX_ERROR;
  }
}

ngx_flag_t ngx_http_mrb_fiber_result(ngx_http_mrb_fiber_t *f, ngx_int_t *result)
{
  if (f == NULL || !f->has_result) {
    return 0;
  }

  *result = f->result;
  return 1;
}

// Whether a handler of this kind is called by a phase checker, which goes on
// after an internal redirect that the handler makes at its end
static ngx_flag_t ngx_http_mrb_redirect_at_end(ngx_http_mruby_handler_kind_t kind)
{
  switch (kind) {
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

ngx_int_t ngx_http_mrb_fiber_defer_redirect(ngx_mrb_exec_t *exec, ngx_str_t *uri)
{
  ngx_http_mrb_fiber_t *f = exec->record;
  ngx_http_request_t *r = exec->on;

  if (f == NULL || f->sleep.r != r || !ngx_http_mrb_redirect_at_end(f->kind)) {
    return NGX_DECLINED;
  }

  // a later call replaces the URI; what the code set after the first call
  // is still not sent
  if (f->redirect == NULL) {
    f->redirect = ngx_palloc(r->pool, sizeof(ngx_str_t));
    if (f->redirect == NULL) {
      return NGX_ERROR;
    }
    f->after_redirect = 0;
  }
  *f->redirect = *uri;

  return NGX_OK;
}

void ngx_http_mrb_fiber_after_redirect(ngx_mrb_exec_t *exec)
{
  ngx_http_mrb_fiber_t *f = exec->record;
  ngx_http_request_t *r = exec->on;

  if (f != NULL && f->sleep.r == r && f->redirect != NULL) {
    f->after_redirect = 1;
  }
}

ngx_str_t *ngx_http_mrb_fiber_redirect(ngx_http_mrb_fiber_t *f, ngx_flag_t *after)
{
  if (f == NULL || f->redirect == NULL) {
    return NULL;
  }

  *after = f->after_redirect;
  return f->redirect;
}

void ngx_http_mrb_fiber_set_result(ngx_mrb_exec_t *exec, ngx_int_t result)
{
  ngx_http_mrb_fiber_t *f = exec->record;
  ngx_http_request_t *r = exec->on;

  if (f == NULL || f->sleep.r != r) {
    return;
  }

  f->result = result;
  f->has_result = 1;
}

void ngx_http_mrb_fiber_set_status(ngx_mrb_exec_t *exec, ngx_int_t status)
{
  ngx_http_mrb_fiber_t *f = exec->record;
  ngx_http_request_t *r = exec->on;

  if (f == NULL || f->sleep.r != r) {
    return;
  }

  f->status = status;
}

ngx_int_t ngx_http_mrb_fiber_status(ngx_http_mrb_fiber_t *record)
{
  return record != NULL ? record->status : 0;
}

void ngx_http_mrb_fiber_mark_set_refusal(ngx_mrb_exec_t *exec)
{
  ngx_http_mrb_fiber_t *f;

  if (exec == NULL || exec->kind != NGX_HTTP_MRUBY_HANDLER_SET) {
    return;
  }
  f = exec->record;
  // Without a record, the code runs outside the fiber of the handler: the to_s
  // of its value, whose exception answers 500, or the inspect of an exception
  if (f != NULL) {
    f->set_refusal = 1;
  }
}

ngx_flag_t ngx_http_mrb_fiber_set_refusal(ngx_http_mrb_fiber_t *record)
{
  return record != NULL && record->set_refusal;
}

// The timer of Nginx::Async.sleep: the wake. The record waits for nginx to
// call its handler again: ngx_mrb_run_request and ngx_http_mrb_resume_set
// call ngx_http_mrb_fiber_wait_on_nginx for every wait, or delete the timer
// with ngx_http_mrb_fiber_drop_wait, and ngx_http_mrb_fiber_wake checks the
// state of the record.
static void ngx_mrb_timer_handler(ngx_event_t *ev)
{
  ngx_mrb_reentrant_t *re = ev->data;
  ngx_http_mrb_fiber_t *f = (ngx_http_mrb_fiber_t *)re->fiber;

  ngx_mrb_fiber_timer_fired(&f->base);
  ngx_http_mrb_fiber_wake(f);
}

static mrb_value ngx_mrb_async_sleep(mrb_state *mrb, mrb_value self)
{
  mrb_int timer;
  ngx_http_mrb_fiber_t *f;
  ngx_mrb_reentrant_t *re;
  ngx_http_request_t *r;
  ngx_http_mruby_ctx_t *ctx;

  mrb_get_args(mrb, "i", &timer);

  if (timer <= 0) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "value of the timer must be a positive number");
  }

  r = ngx_mrb_async_request(mrb, "Nginx::Async.sleep")->on;
  ctx = ngx_mrb_http_get_module_ctx(mrb, r);

  // The owner hook and the slot come first, so that a failure there raises
  // with no timer armed.
  f = ngx_http_mrb_fiber_prepare_wait(mrb, r, ctx);

  re = &f->sleep;
  re->r = r;
  re->fiber = &f->base.fiber;

  ngx_mrb_fiber_arm_timer(&f->base, (ngx_msec_t)timer, ngx_mrb_timer_handler, re);

  // tells ngx_mrb_run_request that the fiber yields to this timer (see there)
  ctx->async_sleep_pending = 1;

  return self;
}

/*
 * Nginx::Async.__abandon_wait, which Nginx::Async.sleep and
 * Nginx::Async::HTTP.sub_request call when their Fiber.yield raises: the wait
 * that they armed did not begin. Its timer is deleted, and the record no
 * longer waits for its subrequest, which nginx runs to its end in the
 * background (ngx_http_mrb_fiber_leave_subrequest); the flags
 * that tell ngx_mrb_run_request that the fiber yields to a timer or to a
 * subrequest are cleared, so that a later Fiber.yield outside a wait is
 * handled as one without that wait. It does nothing outside the fiber of a
 * handler, and raises nothing, so the FiberError goes on.
 */
static mrb_value ngx_mrb_async_abandon_wait(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_exec_t *exec = ngx_mrb_exec_current(mrb);
  ngx_http_mrb_fiber_t *f;
  ngx_http_mruby_ctx_t *ctx;

  if (exec == NULL || exec->record == NULL || !(NGX_MRB_EXEC_BIT(exec->kind) & NGX_MRB_EXEC_HTTP_REQUEST)) {
    return mrb_nil_value();
  }
  f = exec->record;
  ctx = ngx_http_get_module_ctx((ngx_http_request_t *)exec->on, ngx_http_mruby_module);
  if (ctx == NULL || (ngx_http_mrb_fiber_t *)ctx->fiber_proc != f || f->base.state != NGX_MRB_FIBER_RUNNING) {
    return mrb_nil_value();
  }

  ngx_mrb_fiber_delete_timer(&f->base);
  ngx_http_mrb_fiber_leave_subrequest(f);
  ctx->async_sleep_pending = 0;
  ctx->sub_response_more = 0;

  return mrb_nil_value();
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
 * The post handler of a subrequest. nginx calls it on each finalization of
 * the subrequest that is not NGX_DONE or NGX_DECLINED; the first call sets
 * the whole response in the module context of the parent: the status, the
 * headers of the subrequest and the body that it has in memory then (see
 * below), and the later calls change nothing and return rc.
 *
 * The record waits for nginx to call its handler again: it becomes READY
 * and rc is returned unchanged, as ngx_http_auth_request_done does. nginx
 * then wakes the parent, whose write event handler runs its phases
 * (ngx_http_mrb_wait_handler), and the handler resumes the fiber in the
 * parent's own run of the phases, after the subrequest has ended. nginx does
 * not wake the parent of a subrequest in the background
 * (ngx_mrb_async_http_sub_request), so it is posted here. A record that does
 * not wait for this subrequest is left alone: its owner ended (CANCELLED), its
 * fiber ended, or it began another wait after the Fiber.yield of this one
 * raised.
 */
static ngx_int_t ngx_mrb_async_http_sub_request_done(ngx_http_request_t *sr, void *data, ngx_int_t rc)
{
  ngx_mrb_async_http_ctx_t *actx = data;
  ngx_http_mrb_fiber_t *f = actx->record;
  ngx_http_mruby_ctx_t *ctx;
  ngx_buf_t *buffer = NULL;
  size_t body_len = 0;

  if (actx->done) {
    return rc;
  }
  actx->done = 1;

  if (f->base.state != NGX_MRB_FIBER_WAITING || f->sub_request != actx) {
    return rc;
  }
  f->sub_request = NULL;

  // read mruby context of parent request_rec
  ctx = ngx_mrb_http_get_module_ctx(NULL, sr->parent);
  if (ctx == NULL) {
    return NGX_ERROR;
  }

  ngx_log_debug1(NGX_LOG_DEBUG_HTTP, sr->parent->connection->log, 0, "http_sub_request done s:%ui",
                 sr->parent->headers_out.status);

  ctx->sub_response_more = 0;

  // Set the whole response, so that nothing of the response of an earlier
  // subrequest stays: the status, the headers the subrequest set (also
  // without a response header), and the body it has in memory. A subrequest
  // that ended before a response header has an empty body, so the body is
  // read only for a subrequest that reached a response header or ended with
  // NGX_OK.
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
  // nginx counts down when a request goes to another location, for the
  // X-Accel-Redirect of a service, a try_files or a rewrite. The response that
  // an error_page leads to is not here: nginx calls this function before it
  ctx->sub_response_moved = sr->uri_changes != NGX_HTTP_MAX_URI_CHANGES + 1;

  if ((sr->headers_out.status != 0 || rc == NGX_OK) && sr->out) {
    buffer = sr->out->buf;
  }

  if (buffer != NULL && buffer->pos != buffer->last) {
    body_len = buffer->last - buffer->pos;
    ctx->sub_response_body = ngx_palloc(sr->parent->pool, body_len);
    if (ctx->sub_response_body == NULL) {
      // the parent's handler is resumed with an empty body
      ngx_log_error(NGX_LOG_ERR, sr->connection->log, 0,
                    "%s ERROR %s:%d: failed to allocate the body of the subrequest", MODULE_NAME, __func__, __LINE__);
    } else {
      ngx_memcpy(ctx->sub_response_body, buffer->pos, body_len);
      ctx->sub_response_body_length = body_len;
    }
  }
  f->has_response = 1;
  f->base.state = NGX_MRB_FIBER_READY;

  if (sr->background) {
    ngx_http_post_request(sr->parent, f->posted);
  }

  return rc;
}

/*
 * The options method:, body: and headers: of Nginx::Async::HTTP.sub_request
 * (docs/proposals/archive/sub-request-options.md). A subrequest of a call
 * with options carries what the call gives, and no header and no body of the
 * client's request. ngx_mrb_async_http_prepare_options checks the options and
 * allocates everything from them before the subrequest is posted, and raises
 * for a mistake; ngx_mrb_async_http_set_options then only assigns the fields
 * of the subrequest, which nginx runs after the handler returns.
 */

// A method that method: takes. The name is static, so that r->method_name
// needs no allocation and no name of a script reaches a request line;
// has_content is set for the methods whose request sends Content-Length: 0
// without a body (section 8.6 of RFC 9110).
typedef struct {
  ngx_str_t name;
  ngx_uint_t method;
  ngx_uint_t has_content;
} ngx_mrb_async_http_method_t;

static const ngx_mrb_async_http_method_t ngx_mrb_async_http_methods[] = {
    {ngx_string("GET"), NGX_HTTP_GET, 0},           {ngx_string("POST"), NGX_HTTP_POST, 1},
    {ngx_string("PUT"), NGX_HTTP_PUT, 1},           {ngx_string("PATCH"), NGX_HTTP_PATCH, 1},
    {ngx_string("DELETE"), NGX_HTTP_DELETE, 0},     {ngx_string("HEAD"), NGX_HTTP_HEAD, 0},
    {ngx_string("OPTIONS"), NGX_HTTP_OPTIONS, 0},   {ngx_string("MKCOL"), NGX_HTTP_MKCOL, 0},
    {ngx_string("COPY"), NGX_HTTP_COPY, 0},         {ngx_string("MOVE"), NGX_HTTP_MOVE, 0},
    {ngx_string("PROPFIND"), NGX_HTTP_PROPFIND, 0}, {ngx_string("PROPPATCH"), NGX_HTTP_PROPPATCH, 0},
    {ngx_string("LOCK"), NGX_HTTP_LOCK, 0},         {ngx_string("UNLOCK"), NGX_HTTP_UNLOCK, 0},
};

// What the options of a call give the subrequest. It lives on the stack of
// ngx_mrb_async_http_sub_request; what it points to is in the request pool.
typedef struct {
  const ngx_mrb_async_http_method_t *method;
  ngx_http_request_body_t *request_body;
  ngx_http_variable_value_t *variables;
  ngx_http_headers_in_t headers_in;
  in_port_t port;
} ngx_mrb_async_http_options_t;

// The data of ngx_mrb_async_http_add_header
typedef struct {
  ngx_http_request_t *r;
  ngx_http_headers_in_t *headers_in;
} ngx_mrb_async_http_headers_t;

/*
 * Adds one field line to the header list of the subrequest, with the name and
 * the value copied into the request pool, each with a terminating NUL as the
 * headers that nginx parses have. A name that nginx keeps a field of
 * ngx_http_headers_in_t for (Host, Cookie, Authorization) is put there as
 * ngx_http_process_header_line does, chained for a repeated name, so that
 * $http_cookie and the modules of nginx read it. The handlers of
 * headers_in_hash are not called, because some of them finalize the request;
 * an entry with the offset 0 (Proxy-Connection since nginx 1.31) has no
 * field.
 */
static void ngx_mrb_async_http_push_header(mrb_state *mrb, ngx_mrb_async_http_headers_t *headers, mrb_value key,
                                           ngx_str_t *name, mrb_value value)
{
  ngx_pool_t *pool = headers->r->pool;
  ngx_http_core_main_conf_t *cmcf;
  ngx_http_header_t *hh;
  ngx_table_elt_t *h, **ph;
  size_t len = (size_t)RSTRING_LEN(value);
  u_char *p;

  // the message names the header, not its value, which can be a credential
  if (!ngx_mrb_is_field_value((const u_char *)RSTRING_PTR(value), len)) {
    mrb_raisef(mrb, E_ARGUMENT_ERROR, "the value of the header %!v holds a control character", key);
  }

  h = ngx_list_push(&headers->headers_in->headers);
  p = ngx_pnalloc(pool, 2 * (name->len + 1) + len + 1);
  if (h == NULL || p == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate a header of Nginx::Async::HTTP.sub_request");
  }

  h->key.data = p;
  h->key.len = name->len;
  p = ngx_cpymem(p, name->data, name->len);
  *p++ = '\0';

  h->lowcase_key = p;
  h->hash = ngx_hash_strlow(p, name->data, name->len);
  p += name->len;
  *p++ = '\0';

  h->value.data = p;
  h->value.len = len;
  p = ngx_cpymem(p, RSTRING_PTR(value), len);
  *p = '\0';

  h->next = NULL;

  cmcf = ngx_http_get_module_main_conf(headers->r, ngx_http_core_module);
  hh = ngx_hash_find(&cmcf->headers_in_hash, h->hash, h->lowcase_key, h->key.len);
  if (hh != NULL && hh->offset != 0) {
    ph = (ngx_table_elt_t **)((char *)headers->headers_in + hh->offset);
    while (*ph != NULL) {
      ph = &(*ph)->next;
    }
    *ph = h;
  }
}

// One entry of headers:, for mrb_hash_foreach. No Ruby code runs here before
// an error, so the Hash does not change during the iteration.
static int ngx_mrb_async_http_add_header(mrb_state *mrb, mrb_value key, mrb_value value, void *data)
{
  ngx_mrb_async_http_headers_t *headers = data;
  ngx_str_t name;
  const char *p;
  mrb_int i, len;

  if (mrb_symbol_p(key)) {
    p = mrb_sym_name_len(mrb, mrb_symbol(key), &len);
  } else if (mrb_string_p(key)) {
    p = RSTRING_PTR(key);
    len = RSTRING_LEN(key);
  } else {
    mrb_raisef(mrb, E_TYPE_ERROR, "a header name of Nginx::Async::HTTP.sub_request is a String or a Symbol, not %T",
               key);
  }
  name.data = (u_char *)p;
  name.len = (size_t)len;

  if (!ngx_mrb_is_token(name.data, name.len)) {
    mrb_raisef(mrb, E_ARGUMENT_ERROR, "the header name %!v is not a token of RFC 9110", key);
  }
  if (ngx_mrb_is_body_length_header(name.data, name.len)) {
    mrb_raisef(mrb, E_ARGUMENT_ERROR, "the header %!v is set from body:, not from headers:", key);
  }

  if (mrb_nil_p(value)) {
    return 0;
  }
  if (mrb_string_p(value)) {
    ngx_mrb_async_http_push_header(mrb, headers, key, &name, value);
    return 0;
  }
  if (!mrb_array_p(value)) {
    mrb_raisef(mrb, E_TYPE_ERROR, "the value of the header %!v is a String, an Array of Strings or nil, not %T", key,
               value);
  }
  for (i = 0; i < RARRAY_LEN(value); i++) {
    if (!mrb_string_p(RARRAY_PTR(value)[i])) {
      mrb_raisef(mrb, E_TYPE_ERROR, "a value in the Array of the header %!v is a String, not %T", key,
                 RARRAY_PTR(value)[i]);
    }
    ngx_mrb_async_http_push_header(mrb, headers, key, &name, RARRAY_PTR(value)[i]);
  }

  return 0;
}

static const ngx_mrb_async_http_method_t *ngx_mrb_async_http_find_method(mrb_state *mrb, mrb_value method)
{
  ngx_uint_t i;

  if (mrb_nil_p(method)) {
    return &ngx_mrb_async_http_methods[0]; // GET
  }
  if (!mrb_string_p(method)) {
    mrb_raisef(mrb, E_TYPE_ERROR, "method: of Nginx::Async::HTTP.sub_request is a String, not %T", method);
  }

  for (i = 0; i < sizeof(ngx_mrb_async_http_methods) / sizeof(ngx_mrb_async_http_methods[0]); i++) {
    if (ngx_mrb_async_http_methods[i].name.len == (size_t)RSTRING_LEN(method) &&
        ngx_memcmp(ngx_mrb_async_http_methods[i].name.data, RSTRING_PTR(method), RSTRING_LEN(method)) == 0) {
      return &ngx_mrb_async_http_methods[i];
    }
  }

  mrb_raisef(mrb, E_ARGUMENT_ERROR, "method: of Nginx::Async::HTTP.sub_request does not take %!v", method);
  return NULL; // not reached
}

/*
 * The variables of the subrequest, or NULL when the allocation fails. nginx
 * gives a subrequest the array of its parent (r->variables, with one value
 * for each element of cmcf->variables) and keeps the first value of a
 * variable there. Shared, a variable of the request headers would have the
 * value of the client's request in the subrequest, or that of the call in
 * the client's request.
 *
 * - A changeable variable (those of set, mruby_set, mruby_variable, map and
 *   auth_request_set, and the named captures) starts with the value that the
 *   parent has at the call, so that the location can use what the
 *   configuration and Ruby decided. nginx still computes one that is not
 *   cacheable again where a directive uses it, as one that comes from the
 *   length of the client's body.
 * - Any other variable has no value yet, and nginx computes it from the
 *   subrequest. So does a variable that set gives under a name of nginx's
 *   own families ($http_NAME, $cookie_NAME), whose element has the flags of
 *   the family.
 * - $request_id is not changeable, but with a value of its own a service
 *   would log another id than the client's request has. The subrequest gets
 *   that of the parent, which nginx computes here when nothing has used it
 *   yet.
 */
static ngx_http_variable_value_t *ngx_mrb_async_http_copy_variables(ngx_http_request_t *r)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_core_main_conf_t *cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
  ngx_http_variable_t *v = cmcf->variables.elts;
  ngx_http_variable_value_t *variables, *id;
  ngx_uint_t i;

  variables = ngx_pcalloc(r->pool, cmcf->variables.nelts * sizeof(ngx_http_variable_value_t));
  if (variables == NULL) {
    return NULL;
  }

  for (i = 0; i < cmcf->variables.nelts; i++) {
    if (v[i].flags & NGX_HTTP_VAR_CHANGEABLE) {
      variables[i] = r->variables[i];
    }
  }

  if (mmcf->request_id_index != NGX_ERROR) {
    id = ngx_http_get_indexed_variable(r, (ngx_uint_t)mmcf->request_id_index);
    if (id == NULL) {
      return NULL;
    }
    variables[mmcf->request_id_index] = *id;
  }

  return variables;
}

/*
 * Sets $host and $request_port of the subrequest from the Host of headers:, as
 * nginx sets those of a request, whose rules a Host has to follow as well. In
 * a call without one, $host is the first name of the server block, as in a
 * request without one. The names in the client's request are not used, as none
 * of its headers is.
 */
static void ngx_mrb_async_http_set_host(mrb_state *mrb, ngx_http_request_t *r, ngx_mrb_async_http_options_t *o)
{
  ngx_table_elt_t *h = o->headers_in.host;
  ngx_str_t host;
  ngx_int_t rc;

  o->port = 0;
  if (h == NULL) {
    return;
  }

  host = h->value;
#if (nginx_version >= 1029003)
  rc = ngx_http_validate_host(&host, &o->port, r->pool, 0);
#else
  rc = ngx_http_validate_host(&host, r->pool, 0);
#endif
  if (rc == NGX_ERROR) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate the headers of Nginx::Async::HTTP.sub_request");
  }
  if (rc != NGX_OK || h->next != NULL) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "the header \"Host\" is not one host, with or without a port");
  }
  o->headers_in.server = host;
}

/*
 * Checks the options (nil for one that the call omits) and fills o from them.
 * Raises for a mistake and for a failed allocation; what it allocated until
 * then stays in the request pool, unused.
 */
static void ngx_mrb_async_http_prepare_options(mrb_state *mrb, ngx_http_request_t *r, mrb_value method, mrb_value body,
                                               mrb_value headers, ngx_mrb_async_http_options_t *o)
{
  ngx_mrb_async_http_headers_t data;
  ngx_buf_t *b;
  size_t len;
  ngx_uint_t n;

  o->method = ngx_mrb_async_http_find_method(mrb, method);

  if (!mrb_nil_p(body) && !mrb_string_p(body)) {
    mrb_raisef(mrb, E_TYPE_ERROR, "body: of Nginx::Async::HTTP.sub_request is a String, not %T", body);
  }
  if (!mrb_nil_p(headers) && !mrb_hash_p(headers)) {
    mrb_raisef(mrb, E_TYPE_ERROR, "headers: of Nginx::Async::HTTP.sub_request is a Hash, not %T", headers);
  }

  // as ngx_http_alloc_request initializes headers_in; the list has its first
  // part also without a header, so that a handler of the subrequest can add
  // one
  ngx_memzero(&o->headers_in, sizeof(ngx_http_headers_in_t));
  o->headers_in.content_length_n = -1;
  o->headers_in.keep_alive_n = -1;
  n = mrb_nil_p(headers) ? 0 : (ngx_uint_t)mrb_hash_size(mrb, headers);
  if (ngx_list_init(&o->headers_in.headers, r->pool, n > 0 ? n : 1, sizeof(ngx_table_elt_t)) != NGX_OK) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate the headers of Nginx::Async::HTTP.sub_request");
  }
  if (n > 0) {
    data.r = r;
    data.headers_in = &o->headers_in;
    mrb_hash_foreach(mrb, mrb_hash_ptr(headers), ngx_mrb_async_http_add_header, &data);
  }
  ngx_mrb_async_http_set_host(mrb, r, o);

  o->variables = ngx_mrb_async_http_copy_variables(r);
  if (o->variables == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate the variables of Nginx::Async::HTTP.sub_request");
  }

  o->request_body = NULL;
  if (mrb_nil_p(body)) {
    if (o->method->has_content) {
      o->headers_in.content_length_n = 0;
    }
    return;
  }

  // One buffer in memory, whose start the upstream module goes back to when
  // proxy_next_upstream sends the body again, and with last_buf set, as nginx
  // sets it on the last buffer of a body that it read. An empty body has no
  // buffer, because nginx logs an alert for a buffer of size 0.
  len = (size_t)RSTRING_LEN(body);
  o->headers_in.content_length_n = (off_t)len;
  o->request_body = ngx_pcalloc(r->pool, sizeof(ngx_http_request_body_t));
  if (o->request_body == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate the body of Nginx::Async::HTTP.sub_request");
  }
  if (len == 0) {
    return;
  }

  b = ngx_create_temp_buf(r->pool, len);
  o->request_body->bufs = ngx_alloc_chain_link(r->pool);
  if (b == NULL || o->request_body->bufs == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate the body of Nginx::Async::HTTP.sub_request");
  }
  b->last = ngx_cpymem(b->last, RSTRING_PTR(body), len);
  b->last_buf = 1;
  o->request_body->buf = b;
  o->request_body->bufs->buf = b;
  o->request_body->bufs->next = NULL;
}

/*
 * Sets the subrequest that ngx_http_subrequest made from the parent to what
 * the options give. It only assigns, so nothing fails once the subrequest is
 * posted.
 *
 * - The list of headers was made in o, which ends with the call, so a last
 *   that points to the part embedded there is moved to the one in sr.
 * - discard_body says that the parent discards the client's body: the proxy
 *   module would send Content-Length: 0 before the body of the call.
 * - header_only, for a HEAD: nginx's header filter sets it only for the main
 *   request, and without it a location that serves files gives the body, and
 *   the Content-Length of a HEAD response counts against
 *   subrequest_output_buffer_size. The auth_request and mirror modules set
 *   it on their subrequests as well.
 */
static void ngx_mrb_async_http_set_options(ngx_http_request_t *sr, ngx_mrb_async_http_options_t *o)
{
  sr->method = o->method->method;
  sr->method_name = o->method->name;
  sr->header_only = o->method->method == NGX_HTTP_HEAD;

  sr->headers_in = o->headers_in;
#if (nginx_version >= 1029003)
  sr->port = o->port;
#endif
  if (sr->headers_in.headers.last == &o->headers_in.headers.part) {
    sr->headers_in.headers.last = &sr->headers_in.headers.part;
  }

  sr->variables = o->variables;
  sr->request_body = o->request_body;
  sr->discard_body = 0;
}

// The execution context of the handler that calls
// Nginx::Async::HTTP.sub_request. nginx does not wait for a subrequest of an
// mruby_set handler: the rewrite module goes on with its script and the phases
// without the variable, so the call raises there (Q5 of section 9 of
// docs/proposals/core-stabilization.md).
static ngx_mrb_exec_t *ngx_mrb_async_http_exec(mrb_state *mrb)
{
  ngx_mrb_async_request(mrb, "Nginx::Async::HTTP.sub_request");

  return ngx_http_mrb_set_refusal_require(mrb, NGX_MRB_EXEC_HTTP_PHASES, "Nginx::Async::HTTP.sub_request");
}

// Raises in a handler where a subrequest cannot be made, for the exceptions of
// sub_request before __sub_request
static mrb_value ngx_mrb_async_http_check_sub_request(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_async_http_exec(mrb);
  return self;
}

static mrb_value ngx_mrb_async_http_sub_request(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r, *sr;
  ngx_http_post_subrequest_t *ps;
  ngx_str_t *uri;
  ngx_mrb_async_http_ctx_t *actx;
  ngx_http_mruby_ctx_t *ctx;
  ngx_http_mrb_fiber_t *f;
  ngx_mrb_exec_t *exec;
  mrb_value path, query_params, method, body, headers;
  ngx_mrb_async_http_options_t options;
  ngx_mrb_no_body_t no_body;
  ngx_str_t *args = NULL;
  ngx_uint_t flags;
  mrb_int argc;

  // __sub_request(location, query = nil) or, for a call with options,
  // __sub_request(location, query, method, body, headers), with nil for what
  // the call omits
  query_params = method = body = headers = mrb_nil_value();
  argc = mrb_get_args(mrb, "S|oooo", &path, &query_params, &method, &body, &headers);
  if (!mrb_nil_p(query_params)) {
    mrb_ensure_string_type(mrb, query_params);
  }

  exec = ngx_mrb_async_http_exec(mrb);
  r = exec->on;

  ctx = ngx_mrb_http_get_module_ctx(mrb, r);

  if (RSTRING_LEN(path) == 0) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "http_sub_request path len is 0");
  }
  ngx_mrb_reject_nul_in_path(mrb, (const u_char *)RSTRING_PTR(path), (size_t)RSTRING_LEN(path));

  // Every allocation of the wait is made and checked, and the owner hook and
  // the slot are in place, before the subrequest is posted, so that a failure
  // raises with nothing posted.
  uri = ngx_pcalloc(r->pool, sizeof(ngx_str_t));
  actx = ngx_palloc(r->pool, sizeof(ngx_mrb_async_http_ctx_t));
  ps = ngx_palloc(r->pool, sizeof(ngx_http_post_subrequest_t));
  if (uri == NULL || actx == NULL || ps == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_palloc failed on ngx_mrb_async_http_sub_request");
  }

  uri->len = RSTRING_LEN(path);
  uri->data = (u_char *)ngx_palloc(r->pool, uri->len);
  if (uri->data == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_palloc failed on ngx_mrb_async_http_sub_request");
  }
  ngx_memcpy(uri->data, RSTRING_PTR(path), uri->len);

  if (!mrb_nil_p(query_params)) {
    /* The query becomes the subrequest's arguments, which nginx appends to the
     * request line it sends to an upstream, a CRLF-delimited line, so a CR, an
     * LF or a NUL in it is rejected before it is stored. */
    ngx_mrb_reject_control_chars(mrb, (const u_char *)RSTRING_PTR(query_params), (size_t)RSTRING_LEN(query_params),
                                 "the query must not contain CR, LF or NUL");
    args = ngx_pcalloc(r->pool, sizeof(ngx_str_t));
    if (args == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_pcalloc failed on ngx_mrb_async_http_sub_request");
    }
    args->len = RSTRING_LEN(query_params);
    if (args->len > 0) {
      args->data = (u_char *)ngx_palloc(r->pool, args->len);
      if (args->data == NULL) {
        mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_palloc failed on ngx_mrb_async_http_sub_request");
      }
      ngx_memcpy(args->data, RSTRING_PTR(query_params), args->len);
    }
  }

  if (argc > 2) {
    ngx_mrb_async_http_prepare_options(mrb, r, method, body, headers, &options);
    no_body.post_subrequest = ps;
  } else if (ngx_mrb_no_body_prepare(r, ps, &no_body) != NGX_OK) {
    /* The subrequest is a GET without a body. ngx_http_subrequest sets its
     * method, but gives it the headers and the body of the request that makes
     * it: it gets those of a request without a body instead. */
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate the headers of Nginx::Async::HTTP.sub_request");
  }

  f = ngx_http_mrb_fiber_prepare_wait(mrb, r, ctx);

  actx->uri = uri;
  actx->sr = NULL;
  actx->record = f;
  actx->done = 0;
  f->has_response = 0;
  f->sub_request = actx;

  ps->handler = ngx_mrb_async_http_sub_request_done;
  ps->data = actx;

  ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_sub_request send to %V", actx->uri);

  // nginx takes a subrequest that has ended out of r->postponed when it makes
  // the parent the active request of the connection. A request in the
  // background, such as the copy that the mirror module makes, never is: it
  // and its connection would stay. Its subrequest runs in the background as
  // well, outside r->postponed; the response is in memory.
  flags = NGX_HTTP_SUBREQUEST_IN_MEMORY;
  if (r->background) {
    flags |= NGX_HTTP_SUBREQUEST_BACKGROUND;
  }

  if (ngx_http_subrequest(r, actx->uri, args, &sr, no_body.post_subrequest, flags) != NGX_OK) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_http_subrequest failed for http_sub_rquest method");
  }
  actx->sr = sr;

  if (argc > 2) {
    ngx_mrb_async_http_set_options(sr, &options);
    ctx->sub_response_more = 1;

    return self;
  }

  ngx_mrb_no_body_set(sr, &no_body);

  ctx->sub_response_more = 1;

  return self;
}

// A new Nginx::Async::HTTP::Response of the response that the module
// context ctx holds
static mrb_value ngx_mrb_async_http_response_new(mrb_state *mrb, ngx_http_mruby_ctx_t *ctx)
{
  struct RClass *response_class, *http_class, *async_class, *ngx_class;
  mrb_value sub_response_instance;

  mrb_value headers = ngx_mrb_header_list_all(mrb, &ctx->sub_response_headers.headers);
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
  if (ctx->sub_response_moved) {
    mrb_iv_set(mrb, sub_response_instance, mrb_intern_lit(mrb, "@moved"), mrb_true_value());
  }
  return sub_response_instance;
}

// For ngx_mrb_protect: ngx_mrb_run_fiber builds the response outside Ruby
// code, and keeps it in a slot of the GC root holder for last_response.
// ngx_mrb_gc_roots_add() raises when the holder cannot grow.
static mrb_value ngx_mrb_async_http_response_body(mrb_state *mrb, void *data)
{
  ngx_mrb_async_http_response_t *response = data;
  mrb_value obj;
  mrb_int slot;

  obj = ngx_mrb_async_http_response_new(mrb, response->ctx);
  slot = ngx_mrb_gc_roots_add(mrb, obj);
  if (slot != NGX_MRB_GC_ROOTS_NONE) {
    response->record->response = obj;
    response->record->response_slot = slot;
  }

  return obj;
}

static mrb_value ngx_mrb_async_http_last_response(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r;
  ngx_http_mruby_ctx_t *ctx;
  ngx_mrb_exec_t *exec;
  ngx_http_mrb_fiber_t *f;

  exec = ngx_mrb_exec_require(mrb, NGX_MRB_EXEC_HTTP_REQUEST, "Nginx::Async::HTTP.");
  r = exec->on;
  f = exec->record;
  ctx = ngx_mrb_http_get_module_ctx(mrb, r);

  // the response that sub_request returned to the fiber that runs now
  if (f != NULL && f->sleep.r == r && f->response_slot != NGX_MRB_GC_ROOTS_NONE) {
    return f->response;
  }

  return ngx_mrb_async_http_response_new(mrb, ctx);
}

void ngx_mrb_async_class_init(mrb_state *mrb, struct RClass *class)
{
  struct RClass *class_async, *class_async_http;

  class_async = mrb_define_class_under(mrb, class, "Async", mrb->object_class);
  mrb_define_class_method(mrb, class_async, "__sleep", ngx_mrb_async_sleep, MRB_ARGS_REQ(1));
  mrb_define_class_method(mrb, class_async, "__abandon_wait", ngx_mrb_async_abandon_wait, MRB_ARGS_NONE());

  class_async_http = mrb_define_class_under(mrb, class_async, "HTTP", mrb->object_class);
  mrb_define_class_method(mrb, class_async_http, "__sub_request", ngx_mrb_async_http_sub_request, MRB_ARGS_ARG(1, 4));
  mrb_define_class_method(mrb, class_async_http, "__check_sub_request", ngx_mrb_async_http_check_sub_request,
                          MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class_async_http, "last_response", ngx_mrb_async_http_last_response, MRB_ARGS_NONE());
}
