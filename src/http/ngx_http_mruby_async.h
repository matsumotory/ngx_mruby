/*
// ngx_http_mruby_async.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_HTTP_MRUBY_ASYNC_H
#define NGX_HTTP_MRUBY_ASYNC_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include <mruby.h>

#include "ngx_http_mruby_core.h"
#include "../common/ngx_mruby_fiber.h"

typedef struct ngx_http_mrb_fiber_s ngx_http_mrb_fiber_t;

/*
// Starts the code of a handler in a new fiber, and returns whether it waits,
// returned (its value in *result) or raised (the exception is logged, and
// mrb->exc is cleared). *record is the record of the run, or NULL when it
// raised before the fiber ran.
*/
ngx_mrb_fiber_outcome_t ngx_mrb_start_fiber(ngx_http_request_t *r, mrb_state *mrb, struct RProc *proc,
                                            mrb_value *result, ngx_http_mruby_handler_kind_t kind,
                                            ngx_http_mrb_fiber_t **record);

/*
// The second call of a handler that waits (section 4.4 of
// docs/proposals/core-stabilization.md). Returns NGX_DECLINED when no record
// of this handler waits, so the code starts; NGX_DONE when the record still
// waits, so the handler returns NGX_DONE again; NGX_ERROR when its request
// ended (CANCELLED); and NGX_OK when the record was READY and its fiber was
// resumed, with the outcome in *outcome and the record in *record.
*/
ngx_int_t ngx_http_mrb_fiber_call_again(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx,
                                        ngx_http_mruby_handler_kind_t kind, mrb_value *result,
                                        ngx_http_mrb_fiber_t **record, ngx_mrb_fiber_outcome_t *outcome);

// The fiber of record yielded to the timer of Nginx::Async.sleep or to the end
// of a subrequest in a call of its handler from nginx: the handler returns
// NGX_DONE, and nginx calls it again after the wake.
void ngx_http_mrb_fiber_wait_on_nginx(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_http_mrb_fiber_t *record);

// Ends a wait that nginx cannot end by calling the handler again (a handler
// that runs inside another mruby call, or whose module context was
// replaced; Nginx::Async raises there, so this is not reached): it deletes
// the timer, frees the slots of the record and marks it FAILED, so that
// neither the timer nor the end of the subrequest touches the fiber.
void ngx_http_mrb_fiber_drop_wait(ngx_http_mrb_fiber_t *record);

// The result that the code of the run set (Nginx.return, Nginx.send_header,
// Nginx.status_code=, Nginx.redirect with a URL): 1 and *result when it set
// one, 0 when it set none.
ngx_flag_t ngx_http_mrb_fiber_result(ngx_http_mrb_fiber_t *record, ngx_int_t *result);

// Stores the result of the handler whose fiber runs now in the execution
// context exec (its record).
void ngx_http_mrb_fiber_set_result(ngx_mrb_exec_t *exec, ngx_int_t result);

// The status that the code of a run set with Nginx.return, Nginx.send_header
// or Nginx.status_code=, as the code gave it: the setter stores it (0 for
// none) in the record of the handler whose fiber runs now in exec, and
// the getter returns the one of record, or 0 when record is NULL or the code
// set none.
void ngx_http_mrb_fiber_set_status(ngx_mrb_exec_t *exec, ngx_int_t status);
ngx_int_t ngx_http_mrb_fiber_status(ngx_http_mrb_fiber_t *record);

/*
// Nginx.redirect with a local URI, Nginx::Async::HTTP.sub_request, Nginx.rputs
// and Nginx.echo could answer or end the request in an mruby_set handler on
// v2, and raise a RuntimeError there on v3. When the code made such a call and
// an exception ends it, that of the call or another one, the request ends with
// 500 instead of going on with an empty variable: a request that the code
// meant to refuse must not reach its upstream.
//
// ngx_http_mrb_fiber_mark_set_refusal keeps in the record of the handler that
// the code made such a call, before the call raises; it does nothing in the
// other handlers and without a context. ngx_http_mrb_fiber_set_refusal reads
// it. ngx_http_mrb_set_refusal_require is ngx_mrb_exec_require for these
// calls.
//
// The same holds for exit, which ended the worker on v2, and for the calls
// that work or do nothing on v2 and raise on v3: Nginx::Filter#body, an
// assignment that nginx does not take (ngx_mrb_var_assign),
// Nginx::Upstream#server= with a host name, and a Content-Length of
// Nginx::Headers_out that is not one length. On v2 the code after them could
// refuse the request. It holds as well when the exception of a search that
// took too many steps ends the code (ngx_mrb_is_search_limit_error).
*/
void ngx_http_mrb_fiber_mark_set_refusal(ngx_mrb_exec_t *exec);
ngx_flag_t ngx_http_mrb_fiber_set_refusal(ngx_http_mrb_fiber_t *record);

static ngx_inline ngx_mrb_exec_t *ngx_http_mrb_set_refusal_require(mrb_state *mrb, ngx_uint_t allowed, const char *name)
{
  ngx_mrb_exec_t *exec = ngx_mrb_exec_current(mrb);

  if (exec == NULL || !(allowed & NGX_MRB_EXEC_BIT(exec->kind))) {
    ngx_http_mrb_fiber_mark_set_refusal(exec);
    ngx_mrb_exec_raise(mrb, exec, allowed, name);
  }
  return exec;
}

/*
// Nginx.redirect with a local URI in a post_read, server rewrite, rewrite,
// access or content handler: the URI is kept in the record of the handler
// whose fiber runs now in exec, and the internal redirect is made when the handler
// ends (Q2 of section 9 of docs/proposals/core-stabilization.md). Returns
// NGX_OK when it is kept, NGX_DECLINED when no fiber of such a handler runs
// for the request of exec (the caller raises: no redirect is made inside the
// Ruby call; section 2.9 of docs/proposals/core-alpha1.md), and NGX_ERROR
// when the allocation failed.
*/
ngx_int_t ngx_http_mrb_fiber_defer_redirect(ngx_mrb_exec_t *exec, ngx_str_t *uri);
// Output or a status after Nginx.redirect, which are not sent
void ngx_http_mrb_fiber_after_redirect(ngx_mrb_exec_t *exec);
// The URI of the redirect that the run of record keeps, or NULL; *after tells
// whether the code wrote output or set a status after the call
ngx_str_t *ngx_http_mrb_fiber_redirect(ngx_http_mrb_fiber_t *record, ngx_flag_t *after);

// The handler of the preaccess phase, for the subrequests of
// Nginx::Async::HTTP.sub_request that run in the background.
ngx_int_t ngx_http_mrb_background_handler(ngx_http_request_t *r);

// The first handler of the two rewrite phases, for a request that goes to the
// location of its post_action. Only a configuration with post_action has it.
ngx_int_t ngx_http_mrb_post_action_handler(ngx_http_request_t *r);

// Leaves the rest of a request body that no handler has read in the connection,
// for the main request r, while a subrequest that a handler does not wait for
// runs.
void ngx_http_mrb_leave_body(ngx_http_request_t *r);

// The same where it can have something to do. The header filter calls it before
// the header of the response goes out.
static ngx_inline void ngx_http_mrb_check_body(ngx_http_request_t *r)
{
  if (r->discard_body || r->post_action || r->read_event_handler == ngx_http_discarded_request_body_handler) {
    ngx_http_mrb_leave_body(r);
  }
}

void ngx_mrb_async_class_init(mrb_state *mrb, struct RClass *class);

#endif // NGX_HTTP_MRUBY_ASYNC_H
