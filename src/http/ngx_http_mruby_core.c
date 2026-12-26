/*
// ngx_http_mruby_core.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_http_mruby_core.h"

#include "ngx_http_mruby_async.h"

#include "ngx_http_mruby_debug.h" // with NGX_MRUBY_DEBUG_STATS, counts the mrb_gc_register() calls
#include "ngx_http_mruby_gc_roots.h"
#include "ngx_http_mruby_module.h"
#include "ngx_http_mruby_request.h"
#include "ngx_http_mruby_var.h"

#include "../common/ngx_mruby_log.h"

#include "mruby/array.h"
#include "mruby/error.h"
#include "mruby/string.h"
#include "mruby/variable.h"
#include "mruby/internal.h"
#include "mruby/presym.h"

ngx_http_mruby_syms_t ngx_http_mruby_syms;

static mrb_value ngx_mrb_gc_roots_syms(mrb_state *mrb);

// Interns the names of NGX_HTTP_MRUBY_SYM_LIST in mrb, and makes mrb the state
// of the table. ngx_http_mruby_sym() calls it the first time it is called with
// mrb. mrb_intern_cstr() is what the request path called before, so the
// symbol table gets the same entries.
void ngx_http_mruby_syms_fill(mrb_state *mrb)
{
#define NGX_HTTP_MRUBY_SYM_NAME(id, name) name,
  static const char *const names[NGX_HTTP_MRUBY_SYM_COUNT] = {NGX_HTTP_MRUBY_SYM_LIST(NGX_HTTP_MRUBY_SYM_NAME)};
#undef NGX_HTTP_MRUBY_SYM_NAME
  ngx_uint_t i;

  mrb_value ary;

  // mrb_intern_cstr() raises NoMemoryError when the symbol table cannot grow,
  // and RuntimeError when the state has MRB_SYMBOL_MAX runtime symbols that
  // something refers to. The table forgets the previous state before the loop
  // writes ids of mrb, so that it never names one state while it holds ids of
  // another: after a raise, the next call with any state fills it again.
  //
  // When a state has MRB_SYMBOL_MAX runtime symbols, mrb_intern_cstr() frees
  // those that no object refers to, and an id that C code holds does not
  // count: the id would then name no symbol. The Array of the GC root
  // holder (ngx_mrb_gc_roots_syms) refers to each name from the moment it is
  // interned, so that the ids of this table stay those of the names.
  ngx_http_mruby_syms.mrb = NULL;
  ary = ngx_mrb_gc_roots_syms(mrb);
  for (i = 0; i < NGX_HTTP_MRUBY_SYM_COUNT; i++) {
    ngx_http_mruby_syms.sym[i] = mrb_intern_cstr(mrb, names[i]);
    mrb_ary_set(mrb, ary, (mrb_int)i, mrb_symbol_value(ngx_http_mruby_syms.sym[i]));
  }
  ngx_http_mruby_syms.mrb = mrb;
}

// Called by mrb_close() before it frees the state.
static void ngx_http_mruby_syms_forget(mrb_state *mrb)
{
  if (ngx_http_mruby_syms.mrb == mrb) {
    ngx_http_mruby_syms.mrb = NULL;
  }
}

// Called once for each mrb_state of the http module, right after mrb_open().
// It does not intern the names: see NGX_HTTP_MRUBY_SYM_LIST.
void ngx_http_mruby_syms_init(mrb_state *mrb)
{
  mrb_state_atexit(mrb, ngx_http_mruby_syms_forget);
}

/* The line of an exception of the code of a request (ngx_mrb_log_exception). */
void ngx_mrb_raise_error(mrb_state *mrb, mrb_value exc, ngx_http_request_t *r)
{
  ngx_mrb_log_exception(mrb, exc, r->connection->log, NULL, NGX_LOG_ERR,
                        "mrb_run failed: return 500 HTTP status code to client: error: ");
}

ngx_flag_t ngx_mrb_is_search_limit_error(mrb_state *mrb, mrb_value exc)
{
  return mrb_test(mrb_iv_get(mrb, exc, mrb_intern_lit(mrb, "search_limit")));
}

/*
 * Whether a content handler would leave the client without a response if
 * ngx_mrb_finalize_rputs returned the status: when it ended without output,
 * or when it wrote output and then set the status with Nginx.return,
 * Nginx.send_header or Nginx.status_code=. The content phase hands the value
 * that the handler returns to ngx_http_finalize_request, which answers 201,
 * 204 and the statuses from 300 up by itself, but ends the request without
 * sending anything for NGX_OK and the other statuses below 300: nginx closes
 * an HTTP/1.0 connection without a byte and keeps a keep-alive connection
 * open until keepalive_timeout. Without output, this covers a handler that
 * sets no status (it writes nothing, or only an empty String or nil with
 * Nginx.rputs), 200 and the other such statuses; ngx_mrb_finalize_rputs
 * answers them. After output, ngx_mrb_finalize_rputs uses it only for 0, no
 * status, which it sends with 200: ngx_mrb_handler_sends_output decides for
 * the statuses.
 *
 * Only the main request: a subrequest, with or without output, does not leave the
 * client without a response, because its parent answers. Nothing changes
 * either when the header was already sent, or when the module context is no
 * longer the one the handler ran with: an internal redirect clears the
 * module contexts, and the location it ran answers the request. Since
 * Nginx.redirect raises where it would redirect inside the Ruby call
 * (section 2.9 of docs/proposals/core-alpha1.md), ngx_mruby makes no such
 * redirect; the check stays for a context that something else replaced.
 */
static ngx_flag_t ngx_mrb_content_ends_without_response(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx,
                                                        ngx_http_mruby_handler_kind_t kind, ngx_int_t status)
{
  if (kind != NGX_HTTP_MRUBY_HANDLER_CONTENT || r != r->main || r->header_sent ||
      ngx_http_get_module_ctx(r, ngx_http_mruby_module) != ctx) {
    return 0;
  }

  // A negative result such as Nginx::DECLINED is returned to the content
  // phase as it is
  return status >= 0 && status < NGX_HTTP_SPECIAL_RESPONSE && status != NGX_HTTP_CREATED &&
         status != NGX_HTTP_NO_CONTENT;
}

/*
 * Whether a handler that wrote output and set a status before or after it
 * sends the output with that status (section 2.12 of
 * docs/proposals/core-alpha1.md): the post_read, server rewrite, rewrite,
 * access and content handlers, of the main request and of subrequests.
 * ngx_mrb_finalize_rputs sends the output with every status from 200 up, as
 * nginx's "return code text" sends its text (ngx_http_send_response): nginx
 * does not answer the status itself, so an error_page of the location for
 * the status does not apply. It answers 500 for a status below 200, and
 * closes the connection without the output for NGX_HTTP_CLOSE (444).
 *
 * Log handlers and filters keep their handling, and so does a handler whose
 * header went out already, or whose module context was replaced (see
 * ngx_mrb_content_ends_without_response).
 */
static ngx_flag_t ngx_mrb_handler_sends_output(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx,
                                               ngx_http_mruby_handler_kind_t kind)
{
  switch (kind) {
  case NGX_HTTP_MRUBY_HANDLER_POST_READ:
  case NGX_HTTP_MRUBY_HANDLER_SERVER_REWRITE:
  case NGX_HTTP_MRUBY_HANDLER_REWRITE:
  case NGX_HTTP_MRUBY_HANDLER_ACCESS:
  case NGX_HTTP_MRUBY_HANDLER_CONTENT:
    break;
  default:
    return 0;
  }

  return !r->header_sent && ngx_http_get_module_ctx(r, ngx_http_mruby_module) == ctx;
}

// Answers 500 for a content handler that ended without output and with a
// status below 200, which nginx cannot send as the status of a final
// response, and logs why
static ngx_int_t ngx_mrb_answer_missing_body(ngx_http_request_t *r)
{
  ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                "%s ERROR %s: status code is %ui, but response body is empty."
                " return NGX_HTTP_INTERNAL_SERVER_ERROR",
                MODULE_NAME, __func__, r->headers_out.status);

  r->headers_out.status = NGX_HTTP_INTERNAL_SERVER_ERROR;

  return NGX_HTTP_INTERNAL_SERVER_ERROR;
}

/*
 * Discards a request body that no handler read before the response starts,
 * as nginx's own handlers do (ngx_http_send_response, the special
 * responses): nginx then reads the next request of a kept connection after
 * the body, not from it. A body that a handler read is left alone
 * (r->request_body is set), and so is the request after the header went out.
 * If the body cannot be discarded, the connection is closed after the
 * response, as in ngx_http_special_response_handler. Both answers of
 * ngx_mrb_finalize_rputs call it: the one with output and the empty one.
 */
static void ngx_mrb_discard_unread_body(ngx_http_request_t *r)
{
  if (!r->header_sent && ngx_http_discard_request_body(r) != NGX_OK) {
    r->keepalive = 0;
  }
}

/*
 * Ends the output of a handler whose response a header filter replaced while
 * nginx sent the header, as the filter that reads If-Match does with a 412
 * (ngx_http_filter_finalize_request, which marks the request and clears the
 * module contexts). uri_changes is that of the request before the header.
 *
 * nginx's own handlers return the error of ngx_http_send_header there, and
 * nginx closes the connection at once. That loses what nginx has not written
 * yet, for a client that takes the response slowly. So the request ends as
 * after the response of the handler, and the connection closes when all of it
 * is written. The mark would make ngx_http_finalize_request close it at once
 * as well, TLS without a close_notify alert and the stream of HTTP/3 with a
 * reset. The realip module looks for the address of the client in the request
 * once the contexts are cleared: r->internal tells it to, as after an internal
 * redirect.
 *
 * When error_page sent the request to another location, nginx has ended the
 * request there, or it goes on there. The handler returns the error then, as
 * nginx's own handlers do.
 */
static ngx_int_t ngx_mrb_end_replaced_response(ngx_http_request_t *r, ngx_uint_t uri_changes)
{
  if (r->uri_changes != uri_changes) {
    return NGX_ERROR;
  }

  r->filter_finalize = 0;
  r->internal = 1;
  r->keepalive = 0;

  return NGX_OK;
}

/*
 * Sends the header of a response that a handler made, with the charset of its
 * type (ngx_http_mrb_output_content_type). When the header does not go out,
 * nginx answers with a type of its own, which does not have that charset.
 */
static ngx_int_t ngx_mrb_send_output_header(ngx_http_request_t *r)
{
  ngx_int_t rc;

  ngx_http_mrb_output_content_type(r);
  rc = ngx_http_send_header(r);
  if ((rc == NGX_ERROR || rc > NGX_OK) && !r->header_sent) {
    ngx_str_null(&r->headers_out.charset);
  }
  return rc;
}

/*
 * Answers a content handler that ended without output and set no status, 200
 * or another status below 300 that nginx does not answer by itself, as
 * nginx's "return 200;" does (ngx_http_send_response): with that status, 200
 * when none is set, Content-Length: 0 and an empty body (#200). nginx then
 * keeps a keep-alive connection for the next request, after it discarded a
 * request body that no handler read, as for the answer with output.
 *
 * It sends the response the way ngx_mrb_finalize_rputs sends one with output,
 * so the header filters and the body filters of the location see it, and it
 * returns NGX_OK once the header went out: an mruby filter may return
 * NGX_ERROR after it passed on the header of a response without a body (a
 * HEAD request), which must not end the request. Only a header that did not
 * go out returns the result of ngx_http_send_header, for the content phase
 * to finalize the request with. The chain is not kept in the module context,
 * so that a filter that runs ngx_mrb_run finds no rputs chain and only
 * returns the status. The empty buffer is not in memory, so that the filters
 * and the writer take it for the end of the response and not for a zero size
 * buffer.
 */
static ngx_int_t ngx_mrb_send_empty_body(ngx_http_request_t *r)
{
  ngx_int_t rc;
  ngx_uint_t uri_changes = r->uri_changes;
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  ngx_buf_t *b;
  ngx_chain_t out;

  b = ngx_calloc_buf(r->pool);
  if (b == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "failed to allocate memory from r->pool %s:%d", __FUNCTION__,
                  __LINE__);
    r->headers_out.status = NGX_HTTP_INTERNAL_SERVER_ERROR;
    return NGX_HTTP_INTERNAL_SERVER_ERROR;
  }

  b->last_buf = 1;
  b->last_in_chain = 1;
  out.buf = b;
  out.next = NULL;

  if (r->headers_out.status == 0) {
    r->headers_out.status = NGX_HTTP_OK;
  }
  r->headers_out.content_length_n = 0;

  ngx_mrb_discard_unread_body(r);
  rc = ngx_mrb_send_output_header(r);

  if ((rc == NGX_ERROR || rc > NGX_OK) && !r->header_sent) {
    return rc;
  }

  // a header filter sent another response (see ngx_mrb_finalize_rputs)
  if (r->filter_finalize && ngx_http_get_module_ctx(r, ngx_http_mruby_module) != ctx) {
    return ngx_mrb_end_replaced_response(r, uri_changes);
  }

  if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
    return NGX_OK;
  }

  rc = ngx_http_output_filter(r, &out);

  // the body filter refused the response (ngx_http_mruby_filter_stop)
  if (rc > NGX_OK && !r->header_sent) {
    return rc;
  }

  return NGX_OK;
}

/*
 * Makes the output of Nginx.rputs in chain the body that Content-Length
 * describes. A handler that ends without sending its output takes the length
 * back with ngx_mrb_rputs_chain_uncount, because something else makes the
 * response: an error page, a module of nginx, the target of a redirect or a
 * later handler of the request, which does not send it either.
 */
void ngx_mrb_rputs_chain_count(ngx_http_request_t *r, ngx_mrb_rputs_chain_list_t *chain)
{
  if (!chain->counted) {
    chain->content_length_n = r->headers_out.content_length_n;
    r->headers_out.content_length_n = chain->length;
    chain->counted = 1;
  }
}

void ngx_mrb_rputs_chain_uncount(ngx_http_request_t *r, ngx_mrb_rputs_chain_list_t *chain)
{
  if (chain->counted) {
    r->headers_out.content_length_n = chain->content_length_n;
    chain->counted = 0;
  }
}

/*
 * The write event handler of a request that ends without a response, with rc, while
 * subrequests of it still run: it ends the request when the last one has ended. nginx
 * runs the subrequests of a request one after the other as the active request of the
 * connection. The filter that makes the next one active runs only for output, which
 * this request does not have, so this function does it.
 */
static void ngx_mrb_end_after_subrequests(ngx_http_request_t *r, ngx_int_t rc)
{
  ngx_connection_t *c = r->connection;
  ngx_http_postponed_request_t *pr = r->postponed;

  if (c->data != r) {
    return;
  }

  while (pr != NULL && pr->request == NULL) {
    pr = pr->next;
  }

  if (pr != NULL) {
    r->postponed = pr->next;
    c->data = pr->request;
    if (ngx_http_post_request(pr->request, NULL) != NGX_OK) {
      ngx_http_finalize_request(r, NGX_ERROR);
    }
    return;
  }

  r->postponed = NULL;
  r->write_event_handler = ngx_http_request_empty_handler;
  ngx_http_finalize_request(r, rc);
}

static void ngx_mrb_end_with_done(ngx_http_request_t *r)
{
  ngx_mrb_end_after_subrequests(r, NGX_DONE);
}

static void ngx_mrb_end_with_ok(ngx_http_request_t *r)
{
  ngx_mrb_end_after_subrequests(r, NGX_OK);
}

/*
 * Returns the result for the checker of the phase, for the result rc of a handler of
 * the kind that has sent no response, and closes the connection of the client when
 * nginx ends the request with it.
 *
 * nginx sends nothing for NGX_OK, the other values of nginx and the statuses
 * below 300 other than 201 and 204, and keeps a connection open that the client
 * asked to keep alive. The client would wait there for a response that does not
 * come. So nginx handles no other request on this connection, and closes it in
 * its own way (lingering_close).
 *
 * The checker of the phase decides whether the result ends the request. After a
 * post_read or access handler, nginx goes on with NGX_OK. It leaves the request
 * as it is for NGX_DONE, and for NGX_AGAIN there. In the content phase, every
 * result other than NGX_DECLINED ends the request.
 *
 * A subrequest can still run when the code ends: that of a sub_request whose
 * Fiber.yield raised, in a block that a method written in C calls. nginx wakes the
 * request at its end. A request that nginx leaves as it is does nothing then, so that
 * its handler does not run again, and one that ends waits for it.
 *
 * A subrequest has no connection of its own, and the request that made it answers. For
 * NGX_DONE, the checker of the content phase only drops a reference to the main
 * request: the subrequest would not end, and the request that made it, such as the
 * page of an include, would wait for it. NGX_OK ends the subrequest without a body.
 */
ngx_int_t ngx_mrb_end_unanswered(ngx_http_request_t *r, ngx_http_mruby_handler_kind_t kind, ngx_int_t rc)
{
  switch (kind) {
  case NGX_HTTP_MRUBY_HANDLER_CONTENT:
    if (r != r->main) {
      return rc == NGX_DONE ? NGX_OK : rc;
    }
    break;
  case NGX_HTTP_MRUBY_HANDLER_SERVER_REWRITE:
  case NGX_HTTP_MRUBY_HANDLER_REWRITE:
    if (rc == NGX_DONE) {
      r->write_event_handler = ngx_http_request_empty_handler;
      return rc;
    }
    break;
  case NGX_HTTP_MRUBY_HANDLER_POST_READ:
  case NGX_HTTP_MRUBY_HANDLER_ACCESS:
    if (rc == NGX_AGAIN || rc == NGX_DONE) {
      r->write_event_handler = ngx_http_request_empty_handler;
      return rc;
    }
    if (rc == NGX_OK) {
      return rc;
    }
    break;
  default:
    return rc;
  }

  // The request of a post_action has sent its response before.
  if (r != r->main || (r->header_sent && (rc != NGX_DONE || r->postponed == NULL))) {
    return rc;
  }

  if (!r->header_sent) {
    // nginx answers these statuses (ngx_http_finalize_request). For 408 and 499 it
    // closes the connection, but not after a post_action.
    if (rc == NGX_DECLINED || rc == NGX_HTTP_CREATED || rc == NGX_HTTP_NO_CONTENT ||
        (rc >= NGX_HTTP_SPECIAL_RESPONSE && rc != NGX_HTTP_REQUEST_TIME_OUT && rc != NGX_HTTP_CLIENT_CLOSED_REQUEST)) {
      return rc;
    }

    r->keepalive = 0;

    // nginx ends the request at once for an error and for these two statuses
    if (r->postponed == NULL || rc == NGX_ERROR || rc >= NGX_HTTP_SPECIAL_RESPONSE) {
      return rc;
    }
  }

  r->write_event_handler = rc == NGX_DONE ? ngx_mrb_end_with_done : ngx_mrb_end_with_ok;
  // the subrequests can have ended while the handler waited: nothing of them wakes the
  // request then
  if (ngx_http_post_request(r, NULL) != NGX_OK) {
    return NGX_ERROR;
  }
  if (kind == NGX_HTTP_MRUBY_HANDLER_CONTENT) {
    // the checker of the content phase drops a reference for the NGX_DONE below
    r->main->count++;
  }

  return NGX_DONE;
}

/*
 * Ends a handler: sends its output, or returns its result to the phase.
 *
 * The result is the one that the handler set itself (has_result and result):
 * a value that an earlier handler of the request stored in
 * r->headers_out.status is not the result of a later handler that sets none
 * (Q6 of section 9 of docs/proposals/core-stabilization.md). Without a
 * result, a content handler of the main request answers 200 with an empty
 * body, a rewrite or server rewrite handler goes on to the next phase
 * handler, as with NGX_DECLINED (decision (b) of 2026-10-04, and Q6 for
 * server rewrite handlers), and the other handlers return NGX_OK. A rewrite
 * or server rewrite handler that returns Nginx::OK goes on as well: the
 * rewrite phase would finalize the request with NGX_OK without a response.
 * A handler whose module context an internal redirect replaced during its
 * run returns the status that the target stored in r->headers_out.status.
 * Nginx.redirect no longer redirects inside the Ruby call: the phase
 * handlers make the redirect when they end (Q2 of section 9), and the call
 * raises in the other handlers (section 2.9 of
 * docs/proposals/core-alpha1.md).
 *
 * A post_read or access handler that sends its output returns NGX_HTTP_OK,
 * so that its phase checker finalizes the request, as the rewrite and
 * content checkers do with the NGX_OK of those handlers; with NGX_OK, the
 * checker would go on with the phases after the response.
 */
// TODO: Support rputs by multi directive
ngx_int_t ngx_mrb_finalize_rputs(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_http_mruby_handler_kind_t kind,
                                 ngx_flag_t has_result, ngx_int_t result, ngx_int_t status)
{
  ngx_int_t rc = NGX_OK;
  ngx_mrb_rputs_chain_list_t *chain;
  ngx_flag_t redirected, replaced;
  ngx_int_t output_status;
  ngx_uint_t uri_changes;
  ngx_http_mruby_ctx_t *next = NULL;

  chain = ctx->rputs_chain;
  // The status of the output: a status that the handler set after the
  // output marks the last buffer and is in r->headers_out.status; without
  // it, the status that the handler that ends set before the output, from
  // the record of its run (decision 6 of docs/proposals/core-alpha1.md), 0
  // for none. r->headers_out.status is not read for the second case: it can
  // hold a status that an earlier handler or nginx stored, or a 200 that
  // Nginx.return answered with 500 for a handler that had no output yet.
  output_status = chain == NULL ? 0 : (*chain->last)->buf->last_buf ? (ngx_int_t)r->headers_out.status : status;

  // Without a result of its own, a handler whose request was sent elsewhere
  // during its run (an internal redirect replaced the module context it ran
  // with, and the target has answered) returns the status in
  // r->headers_out.status. A handler that makes the redirect of
  // Nginx.redirect when it ends (Q2 of section 9 of
  // docs/proposals/core-stabilization.md) has the module context it ran with
  // here, and no handler redirects inside the Ruby call any more (section
  // 2.9 of docs/proposals/core-alpha1.md).
  redirected = ngx_http_get_module_ctx(r, ngx_http_mruby_module) != ctx;
  if (!has_result && redirected && r->headers_out.status >= 100) {
    has_result = 1;
    result = (ngx_int_t)r->headers_out.status;
  }

  if (chain == NULL) {
    if (ngx_mrb_content_ends_without_response(r, ctx, kind, has_result ? result : 0)) {
      if (!has_result) {
        // a status that an earlier handler stored is not this answer's
        r->headers_out.status = 0;
        return ngx_mrb_send_empty_body(r);
      }
      if (result == 0 || result >= NGX_HTTP_OK) {
        return ngx_mrb_send_empty_body(r);
      }
      return ngx_mrb_answer_missing_body(r);
    }
    if (!redirected && (kind == NGX_HTTP_MRUBY_HANDLER_REWRITE || kind == NGX_HTTP_MRUBY_HANDLER_SERVER_REWRITE) &&
        (!has_result || result == NGX_OK)) {
      return NGX_DECLINED;
    }
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                  "%s INFO %s:%d: mrb_run info: rputs_chain is null and return NGX_OK", MODULE_NAME, __func__,
                  __LINE__);
    if (has_result && (result < 0 || result >= 100)) {
      rc = result;
    } else {
      rc = NGX_OK;
    }
  } else if (has_result && result < 0 && (*chain->last)->buf->last_buf) {
    // a return code such as Nginx::DECLINED after the output (it marked the
    // last buffer): the output is not sent, neither here nor by a later
    // handler of the request, and the phase gets the code. A code before the
    // output does not apply to it. The chain that a body filter finds is the
    // output that it runs on.
    ngx_mrb_rputs_chain_uncount(r, chain);
    if (kind != NGX_HTTP_MRUBY_HANDLER_BODY_FILTER) {
      ctx->rputs_chain = NULL;
    }
    rc = result;
  } else if (output_status == NGX_HTTP_CLOSE && ngx_mrb_handler_sends_output(r, ctx, kind)) {
    // Nginx::HTTP_CLOSE with the output, before or after it (decision 7 of
    // docs/proposals/core-alpha1.md): nginx's value for closing the
    // connection without a response, not a status. The output is dropped,
    // as in the branch below, and the phase gets NGX_HTTP_CLOSE, which
    // ngx_http_finalize_request answers by closing the connection.
    ngx_mrb_rputs_chain_uncount(r, chain);
    ctx->rputs_chain = NULL;
    r->headers_out.status = NGX_HTTP_CLOSE;
    rc = NGX_HTTP_CLOSE;
  } else if (output_status > 0 && output_status < NGX_HTTP_OK && ngx_mrb_handler_sends_output(r, ctx, kind)) {
    // A status below 200 with the output cannot be the status of a final
    // response: 500, as for such a status without output
    // (ngx_mrb_answer_missing_body). The output is dropped, as after an
    // exception, and Content-Length loses its length.
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                  "%s ERROR %s: status code %i with the output is not the status of a final response."
                  " return NGX_HTTP_INTERNAL_SERVER_ERROR",
                  MODULE_NAME, __func__, output_status);
    ngx_mrb_rputs_chain_uncount(r, chain);
    ctx->rputs_chain = NULL;
    r->headers_out.status = NGX_HTTP_INTERNAL_SERVER_ERROR;
    rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
  } else if (r->headers_out.status == NGX_HTTP_OK || !(*chain->last)->buf->last_buf ||
             (r->headers_out.status >= NGX_HTTP_OK && ngx_mrb_handler_sends_output(r, ctx, kind)) ||
             ngx_mrb_content_ends_without_response(r, ctx, kind, (ngx_int_t)r->headers_out.status)) {
    // The output goes out with its status (output_status above), from 200
    // up, in the handlers of ngx_mrb_handler_sends_output, instead of
    // nginx's own response for it, and Content-Length counts the output. For
    // 204 and 304, nginx's header filter sets r->header_only, and only the
    // header goes out. 0 is no status, and the output gets 200. The text of a
    // body filter is not in the response that the filter runs on, which keeps
    // its status.
    if (kind != NGX_HTTP_MRUBY_HANDLER_BODY_FILTER) {
      if (!(*chain->last)->buf->last_buf) {
        r->headers_out.status = output_status >= NGX_HTTP_OK && ngx_mrb_handler_sends_output(r, ctx, kind)
                                    ? (ngx_uint_t)output_status
                                    : NGX_HTTP_OK;
      } else if (r->headers_out.status == 0) {
        r->headers_out.status = NGX_HTTP_OK;
      }
    }
    // A subrequest keeps the response of its parent going: its last buffer
    // must be last_in_chain, not last_buf, so the chunked filter does not
    // end the parent response at the subrequest's output. A status set with
    // Nginx.send_header before this marked the buffer last_buf (below), so
    // clear it here for a subrequest that reaches this send path.
    if (r == r->main) {
      (*chain->last)->buf->last_buf = 1;
    } else {
      (*chain->last)->buf->last_buf = 0;
      (*chain->last)->buf->last_in_chain = 1;
    }
    ngx_mrb_discard_unread_body(r);
    // A body filter gets here with the text of a handler before it, or with
    // its own, and sends the body that it read (ngx_mrb_finalize_body_filter).
    if (kind != NGX_HTTP_MRUBY_HANDLER_BODY_FILTER) {
      ngx_mrb_rputs_chain_count(r, chain);
    }
    uri_changes = r->uri_changes;
    rc = ngx_mrb_send_output_header(r);

    // A header filter can refuse the response while it sends the header,
    // before the header goes out, by returning an error from
    // ngx_http_send_header. Drop this handler's output and give the result to
    // the phase, as ngx_mrb_send_empty_body does: nginx then sends its own
    // response for the status, which error_page can replace, or closes the
    // connection for an error, so the output does not reach the client without
    // a header. Content-Length loses the length of the dropped output, and the
    // chain is not left for a later handler of the request to send.
    if ((rc == NGX_ERROR || rc > NGX_OK) && !r->header_sent) {
      ngx_mrb_rputs_chain_uncount(r, chain);
      ctx->rputs_chain = NULL;
      return rc;
    }

    // the response of a header filter took the place of this one: the module
    // contexts, that of the handler included, are cleared
    replaced = r->filter_finalize && ngx_http_get_module_ctx(r, ngx_http_mruby_module) != ctx;

    // A HEAD request must receive the headers only; nginx sets r->header_only.
    // Do not send the body chain for it, as nginx's own content handlers skip
    // the body after ngx_http_send_header when r->header_only is set. The
    // headers, Content-Length included, are already set, so the HEAD response
    // still reports the length the body would have had. The body does not
    // follow another response either: that of a header filter, for which
    // ngx_http_send_header returns NGX_AGAIN while nginx has not written all
    // of it, or one that an earlier handler sent, for which it returns an
    // error.
    if (ctx->phase != NGX_HTTP_MRUBY_FILTER_PROCESS && !r->header_only && !replaced && rc != NGX_ERROR &&
        rc <= NGX_OK) {
      rc = ngx_http_output_filter(r, chain->out);

      // The body filter of the location refused the response while it held
      // the header back (ngx_http_mruby_filter_stop): the phase gets its
      // status, as from a header filter above. The module context stays,
      // because it marks the request.
      if (rc > NGX_OK && !r->header_sent) {
        ngx_mrb_rputs_chain_uncount(r, chain);
        ctx->rputs_chain = NULL;
        return rc;
      }
    }

    // A later handler of the request starts with a new module context, so
    // that it does not send this output again. When an mruby body filter
    // made the response from this output (ngx_mrb_finalize_body_filter set
    // NGX_HTTP_MRUBY_FILTER_PASS) and nginx could not send all of it in one
    // write (limit_rate, sendfile_max_chunk, a client that reads slowly),
    // the new context keeps that phase: ngx_http_writer calls the body
    // filter again with no new data until the rest is sent, and the filter
    // must pass these calls on. Without a context, the filter would start
    // to read a new body and hold the call back, and the rest of the
    // response would wait until send_timeout. This holds for every status
    // that this branch sends the output with, set before or after it. The
    // same holds for a subrequest that was not the active request (an SSI
    // include after another one): nginx keeps its output in r->postponed
    // and sends it when the subrequest becomes active, through the same
    // calls with no new data. A response that went out in one write leaves
    // no context, as before. The branches above for NGX_HTTP_CLOSE and for a
    // status below 200 send no output and keep the module context.
    if (ctx->phase == NGX_HTTP_MRUBY_FILTER_PASS && (r->buffered || r->connection->buffered || r->postponed)) {
      next = ngx_pcalloc(r->pool, sizeof(ngx_http_mruby_ctx_t));
      if (next == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "failed to allocate memory from r->pool %s:%d", __FUNCTION__,
                      __LINE__);
        ngx_http_set_ctx(r, NULL, ngx_http_mruby_module);
        return NGX_ERROR;
      }
      next->phase = NGX_HTTP_MRUBY_FILTER_PASS;
    }

    ngx_http_set_ctx(r, next, ngx_http_mruby_module);

    if (replaced && ngx_mrb_end_replaced_response(r, uri_changes) != NGX_OK) {
      return NGX_ERROR;
    }

    if (kind == NGX_HTTP_MRUBY_HANDLER_POST_READ || kind == NGX_HTTP_MRUBY_HANDLER_ACCESS) {
      rc = NGX_HTTP_OK;
    } else {
      rc = NGX_OK;
    }
  } else {
    // the output does not go out with this status
    ngx_mrb_rputs_chain_uncount(r, chain);
    rc = r->headers_out.status;
  }

  return rc;
}

ngx_int_t ngx_mrb_finalize_body_filter(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx)
{
  ngx_buf_t *b;
  ngx_int_t rc;
  ngx_chain_t out;
  ngx_flag_t no_body, header_only = r->header_only;

  b = ngx_pcalloc(r->pool, sizeof(ngx_buf_t));
  if (b == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "failed to allocate memory from r->pool %s:%d", __FUNCTION__,
                  __LINE__);
    return NGX_ERROR;
  }

  b->pos = ctx->body;
  b->last = ctx->body + ctx->body_length;
  // A buffer without bytes is not marked as memory, as in
  // ngx_http_send_response: nginx's filters and writer reject a zero size
  // buffer in memory ("zero size buf in writer"), and the response would end
  // without being sent. A body filter gets an empty body when the response has
  // none, for example the empty 200 of a content handler without output, or
  // when it sets one.
  b->memory = ctx->body_length ? 1 : 0;
  // The body of a subrequest ends with last_in_chain, as nginx's own
  // handlers end it (ngx_http_send_special): last_buf would end the
  // response of the main request, which goes on after the subrequest. An
  // empty final buffer of a subrequest is special through sync instead.
  if (r == r->main) {
    b->last_buf = 1;
  } else {
    b->last_in_chain = 1;
    b->sync = ctx->body_length ? 0 : 1;
  }

  // The header filter of nginx finds these responses by the status, but not
  // when it sends the status line of an upstream as it came.
  no_body =
      r == r->main && (r->headers_out.status == NGX_HTTP_NO_CONTENT || r->headers_out.status == NGX_HTTP_NOT_MODIFIED);

  if (ctx->body_missing && (no_body || r->method == NGX_HTTP_HEAD)) {
    // The header describes a body that nginx did not get. Its length stays
    // when the filter left the body as it is, and nobody knows it when the
    // filter set one, made from the empty body that it saw.
    if (ctx->body_replaced) {
      ngx_http_clear_content_length(r);
    }
  } else {
    ngx_http_clear_content_length(r);
    r->headers_out.content_length_n = b->last - b->pos;
  }

  if (no_body) {
    r->header_only = 1;
  }

  // The range filter of nginx decides on a range when the header goes out
  // below, but cuts the body before this filter, which has made a new one from
  // the whole body: no range, as in nginx's own filters that make a new body
  // (ngx_http_xslt_filter_module, ngx_http_image_filter_module).
  r->allow_ranges = 0;

  out.buf = b;
  out.next = NULL;
  ctx->phase = NGX_HTTP_MRUBY_FILTER_PASS;

  ngx_log_error(NGX_LOG_DEBUG, r->connection->log, 0, "%s DEBUG %s:%d: data after body length: %uz", MODULE_NAME,
                __func__, __LINE__, ctx->body_length);

  rc = ngx_http_next_header_filter(r);

  // A filter of nginx answers with a status instead of sending the header, as
  // the image filter does for an image larger than image_filter_buffer: the
  // caller gets it (ngx_http_mruby_filter_answer).
  if (rc >= NGX_HTTP_SPECIAL_RESPONSE && !r->header_sent && !ctx->answered) {
    r->header_only = header_only;
    return rc;
  }

  if (rc == NGX_ERROR || rc > NGX_OK) {
    return NGX_ERROR;
  }

  // A response that ends at the headers (HEAD, 204, 304: nginx's header
  // filter set r->header_only) keeps their result without forwarding body
  // bytes, as nginx's own handlers do after r->header_only.
  if (r->header_only) {
    return rc;
  }

  return ngx_http_next_body_filter(r, &out);
}

static mrb_value ngx_mrb_send_header(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_rputs_chain_list_t *chain = NULL;
  ngx_http_mruby_ctx_t *ctx;
  ngx_mrb_exec_t *exec;
  ngx_http_request_t *r;
  ngx_flag_t filter;

  mrb_int status = NGX_HTTP_OK;
  mrb_get_args(mrb, "i", &status);
  // A status changes the head of the response (ngx_http_mrb_response_head);
  // a return code below 0, such as Nginx::DECLINED, only the result of the
  // handler, in every handler of the request
  exec = ngx_mrb_exec_require(mrb, status >= 0 ? NGX_MRB_EXEC_HTTP_RESPONSE_HEAD : NGX_MRB_EXEC_HTTP_REQUEST, "Nginx.");
  r = exec->on;
  if (status >= 0 && r->header_sent) {
    ngx_mrb_exec_raise_after(mrb, "Nginx.", "the response header is sent");
  }
  ngx_http_mrb_fiber_after_redirect(exec);
  // A return code below 0, such as Nginx::DECLINED, is the result of the
  // handler only (below), not the status of the response
  if (status >= 0) {
    r->headers_out.status = status;
    // An output filter can run on the response of an upstream, whose status
    // line nginx would send whatever the status is
    if (status >= NGX_HTTP_OK) {
      r->headers_out.status_line.len = 0;
    }
    // as the code gave it, for output that follows (the 500 below is the
    // result of a handler without output)
    ngx_http_mrb_fiber_set_status(exec, (ngx_int_t)status);
  }

  ctx = ngx_mrb_http_get_module_ctx(mrb, r);
  filter = exec->kind == NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER || exec->kind == NGX_HTTP_MRUBY_HANDLER_BODY_FILTER;

  // ngx_mrb_finalize_rputs reads the mark when the handler ends. It does not
  // run for a header filter, whose request may be sending this chain: there,
  // the mark would end the response of the main request at the output of a
  // subrequest.
  chain = ctx->rputs_chain;
  if (chain && exec->kind != NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER) {
    (*chain->last)->buf->last_buf = 1;
  }

  // In a content handler of the main request, ngx_mrb_finalize_rputs answers
  // 200 without output with an empty body when the handler ends, so the
  // status stays 200 there. It stays in a filter as well, which runs on a
  // response that has a body of its own. The other handlers and subrequests
  // answer 500, as the 2.x line does.
  if (status >= 0 && r->headers_out.status == NGX_HTTP_OK && !filter &&
      !(exec->kind == NGX_HTTP_MRUBY_HANDLER_CONTENT && r == r->main)) {
    if (chain == NULL) {
      r->headers_out.status = NGX_HTTP_INTERNAL_SERVER_ERROR;
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                    "%s ERROR %s: status code is 200, but response body is empty."
                    " return NGX_HTTP_INTERNAL_SERVER_ERROR",
                    MODULE_NAME, __func__);
    }
  }

  // The result of the handler that runs now; a return code below 0, such as
  // Nginx::DECLINED, is not an HTTP status
  ngx_http_mrb_fiber_set_result(exec, status < 0 ? (ngx_int_t)status : (ngx_int_t)r->headers_out.status);

  return self;
}

static mrb_value ngx_mrb_rputs_inner(mrb_state *mrb, mrb_value self, int with_lf)
{
  mrb_value argv;
  ngx_buf_t *b, *last = NULL;
  ngx_mrb_rputs_chain_list_t *chain;
  ngx_http_mruby_ctx_t *ctx;
  u_char *str;
  ngx_str_t ns;

  // a log handler, a header filter and an mruby_set handler have no output
  // of their own (section 2.1 of docs/proposals/core-alpha1.md)
  ngx_mrb_exec_t *exec = ngx_http_mrb_set_refusal_require(mrb, NGX_MRB_EXEC_HTTP_OUTPUT, "Nginx.");
  ngx_http_request_t *r = exec->on;
  ctx = ngx_mrb_http_get_module_ctx(mrb, r);

  mrb_get_args(mrb, "o", &argv);

  // an argument whose to_s is missing, raises or does not return a String
  // raises the exception of the conversion (TypeError for the last)
  if (!ngx_mrb_var_to_string(mrb, argv, &argv)) {
    mrb_exc_raise(mrb, argv);
  }

  if (with_lf) {
    ns.data = (u_char *)RSTRING_PTR(mrb_str_plus(mrb, argv, mrb_str_new_lit(mrb, "\n")));
    ns.len = RSTRING_LEN(argv) + sizeof("\n") - 1;
  } else {
    ns.data = (u_char *)RSTRING_PTR(argv);
    ns.len = RSTRING_LEN(argv);
  }
  if (ns.len == 0) {
    return self;
  }
  ngx_http_mrb_fiber_after_redirect(exec);

  if (ctx->rputs_chain == NULL) {
    chain = ngx_pcalloc(r->pool, sizeof(ngx_mrb_rputs_chain_list_t));
    if (chain == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
    }
    chain->out = ngx_alloc_chain_link(r->pool);
    if (chain->out == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
    }
    chain->last = &chain->out;
  } else {
    chain = ctx->rputs_chain;
    last = (*chain->last)->buf;
    (*chain->last)->next = ngx_alloc_chain_link(r->pool);
    if ((*chain->last)->next == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
    }
    chain->last = &(*chain->last)->next;
  }
  b = ngx_calloc_buf(r->pool);
  if (b == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  (*chain->last)->buf = b;
  (*chain->last)->next = NULL;

  str = ngx_pstrdup(r->pool, &ns);
  if (str == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  (*chain->last)->buf->pos = str;
  (*chain->last)->buf->last = str + ns.len;
  (*chain->last)->buf->memory = 1;
  // The buffer before this one can be marked as the last one: a status set
  // after its text marks it (ngx_mrb_send_header), and the filters of nginx
  // end the body there. It is not the last one any more. The text of a body
  // filter is not sent, and leaves the output that is being sent alone.
  if (last != NULL && exec->kind != NGX_HTTP_MRUBY_HANDLER_BODY_FILTER) {
    last->last_buf = 0;
  }
  ctx->rputs_chain = chain;
  ngx_http_set_ctx(r, ctx, ngx_http_mruby_module);

  // A body filter runs on a response that has its body: its text counts only
  // in the output of Nginx.rputs that is being sent
  chain->length += ns.len;
  if (chain->counted) {
    r->headers_out.content_length_n += ns.len;
  } else if (exec->kind != NGX_HTTP_MRUBY_HANDLER_BODY_FILTER) {
    ngx_mrb_rputs_chain_count(r, chain);
  }

  return self;
}

static mrb_value ngx_mrb_rputs(mrb_state *mrb, mrb_value self)
{
  int with_lf = 0;
  return ngx_mrb_rputs_inner(mrb, self, with_lf);
}

static mrb_value ngx_mrb_echo(mrb_state *mrb, mrb_value self)
{
  int with_lf = 1;
  return ngx_mrb_rputs_inner(mrb, self, with_lf);
}

static mrb_value ngx_mrb_errlogger(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_exec_t *exec = ngx_mrb_exec_require(mrb, NGX_MRB_EXEC_ANY, "Nginx.");
  /* outside of a request (init_worker, exit_worker, SSL handshake) log to the cycle's log */
  ngx_log_t *log = (exec->log != NULL) ? exec->log : ngx_cycle->log;

  return ngx_mrb_log_method(mrb, self, log, MODULE_NAME, __func__);
}

static mrb_value ngx_mrb_get_ngx_mruby_name(mrb_state *mrb, mrb_value self)
{
  return mrb_str_new_lit(mrb, MODULE_NAME);
}

static mrb_value ngx_mrb_get_ngx_mruby_version(mrb_state *mrb, mrb_value self)
{
  return mrb_str_new_lit(mrb, MODULE_VERSION);
}

static mrb_value ngx_mrb_get_nginx_version(mrb_state *mrb, mrb_value self)
{
  return mrb_str_new_lit(mrb, NGINX_VERSION);
}

static mrb_value ngx_mrb_server_name(mrb_state *mrb, mrb_value self)
{
  return mrb_str_new_lit(mrb, NGINX_VAR);
}

static mrb_value ngx_http_mruby_get_nginx_configure(mrb_state *mrb, mrb_value self)
{
  return mrb_str_new_lit(mrb, NGX_CONFIGURE);
}

/* Return 1 when the bytes hold a CR, an LF or a NUL, else 0, without raising.
 * The mruby_set code paths run where mrb->jmp can be NULL (see
 * ngx_mrb_set_var_target_is_args), so they test a value with this instead of
 * ngx_mrb_reject_control_chars. */
ngx_uint_t ngx_mrb_has_control_char(const u_char *data, size_t len)
{
  size_t i;

  for (i = 0; i < len; i++) {
    if (data[i] == '\r' || data[i] == '\n' || data[i] == '\0') {
      return 1;
    }
  }
  return 0;
}

/* Raise ArgumentError when the bytes hold a CR, an LF or a NUL. nginx writes a
 * header, and a request line to an upstream, as CRLF-delimited lines, so a
 * value that reaches such a line is rejected before it is stored. msg names
 * the part. */
void ngx_mrb_reject_control_chars(mrb_state *mrb, const u_char *data, size_t len, const char *msg)
{
  if (ngx_mrb_has_control_char(data, len)) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, msg);
  }
}

void ngx_mrb_reject_nul_in_path(mrb_state *mrb, const u_char *data, size_t len)
{
  if (memchr(data, '\0', len) != NULL) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "the URI must not contain NUL");
  }
}

ngx_uint_t ngx_mrb_is_token(const u_char *data, size_t len)
{
  // one bit for each byte: the letters, the digits and !#$%&'*+-.^_`|~
  static const uint32_t tchar[] = {
      0x00000000, /* control characters */
      0x03ff6cfa, /* 0x20 to 0x3f */
      0xc7fffffe, /* 0x40 to 0x5f */
      0x57ffffff, /* 0x60 to 0x7f */
      0x00000000, 0x00000000, 0x00000000, 0x00000000,
  };
  size_t i;

  for (i = 0; i < len; i++) {
    if (!(tchar[data[i] >> 5] & (1U << (data[i] & 0x1f)))) {
      return 0;
    }
  }
  return len > 0;
}

ngx_uint_t ngx_mrb_is_field_value(const u_char *data, size_t len)
{
  size_t i;

  for (i = 0; i < len; i++) {
    if ((data[i] < 0x20 && data[i] != '\t') || data[i] == 0x7f) {
      return 0;
    }
  }
  return 1;
}

/* Return (without raising) an ArgumentError for a request-arguments value that
 * holds a CR, an LF or a NUL. The mruby_set $args paths run where mrb->jmp can
 * be NULL (see ngx_mrb_set_var_target_is_args), so they cannot raise; the
 * caller records this on mrb->exc or passes it to ngx_mrb_raise_error. */
mrb_value ngx_mrb_args_control_char_error(mrb_state *mrb)
{
  return mrb_exc_new_lit(mrb, E_ARGUMENT_ERROR, "the request arguments must not contain CR, LF or NUL");
}

/*
 * $args is the only variable whose set_handler writes r->args, which nginx
 * sends on the request line. The mruby_set code paths run outside Ruby (the
 * no-wait result is stringified after the handler returns, and the assignment
 * after a wait runs in an nginx timer), where mrb->jmp can be NULL, so they do
 * not call ngx_mrb_reject_control_chars; they test the target with this and
 * then log the exception as a value that cannot be converted to a String does.
 */
ngx_uint_t ngx_mrb_set_var_target_is_args(ngx_str_t *target)
{
  return target->len == sizeof("$args") - 1 && target->data[0] == '$' &&
         ngx_strncasecmp(target->data + 1, (u_char *)"args", sizeof("args") - 1) == 0;
}

// like Nginx rewrite keywords
// used like this:
// => http code 3xx location in browser
// => internal redirection in nginx
static mrb_value ngx_mrb_redirect(mrb_state *mrb, mrb_value self)
{
  int argc;
  ngx_int_t rc;
  mrb_value uri, code;
  ngx_str_t ns;
  ngx_table_elt_t *location;

  // an event filter and a body reader run after nginx has sent the response
  // header, where a redirect has no effect
  ngx_mrb_exec_t *exec = ngx_mrb_exec_require(mrb, NGX_MRB_EXEC_HTTP_REQUEST & ~NGX_MRB_EXEC_HTTP_READERS, "Nginx.");
  ngx_http_request_t *r = exec->on;
  // one or two arguments, one variable for each; a third raises ArgumentError
  argc = mrb_get_args(mrb, "o|o", &uri, &code);

  // the status code of a redirect to a URL, read below; an internal redirect
  // has none and ignores the second argument
  rc = NGX_HTTP_MOVED_TEMPORARILY;

  // get redirect uri from args; a uri whose to_s is missing, raises or does
  // not return a String raises the exception of the conversion (TypeError
  // for the last)
  if (!ngx_mrb_var_to_string(mrb, uri, &uri)) {
    mrb_exc_raise(mrb, uri);
  }

  // save location uri to ns
  ns.len = RSTRING_LEN(uri);
  if (ns.len == 0) {
    return mrb_nil_value();
  }
  ns.data = ngx_palloc(r->pool, ns.len);
  if (ns.data == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  ngx_memcpy(ns.data, RSTRING_PTR(uri), ns.len);

  // if uri start with scheme prefix
  // return 3xx for redirect
  // else generate a internal redirection and response to raw request
  // request.path is not changed
  // compare a prefix only when the value is at least as long as it: the copy
  // above holds exactly ns.len bytes, so a shorter value would be compared
  // past its end
  if ((ns.len >= sizeof("http://") - 1 && ngx_strncmp(ns.data, "http://", sizeof("http://") - 1) == 0) ||
      (ns.len >= sizeof("https://") - 1 && ngx_strncmp(ns.data, "https://", sizeof("https://") - 1) == 0) ||
      (ns.len >= sizeof("$scheme") - 1 && ngx_strncmp(ns.data, "$scheme", sizeof("$scheme") - 1) == 0)) {

    /* The value is set as the Location header, a CRLF-delimited line, so a
     * CR, an LF or a NUL in it is rejected before the header is set. */
    ngx_mrb_reject_control_chars(mrb, ns.data, ns.len, "a redirect URL must not contain CR, LF or NUL");

    // a status code that is not an Integer raises TypeError before the
    // response is changed; nil, a String or a Float is not converted
    if (argc == 2) {
      if (!mrb_integer_p(code)) {
        mrb_raisef(mrb, E_TYPE_ERROR, "%Y cannot be converted to Integer", code);
      }
      rc = mrb_integer(code);
    }

    // build redirect location
    location = ngx_list_push(&r->headers_out.headers);
    if (location == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
    }
    location->hash = 1;
    ngx_str_set(&location->key, "Location");
    location->value = ns;
    location->lowcase_key = (u_char *)"location";
#if (nginx_version >= 1023000)
    location->next = NULL;
#endif

    // set location and response code for headers
    r->headers_out.location = location;
    r->headers_out.status = rc;
    r->headers_out.status_line.len = 0;
    ngx_http_mrb_fiber_set_result(exec, rc);
    // output after it keeps its handling: a status set before with
    // Nginx.return does not apply to it
    ngx_http_mrb_fiber_set_status(exec, 0);
    // after a local redirect that waits for the end of the handler, this
    // status is not sent either
    ngx_http_mrb_fiber_after_redirect(exec);
  } else {
    // Only a phase handler can make an internal redirect: it takes effect
    // when the handler ends, after its code, so the target's handlers run
    // outside the fiber of this one, and one handler answers the request (Q2
    // of docs/proposals/core-stabilization.md). An mruby_set handler runs
    // inside the script of the rewrite module, a log handler before
    // access_log and the other log-phase handlers, and a filter while nginx
    // sends the response, so none of them can end with a redirect, and the
    // call raises there (decision 1 of docs/proposals/core-alpha1.md): no
    // handler of a request runs inside the Ruby call of another one.
    ngx_http_mrb_set_refusal_require(mrb, NGX_MRB_EXEC_HTTP_PHASES, "Nginx.redirect with a local URI");
    ngx_mrb_reject_nul_in_path(mrb, ns.data, ns.len);

    switch (ngx_http_mrb_fiber_defer_redirect(exec, &ns)) {
    case NGX_OK:
      break;
    case NGX_ERROR:
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
      break;
    default:
      // Ruby code of a phase handler that runs outside the fiber of the
      // handler (the inspect of its exception) has no end to take the
      // redirect
      mrb_raise(mrb, E_RUNTIME_ERROR,
                "Nginx.redirect with a local URI is not available without a running handler fiber");
    }
  }

  return self;
}

ngx_http_mruby_ctx_t *ngx_mrb_http_get_module_ctx(mrb_state *mrb, ngx_http_request_t *r)
{
  ngx_http_mruby_ctx_t *ctx;
  ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  if (ctx == NULL) {
    if ((ctx = ngx_pcalloc(r->pool, sizeof(*ctx))) == NULL) {
      if (mrb != NULL) {
        mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate context");
      } else {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "failed to allocate memory from r->pool(mrb_state is a nonexistent directive) %s:%d",
                      __FUNCTION__, __LINE__);
        return NULL;
      }
    }
    ctx->body = NULL;
    ngx_http_set_ctx(r, ctx, ngx_http_mruby_module);
  }
  return ctx;
}

mrb_value ngx_mrb_f_global_remove(mrb_state *mrb, mrb_value self)
{
  mrb_sym id;
  mrb_get_args(mrb, "n", &id);
  if (!ngx_mrb_run_vars_remove(mrb, id)) {
    mrb_gv_remove(mrb, id);
  }

  return mrb_f_global_variables(mrb, self);
}

void ngx_mrb_core_class_init(mrb_state *mrb, struct RClass *class)
{
  mrb_define_method(mrb, mrb->kernel_module, "server_name", ngx_mrb_server_name, MRB_ARGS_NONE());

  mrb_define_const(mrb, class, "TRUE", mrb_str_new_lit(mrb, "1"));
  mrb_define_const(mrb, class, "FALSE", mrb_str_new_lit(mrb, "0"));

  mrb_define_const(mrb, class, "OK", mrb_fixnum_value(NGX_OK));
  mrb_define_const(mrb, class, "ERROR", mrb_fixnum_value(NGX_ERROR));
  mrb_define_const(mrb, class, "AGAIN", mrb_fixnum_value(NGX_AGAIN));
  mrb_define_const(mrb, class, "BUSY", mrb_fixnum_value(NGX_BUSY));
  mrb_define_const(mrb, class, "DONE", mrb_fixnum_value(NGX_DONE));
  mrb_define_const(mrb, class, "DECLINED", mrb_fixnum_value(NGX_DECLINED));
  mrb_define_const(mrb, class, "ABORT", mrb_fixnum_value(NGX_ABORT));
  mrb_define_const(mrb, class, "HTTP_CONTINUE", mrb_fixnum_value(NGX_HTTP_CONTINUE));
  mrb_define_const(mrb, class, "HTTP_SWITCHING_PROTOCOLS", mrb_fixnum_value(NGX_HTTP_SWITCHING_PROTOCOLS));
  mrb_define_const(mrb, class, "HTTP_PROCESSING", mrb_fixnum_value(NGX_HTTP_PROCESSING));
  mrb_define_const(mrb, class, "HTTP_OK", mrb_fixnum_value(NGX_HTTP_OK));
  mrb_define_const(mrb, class, "HTTP_CREATED", mrb_fixnum_value(NGX_HTTP_CREATED));
  mrb_define_const(mrb, class, "HTTP_ACCEPTED", mrb_fixnum_value(NGX_HTTP_ACCEPTED));
  mrb_define_const(mrb, class, "HTTP_NO_CONTENT", mrb_fixnum_value(NGX_HTTP_NO_CONTENT));
  mrb_define_const(mrb, class, "HTTP_PARTIAL_CONTENT", mrb_fixnum_value(NGX_HTTP_PARTIAL_CONTENT));
  mrb_define_const(mrb, class, "HTTP_SPECIAL_RESPONSE", mrb_fixnum_value(NGX_HTTP_SPECIAL_RESPONSE));
  mrb_define_const(mrb, class, "HTTP_MOVED_PERMANENTLY", mrb_fixnum_value(NGX_HTTP_MOVED_PERMANENTLY));
  mrb_define_const(mrb, class, "HTTP_MOVED_TEMPORARILY", mrb_fixnum_value(NGX_HTTP_MOVED_TEMPORARILY));
  mrb_define_const(mrb, class, "HTTP_SEE_OTHER", mrb_fixnum_value(NGX_HTTP_SEE_OTHER));
  mrb_define_const(mrb, class, "HTTP_NOT_MODIFIED", mrb_fixnum_value(NGX_HTTP_NOT_MODIFIED));
  mrb_define_const(mrb, class, "HTTP_TEMPORARY_REDIRECT", mrb_fixnum_value(NGX_HTTP_TEMPORARY_REDIRECT));
  mrb_define_const(mrb, class, "HTTP_BAD_REQUEST", mrb_fixnum_value(NGX_HTTP_BAD_REQUEST));
  mrb_define_const(mrb, class, "HTTP_UNAUTHORIZED", mrb_fixnum_value(NGX_HTTP_UNAUTHORIZED));
  mrb_define_const(mrb, class, "HTTP_FORBIDDEN", mrb_fixnum_value(NGX_HTTP_FORBIDDEN));
  mrb_define_const(mrb, class, "HTTP_NOT_FOUND", mrb_fixnum_value(NGX_HTTP_NOT_FOUND));
  mrb_define_const(mrb, class, "HTTP_NOT_ALLOWED", mrb_fixnum_value(NGX_HTTP_NOT_ALLOWED));
  mrb_define_const(mrb, class, "HTTP_REQUEST_TIME_OUT", mrb_fixnum_value(NGX_HTTP_REQUEST_TIME_OUT));
  mrb_define_const(mrb, class, "HTTP_CONFLICT", mrb_fixnum_value(NGX_HTTP_CONFLICT));
  mrb_define_const(mrb, class, "HTTP_LENGTH_REQUIRED", mrb_fixnum_value(NGX_HTTP_LENGTH_REQUIRED));
  mrb_define_const(mrb, class, "HTTP_PRECONDITION_FAILED", mrb_fixnum_value(NGX_HTTP_PRECONDITION_FAILED));
  mrb_define_const(mrb, class, "HTTP_REQUEST_ENTITY_TOO_LARGE", mrb_fixnum_value(NGX_HTTP_REQUEST_ENTITY_TOO_LARGE));
  mrb_define_const(mrb, class, "HTTP_REQUEST_URI_TOO_LARGE", mrb_fixnum_value(NGX_HTTP_REQUEST_URI_TOO_LARGE));
  mrb_define_const(mrb, class, "HTTP_UNSUPPORTED_MEDIA_TYPE", mrb_fixnum_value(NGX_HTTP_UNSUPPORTED_MEDIA_TYPE));
  mrb_define_const(mrb, class, "HTTP_RANGE_NOT_SATISFIABLE", mrb_fixnum_value(NGX_HTTP_RANGE_NOT_SATISFIABLE));
  mrb_define_const(mrb, class, "HTTP_TOO_MANY_REQUESTS", mrb_fixnum_value(NGX_HTTP_TOO_MANY_REQUESTS));
  mrb_define_const(mrb, class, "HTTP_CLOSE", mrb_fixnum_value(NGX_HTTP_CLOSE));
  mrb_define_const(mrb, class, "HTTP_NGINX_CODES", mrb_fixnum_value(NGX_HTTP_NGINX_CODES));
  mrb_define_const(mrb, class, "HTTP_REQUEST_HEADER_TOO_LARGE", mrb_fixnum_value(NGX_HTTP_REQUEST_HEADER_TOO_LARGE));
  mrb_define_const(mrb, class, "HTTPS_CERT_ERROR", mrb_fixnum_value(NGX_HTTPS_CERT_ERROR));
  mrb_define_const(mrb, class, "HTTPS_NO_CERT", mrb_fixnum_value(NGX_HTTPS_NO_CERT));
  mrb_define_const(mrb, class, "HTTP_TO_HTTPS", mrb_fixnum_value(NGX_HTTP_TO_HTTPS));
  mrb_define_const(mrb, class, "HTTP_CLIENT_CLOSED_REQUEST", mrb_fixnum_value(NGX_HTTP_CLIENT_CLOSED_REQUEST));
  mrb_define_const(mrb, class, "HTTP_INTERNAL_SERVER_ERROR", mrb_fixnum_value(NGX_HTTP_INTERNAL_SERVER_ERROR));
  mrb_define_const(mrb, class, "HTTP_NOT_IMPLEMENTED", mrb_fixnum_value(NGX_HTTP_NOT_IMPLEMENTED));
  mrb_define_const(mrb, class, "HTTP_BAD_GATEWAY", mrb_fixnum_value(NGX_HTTP_BAD_GATEWAY));
  mrb_define_const(mrb, class, "HTTP_SERVICE_UNAVAILABLE", mrb_fixnum_value(NGX_HTTP_SERVICE_UNAVAILABLE));
  mrb_define_const(mrb, class, "HTTP_GATEWAY_TIME_OUT", mrb_fixnum_value(NGX_HTTP_GATEWAY_TIME_OUT));
  mrb_define_const(mrb, class, "HTTP_INSUFFICIENT_STORAGE", mrb_fixnum_value(NGX_HTTP_INSUFFICIENT_STORAGE));
  // error log priority
  mrb_define_const(mrb, class, "LOG_STDERR", mrb_fixnum_value(NGX_LOG_STDERR));
  mrb_define_const(mrb, class, "LOG_EMERG", mrb_fixnum_value(NGX_LOG_EMERG));
  mrb_define_const(mrb, class, "LOG_ALERT", mrb_fixnum_value(NGX_LOG_ALERT));
  mrb_define_const(mrb, class, "LOG_CRIT", mrb_fixnum_value(NGX_LOG_CRIT));
  mrb_define_const(mrb, class, "LOG_ERR", mrb_fixnum_value(NGX_LOG_ERR));
  mrb_define_const(mrb, class, "LOG_WARN", mrb_fixnum_value(NGX_LOG_WARN));
  mrb_define_const(mrb, class, "LOG_NOTICE", mrb_fixnum_value(NGX_LOG_NOTICE));
  mrb_define_const(mrb, class, "LOG_INFO", mrb_fixnum_value(NGX_LOG_INFO));
  mrb_define_const(mrb, class, "LOG_DEBUG", mrb_fixnum_value(NGX_LOG_DEBUG));

  mrb_define_class_method(mrb, class, "rputs", ngx_mrb_rputs, MRB_ARGS_ANY());
  mrb_define_class_method(mrb, class, "echo", ngx_mrb_echo, MRB_ARGS_ANY());
  mrb_define_class_method(mrb, class, "send_header", ngx_mrb_send_header, MRB_ARGS_ANY());
  mrb_define_class_method(mrb, class, "return", ngx_mrb_send_header, MRB_ARGS_ANY());
  mrb_define_class_method(mrb, class, "status_code=", ngx_mrb_send_header, MRB_ARGS_REQ(1));

  mrb_define_class_method(mrb, class, "log", ngx_mrb_errlogger, MRB_ARGS_REQ(2));
  mrb_define_class_method(mrb, class, "errlogger", ngx_mrb_errlogger, MRB_ARGS_REQ(2));
  mrb_define_class_method(mrb, class, "module_name", ngx_mrb_get_ngx_mruby_name, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class, "module_version", ngx_mrb_get_ngx_mruby_version, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class, "nginx_version", ngx_mrb_get_nginx_version, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class, "server_version", ngx_mrb_get_nginx_version, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class, "configure", ngx_http_mruby_get_nginx_configure, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class, "redirect", ngx_mrb_redirect, MRB_ARGS_ANY());
  mrb_define_class_method(mrb, class, "remove_global_variable", ngx_mrb_f_global_remove, MRB_ARGS_REQ(1));
}

/*
// The holders of ngx_http_mruby_gc_roots.h, one per mrb_state, in a list
// that has one entry for the state of the http module and one for the state
// of the stream module, and for a while two more when nginx reads a new
// configuration. The entry of a state leaves the list when mrb_close() runs
// the atexit functions, before mruby frees the Array. With at most four
// entries, walking the list costs a few comparisons per fiber, less than a
// field of each mrb_state would cost to reach from the http and the stream
// code.
*/
typedef struct ngx_mrb_gc_roots_s {
  mrb_state *mrb;
  mrb_value ary;
  mrb_int free;
  mrb_value syms; /* the Array of ngx_mrb_gc_roots_syms, or nil */
  struct ngx_mrb_gc_roots_s *next;
} ngx_mrb_gc_roots_t;

static ngx_mrb_gc_roots_t *ngx_mrb_gc_roots_list = NULL;

static ngx_mrb_gc_roots_t *ngx_mrb_gc_roots_find(mrb_state *mrb)
{
  ngx_mrb_gc_roots_t *h;

  for (h = ngx_mrb_gc_roots_list; h != NULL; h = h->next) {
    if (h->mrb == mrb) {
      return h;
    }
  }
  return NULL;
}

static void ngx_mrb_gc_roots_forget(mrb_state *mrb)
{
  ngx_mrb_gc_roots_t **p, *h;

  for (p = &ngx_mrb_gc_roots_list; (h = *p) != NULL; p = &h->next) {
    if (h->mrb == mrb) {
      *p = h->next;
      mrb_free(mrb, h);
      return;
    }
  }
}

static mrb_value ngx_mrb_gc_roots_new(mrb_state *mrb, void *data)
{
  mrb_value ary = mrb_ary_new(mrb);

  /* hidden from ObjectSpace.each_object, as mruby hides its own _gc_root_,
     so that no script can reach the holder */
  mrb_obj_ptr(ary)->c = NULL;
  mrb_gc_register(mrb, ary);
  return ary;
}

ngx_int_t ngx_mrb_gc_roots_init(mrb_state *mrb)
{
  ngx_mrb_gc_roots_t *h;
  mrb_value ary;
  mrb_bool raised;
  int ai;

  if (ngx_mrb_gc_roots_find(mrb) != NULL) {
    return NGX_OK;
  }
  h = mrb_malloc_simple(mrb, sizeof(ngx_mrb_gc_roots_t));
  if (h == NULL) {
    return NGX_ERROR;
  }
  ai = mrb_gc_arena_save(mrb);
  ary = mrb_protect_error(mrb, ngx_mrb_gc_roots_new, NULL, &raised);
  mrb_gc_arena_restore(mrb, ai);
  if (raised) {
    mrb_free(mrb, h);
    return NGX_ERROR;
  }
  h->mrb = mrb;
  h->ary = ary;
  h->free = NGX_MRB_GC_ROOTS_NONE;
  h->syms = mrb_nil_value();
  h->next = ngx_mrb_gc_roots_list;
  ngx_mrb_gc_roots_list = h;
  mrb_state_atexit(mrb, ngx_mrb_gc_roots_forget);

  return NGX_OK;
}

/*
// The Array that keeps the symbols of NGX_HTTP_MRUBY_SYM_LIST of the state
// (ngx_http_mruby_syms_fill), made the first time that the names are
// interned in the state and kept in the holder until mrb_close(). It is
// hidden from ObjectSpace.each_object as the holder is, and the symbol GC of
// mruby, which walks every object, still finds the symbols in it. It is made
// lazily, as the names are interned, so that a configuration whose requests
// never reach those calls keeps its heap. mrb_ary_new_capa() raises
// NoMemoryError when it cannot allocate, as mrb_intern_cstr() does.
*/
static mrb_value ngx_mrb_gc_roots_syms(mrb_state *mrb)
{
  ngx_mrb_gc_roots_t *h = ngx_mrb_gc_roots_find(mrb);
  mrb_value ary;
  int ai;

  if (h == NULL) {
    /* every state gets its holder when it is opened, so this is a bug */
    mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_mruby: no GC root holder for the mrb_state");
  }
  if (mrb_nil_p(h->syms)) {
    ai = mrb_gc_arena_save(mrb);
    ary = mrb_ary_new_capa(mrb, NGX_HTTP_MRUBY_SYM_COUNT);
    mrb_obj_ptr(ary)->c = NULL;
    if (ngx_mrb_gc_roots_add(mrb, ary) == NGX_MRB_GC_ROOTS_NONE) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_mruby: cannot keep the symbols of the module");
    }
    h->syms = ary;
    mrb_gc_arena_restore(mrb, ai);
  }
  return h->syms;
}

mrb_int ngx_mrb_gc_roots_add(mrb_state *mrb, mrb_value obj)
{
  ngx_mrb_gc_roots_t *h;
  mrb_int slot;

  if (mrb_immediate_p(obj)) {
    return NGX_MRB_GC_ROOTS_NONE;
  }
  h = ngx_mrb_gc_roots_find(mrb);
  if (h == NULL) {
    /* every state gets its holder when it is opened, so this is a bug */
    ngx_log_error(NGX_LOG_ALERT, ngx_cycle->log, 0, "ngx_mruby: no GC root holder for the mrb_state");
    return NGX_MRB_GC_ROOTS_NONE;
  }
  /* The holder lives as long as the state, so it is old (black) after the
     first GC. mrb_ary_set() and mrb_ary_push() would then add obj to the gray
     objects (mrb_field_write_barrier), and the next GC would mark the fiber
     and, in a minor GC, promote it and what it references to the old
     generation, also when the fiber has ended before that GC: such objects
     are freed only by a major GC. Painting the holder gray instead
     (mrb_write_barrier), as mrb_ary_modify() does, has the GC scan the
     holder again before the mark ends, which marks only the objects that are
     still in it. */
  mrb_write_barrier(mrb, mrb_basic_ptr(h->ary));
  if (h->free >= 0 && h->free < RARRAY_LEN(h->ary) && mrb_integer_p(RARRAY_PTR(h->ary)[h->free])) {
    slot = h->free;
    h->free = mrb_integer(RARRAY_PTR(h->ary)[slot]);
    mrb_ary_set(mrb, h->ary, slot, obj);
  } else {
    /* no free slot (a free list that does not lead to a free slot would be a
       bug: it is dropped, and the Array grows) */
    h->free = NGX_MRB_GC_ROOTS_NONE;
    slot = RARRAY_LEN(h->ary);
    mrb_ary_push(mrb, h->ary, obj);
  }
#ifdef NGX_MRUBY_DEBUG_STATS
  ngx_mrb_debug_gc_root_track(obj, 1);
#endif

  return slot;
}

mrb_value ngx_mrb_gc_roots_get(mrb_state *mrb, mrb_int slot)
{
  return mrb_ary_entry(ngx_mrb_gc_roots_find(mrb)->ary, slot);
}

void ngx_mrb_gc_roots_remove(mrb_state *mrb, mrb_int slot)
{
  ngx_mrb_gc_roots_t *h;

  if (slot == NGX_MRB_GC_ROOTS_NONE) {
    return;
  }
  h = ngx_mrb_gc_roots_find(mrb);
  if (h == NULL || slot < 0 || slot >= RARRAY_LEN(h->ary)) {
    return;
  }
  /* a free slot holds an Integer: a second release of the same slot would
     put it on the free list twice */
  if (mrb_integer_p(RARRAY_PTR(h->ary)[slot])) {
    return;
  }
#ifdef NGX_MRUBY_DEBUG_STATS
  ngx_mrb_debug_gc_root_track(RARRAY_PTR(h->ary)[slot], -1);
#endif
  mrb_ary_set(mrb, h->ary, slot, mrb_fixnum_value(h->free));
  h->free = slot;
}
