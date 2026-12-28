/*
// ngx_http_mruby_core.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_http_mruby_core.h"

#include "ngx_http_mruby_async.h"
#include "ngx_http_mruby_gc_roots.h"
#include "ngx_http_mruby_module.h"
#include "ngx_http_mruby_request.h"
#include "ngx_http_mruby_var.h"

#include "mruby/array.h"
#include "mruby/error.h"
#include "mruby/string.h"
#include "mruby/variable.h"
#include "mruby/internal.h"
#include "mruby/presym.h"

ngx_http_mruby_syms_t ngx_http_mruby_syms;

// Interns the names of NGX_HTTP_MRUBY_SYM_LIST in mrb, and makes mrb the state
// of the table. mrb_intern_cstr() raises when the symbol table cannot grow:
// the table belongs to no state until every name is in it.
void ngx_http_mruby_syms_fill(mrb_state *mrb)
{
#define NGX_HTTP_MRUBY_SYM_NAME(id, name) name,
  static const char *const names[NGX_HTTP_MRUBY_SYM_COUNT] = {NGX_HTTP_MRUBY_SYM_LIST(NGX_HTTP_MRUBY_SYM_NAME)};
#undef NGX_HTTP_MRUBY_SYM_NAME
  ngx_uint_t i;

  ngx_http_mruby_syms.mrb = NULL;
  for (i = 0; i < NGX_HTTP_MRUBY_SYM_COUNT; i++) {
    ngx_http_mruby_syms.sym[i] = mrb_intern_cstr(mrb, names[i]);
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

static mrb_value ngx_http_mruby_syms_array(mrb_state *mrb, void *data)
{
  mrb_value ary = mrb_ary_new_capa(mrb, NGX_HTTP_MRUBY_SYM_COUNT);
  ngx_uint_t i;

  mrb_obj_ptr(ary)->c = NULL; /* no script can reach it, as the GC root holder */
  ngx_http_mruby_syms_fill(mrb);
  for (i = 0; i < NGX_HTTP_MRUBY_SYM_COUNT; i++) {
    mrb_ary_push(mrb, ary, mrb_symbol_value(ngx_http_mruby_syms.sym[i]));
  }
  return ary;
}

ngx_int_t ngx_http_mruby_syms_init(mrb_state *mrb)
{
  mrb_value ary;
  mrb_bool raised;
  int ai = mrb_gc_arena_save(mrb);

  mrb_state_atexit(mrb, ngx_http_mruby_syms_forget);
  ary = mrb_protect_error(mrb, ngx_http_mruby_syms_array, NULL, &raised);
  if (!raised) {
    ngx_mrb_gc_roots_add(mrb, ary);
  }
  mrb_gc_arena_restore(mrb, ai);
  return raised ? NGX_ERROR : NGX_OK;
}

/* The longest text that names the class of an exception in place of its
   inspect. */
#define NGX_MRB_LOG_TEXT_MAX 512

/* A call that the logging of an exception makes on an object of the script. */
typedef struct {
  mrb_value obj;
  const char *method; /* the method to call, or NULL for the name of the class of obj */
} ngx_mrb_log_call_t;

static mrb_value ngx_mrb_log_call_body(mrb_state *mrb, void *data)
{
  ngx_mrb_log_call_t *call = data;

  if (call->method == NULL) {
    return mrb_str_new_cstr(mrb, mrb_obj_classname(mrb, call->obj));
  }
  return mrb_funcall(mrb, call->obj, call->method, 0);
}

/*
 * Calls obj.method (with method NULL, takes the name of the class of obj),
 * stores what it returned, or the exception that it raised, in *result, and
 * returns whether it returned. A script can redefine #inspect and #backtrace
 * so that they raise. mrb_funcall catches that exception itself only when no
 * other mruby call is on the C stack (mrb->jmp is NULL). Inside another one,
 * the exception would go to that call's mrb->jmp past the nginx functions
 * between the two, and nginx would not finish the request.
 * mrb_protect_error stops the exception here on both paths. mrb->exc, which
 * the caller may still hold (the exception that is being logged), is cleared
 * during the call and put back afterwards, so that the exception of the call
 * is not left in it.
 */
static mrb_bool ngx_mrb_log_call(mrb_state *mrb, mrb_value obj, const char *method, mrb_value *result)
{
  struct RObject *exc = mrb->exc;
  ngx_mrb_log_call_t call;
  mrb_bool raised;

  call.obj = obj;
  call.method = method;
  mrb->exc = NULL;
  *result = mrb_protect_error(mrb, ngx_mrb_log_call_body, &call, &raised);
  ngx_mrb_match_state_drop(mrb);
  mrb->exc = exc;
  return !raised;
}

/* The name of the class of obj in *name, or "?" when taking it raised. */
static void ngx_mrb_log_class_name(mrb_state *mrb, mrb_value obj, ngx_str_t *name)
{
  mrb_value s;

  ngx_str_set(name, "?");
  if (ngx_mrb_log_call(mrb, obj, NULL, &s)) {
    name->data = (u_char *)RSTRING_PTR(s);
    name->len = RSTRING_LEN(s);
  }
}

/*
 * The text of exc for its line of error.log, in *text: exc.inspect when it
 * returns a String. When it raises or returns another value, the text is
 * "#<Class> (inspect raised Class)" or "#<Class> (inspect did not return a
 * String)", as on 3.x, written into buf. The Strings stay in the GC arena,
 * which every caller restores after the line is written.
 */
static void ngx_mrb_exception_text(mrb_state *mrb, mrb_value exc, u_char *buf, size_t size, ngx_str_t *text)
{
  mrb_value s;
  mrb_bool returned;
  ngx_str_t exc_class, raised_class;

  // The exception may be held only by mrb->exc, which ngx_mrb_log_call
  // clears during its calls: the GC arena keeps it.
  mrb_gc_protect(mrb, exc);
  returned = ngx_mrb_log_call(mrb, exc, "inspect", &s);
  if (returned && mrb_type(s) == MRB_TT_STRING) {
    text->data = (u_char *)RSTRING_PTR(s);
    text->len = RSTRING_LEN(s);
    return;
  }
  ngx_mrb_log_class_name(mrb, exc, &exc_class);
  if (returned) {
    text->len = ngx_snprintf(buf, size, "#<%V> (inspect did not return a String)", &exc_class) - buf;
  } else {
    ngx_mrb_log_class_name(mrb, s, &raised_class);
    text->len = ngx_snprintf(buf, size, "#<%V> (inspect raised %V)", &exc_class, &raised_class) - buf;
  }
  text->data = buf;
}

#if (NGX_DEBUG)
static void ngx_mrb_log_backtrace(mrb_state *mrb, mrb_value obj, ngx_log_t *log)
{
  if (mrb_type(obj) == MRB_TT_EXCEPTION) {
    mrb_value bt;
    // a #backtrace that raises is logged as one that does not return an Array
    if (!ngx_mrb_log_call(mrb, obj, "backtrace", &bt) || mrb_type(bt) != MRB_TT_ARRAY) {
      ngx_log_error(NGX_LOG_DEBUG, log, 0, "backtrace must be Array. mrb_type=%d", mrb_type(bt));
      return;
    }
    const mrb_value *p = RARRAY_PTR(bt);
    const mrb_value *e = p + RARRAY_LEN(bt);
    while (p < e) {
      // a script may redefine #backtrace, so its result can hold any object:
      // an element that is not a String is skipped
      if (mrb_type(*p) == MRB_TT_STRING) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "%*s", RSTRING_LEN(*p), RSTRING_PTR(*p));
      }
      p++;
    }
  }
}
#endif

void ngx_mrb_raise_error(mrb_state *mrb, mrb_value exc, ngx_http_request_t *r)
{
  u_char buf[NGX_MRB_LOG_TEXT_MAX];
  ngx_str_t s;

  ngx_mrb_exception_text(mrb, exc, buf, sizeof(buf), &s);
  ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "mrb_run failed: return 500 HTTP status code to client: error: %*s",
                s.len, s.data);
#if (NGX_DEBUG)
  ngx_mrb_log_backtrace(mrb, exc, r->connection->log);
#endif
}

ngx_flag_t ngx_mrb_is_search_limit_error(mrb_state *mrb, mrb_value exc)
{
  return mrb_test(mrb_iv_get(mrb, exc, mrb_intern_lit(mrb, "search_limit")));
}

void ngx_mrb_raise_connection_error(mrb_state *mrb, mrb_value exc, ngx_connection_t *c)
{
  u_char buf[NGX_MRB_LOG_TEXT_MAX];
  ngx_str_t s;

  ngx_mrb_exception_text(mrb, exc, buf, sizeof(buf), &s);
  ngx_log_error(NGX_LOG_ERR, c->log, 0,
                MODULE_NAME " : mrb_run failed: return 500 HTTP status code to client: error: %*s", s.len, s.data);
#if (NGX_DEBUG)
  ngx_mrb_log_backtrace(mrb, exc, c->log);
#endif
}

void ngx_mrb_raise_cycle_error(mrb_state *mrb, mrb_value exc, ngx_cycle_t *cycle)
{
  u_char buf[NGX_MRB_LOG_TEXT_MAX];
  ngx_str_t s;

  ngx_mrb_exception_text(mrb, exc, buf, sizeof(buf), &s);
  ngx_log_error(NGX_LOG_ERR, cycle->log, 0, "mrb_run failed. error: %*s", s.len, s.data);
#if (NGX_DEBUG)
  ngx_mrb_log_backtrace(mrb, exc, cycle->log);
#endif
}

void ngx_mrb_raise_conf_error(mrb_state *mrb, mrb_value exc, ngx_conf_t *cf)
{
  u_char buf[NGX_MRB_LOG_TEXT_MAX];
  ngx_str_t s;

  ngx_mrb_exception_text(mrb, exc, buf, sizeof(buf), &s);
  ngx_conf_log_error(NGX_LOG_ERR, cf, 0, "mrb_run failed. error: %*s", s.len, s.data);
#if (NGX_DEBUG)
  ngx_mrb_log_backtrace(mrb, exc, cf->log);
#endif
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
 * open until keepalive_timeout. Without output, ngx_mrb_send_header already
 * turns a 200 into a 500; this covers a handler that sets no status (it
 * writes nothing, or only an empty String or nil with Nginx.rputs) or another
 * such status. After output, a 200 is sent with the output, and so is
 * another such status.
 *
 * Only the main request: a subrequest, with or without output, does not leave the
 * client without a response, because its parent answers. Nothing changes
 * either when the header was already sent, or when the module context is no
 * longer the one the handler ran with.
 */
static ngx_flag_t ngx_mrb_content_ends_without_response(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx,
                                                        ngx_http_mruby_handler_kind_t kind)
{
  ngx_uint_t status = r->headers_out.status;

  if (kind != NGX_HTTP_MRUBY_HANDLER_CONTENT || r != r->main || r->header_sent ||
      ngx_http_get_module_ctx(r, ngx_http_mruby_module) != ctx) {
    return 0;
  }

  // Nginx.return with a negative value such as Nginx::DECLINED stores a status
  // that wraps around above this range, and ngx_mrb_finalize_rputs returns it
  // as that value
  return status < NGX_HTTP_SPECIAL_RESPONSE && status != NGX_HTTP_CREATED && status != NGX_HTTP_NO_CONTENT;
}

// Answers 500 for a content handler that ended without output, as
// ngx_mrb_send_header does for a 200 without output, and logs why
static ngx_int_t ngx_mrb_answer_missing_body(ngx_http_request_t *r)
{
  if (r->headers_out.status == 0) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                  "%s ERROR %s: status code is not set, and response body is empty."
                  " return NGX_HTTP_INTERNAL_SERVER_ERROR",
                  MODULE_NAME, __func__);
  } else {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                  "%s ERROR %s: status code is %ui, but response body is empty."
                  " return NGX_HTTP_INTERNAL_SERVER_ERROR",
                  MODULE_NAME, __func__, r->headers_out.status);
  }

  r->headers_out.status = NGX_HTTP_INTERNAL_SERVER_ERROR;

  return NGX_HTTP_INTERNAL_SERVER_ERROR;
}

/*
 * Makes the output of Nginx.rputs in chain the body that Content-Length
 * describes. A handler that ends without sending its output takes the length
 * back with ngx_mrb_rputs_chain_uncount, because something else makes the
 * response: an error page, a module of nginx or the target of a redirect. The
 * chain stays in the module context for the next mruby handler of the
 * request, which sends it with its own output and counts it again.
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
 * Ends the output of a handler whose response a header filter replaced while
 * nginx sent the header, as the filter that reads If-Match does with a 412
 * (ngx_http_filter_finalize_request, which marks the request and clears the
 * module contexts). uri_changes is that of the request before the header.
 *
 * nginx's own handlers return the error of ngx_http_send_header there, and
 * nginx closes the connection at once. That loses what nginx has not written
 * yet: the client takes the response slowly, or the handler runs inside the
 * end of a subrequest and the response waits in r->postponed. So the request
 * ends as after the response of the handler, and the connection closes when
 * all of it is written. The mark would make ngx_http_finalize_request close it
 * at once as well, TLS without a close_notify alert and the stream of HTTP/3
 * with a reset. The realip module looks for the address of the client in the
 * request once the contexts are cleared: r->internal tells it to, as after an
 * internal redirect.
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
 * Called for a request that nginx leaves as it is, for Nginx::DONE. A subrequest can
 * still run, for which the handler does not wait, and nginx wakes the request at its
 * end: the phases, and the handler, would run again. When the handler has slept after
 * it made the subrequest, ngx_http_writer would end the request of the client without a
 * response. A subrequest, and the location of a post_action, end in that way.
 */
void ngx_mrb_keep_unanswered(ngx_http_request_t *r)
{
  if (r->write_event_handler == ngx_http_core_run_phases || (r == r->main && !r->header_sent)) {
    r->write_event_handler = ngx_http_request_empty_handler;
  }
}

/*
 * Called with the result rc of a handler of the kind that has sent no response:
 * closes the connection of the client when nginx ends the request with it.
 *
 * nginx sends nothing for NGX_OK, the other values of nginx and the statuses
 * below 300 without a response of their own, and keeps a connection open that the
 * client asked to keep alive. The client would wait there for a response that
 * does not come. So nginx handles no other request on this connection, and closes
 * it in its own way (lingering_close).
 *
 * nginx goes on with the request after NGX_OK of a post_read or access handler,
 * and leaves it as it is for NGX_DONE, and for NGX_AGAIN there. In the content
 * phase, and with ngx_http_finalize_request, every result ends the request:
 * NGX_HTTP_MRUBY_HANDLER_CONTENT stands for both.
 */
void ngx_mrb_close_unanswered(ngx_http_request_t *r, ngx_http_mruby_handler_kind_t kind, ngx_int_t rc)
{
  ngx_http_mruby_ctx_t *ctx;

  switch (kind) {
  case NGX_HTTP_MRUBY_HANDLER_CONTENT:
    break;
  case NGX_HTTP_MRUBY_HANDLER_SERVER_REWRITE:
  case NGX_HTTP_MRUBY_HANDLER_REWRITE:
    if (rc == NGX_DONE) {
      ngx_mrb_keep_unanswered(r);
      return;
    }
    break;
  case NGX_HTTP_MRUBY_HANDLER_POST_READ:
  case NGX_HTTP_MRUBY_HANDLER_ACCESS:
    if (rc == NGX_AGAIN || rc == NGX_DONE) {
      ngx_mrb_keep_unanswered(r);
      return;
    }
    if (rc == NGX_OK) {
      return;
    }
    break;
  default:
    return;
  }

  // nginx answers these statuses (ngx_http_finalize_request). For 408 and 499 it
  // closes the connection, but not after a post_action.
  if (rc == NGX_DECLINED || rc == NGX_HTTP_CREATED || rc == NGX_HTTP_NO_CONTENT ||
      (rc >= NGX_HTTP_SPECIAL_RESPONSE && rc != NGX_HTTP_REQUEST_TIME_OUT && rc != NGX_HTTP_CLIENT_CLOSED_REQUEST)) {
    return;
  }
  // r->buffered: the target of the Nginx.redirect of an output filter answers
  // (ngx_mrb_filter_redirect_start)
  if (r != r->main || r->header_sent || r->buffered || !r->keepalive) {
    return;
  }

  r->keepalive = 0;
  // an mruby_set handler can still answer the request (ngx_mrb_async_end_request)
  ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  if (ctx != NULL) {
    ctx->closes_unanswered = 1;
  }
}

// TODO: Support rputs by multi directive
ngx_int_t ngx_mrb_finalize_rputs(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_http_mruby_handler_kind_t kind)
{
  ngx_int_t rc = NGX_OK;
  ngx_uint_t uri_changes;
  ngx_flag_t replaced;
  ngx_mrb_rputs_chain_list_t *chain;
  ngx_http_mruby_ctx_t *next = NULL;

  chain = ctx->rputs_chain;

  if (chain == NULL) {
    if (ngx_mrb_content_ends_without_response(r, ctx, kind)) {
      return ngx_mrb_answer_missing_body(r);
    }
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                  "%s INFO %s:%d: mrb_run info: rputs_chain is null and return NGX_OK", MODULE_NAME, __func__,
                  __LINE__);
    if (r->headers_out.status >= 100) {
      rc = r->headers_out.status;
    } else {
      rc = NGX_OK;
    }
    ngx_mrb_close_unanswered(r, kind, rc);
  } else if (r->headers_out.status == NGX_HTTP_OK || !(*chain->last)->buf->last_buf ||
             ngx_mrb_content_ends_without_response(r, ctx, kind)) {
    // A status set after the output marks the last buffer. nginx answers 201,
    // 204 and the statuses from 300 up by itself (the else branch below), but
    // would end the request without a response for another status below 300:
    // the output goes out with that status, as nginx's own "return 202 text"
    // sends it. 0 is no status, and the output gets 200, as when the status
    // was set before the output. The text of a body filter is not in the
    // response that the filter runs on, which keeps its status.
    if (kind != NGX_HTTP_MRUBY_HANDLER_BODY_FILTER && (!(*chain->last)->buf->last_buf || r->headers_out.status == 0)) {
      r->headers_out.status = NGX_HTTP_OK;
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
    // Discard a request body that no handler read before the response
    // starts, as nginx's own handlers do (ngx_http_send_response, the
    // special responses): nginx then reads the next request of a kept
    // connection after the body, not from it. A body that a handler read is
    // left alone (r->request_body is set), and so is the request after the
    // header went out. If the body cannot be discarded, the connection is
    // closed after the response, as in ngx_http_special_response_handler.
    if (!r->header_sent && ngx_http_discard_request_body(r) != NGX_OK) {
      r->keepalive = 0;
    }
    // A body filter gets here with the text of a handler before it, or with
    // its own, and sends the body that it read (ngx_mrb_finalize_body_filter).
    if (kind != NGX_HTTP_MRUBY_HANDLER_BODY_FILTER) {
      ngx_mrb_rputs_chain_count(r, chain);
    }
    uri_changes = r->uri_changes;
    rc = ngx_http_send_header(r);

    // A header filter can refuse the response while it sends the header,
    // before the header goes out, by returning an error from
    // ngx_http_send_header. Drop this handler's output and give the result to
    // the phase: nginx then sends its own response for the status, which
    // error_page can replace, or closes the connection for an error, so the
    // output does not reach the client without a header. Content-Length loses
    // the length of the dropped output, and the chain is not left for a later
    // handler of the request to send.
    if ((rc == NGX_ERROR || rc > NGX_OK) && !r->header_sent) {
      ngx_mrb_rputs_chain_uncount(r, chain);
      ctx->rputs_chain = NULL;
      ngx_mrb_close_unanswered(r, kind, rc);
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
      ngx_http_output_filter(r, chain->out);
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
    // response would wait until send_timeout. The same holds for a
    // subrequest that was not the active request (an SSI include after
    // another one): nginx keeps its output in r->postponed and sends it
    // when the subrequest becomes active, through the same calls with no
    // new data. A response that went out in one write leaves no context,
    // as before.
    if (ctx->phase == NGX_HTTP_MRUBY_FILTER_PASS && (r->buffered || r->connection->buffered || r->postponed)) {
      next = ngx_pcalloc(r->pool, sizeof(ngx_http_mruby_ctx_t));
      if (next == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "failed to allocate memory from r->pool %s:%d", __FUNCTION__,
                      __LINE__);
        ngx_mrb_match_state_move(&ctx->match_state, NULL, r, r->uri_changes);
        ngx_http_set_ctx(r, NULL, ngx_http_mruby_module);
        return NGX_ERROR;
      }
      next->phase = NGX_HTTP_MRUBY_FILTER_PASS;
    }

    // The request goes on to its log handler, and to the filters when the
    // response needs more writes: the new context, or the next one that a
    // handler gets, has $~, Regexp.last_match and $? that the handlers left.
    ngx_mrb_match_state_move(&ctx->match_state, next != NULL ? &next->match_state : NULL, r, r->uri_changes);
    ngx_http_set_ctx(r, next, ngx_http_mruby_module);

    rc = replaced ? ngx_mrb_end_replaced_response(r, uri_changes) : NGX_OK;
    // The response is out, and the request ends here, or waits for the redirect
    // of an output filter. The checkers of the post_read and access phases read
    // NGX_OK as "go on", so the later phases would run for a request that is
    // answered, proxy_pass included; they finalize the request with
    // NGX_HTTP_OK, as the other checkers do with NGX_OK, and nginx writes the
    // rest of the response.
    if (rc == NGX_OK && (kind == NGX_HTTP_MRUBY_HANDLER_POST_READ || kind == NGX_HTTP_MRUBY_HANDLER_ACCESS)) {
      rc = NGX_HTTP_OK;
    }
  } else {
    // the output does not go out with this status
    ngx_mrb_rputs_chain_uncount(r, chain);
    rc = r->headers_out.status;
    ngx_mrb_close_unanswered(r, kind, rc);
  }

  return rc;
}

static ngx_int_t ngx_mrb_filter_answer_status(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_int_t status);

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
  // An empty final buffer must be special, not memory: nginx's writer
  // rejects a zero size memory buffer instead of sending the response.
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
  // the image filter does for an image larger than image_filter_buffer.
  if (rc >= NGX_HTTP_SPECIAL_RESPONSE && !r->header_sent && !ctx->answered) {
    r->header_only = header_only;
    return ngx_mrb_filter_answer_status(r, ctx, rc);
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

/*
 * Makes the internal redirect of Nginx.redirect after the handler that called
 * it has ended, so that the handlers of the other location run as they do in
 * a request to it: they can wait, nginx takes the result of each of them, and
 * the location answers the request. Of the handler that ended, its output
 * and its status are not sent. The status goes back to "none", because an
 * access handler of the other location that sets no status would give it to
 * nginx as its own.
 *
 * ngx_http_internal_redirect takes a reference to the request, which the other
 * location drops when it has answered. The caller drops the one that the
 * handler has, with ngx_http_finalize_request(r, NGX_DONE), or, in a content
 * handler, lets the checker of the content phase do so with NGX_DONE.
 */
void ngx_mrb_internal_redirect(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_http_mruby_redirect_t *redirect)
{
  if (ctx->rputs_chain != NULL) {
    ngx_mrb_rputs_chain_uncount(r, ctx->rputs_chain);
    ctx->rputs_chain = NULL;
  }
  r->headers_out.status = 0;

  ngx_http_internal_redirect(r, &redirect->uri, &redirect->args);
}

static mrb_value ngx_mrb_send_header(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_rputs_chain_list_t *chain = NULL;
  ngx_http_mruby_ctx_t *ctx;
  ngx_flag_t filter;

  ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);
  mrb_int status = NGX_HTTP_OK;
  mrb_get_args(mrb, "i", &status);
  r->headers_out.status = status;
  // An output filter can run on the response of an upstream, whose status
  // line nginx would send whatever the status is
  if (status >= NGX_HTTP_OK) {
    r->headers_out.status_line.len = 0;
  }

  ctx = ngx_mrb_http_get_module_ctx(mrb, r);
  filter = ctx->handler_kind == NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER ||
           ctx->handler_kind == NGX_HTTP_MRUBY_HANDLER_BODY_FILTER;

  // ngx_mrb_finalize_rputs reads the mark when the handler ends. It does not
  // run for a header filter, whose request may be sending this chain: there,
  // the mark would end the response of the main request at the output of a
  // subrequest.
  chain = ctx->rputs_chain;
  if (chain && ctx->handler_kind != NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER) {
    (*chain->last)->buf->last_buf = 1;
  }

  // a filter runs on a response that has a body of its own
  if (r->headers_out.status == NGX_HTTP_OK && !filter) {
    if (chain == NULL) {
      r->headers_out.status = NGX_HTTP_INTERNAL_SERVER_ERROR;
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                    "%s ERROR %s: status code is 200, but response body is empty."
                    " return NGX_HTTP_INTERNAL_SERVER_ERROR",
                    MODULE_NAME, __func__);
    }
  }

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

  ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);
  ctx = ngx_mrb_http_get_module_ctx(mrb, r);

  // A rewrite or access handler resumed by a subrequest keeps the request's
  // phase at this handler when Nginx::Async.sleep suspended it earlier
  // (async_sleep_pending with async_subrequest_resuming). Writing the response
  // from here would make nginx run the handler again when the subrequest ends,
  // and again, without end, because ngx_mrb_finalize_rputs clears the module
  // context and the subrequest wakes the phase. Refuse to write it; a handler
  // can rescue this and let a later phase answer (Nginx.return Nginx::DECLINED),
  // which the 2.x line supports. The 3.0 line writes the response here as well.
  if (ctx->async_sleep_pending && ctx->async_subrequest_resuming) {
    mrb_raise(mrb, E_RUNTIME_ERROR,
              "a response cannot be written after Nginx::Async::HTTP.sub_request that follows Nginx::Async.sleep");
  }

  mrb_get_args(mrb, "o", &argv);

  // an argument whose to_s is missing, raises or does not return a String
  // raises the exception of the conversion (TypeError for the last)
  if (!ngx_mrb_var_to_string(mrb, argv, &argv)) {
    mrb_exc_raise(mrb, argv);
  }

  // A log handler can still convert its argument and run the rest of its
  // script, but it cannot add to the body or length of the response.
  if (ctx->handler_kind == NGX_HTTP_MRUBY_HANDLER_LOG) {
    return self;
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
  // end the body there. It is not the last one any more. When a header filter
  // adds to the output that is being sent, the new buffer gets the mark. The
  // text of a body filter is not sent.
  if (last != NULL && ctx->handler_kind != NGX_HTTP_MRUBY_HANDLER_BODY_FILTER) {
    if (ctx->handler_kind == NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER) {
      b->last_buf = last->last_buf;
      b->last_in_chain = last->last_in_chain;
    }
    last->last_buf = 0;
    last->last_in_chain = 0;
  }
  ctx->rputs_chain = chain;
  ngx_http_set_ctx(r, ctx, ngx_http_mruby_module);

  // A filter runs on a response that has its body: its text counts only in
  // the output of Nginx.rputs that is being sent
  chain->length += ns.len;
  if (chain->counted) {
    r->headers_out.content_length_n += ns.len;
  } else if (ctx->handler_kind != NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER &&
             ctx->handler_kind != NGX_HTTP_MRUBY_HANDLER_BODY_FILTER) {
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
  mrb_value msg;
  mrb_int log_level;
  ngx_http_request_t *r = ngx_mrb_get_request();
  /* outside of a request (init_worker, exit_worker, SSL handshake) log to the cycle's log */
  ngx_log_t *log = (r != NULL) ? r->connection->log : ngx_cycle->log;

  mrb_get_args(mrb, "io", &log_level, &msg);
  if (log_level < 0) {
    ngx_log_error(NGX_LOG_ERR, log, 0, "%s ERROR %s: log level is not positive number", MODULE_NAME, __func__);
    return self;
  }
  msg = mrb_obj_as_string(mrb, msg);
  ngx_log_error((ngx_uint_t)log_level, log, 0, "%*s", RSTRING_LEN(msg), RSTRING_PTR(msg));

  return self;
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

static void ngx_mrb_filter_redirect_cleanup(void *data)
{
  ngx_mrb_filter_redirect_t *redirect = data;

  if (redirect->event.posted) {
    ngx_delete_posted_event(&redirect->event);
  }
}

/*
 * The redirect that the request r waits for. The module context has it only as
 * long as the handler that made the response goes on: ngx_mrb_finalize_rputs and
 * an error_page clear the context.
 */
static ngx_mrb_filter_redirect_t *ngx_mrb_filter_redirect_pending(ngx_http_request_t *r)
{
  ngx_mrb_filter_redirect_t *redirect;
  ngx_pool_cleanup_t *cln;

  for (cln = r->pool->cleanup; cln != NULL; cln = cln->next) {
    if (cln->handler == ngx_mrb_filter_redirect_cleanup) {
      redirect = cln->data;
      if (redirect->r == r && redirect->pending) {
        return redirect;
      }
    }
  }

  return NULL;
}

// Makes the redirect, or the response for the status of
// ngx_mrb_filter_answer_status, once nginx has ended the response that the
// filter ran on.
static void ngx_mrb_filter_redirect_event(ngx_event_t *ev)
{
  ngx_mrb_filter_redirect_t *redirect = ev->data;
  ngx_http_request_t *r = redirect->r;
  ngx_connection_t *c = r->connection;
  ngx_http_log_ctx_t *log_ctx = c->log->data;
  ngx_http_mruby_ctx_t *ctx, *next;

  // An upstream can go on after the body of its response: a FastCGI server
  // ends the request with a record of its own. nginx then ends the body once
  // more, and ngx_mrb_filter_redirect_drop_body posts this event again.
  if (r->upstream != NULL && r->upstream->cleanup != NULL) {
    return;
  }

  log_ctx->current_request = r;

  // ngx_http_finalize_request has kept the request for r->buffered, with the
  // handlers and the timer of a response that is being written
  redirect->pending = 0;
  r->buffered &= ~NGX_HTTP_MRUBY_REDIRECT_BUFFERED;
  r->header_only = redirect->header_only;
  r->post_subrequest = redirect->post_subrequest;
  if (!r->discard_body) {
    r->read_event_handler = ngx_http_block_reading;
  }
  if (c->write->timer_set && !c->write->delayed) {
    ngx_del_timer(c->write);
  }

  // The fields that describe the body of the response that is not sent, as
  // in ngx_http_special_response_handler. The status line of an upstream
  // stays, unless it is the one of a part of a body or of none.
  ngx_http_clear_content_length(r);
  ngx_http_clear_accept_ranges(r);
  ngx_http_clear_last_modified(r);
  ngx_http_clear_etag(r);
  if (r->headers_out.content_encoding != NULL) {
    r->headers_out.content_encoding->hash = 0;
    r->headers_out.content_encoding = NULL;
  }
  if (r->headers_out.content_range != NULL) {
    r->headers_out.content_range->hash = 0;
    r->headers_out.content_range = NULL;
  }
  // the mark of the slice module, whose parts do not go on
  r->subrequest_ranges = 0;
  // "none", as in ngx_mrb_internal_redirect
  r->headers_out.status = 0;
  r->headers_out.status_line = redirect->status_line;
  if (redirect->status == NGX_HTTP_NO_CONTENT || redirect->status == NGX_HTTP_PARTIAL_CONTENT ||
      redirect->status == NGX_HTTP_NOT_MODIFIED) {
    r->headers_out.status_line.len = 0;
  }

  if (redirect->answer != 0) {
    r->headers_out.status_line.len = 0;
    // The output filters of the location run on the response of nginx as on any
    // other one, with a new context.
    ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
    next = ngx_pcalloc(r->pool, sizeof(ngx_http_mruby_ctx_t));
    if (next != NULL) {
      next->answered = 1;
      if (ctx != NULL) {
        ngx_mrb_match_state_move(&ctx->match_state, &next->match_state, r, r->uri_changes);
      }
    }
    ngx_http_set_ctx(r, next, ngx_http_mruby_module);
    ngx_http_finalize_request(r, next != NULL ? redirect->answer : NGX_ERROR);
    ngx_http_run_posted_requests(c);
    return;
  }

  ngx_http_set_ctx(r, NULL, ngx_http_mruby_module);
  ngx_http_internal_redirect(r, &redirect->uri, &redirect->args);
  // the reference that the handler of the first response had
  ngx_http_finalize_request(r, NGX_DONE);
  ngx_http_run_posted_requests(c);
}

/*
 * The result with which a header or body filter ends the response in its place in
 * the filters of nginx, for ngx_mrb_filter_redirect_start and
 * ngx_mrb_filter_redirect_drop_header.
 */
static ngx_int_t ngx_mrb_filter_redirect_end_response(ngx_http_request_t *r, ngx_mrb_filter_redirect_t *redirect,
                                                      ngx_http_mruby_handler_kind_t kind)
{
  ngx_http_upstream_t *u = r->upstream;
  ngx_int_t rc = NGX_OK;

  if (r->filter_finalize) {
    r->filter_finalize = 0;
    rc = NGX_AGAIN;
  }

  if (kind == NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER || (rc == NGX_AGAIN && u != NULL && !u->header_sent)) {
    r->header_only = 1;

    // nginx would read the rest of a response that it caches or stores
    if (u != NULL && u->cleanup != NULL) {
      u->cacheable = 0;
      u->store = 0;

      // nginx would connect the client with the upstream after the 101, or the
      // 200 to CONNECT. The target gives its own status in place of it, and the
      // connection closes after its response, as in
      // ngx_http_mruby_refuse_tunnel.
      if (u->upgrade) {
        u->upgrade = 0;
        r->keepalive = 0;
        redirect->status_line.len = 0;
      }
    }
  }

  return rc;
}

/*
 * Ends the response that an output filter runs on, whose code called
 * Nginx.redirect with a path: nothing of it goes to the client, and the
 * response of the target takes its place.
 *
 * The filter runs inside the handler that makes the response, or inside
 * nginx's upstream module, which go on after the filter returns: a redirect
 * inside the filter would leave them with a request that another location
 * answers, whose upstream can be another one, and their body would follow
 * the response of the target. So the filter returns NGX_OK, and r->buffered
 * keeps the request when it is finalized. A header filter returns it as for a
 * response without a body (r->header_only, as for HEAD), which every handler
 * of nginx ends there; after a body filter,
 * ngx_mrb_filter_redirect_drop_body takes the rest. The posted event runs
 * after the event of nginx that this call is part of.
 *
 * When a filter of nginx made the response in place of another one, such as
 * the 412 for If-Match, ngx_http_filter_finalize_request turns the NGX_OK of
 * the filters into an error, which ends the request at once. It gives NGX_AGAIN
 * on, with which nginx keeps the request as for a response that is not written
 * yet. r->filter_finalize would close the connection after the target.
 *
 * That answer has a body, for which the body filter runs inside
 * ngx_http_send_header. Nobody sends the body that the upstream module would
 * read on for the cache, so the body filter ends the response there as a header
 * filter does.
 */
ngx_int_t ngx_mrb_filter_redirect_start(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx,
                                        ngx_http_mruby_handler_kind_t kind)
{
  ngx_mrb_filter_redirect_t *redirect = ctx->filter_redirect;
  ngx_int_t rc;

  // nginx sets header_only for some subrequests before they run
  // (auth_request)
  redirect->header_only = r->header_only;
  redirect->pending = 1;

  rc = ngx_mrb_filter_redirect_end_response(r, redirect, kind);

  r->buffered |= NGX_HTTP_MRUBY_REDIRECT_BUFFERED;

  // ngx_http_finalize_request calls it before it looks at r->buffered: what
  // waits for this subrequest waits for the target
  redirect->post_subrequest = r->post_subrequest;
  r->post_subrequest = NULL;

  // the code can have written text after the call, for which
  // ngx_mrb_run_request drops the context
  ctx->rputs_chain = NULL;
  ngx_http_set_ctx(r, ctx, ngx_http_mruby_module);

  ngx_post_event(&redirect->event, &ngx_posted_events);

  return rc;
}

/*
 * The header of another response to a request that waits for the redirect: a
 * handler for which nginx does not wait can end the request in the meantime, such
 * as an mruby_set handler after a subrequest. Nothing of that response goes to the
 * client either, and the request still gets one redirect. A second one would drop
 * a reference that it does not have, and the header of this response would go out
 * before the target answers. A status of the handler for which nginx answers is
 * that of the target (r->err_status).
 */
ngx_int_t ngx_mrb_filter_redirect_drop_header(ngx_http_request_t *r)
{
  ngx_mrb_filter_redirect_t *redirect = ngx_mrb_filter_redirect_pending(r);

  if (redirect == NULL) {
    return NGX_ERROR;
  }

  // The event does nothing while an upstream goes on, and that of the first
  // response can have ended for this one.
  ngx_post_event(&redirect->event, &ngx_posted_events);

  return ngx_mrb_filter_redirect_end_response(r, redirect, NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER);
}

// The rest of a response that ngx_mrb_filter_redirect_start has ended: the
// buffers are marked as sent.
ngx_int_t ngx_mrb_filter_redirect_drop_body(ngx_http_request_t *r, ngx_chain_t *in)
{
  ngx_mrb_filter_redirect_t *redirect = ngx_mrb_filter_redirect_pending(r);

  for (; in != NULL; in = in->next) {
    in->buf->pos = in->buf->last;
    in->buf->file_pos = in->buf->file_last;
  }

  if (redirect != NULL) {
    ngx_post_event(&redirect->event, &ngx_posted_events);
  }

  return NGX_OK;
}

static ngx_mrb_filter_redirect_t *ngx_mrb_filter_redirect_create(ngx_http_request_t *r)
{
  ngx_mrb_filter_redirect_t *redirect = ngx_pcalloc(r->pool, sizeof(ngx_mrb_filter_redirect_t));
  ngx_pool_cleanup_t *cln = ngx_pool_cleanup_add(r->pool, 0);

  if (redirect == NULL || cln == NULL) {
    return NULL;
  }
  cln->handler = ngx_mrb_filter_redirect_cleanup;
  cln->data = redirect;

  redirect->r = r;
  redirect->event.handler = ngx_mrb_filter_redirect_event;
  redirect->event.data = redirect;
  redirect->event.log = r->connection->log;

  return redirect;
}

/*
 * Answers with the status that a filter of nginx returned for the header that
 * the body filter sent on, in place of the response that the body filter ran
 * on. In a location without a body filter, the caller of ngx_http_send_header
 * gets that status, ends the request with it, and nginx makes the response,
 * which error_page can replace. The callers of the body filter take a status
 * for no error and go on, so nginx gets it once they have returned, as the
 * redirect of an output filter does. The context of the filter that returned
 * the status stays: with it, the image filter lets the response for the status
 * pass.
 */
static ngx_int_t ngx_mrb_filter_answer_status(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_int_t status)
{
  ngx_mrb_filter_redirect_t *redirect = ngx_mrb_filter_redirect_create(r);

  if (redirect == NULL) {
    return NGX_ERROR;
  }
  redirect->answer = status;
  ctx->filter_redirect = redirect;

  return ngx_mrb_filter_redirect_start(r, ctx, NGX_HTTP_MRUBY_HANDLER_BODY_FILTER);
}

// Nginx.redirect with a path in an output filter. The first call of the code
// counts.
static void ngx_mrb_filter_redirect(mrb_state *mrb, ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_str_t *uri)
{
  ngx_mrb_filter_redirect_t *redirect;

  if (ctx->filter_redirect != NULL) {
    return;
  }

  // nginx has ended a cycle of internal redirects, and sends its 500
  if (r->uri_changes == 0) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                  "%s ERROR %s:%d: Nginx.redirect to \"%V\" is ignored after a cycle of internal redirects",
                  MODULE_NAME, __func__, __LINE__, uri);
    return;
  }

  redirect = ngx_mrb_filter_redirect_create(r);
  if (redirect == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  redirect->uri = *uri;
  redirect->args = r->args;
  redirect->status = r->headers_out.status;
  redirect->status_line = r->headers_out.status_line;
  // While the status line of an upstream is there, the code has set no status:
  // a value below 200 is none (ngx_mrb_filter_settle_status).
  if (redirect->status_line.len != 0 && r->upstream != NULL) {
    redirect->status = r->upstream->headers_in.status_n;
  }

  ctx->filter_redirect = redirect;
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
  ngx_http_mruby_ctx_t *ctx;

  ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);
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

    // the internal redirect that the handler or the output filter asked for
    // before decides where the request goes
    ctx = ngx_mrb_http_get_module_ctx(mrb, r);
    if (ctx->filter_redirect != NULL || ngx_mrb_async_redirect_deferred(ctx)) {
      return self;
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
  } else {
    ngx_mrb_reject_nul_in_path(mrb, ns.data, ns.len);

    ctx = ngx_mrb_http_get_module_ctx(mrb, r);
    if (ctx->handler_kind == NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER ||
        ctx->handler_kind == NGX_HTTP_MRUBY_HANDLER_BODY_FILTER) {
      // the target makes the response
      if (ctx->rputs_chain != NULL) {
        ngx_mrb_rputs_chain_uncount(r, ctx->rputs_chain);
        ctx->rputs_chain = NULL;
      }
      ngx_mrb_filter_redirect(mrb, r, ctx, &ns);
    } else {
      ngx_mrb_async_defer_redirect(mrb, r, &ns);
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
    // the values that the handlers left when ngx_mruby dropped the context
    // before (ngx_mrb_match_state_move), not across an internal redirect
    ngx_mrb_match_state_adopt(&ctx->match_state, r->pool, r, r->uri_changes);
    ngx_http_set_ctx(r, ctx, ngx_http_mruby_module);
  }
  return ctx;
}

mrb_value ngx_mrb_f_global_remove(mrb_state *mrb, mrb_value self)
{
  mrb_sym id;
  mrb_get_args(mrb, "n", &id);
  // $~ and $? are virtual, and belong to the request
  // (ngx_http_mruby_match_state.h): they become nil, and stay
  if (!ngx_mrb_match_state_remove(mrb, id)) {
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
  h->next = ngx_mrb_gc_roots_list;
  ngx_mrb_gc_roots_list = h;
  mrb_state_atexit(mrb, ngx_mrb_gc_roots_forget);

  return NGX_OK;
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

  return slot;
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
  mrb_ary_set(mrb, h->ary, slot, mrb_fixnum_value(h->free));
  h->free = slot;
}
