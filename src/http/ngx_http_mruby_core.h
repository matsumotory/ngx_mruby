/*
// ngx_http_mruby_core.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_HTTP_MRUBY_CORE_H
#define NGX_HTTP_MRUBY_CORE_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include <mruby.h>

#include "ngx_http_mruby_match_state.h"

#define NGX_HTTP_MRUBY_FILTER_START 0
#define NGX_HTTP_MRUBY_FILTER_READ 1
#define NGX_HTTP_MRUBY_FILTER_PROCESS 2
#define NGX_HTTP_MRUBY_FILTER_PASS 3
#define NGX_HTTP_MRUBY_FILTER_DONE 4

// The size of a response body up to which the body filter allocates its
// buffer at once
#define NGX_HTTP_MRUBY_BODY_BUFFER 65536

// Set in r->buffered while a local Nginx.redirect of an output filter, or a
// response that takes the place of the one that the body filter ran on, waits
// for the end of the response that the filter ran on. The bits below it are
// those of nginx's ssi, sub and copy filters; r->buffered has four bits.
#define NGX_HTTP_MRUBY_REDIRECT_BUFFERED 0x08

/*
 * A local Nginx.redirect of an output filter. The filter runs while nginx
 * sends a response, inside the handler or the upstream that makes it, so the
 * redirect waits until these have returned (ngx_mrb_filter_redirect_start).
 */
typedef struct ngx_mrb_filter_redirect_t {
  ngx_http_request_t *r;
  ngx_str_t uri;
  ngx_str_t args;
  // the status and the status line of the response at the call
  ngx_uint_t status;
  ngx_str_t status_line;
  // set from ngx_mrb_filter_redirect_start until the redirect
  ngx_flag_t pending;
  // what ngx_mrb_filter_redirect_start changes in r until the redirect
  ngx_flag_t header_only;
  ngx_http_post_subrequest_t *post_subrequest;
  ngx_event_t event;
  // Not 0: no redirect, but the status that a filter of nginx answers the
  // header of the body filter with, such as the 415 of the image filter. nginx
  // makes the response for it (ngx_mrb_filter_answer_status).
  ngx_int_t answer;
} ngx_mrb_filter_redirect_t;

typedef struct ngx_mrb_rputs_chain_list_t {
  ngx_chain_t **last;
  ngx_chain_t *out;
  // the length of the strings of this chain
  off_t length;
  // set while r->headers_out.content_length_n has that length
  // (ngx_mrb_rputs_chain_count); content_length_n is the value before it
  unsigned counted : 1;
  off_t content_length_n;
} ngx_mrb_rputs_chain_list_t;

/*
 * The local URI of Nginx.redirect, until the handler that called it has
 * ended and ngx_mrb_internal_redirect makes the internal redirect. args are
 * the arguments of the request at the call.
 */
typedef struct {
  ngx_str_t uri;
  ngx_str_t args;
} ngx_http_mruby_redirect_t;

/*
 * The kind of mruby handler whose fiber runs. Nginx::Async.sleep and
 * Nginx::Async::HTTP.sub_request suspend that fiber, and nginx resumes it
 * later from a timer or from the end of a subrequest. That works for mruby_set
 * and the post_read, server_rewrite, rewrite and access handlers, and for the
 * timer of Nginx::Async.sleep in the content handler (see ngx_mrb_run_request
 * and ngx_mrb_async_http_sub_request for what the content handler does not
 * support). A log
 * handler runs in ngx_http_free_request after the request cleanups and right
 * before the request pool is destroyed, and a filter runs inside
 * ngx_http_send_header or ngx_http_output_filter, which return to their
 * caller, so Nginx::Async raises in those handlers and where no handler fiber
 * runs (NGX_HTTP_MRUBY_HANDLER_NONE, the value of a new context).
 */
typedef enum {
  NGX_HTTP_MRUBY_HANDLER_NONE = 0,
  NGX_HTTP_MRUBY_HANDLER_SET,
  NGX_HTTP_MRUBY_HANDLER_POST_READ,
  NGX_HTTP_MRUBY_HANDLER_SERVER_REWRITE,
  NGX_HTTP_MRUBY_HANDLER_REWRITE,
  NGX_HTTP_MRUBY_HANDLER_ACCESS,
  NGX_HTTP_MRUBY_HANDLER_CONTENT,
  NGX_HTTP_MRUBY_HANDLER_LOG,
  NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER,
  NGX_HTTP_MRUBY_HANDLER_BODY_FILTER
} ngx_http_mruby_handler_kind_t;

typedef struct ngx_http_mruby_ctx_t {
  ngx_mrb_rputs_chain_list_t *rputs_chain;
  // the text of the mruby_set handlers, a copy without what the handlers of the
  // later phases have written behind it (ngx_mrb_async_keep_text)
  ngx_mrb_rputs_chain_list_t *set_rputs_chain;
  u_char *body;
  u_char *last;
  size_t body_length;
  // the size of the buffer at body while the body filter reads into it
  size_t body_size;
  // with body_slices, where the part that nginx reads ends in the body, and the
  // length of the whole body in the Content-Range of the first part
  size_t slice_end;
  off_t slice_length;
  // set when the body that the body filter read is shorter than the one that
  // the header of the response describes: nginx reads no body for the
  // response to HEAD, the 204 and the 304 of an upstream
  unsigned body_missing : 1;
  // set by Nginx::Filter#body= and #output
  unsigned body_replaced : 1;
  // set when the header of a response for which the body filter does not run
  // has gone to the next header filter: ngx_http_mruby_header_filter_send, or
  // ngx_http_mruby_body_filter for a response without a known length
  unsigned header_passed : 1;
  // set for a response that the slice module of nginx puts together from
  // several parts, while the body filter collects them
  // (ngx_http_mruby_read_slice)
  unsigned body_slices : 1;
  // set when the body filter sent the response before the last buffer of
  // nginx came, which must not end the response a second time
  // (ngx_http_mruby_read_body_done)
  unsigned last_buf_due : 1;
  // set for the response that nginx makes for ngx_mrb_filter_redirect_t's
  // answer: a second status for that one ends the request
  unsigned answered : 1;
  // the redirect that the code of an output filter asked for
  ngx_mrb_filter_redirect_t *filter_redirect;
  unsigned request_body_more : 1;
  unsigned read_request_body_done : 1;
  ngx_uint_t phase;
  // for response of sub_request using async method
  unsigned sub_response_more : 1;
  // set by Nginx::Async.sleep when it arms its timer; ngx_mrb_run_request
  // clears it before the handler runs and reads it when the fiber yields
  unsigned async_sleep_pending : 1;
  // set by ngx_mrb_run_request when a content handler keeps the request for
  // the timer of Nginx::Async.sleep, and cleared before the next handler
  // runs; Nginx::Async::HTTP.sub_request raises while it is set, because
  // nothing would finalize the request after the subrequest
  unsigned async_content_waiting : 1;
  // set while the post handler of a subrequest resumes the handler's fiber,
  // and cleared when the resume returns; Nginx::Async.sleep and
  // Nginx::Async::HTTP.sub_request raise while it is set, because nginx
  // resumes that fiber from inside the finalization of the subrequest, and
  // another asynchronous operation from there would read freed memory, lose a
  // reference count or stall the request
  unsigned async_subrequest_resuming : 1;
  // the kind of the handler whose code ended without output and without a
  // status when a subrequest resumed it, until nginx calls that handler again
  // for its result (ngx_mrb_async_http_sub_request_done)
  ngx_http_mruby_handler_kind_t async_ended_kind;
  // the status with which a handler ended the request when a subrequest resumed
  // it, until nginx has finalized that subrequest
  // (ngx_mrb_async_status_event_handler), that of an mruby_set handler for which
  // nginx waited, and the value of nginx for a content handler that ends without a
  // response (ngx_mrb_async_end_unanswered)
  ngx_int_t async_ended_status;
  // set when an mruby_set handler that nginx did not wait for has ended the
  // request (ngx_mrb_async_end_request): what the handlers of this context
  // still wait for does not resume them
  unsigned async_request_ended : 1;
  // set with async_request_ended when the location has begun a response of which
  // nothing has gone out, until it is taken back (ngx_mrb_async_take_back)
  unsigned async_takes_back : 1;
  // set when ngx_mrb_close_unanswered has changed r->keepalive
  unsigned closes_unanswered : 1;
  // the write event handler of the request while
  // ngx_mrb_async_http_next_subrequest is in its place
  ngx_http_event_handler_pt async_write_event_handler;
  u_char *sub_response_body;
  ngx_uint_t sub_response_status;
  size_t sub_response_body_length;
  ngx_http_headers_out_t sub_response_headers;
  // the variable of the mruby_set handler that nginx calls now; the record of
  // its fiber keeps it for the time after a sleep
  ngx_str_t set_var_target;
  mrb_value *fiber_proc;
  // the kind of the handler whose fiber runs now; ngx_mrb_run_fiber sets it
  // for the time a fiber runs
  ngx_http_mruby_handler_kind_t handler_kind;
  // the internal redirect of a handler that has ended, where the handler
  // itself cannot make it: an mruby_set handler, which runs inside the script
  // of the rewrite module (ngx_http_mruby_set_redirect_handler), and a
  // handler that a subrequest resumed (ngx_mrb_async_redirect_event_handler)
  ngx_http_mruby_redirect_t *redirect;
  // $~, Regexp.last_match and $? of the request between its handlers
  // (ngx_http_mruby_match_state.h)
  ngx_mrb_match_state_t match_state;
  // set while r->valid_location is 0 because Nginx::Request#uri= gave a URI
  // that does not begin with the name of the location, with r->uri_changes of
  // that location: ngx_http_mruby_location_selected sets the flag of nginx
  // again when nginx has selected another location for the URI
  unsigned uri_outside_location : 1;
  unsigned uri_outside_changes : 4;
  // the functions of nginx that ngx_http_mruby_upstream_content_handler and
  // ngx_http_mruby_upstream_create_request call without Range
  ngx_http_handler_pt content_handler;
  ngx_int_t (*create_request)(ngx_http_request_t *r);
} ngx_http_mruby_ctx_t;

/*
 * The fixed names that the C code of the http module passes to mruby while
 * it handles a request. mrb_intern_cstr(), and the mrb_funcall() and
 * mrb_class_get() calls that take a name, search the symbol table of mruby on
 * every call. The request path passes symbols instead (mrb_funcall_id(),
 * mrb_class_get_id(), mrb_const_get(), mrb_iv_get() and mrb_iv_set() take
 * one):
 *
 * - to_s and first, which mruby itself defines, are preset symbols in every
 *   build, so the code uses MRB_SYM(), which is a constant;
 * - the names below are interned once per mrb_state, and
 *   NGX_HTTP_MRUBY_SYM(mrb, id) returns the symbol.
 *
 * The calls still look the class, the constant, the instance variable or the
 * method up on every call, so a script that assigns another value to a
 * constant or redefines a method sees the same behavior as before.
 *
 * X(id, name): NGX_HTTP_MRUBY_SYM(mrb, id) is the symbol of name in mrb.
 */
#define NGX_HTTP_MRUBY_SYM_LIST(X)                                                                                     \
  X(NGINX, "Nginx")                                                                                                    \
  X(VAR, "Var")                                                                                                        \
  X(HEADERS_IN, "Headers_in")                                                                                          \
  X(HEADERS_OUT, "Headers_out")                                                                                        \
  X(ASYNC, "Async")                                                                                                    \
  X(HTTP, "HTTP")                                                                                                      \
  X(RESPONSE, "Response")                                                                                              \
  X(IV_VAR, "@iv_var")                                                                                                 \
  X(HEADERS_IN_OBJ, "headers_in_obj")                                                                                  \
  X(HEADERS_OUT_OBJ, "headers_out_obj")                                                                                \
  X(IV_HEADERS, "@headers")                                                                                            \
  X(IV_STATUS, "@status")                                                                                              \
  X(IV_BODY, "@body")                                                                                                  \
  X(REQUEST_BODY, "request_body")                                                                                      \
  X(HOST, "host")                                                                                                      \
  X(HTTP_HOST, "http_host")                                                                                            \
  X(REQUEST_FILENAME, "request_filename")                                                                              \
  X(REMOTE_USER, "remote_user")                                                                                        \
  X(REMOTE_ADDR, "remote_addr")                                                                                        \
  X(REMOTE_PORT, "remote_port")                                                                                        \
  X(SERVER_ADDR, "server_addr")                                                                                        \
  X(SERVER_PORT, "server_port")                                                                                        \
  X(DOCUMENT_ROOT, "document_root")                                                                                    \
  X(REALPATH_ROOT, "realpath_root")

#define NGX_HTTP_MRUBY_SYM_ENUM(id, name) NGX_HTTP_MRUBY_SYM_##id,
typedef enum { NGX_HTTP_MRUBY_SYM_LIST(NGX_HTTP_MRUBY_SYM_ENUM) NGX_HTTP_MRUBY_SYM_COUNT } ngx_http_mruby_sym_t;
#undef NGX_HTTP_MRUBY_SYM_ENUM

/*
 * The symbols and the mrb_state they belong to. The id of a symbol depends on
 * the order in which a state interned it, and a process can hold more than
 * one mrb_state of the http module: a reload creates the state of the new
 * configuration while the old one still exists. So ngx_http_mruby_sym()
 * interns the names again when it is called with another state, and
 * mrb_close() makes the table forget the state, because a new state may get
 * the address of a closed one.
 *
 * mruby 4.1 frees the symbols that no object refers to when a state has
 * MRB_SYMBOL_MAX of them, and C code that holds one does not count.
 * ngx_http_mruby_syms_init(), called once for each mrb_state after
 * ngx_mrb_gc_roots_init(), keeps an Array with these symbols in the GC root
 * holder, so that they stay as long as the state.
 */
typedef struct {
  mrb_state *mrb;
  mrb_sym sym[NGX_HTTP_MRUBY_SYM_COUNT];
} ngx_http_mruby_syms_t;

extern ngx_http_mruby_syms_t ngx_http_mruby_syms;

ngx_int_t ngx_http_mruby_syms_init(mrb_state *mrb);
void ngx_http_mruby_syms_fill(mrb_state *mrb);

static ngx_inline mrb_sym ngx_http_mruby_sym(mrb_state *mrb, ngx_http_mruby_sym_t id)
{
  if (ngx_http_mruby_syms.mrb != mrb) {
    ngx_http_mruby_syms_fill(mrb);
  }
  return ngx_http_mruby_syms.sym[id];
}

#define NGX_HTTP_MRUBY_SYM(mrb, id) ngx_http_mruby_sym((mrb), NGX_HTTP_MRUBY_SYM_##id)

void ngx_mrb_raise_error(mrb_state *mrb, mrb_value obj, ngx_http_request_t *r);
// true for the exception of a search with a regular expression that took more
// steps than its limit (mrbgems/mruby-onig-regexp)
ngx_flag_t ngx_mrb_is_search_limit_error(mrb_state *mrb, mrb_value exc);
void ngx_mrb_raise_connection_error(mrb_state *mrb, mrb_value exc, ngx_connection_t *c);
void ngx_mrb_raise_cycle_error(mrb_state *mrb, mrb_value obj, ngx_cycle_t *cycle);
void ngx_mrb_raise_conf_error(mrb_state *mrb, mrb_value obj, ngx_conf_t *cf);

void ngx_mrb_rputs_chain_count(ngx_http_request_t *r, ngx_mrb_rputs_chain_list_t *chain);
void ngx_mrb_rputs_chain_uncount(ngx_http_request_t *r, ngx_mrb_rputs_chain_list_t *chain);

ngx_int_t ngx_mrb_filter_redirect_start(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx,
                                        ngx_http_mruby_handler_kind_t kind);
ngx_int_t ngx_mrb_filter_redirect_drop_header(ngx_http_request_t *r);
ngx_int_t ngx_mrb_filter_redirect_drop_body(ngx_http_request_t *r, ngx_chain_t *in);

// kind is the handler that ran: a content handler that ends without output
// answers 500 there (see ngx_mrb_content_ends_without_response)
ngx_int_t ngx_mrb_finalize_rputs(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_http_mruby_handler_kind_t kind);
void ngx_mrb_keep_unanswered(ngx_http_request_t *r);
void ngx_mrb_close_unanswered(ngx_http_request_t *r, ngx_http_mruby_handler_kind_t kind, ngx_int_t rc);
ngx_int_t ngx_mrb_finalize_body_filter(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx);
void ngx_mrb_internal_redirect(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_http_mruby_redirect_t *redirect);
ngx_http_mruby_ctx_t *ngx_mrb_http_get_module_ctx(mrb_state *mrb, ngx_http_request_t *r);

void ngx_mrb_core_class_init(mrb_state *mrb, struct RClass *class);

/* Raise ArgumentError when the bytes hold a CR, an LF or a NUL. nginx writes a
 * header, and a request line to an upstream, as CRLF-delimited lines, so a
 * value that reaches such a line is rejected before it is stored. msg names
 * the part. */
void ngx_mrb_reject_control_chars(mrb_state *mrb, const u_char *data, size_t len, const char *msg);

/* Raise ArgumentError when the path of a request holds a NUL. nginx reads a
 * path both by its length and as a C string. A CR and an LF can be part of a
 * path: a client sends such a byte percent-encoded. */
void ngx_mrb_reject_nul_in_path(mrb_state *mrb, const u_char *data, size_t len);

/* Return 1 when the bytes hold a CR, an LF or a NUL. Code that runs outside
 * Ruby (where mrb->jmp can be NULL) uses this instead of
 * ngx_mrb_reject_control_chars, which raises. */
ngx_uint_t ngx_mrb_has_control_char(const u_char *data, size_t len);

/* Return, without raising, an ArgumentError exception object for a request
 * arguments value that holds a CR, an LF or a NUL, for the mruby_set $args
 * paths that run where a raise cannot. */
mrb_value ngx_mrb_args_control_char_error(mrb_state *mrb);

/* Return 1 when the target of an mruby_set handler is $args (the dollar name,
 * compared without case). */
ngx_uint_t ngx_mrb_set_var_target_is_args(ngx_str_t *target);

#endif // NGX_HTTP_MRUBY_CORE_H
