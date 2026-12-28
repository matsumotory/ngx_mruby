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

#include "../common/ngx_mruby_exec.h"

#define NGX_HTTP_MRUBY_FILTER_START 0
#define NGX_HTTP_MRUBY_FILTER_READ 1
#define NGX_HTTP_MRUBY_FILTER_PROCESS 2
#define NGX_HTTP_MRUBY_FILTER_PASS 3
#define NGX_HTTP_MRUBY_FILTER_DONE 4
// The code of an output filter did not run to its end, or a filter of nginx
// answered the header of the body filter with a status: nothing of the response
// goes out (ngx_http_mruby_filter_stop, ngx_http_mruby_filter_answer)
#define NGX_HTTP_MRUBY_FILTER_STOP 5

// The size of a response body up to which the body filter allocates its
// buffer at once
#define NGX_HTTP_MRUBY_BODY_BUFFER 65536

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
 * The kind of mruby handler whose fiber runs. Nginx::Async.sleep and
 * Nginx::Async::HTTP.sub_request suspend that fiber, and nginx resumes it
 * later from a timer or from the end of a subrequest. That works for mruby_set
 * and the post_read, server_rewrite, rewrite, access and content handlers.
 * A log
 * handler runs in ngx_http_free_request after the request cleanups and right
 * before the request pool is destroyed, and a filter runs inside
 * ngx_http_send_header or ngx_http_output_filter, which return to their
 * caller, so Nginx::Async raises in those handlers and where no handler fiber
 * runs. The kinds are those of the execution context
 * (src/common/ngx_mruby_exec.h), which ngx_mrb_run pushes while the code of
 * a handler runs.
 */
typedef ngx_mrb_exec_kind_t ngx_http_mruby_handler_kind_t;

#define NGX_HTTP_MRUBY_HANDLER_NONE NGX_MRB_EXEC_NONE
#define NGX_HTTP_MRUBY_HANDLER_SET NGX_MRB_EXEC_HTTP_SET
#define NGX_HTTP_MRUBY_HANDLER_POST_READ NGX_MRB_EXEC_HTTP_POST_READ
#define NGX_HTTP_MRUBY_HANDLER_SERVER_REWRITE NGX_MRB_EXEC_HTTP_SERVER_REWRITE
#define NGX_HTTP_MRUBY_HANDLER_REWRITE NGX_MRB_EXEC_HTTP_REWRITE
#define NGX_HTTP_MRUBY_HANDLER_ACCESS NGX_MRB_EXEC_HTTP_ACCESS
#define NGX_HTTP_MRUBY_HANDLER_CONTENT NGX_MRB_EXEC_HTTP_CONTENT
#define NGX_HTTP_MRUBY_HANDLER_LOG NGX_MRB_EXEC_HTTP_LOG
#define NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER NGX_MRB_EXEC_HTTP_HEADER_FILTER
#define NGX_HTTP_MRUBY_HANDLER_BODY_FILTER NGX_MRB_EXEC_HTTP_BODY_FILTER
#define NGX_HTTP_MRUBY_HANDLER_EVENT_FILTER NGX_MRB_EXEC_HTTP_EVENT_FILTER
#define NGX_HTTP_MRUBY_HANDLER_BODY_READER NGX_MRB_EXEC_HTTP_BODY_READER

/*
 * The HTTP request of the execution context, or a RuntimeError when the
 * handler that runs is not one of allowed (ngx_mrb_exec_require).
 */
static ngx_inline ngx_http_request_t *ngx_http_mrb_request(mrb_state *mrb, ngx_uint_t allowed, const char *name)
{
  return ngx_mrb_exec_require(mrb, allowed, name)->on;
}

/*
 * The request, for a method that changes the head of the response: it raises
 * in a log handler and after nginx has sent the response header, where the
 * change would not reach the client.
 */
static ngx_inline ngx_http_request_t *ngx_http_mrb_response_head(mrb_state *mrb, const char *name)
{
  ngx_http_request_t *r = ngx_http_mrb_request(mrb, NGX_MRB_EXEC_HTTP_RESPONSE_HEAD, name);

  if (r->header_sent) {
    ngx_mrb_exec_raise_after(mrb, name, "the response header is sent");
  }
  return r;
}

// the record of a handler's fiber (src/http/ngx_http_mruby_async.c)
struct ngx_http_mrb_fiber_s;

// the store of a request, Nginx::Request#store (src/http/ngx_http_mruby_request.c)
struct ngx_http_mrb_store_s;

// the index of a JSON request body, Nginx::Request#body_json (src/http/ngx_http_mruby_json.c)
struct ngx_http_mrb_json_index_s;

// the state of the event filter of a response (src/http/ngx_http_mruby_event.c)
struct ngx_http_mruby_event_state_s;

// the state of the body reader of a response (src/http/ngx_http_mruby_body_reader.c)
struct ngx_http_mruby_body_reader_state_s;

typedef struct ngx_http_mruby_ctx_t {
  ngx_mrb_rputs_chain_list_t *rputs_chain;
  u_char *body;
  u_char *last;
  size_t body_length;
  // the size of the buffer at body while the body filter reads into it
  size_t body_size;
  // with body_slices, where the part that nginx reads ends in the body, and the
  // length of the whole body in the Content-Range of the first part
  size_t slice_end;
  off_t slice_length;
  // Nginx::Headers_out#[]= / #delete of Content-Length records what the script
  // asked for, and ngx_http_mruby_header_filter reconciles it with the length
  // nginx frames the body by (content_length_n) before the headers go out, so
  // the response carries one Content-Length that matches the body, or is sent
  // chunked. 0 none, 1 set a length (script_content_length), 2 remove it (send
  // the response chunked).
  ngx_int_t content_length_action;
  off_t script_content_length;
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
  // set when a filter of nginx answered the header of the body filter with a
  // status (ngx_http_mruby_filter_answer): a second one, for the response that
  // nginx makes for it, ends the request
  unsigned answered : 1;
  // with NGX_HTTP_MRUBY_FILTER_STOP, the status that nginx makes the response
  // for
  ngx_int_t stop_status;
  unsigned request_body_more : 1;
  unsigned read_request_body_done : 1;
  ngx_uint_t phase;
  // for response of sub_request using async method
  unsigned sub_response_more : 1;
  // set when the response came from another location than the one that
  // sub_request asked for (ngx_mrb_async_http_sub_request_done)
  unsigned sub_response_moved : 1;
  // set by Nginx::Async.sleep when it arms its timer; ngx_mrb_run_request
  // clears it before the handler runs and reads it when the fiber yields
  unsigned async_sleep_pending : 1;
  u_char *sub_response_body;
  ngx_uint_t sub_response_status;
  size_t sub_response_body_length;
  ngx_http_headers_out_t sub_response_headers;
  mrb_value *async_handler_result;
  // the variable of the mruby_set directive that nginx runs now, for the
  // record of its fiber
  ngx_str_t *set_var_target;
  mrb_value *fiber_proc;
  // the record of the handler of this request that waits for nginx to call
  // it again (ngx_http_mrb_fiber_wait_on_nginx), until that call resumes it.
  // Several mruby_set handlers of a script can wait at a time: this is the
  // first one of their list
  struct ngx_http_mrb_fiber_s *wait;
  // the code that mruby_add_handler made for this request, for the call of the
  // handler after a wait
  struct ngx_mrb_code_t *add_handler_code;
  // the store of this request, once Nginx::Request#store found it; a module
  // context that an internal redirect cleared, or one that replaced it, has
  // none, and the next call finds the store again in the request pool
  struct ngx_http_mrb_store_s *store;
  // what the first Nginx::Request#body_json of this request found in the
  // body; a module context that an internal redirect cleared has none, and
  // the next call reads the body again
  struct ngx_http_mrb_json_index_s *json_index;
  // the state of the event filter of this request's response, once its
  // header filter found a stream; a module context that replaced this one
  // has none, and the filter finds the state again in the request pool
  struct ngx_http_mruby_event_state_s *event;
  // the fiber record and the result of the runs of the event filter: a run
  // cannot wait, so the record ends with the run, and the next run takes it
  // again instead of a new one from the request pool, which would grow with
  // the number of events of a stream
  struct ngx_http_mrb_fiber_s *event_fiber;
  mrb_value event_result;
  // the state of the body reader of this request's response, once its
  // header filter took the response; found again in the request pool as
  // the state of the event filter is
  struct ngx_http_mruby_body_reader_state_s *body_reader;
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
  // the content handler that ngx_http_mrb_content_handler calls
  ngx_http_handler_pt left_content_handler;
} ngx_http_mruby_ctx_t;

/*
 * The fixed names that the C code of the http module passes to mruby while
 * it handles a request. mrb_intern_cstr(), and the mrb_funcall() and
 * mrb_class_get() calls that take a name, look the name up in mruby's symbol
 * table on every call: mruby 3.3 searches the preset symbols and then a hash
 * chain; mruby 4.0, until the state has 256 runtime symbols, scans them
 * linearly and calls strlen() on each literal symbol it compares. The request
 * path passes symbols instead (mrb_funcall_id(), mrb_class_get_id(),
 * mrb_const_get(), mrb_iv_get() and mrb_iv_set() take one):
 *
 * - the names that mruby itself defines (to_s, inspect, backtrace, first)
 *   are preset symbols in every build, so the code uses MRB_SYM(), which is
 *   a constant;
 * - the names below are interned once per mrb_state, the first time a call
 *   needs one of them, and NGX_HTTP_MRUBY_SYM(mrb, id) returns the symbol.
 *
 * The names below are not interned when the state is created. A
 * configuration whose requests never reach these calls then has the same
 * symbol ids and the same heap as before. Interning them at creation moved
 * the instructions per request of such configurations by up to 0.6% either
 * way in test/perf, with the same calls: mrb_vm_find_method() and
 * mrb_const_get(), whose work depends on the ids of the symbols they look up
 * in tables keyed by symbol, and malloc(), whose work depends on the free
 * chunks of the heap, did more or less work.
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
  X(IV_BODY, "@body")

#define NGX_HTTP_MRUBY_SYM_ENUM(id, name) NGX_HTTP_MRUBY_SYM_##id,
typedef enum { NGX_HTTP_MRUBY_SYM_LIST(NGX_HTTP_MRUBY_SYM_ENUM) NGX_HTTP_MRUBY_SYM_COUNT } ngx_http_mruby_sym_t;
#undef NGX_HTTP_MRUBY_SYM_ENUM

/*
 * The symbols and the mrb_state they belong to. The id of a runtime symbol
 * depends on the order in which a state interned it, so a symbol is valid
 * only in its own state, and a process can hold more than one mrb_state of
 * the http module: a reload creates the state of the new configuration while
 * the old one still exists (with master_process off, the old cycle and its
 * state stay until ngx_clean_old_cycles() destroys them). So
 * ngx_http_mruby_sym() interns the names again when it is called with
 * another state, and ngx_http_mruby_syms_init() makes mrb_close() forget the
 * state, because a new state may get the address of a closed one.
 *
 * mruby 4.1 frees the runtime symbols that no object refers to when a state
 * has MRB_SYMBOL_MAX of them, and an id that C code holds does not count.
 * ngx_http_mruby_syms_fill() keeps the symbols in an Array of the GC root
 * holder of the state, so that they stay as long as the state.
 */
typedef struct {
  mrb_state *mrb;
  mrb_sym sym[NGX_HTTP_MRUBY_SYM_COUNT];
} ngx_http_mruby_syms_t;

extern ngx_http_mruby_syms_t ngx_http_mruby_syms;

void ngx_http_mruby_syms_init(mrb_state *mrb);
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

void ngx_mrb_rputs_chain_count(ngx_http_request_t *r, ngx_mrb_rputs_chain_list_t *chain);
void ngx_mrb_rputs_chain_uncount(ngx_http_request_t *r, ngx_mrb_rputs_chain_list_t *chain);

// kind is the handler that ran: a content handler of the main request that
// ends without output answers there, with an empty body for no status and the
// statuses from 200 up, and 500 below 200 (see
// ngx_mrb_content_ends_without_response). Output is sent with the status that
// the handler set before or after it from 200 up, and answers 500 below 200,
// in the handlers of ngx_mrb_handler_sends_output. has_result and result are
// the result that the handler itself set (ngx_http_mrb_fiber_result), and status the status that
// it set with Nginx.return, Nginx.send_header or Nginx.status_code=, as it
// gave it, or 0 (ngx_http_mrb_fiber_status).
ngx_int_t ngx_mrb_finalize_rputs(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_http_mruby_handler_kind_t kind,
                                 ngx_flag_t has_result, ngx_int_t result, ngx_int_t status);
ngx_int_t ngx_mrb_end_unanswered(ngx_http_request_t *r, ngx_http_mruby_handler_kind_t kind, ngx_int_t rc);
ngx_int_t ngx_mrb_finalize_body_filter(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx);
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
/* Return 1 when the bytes are a token of RFC 9110 (section 5.6.2), which the
 * name of a header is: at least one byte, and none outside tchar. */
ngx_uint_t ngx_mrb_is_token(const u_char *data, size_t len);
/* Return 1 when RFC 9110 (section 5.5) allows every byte in the value of a
 * header: no control character but the horizontal tab, and no DEL. It refuses
 * more than ngx_mrb_has_control_char finds, and suits a header that a script
 * writes for a request of its own. */
ngx_uint_t ngx_mrb_is_field_value(const u_char *data, size_t len);

/* Return, without raising, an ArgumentError exception object for a request
 * arguments value that holds a CR, an LF or a NUL, for the mruby_set $args
 * paths that run where a raise cannot. */
mrb_value ngx_mrb_args_control_char_error(mrb_state *mrb);

/* Return 1 when the target of an mruby_set handler is $args (the dollar name,
 * compared without case). */
ngx_uint_t ngx_mrb_set_var_target_is_args(ngx_str_t *target);

#endif // NGX_HTTP_MRUBY_CORE_H
