/*
// ngx_mruby_exec.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_MRUBY_EXEC_H
#define NGX_MRUBY_EXEC_H

#include <ngx_config.h>
#include <ngx_core.h>

#include <mruby.h>

#include "ngx_mruby_run_vars.h"

/*
 * The execution context: what the Ruby code that runs now runs for, in the
 * http and the stream module (section 2.1 of docs/proposals/core-alpha1.md).
 *
 * Each mrb_state has one ngx_mrb_exec_holder_t, reached through mrb->ud, that
 * points at the context of the code that runs now. Every place that runs Ruby
 * code pushes a context that lives on its C stack (ngx_mrb_exec_push), and
 * puts back the one that ran before when the code returns or its fiber yields
 * (ngx_mrb_exec_pop). The context belongs to the state, so the two states
 * that exist while nginx reads a new configuration each have their own.
 *
 * A Ruby method gets the context through ngx_mrb_exec_require(mrb, allowed,
 * name), with allowed the mask of the kinds where it works, and raises a
 * RuntimeError anywhere else.
 */

/*
 * What runs. The kinds from NGX_MRB_EXEC_HTTP_SET to
 * NGX_MRB_EXEC_HTTP_BODY_READER are the handlers of an HTTP request, in the
 * order of ngx_http_mruby_handler_kind_t (src/http/ngx_http_mruby_core.h),
 * which names them.
 */
typedef enum {
  NGX_MRB_EXEC_NONE = 0,
  NGX_MRB_EXEC_HTTP_SET,
  NGX_MRB_EXEC_HTTP_POST_READ,
  NGX_MRB_EXEC_HTTP_SERVER_REWRITE,
  NGX_MRB_EXEC_HTTP_REWRITE,
  NGX_MRB_EXEC_HTTP_ACCESS,
  NGX_MRB_EXEC_HTTP_CONTENT,
  NGX_MRB_EXEC_HTTP_LOG,
  NGX_MRB_EXEC_HTTP_HEADER_FILTER,
  NGX_MRB_EXEC_HTTP_BODY_FILTER,
  // mruby_output_event_filter and its inline form, once for each listed
  // event of a stream (src/http/ngx_http_mruby_event.c)
  NGX_MRB_EXEC_HTTP_EVENT_FILTER,
  // mruby_output_body_reader and its inline form, once at the end of a
  // response (src/http/ngx_http_mruby_body_reader.c)
  NGX_MRB_EXEC_HTTP_BODY_READER,
  // mruby_init and mruby_stream_init
  NGX_MRB_EXEC_INIT,
  // mruby_init_worker, mruby_exit_worker and their stream forms
  NGX_MRB_EXEC_WORKER,
  // mruby_server_context_handler_code
  NGX_MRB_EXEC_HTTP_SERVER_CONTEXT,
  // mruby_ssl_handshake_handler and its inline form
  NGX_MRB_EXEC_SSL_HANDSHAKE,
  // mruby_stream_server_context_code
  NGX_MRB_EXEC_STREAM_SERVER_CONTEXT,
  // mruby_stream and mruby_stream_code
  NGX_MRB_EXEC_STREAM
} ngx_mrb_exec_kind_t;

typedef struct ngx_mrb_exec_s {
  ngx_mrb_exec_kind_t kind;
  // ngx_http_request_t * (the handlers of a request), ngx_stream_session_t *
  // (NGX_MRB_EXEC_STREAM), ngx_connection_t * (NGX_MRB_EXEC_SSL_HANDSHAKE),
  // ngx_conf_t * (the code that runs while nginx reads the configuration) or
  // NULL (the worker hooks)
  void *on;
  // the server configuration of the SSL handshake handler and of the server
  // context code, or NULL
  void *srv_conf;
  // the record of the fiber of an HTTP handler while that fiber runs
  // (ngx_http_mrb_fiber_t), or NULL
  void *record;
  // where Nginx.log writes; NULL for the cycle's log
  ngx_log_t *log;
  // the context that ran before this one
  struct ngx_mrb_exec_s *prev;
  // the $~ and $? of the code of the mruby call that this context runs
  // inside, if there is one (src/common/ngx_mruby_run_vars.h);
  // ngx_mrb_exec_push sets it
  mrb_int outer_vars;
} ngx_mrb_exec_t;

// What mrb->ud points at. The state's creator allocates it, zeroed, and
// calls ngx_mrb_run_vars_init before any Ruby code runs.
typedef struct {
  ngx_mrb_exec_t *current;
  // the variables of the code that runs now
  ngx_mrb_run_vars_t vars;
} ngx_mrb_exec_holder_t;

#define NGX_MRB_EXEC_BIT(kind) ((ngx_uint_t)1 << (kind))

// every handler and filter of an HTTP request
#define NGX_MRB_EXEC_HTTP_REQUEST                                                                                      \
  (NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_SET) | NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_POST_READ) |                           \
   NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_SERVER_REWRITE) | NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_REWRITE) |                  \
   NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_ACCESS) | NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_CONTENT) |                          \
   NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_LOG) | NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_HEADER_FILTER) |                       \
   NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_BODY_FILTER) | NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_EVENT_FILTER) |                \
   NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_BODY_READER))

// the filters that read the response after nginx has sent its header: the
// event filter, which with the parameter change also changes the events, and
// the body reader
#define NGX_MRB_EXEC_HTTP_READERS                                                                                      \
  (NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_EVENT_FILTER) | NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_BODY_READER))

// the phase handlers that run before the response, which nginx calls from
// the checkers of their phases
#define NGX_MRB_EXEC_HTTP_PHASES                                                                                       \
  (NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_POST_READ) | NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_SERVER_REWRITE) |                \
   NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_REWRITE) | NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_ACCESS) |                          \
   NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_CONTENT))

// what changes the request: mruby_set and the phase handlers
#define NGX_MRB_EXEC_HTTP_CHANGE_REQUEST (NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_SET) | NGX_MRB_EXEC_HTTP_PHASES)

// what changes the head of the response: every handler and filter of the
// request but a log handler and a body reader, and only while nginx has not
// sent the response header, which the method checks itself
// (r->header_sent). A body reader only reads: in a location whose mruby
// body filter holds the header back, the header is not sent yet when the
// reader runs, and a change there would still reach the client.
#define NGX_MRB_EXEC_HTTP_RESPONSE_HEAD                                                                                \
  (NGX_MRB_EXEC_HTTP_REQUEST & ~NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_LOG) &                                              \
   ~NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_BODY_READER))

// Nginx.rputs and Nginx.echo: the phase handlers; a body filter keeps what it
// does today, which the table of section 2.1 does not change
#define NGX_MRB_EXEC_HTTP_OUTPUT (NGX_MRB_EXEC_HTTP_PHASES | NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_BODY_FILTER))

// where Nginx::Async may suspend the fiber of a handler
#define NGX_MRB_EXEC_HTTP_WAIT (NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_SET) | NGX_MRB_EXEC_HTTP_PHASES)

// everywhere, for the methods that need no request
#define NGX_MRB_EXEC_ANY (~(ngx_uint_t)0)

static ngx_inline ngx_mrb_exec_t *ngx_mrb_exec_current(mrb_state *mrb)
{
  ngx_mrb_exec_holder_t *holder = mrb->ud;

  return holder != NULL ? holder->current : NULL;
}

// Drops the $~ and $? of the code that has run (ngx_mruby_run_vars.h). This
// and the next four raise no exception.
static ngx_inline void ngx_mrb_run_vars_end(mrb_state *mrb)
{
  ngx_mrb_exec_holder_t *holder = mrb->ud;

  if (ngx_mrb_run_vars_used(&holder->vars)) {
    ngx_mrb_run_vars_drop(mrb, &holder->vars);
  }
}

// Moves them to *saved, or sets *saved to NGX_MRB_RUN_VARS_NONE when the code
// has set none. They are nil afterwards.
static ngx_inline void ngx_mrb_run_vars_save(mrb_state *mrb, mrb_int *saved)
{
  ngx_mrb_exec_holder_t *holder = mrb->ud;

  *saved = ngx_mrb_run_vars_used(&holder->vars) ? ngx_mrb_run_vars_take(mrb, &holder->vars) : NGX_MRB_RUN_VARS_NONE;
}

// Moves them back, where there are none.
static ngx_inline void ngx_mrb_run_vars_restore(mrb_state *mrb, mrb_int *saved)
{
  ngx_mrb_exec_holder_t *holder = mrb->ud;

  holder->vars.live = *saved;
  *saved = NGX_MRB_RUN_VARS_NONE;
}

// Around code that is a run of its own and may run inside another mruby call:
// the first sets the variables of the code of that call aside, the second
// drops those of the run and puts the others back. The call can be a
// String#gsub that goes on to match, so matched is set for its code.
static ngx_inline void ngx_mrb_run_vars_enter(mrb_state *mrb, mrb_int *outer)
{
  *outer = NGX_MRB_RUN_VARS_NONE;
  if (mrb->jmp != NULL) {
    ngx_mrb_run_vars_save(mrb, outer);
  }
}

static ngx_inline void ngx_mrb_run_vars_leave(mrb_state *mrb, mrb_int *outer)
{
  ngx_mrb_exec_holder_t *holder = mrb->ud;

  ngx_mrb_run_vars_end(mrb);
  if (mrb->jmp != NULL) {
    ngx_mrb_run_vars_restore(mrb, outer);
    holder->vars.matched = holder->vars.regexp != NULL;
  }
}

// exec lives on the C stack of the caller until ngx_mrb_exec_pop. The code of
// the new context starts with $~ and $? nil. Inside another mruby call
// (mrb->jmp is set), those of the code of that call are kept in exec;
// outside, there are none (src/common/ngx_mruby_run_vars.h).
static ngx_inline void ngx_mrb_exec_push(mrb_state *mrb, ngx_mrb_exec_t *exec)
{
  ngx_mrb_exec_holder_t *holder = mrb->ud;

  ngx_mrb_run_vars_enter(mrb, &exec->outer_vars);
  exec->prev = holder->current;
  holder->current = exec;
}

// Puts back the context that ran before exec, and the $~ and $? that
// ngx_mrb_exec_push kept; a second call does nothing more.
static ngx_inline void ngx_mrb_exec_pop(mrb_state *mrb, ngx_mrb_exec_t *exec)
{
  ngx_mrb_exec_holder_t *holder = mrb->ud;

  if (mrb->jmp != NULL && holder->current != exec->prev) {
    ngx_mrb_run_vars_leave(mrb, &exec->outer_vars);
  }
  holder->current = exec->prev;
}

/*
 * Raises the RuntimeError of a method that is called outside the kinds of
 * allowed, with exec the context that runs (or NULL). name names the method;
 * when it ends with '.' or '#', the name that the method was called with is
 * appended, so that one C function defined under several names names the one
 * that was called. The messages that methods raised before 3.0.0 stay:
 *
 * - "this method can only be used while processing a request" for a method
 *   of a request outside one, and "... a stream session" for a method of a
 *   stream session outside one;
 * - "NAME can only be used in PLACE" for a method that works in one kind of
 *   handler (Nginx::SSL, add_listener, the body of Nginx::Filter);
 * - otherwise "NAME is not available in KIND", as Nginx::Async raises since
 *   2.7.1.
 */
mrb_noreturn void ngx_mrb_exec_raise(mrb_state *mrb, ngx_mrb_exec_t *exec, ngx_uint_t allowed, const char *name);

/*
 * The context of a push lives on the C stack of the function that pushed it,
 * so the region between ngx_mrb_exec_push and ngx_mrb_exec_pop is not left
 * without the pop: when an allocation fails, mruby raises NoMemoryError
 * from the C function that allocates, and inside another mruby call
 * (mrb->jmp is set) that longjmps to the outer call, which would go on with
 * the holder pointing at a frame that is gone. The rule:
 *
 * - A region that can run inside another mruby call goes through
 *   ngx_mrb_exec_run, which protects it there and puts the context back
 *   before the exception goes on to the outer call. ngx_mrb_run is such a
 *   region: ngx_mruby runs no handler inside another mruby call since
 *   Nginx.redirect raises where nginx would run the handlers of a location
 *   inside the Ruby call (section 2.9 of docs/proposals/core-alpha1.md), and
 *   ngx_mrb_run keeps the protection for a handler that still runs with
 *   mrb->jmp set. Every other push of the http module runs inside it
 *   (ngx_mrb_run_fiber of a handler) or from nginx's events
 *   (ngx_http_mrb_resume_set from the write event handler of the request,
 *   the SSL handshake), and ngx_mrb_exec_pop puts back the context from
 *   before its own push, so the pop of the outer region is right also when
 *   an inner region was left.
 * - A region that runs only from nginx's events, or while nginx reads the
 *   configuration or starts or ends a worker, where mrb->jmp is NULL, pushes
 *   and pops directly: a raise without a jmp aborts the process (exc_throw
 *   in mruby's error.c). C code there calls Ruby code only through
 *   ngx_mrb_fiber_resume, ngx_mrb_toplevel_run and ngx_mrb_protect, which
 *   stop its exception and drop its $~ and $? when it has ended, so there
 *   the push and the pop only change holder->current.
 * - The push and the pop themselves raise nothing. Inside another mruby call
 *   they also set the $~ and $? of that call's code aside and put them back
 *   (ngx_mrb_run_vars_enter and ngx_mrb_run_vars_leave), which the region
 *   would otherwise overwrite.
 */
typedef ngx_int_t (*ngx_mrb_exec_body_pt)(mrb_state *mrb, void *data);

ngx_int_t ngx_mrb_exec_run(mrb_state *mrb, ngx_mrb_exec_t *exec, ngx_mrb_exec_body_pt body, void *data);

// Raises "NAME is not available after WHEN", with name as above.
mrb_noreturn void ngx_mrb_exec_raise_after(mrb_state *mrb, const char *name, const char *when);

// The name of a kind for messages ("a log handler").
const char *ngx_mrb_exec_kind_name(ngx_mrb_exec_kind_t kind);

static ngx_inline ngx_mrb_exec_t *ngx_mrb_exec_require(mrb_state *mrb, ngx_uint_t allowed, const char *name)
{
  ngx_mrb_exec_t *exec = ngx_mrb_exec_current(mrb);

  if (exec == NULL || !(allowed & NGX_MRB_EXEC_BIT(exec->kind))) {
    ngx_mrb_exec_raise(mrb, exec, allowed, name);
  }
  return exec;
}

#endif // NGX_MRUBY_EXEC_H
