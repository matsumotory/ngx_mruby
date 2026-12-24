/*
// ngx_http_mruby_event.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_http_mruby_event.h"

#include "ngx_http_mruby_core.h"
#include "ngx_http_mruby_json.h"
#include "ngx_http_mruby_module.h"

#include <mruby/array.h>
#include <mruby/string.h>

#include <stdint.h>

/*
 * The SSE event filter (docs/proposals/archive/sse-event-filter.md).
 *
 * A location with mruby_output_event_filter{,_code} frames each response
 * whose Content-Type is text/event-stream into events, by the rules of the
 * event stream of the HTML Standard ("Interpreting an event stream" of
 * "Server-sent events"): a UTF-8 byte order mark at the start is skipped;
 * lines end with CR, LF or CR LF, also when the CR and the LF are in two
 * buffers; a line that starts with ':' is a comment; a line is a field and
 * its value, the value after the first ':' with one leading space removed,
 * or the whole line and an empty value without a ':'; "event" sets the name
 * of the event, "data" appends its value and a LF to the data, and the other
 * fields ("id", "retry" and unknown names) change nothing that the filter
 * gives; an empty line ends the event, which is dispatched when it has data:
 * its data without the last LF, and its name, or "message" when it has none.
 * An event that the stream does not end with an empty line is not
 * dispatched. The bytes are compared and given as they are, without the
 * decoding of UTF-8 that a browser does.
 *
 * Without the parameter change, the filter only reads. Every buffer goes on
 * to the next filter, unchanged, in the call that brought it. The bytes of
 * the data of a listed event are copied while the call reads them, the other
 * bytes are only scanned. After the buffers went on, the code of the filter
 * runs once for each listed event that the call completed, in their order,
 * with Nginx::Filter::Event reading that event. The data of a listed event
 * larger than max_size is not copied past that size, and the event is not
 * given to Ruby; the variable $mruby_event_oversize names it.
 *
 * With change, the code runs before its event goes on, and may replace or
 * remove the event, send events before it, or end the response after last
 * events ("The filter with change" below; docs/proposals/archive/sse-event-edit.md
 * has the design).
 */

#define NGX_HTTP_MRUBY_EVENT_MAX_SIZE_DEFAULT (1024 * 1024)
// the first size of the buffer of the data of an event
#define NGX_HTTP_MRUBY_EVENT_DATA_FIRST 1024
// a buffer of the data larger than this goes back to the pool after the code
// ran for its event; a smaller one is kept for the next listed event
#define NGX_HTTP_MRUBY_EVENT_DATA_KEEP 65536

// on_error of a filter with change whose directive does not give it: 0 for
// stop, 1 for pass. The one place that sets it.
#define NGX_HTTP_MRUBY_EVENT_PASS_UNCHECKED_DEFAULT 0
// the bit in r->buffered for input that waits in a filter with change;
// ngx_http_request.h uses 0x01 (SSI), 0x02 (sub) and 0x04 (copy) of the four
#define NGX_HTTP_MRUBY_EVENT_BUFFERED 0x08
// the smallest block for bytes that a filter with change holds or writes
#define NGX_HTTP_MRUBY_EVENT_BLOCK_MIN 4096
// a block that was sent is used again up to this size and number, and freed
// otherwise
#define NGX_HTTP_MRUBY_EVENT_BLOCK_KEEP 65536
#define NGX_HTTP_MRUBY_EVENT_BLOCKS_KEEP 8
// blocks of more bytes than this that wait in the next filters hold new
// input back, also when no filter says that it is blocked
#define NGX_HTTP_MRUBY_EVENT_WAITING_MAX 65536

#define NGX_HTTP_MRUBY_EVENT_ONES 0x0101010101010101ULL
#define NGX_HTTP_MRUBY_EVENT_HIGH 0x8080808080808080ULL

// where the scan is in a line
typedef enum {
  NGX_HTTP_MRUBY_EVENT_LINE_START = 0,
  NGX_HTTP_MRUBY_EVENT_LINE_NAME,
  NGX_HTTP_MRUBY_EVENT_LINE_VALUE_START,
  NGX_HTTP_MRUBY_EVENT_LINE_VALUE
} ngx_http_mruby_event_line_t;

// the field of the line
typedef enum {
  NGX_HTTP_MRUBY_EVENT_FIELD_OTHER = 0,
  NGX_HTTP_MRUBY_EVENT_FIELD_EVENT,
  NGX_HTTP_MRUBY_EVENT_FIELD_DATA
} ngx_http_mruby_event_field_t;

// a listed event that the code runs for
typedef struct {
  u_char *data;
  size_t len;
  size_t cap;
  size_t name_len;
  u_char name[NGX_HTTP_MRUBY_EVENT_NAME_MAX];
} ngx_http_mruby_event_t;

// how a filter with change ended the response
typedef enum {
  // it did not
  NGX_HTTP_MRUBY_EVENT_END_NONE = 0,
  // Nginx::Filter::Event#finish
  NGX_HTTP_MRUBY_EVENT_END_FINISH,
  // a failure: the response ends as an incomplete one
  NGX_HTTP_MRUBY_EVENT_END_ERROR,
  // a failure before the header: the client gets a 502 of nginx
  NGX_HTTP_MRUBY_EVENT_END_REFUSED
} ngx_http_mruby_event_end_t;

// a buffer for the data of the next listed events
typedef struct {
  u_char *data;
  size_t cap;
} ngx_http_mruby_event_buf_t;

typedef struct ngx_http_mruby_event_state_s {
  ngx_http_request_t *r;
  ngx_http_mruby_event_conf_t *conf;

  // the scan
  unsigned line : 2;
  unsigned field : 2;
  // the last line ended with CR: a LF that follows ends no line
  unsigned cr : 1;
  // the bytes of the byte order mark seen at the start, and whether the
  // start is behind
  unsigned bom : 2;
  unsigned bom_done : 1;
  // a buffer could not be allocated or read: the rest passes unread
  unsigned failed : 1;
  // the code runs: a call of the filter from it passes its buffers on
  unsigned running : 1;
  // a filter with change ended the response (ngx_http_mruby_event_end_t)
  unsigned end : 2;
  // the header filter refused the response, and no other header came since: no
  // body passes
  unsigned refused : 1;
  // another response of the request took the place of the one that is read
  unsigned replaced : 1;
  size_t fname_len;
  u_char fname[6];

  // the event that the scan is in
  unsigned type_set : 1;
  unsigned type_long : 1;
  unsigned type_listed : 1;
  unsigned has_data : 1;
  // the data of the line is copied
  unsigned copying : 1;
  // every data line of the event is copied
  unsigned complete : 1;
  unsigned oversize : 1;
  size_t type_len;
  u_char type[NGX_HTTP_MRUBY_EVENT_NAME_MAX];
  u_char *data;
  size_t data_len;
  size_t data_cap;

  // what the variables give
  ngx_uint_t count;
  size_t last_len;
  u_char last[NGX_HTTP_MRUBY_EVENT_NAME_MAX];
  unsigned first_set : 1;
  unsigned oversize_set : 1;
  ngx_msec_t first;
  size_t oversize_len;
  u_char oversize_name[NGX_HTTP_MRUBY_EVENT_NAME_MAX];

  // the listed events that the call completed (ngx_http_mruby_event_t)
  ngx_array_t pending;
  // the buffers for the data of the next events (ngx_http_mruby_event_buf_t)
  ngx_array_t spare;
  // the event that the code runs for, and its JSON check
  ngx_http_mruby_event_t *current;
  struct ngx_http_mrb_json_index_s *json;
  unsigned json_fresh : 1;

  // of a filter with change, otherwise NULL
  struct ngx_http_mruby_event_edit_s *edit;
} ngx_http_mruby_event_state_t;

static ngx_http_output_header_filter_pt ngx_http_mruby_event_next_header_filter;
static ngx_http_output_body_filter_pt ngx_http_mruby_event_next_body_filter;

static ngx_str_t ngx_http_mruby_event_message = ngx_string("message");

static void ngx_http_mruby_event_edit_free(struct ngx_http_mruby_event_edit_s *ed);

/* The directive */

static ngx_flag_t ngx_http_mruby_event_param(ngx_str_t *arg)
{
  return ngx_strncmp(arg->data, "events=", sizeof("events=") - 1) == 0 ||
         ngx_strncmp(arg->data, "max_size=", sizeof("max_size=") - 1) == 0 ||
         ngx_strncmp(arg->data, "on_error=", sizeof("on_error=") - 1) == 0;
}

static char *ngx_http_mruby_event_names(ngx_conf_t *cf, ngx_http_mruby_event_conf_t *ec, ngx_str_t *arg)
{
  u_char *p, *last, *comma;
  ngx_str_t *name;

  p = arg->data + sizeof("events=") - 1;
  last = arg->data + arg->len;
  for (;;) {
    comma = ngx_strlchr(p, last, ',');
    if (comma == NULL) {
      comma = last;
    }
    if (comma == p || comma - p > NGX_HTTP_MRUBY_EVENT_NAME_MAX) {
      ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "an event name in \"%V\" is empty or longer than %d bytes", arg,
                         NGX_HTTP_MRUBY_EVENT_NAME_MAX);
      return NGX_CONF_ERROR;
    }
    name = ngx_array_push(ec->events);
    if (name == NULL) {
      return NGX_CONF_ERROR;
    }
    name->data = p;
    name->len = comma - p;
    if (name->len == ngx_http_mruby_event_message.len &&
        ngx_strncmp(name->data, ngx_http_mruby_event_message.data, name->len) == 0) {
      ec->message = 1;
    }
    if (comma == last) {
      return NGX_CONF_OK;
    }
    p = comma + 1;
  }
}

/*
 * mruby_output_event_filter PATH [cache] events=NAME[,NAME...]
 *                           [max_size=SIZE] [change] [on_error=stop|pass]
 * mruby_output_event_filter_code CODE events=NAME[,NAME...]
 *                                [max_size=SIZE] [change] [on_error=stop|pass]
 *
 * The code comes first, as for the other filters (ngx_mrb_code_set reads it
 * from the first arguments), and the parameters after it. The first argument
 * is the code also when it is the word "change".
 */
char *ngx_http_mruby_event_filter_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;
  ngx_http_mruby_event_conf_t *ec;
  code_type_t form = NGX_MRB_CODE_FORM_OF(cmd);
  ngx_str_t *value = cf->args->elts;
  ngx_uint_t i, code_args, nelts;
  ngx_flag_t events = 0, size = 0, on_error = 0;
  ssize_t max_size;
  char *rv;

  for (code_args = 1; code_args < cf->args->nelts; code_args++) {
    if (ngx_http_mruby_event_param(&value[code_args]) ||
        (code_args > 1 && ngx_strcmp(value[code_args].data, "change") == 0)) {
      break;
    }
  }
  if (code_args == 1) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "\"%V\" needs the %s first", &cmd->name,
                       form == NGX_MRB_CODE_TYPE_FILE ? "path of a script" : "code");
    return NGX_CONF_ERROR;
  }
  if (code_args > (form == NGX_MRB_CODE_TYPE_FILE ? 3 : 2)) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "invalid parameter \"%V\"", &value[code_args - 1]);
    return NGX_CONF_ERROR;
  }

  ec = ngx_pcalloc(cf->pool, sizeof(ngx_http_mruby_event_conf_t));
  if (ec == NULL) {
    return NGX_CONF_ERROR;
  }
  ec->events = ngx_array_create(cf->pool, 4, sizeof(ngx_str_t));
  if (ec->events == NULL) {
    return NGX_CONF_ERROR;
  }
  ec->max_size = NGX_HTTP_MRUBY_EVENT_MAX_SIZE_DEFAULT;
  ec->pass_unchecked = NGX_HTTP_MRUBY_EVENT_PASS_UNCHECKED_DEFAULT;
  ec->form = form;

  for (i = code_args; i < cf->args->nelts; i++) {
    if (ngx_strncmp(value[i].data, "events=", sizeof("events=") - 1) == 0 && !events) {
      events = 1;
      if (ngx_http_mruby_event_names(cf, ec, &value[i]) != NGX_CONF_OK) {
        return NGX_CONF_ERROR;
      }
      continue;
    }
    if (ngx_strncmp(value[i].data, "max_size=", sizeof("max_size=") - 1) == 0 && !size) {
      ngx_str_t s;

      size = 1;
      s.data = value[i].data + sizeof("max_size=") - 1;
      s.len = value[i].len - (sizeof("max_size=") - 1);
      max_size = ngx_parse_size(&s);
      if (max_size == NGX_ERROR || max_size == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "invalid size in \"%V\"", &value[i]);
        return NGX_CONF_ERROR;
      }
      ec->max_size = (size_t)max_size;
      continue;
    }
    if (ngx_strcmp(value[i].data, "change") == 0 && !ec->change) {
      ec->change = 1;
      continue;
    }
    if (ngx_strncmp(value[i].data, "on_error=", sizeof("on_error=") - 1) == 0 && !on_error) {
      u_char *v = value[i].data + sizeof("on_error=") - 1;

      on_error = 1;
      if (ngx_strcmp(v, "stop") == 0) {
        ec->pass_unchecked = 0;
      } else if (ngx_strcmp(v, "pass") == 0) {
        ec->pass_unchecked = 1;
      } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "invalid value in \"%V\", it must be \"stop\" or \"pass\"", &value[i]);
        return NGX_CONF_ERROR;
      }
      continue;
    }
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "invalid parameter \"%V\"", &value[i]);
    return NGX_CONF_ERROR;
  }
  if (!events) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "\"%V\" needs \"events=\" with the names of the events for the code",
                       &cmd->name);
    return NGX_CONF_ERROR;
  }
  if (on_error && !ec->change) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "\"on_error=\" of \"%V\" needs \"change\"", &cmd->name);
    return NGX_CONF_ERROR;
  }

  /* mmcf->state is initialized in ngx_http_mruby_create_main_conf() */
  mlcf->state = mmcf->state;

  nelts = cf->args->nelts;
  cf->args->nelts = code_args;
  rv = ngx_mrb_code_set(cf, mmcf->state->mrb, &mlcf->code[NGX_HTTP_MRUBY_CODE_EVENT_FILTER][form], form, MODULE_NAME,
                        __func__);
  cf->args->nelts = nelts;
  if (rv != NGX_CONF_OK) {
    return rv;
  }

  mmcf->uses[NGX_HTTP_MRUBY_CODE_EVENT_FILTER][form] = 1;
  // the later event filter directive of a location sets the settings
  mlcf->event_filter = ec;

  return NGX_CONF_OK;
}

/* The state of a response */

// marks the state in the cleanups of the request pool, where the filter
// finds it when the module context was replaced, and frees the buffers of
// the data, which are not in the pool
static void ngx_http_mruby_event_cleanup(void *data)
{
  ngx_http_mruby_event_state_t *st = data;
  ngx_http_mruby_event_t *ev;
  ngx_http_mruby_event_buf_t *spare;
  ngx_uint_t i;

  if (st->data != NULL) {
    ngx_free(st->data);
    st->data = NULL;
  }
  ev = st->pending.elts;
  for (i = 0; i < st->pending.nelts; i++) {
    if (ev[i].data != NULL) {
      ngx_free(ev[i].data);
    }
  }
  st->pending.nelts = 0;
  spare = st->spare.elts;
  for (i = 0; i < st->spare.nelts; i++) {
    ngx_free(spare[i].data);
  }
  st->spare.nelts = 0;
  if (st->edit != NULL) {
    ngx_http_mruby_event_edit_free(st->edit);
  }
}

static ngx_http_mruby_event_state_t *ngx_http_mruby_event_find(ngx_http_request_t *r)
{
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  ngx_http_mruby_event_state_t *st;
  ngx_pool_cleanup_t *cln;

  if (ctx != NULL && ctx->event != NULL && ctx->event->r == r) {
    return ctx->event;
  }
  // the newest cleanup comes first: a second header of the same request
  // (which nginx does not send) would find its own state
  for (cln = r->pool->cleanup; cln != NULL; cln = cln->next) {
    if (cln->handler != ngx_http_mruby_event_cleanup) {
      continue;
    }
    st = cln->data;
    if (st->r == r) {
      if (ctx != NULL) {
        ctx->event = st;
      }
      return st;
    }
  }
  return NULL;
}

// whether the media type of the response is type, whatever its parameters
static ngx_flag_t ngx_http_mruby_event_is_type(ngx_http_request_t *r, const char *type, size_t type_len)
{
  u_char *p = r->headers_out.content_type.data;
  size_t len = r->headers_out.content_type.len;
  size_t n = 0;

  while (n < len && p[n] != ';' && p[n] != ' ' && p[n] != '\t') {
    n++;
  }
  return n == type_len && ngx_strncasecmp(p, (u_char *)type, n) == 0;
}

static ngx_flag_t ngx_http_mruby_event_is_stream(ngx_http_request_t *r)
{
  return ngx_http_mruby_event_is_type(r, "text/event-stream", sizeof("text/event-stream") - 1);
}

static ngx_flag_t ngx_http_mruby_event_listed(ngx_http_mruby_event_conf_t *ec, u_char *name, size_t len)
{
  ngx_str_t *names = ec->events->elts;
  ngx_uint_t i;

  for (i = 0; i < ec->events->nelts; i++) {
    if (names[i].len == len && ngx_memcmp(names[i].data, name, len) == 0) {
      return 1;
    }
  }
  return 0;
}

static void ngx_http_mruby_event_fail(ngx_http_mruby_event_state_t *st, const char *what)
{
  if (st->edit != NULL) {
    // the scan of a filter with change says it for the event
    st->failed = 1;
    return;
  }
  ngx_log_error(NGX_LOG_ERR, st->r->connection->log, 0,
                "%s ERROR: the event filter %s; the rest of the response passes unread", MODULE_NAME, what);
  st->failed = 1;
}

/* The data of the event */

// appends n bytes to the data; NGX_ERROR when a buffer cannot be allocated
static ngx_int_t ngx_http_mruby_event_append(ngx_http_mruby_event_state_t *st, u_char *p, size_t n)
{
  ngx_http_mruby_event_buf_t *spare;
  size_t need = st->data_len + n;
  size_t cap;
  u_char *data;

  if (need > st->data_cap) {
    if (st->data == NULL && st->spare.nelts > 0) {
      spare = st->spare.elts;
      st->spare.nelts--;
      st->data = spare[st->spare.nelts].data;
      st->data_cap = spare[st->spare.nelts].cap;
    }
    if (need > st->data_cap) {
      cap = ngx_max(st->data_cap * 2, NGX_HTTP_MRUBY_EVENT_DATA_FIRST);
      cap = ngx_max(cap, need);
      cap = ngx_min(cap, st->conf->max_size + 1);
      // outside the request pool, which keeps a small allocation until the
      // request ends: a stream of many large events would leave the smaller
      // steps of each one there. The cleanup of the state frees what is
      // left when the request ends.
      data = ngx_alloc(cap, st->r->connection->log);
      if (data == NULL) {
        return NGX_ERROR;
      }
      if (st->data_len > 0) {
        ngx_memcpy(data, st->data, st->data_len);
      }
      if (st->data != NULL) {
        ngx_free(st->data);
      }
      st->data = data;
      st->data_cap = cap;
    }
  }
  ngx_memcpy(st->data + st->data_len, p, n);
  st->data_len = need;
  return NGX_OK;
}

/*
 * The bytes of the value of a data line (lf 0) or the LF after it (lf 1).
 * The data that Ruby gets is the data without its last LF, so a value takes
 * the data past max_size when the data would then be longer than max_size,
 * and a LF when the data had max_size bytes before it.
 */
static void ngx_http_mruby_event_data(ngx_http_mruby_event_state_t *st, u_char *p, size_t n, ngx_flag_t lf)
{
  if (!st->copying) {
    return;
  }
  if (st->data_len + n > st->conf->max_size + (lf ? 1 : 0)) {
    st->oversize = 1;
    st->copying = 0;
    return;
  }
  if (ngx_http_mruby_event_append(st, p, n) != NGX_OK) {
    ngx_http_mruby_event_fail(st, "failed to allocate a buffer for the data of an event");
  }
}

static void ngx_http_mruby_event_reset(ngx_http_mruby_event_state_t *st)
{
  st->type_set = 0;
  st->type_long = 0;
  st->type_listed = 0;
  st->type_len = 0;
  st->has_data = 0;
  st->copying = 0;
  st->complete = 1;
  st->oversize = 0;
  st->data_len = 0;
}

// the name of the event that ends, which the variables get; whether it is
// listed
static ngx_inline ngx_flag_t ngx_http_mruby_event_named(ngx_http_mruby_event_state_t *st, u_char **np, size_t *lenp)
{
  ngx_http_request_t *r = st->r;
  u_char *name;
  size_t len;

  if (st->type_set && st->type_len > 0) {
    name = st->type;
    len = st->type_len;
  } else {
    name = ngx_http_mruby_event_message.data;
    len = ngx_http_mruby_event_message.len;
  }
  *np = name;
  *lenp = len;

  st->count++;
  ngx_memcpy(st->last, name, len);
  st->last_len = len;
  if (st->count == 1 && r->upstream != NULL) {
    st->first = ngx_current_msec - r->upstream->start_time;
    st->first_set = 1;
  }
  return st->type_set ? st->type_listed : st->conf->message;
}

// an empty line: the end of the event
static void ngx_http_mruby_event_dispatch(ngx_http_mruby_event_state_t *st)
{
  ngx_http_request_t *r = st->r;
  ngx_http_mruby_event_t *ev;
  u_char *name;
  size_t len;

  if (!st->has_data) {
    ngx_http_mruby_event_reset(st);
    return;
  }

  if (ngx_http_mruby_event_named(st, &name, &len)) {
    if (st->oversize) {
      ngx_memcpy(st->oversize_name, name, len);
      st->oversize_len = len;
      st->oversize_set = 1;
      ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                    "%s INFO: the data of the event \"%*s\" is larger than max_size %uz; it is not given to Ruby",
                    MODULE_NAME, len, name, st->conf->max_size);
    } else if (!st->complete) {
      // a data line came while the event had another name
      ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                    "%s INFO: the event \"%*s\" got its name after a data line of another name; it is not given to "
                    "Ruby",
                    MODULE_NAME, len, name);
    } else {
      ev = ngx_array_push(&st->pending);
      if (ev == NULL) {
        ngx_http_mruby_event_fail(st, "failed to allocate a listed event");
        return;
      }
      ev->data = st->data;
      ev->len = st->data_len - 1;
      ev->cap = st->data_cap;
      ev->name_len = len;
      ngx_memcpy(ev->name, name, len);
      st->data = NULL;
      st->data_cap = 0;
    }
  }

  ngx_http_mruby_event_reset(st);
}

/* The scan */

// the first CR or LF from p to end, or end
static ngx_inline u_char *ngx_http_mruby_event_eol(u_char *p, u_char *end)
{
  uint64_t v, lf, cr;

  while (end - p >= 8) {
    ngx_memcpy(&v, p, 8);
    lf = v ^ (NGX_HTTP_MRUBY_EVENT_ONES * '\n');
    cr = v ^ (NGX_HTTP_MRUBY_EVENT_ONES * '\r');
    if ((((lf - NGX_HTTP_MRUBY_EVENT_ONES) & ~lf) | ((cr - NGX_HTTP_MRUBY_EVENT_ONES) & ~cr)) &
        NGX_HTTP_MRUBY_EVENT_HIGH) {
      break;
    }
    p += 8;
  }
  while (p < end && *p != '\n' && *p != '\r') {
    p++;
  }
  return p;
}

// the name of the field is complete: what its value is for
static void ngx_http_mruby_event_field_begin(ngx_http_mruby_event_state_t *st)
{
  if (st->fname_len == 5 && ngx_memcmp(st->fname, "event", 5) == 0) {
    st->field = NGX_HTTP_MRUBY_EVENT_FIELD_EVENT;
    st->type_len = 0;
    st->type_long = 0;
  } else if (st->fname_len == 4 && ngx_memcmp(st->fname, "data", 4) == 0) {
    st->field = NGX_HTTP_MRUBY_EVENT_FIELD_DATA;
    st->has_data = 1;
    // before an event field the name may still become a listed one
    st->copying = !st->oversize && (!st->type_set || st->type_listed);
    if (!st->copying && !st->oversize) {
      st->complete = 0;
    }
  } else {
    st->field = NGX_HTTP_MRUBY_EVENT_FIELD_OTHER;
  }
}

static void ngx_http_mruby_event_value(ngx_http_mruby_event_state_t *st, u_char *p, size_t n)
{
  size_t room;

  if (n == 0) {
    return;
  }
  if (st->field == NGX_HTTP_MRUBY_EVENT_FIELD_DATA) {
    ngx_http_mruby_event_data(st, p, n, 0);
  } else if (st->field == NGX_HTTP_MRUBY_EVENT_FIELD_EVENT) {
    room = NGX_HTTP_MRUBY_EVENT_NAME_MAX - st->type_len;
    if (n > room) {
      st->type_long = 1;
      n = room;
    }
    ngx_memcpy(st->type + st->type_len, p, n);
    st->type_len += n;
  }
}

// the line of the field ended
static void ngx_http_mruby_event_field_end(ngx_http_mruby_event_state_t *st)
{
  if (st->field == NGX_HTTP_MRUBY_EVENT_FIELD_DATA) {
    ngx_http_mruby_event_data(st, (u_char *)"\n", 1, 1);
  } else if (st->field == NGX_HTTP_MRUBY_EVENT_FIELD_EVENT) {
    st->type_set = 1;
    if (st->type_long) {
      st->type_listed = 0;
    } else if (st->type_len == 0) {
      st->type_listed = st->conf->message;
    } else {
      st->type_listed = ngx_http_mruby_event_listed(st->conf, st->type, st->type_len);
    }
  }
  st->field = NGX_HTTP_MRUBY_EVENT_FIELD_OTHER;
}

static void ngx_http_mruby_event_scan(ngx_http_mruby_event_state_t *st, u_char *p, u_char *end)
{
  u_char c, *q;

  while (p < end && !st->failed) {
    switch (st->line) {
    case NGX_HTTP_MRUBY_EVENT_LINE_START:
      if (st->cr) {
        st->cr = 0;
        if (*p == '\n') {
          p++;
          continue;
        }
      }
      c = *p;
      if (c == '\n' || c == '\r') {
        ngx_http_mruby_event_dispatch(st);
        st->cr = c == '\r';
        p++;
        continue;
      }
      st->fname_len = 0;
      st->line = NGX_HTTP_MRUBY_EVENT_LINE_NAME;
      /* fall through */

    case NGX_HTTP_MRUBY_EVENT_LINE_NAME:
      while (p < end) {
        c = *p++;
        if (c == ':') {
          ngx_http_mruby_event_field_begin(st);
          st->line = NGX_HTTP_MRUBY_EVENT_LINE_VALUE_START;
          break;
        }
        if (c == '\n' || c == '\r') {
          // a field without a ':' has an empty value
          ngx_http_mruby_event_field_begin(st);
          ngx_http_mruby_event_field_end(st);
          st->cr = c == '\r';
          st->line = NGX_HTTP_MRUBY_EVENT_LINE_START;
          break;
        }
        if (st->fname_len < sizeof(st->fname)) {
          st->fname[st->fname_len++] = c;
        } else {
          // longer than every name that the filter reads
          st->fname_len = sizeof(st->fname) + 1;
        }
      }
      continue;

    case NGX_HTTP_MRUBY_EVENT_LINE_VALUE_START:
      st->line = NGX_HTTP_MRUBY_EVENT_LINE_VALUE;
      if (*p == ' ') {
        p++;
        continue;
      }
      /* fall through */

    case NGX_HTTP_MRUBY_EVENT_LINE_VALUE:
      q = ngx_http_mruby_event_eol(p, end);
      ngx_http_mruby_event_value(st, p, q - p);
      if (q == end) {
        p = end;
        continue;
      }
      ngx_http_mruby_event_field_end(st);
      st->cr = *q == '\r';
      st->line = NGX_HTTP_MRUBY_EVENT_LINE_START;
      p = q + 1;
      continue;
    }
  }
}

static void ngx_http_mruby_event_feed(ngx_http_mruby_event_state_t *st, u_char *p, u_char *end)
{
  static u_char bom[] = {0xef, 0xbb, 0xbf};

  while (!st->bom_done && p < end) {
    if (*p == bom[st->bom]) {
      p++;
      if (++st->bom == sizeof(bom)) {
        st->bom_done = 1;
      }
      continue;
    }
    // not a byte order mark: the bytes that looked like one start the stream
    st->bom_done = 1;
    if (st->bom > 0) {
      ngx_http_mruby_event_scan(st, bom, bom + st->bom);
    }
  }
  if (p < end) {
    ngx_http_mruby_event_scan(st, p, end);
  }
}

/* The filter with change */

/*
 * An event is held from its first field line, until the filter knows what
 * becomes of it: an event field gives it a name that is not listed, and it
 * goes on from there as it comes; or its empty line ends it, and it goes on,
 * or the code runs for it first. A comment before the first field goes on at
 * once, and so does an event without a name so far that is larger than
 * max_size, when message is not listed.
 *
 * What goes on unchanged goes on in parts of the buffers that came, without a
 * copy. A buffer that came counts as read when its last part was sent, so
 * nginx uses it no sooner. The bytes of a held event at the end of a buffer
 * are copied, because nginx uses the buffer again. That copy and what the
 * code writes are in blocks outside the request pool, which would keep them
 * until the request ends; the state has every block that is not in the
 * output, so an exception in the code leaves none behind, and the cleanup of
 * the state frees them all.
 *
 * While output waits for a slow client, new input stays unread, with a bit
 * in r->buffered, so that nginx stops reading the upstream.
 */

// bytes outside the request pool
typedef struct {
  u_char *data;
  size_t len;
  size_t cap;
} ngx_http_mruby_event_block_t;

// what the code decided about its event
typedef enum {
  NGX_HTTP_MRUBY_EVENT_SEND = 0,
  NGX_HTTP_MRUBY_EVENT_REPLACE,
  NGX_HTTP_MRUBY_EVENT_DELETE,
  NGX_HTTP_MRUBY_EVENT_FINISH
} ngx_http_mruby_event_action_t;

typedef struct ngx_http_mruby_event_edit_s {
  // the scan is in an event: its first field line started
  unsigned open : 1;
  // that event goes on as it comes
  unsigned released : 1;
  // it goes on after a failure with on_error=pass, which the log has
  unsigned unchecked : 1;
  // the last event was not sent and ended with CR: a LF that comes next is
  // the rest of its last line end
  unsigned skip_lf : 1;
  // the next filter got bytes, or the header, without a flush after them
  unsigned unflushed : 1;
  // the end of the response, after #finish or a failure, was flushed
  unsigned flushed : 1;
  // an allocation failed in a method of Nginx::Filter::Event
  unsigned nomem : 1;
  // ngx_http_mruby_event_action_t
  unsigned action : 2;

  // the bytes of the event so far, with its field names and line ends
  size_t size;
  // the bytes of the held event from the buffers before this one
  ngx_http_mruby_event_block_t held;

  // the buffer that is read
  ngx_buf_t *buf;
  // its first byte that is neither in the output nor dropped
  u_char *pass;
  // its first byte of the event, of a held event
  u_char *hold;
  // the last part of it in the output
  ngx_buf_t *part;

  // the event that the code runs for, and all its bytes
  ngx_http_mruby_event_t event;
  u_char *raw;
  size_t raw_len;
  // what the code sends before the event, and in its place
  ngx_http_mruby_event_block_t before;
  ngx_http_mruby_event_block_t instead;

  // the output of this call, and its last buffer
  ngx_chain_t *out;
  ngx_chain_t **last_out;
  ngx_buf_t *tail;
  // the output that the next filters did not send yet
  ngx_chain_t *busy;
  // links with buffers to use again
  ngx_chain_t *free;
  // the bytes of the blocks in out and busy
  size_t waiting;
  // blocks to use again
  ngx_http_mruby_event_block_t blocks[NGX_HTTP_MRUBY_EVENT_BLOCKS_KEEP];
  ngx_uint_t nblocks;
  // input that waits for the output before it
  ngx_chain_t *in;
} ngx_http_mruby_event_edit_t;

/* Its blocks */

static void ngx_http_mruby_event_block_free(ngx_http_mruby_event_block_t *bl)
{
  if (bl->data != NULL) {
    ngx_free(bl->data);
  }
  bl->data = NULL;
  bl->len = 0;
  bl->cap = 0;
}

// an empty block of n bytes or more in bl, which has none
static ngx_int_t ngx_http_mruby_event_block_get(ngx_http_mruby_event_state_t *st, ngx_http_mruby_event_block_t *bl,
                                                size_t n)
{
  ngx_http_mruby_event_edit_t *ed = st->edit;
  ngx_uint_t i;

  for (i = ed->nblocks; i > 0; i--) {
    if (ed->blocks[i - 1].cap >= n) {
      *bl = ed->blocks[i - 1];
      bl->len = 0;
      ed->blocks[i - 1] = ed->blocks[--ed->nblocks];
      return NGX_OK;
    }
  }
  n = ngx_max(n, NGX_HTTP_MRUBY_EVENT_BLOCK_MIN);
  bl->data = ngx_alloc(n, st->r->connection->log);
  if (bl->data == NULL) {
    return NGX_ERROR;
  }
  bl->len = 0;
  bl->cap = n;
  return NGX_OK;
}

// the block in bl is not needed any more
static void ngx_http_mruby_event_block_put(ngx_http_mruby_event_edit_t *ed, ngx_http_mruby_event_block_t *bl)
{
  if (bl->data != NULL && bl->cap <= NGX_HTTP_MRUBY_EVENT_BLOCK_KEEP &&
      ed->nblocks < NGX_HTTP_MRUBY_EVENT_BLOCKS_KEEP) {
    ed->blocks[ed->nblocks++] = *bl;
    bl->data = NULL;
  }
  ngx_http_mruby_event_block_free(bl);
}

// room for n more bytes in bl. A block that grows doubles, up to most bytes
// when most is not 0 and is enough.
static ngx_int_t ngx_http_mruby_event_block_room(ngx_http_mruby_event_state_t *st, ngx_http_mruby_event_block_t *bl,
                                                 size_t n, size_t most)
{
  ngx_http_mruby_event_block_t bigger;
  size_t cap;

  if (bl->cap - bl->len >= n) {
    return NGX_OK;
  }
  cap = bl->cap * 2;
  if (most != 0 && cap > most) {
    cap = most;
  }
  if (ngx_http_mruby_event_block_get(st, &bigger, ngx_max(cap, bl->len + n)) != NGX_OK) {
    return NGX_ERROR;
  }
  if (bl->len > 0) {
    ngx_memcpy(bigger.data, bl->data, bl->len);
    bigger.len = bl->len;
  }
  ngx_http_mruby_event_block_put(st->edit, bl);
  *bl = bigger;
  return NGX_OK;
}

static void ngx_http_mruby_event_block_add(ngx_http_mruby_event_block_t *bl, u_char *p, size_t n)
{
  ngx_memcpy(bl->data + bl->len, p, n);
  bl->len += n;
}

// copies n more bytes of the event to the held ones
static ngx_int_t ngx_http_mruby_event_edit_hold(ngx_http_mruby_event_state_t *st, u_char *p, size_t n)
{
  ngx_http_mruby_event_edit_t *ed = st->edit;

  // a held event has at most max_size bytes, the line that may still name
  // it, and an empty line
  if (ngx_http_mruby_event_block_room(st, &ed->held, n, st->conf->max_size + NGX_HTTP_MRUBY_EVENT_NAME_MAX + 16) !=
      NGX_OK) {
    return NGX_ERROR;
  }
  ngx_http_mruby_event_block_add(&ed->held, p, n);
  return NGX_OK;
}

static void ngx_http_mruby_event_edit_free_chain(ngx_chain_t *cl)
{
  for (; cl != NULL; cl = cl->next) {
    if (cl->buf->start != NULL) {
      ngx_free(cl->buf->start);
      cl->buf->start = NULL;
    }
  }
}

static void ngx_http_mruby_event_edit_free(ngx_http_mruby_event_edit_t *ed)
{
  ngx_http_mruby_event_block_free(&ed->held);
  ngx_http_mruby_event_block_free(&ed->before);
  ngx_http_mruby_event_block_free(&ed->instead);
  while (ed->nblocks > 0) {
    ngx_http_mruby_event_block_free(&ed->blocks[--ed->nblocks]);
  }
  ngx_http_mruby_event_edit_free_chain(ed->busy);
  ed->busy = NULL;
  ngx_http_mruby_event_edit_free_chain(ed->out);
  ed->out = NULL;
}

/* Its output */

// a new buffer at the end of the output
static ngx_buf_t *ngx_http_mruby_event_edit_out(ngx_http_mruby_event_state_t *st)
{
  ngx_http_mruby_event_edit_t *ed = st->edit;
  ngx_chain_t *cl = ngx_chain_get_free_buf(st->r->pool, &ed->free);

  if (cl == NULL) {
    return NULL;
  }
  ngx_memzero(cl->buf, sizeof(ngx_buf_t));
  cl->buf->tag = (ngx_buf_tag_t)&ngx_http_mruby_module;
  cl->next = NULL;
  *ed->last_out = cl;
  ed->last_out = &cl->next;
  ed->tail = cl->buf;
  return cl->buf;
}

// the bytes of the buffer that is read up to end go on
static ngx_int_t ngx_http_mruby_event_edit_pass(ngx_http_mruby_event_state_t *st, u_char *end)
{
  ngx_http_mruby_event_edit_t *ed = st->edit;
  ngx_buf_t *b;

  if (end == ed->pass) {
    return NGX_OK;
  }
  b = ngx_http_mruby_event_edit_out(st);
  if (b == NULL) {
    return NGX_ERROR;
  }
  b->pos = ed->pass;
  b->last = end;
  b->memory = 1;
  b->recycled = ed->buf->recycled;
  ed->part = b;
  ed->pass = end;
  return NGX_OK;
}

// the block in bl goes on
static ngx_int_t ngx_http_mruby_event_edit_block(ngx_http_mruby_event_state_t *st, ngx_http_mruby_event_block_t *bl)
{
  ngx_http_mruby_event_edit_t *ed = st->edit;
  ngx_buf_t *b = ngx_http_mruby_event_edit_out(st);

  if (b == NULL) {
    return NGX_ERROR;
  }
  b->start = bl->data;
  b->pos = bl->data;
  b->last = bl->data + bl->len;
  b->end = bl->data + bl->cap;
  b->temporary = 1;
  b->recycled = ed->buf->recycled;
  ed->waiting += bl->cap;
  bl->data = NULL;
  bl->len = 0;
  bl->cap = 0;
  return NGX_OK;
}

// takes back what the next filters sent
static void ngx_http_mruby_event_edit_reclaim(ngx_http_mruby_event_state_t *st)
{
  ngx_http_mruby_event_edit_t *ed = st->edit;
  ngx_http_mruby_event_block_t bl;
  ngx_chain_t *cl;
  ngx_buf_t *b;

  while (ed->busy != NULL) {
    cl = ed->busy;
    b = cl->buf;
    if (ngx_buf_size(b) != 0) {
      break;
    }
    ed->busy = cl->next;
    if (b->shadow != NULL) {
      // the last part of a buffer that came
      b->shadow->pos = b->shadow->last;
    }
    if (b->start != NULL) {
      bl.data = b->start;
      bl.len = 0;
      bl.cap = b->end - b->start;
      ed->waiting -= bl.cap;
      b->start = NULL;
      ngx_http_mruby_event_block_put(ed, &bl);
    }
    if (ngx_buf_in_memory(b)) {
      cl->next = ed->free;
      ed->free = cl;
    } else {
      // the next filters may still have an empty buffer, so it is not used
      // again (as in nginx's sub filter)
      ngx_free_chain(st->r->pool, cl);
    }
  }
}

static ngx_int_t ngx_http_mruby_event_edit_send(ngx_http_mruby_event_state_t *st)
{
  ngx_http_mruby_event_edit_t *ed = st->edit;
  ngx_chain_t **last;
  ngx_chain_t *out = ed->out;
  ngx_int_t rc;

  if (out == NULL) {
    return NGX_OK;
  }
  // The write filter of nginx also sends a recycled buffer, as those of
  // proxy_buffering are, but the TLS layer keeps it until a flush.
  ed->unflushed = !(ed->tail->flush || ed->tail->last_buf);

  for (last = &ed->busy; *last != NULL; last = &(*last)->next) {
    /* void */
  }
  *last = out;
  ed->out = NULL;
  ed->last_out = &ed->out;
  ed->tail = NULL;

  rc = ngx_http_mruby_event_next_body_filter(st->r, out);
  ngx_http_mruby_event_edit_reclaim(st);
  return rc;
}

/* Its decisions */

// the name of the event so far
static void ngx_http_mruby_event_edit_name(ngx_http_mruby_event_state_t *st, ngx_str_t *name)
{
  if (st->type_len > 0) {
    name->data = st->type;
    name->len = st->type_len;
  } else {
    *name = ngx_http_mruby_event_message;
  }
}

// the event goes on as it comes
static ngx_int_t ngx_http_mruby_event_edit_release(ngx_http_mruby_event_state_t *st)
{
  ngx_http_mruby_event_edit_t *ed = st->edit;

  ed->released = 1;
  return ed->held.len > 0 ? ngx_http_mruby_event_edit_block(st, &ed->held) : NGX_OK;
}

// the filter cannot check the event
static ngx_int_t ngx_http_mruby_event_edit_fail(ngx_http_mruby_event_state_t *st, const char *why)
{
  ngx_http_mruby_event_edit_t *ed = st->edit;
  ngx_str_t name;

  ngx_http_mruby_event_edit_name(st, &name);
  ngx_log_error(NGX_LOG_ERR, st->r->connection->log, 0,
                "%s ERROR: the event filter cannot check the event \"%V\": %s; %s", MODULE_NAME, &name, why,
                st->conf->pass_unchecked ? "the event goes on as it came (on_error=pass)"
                                         : "the response ends as an incomplete one (on_error=stop)");

  // nothing more of its data is copied
  st->failed = 0;
  st->oversize = 1;
  st->copying = 0;

  if (st->conf->pass_unchecked) {
    ed->unchecked = 1;
    return ed->released ? NGX_OK : ngx_http_mruby_event_edit_release(st);
  }

  st->end = NGX_HTTP_MRUBY_EVENT_END_ERROR;
  if (ed->released || ed->held.len > 0) {
    return NGX_OK;
  }
  // the events before it
  return ngx_http_mruby_event_edit_pass(st, ed->hold);
}

// after each line, or part of a line, of a held event
static ngx_int_t ngx_http_mruby_event_edit_check(ngx_http_mruby_event_state_t *st)
{
  ngx_http_mruby_event_edit_t *ed = st->edit;

  if (st->failed) {
    return ngx_http_mruby_event_edit_fail(st, "no memory for its data");
  }
  if (st->type_long || (st->type_set && !st->type_listed)) {
    return ngx_http_mruby_event_edit_release(st);
  }
  if (ed->size <= st->conf->max_size) {
    return NGX_OK;
  }
  // a line that may still name the event is read to its end first, so that
  // the result does not depend on how the stream was split into buffers; it
  // is short, or it ends in type_long
  if ((st->line == NGX_HTTP_MRUBY_EVENT_LINE_NAME && st->fname_len < sizeof(st->fname)) ||
      (st->line != NGX_HTTP_MRUBY_EVENT_LINE_START && st->field == NGX_HTTP_MRUBY_EVENT_FIELD_EVENT)) {
    return NGX_OK;
  }
  if (st->type_set || st->conf->message) {
    ngx_str_t name;

    ngx_http_mruby_event_edit_name(st, &name);
    ngx_memcpy(st->oversize_name, name.data, name.len);
    st->oversize_len = name.len;
    st->oversize_set = 1;
    return ngx_http_mruby_event_edit_fail(st, "it is larger than max_size");
  }
  st->oversize = 1;
  st->copying = 0;
  return ngx_http_mruby_event_edit_release(st);
}

// runs the code for the event, whose bytes in the buffer end at end
static ngx_int_t ngx_http_mruby_event_edit_run(ngx_http_mruby_event_state_t *st, u_char *name, size_t len, u_char *end)
{
  ngx_http_mruby_event_edit_t *ed = st->edit;
  ngx_http_mruby_event_t *ev = &ed->event;
  ngx_flag_t joined = ed->held.len > 0;
  ngx_int_t rc;
  size_t n;

  if (joined) {
    if (ngx_http_mruby_event_edit_hold(st, ed->hold, end - ed->hold) != NGX_OK) {
      return ngx_http_mruby_event_edit_fail(st, "no memory to hold it");
    }
    // nothing of the buffer before the event waits: the event began in an
    // earlier buffer
    ed->pass = end;
    ed->raw = ed->held.data;
    ed->raw_len = ed->held.len;
  } else {
    ed->raw = ed->hold;
    ed->raw_len = end - ed->hold;
  }

  ev->data = st->data;
  ev->len = st->data_len - 1;
  ev->name_len = len;
  ngx_memcpy(ev->name, name, len);
  ed->action = NGX_HTTP_MRUBY_EVENT_SEND;
  ed->before.len = 0;
  ed->instead.len = 0;
  ed->nomem = 0;

  st->current = ev;
  st->json_fresh = 1;
  st->running = 1;
  rc = ngx_http_mruby_event_filter_run(st->r, st->conf->form);
  st->running = 0;
  st->current = NULL;

  if (ed->nomem) {
    return ngx_http_mruby_event_edit_fail(st, "no memory for what the code sends");
  }
  if (rc != NGX_OK) {
    // the code raised, or its file could not be read
    return ngx_http_mruby_event_edit_fail(st, "its code failed");
  }

  if (ed->action == NGX_HTTP_MRUBY_EVENT_SEND && ed->before.len == 0) {
    return ngx_http_mruby_event_edit_release(st);
  }

  if (!joined && ngx_http_mruby_event_edit_pass(st, ed->hold) != NGX_OK) {
    return NGX_ERROR;
  }
  n = ed->before.len + ed->instead.len;
  if (n > 0) {
    // the end of the last block of the output, or a new one
    ngx_http_mruby_event_block_t bl;

    if (ed->tail == NULL || ed->tail->start == NULL || (size_t)(ed->tail->end - ed->tail->last) < n) {
      if (ngx_http_mruby_event_block_get(st, &bl, n) != NGX_OK) {
        return ngx_http_mruby_event_edit_fail(st, "no memory for what the code sends");
      }
      if (ngx_http_mruby_event_edit_block(st, &bl) != NGX_OK) {
        ngx_http_mruby_event_block_free(&bl);
        return NGX_ERROR;
      }
    }
    if (ed->before.len > 0) {
      ed->tail->last = ngx_cpymem(ed->tail->last, ed->before.data, ed->before.len);
    }
    if (ed->instead.len > 0) {
      ed->tail->last = ngx_cpymem(ed->tail->last, ed->instead.data, ed->instead.len);
    }
  }
  if (ed->action == NGX_HTTP_MRUBY_EVENT_SEND) {
    return ngx_http_mruby_event_edit_release(st);
  }

  // the event is not sent
  ed->held.len = 0;
  ed->pass = end;
  ed->skip_lf = st->cr;
  if (ed->action == NGX_HTTP_MRUBY_EVENT_FINISH) {
    st->end = NGX_HTTP_MRUBY_EVENT_END_FINISH;
  }
  return NGX_OK;
}

// the empty line from line to end ended the event
static ngx_int_t ngx_http_mruby_event_edit_dispatch(ngx_http_mruby_event_state_t *st, u_char *line, u_char *end)
{
  ngx_http_mruby_event_edit_t *ed = st->edit;
  ngx_int_t rc = NGX_OK;
  ngx_flag_t listed;
  u_char *name;
  size_t len;

  if (st->has_data) {
    listed = ngx_http_mruby_event_named(st, &name, &len);
    if (listed && !ed->released) {
      rc = ngx_http_mruby_event_edit_run(st, name, len, end);
    } else if (listed && !ed->unchecked) {
      // The client discards an event without its empty line.
      if (!st->conf->pass_unchecked) {
        rc = ngx_http_mruby_event_edit_pass(st, line);
      }
      if (rc == NGX_OK) {
        rc = ngx_http_mruby_event_edit_fail(st, "a part of it went on under another name");
      }
    } else if (!ed->released) {
      rc = ngx_http_mruby_event_edit_release(st);
    }
    if (st->data_cap > NGX_HTTP_MRUBY_EVENT_DATA_KEEP) {
      ngx_free(st->data);
      st->data = NULL;
      st->data_cap = 0;
    }
  } else if (ed->open && !ed->released) {
    rc = ngx_http_mruby_event_edit_release(st);
  }

  ed->open = 0;
  ed->released = 0;
  ed->unchecked = 0;
  ed->size = 0;
  ngx_http_mruby_event_reset(st);
  return rc;
}

/* Its input */

static ngx_inline ngx_flag_t ngx_http_mruby_event_edit_holds(ngx_http_mruby_event_state_t *st)
{
  // the bytes that may be a byte order mark wait for the next one
  return (st->edit->open && !st->edit->released) || (!st->bom_done && st->bom > 0);
}

// reads the bytes of the buffer
static ngx_int_t ngx_http_mruby_event_edit_scan(ngx_http_mruby_event_state_t *st, u_char *p, u_char *last)
{
  static u_char bom[] = {0xef, 0xbb, 0xbf};
  ngx_http_mruby_event_edit_t *ed = st->edit;
  ngx_int_t rc = NGX_OK;
  u_char *q;

  ed->pass = p;
  ed->hold = p;

  while (p < last && st->end == NGX_HTTP_MRUBY_EVENT_END_NONE && rc == NGX_OK) {
    if (!st->bom_done) {
      if (*p == bom[st->bom]) {
        p++;
        if (++st->bom == sizeof(bom)) {
          st->bom_done = 1;
          if (ed->held.len > 0) {
            rc = ngx_http_mruby_event_edit_block(st, &ed->held);
          }
        }
        continue;
      }
      st->bom_done = 1;
      if (st->bom > 0) {
        // the bytes that looked like one start the first line
        ed->open = 1;
        ed->size = st->bom;
        ngx_http_mruby_event_scan(st, bom, bom + st->bom);
      }
    }

    if (st->line == NGX_HTTP_MRUBY_EVENT_LINE_START) {
      if (st->cr) {
        st->cr = 0;
        if (*p == '\n') {
          p++;
          if (ed->skip_lf) {
            ed->skip_lf = 0;
            ed->pass = p;
          } else if (ed->open && !ed->released) {
            ed->size++;
            rc = ngx_http_mruby_event_edit_check(st);
          }
          continue;
        }
        ed->skip_lf = 0;
      }
      if (*p == '\n' || *p == '\r') {
        q = p++;
        if (*q == '\r') {
          if (p == last) {
            st->cr = 1;
          } else if (*p == '\n') {
            p++;
          }
        }
        rc = ngx_http_mruby_event_edit_dispatch(st, q, p);
        continue;
      }
      if (!ed->open && *p != ':') {
        ed->open = 1;
        ed->hold = p;
      }
    }

    q = ngx_http_mruby_event_eol(p, last);
    if (q < last) {
      q++;
    }
    ngx_http_mruby_event_scan(st, p, q);
    if (ed->open && !ed->released) {
      ed->size += q - p;
      rc = ngx_http_mruby_event_edit_check(st);
    }
    p = q;
  }

  if (rc != NGX_OK || st->end != NGX_HTTP_MRUBY_EVENT_END_NONE) {
    return rc;
  }
  if (!ngx_http_mruby_event_edit_holds(st)) {
    return ngx_http_mruby_event_edit_pass(st, last);
  }
  if (ngx_http_mruby_event_edit_pass(st, ed->hold) != NGX_OK) {
    return NGX_ERROR;
  }
  if (ngx_http_mruby_event_edit_hold(st, ed->hold, last - ed->hold) != NGX_OK) {
    if (ngx_http_mruby_event_edit_fail(st, "no memory to hold it") != NGX_OK) {
      return NGX_ERROR;
    }
    return st->end == NGX_HTTP_MRUBY_EVENT_END_NONE ? ngx_http_mruby_event_edit_pass(st, last) : NGX_OK;
  }
  return NGX_OK;
}

// reads one buffer that came, or drops it when the response has ended
static ngx_int_t ngx_http_mruby_event_edit_buffer(ngx_http_mruby_event_state_t *st, ngx_buf_t *b)
{
  ngx_http_mruby_event_edit_t *ed = st->edit;
  ngx_flag_t last = b->last_buf || b->last_in_chain;
  ngx_buf_t *end;

  ed->buf = b;
  ed->part = NULL;

  if (st->end == NGX_HTTP_MRUBY_EVENT_END_NONE) {
    if (ngx_buf_in_memory(b)) {
      if (ngx_http_mruby_event_edit_scan(st, b->pos, b->last) != NGX_OK) {
        return NGX_ERROR;
      }
    } else if (b->in_file && b->file_last > b->file_pos) {
      // not reached: filter_need_in_memory makes the copy filter read it.
      // The filter has no way to read it, with on_error=pass neither.
      ngx_log_error(NGX_LOG_ERR, st->r->connection->log, 0,
                    "%s ERROR: the event filter got a part of the response in a file; the response ends as an "
                    "incomplete one",
                    MODULE_NAME);
      st->end = NGX_HTTP_MRUBY_EVENT_END_ERROR;
    }
    if (last && st->end == NGX_HTTP_MRUBY_EVENT_END_NONE && ngx_http_mruby_event_edit_holds(st)) {
      ngx_log_error(NGX_LOG_INFO, st->r->connection->log, 0,
                    "%s INFO: the response ended in an event without its empty line; the event is not sent",
                    MODULE_NAME);
      ngx_http_mruby_event_block_put(ed, &ed->held);
      ed->open = 0;
    }
  }

  if (ed->part != NULL) {
    // the buffer counts as read when its last part was sent
    ed->part->shadow = b;
  } else if (ngx_buf_in_memory(b)) {
    b->pos = b->last;
  } else {
    b->file_pos = b->file_last;
  }

  if (st->end == NGX_HTTP_MRUBY_EVENT_END_ERROR) {
    return NGX_OK;
  }
  // the marks of the buffer go to the end of the output
  if (last || (b->flush && (ed->out != NULL || ed->unflushed))) {
    end = ed->tail;
    if (end == NULL) {
      end = ngx_http_mruby_event_edit_out(st);
      if (end == NULL) {
        return NGX_ERROR;
      }
      end->sync = b->sync || !(b->flush || b->last_buf);
    }
    end->flush |= b->flush;
    end->last_buf |= b->last_buf;
    end->last_in_chain |= b->last_in_chain;
  }
  return NGX_OK;
}

// The response has ended before the upstream's: nginx reads no more of it,
// closes the connection to the upstream, whose rest is not read, and ends the
// request. Again in each later call, because the proxy module may set the
// length anew.
void ngx_http_mruby_end_upstream(ngx_http_request_t *r)
{
  ngx_http_upstream_t *u = r->upstream;
  ngx_event_pipe_t *p;

  if (u == NULL || u->peer.connection == NULL) {
    return;
  }
  if (!u->buffering) {
    u->length = 0;
    return;
  }
  p = u->pipe;
  if (p == NULL || p->upstream_done || p->length == 0 || (p->upstream_eof && p->length == -1)) {
    // nginx has the whole response, also when only the end of the connection
    // ends it: a cache may keep it
    return;
  }
  // The rest has not come, or never will (p->upstream_eof with a length,
  // p->upstream_error): nginx would end the client's response as an
  // incomplete one.
  u->cacheable = 0;
  p->upstream_done = 1;
}

// whether output waits in the next filters, so that new input has to wait
static ngx_inline ngx_flag_t ngx_http_mruby_event_edit_blocked(ngx_http_mruby_event_state_t *st)
{
  ngx_http_mruby_event_edit_t *ed = st->edit;

  return ed->busy != NULL && (st->r->connection->buffered || ed->waiting > NGX_HTTP_MRUBY_EVENT_WAITING_MAX);
}

// The response ends as an incomplete one, once the client has the events
// before the failure: NGX_ERROR makes nginx close the connection of HTTP/1.1
// without the last chunk, and reset the stream of HTTP/2 and HTTP/3.
static ngx_int_t ngx_http_mruby_event_edit_cut(ngx_http_mruby_event_state_t *st)
{
  ngx_http_request_t *r = st->r;

  ngx_http_mruby_end_upstream(r);
  if (st->edit->busy != NULL || r->connection->buffered) {
    r->buffered |= NGX_HTTP_MRUBY_EVENT_BUFFERED;
    return NGX_AGAIN;
  }
  r->buffered &= ~NGX_HTTP_MRUBY_EVENT_BUFFERED;
  return NGX_ERROR;
}

static ngx_int_t ngx_http_mruby_event_edit_body(ngx_http_mruby_event_state_t *st, ngx_chain_t *in)
{
  ngx_http_mruby_event_edit_t *ed = st->edit;
  ngx_http_request_t *r = st->r;
  ngx_chain_t *cl, *next;
  ngx_flag_t copied = 0;
  ngx_int_t rc;

  if (in == NULL || ed->in != NULL || ngx_http_mruby_event_edit_blocked(st)) {
    // first the output that waits
    if (in != NULL && ngx_chain_add_copy(r->pool, &ed->in, in) != NGX_OK) {
      return NGX_ERROR;
    }
    rc = ngx_http_mruby_event_next_body_filter(r, NULL);
    if (rc == NGX_ERROR || st->replaced) {
      return rc;
    }
    ngx_http_mruby_event_edit_reclaim(st);
    if (st->end != NGX_HTTP_MRUBY_EVENT_END_ERROR) {
      if (ed->in == NULL) {
        if (st->end == NGX_HTTP_MRUBY_EVENT_END_FINISH) {
          // the proxy module set the length anew when it read the last chunk
          // of the upstream since then, and waits for the trailers
          // (proxy_pass_trailers)
          ngx_http_mruby_end_upstream(r);
        }
        return rc;
      }
      if (ngx_http_mruby_event_edit_blocked(st)) {
        r->buffered |= NGX_HTTP_MRUBY_EVENT_BUFFERED;
        return NGX_AGAIN;
      }
    }
    in = ed->in;
    ed->in = NULL;
    copied = 1;
    r->buffered &= ~NGX_HTTP_MRUBY_EVENT_BUFFERED;
  }

  for (cl = in; cl != NULL; cl = next) {
    next = cl->next;
    if (ngx_http_mruby_event_edit_buffer(st, cl->buf) != NGX_OK) {
      return NGX_ERROR;
    }
    if (copied) {
      ngx_free_chain(r->pool, cl);
    }
  }

  if (st->end != NGX_HTTP_MRUBY_EVENT_END_NONE && !ed->flushed) {
    // the client gets the last events now, and the events before a failure,
    // or the header when there are none
    if (ed->tail == NULL) {
      if (ngx_http_mruby_event_edit_out(st) == NULL) {
        return NGX_ERROR;
      }
      ed->tail->sync = 1;
    }
    ed->tail->flush = 1;
    ed->flushed = 1;
  }
  rc = ngx_http_mruby_event_edit_send(st);
  if (rc == NGX_ERROR || st->replaced || st->end == NGX_HTTP_MRUBY_EVENT_END_NONE) {
    return rc;
  }
  if (st->end == NGX_HTTP_MRUBY_EVENT_END_ERROR) {
    return ngx_http_mruby_event_edit_cut(st);
  }
  ngx_http_mruby_end_upstream(r);
  return rc;
}

/* Its response header */

// Several ranges of a response: the media type of the response is in the body
// of this one, so that the header does not tell whether it is a stream.
static ngx_flag_t ngx_http_mruby_event_edit_is_ranges(ngx_http_request_t *r)
{
  return r->headers_out.status == NGX_HTTP_PARTIAL_CONTENT &&
         ngx_http_mruby_event_is_type(r, "multipart/byteranges", sizeof("multipart/byteranges") - 1);
}

// Why the filter cannot check the response, or NULL. A response without a
// body has nothing to check.
static const char *ngx_http_mruby_event_edit_unchecked(ngx_http_request_t *r)
{
  ngx_list_part_t *part = &r->headers_out.headers.part;
  ngx_table_elt_t *h = part->elts;
  ngx_uint_t i;

  if (r->method == NGX_HTTP_HEAD || r->headers_out.status == NGX_HTTP_NO_CONTENT ||
      r->headers_out.status == NGX_HTTP_NOT_MODIFIED) {
    return NULL;
  }
  if (ngx_http_mruby_event_edit_is_ranges(r)) {
    return "it has several ranges (multipart/byteranges), which can be those of a stream; "
           "proxy_set_header Range \"\"; asks the upstream for the whole response";
  }
  if (r->headers_out.status == NGX_HTTP_PARTIAL_CONTENT) {
    return "it is a part of a stream (status 206); proxy_set_header Range \"\"; asks the upstream for the whole "
           "response";
  }
  for (i = 0; /* void */; i++) {
    if (i >= part->nelts) {
      if (part->next == NULL) {
        return NULL;
      }
      part = part->next;
      h = part->elts;
      i = 0;
    }
    if (h[i].hash != 0 && h[i].key.len == sizeof("Content-Encoding") - 1 &&
        ngx_strncasecmp(h[i].key.data, (u_char *)"Content-Encoding", h[i].key.len) == 0 && h[i].value.len > 0 &&
        !(h[i].value.len == sizeof("identity") - 1 &&
          ngx_strncasecmp(h[i].value.data, (u_char *)"identity", h[i].value.len) == 0)) {
      return "it has a Content-Encoding; proxy_set_header Accept-Encoding \"\"; asks the upstream for a stream "
             "without one";
    }
  }
}

/* The filters */

static ngx_int_t ngx_http_mruby_event_header_filter(ngx_http_request_t *r)
{
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_event_state_t *st;
  ngx_http_mruby_ctx_t *ctx;
  ngx_pool_cleanup_t *cln;
  const char *unchecked = NULL;
  ngx_flag_t stream;

  if (mlcf->event_filter == NULL) {
    return ngx_http_mruby_event_next_header_filter(r);
  }
  st = ngx_http_mruby_event_find(r);
  if (st != NULL) {
    // The header of another response: the 502, the 500 for a response that an
    // output filter refused, or a page of error_page, whose location can have
    // another filter, also one without change. The state reads no more, sends
    // nothing that waits in it, and keeps what the variables give. st->edit
    // stays until the request ends: a later body filter can make the other
    // response inside the call of ngx_http_mruby_event_edit_send, as nginx's
    // image filter and XSLT filter do (ngx_http_filter_finalize_request).
    st->refused = 0;
    st->failed = 1;
    st->replaced = 1;
    r->buffered &= ~NGX_HTTP_MRUBY_EVENT_BUFFERED;
  }
  stream = ngx_http_mruby_event_is_stream(r);
  if (r->header_only || !(stream || (mlcf->event_filter->change && ngx_http_mruby_event_edit_is_ranges(r)))) {
    return ngx_http_mruby_event_next_header_filter(r);
  }
  if (mlcf->event_filter->change) {
    unchecked = ngx_http_mruby_event_edit_unchecked(r);
    if (unchecked == NULL && !stream) {
      // several ranges for HEAD
      return ngx_http_mruby_event_next_header_filter(r);
    }
    if (unchecked != NULL) {
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR: the event filter cannot check the response: %s; %s",
                    MODULE_NAME, unchecked,
                    mlcf->event_filter->pass_unchecked ? "the response goes on as it came (on_error=pass)"
                                                       : "the response is refused (on_error=stop)");
      if (mlcf->event_filter->pass_unchecked) {
        return ngx_http_mruby_event_next_header_filter(r);
      }
    }
  }

  cln = ngx_pool_cleanup_add(r->pool, sizeof(ngx_http_mruby_event_state_t));
  if (cln == NULL) {
    return NGX_ERROR;
  }
  st = cln->data;
  ngx_memzero(st, sizeof(ngx_http_mruby_event_state_t));
  st->r = r;
  st->conf = mlcf->event_filter;
  st->complete = 1;
  if (ngx_array_init(&st->pending, r->pool, 2, sizeof(ngx_http_mruby_event_t)) != NGX_OK ||
      ngx_array_init(&st->spare, r->pool, 2, sizeof(ngx_http_mruby_event_buf_t)) != NGX_OK) {
    return NGX_ERROR;
  }
  cln->handler = ngx_http_mruby_event_cleanup;

  ctx = ngx_mrb_http_get_module_ctx(NULL, r);
  if (ctx == NULL) {
    return NGX_ERROR;
  }
  ctx->event = st;

  if (st->conf->change) {
    if (unchecked != NULL) {
      // nginx makes its error page of this, which error_page can replace. The
      // headers of the refused response are not those of the 502, as in
      // ngx_http_filter_finalize_request of nginx. A cache does not keep the
      // refusal (proxy_cache_valid 502).
      st->end = NGX_HTTP_MRUBY_EVENT_END_REFUSED;
      st->failed = 1;
      st->refused = 1;
      ngx_http_clean_header(r);
      if (r->upstream != NULL) {
        r->upstream->cacheable = 0;
      }
      return NGX_HTTP_BAD_GATEWAY;
    }

    st->edit = ngx_pcalloc(r->pool, sizeof(ngx_http_mruby_event_edit_t));
    if (st->edit == NULL) {
      return NGX_ERROR;
    }
    st->edit->last_out = &st->edit->out;
    // the header: it goes out with the first buffer of the upstream that asks
    // for a flush, also when the event in it is not complete
    st->edit->unflushed = 1;

    // they describe the stream of the upstream
    ngx_http_clear_content_length(r);
    ngx_http_clear_last_modified(r);
    ngx_http_clear_etag(r);
    ngx_http_clear_accept_ranges(r);
    if (r->upstream != NULL) {
      // proxy_store would keep a response that #finish or a failure ended
      r->upstream->store = 0;
    }
  }

  // the copy filter reads the parts of the response that are in a file into
  // memory, where the scan reads them
  r->filter_need_in_memory = 1;

  return ngx_http_mruby_event_next_header_filter(r);
}

// runs the code for the listed events that the call completed
static void ngx_http_mruby_event_run(ngx_http_request_t *r, ngx_http_mruby_event_state_t *st)
{
  ngx_http_mruby_event_t *ev = st->pending.elts;
  ngx_http_mruby_event_buf_t *spare;
  ngx_uint_t i;

  st->running = 1;
  for (i = 0; i < st->pending.nelts; i++) {
    st->current = &ev[i];
    st->json_fresh = 1;
    // an exception is logged, and the stream goes on
    (void)ngx_http_mruby_event_filter_run(r, st->conf->form);
  }
  st->current = NULL;
  st->running = 0;

  for (i = 0; i < st->pending.nelts; i++) {
    if (ev[i].data == NULL) {
      continue;
    }
    if (ev[i].cap > NGX_HTTP_MRUBY_EVENT_DATA_KEEP) {
      ngx_free(ev[i].data);
      continue;
    }
    spare = ngx_array_push(&st->spare);
    if (spare == NULL) {
      ngx_free(ev[i].data);
      continue;
    }
    spare->data = ev[i].data;
    spare->cap = ev[i].cap;
  }
  st->pending.nelts = 0;
}

static ngx_int_t ngx_http_mruby_event_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_event_state_t *st;
  ngx_chain_t *cl;
  ngx_buf_t *b;
  ngx_int_t rc;

  if (mlcf->event_filter == NULL || (in == NULL && !mlcf->event_filter->change)) {
    return ngx_http_mruby_event_next_body_filter(r, in);
  }
  st = ngx_http_mruby_event_find(r);
  if (st == NULL || st->running) {
    return ngx_http_mruby_event_next_body_filter(r, in);
  }
  if (st->edit != NULL && !st->replaced) {
    return ngx_http_mruby_event_edit_body(st, in);
  }
  if (st->refused) {
    // the body of a refused response does not pass
    return NGX_ERROR;
  }

  for (cl = in; cl != NULL && !st->failed; cl = cl->next) {
    b = cl->buf;
    if (ngx_buf_in_memory(b)) {
      ngx_http_mruby_event_feed(st, b->pos, b->last);
    } else if (b->in_file && b->file_last > b->file_pos) {
      // not reached: filter_need_in_memory makes the copy filter read it
      ngx_http_mruby_event_fail(st, "got a part of the response in a file");
    }
  }

  // the buffers go on unchanged before the code runs
  rc = ngx_http_mruby_event_next_body_filter(r, in);

  if (st->pending.nelts > 0) {
    ngx_http_mruby_event_run(r, st);
  }
  return rc;
}

void ngx_http_mruby_event_filter_init(void)
{
  ngx_http_mruby_event_next_header_filter = ngx_http_top_header_filter;
  ngx_http_top_header_filter = ngx_http_mruby_event_header_filter;
  ngx_http_mruby_event_next_body_filter = ngx_http_top_body_filter;
  ngx_http_top_body_filter = ngx_http_mruby_event_body_filter;
}

/* The variables */

typedef enum {
  NGX_HTTP_MRUBY_EVENT_VAR_COUNT,
  NGX_HTTP_MRUBY_EVENT_VAR_LAST,
  NGX_HTTP_MRUBY_EVENT_VAR_FIRST_TIME,
  NGX_HTTP_MRUBY_EVENT_VAR_OVERSIZE,
  NGX_HTTP_MRUBY_EVENT_VAR_END
} ngx_http_mruby_event_var_t;

static ngx_int_t ngx_http_mruby_event_variable(ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data)
{
  ngx_http_mruby_event_state_t *st = ngx_http_mruby_event_find(r);
  u_char *p, *src = NULL;
  size_t len = 0;

  if (st == NULL) {
    v->not_found = 1;
    return NGX_OK;
  }

  switch (data) {
  case NGX_HTTP_MRUBY_EVENT_VAR_COUNT:
    p = ngx_pnalloc(r->pool, NGX_INT_T_LEN);
    if (p == NULL) {
      return NGX_ERROR;
    }
    v->len = ngx_sprintf(p, "%ui", st->count) - p;
    v->data = p;
    goto found;
  case NGX_HTTP_MRUBY_EVENT_VAR_FIRST_TIME:
    if (!st->first_set) {
      v->not_found = 1;
      return NGX_OK;
    }
    p = ngx_pnalloc(r->pool, NGX_TIME_T_LEN + 4);
    if (p == NULL) {
      return NGX_ERROR;
    }
    v->len = ngx_sprintf(p, "%T.%03M", (time_t)st->first / 1000, st->first % 1000) - p;
    v->data = p;
    goto found;
  case NGX_HTTP_MRUBY_EVENT_VAR_LAST:
    if (st->count == 0) {
      v->not_found = 1;
      return NGX_OK;
    }
    src = st->last;
    len = st->last_len;
    break;
  case NGX_HTTP_MRUBY_EVENT_VAR_END:
    if (st->end == NGX_HTTP_MRUBY_EVENT_END_NONE) {
      v->not_found = 1;
      return NGX_OK;
    }
    if (st->end == NGX_HTTP_MRUBY_EVENT_END_FINISH) {
      ngx_str_set(v, "finish");
    } else {
      ngx_str_set(v, "error");
    }
    goto found;
  default: /* NGX_HTTP_MRUBY_EVENT_VAR_OVERSIZE */
    if (!st->oversize_set) {
      v->not_found = 1;
      return NGX_OK;
    }
    src = st->oversize_name;
    len = st->oversize_len;
    break;
  }

  // a copy: the name in the state changes with the next event
  p = ngx_pnalloc(r->pool, len);
  if (p == NULL) {
    return NGX_ERROR;
  }
  ngx_memcpy(p, src, len);
  v->data = p;
  v->len = len;

found:
  v->valid = 1;
  v->no_cacheable = 1;
  v->not_found = 0;
  return NGX_OK;
}

static ngx_http_variable_t ngx_http_mruby_event_vars[] = {
    {ngx_string("mruby_event_count"), NULL, ngx_http_mruby_event_variable, NGX_HTTP_MRUBY_EVENT_VAR_COUNT,
     NGX_HTTP_VAR_NOCACHEABLE, 0},
    {ngx_string("mruby_event_last"), NULL, ngx_http_mruby_event_variable, NGX_HTTP_MRUBY_EVENT_VAR_LAST,
     NGX_HTTP_VAR_NOCACHEABLE, 0},
    {ngx_string("mruby_event_first_time"), NULL, ngx_http_mruby_event_variable, NGX_HTTP_MRUBY_EVENT_VAR_FIRST_TIME,
     NGX_HTTP_VAR_NOCACHEABLE, 0},
    {ngx_string("mruby_event_oversize"), NULL, ngx_http_mruby_event_variable, NGX_HTTP_MRUBY_EVENT_VAR_OVERSIZE,
     NGX_HTTP_VAR_NOCACHEABLE, 0},
    {ngx_string("mruby_event_end"), NULL, ngx_http_mruby_event_variable, NGX_HTTP_MRUBY_EVENT_VAR_END,
     NGX_HTTP_VAR_NOCACHEABLE, 0}};

ngx_int_t ngx_http_mruby_event_add_variables(ngx_conf_t *cf)
{
  ngx_http_variable_t *var;
  ngx_uint_t i;

  for (i = 0; i < sizeof(ngx_http_mruby_event_vars) / sizeof(ngx_http_mruby_event_vars[0]); i++) {
    var = ngx_http_add_variable(cf, &ngx_http_mruby_event_vars[i].name, ngx_http_mruby_event_vars[i].flags);
    if (var == NULL) {
      return NGX_ERROR;
    }
    var->get_handler = ngx_http_mruby_event_vars[i].get_handler;
    var->data = ngx_http_mruby_event_vars[i].data;
  }
  return NGX_OK;
}

/* Nginx::Filter::Event */

static ngx_http_mruby_event_t *ngx_mrb_event_current(mrb_state *mrb, ngx_http_request_t **rp,
                                                     ngx_http_mruby_event_state_t **stp)
{
  ngx_http_request_t *r =
      ngx_http_mrb_request(mrb, NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_EVENT_FILTER), "Nginx::Filter::Event#");
  ngx_http_mruby_event_state_t *st = ngx_http_mruby_event_find(r);

  if (st == NULL || st->current == NULL) {
    // not reached: the filter runs its code only for an event
    mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx::Filter::Event: the filter runs for no event");
  }
  if (rp != NULL) {
    *rp = r;
  }
  if (stp != NULL) {
    *stp = st;
  }
  return st->current;
}

static mrb_value ngx_mrb_event_name(mrb_state *mrb, mrb_value self)
{
  ngx_http_mruby_event_t *ev = ngx_mrb_event_current(mrb, NULL, NULL);

  return mrb_str_new(mrb, (char *)ev->name, ev->name_len);
}

static mrb_value ngx_mrb_event_data(mrb_state *mrb, mrb_value self)
{
  ngx_http_mruby_event_t *ev = ngx_mrb_event_current(mrb, NULL, NULL);

  return mrb_str_new(mrb, (char *)ev->data, ev->len);
}

static mrb_value ngx_mrb_event_json(mrb_state *mrb, mrb_value self)
{
  ngx_http_mruby_event_state_t *st;
  ngx_http_request_t *r;
  ngx_http_mruby_event_t *ev = ngx_mrb_event_current(mrb, &r, &st);
  mrb_value v;

  v = ngx_mrb_json_event_value(mrb, r, ev->data, ev->len, &st->json, st->json_fresh);
  // a call that raised checks the data again
  st->json_fresh = 0;
  return v;
}

/* What the code of a filter with change sends */

// an event that the code gives: its data, and its name, of length 0 without one
typedef struct {
  u_char *name;
  size_t name_len;
  u_char *data;
  size_t data_len;
} ngx_http_mruby_event_given_t;

// The line end of the event that the code runs for: that of its first line.
// Its bytes have at least one line end more, that of the empty line.
static size_t ngx_http_mruby_event_edit_eol(ngx_http_mruby_event_edit_t *ed, u_char *eol)
{
  u_char *p = ngx_http_mruby_event_eol(ed->raw, ed->raw + ed->raw_len);

  eol[0] = p[0];
  if (p[0] == '\r' && p[1] == '\n') {
    eol[1] = '\n';
    return 2;
  }
  return 1;
}

/*
 * Writes an event to p, or gives only its length when p is NULL: the name,
 * the id and retry lines of the event that the code runs for when it is
 * replaced (keep), the data with a field for each of its lines, and the empty
 * line. The lines of the data are split as a client splits them (CR LF, LF or
 * CR), so no value starts a field or an event of its own.
 */
static size_t ngx_http_mruby_event_edit_write(ngx_http_mruby_event_edit_t *ed, ngx_http_mruby_event_given_t *g,
                                              ngx_flag_t keep, u_char *eol, size_t eol_len, u_char *p)
{
  u_char *l, *q, *last;
  size_t n = 0, len;

#define NGX_HTTP_MRUBY_EVENT_PUT(src, size)                                                                            \
  do {                                                                                                                 \
    if (p != NULL) {                                                                                                   \
      p = ngx_cpymem(p, src, size);                                                                                    \
    }                                                                                                                  \
    n += (size);                                                                                                       \
  } while (0)

  if (g->name_len > 0) {
    NGX_HTTP_MRUBY_EVENT_PUT("event: ", sizeof("event: ") - 1);
    NGX_HTTP_MRUBY_EVENT_PUT(g->name, g->name_len);
    NGX_HTTP_MRUBY_EVENT_PUT(eol, eol_len);
  }

  if (keep) {
    last = ed->raw + ed->raw_len;
    for (l = ed->raw; l < last; l = q + 1) {
      q = ngx_http_mruby_event_eol(l, last);
      len = q - l;
      if ((len >= 2 && ngx_memcmp(l, "id", 2) == 0 && (len == 2 || l[2] == ':')) ||
          (len >= 5 && ngx_memcmp(l, "retry", 5) == 0 && (len == 5 || l[5] == ':'))) {
        NGX_HTTP_MRUBY_EVENT_PUT(l, len);
        NGX_HTTP_MRUBY_EVENT_PUT(eol, eol_len);
      }
    }
  }

  last = g->data + g->data_len;
  for (l = g->data;; l = q + 1) {
    q = ngx_http_mruby_event_eol(l, last);
    len = q - l;
    NGX_HTTP_MRUBY_EVENT_PUT("data: ", sizeof("data: ") - 1);
    NGX_HTTP_MRUBY_EVENT_PUT(l, len);
    NGX_HTTP_MRUBY_EVENT_PUT(eol, eol_len);
    if (q == last) {
      break;
    }
    if (*q == '\r' && q + 1 < last && q[1] == '\n') {
      q++;
    }
  }
  NGX_HTTP_MRUBY_EVENT_PUT(eol, eol_len);

#undef NGX_HTTP_MRUBY_EVENT_PUT

  return n;
}

// the filter with change of a method that changes the stream
static ngx_http_mruby_event_state_t *ngx_mrb_event_change(mrb_state *mrb, const char *method)
{
  ngx_http_mruby_event_state_t *st;

  ngx_mrb_event_current(mrb, NULL, &st);
  if (st->edit == NULL) {
    mrb_raisef(mrb, E_RUNTIME_ERROR,
               "Nginx::Filter::Event#%s changes the stream and needs the parameter \"change\" of "
               "mruby_output_event_filter",
               method);
  }
  return st;
}

// room for n more bytes in bl
static void ngx_mrb_event_room(mrb_state *mrb, ngx_http_mruby_event_state_t *st, ngx_http_mruby_event_block_t *bl,
                               size_t n)
{
  if (ngx_http_mruby_event_block_room(st, bl, n, 0) != NGX_OK) {
    // also for code that rescues the exception
    st->edit->nomem = 1;
    mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx::Filter::Event: no memory for an event");
  }
}

// reads an argument of insert and finish, and calls no method of it
static void ngx_mrb_event_given(mrb_state *mrb, mrb_value v, ngx_http_mruby_event_given_t *g)
{
  mrb_value name = mrb_nil_value(), data = v;
  size_t i;

  if (mrb_array_p(v)) {
    if (RARRAY_LEN(v) != 2) {
      mrb_raise(mrb, E_ARGUMENT_ERROR, "Nginx::Filter::Event: an event as an Array has a name and data");
    }
    name = RARRAY_PTR(v)[0];
    data = RARRAY_PTR(v)[1];
  }
  if (!mrb_string_p(data) || !(mrb_nil_p(name) || mrb_string_p(name))) {
    mrb_raise(mrb, E_TYPE_ERROR,
              "Nginx::Filter::Event: an event is a String, its data, or an Array of its name (a String or nil) and "
              "its data (a String)");
  }
  g->data = (u_char *)RSTRING_PTR(data);
  g->data_len = RSTRING_LEN(data);
  g->name = NULL;
  g->name_len = 0;
  if (mrb_nil_p(name)) {
    return;
  }
  g->name = (u_char *)RSTRING_PTR(name);
  g->name_len = RSTRING_LEN(name);
  if (g->name_len > NGX_HTTP_MRUBY_EVENT_NAME_MAX) {
    mrb_raisef(mrb, E_ARGUMENT_ERROR, "Nginx::Filter::Event: the name of an event is longer than %d bytes",
               NGX_HTTP_MRUBY_EVENT_NAME_MAX);
  }
  for (i = 0; i < g->name_len; i++) {
    if (g->name[i] == '\r' || g->name[i] == '\n' || g->name[i] == '\0') {
      mrb_raise(mrb, E_ARGUMENT_ERROR, "Nginx::Filter::Event: the name of an event has CR, LF or NUL");
    }
  }
}

// writes the events of the arguments to bl, after what it has or (anew) in the
// place of it: all of them or, with an exception, none
static void ngx_mrb_event_write(mrb_state *mrb, ngx_http_mruby_event_state_t *st, ngx_http_mruby_event_block_t *bl,
                                ngx_flag_t anew, mrb_int argc, const mrb_value *argv)
{
  ngx_http_mruby_event_given_t g;
  u_char eol[2];
  size_t eol_len = ngx_http_mruby_event_edit_eol(st->edit, eol);
  size_t n = 0;
  mrb_int i;

  for (i = 0; i < argc; i++) {
    ngx_mrb_event_given(mrb, argv[i], &g);
    n += ngx_http_mruby_event_edit_write(st->edit, &g, 0, eol, eol_len, NULL);
  }
  if (anew) {
    bl->len = 0;
  }
  ngx_mrb_event_room(mrb, st, bl, n);
  for (i = 0; i < argc; i++) {
    ngx_mrb_event_given(mrb, argv[i], &g);
    bl->len += ngx_http_mruby_event_edit_write(st->edit, &g, 0, eol, eol_len, bl->data + bl->len);
  }
}

static mrb_value ngx_mrb_event_set_data(mrb_state *mrb, mrb_value self)
{
  ngx_http_mruby_event_state_t *st = ngx_mrb_event_change(mrb, "data=");
  ngx_http_mruby_event_edit_t *ed = st->edit;
  ngx_http_mruby_event_given_t g;
  u_char eol[2];
  size_t eol_len, n;
  mrb_value data;

  mrb_get_args(mrb, "o", &data);
  if (!mrb_string_p(data)) {
    mrb_raise(mrb, E_TYPE_ERROR, "Nginx::Filter::Event#data= takes a String");
  }
  // the name of the event, if it came with one
  g.name = st->type;
  g.name_len = st->type_set ? st->type_len : 0;
  g.data = (u_char *)RSTRING_PTR(data);
  g.data_len = RSTRING_LEN(data);
  eol_len = ngx_http_mruby_event_edit_eol(ed, eol);
  n = ngx_http_mruby_event_edit_write(ed, &g, 1, eol, eol_len, NULL);
  ed->instead.len = 0;
  ngx_mrb_event_room(mrb, st, &ed->instead, n);
  ed->instead.len = ngx_http_mruby_event_edit_write(ed, &g, 1, eol, eol_len, ed->instead.data);
  ed->action = NGX_HTTP_MRUBY_EVENT_REPLACE;
  return data;
}

static mrb_value ngx_mrb_event_delete(mrb_state *mrb, mrb_value self)
{
  ngx_http_mruby_event_state_t *st = ngx_mrb_event_change(mrb, "delete");

  st->edit->instead.len = 0;
  st->edit->action = NGX_HTTP_MRUBY_EVENT_DELETE;
  return mrb_nil_value();
}

static mrb_value ngx_mrb_event_insert(mrb_state *mrb, mrb_value self)
{
  ngx_http_mruby_event_state_t *st = ngx_mrb_event_change(mrb, "insert");
  const mrb_value *argv;
  mrb_int argc;

  mrb_get_args(mrb, "*!", &argv, &argc);
  ngx_mrb_event_write(mrb, st, &st->edit->before, 0, argc, argv);
  return mrb_nil_value();
}

static mrb_value ngx_mrb_event_finish(mrb_state *mrb, mrb_value self)
{
  ngx_http_mruby_event_state_t *st = ngx_mrb_event_change(mrb, "finish");
  const mrb_value *argv;
  mrb_int argc;

  mrb_get_args(mrb, "*!", &argv, &argc);
  ngx_mrb_event_write(mrb, st, &st->edit->instead, 1, argc, argv);
  st->edit->action = NGX_HTTP_MRUBY_EVENT_FINISH;
  return mrb_nil_value();
}

void ngx_mrb_event_class_init(mrb_state *mrb, struct RClass *class)
{
  struct RClass *class_filter = mrb_class_get_under(mrb, class, "Filter");
  struct RClass *class_event = mrb_define_class_under(mrb, class_filter, "Event", mrb->object_class);

  mrb_define_method(mrb, class_event, "name", ngx_mrb_event_name, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_event, "data", ngx_mrb_event_data, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_event, "json", ngx_mrb_event_json, MRB_ARGS_ANY());
  // of a filter with change
  mrb_define_method(mrb, class_event, "data=", ngx_mrb_event_set_data, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, class_event, "delete", ngx_mrb_event_delete, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_event, "insert", ngx_mrb_event_insert, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_event, "finish", ngx_mrb_event_finish, MRB_ARGS_ANY());
}
