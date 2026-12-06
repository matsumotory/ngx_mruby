/*
// ngx_http_mruby_event.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_http_mruby_event.h"

#include "ngx_http_mruby_core.h"
#include "ngx_http_mruby_json.h"
#include "ngx_http_mruby_module.h"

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
 * The filter only reads. Every buffer goes on to the next filter, unchanged,
 * in the call that brought it. The bytes of the data of a listed event are
 * copied while the call reads them, the other bytes are only scanned. After
 * the buffers went on, the code of the filter runs once for each listed
 * event that the call completed, in their order, with Nginx::Filter::Event
 * reading that event. The data of a listed event larger than max_size is not
 * copied past that size, and the event is not given to Ruby; the variable
 * $mruby_event_oversize names it.
 */

#define NGX_HTTP_MRUBY_EVENT_MAX_SIZE_DEFAULT (1024 * 1024)
// the first size of the buffer of the data of an event
#define NGX_HTTP_MRUBY_EVENT_DATA_FIRST 1024
// a buffer of the data larger than this goes back to the pool after the code
// ran for its event; a smaller one is kept for the next listed event
#define NGX_HTTP_MRUBY_EVENT_DATA_KEEP 65536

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
} ngx_http_mruby_event_state_t;

static ngx_http_output_header_filter_pt ngx_http_mruby_event_next_header_filter;
static ngx_http_output_body_filter_pt ngx_http_mruby_event_next_body_filter;

static ngx_str_t ngx_http_mruby_event_message = ngx_string("message");

/* The directive */

static ngx_flag_t ngx_http_mruby_event_param(ngx_str_t *arg)
{
  return (arg->len >= sizeof("events=") - 1 && ngx_strncmp(arg->data, "events=", sizeof("events=") - 1) == 0) ||
         (arg->len >= sizeof("max_size=") - 1 && ngx_strncmp(arg->data, "max_size=", sizeof("max_size=") - 1) == 0);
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
 * mruby_output_event_filter PATH [cache] events=NAME[,NAME...] [max_size=SIZE]
 * mruby_output_event_filter_code CODE events=NAME[,NAME...] [max_size=SIZE]
 *
 * The code comes first, as for the other filters (ngx_mrb_code_set reads it
 * from the first arguments), and the parameters after it.
 */
char *ngx_http_mruby_event_filter_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;
  ngx_http_mruby_event_conf_t *ec;
  code_type_t form = NGX_MRB_CODE_FORM_OF(cmd);
  ngx_str_t *value = cf->args->elts;
  ngx_uint_t i, code_args, nelts;
  ngx_flag_t events = 0, size = 0;
  ssize_t max_size;
  char *rv;

  for (code_args = 1; code_args < cf->args->nelts; code_args++) {
    if (ngx_http_mruby_event_param(&value[code_args])) {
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
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "invalid parameter \"%V\"", &value[i]);
    return NGX_CONF_ERROR;
  }
  if (!events) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "\"%V\" needs \"events=\" with the names of the events for the code",
                       &cmd->name);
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

// whether the media type of the response is text/event-stream
static ngx_flag_t ngx_http_mruby_event_is_stream(ngx_http_request_t *r)
{
  static const char type[] = "text/event-stream";
  u_char *p = r->headers_out.content_type.data;
  size_t len = r->headers_out.content_type.len;
  size_t n = 0;

  while (n < len && p[n] != ';' && p[n] != ' ' && p[n] != '\t') {
    n++;
  }
  return n == sizeof(type) - 1 && ngx_strncasecmp(p, (u_char *)type, n) == 0;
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

// an empty line: the end of the event
static void ngx_http_mruby_event_dispatch(ngx_http_mruby_event_state_t *st)
{
  ngx_http_request_t *r = st->r;
  ngx_http_mruby_event_t *ev;
  u_char *name;
  size_t len;
  ngx_flag_t listed;

  if (!st->has_data) {
    ngx_http_mruby_event_reset(st);
    return;
  }

  if (st->type_set && st->type_len > 0) {
    name = st->type;
    len = st->type_len;
  } else {
    name = ngx_http_mruby_event_message.data;
    len = ngx_http_mruby_event_message.len;
  }
  listed = st->type_set ? st->type_listed : st->conf->message;

  st->count++;
  ngx_memcpy(st->last, name, len);
  st->last_len = len;
  if (st->count == 1 && r->upstream != NULL) {
    st->first = ngx_current_msec - r->upstream->start_time;
    st->first_set = 1;
  }

  if (listed) {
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

/* The filters */

static ngx_int_t ngx_http_mruby_event_header_filter(ngx_http_request_t *r)
{
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_event_state_t *st;
  ngx_http_mruby_ctx_t *ctx;
  ngx_pool_cleanup_t *cln;

  if (mlcf->event_filter == NULL || r->header_only || !ngx_http_mruby_event_is_stream(r)) {
    return ngx_http_mruby_event_next_header_filter(r);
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

  if (mlcf->event_filter == NULL || in == NULL) {
    return ngx_http_mruby_event_next_body_filter(r, in);
  }
  st = ngx_http_mruby_event_find(r);
  if (st == NULL || st->running) {
    return ngx_http_mruby_event_next_body_filter(r, in);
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
  NGX_HTTP_MRUBY_EVENT_VAR_OVERSIZE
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

void ngx_mrb_event_class_init(mrb_state *mrb, struct RClass *class)
{
  struct RClass *class_filter = mrb_class_get_under(mrb, class, "Filter");
  struct RClass *class_event = mrb_define_class_under(mrb, class_filter, "Event", mrb->object_class);

  mrb_define_method(mrb, class_event, "name", ngx_mrb_event_name, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_event, "data", ngx_mrb_event_data, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_event, "json", ngx_mrb_event_json, MRB_ARGS_ANY());
}
