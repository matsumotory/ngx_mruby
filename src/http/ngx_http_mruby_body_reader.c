/*
// ngx_http_mruby_body_reader.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_http_mruby_body_reader.h"

#include "ngx_http_mruby_core.h"
#include "ngx_http_mruby_event.h"
#include "ngx_http_mruby_json.h"
#include "ngx_http_mruby_module.h"

#include <mruby/string.h>

/*
 * The body reader (docs/guides/body-reader.md).
 *
 * A location with mruby_output_body_reader{,_code} keeps the body of each
 * response, of any length and any framing (Content-Length or chunked), up
 * to max_size bytes, and runs the code once at the end of the response, with
 * Nginx::Filter::Body reading what it kept.
 *
 * The filter only reads. Every buffer goes on to the next filter, unchanged,
 * in the call that brought it; the bytes are copied while the call reads
 * them, and nothing is held back. The code runs in the call that brings the
 * end of the response (the last byte of a body whose header gave its length,
 * or else the last buffer of the request or of a subrequest), before that
 * call passes its buffers on, so that what the
 * code records (a variable, an entry of a shared dictionary) is in place
 * before the client gets the end of the response; the end waits for the
 * code. A response that ends without its last buffer (the upstream closed
 * the connection early, the client went away) runs no code.
 *
 * A body larger than max_size is kept up to that size, and the code sees it
 * as truncated. A response with a Content-Encoding other than identity is
 * not kept, because the filter does not decode it: the code runs, and sees
 * the encoding and no body. A response without a body (to a HEAD request, a
 * 204 or a 304) runs no code.
 *
 * The reader sees the body after the range filter, which nginx runs before
 * it: for a 206, it keeps the bytes of the ranges. For every response that
 * it keeps, it sets filter_need_in_memory, so nginx does not use sendfile
 * and the copy filter reads the parts in a file into memory, also those
 * past max_size.
 *
 * Two methods, which are not in the reference, change this for the answer of
 * an upstream to one request. A handler calls them before nginx sends the
 * request on, and Nginx::MCP::Pin#check does, so that a client gets no
 * definition of a tool that Nginx::MCP.read_response has not compared:
 *
 * - Nginx::Filter::Body.hold: the header and the body of an answer with a
 *   status of success wait here until the code has run, and go on when it
 *   called Nginx::Filter::Body#release. Otherwise the client gets 502, which
 *   error_page can handle, and nothing of the answer, also when the answer is
 *   larger than max_size, or ends before its last byte. The code runs as soon
 *   as the answer is larger than max_size.
 * - Nginx::Filter::Body.stop_at(name, name): the answer goes on as it comes,
 *   until a JSON message in it, or in an SSE stream, has the second name in
 *   the object that is the value of the first: the response ends before it, as
 *   an incomplete one. It also ends at bytes that clients read in more than one
 *   way. Nothing waits for that: the filter reads each byte once and keeps
 *   where it is.
 *
 * With both, the client gets 502 for an answer without a status that a client
 * takes for that of a response: 1xx, or a status line that nginx cannot read.
 */

#define NGX_HTTP_MRUBY_BODY_READER_MAX_SIZE_DEFAULT (1024 * 1024)
// the first size of the buffer of a body whose length is not known
#define NGX_HTTP_MRUBY_BODY_READER_FIRST 4096

// What a handler asked for the answer of the upstream to a request
typedef struct {
  ngx_http_request_t *r;
  // the version of HTTP of the client, before the upstream answers
  ngx_uint_t http_version;
  // Nginx::Filter::Body.hold
  unsigned hold : 1;
  // Nginx::Filter::Body.stop_at, or empty
  ngx_str_t name[2];
} ngx_http_mruby_body_reader_plan_t;

/*
 * The search for the member of stop_at in the bytes of a response, as they
 * come. A message is an object that no other object encloses, in a JSON text,
 * or in the data of an event of a stream.
 */

// The longest name of stop_at, in bytes, and what is kept of a name of the
// text: a character that counts as a letter has up to 3 bytes.
#define NGX_HTTP_MRUBY_WATCH_NAME_MAX 32
#define NGX_HTTP_MRUBY_WATCH_SEEN_MAX (3 * NGX_HTTP_MRUBY_WATCH_NAME_MAX + 1)
// the longest name of a field of a stream
#define NGX_HTTP_MRUBY_WATCH_FIELD_MAX (sizeof("event") - 1)

typedef enum {
  // before the first array or object of a text
  NGX_HTTP_MRUBY_WATCH_START = 0,
  // in one, outside a string
  NGX_HTTP_MRUBY_WATCH_VALUE,
  // in a string; after a backslash in it; in the digits of an escape
  NGX_HTTP_MRUBY_WATCH_STRING,
  NGX_HTTP_MRUBY_WATCH_ESCAPE,
  NGX_HTTP_MRUBY_WATCH_DIGITS
} ngx_http_mruby_watch_text_e;

typedef enum {
  // the byte order mark that a stream may start with
  NGX_HTTP_MRUBY_WATCH_BOM = 0,
  // the name of a field, up to its ':'
  NGX_HTTP_MRUBY_WATCH_FIELD,
  // the space after "data:", and the rest of the line
  NGX_HTTP_MRUBY_WATCH_SPACE,
  NGX_HTTP_MRUBY_WATCH_DATA,
  // a line that is not data
  NGX_HTTP_MRUBY_WATCH_OTHER
} ngx_http_mruby_watch_line_e;

// the bytes that end a run in a string, the last two in a stream only
typedef enum {
  NGX_HTTP_MRUBY_WATCH_QUOTE = 0,
  NGX_HTTP_MRUBY_WATCH_BACKSLASH,
  NGX_HTTP_MRUBY_WATCH_LF,
  NGX_HTTP_MRUBY_WATCH_CR,
  NGX_HTTP_MRUBY_WATCH_BYTES
} ngx_http_mruby_watch_byte_e;

typedef struct {
  ngx_str_t *name;
  // why the response ends
  const char *why;
  // the end of the buffer that is read, and where these bytes come next in it
  u_char *end;
  u_char *next[NGX_HTTP_MRUBY_WATCH_BYTES];

  ngx_http_mruby_watch_text_e text;
  // the arrays and objects that are open; the depth of the message, and that
  // of the object that is the value of the first name, or 0 outside them
  ngx_uint_t depth;
  ngx_uint_t message;
  ngx_uint_t member;
  // the digits of an escape
  ngx_uint_t code;
  ngx_uint_t digits;
  // the name that is read, as far as it is kept
  size_t seen_len;
  u_char seen[NGX_HTTP_MRUBY_WATCH_SEEN_MAX];
  // the next string is a name of the message or of the member; this one is
  unsigned names : 1;
  unsigned named : 1;
  // the value after the first name comes next
  unsigned found : 1;
  // the text does not start with an array or an object, so it is no JSON: a
  // client that looks for one in it could find a message
  unsigned loose : 1;
  // a string ended, and nothing but white space came after it
  unsigned after : 1;

  // the text is an SSE stream
  unsigned stream : 1;
  // the charset of the response has NEL in the byte 0x85
  unsigned latin : 1;
  // the last byte was the CR of a line end
  unsigned cr : 1;
  // the line comes after a byte order mark
  unsigned marked : 1;
  // the first line of data of the event did: the event has no other one
  unsigned whole : 1;
  ngx_http_mruby_watch_line_e line;
  // the bytes of the byte order mark, or of the name of a field, that were read
  ngx_uint_t matched;
  u_char field[NGX_HTTP_MRUBY_WATCH_FIELD_MAX];
  // the bytes of NEL (C2 85), U+2028 or U+2029 (E2 80 A8, E2 80 A9)
  ngx_uint_t mark;
} ngx_http_mruby_watch_t;

typedef struct ngx_http_mruby_body_reader_state_s {
  ngx_http_request_t *r;
  ngx_http_mruby_body_reader_conf_t *conf;

  // the kept part of the body, outside the request pool: it is freed after
  // the code ran, or by the cleanup of the state
  u_char *data;
  size_t len;
  size_t cap;
  // the length of the body when its header gave one, or -1
  off_t expected;
  // the bytes of the body that passed, kept or not
  off_t size;
  // the Content-Encoding of the response other than identity, or empty
  ngx_str_t encoding;

  // the response has a Content-Encoding other than identity
  unsigned encoded : 1;
  // the status was 206 when the header filter ran: the range filter, which
  // comes after this header filter, did not make it, and the body has the
  // length that the header gave
  unsigned partial : 1;
  // a buffer could not be allocated: the rest is not kept, and the code
  // runs without a body
  unsigned failed : 1;
  // the code runs: a call of the filter from it passes its buffers on
  unsigned running : 1;
  // the code ran, or the response has no body: the rest passes unread
  unsigned done : 1;
  // the header and the body wait for the code; it let them go on
  unsigned held : 1;
  unsigned released : 1;
  // the response ended at the member of stop_at
  unsigned stopped : 1;
  // what the caller gets in place of a held response that does not go on
  ngx_int_t refusal;
  // the search for the member of stop_at: in the response as a JSON text, and
  // as a stream; both for a media type that names both
  ngx_http_mruby_watch_t *watch[2];

  // the check of the JSON text of the body, at the first call of #json
  struct ngx_http_mrb_json_index_s *json;
} ngx_http_mruby_body_reader_state_t;

static ngx_http_output_header_filter_pt ngx_http_mruby_body_reader_next_header_filter;
static ngx_http_output_body_filter_pt ngx_http_mruby_body_reader_next_body_filter;

/* The directive */

#define NGX_HTTP_MRUBY_BODY_READER_MAX_SIZE "max_size="

/*
 * mruby_output_body_reader PATH [cache] [max_size=SIZE]
 * mruby_output_body_reader_code CODE [max_size=SIZE]
 *
 * The code comes first, as for the other filters (ngx_mrb_code_set reads it
 * from the first arguments), and the parameter after it.
 */
char *ngx_http_mruby_body_reader_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;
  ngx_http_mruby_body_reader_conf_t *bc;
  code_type_t form = NGX_MRB_CODE_FORM_OF(cmd);
  ngx_str_t *value = cf->args->elts;
  ngx_uint_t i, code_args, nelts;
  ngx_flag_t size = 0;
  ssize_t max_size;
  ngx_str_t s;
  char *rv;

  for (code_args = 1; code_args < cf->args->nelts; code_args++) {
    if (value[code_args].len >= sizeof(NGX_HTTP_MRUBY_BODY_READER_MAX_SIZE) - 1 &&
        ngx_strncmp(value[code_args].data, NGX_HTTP_MRUBY_BODY_READER_MAX_SIZE,
                    sizeof(NGX_HTTP_MRUBY_BODY_READER_MAX_SIZE) - 1) == 0) {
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

  bc = ngx_pcalloc(cf->pool, sizeof(ngx_http_mruby_body_reader_conf_t));
  if (bc == NULL) {
    return NGX_CONF_ERROR;
  }
  bc->max_size = NGX_HTTP_MRUBY_BODY_READER_MAX_SIZE_DEFAULT;
  bc->form = form;

  for (i = code_args; i < cf->args->nelts; i++) {
    if (size) {
      ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "invalid parameter \"%V\"", &value[i]);
      return NGX_CONF_ERROR;
    }
    size = 1;
    s.data = value[i].data + sizeof(NGX_HTTP_MRUBY_BODY_READER_MAX_SIZE) - 1;
    s.len = value[i].len - (sizeof(NGX_HTTP_MRUBY_BODY_READER_MAX_SIZE) - 1);
    max_size = ngx_parse_size(&s);
    if (max_size == NGX_ERROR || max_size == 0) {
      ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "invalid size in \"%V\"", &value[i]);
      return NGX_CONF_ERROR;
    }
    bc->max_size = (size_t)max_size;
  }

  /* mmcf->state is initialized in ngx_http_mruby_create_main_conf() */
  mlcf->state = mmcf->state;

  nelts = cf->args->nelts;
  cf->args->nelts = code_args;
  rv = ngx_mrb_code_set(cf, mmcf->state->mrb, &mlcf->code[NGX_HTTP_MRUBY_CODE_BODY_READER][form], form, MODULE_NAME,
                        __func__);
  cf->args->nelts = nelts;
  if (rv != NGX_CONF_OK) {
    return rv;
  }

  mmcf->uses[NGX_HTTP_MRUBY_CODE_BODY_READER][form] = 1;
  // the later body reader directive of a location sets the settings
  mlcf->body_reader = bc;

  return NGX_CONF_OK;
}

/* The state of a response */

static void ngx_http_mruby_body_reader_release(ngx_http_mruby_body_reader_state_t *st)
{
  if (st->data != NULL) {
    ngx_free(st->data);
    st->data = NULL;
  }
  st->cap = 0;
}

// marks the state in the cleanups of the request pool, where the filter
// finds it when the module context was replaced, and frees the kept body,
// which is not in the pool
static void ngx_http_mruby_body_reader_cleanup(void *data)
{
  ngx_http_mruby_body_reader_release(data);
}

static ngx_http_mruby_body_reader_state_t *ngx_http_mruby_body_reader_find(ngx_http_request_t *r)
{
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  ngx_http_mruby_body_reader_state_t *st;
  ngx_pool_cleanup_t *cln;

  if (ctx != NULL && ctx->body_reader != NULL && ctx->body_reader->r == r) {
    return ctx->body_reader;
  }
  // the newest cleanup comes first
  for (cln = r->pool->cleanup; cln != NULL; cln = cln->next) {
    if (cln->handler != ngx_http_mruby_body_reader_cleanup) {
      continue;
    }
    st = cln->data;
    if (st->r == r) {
      if (ctx != NULL) {
        ctx->body_reader = st;
      }
      return st;
    }
  }
  return NULL;
}

static void ngx_http_mruby_body_reader_fail(ngx_http_mruby_body_reader_state_t *st)
{
  ngx_log_error(NGX_LOG_ERR, st->r->connection->log, 0,
                "%s ERROR: the body reader failed to allocate a buffer for the body; the code runs without it",
                MODULE_NAME);
  ngx_http_mruby_body_reader_release(st);
  st->len = 0;
  st->failed = 1;
}

// counts n bytes of the body and keeps those within max_size
static void ngx_http_mruby_body_reader_keep(ngx_http_mruby_body_reader_state_t *st, u_char *p, size_t n)
{
  size_t max_size = st->conf->max_size;
  size_t take, cap;
  u_char *data;

  st->size += n;
  if (st->encoded || st->failed || st->len >= max_size || n == 0) {
    return;
  }
  take = ngx_min(n, max_size - st->len);

  if (st->len + take > st->cap) {
    if (st->cap == 0 && st->expected > 0) {
      // a known length: one buffer for all of it, up to max_size
      cap = (size_t)ngx_min(st->expected, (off_t)max_size);
    } else {
      cap = ngx_max(st->cap * 2, NGX_HTTP_MRUBY_BODY_READER_FIRST);
    }
    cap = ngx_max(cap, st->len + take);
    cap = ngx_min(cap, max_size);
    // outside the request pool, which keeps every step of the growth until
    // the request ends
    data = ngx_alloc(cap, st->r->connection->log);
    if (data == NULL) {
      ngx_http_mruby_body_reader_fail(st);
      return;
    }
    if (st->len > 0) {
      ngx_memcpy(data, st->data, st->len);
    }
    if (st->data != NULL) {
      ngx_free(st->data);
    }
    st->data = data;
    st->cap = cap;
  }
  ngx_memcpy(st->data + st->len, p, take);
  st->len += take;
}

// keeps the bytes of a buffer of the response
static void ngx_http_mruby_body_reader_take(ngx_http_mruby_body_reader_state_t *st, ngx_buf_t *b)
{
  if (ngx_buf_in_memory(b)) {
    ngx_http_mruby_body_reader_keep(st, b->pos, b->last - b->pos);
  } else if (b->in_file && b->file_last > b->file_pos) {
    // not reached for a body that is kept: filter_need_in_memory makes the
    // copy filter read it; a body that is not kept is only counted
    st->size += b->file_last - b->file_pos;
    if (!st->encoded && !st->failed) {
      ngx_log_error(NGX_LOG_ERR, st->r->connection->log, 0,
                    "%s ERROR: the body reader got a part of the response in a file; the code runs without the "
                    "body",
                    MODULE_NAME);
      ngx_http_mruby_body_reader_release(st);
      st->len = 0;
      st->failed = 1;
    }
  }
}

// whether the response has a Content-Encoding other than identity
static ngx_flag_t ngx_http_mruby_body_reader_encoded(ngx_http_request_t *r)
{
  ngx_table_elt_t *h = r->headers_out.content_encoding;

  return h != NULL && h->hash != 0 && h->value.len > 0 &&
         !(h->value.len == sizeof("identity") - 1 &&
           ngx_strncasecmp(h->value.data, (u_char *)"identity", h->value.len) == 0);
}

/* What a handler asked for */

// marks the plan in the cleanups of the request pool, as the state
static void ngx_http_mruby_body_reader_plan_cleanup(void *data)
{
  (void)data;
}

static ngx_http_mruby_body_reader_plan_t *ngx_http_mruby_body_reader_plan(ngx_http_request_t *r)
{
  ngx_http_mruby_body_reader_plan_t *plan;
  ngx_pool_cleanup_t *cln;

  // the newest cleanup comes first
  for (cln = r->pool->cleanup; cln != NULL; cln = cln->next) {
    if (cln->handler == ngx_http_mruby_body_reader_plan_cleanup) {
      plan = cln->data;
      if (plan->r == r) {
        return plan;
      }
    }
  }
  return NULL;
}

/* The search of stop_at */

// The next of these bytes from p on in the buffer that is read, or its end.
// w->next keeps it for the later calls, so that the buffer is searched once for
// each byte.
static ngx_inline u_char *ngx_http_mruby_watch_next(ngx_http_mruby_watch_t *w, u_char *p,
                                                    ngx_http_mruby_watch_byte_e i)
{
  static const u_char byte[] = {'"', '\\', LF, CR};

  if (w->next[i] < p) {
    w->next[i] = memchr(p, byte[i], w->end - p);
    if (w->next[i] == NULL) {
      w->next[i] = w->end;
    }
  }
  return w->next[i];
}

// The end of a run of bytes in a string: a quote, a backslash, the line end of
// a stream, or last
static ngx_inline u_char *ngx_http_mruby_watch_run(ngx_http_mruby_watch_t *w, u_char *p, u_char *last)
{
  u_char *q;
  ngx_uint_t i, n = w->stream ? NGX_HTTP_MRUBY_WATCH_BYTES : NGX_HTTP_MRUBY_WATCH_LF;

  for (i = 0; i < n; i++) {
    q = ngx_http_mruby_watch_next(w, p, i);
    last = ngx_min(last, q);
  }
  return last;
}

static ngx_inline void ngx_http_mruby_watch_keep(ngx_http_mruby_watch_t *w, const u_char *p, size_t n)
{
  n = ngx_min(n, sizeof(w->seen) - w->seen_len);
  ngx_memcpy(w->seen + w->seen_len, p, n);
  w->seen_len += n;
}

// a character of an escape in a name; a surrogate is in no name of stop_at
static void ngx_http_mruby_watch_keep_code(ngx_http_mruby_watch_t *w, ngx_uint_t code)
{
  u_char u[3];
  size_t n = 0;

  if (code < 0x80) {
    u[n++] = (u_char)code;
  } else if (code < 0x800) {
    u[n++] = (u_char)(0xc0 | (code >> 6));
    u[n++] = (u_char)(0x80 | (code & 0x3f));
  } else {
    u[n++] = (u_char)(0xe0 | (code >> 12));
    u[n++] = (u_char)(0x80 | ((code >> 6) & 0x3f));
    u[n++] = (u_char)(0x80 | (code & 0x3f));
  }
  ngx_http_mruby_watch_keep(w, u, n);
}

static void ngx_http_mruby_watch_reset(ngx_http_mruby_watch_t *w)
{
  w->text = NGX_HTTP_MRUBY_WATCH_START;
  w->depth = 0;
  w->message = 0;
  w->member = 0;
  w->names = 0;
  w->named = 0;
  w->found = 0;
  w->after = 0;
}

/*
 * Reads a text from p. Returns where it stopped: last; the line end of a
 * stream; the first byte that shows that the text is no JSON (loose is set
 * then); or NULL when the response has to end, with the reason in w->why.
 */
static u_char *ngx_http_mruby_watch_text(ngx_http_mruby_watch_t *w, u_char *p, u_char *last)
{
  u_char *q, c;

  while (p < last) {
    c = *p;
    if ((c == CR || c == LF) && w->stream) {
      return p;
    }
    if (c == '\0' && w->text <= NGX_HTTP_MRUBY_WATCH_VALUE) {
      // a client that finds the charset in the bytes of a JSON text takes it
      // for one in UTF-16 or UTF-32
      w->why = "a text has a NUL";
      return NULL;
    }

    switch (w->text) {
    case NGX_HTTP_MRUBY_WATCH_STRING:
      q = ngx_http_mruby_watch_run(w, p, last);
      if (w->named) {
        ngx_http_mruby_watch_keep(w, p, q - p);
      }
      p = q;
      if (p == last || (*p != '"' && *p != '\\')) {
        break;
      }
      if (*p++ == '\\') {
        w->text = NGX_HTTP_MRUBY_WATCH_ESCAPE;
        break;
      }
      w->text = NGX_HTTP_MRUBY_WATCH_VALUE;
      w->after = 1;
      if (!w->named) {
        break;
      }
      w->named = 0;
      if (w->depth != w->member) {
        w->found = ngx_mrb_json_same_name(w->seen, w->seen_len, w->name[0].data, w->name[0].len);
      } else if (ngx_mrb_json_same_name(w->seen, w->seen_len, w->name[1].data, w->name[1].len)) {
        w->why = "a message has this member";
        return NULL;
      }
      break;

    case NGX_HTTP_MRUBY_WATCH_ESCAPE:
      p++;
      w->text = NGX_HTTP_MRUBY_WATCH_STRING;
      if (c == 'u') {
        w->text = NGX_HTTP_MRUBY_WATCH_DIGITS;
        w->code = 0;
        w->digits = 0;
      } else if (w->named) {
        // '\b' and the others are in no name of stop_at
        ngx_http_mruby_watch_keep(w, &c, 1);
      }
      break;

    case NGX_HTTP_MRUBY_WATCH_DIGITS:
      if (c >= '0' && c <= '9') {
        c -= '0';
      } else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') {
        c = (c | 0x20) - 'a' + 10;
      } else {
        w->text = NGX_HTTP_MRUBY_WATCH_STRING;
        break;
      }
      p++;
      w->code = w->code << 4 | c;
      if (++w->digits == 4) {
        w->text = NGX_HTTP_MRUBY_WATCH_STRING;
        if (w->named) {
          ngx_http_mruby_watch_keep_code(w, w->code);
        }
      }
      break;

    case NGX_HTTP_MRUBY_WATCH_VALUE:
      p++;
      if (w->after && c != ' ' && c != '\t' && c != CR && c != LF) {
        // For a client that ends a line inside a string, at U+2028 for example,
        // the quotes after it are the other way round: where a string of the
        // message ends, one of its strings starts.
        if (c != ':' && c != ',' && c != '}' && c != ']' && !w->loose) {
          w->why = "a message is not JSON";
          return NULL;
        }
        w->after = 0;
      }
      switch (c) {
      case '"':
        w->text = NGX_HTTP_MRUBY_WATCH_STRING;
        w->named = w->names;
        w->names = 0;
        w->seen_len = 0;
        break;
      case '{':
      case '[':
        w->depth++;
        w->names = 0;
        if (c == '{' && w->message == 0) {
          w->message = w->depth;
          w->names = 1;
        } else if (c == '{' && w->found) {
          w->member = w->depth;
          w->names = 1;
        }
        w->found = 0;
        break;
      case '}':
      case ']':
        if (w->depth == w->member) {
          w->member = 0;
        } else if (w->depth == w->message) {
          w->message = 0;
        }
        w->names = 0;
        w->found = 0;
        if (--w->depth == 0) {
          ngx_http_mruby_watch_reset(w);
          // what follows the value is no JSON text any more
          w->loose = 1;
          return p;
        }
        break;
      case ',':
        w->names = w->depth == w->member || w->depth == w->message;
        w->found = 0;
        break;
      case ':':
      case ' ':
      case '\t':
      case CR:
      case LF:
        break;
      default:
        if ((c >= '0' && c <= '9') || ((c | 0x20) >= 'a' && (c | 0x20) <= 'z') || c == '-' || c == '+' || c == '.') {
          break;
        }
        if (!w->loose) {
          w->why = "a message is not JSON";
          return NULL;
        }
        ngx_http_mruby_watch_reset(w);
      }
      break;

    default: /* NGX_HTTP_MRUBY_WATCH_START */
      if (c == '{' || c == '[') {
        w->text = NGX_HTTP_MRUBY_WATCH_VALUE;
        break;
      }
      // the white space of JSON, and the bytes of a byte order mark
      if (!w->loose && c != ' ' && c != '\t' && c != CR && c != LF && c != 0xef && c != 0xbb && c != 0xbf) {
        w->loose = 1;
        return p;
      }
      p++;
    }
  }
  return p;
}

/*
 * Goes to the line end in a part of a stream that is not the data of a
 * message, or to last. Returns NULL at another character at which some clients
 * end a line, as String#splitlines of Python does: a line "data:" after it
 * would be one for them.
 */
static u_char *ngx_http_mruby_watch_eol(ngx_http_mruby_watch_t *w, u_char *p, u_char *last)
{
  u_char c;

  for (; p < last; p++) {
    c = *p;
    if (c >= 0x20 && c < 0x80) {
      w->mark = 0;
      continue;
    }
    if (c == CR || c == LF) {
      break;
    }
    if (c == 0x0b || c == 0x0c || (c >= 0x1c && c <= 0x1e) || (c == 0x85 && (w->latin || w->mark == 1)) ||
        ((c == 0xa8 || c == 0xa9) && w->mark == 3)) {
      w->why = "a line has a character at which some clients end it";
      return NULL;
    }
    w->mark = c == 0xc2 ? 1 : c == 0xe2 ? 2 : c == 0x80 && w->mark == 2 ? 3 : 0;
  }
  return p;
}

// Whether the name of the field is the len bytes of text
static ngx_inline ngx_flag_t ngx_http_mruby_watch_field(ngx_http_mruby_watch_t *w, const char *text, size_t len)
{
  return w->matched == len && ngx_memcmp(w->field, text, len) == 0;
}

/*
 * Reads the bytes of a stream; NGX_DECLINED when the response has to end. It
 * also ends where clients read a line in more than one way. A CR alone is the
 * end of one for some only. A line with a field that a stream does not have is
 * data for a client that leaves out a second byte order mark, or its bytes as
 * the characters U+00EF U+00BB U+00BF. A client that leaves out none does not
 * have the line after a byte order mark.
 */
static ngx_int_t ngx_http_mruby_watch_stream(ngx_http_mruby_watch_t *w, u_char *p, u_char *last)
{
  static const u_char bom[] = {0xef, 0xbb, 0xbf};
  u_char *q;

  while (p < last) {
    if (w->cr) {
      if (*p != LF) {
        w->why = "a line ends with a CR alone";
        return NGX_DECLINED;
      }
      w->cr = 0;
      p++;
      continue;
    }

    switch (w->line) {
    case NGX_HTTP_MRUBY_WATCH_BOM:
      if (w->matched < sizeof(bom) && *p == bom[w->matched]) {
        w->matched++;
        p++;
        continue;
      }
      if (w->matched > 0 && w->matched < sizeof(bom)) {
        w->why = "a line has a field that a stream does not have";
        return NGX_DECLINED;
      }
      w->marked = w->matched > 0;
      w->line = NGX_HTTP_MRUBY_WATCH_FIELD;
      w->matched = 0;
      continue;

    case NGX_HTTP_MRUBY_WATCH_FIELD:
      if (*p != ':' && *p != CR && *p != LF) {
        if (w->matched == sizeof(w->field)) {
          w->why = "a line has a field that a stream does not have";
          return NGX_DECLINED;
        }
        w->field[w->matched++] = *p++;
        continue;
      }
      if (w->matched == 0 && *p != ':') {
        // the empty line after an event
        if (w->text != NGX_HTTP_MRUBY_WATCH_START && !w->loose) {
          w->why = "a message is not JSON";
          return NGX_DECLINED;
        }
        ngx_http_mruby_watch_reset(w);
        w->loose = 0;
        w->whole = 0;
        break;
      }
      w->line = NGX_HTTP_MRUBY_WATCH_OTHER;
      if (ngx_http_mruby_watch_field(w, "data", sizeof("data") - 1)) {
        if (w->whole) {
          w->why = "the data after a byte order mark has more than one line";
          return NGX_DECLINED;
        }
        w->whole = w->marked;
        w->line = NGX_HTTP_MRUBY_WATCH_SPACE;
      } else if (w->matched > 0 && !ngx_http_mruby_watch_field(w, "event", sizeof("event") - 1) &&
                 !ngx_http_mruby_watch_field(w, "id", sizeof("id") - 1) &&
                 !ngx_http_mruby_watch_field(w, "retry", sizeof("retry") - 1)) {
        w->why = "a line has a field that a stream does not have";
        return NGX_DECLINED;
      }
      if (*p != ':') {
        // a field without a value
        break;
      }
      p++;
      continue;

    case NGX_HTTP_MRUBY_WATCH_SPACE:
      w->line = NGX_HTTP_MRUBY_WATCH_DATA;
      if (*p == ' ') {
        p++;
      }
      continue;

    case NGX_HTTP_MRUBY_WATCH_DATA:
      if (w->loose) {
        q = ngx_http_mruby_watch_eol(w, p, last);
        while (q != NULL && p != NULL && p < q) {
          p = ngx_http_mruby_watch_text(w, p, q);
        }
        p = q == NULL ? NULL : p;
      } else {
        p = ngx_http_mruby_watch_text(w, p, last);
      }
      if (p == NULL) {
        return NGX_DECLINED;
      }
      if (p == last || (*p != CR && *p != LF)) {
        continue;
      }
      if (w->text > NGX_HTTP_MRUBY_WATCH_STRING) {
        // the line end between two lines of data ends an escape
        w->text = NGX_HTTP_MRUBY_WATCH_STRING;
      }
      break;

    default: /* NGX_HTTP_MRUBY_WATCH_OTHER */
      p = ngx_http_mruby_watch_eol(w, p, last);
      if (p == NULL) {
        return NGX_DECLINED;
      }
      if (p == last) {
        continue;
      }
    }

    w->cr = *p++ == CR;
    w->line = NGX_HTTP_MRUBY_WATCH_FIELD;
    w->matched = 0;
    w->mark = 0;
    w->marked = 0;
  }
  return NGX_OK;
}

// Reads the bytes of a buffer; NGX_DECLINED when the response has to end
static ngx_int_t ngx_http_mruby_watch_buffer(ngx_http_mruby_watch_t *w, u_char *p, u_char *last)
{
  w->end = last;
  ngx_memzero(w->next, sizeof(w->next));

  if (w->stream) {
    return ngx_http_mruby_watch_stream(w, p, last);
  }
  while (p != NULL && p < last) {
    p = ngx_http_mruby_watch_text(w, p, last);
  }
  return p == NULL ? NGX_DECLINED : NGX_OK;
}

// Whether the bytes from p to last may go on
static ngx_flag_t ngx_http_mruby_body_reader_watched(ngx_http_mruby_body_reader_state_t *st, u_char *p, u_char *last)
{
  ngx_http_mruby_watch_t *w;
  ngx_uint_t i;

  for (i = 0; i < 2; i++) {
    w = st->watch[i];
    if (w != NULL && ngx_http_mruby_watch_buffer(w, p, last) != NGX_OK) {
      ngx_log_error(
          NGX_LOG_ERR, st->r->connection->log, 0,
          "%s ERROR: the response ends before the member \"%V.%V\" of a JSON message could reach the client: %s",
          MODULE_NAME, &w->name[0], &w->name[1], w->why);
      return 0;
    }
  }
  return 1;
}

// Whether s is the len bytes of text, in any case
static ngx_flag_t ngx_http_mruby_body_reader_is(ngx_str_t *s, char *text, size_t len)
{
  return s->len == len && ngx_strncasecmp(s->data, (u_char *)text, len) == 0;
}

// Whether a part of the Content-Type has the len bytes of text
static ngx_flag_t ngx_http_mruby_body_reader_names(ngx_str_t *part, char *text, size_t len)
{
  return part->len >= len && ngx_strlcasestrn(part->data, part->data + part->len, (u_char *)text, len - 1) != NULL;
}

// The charsets whose text the search can read: UTF-8, and those that have the
// bytes of ASCII and no other line end than NEL
static ngx_int_t ngx_http_mruby_body_reader_charset(ngx_http_request_t *r, ngx_flag_t *latin)
{
  static ngx_str_t utf8[] = {ngx_string("utf-8"), ngx_string("utf8"), ngx_string("us-ascii")};
  static ngx_str_t others[] = {ngx_string("iso-8859-1"), ngx_string("windows-1252")};
  ngx_str_t s = r->headers_out.charset, rest;
  ngx_uint_t i;

  *latin = 0;
  if (s.len == 0) {
    // nginx takes a charset only from a parameter "charset="
    return ngx_http_mruby_body_reader_names(&r->headers_out.content_type, "charset", sizeof("charset") - 1)
               ? NGX_DECLINED
               : NGX_OK;
  }
  // nginx takes the parameters after it as well
  rest.data = ngx_strlchr(s.data, s.data + s.len, ';');
  if (rest.data != NULL) {
    rest.len = s.data + s.len - rest.data;
    if (ngx_http_mruby_body_reader_names(&rest, "charset", sizeof("charset") - 1)) {
      return NGX_DECLINED;
    }
    s.len -= rest.len;
  }
  while (s.len > 0 && (s.data[s.len - 1] == ' ' || s.data[s.len - 1] == '"')) {
    s.len--;
  }
  for (i = 0; i < sizeof(utf8) / sizeof(utf8[0]); i++) {
    if (ngx_http_mruby_body_reader_is(&s, (char *)utf8[i].data, utf8[i].len)) {
      return NGX_OK;
    }
  }
  *latin = 1;
  for (i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
    if (ngx_http_mruby_body_reader_is(&s, (char *)others[i].data, others[i].len)) {
      return NGX_OK;
    }
  }
  return NGX_DECLINED;
}

// Whether a Location leads to another URL than a path of this server. Clients
// take a backslash for a slash, and leave out a tab.
static ngx_flag_t ngx_http_mruby_body_reader_elsewhere(ngx_str_t *url)
{
  return url->len > 0 && (url->data[0] != '/' ||
                          (url->len > 1 && (url->data[1] == '/' || url->data[1] == '\\' || url->data[1] <= ' ')));
}

/*
 * Why a response keeps from the reader what the client gets, or NULL: a
 * redirect whose answer does not come through this server, and a body with a
 * Content-Encoding. Every line counts, as clients differ in the one that they
 * take of a header that is given twice.
 */
static const char *ngx_http_mruby_body_reader_hidden(ngx_http_request_t *r)
{
  ngx_flag_t redirect = r->headers_out.status >= NGX_HTTP_SPECIAL_RESPONSE;
  ngx_list_part_t *part = &r->headers_out.headers.part;
  ngx_table_elt_t *h = part->elts;
  ngx_uint_t i;

  for (i = 0; /* void */; i++) {
    if (i >= part->nelts) {
      if (part->next == NULL) {
        return NULL;
      }
      part = part->next;
      h = part->elts;
      i = 0;
    }
    if (h[i].hash == 0) {
      continue;
    }
    if (redirect) {
      if (ngx_http_mruby_body_reader_is(&h[i].key, "Location", sizeof("Location") - 1) &&
          ngx_http_mruby_body_reader_elsewhere(&h[i].value)) {
        return "it redirects the client to another URL than a path of this server";
      }
    } else if (ngx_http_mruby_body_reader_is(&h[i].key, "Content-Encoding", sizeof("Content-Encoding") - 1) &&
               h[i].value.len > 0 && !ngx_http_mruby_body_reader_is(&h[i].value, "identity", sizeof("identity") - 1)) {
      return "it has a Content-Encoding; proxy_set_header Accept-Encoding \"\"; asks the upstream for one without it";
    }
  }
}

/*
 * Prepares the state for what a handler asked for. Returns NULL, or why the
 * client does not get the response.
 */
static const char *ngx_http_mruby_body_reader_apply(ngx_http_mruby_body_reader_state_t *st,
                                                    ngx_http_mruby_body_reader_plan_t *plan)
{
  ngx_http_request_t *r = st->r;
  ngx_flag_t stream, json, latin;
  const char *why;
  ngx_uint_t i;

  if (r->headers_out.status < NGX_HTTP_OK) {
    // nginx sends a status of 1xx on as that of the response, with a body: the
    // client leaves it out, and takes what follows for the response. It takes
    // an answer without a status line for one of HTTP/0.9, and the client gets
    // the bytes without a header, also of the 502.
    r->http_version = plan->http_version;
    return "it does not start with the status of a response";
  }
  if (r->headers_out.status >= NGX_HTTP_BAD_REQUEST || r->headers_out.status == NGX_HTTP_NO_CONTENT) {
    return NULL;
  }
  if (plan->hold && r->headers_out.status < NGX_HTTP_SPECIAL_RESPONSE) {
    // the code sees a Content-Encoding
    st->held = 1;
    st->refusal = NGX_HTTP_BAD_GATEWAY;
    // the range filter would take a range for the header, after the body
    // passed it
    r->allow_ranges = 0;
    // for the upstream of an error_page (ngx_http_mruby_header_filter_send)
    if (r == r->main) {
      r->preserve_body = 1;
    }
    return NULL;
  }

  why = ngx_http_mruby_body_reader_hidden(r);
  if (why != NULL || r->headers_out.status >= NGX_HTTP_SPECIAL_RESPONSE) {
    return why;
  }
  if (ngx_http_mruby_body_reader_charset(r, &latin) != NGX_OK) {
    return "it has another charset than UTF-8";
  }
  stream = ngx_http_mruby_body_reader_names(&r->headers_out.content_type, "event-stream", sizeof("event-stream") - 1);
  json = !stream || ngx_http_mruby_body_reader_names(&r->headers_out.content_type, "json", sizeof("json") - 1);
  for (i = 0; i < 2; i++) {
    if (i == 0 ? !json : !stream) {
      continue;
    }
    st->watch[i] = ngx_pcalloc(r->pool, sizeof(ngx_http_mruby_watch_t));
    if (st->watch[i] == NULL) {
      return "no memory to read it";
    }
    st->watch[i]->name = plan->name;
    st->watch[i]->stream = i;
    st->watch[i]->latin = latin;
  }
  return NULL;
}

/* The filters */

// nginx makes the response for the 502, which error_page can replace. The
// headers of the refused response are not those of the 502, and a cache does
// not keep it.
static ngx_int_t ngx_http_mruby_body_reader_refuse(ngx_http_request_t *r)
{
  ngx_http_clean_header(r);
  r->upstream->cacheable = 0;
  return NGX_HTTP_BAD_GATEWAY;
}

static ngx_int_t ngx_http_mruby_body_reader_header_filter(ngx_http_request_t *r)
{
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_body_reader_state_t *st;
  ngx_http_mruby_body_reader_plan_t *plan;
  ngx_http_mruby_ctx_t *ctx;
  ngx_pool_cleanup_t *cln;
  ngx_table_elt_t *h;
  const char *why;

  if (mlcf->body_reader == NULL || r->header_only) {
    return ngx_http_mruby_body_reader_next_header_filter(r);
  }

  cln = ngx_pool_cleanup_add(r->pool, sizeof(ngx_http_mruby_body_reader_state_t));
  if (cln == NULL) {
    return NGX_ERROR;
  }
  st = cln->data;
  ngx_memzero(st, sizeof(ngx_http_mruby_body_reader_state_t));
  st->r = r;
  st->conf = mlcf->body_reader;
  st->expected = r->headers_out.content_length_n;
  st->partial = (r->headers_out.status == NGX_HTTP_PARTIAL_CONTENT);
  cln->handler = ngx_http_mruby_body_reader_cleanup;

  if (ngx_http_mruby_body_reader_encoded(r)) {
    h = r->headers_out.content_encoding;
    st->encoded = 1;
    st->encoding.data = ngx_pnalloc(r->pool, h->value.len);
    if (st->encoding.data == NULL) {
      return NGX_ERROR;
    }
    ngx_memcpy(st->encoding.data, h->value.data, h->value.len);
    st->encoding.len = h->value.len;
  } else {
    // the copy filter reads the parts of the response that are in a file
    // into memory, where the filter reads them
    r->filter_need_in_memory = 1;
  }

  ctx = ngx_mrb_http_get_module_ctx(NULL, r);
  if (ctx == NULL) {
    return NGX_ERROR;
  }
  ctx->body_reader = st;

  // an answer of nginx or of a handler has nothing that a handler asked to
  // check
  plan = r->upstream != NULL ? ngx_http_mruby_body_reader_plan(r) : NULL;
  if (plan != NULL) {
    why = ngx_http_mruby_body_reader_apply(st, plan);
    if (why != NULL) {
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                    "%s ERROR: the body reader cannot check the response: %s; the client gets 502", MODULE_NAME, why);
      st->done = 1;
      return ngx_http_mruby_body_reader_refuse(r);
    }
    if (st->held) {
      return NGX_OK;
    }
  }

  return ngx_http_mruby_body_reader_next_header_filter(r);
}

// Sends a held response on: its header, and the body that was kept
static ngx_int_t ngx_http_mruby_body_reader_send(ngx_http_mruby_body_reader_state_t *st, ngx_flag_t last_buf,
                                                 ngx_flag_t last_in_chain)
{
  ngx_http_request_t *r = st->r;
  ngx_chain_t out;
  ngx_buf_t *b;
  ngx_int_t rc;

  rc = ngx_http_mruby_body_reader_next_header_filter(r);
  if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
    // the response that another filter wants in its place, as the caller of
    // ngx_http_send_header gets it
    st->held = 1;
    st->refusal = rc;
    return rc == NGX_ERROR ? NGX_ERROR : NGX_OK;
  }
  if (st->len == 0 && !last_buf && !last_in_chain) {
    return NGX_OK;
  }

  b = ngx_calloc_buf(r->pool);
  if (b == NULL) {
    return NGX_ERROR;
  }
  // the bytes stay until the request ends, and the cleanup of the state frees
  // them
  b->start = b->pos = st->data;
  b->last = b->end = st->data + st->len;
  b->memory = st->len > 0;
  b->last_buf = last_buf;
  b->last_in_chain = last_in_chain;
  // nginx takes an empty buffer without last_buf, as at the end of a
  // subrequest, only with sync
  b->sync = st->len == 0 && !last_buf;
  out.buf = b;
  out.next = NULL;

  return ngx_http_mruby_body_reader_next_body_filter(r, &out);
}

/*
 * The body of a held response. nginx gets its buffers back at once, so that it
 * reads on. The refusal goes to the caller when nginx is done with the
 * upstream: ngx_http_upstream_finalize_request sends a last buffer, or, for an
 * answer that ended early, one that only flushes, and gives what it gets to
 * ngx_http_finalize_request, which makes the response for it.
 *
 * nginx sends an answer from the cache with one call for its body, whose
 * result goes to ngx_http_finalize_request: for one that it takes in place of
 * the upstream's (proxy_cache_use_stale, proxy_cache_revalidate), it is not
 * done with the upstream at that call, but has sent no header of it.
 */
static ngx_int_t ngx_http_mruby_body_reader_hold(ngx_http_mruby_body_reader_state_t *st, ngx_chain_t *in)
{
  ngx_http_request_t *r = st->r;
  ngx_flag_t last_buf = 0, last_in_chain = 0, flush = 0;
  ngx_int_t rc;
  ngx_chain_t *cl;
  ngx_buf_t *b;

  for (cl = in; cl != NULL; cl = cl->next) {
    b = cl->buf;
    if (!st->done) {
      ngx_http_mruby_body_reader_take(st, b);
    }
    b->pos = b->last;
    b->file_pos = b->file_last;
    last_buf |= b->last_buf;
    last_in_chain |= b->last_in_chain;
    flush |= b->flush;
  }

  if (!st->done && (last_buf || (r != r->main && last_in_chain) || (st->expected >= 0 && st->size >= st->expected) ||
                    st->encoded || st->failed || st->size > (off_t)st->conf->max_size)) {
    st->done = 1;
    st->running = 1;
    (void)ngx_http_mruby_body_reader_run(r, st->conf->form);
    st->running = 0;
    if (st->released && !st->encoded && !st->failed && st->size <= (off_t)st->conf->max_size) {
      st->held = 0;
      rc = ngx_http_mruby_body_reader_send(st, last_buf, last_in_chain);
      if (!st->held || rc == NGX_ERROR) {
        return rc;
      }
    } else {
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                    "%s ERROR: the code of the body reader did not let the response go on; the client gets 502",
                    MODULE_NAME);
      r->upstream->cacheable = 0;
    }
    ngx_http_mruby_body_reader_release(st);
    ngx_http_mruby_end_upstream(r);
  }

  if ((r->upstream->header_sent && r->upstream->cleanup != NULL) || !(last_buf || last_in_chain || flush)) {
    return NGX_OK;
  }
  if (!st->done) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                  "%s ERROR: the response ended early, before the body reader could check it; the client gets 502",
                  MODULE_NAME);
    st->done = 1;
    ngx_http_mruby_body_reader_release(st);
  }
  st->held = 0;
  // the header is that of the answer still, unless another filter refused it
  return st->refusal == NGX_HTTP_BAD_GATEWAY ? ngx_http_mruby_body_reader_refuse(r) : st->refusal;
}

static ngx_int_t ngx_http_mruby_body_reader_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_body_reader_state_t *st;
  ngx_flag_t last = 0;
  ngx_chain_t *cl;
  ngx_buf_t *b;

  if (mlcf->body_reader == NULL || in == NULL) {
    return ngx_http_mruby_body_reader_next_body_filter(r, in);
  }
  st = ngx_http_mruby_body_reader_find(r);
  if (st != NULL && !st->running && (st->held || st->stopped)) {
    return st->held ? ngx_http_mruby_body_reader_hold(st, in) : NGX_ERROR;
  }
  if (st == NULL || st->done || st->running) {
    return ngx_http_mruby_body_reader_next_body_filter(r, in);
  }
  if (r->header_only || r->headers_out.status == NGX_HTTP_NO_CONTENT ||
      r->headers_out.status == NGX_HTTP_NOT_MODIFIED) {
    // a response without a body: nginx's header filter found one (HEAD, a
    // 204 or 304 of nginx), or a 204 or 304 that nginx relays from an
    // upstream, whose status line keeps the HTTP/1.1 header filter from
    // marking it, and for which the upstream sends an empty last buffer
    st->done = 1;
    ngx_http_mruby_body_reader_release(st);
    return ngx_http_mruby_body_reader_next_body_filter(r, in);
  }

  for (cl = in; cl != NULL; cl = cl->next) {
    b = cl->buf;
    ngx_http_mruby_body_reader_take(st, b);
    if ((st->watch[0] != NULL || st->watch[1] != NULL) &&
        (ngx_buf_in_memory(b) ? !ngx_http_mruby_body_reader_watched(st, b->pos, b->last) : ngx_buf_size(b) > 0)) {
      // the response ends as an incomplete one, as that of the event filter
      st->done = 1;
      st->stopped = 1;
      ngx_http_mruby_body_reader_release(st);
      ngx_http_mruby_end_upstream(r);
      return NGX_ERROR;
    }
    if (b->last_buf || (r != r->main && b->last_in_chain)) {
      last = 1;
    }
  }

  // A body whose header gave its length ends with its last byte. nginx
  // passes the last buffer of a proxied response in a later call
  // (ngx_http_send_special), and an mruby body filter of the location, which
  // comes after this filter, sends the whole response as soon as it has the
  // last byte of that length: the code runs now, before it. A 206 that the
  // range filter made is left out: its header filter runs after this one,
  // when the reader has taken the length of the whole resource, and its body
  // filter, which comes before this filter, sends the bytes of the ranges,
  // with the last buffer. A 206 that the upstream or the handler gave is not:
  // the range filter leaves it as it is.
  if (!last && st->expected >= 0 && st->size >= st->expected &&
      (r->headers_out.status != NGX_HTTP_PARTIAL_CONTENT || st->partial)) {
    last = 1;
  }

  if (last) {
    st->done = 1;
    st->running = 1;
    // an exception is logged, and the response goes on
    (void)ngx_http_mruby_body_reader_run(r, st->conf->form);
    st->running = 0;
    ngx_http_mruby_body_reader_release(st);
  }

  return ngx_http_mruby_body_reader_next_body_filter(r, in);
}

void ngx_http_mruby_body_reader_init(void)
{
  ngx_http_mruby_body_reader_next_header_filter = ngx_http_top_header_filter;
  ngx_http_top_header_filter = ngx_http_mruby_body_reader_header_filter;
  ngx_http_mruby_body_reader_next_body_filter = ngx_http_top_body_filter;
  ngx_http_top_body_filter = ngx_http_mruby_body_reader_body_filter;
}

/* Nginx::Filter::Body */

static ngx_http_mruby_body_reader_state_t *ngx_mrb_body_reader_current(mrb_state *mrb)
{
  ngx_http_request_t *r =
      ngx_http_mrb_request(mrb, NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_BODY_READER), "Nginx::Filter::Body#");
  ngx_http_mruby_body_reader_state_t *st = ngx_http_mruby_body_reader_find(r);

  if (st == NULL || !st->running) {
    // not reached: the filter runs its code only at the end of a response
    mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx::Filter::Body: the body reader runs for no response");
  }
  return st;
}

static mrb_value ngx_mrb_body_reader_data(mrb_state *mrb, mrb_value self)
{
  ngx_http_mruby_body_reader_state_t *st = ngx_mrb_body_reader_current(mrb);

  if (st->encoded || st->failed) {
    return mrb_nil_value();
  }
  return mrb_str_new(mrb, (char *)st->data, st->len);
}

static mrb_value ngx_mrb_body_reader_json(mrb_state *mrb, mrb_value self)
{
  ngx_http_mruby_body_reader_state_t *st = ngx_mrb_body_reader_current(mrb);

  if (st->encoded) {
    mrb_raisef(mrb, E_RUNTIME_ERROR,
               "Nginx::Filter::Body#json: the response has Content-Encoding %l, which the body reader does not "
               "decode",
               (char *)st->encoding.data, (size_t)st->encoding.len);
  }
  if (st->failed) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx::Filter::Body#json: the body reader could not keep the body");
  }
  if (st->size > (off_t)st->conf->max_size) {
    mrb_raisef(mrb, E_RUNTIME_ERROR,
               "Nginx::Filter::Body#json: the response body is larger than max_size %i; the body reader kept its "
               "first %i bytes",
               (mrb_int)st->conf->max_size, (mrb_int)st->len);
  }
  return ngx_mrb_json_response_value(mrb, st->r, st->data, st->len, &st->json);
}

static mrb_value ngx_mrb_body_reader_size(mrb_state *mrb, mrb_value self)
{
  ngx_http_mruby_body_reader_state_t *st = ngx_mrb_body_reader_current(mrb);

  return mrb_int_value(mrb, (mrb_int)st->size);
}

static mrb_value ngx_mrb_body_reader_truncated(mrb_state *mrb, mrb_value self)
{
  ngx_http_mruby_body_reader_state_t *st = ngx_mrb_body_reader_current(mrb);

  return mrb_bool_value(!st->encoded && st->size > (off_t)st->conf->max_size);
}

static mrb_value ngx_mrb_body_reader_content_encoding(mrb_state *mrb, mrb_value self)
{
  ngx_http_mruby_body_reader_state_t *st = ngx_mrb_body_reader_current(mrb);

  if (!st->encoded) {
    return mrb_nil_value();
  }
  return mrb_str_new(mrb, (char *)st->encoding.data, st->encoding.len);
}

// Whether the response is an answer of an upstream that a handler asked to
// hold, also one from the cache of nginx
static mrb_value ngx_mrb_body_reader_held(mrb_state *mrb, mrb_value self)
{
  return mrb_bool_value(ngx_mrb_body_reader_current(mrb)->held);
}

// Lets a held response go on, once the code has run
static mrb_value ngx_mrb_body_reader_release(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_body_reader_current(mrb)->released = 1;
  return mrb_nil_value();
}

// The plan of the request whose handler runs
static ngx_http_mruby_body_reader_plan_t *ngx_mrb_body_reader_plan(mrb_state *mrb)
{
  ngx_http_request_t *r = ngx_http_mrb_request(mrb, NGX_MRB_EXEC_HTTP_REQUEST, "Nginx::Filter::Body.");
  ngx_http_mruby_body_reader_plan_t *plan = ngx_http_mruby_body_reader_plan(r);
  ngx_pool_cleanup_t *cln;

  if (plan == NULL) {
    cln = ngx_pool_cleanup_add(r->pool, sizeof(ngx_http_mruby_body_reader_plan_t));
    if (cln == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
    }
    plan = cln->data;
    plan->r = r;
    plan->http_version = r->http_version;
    cln->handler = ngx_http_mruby_body_reader_plan_cleanup;
  }
  plan->hold = 0;
  plan->name[0].len = 0;
  plan->name[1].len = 0;
  return plan;
}

static mrb_value ngx_mrb_body_reader_hold(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_body_reader_plan(mrb)->hold = 1;
  return mrb_nil_value();
}

static mrb_value ngx_mrb_body_reader_stop_at(mrb_state *mrb, mrb_value self)
{
  ngx_http_mruby_body_reader_plan_t *plan;
  const char *name[2];
  mrb_int len[2];
  ngx_uint_t i;
  u_char *p;

  mrb_get_args(mrb, "ss", &name[0], &len[0], &name[1], &len[1]);
  if (len[0] < 1 || len[1] < 1 || len[0] > NGX_HTTP_MRUBY_WATCH_NAME_MAX || len[1] > NGX_HTTP_MRUBY_WATCH_NAME_MAX) {
    mrb_raisef(mrb, E_ARGUMENT_ERROR, "a name of Nginx::Filter::Body.stop_at has 1 to %d bytes",
               NGX_HTTP_MRUBY_WATCH_NAME_MAX);
  }
  plan = ngx_mrb_body_reader_plan(mrb);
  p = ngx_pnalloc(plan->r->pool, len[0] + len[1]);
  if (p == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  for (i = 0; i < 2; i++) {
    plan->name[i].data = p;
    plan->name[i].len = (size_t)len[i];
    p = ngx_cpymem(p, name[i], len[i]);
  }
  return mrb_nil_value();
}

void ngx_mrb_body_reader_class_init(mrb_state *mrb, struct RClass *class)
{
  struct RClass *class_filter = mrb_class_get_under(mrb, class, "Filter");
  struct RClass *class_body = mrb_define_class_under(mrb, class_filter, "Body", mrb->object_class);

  mrb_define_method(mrb, class_body, "data", ngx_mrb_body_reader_data, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_body, "json", ngx_mrb_body_reader_json, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_body, "size", ngx_mrb_body_reader_size, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_body, "truncated?", ngx_mrb_body_reader_truncated, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_body, "content_encoding", ngx_mrb_body_reader_content_encoding, MRB_ARGS_NONE());
  // for the parts of ngx_mruby, not in the reference
  mrb_define_method(mrb, class_body, "held?", ngx_mrb_body_reader_held, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_body, "release", ngx_mrb_body_reader_release, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class_body, "hold", ngx_mrb_body_reader_hold, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class_body, "stop_at", ngx_mrb_body_reader_stop_at, MRB_ARGS_REQ(2));
}
