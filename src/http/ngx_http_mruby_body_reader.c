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
 * A method that is not in the reference changes this for the answer of an
 * upstream to one request. A handler calls it before nginx sends the request
 * on, and Nginx::MCP::Pin#check does, so that a client gets no definition of a
 * tool that Nginx::MCP.read_response has not compared:
 *
 * - Nginx::Filter::Body.hold: the header and the body of an answer with a
 *   status of success wait here until the code has run, and go on when it
 *   called Nginx::Filter::Body#release. Otherwise the client gets 502, which
 *   error_page can handle, and nothing of the answer, also when the answer is
 *   larger than max_size, or ends before its last byte. The code runs as soon
 *   as the answer is larger than max_size.
 */

#define NGX_HTTP_MRUBY_BODY_READER_MAX_SIZE_DEFAULT (1024 * 1024)
// the first size of the buffer of a body whose length is not known
#define NGX_HTTP_MRUBY_BODY_READER_FIRST 4096

// What a handler asked for the answer of the upstream to a request
typedef struct {
  ngx_http_request_t *r;
  // Nginx::Filter::Body.hold
  unsigned hold : 1;
} ngx_http_mruby_body_reader_plan_t;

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
  // what the caller gets in place of a held response that does not go on
  ngx_int_t refusal;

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

// Prepares the state for what a handler asked for
static void ngx_http_mruby_body_reader_apply(ngx_http_mruby_body_reader_state_t *st,
                                             ngx_http_mruby_body_reader_plan_t *plan)
{
  ngx_http_request_t *r = st->r;

  if (r->headers_out.status < NGX_HTTP_OK || r->headers_out.status >= NGX_HTTP_SPECIAL_RESPONSE ||
      r->headers_out.status == NGX_HTTP_NO_CONTENT || !plan->hold) {
    return;
  }
  // the code sees a Content-Encoding
  st->held = 1;
  st->refusal = NGX_HTTP_BAD_GATEWAY;
  // the range filter would take a range for the header, after the body passed
  // it
  r->allow_ranges = 0;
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
    ngx_http_mruby_body_reader_apply(st, plan);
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

  if (r->upstream->cleanup != NULL || !(last_buf || last_in_chain || flush)) {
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
  if (st != NULL && !st->running && st->held) {
    return ngx_http_mruby_body_reader_hold(st, in);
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
    cln->handler = ngx_http_mruby_body_reader_plan_cleanup;
  }
  return plan;
}

static mrb_value ngx_mrb_body_reader_hold(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_body_reader_plan(mrb)->hold = 1;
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
}
