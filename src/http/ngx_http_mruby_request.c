/*
// ngx_http_mruby_request.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_http_mruby_request.h"

#include "ngx_http_mruby_core.h"
#include "ngx_http_mruby_module.h"

#include <mruby.h>
#include <mruby/array.h>
#include <mruby/class.h>
#include <mruby/hash.h>
#include <mruby/presym.h>
#include <mruby/string.h>
#include <mruby/variable.h>

#define NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_MEMBER_STR(method_suffix, member)                                      \
  static mrb_value ngx_mrb_get_##method_suffix(mrb_state *mrb, mrb_value self);                                        \
  static mrb_value ngx_mrb_get_##method_suffix(mrb_state *mrb, mrb_value self)                                         \
  {                                                                                                                    \
    ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);                                                         \
    return mrb_str_new(mrb, (const char *)member.data, member.len);                                                    \
  }

#define NGX_MRUBY_DEFINE_METHOD_NGX_SET_REQUEST_MEMBER_STR(method_suffix, member)                                      \
  static mrb_value ngx_mrb_set_##method_suffix(mrb_state *mrb, mrb_value self);                                        \
  static mrb_value ngx_mrb_set_##method_suffix(mrb_state *mrb, mrb_value self)                                         \
  {                                                                                                                    \
    mrb_value arg;                                                                                                     \
    size_t len;                                                                                                        \
    ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);                                                         \
    mrb_get_args(mrb, "o", &arg);                                                                                      \
    if (mrb_nil_p(arg)) {                                                                                              \
      return self;                                                                                                     \
    }                                                                                                                  \
    arg = mrb_ensure_string_type(mrb, arg);                                                                            \
    len = RSTRING_LEN(arg);                                                                                            \
    member.len = len;                                                                                                  \
    member.data = (u_char *)ngx_palloc(r->pool, len);                                                                  \
    ngx_memcpy(member.data, RSTRING_PTR(arg), len);                                                                    \
    return self;                                                                                                       \
  }

/* Like the generic member setter, and in addition rejects a CR, an LF or a NUL
 * in the value before it is stored. It is used for the members that nginx
 * sends verbatim on the request line to an upstream (the method, the unparsed
 * URI and the request arguments). */
#define NGX_MRUBY_DEFINE_METHOD_NGX_SET_REQUEST_MEMBER_STR_CHECKED(method_suffix, member, msg)                         \
  static mrb_value ngx_mrb_set_##method_suffix(mrb_state *mrb, mrb_value self);                                        \
  static mrb_value ngx_mrb_set_##method_suffix(mrb_state *mrb, mrb_value self)                                         \
  {                                                                                                                    \
    mrb_value arg;                                                                                                     \
    size_t len;                                                                                                        \
    ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);                                                         \
    mrb_get_args(mrb, "o", &arg);                                                                                      \
    if (mrb_nil_p(arg)) {                                                                                              \
      return self;                                                                                                     \
    }                                                                                                                  \
    arg = mrb_ensure_string_type(mrb, arg);                                                                            \
    ngx_mrb_reject_control_chars(mrb, (const u_char *)RSTRING_PTR(arg), (size_t)RSTRING_LEN(arg), msg);                \
    len = RSTRING_LEN(arg);                                                                                            \
    member.data = (u_char *)ngx_palloc(r->pool, len);                                                                  \
    if (member.data == NULL) {                                                                                         \
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");                                                   \
    }                                                                                                                  \
    ngx_memcpy(member.data, RSTRING_PTR(arg), len);                                                                    \
    member.len = len;                                                                                                  \
    return self;                                                                                                       \
  }

#define NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_HEADERS_HASH(direction, list)                                          \
  static mrb_value ngx_mrb_get_request_headers_##direction##_hash(mrb_state *mrb, mrb_value self);                     \
  static mrb_value ngx_mrb_get_request_headers_##direction##_hash(mrb_state *mrb, mrb_value self)                      \
  {                                                                                                                    \
    ngx_list_part_t *part;                                                                                             \
    ngx_table_elt_t *header;                                                                                           \
    ngx_http_request_t *r;                                                                                             \
    ngx_uint_t i;                                                                                                      \
    mrb_value hash;                                                                                                    \
    mrb_value key;                                                                                                     \
    mrb_value value;                                                                                                   \
    r = ngx_mrb_get_request_or_raise(mrb);                                                                             \
    hash = mrb_hash_new(mrb);                                                                                          \
    part = &(list)->part;                                                                                              \
    header = part->elts;                                                                                               \
    for (i = 0; /* void */; i++) {                                                                                     \
      if (i >= part->nelts) {                                                                                          \
        if (part->next == NULL) {                                                                                      \
          break;                                                                                                       \
        }                                                                                                              \
        part = part->next;                                                                                             \
        header = part->elts;                                                                                           \
        i = 0;                                                                                                         \
      }                                                                                                                \
      key = mrb_str_new(mrb, (const char *)header[i].key.data, header[i].key.len);                                     \
      value = mrb_str_new(mrb, (const char *)header[i].value.data, header[i].value.len);                               \
      mrb_hash_set(mrb, hash, key, value);                                                                             \
    }                                                                                                                  \
    return hash;                                                                                                       \
  }

static ngx_list_t *ngx_mrb_script_headers_in(mrb_state *mrb, ngx_http_request_t *r);

/*
 * Nginx::Headers_in#__list, for the env of rack-based-api: the name and the
 * value of each request header, one after the other in an Array, in the order
 * of the request. Nginx::Headers_in#all has only the last of the headers of
 * one name, and a lookup of each name would take a time that grows with the
 * square of the number of headers, which the client chooses.
 */
static mrb_value ngx_mrb_get_request_headers_in_list(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);
  ngx_list_part_t *part = &ngx_mrb_script_headers_in(mrb, r)->part;
  ngx_table_elt_t *header = part->elts;
  ngx_uint_t i;
  mrb_value list = mrb_ary_new(mrb);
  int ai = mrb_gc_arena_save(mrb);

  for (i = 0; /* void */; i++) {
    if (i >= part->nelts) {
      if (part->next == NULL) {
        return list;
      }
      part = part->next;
      header = part->elts;
      i = 0;
    }
    mrb_ary_push(mrb, list, mrb_str_new(mrb, (const char *)header[i].key.data, header[i].key.len));
    mrb_ary_push(mrb, list, mrb_str_new(mrb, (const char *)header[i].value.data, header[i].value.len));
    mrb_gc_arena_restore(mrb, ai);
  }
}

/*
 * Nginx::Request#__body_unread?, for rack.input of rack-based-api: whether the
 * request has a body that $request_body and $request_body_file do not give,
 * because nginx has not read it, has read a part of it only (an error_page
 * for 413), or has passed it on to an upstream (proxy_request_buffering off).
 * The method and the headers do not say it: when the client sends a body
 * without its length over HTTP/2 or HTTP/3, nginx sets chunked.
 */
static mrb_value ngx_mrb_request_body_unread(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);
  ngx_http_request_body_t *rb = r->request_body;
  ngx_table_elt_t *length = r->headers_in.content_length;

  if (rb == NULL) {
    // content_length_n is 0 when nginx has discarded the body, which leaves
    // the header as it was
    return mrb_bool_value(r->headers_in.chunked || r->headers_in.content_length_n > 0 ||
                          (length != NULL && ngx_atoof(length->value.data, length->value.len) > 0));
  }

  // nginx gives the subrequest of auth_request an empty body
  return mrb_bool_value(r == r->main &&
                        (r->reading_body || rb->rest > 0 ||
                         (rb->bufs == NULL && rb->temp_file == NULL && r->headers_in.content_length_n > 0)));
}

ngx_http_request_t *ngx_mruby_request = NULL;

static mrb_value ngx_mrb_get_request_header(mrb_state *mrb, ngx_list_t *headers, char *mkey, mrb_int mlen);
static ngx_flag_t ngx_mrb_is_body_length_header(const u_char *name, size_t len);
static mrb_value ngx_mrb_get_request_headers_in(mrb_state *mrb, mrb_value self);
static mrb_value ngx_mrb_get_request_headers_out(mrb_state *mrb, mrb_value self);
static ngx_int_t ngx_mrb_set_request_header(mrb_state *mrb, ngx_list_t *headers, ngx_pool_t *pool, mrb_value k,
                                            mrb_value v, mrb_int update, ngx_table_elt_t **field);
static mrb_value ngx_mrb_set_request_headers_in(mrb_state *mrb, mrb_value self);
static mrb_value ngx_mrb_set_request_headers_out(mrb_state *mrb, mrb_value self);
static ngx_int_t ngx_mrb_del_request_header(mrb_state *mrb, ngx_list_t *headers, char *mkey, mrb_int mlen);
static ngx_int_t ngx_mrb_remove_request_headers(ngx_http_request_t *r, ngx_list_t *headers, u_char *name, size_t len,
                                                ngx_table_elt_t **field);

ngx_int_t ngx_mrb_push_request(ngx_http_request_t *r)
{
  ngx_mruby_request = r;
  return NGX_OK;
}

ngx_http_request_t *ngx_mrb_get_request(void)
{
  return ngx_mruby_request;
}

/*
 * The current request is set only while mruby code runs for that request
 * (see ngx_mrb_run() and the Async resume path). Request-scoped methods called
 * from other contexts, such as mruby_init_worker, mruby_exit_worker or
 * mruby_ssl_handshake_handler, raise instead of touching another request.
 */
ngx_http_request_t *ngx_mrb_get_request_or_raise(mrb_state *mrb)
{
  if (ngx_mruby_request == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "this method can only be used while processing a request");
  }
  return ngx_mruby_request;
}

// request member getter
NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_MEMBER_STR(request_request_line, r->request_line);
NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_MEMBER_STR(request_uri, r->uri);
NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_MEMBER_STR(request_unparsed_uri, r->unparsed_uri);
NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_MEMBER_STR(request_method, r->method_name);
NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_MEMBER_STR(request_protocol, r->http_protocol);
NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_MEMBER_STR(request_args, r->args);

// request member setter
NGX_MRUBY_DEFINE_METHOD_NGX_SET_REQUEST_MEMBER_STR(request_request_line, r->request_line);

/*
 * nginx cuts the name of the location off r->uri for "alias" and for a
 * "proxy_pass" with a URI, as long as r->valid_location is set. Its rewrite
 * module clears the flag when "rewrite ... break" changes the URI. uri= clears
 * it for a URI that does not begin with the name, so that nginx takes such a
 * URI whole instead of cutting the length of the name off it; a URI that begins
 * with the name is mapped as the one of the client. The last value of uri=
 * counts, so a flag that uri= cleared is set again.
 *
 * mlcf->uri_prefix is the name that nginx cuts, which can be the one of a
 * location around this one (ngx_http_mruby_merge_uri_prefix). It is empty
 * where nginx cuts nothing, and in a post-read or server rewrite handler, where
 * nginx selects the location afterwards, for the new URI.
 */
static void ngx_mrb_request_uri_check_location(mrb_state *mrb, ngx_http_request_t *r, u_char *uri, size_t len)
{
  ngx_http_mruby_ctx_t *ctx;
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);
  ngx_str_t *prefix = &mlcf->uri_prefix;

  if (prefix->len == 0 || (len >= prefix->len && ngx_filename_cmp(uri, prefix->data, prefix->len) == 0)) {
    if (!r->valid_location) {
      ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
      if (ctx != NULL && ctx->uri_outside_location) {
        ctx->uri_outside_location = 0;
        r->valid_location = 1;
      }
    }
    return;
  }

  if (r->valid_location) {
    ctx = ngx_mrb_http_get_module_ctx(mrb, r);
    ctx->uri_outside_location = 1;
    ctx->uri_outside_changes = r->uri_changes;
    r->valid_location = 0;
  }
}

/*
 * uri= sets the decoded request path r->uri. A CR and an LF can be part of it:
 * a client sends such a byte percent-encoded and nginx stores the decoded byte.
 * They are accepted and the URI is marked quoted, so nginx's proxy module
 * escapes them to %0D and %0A on the request line it sends to an upstream (the
 * grpc module always escapes them); the parser sets r->quoted_uri for a request
 * URI that had a percent-encoded byte, and a value without a CR or an LF does
 * not change how the URI is sent. A NUL is rejected with ArgumentError and the
 * URI is left unchanged: r->uri is a parsed request path, which nginx reads
 * both by length and as a C string. An empty value is the path "/", as nginx
 * reads the empty path of a client's URI: nginx's modules read the last
 * character of r->uri, which has one in every request.
 */
static mrb_value ngx_mrb_set_request_uri(mrb_state *mrb, mrb_value self);
static mrb_value ngx_mrb_set_request_uri(mrb_state *mrb, mrb_value self)
{
  mrb_value arg;
  size_t len;
  const u_char *p;
  u_char *uri;
  ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);
  mrb_get_args(mrb, "o", &arg);
  if (mrb_nil_p(arg)) {
    return self;
  }
  arg = mrb_ensure_string_type(mrb, arg);
  len = RSTRING_LEN(arg);
  p = (const u_char *)RSTRING_PTR(arg);
  ngx_mrb_reject_nul_in_path(mrb, p, len);
  if (len == 0) {
    p = (const u_char *)"/";
    len = 1;
  }
  uri = (u_char *)ngx_palloc(r->pool, len);
  if (uri == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  ngx_memcpy(uri, p, len);
  ngx_mrb_request_uri_check_location(mrb, r, uri, len);
  r->uri.data = uri;
  r->uri.len = len;
  // the extension, from which nginx takes the type of a file
  ngx_http_set_exten(r);
  // mark the URI quoted so the proxy module escapes a CR or an LF that it would
  // otherwise copy onto the request line as it is
  if (ngx_mrb_has_control_char(p, len)) {
    r->quoted_uri = 1;
  }
  return self;
}
NGX_MRUBY_DEFINE_METHOD_NGX_SET_REQUEST_MEMBER_STR_CHECKED(request_unparsed_uri, r->unparsed_uri,
                                                          "the unparsed URI must not contain CR, LF or NUL");
NGX_MRUBY_DEFINE_METHOD_NGX_SET_REQUEST_MEMBER_STR_CHECKED(request_method, r->method_name,
                                                          "the method must not contain CR, LF or NUL");
NGX_MRUBY_DEFINE_METHOD_NGX_SET_REQUEST_MEMBER_STR(request_protocol, r->http_protocol);
NGX_MRUBY_DEFINE_METHOD_NGX_SET_REQUEST_MEMBER_STR_CHECKED(request_args, r->args,
                                                          "the request arguments must not contain CR, LF or NUL");

NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_HEADERS_HASH(in, ngx_mrb_script_headers_in(mrb, r));
NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_HEADERS_HASH(out, &r->headers_out.headers);

// TODO:this declation should be moved to headers_(in|out)
NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_MEMBER_STR(content_type, r->headers_out.content_type);
/* content_type= is defined below as ngx_mrb_set_content_type, with the same
 * control-character check as the header []= path, instead of the generic
 * member setter macro. */

static mrb_value ngx_mrb_get_request_body(mrb_state *mrb, mrb_value self)
{
  mrb_value v = ngx_mrb_get_request_var(mrb, self);
  ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);

  if (r->method != NGX_HTTP_POST && r->method != NGX_HTTP_PUT) {
    mrb_raise(mrb, E_RUNTIME_ERROR,
              "ngx_mrb_read_request_body can't read"
              " when r->method is neither POST nor PUT");
  }

  return mrb_funcall_id(mrb, v, NGX_HTTP_MRUBY_SYM(mrb, REQUEST_BODY), 0);
}

static mrb_value ngx_mrb_get_request_header(mrb_state *mrb, ngx_list_t *headers, char *mkey, mrb_int mlen)
{
  u_char *key;
  size_t key_len;
  ngx_uint_t i;
  ngx_list_part_t *part;
  ngx_table_elt_t *header;
  ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);
  mrb_value ary = mrb_ary_new(mrb);

  key_len = (size_t)mlen;
  key = ngx_pnalloc(r->pool, key_len);
  ngx_memcpy(key, (u_char *)mkey, key_len);
  part = &headers->part;
  header = part->elts;

  /* TODO:optimize later(linear-search is slow) */
  for (i = 0; /* void */; i++) {
    if (i >= part->nelts) {
      if (part->next == NULL) {
        break;
      }
      part = part->next;
      header = part->elts;
      i = 0;
    }

    if (header[i].key.len == key_len &&
      ngx_strncasecmp(header[i].key.data, key, key_len) == 0) {
      mrb_ary_push(mrb, ary, mrb_str_new(mrb, (const char *)header[i].value.data, header[i].value.len));
    }
  }

  switch (RARRAY_LEN(ary)) {
  case 0:
    return mrb_nil_value();
  case 1:
    return mrb_funcall_id(mrb, ary, MRB_SYM(first), 0);
  default:
    break;
  }

  return ary;
}

/* Inspired by h2o header lookup.  https://github.com/h2o/h2o */
/* Reference as nghttp2 header lookup.  https://github.com/tatsuhiro-t/nghttp2
 */
/* Reference as trusterd header lookup.  https://github.com/trusterd/mruby-http2
 */

static int memeq(const void *a, const void *b, size_t n)
{
  return memcmp(a, b, n) == 0;
}

#define streq(A, B, N) ((sizeof((A)) - 1) == (N) && memeq((A), (B), (N)))

typedef enum {
  NGX_MRUBY_BUILDIN_HEADER_SERVER,
  NGX_MRUBY_BUILDIN_HEADER_DATE,
} ngx_mruby_header_token;

static int ngx_mruby_builtin_header_lookup_token(u_char *name, size_t namelen)
{
  // TODO: Add other built-in headers
  switch (namelen) {
  case 4:
    switch (name[namelen - 1]) {
    case 'e':
      if (streq("Dat", name, 3)) {
        return NGX_MRUBY_BUILDIN_HEADER_DATE;
      }
      break;
    }
    break;
  case 6:
    switch (name[namelen - 1]) {
    case 'r':
      if (streq("Serve", name, 5)) {
        return NGX_MRUBY_BUILDIN_HEADER_SERVER;
      }
      break;
    }
    break;
  }
  return -1;
}

/* Add a header to the list, for the caller to fill.
 *
 * A request header gets an array of its own, in the empty first part or in a
 * new last one. nginx copies r->headers_in into a subrequest, with the pointers
 * to the headers that it keeps there (r->headers_in.user_agent and the like),
 * while the arrays stay shared. So a header is written neither into the free
 * room of an array, where another request can have written one, nor into the
 * place of a removed header, which a pointer can still name.
 * ngx_mrb_unshare_headers_in() has run before, so the parts are this
 * request's own. */
static ngx_table_elt_t *ngx_mrb_push_request_header(ngx_http_request_t *r, ngx_list_t *headers)
{
  ngx_list_part_t *part;
  ngx_table_elt_t *header;

  if (headers != &r->headers_in.headers) {
    return ngx_list_push(headers);
  }

  header = ngx_palloc(r->pool, sizeof(ngx_table_elt_t));
  if (header == NULL) {
    return NULL;
  }

  part = &headers->part;
  if (part->nelts != 0 || part->next != NULL) {
    part = ngx_palloc(r->pool, sizeof(ngx_list_part_t));
    if (part == NULL) {
      return NULL;
    }
    headers->last->next = part;
  }
  part->elts = header;
  part->nelts = 1;
  part->next = NULL;
  headers->last = part;
  headers->nalloc = 1;

  return header;
}

/* The request whose Range is out of its list of headers now, and the list with
 * it (ngx_mrb_range_hide). */
ngx_http_request_t *ngx_mrb_range_request;
static struct {
  ngx_list_t headers;
  /* the list without it: its last part with the array of this, and how many headers it has */
  ngx_list_part_t *last;
  void *last_elts;
  ngx_uint_t left;
  ngx_list_part_t *spare; /* for the first header that is added when no other one is left */
  unsigned multi_linked : 1;
} ngx_mrb_range;

static ngx_flag_t ngx_mrb_is_range_header(const ngx_table_elt_t *h)
{
  return h->key.len == sizeof("Range") - 1 && ngx_strncasecmp(h->key.data, (u_char *)"Range", sizeof("Range") - 1) == 0;
}

/* Takes Range out of the list from which the modules of nginx make the request
 * to an upstream, until ngx_mrb_range_show puts it back. The other parts of
 * nginx find the header as before: r->headers_in.range stays, and so does the
 * variable (ngx_mrb_get_header_variable). The parts of the new list are pieces
 * of the arrays of the old one, so no header has another address. */
ngx_int_t ngx_mrb_range_hide(ngx_http_request_t *r)
{
  ngx_list_t *headers = &r->headers_in.headers;
  ngx_list_part_t first, *part, *last, *new, *spare = NULL;
  ngx_table_elt_t *header;
  ngx_uint_t i, start, left = 0;

  if (ngx_mrb_range_request != NULL) {
    ngx_mrb_range_restore(ngx_mrb_range_request);
  }

  if (r->headers_in.range == NULL || headers->part.elts == NULL) {
    return NGX_OK;
  }

  first.nelts = 0;
  first.next = NULL;
  last = &first;

  for (part = &headers->part; part != NULL; part = part->next) {
    header = part->elts;
    for (i = 0, start = 0; i <= part->nelts; i++) {
      if (i < part->nelts && !ngx_mrb_is_range_header(&header[i])) {
        continue;
      }
      // the headers from start to the one before this
      if (i > start) {
        if (last->nelts != 0) {
          new = ngx_palloc(r->pool, sizeof(ngx_list_part_t));
          if (new == NULL) {
            return NGX_ERROR;
          }
          last->next = new;
          last = new;
        }
        last->elts = &header[start];
        last->nelts = i - start;
        last->next = NULL;
        left += last->nelts;
      }
      start = i + 1;
    }
  }

  if (left == 0) {
    // one that is added must not take the place of another header
    spare = ngx_palloc(r->pool, sizeof(ngx_list_part_t));
    first.elts = ngx_palloc(r->pool, headers->size);
    if (spare == NULL || first.elts == NULL) {
      return NGX_ERROR;
    }
  }

  ngx_mrb_range_request = r;
  ngx_mrb_range.headers = *headers;
  ngx_mrb_range.left = left;
  ngx_mrb_range.spare = spare;
#if (nginx_version >= 1023000)
  ngx_mrb_range.multi_linked = r->headers_in.multi_linked;
#endif

  headers->part = first;
  headers->last = last == &first ? &headers->part : last;
  // a header that is added gets a new part
  headers->nalloc = ngx_max(headers->last->nelts, 1);
  ngx_mrb_range.last = headers->last;
  ngx_mrb_range.last_elts = headers->last->elts;

  return NGX_OK;
}

/* No module has removed a header since ngx_mrb_range_hide: the parts up to the
 * last one have as many headers as they had. The first part, which can be the
 * last one as well, can have another array when all its headers are gone. One
 * that removes a header sets its hash to 0, and the pointer in r->headers_in to
 * NULL. */
static ngx_flag_t ngx_mrb_range_kept(ngx_http_request_t *r)
{
  ngx_http_headers_in_t *in = &r->headers_in;
  ngx_list_part_t *part;
  ngx_uint_t n = 0;

  if (in->range == NULL || in->range->hash == 0) {
    return 0;
  }
  if (ngx_mrb_range.left == 0) {
    return 1;
  }
  for (part = &in->headers.part; part != NULL; part = part->next) {
    n += part->nelts;
    if (part == ngx_mrb_range.last) {
      return n == ngx_mrb_range.left && part->elts == ngx_mrb_range.last_elts;
    }
  }

  return 0;
}

/* Puts Range back. A module can have added headers to the list, or removed some,
 * in the meantime, and the next location and its upstream have to find them as
 * that module left them. */
void ngx_mrb_range_restore(ngx_http_request_t *r)
{
  ngx_list_t *headers = &r->headers_in.headers;
  ngx_list_part_t *part, *added, *last;
  ngx_table_elt_t *header;
  ngx_uint_t i, nalloc;

  ngx_mrb_range_request = NULL;
#if (nginx_version >= 1023000)
  // nginx has linked the headers of one name without it
  r->headers_in.multi_linked = ngx_mrb_range.multi_linked;
#endif

  if (ngx_mrb_range_kept(r)) {
    last = headers->last;
    nalloc = headers->nalloc;
    added = ngx_mrb_range.last->next;
    if (ngx_mrb_range.left == 0 && headers->part.nelts != 0) {
      // the first part, which had no header, has the first one that was added
      added = ngx_mrb_range.spare;
      *added = headers->part;
      if (last == &headers->part) {
        last = added;
      }
    }
    *headers = ngx_mrb_range.headers;
    if (added != NULL) {
      headers->last->next = added;
      headers->last = last;
      headers->nalloc = nalloc;
    }
    return;
  }

  // the list of the module stays, and Range goes to its end
  if (r->headers_in.range == NULL) {
    return;
  }
  for (part = &ngx_mrb_range.headers.part; part != NULL; part = part->next) {
    header = part->elts;
    for (i = 0; i < part->nelts; i++) {
      if (!ngx_mrb_is_range_header(&header[i]) || header[i].hash == 0) {
        continue;
      }
      last = ngx_palloc(r->pool, sizeof(ngx_list_part_t));
      if (last == NULL) {
        return;
      }
      last->elts = &header[i];
      last->nelts = 1;
      last->next = NULL;
      headers->last->next = last;
      headers->last = last;
      headers->nalloc = 1;
    }
  }
}

/* A variable whose value nginx takes from the request headers */
typedef struct {
  ngx_http_get_variable_pt get_handler; /* that of the module that defines the variable, and its data */
  uintptr_t data;
  ngx_uint_t index; /* in r->variables */
  ngx_str_t header; /* the name of the header, as $http_NAME has it */
} ngx_mrb_header_variable_t;

/* The variables that nginx takes from a header of another name */
typedef struct {
  ngx_str_t variable;
  ngx_str_t header;
} ngx_mrb_header_name_t;

/* The variable with this index is $http_range */
static ngx_flag_t ngx_mrb_is_range_variable(ngx_http_request_t *r, ngx_uint_t index)
{
  ngx_http_core_main_conf_t *cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
  ngx_http_variable_t *variable = cmcf->variables.elts;
  ngx_str_t *name = &variable[index].name;

  return name->len == sizeof("http_range") - 1 && ngx_strncmp(name->data, "http_range", sizeof("http_range") - 1) == 0;
}

/* The get handler of these variables. nginx keeps the value in r->variables,
 * which a request shares with its subrequests, and no_cacheable stays set for a
 * header that they can have different values of (ngx_mrb_header_changed): each of
 * them evaluates the variable at each use then. */
static ngx_int_t ngx_mrb_get_header_variable(ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_mrb_header_variable_t *variable = mmcf->header_variables.elts;
  unsigned no_cacheable = v->no_cacheable;
  ngx_flag_t hidden = ngx_mrb_range_request == r && ngx_mrb_is_range_variable(r, variable[data].index);
  ngx_list_t headers;
  ngx_int_t rc;

  // the value is that of the client also while nginx makes a request without
  // the header
  if (hidden) {
    headers = r->headers_in.headers;
    r->headers_in.headers = ngx_mrb_range.headers;
  }
  rc = variable[data].get_handler(r, v, variable[data].data);
  if (hidden) {
    r->headers_in.headers = headers;
  }

  if (no_cacheable) {
    v->no_cacheable = 1;
  }
  return rc;
}

/* Runs before the log handler of nginx, which takes the values of the combined
 * format from r->variables also when they are not cacheable. */
static ngx_int_t ngx_mrb_log_header_variables(ngx_http_request_t *r)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_mrb_header_variable_t *variable = mmcf->header_variables.elts;
  ngx_uint_t i;

  for (i = 0; i < mmcf->header_variables.nelts; i++) {
    if (r->variables[variable[i].index].no_cacheable) {
      ngx_http_mruby_forget_variable(r, variable[i].index);
    }
  }
  return NGX_OK;
}

/* Puts the get handler above in front of those of the variables whose values
 * nginx takes from the request headers. */
ngx_int_t ngx_mrb_header_variables_init(ngx_cycle_t *cycle)
{
  static ngx_mrb_header_name_t names[] = {{ngx_string("content_length"), ngx_string("content_length")},
                                          {ngx_string("content_type"), ngx_string("content_type")},
                                          {ngx_string("proxy_add_x_forwarded_for"), ngx_string("x_forwarded_for")},
                                          {ngx_string("remote_user"), ngx_string("authorization")}};
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_mruby_module);
  ngx_http_core_main_conf_t *cmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_core_module);
  ngx_http_variable_t *v = cmcf->variables.elts, *declared;
  ngx_mrb_header_variable_t *variable;
  ngx_http_handler_pt *log;
  ngx_str_t header;
  ngx_uint_t i, n;

  if (ngx_array_init(&mmcf->header_variables, cycle->pool, 8, sizeof(ngx_mrb_header_variable_t)) != NGX_OK) {
    return NGX_ERROR;
  }

  for (i = 0; i < cmcf->variables.nelts; i++) {
    ngx_str_null(&header);
    if (v[i].name.len > sizeof("http_") - 1 && ngx_strncmp(v[i].name.data, "http_", sizeof("http_") - 1) == 0) {
      header.data = v[i].name.data + sizeof("http_") - 1;
      header.len = v[i].name.len - (sizeof("http_") - 1);
    } else if (v[i].name.len > sizeof("cookie_") - 1 &&
               ngx_strncmp(v[i].name.data, "cookie_", sizeof("cookie_") - 1) == 0) {
      ngx_str_set(&header, "cookie");
    } else {
      for (n = 0; n < sizeof(names) / sizeof(names[0]); n++) {
        if (v[i].name.len == names[n].variable.len &&
            ngx_strncmp(v[i].name.data, names[n].variable.data, names[n].variable.len) == 0) {
          header = names[n].header;
        }
      }
    }
    if (header.len == 0) {
      continue;
    }

    /* "set" can declare a variable with such a name */
    declared = ngx_hash_find(&cmcf->variables_hash, ngx_hash_key(v[i].name.data, v[i].name.len), v[i].name.data,
                             v[i].name.len);
    if (declared != NULL && (declared->flags & NGX_HTTP_VAR_CHANGEABLE)) {
      continue;
    }

    variable = ngx_array_push(&mmcf->header_variables);
    if (variable == NULL) {
      return NGX_ERROR;
    }
    variable->get_handler = v[i].get_handler;
    variable->data = v[i].data;
    variable->index = i;
    variable->header = header;
    v[i].get_handler = ngx_mrb_get_header_variable;
    v[i].data = mmcf->header_variables.nelts - 1;
  }

  if (mmcf->header_variables.nelts == 0) {
    return NGX_OK;
  }
  if (ngx_array_push(&cmcf->phases[NGX_HTTP_LOG_PHASE].handlers) == NULL) {
    return NGX_ERROR;
  }
  log = cmcf->phases[NGX_HTTP_LOG_PHASE].handlers.elts;
  ngx_memmove(log + 1, log, (cmcf->phases[NGX_HTTP_LOG_PHASE].handlers.nelts - 1) * sizeof(ngx_http_handler_pt));
  *log = ngx_mrb_log_header_variables;

  return NGX_OK;
}

/* A value that comes from the length of the body, kept for a request */
typedef struct ngx_mrb_length_value_s {
  ngx_uint_t index; /* in r->variables */
  ngx_http_variable_value_t value;
  struct ngx_mrb_length_value_s *next;
} ngx_mrb_length_value_t;

/* A subrequest of Nginx::Async::HTTP.sub_request, whose client can have sent a
 * body. */
typedef struct {
  ngx_http_post_subrequest_t done;  /* takes the place of r->post_subrequest */
  ngx_http_post_subrequest_t *next; /* the one that the subrequest had */
  unsigned client_length : 1;       /* its scripts and its rewrite directives read the length of the parent */
  /* the values that come from no length, and the ones that come from the length
   * of the parent (ngx_mrb_get_length_dependent) */
  ngx_mrb_length_value_t *length_values[2];
} ngx_mrb_subrequest_t;

/* A variable whose get handler is one of ngx_mruby (ngx_mrb_length_variables_init) */
typedef struct {
  ngx_http_get_variable_pt get_handler; /* that of the module that defines the variable, and its data */
  uintptr_t data;
  ngx_uint_t index; /* in r->variables */
} ngx_mrb_length_variable_t;

/* How many times nginx has read a variable of the length, or a value that comes
 * from it */
static ngx_uint_t ngx_mrb_length_reads;

/* Nginx::Var reads a variable of a subrequest */
static ngx_flag_t ngx_mrb_script_reads;

/* $content_length, $http_content_length and $http_transfer_encoding */
static ngx_flag_t ngx_mrb_is_length_variable(ngx_str_t *name)
{
  static ngx_str_t names[] = {ngx_string("content_length"), ngx_string("http_content_length"),
                              ngx_string("http_transfer_encoding")};
  ngx_uint_t i;

  for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    if (name->len == names[i].len && ngx_strncmp(name->data, names[i].data, name->len) == 0) {
      return 1;
    }
  }
  return 0;
}

/* The place in r->variables that has, in data, the last value that is kept for
 * the requests with these variables (ngx_mrb_length_value_t). NULL when the
 * configuration has no variable that can have such a value. */
static ngx_http_variable_value_t *ngx_mrb_length_values(ngx_http_request_t *r)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);

  return mmcf->length_values == NGX_ERROR ? NULL : &r->variables[mmcf->length_values];
}

/* Puts a value in front of the ones that are kept. Without the memory for it,
 * the value is computed again at its next use. */
static ngx_mrb_length_value_t *ngx_mrb_length_values_add(ngx_http_request_t *r, ngx_mrb_length_value_t *values,
                                                         ngx_uint_t index, ngx_http_variable_value_t *v)
{
  ngx_mrb_length_value_t *value = ngx_palloc(r->pool, sizeof(ngx_mrb_length_value_t));

  if (value == NULL) {
    return values;
  }
  value->index = index;
  value->value = *v;
  value->next = values;
  return value;
}

/* The post handler that names a subrequest of Nginx::Async::HTTP.sub_request
 * (ngx_mrb_get_subrequest) */
static ngx_int_t ngx_mrb_subrequest_done(ngx_http_request_t *r, void *data, ngx_int_t rc)
{
  ngx_mrb_subrequest_t *sub = data;

  return sub->next->handler(r, sub->next->data, rc);
}

static ngx_mrb_subrequest_t *ngx_mrb_get_subrequest(ngx_http_request_t *r)
{
  if (r->post_subrequest == NULL || r->post_subrequest->handler != ngx_mrb_subrequest_done) {
    return NULL;
  }
  return r->post_subrequest->data;
}

ngx_flag_t ngx_mrb_ends_with(ngx_http_request_t *r, ngx_http_post_subrequest_pt handler)
{
  ngx_mrb_subrequest_t *sub = ngx_mrb_get_subrequest(r);
  ngx_http_post_subrequest_t *ps = sub != NULL ? sub->next : r->post_subrequest;

  return ps != NULL && ps->handler == handler;
}

/* The request whose length the directives of the rewrite phases and the scripts
 * of r read: for a subrequest of Nginx::Async::HTTP.sub_request, the request
 * that made it, whose client sent the body. nginx makes no subrequest of such a
 * subrequest, whose response stays in memory. */
static ngx_http_request_t *ngx_mrb_length_request(ngx_http_request_t *r)
{
  ngx_mrb_subrequest_t *sub = ngx_mrb_get_subrequest(r);

  return sub != NULL && sub->client_length ? r->parent : r;
}

/* Whether a variable that nginx or a script evaluates for r now has the length
 * of the request that made r.
 *
 * A subrequest of Nginx::Async::HTTP.sub_request shares the variables of the
 * request that made it, and runs the directives of the server block again. Its
 * scripts, and the directives that nginx runs until it has the location and its
 * rewrite phase has ended (set, if, mruby_set, a location that a variable
 * selects), read the length of the client, so that "set $x $content_length;"
 * gives both requests one value. The directives after that (proxy_set_header,
 * fastcgi_param, grpc_pass) describe the request to an upstream, which has no
 * body: they read what the subrequest itself has, no length. */
static ngx_flag_t ngx_mrb_reads_client_length(ngx_http_request_t *r)
{
  ngx_http_core_main_conf_t *cmcf;
  ngx_http_phase_handler_pt checker;

  if (ngx_mrb_length_request(r) == r) {
    return 0;
  }
  if (ngx_mrb_script_reads) {
    return 1;
  }
  cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
  checker = cmcf->phase_engine.handlers[r->phase_handler].checker;
  return checker == ngx_http_core_rewrite_phase || checker == ngx_http_core_find_config_phase;
}

/* The get handler of $content_length, $http_content_length and
 * $http_transfer_encoding. */
static ngx_int_t ngx_mrb_get_length_variable(ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data)
{
  ngx_mrb_length_variable_t *variable = (ngx_mrb_length_variable_t *)data;

  ngx_mrb_length_reads++;
  return variable->get_handler(ngx_mrb_reads_client_length(r) ? r->parent : r, v, variable->data);
}

/* The get handler of a variable that can take its value from another one, such
 * as that of a map. nginx keeps the value for the request and its subrequests,
 * but not one that comes from the length: ngx_mruby keeps that one here, one for
 * the client's request, and for a subrequest of Nginx::Async::HTTP.sub_request
 * one with the length of the client and one with none. So each reader has the
 * value of its own, and a variable that uses this one is seen to use the length
 * as well. The value of the first use stays, as in nginx, also for the two reads
 * of a "set", which takes the length and then the text. */
static ngx_int_t ngx_mrb_get_length_dependent(ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data)
{
  ngx_mrb_length_variable_t *variable = (ngx_mrb_length_variable_t *)data;
  ngx_mrb_subrequest_t *sub = ngx_mrb_get_subrequest(r);
  ngx_mrb_length_value_t *value, **values = NULL;
  ngx_http_variable_value_t *shared;
  ngx_uint_t reads = ngx_mrb_length_reads;
  ngx_int_t rc;

  if (sub != NULL) {
    values = &sub->length_values[ngx_mrb_reads_client_length(r)];
  }
  value = values != NULL ? *values : (ngx_mrb_length_value_t *)ngx_mrb_length_values(r)->data;
  for (/* void */; value != NULL; value = value->next) {
    if (value->index == variable->index) {
      ngx_mrb_length_reads++;
      *v = value->value;
      v->no_cacheable = 1;
      return NGX_OK;
    }
  }

  rc = variable->get_handler(r, v, variable->data);
  if (rc == NGX_OK && reads != ngx_mrb_length_reads) {
    if (values != NULL) {
      *values = ngx_mrb_length_values_add(r, *values, variable->index, v);
    } else {
      shared = ngx_mrb_length_values(r);
      value = ngx_mrb_length_values_add(r, (ngx_mrb_length_value_t *)shared->data, variable->index, v);
      shared->data = (u_char *)value;
    }
    v->no_cacheable = 1;
  }
  return rc;
}

/* Puts the get handlers above in front of those of the modules, in a
 * configuration that names a variable of the length: the three variables are
 * then evaluated at each use, so that a request does not read the value that
 * another one with the same variables has left. */
ngx_int_t ngx_mrb_length_variables_init(ngx_cycle_t *cycle)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_mruby_module);
  ngx_http_core_main_conf_t *cmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_core_module);
  ngx_http_variable_t *v = cmcf->variables.elts, *values;
  ngx_mrb_length_variable_t *variable;
  ngx_uint_t i, n = cmcf->variables.nelts, dependents = 0;

  mmcf->length_values = NGX_ERROR;
  for (i = 0; i < n && !ngx_mrb_is_length_variable(&v[i].name); i++) {
    /* void */
  }
  if (i == n) {
    return NGX_OK;
  }

  for (i = 0; i < n; i++) {
    if (!ngx_mrb_is_length_variable(&v[i].name)) {
      /* The variables that a directive such as map, geo or js_set names are
       * changeable; those of "set" have no value of their own. */
      if (!(v[i].flags & NGX_HTTP_VAR_CHANGEABLE) || (v[i].flags & (NGX_HTTP_VAR_WEAK | NGX_HTTP_VAR_NOCACHEABLE)) ||
          v[i].get_handler == NULL) {
        continue;
      }
      dependents++;
    }
    variable = ngx_palloc(cycle->pool, sizeof(ngx_mrb_length_variable_t));
    if (variable == NULL) {
      return NGX_ERROR;
    }
    variable->get_handler = v[i].get_handler;
    variable->data = v[i].data;
    variable->index = i;
    v[i].data = (uintptr_t)variable;
    if (ngx_mrb_is_length_variable(&v[i].name)) {
      v[i].get_handler = ngx_mrb_get_length_variable;
      v[i].flags |= NGX_HTTP_VAR_NOCACHEABLE;
    } else {
      v[i].get_handler = ngx_mrb_get_length_dependent;
    }
  }

  if (dependents == 0) {
    return NGX_OK;
  }

  /* a place in r->variables for ngx_mrb_length_values(), without a get handler:
   * no directive has its index */
  values = ngx_array_push(&cmcf->variables);
  if (values == NULL) {
    return NGX_ERROR;
  }
  ngx_memzero(values, sizeof(ngx_http_variable_t));
  ngx_str_set(&values->name, "mruby_length_values");
  values->index = n;
  mmcf->length_values = n;

  return NGX_OK;
}

ngx_http_variable_value_t *ngx_mrb_script_variable(ngx_http_request_t *r, ngx_str_t *name, ngx_uint_t key)
{
  ngx_http_core_main_conf_t *cmcf;
  ngx_http_variable_t *variable;
  ngx_http_variable_value_t *value;

  if (r == r->main) {
    return ngx_http_get_variable(r, name, key);
  }

  if (ngx_mrb_is_length_variable(name)) {
    cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
    variable = ngx_hash_find(&cmcf->variables_hash, key, name->data, name->len);
    if (variable == NULL || !(variable->flags & NGX_HTTP_VAR_INDEXED)) {
      /* nginx calls the get handler of the module */
      r = ngx_mrb_length_request(r);
    }
  }

  ngx_mrb_script_reads = 1;
  value = ngx_http_get_variable(r, name, key);
  ngx_mrb_script_reads = 0;
  return value;
}

/* Called when a script has removed the header of this name, also to replace it,
 * or has added one: the variables that come from the headers of the name are
 * evaluated again at their next use. A header that a script only adds does not
 * change the value of a variable that nginx has evaluated, as before 2.8.3.
 * While the request has subrequests, or is one, the others have the header that
 * they had, so nginx does not keep the new values (ngx_mrb_get_header_variable). */
static void ngx_mrb_header_changed(ngx_http_request_t *r, u_char *name, size_t len, ngx_flag_t added)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_mrb_header_variable_t *variable = mmcf->header_variables.elts;
  ngx_http_variable_value_t *value;
  ngx_uint_t i, n;
  u_char ch;

  for (i = 0; i < mmcf->header_variables.nelts; i++) {
    if (variable[i].header.len != len) {
      continue;
    }
    for (n = 0; n < len; n++) {
      ch = name[n] == '-' ? '_' : ngx_tolower(name[n]);
      if (ch != variable[i].header.data[n]) {
        break;
      }
    }
    value = &r->variables[variable[i].index];
    if (n < len || (added && (value->valid || value->not_found))) {
      continue;
    }
    value->valid = 0;
    value->not_found = 0;
    if (r != r->main || r->count > 1) {
      value->no_cacheable = 1;
    }
  }
}

/* Copies the parts of the list after the embedded one, for the list of a request
 * that is a copy of another one (ngx_mrb_unshare_headers_in). */
static ngx_int_t ngx_mrb_copy_list_parts(ngx_list_t *l)
{
  ngx_list_part_t *orig, *prev, *copy;

  prev = &l->part;
  orig = l->part.next;
  while (orig != NULL) {
    copy = ngx_palloc(l->pool, sizeof(ngx_list_part_t));
    if (copy == NULL) {
      return NGX_ERROR;
    }
    *copy = *orig;
    prev->next = copy;
    prev = copy;
    orig = copy->next;
  }
  /* headers->last is a pointer, so the subrequest copy (sr->headers_in =
   * r->headers_in) shares it with the main request: when the list is only the
   * embedded part, it points at the MAIN request's embedded part, and a push
   * here would add to the main request's list. Point it at this request's own
   * last part so an add changes only this request's list. */
  l->last = prev;
  return NGX_OK;
}

/* Give this request its own copies of the header-list parts after the embedded
 * first one, so a delete or an add here changes only this request's view, not
 * the parts it shares with a subrequest (or, for a subrequest, with its main
 * request). nginx makes a subrequest with sr->headers_in = r->headers_in, which
 * copies the embedded first part by value but leaves the parts after it (reached
 * through part->next, with headers->last) the same structs in both requests.
 * When one request deletes the first element of such a shared part,
 * ngx_mrb_del_request_header advances the part's base and decrements its length
 * in the struct the other request still reads, so the other request would then
 * read and forward a list that no longer matches its own headers. Copying the
 * part structs (not their arrays) keeps the element addresses, and the pointers
 * nginx caches to them (r->headers_in.host and the like), unchanged. It runs
 * before every change to r->headers_in, not once: a subrequest made after an
 * earlier change (for example the background subrequest of the mirror directive,
 * made in the precontent phase after a rewrite-phase change and before a
 * content-phase one) shares the request's parts again, so copying before each
 * change leaves that subrequest's copy alone. The copy is cheap, only the part
 * structs after the embedded one, which a request of 20 headers or fewer does
 * not have. */
static ngx_int_t ngx_mrb_unshare_headers_in(ngx_http_request_t *r)
{
  ngx_list_t *l;

  /* nginx links the headers of one name for FastCGI, SCGI and uwsgi once, and
   * has to do it again for the changed list. */
#if (nginx_version >= 1023000)
  r->headers_in.multi_linked = 0;
#endif
  l = &r->headers_in.headers;
  if (l->part.elts == NULL) {
    /* nginx has read no header line, and so has made no list: a request of
     * HTTP/0.9, or one whose request line it could not read. */
    return ngx_list_init(l, r->pool, 1, sizeof(ngx_table_elt_t));
  }
  return ngx_mrb_copy_list_parts(l);
}

/* The field of r->headers_in that nginx keeps for the request header of this
 * name, or NULL when it keeps none. nginx reads the header lines with the same
 * table (ngx_http_headers_in[]). It links the headers of one name through
 * "next", in their order, and the field points to the first one. The offset 0
 * is that of a name without a field (Proxy-Connection). */
static ngx_table_elt_t **ngx_mrb_header_in_field(ngx_http_request_t *r, u_char *name, size_t len)
{
#if (nginx_version >= 1023000)
  ngx_http_core_main_conf_t *cmcf;
  ngx_http_header_t *header;
  ngx_uint_t hash;
  u_char lowcase[64];

  if (len > sizeof(lowcase)) {
    /* longer than every name in the table */
    return NULL;
  }
  hash = ngx_hash_strlow(lowcase, name, len);
  cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
  header = ngx_hash_find(&cmcf->headers_in_hash, hash, lowcase, len);
  if (header != NULL && header->offset != 0) {
    return (ngx_table_elt_t **)((char *)&r->headers_in + header->offset);
  }
#endif
  return NULL;
}

/* The field that has the header after an assignment to this name, or NULL.
 * Only a header that nginx has read is replaced there. nginx itself does not
 * use a header that the client did not send and a script adds, for an upstream
 * for example, as before 2.8.3: it would compress a response, or answer 206 or
 * 304, for a client that did not ask for it. 3.0 shows such a header to nginx
 * as well. */
static ngx_table_elt_t **ngx_mrb_sent_header_in_field(ngx_http_request_t *r, mrb_value name)
{
  ngx_table_elt_t **field = ngx_mrb_header_in_field(r, (u_char *)RSTRING_PTR(name), (size_t)RSTRING_LEN(name));

  return field != NULL && *field != NULL ? field : NULL;
}

/* nginx decodes the user and the password of Authorization once, for auth_basic
 * and $remote_user: a changed header is decoded again. The field can name a
 * header that is out of the list (ngx_mrb_credentials_restore), so it is
 * cleared here for a delete. */
static void ngx_mrb_forget_user(ngx_http_request_t *r, ngx_table_elt_t **field)
{
  if (field == &r->headers_in.authorization) {
    r->headers_in.authorization = NULL;
    ngx_str_null(&r->headers_in.user);
    ngx_str_null(&r->headers_in.passwd);
  }
}

/* The credentials that the client sent, as nginx keeps them for auth_basic and
 * $remote_user: the header, and the user and the password that nginx decodes
 * from it once. */
typedef struct {
  ngx_table_elt_t *authorization;
  ngx_str_t user;
  ngx_str_t passwd;
} ngx_mrb_credentials_t;

static void ngx_mrb_credentials_save(ngx_http_request_t *r, ngx_mrb_credentials_t *client)
{
  client->authorization = r->headers_in.authorization;
  client->user = r->headers_in.user;
  client->passwd = r->headers_in.passwd;
}

/* Called after a script assigned a value to Authorization. The value is for an
 * upstream: nginx goes on to check the credentials of the client, so that no
 * client gets in with those of the script. The header of the client is out of
 * the list, and stays in its place. */
static void ngx_mrb_credentials_restore(ngx_http_request_t *r, ngx_mrb_credentials_t *client)
{
  r->headers_in.authorization = client->authorization;
  r->headers_in.user = client->user;
  r->headers_in.passwd = client->passwd;
}

/*
 * Raise ArgumentError when a header name or value holds a CR, an LF or a NUL.
 * s must be a String; msg names the part.
 */
static void ngx_mrb_header_reject_control_chars(mrb_state *mrb, mrb_value s, const char *msg)
{
  ngx_mrb_reject_control_chars(mrb, (const u_char *)RSTRING_PTR(s), (size_t)RSTRING_LEN(s), msg);
}

/* The two request headers that say how long the body is, in any case and with
 * "_" for "-", as many servers behind nginx read a name. nginx reads the body
 * of the client by them once, and writes its own lines for the body that it
 * sends to an upstream (proxy_pass, grpc_pass). []= leaves them as the client
 * sent them. */
static ngx_flag_t ngx_mrb_is_body_length_header(const u_char *name, size_t len)
{
  const char *lowcase;
  size_t i;

  switch (len) {
  case sizeof("content-length") - 1:
    lowcase = "content-length";
    break;
  case sizeof("transfer-encoding") - 1:
    lowcase = "transfer-encoding";
    break;
  default:
    return 0;
  }

  for (i = 0; i < len; i++) {
    if ((name[i] == '_' ? '-' : ngx_tolower(name[i])) != (u_char)lowcase[i]) {
      return 0;
    }
  }
  return 1;
}

/* The header after the ones that part and i have gone through, or NULL. */
static ngx_table_elt_t *ngx_mrb_next_header(ngx_list_part_t **part, ngx_uint_t *i)
{
  for (/* void */; *part != NULL; *part = (*part)->next, *i = 0) {
    if (*i < (*part)->nelts) {
      return (ngx_table_elt_t *)(*part)->elts + (*i)++;
    }
  }
  return NULL;
}

/* The list that has the request headers of this name for the scripts of r. A
 * subrequest of Nginx::Async::HTTP.sub_request has no line for the length of a
 * body (ngx_mrb_no_body_prepare), and its scripts read the one of the client. */
static ngx_list_t *ngx_mrb_script_header_list(ngx_http_request_t *r, const u_char *name, size_t len)
{
  if (r != r->main && ngx_mrb_is_body_length_header(name, len)) {
    r = ngx_mrb_length_request(r);
  }
  return &r->headers_in.headers;
}

static void ngx_mrb_add_script_header(mrb_state *mrb, ngx_list_t *list, ngx_table_elt_t *header)
{
  ngx_table_elt_t *copy = ngx_list_push(list);

  if (copy == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  *copy = *header;
}

/* All the request headers for the scripts of r, with that line in its place. The
 * list of r has the headers of the client but the ones that a script has
 * removed, at the same addresses, and after them the ones that a script has
 * added. */
static ngx_list_t *ngx_mrb_script_headers_in(mrb_state *mrb, ngx_http_request_t *r)
{
  ngx_http_request_t *client = ngx_mrb_length_request(r);
  ngx_list_part_t *part = &r->headers_in.headers.part, *client_part = &client->headers_in.headers.part;
  ngx_table_elt_t *header, *client_header;
  ngx_uint_t i = 0, client_i = 0;
  ngx_list_t *list;

  if (client == r) {
    return &r->headers_in.headers;
  }

  list = ngx_list_create(r->pool, 20, sizeof(ngx_table_elt_t));
  if (list == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }

  header = ngx_mrb_next_header(&part, &i);
  while ((client_header = ngx_mrb_next_header(&client_part, &client_i)) != NULL) {
    if (client_header == header) {
      header = ngx_mrb_next_header(&part, &i);
    } else if (!ngx_mrb_is_body_length_header(client_header->key.data, client_header->key.len)) {
      continue;
    }
    ngx_mrb_add_script_header(mrb, list, client_header);
  }
  for (/* void */; header != NULL; header = ngx_mrb_next_header(&part, &i)) {
    ngx_mrb_add_script_header(mrb, list, header);
  }

  return list;
}

/* A script has removed the request headers of this name, which the list of r
 * does not have: when it is the line of the length of the client, the scripts
 * of r do not read it any more. */
static void ngx_mrb_length_header_removed(ngx_http_request_t *r, const u_char *name, size_t len)
{
  ngx_list_t *headers = ngx_mrb_script_header_list(r, name, len);
  ngx_list_part_t *part = &headers->part;
  ngx_table_elt_t *header;
  ngx_uint_t i = 0;

  if (headers == &r->headers_in.headers) {
    return;
  }
  while ((header = ngx_mrb_next_header(&part, &i)) != NULL) {
    if (header->key.len == len && ngx_strncasecmp(header->key.data, (u_char *)name, len) == 0) {
      ngx_mrb_get_subrequest(r)->client_length = 0;
      return;
    }
  }
}

/* Adds a header to the list, with update in place of the headers of its name.
 * field is NULL, or the field of r->headers_in that has the header then
 * (ngx_mrb_sent_header_in_field). */
static ngx_int_t ngx_mrb_set_request_header(mrb_state *mrb, ngx_list_t *headers, ngx_pool_t *pool, mrb_value mrb_key,
                                            mrb_value mrb_val, mrb_int update, ngx_table_elt_t **field)
{
  u_char *key, *val, *lowcase;
  size_t key_len, val_len;
  ngx_table_elt_t *new_header;
  ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);

  /* Reject a CR, an LF or a NUL in the name or the value before any header
   * changes below, so a value that raises leaves the headers as they were. */
  ngx_mrb_header_reject_control_chars(mrb, mrb_key, "a header name must not contain CR, LF or NUL");
  if (!mrb_nil_p(mrb_val)) {
    mrb_val = mrb_ensure_string_type(mrb, mrb_val);
    ngx_mrb_header_reject_control_chars(mrb, mrb_val, "a header value must not contain CR, LF or NUL");
    if (headers == &r->headers_in.headers &&
        ngx_mrb_is_body_length_header((u_char *)RSTRING_PTR(mrb_key), (size_t)RSTRING_LEN(mrb_key))) {
      return NGX_OK;
    }
  }

  /* The name and the value end with a NUL, as those of a header line do:
   * nginx reads the values of some request headers up to it (Range). */
  key_len = (size_t)RSTRING_LEN(mrb_key);
  key = ngx_pnalloc(pool, key_len + 1);
  if (key == NULL) {
    return NGX_ERROR;
  }
  *ngx_cpymem(key, RSTRING_PTR(mrb_key), key_len) = '\0';

  if (headers == &r->headers_in.headers && ngx_mrb_unshare_headers_in(r) != NGX_OK) {
    return NGX_ERROR;
  }
  ngx_mrb_forget_user(r, field);

  if ((update || mrb_nil_p(mrb_val)) && ngx_mrb_remove_request_headers(r, headers, key, key_len, field) != NGX_OK) {
    return NGX_ERROR;
  }
  if (mrb_nil_p(mrb_val)) {
    /* If the value is nil, just remove the key from the headers. */
    return NGX_OK;
  }

  val_len = (size_t)RSTRING_LEN(mrb_val);
  val = ngx_pnalloc(pool, val_len + 1);
  if (val == NULL) {
    return NGX_ERROR;
  }
  *ngx_cpymem(val, RSTRING_PTR(mrb_val), val_len) = '\0';

  switch (ngx_mruby_builtin_header_lookup_token(key, key_len)) {
  case NGX_MRUBY_BUILDIN_HEADER_SERVER:
    if (headers != &r->headers_out.headers) {
      /* a request header, which nginx has no field for */
      break;
    }
    r->headers_out.server = ngx_pcalloc(r->pool, sizeof(ngx_table_elt_t));
    if (r->headers_out.server == NULL) {
      return NGX_ERROR;
    }
    r->headers_out.server->hash = 1;
    r->headers_out.server->key.data = key;
    r->headers_out.server->key.len = key_len;
    r->headers_out.server->value.data = val;
    r->headers_out.server->value.len = val_len;
    break;

    // TODO: Add other built-in headers

  default:
    break;
  }

  /* Content-Length and Transfer-Encoding are nginx's own response fields: nginx
   * writes the first from r->headers_out.content_length_n, and the second when
   * it sends the body in chunks. A value a script sets through
   * Nginx::Headers_out is not added as a response header line; content_length_n
   * is left as nginx set it, so the response keeps nginx's own framing. On the
   * 2.x line the length cannot be changed this way. */
  if (headers == &r->headers_out.headers &&
      ((key_len == sizeof("Content-Length") - 1 &&
        ngx_strncasecmp(key, (u_char *)"Content-Length", sizeof("Content-Length") - 1) == 0) ||
       (key_len == sizeof("Transfer-Encoding") - 1 &&
        ngx_strncasecmp(key, (u_char *)"Transfer-Encoding", sizeof("Transfer-Encoding") - 1) == 0))) {
    return NGX_OK;
  }

  /* nginx's proxy and grpc modules pass the lowcase_key of every request
   * header to ngx_hash_find, so the added header has it, and next, set.
   * On the 2.x line a header that a script adds is not matched against the
   * names of the headers that those modules set (proxy_set_header and
   * their own ones): it is sent to the upstream next to them. lowcase_key
   * is therefore key_len zero bytes, which no name of a header matches,
   * and not the lowercase name. 3.0 sets the hash of the name and the
   * lowercase name instead, so that those modules match the header. */
  lowcase = ngx_pcalloc(pool, key_len);
  if (lowcase == NULL) {
    return NGX_ERROR;
  }

  new_header = ngx_mrb_push_request_header(r, headers);
  if (new_header == NULL) {
    return NGX_ERROR;
  }
  new_header->hash = 1;
  new_header->key.data = key;
  new_header->key.len = key_len;
  new_header->value.data = val;
  new_header->value.len = val_len;
  new_header->lowcase_key = lowcase;
#if (nginx_version >= 1023000)
  new_header->next = NULL;
  if (field != NULL) {
    /* after the headers of the name that this call has added before */
    while (*field != NULL) {
      field = &(*field)->next;
    }
    *field = new_header;
  }
#endif
  if (headers == &r->headers_in.headers) {
    ngx_mrb_header_changed(r, key, key_len, 1);
  }

  return NGX_OK;
}

/* Removes the first header of the name from the list, and from the field of
 * r->headers_in for the name. Returns NGX_DECLINED when there is none. */
static ngx_int_t ngx_mrb_remove_request_header(ngx_http_request_t *r, ngx_list_t *headers, u_char *name, size_t len,
                                               ngx_table_elt_t **field)
{
  void *elts;
  ngx_uint_t i;
  ngx_list_part_t *part, *prev, *new;
  ngx_table_elt_t *header;

  prev = NULL;
  part = &headers->part;
  header = part->elts;

  for (i = 0; /* void */; i++) {
    if (i >= part->nelts) {
      if (part->next == NULL) {
        break;
      }
      prev = part;
      part = part->next;
      header = part->elts;
      i = 0;
    }

    /* Compare the length before the bytes: neither the name to delete nor
     * the stored key is NUL-terminated, so ngx_strncasecmp alone could read
     * past a shorter key and could match a key that only shares its first
     * len bytes. */
    if (header[i].key.len != len || ngx_strncasecmp(header[i].key.data, name, len) != 0) {
      continue;
    }

    /* Remove element i without moving the other elements, and do not make its
     * place free again. nginx keeps pointers to elements: a field for a name
     * that it knows (r->headers_in.user_agent, r->headers_out.etag and the
     * like), and "next" for the headers of one name (Cookie, for example). A
     * pointer to another header must stay valid, and a pointer to this one
     * must not find a header that is added later. ngx_list_push writes into
     * the last part while the part has fewer than headers->nalloc elements,
     * so when the last element of the last part is removed, nalloc becomes
     * the number of the others, and the next push starts a new part. nalloc
     * is never 0, because it is also the size of that new part. */
    if (i == 0 && part->nelts == 1 && part == &headers->part && part->next == NULL) {
      /* The only element of the list: the empty list gets a new array. */
      elts = ngx_palloc(r->pool, headers->size);
      if (elts == NULL) {
        return NGX_ERROR;
      }
      part->elts = elts;
      part->nelts = 0;
      headers->nalloc = 1;
    } else if (i == 0) {
      /* Drop the first element by advancing the part's base; the rest keep
       * their addresses. */
      part->elts = (char *)part->elts + headers->size;
      part->nelts--;
      if (part->nelts != 0) {
        if (part == headers->last) {
          headers->nalloc--;
        }
      } else if (part != &headers->part) {
        /* A later part emptied: unlink it. */
        prev->next = part->next;
        if (headers->last == part) {
          headers->last = prev;
          headers->nalloc = prev->nelts;
        }
      } else if (headers->last == part->next) {
        /* The first part empties and the next part is the last: adopt it. */
        headers->part = *(part->next);
        headers->last = &headers->part;
        headers->nalloc = headers->part.nelts;
      } else {
        headers->part = *(part->next);
      }
    } else if (i == part->nelts - 1) {
      /* Drop the last element of the part. */
      part->nelts--;
      if (part == headers->last) {
        headers->nalloc = part->nelts;
      }
    } else {
      /* Split the part after i. The second part points into this part's
       * array, so no element moves. */
      new = ngx_palloc(r->pool, sizeof(ngx_list_part_t));
      if (new == NULL) {
        return NGX_ERROR;
      }
      new->elts = &header[i + 1];
      new->nelts = part->nelts - i - 1;
      new->next = part->next;
      part->nelts = i;
      part->next = new;
      if (part == headers->last) {
        headers->last = new;
        headers->nalloc = new->nelts;
      }
    }

#if (nginx_version >= 1023000)
    if (field != NULL && *field == &header[i]) {
      *field = header[i].next;
    }
#endif
    if (headers == &r->headers_in.headers) {
      ngx_mrb_header_changed(r, name, len, 0);
    }

    return NGX_OK;
  }

  if (headers == &r->headers_in.headers) {
    ngx_mrb_length_header_removed(r, name, len);
  }
  return NGX_DECLINED;
}

/* Removes every header of the name from the list. */
static ngx_int_t ngx_mrb_remove_request_headers(ngx_http_request_t *r, ngx_list_t *headers, u_char *name, size_t len,
                                                ngx_table_elt_t **field)
{
  ngx_int_t rc;

  do {
    rc = ngx_mrb_remove_request_header(r, headers, name, len, field);
  } while (rc == NGX_OK);

  if (rc == NGX_ERROR) {
    return NGX_ERROR;
  }
  if (field != NULL) {
    *field = NULL;
  }
  return NGX_OK;
}

/* Whether the field of the response is one of the list that begins with part: nginx
 * copies a field of an upstream with the pointer to its name. */
static ngx_flag_t ngx_mrb_is_listed_header(ngx_list_part_t *part, ngx_table_elt_t *header)
{
  ngx_table_elt_t *h;
  ngx_uint_t i = 0;

  while ((h = ngx_mrb_next_header(&part, &i)) != NULL) {
    if (h->key.data == header->key.data) {
      return 1;
    }
  }

  return 0;
}

/* Takes the fields of the list that begins with listed out of the header of the
 * response. */
static void ngx_mrb_drop_listed_headers(ngx_http_request_t *r, ngx_list_part_t *listed)
{
  static u_char none[] = "";
  ngx_http_headers_out_t *out = &r->headers_out;
  ngx_list_part_t *part = &out->headers.part;
  ngx_table_elt_t *header, **field;
  ngx_uint_t i = 0;
  size_t offset;

  /* the fields that nginx knows, which are next to each other. One can point at a
   * field that a script has taken out of the list. */
  for (offset = offsetof(ngx_http_headers_out_t, server); offset <= offsetof(ngx_http_headers_out_t, etag);
       offset += sizeof(ngx_table_elt_t *)) {
    field = (ngx_table_elt_t **)((u_char *)out + offset);
    if (*field != NULL && ngx_mrb_is_listed_header(listed, *field)) {
      *field = NULL;
    }
  }
  out->override_charset = NULL;
  ngx_memzero(&out->cache_control, sizeof(out->cache_control));
  ngx_memzero(&out->link, sizeof(out->link));

  while ((header = ngx_mrb_next_header(&part, &i)) != NULL) {
    if (ngx_mrb_is_listed_header(listed, header)) {
      header->hash = 0;
      header->key.len = 0;
      header->key.data = none;
    }
  }
  /* a field without a name does not go out, also when this fails */
  (void)ngx_mrb_remove_request_headers(r, &out->headers, none, 0, NULL);
}

/*
 * For a response that takes the place of the one of the upstream, or of the one
 * that the cache has from it, whose header nginx has copied: the fields of the
 * upstream go, and those that a script or nginx has added stay. nginx copies a
 * field with the pointer to its name, also one whose value it changes
 * (proxy_cookie_path), and a script that sets a field puts one with a name of its
 * own in the place of the others.
 */
void ngx_mrb_drop_upstream_header(ngx_http_request_t *r)
{
  ngx_http_upstream_t *u = r->upstream;
  ngx_http_headers_out_t *out = &r->headers_out;
  ngx_table_elt_t *h;
  ngx_flag_t copied = u != NULL && u->header_sent;

#if (NGX_HTTP_CACHE)
  copied = copied || (u != NULL && r->cached);
#endif
  if (!copied) {
    return;
  }

  ngx_mrb_drop_listed_headers(r, &u->headers_in.headers.part);

  h = u->headers_in.content_type;
  if (h != NULL && out->content_type.data == h->value.data) {
    ngx_str_null(&out->content_type);
    ngx_str_null(&out->charset);
    out->content_type_len = 0;
    out->content_type_hash = 0;
    out->content_type_lowcase = NULL;
  }
  out->status_line.len = 0;
  out->last_modified_time = -1;
}

/* The parts of the list are copied, and the fields in them stay where they are when a
 * script changes the list. */
ngx_int_t ngx_mrb_save_response_header(ngx_http_request_t *r, ngx_http_headers_out_t *saved)
{
  *saved = r->headers_out;
  return ngx_mrb_copy_list_parts(&saved->headers);
}

/*
 * For a response that takes the place of another one, whose header nginx has made.
 * As nginx does in this case (ngx_http_clean_header), this takes all fields away, also
 * those that a script has set before that header.
 */
void ngx_mrb_drop_response_header(ngx_http_request_t *r, ngx_http_headers_out_t *saved)
{
  ngx_http_headers_out_t *out = &r->headers_out;

  ngx_mrb_drop_listed_headers(r, &saved->headers.part);

  out->trailers.part.nelts = 0;
  out->trailers.part.next = NULL;
  out->trailers.last = &out->trailers.part;

  if (out->content_type.data == saved->content_type.data) {
    ngx_str_null(&out->content_type);
    out->content_type_len = 0;
    out->content_type_hash = 0;
    out->content_type_lowcase = NULL;
  }
  if (out->charset.data == saved->charset.data) {
    ngx_str_null(&out->charset);
  }
  out->status_line.len = 0;
  out->content_length_n = -1;
  out->content_offset = 0;
  out->last_modified_time = -1;
}

/* The first header of the list that says how long a body is, or NULL. */
static ngx_table_elt_t *ngx_mrb_find_body_length_header(ngx_list_t *headers)
{
  ngx_list_part_t *part;
  ngx_table_elt_t *header;
  ngx_uint_t i;

  for (part = &headers->part; part != NULL; part = part->next) {
    header = part->elts;
    for (i = 0; i < part->nelts; i++) {
      if (ngx_mrb_is_body_length_header(header[i].key.data, header[i].key.len)) {
        return &header[i];
      }
    }
  }
  return NULL;
}

/* A subrequest that sends no body has the headers of the request r that makes it
 * without the length and the framing of a body: nginx's fields are cleared, and
 * the lines are not in its list, from which nginx makes the request to an
 * upstream. The list of r stays: only the parts are copied
 * (ngx_mrb_copy_list_parts), and only when there is such a line. When r has a
 * length, the scripts and the rewrite directives of the subrequest read it there
 * (ngx_mrb_length_request).
 *
 * This allocates everything and changes nothing, so that a failure leaves no
 * subrequest. */
ngx_int_t ngx_mrb_no_body_prepare(ngx_http_request_t *r, ngx_http_post_subrequest_t *ps, ngx_mrb_no_body_t *no_body)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_list_t *headers = &no_body->headers_in.headers;
  ngx_table_elt_t *header = ngx_mrb_find_body_length_header(&r->headers_in.headers);
  ngx_flag_t length = header != NULL || r->headers_in.content_length_n >= 0 || r->headers_in.chunked;
  ngx_mrb_subrequest_t *sub;

  no_body->headers_in = r->headers_in;
  no_body->headers_in.content_length_n = -1;
  no_body->headers_in.content_length = NULL;
  no_body->headers_in.chunked = 0;
  no_body->headers_in.transfer_encoding = NULL;
  no_body->post_subrequest = ps;

  if (!length && mmcf->length_values == NGX_ERROR) {
    return NGX_OK;
  }

  if (header != NULL && ngx_mrb_copy_list_parts(headers) != NGX_OK) {
    return NGX_ERROR;
  }
  while (header != NULL) {
    if (ngx_mrb_remove_request_header(r, headers, header->key.data, header->key.len, NULL) != NGX_OK) {
      return NGX_ERROR;
    }
    header = ngx_mrb_find_body_length_header(headers);
  }

  sub = ngx_pcalloc(r->pool, sizeof(ngx_mrb_subrequest_t));
  if (sub == NULL) {
    return NGX_ERROR;
  }
  sub->client_length = length ? 1 : 0;
  sub->done.handler = ngx_mrb_subrequest_done;
  sub->done.data = sub;
  sub->next = ps;
  no_body->post_subrequest = &sub->done;

  return NGX_OK;
}

/* Gives a new subrequest what ngx_mrb_no_body_prepare made. It has the variables
 * of the request that made it. */
void ngx_mrb_no_body_set(ngx_http_request_t *sr, ngx_mrb_no_body_t *no_body)
{
  sr->request_body = NULL;
  sr->headers_in = no_body->headers_in;
  if (sr->headers_in.headers.last == &no_body->headers_in.headers.part) {
    sr->headers_in.headers.last = &sr->headers_in.headers.part;
  }
}

static ngx_int_t ngx_mrb_del_request_header(mrb_state *mrb, ngx_list_t *headers, char *mkey, mrb_int mlen)
{
  ngx_table_elt_t **field = NULL;
  ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);

  if (headers == &r->headers_in.headers) {
    if (ngx_mrb_unshare_headers_in(r) != NGX_OK) {
      return NGX_ERROR;
    }
    field = ngx_mrb_header_in_field(r, (u_char *)mkey, (size_t)mlen);
    ngx_mrb_forget_user(r, field);
  }

  if (ngx_mrb_remove_request_header(r, headers, (u_char *)mkey, (size_t)mlen, field) == NGX_ERROR) {
    return NGX_ERROR;
  }
  return NGX_OK;
}

static mrb_value ngx_mrb_get_request_headers_in(mrb_state *mrb, mrb_value self)
{
  char *mkey;
  mrb_int mlen;
  ngx_http_request_t *r;
  r = ngx_mrb_get_request_or_raise(mrb);

  mrb_get_args(mrb, "s", &mkey, &mlen);
  return ngx_mrb_get_request_header(mrb, ngx_mrb_script_header_list(r, (const u_char *)mkey, (size_t)mlen), mkey, mlen);
}

static mrb_value ngx_mrb_get_request_headers_out(mrb_state *mrb, mrb_value self)
{
  char *mkey;
  mrb_int mlen;
  ngx_http_request_t *r;
  r = ngx_mrb_get_request_or_raise(mrb);

  mrb_get_args(mrb, "s", &mkey, &mlen);
  return ngx_mrb_get_request_header(mrb, &r->headers_out.headers, mkey, mlen);
}

static mrb_value ngx_mrb_set_request_headers_in(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r;
  ngx_table_elt_t **field;
  ngx_mrb_credentials_t client;
  mrb_value key, val;
  r = ngx_mrb_get_request_or_raise(mrb);

  mrb_get_args(mrb, "oo", &key, &val);
  key = mrb_ensure_string_type(mrb, key);
  field = ngx_mrb_sent_header_in_field(r, key);
  ngx_mrb_credentials_save(r, &client);

  if (mrb_type(val) == MRB_TT_ARRAY) {
    mrb_value v, strs;
    mrb_int len, i;
    mrb_bool has_value = FALSE;
    /* Convert and check the name and every value before a header is removed or
     * added, so a control character in any element leaves the headers
     * unchanged. */
    ngx_mrb_header_reject_control_chars(mrb, key, "a header name must not contain CR, LF or NUL");
    len = RARRAY_LEN(val);
    strs = mrb_ary_new_capa(mrb, len);
    for (i = 0; i < len; ++i) {
      v = mrb_ary_ref(mrb, val, i);
      if (!mrb_nil_p(v)) {
        v = mrb_ensure_string_type(mrb, v);
        ngx_mrb_header_reject_control_chars(mrb, v, "a header value must not contain CR, LF or NUL");
        has_value = TRUE;
      }
      mrb_ary_push(mrb, strs, v);
    }
    if (has_value && ngx_mrb_is_body_length_header((u_char *)RSTRING_PTR(key), (size_t)RSTRING_LEN(key))) {
      return self;
    }
    while (!mrb_nil_p(ngx_mrb_get_request_header(
        mrb, ngx_mrb_script_header_list(r, (u_char *)RSTRING_PTR(key), (size_t)RSTRING_LEN(key)),
        (char *)RSTRING_PTR(key), RSTRING_LEN(key)))) {
      ngx_mrb_del_request_header(mrb, &r->headers_in.headers, (char *)RSTRING_PTR(key), RSTRING_LEN(key));
    }
    for (i = 0; i < len; ++i) {
      ngx_mrb_set_request_header(mrb, &r->headers_in.headers, r->pool, key, mrb_ary_ref(mrb, strs, i), 0, field);
    }
  } else {
    ngx_mrb_set_request_header(mrb, &r->headers_in.headers, r->pool, key, val, 1, field);
  }
  if (field == &r->headers_in.authorization && *field != NULL) {
    ngx_mrb_credentials_restore(r, &client);
  }
  return self;
}

static mrb_value ngx_mrb_set_request_headers_out(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r;
  mrb_value key, val;
  r = ngx_mrb_get_request_or_raise(mrb);

  mrb_get_args(mrb, "oo", &key, &val);
  key = mrb_ensure_string_type(mrb, key);

  if (mrb_type(val) == MRB_TT_ARRAY) {
    mrb_value v, strs;
    mrb_int len, i;
    /* Convert and check the name and every value before a header is removed or
     * added, so a control character in any element leaves the headers
     * unchanged. */
    ngx_mrb_header_reject_control_chars(mrb, key, "a header name must not contain CR, LF or NUL");
    len = RARRAY_LEN(val);
    strs = mrb_ary_new_capa(mrb, len);
    for (i = 0; i < len; ++i) {
      v = mrb_ary_ref(mrb, val, i);
      if (!mrb_nil_p(v)) {
        v = mrb_ensure_string_type(mrb, v);
        ngx_mrb_header_reject_control_chars(mrb, v, "a header value must not contain CR, LF or NUL");
      }
      mrb_ary_push(mrb, strs, v);
    }
    while (!mrb_nil_p(
        ngx_mrb_get_request_header(mrb, &r->headers_out.headers, (char *)RSTRING_PTR(key), RSTRING_LEN(key)))) {
      ngx_mrb_del_request_header(mrb, &r->headers_out.headers, (char *)RSTRING_PTR(key), RSTRING_LEN(key));
    }
    for (i = 0; i < len; ++i) {
      ngx_mrb_set_request_header(mrb, &r->headers_out.headers, r->pool, key, mrb_ary_ref(mrb, strs, i), 0, NULL);
    }
  } else {
    ngx_mrb_set_request_header(mrb, &r->headers_out.headers, r->pool, key, val, 1, NULL);
  }
  return self;
}

/*
 * Sets nginx's type of the response, as ngx_http_upstream_copy_content_type()
 * does for the Content-Type of an upstream: content_type_len ends before a
 * "; charset=" parameter, whose value (without quotes) becomes the charset,
 * so that nginx's filters (gzip_types, charset_types, sub_filter_types and
 * the others) test the type without the parameter. Unlike nginx's function,
 * it stops at the end of the value. The fields that nginx derived from the
 * type before (the lowercase type, its hash and the charset) are reset.
 *
 * content_type_len stays 0 for a response that has no type yet: the output of
 * a content handler, and a type that a handler sets before the response. nginx
 * sends the value then, and its filters match no type, so that on the 2.x line
 * they do not begin to change such a response (gzip, charset) or to run what
 * is in it (ssi). content_type is read as well, because nginx clears it, and
 * not its length, before it makes an error page.
 *
 * Only a filter sets the charset. A handler that runs before the response can
 * leave the answer to an upstream or to an error page. nginx then replaces the
 * type, but not the charset, and would add it to the other type.
 */
static void ngx_mrb_set_response_content_type(mrb_state *mrb, ngx_http_request_t *r, ngx_str_t *value)
{
  u_char *p, *last, *end;
  ngx_flag_t has_type = r->headers_out.content_type.len != 0 && r->headers_out.content_type_len != 0;
  ngx_http_mruby_handler_kind_t kind;

  r->headers_out.content_type = *value;
  r->headers_out.content_type_len = has_type ? value->len : 0;
  r->headers_out.content_type_hash = 0;
  r->headers_out.content_type_lowcase = NULL;
  ngx_str_null(&r->headers_out.charset);

  if (!has_type) {
    return;
  }

  end = value->data + value->len;

  for (p = value->data; p < end; p++) {
    if (*p != ';') {
      continue;
    }

    last = p;

    do {
      p++;
    } while (p < end && *p == ' ');

    if (p == end) {
      return;
    }

    if (end - p < (ptrdiff_t)(sizeof("charset=") - 1) ||
        ngx_strncasecmp(p, (u_char *)"charset=", sizeof("charset=") - 1) != 0) {
      continue;
    }

    p += sizeof("charset=") - 1;

    r->headers_out.content_type_len = last - value->data;

    kind = ngx_mrb_http_get_module_ctx(mrb, r)->handler_kind;
    if (kind != NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER && kind != NGX_HTTP_MRUBY_HANDLER_BODY_FILTER) {
      return;
    }

    if (p < end && *p == '"') {
      p++;
    }

    last = end;

    if (last > p && *(last - 1) == '"') {
      last--;
    }

    r->headers_out.charset.len = last - p;
    r->headers_out.charset.data = p;

    return;
  }
}

/* content_type= sets r->headers_out.content_type, which nginx sends as the
 * Content-Type of the response. It rejects a value that contains CR, LF or
 * NUL. */
static mrb_value ngx_mrb_set_content_type(mrb_state *mrb, mrb_value self)
{
  mrb_value arg;
  ngx_str_t value;
  ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);
  mrb_get_args(mrb, "o", &arg);
  if (mrb_nil_p(arg)) {
    return self;
  }
  arg = mrb_ensure_string_type(mrb, arg);
  ngx_mrb_header_reject_control_chars(mrb, arg, "a header value must not contain CR, LF or NUL");
  value.len = RSTRING_LEN(arg);
  value.data = (u_char *)ngx_palloc(r->pool, value.len);
  if (value.data == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  ngx_memcpy(value.data, RSTRING_PTR(arg), value.len);
  ngx_mrb_set_response_content_type(mrb, r, &value);
  return self;
}

static mrb_value ngx_mrb_del_request_headers_in(mrb_state *mrb, mrb_value self)
{
  char *mkey;
  mrb_int mlen;
  ngx_http_request_t *r;
  r = ngx_mrb_get_request_or_raise(mrb);

  mrb_get_args(mrb, "s", &mkey, &mlen);
  ngx_mrb_del_request_header(mrb, &r->headers_in.headers, mkey, mlen);
  return self;
}

static mrb_value ngx_mrb_del_request_headers_out(mrb_state *mrb, mrb_value self)
{
  char *mkey;
  mrb_int mlen;
  ngx_http_request_t *r;
  r = ngx_mrb_get_request_or_raise(mrb);

  mrb_get_args(mrb, "s", &mkey, &mlen);
  ngx_mrb_del_request_header(mrb, &r->headers_out.headers, mkey, mlen);
  return self;
}

// using from ngx_http_mruby_connection.c and ngx_http_mruby_server.c
mrb_value ngx_mrb_get_request_var(mrb_state *mrb, mrb_value self)
{
  mrb_sym iv_var_sym = NGX_HTTP_MRUBY_SYM(mrb, IV_VAR);
  mrb_value iv_var;
  struct RClass *class_var, *ngx_class;

  iv_var = mrb_iv_get(mrb, self, iv_var_sym);
  if (mrb_nil_p(iv_var)) {
    // get class from Nginx::Var
    ngx_class = mrb_class_get_id(mrb, NGX_HTTP_MRUBY_SYM(mrb, NGINX));
    class_var =
        (struct RClass *)mrb_class_ptr(mrb_const_get(mrb, mrb_obj_value(ngx_class), NGX_HTTP_MRUBY_SYM(mrb, VAR)));
    // initialize a Var instance
    iv_var = mrb_class_new_instance(mrb, 0, 0, class_var);
    // save Var, avoid multi initialize
    mrb_iv_set(mrb, self, iv_var_sym, iv_var);
  }

  return iv_var;
}

static mrb_value ngx_mrb_get_request_var_hostname(mrb_state *mrb, mrb_value self)
{
  mrb_value v = ngx_mrb_get_request_var(mrb, self);
  return mrb_funcall_id(mrb, v, NGX_HTTP_MRUBY_SYM(mrb, HOST), 0);
}

static mrb_value ngx_mrb_get_request_var_authority(mrb_state *mrb, mrb_value self)
{
  mrb_value v = ngx_mrb_get_request_var(mrb, self);
  return mrb_funcall_id(mrb, v, NGX_HTTP_MRUBY_SYM(mrb, HTTP_HOST), 0);
}

static mrb_value ngx_mrb_get_request_var_filename(mrb_state *mrb, mrb_value self)
{
  mrb_value v = ngx_mrb_get_request_var(mrb, self);
  return mrb_funcall_id(mrb, v, NGX_HTTP_MRUBY_SYM(mrb, REQUEST_FILENAME), 0);
}

static mrb_value ngx_mrb_get_request_var_user(mrb_state *mrb, mrb_value self)
{
  mrb_value v = ngx_mrb_get_request_var(mrb, self);
  return mrb_funcall_id(mrb, v, NGX_HTTP_MRUBY_SYM(mrb, REMOTE_USER), 0);
}

// TODO: combine ngx_mrb_get_request_var
static mrb_value ngx_mrb_get_class_obj(mrb_state *mrb, mrb_value self, mrb_sym obj_id, mrb_sym class_name)
{
  mrb_value obj;
  struct RClass *obj_class, *ngx_class;

  obj = mrb_iv_get(mrb, self, obj_id);
  if (mrb_nil_p(obj)) {
    ngx_class = mrb_class_get_id(mrb, NGX_HTTP_MRUBY_SYM(mrb, NGINX));
    obj_class = (struct RClass *)mrb_class_ptr(mrb_const_get(mrb, mrb_obj_value(ngx_class), class_name));
    obj = mrb_obj_new(mrb, obj_class, 0, NULL);
    mrb_iv_set(mrb, self, obj_id, obj);
  }
  return obj;
}

static mrb_value ngx_mrb_headers_in_obj(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_get_class_obj(mrb, self, NGX_HTTP_MRUBY_SYM(mrb, HEADERS_IN_OBJ), NGX_HTTP_MRUBY_SYM(mrb, HEADERS_IN));
}

static mrb_value ngx_mrb_headers_out_obj(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_get_class_obj(mrb, self, NGX_HTTP_MRUBY_SYM(mrb, HEADERS_OUT_OBJ),
                               NGX_HTTP_MRUBY_SYM(mrb, HEADERS_OUT));
}

static mrb_value ngx_mrb_sub_request_check(mrb_state *mrb, mrb_value str)
{
  ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);
  return (r != r->main) ? mrb_true_value() : mrb_false_value();
}

void ngx_mrb_request_class_init(mrb_state *mrb, struct RClass *class)
{
  struct RClass *class_request;
  struct RClass *class_headers_in;
  struct RClass *class_headers_out;

  class_request = mrb_define_class_under(mrb, class, "Request", mrb->object_class);
  mrb_define_method(mrb, class_request, "get_body", ngx_mrb_get_request_body, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "__body_unread?", ngx_mrb_request_body_unread, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "content_type=", ngx_mrb_set_content_type, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_request, "content_type", ngx_mrb_get_content_type, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "request_line", ngx_mrb_get_request_request_line, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "request_line=", ngx_mrb_set_request_request_line, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_request, "uri", ngx_mrb_get_request_uri, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "uri=", ngx_mrb_set_request_uri, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_request, "unparsed_uri", ngx_mrb_get_request_unparsed_uri, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "unparsed_uri=", ngx_mrb_set_request_unparsed_uri, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_request, "method", ngx_mrb_get_request_method, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "method=", ngx_mrb_set_request_method, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_request, "protocol", ngx_mrb_get_request_protocol, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "protocol=", ngx_mrb_set_request_protocol, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_request, "args", ngx_mrb_get_request_args, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "args=", ngx_mrb_set_request_args, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_request, "var", ngx_mrb_get_request_var, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "headers_in", ngx_mrb_headers_in_obj, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "headers_out", ngx_mrb_headers_out_obj, MRB_ARGS_NONE());

  mrb_define_method(mrb, class_request, "sub_request?", ngx_mrb_sub_request_check, MRB_ARGS_NONE());

  mrb_define_method(mrb, class_request, "hostname", ngx_mrb_get_request_var_hostname, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "authority", ngx_mrb_get_request_var_authority, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "filename", ngx_mrb_get_request_var_filename, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "user", ngx_mrb_get_request_var_user, MRB_ARGS_NONE());

  class_headers_in = mrb_define_class_under(mrb, class, "Headers_in", mrb->object_class);
  mrb_define_method(mrb, class_headers_in, "[]", ngx_mrb_get_request_headers_in, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_headers_in, "[]=", ngx_mrb_set_request_headers_in, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_headers_in, "delete", ngx_mrb_del_request_headers_in, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_headers_in, "all", ngx_mrb_get_request_headers_in_hash, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_headers_in, "__list", ngx_mrb_get_request_headers_in_list, MRB_ARGS_NONE());

  class_headers_out = mrb_define_class_under(mrb, class, "Headers_out", mrb->object_class);
  mrb_define_method(mrb, class_headers_out, "[]", ngx_mrb_get_request_headers_out, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_headers_out, "[]=", ngx_mrb_set_request_headers_out, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_headers_out, "delete", ngx_mrb_del_request_headers_out, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_headers_out, "all", ngx_mrb_get_request_headers_out_hash, MRB_ARGS_ANY());
}
