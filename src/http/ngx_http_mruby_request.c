/*
// ngx_http_mruby_request.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_http_mruby_request.h"

#include "ngx_http_mruby_core.h"
#include "ngx_http_mruby_gc_roots.h"
#include "ngx_http_mruby_module.h"
#include "ngx_http_mruby_var.h"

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
    ngx_http_request_t *r = ngx_http_mrb_request(mrb, NGX_MRB_EXEC_HTTP_REQUEST, "Nginx::Request#");                   \
    return mrb_str_new(mrb, (const char *)member.data, member.len);                                                    \
  }

#define NGX_MRUBY_DEFINE_METHOD_NGX_SET_REQUEST_MEMBER_STR(method_suffix, member, lookup)                              \
  static mrb_value ngx_mrb_set_##method_suffix(mrb_state *mrb, mrb_value self);                                        \
  static mrb_value ngx_mrb_set_##method_suffix(mrb_state *mrb, mrb_value self)                                         \
  {                                                                                                                    \
    mrb_value arg;                                                                                                     \
    size_t len;                                                                                                        \
    ngx_http_request_t *r = lookup;                                                                                    \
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
 * URI and the request arguments). change is a statement that runs before the
 * member changes. */
#define NGX_MRUBY_DEFINE_METHOD_NGX_SET_REQUEST_MEMBER_STR_CHECKED(method_suffix, member, lookup, msg, change)         \
  static mrb_value ngx_mrb_set_##method_suffix(mrb_state *mrb, mrb_value self);                                        \
  static mrb_value ngx_mrb_set_##method_suffix(mrb_state *mrb, mrb_value self)                                         \
  {                                                                                                                    \
    mrb_value arg;                                                                                                     \
    size_t len;                                                                                                        \
    ngx_http_request_t *r = lookup;                                                                                    \
    mrb_get_args(mrb, "o", &arg);                                                                                      \
    if (mrb_nil_p(arg)) {                                                                                              \
      return self;                                                                                                     \
    }                                                                                                                  \
    arg = mrb_ensure_string_type(mrb, arg);                                                                            \
    ngx_mrb_reject_control_chars(mrb, (const u_char *)RSTRING_PTR(arg), (size_t)RSTRING_LEN(arg), msg);                \
    change;                                                                                                            \
    len = RSTRING_LEN(arg);                                                                                            \
    member.data = (u_char *)ngx_palloc(r->pool, len);                                                                  \
    if (member.data == NULL) {                                                                                         \
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");                                                    \
    }                                                                                                                  \
    ngx_memcpy(member.data, RSTRING_PTR(arg), len);                                                                    \
    member.len = len;                                                                                                  \
    return self;                                                                                                       \
  }

/*
 * The methods find their request in the execution context
 * (src/common/ngx_mruby_exec.h), with the mask of the handlers where each
 * works (section 2.1 of docs/proposals/core-alpha1.md): reading the request
 * works in every handler and filter of the request; changing it in mruby_set
 * and the phase handlers; changing the head of the response in every handler
 * and filter but a log handler, before nginx has sent the response header.
 * Outside a request they raise "this method can only be used while processing
 * a request", as since 2.7.1.
 */
#define NGX_MRB_REQUEST_CHANGE(mrb) ngx_http_mrb_request((mrb), NGX_MRB_EXEC_HTTP_CHANGE_REQUEST, "Nginx::Request#")
#define NGX_MRB_REQUEST_ANY(mrb) ngx_http_mrb_request((mrb), NGX_MRB_EXEC_HTTP_REQUEST, "Nginx::Request#")

// request member getter
NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_MEMBER_STR(request_request_line, r->request_line);
NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_MEMBER_STR(request_uri, r->uri);
NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_MEMBER_STR(request_unparsed_uri, r->unparsed_uri);
NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_MEMBER_STR(request_method, r->method_name);
NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_MEMBER_STR(request_protocol, r->http_protocol);
NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_MEMBER_STR(request_args, r->args);

// request member setter
NGX_MRUBY_DEFINE_METHOD_NGX_SET_REQUEST_MEMBER_STR(request_request_line, r->request_line, NGX_MRB_REQUEST_CHANGE(mrb));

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
 * proxy_pass without a URI and grpc_pass send r->unparsed_uri, the request
 * target of the client, as long as r->valid_unparsed_uri is set. uri= and args=
 * clear the flag, as nginx does for "rewrite" and "set $args", so that they
 * send r->uri and r->args. unparsed_uri= gives the whole target, so it sets the
 * flag again when uri= or args= had cleared it. A flag that nginx has cleared,
 * because it changed the URI itself, stays as it is.
 *
 * This record says that a method cleared the flag, for the URI that begins at
 * uri: when nginx changes the URI, r->uri begins elsewhere. The record is a
 * cleanup of the request pool, not in the module context, which nginx clears on
 * the way to a named location, where the URI stays the same. A subrequest
 * shares the pool of its main request, so the record names its request.
 */
typedef struct {
  ngx_http_request_t *r;
  u_char *uri;
} ngx_http_mrb_changed_target_t;

/* The handler has nothing to free, and names the record in the pool. */
static void ngx_http_mrb_changed_target_cleanup(void *data)
{
}

static ngx_http_mrb_changed_target_t *ngx_http_mrb_changed_target(ngx_http_request_t *r)
{
  ngx_pool_cleanup_t *cln;
  ngx_http_mrb_changed_target_t *target;

  for (cln = r->pool->cleanup; cln != NULL; cln = cln->next) {
    if (cln->handler != ngx_http_mrb_changed_target_cleanup) {
      continue;
    }
    target = cln->data;
    if (target->r == r) {
      return target;
    }
  }
  return NULL;
}

// For uri= and args=. uri is the r->uri.data that the request has afterwards.
static void ngx_mrb_request_target_changed(mrb_state *mrb, ngx_http_request_t *r, u_char *uri)
{
  ngx_pool_cleanup_t *cln;
  ngx_http_mrb_changed_target_t *target = ngx_http_mrb_changed_target(r);

  if (!r->valid_unparsed_uri) {
    if (target != NULL && target->uri == r->uri.data) {
      target->uri = uri;
    }
    return;
  }

  if (target == NULL) {
    cln = ngx_pool_cleanup_add(r->pool, sizeof(ngx_http_mrb_changed_target_t));
    if (cln == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
    }
    target = cln->data;
    target->r = r;
    cln->handler = ngx_http_mrb_changed_target_cleanup;
  }
  target->uri = uri;
  r->valid_unparsed_uri = 0;
}

static void ngx_mrb_request_target_of_unparsed_uri(ngx_http_request_t *r)
{
  ngx_http_mrb_changed_target_t *target;

  if (r->valid_unparsed_uri) {
    return;
  }

  target = ngx_http_mrb_changed_target(r);
  if (target != NULL && target->uri == r->uri.data) {
    target->uri = NULL;
    r->valid_unparsed_uri = 1;
  }
}

/*
 * uri= sets the decoded request path r->uri, which nginx sends to an upstream
 * from then on (ngx_mrb_request_target_changed). The URI is marked quoted, so
 * that nginx's proxy module encodes the path for the request line, as it does
 * after "rewrite" and for a URI of the client that had a percent-encoded byte
 * (the parser sets r->quoted_uri then); the grpc module always encodes it. So a
 * space, a "%" or a "?" of the value is a part of the path for the upstream too.
 * A CR and an LF can be part of it as well: a client sends such a byte
 * percent-encoded and nginx stores the decoded byte. A NUL is rejected with
 * ArgumentError and the URI is left unchanged: r->uri is a parsed request path,
 * which nginx reads both by length and as a C string. An empty value is the path
 * "/", as nginx reads the empty path of a client's URI: nginx's modules read the
 * last character of r->uri, which has one in every request.
 */
static mrb_value ngx_mrb_set_request_uri(mrb_state *mrb, mrb_value self);
static mrb_value ngx_mrb_set_request_uri(mrb_state *mrb, mrb_value self)
{
  mrb_value arg;
  size_t len;
  const u_char *p;
  u_char *uri;
  ngx_http_request_t *r = NGX_MRB_REQUEST_CHANGE(mrb);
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
  ngx_mrb_request_target_changed(mrb, r, uri);
  r->uri.data = uri;
  r->uri.len = len;
  r->quoted_uri = 1;
  // the extension, from which nginx takes the type of a file
  ngx_http_set_exten(r);
  return self;
}

NGX_MRUBY_DEFINE_METHOD_NGX_SET_REQUEST_MEMBER_STR_CHECKED(request_unparsed_uri, r->unparsed_uri,
                                                           NGX_MRB_REQUEST_ANY(mrb),
                                                           "the unparsed URI must not contain CR, LF or NUL",
                                                           ngx_mrb_request_target_of_unparsed_uri(r));
NGX_MRUBY_DEFINE_METHOD_NGX_SET_REQUEST_MEMBER_STR_CHECKED(request_method, r->method_name, NGX_MRB_REQUEST_CHANGE(mrb),
                                                           "the method must not contain CR, LF or NUL", (void)0);
NGX_MRUBY_DEFINE_METHOD_NGX_SET_REQUEST_MEMBER_STR(request_protocol, r->http_protocol, NGX_MRB_REQUEST_ANY(mrb));
NGX_MRUBY_DEFINE_METHOD_NGX_SET_REQUEST_MEMBER_STR_CHECKED(request_args, r->args, NGX_MRB_REQUEST_CHANGE(mrb),
                                                           "the request arguments must not contain CR, LF or NUL",
                                                           ngx_mrb_request_target_changed(mrb, r, r->uri.data));

// TODO:this declation should be moved to headers_(in|out)
NGX_MRUBY_DEFINE_METHOD_NGX_GET_REQUEST_MEMBER_STR(content_type, r->headers_out.content_type);
/* content_type= is defined below as ngx_mrb_set_content_type, with the same
 * control-character check as the header []= path, instead of the generic
 * member setter macro. */

static mrb_value ngx_mrb_get_request_body(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r = NGX_MRB_REQUEST_ANY(mrb);

  if (r->method != NGX_HTTP_POST && r->method != NGX_HTTP_PUT) {
    mrb_raise(mrb, E_RUNTIME_ERROR,
              "ngx_mrb_read_request_body can't read"
              " when r->method is neither POST nor PUT");
  }

  return ngx_mrb_var_get_fixed(mrb, NGX_MRB_VAR_REQUEST_BODY);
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
  ngx_http_request_t *r = NGX_MRB_REQUEST_ANY(mrb);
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

/*
 * Nginx::Headers_in and Nginx::Headers_out (section 2.2 of
 * docs/proposals/core-alpha1.md).
 *
 * [], []= and delete find the headers whose name has the same length and the
 * same bytes in any case, and no other header. delete and []= remove every
 * such header. A name is a String or a Symbol. A value of []= is a String,
 * nil (delete), an Array (one header per element), or an object whose to_s
 * returns a String (ngx_mrb_var_to_string, as for Nginx::Var).
 *
 * Headers_out keeps Content-Type, Location, Date and Server where nginx
 * reads them: Content-Type in r->headers_out.content_type, without a list
 * entry; the others in a list entry that r->headers_out.location, .date or
 * .server points at, as nginx's own modules do. Content-Length also keeps a
 * list entry that r->headers_out.content_length points at, with the length in
 * r->headers_out.content_length_n; ngx_http_mruby_header_filter reconciles a
 * length that a script sets with the body that nginx frames, before the
 * headers go out (section 2.2 of the proposal and the 3.0.0 release notes).
 * Transfer-Encoding is nginx's as well: nginx writes the line when it sends the
 * body in chunks, and []= adds none, because the body would not be framed as it
 * says. It raises nothing, so that a script can assign all the headers of
 * another response.
 *
 * A header that []= adds has its lowcase_key (the lowercase name) and next
 * set, and a request header also the hash of its name, as nginx sets them
 * for the headers that it reads: nginx's proxy and grpc modules look every
 * request header up by hash and lowcase_key in the table of the headers
 * that they set themselves (proxy_set_header and their own ones), and so
 * leave out a header of such a name that a script added, as they leave out
 * the same header from a client. The 2.x line gives an added header the
 * hash 1 and a lowcase_key that matches no name, so that those modules do
 * not match it and send it next to their own (section 2.2 of the proposal
 * and the release notes of 3.0.0).
 */
typedef enum {
  NGX_MRB_HEADER_LIST = 0,
  NGX_MRB_HEADER_CONTENT_TYPE,
  NGX_MRB_HEADER_CONTENT_LENGTH,
  NGX_MRB_HEADER_TRANSFER_ENCODING,
  NGX_MRB_HEADER_LOCATION,
  NGX_MRB_HEADER_DATE,
  NGX_MRB_HEADER_SERVER,
} ngx_mrb_header_field_t;

#define NGX_MRB_HEADER_NAME_IS(name, len, lit)                                                                         \
  ((len) == sizeof(lit) - 1 && ngx_strncasecmp((name), (u_char *)(lit), sizeof(lit) - 1) == 0)

/* Which field of r->headers_out holds the response header of this name. */
static ngx_mrb_header_field_t ngx_mrb_header_out_field(u_char *name, size_t len)
{
  switch (len) {
  case sizeof("Date") - 1:
    if (NGX_MRB_HEADER_NAME_IS(name, len, "Date")) {
      return NGX_MRB_HEADER_DATE;
    }
    break;
  case sizeof("Server") - 1:
    if (NGX_MRB_HEADER_NAME_IS(name, len, "Server")) {
      return NGX_MRB_HEADER_SERVER;
    }
    break;
  case sizeof("Location") - 1:
    if (NGX_MRB_HEADER_NAME_IS(name, len, "Location")) {
      return NGX_MRB_HEADER_LOCATION;
    }
    break;
  case sizeof("Content-Type") - 1:
    if (NGX_MRB_HEADER_NAME_IS(name, len, "Content-Type")) {
      return NGX_MRB_HEADER_CONTENT_TYPE;
    }
    break;
  case sizeof("Content-Length") - 1:
    if (NGX_MRB_HEADER_NAME_IS(name, len, "Content-Length")) {
      return NGX_MRB_HEADER_CONTENT_LENGTH;
    }
    break;
  case sizeof("Transfer-Encoding") - 1:
    if (NGX_MRB_HEADER_NAME_IS(name, len, "Transfer-Encoding")) {
      return NGX_MRB_HEADER_TRANSFER_ENCODING;
    }
    break;
  }
  return NGX_MRB_HEADER_LIST;
}

/* The field that points at the list entry of Location, Date or Server. */
static ngx_table_elt_t **ngx_mrb_header_out_elt(ngx_http_request_t *r, ngx_mrb_header_field_t field)
{
  switch (field) {
  case NGX_MRB_HEADER_LOCATION:
    return &r->headers_out.location;
  case NGX_MRB_HEADER_DATE:
    return &r->headers_out.date;
  case NGX_MRB_HEADER_SERVER:
    return &r->headers_out.server;
  case NGX_MRB_HEADER_CONTENT_LENGTH:
    return &r->headers_out.content_length;
  default:
    return NULL;
  }
}

/* The name of a header, a String or a Symbol, without a copy. */
static void ngx_mrb_header_name(mrb_state *mrb, mrb_value name, ngx_str_t *out)
{
  const char *p = NULL;
  mrb_int len = 0;

  if (mrb_symbol_p(name)) {
    p = mrb_sym_name_len(mrb, mrb_symbol(name), &len);
  } else if (mrb_string_p(name)) {
    p = RSTRING_PTR(name);
    len = RSTRING_LEN(name);
  } else {
    mrb_raisef(mrb, E_TYPE_ERROR, "%Y cannot be converted to String (a header name is a String or a Symbol)", name);
  }
  out->data = (u_char *)p;
  out->len = (size_t)len;
}

/*
 * Raise ArgumentError when a header name or value holds a CR, an LF or a NUL.
 * msg names the part.
 */
static void ngx_mrb_header_reject_control_chars(mrb_state *mrb, ngx_str_t *s, const char *msg)
{
  ngx_mrb_reject_control_chars(mrb, s->data, s->len, msg);
}

/*
 * A value of []= as a String copied into the pool. A value that is not a
 * String is converted with its to_s, and *ran tells the caller that Ruby code
 * ran; a to_s that fails raises its exception. A value with a CR, an LF or a
 * NUL is rejected before the copy. The copy ends with a NUL, as the value of a
 * header line does: nginx reads the values of some request headers up to it
 * (Range).
 */
static void ngx_mrb_header_value(mrb_state *mrb, ngx_pool_t *pool, mrb_value o, ngx_str_t *out, mrb_bool *ran)
{
  mrb_value s = o;

  if (!mrb_string_p(o)) {
    *ran = TRUE;
    if (!ngx_mrb_var_to_string(mrb, o, &s)) {
      mrb_exc_raise(mrb, s);
    }
  }
  ngx_mrb_reject_control_chars(mrb, (const u_char *)RSTRING_PTR(s), (size_t)RSTRING_LEN(s),
                               "a header value must not contain CR, LF or NUL");
  out->len = (size_t)RSTRING_LEN(s);
  out->data = ngx_pnalloc(pool, out->len + 1);
  if (out->data == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  *ngx_cpymem(out->data, RSTRING_PTR(s), out->len) = '\0';
}

/* The value of every header of the name: nil, a String, or an Array. */
static mrb_value ngx_mrb_header_list_get(mrb_state *mrb, ngx_list_t *headers, ngx_str_t *name)
{
  ngx_uint_t i, n;
  ngx_list_part_t *part;
  ngx_table_elt_t *header;
  mrb_value first, ary, v;

  first = mrb_nil_value();
  ary = mrb_nil_value();
  n = 0;
  part = &headers->part;
  header = part->elts;

  for (i = 0; /* void */; i++) {
    while (i >= part->nelts) {
      if (part->next == NULL) {
        return n > 1 ? ary : first;
      }
      part = part->next;
      header = part->elts;
      i = 0;
    }

    if (header[i].key.len != name->len || ngx_strncasecmp(header[i].key.data, name->data, name->len) != 0) {
      continue;
    }

    v = mrb_str_new(mrb, (const char *)header[i].value.data, header[i].value.len);
    if (n == 0) {
      first = v;
    } else {
      if (n == 1) {
        ary = mrb_ary_new(mrb);
        mrb_ary_push(mrb, ary, first);
      }
      mrb_ary_push(mrb, ary, v);
    }
    n++;
  }
}

/*
 * A Hash of all the headers of the list. The headers whose names differ in
 * case only have one entry, under the name of the first of them, and their
 * values are what [] returns: a String, or an Array of the values. names has
 * the name of each entry under its lowercase form, so that the time grows with
 * the number of headers, which the client chooses, and not with its square.
 */
mrb_value ngx_mrb_header_list_all(mrb_state *mrb, ngx_list_t *headers)
{
  ngx_uint_t i;
  ngx_list_part_t *part;
  ngx_table_elt_t *header;
  mrb_value all, names, name, low, value, values;
  int ai;

  all = mrb_hash_new(mrb);
  names = mrb_hash_new(mrb);
  part = &headers->part;
  header = part->elts;
  ai = mrb_gc_arena_save(mrb);

  for (i = 0; /* void */; i++) {
    while (i >= part->nelts) {
      if (part->next == NULL) {
        return all;
      }
      part = part->next;
      header = part->elts;
      i = 0;
    }

    low = mrb_str_new(mrb, NULL, header[i].key.len);
    ngx_strlow((u_char *)RSTRING_PTR(low), header[i].key.data, header[i].key.len);
    value = mrb_str_new(mrb, (const char *)header[i].value.data, header[i].value.len);
    name = mrb_hash_fetch(mrb, names, low, mrb_nil_value());

    if (mrb_nil_p(name)) {
      name = mrb_str_new(mrb, (const char *)header[i].key.data, header[i].key.len);
      mrb_hash_set(mrb, names, low, name);
      mrb_hash_set(mrb, all, name, value);
    } else {
      values = mrb_hash_fetch(mrb, all, name, mrb_nil_value());
      if (mrb_array_p(values)) {
        mrb_ary_push(mrb, values, value);
      } else {
        mrb_hash_set(mrb, all, name, mrb_assoc_new(mrb, values, value));
      }
    }
    mrb_gc_arena_restore(mrb, ai);
  }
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

/* The two request headers that say how long the body is, in any case and with
 * "_" for "-", as $http_content_length finds them, and as many servers behind
 * nginx read a name. nginx reads the body of the client by them once, and writes
 * its own lines for the body that it sends to an upstream. */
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

/* The same for the name of a header or of a variable: $content_length,
 * $http_content_length and $http_transfer_encoding. */
static ngx_flag_t ngx_mrb_is_body_length_name(const u_char *name, size_t len)
{
  if (len > sizeof("http_") - 1 && ngx_strncmp(name, "http_", sizeof("http_") - 1) == 0) {
    name += sizeof("http_") - 1;
    len -= sizeof("http_") - 1;
  }
  return ngx_mrb_is_body_length_header(name, len);
}

ngx_flag_t ngx_mrb_uses_length_variable(ngx_http_core_main_conf_t *cmcf)
{
  ngx_http_variable_t *v = cmcf->variables.elts;
  ngx_uint_t i;

  for (i = 0; i < cmcf->variables.nelts; i++) {
    if (ngx_mrb_is_body_length_name(v[i].name.data, v[i].name.len)) {
      return 1;
    }
  }
  return 0;
}

/* Lists the variables whose values nginx takes from the request headers, by
 * their index in r->variables and in ascending order. */
ngx_int_t ngx_mrb_header_variables_init(ngx_cycle_t *cycle)
{
  static ngx_str_t names[] = {ngx_string("content_length"), ngx_string("content_type"),
                              ngx_string("proxy_add_x_forwarded_for"), ngx_string("remote_user"), ngx_null_string};
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_mruby_module);
  ngx_http_core_main_conf_t *cmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_core_module);
  ngx_http_variable_t *v = cmcf->variables.elts, *declared;
  ngx_uint_t i, *index;
  ngx_str_t *name;

  if (ngx_array_init(&mmcf->header_variables, cycle->pool, 8, sizeof(ngx_uint_t)) != NGX_OK) {
    return NGX_ERROR;
  }

  for (i = 0; i < cmcf->variables.nelts; i++) {
    if ((v[i].name.len <= sizeof("http_") - 1 || ngx_strncmp(v[i].name.data, "http_", sizeof("http_") - 1) != 0) &&
        (v[i].name.len <= sizeof("cookie_") - 1 ||
         ngx_strncmp(v[i].name.data, "cookie_", sizeof("cookie_") - 1) != 0)) {
      for (name = names; name->len != 0; name++) {
        if (v[i].name.len == name->len && ngx_strncmp(v[i].name.data, name->data, name->len) == 0) {
          break;
        }
      }
      if (name->len == 0) {
        continue;
      }
    }

    /* "set" can declare a variable with such a name */
    declared = ngx_hash_find(&cmcf->variables_hash, ngx_hash_key(v[i].name.data, v[i].name.len), v[i].name.data,
                             v[i].name.len);
    if (declared != NULL && (declared->flags & NGX_HTTP_VAR_CHANGEABLE)) {
      continue;
    }

    index = ngx_array_push(&mmcf->header_variables);
    if (index == NULL) {
      return NGX_ERROR;
    }
    *index = i;

    if (ngx_mrb_is_body_length_name(v[i].name.data, v[i].name.len) &&
        mmcf->length_variables_n < sizeof(mmcf->length_variables) / sizeof(mmcf->length_variables[0])) {
      mmcf->length_variables[mmcf->length_variables_n++] = i;
    }
  }

  return NGX_OK;
}

/* The variables of a subrequest that has changed its request headers, or that
 * has no body and is made by a request with one. */
typedef struct {
  ngx_http_post_subrequest_t done;   /* takes the place of r->post_subrequest */
  ngx_http_post_subrequest_t *next;  /* the one that the subrequest had, or NULL */
  ngx_http_variable_value_t *before; /* the values that the parent knows, or NULL: they had no common variables */
  unsigned no_body : 1;              /* the length of the body is not that of the parent */
  unsigned length_used : 1;          /* a directive has used the length since ngx_mrb_give_variables() last ran */
  unsigned length_read : 1;          /* the script that runs has read the length */
  unsigned length_seen : 1;          /* one of the two has happened in this subrequest */
  unsigned mruby_set : 1;            /* the script that runs is that of mruby_set */
} ngx_mrb_own_variables_t;

/* Whether r has evaluated a variable of the length of the body. */
static ngx_flag_t ngx_mrb_length_variable_used(ngx_http_request_t *r)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_variable_value_t *v;
  ngx_uint_t i;

  for (i = 0; i < mmcf->length_variables_n; i++) {
    v = &r->variables[mmcf->length_variables[i]];
    if (v->valid || v->not_found) {
      return 1;
    }
  }
  return 0;
}

/* Whether the parent of r keeps its value of a variable, although the length was
 * not used for the new one of r: an empty value can come from another variable
 * that is empty because r has no length. */
static ngx_flag_t ngx_mrb_parent_keeps_value(ngx_http_request_t *r, ngx_mrb_own_variables_t *own, ngx_uint_t index)
{
  return own->length_seen && r->variables[index].len == 0 && r->parent->variables[index].valid &&
         r->parent->variables[index].len != 0;
}

/* Gives the request that made r the variables that r has changed since the last
 * call, but not those of the request headers.
 *
 * A subrequest without a body runs the directives of the server block again,
 * and "set $x $content_length;" would give its parent the length of a body that
 * it does not have. nginx does not tell which value came from which variable.
 * So when something has used the length since the last call, the variables that
 * have changed since then stay in the subrequest, and the parent keeps its own.
 * This runs after each of the two rewrite phases, so that a directive of the
 * server block does not decide for those of the location, nor these for the
 * upstream of the location. */
static void ngx_mrb_give_variables(ngx_http_request_t *r, ngx_mrb_own_variables_t *own)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_core_main_conf_t *cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
  ngx_http_variable_value_t *v, *before;
  ngx_uint_t i, n = 0, *index = mmcf->header_variables.elts;
  ngx_flag_t keep = own->no_body && (own->length_used || ngx_mrb_length_variable_used(r));

  for (i = 0; i < cmcf->variables.nelts; i++) {
    if (n < mmcf->header_variables.nelts && index[n] == i) {
      n++;
      continue;
    }
    v = &r->variables[i];
    before = &own->before[i];
    if (v->data != before->data || v->len != before->len || v->valid != before->valid ||
        v->not_found != before->not_found) {
      if (!keep && !ngx_mrb_parent_keeps_value(r, own, i)) {
        r->parent->variables[i] = *v;
      }
      *before = *v;
    }
  }

  if (keep) {
    own->length_seen = 1;
    own->length_used = 0;
    for (i = 0; i < mmcf->length_variables_n; i++) {
      r->variables[mmcf->length_variables[i]].valid = 0;
      r->variables[mmcf->length_variables[i]].not_found = 0;
    }
  }
}

/* Runs when the subrequest ends, before the handler that it was made with. */
static ngx_int_t ngx_mrb_own_variables_done(ngx_http_request_t *r, void *data, ngx_int_t rc)
{
  ngx_mrb_own_variables_t *own = data;

  if (own->before != NULL) {
    ngx_mrb_give_variables(r, own);
  }

  return own->next != NULL ? own->next->handler(r, own->next->data, rc) : rc;
}

/* The variables of its own that the subrequest r has, or NULL. */
static ngx_mrb_own_variables_t *ngx_mrb_get_own_variables(ngx_http_request_t *r)
{
  if (r->post_subrequest == NULL || r->post_subrequest->handler != ngx_mrb_own_variables_done) {
    return NULL;
  }
  return r->post_subrequest->data;
}

/* The variables of r when they are those of a subrequest without a body, in *sr:
 * r itself, or the one that made r, which shares its variables. NULL otherwise,
 * and for every main request. */
static ngx_mrb_own_variables_t *ngx_mrb_get_no_body_variables(ngx_http_request_t *r, ngx_http_request_t **sr)
{
  ngx_mrb_own_variables_t *own;

  for (/* void */; r != r->main; r = r->parent) {
    own = ngx_mrb_get_own_variables(r);
    if (own != NULL) {
      *sr = r;
      return own->no_body ? own : NULL;
    }
    if (r->variables != r->parent->variables) {
      break;
    }
  }
  return NULL;
}

ngx_int_t ngx_mrb_no_body_phase_handler(ngx_http_request_t *r)
{
  ngx_mrb_own_variables_t *own;

  if (r == r->main) {
    return NGX_DECLINED;
  }
  own = ngx_mrb_get_no_body_variables(r, &r);
  if (own != NULL) {
    ngx_mrb_give_variables(r, own);
  }
  return NGX_DECLINED;
}

/* What the directives have changed before the script is given or kept here, so
 * that the length that they have used does not decide for the script. The value
 * of mruby_set belongs to the directives of its phase. */
void ngx_mrb_no_body_script_start(ngx_http_request_t *r, ngx_flag_t mruby_set)
{
  ngx_mrb_own_variables_t *own = ngx_mrb_get_no_body_variables(r, &r);

  if (own == NULL) {
    return;
  }
  own->mruby_set = mruby_set ? 1 : 0;
  own->length_read = 0;
  if (!mruby_set && (own->length_used || ngx_mrb_length_variable_used(r))) {
    ngx_mrb_give_variables(r, own);
  }
}

/* A variable such as that of a map uses the length without its name. nginx keeps
 * the value of such a variable: it stays here, and the length that the script has
 * read does not decide for the directives that run after the script. */
void ngx_mrb_no_body_script_read(ngx_http_request_t *r, const u_char *name, size_t len)
{
  ngx_mrb_own_variables_t *own = ngx_mrb_get_no_body_variables(r, &r);
  ngx_flag_t used;

  if (own == NULL) {
    return;
  }
  used = ngx_mrb_length_variable_used(r);
  if (!used && !ngx_mrb_is_body_length_name(name, len)) {
    return;
  }
  own->length_read = 1;
  own->length_seen = 1;
  if (own->mruby_set) {
    own->length_used = 1;
  } else if (used) {
    ngx_mrb_give_variables(r, own);
  }
}

/* What a script assigns reaches the parent at once, also when a directive has
 * used the length: ngx_mrb_give_variables() would not know that the script did
 * not. A value that the script assigns after it has read the length stays. */
void ngx_mrb_no_body_script_assigned(ngx_http_request_t *r, ngx_uint_t index)
{
  ngx_mrb_own_variables_t *own = ngx_mrb_get_no_body_variables(r, &r);

  if (own != NULL && !own->length_read && !ngx_mrb_parent_keeps_value(r, own, index)) {
    r->parent->variables[index] = r->variables[index];
  }
  if (own != NULL) {
    own->before[index] = r->variables[index];
  }
}

static ngx_http_variable_value_t *ngx_mrb_copy_variables(ngx_http_request_t *r)
{
  ngx_http_core_main_conf_t *cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
  size_t size = cmcf->variables.nelts * sizeof(ngx_http_variable_value_t);
  ngx_http_variable_value_t *copy;

  copy = ngx_palloc(r->pool, size);
  if (copy != NULL) {
    ngx_memcpy(copy, r->variables, size);
  }
  return copy;
}

/* Called before a script changes the request headers. nginx keeps the value of
 * a variable that it has evaluated in r->variables: those that come from the
 * request headers are evaluated again at their next use.
 *
 * nginx gives a subrequest the array of the request that made it, and so to all
 * subrequests of one request. A subrequest that changes its headers gets
 * variables of its own, so that the other requests do not read its values; so
 * does a request that changes its headers while it has subrequests. */
static ngx_int_t ngx_mrb_request_headers_change(ngx_http_request_t *r)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_request_t *sr;
  ngx_http_variable_value_t *variables;
  ngx_mrb_own_variables_t *own;
  ngx_uint_t i, *index;

  if (r != r->main && (own = ngx_mrb_get_own_variables(r)) != NULL) {
    /* nginx evaluates the variables again below */
    if (own->no_body && ngx_mrb_length_variable_used(r)) {
      own->length_used = 1;
    }
  } else if (r != r->main) {
    own = ngx_pcalloc(r->pool, sizeof(ngx_mrb_own_variables_t));
    variables = ngx_mrb_copy_variables(r);
    if (own == NULL || variables == NULL) {
      return NGX_ERROR;
    }
    own->no_body = ngx_mrb_get_no_body_variables(r, &sr) != NULL;
    if (r->variables == r->parent->variables) {
      own->before = ngx_mrb_copy_variables(r);
      if (own->before == NULL) {
        return NGX_ERROR;
      }
    }
    own->done.handler = ngx_mrb_own_variables_done;
    own->done.data = own;
    own->next = r->post_subrequest;
    r->post_subrequest = &own->done;
    r->variables = variables;
  } else if (r == r->main && r->count > 1) {
    variables = ngx_mrb_copy_variables(r);
    if (variables == NULL) {
      return NGX_ERROR;
    }
    r->variables = variables;
  }

  index = mmcf->header_variables.elts;
  for (i = 0; i < mmcf->header_variables.nelts; i++) {
    r->variables[index[i]].valid = 0;
    r->variables[index[i]].not_found = 0;
  }

  return NGX_OK;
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
 * ngx_mrb_header_list_remove advances the part's base and decrements its length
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

  if (ngx_mrb_request_headers_change(r) != NGX_OK) {
    return NGX_ERROR;
  }

  /* nginx links the headers of one name for FastCGI, SCGI and uwsgi once, and
   * has to do it again for the changed list. */
  r->headers_in.multi_linked = 0;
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
static ngx_table_elt_t **ngx_mrb_header_in_field(ngx_http_request_t *r, ngx_str_t *name)
{
  ngx_http_core_main_conf_t *cmcf;
  ngx_http_header_t *header;
  ngx_uint_t hash;
  u_char lowcase[64];

  if (name->len > sizeof(lowcase)) {
    /* longer than every name in the table */
    return NULL;
  }
  hash = ngx_hash_strlow(lowcase, name->data, name->len);
  cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
  header = ngx_hash_find(&cmcf->headers_in_hash, hash, lowcase, name->len);
  if (header != NULL && header->offset != 0) {
    return (ngx_table_elt_t **)((char *)&r->headers_in + header->offset);
  }
  return NULL;
}

/* nginx decodes the user and the password of Authorization once, for auth_basic
 * and $remote_user: a changed header is decoded again. */
static void ngx_mrb_forget_user(ngx_http_request_t *r, ngx_table_elt_t **field)
{
  if (field == &r->headers_in.authorization) {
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
 * Removes element i of part from the list; prev is the part before part, or
 * NULL for the first part.
 *
 * It does not move the other elements, and does not make the place of the
 * removed one free again. nginx keeps pointers to elements: a field for a name
 * that it knows (r->headers_in.user_agent, r->headers_out.etag and the like),
 * and "next" for the headers of one name (Cookie, for example). A pointer to
 * another header must stay valid, and a pointer to this one must not find a
 * header that is added later. ngx_list_push writes into the last part while
 * the part has fewer than headers->nalloc elements, so when the last element
 * of the last part is removed, nalloc becomes the number of the others, and
 * the next push starts a new part. nalloc is never 0, because it is also the
 * size of that new part. A part other than the first is never left empty.
 */
static ngx_int_t ngx_mrb_header_list_remove(ngx_pool_t *pool, ngx_list_t *headers, ngx_list_part_t *part,
                                            ngx_list_part_t *prev, ngx_uint_t i)
{
  void *elts;
  ngx_list_part_t *new;
  ngx_table_elt_t *header = part->elts;

  if (i == 0 && part->nelts == 1 && part == &headers->part && part->next == NULL) {
    /* The only element of the list: the empty list gets a new array. */
    elts = ngx_palloc(pool, headers->size);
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
    new = ngx_palloc(pool, sizeof(ngx_list_part_t));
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

  return NGX_OK;
}

/*
 * Removes every header of the name from the list, in one scan. A removal
 * moves no element, so the scan goes on with the element after the removed
 * one, wherever ngx_mrb_header_list_remove() left it:
 * - element 0 of the first part: the first part is the embedded
 *   headers->part, whose base advanced, which got a new array when the list
 *   emptied, or which took the contents of the next part; the scan goes on
 *   at element 0 of headers->part;
 * - element 0 of a later part: the part's base advanced, and the scan goes
 *   on at its element 0; or the part emptied and was unlinked, and the scan
 *   goes on at element 0 of the part that followed it, after the same prev;
 * - the last element of a part: the part lost it, and the scan goes on with
 *   the next part;
 * - an element in the middle: the part now ends before it, and the new part
 *   after it starts with the next element, so the scan goes on there.
 */
static ngx_int_t ngx_mrb_header_list_delete(ngx_pool_t *pool, ngx_list_t *headers, ngx_str_t *name)
{
  ngx_uint_t i;
  ngx_list_part_t *part, *prev, *next;
  ngx_table_elt_t *header;

  prev = NULL;
  part = &headers->part;
  i = 0;

  for (;;) {
    while (i >= part->nelts) {
      if (part->next == NULL) {
        return NGX_OK;
      }
      prev = part;
      part = part->next;
      i = 0;
    }
    header = part->elts;

    /* Compare the length before the bytes: neither the name nor the stored
     * key is NUL-terminated, so ngx_strncasecmp alone could read past a
     * shorter key and could match a key that only shares its first bytes. */
    if (header[i].key.len != name->len || ngx_strncasecmp(header[i].key.data, name->data, name->len) != 0) {
      i++;
      continue;
    }

    next = part->next;
    if (ngx_mrb_header_list_remove(pool, headers, part, prev, i) != NGX_OK) {
      return NGX_ERROR;
    }

    if (i != 0) {
      /* the last or a middle element: the while above goes on with the next
       * part, which a split made the new part after the removed element */
      continue;
    }
    if (part == &headers->part) {
      continue;
    }
    if (part->nelts == 0) {
      /* the part was unlinked; prev stays the part before it */
      part = next;
      if (part == NULL) {
        return NGX_OK;
      }
    }
  }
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
 * the lines are not in its list. The list of r stays: only the parts are copied
 * (ngx_mrb_copy_list_parts), and only when there is such a line.
 *
 * nginx gives the subrequest the variables of r as well, with the values that r
 * has used. When r has a body, the subrequest gets variables of its own, so that
 * $content_length and $http_content_length are those of the subrequest there and
 * those of the client in r. r still gets the variables that the subrequest sets,
 * except for values that come from the length (ngx_mrb_give_variables).
 *
 * This allocates everything and changes nothing, so that a failure leaves no
 * subrequest. */
ngx_int_t ngx_mrb_no_body_prepare(ngx_http_request_t *r, ngx_http_post_subrequest_t *ps, ngx_mrb_no_body_t *no_body)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_list_t *headers = &no_body->headers_in.headers;
  ngx_mrb_own_variables_t *own;
  ngx_table_elt_t *header;
  ngx_uint_t i, *index;

  no_body->headers_in = r->headers_in;
  no_body->headers_in.content_length_n = -1;
  no_body->headers_in.content_length = NULL;
  no_body->headers_in.chunked = 0;
  no_body->headers_in.transfer_encoding = NULL;
  no_body->variables = r->variables;
  no_body->post_subrequest = ps;

  header = ngx_mrb_find_body_length_header(headers);
  if (header == NULL && r->headers_in.content_length_n < 0 && !r->headers_in.chunked) {
    return NGX_OK;
  }

  if (header != NULL && ngx_mrb_copy_list_parts(headers) != NGX_OK) {
    return NGX_ERROR;
  }
  while (header != NULL) {
    if (ngx_mrb_header_list_delete(r->pool, headers, &header->key) != NGX_OK) {
      return NGX_ERROR;
    }
    header = ngx_mrb_find_body_length_header(headers);
  }

  own = ngx_pcalloc(r->pool, sizeof(ngx_mrb_own_variables_t));
  if (own == NULL) {
    return NGX_ERROR;
  }
  own->no_body = 1;
  own->before = ngx_mrb_copy_variables(r);
  no_body->variables = ngx_mrb_copy_variables(r);
  if (own->before == NULL || no_body->variables == NULL) {
    return NGX_ERROR;
  }
  own->done.handler = ngx_mrb_own_variables_done;
  own->done.data = own;
  own->next = ps;
  no_body->post_subrequest = &own->done;

  index = mmcf->header_variables.elts;
  for (i = 0; i < mmcf->header_variables.nelts; i++) {
    no_body->variables[index[i]].valid = 0;
    no_body->variables[index[i]].not_found = 0;
  }

  return NGX_OK;
}

/* Gives a new subrequest what ngx_mrb_no_body_prepare made. */
void ngx_mrb_no_body_set(ngx_http_request_t *sr, ngx_mrb_no_body_t *no_body)
{
  sr->request_body = NULL;
  sr->headers_in = no_body->headers_in;
  if (sr->headers_in.headers.last == &no_body->headers_in.headers.part) {
    sr->headers_in.headers.last = &sr->headers_in.headers.part;
  }
  sr->variables = no_body->variables;
}

/*
 * The Host and the Content-Length that the client sent, for
 * Nginx::Signature::HTTPMessage (ngx_mrb_request_received and the methods next
 * to it), which verifies the request as nginx received it. nginx has them in
 * r->headers_in.host and .content_length until a script changes one of the two
 * headers; the first change makes this record, a cleanup of the request pool,
 * so that it lives as long as the request, also after an internal redirect.
 * Only a main request has one: a signature is not verified in a subrequest.
 */
typedef struct {
  ngx_table_elt_t *host;
  ngx_table_elt_t *content_length;
} ngx_http_mrb_received_fields_t;

/* The handler has nothing to free, and names the record in the pool. */
static void ngx_http_mrb_received_fields_cleanup(void *data)
{
}

static ngx_http_mrb_received_fields_t *ngx_http_mrb_received_fields(ngx_http_request_t *r)
{
  ngx_pool_cleanup_t *cln;

  for (cln = r->pool->cleanup; cln != NULL; cln = cln->next) {
    if (cln->handler == ngx_http_mrb_received_fields_cleanup) {
      return cln->data;
    }
  }
  return NULL;
}

/* Called before the headers of the name change that field is for. */
static ngx_int_t ngx_http_mrb_keep_received_fields(ngx_http_request_t *r, ngx_table_elt_t **field)
{
  ngx_pool_cleanup_t *cln;
  ngx_http_mrb_received_fields_t *received;

  if (r != r->main || (field != &r->headers_in.host && field != &r->headers_in.content_length) ||
      ngx_http_mrb_received_fields(r) != NULL) {
    return NGX_OK;
  }

  cln = ngx_pool_cleanup_add(r->pool, sizeof(ngx_http_mrb_received_fields_t));
  if (cln == NULL) {
    return NGX_ERROR;
  }
  received = cln->data;
  received->host = r->headers_in.host;
  received->content_length = r->headers_in.content_length;
  cln->handler = ngx_http_mrb_received_fields_cleanup;
  return NGX_OK;
}

/* Removes every header of the name, and clears the field that nginx keeps for
 * it: that of r->headers_in for a request header, and for a response header the
 * one of ngx_mrb_header_out_elt(), as ngx_http_clear_location() and the like
 * do. */
static ngx_int_t ngx_mrb_headers_remove(ngx_http_request_t *r, ngx_list_t *headers, ngx_str_t *name,
                                        ngx_mrb_header_field_t field)
{
  ngx_table_elt_t **elt;

  /* Give this request its own copies of the shared header-list parts before any
   * change, so a change here does not reach a request it shares the list with
   * (a subrequest, or, for a subrequest, its main request). ngx_mrb_headers_set
   * removes before it adds and ngx_mrb_headers_delete removes, so both paths
   * reach this before they change headers_in. */
  if (headers == &r->headers_in.headers) {
    elt = ngx_mrb_header_in_field(r, name);
    if (ngx_mrb_unshare_headers_in(r) != NGX_OK || ngx_http_mrb_keep_received_fields(r, elt) != NGX_OK ||
        ngx_mrb_header_list_delete(r->pool, headers, name) != NGX_OK) {
      return NGX_ERROR;
    }
    if (elt != NULL) {
      *elt = NULL;
    }
    ngx_mrb_forget_user(r, elt);
    return NGX_OK;
  }

  if (field == NGX_MRB_HEADER_CONTENT_TYPE) {
    ngx_str_null(&r->headers_out.content_type);
    r->headers_out.content_type_len = 0;
    r->headers_out.content_type_hash = 0;
    r->headers_out.content_type_lowcase = NULL;
    ngx_str_null(&r->headers_out.charset);
  } else if ((elt = ngx_mrb_header_out_elt(r, field)) != NULL && *elt != NULL) {
    (*elt)->hash = 0;
    *elt = NULL;
  }

  return ngx_mrb_header_list_delete(r->pool, headers, name);
}

/*
 * Sets the fields that nginx reads with the type of the response, as
 * ngx_http_upstream_copy_content_type() does for the Content-Type of an
 * upstream: content_type_len ends before a "; charset=" parameter, whose value
 * (without quotes) becomes the charset, so that nginx's filters (gzip_types,
 * charset_types, sub_filter_types and the others) test the type without the
 * parameter. Unlike nginx's function, it stops at the end of the value.
 */
static void ngx_mrb_header_read_content_type(ngx_http_request_t *r)
{
  u_char *p, *last, *end;
  ngx_str_t *value = &r->headers_out.content_type;

  r->headers_out.content_type_len = value->len;
  r->headers_out.content_type_hash = 0;
  r->headers_out.content_type_lowcase = NULL;
  ngx_str_null(&r->headers_out.charset);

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

/*
 * Sets nginx's type of the response. A handler that runs before the response
 * can leave it to an upstream or to an error page. nginx then replaces the
 * type, but not the charset, and would add it to the other type. So the charset
 * of such a handler waits until the output of a handler goes out
 * (ngx_http_mrb_output_content_type).
 */
static void ngx_mrb_header_set_content_type(mrb_state *mrb, ngx_http_request_t *r, ngx_str_t *value)
{
  r->headers_out.content_type = *value;
  ngx_mrb_header_read_content_type(r);

  if (NGX_MRB_EXEC_BIT(ngx_mrb_exec_current(mrb)->kind) & NGX_MRB_EXEC_HTTP_CHANGE_REQUEST) {
    ngx_str_null(&r->headers_out.charset);
  }
}

void ngx_http_mrb_output_content_type(ngx_http_request_t *r)
{
  if (r->headers_out.charset.len == 0 && r->headers_out.content_type_len < r->headers_out.content_type.len) {
    ngx_mrb_header_read_content_type(r);
  }
}

/* content_type= sets r->headers_out.content_type, which nginx sends as the
 * Content-Type of the response, as Headers_out["Content-Type"]= does. It
 * rejects a value that contains CR, LF or NUL. */
static mrb_value ngx_mrb_set_content_type(mrb_state *mrb, mrb_value self)
{
  mrb_value arg;
  ngx_str_t ct, value;
  ngx_http_request_t *r = ngx_http_mrb_response_head(mrb, "Nginx::Request#");
  mrb_get_args(mrb, "o", &arg);
  if (mrb_nil_p(arg)) {
    return self;
  }
  arg = mrb_ensure_string_type(mrb, arg);
  ct.len = RSTRING_LEN(arg);
  ct.data = (u_char *)RSTRING_PTR(arg);
  ngx_mrb_header_reject_control_chars(mrb, &ct, "a header value must not contain CR, LF or NUL");
  value.len = ct.len;
  value.data = (u_char *)ngx_palloc(r->pool, ct.len);
  if (value.data == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  ngx_memcpy(value.data, ct.data, ct.len);
  ngx_mrb_header_set_content_type(mrb, r, &value);
  return self;
}

/* The request whose headers the method reads or changes. */
static ngx_http_request_t *ngx_mrb_headers_request(mrb_state *mrb, ngx_uint_t out, ngx_uint_t change)
{
  if (!change) {
    return ngx_http_mrb_request(mrb, NGX_MRB_EXEC_HTTP_REQUEST, out ? "Nginx::Headers_out#" : "Nginx::Headers_in#");
  }
  if (out) {
    return ngx_http_mrb_response_head(mrb, "Nginx::Headers_out#");
  }
  return ngx_http_mrb_request(mrb, NGX_MRB_EXEC_HTTP_CHANGE_REQUEST, "Nginx::Headers_in#");
}

static mrb_value ngx_mrb_get_request_headers_in_hash(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_header_list_all(mrb, &ngx_mrb_headers_request(mrb, 0, 0)->headers_in.headers);
}

static mrb_value ngx_mrb_get_request_headers_out_hash(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_header_list_all(mrb, &ngx_mrb_headers_request(mrb, 1, 0)->headers_out.headers);
}

static mrb_value ngx_mrb_headers_get(mrb_state *mrb, ngx_uint_t out)
{
  ngx_http_request_t *r;
  ngx_table_elt_t **elt;
  ngx_mrb_header_field_t field;
  mrb_value name;
  ngx_str_t n;

  r = ngx_mrb_headers_request(mrb, out, 0);
  mrb_get_args(mrb, "o", &name);
  ngx_mrb_header_name(mrb, name, &n);

  if (!out) {
    ngx_mrb_script_read(r, n.data, n.len);
    return ngx_mrb_header_list_get(mrb, &r->headers_in.headers, &n);
  }

  field = ngx_mrb_header_out_field(n.data, n.len);
  if (field == NGX_MRB_HEADER_CONTENT_TYPE && r->headers_out.content_type.len) {
    return mrb_str_new(mrb, (const char *)r->headers_out.content_type.data, r->headers_out.content_type.len);
  }
  if ((elt = ngx_mrb_header_out_elt(r, field)) != NULL && *elt != NULL) {
    return mrb_str_new(mrb, (const char *)(*elt)->value.data, (*elt)->value.len);
  }
  if (field == NGX_MRB_HEADER_CONTENT_LENGTH) {
    /* no entry set by a script: the length nginx knows for the response, as
     * ngx_lua returns it, or nil when the length is not known yet */
    u_char *p;
    if (r->headers_out.content_length_n < 0) {
      return mrb_nil_value();
    }
    p = ngx_pnalloc(r->pool, NGX_OFF_T_LEN);
    if (p == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
    }
    return mrb_str_new(mrb, (const char *)p, ngx_sprintf(p, "%O", r->headers_out.content_length_n) - p);
  }
  return ngx_mrb_header_list_get(mrb, &r->headers_out.headers, &n);
}

static mrb_value ngx_mrb_headers_set(mrb_state *mrb, mrb_value self, ngx_uint_t out)
{
  ngx_http_request_t *r;
  ngx_list_t *headers;
  ngx_table_elt_t *h, **elt, **in_field;
  ngx_mrb_header_field_t field;
  ngx_mrb_credentials_t client;
  ngx_array_t *values;
  ngx_str_t n, key, *v;
  ngx_uint_t i, hash;
  u_char *lowcase;
  mrb_value name, val;
  mrb_int k;
  mrb_bool ran;

  r = ngx_mrb_headers_request(mrb, out, 1);
  mrb_get_args(mrb, "oo", &name, &val);
  ngx_mrb_header_name(mrb, name, &n);
  ngx_mrb_header_reject_control_chars(mrb, &n, "a header name must not contain CR, LF or NUL");

  /* Copy the name before a to_s of a value runs, which could change the
   * String of the name. */
  key.len = n.len;
  key.data = ngx_pnalloc(r->pool, 2 * (n.len + 1));
  if (key.data == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  lowcase = ngx_cpymem(key.data, n.data, n.len);
  *lowcase++ = '\0';
  hash = ngx_hash_strlow(lowcase, key.data, key.len);
  lowcase[key.len] = '\0';

  /* Convert every value before the headers change, so that a to_s that
   * raises leaves them as they were. */
  ran = FALSE;
  values = ngx_array_create(r->pool, mrb_array_p(val) && RARRAY_LEN(val) > 0 ? (ngx_uint_t)RARRAY_LEN(val) : 1,
                            sizeof(ngx_str_t));
  if (values == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  if (mrb_array_p(val)) {
    /* RARRAY_LEN is read on each turn: a to_s can change the Array. */
    for (k = 0; k < RARRAY_LEN(val); k++) {
      v = ngx_array_push(values);
      if (v == NULL) {
        mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
      }
      ngx_mrb_header_value(mrb, r->pool, mrb_ary_ref(mrb, val, k), v, &ran);
    }
  } else if (!mrb_nil_p(val)) {
    v = ngx_array_push(values);
    if (v == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
    }
    ngx_mrb_header_value(mrb, r->pool, val, v, &ran);
  }
  if (ran) {
    /* A to_s ran Ruby code: check again that the headers can change. */
    r = ngx_mrb_headers_request(mrb, out, 1);
  }

  if (out) {
    headers = &r->headers_out.headers;
    field = ngx_mrb_header_out_field(key.data, key.len);
    /* nginx sends the response headers whose hash is not 0, and marks the
     * ones that it adds itself with 1 */
    hash = 1;
  } else {
    headers = &r->headers_in.headers;
    field = NGX_MRB_HEADER_LIST;
    if (values->nelts > 0 && ngx_mrb_is_body_length_header(key.data, key.len)) {
      /* The header stays as the client sent it: nginx writes the lines for the
       * body that it sends to an upstream. */
      return self;
    }
  }

  if (out && field == NGX_MRB_HEADER_CONTENT_LENGTH) {
    /* Content-Length is nginx's field: []= records the length the script
     * asks for and sets one entry that r->headers_out.content_length points
     * at (below); ngx_http_mruby_header_filter reconciles it with the body
     * that nginx frames before the headers go out, so a value that differs
     * from the body is not sent. The value is one non-negative decimal. */
    ngx_http_mruby_ctx_t *clctx = ngx_mrb_http_get_module_ctx(NULL, r);
    if (clctx == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate context");
    }
    if (values->nelts == 0) {
      /* []= nil removes the length, like #delete: the response is sent chunked */
      clctx->content_length_action = 2;
      clctx->script_content_length = -1;
    } else {
      off_t cl;
      if (values->nelts != 1) {
        mrb_raise(mrb, E_ARGUMENT_ERROR, "Content-Length takes one non-negative integer");
      }
      v = values->elts;
      cl = ngx_atoof(v[0].data, v[0].len);
      if (cl == NGX_ERROR) {
        mrb_raise(mrb, E_ARGUMENT_ERROR, "Content-Length must be a non-negative integer");
      }
      clctx->content_length_action = 1;
      clctx->script_content_length = cl;
    }
  }

  ngx_mrb_credentials_save(r, &client);
  if (ngx_mrb_headers_remove(r, headers, &key, field) != NGX_OK) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }

  if (field == NGX_MRB_HEADER_TRANSFER_ENCODING) {
    return self;
  }

  /* The field of a request header is empty now. */
  in_field = out ? NULL : ngx_mrb_header_in_field(r, &key);
  if (in_field == &r->headers_in.authorization && values->nelts > 0) {
    ngx_mrb_credentials_restore(r, &client);
    in_field = NULL;
  }

  v = values->elts;
  for (i = 0; i < values->nelts; i++) {
    if (field == NGX_MRB_HEADER_CONTENT_TYPE) {
      /* nginx's field, without a list entry; the last value wins */
      ngx_mrb_header_set_content_type(mrb, r, &v[i]);
      continue;
    }

    h = ngx_mrb_push_request_header(r, headers);
    if (h == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
    }
    h->hash = hash;
    h->key = key;
    h->lowcase_key = lowcase;
    h->value = v[i];
    h->next = NULL;

    if (in_field != NULL) {
      /* the field points at the first header of the name, and each one at the
       * next, as nginx links the lines that it reads */
      *in_field = h;
      in_field = &h->next;
    }
    if ((elt = ngx_mrb_header_out_elt(r, field)) != NULL) {
      /* the field points at the last entry; a delete of the name clears it */
      *elt = h;
    }
  }

  return self;
}

static mrb_value ngx_mrb_headers_delete(mrb_state *mrb, mrb_value self, ngx_uint_t out)
{
  ngx_http_request_t *r;
  ngx_mrb_header_field_t field;
  mrb_value name;
  ngx_str_t n;

  r = ngx_mrb_headers_request(mrb, out, 1);
  mrb_get_args(mrb, "o", &name);
  ngx_mrb_header_name(mrb, name, &n);

  field = out ? ngx_mrb_header_out_field(n.data, n.len) : NGX_MRB_HEADER_LIST;
  if (ngx_mrb_headers_remove(r, out ? &r->headers_out.headers : &r->headers_in.headers, &n, field) != NGX_OK) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  if (out && field == NGX_MRB_HEADER_CONTENT_LENGTH) {
    /* send the response chunked, as ngx_http_clear_content_length() would:
     * ngx_http_mruby_header_filter clears content_length_n after the content
     * phase has set it, so a phase handler's delete takes effect too */
    ngx_http_mruby_ctx_t *clctx = ngx_mrb_http_get_module_ctx(NULL, r);
    if (clctx != NULL) {
      clctx->content_length_action = 2;
      clctx->script_content_length = -1;
    }
  }
  return self;
}

static mrb_value ngx_mrb_get_request_headers_in(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_headers_get(mrb, 0);
}

static mrb_value ngx_mrb_get_request_headers_out(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_headers_get(mrb, 1);
}

static mrb_value ngx_mrb_set_request_headers_in(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_headers_set(mrb, self, 0);
}

static mrb_value ngx_mrb_set_request_headers_out(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_headers_set(mrb, self, 1);
}

static mrb_value ngx_mrb_del_request_headers_in(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_headers_delete(mrb, self, 0);
}

static mrb_value ngx_mrb_del_request_headers_out(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_headers_delete(mrb, self, 1);
}

// Nginx::Request#var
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
  return ngx_mrb_var_get_fixed(mrb, NGX_MRB_VAR_HOST);
}

static mrb_value ngx_mrb_get_request_var_authority(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_var_get_fixed(mrb, NGX_MRB_VAR_HTTP_HOST);
}

static mrb_value ngx_mrb_get_request_var_filename(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_var_get_fixed(mrb, NGX_MRB_VAR_REQUEST_FILENAME);
}

static mrb_value ngx_mrb_get_request_var_user(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_var_get_fixed(mrb, NGX_MRB_VAR_REMOTE_USER);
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
  ngx_http_request_t *r = NGX_MRB_REQUEST_ANY(mrb);
  return (r != r->main) ? mrb_true_value() : mrb_false_value();
}

/*
 * Nginx::Request#store (section 2.1 of docs/proposals/core-alpha1.md): the
 * Hash of a request, the same object in every handler and filter of the
 * request, created at the first call.
 *
 * The store belongs to the request, not to the module context, so that it
 * survives an internal redirect, which clears the module contexts (decision
 * 2 of the proposal). A cleanup of the request pool holds the record below:
 * the request, the Hash and its slot in the GC root holder
 * (ngx_http_mruby_gc_roots.h). nginx runs the cleanup when it destroys the
 * pool, after the log handlers, and the cleanup frees the slot. A
 * subrequest shares the pool of its main request, so the record names the
 * request it belongs to, and a subrequest gets a store of its own, which
 * lives until the main request ends. The module context caches the record;
 * after a redirect cleared the module context, the first call walks the
 * cleanups of the pool once to find it again. A request that never calls the
 * method allocates nothing.
 */
typedef struct ngx_http_mrb_store_s {
  ngx_http_request_t *r;
  mrb_state *mrb;
  mrb_value hash;
  mrb_int slot;
} ngx_http_mrb_store_t;

static void ngx_http_mrb_store_cleanup(void *data)
{
  ngx_http_mrb_store_t *store = data;

  ngx_mrb_gc_roots_remove(store->mrb, store->slot);
  store->slot = NGX_MRB_GC_ROOTS_NONE;
}

static ngx_http_mrb_store_t *ngx_http_mrb_store_find(mrb_state *mrb, ngx_http_request_t *r)
{
  ngx_pool_cleanup_t *cln;
  ngx_http_mrb_store_t *store;

  for (cln = r->pool->cleanup; cln != NULL; cln = cln->next) {
    if (cln->handler != ngx_http_mrb_store_cleanup) {
      continue;
    }
    store = cln->data;
    if (store->r == r && store->mrb == mrb) {
      return store;
    }
  }
  return NULL;
}

static mrb_value ngx_mrb_get_request_store(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r = NGX_MRB_REQUEST_ANY(mrb);
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  ngx_http_mrb_store_t *store;
  ngx_pool_cleanup_t *cln;
  mrb_value hash;

  if (ctx != NULL && ctx->store != NULL) {
    return ctx->store->hash;
  }

  store = ngx_http_mrb_store_find(mrb, r);
  if (store == NULL) {
    hash = mrb_hash_new(mrb);
    cln = ngx_pool_cleanup_add(r->pool, sizeof(ngx_http_mrb_store_t));
    if (cln == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
    }
    store = cln->data;
    store->r = r;
    store->mrb = mrb;
    store->hash = hash;
    /* The handler is set once the Hash has its slot: until then the cleanup
       has no handler, so nginx skips it, and the walk above does not find
       it. ngx_mrb_gc_roots_add() raises NoMemoryError when the holder cannot
       grow. */
    store->slot = ngx_mrb_gc_roots_add(mrb, hash);
    if (store->slot == NGX_MRB_GC_ROOTS_NONE) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to keep the store of the request");
    }
    cln->handler = ngx_http_mrb_store_cleanup;
  }

  if (ctx != NULL) {
    ctx->store = store;
  }
  return store->hash;
}

/*
 * What Nginx::Signature::HTTPMessage reads of a request (sections 3.4 and 4.5 of
 * docs/proposals/archive/signature-verification.md): the values that a signature
 * of RFC 9421 covers, as nginx received them.
 *
 * r->uri, r->args, r->unparsed_uri and r->request_line do not do for it: nginx
 * decodes and merges the first, and a directive or a method of Nginx::Request
 * changes each of them. What nginx's parsers leave in r->uri_start, r->uri_end,
 * r->schema_start, r->host_start and r->host_end stays, for every version of
 * HTTP. The methods are no part of the documented API.
 */
static ngx_http_request_t *ngx_mrb_received_request(mrb_state *mrb)
{
  ngx_http_request_t *r = NGX_MRB_REQUEST_ANY(mrb);

  /* A subrequest has a URI of its own, which nobody signed. */
  if (r != r->main) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx::Signature: the signature of a request is not verified in a subrequest");
  }
  return r;
}

#define NGX_MRB_NO_TARGET "Nginx::Signature: nginx does not have the target of this request"

/* CONNECT of HTTP/1.1 names a host and a port and no URI. The method itself can
 * have been changed. */
static ngx_flag_t ngx_mrb_received_connect(ngx_http_request_t *r)
{
  return r->http_version < NGX_HTTP_VERSION_20 && r->host_start != NULL && r->schema_start == NULL;
}

/* The target without a scheme and an authority before it: "/a?b", "?b" or "". */
static void ngx_mrb_received_target(mrb_state *mrb, ngx_http_request_t *r, ngx_str_t *target)
{
  /* When nginx ends a request early (r->terminated), it stores something else in
   * these two fields (ngx_http_ephemeral), and then a log handler runs. A log
   * handler also runs for a request line that nginx could not read to its end. */
  if (r->terminated || r->uri_start == NULL || r->uri_end == NULL || r->uri_end < r->uri_start) {
    mrb_raise(mrb, E_RUNTIME_ERROR, NGX_MRB_NO_TARGET);
  }
  target->data = r->uri_start;
  target->len = r->uri_end - r->uri_start;
  if (r->http_version < NGX_HTTP_VERSION_20 && r->schema_start != NULL && r->uri_start < r->host_end) {
    /* "http://host" without a path: nginx takes a "/" of "http://" for it. */
    target->len = 0;
  }
}

static ngx_int_t ngx_mrb_received_https(ngx_http_request_t *r, mrb_value scheme)
{
  if (!mrb_nil_p(scheme)) {
    return RSTRING_LEN(scheme) == 5;
  }
#if (NGX_HTTP_SSL)
  return r->connection->ssl != NULL;
#else
  return 0;
#endif
}

/* The authority in lower case and without the default port of the scheme, or
 * nil. */
static mrb_value ngx_mrb_received_authority(mrb_state *mrb, ngx_http_request_t *r, ngx_int_t https)
{
  ngx_str_t authority;
  ngx_http_mrb_received_fields_t *received = ngx_http_mrb_received_fields(r);
  ngx_table_elt_t *host = received != NULL ? received->host : r->headers_in.host;
  const char *port = https ? ":443" : ":80";
  size_t port_len = ngx_strlen(port);
  mrb_value value;

  if (r->host_start != NULL && r->host_end != NULL) {
    authority.data = r->host_start;
    authority.len = r->host_end - r->host_start;
  } else if (host != NULL) {
    authority = host->value;
  } else {
    return mrb_nil_value();
  }
  if (authority.len > port_len && ngx_memcmp(authority.data + authority.len - port_len, port, port_len) == 0) {
    authority.len -= port_len;
  } else if (authority.len > 0 && authority.data[authority.len - 1] == ':') {
    authority.len--;
  }
  value = mrb_str_new(mrb, (const char *)authority.data, authority.len);
  ngx_strlow((u_char *)RSTRING_PTR(value), authority.data, authority.len);
  return value;
}

/*
 * __received(name, scheme): the value of a derived component of RFC 9421
 * (section 2.2), nil when the request does not have it, and false for a name
 * that is not supported. scheme is that of the client when TLS ends in front of
 * this nginx, or nil for the one of the connection.
 */
static mrb_value ngx_mrb_request_received(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r;
  ngx_str_t name, target, path, query;
  mrb_value name_arg, scheme, value;
  ngx_int_t https;
  u_char *p;

#define NGX_MRB_RECEIVED_IS(text) (name.len == sizeof(text) - 1 && ngx_memcmp(name.data, text, sizeof(text) - 1) == 0)

  mrb_get_args(mrb, "SS!", &name_arg, &scheme);
  r = ngx_mrb_received_request(mrb);
  name.data = (u_char *)RSTRING_PTR(name_arg);
  name.len = RSTRING_LEN(name_arg);
  https = ngx_mrb_received_https(r, scheme);

  if (NGX_MRB_RECEIVED_IS("@method")) {
    return mrb_str_new(mrb, (const char *)r->method_name.data, r->method_name.len);
  }
  if (NGX_MRB_RECEIVED_IS("@scheme")) {
    return https ? mrb_str_new_lit(mrb, "https") : mrb_str_new_lit(mrb, "http");
  }
  if (NGX_MRB_RECEIVED_IS("@authority")) {
    return ngx_mrb_received_authority(mrb, r, https);
  }
  if (NGX_MRB_RECEIVED_IS("@status")) {
    /* of a response */
    return mrb_nil_value();
  }
  if (!NGX_MRB_RECEIVED_IS("@request-target") && !NGX_MRB_RECEIVED_IS("@target-uri") && !NGX_MRB_RECEIVED_IS("@path") &&
      !NGX_MRB_RECEIVED_IS("@query")) {
    return mrb_false_value();
  }

  if (ngx_mrb_received_connect(r)) {
    if (r->host_end == NULL || r->host_end < r->host_start) {
      mrb_raise(mrb, E_RUNTIME_ERROR, NGX_MRB_NO_TARGET);
    }
    return NGX_MRB_RECEIVED_IS("@request-target")
               ? mrb_str_new(mrb, (const char *)r->host_start, r->host_end - r->host_start)
               : mrb_nil_value();
  }
  ngx_mrb_received_target(mrb, r, &target);
  if (NGX_MRB_RECEIVED_IS("@request-target")) {
    if (r->http_version < NGX_HTTP_VERSION_20 && r->schema_start != NULL) {
      p = target.len > 0 ? target.data + target.len : r->host_end;
      return mrb_str_new(mrb, (const char *)r->schema_start, p - r->schema_start);
    }
    return mrb_str_new(mrb, (const char *)target.data, target.len);
  }

  path = target;
  p = target.len > 0 ? ngx_strlchr(target.data, target.data + target.len, '?') : NULL;
  if (p != NULL) {
    path.len = p - target.data;
    query.data = p;
    query.len = target.len - path.len;
  } else {
    ngx_str_null(&query);
  }
  if (path.len == 0) {
    ngx_str_set(&path, "/");
  }
  if (NGX_MRB_RECEIVED_IS("@path")) {
    return mrb_str_new(mrb, (const char *)path.data, path.len);
  }
  if (NGX_MRB_RECEIVED_IS("@query")) {
    return query.len > 0 ? mrb_str_new(mrb, (const char *)query.data, query.len) : mrb_str_new_lit(mrb, "?");
  }

  value = ngx_mrb_received_authority(mrb, r, https);
  if (mrb_nil_p(value)) {
    return value;
  }
  scheme = https ? mrb_str_new_lit(mrb, "https://") : mrb_str_new_lit(mrb, "http://");
  mrb_str_cat_str(mrb, scheme, value);
  mrb_str_cat(mrb, scheme, (const char *)path.data, path.len);
  return query.len > 0 ? mrb_str_cat(mrb, scheme, (const char *)query.data, query.len) : scheme;

#undef NGX_MRB_RECEIVED_IS
}

/* __received_field(name): the value of a header field of the request as RFC 9421
 * (section 2.1) writes it, without white space at both ends, and the lines of a
 * field that comes several times joined. nil when there is no such field. */
static mrb_value ngx_mrb_request_received_field(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r;
  ngx_list_part_t *part;
  ngx_table_elt_t *header;
  ngx_str_t line;
  ngx_uint_t i;
  mrb_value name, value = mrb_nil_value();

  mrb_get_args(mrb, "S", &name);
  r = ngx_mrb_received_request(mrb);
  for (part = &r->headers_in.headers.part; part != NULL; part = part->next) {
    header = part->elts;
    for (i = 0; i < part->nelts; i++) {
      if (header[i].key.len != (size_t)RSTRING_LEN(name) ||
          ngx_strncasecmp(header[i].key.data, (u_char *)RSTRING_PTR(name), header[i].key.len) != 0) {
        continue;
      }
      line = header[i].value;
      while (line.len > 0 && (line.data[0] == ' ' || line.data[0] == '\t')) {
        line.data++;
        line.len--;
      }
      while (line.len > 0 && (line.data[line.len - 1] == ' ' || line.data[line.len - 1] == '\t')) {
        line.len--;
      }
      if (mrb_nil_p(value)) {
        value = mrb_str_new(mrb, (const char *)line.data, line.len);
      } else {
        mrb_str_cat_lit(mrb, value, ", ");
        mrb_str_cat(mrb, value, (const char *)line.data, line.len);
      }
    }
  }
  return value;
}

/* The size of the body that nginx has received, as it counts it in
 * content_length_n, or -1 when it does not know it, as for a body that came over
 * HTTP/2 without Content-Length and was passed on. Over HTTP/1.x, nginx counts
 * down to 0 when it throws a body away: Content-Length tells that from a body
 * that was empty. */
static off_t ngx_mrb_received_body_size(ngx_http_request_t *r)
{
  ngx_http_mrb_received_fields_t *received = ngx_http_mrb_received_fields(r);
  ngx_table_elt_t *length = received != NULL ? received->content_length : r->headers_in.content_length;

  if (r->headers_in.chunked || r->headers_in.content_length_n > 0) {
    return r->headers_in.content_length_n;
  }
  if (length != NULL && ngx_atoof(length->value.data, length->value.len) != 0) {
    return -1;
  }
  return 0;
}

/* __received_body(read): the body of the request, with any method, or nil when
 * nginx wrote it to a temporary file: a file is not read while requests are
 * served. Without read, true in place of the body. */
static mrb_value ngx_mrb_request_received_body(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r;
  ngx_http_request_body_t *rb;
  ngx_chain_t *cl;
  mrb_bool read;
  mrb_value body;
  size_t len = 0;

  mrb_get_args(mrb, "b", &read);
  r = ngx_mrb_received_request(mrb);
  rb = r->request_body;
  if (rb == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR,
              "Nginx::Signature: the request body has not been read (mruby_enable_read_request_body on reads it)");
  }
  if (r->request_body_no_buffering) {
    /* rb->bufs has what nginx has not sent yet: nothing at the end */
    mrb_raise(mrb, E_RUNTIME_ERROR,
              "Nginx::Signature: nginx did not keep the request body (proxy_request_buffering off)");
  }
  if (!rb->last_saved && (rb->rest > 0 || r->headers_in.chunked)) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx::Signature: the request body is not complete");
  }
  for (cl = rb->bufs; cl != NULL; cl = cl->next) {
    if (cl->buf->in_file) {
      return mrb_nil_value();
    }
    len += cl->buf->last - cl->buf->pos;
  }
  if ((off_t)len != ngx_mrb_received_body_size(r)) {
    /* After an internal redirect, the next handler that reads the body clears
     * request_body_no_buffering and finds no body. */
    mrb_raise(mrb, E_RUNTIME_ERROR,
              "Nginx::Signature: nginx did not keep the request body (it passed the body on or threw it away)");
  }
  if (!read) {
    return mrb_true_value();
  }
  body = mrb_str_new_capa(mrb, len);
  for (cl = rb->bufs; cl != NULL; cl = cl->next) {
    mrb_str_cat(mrb, body, (const char *)cl->buf->pos, cl->buf->last - cl->buf->pos);
  }
  return body;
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
  mrb_define_method(mrb, class_request, "store", ngx_mrb_get_request_store, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "__received", ngx_mrb_request_received, MRB_ARGS_REQ(2));
  mrb_define_method(mrb, class_request, "__received_field", ngx_mrb_request_received_field, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, class_request, "__received_body", ngx_mrb_request_received_body, MRB_ARGS_REQ(1));

  mrb_define_method(mrb, class_request, "hostname", ngx_mrb_get_request_var_hostname, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "authority", ngx_mrb_get_request_var_authority, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "filename", ngx_mrb_get_request_var_filename, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_request, "user", ngx_mrb_get_request_var_user, MRB_ARGS_NONE());

  class_headers_in = mrb_define_class_under(mrb, class, "Headers_in", mrb->object_class);
  mrb_define_method(mrb, class_headers_in, "[]", ngx_mrb_get_request_headers_in, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_headers_in, "[]=", ngx_mrb_set_request_headers_in, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_headers_in, "delete", ngx_mrb_del_request_headers_in, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_headers_in, "all", ngx_mrb_get_request_headers_in_hash, MRB_ARGS_ANY());

  class_headers_out = mrb_define_class_under(mrb, class, "Headers_out", mrb->object_class);
  mrb_define_method(mrb, class_headers_out, "[]", ngx_mrb_get_request_headers_out, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_headers_out, "[]=", ngx_mrb_set_request_headers_out, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_headers_out, "delete", ngx_mrb_del_request_headers_out, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_headers_out, "all", ngx_mrb_get_request_headers_out_hash, MRB_ARGS_ANY());
}
