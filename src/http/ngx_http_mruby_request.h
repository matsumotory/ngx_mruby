/*
// ngx_http_mruby_request.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_HTTP_MRUBY_REQUEST_H
#define NGX_HTTP_MRUBY_REQUEST_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include <mruby.h>

mrb_value ngx_mrb_get_request_var(mrb_state *mrb, mrb_value self);

/* The Hash of Nginx::Headers_in#all, Nginx::Headers_out#all and
 * Nginx::Async::HTTP::Response#headers. */
mrb_value ngx_mrb_header_list_all(mrb_state *mrb, ngx_list_t *headers);

/* Whether the request header of this name says how long the body is:
 * Content-Length and Transfer-Encoding. */
ngx_flag_t ngx_mrb_is_body_length_header(const u_char *name, size_t len);

/* They run once for each configuration, when nginx has read it. */
ngx_int_t ngx_mrb_header_variables_init(ngx_cycle_t *cycle);
ngx_int_t ngx_mrb_length_variables_init(ngx_cycle_t *cycle);

/* ngx_http_get_variable() for a script: the length of the body that a script of
 * a subrequest reads is the one of the client. */
ngx_http_variable_value_t *ngx_mrb_script_variable(ngx_http_request_t *r, ngx_str_t *name, ngx_uint_t key);

/* Sets the charset of the type that a handler of the request gave the response,
 * for an output of ngx_mruby (ngx_mrb_header_set_content_type). */
void ngx_http_mrb_output_content_type(ngx_http_request_t *r);

/* Range and If-Range out of the list of the request headers (with slice, Range
 * alone), and back. The first returns NGX_ERROR, and leaves the list, when there
 * is no memory. The last keeps what a module has changed in the list, and does
 * nothing for a request whose list has them: ngx_mrb_range_request is the one
 * whose list has not. */
extern ngx_http_request_t *ngx_mrb_range_request;
ngx_int_t ngx_mrb_range_hide(ngx_http_request_t *r, ngx_flag_t slice);
void ngx_mrb_range_restore(ngx_http_request_t *r);
static ngx_inline void ngx_mrb_range_show(ngx_http_request_t *r)
{
  if (ngx_mrb_range_request == r) {
    ngx_mrb_range_restore(r);
  }
}

/* What a subrequest that sends no body has in the place of what nginx copies
 * from the request that makes it: ngx_mrb_no_body_prepare makes it before
 * ngx_http_subrequest(), which takes post_subrequest, and ngx_mrb_no_body_set
 * gives it to the subrequest. */
typedef struct {
  ngx_http_headers_in_t headers_in;
  ngx_http_post_subrequest_t *post_subrequest;
} ngx_mrb_no_body_t;

ngx_int_t ngx_mrb_no_body_prepare(ngx_http_request_t *r, ngx_http_post_subrequest_t *ps, ngx_mrb_no_body_t *no_body);
void ngx_mrb_no_body_set(ngx_http_request_t *sr, ngx_mrb_no_body_t *no_body);

void ngx_mrb_request_class_init(mrb_state *mrb, struct RClass *class);

#endif // NGX_HTTP_MRUBY_REQUEST_H
