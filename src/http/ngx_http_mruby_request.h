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

ngx_int_t ngx_mrb_push_request(ngx_http_request_t *r);
ngx_http_request_t *ngx_mrb_get_request(void);
ngx_http_request_t *ngx_mrb_get_request_or_raise(mrb_state *mrb);
mrb_value ngx_mrb_get_request_var(mrb_state *mrb, mrb_value self);

/* They run once for each configuration, when nginx has read it. */
ngx_int_t ngx_mrb_header_variables_init(ngx_cycle_t *cycle);
ngx_int_t ngx_mrb_length_variables_init(ngx_cycle_t *cycle);

/* ngx_http_get_variable() for a script: the length of the body that a script of
 * a subrequest reads is the one of the client. */
ngx_http_variable_value_t *ngx_mrb_script_variable(ngx_http_request_t *r, ngx_str_t *name, ngx_uint_t key);

/* Range out of the list of the request headers, and back. The first returns
 * NGX_ERROR, and leaves the list, when there is no memory. The last keeps what a
 * module has changed in the list, and does nothing for a request whose list has
 * the header: ngx_mrb_range_request is the one whose list has not. */
extern ngx_http_request_t *ngx_mrb_range_request;
ngx_int_t ngx_mrb_range_hide(ngx_http_request_t *r);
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

/* Whether handler is the post handler that the subrequest r was made with, also
 * when the one of ngx_mrb_no_body_prepare runs before it. */
ngx_flag_t ngx_mrb_ends_with(ngx_http_request_t *r, ngx_http_post_subrequest_pt handler);

/* Takes what the header of the response has from the upstream of r, or from the cache
 * of it, out of it. */
void ngx_mrb_drop_upstream_header(ngx_http_request_t *r);

/* What the header of the response r has at one time, and takes it out of it later: the
 * fields that a script has set since then stay. */
ngx_int_t ngx_mrb_save_response_header(ngx_http_request_t *r, ngx_http_headers_out_t *saved);
void ngx_mrb_drop_response_header(ngx_http_request_t *r, ngx_http_headers_out_t *saved);

void ngx_mrb_request_class_init(mrb_state *mrb, struct RClass *class);

#endif // NGX_HTTP_MRUBY_REQUEST_H
