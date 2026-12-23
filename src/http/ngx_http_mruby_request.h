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

/* Runs once for each configuration, when nginx has read it. */
ngx_int_t ngx_mrb_header_variables_init(ngx_cycle_t *cycle);

/* Sets the charset of the type that a handler of the request gave the response,
 * for an output of ngx_mruby (ngx_mrb_header_set_content_type). */
void ngx_http_mrb_output_content_type(ngx_http_request_t *r);

/* What a subrequest that sends no body has in the place of what nginx copies
 * from the request that makes it: ngx_mrb_no_body_prepare makes it before
 * ngx_http_subrequest(), which takes post_subrequest, and ngx_mrb_no_body_set
 * gives it to the subrequest. */
typedef struct {
  ngx_http_headers_in_t headers_in;
  ngx_http_variable_value_t *variables;
  ngx_http_post_subrequest_t *post_subrequest;
} ngx_mrb_no_body_t;

ngx_int_t ngx_mrb_no_body_prepare(ngx_http_request_t *r, ngx_http_post_subrequest_t *ps, ngx_mrb_no_body_t *no_body);
void ngx_mrb_no_body_set(ngx_http_request_t *sr, ngx_mrb_no_body_t *no_body);

void ngx_mrb_request_class_init(mrb_state *mrb, struct RClass *class);

#endif // NGX_HTTP_MRUBY_REQUEST_H
