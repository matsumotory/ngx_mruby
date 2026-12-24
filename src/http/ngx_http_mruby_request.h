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

/* Such a subrequest gives the request that made it the variables that it sets,
 * except for values that come from the length of the body, which it does not
 * have (ngx_mrb_give_variables). The phase handler runs at the end of the server
 * rewrite and the rewrite phase, in a configuration whose directives can use the
 * length: one that names a variable of it (ngx_mrb_uses_length_variable, once
 * nginx has read the configuration), or that has mruby_set. */
ngx_flag_t ngx_mrb_uses_length_variable(ngx_http_core_main_conf_t *cmcf);
ngx_int_t ngx_mrb_no_body_phase_handler(ngx_http_request_t *r);

/* A script starts, has read the variable or the header of this name, and has
 * assigned the variable of this index. They are for a subrequest: a main request
 * does not call them. */
void ngx_mrb_no_body_script_start(ngx_http_request_t *r, ngx_flag_t mruby_set);
void ngx_mrb_no_body_script_read(ngx_http_request_t *r, const u_char *name, size_t len);
void ngx_mrb_no_body_script_assigned(ngx_http_request_t *r, ngx_uint_t index);

static ngx_inline void ngx_mrb_script_read(ngx_http_request_t *r, const u_char *name, size_t len)
{
  if (r != r->main) {
    ngx_mrb_no_body_script_read(r, name, len);
  }
}

static ngx_inline void ngx_mrb_script_assigned(ngx_http_request_t *r, ngx_uint_t index)
{
  if (r != r->main) {
    ngx_mrb_no_body_script_assigned(r, index);
  }
}

void ngx_mrb_request_class_init(mrb_state *mrb, struct RClass *class);

#endif // NGX_HTTP_MRUBY_REQUEST_H
