/*
// ngx_http_mruby_body_reader.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_HTTP_MRUBY_BODY_READER_H
#define NGX_HTTP_MRUBY_BODY_READER_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include <mruby.h>

#include "../common/ngx_mruby_code.h"

/*
 * The body reader: mruby_output_body_reader{,_code} and
 * Nginx::Filter::Body (docs/directives and docs/class_and_method have the
 * specification, docs/guides/body-reader.md the uses).
 */

// The settings of the directive (the body_reader of a location configuration)
typedef struct ngx_http_mruby_body_reader_conf_s {
  // the largest part of the body that the code gets, in bytes
  size_t max_size;
  // the form of the directive, which picks the code of the location
  code_type_t form;
} ngx_http_mruby_body_reader_conf_t;

char *ngx_http_mruby_body_reader_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
void ngx_http_mruby_body_reader_init(void);
void ngx_mrb_body_reader_class_init(mrb_state *mrb, struct RClass *class);

// Runs the code of the body reader of the location of r once, in the form
// form (ngx_http_mruby_module.c). NGX_ERROR when the code raised.
ngx_int_t ngx_http_mruby_body_reader_run(ngx_http_request_t *r, code_type_t form);

#endif // NGX_HTTP_MRUBY_BODY_READER_H
