/*
// ngx_http_mruby_json.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_HTTP_MRUBY_JSON_H
#define NGX_HTTP_MRUBY_JSON_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include <mruby.h>

/*
 * Nginx::Request#body_json: one value of the JSON request body, read in C
 * from the buffers or the temporary file of the body, without a Ruby String
 * of the whole body (docs/proposals/archive/json-body-read.md).
 */

// the index of the top-level members of a request body (ngx_http_mruby_json.c)
struct ngx_http_mrb_json_index_s;

void ngx_mrb_json_class_init(mrb_state *mrb, struct RClass *class);

#endif // NGX_HTTP_MRUBY_JSON_H
