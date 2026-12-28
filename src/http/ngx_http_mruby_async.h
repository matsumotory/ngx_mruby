/*
// ngx_http_mruby_async.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_HTTP_MRUBY_ASYNC_H
#define NGX_HTTP_MRUBY_ASYNC_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include <mruby.h>

#include "ngx_http_mruby_core.h"

mrb_value ngx_mrb_start_fiber(ngx_http_request_t *r, mrb_state *mrb, struct RProc *proc, mrb_value *result,
                              ngx_http_mruby_handler_kind_t kind);
mrb_value ngx_mrb_run_fiber(mrb_state *mrb, mrb_value *fiber, mrb_value *result);
ngx_int_t ngx_mrb_async_keep_text(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_chain_t **last);
void ngx_mrb_async_handler_waits(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_flag_t subrequest);
ngx_int_t ngx_mrb_async_http_subrequest_waits(ngx_http_request_t *r, ngx_http_mruby_handler_kind_t kind);
ngx_int_t ngx_mrb_async_http_background_handler(ngx_http_request_t *r);
ngx_int_t ngx_mrb_async_content_done(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx);

// Nginx.redirect with a local URI keeps the URI in the record of the handler's
// fiber; ngx_mrb_async_take_redirect gives it when the handler has ended.
void ngx_mrb_async_defer_redirect(mrb_state *mrb, ngx_http_request_t *r, ngx_str_t *uri);
ngx_flag_t ngx_mrb_async_redirect_deferred(ngx_http_mruby_ctx_t *ctx);
ngx_http_mruby_redirect_t *ngx_mrb_async_take_redirect(ngx_http_mruby_ctx_t *ctx);

void ngx_mrb_async_class_init(mrb_state *mrb, struct RClass *class);

#endif // NGX_HTTP_MRUBY_ASYNC_H
