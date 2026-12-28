/*
// ngx_http_mruby_filter.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_http_mruby_filter.h"

#include "ngx_http_mruby_async.h"
#include "ngx_http_mruby_core.h"
#include "ngx_http_mruby_request.h"
#include "ngx_http_mruby_var.h"

#include <mruby/presym.h>
#include <mruby/string.h>

static mrb_value ngx_mrb_get_filter_body(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r =
      ngx_http_mrb_set_refusal_require(mrb, NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_BODY_FILTER), "Nginx::Filter#")->on;
  ngx_http_mruby_ctx_t *ctx = ngx_mrb_http_get_module_ctx(mrb, r);

  /*
   * The body is buffered only by the body filter. Before that (for example in
   * a header filter) ctx->body is NULL while ctx->body_length already holds the
   * Content-Length, and mrb_str_new() would return that many uninitialized bytes.
   */
  if (ctx->body == NULL) {
    return mrb_str_new(mrb, NULL, 0);
  }

  return mrb_str_new(mrb, (char *)ctx->body, ctx->body_length);
}

static mrb_value ngx_mrb_set_filter_body(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r = ngx_http_mrb_request(mrb, NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_BODY_FILTER), "Nginx::Filter#");
  ngx_http_mruby_ctx_t *ctx = ngx_mrb_http_get_module_ctx(mrb, r);
  mrb_value body;
  u_char *data;

  /*
   * The body filter reads the response into ctx->body and sends ctx->body
   * afterwards. A body set anywhere else would be taken for the buffer that
   * the body filter reads into.
   */
  if (ctx->phase != NGX_HTTP_MRUBY_FILTER_PROCESS) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx::Filter#body= can only be used in an output body filter");
  }

  mrb_get_args(mrb, "o", &body);
  // a body whose to_s is missing, raises or does not return a String raises
  // the exception of the conversion (TypeError for the last), and the body
  // stays as it was
  if (!ngx_mrb_var_to_string(mrb, body, &body)) {
    mrb_exc_raise(mrb, body);
  }

  data = ngx_palloc(r->pool, RSTRING_LEN(body));
  if (data == NULL) {
    mrb_exc_raise(mrb, mrb_obj_value(mrb->nomem_err));
  }
  ngx_memcpy(data, RSTRING_PTR(body), RSTRING_LEN(body));

  ctx->body = data;
  ctx->body_length = RSTRING_LEN(body);
  ctx->body_replaced = 1;

  return mrb_fixnum_value(ctx->body_length);
}

void ngx_mrb_filter_class_init(mrb_state *mrb, struct RClass *class)
{
  struct RClass *class_filter;

  class_filter = mrb_define_class_under(mrb, class, "Filter", mrb->object_class);
  mrb_define_method(mrb, class_filter, "body", ngx_mrb_get_filter_body, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_filter, "body=", ngx_mrb_set_filter_body, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, class_filter, "output", ngx_mrb_set_filter_body, MRB_ARGS_REQ(1));
}
