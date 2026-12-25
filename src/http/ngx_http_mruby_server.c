/*
// ngx_http_mruby_server.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_http_mruby_server.h"

#include "ngx_http_mruby_core.h"
#include "ngx_http_mruby_module.h"
#include "ngx_http_mruby_request.h"
#include "ngx_http_mruby_var.h"

#include <mruby/hash.h>
#include <mruby/string.h>

static mrb_value ngx_mrb_get_server_var_docroot(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_var_get_fixed(mrb, NGX_MRB_VAR_DOCUMENT_ROOT);
}

static mrb_value ngx_mrb_get_server_var_realpath_root(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_var_get_fixed(mrb, NGX_MRB_VAR_REALPATH_ROOT);
}

static mrb_value ngx_mrb_add_listener(mrb_state *mrb, mrb_value self)
{
  // ref: http/ngx_http_core_module.c ngx_http_core_listen
  // the server configuration of the server context code that runs
  ngx_http_mruby_srv_conf_t *mscf =
      ngx_mrb_exec_require(mrb, NGX_MRB_EXEC_BIT(NGX_MRB_EXEC_HTTP_SERVER_CONTEXT), "add_listener")->srv_conf;
  ngx_http_core_srv_conf_t *cscf;
  ngx_conf_t *cf;
  ngx_str_t addr;
  ngx_url_t u;
  ngx_http_listen_opt_t lsopt;
  mrb_value listener, address;
  size_t len;
  u_char *p;

  /* mscf->cf is set only while mruby_server_context_handler_code runs */
  if (mscf == NULL || mscf->cf == NULL || mscf->cscf == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "add_listener can only be used in mruby_server_context_handler_code");
  }
  cscf = mscf->cscf;
  cf = mscf->cf;

  mrb_get_args(mrb, "H", &listener);
  address = mrb_hash_get(mrb, listener, mrb_check_intern_cstr(mrb, "address"));
  // a missing :address is nil; it and any other value that is not a String
  // raise TypeError, and nginx stops reading the configuration
  address = mrb_ensure_string_type(mrb, address);
  addr.data = (u_char *)RSTRING_PTR(address);
  addr.len = RSTRING_LEN(address);

  ngx_memzero(&u, sizeof(ngx_url_t));
  u.url = addr;
  u.listen = 1;
  u.default_port = 80;
  cscf->listen = 1;

  if (ngx_parse_url(cf->pool, &u) != NGX_OK) {
    if (u.err) {
      ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "%s in \"%V\" of the \"listen\" directive via mruby", u.err, &u.url);
    }

    mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_mrb_add_listener ngx_parse_url failed");
  }

  ngx_memzero(&lsopt, sizeof(ngx_http_listen_opt_t));

  // the size of an address depends on its family: IPv4, IPv6 or unix:
  p = ngx_pcalloc(cf->pool, u.socklen);
  if (p == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_mrb_add_listener ngx_pcalloc failed");
  }

  lsopt.sockaddr = (struct sockaddr *) p;

  ngx_memcpy(lsopt.sockaddr, &u.sockaddr, u.socklen);

  lsopt.socklen = u.socklen;

  lsopt.type = SOCK_STREAM;
  lsopt.backlog = NGX_LISTEN_BACKLOG;
  lsopt.rcvbuf = -1;
  lsopt.sndbuf = -1;
#if (NGX_HAVE_SETFIB)
  lsopt.setfib = -1;
#endif
#if (NGX_HAVE_TCP_FASTOPEN)
  lsopt.fastopen = -1;
#endif
  lsopt.wildcard = u.wildcard;
#if (NGX_HAVE_INET6)
  lsopt.ipv6only = 1;
#endif
  if (mrb_bool(mrb_hash_get(mrb, listener, mrb_check_intern_cstr(mrb, "ssl")))) {
#if (NGX_HTTP_SSL)
    lsopt.ssl = 1;
#else
    mrb_raise(mrb, E_RUNTIME_ERROR, "the ssl symbol requires ngx_http_ssl_module");
#endif
  }

  if (mrb_bool(mrb_hash_get(mrb, listener, mrb_check_intern_cstr(mrb, "http2")))) {
#if (NGX_HTTP_V2)
    lsopt.http2 = 1;
#else
    mrb_raise(mrb, E_RUNTIME_ERROR, "the http2 symbol requires ngx_http_http2_module");
#endif
  }

  len = NGX_SOCKADDR_STRLEN;

  p = ngx_pnalloc(cf->pool, len);
  if (p == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_mrb_add_listener ngx_pnalloc failed");
  }

  lsopt.addr_text.data = p;
  lsopt.addr_text.len = ngx_sock_ntop(lsopt.sockaddr, lsopt.socklen, p, len, 1);

  if (ngx_http_add_listen(cf, cscf, &lsopt) == NGX_OK) {
    ngx_conf_log_error(NGX_LOG_INFO, cf, 0, "add listener %V via mruby", &addr);
    return mrb_true_value();
  }

  mrb_raise(mrb, E_RUNTIME_ERROR, "ngx_mrb_add_listener ngx_http_add_listen failed");
}

void ngx_mrb_server_class_init(mrb_state *mrb, struct RClass *class)
{
  struct RClass *class_server;

  class_server = mrb_define_class_under(mrb, class, "Server", mrb->object_class);
  mrb_define_method(mrb, class_server, "document_root", ngx_mrb_get_server_var_docroot, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_server, "path", ngx_mrb_get_server_var_realpath_root, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_server, "realpath_root", ngx_mrb_get_server_var_realpath_root, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_server, "add_listener", ngx_mrb_add_listener, MRB_ARGS_REQ(1));
}
