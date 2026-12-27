/*
// ngx_http_mruby_upstream.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

/* dirty hack to include nginx code. See ngx_http_mruby_upstream.h */
#define NGX_HTTP_MRUBY_UPSTREAM_C

#include "ngx_http_mruby_upstream.h"

#include "ngx_http_mruby_async.h"
#include "ngx_http_mruby_module.h"
#include "ngx_http_mruby_core.h"

#include "../common/ngx_mruby_upstream.h"

#include <mruby.h>
#include <mruby/class.h>
#include <mruby/compile.h>
#include <mruby/data.h>
#include <mruby/proc.h>
#include <mruby/string.h>

typedef struct {
  mrb_value upstream;
  ngx_http_upstream_rr_peer_t *target;
  ngx_http_upstream_rr_peers_t *peers;
  ngx_http_upstream_srv_conf_t *us;
  ngx_http_mruby_main_conf_t *mmcf;
} ngx_mruby_upstream_context;

static void ngx_mrb_upstream_context_free(mrb_state *mrb, void *p)
{
  ngx_mruby_upstream_context *ctx = p;
  mrb_free(mrb, ctx);
}

static const struct mrb_data_type ngx_mrb_upstream_context_type = {
    "ngx_mrb_upstream_context",
    ngx_mrb_upstream_context_free,
};

static mrb_value ngx_mrb_upstream_init(mrb_state *mrb, mrb_value self)
{
  ngx_uint_t i;
  mrb_value upstream;
  ngx_mruby_upstream_context *ctx;
  ngx_http_upstream_main_conf_t *umcf;
  ngx_http_upstream_srv_conf_t **usp;
  ngx_http_request_t *r = ngx_http_mrb_request(mrb, NGX_MRB_EXEC_HTTP_REQUEST, "Nginx::Upstream#");

  mrb_get_args(mrb, "S", &upstream);

  ctx = (ngx_mruby_upstream_context *)DATA_PTR(self);
  if (ctx) {
    mrb_free(mrb, ctx);
  }
  mrb_data_init(self, NULL, &ngx_mrb_upstream_context_type);

  ctx = (ngx_mruby_upstream_context *)mrb_malloc(mrb, sizeof(ngx_mruby_upstream_context));

  ctx->upstream = upstream;
  ctx->target = NULL;
  ctx->peers = NULL;
  ctx->us = NULL;
  ctx->mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);

  umcf = ngx_http_get_module_main_conf(r, ngx_http_upstream_module);
  usp = umcf->upstreams.elts;

  for (i = 0; i < umcf->upstreams.nelts; i++) {
    // the whole name, case-insensitively, as nginx compares upstream names
    if (usp[i]->host.len == (size_t)RSTRING_LEN(upstream) &&
        ngx_strncasecmp(usp[i]->host.data, (u_char *)RSTRING_PTR(upstream), RSTRING_LEN(upstream)) == 0) {
      ctx->us = usp[i];
      ctx->peers = usp[i]->peer.data;
      if (ctx->peers->number > 1) {
        mrb_free(mrb, ctx);
        mrb_raise(mrb, E_RUNTIME_ERROR, "don't support multiple server config");
      }
      ctx->target = ctx->peers->peer;
      break;
    }
  }

  // The object keeps the context only when the upstream and its server were
  // found, so that the methods of an object whose initialize raised raise.
  if (ctx->us == NULL || ctx->peers == NULL) {
    mrb_free(mrb, ctx);
    mrb_raisef(mrb, E_RUNTIME_ERROR, "%S not found upstream config", upstream);
  }

  if (ctx->target == NULL) {
    mrb_free(mrb, ctx);
    mrb_raise(mrb, E_RUNTIME_ERROR, "not found server config in upstream");
  }

  mrb_data_init(self, ctx, &ngx_mrb_upstream_context_type);

  return self;
}

/* The context of an object whose initialize found its upstream and server.
 * An object from allocate, or one whose initialize raised, has none. */
static ngx_mruby_upstream_context *ngx_mrb_upstream_get_context(mrb_state *mrb, mrb_value self)
{
  ngx_mruby_upstream_context *ctx = mrb_data_check_get_ptr(mrb, self, &ngx_mrb_upstream_context_type);

  if (ctx == NULL) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "uninitialized Nginx::Upstream");
  }
  return ctx;
}

/* The configuration of mruby_upstream_keepalive in the block of the upstream.
 * The upstream that nginx makes for an address in proxy_pass has no block, and
 * no server configuration. */
static __ngx_http_upstream_keepalive_srv_conf_t *ngx_mrb_upstream_get_keepalive_conf(mrb_state *mrb,
                                                                                     ngx_mruby_upstream_context *ctx)
{
  if (ctx->us->srv_conf == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "the upstream has no upstream {} block");
  }
  return ngx_http_conf_upstream_srv_conf(ctx->us, __ngx_http_upstream_keepalive_module);
}

static mrb_value ngx_mrb_upstream_set_cache(mrb_state *mrb, mrb_value self)
{
  mrb_int cache;
  ngx_mruby_upstream_context *ctx = ngx_mrb_upstream_get_context(mrb, self);
  __ngx_http_upstream_keepalive_srv_conf_t *kcf;

  kcf = ngx_mrb_upstream_get_keepalive_conf(mrb, ctx);

  mrb_get_args(mrb, "i", &cache);

  if (cache < 2) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "invalid upstream_cache: set value > 1");
  }

  kcf->max_cached = cache;
  return mrb_fixnum_value(cache);
}

static mrb_value ngx_mrb_upstream_get_cache(mrb_state *mrb, mrb_value self)
{
  ngx_mruby_upstream_context *ctx = ngx_mrb_upstream_get_context(mrb, self);
  __ngx_http_upstream_keepalive_srv_conf_t *kcf;

  kcf = ngx_mrb_upstream_get_keepalive_conf(mrb, ctx);

  /* max_cached is 1 by default */

  return mrb_fixnum_value(kcf->max_cached);
}

/* The server for r: the one that it set, or else the one of the nearest
 * request above it that set one. When none of them has set one, it is the last
 * one that another subrequest of their main request set, or NULL. */
static ngx_mrb_upstream_choice_t *ngx_mrb_upstream_request_choice(ngx_http_request_t *r,
                                                                  ngx_http_upstream_srv_conf_t *us)
{
  ngx_http_request_t *pr = r;
  ngx_mrb_upstream_choice_t *choice;

  do {
    choice = ngx_mrb_upstream_choice_find(r->pool, pr, us);
    if (choice == NULL || choice->request == pr) {
      break;
    }
    pr = pr->parent;
  } while (pr != NULL);

  return choice;
}

/* The peer.init of an upstream whose server the worker has set. */
static ngx_int_t ngx_mrb_upstream_init_peer(ngx_http_request_t *r, ngx_http_upstream_srv_conf_t *us)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_upstream_rr_peers_t *peers = us->peer.data;
  ngx_mrb_upstream_server_store_t *store;
  ngx_int_t rc;

  store = ngx_mrb_upstream_store_find(mmcf->upstream_servers, us);
  if (store == NULL) {
    return NGX_ERROR;
  }

  rc = ((ngx_http_upstream_init_peer_pt)store->original_init)(r, us);
  if (rc != NGX_OK) {
    return rc;
  }

  return ngx_mrb_upstream_peer_wrap(&r->upstream->peer, r->pool, &peers->peer->sockaddr, &peers->peer->socklen,
                                    ngx_mrb_upstream_request_choice(r, us), store);
}

/* The server that the current request goes to when it uses the upstream.
 *
 * In an upstream with a zone, that is the server that the upstream has now, as
 * #server= does not support a zone. nginx frees a peer of such an upstream when
 * the name of its server (the parameter "resolve") no longer resolves to its
 * address, so ctx->target, the peer that initialize found, may be gone. The
 * peer is looked up again and its name is copied under the lock of the peers.
 * The String is made after that, because it can raise.
 *
 * In any other upstream, it is the server of the request's choice, the one that
 * the worker set last, or the one of the configuration. */
static mrb_value ngx_mrb_upstream_get_server(mrb_state *mrb, mrb_value self)
{
  ngx_mruby_upstream_context *ctx = ngx_mrb_upstream_get_context(mrb, self);
  ngx_mrb_exec_t *exec = ngx_mrb_exec_current(mrb);
  ngx_http_request_t *r;
  ngx_mrb_upstream_server_store_t *store;
  ngx_mrb_upstream_choice_t *choice;

#if (NGX_HTTP_UPSTREAM_ZONE)
  if (ctx->peers->shpool) {
    ngx_http_upstream_rr_peer_t *peer;
    u_char name[NGX_SOCKADDR_STRLEN];
    size_t len = 0;

    ngx_http_upstream_rr_peers_rlock(ctx->peers);
    peer = ctx->peers->peer;
    if (peer != NULL) {
      len = ngx_min(peer->name.len, sizeof(name));
      ngx_memcpy(name, peer->name.data, len);
    }
    ngx_http_upstream_rr_peers_unlock(ctx->peers);

    return (peer != NULL) ? mrb_str_new(mrb, (char *)name, len) : mrb_nil_value();
  }
#endif

  store = ngx_mrb_upstream_store_find(ctx->mmcf->upstream_servers, ctx->us);
  if (store == NULL) {
    return mrb_str_new(mrb, (char *)ctx->target->name.data, ctx->target->name.len);
  }

  // code that runs without a request can hold an object that a handler made
  if (exec != NULL && (NGX_MRB_EXEC_HTTP_REQUEST & NGX_MRB_EXEC_BIT(exec->kind))) {
    r = exec->on;
    choice = ngx_mrb_upstream_request_choice(r, ctx->us);
    if (choice != NULL) {
      return mrb_str_new(mrb, (char *)choice->name.data, choice->name.len);
    }
  }

  return mrb_str_new(mrb, (char *)store->name, store->name_len);
}

// The checks, the parse and the storage of the server are in
// src/common/ngx_mruby_upstream.c, shared with
// Nginx::Stream::Connection#upstream_server=. This setter keeps the check of
// an upstream with a zone, the port 80 of a string without one, and nil when
// an allocation fails.
static mrb_value ngx_mrb_upstream_set_server(mrb_state *mrb, mrb_value self)
{
  ngx_mruby_upstream_context *ctx = ngx_mrb_upstream_get_context(mrb, self);
  ngx_url_t u;
  ngx_int_t rc;
  mrb_value server;
  ngx_http_request_t *r = ngx_http_mrb_request(mrb, NGX_MRB_EXEC_HTTP_REQUEST, "Nginx::Upstream#");
  ngx_http_upstream_main_conf_t *umcf;
  ngx_mrb_upstream_server_store_t *store;

  mrb_get_args(mrb, "S", &server);

  ngx_mrb_upstream_check_server(mrb, server);

#if (NGX_HTTP_UPSTREAM_ZONE)
  // The peers of an upstream with a zone are in shared memory that every
  // worker reads, and the servers that are set are in the memory of this
  // worker.
  if (ctx->peers->shpool) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx::Upstream#server= does not support an upstream with a zone");
  }
#endif

  rc = ngx_mrb_upstream_parse_server(mrb, r->pool, server, 80, &u);
  if (rc == NGX_DECLINED) {
    // on v2 the setter resolved the name, and the code went on
    ngx_http_mrb_fiber_mark_set_refusal(ngx_mrb_exec_current(mrb));
    ngx_mrb_upstream_raise_host_name(mrb, server);
  }
  if (rc != NGX_OK) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: memory allocate failed", MODULE_NAME, __func__,
                  __LINE__);
    return mrb_nil_value();
  }

  /* the pool of umcf->upstreams is that of the configuration */
  umcf = ngx_http_get_module_main_conf(r, ngx_http_upstream_module);
  store = ngx_mrb_upstream_server_save(&ctx->mmcf->upstream_servers, umcf->upstreams.pool, r->pool, r, ctx->us, &u);
  if (store == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: memory allocate failed", MODULE_NAME, __func__,
                  __LINE__);
    return mrb_nil_value();
  }

  if (store->original_init == NULL) {
    store->original_init = (void (*)(void))ctx->us->peer.init;
    ctx->us->peer.init = ngx_mrb_upstream_init_peer;
  }

  return server;
}

void ngx_mrb_upstream_class_init(mrb_state *mrb, struct RClass *class)
{
  struct RClass *class_upstream;

  class_upstream = mrb_define_class_under(mrb, class, "Upstream", mrb->object_class);
  MRB_SET_INSTANCE_TT(class_upstream, MRB_TT_DATA);
  mrb_define_method(mrb, class_upstream, "initialize", ngx_mrb_upstream_init, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, class_upstream, "keepalive_cache", ngx_mrb_upstream_get_cache, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_upstream, "keepalive_cache=", ngx_mrb_upstream_set_cache, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, class_upstream, "server", ngx_mrb_upstream_get_server, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_upstream, "server=", ngx_mrb_upstream_set_server, MRB_ARGS_REQ(1));
}
