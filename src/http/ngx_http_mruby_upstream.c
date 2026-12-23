/*
// ngx_http_mruby_upstream.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

/* dirty hack to include nginx code. See ngx_http_mruby_upstream.h */
#define NGX_HTTP_MRUBY_UPSTREAM_C

#include "ngx_http_mruby_upstream.h"

#ifdef NGX_USE_MRUBY_UPSTREAM

#include "ngx_http_mruby_module.h"
#include "ngx_http_mruby_request.h"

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
  ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);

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

static mrb_value ngx_mrb_upstream_set_cache(mrb_state *mrb, mrb_value self)
{
  mrb_int cache;
  ngx_mruby_upstream_context *ctx = ngx_mrb_upstream_get_context(mrb, self);
  __ngx_http_upstream_keepalive_srv_conf_t *kcf;

  kcf = ngx_http_conf_upstream_srv_conf(ctx->us, __ngx_http_upstream_keepalive_module);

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

  kcf = ngx_http_conf_upstream_srv_conf(ctx->us, __ngx_http_upstream_keepalive_module);

  /* max_cached is 1 by default */

  return mrb_fixnum_value(kcf->max_cached);
}

/* The server that the upstream has now. nginx frees a peer of an upstream with
 * a zone when the name of its server (the parameter "resolve") no longer
 * resolves to its address, so ctx->target, the peer that initialize found, may
 * be gone. The peer is looked up again and its name is copied under the lock
 * of the peers. The String is made after that, because it can raise. */
static mrb_value ngx_mrb_upstream_get_server(mrb_state *mrb, mrb_value self)
{
  ngx_mruby_upstream_context *ctx = ngx_mrb_upstream_get_context(mrb, self);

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

  if (ctx->target == NULL) {
    return mrb_nil_value();
  }
  return mrb_str_new(mrb, (char *)ctx->target->name.data, ctx->target->name.len);
}

/* Per-peer, worker-lifetime storage for Nginx::Upstream#server=. The round-robin
 * peer (ctx->target) lives for the worker's life (the configuration pool) and is
 * shared by every request that uses the upstream, so its name and sockaddr must
 * not point into the request pool, which is freed when the request ends. One
 * store per peer is allocated once in the cycle pool and reused, so repeated
 * server= calls do not accumulate. Only the non-zone case is handled; a shared
 * memory zone upstream would need the zone's slab (see the 2.7.2 notes). */
#define NGX_MRB_UPSTREAM_SERVER_MAX 256

typedef struct {
  ngx_http_upstream_rr_peer_t *peer;
  ngx_sockaddr_t sockaddr;
  u_char name[NGX_MRB_UPSTREAM_SERVER_MAX];
} ngx_mrb_upstream_server_store_t;

/* The array of stores lives in the cycle pool and is reused across requests
 * of one cycle. On reload, the cycle pool is freed; the pool cleanup below
 * then resets these pointers so the next cycle starts fresh, even when the
 * new cycle's pool happens to be allocated at the address of the old one. */
static ngx_array_t *ngx_mrb_upstream_server_stores;
static ngx_pool_t *ngx_mrb_upstream_server_stores_pool;

static void ngx_mrb_upstream_server_stores_cleanup(void *data)
{
  (void)data;
  ngx_mrb_upstream_server_stores = NULL;
  ngx_mrb_upstream_server_stores_pool = NULL;
}

static ngx_mrb_upstream_server_store_t *ngx_mrb_upstream_server_store(ngx_http_upstream_rr_peer_t *peer)
{
  ngx_mrb_upstream_server_store_t **elts, *store;
  ngx_uint_t i;

  if (ngx_mrb_upstream_server_stores == NULL ||
      ngx_mrb_upstream_server_stores_pool != ngx_cycle->pool) {
    ngx_pool_cleanup_t *cln;

    ngx_mrb_upstream_server_stores =
        ngx_array_create(ngx_cycle->pool, 4, sizeof(ngx_mrb_upstream_server_store_t *));
    if (ngx_mrb_upstream_server_stores == NULL) {
      return NULL;
    }
    cln = ngx_pool_cleanup_add(ngx_cycle->pool, 0);
    if (cln == NULL) {
      ngx_mrb_upstream_server_stores = NULL;
      ngx_mrb_upstream_server_stores_pool = NULL;
      return NULL;
    }
    cln->handler = ngx_mrb_upstream_server_stores_cleanup;
    cln->data = NULL;
    ngx_mrb_upstream_server_stores_pool = ngx_cycle->pool;
  }

  elts = ngx_mrb_upstream_server_stores->elts;
  for (i = 0; i < ngx_mrb_upstream_server_stores->nelts; i++) {
    if (elts[i]->peer == peer) {
      return elts[i];
    }
  }

  store = ngx_palloc(ngx_cycle->pool, sizeof(ngx_mrb_upstream_server_store_t));
  if (store == NULL) {
    return NULL;
  }
  store->peer = peer;

  elts = ngx_array_push(ngx_mrb_upstream_server_stores);
  if (elts == NULL) {
    return NULL;
  }
  *elts = store;

  return store;
}

static mrb_value ngx_mrb_upstream_set_server(mrb_state *mrb, mrb_value self)
{
  ngx_mruby_upstream_context *ctx = ngx_mrb_upstream_get_context(mrb, self);
  ngx_url_t u;
  mrb_value server;
  ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);
  u_char *serverp;
  ngx_mrb_upstream_server_store_t *store;

  mrb_get_args(mrb, "S", &server);

  if (RSTRING_LEN(server) <= 0 || (size_t)RSTRING_LEN(server) >= NGX_MRB_UPSTREAM_SERVER_MAX) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "invalid upstream server (empty or too long)");
  }
  if (ngx_strlchr((u_char *)RSTRING_PTR(server), (u_char *)RSTRING_END(server), '\0') != NULL) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "invalid upstream server (contains a NUL byte)");
  }

#if (NGX_HTTP_UPSTREAM_ZONE)
  // The peers of an upstream with a zone are in shared memory that every
  // worker reads, and the store below is in the memory of this worker.
  if (ctx->peers->shpool) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx::Upstream#server= does not support an upstream with a zone");
  }
#endif

  serverp = ngx_palloc(r->pool, RSTRING_LEN(server) + 1);
  if (serverp == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: memory allocate failed", MODULE_NAME, __func__,
                  __LINE__);
    return mrb_nil_value();
  }
  ngx_cpystrn(serverp, (u_char *)RSTRING_PTR(server), RSTRING_LEN(server) + 1);

  ngx_memzero(&u, sizeof(ngx_url_t));
  u.url.data = serverp;
  u.url.len = RSTRING_LEN(server);
  u.default_port = 80;
  if (ngx_parse_url(r->pool, &u) != NGX_OK || u.naddrs == 0) {
    if (u.err) {
      mrb_raisef(mrb, E_RUNTIME_ERROR, "%S in upstream %S", mrb_str_new_cstr(mrb, u.err), server);
    }
    mrb_raisef(mrb, E_RUNTIME_ERROR, "could not parse upstream server %S", server);
  }

  /* Copy the name and the resolved sockaddr into worker-lifetime storage so the
   * shared peer never points into the freed request pool (use-after-free). */
  store = ngx_mrb_upstream_server_store(ctx->target);
  if (store == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: memory allocate failed", MODULE_NAME, __func__,
                  __LINE__);
    return mrb_nil_value();
  }
  ngx_memcpy(store->name, u.url.data, u.url.len);
  ngx_memcpy(&store->sockaddr, u.addrs[0].sockaddr, u.addrs[0].socklen);

  ngx_http_upstream_rr_peers_rlock(ctx->peers);
  ngx_http_upstream_rr_peer_lock(ctx->peers, ctx->target);
  ctx->target->name.data = store->name;
  ctx->target->name.len = u.url.len;
  ctx->target->server.data = store->name;
  ctx->target->server.len = u.url.len;
  ctx->target->sockaddr = &store->sockaddr.sockaddr;
  ctx->target->socklen = u.addrs[0].socklen;
  ngx_http_upstream_rr_peer_unlock(ctx->peers, ctx->target);
  ngx_http_upstream_rr_peers_unlock(ctx->peers);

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

#endif /* NGX_USE_MRUBY_UPSTREAM */
