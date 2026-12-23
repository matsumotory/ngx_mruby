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

/* The peer of one request, between nginx's upstream and the peer that the
 * upstream block (or a module of it) made. */
typedef struct {
  /* the fields of the round-robin peer */
  struct sockaddr **target_sockaddr;
  socklen_t *target_socklen;

  /* the server of the request */
  struct sockaddr *sockaddr;
  socklen_t socklen;
  ngx_str_t name;

  void *data;
  ngx_event_get_peer_pt original_get;
  ngx_event_free_peer_pt original_free;
  ngx_event_notify_peer_pt original_notify;
#if (NGX_SSL || NGX_COMPAT)
  ngx_event_set_peer_session_pt original_set_session;
  ngx_event_save_peer_session_pt original_save_session;
#endif
} ngx_mrb_upstream_peer_t;

ngx_mrb_upstream_server_store_t *ngx_mrb_upstream_store_find(ngx_mrb_upstream_server_store_t *list, void *us)
{
  for (; list != NULL; list = list->next) {
    if (list->us == us) {
      return list;
    }
  }

  return NULL;
}

/*
 * The choices of a request are the data of entries in the cleanup list of its
 * pool, which this handler names, as nginx's realip module keeps its context:
 * the list is still there after an internal redirect, which clears the module
 * contexts, and the subrequests share it.
 */
static void ngx_mrb_upstream_choice_cleanup(void *data)
{
  (void)data;
}

ngx_mrb_upstream_choice_t *ngx_mrb_upstream_choice_find(ngx_pool_t *pool, void *request, void *us)
{
  ngx_pool_cleanup_t *cln;
  ngx_mrb_upstream_choice_t *choice, *last = NULL;

  /* the newest entry is the first one */
  for (cln = pool->cleanup; cln != NULL; cln = cln->next) {
    if (cln->handler != ngx_mrb_upstream_choice_cleanup) {
      continue;
    }
    choice = cln->data;
    if (choice->us != us) {
      continue;
    }
    if (choice->request == request) {
      return choice;
    }
    if (last == NULL) {
      last = choice;
    }
  }

  return last;
}

ngx_mrb_upstream_server_store_t *ngx_mrb_upstream_server_save(ngx_mrb_upstream_server_store_t **list,
                                                              ngx_pool_t *conf_pool, ngx_pool_t *pool, void *request,
                                                              void *us, ngx_url_t *u)
{
  ngx_pool_cleanup_t *cln;
  ngx_mrb_upstream_choice_t *choice;
  ngx_mrb_upstream_server_store_t *store;

  cln = ngx_pool_cleanup_add(pool, sizeof(ngx_mrb_upstream_choice_t));
  if (cln == NULL) {
    return NULL;
  }

  store = ngx_mrb_upstream_store_find(*list, us);
  if (store == NULL) {
    store = ngx_palloc(conf_pool, sizeof(ngx_mrb_upstream_server_store_t));
    if (store == NULL) {
      return NULL;
    }
    store->us = us;
    store->original_init = NULL;
    store->next = *list;
    *list = store;
  }

  choice = cln->data;
  choice->request = request;
  choice->us = us;
  choice->sockaddr = u->addrs[0].sockaddr;
  choice->socklen = u->addrs[0].socklen;
  choice->name = u->url;
  cln->handler = ngx_mrb_upstream_choice_cleanup;

  ngx_memcpy(&store->sockaddr, u->addrs[0].sockaddr, u->addrs[0].socklen);
  store->socklen = u->addrs[0].socklen;
  ngx_memcpy(store->name, u->url.data, u->url.len);
  store->name_len = u->url.len;

  return store;
}

static ngx_int_t ngx_mrb_upstream_peer_get(ngx_peer_connection_t *pc, void *data)
{
  ngx_mrb_upstream_peer_t *p = data;
  struct sockaddr *sockaddr = *p->target_sockaddr;
  socklen_t socklen = *p->target_socklen;
  ngx_int_t rc;

  /* The balancer copies the address of the round-robin peer to pc, and a
   * keepalive module looks for a connection to it. Nothing else of the worker
   * runs before the round-robin peer has its own address again. */
  *p->target_sockaddr = p->sockaddr;
  *p->target_socklen = p->socklen;

  rc = p->original_get(pc, p->data);

  *p->target_sockaddr = sockaddr;
  *p->target_socklen = socklen;

  /* another address is that of a backup server */
  if (pc->sockaddr == p->sockaddr) {
    pc->name = &p->name;
  }

  return rc;
}

static void ngx_mrb_upstream_peer_free(ngx_peer_connection_t *pc, void *data, ngx_uint_t state)
{
  ngx_mrb_upstream_peer_t *p = data;

  p->original_free(pc, p->data, state);
}

static void ngx_mrb_upstream_peer_notify(ngx_peer_connection_t *pc, void *data, ngx_uint_t type)
{
  ngx_mrb_upstream_peer_t *p = data;

  p->original_notify(pc, p->data, type);
}

#if (NGX_SSL || NGX_COMPAT)

static ngx_int_t ngx_mrb_upstream_peer_set_session(ngx_peer_connection_t *pc, void *data)
{
  ngx_mrb_upstream_peer_t *p = data;

  return p->original_set_session(pc, p->data);
}

static void ngx_mrb_upstream_peer_save_session(ngx_peer_connection_t *pc, void *data)
{
  ngx_mrb_upstream_peer_t *p = data;

  p->original_save_session(pc, p->data);
}

#endif

ngx_int_t ngx_mrb_upstream_peer_wrap(ngx_peer_connection_t *pc, ngx_pool_t *pool, struct sockaddr **sockaddr,
                                     socklen_t *socklen, ngx_mrb_upstream_choice_t *choice,
                                     ngx_mrb_upstream_server_store_t *store)
{
  ngx_mrb_upstream_peer_t *p;
  u_char *copy;

  p = ngx_pcalloc(pool, sizeof(ngx_mrb_upstream_peer_t) + (choice ? 0 : store->socklen + store->name_len));
  if (p == NULL) {
    return NGX_ERROR;
  }

  p->target_sockaddr = sockaddr;
  p->target_socklen = socklen;

  if (choice != NULL) {
    p->sockaddr = choice->sockaddr;
    p->socklen = choice->socklen;
    p->name = choice->name;

  } else {
    copy = (u_char *)(p + 1);
    p->sockaddr = (struct sockaddr *)copy;
    p->socklen = store->socklen;
    copy = ngx_cpymem(copy, &store->sockaddr, store->socklen);
    p->name.data = copy;
    p->name.len = store->name_len;
    ngx_memcpy(copy, store->name, store->name_len);
  }

  p->data = pc->data;
  p->original_get = pc->get;
  p->original_free = pc->free;
  pc->data = p;
  pc->get = ngx_mrb_upstream_peer_get;
  pc->free = ngx_mrb_upstream_peer_free;

  /* a function that the peer does not have stays NULL, here and below */
  if (pc->notify) {
    p->original_notify = pc->notify;
    pc->notify = ngx_mrb_upstream_peer_notify;
  }

  /* the condition under which ngx_event_connect.h declares the two fields */
#if (NGX_SSL || NGX_COMPAT)
  if (pc->set_session) {
    p->original_set_session = pc->set_session;
    pc->set_session = ngx_mrb_upstream_peer_set_session;
  }
  if (pc->save_session) {
    p->original_save_session = pc->save_session;
    pc->save_session = ngx_mrb_upstream_peer_save_session;
  }
#endif

  return NGX_OK;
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
  ngx_http_request_t *r = ngx_mrb_get_request();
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

  choice = r ? ngx_mrb_upstream_request_choice(r, ctx->us) : NULL;
  if (choice != NULL) {
    return mrb_str_new(mrb, (char *)choice->name.data, choice->name.len);
  }

  return mrb_str_new(mrb, (char *)store->name, store->name_len);
}

static mrb_value ngx_mrb_upstream_set_server(mrb_state *mrb, mrb_value self)
{
  ngx_mruby_upstream_context *ctx = ngx_mrb_upstream_get_context(mrb, self);
  ngx_url_t u;
  mrb_value server;
  ngx_http_request_t *r = ngx_mrb_get_request_or_raise(mrb);
  ngx_http_upstream_main_conf_t *umcf;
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
  // worker reads, and the servers that are set are in the memory of this
  // worker.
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

#endif /* NGX_USE_MRUBY_UPSTREAM */
