/*
// ngx_stream_mruby_connection.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_stream_mruby_connection.h"

#include "ngx_stream_mruby_core.h"
#include "ngx_stream_mruby_module.h"

#include <ngx_stream.h>

#include <mruby/class.h>
#include <mruby/data.h>
#include <mruby/string.h>

typedef struct {
  mrb_value upstream;
  ngx_stream_upstream_rr_peer_t *target;
  ngx_stream_upstream_rr_peers_t *peers;
  ngx_stream_upstream_srv_conf_t *us;
} ngx_stream_mruby_upstream_context;

static void ngx_stream_mrb_upstream_context_free(mrb_state *mrb, void *p)
{
  ngx_stream_mruby_upstream_context *ctx = p;
  mrb_free(mrb, ctx);
}

static const struct mrb_data_type ngx_stream_mrb_upstream_context_type = {
    "ngx_stream_mrb_upstream_context",
    ngx_stream_mrb_upstream_context_free,
};

static mrb_value ngx_stream_mrb_connection_init(mrb_state *mrb, mrb_value self)
{
  ngx_uint_t i;
  mrb_value upstream;
  ngx_stream_mruby_upstream_context *ctx;
  ngx_stream_upstream_main_conf_t *umcf;
  ngx_stream_upstream_srv_conf_t **usp;
  ngx_stream_session_t *s = ngx_stream_mrb_get_session_or_raise(mrb);

  mrb_get_args(mrb, "S", &upstream);

  ctx = (ngx_stream_mruby_upstream_context *)DATA_PTR(self);
  if (ctx) {
    mrb_free(mrb, ctx);
  }
  mrb_data_init(self, NULL, &ngx_stream_mrb_upstream_context_type);

  ctx = (ngx_stream_mruby_upstream_context *)mrb_malloc(mrb, sizeof(ngx_stream_mruby_upstream_context));

  ctx->upstream = upstream;
  ctx->target = NULL;
  ctx->peers = NULL;
  ctx->us = NULL;

  umcf = ngx_stream_get_module_main_conf(s, ngx_stream_upstream_module);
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

  mrb_data_init(self, ctx, &ngx_stream_mrb_upstream_context_type);

  return self;
}

/* The context of an object whose initialize found its upstream and server.
 * An object from allocate, or one whose initialize raised, has none. */
static ngx_stream_mruby_upstream_context *ngx_stream_mrb_upstream_get_context(mrb_state *mrb, mrb_value self)
{
  ngx_stream_mruby_upstream_context *ctx = mrb_data_check_get_ptr(mrb, self, &ngx_stream_mrb_upstream_context_type);

  if (ctx == NULL) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "uninitialized Nginx::Stream::Connection");
  }
  return ctx;
}

/* The server that the upstream has now. nginx frees a peer of an upstream with
 * a zone when the name of its server (the parameter "resolve") no longer
 * resolves to its address, so ctx->target, the peer that initialize found, may
 * be gone. The peer is looked up again and its name is copied under the lock
 * of the peers. The String is made after that, because it can raise. */
static mrb_value ngx_stream_mrb_upstream_get_server(mrb_state *mrb, mrb_value self)
{
  ngx_stream_mruby_upstream_context *ctx = ngx_stream_mrb_upstream_get_context(mrb, self);

#if (NGX_STREAM_UPSTREAM_ZONE)
  if (ctx->peers->shpool) {
    ngx_stream_upstream_rr_peer_t *peer;
    u_char name[NGX_SOCKADDR_STRLEN];
    size_t len = 0;

    ngx_stream_upstream_rr_peers_rlock(ctx->peers);
    peer = ctx->peers->peer;
    if (peer != NULL) {
      len = ngx_min(peer->name.len, sizeof(name));
      ngx_memcpy(name, peer->name.data, len);
    }
    ngx_stream_upstream_rr_peers_unlock(ctx->peers);

    return (peer != NULL) ? mrb_str_new(mrb, (char *)name, len) : mrb_nil_value();
  }
#endif

  if (ctx->target == NULL) {
    return mrb_nil_value();
  }
  return mrb_str_new(mrb, (char *)ctx->target->name.data, ctx->target->name.len);
}

/* Per-peer, worker-lifetime storage for Nginx::Stream::Connection#upstream_server=.
 * The round-robin peer (ctx->target) lives for the worker's life and is shared by
 * every connection that uses the upstream, so its name and sockaddr must not point
 * into the Ruby string (RSTRING_PTR, which the mruby GC may free or move) or the
 * connection pool (freed when the connection ends). One store per peer is allocated
 * once in the cycle pool and reused. Only the non-zone case is handled. */
#define NGX_STREAM_MRB_UPSTREAM_SERVER_MAX 256

typedef struct {
  ngx_stream_upstream_rr_peer_t *peer;
  ngx_sockaddr_t sockaddr;
  u_char name[NGX_STREAM_MRB_UPSTREAM_SERVER_MAX];
} ngx_stream_mrb_upstream_server_store_t;

/* See the matching HTTP code in src/http/ngx_http_mruby_upstream.c. */
static ngx_array_t *ngx_stream_mrb_upstream_server_stores;
static ngx_pool_t *ngx_stream_mrb_upstream_server_stores_pool;

static void ngx_stream_mrb_upstream_server_stores_cleanup(void *data)
{
  (void)data;
  ngx_stream_mrb_upstream_server_stores = NULL;
  ngx_stream_mrb_upstream_server_stores_pool = NULL;
}

static ngx_stream_mrb_upstream_server_store_t *ngx_stream_mrb_upstream_server_store(ngx_stream_upstream_rr_peer_t *peer)
{
  ngx_stream_mrb_upstream_server_store_t **elts, *store;
  ngx_uint_t i;

  if (ngx_stream_mrb_upstream_server_stores == NULL ||
      ngx_stream_mrb_upstream_server_stores_pool != ngx_cycle->pool) {
    ngx_pool_cleanup_t *cln;

    ngx_stream_mrb_upstream_server_stores =
        ngx_array_create(ngx_cycle->pool, 4, sizeof(ngx_stream_mrb_upstream_server_store_t *));
    if (ngx_stream_mrb_upstream_server_stores == NULL) {
      return NULL;
    }
    cln = ngx_pool_cleanup_add(ngx_cycle->pool, 0);
    if (cln == NULL) {
      ngx_stream_mrb_upstream_server_stores = NULL;
      ngx_stream_mrb_upstream_server_stores_pool = NULL;
      return NULL;
    }
    cln->handler = ngx_stream_mrb_upstream_server_stores_cleanup;
    cln->data = NULL;
    ngx_stream_mrb_upstream_server_stores_pool = ngx_cycle->pool;
  }

  elts = ngx_stream_mrb_upstream_server_stores->elts;
  for (i = 0; i < ngx_stream_mrb_upstream_server_stores->nelts; i++) {
    if (elts[i]->peer == peer) {
      return elts[i];
    }
  }

  store = ngx_palloc(ngx_cycle->pool, sizeof(ngx_stream_mrb_upstream_server_store_t));
  if (store == NULL) {
    return NULL;
  }
  store->peer = peer;

  elts = ngx_array_push(ngx_stream_mrb_upstream_server_stores);
  if (elts == NULL) {
    return NULL;
  }
  *elts = store;

  return store;
}

static mrb_value ngx_stream_mrb_upstream_set_server(mrb_state *mrb, mrb_value self)
{
  ngx_stream_mruby_upstream_context *ctx = ngx_stream_mrb_upstream_get_context(mrb, self);
  ngx_url_t u;
  mrb_value server;
  ngx_stream_session_t *s = ngx_stream_mrb_get_session_or_raise(mrb);
  u_char *serverp;
  ngx_stream_mrb_upstream_server_store_t *store;

  mrb_get_args(mrb, "S", &server);

  if (RSTRING_LEN(server) <= 0 || (size_t)RSTRING_LEN(server) >= NGX_STREAM_MRB_UPSTREAM_SERVER_MAX) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "invalid upstream server (empty or too long)");
  }
  if (ngx_strlchr((u_char *)RSTRING_PTR(server), (u_char *)RSTRING_END(server), '\0') != NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "invalid upstream server (contains a NUL byte)");
  }

#if (NGX_STREAM_UPSTREAM_ZONE)
  // The peers of an upstream with a zone are in shared memory that every
  // worker reads, and the store below is in the memory of this worker.
  if (ctx->peers->shpool) {
    mrb_raise(mrb, E_RUNTIME_ERROR,
              "Nginx::Stream::Connection#upstream_server= does not support an upstream with a zone");
  }
#endif

  serverp = ngx_palloc(s->connection->pool, RSTRING_LEN(server) + 1);
  if (serverp == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  ngx_cpystrn(serverp, (u_char *)RSTRING_PTR(server), RSTRING_LEN(server) + 1);

  ngx_memzero(&u, sizeof(ngx_url_t));
  u.url.data = serverp;
  u.url.len = RSTRING_LEN(server);
  u.no_resolve = 1;

  if (ngx_parse_url(s->connection->pool, &u) != NGX_OK || u.naddrs == 0) {
    if (u.err) {
      mrb_raisef(mrb, E_RUNTIME_ERROR, "%S in upstream %S", mrb_str_new_cstr(mrb, u.err), server);
    }
    mrb_raisef(mrb, E_RUNTIME_ERROR, "could not parse upstream server %S", server);
  }

  /* Copy the name and the resolved sockaddr into worker-lifetime storage so the
   * shared peer never points into the Ruby string or the freed connection pool. */
  store = ngx_stream_mrb_upstream_server_store(ctx->target);
  if (store == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  ngx_memcpy(store->name, u.url.data, u.url.len);
  ngx_memcpy(&store->sockaddr, u.addrs[0].sockaddr, u.addrs[0].socklen);

  ctx->target->name.data = store->name;
  ctx->target->name.len = u.url.len;
  ctx->target->server.data = store->name;
  ctx->target->server.len = u.url.len;
  ctx->target->sockaddr = &store->sockaddr.sockaddr;
  ctx->target->socklen = u.addrs[0].socklen;

  return server;
}

static mrb_value ngx_stream_mrb_connection_get_status(mrb_state *mrb, mrb_value self)
{
  ngx_stream_mruby_internal_ctx_t *ictx = mrb->ud;

  return mrb_fixnum_value((mrb_int)ictx->stream_status);
}

static mrb_value ngx_stream_mrb_connection_status(mrb_state *mrb, mrb_value self)
{
  ngx_stream_mruby_internal_ctx_t *ictx = mrb->ud;
  mrb_int status;

  mrb_get_args(mrb, "i", &status);

  ictx->stream_status = (ngx_int_t)status;

  return self;
}

static mrb_value ngx_stream_mrb_remote_ip(mrb_state *mrb, mrb_value self)
{
  ngx_stream_session_t *s = ngx_stream_mrb_get_session_or_raise(mrb);

  return mrb_str_new(mrb, (const char *)s->connection->addr_text.data, s->connection->addr_text.len);
}

static mrb_value ngx_stream_mrb_local_ip_port(mrb_state *mrb, mrb_value self)
{
  ngx_stream_session_t *s = ngx_stream_mrb_get_session_or_raise(mrb);

  return mrb_str_new(mrb, (const char *)s->connection->listening->addr_text.data,
                     s->connection->listening->addr_text.len);
}

static mrb_value ngx_stream_mrb_local_ip(mrb_state *mrb, mrb_value self)
{
  ngx_stream_session_t *s = ngx_stream_mrb_get_session_or_raise(mrb);
  u_char ipaddr_txt[NGX_SOCKADDR_STRLEN];
  mrb_int ipaddr_len;

  ipaddr_len =
      ngx_sock_ntop(s->connection->local_sockaddr, s->connection->local_socklen, ipaddr_txt, NGX_SOCKADDR_STRLEN, 0);

  return mrb_str_new(mrb, (char *)ipaddr_txt, ipaddr_len);
}

// ngx_inet_get_port gives 0 for a UNIX-domain socket, which has no port. The
// address of a client without a name has only its family then, 2 bytes.
static mrb_value ngx_stream_mrb_local_port(mrb_state *mrb, mrb_value self)
{
  ngx_stream_session_t *s = ngx_stream_mrb_get_session_or_raise(mrb);

  return mrb_fixnum_value(ngx_inet_get_port(s->connection->local_sockaddr));
}

static mrb_value ngx_stream_mrb_remote_port(mrb_state *mrb, mrb_value self)
{
  ngx_stream_session_t *s = ngx_stream_mrb_get_session_or_raise(mrb);

  return mrb_fixnum_value(ngx_inet_get_port(s->connection->sockaddr));
}

static mrb_value ngx_stream_mrb_proxy_protocol_addr(mrb_state *mrb, mrb_value self)
{
  ngx_stream_session_t *s = ngx_stream_mrb_get_session_or_raise(mrb);

#if (nginx_version >= 1017006)
  // nginx sets c->proxy_protocol only for a PROXY header that carries
  // addresses. It stays NULL on a listen without proxy_protocol and for the
  // headers "PROXY UNKNOWN" (version 1) and LOCAL, or one whose transport
  // or address family nginx does not read (version 2). The method then
  // returns nil, as Nginx::Var#proxy_protocol_addr does in HTTP code.
  if (s->connection->proxy_protocol == NULL) {
    return mrb_nil_value();
  }
  return mrb_str_new(mrb, (const char *)s->connection->proxy_protocol->src_addr.data,
                     s->connection->proxy_protocol->src_addr.len);
#else
  return mrb_str_new(mrb, (const char *)s->connection->proxy_protocol_addr.data,
                     s->connection->proxy_protocol_addr.len);
#endif
}

void ngx_stream_mrb_conn_class_init(mrb_state *mrb, struct RClass *class)
{
  struct RClass *class_conn;

  class_conn = mrb_define_class_under(mrb, class, "Connection", mrb->object_class);
  MRB_SET_INSTANCE_TT(class_conn, MRB_TT_DATA);
  mrb_define_method(mrb, class_conn, "initialize", ngx_stream_mrb_connection_init, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, class_conn, "upstream_server", ngx_stream_mrb_upstream_get_server, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_conn, "upstream_server=", ngx_stream_mrb_upstream_set_server, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, class_conn, "stream_status", ngx_stream_mrb_connection_get_status, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_conn, "stream_status=", ngx_stream_mrb_connection_status, MRB_ARGS_REQ(1));

  mrb_define_method(mrb, class_conn, "remote_ip", ngx_stream_mrb_remote_ip, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_conn, "remote_addr", ngx_stream_mrb_remote_ip, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_conn, "remote_port", ngx_stream_mrb_remote_port, MRB_ARGS_NONE());

  mrb_define_method(mrb, class_conn, "local_ip", ngx_stream_mrb_local_ip, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_conn, "local_addr", ngx_stream_mrb_local_ip, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_conn, "local_port", ngx_stream_mrb_local_port, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_conn, "local_ip_port", ngx_stream_mrb_local_ip_port, MRB_ARGS_NONE());

  mrb_define_method(mrb, class_conn, "proxy_protocol_ip", ngx_stream_mrb_proxy_protocol_addr, MRB_ARGS_NONE());
  mrb_define_method(mrb, class_conn, "proxy_protocol_addr", ngx_stream_mrb_proxy_protocol_addr, MRB_ARGS_NONE());

  mrb_define_class_method(mrb, class_conn, "local_ip", ngx_stream_mrb_local_ip, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class_conn, "local_addr", ngx_stream_mrb_local_ip, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class_conn, "local_port", ngx_stream_mrb_local_port, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class_conn, "local_ip_port", ngx_stream_mrb_local_ip_port, MRB_ARGS_NONE());

  mrb_define_class_method(mrb, class_conn, "remote_port", ngx_stream_mrb_remote_port, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class_conn, "remote_ip", ngx_stream_mrb_remote_ip, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class_conn, "remote_addr", ngx_stream_mrb_remote_ip, MRB_ARGS_NONE());

  mrb_define_class_method(mrb, class_conn, "proxy_protocol_ip", ngx_stream_mrb_proxy_protocol_addr, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class_conn, "proxy_protocol_addr", ngx_stream_mrb_proxy_protocol_addr, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class_conn, "stream_status", ngx_stream_mrb_connection_get_status, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class_conn, "stream_status=", ngx_stream_mrb_connection_status, MRB_ARGS_REQ(1));
}
