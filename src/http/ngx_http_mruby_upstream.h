/*
// ngx_http_mruby_upstream.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_HTTP_MRUBY_UPSTREAM_H
#define NGX_HTTP_MRUBY_UPSTREAM_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#if (nginx_version > 1007999)
#define NGX_USE_MRUBY_UPSTREAM
#endif

#ifdef NGX_USE_MRUBY_UPSTREAM

#include <mruby.h>

void ngx_mrb_upstream_class_init(mrb_state *mrb, struct RClass *class);

/*
 * The part of Nginx::Upstream#server= (http) and
 * Nginx::Stream::Connection#upstream_server= (stream) that does not depend on
 * the protocol. Below, a request is an ngx_http_request_t or an
 * ngx_stream_session_t, and an upstream is an ngx_http_upstream_srv_conf_t or
 * an ngx_stream_upstream_srv_conf_t; both are compared only as pointers.
 *
 * A setter sets the server for the request that calls it, and for the later
 * requests of the worker that set none. The round-robin peer of the upstream
 * is shared by every request of the worker, and nginx reads its address when
 * it connects, which can be long after the handler ran, and again through
 * pc->sockaddr when a keepalive module keeps the connection. A setter
 * therefore changes neither the peer nor an address that a request may use:
 *
 * - it keeps the server in the pool of the request (ngx_mrb_upstream_choice_t)
 *   and a copy for the later requests in the configuration
 *   (ngx_mrb_upstream_server_store_t);
 * - when the worker sets a server of the upstream for the first time, it
 *   replaces the peer.init of the upstream with one that calls the original
 *   and then ngx_mrb_upstream_peer_wrap(), so that each request that uses the
 *   upstream from then on connects to the server that it set, or to its own
 *   copy of the last one.
 *
 * An upstream with a zone is not supported: its peers are in shared memory.
 */

/* A server string must be shorter than this, in bytes. */
#define NGX_MRB_UPSTREAM_SERVER_MAX 256

typedef struct ngx_mrb_upstream_server_store_s ngx_mrb_upstream_server_store_t;

/* The server that the worker set last for an upstream. One per upstream, in
 * the pool of its configuration, so that repeated calls do not accumulate. */
struct ngx_mrb_upstream_server_store_s {
  ngx_mrb_upstream_server_store_t *next;
  void *us;
  /* the peer.init that the setter replaced, NULL until it does */
  void (*original_init)(void);
  ngx_sockaddr_t sockaddr;
  socklen_t socklen;
  size_t name_len;
  u_char name[NGX_MRB_UPSTREAM_SERVER_MAX];
};

/* A server that a request set. */
typedef struct {
  void *request;
  void *us;
  struct sockaddr *sockaddr;
  socklen_t socklen;
  ngx_str_t name;
} ngx_mrb_upstream_choice_t;

/* The entry of the upstream in the list, or NULL when the worker has not set
 * a server of it. */
ngx_mrb_upstream_server_store_t *ngx_mrb_upstream_store_find(ngx_mrb_upstream_server_store_t *list, void *us);

/* The server that the request set last for the upstream, or else the last one
 * that another request with the same pool set: a subrequest has the pool of
 * its main request. NULL when there is none. */
ngx_mrb_upstream_choice_t *ngx_mrb_upstream_choice_find(ngx_pool_t *pool, void *request, void *us);

/* Keeps the name and the first address of u, which are in pool, for the
 * request, and a copy of them for the later requests in the entry of the
 * upstream, which is made from conf_pool when the list has none. Returns the
 * entry, or NULL when an allocation failed and nothing changed. */
ngx_mrb_upstream_server_store_t *ngx_mrb_upstream_server_save(ngx_mrb_upstream_server_store_t **list,
                                                              ngx_pool_t *conf_pool, ngx_pool_t *pool, void *request,
                                                              void *us, ngx_url_t *u);

/* Puts a peer in front of the one that the original peer.init made in pc. For
 * the balancer, the round-robin peer has the address of choice, or of a copy
 * of store when choice is NULL, in place of its own; sockaddr and socklen
 * point to its fields. */
ngx_int_t ngx_mrb_upstream_peer_wrap(ngx_peer_connection_t *pc, ngx_pool_t *pool, struct sockaddr **sockaddr,
                                     socklen_t *socklen, ngx_mrb_upstream_choice_t *choice,
                                     ngx_mrb_upstream_server_store_t *store);

#ifdef NGX_HTTP_MRUBY_UPSTREAM_C

/* reference from src/http/modules/ngx_http_upstream_keepalive_module.c */

/*
 * Copyright (C) Maxim Dounin
 * Copyright (C) Nginx, Inc.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

typedef struct {
  ngx_uint_t max_cached;

  ngx_queue_t cache;
  ngx_queue_t free;

  ngx_http_upstream_init_pt original_init_upstream;
  ngx_http_upstream_init_peer_pt original_init_peer;

} __ngx_http_upstream_keepalive_srv_conf_t;

typedef struct {
  __ngx_http_upstream_keepalive_srv_conf_t *conf;

  ngx_http_upstream_t *upstream;

  void *data;

  ngx_event_get_peer_pt original_get_peer;
  ngx_event_free_peer_pt original_free_peer;
  ngx_event_notify_peer_pt original_notify;

#if (NGX_SSL || NGX_COMPAT)
  ngx_event_set_peer_session_pt original_set_session;
  ngx_event_save_peer_session_pt original_save_session;
#endif

} __ngx_http_upstream_keepalive_peer_data_t;

typedef struct {
  __ngx_http_upstream_keepalive_srv_conf_t *conf;

  ngx_queue_t queue;
  ngx_connection_t *connection;

  socklen_t socklen;
  u_char sockaddr[NGX_SOCKADDRLEN];

} __ngx_http_upstream_keepalive_cache_t;

static ngx_int_t __ngx_http_upstream_init_keepalive_peer(ngx_http_request_t *r, ngx_http_upstream_srv_conf_t *us);
static ngx_int_t __ngx_http_upstream_get_keepalive_peer(ngx_peer_connection_t *pc, void *data);
static void __ngx_http_upstream_free_keepalive_peer(ngx_peer_connection_t *pc, void *data, ngx_uint_t state);
static void __ngx_http_upstream_notify_keepalive_peer(ngx_peer_connection_t *pc, void *data, ngx_uint_t type);

static void __ngx_http_upstream_keepalive_dummy_handler(ngx_event_t *ev);
static void __ngx_http_upstream_keepalive_close_handler(ngx_event_t *ev);
static void __ngx_http_upstream_keepalive_close(ngx_connection_t *c);

#if (NGX_SSL || NGX_COMPAT)
static ngx_int_t __ngx_http_upstream_keepalive_set_session(ngx_peer_connection_t *pc, void *data);
static void __ngx_http_upstream_keepalive_save_session(ngx_peer_connection_t *pc, void *data);
#endif

static void *__ngx_http_upstream_keepalive_create_conf(ngx_conf_t *cf);
static char *__ngx_http_upstream_keepalive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);

static ngx_command_t __ngx_http_upstream_keepalive_commands[] = {

    {ngx_string("mruby_upstream_keepalive"), NGX_HTTP_UPS_CONF | NGX_CONF_TAKE1, __ngx_http_upstream_keepalive,
     NGX_HTTP_SRV_CONF_OFFSET, 0, NULL},

    ngx_null_command};

static ngx_http_module_t __ngx_http_upstream_keepalive_module_ctx = {
    NULL, /* preconfiguration */
    NULL, /* postconfiguration */

    NULL, /* create main configuration */
    NULL, /* init main configuration */

    __ngx_http_upstream_keepalive_create_conf, /* create server configuration */
    NULL,                                      /* merge server configuration */

    NULL, /* create location configuration */
    NULL  /* merge location configuration */
};

ngx_module_t __ngx_http_upstream_keepalive_module = {NGX_MODULE_V1,
                                                     &__ngx_http_upstream_keepalive_module_ctx, /* module context */
                                                     __ngx_http_upstream_keepalive_commands,    /* module directives */
                                                     NGX_HTTP_MODULE,                           /* module type */
                                                     NULL,                                      /* init master */
                                                     NULL,                                      /* init module */
                                                     NULL,                                      /* init process */
                                                     NULL,                                      /* init thread */
                                                     NULL,                                      /* exit thread */
                                                     NULL,                                      /* exit process */
                                                     NULL,                                      /* exit master */
                                                     NGX_MODULE_V1_PADDING};

static ngx_int_t __ngx_http_upstream_init_keepalive(ngx_conf_t *cf, ngx_http_upstream_srv_conf_t *us)
{
  ngx_uint_t i;
  __ngx_http_upstream_keepalive_srv_conf_t *kcf;
  __ngx_http_upstream_keepalive_cache_t *cached;

  ngx_log_debug0(NGX_LOG_DEBUG_HTTP, cf->log, 0, "init keepalive");

  kcf = ngx_http_conf_upstream_srv_conf(us, __ngx_http_upstream_keepalive_module);

  if (kcf->original_init_upstream(cf, us) != NGX_OK) {
    return NGX_ERROR;
  }

  kcf->original_init_peer = us->peer.init;

  us->peer.init = __ngx_http_upstream_init_keepalive_peer;

  /* allocate cache items and add to free queue */

  cached = ngx_pcalloc(cf->pool, sizeof(__ngx_http_upstream_keepalive_cache_t) * kcf->max_cached);
  if (cached == NULL) {
    return NGX_ERROR;
  }

  ngx_queue_init(&kcf->cache);
  ngx_queue_init(&kcf->free);

  for (i = 0; i < kcf->max_cached; i++) {
    ngx_queue_insert_head(&kcf->free, &cached[i].queue);
    cached[i].conf = kcf;
  }

  return NGX_OK;
}

static ngx_int_t __ngx_http_upstream_init_keepalive_peer(ngx_http_request_t *r, ngx_http_upstream_srv_conf_t *us)
{
  __ngx_http_upstream_keepalive_peer_data_t *kp;
  __ngx_http_upstream_keepalive_srv_conf_t *kcf;

  ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "init keepalive peer");

  kcf = ngx_http_conf_upstream_srv_conf(us, __ngx_http_upstream_keepalive_module);

  kp = ngx_palloc(r->pool, sizeof(__ngx_http_upstream_keepalive_peer_data_t));
  if (kp == NULL) {
    return NGX_ERROR;
  }

  if (kcf->original_init_peer(r, us) != NGX_OK) {
    return NGX_ERROR;
  }

  kp->conf = kcf;
  kp->upstream = r->upstream;
  kp->data = r->upstream->peer.data;
  kp->original_get_peer = r->upstream->peer.get;
  kp->original_free_peer = r->upstream->peer.free;

  r->upstream->peer.data = kp;
  r->upstream->peer.get = __ngx_http_upstream_get_keepalive_peer;
  r->upstream->peer.free = __ngx_http_upstream_free_keepalive_peer;

  /* a function that the peer does not have stays NULL, here and below */
  if (r->upstream->peer.notify) {
    kp->original_notify = r->upstream->peer.notify;
    r->upstream->peer.notify = __ngx_http_upstream_notify_keepalive_peer;
  }

  /*
   * The condition under which ngx_event_connect.h declares the two fields.
   * NGX_HTTP_SSL is not the same: with --with-compat, an nginx that has SSL
   * also loads a module that was configured without it.
   */
#if (NGX_SSL || NGX_COMPAT)
  if (r->upstream->peer.set_session) {
    kp->original_set_session = r->upstream->peer.set_session;
    r->upstream->peer.set_session = __ngx_http_upstream_keepalive_set_session;
  }
  if (r->upstream->peer.save_session) {
    kp->original_save_session = r->upstream->peer.save_session;
    r->upstream->peer.save_session = __ngx_http_upstream_keepalive_save_session;
  }
#endif

  return NGX_OK;
}

static ngx_int_t __ngx_http_upstream_get_keepalive_peer(ngx_peer_connection_t *pc, void *data)
{
  __ngx_http_upstream_keepalive_peer_data_t *kp = data;
  __ngx_http_upstream_keepalive_cache_t *item;

  ngx_int_t rc;
  ngx_queue_t *q, *cache;
  ngx_connection_t *c;

  ngx_log_debug0(NGX_LOG_DEBUG_HTTP, pc->log, 0, "get keepalive peer");

  /* ask balancer */

  rc = kp->original_get_peer(pc, kp->data);

  if (rc != NGX_OK) {
    return rc;
  }

  /* search cache for suitable connection */

  cache = &kp->conf->cache;

  for (q = ngx_queue_head(cache); q != ngx_queue_sentinel(cache); q = ngx_queue_next(q)) {
    item = ngx_queue_data(q, __ngx_http_upstream_keepalive_cache_t, queue);
    c = item->connection;

    if (ngx_memn2cmp((u_char *)&item->sockaddr, (u_char *)pc->sockaddr, item->socklen, pc->socklen) == 0) {
      ngx_queue_remove(q);
      ngx_queue_insert_head(&kp->conf->free, q);

      ngx_log_debug1(NGX_LOG_DEBUG_HTTP, pc->log, 0, "get keepalive peer: using connection %p", c);

      c->idle = 0;
      c->sent = 0;
      c->log = pc->log;
      c->read->log = pc->log;
      c->write->log = pc->log;
      c->pool->log = pc->log;

      pc->connection = c;
      pc->cached = 1;

      return NGX_DONE;
    }
  }

  return NGX_OK;
}

static void __ngx_http_upstream_free_keepalive_peer(ngx_peer_connection_t *pc, void *data, ngx_uint_t state)
{
  __ngx_http_upstream_keepalive_peer_data_t *kp = data;
  __ngx_http_upstream_keepalive_cache_t *item;

  ngx_queue_t *q;
  ngx_connection_t *c;
  ngx_http_upstream_t *u;

  ngx_log_debug0(NGX_LOG_DEBUG_HTTP, pc->log, 0, "free keepalive peer");

  /* cache valid connections */

  u = kp->upstream;
  c = pc->connection;

  if (state & NGX_PEER_FAILED || c == NULL || c->read->eof || c->read->error || c->read->timedout || c->write->error ||
      c->write->timedout) {
    goto invalid;
  }

  if (!u->keepalive) {
    goto invalid;
  }

  if (!u->request_body_sent) {
    goto invalid;
  }

  /* no later request comes to a worker that is ending */
  if (ngx_terminate || ngx_exiting) {
    goto invalid;
  }

#if (NGX_SSL || NGX_COMPAT) && !(NGX_HTTP_SSL)
  /*
   * The field c->ssl exists under NGX_SSL || NGX_COMPAT, but
   * __ngx_http_upstream_keepalive_close shuts an SSL connection down only
   * under NGX_HTTP_SSL, where ngx_ssl_shutdown is compiled in. A module built
   * without it, for example with --with-compat and without
   * --with-http_ssl_module and then loaded into an nginx that has SSL, cannot
   * free the SSL object of a cached connection. Do not keep such a connection;
   * nginx closes it, with the SSL object, on the invalid path instead.
   */
  if (c->ssl) {
    goto invalid;
  }
#endif

  if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
    goto invalid;
  }

  ngx_log_debug1(NGX_LOG_DEBUG_HTTP, pc->log, 0, "free keepalive peer: saving connection %p", c);

  if (ngx_queue_empty(&kp->conf->free)) {

    q = ngx_queue_last(&kp->conf->cache);
    ngx_queue_remove(q);

    item = ngx_queue_data(q, __ngx_http_upstream_keepalive_cache_t, queue);

    __ngx_http_upstream_keepalive_close(item->connection);

  } else {
    q = ngx_queue_head(&kp->conf->free);
    ngx_queue_remove(q);

    item = ngx_queue_data(q, __ngx_http_upstream_keepalive_cache_t, queue);
  }

  item->connection = c;
  ngx_queue_insert_head(&kp->conf->cache, q);

  pc->connection = NULL;

  /* proxy_limit_rate stops reading until its timer: neither is for the next
   * request on the connection */
  c->read->delayed = 0;
  if (c->read->timer_set) {
    ngx_del_timer(c->read);
  }
  if (c->write->timer_set) {
    ngx_del_timer(c->write);
  }

  c->write->handler = __ngx_http_upstream_keepalive_dummy_handler;
  c->read->handler = __ngx_http_upstream_keepalive_close_handler;

  c->data = item;
  c->idle = 1;
  c->log = ngx_cycle->log;
  c->read->log = ngx_cycle->log;
  c->write->log = ngx_cycle->log;
  c->pool->log = ngx_cycle->log;

  item->socklen = pc->socklen;
  ngx_memcpy(&item->sockaddr, pc->sockaddr, pc->socklen);

  if (c->read->ready) {
    __ngx_http_upstream_keepalive_close_handler(c->read);
  }

invalid:

  kp->original_free_peer(pc, kp->data, state);
}

static void __ngx_http_upstream_notify_keepalive_peer(ngx_peer_connection_t *pc, void *data, ngx_uint_t type)
{
  __ngx_http_upstream_keepalive_peer_data_t *kp = data;

  kp->original_notify(pc, kp->data, type);
}

static void __ngx_http_upstream_keepalive_dummy_handler(ngx_event_t *ev)
{
  ngx_log_debug0(NGX_LOG_DEBUG_HTTP, ev->log, 0, "keepalive dummy handler");
}

static void __ngx_http_upstream_keepalive_close_handler(ngx_event_t *ev)
{
  __ngx_http_upstream_keepalive_srv_conf_t *conf;
  __ngx_http_upstream_keepalive_cache_t *item;

  int n;
  char buf[1];
  ngx_connection_t *c;

  ngx_log_debug0(NGX_LOG_DEBUG_HTTP, ev->log, 0, "keepalive close handler");

  c = ev->data;

  if (c->close) {
    goto close;
  }

  n = recv(c->fd, buf, 1, MSG_PEEK);

  if (n == -1 && ngx_socket_errno == NGX_EAGAIN) {
    ev->ready = 0;

    if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
      goto close;
    }

    return;
  }

close:

  item = c->data;
  conf = item->conf;

  __ngx_http_upstream_keepalive_close(c);

  ngx_queue_remove(&item->queue);
  ngx_queue_insert_head(&conf->free, &item->queue);
}

static void __ngx_http_upstream_keepalive_close(ngx_connection_t *c)
{

#if (NGX_HTTP_SSL)

  if (c->ssl) {
    c->ssl->no_wait_shutdown = 1;
    c->ssl->no_send_shutdown = 1;

    if (ngx_ssl_shutdown(c) == NGX_AGAIN) {
      c->ssl->handler = __ngx_http_upstream_keepalive_close;
      return;
    }
  }

#endif

  ngx_destroy_pool(c->pool);
  ngx_close_connection(c);
}

#if (NGX_SSL || NGX_COMPAT)

static ngx_int_t __ngx_http_upstream_keepalive_set_session(ngx_peer_connection_t *pc, void *data)
{
  __ngx_http_upstream_keepalive_peer_data_t *kp = data;

  return kp->original_set_session(pc, kp->data);
}

static void __ngx_http_upstream_keepalive_save_session(ngx_peer_connection_t *pc, void *data)
{
  __ngx_http_upstream_keepalive_peer_data_t *kp = data;

  kp->original_save_session(pc, kp->data);
  return;
}

#endif

void *__ngx_http_upstream_keepalive_create_conf(ngx_conf_t *cf)
{
  __ngx_http_upstream_keepalive_srv_conf_t *conf;

  conf = ngx_pcalloc(cf->pool, sizeof(__ngx_http_upstream_keepalive_srv_conf_t));
  if (conf == NULL) {
    return NULL;
  }

  /*
   * set by ngx_pcalloc():
   *
   *     conf->original_init_upstream = NULL;
   *     conf->original_init_peer = NULL;
   */

  conf->max_cached = 1;

  return conf;
}

static char *__ngx_http_upstream_keepalive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_upstream_srv_conf_t *uscf;
  __ngx_http_upstream_keepalive_srv_conf_t *kcf = conf;

  ngx_int_t n;
  ngx_str_t *value;

  uscf = ngx_http_conf_get_module_srv_conf(cf, ngx_http_upstream_module);

  if (kcf->original_init_upstream) {
    return "is duplicate";
  }

  kcf->original_init_upstream =
      uscf->peer.init_upstream ? uscf->peer.init_upstream : ngx_http_upstream_init_round_robin;

  uscf->peer.init_upstream = __ngx_http_upstream_init_keepalive;

  /* read options */

  value = cf->args->elts;

  n = ngx_atoi(value[1].data, value[1].len);

  if (n == NGX_ERROR || n == 0) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "invalid value \"%V\" in \"%V\" directive", &value[1], &cmd->name);
    return NGX_CONF_ERROR;
  }

  kcf->max_cached = n;

  return NGX_CONF_OK;
}

#endif // NGX_HTTP_MRUBY_UPSTREAM_C
#endif // NGX_USE_MRUBY_UPSTREAM

#endif // NGX_HTTP_MRUBY_UPSTREAM_H
