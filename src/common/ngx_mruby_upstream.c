/*
// ngx_mruby_upstream.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

/*
// The checks, the parse, the storage and the peer that Nginx::Upstream#server=
// (src/http/ngx_http_mruby_upstream.c) and
// Nginx::Stream::Connection#upstream_server=
// (src/stream/ngx_stream_mruby_connection.c) share. See ngx_mruby_upstream.h.
*/

#include "ngx_mruby_upstream.h"

#include <mruby/string.h>

void ngx_mrb_upstream_check_server(mrb_state *mrb, mrb_value server)
{
  if (RSTRING_LEN(server) <= 0 || (size_t)RSTRING_LEN(server) >= NGX_MRB_UPSTREAM_SERVER_MAX) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "invalid upstream server (empty or too long)");
  }
  if (ngx_strlchr((u_char *)RSTRING_PTR(server), (u_char *)RSTRING_END(server), '\0') != NULL) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "invalid upstream server (contains a NUL byte)");
  }
}

ngx_int_t ngx_mrb_upstream_parse_server(mrb_state *mrb, ngx_pool_t *pool, mrb_value server, in_port_t default_port,
                                        ngx_url_t *u)
{
  u_char *serverp;

  serverp = ngx_palloc(pool, RSTRING_LEN(server) + 1);
  if (serverp == NULL) {
    return NGX_ERROR;
  }
  ngx_cpystrn(serverp, (u_char *)RSTRING_PTR(server), RSTRING_LEN(server) + 1);

  ngx_memzero(u, sizeof(ngx_url_t));
  u->url.data = serverp;
  u->url.len = RSTRING_LEN(server);
  u->default_port = default_port;
  u->no_resolve = 1;

  if (ngx_parse_url(pool, u) != NGX_OK) {
    if (u->err) {
      mrb_raisef(mrb, E_ARGUMENT_ERROR, "%S in upstream %S", mrb_str_new_cstr(mrb, u->err), server);
    }
    mrb_raisef(mrb, E_RUNTIME_ERROR, "could not parse upstream server %S", server);
  }
  // With no_resolve, nginx accepts a host name and gives it no address.
  return u->naddrs == 0 ? NGX_DECLINED : NGX_OK;
}

void ngx_mrb_upstream_raise_host_name(mrb_state *mrb, mrb_value server)
{
  mrb_raisef(mrb, E_ARGUMENT_ERROR, "upstream server %S is not an IP address or a unix: path", server);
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
