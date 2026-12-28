/*
// ngx_mruby_upstream.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_MRUBY_UPSTREAM_H
#define NGX_MRUBY_UPSTREAM_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <ngx_event_connect.h>

#include <mruby.h>

/*
// The part of Nginx::Upstream#server= (http) and
// Nginx::Stream::Connection#upstream_server= (stream) that does not depend on
// the protocol: the checks of the string, its parse, where the server is kept,
// and how a request gets it. Below, a request is an ngx_http_request_t or an
// ngx_stream_session_t, and an upstream is an ngx_http_upstream_srv_conf_t or
// an ngx_stream_upstream_srv_conf_t; both are compared only as pointers.
//
// A setter sets the server for the request that calls it, and for the later
// requests of the worker that set none. The round-robin peer of the upstream
// is shared by every request of the worker, and nginx reads its address when
// it connects, which can be long after the handler ran, and again through
// pc->sockaddr when a keepalive module keeps the connection. A setter
// therefore changes neither the peer nor an address that a request may use:
//
// - it keeps the server in the pool of the request (ngx_mrb_upstream_choice_t)
//   and a copy for the later requests in the configuration
//   (ngx_mrb_upstream_server_store_t);
// - when the worker sets a server of the upstream for the first time, it
//   replaces the peer.init of the upstream with one that calls the original
//   and then ngx_mrb_upstream_peer_wrap(), so that each request that uses the
//   upstream from then on connects to the server that it set, or to its own
//   copy of the last one.
//
// Each setter keeps what depends on its protocol: the check of an upstream
// with a zone, whose peers are in shared memory that every worker reads, its
// own peer.init, and what it does when an allocation fails (http logs and
// returns nil, stream raises). It calls, in this order:
//
//   ngx_mrb_upstream_check_server(mrb, server);
//   (its own check of an upstream with a zone)
//   rc = ngx_mrb_upstream_parse_server(mrb, pool, server, default_port, &u);
//   if (rc == NGX_DECLINED) {
//     ngx_mrb_upstream_raise_host_name(mrb, server);
//   }
//   if (rc != NGX_OK) {
//     (allocation failure)
//   }
//   store = ngx_mrb_upstream_server_save(&list, conf_pool, pool, request, us, &u);
//   if (store == NULL) {
//     (allocation failure)
//   }
//   if (store->original_init == NULL) {
//     (keep the peer.init of us in it, and set its own)
//   }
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

/*
// Raises ArgumentError when server (a String) is empty, is
// NGX_MRB_UPSTREAM_SERVER_MAX bytes or longer, or holds a NUL byte.
*/
void ngx_mrb_upstream_check_server(mrb_state *mrb, mrb_value server);

/*
// Parses server (a String that passed ngx_mrb_upstream_check_server) into u
// with ngx_parse_url and no_resolve, from a copy in pool. default_port is the
// port of a string without one. Returns NGX_ERROR, before it parses, when the
// copy cannot be allocated, NGX_OK when u holds at least one address, and
// NGX_DECLINED for a host name, which no_resolve leaves without an address.
// Raises ArgumentError for a string that nginx cannot read as an address, and
// RuntimeError when nginx fails while it reads the string.
*/
ngx_int_t ngx_mrb_upstream_parse_server(mrb_state *mrb, ngx_pool_t *pool, mrb_value server, in_port_t default_port,
                                        ngx_url_t *u);

/* Raises the ArgumentError of a setter for a host name. */
void ngx_mrb_upstream_raise_host_name(mrb_state *mrb, mrb_value server);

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

#endif /* NGX_MRUBY_UPSTREAM_H */
