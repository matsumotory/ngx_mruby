/*
// ngx_http_mruby_upstream_peer.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_http_mruby_upstream_peer.h"

#include "ngx_http_mruby_module.h"

/*
 * The peer of one request, between nginx's upstream and the peer that the
 * upstream block (or a module of it: keepalive, sticky, ...) made. It lives
 * in the pool of the request.
 */
typedef struct {
  // ident has the place of fd in ngx_connection_t: a debug log of nginx's
  // timers reads the fd from the data of an event
  ngx_http_request_t *request;
  ngx_http_upstream_t *upstream;
  void *data;
  ngx_socket_t ident;

  ngx_msec_t timeout;
  ngx_event_t deadline;
  // the deadline ended once after the request body was sent
  unsigned body_sent : 1;

  ngx_event_get_peer_pt original_get;
  ngx_event_free_peer_pt original_free;
  ngx_event_notify_peer_pt original_notify;
#if (NGX_SSL || NGX_COMPAT)
  ngx_event_set_peer_session_pt original_set_session;
  ngx_event_save_peer_session_pt original_save_session;
#endif
} ngx_http_mruby_upstream_peer_t;

static ngx_int_t ngx_http_mruby_upstream_peer_init(ngx_http_request_t *r, ngx_http_upstream_srv_conf_t *us);
static ngx_int_t ngx_http_mruby_upstream_peer_get(ngx_peer_connection_t *pc, void *data);
static void ngx_http_mruby_upstream_peer_free(ngx_peer_connection_t *pc, void *data, ngx_uint_t state);
static void ngx_http_mruby_upstream_peer_notify(ngx_peer_connection_t *pc, void *data, ngx_uint_t type);
#if (NGX_SSL || NGX_COMPAT)
static ngx_int_t ngx_http_mruby_upstream_peer_set_session(ngx_peer_connection_t *pc, void *data);
static void ngx_http_mruby_upstream_peer_save_session(ngx_peer_connection_t *pc, void *data);
#endif
static void ngx_http_mruby_upstream_peer_deadline(ngx_event_t *ev);
static ngx_int_t ngx_http_mruby_upstream_peer_log_handler(ngx_http_request_t *r);

char *ngx_http_mruby_upstream_first_byte_timeout(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;
  char *rv;

  rv = ngx_conf_set_msec_slot(cf, cmd, conf);
  if (rv != NGX_CONF_OK) {
    return rv;
  }

  if (mlcf->upstream_first_byte_timeout) {
    mmcf->uses_upstream_peer = 1;
  }

  return NGX_CONF_OK;
}

/*
 * Replaces the peer.init of every upstream of the configuration, after the
 * init_main_conf of all modules, in which the keepalive, sticky and zone
 * modules set theirs. An upstream {} block keeps the original in its server
 * configuration. An implicit one (an address in proxy_pass) has none, and
 * its original is always nginx's round robin; one that another module has
 * changed is left as it is.
 */
ngx_int_t ngx_http_mruby_upstream_peer_hook(ngx_conf_t *cf)
{
  ngx_uint_t i;
  ngx_http_handler_pt *h;
  ngx_http_upstream_srv_conf_t **uscfp;
  ngx_http_core_main_conf_t *cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
  ngx_http_upstream_main_conf_t *umcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_upstream_module);
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_srv_conf_t *mscf;

  if (!mmcf->uses_upstream_peer) {
    return NGX_OK;
  }

  uscfp = umcf->upstreams.elts;

  for (i = 0; i < umcf->upstreams.nelts; i++) {
    if (uscfp[i]->srv_conf) {
      mscf = ngx_http_conf_upstream_srv_conf(uscfp[i], ngx_http_mruby_module);
      mscf->upstream_peer_init = uscfp[i]->peer.init;
    } else if (uscfp[i]->peer.init != ngx_http_upstream_init_round_robin_peer) {
      ngx_log_error(NGX_LOG_WARN, cf->log, 0,
                    "mruby_upstream_first_byte_timeout has no effect on the upstream \"%V\" of %s:%ui, "
                    "whose peers another module makes",
                    &uscfp[i]->host, uscfp[i]->file_name, uscfp[i]->line);
      continue;
    }
    uscfp[i]->peer.init = ngx_http_mruby_upstream_peer_init;
  }

  h = ngx_array_push(&cmcf->phases[NGX_HTTP_LOG_PHASE].handlers);
  if (h == NULL) {
    return NGX_ERROR;
  }
  *h = ngx_http_mruby_upstream_peer_log_handler;

  return NGX_OK;
}

static ngx_int_t ngx_http_mruby_upstream_peer_init(ngx_http_request_t *r, ngx_http_upstream_srv_conf_t *us)
{
  ngx_int_t rc;
  ngx_http_upstream_t *u = r->upstream;
  ngx_http_mruby_upstream_peer_t *p;
  ngx_http_mruby_srv_conf_t *mscf;
  ngx_http_mruby_loc_conf_t *mlcf;

  if (us->srv_conf) {
    mscf = ngx_http_conf_upstream_srv_conf(us, ngx_http_mruby_module);
    rc = mscf->upstream_peer_init(r, us);
  } else {
    rc = ngx_http_upstream_init_round_robin_peer(r, us);
  }
  if (rc != NGX_OK) {
    return rc;
  }

  mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);
  if (mlcf->upstream_first_byte_timeout == 0) {
    return NGX_OK;
  }

  p = ngx_pcalloc(r->pool, sizeof(ngx_http_mruby_upstream_peer_t));
  if (p == NULL) {
    return NGX_ERROR;
  }

  p->request = r;
  p->upstream = u;
  p->data = u->peer.data;
  p->ident = (ngx_socket_t)-1;
  p->timeout = mlcf->upstream_first_byte_timeout;
  p->deadline.handler = ngx_http_mruby_upstream_peer_deadline;
  p->deadline.data = p;
  p->deadline.log = r->connection->log;

  p->original_get = u->peer.get;
  p->original_free = u->peer.free;
  u->peer.data = p;
  u->peer.get = ngx_http_mruby_upstream_peer_get;
  u->peer.free = ngx_http_mruby_upstream_peer_free;

  // a function that the peer does not have stays NULL
  if (u->peer.notify) {
    p->original_notify = u->peer.notify;
    u->peer.notify = ngx_http_mruby_upstream_peer_notify;
  }

  // the condition under which nginx declares the two: with --with-compat, an
  // nginx that has SSL loads a module that was built without it
#if (NGX_SSL || NGX_COMPAT)
  if (u->peer.set_session) {
    p->original_set_session = u->peer.set_session;
    u->peer.set_session = ngx_http_mruby_upstream_peer_set_session;
  }
  if (u->peer.save_session) {
    p->original_save_session = u->peer.save_session;
    u->peer.save_session = ngx_http_mruby_upstream_peer_save_session;
  }
#endif

  return NGX_OK;
}

// nginx calls it at the start of each attempt
static ngx_int_t ngx_http_mruby_upstream_peer_get(ngx_peer_connection_t *pc, void *data)
{
  ngx_http_mruby_upstream_peer_t *p = data;
  ngx_int_t rc;

  rc = p->original_get(pc, p->data);

  // NGX_DONE: a connection of the keepalive cache
  if (rc == NGX_OK || rc == NGX_DONE) {
    ngx_add_timer(&p->deadline, p->timeout);
  }

  return rc;
}

// nginx calls it at the end of each attempt, and at the end of the request
// when an attempt is open, so that no timer is left when the pool of the
// request, with the event, is destroyed
static void ngx_http_mruby_upstream_peer_free(ngx_peer_connection_t *pc, void *data, ngx_uint_t state)
{
  ngx_http_mruby_upstream_peer_t *p = data;

  if (p->deadline.timer_set) {
    ngx_del_timer(&p->deadline);
  }

  p->original_free(pc, p->data, state);
}

static void ngx_http_mruby_upstream_peer_notify(ngx_peer_connection_t *pc, void *data, ngx_uint_t type)
{
  ngx_http_mruby_upstream_peer_t *p = data;

  p->original_notify(pc, p->data, type);
}

#if (NGX_SSL || NGX_COMPAT)

static ngx_int_t ngx_http_mruby_upstream_peer_set_session(ngx_peer_connection_t *pc, void *data)
{
  ngx_http_mruby_upstream_peer_t *p = data;

  return p->original_set_session(pc, p->data);
}

static void ngx_http_mruby_upstream_peer_save_session(ngx_peer_connection_t *pc, void *data)
{
  ngx_http_mruby_upstream_peer_t *p = data;

  p->original_save_session(pc, p->data);
}

#endif

/*
 * The time of the attempt has ended. Without a response header, the attempt
 * ends as at a timeout of nginx: the handler of the connection's read event
 * (ngx_http_upstream_handler, or ngx_ssl_handshake_handler during the TLS
 * handshake) finds the event timed out, and nginx gives the attempt up with
 * NGX_HTTP_UPSTREAM_FT_TIMEOUT.
 */
static void ngx_http_mruby_upstream_peer_deadline(ngx_event_t *ev)
{
  ngx_http_mruby_upstream_peer_t *p = ev->data;
  ngx_http_request_t *r = p->request;
  ngx_http_upstream_t *u = p->upstream;
  ngx_connection_t *c = u->peer.connection;

  if (u->state->header_time != (ngx_msec_t)-1 || c == NULL) {
    return;
  }

  /*
   * While nginx passes the request body on as the client sends it, the
   * client may be what is slow: the time starts again, and once more after
   * the body is sent.
   */
  if (r->request_body_no_buffering && u->request_sent && !p->body_sent) {
    p->body_sent = u->request_body_sent;
    ngx_add_timer(ev, p->timeout);
    return;
  }

  ngx_http_set_log_request(c->log, r);
  ngx_log_error(NGX_LOG_INFO, c->log, 0, "mruby_upstream_first_byte_timeout: no response header within %M ms",
                p->timeout);

  // the handler of the TLS handshake reads it from the write event
  c->read->timedout = 1;
  c->write->timedout = 1;

  // the request may be gone after it
  c->read->handler(c->read);
}

/*
 * nginx makes the peers of an address that it resolves at request time with
 * ngx_http_upstream_create_round_robin_peer, which no module can wrap: says
 * that the request had no deadline.
 */
static ngx_int_t ngx_http_mruby_upstream_peer_log_handler(ngx_http_request_t *r)
{
  ngx_http_upstream_t *u = r->upstream;
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);

  if (mlcf->upstream_first_byte_timeout && u && u->upstream == NULL && u->peer.get) {
    ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                  "mruby_upstream_first_byte_timeout has no effect on an upstream whose address "
                  "nginx takes from a variable or resolves at request time");
  }

  return NGX_OK;
}
