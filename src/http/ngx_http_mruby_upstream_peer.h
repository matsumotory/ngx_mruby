/*
// ngx_http_mruby_upstream_peer.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_HTTP_MRUBY_UPSTREAM_PEER_H
#define NGX_HTTP_MRUBY_UPSTREAM_PEER_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

/*
 * The hook on the peers of nginx's upstreams, and the deadline of
 * mruby_upstream_first_byte_timeout on it
 * (docs/proposals/archive/upstream-peer-hook.md).
 */

// The directive mruby_upstream_first_byte_timeout TIME; of a location
char *ngx_http_mruby_upstream_first_byte_timeout(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);

// Postconfiguration: installs the hook in the upstreams of the configuration
// when a directive uses it
ngx_int_t ngx_http_mruby_upstream_peer_hook(ngx_conf_t *cf);

#endif // NGX_HTTP_MRUBY_UPSTREAM_PEER_H
