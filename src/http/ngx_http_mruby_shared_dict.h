/*
// ngx_http_mruby_shared_dict.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_HTTP_MRUBY_SHARED_DICT_H
#define NGX_HTTP_MRUBY_SHARED_DICT_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include <mruby.h>

/*
 * mruby_shared_dict and Nginx::SharedDict: zones of nginx's shared memory
 * with keys and values that the workers share (docs/proposals/archive/shared-dict.md).
 */

/*
 * The dictionaries of a configuration: the zones of its mruby_shared_dict
 * directives and what their methods need of its mrb_state. It lives in the
 * pool of the configuration, as long as the state.
 */
typedef struct {
  // the dictionaries, pointers to the ngx_mrb_shared_dict_t of
  // ngx_http_mruby_shared_dict.c
  ngx_array_t dicts;
  mrb_state *mrb;
  // Nginx::SharedDict and Nginx::SharedDict::FullError, registered with the
  // GC, so that a script that removes the constants leaves no pointer to a
  // class that is gone
  struct RClass *class_dict;
  struct RClass *class_full;
  // the symbol of the keyword argument of incr, set by the first directive
  mrb_sym sym_create;
} ngx_http_mruby_shared_dicts_t;

// Defines Nginx::SharedDict, without its method []
void ngx_mrb_shared_dict_class_init(mrb_state *mrb, struct RClass *class);

// Makes the dictionaries of a configuration, none yet, and defines
// Nginx::SharedDict[] of its state for them
ngx_http_mruby_shared_dicts_t *ngx_http_mruby_shared_dicts_create(ngx_conf_t *cf, mrb_state *mrb);

// The directive mruby_shared_dict NAME SIZE [evict]; of the http {} block
char *ngx_http_mruby_shared_dict(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);

#endif // NGX_HTTP_MRUBY_SHARED_DICT_H
