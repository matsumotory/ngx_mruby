/*
// ngx_http_mruby_event.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_HTTP_MRUBY_EVENT_H
#define NGX_HTTP_MRUBY_EVENT_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include <mruby.h>

#include "../common/ngx_mruby_code.h"

/*
 * The SSE event filter: mruby_output_event_filter{,_code}, Nginx::Filter::Event
 * and the variables $mruby_event_* (docs/proposals/archive/sse-event-filter.md has
 * the design, docs/proposals/archive/sse-event-edit.md that of the parameter
 * change, docs/directives and docs/class_and_method the specification).
 */

// The longest event name that the filter keeps, in bytes: a listed name is at
// most this long, and the variables give a longer name cut to this length.
#define NGX_HTTP_MRUBY_EVENT_NAME_MAX 256

// The settings of the directive (the event_filter of a location configuration)
typedef struct ngx_http_mruby_event_conf_s {
  // the listed event names (ngx_str_t)
  ngx_array_t *events;
  // the largest data of a listed event that Ruby gets, in bytes
  size_t max_size;
  // the form of the directive, which picks the code of the location
  code_type_t form;
  // "message", the name of an event without an event field, is listed
  unsigned message : 1;
  // change: the code runs before its event goes on, and may change the stream
  unsigned change : 1;
  // on_error=pass: an event that the filter cannot check goes on as it came;
  // otherwise it stops the response (on_error=stop)
  unsigned pass_unchecked : 1;
} ngx_http_mruby_event_conf_t;

char *ngx_http_mruby_event_filter_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
ngx_int_t ngx_http_mruby_event_add_variables(ngx_conf_t *cf);
void ngx_http_mruby_event_filter_init(void);
void ngx_mrb_event_class_init(mrb_state *mrb, struct RClass *class);

// Runs the code of the event filter of the location of r once, in the form
// form (ngx_http_mruby_module.c). NGX_ERROR when the code raised.
ngx_int_t ngx_http_mruby_event_filter_run(ngx_http_request_t *r, code_type_t form);

// Ends the response of the upstream before it is read to its end: nginx then
// sends the last buffer of the request.
void ngx_http_mruby_end_upstream(ngx_http_request_t *r);

#endif // NGX_HTTP_MRUBY_EVENT_H
