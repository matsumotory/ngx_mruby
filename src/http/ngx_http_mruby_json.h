/*
// ngx_http_mruby_json.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_HTTP_MRUBY_JSON_H
#define NGX_HTTP_MRUBY_JSON_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include <mruby.h>

/*
 * Nginx::Request#body_json: one value of the JSON request body, read in C
 * from the buffers or the temporary file of the body, without a Ruby String
 * of the whole body (docs/proposals/archive/json-body-read.md).
 */

// the index of the top-level members of a request body (ngx_http_mruby_json.c)
struct ngx_http_mrb_json_index_s;

void ngx_mrb_json_class_init(mrb_state *mrb, struct RClass *class);

/*
 * Nginx::Filter::Event#json(*path), with the arguments of the method call
 * that runs: the value at the path of the JSON text of len bytes at data, the
 * data of an event (src/http/ngx_http_mruby_event.c). *slot keeps the result
 * of the check of the whole text between the calls of one event: it is
 * allocated from the pool of r when it is NULL, and the text is checked again
 * when fresh is set (the first call for an event). Raises as body_json does.
 */
mrb_value ngx_mrb_json_event_value(mrb_state *mrb, ngx_http_request_t *r, u_char *data, size_t len,
                                   struct ngx_http_mrb_json_index_s **slot, ngx_flag_t fresh);

/*
 * Nginx::Filter::Body#json(*path): the same for the body that a body reader
 * kept (src/http/ngx_http_mruby_body_reader.c), which does not change while
 * the code runs: the text is checked at the first call, when *slot is NULL.
 */
mrb_value ngx_mrb_json_response_value(mrb_state *mrb, ngx_http_request_t *r, u_char *data, size_t len,
                                      struct ngx_http_mrb_json_index_s **slot);

/*
 * Whether a receiver of JSON could take the decoded name seen for name: one
 * that ignores the case of names, also that of the characters outside ASCII
 * that it takes for a letter, or that ends a name at a NUL.
 */
ngx_flag_t ngx_mrb_json_same_name(const u_char *seen, size_t seen_len, const u_char *name, size_t len);

#endif // NGX_HTTP_MRUBY_JSON_H
