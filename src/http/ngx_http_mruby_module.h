/*
// ngx_http_mruby_module.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_HTTP_MRUBY_MODULE_H
#define NGX_HTTP_MRUBY_MODULE_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include <mruby.h>
#include <mruby/compile.h>

#include "ngx_http_mruby_shared_dict.h"

#include "../common/ngx_mruby_code.h"

#define MODULE_NAME "ngx_mruby"
#define MODULE_VERSION "3.0.0"

typedef struct ngx_mrb_state_t {
  mrb_state *mrb;
  int ai;
} ngx_mrb_state_t;

#if defined(NDK) && NDK
typedef struct {
  size_t size;
  ngx_str_t script;
  ngx_mrb_state_t *state;
  ngx_mrb_code_t *code;
  ngx_str_t target;
  // of the variable in r->variables, or NGX_CONF_UNSET for one whose value is
  // elsewhere, such as $args
  ngx_int_t index;
} ngx_http_mruby_set_var_data_t;
#include <ndk.h>
#endif

extern ngx_module_t ngx_http_mruby_module;

/*
 * The directives with Ruby code that the http module keeps for later, one row
 * per hook or handler kind (section 2.5 of docs/proposals/core-alpha1.md).
 * Each row gives the file and the inline directive of its kind, and
 * ngx_http_mruby_module.c makes from the rows the command entries (the file
 * directive takes the path and "cache", the inline directive the code), and
 * for the handler kinds the fields of the location configuration, their
 * create, merge and cleanup, the phase handlers and their registration. A
 * directive of a new kind is one more row. The kinds of a row:
 *
 * - HOOK(file, inline_, contexts, conf, field): code that runs outside any
 *   request, once (mruby_init) or in each worker (the worker hooks). Both
 *   forms set one field, field (an offsetof) of the configuration conf (an
 *   NGX_HTTP_*_CONF_OFFSET), so that a hook takes one of them.
 * - PHASE(KIND, name, phase, file, inline_, contexts): the handlers of a
 *   phase of a request. Each form has its own field in the location
 *   configuration, code[NGX_HTTP_MRUBY_CODE_KIND][form], and its own handler,
 *   ngx_http_mruby_<name>_handler and ngx_http_mruby_<name>_inline_handler,
 *   which runs the code as NGX_HTTP_MRUBY_HANDLER_KIND. The handler of a
 *   form is added to phase when a directive of the configuration uses that
 *   form (uses of the main configuration), the file handler first, in the
 *   order of the rows; the log phase gets them at its front
 *   (ngx_http_mruby_handler_init).
 * - FILTER(KIND, name, file, inline_, contexts): an output filter, with the
 *   fields of a PHASE row and the filter handlers of ngx_http_mruby_module.c
 *   (ngx_http_mruby_<name>_handler and ngx_http_mruby_<name>_inline_handler),
 *   which the directive sets for its location. A location without a filter
 *   directive of the kind takes the handler with the code from the level
 *   above it (ngx_http_mruby_merge_loc_conf). The event filter
 *   (EVENT_FILTER) has no handler of its own: its directive takes parameters
 *   after the code (ngx_http_mruby_event_filter_directive) and sets
 *   event_filter of the location, which a location without the directive
 *   takes from the level above it in the same way. The body reader
 *   (BODY_READER) is made the same way, with its settings in body_reader
 *   (ngx_http_mruby_body_reader_directive).
 *
 * mruby_set and mruby_set_code (a list of codes per location), the SSL
 * handshake handler (one field per form in the server configuration) and
 * mruby_server_context_handler_code (run while nginx reads the
 * configuration) are written out in ngx_http_mruby_module.c. The rows, the
 * SSL handshake handler and the server context code set their field with
 * ngx_mrb_code_set, which refuses a field that is set already.
 */
#define NGX_HTTP_MRUBY_LOC_CONTEXTS (NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF)

#define NGX_HTTP_MRUBY_CODE_TABLE(HOOK, PHASE, FILTER)                                                                 \
  HOOK("mruby_init", "mruby_init_code", NGX_HTTP_MAIN_CONF, NGX_HTTP_MAIN_CONF_OFFSET,                                 \
       offsetof(ngx_http_mruby_main_conf_t, init_code))                                                                \
  HOOK("mruby_init_worker", "mruby_init_worker_code", NGX_HTTP_MAIN_CONF, NGX_HTTP_MAIN_CONF_OFFSET,                   \
       offsetof(ngx_http_mruby_main_conf_t, init_worker_code))                                                         \
  HOOK("mruby_exit_worker", "mruby_exit_worker_code", NGX_HTTP_MAIN_CONF, NGX_HTTP_MAIN_CONF_OFFSET,                   \
       offsetof(ngx_http_mruby_main_conf_t, exit_worker_code))                                                         \
  PHASE(POST_READ, post_read, NGX_HTTP_POST_READ_PHASE, "mruby_post_read_handler", "mruby_post_read_handler_code",     \
        NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF)                                                                        \
  PHASE(SERVER_REWRITE, server_rewrite, NGX_HTTP_SERVER_REWRITE_PHASE, "mruby_server_rewrite_handler",                 \
        "mruby_server_rewrite_handler_code", NGX_HTTP_MRUBY_LOC_CONTEXTS)                                              \
  PHASE(REWRITE, rewrite, NGX_HTTP_REWRITE_PHASE, "mruby_rewrite_handler", "mruby_rewrite_handler_code",               \
        NGX_HTTP_MRUBY_LOC_CONTEXTS)                                                                                   \
  PHASE(ACCESS, access, NGX_HTTP_ACCESS_PHASE, "mruby_access_handler", "mruby_access_handler_code",                    \
        NGX_HTTP_MRUBY_LOC_CONTEXTS)                                                                                   \
  PHASE(CONTENT, content, NGX_HTTP_CONTENT_PHASE, "mruby_content_handler", "mruby_content_handler_code",               \
        NGX_HTTP_MRUBY_LOC_CONTEXTS)                                                                                   \
  PHASE(LOG, log, NGX_HTTP_LOG_PHASE, "mruby_log_handler", "mruby_log_handler_code", NGX_HTTP_MRUBY_LOC_CONTEXTS)      \
  FILTER(HEADER_FILTER, header_filter, "mruby_output_header_filter", "mruby_output_header_filter_code",                \
         NGX_HTTP_MRUBY_LOC_CONTEXTS)                                                                                  \
  FILTER(BODY_FILTER, body_filter, "mruby_output_body_filter", "mruby_output_body_filter_code",                        \
         NGX_HTTP_MRUBY_LOC_CONTEXTS)                                                                                  \
  FILTER(EVENT_FILTER, event_filter, "mruby_output_event_filter", "mruby_output_event_filter_code",                    \
         NGX_HTTP_MRUBY_LOC_CONTEXTS)                                                                                  \
  FILTER(BODY_READER, body_reader, "mruby_output_body_reader", "mruby_output_body_reader_code",                        \
         NGX_HTTP_MRUBY_LOC_CONTEXTS)

#define NGX_HTTP_MRUBY_TABLE_SKIP(...)
#define NGX_HTTP_MRUBY_CODE_INDEX(KIND, name, ...) NGX_HTTP_MRUBY_CODE_##KIND,

// The handler kinds of the table (its PHASE and FILTER rows), which index
// code of the location configuration and uses of the main configuration.
typedef enum {
  NGX_HTTP_MRUBY_CODE_TABLE(NGX_HTTP_MRUBY_TABLE_SKIP, NGX_HTTP_MRUBY_CODE_INDEX, NGX_HTTP_MRUBY_CODE_INDEX)
      NGX_HTTP_MRUBY_CODES
} ngx_http_mruby_code_index_t;

typedef struct {
  ngx_mrb_state_t *state;
  ngx_mrb_code_t *ssl_handshake_code;
  ngx_mrb_code_t *ssl_handshake_inline_code;
  ngx_mrb_code_t *server_config_inline_code;
  ngx_conf_t *cf;
  ngx_http_core_srv_conf_t *cscf;
  ngx_str_t *servername;
  ngx_str_t cert_path;
  ngx_str_t cert_key_path;
  ngx_str_t cert_data;
  ngx_str_t cert_key_data;
#if (NGX_HTTP_SSL) && OPENSSL_VERSION_NUMBER >= 0x1000205fL
  ngx_connection_t *connection;
#endif
  // in the server configuration of an upstream {} block: the peer.init that
  // ngx_http_mruby_upstream_peer_hook replaced, set when it does
  ngx_http_upstream_init_peer_pt upstream_peer_init;
  // the largest client_max_body_size of the server and its locations, 0 when
  // one of them has no limit (ngx_http_mruby_merge_max_body_size)
  off_t max_body_size;
} ngx_http_mruby_srv_conf_t;

// $request_body and $request_body_file
#define NGX_HTTP_MRUBY_BODY_VARIABLES 2
// $remote_addr, $binary_remote_addr and $remote_port
#define NGX_HTTP_MRUBY_ADDRESS_VARIABLES 3

typedef struct ngx_http_mruby_main_conf_t {
  ngx_mrb_state_t *state;
  ngx_mrb_code_t *init_code;
  ngx_mrb_code_t *init_worker_code;
  ngx_mrb_code_t *exit_worker_code;
  /*
   * Which handler kinds and forms the directives of the configuration use,
   * anywhere: uses[kind][form] is 1 once a directive of that kind and form
   * has set its code (ngx_http_mruby_handler_directive), and
   * uses[NGX_HTTP_MRUBY_CODE_CONTENT][NGX_MRB_CODE_TYPE_FILE] once
   * mruby_add_handler is on anywhere (ngx_http_mruby_add_handler_directive),
   * and that of an inline rewrite handler once mruby_set or mruby_set_code
   * has set its code (ngx_http_mruby_set_inner).
   * Postconfiguration adds only the phase handlers and the output filters
   * that are used (ngx_http_mruby_init, ngx_http_mruby_handler_init), and
   * always the header filter.
   */
  ngx_flag_t uses[NGX_HTTP_MRUBY_CODES][NGX_MRB_CODE_FORMS];
  /*
   * For the accessors that Nginx::Var#method_missing defines (see
   * ngx_mrb_var_define_accessor in ngx_http_mruby_var.c). They belong to the
   * mrb_state of this configuration, not to C static variables: a reload
   * creates the state of the new configuration while the old one can still
   * exist. Each worker has its own copy after the fork.
   * - var_class: Nginx::Var of the state. It is only compared with the class
   *   of a receiver, so a script that removes the constant leaves no
   *   pointer that is used.
   * - var_prefix_accessors: how many accessors of prefix variables (arg_,
   *   http_, ...) the worker has defined, at most
   *   NGX_HTTP_MRUBY_VAR_PREFIX_ACCESSORS_MAX.
   */
  struct RClass *var_class;
  ngx_uint_t var_prefix_accessors;
  /*
   * The declarations of mruby_variable (pointers to the
   * ngx_http_mruby_variable_t of ngx_http_mruby_var.c), or NULL when there
   * is none. Read while nginx reads the configuration only.
   */
  ngx_array_t *variables;
  /*
   * The index of $request_id in r->variables, or NGX_ERROR when nothing in
   * the configuration uses the variable: ngx_http_mruby_init_module looks it
   * up once, for the subrequests of Nginx::Async::HTTP.sub_request with
   * options.
   */
  ngx_int_t request_id_index;
  // those of $request_body and $request_body_file, whose values a handler can
  // read before nginx has read the body, that something in the configuration
  // refers to, by their index: nginx keeps the values of these only
  ngx_uint_t body_indexes[NGX_HTTP_MRUBY_BODY_VARIABLES];
  ngx_uint_t body_variables;
  // the same of the variables of the address of the client; none when nginx
  // has no realip module, which changes the address
  ngx_uint_t address_indexes[NGX_HTTP_MRUBY_ADDRESS_VARIABLES];
  ngx_uint_t address_variables;
  // the variables whose values nginx takes from the request headers
  // (ngx_mrb_header_variables_init)
  ngx_array_t header_variables;
  // the index in r->variables of the values that come from the length of the
  // body, or NGX_ERROR (ngx_mrb_length_variables_init)
  ngx_int_t length_values;
  // the dictionaries of mruby_shared_dict
  ngx_http_mruby_shared_dicts_t *shared_dicts;
  // mruby_upstream_first_byte_timeout sets a time anywhere, so that
  // postconfiguration installs the hook on the peers of the upstreams
  ngx_flag_t uses_upstream_peer;
  // a location has a post_action, so that postconfiguration adds
  // ngx_http_mrb_post_action_handler
  ngx_flag_t uses_post_action;
  // the upstreams whose server this worker has set
  // (src/common/ngx_mruby_upstream.h)
  struct ngx_mrb_upstream_server_store_s *upstream_servers;
  // the configurations (void **) of the levels with an mruby body filter
  // (ngx_http_mruby_range_init)
  ngx_array_t *body_filter_confs;
} ngx_http_mruby_main_conf_t;

#define NGX_HTTP_MRUBY_VAR_PREFIX_ACCESSORS_MAX 16

typedef struct ngx_http_mruby_loc_conf_t {
  ngx_mrb_state_t *state;
  // the code of each handler kind of NGX_HTTP_MRUBY_CODE_TABLE and form, or
  // NGX_CONF_UNSET_PTR
  ngx_mrb_code_t *code[NGX_HTTP_MRUBY_CODES][NGX_MRB_CODE_FORMS];
  ngx_list_t *set_code_list;
  ngx_flag_t cached;
  ngx_flag_t add_handler;
  ngx_flag_t enable_read_request_body;
  ngx_msec_t upstream_first_byte_timeout;
  // the name that "alias" and a "proxy_pass" with a URI cut off the beginning
  // of a URI in this location (ngx_http_mruby_merge_uri_prefix); empty where
  // an alias cuts nothing
  ngx_str_t uri_prefix;

  // the filter handlers of the form of the later filter directive of the
  // location, or, without one, of the level above it; NULL without a filter
  ngx_http_output_header_filter_pt header_filter_handler;
  ngx_http_output_body_filter_pt body_filter_handler;
  // the settings of mruby_output_event_filter{,_code} of the location, or,
  // without one, of the level above it; NULL without an event filter
  struct ngx_http_mruby_event_conf_s *event_filter;
  // the settings of mruby_output_body_reader{,_code} of the location, or,
  // without one, of the level above it; NULL without a body reader
  struct ngx_http_mruby_body_reader_conf_s *body_reader;
} ngx_http_mruby_loc_conf_t;

/*
 * nginx evaluates the variable of this index again at its next use, also when
 * it had no value (not_found).
 */
static ngx_inline void ngx_http_mruby_forget_variable(ngx_http_request_t *r, ngx_uint_t index)
{
  r->variables[index].valid = 0;
  r->variables[index].not_found = 0;
}

extern ngx_http_output_header_filter_pt ngx_http_next_header_filter;
extern ngx_http_output_body_filter_pt ngx_http_next_body_filter;

#endif // NGX_HTTP_MRUBY_MODULE_H
