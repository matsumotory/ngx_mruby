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

#define MODULE_NAME "ngx_mruby"
#define MODULE_VERSION "2.8.3"

typedef enum code_type_t { NGX_MRB_CODE_TYPE_FILE, NGX_MRB_CODE_TYPE_STRING } code_type_t;

typedef struct ngx_mrb_state_t {
  mrb_state *mrb;
  int ai;
} ngx_mrb_state_t;

typedef struct ngx_mrb_code_t {
  union code {
    char *file;
    char *string;
  } code;
  code_type_t code_type;
  int n;
  unsigned int cache;
  // persistent is set for a code compiled while nginx reads the configuration
  // (ngx_http_mruby_shared_state_compile), not the per-request code that
  // mruby_add_handler makes. proc_registered is set while proc is kept from
  // the GC in the slot proc_slot of ngx_http_mruby_gc_roots.h
  // (ngx_http_mruby_state_reinit_from_file).
  unsigned int persistent;
  unsigned int proc_registered;
  mrb_int proc_slot;
  struct RProc *proc;
  mrbc_context *ctx;
} ngx_mrb_code_t;

#if defined(NDK) && NDK
typedef struct {
  size_t size;
  ngx_str_t script;
  ngx_mrb_state_t *state;
  ngx_mrb_code_t *code;
  ngx_str_t target;
} ngx_http_mruby_set_var_data_t;
#include <ndk.h>
#endif

extern ngx_module_t ngx_http_mruby_module;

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
  ngx_int_t enabled_header_filter;
  ngx_int_t enabled_body_filter;
  // the variables whose values nginx takes from the request headers
  // (ngx_mrb_header_variables_init)
  ngx_array_t header_variables;
  // the index in r->variables of the values that come from the length of the
  // body, or NGX_ERROR (ngx_mrb_length_variables_init)
  ngx_int_t length_values;
  // the upstreams whose server this worker has set (ngx_http_mruby_upstream.h)
  struct ngx_mrb_upstream_server_store_s *upstream_servers;
  // the configuration has mruby_set or mruby_set_code
  ngx_flag_t enabled_set;
  // the variables of the request body that something in the configuration
  // refers to, by their index in r->variables: nginx keeps the values of
  // these only (ngx_http_mruby_init_module)
  ngx_uint_t body_indexes[NGX_HTTP_MRUBY_BODY_VARIABLES];
  ngx_uint_t body_variables;
  // the same of the variables of the address of the client; none when nginx
  // has no realip module, which changes the address
  ngx_uint_t address_indexes[NGX_HTTP_MRUBY_ADDRESS_VARIABLES];
  ngx_uint_t address_variables;
  // where the configuration of a location has the size of nginx's slice
  // directive; the module is NULL in a build without it
  // (ngx_http_mruby_range_init)
  ngx_module_t *slice_module;
  ngx_uint_t slice_offset;
  // the configurations (void **) of the levels with an mruby body filter
  ngx_array_t *body_filter_confs;
} ngx_http_mruby_main_conf_t;

typedef struct ngx_http_mruby_loc_conf_t {
  ngx_mrb_state_t *state;
  ngx_mrb_code_t *post_read_code;
  ngx_mrb_code_t *server_rewrite_code;
  ngx_mrb_code_t *rewrite_code;
  ngx_mrb_code_t *access_code;
  ngx_mrb_code_t *content_code;
  ngx_mrb_code_t *log_code;
  ngx_mrb_code_t *post_read_inline_code;
  ngx_mrb_code_t *server_rewrite_inline_code;
  ngx_mrb_code_t *rewrite_inline_code;
  ngx_mrb_code_t *access_inline_code;
  ngx_mrb_code_t *content_inline_code;
  ngx_mrb_code_t *log_inline_code;
  ngx_mrb_code_t *header_filter_code;
  ngx_mrb_code_t *header_filter_inline_code;
  ngx_mrb_code_t *body_filter_code;
  ngx_mrb_code_t *body_filter_inline_code;
  ngx_list_t *set_code_list;
  ngx_flag_t cached;
  ngx_flag_t add_handler;
  ngx_flag_t enable_read_request_body;
  // the name that "alias" and a "proxy_pass" with a URI cut off the beginning
  // of a URI in this location (ngx_http_mruby_merge_uri_prefix); empty where
  // an alias cuts nothing
  ngx_str_t uri_prefix;

  // filter handlers
  ngx_http_handler_pt header_filter_handler;
  ngx_http_output_body_filter_pt body_filter_handler;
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
