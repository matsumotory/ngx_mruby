/*
** ngx_mruby - A Web Server Extension Mechanism Using mruby
**
** See Copyright Notice in LEGAL
*/

#include "ngx_http_mruby_module.h"

#include "ngx_http_mruby_async.h"
#include "ngx_http_mruby_core.h"
#include "ngx_http_mruby_gc_roots.h"
#include "ngx_http_mruby_random.h"
#include "ngx_http_mruby_init.h"
#include "ngx_http_mruby_request.h"
#include "ngx_http_mruby_var.h"

#include <mruby/proc.h>
#include <mruby/string.h>
#include <mruby/error.h>

#define ON 1
#define OFF 0

#define NGX_MRUBY_MERGE_CODE(conf_code, prev_code)                                                                     \
  if (conf_code == NGX_CONF_UNSET_PTR) {                                                                               \
    conf_code = prev_code;                                                                                             \
  }

#define NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mrb, code)                                                                    \
  if (code != NGX_CONF_UNSET_PTR && mrb && (code)->ctx) {                                                              \
    mrbc_context_free(mrb, (code)->ctx);                                                                               \
    (code)->ctx = NULL;                                                                                                \
  }

ngx_http_output_header_filter_pt ngx_http_next_header_filter;
ngx_http_output_body_filter_pt ngx_http_next_body_filter;

/*
 * Whether a configuration that this process has read uses the filter. nginx
 * keeps the lists of the output filters in static variables and makes them
 * again when it reads an http {} block. When the reload fails after that, the
 * workers that the master starts later for the configuration that it keeps
 * get the lists of the one that it could not take. So a filter stays in the
 * lists once a configuration has used it. For a configuration that does not
 * use it, it calls the next filter.
 */
static ngx_flag_t ngx_http_mruby_header_filter_used;
static ngx_flag_t ngx_http_mruby_body_filter_used;

// The first filters of the lists of the configuration that nginx runs with:
// ngx_http_mruby_init_module sets them, ngx_http_mruby_init_worker reads them.
// ngx_http_mruby_condition_filter stands before the first header filter.
static ngx_http_output_header_filter_pt ngx_http_mruby_top_header_filter;
static ngx_http_output_body_filter_pt ngx_http_mruby_top_body_filter;
// The slice module of that nginx, or NULL: ngx_http_mruby_init_module sets it,
// ngx_http_mruby_condition_filter reads it.
static ngx_module_t *ngx_http_mruby_slice_module;

// set conf
static void *ngx_http_mruby_create_srv_conf(ngx_conf_t *cf);
static char *ngx_http_mruby_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child);
static void *ngx_http_mruby_create_main_conf(ngx_conf_t *cf);
static char *ngx_http_mruby_init_main_conf(ngx_conf_t *cf, void *conf);
static void *ngx_http_mruby_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_mruby_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child);

// set init function
static ngx_int_t ngx_http_mruby_preinit(ngx_conf_t *cf);
static ngx_int_t ngx_http_mruby_init(ngx_conf_t *cf);
static ngx_int_t ngx_http_mruby_handler_init(ngx_http_core_main_conf_t *cmcf, ngx_flag_t enabled_set);
static ngx_int_t ngx_http_mruby_range_init(ngx_conf_t *cf, ngx_http_core_main_conf_t *cmcf,
                                           ngx_http_mruby_main_conf_t *mmcf);
static ngx_int_t ngx_http_mruby_init_module(ngx_cycle_t *cycle);
static ngx_int_t ngx_http_mruby_init_worker(ngx_cycle_t *cycle);
static void ngx_http_mruby_exit_worker(ngx_cycle_t *cycle);

/*
// ngx_mruby mruby core functions
*/
static ngx_int_t ngx_mrb_run(ngx_http_request_t *r, ngx_mrb_state_t *state, ngx_mrb_code_t *code, ngx_flag_t cached,
                             ngx_str_t *result, ngx_http_mruby_handler_kind_t kind);
static ngx_int_t ngx_mrb_run_request(ngx_http_request_t *r, ngx_mrb_state_t *state, ngx_mrb_code_t *code,
                                     ngx_flag_t cached, ngx_str_t *result, ngx_http_mruby_handler_kind_t kind);
static ngx_int_t ngx_mrb_run_cycle(ngx_cycle_t *cycle, ngx_mrb_state_t *state, ngx_mrb_code_t *code);
static ngx_int_t ngx_mrb_run_conf(ngx_conf_t *cf, ngx_mrb_state_t *state, ngx_mrb_code_t *code);

/*
// ngx_mruby mruby state functions
*/

static ngx_int_t ngx_http_mruby_state_reinit_from_file(ngx_mrb_state_t *state, ngx_mrb_code_t *code);
static ngx_mrb_code_t *ngx_http_mruby_mrb_code_from_file(ngx_pool_t *pool, ngx_str_t *code_file_path);
static ngx_mrb_code_t *ngx_http_mruby_mrb_code_from_string(ngx_pool_t *pool, ngx_str_t *code_s);
static ngx_int_t ngx_http_mruby_shared_state_init(ngx_conf_t *cf, ngx_mrb_state_t *state);
static ngx_int_t ngx_http_mruby_shared_state_compile(ngx_conf_t *cf, ngx_mrb_state_t *state, ngx_mrb_code_t *code);

/*
// ngx_mruby mruby directive functions
*/

static char *ngx_http_mruby_init_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_init_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_init_worker_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_init_worker_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_exit_worker_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_exit_worker_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
#if (NGX_HTTP_SSL)
static char *ngx_http_mruby_ssl_handshake_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_ssl_handshake_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
#endif /* NGX_HTTP_SSL */
static char *ngx_http_mruby_server_config_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);

static char *ngx_http_mruby_post_read_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_server_rewrite_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_rewrite_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_access_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_content_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_log_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_post_read_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_server_rewrite_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_rewrite_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_access_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_content_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_log_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_body_filter_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_body_filter_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_header_filter_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_header_filter_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);

/* output directive error */
static char *ngx_http_mruby_output_filter_error(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);

#if defined(NDK) && NDK
static char *ngx_http_mruby_set_inner(ngx_conf_t *cf, ngx_command_t *cmd, void *conf, code_type_t type);
static char *ngx_http_mruby_set(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_set_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
#endif

/* helpers */
static char *ngx_http_mruby_initialize_inline_code(ngx_conf_t *cf, ngx_mrb_state_t *state, ngx_mrb_code_t **code,
                                                   const char *func_name);
static char *ngx_http_mruby_initialize_code(ngx_conf_t *cf, ngx_mrb_state_t *state, ngx_mrb_code_t **code,
                                            const char *func_name);

/*
// ngx_mruby mruby handler functions
*/
static ngx_int_t ngx_http_mruby_post_read_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_server_rewrite_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_rewrite_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_access_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_content_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_log_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_post_read_inline_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_server_rewrite_inline_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_rewrite_inline_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_access_inline_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_content_inline_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_log_inline_handler(ngx_http_request_t *r);

#if (NGX_HTTP_SSL)
#if OPENSSL_VERSION_NUMBER >= 0x1000205fL
static int ngx_http_mruby_ssl_cert_handler(ngx_ssl_conn_t *ssl_conn, void *data);
#endif
#endif /* NGX_HTTP_SSL */

#if defined(NDK) && NDK
static ngx_int_t ngx_http_mruby_set_handler(ngx_http_request_t *r, ngx_str_t *val, ngx_http_variable_value_t *v,
                                            void *data);
static ngx_int_t ngx_http_mruby_set_redirect_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_set_inline_handler(ngx_http_request_t *r, ngx_str_t *val, ngx_http_variable_value_t *v,
                                                   void *data);
#endif

/*
// ngx_mruby mruby filter functions
*/
static ngx_int_t ngx_http_mruby_condition_filter(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_header_filter(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_body_filter(ngx_http_request_t *r, ngx_chain_t *in);
static ngx_int_t ngx_http_mruby_read_body(ngx_http_request_t *r, ngx_chain_t *in, ngx_http_mruby_ctx_t *ctx);
static ngx_int_t ngx_http_mruby_read_slice(ngx_http_request_t *r, ngx_chain_t *in, ngx_http_mruby_ctx_t *ctx);
static void ngx_http_mruby_header_filter_init(void);
static void ngx_http_mruby_body_filter_init(void);
static ngx_int_t ngx_http_mruby_body_filter_handler_inner(ngx_http_request_t *r, ngx_chain_t *in, code_type_t type);
static ngx_int_t ngx_http_mruby_body_filter_handler(ngx_http_request_t *r, ngx_chain_t *in);
static ngx_int_t ngx_http_mruby_body_filter_inline_handler(ngx_http_request_t *r, ngx_chain_t *in);
static ngx_int_t ngx_http_mruby_header_filter_handler(ngx_http_request_t *r, ngx_chain_t *in);
static ngx_int_t ngx_http_mruby_header_filter_inline_handler(ngx_http_request_t *r, ngx_chain_t *in);

static ngx_command_t ngx_http_mruby_commands[] = {

    {ngx_string("mruby_server_context_handler_code"), NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1,
     ngx_http_mruby_server_config_inline, NGX_HTTP_SRV_CONF_OFFSET, 0, NULL},

#if (NGX_HTTP_SSL)

    /* server config */
    {ngx_string("mruby_ssl_handshake_handler"), NGX_HTTP_SRV_CONF | NGX_CONF_TAKE12, ngx_http_mruby_ssl_handshake_phase,
     NGX_HTTP_SRV_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_ssl_handshake_handler_code"), NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1,
     ngx_http_mruby_ssl_handshake_inline, NGX_HTTP_SRV_CONF_OFFSET, 0, NULL},

#endif /* NGX_HTTP_SSL */

    /* main config */
    {ngx_string("mruby_init_code"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, ngx_http_mruby_init_inline,
     NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_init"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE12, ngx_http_mruby_init_phase,
     NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_init_worker_code"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, ngx_http_mruby_init_worker_inline,
     NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_init_worker"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE12, ngx_http_mruby_init_worker_phase,
     NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_exit_worker_code"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, ngx_http_mruby_exit_worker_inline,
     NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_exit_worker"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE12, ngx_http_mruby_exit_worker_phase,
     NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_cache"), NGX_HTTP_LOC_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_FLAG, ngx_conf_set_flag_slot,
     NGX_HTTP_LOC_CONF_OFFSET, offsetof(ngx_http_mruby_loc_conf_t, cached), NULL},

    {ngx_string("mruby_add_handler"), NGX_HTTP_LOC_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_FLAG, ngx_conf_set_flag_slot,
     NGX_HTTP_LOC_CONF_OFFSET, offsetof(ngx_http_mruby_loc_conf_t, add_handler), NULL},

    {ngx_string("mruby_enable_read_request_body"), NGX_HTTP_LOC_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_FLAG,
     ngx_conf_set_flag_slot, NGX_HTTP_LOC_CONF_OFFSET, offsetof(ngx_http_mruby_loc_conf_t, enable_read_request_body),
     NULL},

    {ngx_string("mruby_post_read_handler"), NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_TAKE12,
     ngx_http_mruby_post_read_phase, NGX_HTTP_LOC_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_server_rewrite_handler"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE12,
     ngx_http_mruby_server_rewrite_phase, NGX_HTTP_LOC_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_rewrite_handler"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE12,
     ngx_http_mruby_rewrite_phase, NGX_HTTP_LOC_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_access_handler"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE12,
     ngx_http_mruby_access_phase, NGX_HTTP_LOC_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_content_handler"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE12,
     ngx_http_mruby_content_phase, NGX_HTTP_LOC_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_log_handler"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE12,
     ngx_http_mruby_log_phase, NGX_HTTP_LOC_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_post_read_handler_code"), NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1,
     ngx_http_mruby_post_read_inline, NGX_HTTP_LOC_CONF_OFFSET, 0, ngx_http_mruby_post_read_inline_handler},

    {ngx_string("mruby_server_rewrite_handler_code"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE1,
     ngx_http_mruby_server_rewrite_inline, NGX_HTTP_LOC_CONF_OFFSET, 0, ngx_http_mruby_server_rewrite_inline_handler},

    {ngx_string("mruby_rewrite_handler_code"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE1,
     ngx_http_mruby_rewrite_inline, NGX_HTTP_LOC_CONF_OFFSET, 0, ngx_http_mruby_rewrite_inline_handler},

    {ngx_string("mruby_access_handler_code"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE1,
     ngx_http_mruby_access_inline, NGX_HTTP_LOC_CONF_OFFSET, 0, ngx_http_mruby_access_inline_handler},

    {ngx_string("mruby_content_handler_code"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE1,
     ngx_http_mruby_content_inline, NGX_HTTP_LOC_CONF_OFFSET, 0, ngx_http_mruby_content_inline_handler},

    {ngx_string("mruby_log_handler_code"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE1,
     ngx_http_mruby_log_inline, NGX_HTTP_LOC_CONF_OFFSET, 0, ngx_http_mruby_log_inline_handler},

#if defined(NDK) && NDK
    {ngx_string("mruby_set"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_2MORE,
     ngx_http_mruby_set, NGX_HTTP_LOC_CONF_OFFSET, 0, ngx_http_mruby_set_handler},

    {ngx_string("mruby_set_code"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_2MORE,
     ngx_http_mruby_set_inline, NGX_HTTP_LOC_CONF_OFFSET, 0, ngx_http_mruby_set_inline_handler},
#endif

    {ngx_string("mruby_output_filter"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE12,
     ngx_http_mruby_output_filter_error, NGX_HTTP_LOC_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_output_filter_code"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE12,
     ngx_http_mruby_output_filter_error, NGX_HTTP_LOC_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_output_body_filter"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE12,
     ngx_http_mruby_body_filter_phase, NGX_HTTP_LOC_CONF_OFFSET, 0, ngx_http_mruby_body_filter_handler},

    {ngx_string("mruby_output_body_filter_code"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE1,
     ngx_http_mruby_body_filter_inline, NGX_HTTP_LOC_CONF_OFFSET, 0, ngx_http_mruby_body_filter_inline_handler},

    {ngx_string("mruby_output_header_filter"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE12,
     ngx_http_mruby_header_filter_phase, NGX_HTTP_LOC_CONF_OFFSET, 0, ngx_http_mruby_header_filter_handler},

    {ngx_string("mruby_output_header_filter_code"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_CONF_TAKE1,
     ngx_http_mruby_header_filter_inline, NGX_HTTP_LOC_CONF_OFFSET, 0, ngx_http_mruby_header_filter_inline_handler},

    ngx_null_command};

static ngx_http_module_t ngx_http_mruby_module_ctx = {
    ngx_http_mruby_preinit, /* preconfiguration */
    ngx_http_mruby_init,    /* postconfiguration */

    ngx_http_mruby_create_main_conf, /* create main configuration */
    ngx_http_mruby_init_main_conf,   /* init main configuration */

    ngx_http_mruby_create_srv_conf, /* create server configuration */
    ngx_http_mruby_merge_srv_conf,  /* merge server configuration */

    ngx_http_mruby_create_loc_conf, /* create location configuration */
    ngx_http_mruby_merge_loc_conf   /* merge location configuration */
};

ngx_module_t ngx_http_mruby_module = {NGX_MODULE_V1,
                                      &ngx_http_mruby_module_ctx, /* module context */
                                      ngx_http_mruby_commands,    /* module directives */
                                      NGX_HTTP_MODULE,            /* module type */
                                      NULL,                       /* init master */
                                      ngx_http_mruby_init_module, /* init module */
                                      ngx_http_mruby_init_worker, /* init process */
                                      NULL,                       /* init thread */
                                      NULL,                       /* exit thread */
                                      ngx_http_mruby_exit_worker, /* exit process */
                                      NULL,                       /* exit master */
                                      NGX_MODULE_V1_PADDING};

static void ngx_http_mruby_main_conf_cleanup(void *data)
{
  ngx_http_mruby_main_conf_t *mmcf = data;

  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mmcf->state->mrb, mmcf->init_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mmcf->state->mrb, mmcf->init_worker_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mmcf->state->mrb, mmcf->exit_worker_code);

  mrb_close(mmcf->state->mrb);
}

static void *ngx_http_mruby_create_main_conf(ngx_conf_t *cf)
{
  ngx_int_t rc;
  ngx_http_mruby_main_conf_t *mmcf;
  ngx_pool_cleanup_t *cln;

  cln = ngx_pool_cleanup_add(cf->pool, 0);
  if (cln == NULL) {
    return NULL;
  }
  mmcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_mruby_main_conf_t));
  if (mmcf == NULL) {
    return NULL;
  }
  mmcf->state = ngx_pcalloc(cf->pool, sizeof(ngx_mrb_state_t));
  if (mmcf->state == NULL) {
    return NULL;
  }

  mmcf->init_code = NGX_CONF_UNSET_PTR;
  mmcf->init_worker_code = NGX_CONF_UNSET_PTR;
  mmcf->exit_worker_code = NGX_CONF_UNSET_PTR;

  rc = ngx_http_mruby_shared_state_init(cf, mmcf->state);
  if (rc == NGX_ERROR) {
    return NULL;
  }

  cln->handler = ngx_http_mruby_main_conf_cleanup;
  cln->data = mmcf;

  return mmcf;
}

static char *ngx_http_mruby_init_main_conf(ngx_conf_t *cf, void *conf)
{
  return NGX_CONF_OK;
}

/* create server config phase */

static void ngx_http_mruby_srv_conf_cleanup(void *data)
{
  ngx_http_mruby_srv_conf_t *mscf = data;

  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mscf->state->mrb, mscf->ssl_handshake_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mscf->state->mrb, mscf->ssl_handshake_inline_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mscf->state->mrb, mscf->server_config_inline_code);
}

static void *ngx_http_mruby_create_srv_conf(ngx_conf_t *cf)
{
  ngx_http_mruby_srv_conf_t *mscf;
  ngx_pool_cleanup_t *cln;

  mscf = ngx_pcalloc(cf->pool, sizeof(ngx_http_mruby_srv_conf_t));
  if (mscf == NULL) {
    return NULL;
  }

  mscf->state = ngx_pcalloc(cf->pool, sizeof(ngx_mrb_state_t));
  if (mscf->state == NULL) {
    return NULL;
  }

  cln = ngx_pool_cleanup_add(cf->pool, 0);
  if (cln == NULL) {
    return NULL;
  }

  mscf->cert_path.len = 0;
  mscf->cert_key_path.len = 0;
  mscf->cert_data.len = 0;
  mscf->cert_key_data.len = 0;
  mscf->ssl_handshake_code = NGX_CONF_UNSET_PTR;
  mscf->ssl_handshake_inline_code = NGX_CONF_UNSET_PTR;
  mscf->server_config_inline_code = NGX_CONF_UNSET_PTR;
  mscf->max_body_size = NGX_CONF_UNSET;

  cln->handler = ngx_http_mruby_srv_conf_cleanup;
  cln->data = mscf;

  return mscf;
}

static char *ngx_http_mruby_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child)
{

  ngx_http_mruby_srv_conf_t *prev = parent;
  ngx_http_mruby_srv_conf_t *conf = child;

#if (NGX_HTTP_SSL)
  ngx_http_ssl_srv_conf_t *sscf;

  NGX_MRUBY_MERGE_CODE(conf->ssl_handshake_code, prev->ssl_handshake_code);
  NGX_MRUBY_MERGE_CODE(conf->ssl_handshake_inline_code, prev->ssl_handshake_inline_code);

  if (conf->ssl_handshake_code != NGX_CONF_UNSET_PTR || conf->ssl_handshake_inline_code != NGX_CONF_UNSET_PTR) {
    sscf = ngx_http_conf_get_module_srv_conf(cf, ngx_http_ssl_module);
    if (sscf == NULL || sscf->ssl.ctx == NULL) {
      ngx_log_error(NGX_LOG_EMERG, cf->log, 0, MODULE_NAME " : no ssl configured for the server");
      return NGX_CONF_ERROR;
    }

#if OPENSSL_VERSION_NUMBER >= 0x1000205fL
    SSL_CTX_set_cert_cb(sscf->ssl.ctx, ngx_http_mruby_ssl_cert_handler, NULL);
#else
    ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                  MODULE_NAME
                  " : mruby_ssl_handshake_handler : OpenSSL 1.0.2e or later required but found " OPENSSL_VERSION_TEXT);
    return NGX_CONF_ERROR;
#endif
  }

#endif /* NGX_HTTP_SSL */

  NGX_MRUBY_MERGE_CODE(conf->server_config_inline_code, prev->server_config_inline_code);

  return NGX_CONF_OK;
}

/* create location config phase */

static void ngx_http_mruby_loc_conf_cleanup(void *data)
{
  ngx_http_mruby_loc_conf_t *conf = data;
  ngx_list_part_t *part;
  ngx_mrb_code_t **code;
  ngx_uint_t i;

  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->post_read_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->server_rewrite_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->rewrite_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->access_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->content_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->log_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->post_read_inline_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->server_rewrite_inline_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->rewrite_inline_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->access_inline_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->content_inline_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->log_inline_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->body_filter_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->body_filter_inline_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->header_filter_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->header_filter_inline_code);

  part = &conf->set_code_list->part;
  code = part->elts;
  for (i = 0;; i++) {
    if (i >= part->nelts) {
      if (part->next == NULL) {
        break;
      }
      part = part->next;
      code = part->elts;
      i = 0;
    }
    NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, *code);
  }
}

static void *ngx_http_mruby_create_loc_conf(ngx_conf_t *cf)
{
  ngx_http_mruby_loc_conf_t *conf;
  ngx_pool_cleanup_t *cln;

  conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_mruby_loc_conf_t));
  if (conf == NULL) {
    return NULL;
  }
  conf->state = ngx_pcalloc(cf->pool, sizeof(ngx_mrb_state_t));
  if (conf->state == NULL) {
    return NULL;
  }
  conf->set_code_list = ngx_list_create(cf->pool, 1, sizeof(ngx_mrb_code_t *));
  cln = ngx_pool_cleanup_add(cf->pool, 0);
  if (cln == NULL) {
    return NULL;
  }

  conf->post_read_code = NGX_CONF_UNSET_PTR;
  conf->server_rewrite_code = NGX_CONF_UNSET_PTR;
  conf->rewrite_code = NGX_CONF_UNSET_PTR;
  conf->access_code = NGX_CONF_UNSET_PTR;
  conf->content_code = NGX_CONF_UNSET_PTR;
  conf->log_code = NGX_CONF_UNSET_PTR;

  conf->post_read_inline_code = NGX_CONF_UNSET_PTR;
  conf->server_rewrite_inline_code = NGX_CONF_UNSET_PTR;
  conf->rewrite_inline_code = NGX_CONF_UNSET_PTR;
  conf->access_inline_code = NGX_CONF_UNSET_PTR;
  conf->content_inline_code = NGX_CONF_UNSET_PTR;
  conf->log_inline_code = NGX_CONF_UNSET_PTR;

  conf->body_filter_code = NGX_CONF_UNSET_PTR;
  conf->body_filter_inline_code = NGX_CONF_UNSET_PTR;
  conf->header_filter_code = NGX_CONF_UNSET_PTR;
  conf->header_filter_inline_code = NGX_CONF_UNSET_PTR;

  conf->cached = NGX_CONF_UNSET;
  conf->add_handler = NGX_CONF_UNSET;
  conf->enable_read_request_body = NGX_CONF_UNSET;

  cln->handler = ngx_http_mruby_loc_conf_cleanup;
  cln->data = conf;

  return conf;
}

/*
 * Keeps the largest client_max_body_size that a request to the server can
 * meet when nginx selects its location, for
 * ngx_http_mruby_request_body_too_large. nginx merges the server first and
 * then each location, with the core module before this one. A named location
 * does not count, because nginx compares no length when a request goes to one:
 * a request that an error_page sends there from the post-read or the server
 * rewrite phase has the limit that is kept here. The block of an "if" or a
 * "limit_except" has the limit of its location.
 */
static void ngx_http_mruby_merge_max_body_size(ngx_conf_t *cf)
{
  ngx_http_core_loc_conf_t *clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
  ngx_http_mruby_srv_conf_t *mscf = ngx_http_conf_get_module_srv_conf(cf, ngx_http_mruby_module);

  if (clcf->named || clcf->noname || mscf->max_body_size == 0) {
    return;
  }

  if (clcf->client_max_body_size == 0 || clcf->client_max_body_size > mscf->max_body_size) {
    mscf->max_body_size = clcf->client_max_body_size;
  }
}

/*
 * Whether the location that nginx merges now has a proxy_pass with a fixed
 * upstream. The configuration of the proxy module starts with the one of its
 * upstream. The module is looked up by its name, because nginx can be built
 * without it.
 */
static ngx_flag_t ngx_http_mruby_location_has_proxy(ngx_conf_t *cf)
{
  ngx_uint_t i;
  ngx_module_t **modules = cf->cycle->modules;
  ngx_http_upstream_conf_t *ucf;

  for (i = 0; modules[i]; i++) {
    if (modules[i]->type == NGX_HTTP_MODULE && ngx_strcmp(modules[i]->name, "ngx_http_proxy_module") == 0) {
      ucf = ((ngx_http_conf_ctx_t *)cf->ctx)->loc_conf[modules[i]->ctx_index];
      return ucf->upstream != NULL;
    }
  }

  return 0;
}

/*
 * Sets the name that nginx cuts off the URI of a request in the location, for
 * ngx_mrb_request_uri_check_location. "proxy_pass" with a URI cuts the name of
 * its own location. "alias" cuts the name of the location that states it, also
 * in the locations inside that one, which have the alias as well: clcf->alias
 * is the length of that name. The alias of a location with a regular
 * expression (NGX_MAX_SIZE_T_VALUE) is a whole path, for which nginx cuts
 * nothing. nginx has merged the core module and set the upstream of proxy_pass
 * before.
 */
static void ngx_http_mruby_merge_uri_prefix(ngx_conf_t *cf, ngx_http_mruby_loc_conf_t *prev,
                                            ngx_http_mruby_loc_conf_t *conf)
{
  ngx_flag_t has_name = 1;
  ngx_http_core_loc_conf_t *clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);

  if (clcf->noname) {
    // the block of an "if" or a "limit_except", in the location of prev
    conf->uri_prefix = prev->uri_prefix;
    return;
  }

#if (NGX_PCRE)
  has_name = clcf->regex == NULL;
#endif

  if (has_name && (clcf->alias == 0 || clcf->alias == clcf->name.len || ngx_http_mruby_location_has_proxy(cf))) {
    conf->uri_prefix = clcf->name;
    return;
  }

  // the alias of a location around this one, whose name prev->uri_prefix
  // begins with
  if (clcf->alias <= prev->uri_prefix.len) {
    conf->uri_prefix.len = clcf->alias;
    conf->uri_prefix.data = prev->uri_prefix.data;
  }
}

// Keeps the configuration that is being merged for ngx_http_mruby_range_init.
static ngx_int_t ngx_http_mruby_add_body_filter_conf(ngx_conf_t *cf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  void ***conf;

  if (mmcf->body_filter_confs == NULL) {
    mmcf->body_filter_confs = ngx_array_create(cf->pool, 4, sizeof(void **));
    if (mmcf->body_filter_confs == NULL) {
      return NGX_ERROR;
    }
  }
  conf = ngx_array_push(mmcf->body_filter_confs);
  if (conf == NULL) {
    return NGX_ERROR;
  }
  *conf = ((ngx_http_conf_ctx_t *)cf->ctx)->loc_conf;

  return NGX_OK;
}

static char *ngx_http_mruby_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
  ngx_http_mruby_loc_conf_t *prev = parent;
  ngx_http_mruby_loc_conf_t *conf = child;

  NGX_MRUBY_MERGE_CODE(conf->post_read_code, prev->post_read_code);
  NGX_MRUBY_MERGE_CODE(conf->server_rewrite_code, prev->server_rewrite_code);
  NGX_MRUBY_MERGE_CODE(conf->rewrite_code, prev->rewrite_code);
  NGX_MRUBY_MERGE_CODE(conf->access_code, prev->access_code);
  NGX_MRUBY_MERGE_CODE(conf->content_code, prev->content_code);
  NGX_MRUBY_MERGE_CODE(conf->log_code, prev->log_code);

  NGX_MRUBY_MERGE_CODE(conf->post_read_inline_code, prev->post_read_inline_code);
  NGX_MRUBY_MERGE_CODE(conf->server_rewrite_inline_code, prev->server_rewrite_inline_code);
  NGX_MRUBY_MERGE_CODE(conf->rewrite_inline_code, prev->rewrite_inline_code);
  NGX_MRUBY_MERGE_CODE(conf->access_inline_code, prev->access_inline_code);
  NGX_MRUBY_MERGE_CODE(conf->content_inline_code, prev->content_inline_code);
  NGX_MRUBY_MERGE_CODE(conf->log_inline_code, prev->log_inline_code);

  NGX_MRUBY_MERGE_CODE(conf->body_filter_code, prev->body_filter_code);
  NGX_MRUBY_MERGE_CODE(conf->body_filter_inline_code, prev->body_filter_inline_code);
  NGX_MRUBY_MERGE_CODE(conf->header_filter_code, prev->header_filter_code);
  NGX_MRUBY_MERGE_CODE(conf->header_filter_inline_code, prev->header_filter_inline_code);

  ngx_conf_merge_value(conf->cached, prev->cached, 0);
  ngx_conf_merge_value(conf->add_handler, prev->add_handler, 0);
  ngx_conf_merge_value(conf->enable_read_request_body, prev->enable_read_request_body, 0);
  ngx_http_mruby_merge_max_body_size(cf);
  ngx_http_mruby_merge_uri_prefix(cf, prev, conf);
  if (conf->body_filter_handler != NULL && ngx_http_mruby_add_body_filter_conf(cf) != NGX_OK) {
    return NGX_CONF_ERROR;
  }

  return NGX_CONF_OK;
}

static ngx_int_t ngx_http_mruby_preinit(ngx_conf_t *cf)
{
  /* callback after creating main conf */
  return NGX_OK;
}

static ngx_int_t ngx_http_mruby_init(ngx_conf_t *cf)
{
  ngx_http_core_main_conf_t *cmcf;
  ngx_http_mruby_main_conf_t *mmcf;

  cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
  mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);

  ngx_conf_log_error(NGX_LOG_NOTICE, cf, 0, "%s/%s (%s/%s) mechanism enabled", MODULE_NAME, MODULE_VERSION,
                     MRUBY_RUBY_ENGINE, MRUBY_VERSION);

  if (ngx_http_mruby_handler_init(cmcf, mmcf->enabled_set) != NGX_OK) {
    return NGX_ERROR;
  }

  if (mmcf->enabled_body_filter && ngx_http_mruby_range_init(cf, cmcf, mmcf) != NGX_OK) {
    return NGX_ERROR;
  }

  if (mmcf->enabled_header_filter) {
    ngx_http_mruby_header_filter_used = 1;
  }
  if (mmcf->enabled_body_filter) {
    ngx_http_mruby_body_filter_used = 1;
  }
  if (ngx_http_mruby_header_filter_used) {
    ngx_http_mruby_header_filter_init();
  }
  if (ngx_http_mruby_body_filter_used) {
    ngx_http_mruby_body_filter_init();
  }

  if (mmcf->init_code != NGX_CONF_UNSET_PTR) {
    return ngx_mrb_run_conf(cf, mmcf->state, mmcf->init_code);
  }

  return NGX_OK;
}

static ngx_http_variable_t *ngx_http_mruby_find_variable(ngx_http_core_main_conf_t *cmcf, ngx_str_t *name)
{
  return ngx_hash_find(&cmcf->variables_hash, ngx_hash_key(name->data, name->len), name->data, name->len);
}

// Puts the indexes in r->variables of those of the n variables that something
// in the configuration refers to into indexes. Returns how many they are.
static ngx_uint_t ngx_http_mruby_variable_indexes(ngx_http_core_main_conf_t *cmcf, ngx_str_t *names, ngx_uint_t n,
                                                  ngx_uint_t *indexes)
{
  ngx_http_variable_t *v;
  ngx_uint_t i, used = 0;

  for (i = 0; i < n; i++) {
    v = ngx_http_mruby_find_variable(cmcf, &names[i]);
    if (v != NULL && (v->flags & NGX_HTTP_VAR_INDEXED)) {
      indexes[used++] = v->index;
    }
  }

  return used;
}

// Runs once for each configuration, before the workers start. nginx gives the
// variables their index after the postconfiguration of the modules.
static ngx_int_t ngx_http_mruby_init_module(ngx_cycle_t *cycle)
{
  static ngx_str_t bodies[NGX_HTTP_MRUBY_BODY_VARIABLES] = {ngx_string("request_body"),
                                                            ngx_string("request_body_file")};
  static ngx_str_t addresses[NGX_HTTP_MRUBY_ADDRESS_VARIABLES] = {
      ngx_string("remote_addr"), ngx_string("binary_remote_addr"), ngx_string("remote_port")};
  // a variable of nginx's realip module
  static ngx_str_t realip = ngx_string("realip_remote_addr");
  ngx_http_mruby_main_conf_t *mmcf;
  ngx_http_core_main_conf_t *cmcf;
  ngx_uint_t i;

  mmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_mruby_module);

  /* the configuration has no http {} block */
  if (mmcf == NULL) {
    return NGX_OK;
  }

  ngx_http_mruby_top_header_filter = ngx_http_top_header_filter;
  ngx_http_mruby_top_body_filter = ngx_http_top_body_filter;
  ngx_http_top_header_filter = ngx_http_mruby_condition_filter;
  ngx_http_mruby_slice_module = NULL;
  for (i = 0; cycle->modules[i] != NULL; i++) {
    if (ngx_strcmp(cycle->modules[i]->name, "ngx_http_slice_filter_module") == 0) {
      ngx_http_mruby_slice_module = cycle->modules[i];
    }
  }

  cmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_core_module);
  mmcf->body_variables =
      ngx_http_mruby_variable_indexes(cmcf, bodies, NGX_HTTP_MRUBY_BODY_VARIABLES, mmcf->body_indexes);
  if (ngx_http_mruby_find_variable(cmcf, &realip) != NULL) {
    mmcf->address_variables =
        ngx_http_mruby_variable_indexes(cmcf, addresses, NGX_HTTP_MRUBY_ADDRESS_VARIABLES, mmcf->address_indexes);
  }

  if (ngx_mrb_header_variables_init(cycle) != NGX_OK) {
    return NGX_ERROR;
  }
  return ngx_mrb_length_variables_init(cycle);
}

static ngx_int_t ngx_http_mruby_init_worker(ngx_cycle_t *cycle)
{
  ngx_http_mruby_main_conf_t *mmcf;

  mmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_mruby_module);

  /* the configuration has no http {} block */
  if (mmcf == NULL) {
    return NGX_OK;
  }

  // When the postconfiguration of a module fails in a reload, nginx goes on
  // with the configuration that it has and does not call the postconfiguration
  // of the later modules, so the lists that the master then has end before
  // their filters. Each filter keeps the next one in a static variable, which
  // is still set in the later modules, so the lists are whole again from the
  // filters that came first in them.
  ngx_http_top_header_filter = ngx_http_mruby_condition_filter;
  ngx_http_top_body_filter = ngx_http_mruby_top_body_filter;

  ngx_mrb_seed_random(mmcf->state->mrb, cycle->log);

  if (mmcf->init_worker_code != NGX_CONF_UNSET_PTR) {
    return ngx_mrb_run_cycle(cycle, mmcf->state, mmcf->init_worker_code);
  }

  return NGX_OK;
}

static void ngx_http_mruby_exit_worker(ngx_cycle_t *cycle)
{
  ngx_http_mruby_main_conf_t *mmcf;

  mmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_mruby_module);

  /* the configuration has no http {} block */
  if (mmcf == NULL) {
    return;
  }

  if (mmcf->exit_worker_code != NGX_CONF_UNSET_PTR) {
    ngx_mrb_run_cycle(cycle, mmcf->state, mmcf->exit_worker_code);
  }
}

/*
 * An mruby body filter needs the whole body of the response. In its location,
 * nginx makes the request to an upstream without the Range of the client, as it
 * does for a response that it puts into a cache, and the client gets the whole
 * new body with 200, as for a file and a cached response. A Range that the
 * configuration sends, with proxy_set_header for example, stays: the slice
 * module asks for its parts that way, and with "proxy_set_header Range
 * $http_range" the filter gets the part that the upstream sends. The If-Range of
 * the client goes on in every case. A server ignores it without a Range, and with
 * one of the configuration the upstream needs it, to send no part of another
 * version of the response than the one that the client has.
 *
 * The modules of nginx make that request from the list of the request headers
 * (create_request of the upstream), in the call of the content handler or later,
 * when the body of the request has come. Range is out of the list for the time
 * of these calls only. nginx does not say which content handlers are
 * those of an upstream, so this holds for every handler that a module gives to
 * the location.
 *
 * A cache keeps a response for the values of the request headers that its Vary
 * names. nginx takes them from the list when it looks for the response, in the
 * same call, and when it puts the response into the cache, and both have to be
 * the values of the client. So the list has all the headers from the look-up on
 * (ngx_http_mruby_range_cache_code), except for create_request.
 */
static ngx_int_t ngx_http_mruby_upstream_create_request(ngx_http_request_t *r)
{
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  ngx_int_t rc;

  if (ctx == NULL || ctx->create_request == NULL || ngx_mrb_range_hide(r) != NGX_OK) {
    return NGX_ERROR;
  }
  rc = ctx->create_request(r);
  ngx_mrb_range_show(r);

  return rc;
}

// Has r->upstream make its request in ngx_http_mruby_upstream_create_request.
static void ngx_http_mruby_upstream_wrap(ngx_http_request_t *r)
{
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  ngx_http_upstream_t *u = r->upstream;

  if (ctx == NULL || ctx->content_handler == NULL || u == NULL || u->create_request == NULL ||
      u->create_request == ngx_http_mruby_upstream_create_request) {
    return;
  }
  ctx->create_request = u->create_request;
  u->create_request = ngx_http_mruby_upstream_create_request;
}

// The code of the first condition of proxy_cache_bypass and the like
// (ngx_http_mruby_range_cache). nginx evaluates them once, right before it looks
// for the response in the cache. The value is empty: this one never bypasses it.
static size_t ngx_http_mruby_range_cache_code(ngx_http_script_engine_t *e)
{
  e->ip += sizeof(uintptr_t);
  ngx_http_mruby_upstream_wrap(e->request);
  ngx_mrb_range_show(e->request);

  return 0;
}

static ngx_int_t ngx_http_mruby_upstream_content_handler(ngx_http_request_t *r)
{
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  ngx_http_upstream_t *u = r->upstream;
  ngx_int_t rc;

  if (ctx == NULL || ctx->content_handler == NULL || ngx_mrb_range_hide(r) != NGX_OK) {
    return NGX_HTTP_INTERNAL_SERVER_ERROR;
  }
  r->content_handler = ctx->content_handler;
  rc = r->content_handler(r);
  ngx_mrb_range_show(r);

  // Nginx can still wait for the body of the request before it makes the
  // request to the upstream. The call can also have ended in another location
  // (error_page), with another context.
  if (r->upstream != u) {
    ngx_http_mruby_upstream_wrap(r);
  }

  return rc;
}

// Runs in the precontent phase, after which the location and its content
// handler stay the ones of the response.
static ngx_int_t ngx_http_mruby_upstream_range_handler(ngx_http_request_t *r)
{
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_ctx_t *ctx;

  if (r->headers_in.range == NULL || mlcf->body_filter_handler == NULL || r->content_handler == NULL ||
      r->content_handler == ngx_http_mruby_upstream_content_handler) {
    return NGX_DECLINED;
  }

  ctx = ngx_mrb_http_get_module_ctx(NULL, r);
  if (ctx == NULL) {
    return NGX_HTTP_INTERNAL_SERVER_ERROR;
  }
  ctx->content_handler = r->content_handler;
  r->content_handler = ngx_http_mruby_upstream_content_handler;

  return NGX_DECLINED;
}

// The first handler of the rewrite phase: the call of a content handler above
// can take the request to another location, which can be one without a body
// filter.
static ngx_int_t ngx_http_mruby_range_rewrite_handler(ngx_http_request_t *r)
{
  ngx_mrb_range_show(r);

  return NGX_DECLINED;
}

// Puts a condition with ngx_http_mruby_range_cache_code in front of those of the
// directive (proxy_cache_bypass and the like) whose array is at this offset of a
// module's configuration. Another level can have the same array, so this one gets
// its own.
static ngx_int_t ngx_http_mruby_range_cache(ngx_conf_t *cf, void *conf, ngx_uint_t offset)
{
  static uintptr_t lengths[] = {(uintptr_t)ngx_http_mruby_range_cache_code, (uintptr_t)NULL};
  static uintptr_t values[] = {(uintptr_t)NULL};
  ngx_array_t **conditions = (ngx_array_t **)((u_char *)conf + offset), *all;
  ngx_http_complex_value_t *value;
  ngx_uint_t n;

  if (*conditions == NGX_CONF_UNSET_PTR) {
    return NGX_OK;
  }
  n = *conditions != NULL ? (*conditions)->nelts : 0;

  all = ngx_array_create(cf->pool, n + 1, sizeof(ngx_http_complex_value_t));
  if (all == NULL) {
    return NGX_ERROR;
  }
  value = ngx_array_push_n(all, n + 1);
  if (value == NULL) {
    return NGX_ERROR;
  }
  ngx_memzero(value, sizeof(ngx_http_complex_value_t));
  value->lengths = lengths;
  value->values = values;
  if (n != 0) {
    ngx_memcpy(&value[1], (*conditions)->elts, n * sizeof(ngx_http_complex_value_t));
  }
  *conditions = all;

  return NGX_OK;
}

static ngx_flag_t ngx_http_mruby_is_cache_bypass(ngx_command_t *cmd)
{
  size_t len = sizeof("_cache_bypass") - 1;

  return cmd->name.len > len && ngx_strncmp(cmd->name.data + cmd->name.len - len, "_cache_bypass", len) == 0 &&
         cmd->set == ngx_http_set_predicate_slot && cmd->conf == NGX_HTTP_LOC_CONF_OFFSET;
}

static ngx_int_t ngx_http_mruby_range_init(ngx_conf_t *cf, ngx_http_core_main_conf_t *cmcf,
                                           ngx_http_mruby_main_conf_t *mmcf)
{
  ngx_http_handler_pt *h;
  ngx_module_t **modules = cf->cycle->modules;
  ngx_command_t *cmd;
  ngx_uint_t i, j;
  void ***confs = NULL;
  ngx_uint_t n = 0;

  if (mmcf->body_filter_confs != NULL) {
    confs = mmcf->body_filter_confs->elts;
    n = mmcf->body_filter_confs->nelts;
  }

  // the modules of nginx have no other name for this part of their
  // configuration than the ones of the directives
  for (i = 0; modules[i] != NULL; i++) {
    if (modules[i]->type != NGX_HTTP_MODULE) {
      continue;
    }
    for (cmd = modules[i]->commands; cmd != NULL && cmd->name.len != 0; cmd++) {
      for (j = 0; j < n && ngx_http_mruby_is_cache_bypass(cmd); j++) {
        if (ngx_http_mruby_range_cache(cf, confs[j][modules[i]->ctx_index], cmd->offset) != NGX_OK) {
          return NGX_ERROR;
        }
      }
    }
  }

  h = ngx_array_push(&cmcf->phases[NGX_HTTP_REWRITE_PHASE].handlers);
  if (h == NULL) {
    return NGX_ERROR;
  }
  *h = ngx_http_mruby_range_rewrite_handler;

  h = ngx_array_push(&cmcf->phases[NGX_HTTP_PRECONTENT_PHASE].handlers);
  if (h == NULL) {
    return NGX_ERROR;
  }
  *h = ngx_http_mruby_upstream_range_handler;

  return NGX_OK;
}

static ngx_int_t ngx_http_mruby_handler_init(ngx_http_core_main_conf_t *cmcf, ngx_flag_t enabled_set)
{
  ngx_int_t i;
  ngx_http_handler_pt *h;
  ngx_http_phases phase;
  ngx_http_phases phases[] = {
      NGX_HTTP_POST_READ_PHASE,
      // NGX_HTTP_FIND_CONFIG_PHASE,
      NGX_HTTP_SERVER_REWRITE_PHASE,
      NGX_HTTP_REWRITE_PHASE,
      // NGX_HTTP_POST_REWRITE_PHASE,
      // NGX_HTTP_PREACCESS_PHASE,
      NGX_HTTP_ACCESS_PHASE,
      // NGX_HTTP_POST_ACCESS_PHASE,
      // NGX_HTTP_TRY_FILES_PHASE,
      NGX_HTTP_CONTENT_PHASE,
      NGX_HTTP_LOG_PHASE,
  };
  ngx_int_t phases_c;

  phases_c = sizeof(phases) / sizeof(ngx_http_phases);
  for (i = 0; i < phases_c; i++) {
    phase = phases[i];
    h = ngx_array_push(&cmcf->phases[phase].handlers);
    if (h == NULL) {
      return NGX_ERROR;
    }
    switch (phase) {
    case NGX_HTTP_POST_READ_PHASE:
      *h = ngx_http_mruby_post_read_handler;
      h = ngx_array_push(&cmcf->phases[phase].handlers);
      if (h == NULL) {
        return NGX_ERROR;
      }
      *h = ngx_http_mruby_post_read_inline_handler;
      break;
    case NGX_HTTP_SERVER_REWRITE_PHASE:
      *h = ngx_http_mruby_server_rewrite_handler;
      h = ngx_array_push(&cmcf->phases[phase].handlers);
      if (h == NULL) {
        return NGX_ERROR;
      }
      *h = ngx_http_mruby_server_rewrite_inline_handler;
      break;
    case NGX_HTTP_REWRITE_PHASE:
      *h = ngx_http_mruby_rewrite_handler;
      h = ngx_array_push(&cmcf->phases[phase].handlers);
      if (h == NULL) {
        return NGX_ERROR;
      }
      *h = ngx_http_mruby_rewrite_inline_handler;
      break;
    case NGX_HTTP_ACCESS_PHASE:
      *h = ngx_http_mruby_access_handler;
      h = ngx_array_push(&cmcf->phases[phase].handlers);
      if (h == NULL) {
        return NGX_ERROR;
      }
      *h = ngx_http_mruby_access_inline_handler;
      break;
    case NGX_HTTP_CONTENT_PHASE:
      *h = ngx_http_mruby_content_handler;
      h = ngx_array_push(&cmcf->phases[phase].handlers);
      if (h == NULL) {
        return NGX_ERROR;
      }
      *h = ngx_http_mruby_content_inline_handler;
      break;
    case NGX_HTTP_LOG_PHASE:
      *h = ngx_http_mruby_log_handler;
      h = ngx_array_push(&cmcf->phases[phase].handlers);
      if (h == NULL) {
        return NGX_ERROR;
      }
      *h = ngx_http_mruby_log_inline_handler;
      break;
    default:
      // not through
      break;
    }
  }

  // nginx runs the handlers of a phase from the last one of the array to the first:
  // this one runs before limit_req
  h = ngx_array_push(&cmcf->phases[NGX_HTTP_PREACCESS_PHASE].handlers);
  if (h == NULL) {
    return NGX_ERROR;
  }
  *h = ngx_mrb_async_http_background_handler;

#if defined(NDK) && NDK
  // nginx runs the handlers of a phase from the last one of the array to the
  // first: the first one runs after the one of the rewrite module
  if (enabled_set) {
    for (i = 0; i < phases_c; i++) {
      phase = phases[i];
      if (phase != NGX_HTTP_SERVER_REWRITE_PHASE && phase != NGX_HTTP_REWRITE_PHASE) {
        continue;
      }
      if (ngx_array_push(&cmcf->phases[phase].handlers) == NULL) {
        return NGX_ERROR;
      }
      h = cmcf->phases[phase].handlers.elts;
      ngx_memmove(h + 1, h, (cmcf->phases[phase].handlers.nelts - 1) * sizeof(ngx_http_handler_pt));
      *h = ngx_http_mruby_set_redirect_handler;
    }
  }
#endif

  return NGX_OK;
}

/*
// ngx_mruby mruby core functions
*/

static void ngx_mrb_state_clean(ngx_http_request_t *r, ngx_mrb_state_t *state)
{
  state->mrb->exc = 0;
}

ngx_int_t ngx_mrb_run_cycle(ngx_cycle_t *cycle, ngx_mrb_state_t *state, ngx_mrb_code_t *code)
{
  int ai = mrb_gc_arena_save(state->mrb);
  ngx_http_request_t *prev_r;
  ngx_log_error(NGX_LOG_INFO, cycle->log, 0, "%s INFO %s:%d: mrb_run", MODULE_NAME, __func__, __LINE__);

  /* init_worker and exit_worker code runs outside of any request */
  prev_r = ngx_mrb_get_request();
  ngx_mrb_push_request(NULL);
  mrb_toplevel_run(state->mrb, code->proc);
  ngx_mrb_match_state_drop(state->mrb);
  ngx_mrb_push_request(prev_r);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(state->mrb, code);
  if (state->mrb->exc) {
    ngx_mrb_raise_cycle_error(state->mrb, mrb_obj_value(state->mrb->exc), cycle);
    mrb_gc_arena_restore(state->mrb, ai);
    return NGX_ERROR;
  }

  mrb_gc_arena_restore(state->mrb, ai);
  return NGX_OK;
}

ngx_int_t ngx_mrb_run_conf(ngx_conf_t *cf, ngx_mrb_state_t *state, ngx_mrb_code_t *code)
{
  int ai = mrb_gc_arena_save(state->mrb);
  ngx_log_error(NGX_LOG_INFO, cf->log, 0, "%s INFO %s:%d: mrb_run", MODULE_NAME, __func__, __LINE__);
  mrb_toplevel_run(state->mrb, code->proc);
  ngx_mrb_match_state_drop(state->mrb);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(state->mrb, code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(state->mrb, code);
  if (state->mrb->exc) {
    ngx_mrb_raise_conf_error(state->mrb, mrb_obj_value(state->mrb->exc), cf);
    mrb_gc_arena_restore(state->mrb, ai);
    return NGX_ERROR;
  }

  mrb_gc_arena_restore(state->mrb, ai);
  return NGX_OK;
}

/*
 * Request-scoped Ruby methods find their request through a process-wide
 * pointer. Set it only while the code runs and restore the previous value
 * afterwards, so that it never points to a finished request. Restoring
 * (rather than clearing) keeps it valid when a handler runs nested, for
 * example a header filter that runs while a handler sends its response.
 */
ngx_int_t ngx_mrb_run(ngx_http_request_t *r, ngx_mrb_state_t *state, ngx_mrb_code_t *code, ngx_flag_t cached,
                      ngx_str_t *result, ngx_http_mruby_handler_kind_t kind)
{
  ngx_int_t rc;
  ngx_http_request_t *prev_r;

  // the code reads the headers of the client
  ngx_mrb_range_show(r);

  prev_r = ngx_mrb_get_request();
  ngx_mrb_push_request(r);
  rc = ngx_mrb_run_request(r, state, code, cached, result, kind);
  ngx_mrb_push_request(prev_r);

  return rc;
}

/*
 * Whether a handler of this kind can wait for the rest of the request body.
 * nginx's checkers of these phases wait when the handler returns NGX_DONE,
 * and ngx_http_mruby_read_request_body_cb runs the phases again, so the
 * handler runs once more with the body (see ngx_mrb_run_request). mruby_set
 * handlers run inside NDK's rewrite script, log handlers inside
 * ngx_http_free_request, and filters inside ngx_http_send_header and
 * ngx_http_output_filter; all of them go on as soon as the handler returns.
 */
static ngx_flag_t ngx_mrb_handler_waits_for_request_body(ngx_http_mruby_handler_kind_t kind)
{
  switch (kind) {
  case NGX_HTTP_MRUBY_HANDLER_POST_READ:
  case NGX_HTTP_MRUBY_HANDLER_SERVER_REWRITE:
  case NGX_HTTP_MRUBY_HANDLER_REWRITE:
  case NGX_HTTP_MRUBY_HANDLER_ACCESS:
  case NGX_HTTP_MRUBY_HANDLER_CONTENT:
    return 1;
  default:
    return 0;
  }
}

// The name of a handler that cannot wait for the request body, for messages.
static const char *ngx_mrb_request_body_kind_name(ngx_http_mruby_handler_kind_t kind)
{
  switch (kind) {
  case NGX_HTTP_MRUBY_HANDLER_SET:
    return "an mruby_set handler";
  case NGX_HTTP_MRUBY_HANDLER_LOG:
    return "a log handler";
  case NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER:
    return "a header filter";
  case NGX_HTTP_MRUBY_HANDLER_BODY_FILTER:
    return "a body filter";
  default:
    return "this handler";
  }
}

/*
 * Whether the body that a post-read or a server rewrite handler is about to
 * read is larger than client_max_body_size allows. nginx compares the
 * Content-Length with the limit of the location when it selects one, which is
 * after these handlers, and ngx_http_read_client_request_body does not compare
 * it, so this is done before the read, as for nginx's client_body_early_read.
 * The location is not known yet: the limit is the largest one of the server
 * and its locations. nginx compares a body without a Content-Length (chunked,
 * HTTP/2 or HTTP/3) with the limit of the server while it reads it.
 */
static ngx_flag_t ngx_http_mruby_request_body_too_large(ngx_http_request_t *r, ngx_http_mruby_handler_kind_t kind)
{
  ngx_http_mruby_srv_conf_t *mscf;

  if (kind != NGX_HTTP_MRUBY_HANDLER_POST_READ && kind != NGX_HTTP_MRUBY_HANDLER_SERVER_REWRITE) {
    return 0;
  }

  // nginx reads no body here: a subrequest, or a body that was read or
  // discarded already
  if (r != r->main || r->request_body != NULL || r->discard_body) {
    return 0;
  }

  mscf = ngx_http_get_module_srv_conf(r, ngx_http_mruby_module);

  return mscf->max_body_size > 0 && r->headers_in.content_length_n > mscf->max_body_size;
}

/*
 * Whether ngx_http_read_client_request_body would call its post handler
 * before it returns, so that no read stays running after the call. These are
 * its paths that complete at once: a subrequest; a body that was already
 * read, is being read or was discarded; a request without a body; and an
 * HTTP/1.x body with Content-Length that is entirely in the buffer that
 * nginx read the request headers into. A chunked body and every HTTP/2 or
 * HTTP/3 body count as not complete: nginx reads those through events. A
 * body that a waiting handler of ngx_mruby is still reading is checked with
 * request_body_more in ngx_mrb_run_request: nginx would call the post handler
 * at once for it too, but the body is not complete.
 */
static ngx_flag_t ngx_http_mruby_request_body_complete(ngx_http_request_t *r)
{
  if (r != r->main || r->request_body != NULL || r->discard_body) {
    return 1;
  }

#if defined(nginx_version) && nginx_version >= 1003009
  if (r->headers_in.chunked) {
    return 0;
  }
#endif

  if (r->headers_in.content_length_n < 0) {
    return 1;
  }

#ifdef NGX_HTTP_VERSION_20
  if (r->http_version >= NGX_HTTP_VERSION_20) {
    return 0;
  }
#endif

  if (r->header_in == NULL) {
    return 0;
  }

  return r->headers_in.content_length_n <= (off_t)(r->header_in->last - r->header_in->pos);
}

void ngx_http_mruby_read_request_body_cb(ngx_http_request_t *r)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_ctx_t *ctx = ngx_mrb_http_get_module_ctx(NULL, r);
  ngx_uint_t i;

  // When something read $request_body or $request_body_file before the body
  // was complete, nginx has kept "no value" for it. nginx reads the body for
  // the main request only; a subrequest, which shares the variables of its
  // parent, gets here at once.
  if (r == r->main) {
    for (i = 0; i < mmcf->body_variables; i++) {
      ngx_http_mruby_forget_variable(r, mmcf->body_indexes[i]);
    }
  }

  // The reference to the request that ngx_http_read_client_request_body
  // took is dropped by ngx_mrb_run_request, not here (see there).
  if (ctx != NULL) {
    ctx->read_request_body_done = 1;

    if (ctx->request_body_more) {
      ctx->request_body_more = 0;
      // ngx_http_read_client_request_body set the write event handler to
      // ngx_http_request_empty_handler while it read the body. Restore the
      // one of the phases before running them again, as nginx's mirror
      // module does, so that a later phase handler that waits, such as
      // auth_request for its subrequest, is resumed through it.
      r->write_event_handler = ngx_http_core_run_phases;
      ngx_http_core_run_phases(r);
    }
  }
}

/*
 * Whether the response is the one of r->upstream, which stays when nginx is
 * done with the upstream and another location answers, such as the one of an
 * error_page. While nginx sends the response of an upstream, u->cleanup is set
 * for its header and u->header_sent for its body, and r->cached for a response
 * from the cache.
 */
static ngx_flag_t ngx_http_mruby_from_upstream(ngx_http_request_t *r)
{
#if (NGX_HTTP_CACHE)
  if (r->cached) {
    return 1;
  }
#endif

  return r->upstream->cleanup != NULL || r->upstream->header_sent;
}

/*
 * Whether the response with the status is the 204 or the 304 of an upstream,
 * for which nginx reads no body. A 304 with a body that "return" makes in the
 * location of an error_page is no response of the upstream.
 */
static ngx_flag_t ngx_http_mruby_upstream_without_body(ngx_http_request_t *r, ngx_uint_t status)
{
  ngx_http_upstream_t *u = r->upstream;

  if ((status != NGX_HTTP_NO_CONTENT && status != NGX_HTTP_NOT_MODIFIED) || u == NULL ||
      u->headers_in.status_n != status) {
    return 0;
  }

  return ngx_http_mruby_from_upstream(r);
}

/*
 * Called after the code of an output filter: keeps the status in
 * r->headers_out.status and the header that goes out in step. status is the
 * one of the response before the code ran.
 *
 * nginx sends the status line that an upstream gave, and looks at the status
 * for the rest of the header (Transfer-Encoding, whether there is a body). A
 * status that the code set (Nginx.return, Nginx.redirect, an exception) took
 * the place of that line. While the line is there, the code set none. A value
 * below 200, such as Nginx::OK or Nginx::DECLINED, is no status of a response
 * either.
 *
 * nginx reads no body for a 204 or a 304 of an upstream, whose
 * Content-Length says how long the body of another response would be: with
 * another status, the body is empty.
 */
static void ngx_mrb_filter_settle_status(ngx_http_request_t *r, ngx_uint_t status)
{
  if (r->headers_out.status == status) {
    return;
  }

  if (r->headers_out.status_line.len != 0 || (ngx_int_t)r->headers_out.status < NGX_HTTP_OK) {
    r->headers_out.status = status;
    return;
  }

  if (r->headers_out.content_length_n > 0 && ngx_http_mruby_upstream_without_body(r, status)) {
    ngx_http_clear_content_length(r);
    r->headers_out.content_length_n = 0;
  }
}

// The empty value of the variable of an mruby_set handler. It is not NULL,
// because nginx copies a value with memcpy and passes it to a regular
// expression of "if" also when it is empty. $args without data is the state of
// a request without a query, in which Nginx::Var#args is nil.
static void ngx_mrb_set_empty_result(ngx_str_t *target, ngx_str_t *result)
{
  if (ngx_mrb_set_var_target_is_args(target)) {
    ngx_str_null(result);
  } else {
    ngx_str_set(result, "");
  }
}

// kind is the kind of handler that calls ngx_mrb_run; it decides whether
// Nginx::Async may suspend the fiber (see ngx_http_mruby_handler_kind_t).
static ngx_int_t ngx_mrb_run_request(ngx_http_request_t *r, ngx_mrb_state_t *state, ngx_mrb_code_t *code,
                                     ngx_flag_t cached, ngx_str_t *result, ngx_http_mruby_handler_kind_t kind)
{
  int result_len;
  int ai = 0;
  ngx_flag_t raised = 0;
  ngx_flag_t limit_over = 0;
  ngx_mrb_rputs_chain_list_t *rputs_chain;
  ngx_chain_t **rputs_last;
  off_t rputs_length;
  off_t content_length_n;
  ngx_uint_t status;
  mrb_value *mrb_result = (mrb_value *)ngx_palloc(r->pool, sizeof(mrb_value));
  *mrb_result = mrb_nil_value();
  ngx_http_mruby_ctx_t *ctx;
  ngx_http_mruby_redirect_t *redirect;
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);

  if (state == NGX_CONF_UNSET_PTR || code == NGX_CONF_UNSET_PTR) {
    return NGX_DECLINED;
  }

  ctx = ngx_mrb_http_get_module_ctx(NULL, r);
  if (ctx == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "failed to allocate memory context %s:%d", __FUNCTION__,
                  __LINE__);
    return NGX_ERROR;
  }

  // The code of this handler ended without a result when its subrequest
  // resumed it: nginx calls the handler again for that result, and the code
  // does not run again.
  if (ctx->async_ended_kind == kind) {
    ctx->async_ended_kind = NGX_HTTP_MRUBY_HANDLER_NONE;
    return NGX_OK;
  }

  /* force reading body */
  if (mlcf->enable_read_request_body && !ctx->read_request_body_done && !ngx_mrb_handler_waits_for_request_body(kind) &&
      (ctx->request_body_more || !ngx_http_mruby_request_body_complete(r))) {
    /*
     * A handler that cannot wait reads the body only when the read completes
     * at once. A read that waited would keep its reference to the request
     * after the handler returned, and its callback would run the phases
     * again from wherever the request is then. The handler runs without the
     * body instead; a later handler that can wait, or a module such as
     * proxy_pass, still reads the whole body.
     *
     * request_body_more is set while the read of a waiting handler has not
     * completed. r->request_body is set then, so nginx would call the
     * callback at once, and the callback would run the phases again for the
     * waiting handler from inside this one. That happens when nginx ends the
     * read without the rest of the body and goes on with the request: a log
     * handler after the client closed the connection or client_body_timeout
     * expired, a filter while nginx sends its 400 or 413 page for the body.
     * Such a body is not complete either.
     */
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                  "%s INFO %s:%d: mrb_run: the request body is not complete and %s cannot wait for it, so it runs "
                  "without the body",
                  MODULE_NAME, __func__, __LINE__, ngx_mrb_request_body_kind_name(kind));
  } else if (mlcf->enable_read_request_body && !ctx->read_request_body_done) {
    ngx_int_t rc;

    if (ngx_http_mruby_request_body_too_large(r, kind)) {
      // as nginx does when it selects the location
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "client intended to send too large body: %O bytes",
                    r->headers_in.content_length_n);
      r->expect_tested = 1;
      (void)ngx_http_discard_request_body(r);
      return NGX_HTTP_REQUEST_ENTITY_TOO_LARGE;
    }

    r->request_body_in_single_buf = 1;
    r->request_body_in_persistent_file = 1;
    r->request_body_in_clean_file = 1;

    rc = ngx_http_read_client_request_body(r, ngx_http_mruby_read_request_body_cb);

    if (rc == NGX_ERROR || rc >= NGX_HTTP_SPECIAL_RESPONSE) {
      ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                    "%s INFO %s:%d: mrb_run: tried to read request body, but got %d.", MODULE_NAME, __func__, __LINE__,
                    rc);
#if (nginx_version < 1002006) || (nginx_version >= 1003000 && nginx_version < 1003009)
      r->main->count--;
#endif
      return rc;
    }

    if (rc == NGX_AGAIN) {
      ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                    "%s INFO %s:%d: mrb_run: tried to read request body, but got NGX_AGAIN.", MODULE_NAME, __func__,
                    __LINE__);
      ctx->read_request_body_done = 0;

      /*
       * ngx_http_mruby_read_request_body_cb runs the phases again once the
       * rest of the body is read. A phase handler tells nginx to wait for
       * that with NGX_DONE. The rewrite phase checker (server_rewrite and
       * rewrite handlers) and the content phase checker pass NGX_AGAIN to
       * ngx_http_finalize_request, which ends the request: it sets the read
       * handler to ngx_http_block_reading, so the body was not read further
       * and the handler did not run again. The post_read and access checkers
       * treat NGX_AGAIN and NGX_DONE alike.
       *
       * The reference to the request that ngx_http_read_client_request_body
       * took is dropped at once, as nginx's mirror module does with
       * ngx_http_finalize_request(r, NGX_DONE); the read handler that nginx
       * installed keeps the request until the body is read, the client
       * closes the connection or client_body_timeout expires. For the
       * content handler the content phase checker makes that call itself
       * with the NGX_DONE it gets.
       */
      switch (kind) {
      case NGX_HTTP_MRUBY_HANDLER_POST_READ:
      case NGX_HTTP_MRUBY_HANDLER_SERVER_REWRITE:
      case NGX_HTTP_MRUBY_HANDLER_REWRITE:
      case NGX_HTTP_MRUBY_HANDLER_ACCESS:
        ctx->request_body_more = 1;
        ngx_http_finalize_request(r, NGX_DONE);
        return NGX_DONE;
      case NGX_HTTP_MRUBY_HANDLER_CONTENT:
        ctx->request_body_more = 1;
        return NGX_DONE;
      default:
        /*
         * Not reached with nginx's own request body filters: a handler that
         * cannot wait gets here only when ngx_http_mruby_request_body_complete
         * said the read completes at once. If a third-party body filter
         * still makes it wait, the reference is dropped here as well, and
         * request_body_more stays 0, so the callback does not run the phases
         * again. A log handler runs when the request count is already 0, so
         * the count is decremented directly instead of through
         * ngx_http_finalize_request.
         */
#if defined(nginx_version) && nginx_version >= 8011
        r->main->count--;
#endif
        return NGX_AGAIN;
      }
    }

#if defined(nginx_version) && nginx_version >= 8011
    // The read completed at once and ngx_http_read_client_request_body has
    // called the callback already. Drop the reference that it took; a log
    // handler runs when the count is already 0, so this is not done through
    // ngx_http_finalize_request either.
    r->main->count--;
#endif

    // nginx has installed ngx_http_request_empty_handler as well when it took a
    // part of the body from the connection, also when that was the last part:
    // the later phase handlers need the one of the phases, as in
    // ngx_http_mruby_read_request_body_cb. The body that a handler that cannot
    // wait gets was in memory already.
    if (ngx_mrb_handler_waits_for_request_body(kind)) {
      r->write_event_handler = ngx_http_core_run_phases;
    }
  }

  ai = mrb_gc_arena_save(state->mrb);
  if (!cached && !code->cache && code->code_type == NGX_MRB_CODE_TYPE_FILE) {
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "%s INFO %s:%d: mrb_run info: ai=%d", MODULE_NAME, __func__,
                  __LINE__, ai);
    ngx_int_t rc;
    rc = ngx_http_mruby_state_reinit_from_file(state, code);
    if (rc != NGX_OK) {
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, MODULE_NAME " : mrb_run: failed to recompile %s, rc=%d",
                    code->code.file, rc);
      // mruby leaves the exception of a file that it cannot read or compile in
      // mrb->exc. The requests of the worker share this mrb_state: log the
      // exception for this request and clear it, or ngx_mrb_start_fiber takes
      // it for an exception of the next handler that runs.
      if (state->mrb->exc) {
        ngx_mrb_raise_error(state->mrb, mrb_obj_value(state->mrb->exc), r);
        ngx_mrb_state_clean(r, state);
      }
      mrb_gc_arena_restore(state->mrb, ai);
      ngx_mrb_close_unanswered(r, kind, rc);
      return rc;
    }
  }

  ctx->sub_response_more = 0;
  ctx->async_sleep_pending = 0;
  ctx->async_content_waiting = 0;
  ctx->async_subrequest_resuming = 0;

  // The chain of Nginx.rputs and the length of the response before the code
  // runs, for an exception in a header filter (see below).
  rputs_chain = ctx->rputs_chain;
  rputs_last = rputs_chain != NULL ? rputs_chain->last : NULL;
  rputs_length = rputs_chain != NULL ? rputs_chain->length : 0;
  content_length_n = r->headers_out.content_length_n;
  status = r->headers_out.status;

  if (mrb_test(ngx_mrb_start_fiber(r, state->mrb, code->proc, mrb_result, kind))) {
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "%s INFO %s:%d: already can resume this fiber", MODULE_NAME,
                  __func__, __LINE__);

    mrb_gc_arena_restore(state->mrb, ai);

    // The response of the request that goes on does not count the output of an
    // mruby_set handler (Nginx::Async::HTTP.sub_request)
    if (result != NULL && ngx_mrb_async_keep_text(r, ctx, rputs_last) != NGX_OK) {
      return NGX_ERROR;
    }

    // waiting sub request response
    if (ctx->sub_response_more) {
      ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "%s INFO %s:%d: more sub request processing", MODULE_NAME,
                    __func__, __LINE__);
      // An access or post_read handler: the end of the subrequest of an
      // earlier handler would run the phases, and this handler, again too.
      ngx_mrb_async_handler_waits(r, ctx, 1);
      if (r != r->main && (kind == NGX_HTTP_MRUBY_HANDLER_SERVER_REWRITE || kind == NGX_HTTP_MRUBY_HANDLER_REWRITE ||
                           kind == NGX_HTTP_MRUBY_HANDLER_CONTENT)) {
        return ngx_mrb_async_http_subrequest_waits(r, kind);
      }
      return NGX_AGAIN;
    }

    if (kind == NGX_HTTP_MRUBY_HANDLER_CONTENT && ctx->async_sleep_pending && state->mrb->jmp == NULL) {
      /*
       * The checker of the content phase finalizes the request with the
       * NGX_DONE below, which drops one reference to the request
       * (ngx_http_finalize_connection). Take that reference first, as nginx's
       * own handlers do before they return NGX_DONE, so that the request
       * stays until the timer of Nginx::Async.sleep resumes the fiber and
       * ngx_mrb_timer_handler finalizes the request. A later sleep of the
       * same fiber returns to that timer, not here, so it takes no second
       * reference.
       *
       * The checker installs ngx_http_request_empty_handler as the write
       * event handler only for r->content_handler, not for a phase handler
       * like this one. Install it here, so that a write event while the
       * fiber waits does not run the phases, and this handler, again.
       *
       * A content handler that runs inside another mruby call (mrb->jmp is
       * set) would not keep the request: the calling handler goes on after
       * the call and may answer the request itself, and the output of this
       * handler would follow that response.
       */
      r->main->count++;
      r->write_event_handler = ngx_http_request_empty_handler;
      ctx->async_content_waiting = 1;
    } else if (kind != NGX_HTTP_MRUBY_HANDLER_CONTENT && ctx->async_sleep_pending) {
      // A handler of an earlier phase: a write event, or nginx that makes a
      // subrequest the active request of the connection, would run the
      // phases, and this handler, again while the fiber waits.
      ngx_mrb_async_handler_waits(r, ctx, 0);
    } else if (kind == NGX_HTTP_MRUBY_HANDLER_CONTENT && !ctx->async_sleep_pending) {
      // A direct Fiber.yield, which waits for nothing: the checker of the content
      // phase ends the request.
      ngx_mrb_close_unanswered(r, kind, NGX_DONE);
      return ngx_mrb_async_content_done(r, ctx);
    }

    return NGX_DONE;
  } else {
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "%s INFO %s:%d: already finish this fiber, can not resume",
                  MODULE_NAME, __func__, __LINE__);
  }

  // Nginx.redirect with a local URI. An mruby_set handler runs inside the
  // script of the rewrite module: its value is set as without the call, the
  // script ends after it (ngx_http_mruby_set_redirect_code), and
  // ngx_http_mruby_set_redirect_handler makes the internal redirect. Every
  // other handler makes it below.
  redirect = ngx_mrb_async_take_redirect(ctx);
  if (redirect != NULL && result != NULL) {
    ctx->redirect = redirect;
  }

  // The value of an mruby_set handler as a String (ngx_mrb_var_to_string;
  // nil stays nil and gives an empty string below). A value whose to_s is
  // missing, raises or does not return a String ends the handler as an
  // exception of the code does: its exception is logged below and the
  // variable gets an empty string.
  if (result != NULL && state->mrb->exc == NULL && !mrb_nil_p(*mrb_result) &&
      !ngx_mrb_var_to_string(state->mrb, *mrb_result, mrb_result)) {
    state->mrb->exc = mrb_obj_ptr(*mrb_result);
  }

  // The result of mruby_set $args is written to r->args, which nginx sends on
  // the request line to an upstream, so a CR, an LF or a NUL in it is rejected,
  // as Nginx::Request#args= does. This runs after the handler returned, where
  // mrb->jmp can be NULL, so it does not raise: it sets the exception that the
  // block below logs. NDK stores the empty result in r->args, so the client's
  // query is gone and $args reads back nil, and the request goes on.
  if (result != NULL && state->mrb->exc == NULL && !mrb_nil_p(*mrb_result) &&
      ngx_mrb_set_var_target_is_args(&ctx->set_var_target) &&
      ngx_mrb_has_control_char((u_char *)RSTRING_PTR(*mrb_result), RSTRING_LEN(*mrb_result))) {
    state->mrb->exc = mrb_obj_ptr(ngx_mrb_args_control_char_error(state->mrb));
  }

  if (state->mrb->exc) {
    raised = 1;
    limit_over = ngx_mrb_is_search_limit_error(state->mrb, mrb_obj_value(state->mrb->exc));
    ngx_mrb_raise_error(state->mrb, mrb_obj_value(state->mrb->exc), r);
    r->headers_out.status = NGX_HTTP_INTERNAL_SERVER_ERROR;
    r->headers_out.status_line.len = 0;
    // drop the output of Nginx.rputs: with it, ngx_mrb_finalize_rputs would
    // send that output as a 200 response; without it, the function returns
    // the 500, as ngx_mrb_post_fiber does after an exception in a resumed
    // fiber. The response, that of the request that goes on after an
    // mruby_set handler or a filter included, does not count it.
    // A header filter runs inside ngx_http_send_header. A chain that already
    // existed when the filter started is an earlier handler's: the handler
    // that started the response calls ngx_http_send_header from
    // ngx_mrb_finalize_rputs and sends that chain after the header through
    // its own pointer. Only the strings that the header filter added are
    // taken out of it, and the length gets back the value it had when the
    // filter started, which counts the earlier output.
    if (ctx->rputs_chain != NULL) {
      if (kind == NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER && ctx->rputs_chain == rputs_chain) {
        // the marks of the end that Nginx.rputs moved
        if (rputs_chain->last != rputs_last) {
          (*rputs_last)->buf->last_buf = (*rputs_chain->last)->buf->last_buf;
          (*rputs_last)->buf->last_in_chain = (*rputs_chain->last)->buf->last_in_chain;
        }
        (*rputs_last)->next = NULL;
        rputs_chain->last = rputs_last;
        rputs_chain->length = rputs_length;
        r->headers_out.content_length_n = content_length_n;
      } else {
        ngx_mrb_rputs_chain_uncount(r, ctx->rputs_chain);
      }
      ctx->rputs_chain = NULL;
    }
    mrb_gc_arena_restore(state->mrb, ai);
  } else if (result != NULL) {
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "%s INFO %s:%d: fiber done in request phase", MODULE_NAME,
                  __func__, __LINE__);
    // An mruby_set handler does not send its output, which stays for the next
    // handler that does
    if (ngx_mrb_async_keep_text(r, ctx, rputs_last) != NGX_OK) {
      mrb_gc_arena_restore(state->mrb, ai);
      return NGX_ERROR;
    }
    if (mrb_nil_p(*mrb_result)) {
      ngx_mrb_set_empty_result(&ctx->set_var_target, result);
    } else {
      // a String: converted above
      result_len = RSTRING_LEN(*mrb_result);
      result->data = ngx_palloc(r->pool, result_len);
      if (result->data == NULL) {
        mrb_gc_arena_restore(state->mrb, ai);
        return NGX_ERROR;
      }
      ngx_memcpy(result->data, RSTRING_PTR(*mrb_result), RSTRING_LEN(*mrb_result));
      result->len = result_len;
      // see ngx_mrb_var_set_vector for why the value is not in the line
      ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "%s INFO %s:%d: mrb_run info: return value len:%uz",
                    MODULE_NAME, __func__, __LINE__, result->len);
      ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "mruby_set return value: \"%V\"", result);
      mrb_gc_arena_restore(state->mrb, ai);
      return NGX_OK;
    }
  }
  mrb_gc_arena_restore(state->mrb, ai);
  ngx_mrb_state_clean(r, state);

  // Only the mruby_set handlers pass a result. After an exception the
  // variable gets an empty string, as for a handler that returns nil. NDK has
  // no case for the 500 that ngx_mrb_finalize_rputs returns, so nginx stored
  // whatever value was on its script stack in the variable; NGX_DECLINED
  // would do the same, because ngx_http_script_set_var_code takes the length
  // and the data of that value and marks the variable as found. Whether a
  // search takes too many steps depends on the value that the code looks at,
  // so a client could keep the code from an answer: the request gets 500, for
  // which NDK ends the script.
  if (raised && result != NULL) {
    if (limit_over) {
      return NGX_ERROR;
    }
    ngx_mrb_set_empty_result(&ctx->set_var_target, result);
    return NGX_OK;
  }

  // The internal redirect of Nginx.redirect, also when the handler raised
  // after the call: the other location answers the request, and nginx gets no
  // result of this handler, whose location the request has left. The request
  // can be freed in the calls, so nothing of it is used afterwards.
  if (redirect != NULL) {
    if (result != NULL) {
      return NGX_OK;
    }
    ngx_mrb_internal_redirect(r, ctx, redirect);
    if (kind != NGX_HTTP_MRUBY_HANDLER_CONTENT) {
      ngx_http_finalize_request(r, NGX_DONE);
    }
    return NGX_DONE;
  }

  // Logging runs at request teardown. Even if a previous handler left an
  // output chain in the context, it must never be flushed from this phase.
  if (kind == NGX_HTTP_MRUBY_HANDLER_LOG) {
    return NGX_OK;
  }

  // A filter runs while nginx sends a response (#206).
  // - A header filter runs inside ngx_http_send_header, so it returns here
  //   without ngx_mrb_finalize_rputs, which would call ngx_http_send_header
  //   and so run the header filter again, without end. An rputs chain stays
  //   in the module ctx. When the handler that started the response wrote
  //   it, that handler sends it after the header. When the header filter
  //   wrote it, which is not supported, neither the body that nginx sends nor
  //   Content-Length contains it.
  // - A body filter that runs after a header filter sent the header, or in a
  //   location with an mruby header filter, which holds the header back
  //   until the body filter has run (ngx_http_mruby_header_filter_send),
  //   does not call ngx_mrb_finalize_rputs either. With an rputs chain, that
  //   function would call ngx_http_send_header once more, which only logs
  //   "header already sent" when the header is out, or runs the code of the
  //   header filter a second time when it is held back, and would set the
  //   status to 200. The body filter drops the module ctx where that
  //   function dropped it: when there is an rputs chain and the status is 200
  //   or the last buffer of the chain is not marked as the last one. A chain
  //   left in the ctx there would be sent after the response by the next
  //   handler that finalizes output.
  //   ngx_mrb_finalize_body_filter and a handler that is sending its own
  //   chain through this filter keep their own pointers to the ctx and the
  //   chain. When the response needs more than one write,
  //   ngx_http_mruby_body_filter_handler_inner then gives the request a new
  //   ctx without the chain, which only passes the writer's calls on.
  //   Otherwise the ctx stays, as it did. That is the case after Nginx.rputs
  //   and then Nginx.return, Nginx.status_code= or Nginx.send_header with
  //   another status, when nginx sends the response for that status, such
  //   as its error page. ngx_mrb_finalize_body_filter marks the ctx so that
  //   this filter passes on the calls that ngx_http_writer makes when the
  //   response needs more than one write, and the next handler that
  //   finalizes only returns the status.
  // - A body filter without a header filter still calls
  //   ngx_mrb_finalize_rputs: the mruby header filter has held the header
  //   back, so nothing is sent, and running that filter again keeps the
  //   length of the body filter's output once the body filter holds a body,
  //   which test/t/cases/filter_connection.rb pins. With an rputs chain,
  //   that function drops the ctx too, and when the response needs more
  //   than one write, ngx_http_mruby_body_filter_handler_inner gives the
  //   request the same new ctx as above.
  if (kind == NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER) {
    ngx_mrb_filter_settle_status(r, status);
    return NGX_OK;
  }

  if (kind == NGX_HTTP_MRUBY_HANDLER_BODY_FILTER && (r->header_sent || mlcf->header_filter_handler != NULL)) {
    if (ctx->rputs_chain != NULL &&
        (r->headers_out.status == NGX_HTTP_OK || !(*ctx->rputs_chain->last)->buf->last_buf)) {
      // the next context of the request gets the values of its handlers
      ngx_mrb_match_state_move(&ctx->match_state, NULL, r, r->uri_changes);
      ngx_http_set_ctx(r, NULL, ngx_http_mruby_module);
    }
    ngx_mrb_filter_settle_status(r, status);
    return NGX_OK;
  }

  if (ngx_http_get_module_ctx(r, ngx_http_mruby_module) != NULL) {
    ngx_int_t rc = ngx_mrb_finalize_rputs(r, ctx, kind);
    if (kind == NGX_HTTP_MRUBY_HANDLER_BODY_FILTER) {
      ngx_mrb_filter_settle_status(r, status);
    }
    if (kind == NGX_HTTP_MRUBY_HANDLER_CONTENT && rc == NGX_DONE) {
      return ngx_mrb_async_content_done(r, ctx);
    }
    return rc;
  }

  return NGX_OK;
}

/*
// ngx_mruby mruby state functions
*/

static ngx_int_t ngx_http_mruby_state_reinit_from_file(ngx_mrb_state_t *state, ngx_mrb_code_t *code)
{
  FILE *mrb_file;
  mrb_value proc;

  if ((mrb_file = fopen((char *)code->code.file, "r")) == NULL) {
    return NGX_ERROR;
  }

  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(state->mrb, code);
  code->ctx = mrbc_context_new(state->mrb);
  mrbc_filename(state->mrb, code->ctx, (char *)code->code.file);
  code->ctx->no_exec = TRUE;
  proc = mrb_load_file_cxt(state->mrb, mrb_file, code->ctx);
  fclose(mrb_file);
  // The proc does not use the compiler context. Free it here, and not after
  // the run: ngx_mrb_run_request returns early when the handler waits, and
  // the code of mruby_add_handler, which is made for one request, is gone when
  // the handler ends.
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(state->mrb, code);

  if (!mrb_proc_p(proc)) {
    // the caller logs and clears the exception in mrb->exc
    return NGX_ERROR;
  }

  // Keep a persistent code's recompiled proc from the GC. ngx_mrb_run saves
  // the GC arena before this reload and restores it below the new proc after
  // the run, so the arena no longer holds it; without a root a later GC frees
  // it, and a location with mruby_cache on that shares this code would then
  // run a freed proc. Register the new proc and release the one it replaces. A
  // per-request mruby_add_handler code is not persistent and has no config
  // proc: its proc stays in the request's arena, as before, so that nothing
  // holds it after the request ends.
  if (code->persistent && code->proc_registered) {
    ngx_mrb_gc_roots_remove(state->mrb, code->proc_slot);
    code->proc_registered = 0;
  }
  code->proc = mrb_proc_ptr(proc);
  if (code->persistent) {
    code->proc_slot = ngx_mrb_gc_roots_add(state->mrb, proc);
    code->proc_registered = 1;
  }

  return NGX_OK;
}

static ngx_mrb_code_t *ngx_http_mruby_mrb_code_from_file(ngx_pool_t *pool, ngx_str_t *code_file_path)
{
  ngx_mrb_code_t *code;
  size_t len;

  code = ngx_pcalloc(pool, sizeof(*code));
  if (code == NULL) {
    return NGX_CONF_UNSET_PTR;
  }

  len = code_file_path->len;
  code->code.file = ngx_palloc(pool, len + 1);
  if (code->code.file == NULL) {
    return NGX_CONF_UNSET_PTR;
  }
  ngx_cpystrn((u_char *)code->code.file, (u_char *)code_file_path->data, code_file_path->len + 1);
  code->code_type = NGX_MRB_CODE_TYPE_FILE;
  code->cache = OFF;
  return code;
}

static ngx_mrb_code_t *ngx_http_mruby_mrb_code_from_string(ngx_pool_t *pool, ngx_str_t *code_s)
{
  ngx_mrb_code_t *code;
  size_t len;

  code = ngx_pcalloc(pool, sizeof(*code));
  if (code == NULL) {
    return NGX_CONF_UNSET_PTR;
  }
  len = code_s->len;
  code->code.string = ngx_palloc(pool, len + 1);
  if (code->code.string == NULL) {
    return NGX_CONF_UNSET_PTR;
  }
  ngx_cpystrn((u_char *)code->code.string, code_s->data, len + 1);
  code->code_type = NGX_MRB_CODE_TYPE_STRING;
  code->cache = ON;
  return code;
}

static ngx_int_t ngx_http_mruby_shared_state_init(ngx_conf_t *cf, ngx_mrb_state_t *state)
{
  mrb_state *mrb;

  mrb = mrb_open();
  if (mrb == NULL) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "%s: mrb_open() failed", MODULE_NAME);
    return NGX_ERROR;
  }
  /* mruby 4.x returns the state with mrb->exc set, where 3.3 printed the
     exception and returned NULL, when the initialization of the core or of an
     mrbgem raised. What comes after the raise is not initialized, so the state
     is not used. */
  if (mrb->exc != NULL) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "%s: mrb_open() failed: %s raised while initializing mruby", MODULE_NAME,
                       mrb_obj_classname(mrb, mrb_obj_value(mrb->exc)));
    mrb_print_error(mrb);
    mrb_close(mrb);
    return NGX_ERROR;
  }
  ngx_mrb_gc_settings(mrb);
  ngx_mrb_class_init(mrb);
  if (ngx_mrb_gc_roots_init(mrb) != NGX_OK || ngx_http_mruby_syms_init(mrb) != NGX_OK ||
      ngx_mrb_match_state_init(mrb) != NGX_OK) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "%s: failed to make the GC root holder of the mrb_state", MODULE_NAME);
    mrb_close(mrb);
    return NGX_ERROR;
  }

  state->mrb = mrb;

  return NGX_OK;
}

static ngx_int_t ngx_http_mruby_shared_state_compile(ngx_conf_t *cf, ngx_mrb_state_t *state, ngx_mrb_code_t *code)
{
  FILE *mrb_file;
  mrb_value proc;

  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(state->mrb, code);
  code->ctx = mrbc_context_new(state->mrb);
  code->ctx->no_exec = TRUE;
#ifdef NGX_MRUBY_IREP_DEBUG
  code->ctx->dump_result = TRUE;
#endif

  if (code->code_type == NGX_MRB_CODE_TYPE_FILE) {
    if ((mrb_file = fopen((char *)code->code.file, "r")) == NULL) {
      return NGX_ERROR;
    }
    mrbc_filename(state->mrb, code->ctx, (char *)code->code.file);
    proc = mrb_load_file_cxt(state->mrb, mrb_file, code->ctx);
    fclose(mrb_file);
  } else {
    mrbc_filename(state->mrb, code->ctx, "INLINE CODE");
    proc = mrb_load_string_cxt(state->mrb, (char *)code->code.string, code->ctx);
  }

  if (!mrb_proc_p(proc)) {
    return NGX_ERROR;
  }

  code->proc = mrb_proc_ptr(proc);
  code->persistent = 1;
#ifdef NGX_MRUBY_IREP_DEBUG
  /* mrb_codedump_all() is not declared in mruby headers. So just follows the mruby way. See mruby/src/load.c. */
  void mrb_codedump_all(mrb_state *, struct RProc *);
  mrb_codedump_all(state->mrb, code->proc);
#endif

  if (code->code_type == NGX_MRB_CODE_TYPE_FILE) {
    ngx_conf_log_error(NGX_LOG_NOTICE, cf, 0, "%s NOTICE %s:%d: compile info: code->code.file=(%s) code->cache=(%d)",
                       MODULE_NAME, __func__, __LINE__, code->code.file, code->cache);
  } else {
    ngx_conf_log_error(NGX_LOG_NOTICE, cf, 0,
                       "%s NOTICE %s:%d: compile info: "
                       "code->code.string=(%s) code->cache=(%d)",
                       MODULE_NAME, __func__, __LINE__, code->code.string, code->cache);
  }

  return NGX_OK;
}

/*
// ngx_mruby mruby directive functions
*/

/* helpers */
static char *ngx_http_mruby_initialize_inline_code(ngx_conf_t *cf, ngx_mrb_state_t *state, ngx_mrb_code_t **code,
                                                   const char *func_name)
{
  ngx_str_t *value;
  ngx_int_t rc;

  if (*code != NGX_CONF_UNSET_PTR) {
    return "is duplicated";
  }

  value = cf->args->elts;
  *code = ngx_http_mruby_mrb_code_from_string(cf->pool, &value[1]);
  if (*code == NGX_CONF_UNSET_PTR) {
    return NGX_CONF_ERROR;
  }
  rc = ngx_http_mruby_shared_state_compile(cf, state, *code);
  if (rc != NGX_OK) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, MODULE_NAME " : %s mrb_string(%s) load failed", func_name, value[1].data);
    return NGX_CONF_ERROR;
  }

  return NGX_CONF_OK;
}

static char *ngx_http_mruby_initialize_code(ngx_conf_t *cf, ngx_mrb_state_t *state, ngx_mrb_code_t **code,
                                            const char *func_name)
{
  ngx_str_t *value;
  ngx_int_t rc;

  if (*code != NGX_CONF_UNSET_PTR) {
    return "is duplicated";
  }

  value = cf->args->elts;
  *code = ngx_http_mruby_mrb_code_from_file(cf->pool, &value[1]);
  if (*code == NGX_CONF_UNSET_PTR) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, MODULE_NAME " : %s mrb_file(%s) open failed", func_name, value[1].data);
    return NGX_CONF_ERROR;
  }
  if (cf->args->nelts == 3) {
    if (ngx_strcmp(value[2].data, "cache") == 0) {
      (*code)->cache = ON;
    } else {
      ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "invalid parameter \"%V\", valid parameter is only \"cache\"",
                         &value[2]);
      return NGX_CONF_ERROR;
    }
  }
  rc = ngx_http_mruby_shared_state_compile(cf, state, *code);
  if (rc != NGX_OK) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, MODULE_NAME " : %s mrb_file(%s) open failed", func_name, value[1].data);
    return NGX_CONF_ERROR;
  }

  return NGX_CONF_OK;
}

static char *ngx_http_mruby_server_config_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_srv_conf_t *mscf = (ngx_http_mruby_srv_conf_t *)conf;
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  char *rc;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mscf->state = mmcf->state;

  rc = ngx_http_mruby_initialize_inline_code(cf, mmcf->state, &mscf->server_config_inline_code, __func__);
  if (rc != NGX_CONF_OK) {
    return rc;
  }

  if (mscf->server_config_inline_code != NGX_CONF_UNSET_PTR) {
    ngx_int_t ret;
    void *prev_ud;
    mscf->cf = cf;
    mscf->cscf = ngx_http_conf_get_module_srv_conf(cf, ngx_http_core_module);
    prev_ud = mmcf->state->mrb->ud;
    mmcf->state->mrb->ud = mscf;
    ret = ngx_mrb_run_conf(cf, mmcf->state, mscf->server_config_inline_code);
    /* cf lives only while the configuration is parsed (see ngx_mrb_add_listener()) */
    mmcf->state->mrb->ud = prev_ud;
    mscf->cf = NULL;
    mscf->cscf = NULL;
    if (ret != NGX_OK) {
      return NGX_CONF_ERROR;
    }
  }

  return NGX_CONF_OK;
}

#if (NGX_HTTP_SSL)

static char *ngx_http_mruby_ssl_handshake_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_srv_conf_t *mscf = ngx_http_conf_get_module_srv_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mscf->state = mmcf->state;

  return ngx_http_mruby_initialize_code(cf, mscf->state, &mscf->ssl_handshake_code, __func__);
}

static char *ngx_http_mruby_ssl_handshake_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_srv_conf_t *mscf = ngx_http_conf_get_module_srv_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mscf->state = mmcf->state;

  return ngx_http_mruby_initialize_inline_code(cf, mmcf->state, &mscf->ssl_handshake_inline_code, __func__);
}
#endif /* NGX_HTTP_SSL */

static char *ngx_http_mruby_init_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);

  return ngx_http_mruby_initialize_code(cf, mmcf->state, &mmcf->init_code, __func__);
}

static char *ngx_http_mruby_init_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);

  return ngx_http_mruby_initialize_inline_code(cf, mmcf->state, &mmcf->init_code, __func__);
}

static char *ngx_http_mruby_init_worker_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);

  return ngx_http_mruby_initialize_code(cf, mmcf->state, &mmcf->init_worker_code, __func__);
}

static char *ngx_http_mruby_init_worker_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);

  return ngx_http_mruby_initialize_inline_code(cf, mmcf->state, &mmcf->init_worker_code, __func__);
}

static char *ngx_http_mruby_exit_worker_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);

  return ngx_http_mruby_initialize_code(cf, mmcf->state, &mmcf->exit_worker_code, __func__);
}

static char *ngx_http_mruby_exit_worker_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);

  return ngx_http_mruby_initialize_inline_code(cf, mmcf->state, &mmcf->exit_worker_code, __func__);
}

static char *ngx_http_mruby_output_filter_error(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                     "mruby_output_filter{,_code} was deleted from v1.17.2, you should use "
                     "mruby_output_body_filter{,_code} for response body, or use "
                     "mruby_output_header_filter{,_code} for response headers.");
  return NGX_CONF_ERROR;
}

static char *ngx_http_mruby_post_read_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  return ngx_http_mruby_initialize_code(cf, mlcf->state, &mlcf->post_read_code, __func__);
}

static char *ngx_http_mruby_server_rewrite_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  return ngx_http_mruby_initialize_code(cf, mlcf->state, &mlcf->server_rewrite_code, __func__);
}

static char *ngx_http_mruby_rewrite_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  return ngx_http_mruby_initialize_code(cf, mlcf->state, &mlcf->rewrite_code, __func__);
}

static char *ngx_http_mruby_access_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  return ngx_http_mruby_initialize_code(cf, mlcf->state, &mlcf->access_code, __func__);
}

static char *ngx_http_mruby_content_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  return ngx_http_mruby_initialize_code(cf, mlcf->state, &mlcf->content_code, __func__);
}

static char *ngx_http_mruby_log_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  return ngx_http_mruby_initialize_code(cf, mlcf->state, &mlcf->log_code, __func__);
}

static char *ngx_http_mruby_post_read_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  return ngx_http_mruby_initialize_inline_code(cf, mmcf->state, &mlcf->post_read_inline_code, __func__);
}

static char *ngx_http_mruby_server_rewrite_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  return ngx_http_mruby_initialize_inline_code(cf, mmcf->state, &mlcf->server_rewrite_inline_code, __func__);
}

static char *ngx_http_mruby_rewrite_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  return ngx_http_mruby_initialize_inline_code(cf, mmcf->state, &mlcf->rewrite_inline_code, __func__);
}

static char *ngx_http_mruby_access_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  return ngx_http_mruby_initialize_inline_code(cf, mmcf->state, &mlcf->access_inline_code, __func__);
}

static char *ngx_http_mruby_content_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  return ngx_http_mruby_initialize_inline_code(cf, mmcf->state, &mlcf->content_inline_code, __func__);
}

static char *ngx_http_mruby_log_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  return ngx_http_mruby_initialize_inline_code(cf, mmcf->state, &mlcf->log_inline_code, __func__);
}

static char *ngx_http_mruby_body_filter_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;
  char *rc;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  rc = ngx_http_mruby_initialize_code(cf, mlcf->state, &mlcf->body_filter_code, __func__);
  if (rc != NGX_CONF_OK) {
    return rc;
  }
  mmcf->enabled_body_filter = 1;
  mmcf->enabled_header_filter = 1;
  mlcf->body_filter_handler = cmd->post;

  return NGX_CONF_OK;
}

static char *ngx_http_mruby_header_filter_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;
  char *rc;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  rc = ngx_http_mruby_initialize_code(cf, mlcf->state, &mlcf->header_filter_code, __func__);
  if (rc != NGX_CONF_OK) {
    return rc;
  }
  mmcf->enabled_header_filter = 1;
  mlcf->header_filter_handler = cmd->post;

  return NGX_CONF_OK;
}

static char *ngx_http_mruby_body_filter_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;
  char *rc;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  rc = ngx_http_mruby_initialize_inline_code(cf, mmcf->state, &mlcf->body_filter_inline_code, __func__);
  if (rc != NGX_CONF_OK) {
    return rc;
  }
  mmcf->enabled_body_filter = 1;
  mmcf->enabled_header_filter = 1;
  mlcf->body_filter_handler = cmd->post;

  return NGX_CONF_OK;
}

static char *ngx_http_mruby_header_filter_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;
  char *rc;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  rc = ngx_http_mruby_initialize_inline_code(cf, mmcf->state, &mlcf->header_filter_inline_code, __func__);
  if (rc != NGX_CONF_OK) {
    return rc;
  }
  mmcf->enabled_header_filter = 1;
  mlcf->header_filter_handler = cmd->post;

  return NGX_CONF_OK;
}

#if defined(NDK) && NDK
/*
 * Runs in the script of the rewrite module after the code of each mruby_set
 * handler. When that handler called Nginx.redirect with a local URI, it ends
 * the script, as the code of "return" does: the directives after mruby_set
 * are of the location that the request leaves. The result NGX_DECLINED of the
 * script takes the request to the next handler of the phase,
 * ngx_http_mruby_set_redirect_handler.
 */
static void ngx_http_mruby_set_redirect_code(ngx_http_script_engine_t *e)
{
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(e->request, ngx_http_mruby_module);

  e->ip += sizeof(ngx_http_script_code_pt);

  if (ctx != NULL && ctx->redirect != NULL) {
    e->ip = ndk_http_script_exit;
    e->status = NGX_DECLINED;
  }
}

/*
 * The last handler of the server rewrite and rewrite phases, behind the one of
 * the rewrite module, in a configuration with mruby_set: makes the internal
 * redirect of an mruby_set handler that called Nginx.redirect. The redirect
 * cannot be made in the script of the rewrite module, because nginx would
 * take the result of the script for one of the other location.
 */
static ngx_int_t ngx_http_mruby_set_redirect_handler(ngx_http_request_t *r)
{
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);

  if (ctx == NULL || ctx->redirect == NULL) {
    return NGX_DECLINED;
  }

  ngx_mrb_internal_redirect(r, ctx, ctx->redirect);
  ngx_http_finalize_request(r, NGX_DONE);

  return NGX_DONE;
}

static char *ngx_http_mruby_set_inner(ngx_conf_t *cf, ngx_command_t *cmd, void *conf, code_type_t type)
{
  char *msg;
  ngx_str_t *value;
  ndk_http_rewrite_loc_conf_t *rlcf;
  ngx_http_script_code_pt *redirect_code;
  ndk_set_var_t filter;
  ngx_http_mruby_set_var_data_t *filter_data;
  ngx_http_variable_t *variable;
  ngx_str_t name;
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;
  ngx_int_t rc;
  ngx_mrb_code_t **code;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mlcf->state = mmcf->state;

  value = cf->args->elts;

  filter.type = NDK_SET_VAR_MULTI_VALUE_DATA;
  filter.func = cmd->post;
  // The handler has no use for arguments after the script. Their values would
  // go to the stack of the scripts of the rewrite module, whose size in an "if"
  // block is the one of the location around it.
  filter.size = 0;

  filter_data = ngx_pcalloc(cf->pool, sizeof(ngx_http_mruby_set_var_data_t));
  if (filter_data == NULL) {
    return NGX_CONF_ERROR;
  }

  filter_data->target = value[1];
  filter_data->state = mmcf->state;
  filter_data->size = filter.size;
  filter_data->script = value[2];
  if (type == NGX_MRB_CODE_TYPE_FILE) {
    filter_data->code = ngx_http_mruby_mrb_code_from_file(cf->pool, &filter_data->script);
    if (filter_data->code == NGX_CONF_UNSET_PTR) {
      ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "mrb_file(%V) open failed", &value[2]);
      return NGX_CONF_ERROR;
    }

    if (cf->args->nelts == 4) {
      if (ngx_strcmp(value[3].data, "cache") == 0) {
        filter_data->code->cache = ON;
      } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "invalid parameter \"%V\", valid parameter is only \"cache\"",
                           &value[3]);
        return NGX_CONF_ERROR;
      }
    }
  } else {
    filter_data->code = ngx_http_mruby_mrb_code_from_string(cf->pool, &filter_data->script);
  }

  rc = ngx_http_mruby_shared_state_compile(cf, filter_data->state, filter_data->code);
  if (rc != NGX_OK) {
    if (type == NGX_MRB_CODE_TYPE_FILE) {
      ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "mrb_file(%s) open failed", value[2].data);
    } else {
      ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "mrb_string(%s) load failed", value[2].data);
    }
    return NGX_CONF_ERROR;
  }
  if (filter_data->code == NGX_CONF_UNSET_PTR) {
    if (type == NGX_MRB_CODE_TYPE_FILE) {
      ngx_conf_log_error(NGX_LOG_ERR, cf, 0, "failed to load mruby script: %s %s:%d", filter_data->script.data,
                         __FUNCTION__, __LINE__, filter_data->target.data, filter_data->script.data);
    }
    return NGX_CONF_ERROR;
  }

  code = ngx_list_push(mlcf->set_code_list);
  *code = filter_data->code;
  filter.data = filter_data;
  ngx_conf_log_error(NGX_LOG_NOTICE, cf, 0, "%s NOTICE %s:%d: target variable=(%s)", MODULE_NAME, __FUNCTION__,
                     __LINE__, filter_data->target.data);

  if ((msg = ndk_set_var_multi_value_core(cf, &filter_data->target, &value[3], &filter)) != NGX_CONF_OK) {
    return msg;
  }

  // NDK has added the variable, whose name is the target without the "$"
  name.len = filter_data->target.len - 1;
  name.data = filter_data->target.data + 1;
  variable = ngx_http_add_variable(cf, &name, NGX_HTTP_VAR_CHANGEABLE);
  if (variable == NULL) {
    return NGX_CONF_ERROR;
  }
  filter_data->index = NGX_CONF_UNSET;
  if (variable->set_handler == NULL) {
    filter_data->index = ngx_http_get_variable_index(cf, &name);
    if (filter_data->index == NGX_ERROR) {
      return NGX_CONF_ERROR;
    }
  }

  rlcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_rewrite_module);
  redirect_code = ngx_http_script_start_code(cf->pool, &rlcf->codes, sizeof(ngx_http_script_code_pt));
  if (redirect_code == NULL) {
    return NGX_CONF_ERROR;
  }
  *redirect_code = ngx_http_mruby_set_redirect_code;
  mmcf->enabled_set = 1;

  return NGX_CONF_OK;
}

static char *ngx_http_mruby_set(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  return ngx_http_mruby_set_inner(cf, cmd, conf, NGX_MRB_CODE_TYPE_FILE);
}

static char *ngx_http_mruby_set_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  return ngx_http_mruby_set_inner(cf, cmd, conf, NGX_MRB_CODE_TYPE_STRING);
}
#endif

/*
// ngx_mruby mruby handler functions
*/

/*
 * The rewrite handlers, which run in every location, call this before the
 * others of the phase. When Nginx::Request#uri= has cleared r->valid_location
 * (ngx_mrb_request_uri_check_location) and "rewrite ... last" has made nginx
 * select another location since, the URI begins with the name of the new
 * location, and nginx maps it there as any other.
 */
static ngx_inline void ngx_http_mruby_location_selected(ngx_http_request_t *r)
{
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);

  if (ctx != NULL && ctx->uri_outside_location && ctx->uri_outside_changes != r->uri_changes) {
    ctx->uri_outside_location = 0;
    r->valid_location = 1;
  }
}

#define NGX_MRUBY_DEFINE_METHOD_NGX_HANDLER(handler_name, _code, _kind)                                                \
  static ngx_int_t ngx_http_mruby_##handler_name##_handler(ngx_http_request_t *r)                                      \
  {                                                                                                                    \
    ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);                        \
    ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);                          \
    if (mmcf->state == NGX_CONF_UNSET_PTR) {                                                                           \
      return NGX_DECLINED;                                                                                             \
    }                                                                                                                  \
    if (_kind == NGX_HTTP_MRUBY_HANDLER_REWRITE) {                                                                     \
      ngx_http_mruby_location_selected(r);                                                                             \
    }                                                                                                                  \
    if (_code == NGX_CONF_UNSET_PTR) {                                                                                 \
      return NGX_DECLINED;                                                                                             \
    }                                                                                                                  \
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "hooked mruby file-based " #handler_name " code: %s",           \
                  _code->code.file);                                                                                   \
    return ngx_mrb_run(r, mmcf->state, _code, mlcf->cached, NULL, _kind);                                              \
  }

NGX_MRUBY_DEFINE_METHOD_NGX_HANDLER(post_read, mlcf->post_read_code, NGX_HTTP_MRUBY_HANDLER_POST_READ)
NGX_MRUBY_DEFINE_METHOD_NGX_HANDLER(server_rewrite, mlcf->server_rewrite_code, NGX_HTTP_MRUBY_HANDLER_SERVER_REWRITE)
NGX_MRUBY_DEFINE_METHOD_NGX_HANDLER(rewrite, mlcf->rewrite_code, NGX_HTTP_MRUBY_HANDLER_REWRITE)
NGX_MRUBY_DEFINE_METHOD_NGX_HANDLER(access, mlcf->access_code, NGX_HTTP_MRUBY_HANDLER_ACCESS)
NGX_MRUBY_DEFINE_METHOD_NGX_HANDLER(log, mlcf->log_code, NGX_HTTP_MRUBY_HANDLER_LOG)

static ngx_int_t ngx_http_mruby_content_handler(ngx_http_request_t *r)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);

  ngx_mrb_code_t *code;
  size_t root;
  ngx_str_t path;
  ngx_flag_t cached = mlcf->cached;

  if (mlcf->add_handler) {
    if (ngx_http_map_uri_to_path(r, &path, &root, 0) == NULL) {
      // path is not set: nginx returns NULL before it writes to it, for
      // example for an alias when the URI was rewritten. 500 is what nginx's
      // static module answers then.
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s:%d request_file(%V) map failed", __FUNCTION__, __LINE__,
                    &r->uri);
      return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    if (access((const char *)path.data, F_OK) != 0) {
      ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "%s:%d request_file(%s) not found", __FUNCTION__, __LINE__,
                    path.data);
      return NGX_HTTP_NOT_FOUND;
    }
    code = ngx_http_mruby_mrb_code_from_file(r->pool, &path);
    if (code == NGX_CONF_UNSET_PTR) {
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s:%d mrb_file(%s) open failed", __FUNCTION__, __LINE__,
                    path.data);
      return NGX_ERROR;
    }
    // mruby_add_handler makes this code from the request path, uncompiled, on
    // every request, so it has to be compiled on every request. Run it as not
    // cached, whatever mruby_cache the location sets: a cached run would skip
    // the compile and pass a null proc to the fiber, which ends the worker.
    cached = 0;
  } else {
    code = mlcf->content_code;
  }
  if (code == NGX_CONF_UNSET_PTR) {
    return NGX_DECLINED;
  }
  ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "hooked mruby file-based content code: %s", code->code.file);
  return ngx_mrb_run(r, mmcf->state, code, cached, NULL, NGX_HTTP_MRUBY_HANDLER_CONTENT);
}

#define NGX_MRUBY_DEFINE_METHOD_NGX_INLINE_HANDLER(handler_name, _code, _kind)                                         \
  static ngx_int_t ngx_http_mruby_##handler_name##_inline_handler(ngx_http_request_t *r)                               \
  {                                                                                                                    \
    ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);                        \
    ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);                          \
    if (mmcf->state == NGX_CONF_UNSET_PTR) {                                                                           \
      return NGX_DECLINED;                                                                                             \
    }                                                                                                                  \
    if (_kind == NGX_HTTP_MRUBY_HANDLER_REWRITE) {                                                                     \
      ngx_http_mruby_location_selected(r);                                                                             \
    }                                                                                                                  \
    if (_code == NGX_CONF_UNSET_PTR) {                                                                                 \
      return NGX_DECLINED;                                                                                             \
    }                                                                                                                  \
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "hooked mruby inline " #handler_name " code: %uz bytes",        \
                  ngx_strlen(_code->code.string));                                                                     \
    return ngx_mrb_run(r, mmcf->state, _code, 1, NULL, _kind);                                                         \
  }

NGX_MRUBY_DEFINE_METHOD_NGX_INLINE_HANDLER(post_read, mlcf->post_read_inline_code, NGX_HTTP_MRUBY_HANDLER_POST_READ)
NGX_MRUBY_DEFINE_METHOD_NGX_INLINE_HANDLER(server_rewrite, mlcf->server_rewrite_inline_code,
                                           NGX_HTTP_MRUBY_HANDLER_SERVER_REWRITE)
NGX_MRUBY_DEFINE_METHOD_NGX_INLINE_HANDLER(rewrite, mlcf->rewrite_inline_code, NGX_HTTP_MRUBY_HANDLER_REWRITE)
NGX_MRUBY_DEFINE_METHOD_NGX_INLINE_HANDLER(access, mlcf->access_inline_code, NGX_HTTP_MRUBY_HANDLER_ACCESS)
NGX_MRUBY_DEFINE_METHOD_NGX_INLINE_HANDLER(content, mlcf->content_inline_code, NGX_HTTP_MRUBY_HANDLER_CONTENT)
NGX_MRUBY_DEFINE_METHOD_NGX_INLINE_HANDLER(log, mlcf->log_inline_code, NGX_HTTP_MRUBY_HANDLER_LOG)

#if defined(NDK) && NDK
/*
 * The value v of the variable when the code of an mruby_set handler has none, for the
 * directives of the same script after it. nginx stores v in the variable for every result
 * rc, and NDK gives v a value for NGX_OK only: v would be that of an earlier directive,
 * which has used the same place on the stack of the script.
 * - The code waits (NGX_DONE, and NGX_AGAIN for a subrequest): the variable keeps the
 *   value that it has. One without a value is empty.
 * - The code has returned nil after a status, which rc has then: the variable is empty,
 *   as without the status.
 */
static ngx_int_t ngx_http_mruby_set_no_value(ngx_http_request_t *r, ngx_http_mruby_set_var_data_t *filter_data,
                                             ngx_int_t rc, ngx_http_variable_value_t *v)
{
  ngx_http_variable_value_t *earlier;
  ngx_str_t value;

  if (rc == NGX_OK) {
    return rc;
  }

  ngx_mrb_set_empty_result(&filter_data->target, &value);
  if ((rc == NGX_DONE || rc == NGX_AGAIN) && filter_data->index != NGX_CONF_UNSET) {
    earlier = &r->variables[filter_data->index];
    if (earlier->valid && !earlier->not_found && earlier->len != 0) {
      value.len = earlier->len;
      value.data = earlier->data;
    }
  }
  v->len = value.len;
  v->data = value.data;

  return rc;
}

static ngx_int_t ngx_http_mruby_set_handler(ngx_http_request_t *r, ngx_str_t *val, ngx_http_variable_value_t *v,
                                            void *data)
{
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_set_var_data_t *filter_data;

  filter_data = data;

  ngx_http_mruby_ctx_t *ctx = ngx_mrb_http_get_module_ctx(filter_data->state->mrb, r);
  ctx->set_var_target = filter_data->target;

  if (filter_data->state == NGX_CONF_UNSET_PTR) {
    return NGX_DECLINED;
  }

  if (filter_data->code == NGX_CONF_UNSET_PTR) {
    return NGX_DECLINED;
  }
  ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "hooked mruby file-based set_handler code: %s",
                filter_data->code->code.file);
  return ngx_http_mruby_set_no_value(
      r, filter_data,
      ngx_mrb_run(r, filter_data->state, filter_data->code, mlcf->cached, val, NGX_HTTP_MRUBY_HANDLER_SET), v);
}

static ngx_int_t ngx_http_mruby_set_inline_handler(ngx_http_request_t *r, ngx_str_t *val, ngx_http_variable_value_t *v,
                                                   void *data)
{
  ngx_http_mruby_set_var_data_t *filter_data;
  filter_data = data;
  ngx_http_mruby_ctx_t *ctx = ngx_mrb_http_get_module_ctx(filter_data->state->mrb, r);
  ctx->set_var_target = filter_data->target;

  ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "hooked mruby inline set_handler code: %uz bytes",
                ngx_strlen(filter_data->code->code.string));
  return ngx_http_mruby_set_no_value(
      r, filter_data, ngx_mrb_run(r, filter_data->state, filter_data->code, 1, val, NGX_HTTP_MRUBY_HANDLER_SET), v);
}
#endif

/*
// ngx_mruby mruby filter functions
*/

static void ngx_http_mruby_header_filter_init(void)
{
  ngx_http_next_header_filter = ngx_http_top_header_filter;
  ngx_http_top_header_filter = ngx_http_mruby_header_filter;
}

static void ngx_http_mruby_body_filter_init(void)
{
  ngx_http_next_body_filter = ngx_http_top_body_filter;
  ngx_http_top_body_filter = ngx_http_mruby_body_filter;
}

static void ngx_http_mruby_filter_cleanup(void *data)
{
  ngx_http_mruby_ctx_t *ctx;
  ctx = (ngx_http_mruby_ctx_t *)data;
  ngx_memzero(ctx, sizeof(ngx_http_mruby_ctx_t));
}

// Whether If-Match names the ETag of the response, as nginx's filter for these
// conditions reads the header.
static ngx_flag_t ngx_http_mruby_etag_matches(ngx_http_request_t *r)
{
  ngx_str_t *list = &r->headers_in.if_match->value, *etag;
  u_char *start = list->data, *end = list->data + list->len;

  if (list->len == 1 && *start == '*') {
    return 1;
  }
  if (r->headers_out.etag == NULL) {
    return 0;
  }

  etag = &r->headers_out.etag->value;
  while (etag->len <= (size_t)(end - start) && start < end) {
    if (ngx_strncmp(start, etag->data, etag->len) == 0) {
      start += etag->len;
      while (start < end && (*start == ' ' || *start == '\t')) {
        start++;
      }
      if (start == end || *start == ',') {
        return 1;
      }
    }

    while (start < end && *start != ',') {
      start++;
    }
    while (start < end && (*start == ' ' || *start == '\t' || *start == ',')) {
      start++;
    }
  }

  return 0;
}

/*
 * The first header filter. nginx's filter for If-Match and If-Unmodified-Since
 * sends the 412 for a condition that does not hold from inside
 * ngx_http_send_header, and ends the request at once then. While a subrequest is
 * the active request of the connection, such as that of an mruby_set handler, for
 * which nginx does not wait, or one whose end has resumed the handler that writes
 * the response, what the main request sends waits behind the subrequest, and would
 * not go out any more. Here the 412 is the result of ngx_http_send_header instead,
 * as the 416 of nginx's range filter is, and the request ends with it as with
 * another status. The connection closes after it, as it does after nginx's.
 *
 * The slice filter, which runs after this one, makes a 200 of the 206 for the first
 * part of a response, and nginx reads the conditions after that.
 */
static ngx_int_t ngx_http_mruby_condition_filter(ngx_http_request_t *r)
{
  ngx_http_headers_in_t *in = &r->headers_in;
  ngx_uint_t status = r->headers_out.status;

  if (r->connection->data == r || r != r->main || r->disable_not_modified) {
    return ngx_http_mruby_top_header_filter(r);
  }
  if (status != NGX_HTTP_OK && (status != NGX_HTTP_PARTIAL_CONTENT || ngx_http_mruby_slice_module == NULL ||
                                ngx_http_get_module_ctx(r, (*ngx_http_mruby_slice_module)) == NULL)) {
    return ngx_http_mruby_top_header_filter(r);
  }

  if ((in->if_unmodified_since == NULL ||
       (r->headers_out.last_modified_time != (time_t)-1 &&
        ngx_parse_http_time(in->if_unmodified_since->value.data, in->if_unmodified_since->value.len) >=
            r->headers_out.last_modified_time)) &&
      (in->if_match == NULL || ngx_http_mruby_etag_matches(r))) {
    return ngx_http_mruby_top_header_filter(r);
  }

  ngx_http_clean_header(r);
  r->allow_ranges = 0;
  r->keepalive = 0;

  return NGX_HTTP_PRECONDITION_FAILED;
}

static ngx_int_t ngx_http_mruby_body_filter_handler_inner(ngx_http_request_t *r, ngx_chain_t *in, code_type_t type)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_ctx_t *ctx = ngx_mrb_http_get_module_ctx(NULL, r);
  ngx_http_mruby_ctx_t *next;
  off_t content_length_n;
  ngx_flag_t last_buf_due;

  ngx_int_t rc;

  if (ctx == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "failed to allocate context %s:%d", __FUNCTION__, __LINE__);
    return NGX_ERROR;
  }

  if (ctx->phase == NGX_HTTP_MRUBY_FILTER_PASS) {
    return ngx_http_next_body_filter(r, in);
  }
  // The response is already framed and sent once r->header_sent is set, which
  // the header of a location with a body filter reaches only through
  // ngx_mrb_finalize_body_filter (the mruby header filter holds it until then,
  // or marks a ctx whose header goes on at once with PASS).
  // So r->header_sent is 0 on every legitimate first or read-continuation call
  // and 1 only on a spurious later call with a fresh ctx: the empty last buffer
  // that an upstream's ngx_http_send_special sends after the body, when an
  // earlier handler's Nginx.rputs leftover dropped the module ctx and no PASS
  // ctx was made (a response that went out in one write). Pass that call on
  // instead of reading an empty body and running the body filter code again:
  // a code that makes bytes from an empty body (a prepend or append) would
  // otherwise produce them here, after the response was already framed and sent.
  if (r->header_sent) {
    ctx->phase = NGX_HTTP_MRUBY_FILTER_PASS;
    return ngx_http_next_body_filter(r, in);
  }
  ctx->phase = NGX_HTTP_MRUBY_FILTER_PROCESS;

  if ((rc = ngx_http_mruby_read_body(r, in, ctx)) != NGX_OK) {
    if (rc == NGX_AGAIN) {
      ctx->phase = NGX_HTTP_MRUBY_FILTER_READ;
      return NGX_OK;
    }
    // The body does not come to its end. The header has not gone out, and
    // the connection closes without a response. The response of a main
    // request goes on without the output of the subrequest.
    if (rc == NGX_ABORT) {
      ctx->phase = NGX_HTTP_MRUBY_FILTER_PASS;
      return r == r->main ? NGX_ERROR : NGX_OK;
    }
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "failed to read body %s:%d", __FUNCTION__, __LINE__);
    return NGX_ERROR;
  }

  r->connection->buffered &= ~0x08;
  content_length_n = r->headers_out.content_length_n;

  // The last buffer that is due comes after this call. The one that the
  // addition filter of nginx sends from inside it, after the part that it
  // adds, ends the response.
  last_buf_due = ctx->last_buf_due;
  ctx->last_buf_due = 0;

  if (type == NGX_MRB_CODE_TYPE_FILE) {
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "hooked mruby file-based body_filter_handler code: %s",
                  mlcf->body_filter_code->code.file);
    rc = ngx_mrb_run(r, mmcf->state, mlcf->body_filter_code, mlcf->cached, NULL, NGX_HTTP_MRUBY_HANDLER_BODY_FILTER);
  } else {
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "hooked mruby inline body_filter_inline_handler code: %uz bytes",
                  ngx_strlen(mlcf->body_filter_inline_code->code.string));

    rc = ngx_mrb_run(r, mmcf->state, mlcf->body_filter_inline_code, mlcf->cached, NULL,
                     NGX_HTTP_MRUBY_HANDLER_BODY_FILTER);
  }

  if (rc == NGX_ERROR) {
    return NGX_ERROR;
  }

  if (ctx->filter_redirect != NULL) {
    return ngx_mrb_filter_redirect_start(r, ctx, NGX_HTTP_MRUBY_HANDLER_BODY_FILTER);
  }

  // Nginx.rputs adds the length of its text, which is not in the body that
  // the filter sends
  r->headers_out.content_length_n = content_length_n;

  rc = ngx_mrb_finalize_body_filter(r, ctx);

  ctx->last_buf_due = last_buf_due;

  // When an earlier handler's Nginx.rputs chain is still in the module ctx,
  // the run of the code above drops the ctx, so that a later handler does not
  // send that chain after the response. ngx_mrb_run_request drops it when the
  // location has an mruby header filter or the header is out. Otherwise
  // ngx_mrb_run_request calls ngx_mrb_finalize_rputs, which drops it: the
  // phase of the ctx is still NGX_HTTP_MRUBY_FILTER_PROCESS there, so that
  // function does not make the new ctx that it makes after the body filter
  // has sent a response. ngx_mrb_finalize_body_filter marked this ctx, which
  // the request no longer has, with NGX_HTTP_MRUBY_FILTER_PASS. When nginx
  // could not send the whole response in one write (sendfile_max_chunk,
  // limit_rate, a client that reads slowly), ngx_http_writer calls this
  // filter again with no new data, and without a ctx the filter would start
  // to read a new body and hold the call back until send_timeout. A
  // subrequest that was not the active request (an SSI include after another
  // one) has its output in r->postponed, which nginx sends through the same
  // calls once the subrequest is active. The request gets a new, empty ctx
  // with that phase instead, as ngx_mrb_finalize_rputs does: it holds no
  // chain, and the filter passes the writer's calls on. It also says that the
  // last buffer of nginx is still due. A response that went out in one write
  // leaves no ctx otherwise, as before.
  if (rc != NGX_ERROR && ngx_http_get_module_ctx(r, ngx_http_mruby_module) == NULL &&
      (last_buf_due || r->buffered || r->connection->buffered || r->postponed)) {
    next = ngx_pcalloc(r->pool, sizeof(ngx_http_mruby_ctx_t));
    if (next == NULL) {
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "failed to allocate memory from r->pool %s:%d", __FUNCTION__,
                    __LINE__);
      return NGX_ERROR;
    }
    next->phase = NGX_HTTP_MRUBY_FILTER_PASS;
    next->last_buf_due = last_buf_due;
    // the record that the run above left with the context it dropped
    ngx_mrb_match_state_adopt(&next->match_state, r->pool, r, r->uri_changes);
    ngx_http_set_ctx(r, next, ngx_http_mruby_module);
  }

  return rc;
}

static ngx_int_t ngx_http_mruby_body_filter_handler(ngx_http_request_t *r, ngx_chain_t *in)
{
  return ngx_http_mruby_body_filter_handler_inner(r, in, NGX_MRB_CODE_TYPE_FILE);
}

static ngx_int_t ngx_http_mruby_body_filter_inline_handler(ngx_http_request_t *r, ngx_chain_t *in)
{
  return ngx_http_mruby_body_filter_handler_inner(r, in, NGX_MRB_CODE_TYPE_STRING);
}

/*
 * Whether the header is the one after which nginx connects the client with an
 * upstream: the 101 of an upstream to a request with Upgrade, or the 200 of
 * tunnel_pass to CONNECT. What follows it is no body, and nginx passes it
 * between the two connections without the filters. A response that nginx sends
 * in place of one, such as the 412 for If-Match, is no such header.
 */
static ngx_flag_t ngx_http_mruby_starts_tunnel(ngx_http_request_t *r)
{
  ngx_http_upstream_t *u = r->upstream;

  return u != NULL && u->upgrade && u->cleanup != NULL && !r->filter_finalize;
}

/*
 * Answers with the status that the code of an mruby header filter set in place
 * of the one after which nginx would connect the client with the upstream. The
 * response has the headers of the header filter and an empty body, for which
 * the body filter does not run, and the connection closes after it: nothing of
 * the upstream follows the header, and no later request goes to the upstream.
 * For a result above NGX_OK, ngx_http_upstream_send_response ends the request
 * to the upstream instead of connecting the two, and ngx_http_finalize_request
 * takes NGX_HTTP_OK as the end of a request that is answered, as from the
 * access phase.
 */
static ngx_int_t ngx_http_mruby_refuse_tunnel(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx)
{
  ngx_int_t rc;

  r->keepalive = 0;
  r->allow_ranges = 0;
  ngx_http_clear_content_length(r);
  r->headers_out.content_length_n = 0;
  ctx->phase = NGX_HTTP_MRUBY_FILTER_PASS;

  rc = ngx_http_next_header_filter(r);
  if (rc == NGX_ERROR || rc > NGX_OK) {
    return NGX_ERROR;
  }

  // Not ngx_http_next_body_filter, which is not set when the configuration
  // has no body filter.
  if (!r->header_only && ngx_http_send_special(r, NGX_HTTP_LAST) == NGX_ERROR) {
    return NGX_ERROR;
  }

  return NGX_HTTP_OK;
}

/*
 * Whether the slice module of nginx asks for a further part of the response of
 * the main request in this subrequest. Only that module sets the mark for a
 * subrequest, and the mark stays when an internal redirect (error_page, for
 * example) sends the subrequest to another location, whose response is no
 * part.
 */
static ngx_flag_t ngx_http_mruby_is_slice(ngx_http_request_t *r)
{
  return r->subrequest_ranges && r->uri_changes == NGX_HTTP_MAX_URI_CHANGES + 1;
}

/*
 * Where the part that a response to the slice module has ends in the whole
 * body: what follows the last byte of its Content-Range, which the module has
 * checked and hidden. Returns -1 for another response, such as an error page
 * that takes the place of the one with the first part: the mark of the module
 * stays, but nginx has cleared the header.
 */
static off_t ngx_http_mruby_slice_end(ngx_http_request_t *r)
{
  ngx_uint_t i;
  ngx_table_elt_t *h, *range = NULL;
  ngx_list_part_t *part = &r->headers_out.headers.part;
  u_char *p, *first, *last;

  h = part->elts;
  for (i = 0;; i++) {
    if (i >= part->nelts) {
      if (part->next == NULL) {
        break;
      }
      part = part->next;
      h = part->elts;
      i = 0;
    }
    if (h[i].hash == 0 && h[i].key.len == sizeof("Content-Range") - 1 &&
        ngx_strncasecmp(h[i].key.data, (u_char *)"Content-Range", sizeof("Content-Range") - 1) == 0) {
      range = &h[i];
    }
  }
  if (range == NULL) {
    return -1;
  }

  last = range->value.data + range->value.len;
  p = ngx_strlchr(range->value.data, last, '-');
  if (p == NULL) {
    return -1;
  }
  p++;
  while (p < last && *p == ' ') {
    p++;
  }
  first = p;
  while (p < last && *p >= '0' && *p <= '9') {
    p++;
  }

  return ngx_atoof(first, p - first) + 1;
}

// The parts that came are not the ones that the slice module asked for, and
// make no body for the body filter: the caller returns an error, which ends the
// request, and the connection closes without a response.
static void ngx_http_mruby_slice_error(ngx_http_request_t *r, const char *what)
{
  ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR: a part of a sliced response %s", MODULE_NAME, what);
}

// Gives the response to a Range that the slice module asked for, of a body of
// this length, the header of the 416 of nginx's range filter.
static ngx_int_t ngx_http_mruby_slice_refuse_range(ngx_http_request_t *r, off_t length)
{
  ngx_table_elt_t *h;

  ngx_http_clean_header(r);
  r->allow_ranges = 0;
  r->subrequest_ranges = 0;
  r->single_range = 0;

  h = ngx_list_push(&r->headers_out.headers);
  if (h == NULL) {
    return NGX_ERROR;
  }
  h->hash = 0;
#if (nginx_version >= 1023000)
  h->next = NULL;
#endif
  h->value.data = ngx_pnalloc(r->pool, sizeof("bytes */") - 1 + NGX_OFF_T_LEN);
  if (h->value.data == NULL) {
    return NGX_ERROR;
  }
  h->value.len = ngx_sprintf(h->value.data, "bytes */%O", length) - h->value.data;
  h->hash = 1;
  ngx_str_set(&h->key, "Content-Range");
  h->lowcase_key = (u_char *)"content-range";
  r->headers_out.content_range = h;

  return NGX_HTTP_RANGE_NOT_SATISFIABLE;
}

/*
 * Prepares the body filter for a response that the slice module of nginx puts
 * together. Its header filter gives the header of the first part with the
 * length of the whole response, and its body filter asks for each further part
 * in a subrequest, whose body nginx sends before anything that the main
 * request sends later. The body filter needs the whole body, so the main
 * request holds the header and collects the parts of the subrequests
 * (ngx_http_mruby_read_slice).
 *
 * The slice module takes the length of the whole response from the first part,
 * and compares only the ETag of the others, which an upstream need not send.
 * The resource can have another length by the time nginx asks for a further
 * part, or the first part can come from a cache: the parts are not those of one
 * body then, and the response ends as with a part that is missing.
 *
 * For a Range that starts after the first part, the slice module asks for the
 * parts from there on only: the body filter has no whole body to run on, and
 * nginx cannot cut the range out of the body that it would make. The client
 * gets the 416 with which nginx's range filter refuses a range.
 */
static ngx_int_t ngx_http_mruby_slice_header(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx)
{
  off_t length = r->headers_out.content_length_n;
  off_t end = ngx_http_mruby_slice_end(r);

  // a further part, which the main request collects unless its header has gone
  // on without the body filter
  if (r != r->main) {
    ctx = ngx_http_get_module_ctx(r->main, ngx_http_mruby_module);
    if (ctx != NULL && ctx->body_slices && ctx->phase == NGX_HTTP_MRUBY_FILTER_READ && end >= 0) {
      if (length != ctx->slice_length) {
        ngx_http_mruby_slice_error(r, "gives another length for the whole body than the first one");
        return NGX_ERROR;
      }
      ctx->slice_end = end;
    }
    return NGX_OK;
  }

  if (r->headers_out.status != NGX_HTTP_OK || end < 0) {
    return NGX_OK;
  }

  if (r->headers_out.content_offset == 0) {
    ctx->body_slices = end != length;
    ctx->slice_end = end;
    ctx->slice_length = length;
    // Without a body, nobody knows the length that the body filter would give
    // the one of GET.
    if (ctx->body_slices && r->method == NGX_HTTP_HEAD) {
      ngx_http_clear_content_length(r);
    }
    return NGX_OK;
  }

  ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                "%s INFO %s:%d: a range that starts after the first part of a sliced response, which the body filter "
                "needs from its start",
                MODULE_NAME, __func__, __LINE__);

  return ngx_http_mruby_slice_refuse_range(r, length);
}

/*
 * Whether the header goes on at once in a location with an mruby body filter,
 * because the body filter gets no body for it to wait for:
 * - nginx sends the header alone, and calls no body filter (r->header_only is
 *   set before the header: the response of the dav module to PUT, the
 *   subrequests of auth_request);
 * - the client is connected with an upstream after it;
 * - the response that the slice module puts together has no body (HEAD, or a
 *   304 for If-None-Match), and nginx asks for no further part once the header
 *   is out.
 * The body filter does not run for these responses.
 */
static ngx_flag_t ngx_http_mruby_header_goes_first(ngx_http_request_t *r)
{
  return r->header_only || ngx_http_mruby_starts_tunnel(r) ||
         (r == r->main && r->subrequest_ranges && r->headers_out.content_length_n < 0);
}

/*
 * Passes the header on after the code of an mruby header filter has run,
 * unless an mruby body filter is configured too. The body filter can change
 * the length of the body, so the header then waits, as it does in a location
 * with only a body filter (ngx_http_mruby_header_filter), and
 * ngx_mrb_finalize_body_filter sends it with the length of the body that the
 * body filter produced; ngx_http_mruby_body_filter sends it for a response
 * without a known length. A header that the body filter gets no body for goes
 * on at once (ngx_http_mruby_header_goes_first). The changes that the header
 * filter code made to headers_out go out with it. A response that ends at that
 * header (HEAD, 204, 304: nginx sets r->header_only) returns the result of
 * sending it, as ngx_mrb_finalize_body_filter does: nginx's handler then sends
 * no body, as it does after r->header_only, and keeps the connection for the
 * next request. A status that a filter of nginx answers instead of sending the
 * header, such as the 416 of the range filter, goes back to the caller of
 * ngx_http_send_header, which makes the response for it.
 *
 * nginx cuts no range out of a response whose status the code has changed. When
 * the slice module has only the parts from the first byte of the range on, the
 * whole body that the header describes would not follow it, and the client gets
 * the 416 as well.
 */
static ngx_int_t ngx_http_mruby_header_filter_send(ngx_http_request_t *r, ngx_http_mruby_loc_conf_t *mlcf)
{
  ngx_http_mruby_ctx_t *ctx = ngx_mrb_http_get_module_ctx(NULL, r);

  if (ctx == NULL) {
    return NGX_ERROR;
  }

  if (ctx->filter_redirect != NULL) {
    return ngx_mrb_filter_redirect_start(r, ctx, NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER);
  }

  if (ngx_http_mruby_starts_tunnel(r) && r->headers_out.status != r->upstream->headers_in.status_n) {
    return ngx_http_mruby_refuse_tunnel(r, ctx);
  }

  if (mlcf->body_filter_handler != NULL) {
    if (!ngx_http_mruby_header_goes_first(r)) {
      // Another upstream can get the body of the request later: that of the
      // location to which the code of the body filter redirects the request, and
      // that of an include, whose filter (SSI, addition) gets the header only
      // after the body filter has, also for a response without a known length.
      // nginx keeps a file with the body until the request ends instead of until
      // the header of the first upstream, as it does for its own filters that
      // make subrequests.
      if (r == r->main) {
        r->preserve_body = 1;
      }
      return NGX_OK;
    }
    ctx->phase = NGX_HTTP_MRUBY_FILTER_PASS;
    ctx->header_passed = 1;
  } else if (r == r->main && r->subrequest_ranges && r->headers_out.content_offset > 0 &&
             r->headers_out.status != NGX_HTTP_OK && ngx_http_mruby_slice_end(r) >= 0) {
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                  "%s INFO %s:%d: a range that starts after the first part of a sliced response, whose status the "
                  "header filter has changed",
                  MODULE_NAME, __func__, __LINE__);
    return ngx_http_mruby_slice_refuse_range(r, r->headers_out.content_length_n);
  }

  return ngx_http_next_header_filter(r);
}

static ngx_int_t ngx_http_mruby_header_filter_handler(ngx_http_request_t *r, ngx_chain_t *in)
{
  ngx_int_t rc;
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);

  rc = ngx_mrb_run(r, mmcf->state, mlcf->header_filter_code, mlcf->cached, NULL, NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER);
  if (rc == NGX_ERROR) {
    return NGX_ERROR;
  }

  return ngx_http_mruby_header_filter_send(r, mlcf);
}

static ngx_int_t ngx_http_mruby_header_filter_inline_handler(ngx_http_request_t *r, ngx_chain_t *in)
{
  ngx_int_t rc;
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);

  rc = ngx_mrb_run(r, mmcf->state, mlcf->header_filter_inline_code, mlcf->cached, NULL,
                   NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER);
  if (rc == NGX_ERROR) {
    return NGX_ERROR;
  }

  return ngx_http_mruby_header_filter_send(r, mlcf);
}

static ngx_int_t ngx_http_mruby_header_filter(ngx_http_request_t *r)
{
  ngx_http_mruby_loc_conf_t *mlcf;
  ngx_http_mruby_ctx_t *ctx;
  ngx_pool_cleanup_t *cln;
  ngx_int_t rc;

  // The location can be another one than that of the filter that redirects: the
  // response of an error_page comes here as well.
  if (r->buffered & NGX_HTTP_MRUBY_REDIRECT_BUFFERED) {
    return ngx_mrb_filter_redirect_drop_header(r);
  }

  mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);

  if (mlcf->header_filter_handler == NULL && mlcf->body_filter_handler == NULL) {
    return ngx_http_next_header_filter(r);
  } else {
    r->filter_need_in_memory = 1;
  }
  // a content handler that makes the response itself sends it from here
  // (ngx_http_mruby_upstream_content_handler)
  ngx_mrb_range_show(r);

  ctx = ngx_mrb_http_get_module_ctx(NULL, r);
  if (ctx == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "failed to allocate memory from r->pool %s:%d", __FUNCTION__,
                  __LINE__);
    return NGX_ERROR;
  }
  /* once the body filter has a body buffer, body_length is that buffer's length */
  if (ctx->body == NULL) {
    ctx->body_length = r->headers_out.content_length_n;
  }

  cln = ngx_pool_cleanup_add(r->pool, 0);
  if (cln == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "failed to allocate memory from r->pool %s:%d", __FUNCTION__,
                  __LINE__);
    return NGX_ERROR;
  }
  cln->handler = ngx_http_mruby_filter_cleanup;
  cln->data = ctx;

  if (mlcf->body_filter_handler != NULL && (r == r->main ? r->subrequest_ranges : ngx_http_mruby_is_slice(r))) {
    rc = ngx_http_mruby_slice_header(r, ctx);
    if (rc != NGX_OK) {
      return rc;
    }
  }

  if (mlcf->header_filter_handler == NULL) {
    return ngx_http_mruby_header_filter_send(r, mlcf);
  }

  rc = mlcf->header_filter_handler(r);
  if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
    return rc;
  }

  if (ctx->body == NULL) {
    ctx->body_length = r->headers_out.content_length_n;
  }
  return rc;
}

static ngx_int_t ngx_http_mruby_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
  ngx_http_mruby_main_conf_t *mmcf;
  ngx_http_mruby_loc_conf_t *mlcf;
  ngx_http_mruby_ctx_t *ctx;
  ngx_pool_cleanup_t *cln;
  ngx_chain_t *cl;
  ngx_int_t rc;

  if (r->buffered & NGX_HTTP_MRUBY_REDIRECT_BUFFERED) {
    return ngx_mrb_filter_redirect_drop_body(r, in);
  }

  mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);
  // The slice module of nginx asks for the parts of a response in subrequests.
  // While the main request holds the header to collect the parts, nothing of a
  // subrequest goes to the client. The output of a subrequest in memory or in
  // the background, such as Nginx::Async::HTTP.sub_request or mirror, is not
  // for the client.
  if (r != r->main) {
    ctx = ngx_http_get_module_ctx(r->main, ngx_http_mruby_module);
    if (ctx != NULL && ctx->body_slices && ctx->phase == NGX_HTTP_MRUBY_FILTER_READ && !r->subrequest_in_memory &&
        !r->background) {
      return ngx_http_mruby_read_slice(r, in, ctx);
    }
    // The parts go on as they come when the header did not wait for them
    // (ngx_http_mruby_header_goes_first). Otherwise the body filter has ended the
    // response, or another one took its place, and no part follows it.
    if (mlcf->body_filter_handler != NULL && ngx_http_mruby_is_slice(r)) {
      return ctx != NULL && ctx->header_passed ? ngx_http_next_body_filter(r, in) : NGX_ERROR;
    }
  }

  // The body filter has ended the response, and the last buffer of nginx comes
  // after that: the chunked filter would write the last chunk again for it.
  // No buffer goes on any more, not even one without the mark of the end: the
  // postpone filter can still hold the end of the response, and the chunked
  // filter looks for the mark at the last buffer of a chain only. The next
  // filters get the call without buffers, with which the write filter sends
  // what it still has.
  ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  if (ctx != NULL && ctx->last_buf_due) {
    for (cl = in; cl != NULL; cl = cl->next) {
      if (cl->buf->last_buf) {
        ctx->last_buf_due = 0;
      }
      cl->buf->pos = cl->buf->last;
      cl->buf->file_pos = cl->buf->file_last;
    }
    return ngx_http_next_body_filter(r, NULL);
  }

  if (mlcf->body_filter_handler == NULL || r->headers_out.content_length_n < 0) {
    if (r->headers_out.content_length_n < 0) {
      // not in a configuration without a body filter
      // (ngx_http_mruby_body_filter_used)
      mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
      if (mmcf->enabled_body_filter) {
        ngx_log_error(NGX_LOG_NOTICE, r->connection->log, 0,
                      "body filter don't support chunked response, go to next filter %s:%d", __FUNCTION__, __LINE__);
      }
    }

    if (mlcf->body_filter_handler != NULL) {
      // The header goes on with the first call for the body. The header
      // filters of nginx add to r->pool each time they run, and a response
      // such as an event stream comes here for each piece of its body.
      ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
      if (!r->header_sent && (ctx == NULL || !ctx->header_passed)) {
        rc = ngx_http_next_header_filter(r);
        if (rc == NGX_ERROR || rc > NGX_OK) {
          return NGX_ERROR;
        }
        if (ctx != NULL) {
          ctx->header_passed = 1;
        }
      }
      // A response that ends at the header (HEAD, 204, 304): the body is not
      // passed on, as in ngx_mrb_finalize_body_filter. Its buffers are marked
      // as sent, as the body filter does when it reads them, so that the
      // filters before this one (the copy filter) can reuse them for the rest
      // of the body; a buffer left unsent would hold the request until
      // send_timeout. The next filters still get the call, without the
      // body, so that the write filter sends the rest of a header that did
      // not go out in one write when ngx_http_writer calls again.
      if (r->header_only) {
        for (cl = in; cl != NULL; cl = cl->next) {
          cl->buf->pos = cl->buf->last;
          cl->buf->file_pos = cl->buf->file_last;
        }
        return ngx_http_next_body_filter(r, NULL);
      }
    }
    return ngx_http_next_body_filter(r, in);
  }

  ctx = ngx_mrb_http_get_module_ctx(NULL, r);
  if (ctx == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "failed to allocate memory from r->pool %s:%d", __FUNCTION__,
                  __LINE__);
    return NGX_ERROR;
  }

  cln = ngx_pool_cleanup_add(r->pool, 0);
  if (cln == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "failed to allocate memory from r->pool %s:%d", __FUNCTION__,
                  __LINE__);
    return NGX_ERROR;
  }
  cln->handler = ngx_http_mruby_filter_cleanup;
  cln->data = ctx;

  rc = mlcf->body_filter_handler(r, in);
  ngx_log_error(NGX_LOG_DEBUG, r->connection->log, 0, "body filter handler return code=(%d) %s:%d", rc, __FUNCTION__,
                __LINE__);
  return rc;
}

// Whether the last buffer of nginx came before the whole body of a response of
// a FastCGI server. nginx does not compare the two when the server closes the
// connection before the end of the response, nor for a response from the cache.
// For the other protocols, nginx ends the request itself when a part of the body
// does not come, and a body that is shorter than the header says is whole, such
// as the empty one with proxy_method HEAD. For a FastCGI server, too, a response
// to HEAD, a 204 and a 304 have no body, and a header filter can change the
// length.
static ngx_flag_t ngx_http_mruby_fastcgi_body_short(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, size_t size)
{
  ngx_http_upstream_t *u = r->upstream;

  if (size >= ctx->body_length || u == NULL || (off_t)size >= u->headers_in.content_length_n) {
    return 0;
  }

  if (r->method == NGX_HTTP_HEAD || u->headers_in.status_n == NGX_HTTP_NO_CONTENT ||
      u->headers_in.status_n == NGX_HTTP_NOT_MODIFIED || !ngx_http_mruby_from_upstream(r)) {
    return 0;
  }

  return u->conf->module.len == sizeof("fastcgi") - 1 &&
         ngx_strncmp(u->conf->module.data, "fastcgi", sizeof("fastcgi") - 1) == 0;
}

// Ends the read of the body, which is what arrived up to last, whatever
// length the header of the response has.
static ngx_int_t ngx_http_mruby_read_body_done(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, u_char *last)
{
  size_t size = last - ctx->body;

  // nginx reads no body for a 204 or a 304 of an upstream, also when the
  // length in its header is 0
  ctx->body_missing = size < ctx->body_length || ngx_http_mruby_upstream_without_body(r, r->headers_out.status);
  ctx->body_length = size;
  ctx->last = last;

  return NGX_OK;
}

// Ends the read of a body that has all the bytes that the header announced,
// before the last buffer of nginx: the response does not wait for the end of
// the upstream, which can come later (a FastCGI server ends a request with a
// record of its own).
static ngx_int_t ngx_http_mruby_read_body_early(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, u_char *last)
{
  // the end of a subrequest does not end the response
  ctx->last_buf_due = r == r->main;

  return ngx_http_mruby_read_body_done(r, ctx, last);
}

/*
 * Makes room for size more bytes of the body after the first used ones, and
 * returns where they go. The Content-Length of an upstream (ctx->body_length)
 * says how long the body will be at most, not that it will come: a body up to
 * NGX_HTTP_MRUBY_BODY_BUFFER gets its buffer in one allocation, and the buffer
 * of a longer one doubles as the bytes arrive. The buffer always has room for
 * the size bytes.
 */
static u_char *ngx_http_mruby_body_grow(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, size_t used, size_t size)
{
  u_char *body;
  size_t body_size;

  body_size = ngx_max(ctx->body_size * 2, NGX_HTTP_MRUBY_BODY_BUFFER);
  body_size = ngx_min(body_size, ctx->body_length);
  body_size = ngx_max(body_size, used + size);

  body = ngx_pnalloc(r->pool, body_size);
  if (body == NULL) {
    return NULL;
  }

  if (used > 0) {
    ngx_memcpy(body, ctx->body, used);
    ngx_pfree(r->pool, ctx->body);
  }

  ctx->body = body;
  ctx->body_size = body_size;

  return body + used;
}

// Whether nginx has ended the response of the upstream before the end of its
// body: ngx_http_upstream_finalize_request then sends a buffer that only
// flushes, and nothing follows it.
static ngx_flag_t ngx_http_mruby_upstream_ended_early(ngx_http_request_t *r, ngx_chain_t *in)
{
  ngx_chain_t *cl;

  if (r->upstream == NULL || !r->upstream->header_sent || r->upstream->cleanup != NULL) {
    return 0;
  }

  for (cl = in; cl != NULL; cl = cl->next) {
    if (cl->buf->flush) {
      return 1;
    }
  }

  return 0;
}

/*
 * The body of a subrequest in which the slice module of nginx asks for a
 * further part of the response of the main request, whose module context is
 * ctx. The body filter of the main request holds the header until it has the
 * whole body, and nginx would send the output of the subrequest at once: the
 * part goes to the body that the main request collects. nginx calls the main
 * request when the subrequest has ended, and the slice module then asks for
 * the next part or sends the last buffer.
 *
 * An internal redirect sends the subrequest to another location, which can be
 * one without output filters: error_page and X-Accel-Redirect do. The response
 * of that location is no part.
 */
static ngx_int_t ngx_http_mruby_read_slice(ngx_http_request_t *r, ngx_chain_t *in, ngx_http_mruby_ctx_t *ctx)
{
  size_t used, size, end;
  u_char *p;

  if (!ngx_http_mruby_is_slice(r)) {
    ngx_http_mruby_slice_error(r, "comes from another location");
    return NGX_ERROR;
  }

  // The part does not come to its end. nginx would go on with the next one.
  if (ngx_http_mruby_upstream_ended_early(r, in)) {
    return NGX_ERROR;
  }

  end = ngx_min(ctx->slice_end, ctx->body_length);

  for (; in != NULL; in = in->next) {
    used = ctx->last - ctx->body;
    size = in->buf->last - in->buf->pos;
    if (size > 0) {
      if (used + size > end) {
        ngx_http_mruby_slice_error(r, "is longer than its range");
        return NGX_ERROR;
      }
      p = ctx->last;
      if (size > ctx->body_size - used) {
        p = ngx_http_mruby_body_grow(r, ctx, used, size);
        if (p == NULL) {
          return NGX_ERROR;
        }
      }
      ctx->last = ngx_cpymem(p, in->buf->pos, size);
    }
    in->buf->pos = in->buf->last;
  }

  return NGX_OK;
}

static ngx_int_t ngx_http_mruby_read_body(ngx_http_request_t *r, ngx_chain_t *in, ngx_http_mruby_ctx_t *ctx)
{
  u_char *p;
  size_t size, rest;
  ngx_buf_t *b;
  ngx_chain_t *cl;

  if (ctx->body == NULL) {
    // An empty body is not NULL: the length of the body is in
    // ctx->body_length from here on (ngx_http_mruby_header_filter).
    ctx->body = (u_char *)"";
    ctx->last = ctx->body;
  }
  p = ctx->last;

  for (cl = in; cl != NULL; cl = cl->next) {
    b = cl->buf;
    size = b->last - b->pos;
    rest = ctx->body + ctx->body_length - p;
    ngx_log_error(NGX_LOG_DEBUG, r->connection->log, 0, "%s DEBUG %s:%d: filter buf: %uz rest: %uz", MODULE_NAME,
                  __func__, __LINE__, size, rest);
    // The first part of a sliced response ends at its range, so that the body
    // is complete only after the slice module has asked for the other parts.
    if (ctx->body_slices && size > 0 && p - ctx->body + size > ctx->slice_end) {
      ngx_http_mruby_slice_error(r, "is longer than its range");
      r->connection->buffered &= ~0x08;
      return NGX_ABORT;
    }
    size = (rest < size) ? rest : size;
    if (size > 0) {
      if (size > ctx->body_size - (p - ctx->body)) {
        p = ngx_http_mruby_body_grow(r, ctx, p - ctx->body, size);
        if (p == NULL) {
          return NGX_ERROR;
        }
      }
      p = ngx_cpymem(p, b->pos, size);
      b->pos += size;
    }
    // The body of a subrequest (an SSI include, for example) ends with a
    // buffer marked last_in_chain: only the main request ends its body
    // with last_buf (ngx_http_send_special, ngx_http_static_handler).
    // Without this, the filter would hold the body of a subrequest back
    // for good, and the flag that it sets on the connection below, which
    // a subrequest shares with its main request, would keep the main
    // request from ending until send_timeout.
    if (b->last_buf || (r != r->main && b->last_in_chain)) {
      ngx_log_error(NGX_LOG_DEBUG, r->connection->log, 0, "%s DEBUG %s:%d: reached last buffer", MODULE_NAME, __func__,
                    __LINE__);

      if (ctx->body_slices && (size_t)(p - ctx->body) < ctx->body_length) {
        ngx_http_mruby_slice_error(r, "is missing or shorter than its range");
        r->connection->buffered &= ~0x08;
        return NGX_ABORT;
      }

      if (ngx_http_mruby_fastcgi_body_short(r, ctx, p - ctx->body)) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "%s ERROR: the response of the upstream ended after %uz bytes of a body of %O bytes", MODULE_NAME,
                      (size_t)(p - ctx->body), r->upstream->headers_in.content_length_n);
        r->connection->buffered &= ~0x08;
        return NGX_ABORT;
      }

      return ngx_http_mruby_read_body_done(r, ctx, p);
    }
    if (r->upstream && size == rest) {
      ngx_log_error(NGX_LOG_DEBUG, r->connection->log, 0,
                    "%s DEBUG %s:%d: is not last buffer, but upstream buffer reached", MODULE_NAME, __func__, __LINE__);
      return ngx_http_mruby_read_body_early(r, ctx, p);
    }
  }

  ctx->last = p;

  // the subrequest of the last part of a sliced response has ended
  if (ctx->body_slices && (size_t)(p - ctx->body) == ctx->body_length) {
    return ngx_http_mruby_read_body_early(r, ctx, p);
  }

  // the flag would keep the connection until send_timeout
  if (ngx_http_mruby_upstream_ended_early(r, in)) {
    r->connection->buffered &= ~0x08;
    return NGX_ABORT;
  }

  // The mark keeps nginx from ending the request before the filter has sent the
  // body. A request in the background, as in the location of a mirror, sends nothing
  // to the client, and nginx does not wake the request of the client when it ends.
  if (!r->background) {
    r->connection->buffered |= 0x08;
  }

  return NGX_AGAIN;
}

#if (NGX_HTTP_SSL) && OPENSSL_VERSION_NUMBER >= 0x1000205fL

static int ngx_http_mruby_set_der_certificate_data(ngx_ssl_conn_t *ssl_conn, ngx_str_t *cert, ngx_str_t *key)
{
  BIO *bio = NULL;
  EVP_PKEY *pkey = NULL;
  X509 *x509 = NULL;
  u_long n;

  /* read certificate data from memory buffer */
  if ((bio = BIO_new_mem_buf(cert->data, cert->len)) == NULL) {
    goto NGX_MRUBY_SSL_ERROR;
  }

  if ((x509 = PEM_read_bio_X509_AUX(bio, NULL, NULL, NULL)) == NULL) {
    goto NGX_MRUBY_SSL_ERROR;
  }

  SSL_certs_clear(ssl_conn);

  if (SSL_use_certificate(ssl_conn, x509) == 0) {
    goto NGX_MRUBY_SSL_ERROR;
  }

  X509_free(x509);
  x509 = NULL;

  /* read rest of the chain */
  while (!BIO_eof(bio)) {
    x509 = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    if (x509 == NULL) {
      n = ERR_peek_last_error();

      if (ERR_GET_LIB(n) == ERR_LIB_PEM && ERR_GET_REASON(n) == PEM_R_NO_START_LINE) {
        ERR_clear_error();
        break;
      }

      goto NGX_MRUBY_SSL_ERROR;
    }

    if (SSL_add0_chain_cert(ssl_conn, x509) == 0) {
      goto NGX_MRUBY_SSL_ERROR;
    }
  }

  BIO_free(bio);
  bio = NULL;

  /* read key data from memory buffer */
  if ((bio = BIO_new_mem_buf(key->data, key->len)) == NULL) {
    goto NGX_MRUBY_SSL_ERROR;
  }

  if ((pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL)) == NULL) {
    goto NGX_MRUBY_SSL_ERROR;
  }

  if (SSL_use_PrivateKey(ssl_conn, pkey) != 1) {
    goto NGX_MRUBY_SSL_ERROR;
  }

  BIO_free(bio);
  bio = NULL;

  EVP_PKEY_free(pkey);
  pkey = NULL;

  return NGX_OK;

NGX_MRUBY_SSL_ERROR:
  if (pkey)
    EVP_PKEY_free(pkey);
  if (bio)
    BIO_free(bio);
  if (x509)
    X509_free(x509);
  return NGX_ERROR;
}

static int ngx_http_mruby_set_der_certificate(ngx_ssl_conn_t *ssl_conn, ngx_str_t *cert, ngx_str_t *key)
{
  BIO *bio = NULL;
  X509 *x509 = NULL;
  u_long n;

  bio = BIO_new_file((char *)cert->data, "r");
  if (bio == NULL) {
    goto NGX_MRUBY_SSL_ERROR;
  }

  x509 = PEM_read_bio_X509_AUX(bio, NULL, NULL, NULL);
  if (x509 == NULL) {
    goto NGX_MRUBY_SSL_ERROR;
  }

  SSL_certs_clear(ssl_conn);

  if (SSL_use_certificate(ssl_conn, x509) == 0) {
    goto NGX_MRUBY_SSL_ERROR;
  }

  X509_free(x509);
  x509 = NULL;

  /* read rest of the chain */
  for (;;) {
    x509 = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    if (x509 == NULL) {
      n = ERR_peek_last_error();

      if (ERR_GET_LIB(n) == ERR_LIB_PEM && ERR_GET_REASON(n) == PEM_R_NO_START_LINE) {
        ERR_clear_error();
        break;
      }

      goto NGX_MRUBY_SSL_ERROR;
    }

    if (SSL_add0_chain_cert(ssl_conn, x509) == 0) {
      goto NGX_MRUBY_SSL_ERROR;
    }
  }

  BIO_free(bio);
  bio = NULL;

  if (SSL_use_PrivateKey_file(ssl_conn, (char *)key->data, SSL_FILETYPE_PEM) != 1) {
    goto NGX_MRUBY_SSL_ERROR;
  }

  return NGX_OK;

NGX_MRUBY_SSL_ERROR:
  if (bio)
    BIO_free(bio);
  if (x509)
    X509_free(x509);
  return NGX_ERROR;
}

#endif /* NGX_HTTP_SSL */

#if (NGX_HTTP_SSL)

#if OPENSSL_VERSION_NUMBER >= 0x1000205fL
/*
 * Nginx::SSL keeps the state of the handshake being handled in the shared
 * server configuration. It is valid only while the handler code runs: reset
 * it before the code runs and clear it before returning, so that Nginx::SSL
 * methods called at any other time raise instead of reading a finished
 * handshake (whose servername lived on this function's stack and whose
 * certificate strings were allocated from the connection pool).
 */
static void ngx_http_mruby_ssl_handshake_state_clear(ngx_http_mruby_srv_conf_t *mscf)
{
  mscf->connection = NULL;
  mscf->servername = NULL;
  ngx_str_null(&mscf->cert_path);
  ngx_str_null(&mscf->cert_key_path);
  ngx_str_null(&mscf->cert_data);
  ngx_str_null(&mscf->cert_key_data);
}

static ngx_int_t ngx_http_mruby_ssl_handshake_run(ngx_http_mruby_srv_conf_t *mscf, ngx_connection_t *c)
{
  mrb_state *mrb = mscf->state->mrb;
  mrb_int ai;
  ngx_http_request_t *prev_r;
  ngx_int_t rc = NGX_OK;

  ai = mrb_gc_arena_save(mrb);
  if (mscf->ssl_handshake_code != NGX_CONF_UNSET_PTR && !mscf->ssl_handshake_code->cache) {
    rc = ngx_http_mruby_state_reinit_from_file(mscf->state, mscf->ssl_handshake_code);
    if (rc != NGX_OK) {
      ngx_log_error(NGX_LOG_ERR, c->log, 0, MODULE_NAME " : mruby ssl handler: failed to recompile %s, rc=%d",
                    mscf->ssl_handshake_code->code.file, rc);
      ngx_mrb_state_clean(NULL, mscf->state);
      mrb_gc_arena_restore(mrb, ai);
      return NGX_DECLINED;
    }
  }

  /* the handshake handler runs outside of any request */
  prev_r = ngx_mrb_get_request();
  ngx_mrb_push_request(NULL);
  if (mscf->ssl_handshake_code != NGX_CONF_UNSET_PTR) {
    mrb_toplevel_run(mrb, mscf->ssl_handshake_code->proc);
  }
  if (mscf->ssl_handshake_inline_code != NGX_CONF_UNSET_PTR) {
    mrb_toplevel_run(mrb, mscf->ssl_handshake_inline_code->proc);
  }
  // the handshake handler belongs to no request: what it matched does not go
  // to the first request of the connection
  ngx_mrb_match_state_drop(mrb);
  ngx_mrb_push_request(prev_r);

  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mrb, mscf->ssl_handshake_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mrb, mscf->ssl_handshake_inline_code);
  if (mrb->exc) {
    ngx_mrb_raise_connection_error(mrb, mrb_obj_value(mrb->exc), c);
    rc = NGX_ERROR;
  }
  ngx_mrb_state_clean(NULL, mscf->state);
  mrb_gc_arena_restore(mrb, ai);

  return rc;
}

static int ngx_http_mruby_ssl_cert_handler(ngx_ssl_conn_t *ssl_conn, void *data)
{
  ngx_connection_t *c;
  ngx_http_connection_t *hc;
  const char *servername;
  ngx_http_mruby_srv_conf_t *mscf;
  ngx_str_t host;
  ngx_str_t cert_path, cert_key_path, cert_data, cert_key_data;
  void *prev_ud;
  int rc;

  c = ngx_ssl_get_connection(ssl_conn);
  if (c == NULL) {
    return 0;
  }

  hc = c->data;
  if (NULL == hc) {
    ngx_log_error(NGX_LOG_ERR, c->log, 0, MODULE_NAME " : mruby ssl handler: ssl connection data hc NULL");
    return 0;
  }

  host.len = 0;
  host.data = NULL;
  servername = SSL_get_servername(ssl_conn, TLSEXT_NAMETYPE_host_name);

  if (servername == NULL) {
    ngx_log_error(NGX_LOG_DEBUG, c->log, 0, MODULE_NAME " : mruby ssl handler: SSL server name NULL");
  } else {
    host.len = ngx_strlen(servername);
    if (host.len == 0) {
      ngx_log_error(NGX_LOG_DEBUG, c->log, 0, MODULE_NAME " : mruby ssl handler: host len == 0");
      return 1;
    }
    host.data = (u_char *)servername;
    ngx_log_error(NGX_LOG_DEBUG, c->log, 0, MODULE_NAME " : mruby ssl handler: servername \"%V\"", &host);
  }

  mscf = ngx_http_get_module_srv_conf(hc->conf_ctx, ngx_http_mruby_module);
  if (NULL == mscf) {
    ngx_log_error(NGX_LOG_ERR, c->log, 0, MODULE_NAME " : mruby ssl handler: mscf NULL");
    return 1;
  }

  if (mscf->ssl_handshake_code == NGX_CONF_UNSET_PTR && mscf->ssl_handshake_inline_code == NGX_CONF_UNSET_PTR) {
    ngx_log_error(NGX_LOG_ERR, c->log, 0, MODULE_NAME " : mruby ssl handler: unexpected error, mruby code not found");
    return 1;
  }

  ngx_http_mruby_ssl_handshake_state_clear(mscf);
  mscf->connection = c;
  mscf->servername = &host;
  prev_ud = mscf->state->mrb->ud;
  mscf->state->mrb->ud = mscf;

  rc = ngx_http_mruby_ssl_handshake_run(mscf, c);

  mscf->state->mrb->ud = prev_ud;

  /* the certificate strings stay valid until c->pool is destroyed */
  cert_path = mscf->cert_path;
  cert_key_path = mscf->cert_key_path;
  cert_data = mscf->cert_data;
  cert_key_data = mscf->cert_key_data;
  ngx_http_mruby_ssl_handshake_state_clear(mscf);

  if (rc == NGX_DECLINED) {
    return 1;
  }
  if (rc != NGX_OK) {
    return 0;
  }

  if (cert_data.len == 0 || cert_key_data.len == 0) {
    if (cert_path.len == 0 || cert_key_path.len == 0) {
      ngx_log_error(NGX_LOG_DEBUG, c->log, 0,
                    MODULE_NAME " : mruby ssl handler: cert or cert key not exists or not read");
      return 1;
    }

    errno = 0;
    if (access((const char *)cert_path.data, F_OK | R_OK) != 0) {
      if (errno == EACCES) {
        ngx_log_error(NGX_LOG_ERR, c->log, 0, MODULE_NAME " : mruby ssl handler: cert [%V] permission denied",
                      &cert_path);
      } else {
        ngx_log_error(NGX_LOG_ERR, c->log, 0, MODULE_NAME " : mruby ssl handler: cert [%V] not exists or not read",
                      &cert_path);
      }
      return 0;
    }
    errno = 0;
    if (access((const char *)cert_key_path.data, F_OK | R_OK) != 0) {
      if (errno == EACCES) {
        ngx_log_error(NGX_LOG_ERR, c->log, 0, MODULE_NAME " : mruby ssl handler: cert_key [%V] permission denied",
                      &cert_key_path);
      } else {
        ngx_log_error(NGX_LOG_ERR, c->log, 0, MODULE_NAME " : mruby ssl handler: cert_key [%V] not exists or not read",
                      &cert_key_path);
      }
      return 0;
    }

    ngx_log_error(NGX_LOG_DEBUG, c->log, 0, MODULE_NAME " : mruby ssl handler: changing certificate to cert=%V key=%V",
                  &cert_path, &cert_key_path);
    rc = ngx_http_mruby_set_der_certificate(ssl_conn, &cert_path, &cert_key_path);
  } else {
    ngx_log_error(NGX_LOG_DEBUG, c->log, 0, MODULE_NAME " : mruby ssl handler: changing certificate by mem buffer");
    rc = ngx_http_mruby_set_der_certificate_data(ssl_conn, &cert_data, &cert_key_data);
  }
  if (rc != NGX_OK) {
    ngx_log_error(NGX_LOG_ERR, c->log, 0, MODULE_NAME " : mruby ssl handler: failed to change certificate.\n");
    return 0;
  }

  return 1;
}
#endif /* 0x1000205fL */
#endif /* NGX_HTTP_SSL */
