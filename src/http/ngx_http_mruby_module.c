/*
** ngx_mruby - A Web Server Extension Mechanism Using mruby
**
** See Copyright Notice in LEGAL
*/

#include "ngx_http_mruby_module.h"

#include "ngx_http_mruby_async.h"
#include "ngx_http_mruby_core.h"
#include "ngx_http_mruby_body_reader.h"
#include "ngx_http_mruby_event.h"
#include "ngx_http_mruby_gc_roots.h"
#include "ngx_http_mruby_random.h"
#include "ngx_http_mruby_init.h"
#include "ngx_http_mruby_request.h"
#include "ngx_http_mruby_upstream_peer.h"
#include "ngx_http_mruby_var.h"

#include "../common/ngx_mruby_log.h"

#include <mruby/presym.h>
#include <mruby/proc.h>
#include <mruby/string.h>
#include <mruby/error.h>

#define ON 1
#define OFF 0

#define NGX_MRUBY_MERGE_CODE(conf_code, prev_code)                                                                     \
  if (conf_code == NGX_CONF_UNSET_PTR) {                                                                               \
    conf_code = prev_code;                                                                                             \
  }

ngx_http_output_header_filter_pt ngx_http_next_header_filter;
ngx_http_output_body_filter_pt ngx_http_next_body_filter;
static ngx_http_output_body_filter_pt ngx_http_next_refused_body_filter;

/*
 * Whether a configuration that this process has read uses the kind (uses of
 * the main configuration), for the output filters. nginx keeps the lists of
 * the output filters in static variables and makes them again when it reads
 * an http {} block. When the reload fails after that, the workers that the
 * master starts later for the configuration that it keeps get the lists of
 * the one that it could not take. So a filter stays in the lists once a
 * configuration has used it. For a configuration that does not use it, it
 * calls the next filter.
 */
static ngx_flag_t ngx_http_mruby_used[NGX_HTTP_MRUBY_CODES];

// The first filters of the lists of the configuration that nginx runs with:
// ngx_http_mruby_init_module sets them, ngx_http_mruby_init_worker reads them
static ngx_http_output_header_filter_pt ngx_http_mruby_top_header_filter;
static ngx_http_output_body_filter_pt ngx_http_mruby_top_body_filter;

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
static ngx_int_t ngx_http_mruby_handler_init(ngx_http_core_main_conf_t *cmcf, ngx_http_mruby_main_conf_t *mmcf);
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
static ngx_int_t ngx_mrb_run_conf(ngx_conf_t *cf, ngx_mrb_state_t *state, ngx_mrb_code_t *code,
                                  ngx_mrb_exec_kind_t kind, void *srv_conf);

/*
// ngx_mruby mruby state functions
*/

static ngx_int_t ngx_http_mruby_shared_state_init(ngx_conf_t *cf, ngx_mrb_state_t *state);

/*
// ngx_mruby mruby directive functions
*/

// the directives of NGX_HTTP_MRUBY_CODE_TABLE: its HOOK rows, and its PHASE
// and FILTER rows
static char *ngx_http_mruby_hook_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_handler_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_add_handler_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
#if (NGX_HTTP_SSL)
static char *ngx_http_mruby_ssl_handshake_phase(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_ssl_handshake_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
#endif /* NGX_HTTP_SSL */
static char *ngx_http_mruby_server_config_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);

/* output directive error */
static char *ngx_http_mruby_output_filter_error(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);

#if defined(NDK) && NDK
static char *ngx_http_mruby_set_inner(ngx_conf_t *cf, ngx_command_t *cmd, void *conf, code_type_t type);
static char *ngx_http_mruby_set(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mruby_set_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
#endif

/*
// ngx_mruby mruby handler functions: ngx_http_mruby_<name>_handler and
// ngx_http_mruby_<name>_inline_handler for each PHASE row of
// NGX_HTTP_MRUBY_CODE_TABLE
*/
#define NGX_HTTP_MRUBY_DECLARE_HANDLERS(KIND, name, ...)                                                               \
  static ngx_int_t ngx_http_mruby_##name##_handler(ngx_http_request_t *r);                                             \
  static ngx_int_t ngx_http_mruby_##name##_inline_handler(ngx_http_request_t *r);

NGX_HTTP_MRUBY_CODE_TABLE(NGX_HTTP_MRUBY_TABLE_SKIP, NGX_HTTP_MRUBY_DECLARE_HANDLERS, NGX_HTTP_MRUBY_TABLE_SKIP)

#if (NGX_HTTP_SSL)
#if OPENSSL_VERSION_NUMBER >= 0x1000205fL
static int ngx_http_mruby_ssl_cert_handler(ngx_ssl_conn_t *ssl_conn, void *data);
#endif
#endif /* NGX_HTTP_SSL */

#if defined(NDK) && NDK
static ngx_int_t ngx_http_mruby_set_handler(ngx_http_request_t *r, ngx_str_t *val, ngx_http_variable_value_t *v,
                                            void *data);
static ngx_int_t ngx_http_mruby_set_inline_handler(ngx_http_request_t *r, ngx_str_t *val, ngx_http_variable_value_t *v,
                                                   void *data);
#endif

/*
// ngx_mruby mruby filter functions
*/
static ngx_int_t ngx_http_mruby_header_filter(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_body_filter(ngx_http_request_t *r, ngx_chain_t *in);
static ngx_int_t ngx_http_mruby_read_body(ngx_http_request_t *r, ngx_chain_t *in, ngx_http_mruby_ctx_t *ctx);
static ngx_int_t ngx_http_mruby_read_slice(ngx_http_request_t *r, ngx_chain_t *in, ngx_http_mruby_ctx_t *ctx);
static void ngx_http_mruby_reconcile_content_length(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx);
static void ngx_http_mruby_header_filter_init(void);
static void ngx_http_mruby_body_filter_init(void);
static ngx_int_t ngx_http_mruby_refused_body_filter(ngx_http_request_t *r, ngx_chain_t *in);
static void ngx_http_mruby_refused_body_filter_init(void);
static ngx_int_t ngx_http_mruby_body_filter_handler_inner(ngx_http_request_t *r, ngx_chain_t *in, code_type_t type);
static ngx_int_t ngx_http_mruby_body_filter_handler(ngx_http_request_t *r, ngx_chain_t *in);
static ngx_int_t ngx_http_mruby_body_filter_inline_handler(ngx_http_request_t *r, ngx_chain_t *in);
static ngx_int_t ngx_http_mruby_header_filter_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_mruby_header_filter_inline_handler(ngx_http_request_t *r);

/*
// The two command entries of each row of NGX_HTTP_MRUBY_CODE_TABLE: the file
// form takes the path of a script and "cache", the inline form the code. The
// offset of a PHASE or FILTER row is that of its row of code in the location
// configuration (ngx_http_mruby_handler_directive takes the kind from it).
*/
#define NGX_HTTP_MRUBY_HOOK_COMMANDS(file, inline_, contexts, conf, field)                                             \
  {ngx_string(file), (contexts) | NGX_CONF_TAKE12, ngx_http_mruby_hook_directive, conf, field,                         \
   NGX_MRB_CODE_FORM_POST(NGX_MRB_CODE_TYPE_FILE)},                                                                    \
      {ngx_string(inline_), (contexts) | NGX_CONF_TAKE1, ngx_http_mruby_hook_directive, conf, field,                   \
       NGX_MRB_CODE_FORM_POST(NGX_MRB_CODE_TYPE_STRING)},

#define NGX_HTTP_MRUBY_HANDLER_COMMANDS(KIND, name, file, inline_, contexts)                                           \
  {ngx_string(file), (contexts) | NGX_CONF_TAKE12, ngx_http_mruby_handler_directive, NGX_HTTP_LOC_CONF_OFFSET,         \
   offsetof(ngx_http_mruby_loc_conf_t, code[NGX_HTTP_MRUBY_CODE_##KIND]),                                              \
   NGX_MRB_CODE_FORM_POST(NGX_MRB_CODE_TYPE_FILE)},                                                                    \
      {ngx_string(inline_), (contexts) | NGX_CONF_TAKE1, ngx_http_mruby_handler_directive, NGX_HTTP_LOC_CONF_OFFSET,   \
       offsetof(ngx_http_mruby_loc_conf_t, code[NGX_HTTP_MRUBY_CODE_##KIND]),                                          \
       NGX_MRB_CODE_FORM_POST(NGX_MRB_CODE_TYPE_STRING)},

#define NGX_HTTP_MRUBY_PHASE_COMMANDS(KIND, name, phase, file, inline_, contexts)                                      \
  NGX_HTTP_MRUBY_HANDLER_COMMANDS(KIND, name, file, inline_, contexts)

/*
 * The command entries of a FILTER row: those of a handler, except for the
 * event filter and the body reader, whose directives take their parameters
 * after the code (the file form "cache" as well) and are read by
 * ngx_http_mruby_event_filter_directive and
 * ngx_http_mruby_body_reader_directive.
 */
#define NGX_HTTP_MRUBY_FILTER_FILE_ARGS_HEADER_FILTER NGX_CONF_TAKE12
#define NGX_HTTP_MRUBY_FILTER_FILE_ARGS_BODY_FILTER NGX_CONF_TAKE12
#define NGX_HTTP_MRUBY_FILTER_FILE_ARGS_EVENT_FILTER                                                                   \
  (NGX_CONF_TAKE2 | NGX_CONF_TAKE3 | NGX_CONF_TAKE4 | NGX_CONF_TAKE5 | NGX_CONF_TAKE6)
#define NGX_HTTP_MRUBY_FILTER_FILE_ARGS_BODY_READER NGX_CONF_TAKE123
#define NGX_HTTP_MRUBY_FILTER_INLINE_ARGS_HEADER_FILTER NGX_CONF_TAKE1
#define NGX_HTTP_MRUBY_FILTER_INLINE_ARGS_BODY_FILTER NGX_CONF_TAKE1
#define NGX_HTTP_MRUBY_FILTER_INLINE_ARGS_EVENT_FILTER                                                                 \
  (NGX_CONF_TAKE2 | NGX_CONF_TAKE3 | NGX_CONF_TAKE4 | NGX_CONF_TAKE5)
#define NGX_HTTP_MRUBY_FILTER_INLINE_ARGS_BODY_READER NGX_CONF_TAKE12
#define NGX_HTTP_MRUBY_FILTER_SET_HEADER_FILTER ngx_http_mruby_handler_directive
#define NGX_HTTP_MRUBY_FILTER_SET_BODY_FILTER ngx_http_mruby_handler_directive
#define NGX_HTTP_MRUBY_FILTER_SET_EVENT_FILTER ngx_http_mruby_event_filter_directive
#define NGX_HTTP_MRUBY_FILTER_SET_BODY_READER ngx_http_mruby_body_reader_directive

#define NGX_HTTP_MRUBY_FILTER_COMMANDS(KIND, name, file, inline_, contexts)                                            \
  {ngx_string(file),                                                                                                   \
   (contexts) | NGX_HTTP_MRUBY_FILTER_FILE_ARGS_##KIND,                                                                \
   NGX_HTTP_MRUBY_FILTER_SET_##KIND,                                                                                   \
   NGX_HTTP_LOC_CONF_OFFSET,                                                                                           \
   offsetof(ngx_http_mruby_loc_conf_t, code[NGX_HTTP_MRUBY_CODE_##KIND]),                                              \
   NGX_MRB_CODE_FORM_POST(NGX_MRB_CODE_TYPE_FILE)},                                                                    \
      {ngx_string(inline_),                                                                                            \
       (contexts) | NGX_HTTP_MRUBY_FILTER_INLINE_ARGS_##KIND,                                                          \
       NGX_HTTP_MRUBY_FILTER_SET_##KIND,                                                                               \
       NGX_HTTP_LOC_CONF_OFFSET,                                                                                       \
       offsetof(ngx_http_mruby_loc_conf_t, code[NGX_HTTP_MRUBY_CODE_##KIND]),                                          \
       NGX_MRB_CODE_FORM_POST(NGX_MRB_CODE_TYPE_STRING)},

static ngx_command_t ngx_http_mruby_commands[] = {

    NGX_HTTP_MRUBY_CODE_TABLE(NGX_HTTP_MRUBY_HOOK_COMMANDS, NGX_HTTP_MRUBY_PHASE_COMMANDS,
                              NGX_HTTP_MRUBY_FILTER_COMMANDS)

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
    {ngx_string("mruby_variable"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE12, ngx_http_mruby_variable,
     NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_shared_dict"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE23, ngx_http_mruby_shared_dict,
     NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_cache"), NGX_HTTP_LOC_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_FLAG, ngx_conf_set_flag_slot,
     NGX_HTTP_LOC_CONF_OFFSET, offsetof(ngx_http_mruby_loc_conf_t, cached), NULL},

    {ngx_string("mruby_add_handler"), NGX_HTTP_LOC_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_FLAG,
     ngx_http_mruby_add_handler_directive, NGX_HTTP_LOC_CONF_OFFSET, offsetof(ngx_http_mruby_loc_conf_t, add_handler),
     NULL},

    {ngx_string("mruby_enable_read_request_body"), NGX_HTTP_LOC_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_FLAG,
     ngx_conf_set_flag_slot, NGX_HTTP_LOC_CONF_OFFSET, offsetof(ngx_http_mruby_loc_conf_t, enable_read_request_body),
     NULL},

    {ngx_string("mruby_upstream_first_byte_timeout"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_CONF_TAKE1,
     ngx_http_mruby_upstream_first_byte_timeout, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_mruby_loc_conf_t, upstream_first_byte_timeout), NULL},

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
  mmcf->request_id_index = NGX_ERROR;

  rc = ngx_http_mruby_shared_state_init(cf, mmcf->state);
  if (rc == NGX_ERROR) {
    return NULL;
  }
  // the holder of the execution context of the state, which lives as long as
  // the state: the cleanup below closes the state before the pool is freed
  mmcf->state->mrb->ud = ngx_pcalloc(cf->pool, sizeof(ngx_mrb_exec_holder_t));
  if (mmcf->state->mrb->ud == NULL) {
    return NULL;
  }
  ngx_mrb_run_vars_init(mmcf->state->mrb);
  mmcf->var_class = mrb_class_get_under(mmcf->state->mrb, mrb_class_get(mmcf->state->mrb, "Nginx"), "Var");
  mmcf->shared_dicts = ngx_http_mruby_shared_dicts_create(cf, mmcf->state->mrb);
  if (mmcf->shared_dicts == NULL) {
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
  ngx_uint_t i, form;

  for (i = 0; i < NGX_HTTP_MRUBY_CODES; i++) {
    for (form = 0; form < NGX_MRB_CODE_FORMS; form++) {
      NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(conf->state->mrb, conf->code[i][form]);
    }
  }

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
  ngx_uint_t i, form;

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

  for (i = 0; i < NGX_HTTP_MRUBY_CODES; i++) {
    for (form = 0; form < NGX_MRB_CODE_FORMS; form++) {
      conf->code[i][form] = NGX_CONF_UNSET_PTR;
    }
  }

  conf->cached = NGX_CONF_UNSET;
  conf->add_handler = NGX_CONF_UNSET;
  conf->enable_read_request_body = NGX_CONF_UNSET;
  conf->upstream_first_byte_timeout = NGX_CONF_UNSET_MSEC;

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

// Notes for ngx_http_mruby_handler_init that the configuration has a post_action. The
// core module, which merges before this one, has the value of the level that nginx merges
// now.
static void ngx_http_mruby_merge_post_action(ngx_conf_t *cf)
{
  ngx_http_core_loc_conf_t *clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);

  if (clcf->post_action.data != NULL) {
    mmcf->uses_post_action = 1;
  }
}

static char *ngx_http_mruby_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
  ngx_http_mruby_loc_conf_t *prev = parent;
  ngx_http_mruby_loc_conf_t *conf = child;
  ngx_uint_t i, form;

  // the code of each kind and form
  for (i = 0; i < NGX_HTTP_MRUBY_CODES; i++) {
    for (form = 0; form < NGX_MRB_CODE_FORMS; form++) {
      NGX_MRUBY_MERGE_CODE(conf->code[i][form], prev->code[i][form]);
    }
  }

  /*
   * A filter handler goes with the code of its kind: a location without a
   * filter directive of a kind takes the handler of the level above it, with
   * the code that the loop above took, so that a filter given at http or
   * server level runs in the locations below it (section 2.4 of
   * docs/proposals/core-alpha1.md). A location with a filter directive of
   * the kind keeps its own handler, which runs its own code: the code of the
   * other form that it may take from above is not run.
   */
  if (conf->header_filter_handler == NULL) {
    conf->header_filter_handler = prev->header_filter_handler;
  }
  if (conf->body_filter_handler == NULL) {
    conf->body_filter_handler = prev->body_filter_handler;
  }
  // the settings of the event filter go with its code in the same way, so
  // that one given at server level reaches the named location of an
  // error_page fallback
  if (conf->event_filter == NULL) {
    conf->event_filter = prev->event_filter;
  }
  if (conf->body_reader == NULL) {
    conf->body_reader = prev->body_reader;
  }

  ngx_conf_merge_value(conf->cached, prev->cached, 0);
  ngx_conf_merge_value(conf->add_handler, prev->add_handler, 0);
  ngx_conf_merge_value(conf->enable_read_request_body, prev->enable_read_request_body, 0);
  ngx_http_mruby_merge_max_body_size(cf);
  ngx_conf_merge_msec_value(conf->upstream_first_byte_timeout, prev->upstream_first_byte_timeout, 0);
  ngx_http_mruby_merge_uri_prefix(cf, prev, conf);
  ngx_http_mruby_merge_post_action(cf);
  if (conf->body_filter_handler != NULL && ngx_http_mruby_add_body_filter_conf(cf) != NGX_OK) {
    return NGX_CONF_ERROR;
  }

  return NGX_CONF_OK;
}

// whether a directive of the configuration sets the code of kind, in a form
static ngx_flag_t ngx_http_mruby_uses(ngx_http_mruby_main_conf_t *mmcf, ngx_uint_t kind)
{
  ngx_uint_t form;

  for (form = 0; form < NGX_MRB_CODE_FORMS; form++) {
    if (mmcf->uses[kind][form]) {
      return 1;
    }
  }
  return 0;
}

static ngx_int_t ngx_http_mruby_preinit(ngx_conf_t *cf)
{
  // the variables of the event filter, which access_log reads
  return ngx_http_mruby_event_add_variables(cf);
}

static ngx_int_t ngx_http_mruby_init(ngx_conf_t *cf)
{
  ngx_http_core_main_conf_t *cmcf;
  ngx_http_mruby_main_conf_t *mmcf;
  ngx_uint_t i;

  cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
  mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);

  /* nginx reads the configuration through its startup log, which logs at
     notice whatever error_log says (issue #320), so this goes at info. */
  ngx_conf_log_error(NGX_LOG_INFO, cf, 0, "%s/%s (%s/%s) mechanism enabled", MODULE_NAME, MODULE_VERSION,
                     MRUBY_RUBY_ENGINE, MRUBY_VERSION);

  if (ngx_http_mruby_variables_check(cf, mmcf) != NGX_OK) {
    return NGX_ERROR;
  }

  if (ngx_http_mruby_handler_init(cmcf, mmcf) != NGX_OK) {
    return NGX_ERROR;
  }

  if (ngx_http_mruby_uses(mmcf, NGX_HTTP_MRUBY_CODE_BODY_FILTER) &&
      ngx_http_mruby_range_init(cf, cmcf, mmcf) != NGX_OK) {
    return NGX_ERROR;
  }

  if (ngx_http_mruby_upstream_peer_hook(cf) != NGX_OK) {
    return NGX_ERROR;
  }

  for (i = 0; i < NGX_HTTP_MRUBY_CODES; i++) {
    if (ngx_http_mruby_uses(mmcf, i)) {
      ngx_http_mruby_used[i] = 1;
    }
  }

  // The header filter runs the code of the mruby header filters, holds the
  // header back until a body filter has made the body, and makes the
  // Content-Length that any handler set through Nginx::Headers_out the one of
  // the body (ngx_http_mruby_reconcile_content_length). Whether a script sets
  // one is not known here, so the filter is always there.
  ngx_http_mruby_header_filter_init();
  if (ngx_http_mruby_used[NGX_HTTP_MRUBY_CODE_BODY_FILTER]) {
    ngx_http_mruby_body_filter_init();
  }
  if (ngx_http_mruby_used[NGX_HTTP_MRUBY_CODE_HEADER_FILTER] || ngx_http_mruby_used[NGX_HTTP_MRUBY_CODE_BODY_FILTER]) {
    ngx_http_mruby_refused_body_filter_init();
  }
  // the event filter comes before the mruby filters above in the calls of
  // nginx, so that it reads the bytes as the content handler or the upstream
  // gave them
  if (ngx_http_mruby_used[NGX_HTTP_MRUBY_CODE_EVENT_FILTER]) {
    ngx_http_mruby_event_filter_init();
  }
  // the body reader reads the bytes in the same place
  if (ngx_http_mruby_used[NGX_HTTP_MRUBY_CODE_BODY_READER]) {
    ngx_http_mruby_body_reader_init();
  }

  if (mmcf->init_code != NGX_CONF_UNSET_PTR) {
    return ngx_mrb_run_conf(cf, mmcf->state, mmcf->init_code, NGX_MRB_EXEC_INIT, NULL);
  }

  return NGX_OK;
}

static ngx_http_variable_t *ngx_http_mruby_find_variable(ngx_http_core_main_conf_t *cmcf, ngx_str_t *name)
{
  return ngx_hash_find(&cmcf->variables_hash, ngx_hash_key(name->data, name->len), name->data, name->len);
}

// The index of a variable in r->variables, or NGX_ERROR when nothing in the
// configuration refers to it.
static ngx_int_t ngx_http_mruby_variable_index(ngx_http_core_main_conf_t *cmcf, ngx_str_t *name)
{
  ngx_http_variable_t *v = ngx_http_mruby_find_variable(cmcf, name);

  return v != NULL && (v->flags & NGX_HTTP_VAR_INDEXED) ? (ngx_int_t)v->index : NGX_ERROR;
}

// Puts the indexes in r->variables of those of the n variables that something
// in the configuration refers to into indexes. Returns how many they are.
static ngx_uint_t ngx_http_mruby_variable_indexes(ngx_http_core_main_conf_t *cmcf, ngx_str_t *names, ngx_uint_t n,
                                                  ngx_uint_t *indexes)
{
  ngx_int_t index;
  ngx_uint_t i, used = 0;

  for (i = 0; i < n; i++) {
    index = ngx_http_mruby_variable_index(cmcf, &names[i]);
    if (index != NGX_ERROR) {
      indexes[used++] = index;
    }
  }

  return used;
}

// Runs once for each configuration, before the workers start. nginx gives the
// variables their index after the postconfiguration of the modules
// (ngx_http_variables_init_vars), so the index is not known there.
static ngx_int_t ngx_http_mruby_init_module(ngx_cycle_t *cycle)
{
  static ngx_str_t request_id = ngx_string("request_id");
  static ngx_str_t bodies[NGX_HTTP_MRUBY_BODY_VARIABLES] = {ngx_string("request_body"),
                                                            ngx_string("request_body_file")};
  static ngx_str_t addresses[NGX_HTTP_MRUBY_ADDRESS_VARIABLES] = {
      ngx_string("remote_addr"), ngx_string("binary_remote_addr"), ngx_string("remote_port")};
  // a variable of nginx's realip module
  static ngx_str_t realip = ngx_string("realip_remote_addr");
  ngx_http_mruby_main_conf_t *mmcf;
  ngx_http_core_main_conf_t *cmcf;

  mmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_mruby_module);

  /* the configuration has no http {} block */
  if (mmcf == NULL) {
    return NGX_OK;
  }

  ngx_http_mruby_top_header_filter = ngx_http_top_header_filter;
  ngx_http_mruby_top_body_filter = ngx_http_top_body_filter;

  cmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_core_module);
  mmcf->request_id_index = ngx_http_mruby_variable_index(cmcf, &request_id);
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
  ngx_http_top_header_filter = ngx_http_mruby_top_header_filter;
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
// The phase handlers of the PHASE rows of NGX_HTTP_MRUBY_CODE_TABLE, in the
// order of the rows, each with the file handler before the inline handler,
// and the kind of the row, which indexes uses of the main configuration.
*/
typedef struct {
  ngx_uint_t kind;
  ngx_http_phases phase;
  ngx_http_handler_pt handler[NGX_MRB_CODE_FORMS];
} ngx_http_mruby_phase_handlers_t;

#define NGX_HTTP_MRUBY_PHASE_HANDLERS(KIND, name, phase, ...)                                                          \
  {NGX_HTTP_MRUBY_CODE_##KIND, phase, {ngx_http_mruby_##name##_handler, ngx_http_mruby_##name##_inline_handler}},

static ngx_http_mruby_phase_handlers_t ngx_http_mruby_phase_handlers[] = {NGX_HTTP_MRUBY_CODE_TABLE(
    NGX_HTTP_MRUBY_TABLE_SKIP, NGX_HTTP_MRUBY_PHASE_HANDLERS, NGX_HTTP_MRUBY_TABLE_SKIP)};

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

static ngx_int_t ngx_http_mruby_add_handler(ngx_http_core_main_conf_t *cmcf, ngx_http_phases phase,
                                            ngx_http_handler_pt handler)
{
  ngx_http_handler_pt *h = ngx_array_push(&cmcf->phases[phase].handlers);

  if (h == NULL) {
    return NGX_ERROR;
  }
  *h = handler;

  return NGX_OK;
}

/*
 * Adds the phase handler of each kind and form that a directive of the
 * configuration uses (uses of the main configuration), and no other: the
 * handler of a form that no directive uses would only return NGX_DECLINED,
 * in every request that passes its phase (section 2.4 of
 * docs/proposals/core-alpha1.md).
 */
static ngx_int_t ngx_http_mruby_handler_init(ngx_http_core_main_conf_t *cmcf, ngx_http_mruby_main_conf_t *mmcf)
{
  ngx_uint_t i, form, n;
  ngx_array_t *handlers;
  ngx_http_handler_pt *h;
  ngx_flag_t *uses;
  ngx_flag_t subrequests = 0;

  for (i = 0; i < sizeof(ngx_http_mruby_phase_handlers) / sizeof(ngx_http_mruby_phase_handlers[0]); i++) {
    handlers = &cmcf->phases[ngx_http_mruby_phase_handlers[i].phase].handlers;
    uses = mmcf->uses[ngx_http_mruby_phase_handlers[i].kind];

    // every handler of a phase but that of the log phase can call
    // Nginx::Async::HTTP.sub_request
    if (ngx_http_mruby_phase_handlers[i].phase != NGX_HTTP_LOG_PHASE &&
        ngx_http_mruby_uses(mmcf, ngx_http_mruby_phase_handlers[i].kind)) {
      subrequests = 1;
    }

    if (ngx_http_mruby_phase_handlers[i].phase != NGX_HTTP_LOG_PHASE &&
        ngx_http_mruby_phase_handlers[i].phase != NGX_HTTP_POST_READ_PHASE) {
      for (form = 0; form < NGX_MRB_CODE_FORMS; form++) {
        if (!uses[form]) {
          continue;
        }
        h = ngx_array_push(handlers);
        if (h == NULL) {
          return NGX_ERROR;
        }
        *h = ngx_http_mruby_phase_handlers[i].handler[form];
      }
      continue;
    }

    n = 0;
    for (form = 0; form < NGX_MRB_CODE_FORMS; form++) {
      if (uses[form]) {
        n++;
      }
    }
    if (n == 0) {
      continue;
    }

    /*
     * The mruby handlers of these two phases go to the front of the array.
     * - nginx runs the log handlers from the front. The mruby ones run before
     *   those that were registered before this postconfiguration,
     *   ngx_http_log_handler (access_log) among them, so that access_log
     *   writes what they set.
     * - nginx runs the post_read handlers from the end. The mruby ones run
     *   after the realip module of nginx, which replaces the address of the
     *   peer with that of the client in this phase, before other modules use
     *   it.
     * The modules whose postconfiguration runs later append after them. The
     * new elements are at the end of the array after the push: move the
     * others behind them.
     */
    if (ngx_array_push_n(handlers, n) == NULL) {
      return NGX_ERROR;
    }
    h = handlers->elts;
    ngx_memmove(&h[n], &h[0], (handlers->nelts - n) * sizeof(ngx_http_handler_pt));
    for (form = 0; form < NGX_MRB_CODE_FORMS; form++) {
      if (uses[form]) {
        *h++ = ngx_http_mruby_phase_handlers[i].handler[form];
      }
    }
  }

  // nginx runs the handlers of these phases from the end, so these run first: before
  // limit_req, and before the rewrite module and the code of the mruby handlers
  if (subrequests &&
      ngx_http_mruby_add_handler(cmcf, NGX_HTTP_PREACCESS_PHASE, ngx_http_mrb_background_handler) != NGX_OK) {
    return NGX_ERROR;
  }
  if (subrequests && mmcf->uses_post_action &&
      (ngx_http_mruby_add_handler(cmcf, NGX_HTTP_SERVER_REWRITE_PHASE, ngx_http_mrb_post_action_handler) != NGX_OK ||
       ngx_http_mruby_add_handler(cmcf, NGX_HTTP_REWRITE_PHASE, ngx_http_mrb_post_action_handler) != NGX_OK)) {
    return NGX_ERROR;
  }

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
  ngx_mrb_exec_t exec = {NGX_MRB_EXEC_WORKER, NULL, NULL, NULL, NULL, NULL, NGX_MRB_RUN_VARS_NONE};
  ngx_log_error(NGX_LOG_INFO, cycle->log, 0, "%s INFO %s:%d: mrb_run", MODULE_NAME, __func__, __LINE__);

  /* init_worker and exit_worker code runs outside of any request */
  ngx_mrb_exec_push(state->mrb, &exec);
  ngx_mrb_toplevel_run(state->mrb, code->proc);
  ngx_mrb_exec_pop(state->mrb, &exec);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(state->mrb, code);
  if (state->mrb->exc) {
    ngx_mrb_log_exception(state->mrb, mrb_obj_value(state->mrb->exc), cycle->log, NULL, NGX_LOG_ERR,
                          "mrb_run failed. error: ");
    mrb_gc_arena_restore(state->mrb, ai);
    return NGX_ERROR;
  }

  mrb_gc_arena_restore(state->mrb, ai);
  return NGX_OK;
}

// kind is NGX_MRB_EXEC_INIT for mruby_init, and
// NGX_MRB_EXEC_HTTP_SERVER_CONTEXT for the server context code, with the
// server configuration that Nginx::Server#add_listener adds to in srv_conf
ngx_int_t ngx_mrb_run_conf(ngx_conf_t *cf, ngx_mrb_state_t *state, ngx_mrb_code_t *code, ngx_mrb_exec_kind_t kind,
                           void *srv_conf)
{
  int ai = mrb_gc_arena_save(state->mrb);
  ngx_mrb_exec_t exec = {kind, cf, srv_conf, NULL, NULL, NULL, NGX_MRB_RUN_VARS_NONE};
  ngx_log_error(NGX_LOG_INFO, cf->log, 0, "%s INFO %s:%d: mrb_run", MODULE_NAME, __func__, __LINE__);
  ngx_mrb_exec_push(state->mrb, &exec);
  ngx_mrb_toplevel_run(state->mrb, code->proc);
  ngx_mrb_exec_pop(state->mrb, &exec);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(state->mrb, code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(state->mrb, code);
  if (state->mrb->exc) {
    ngx_mrb_log_exception(state->mrb, mrb_obj_value(state->mrb->exc), NULL, cf, NGX_LOG_ERR, "mrb_run failed. error: ");
    mrb_gc_arena_restore(state->mrb, ai);
    return NGX_ERROR;
  }

  mrb_gc_arena_restore(state->mrb, ai);
  return NGX_OK;
}

// The arguments of ngx_mrb_run_request, for ngx_mrb_exec_run
typedef struct {
  ngx_http_request_t *r;
  ngx_mrb_state_t *state;
  ngx_mrb_code_t *code;
  ngx_flag_t cached;
  ngx_str_t *result;
  ngx_http_mruby_handler_kind_t kind;
} ngx_mrb_run_args_t;

static ngx_int_t ngx_mrb_run_body(mrb_state *mrb, void *data)
{
  ngx_mrb_run_args_t *a = data;

  return ngx_mrb_run_request(a->r, a->state, a->code, a->cached, a->result, a->kind);
}

/*
 * Request-scoped Ruby methods find their request and the kind of their
 * handler in the execution context (src/common/ngx_mruby_exec.h). It is
 * pushed only while the code runs and the previous one comes back
 * afterwards, so that it never points to a finished request. Putting the
 * previous one back (rather than none) keeps it valid when a handler runs
 * nested, for example through an internal redirect from Ruby code. The fiber
 * of the handler pushes a context of its own, with its record, while it runs
 * (ngx_mrb_run_fiber). ngx_mruby runs no handler inside another mruby call
 * since Nginx.redirect raises where it would redirect inside the Ruby call
 * (section 2.9 of docs/proposals/core-alpha1.md); a handler that still runs
 * with mrb->jmp set goes through ngx_mrb_exec_run, which puts the context
 * back also when an allocation fails there.
 */
ngx_int_t ngx_mrb_run(ngx_http_request_t *r, ngx_mrb_state_t *state, ngx_mrb_code_t *code, ngx_flag_t cached,
                      ngx_str_t *result, ngx_http_mruby_handler_kind_t kind)
{
  ngx_mrb_exec_t exec;
  ngx_mrb_run_args_t args;

  if (state == NGX_CONF_UNSET_PTR) {
    return NGX_DECLINED;
  }

  // the code reads the headers of the client
  ngx_mrb_range_show(r);

  exec.kind = kind;
  exec.on = r;
  exec.srv_conf = NULL;
  exec.record = NULL;
  exec.log = r->connection->log;

  // Outside any mruby call (the handlers that nginx's phases and filters
  // run), a raise that the region does not protect aborts the process:
  // push and pop directly, as ngx_mrb_exec_run would, without its call
  if (state->mrb->jmp == NULL) {
    ngx_int_t rc;

    ngx_mrb_exec_push(state->mrb, &exec);
    rc = ngx_mrb_run_request(r, state, code, cached, result, kind);
    ngx_mrb_exec_pop(state->mrb, &exec);
    return rc;
  }

  args.r = r;
  args.state = state;
  args.code = code;
  args.cached = cached;
  args.result = result;
  args.kind = kind;

  return ngx_mrb_exec_run(state->mrb, &exec, ngx_mrb_run_body, &args);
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
  case NGX_HTTP_MRUBY_HANDLER_EVENT_FILTER:
    return "an event filter";
  case NGX_HTTP_MRUBY_HANDLER_BODY_READER:
    return "a body reader";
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

  if (r->headers_in.chunked) {
    return 0;
  }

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
// For an output filter, NGX_OK means that its code ran to its end, also when
// it set a status, which is in r->headers_out.status then. NGX_ERROR closes
// the connection. With another result, the code raised or did not run.
static ngx_int_t ngx_mrb_run_request(ngx_http_request_t *r, ngx_mrb_state_t *state, ngx_mrb_code_t *code,
                                     ngx_flag_t cached, ngx_str_t *result, ngx_http_mruby_handler_kind_t kind)
{
  int result_len;
  int ai = 0;
  ngx_flag_t raised = 0;
  ngx_uint_t status;
  mrb_value *mrb_result;
  ngx_mrb_fiber_outcome_t outcome;
  ngx_http_mrb_fiber_t *record = NULL;
  ngx_flag_t has_result;
  ngx_int_t handler_result = NGX_OK;
  ngx_int_t rc_again;
  ngx_str_t *redirect_uri;
  ngx_flag_t after_redirect = 0;
  ngx_http_mruby_ctx_t *ctx;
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

  // nginx calls a handler that waits again: after the wake, its checker
  // resumes the fiber here and handles its result as for a handler that did
  // not wait (section 4.4 of docs/proposals/core-stabilization.md). The code
  // is not compiled again and its flags stay, so the code goes on where it
  // waited. A request without a waiting handler skips this.
  if (ctx->wait != NULL) {
    ai = mrb_gc_arena_save(state->mrb);
    status = r->headers_out.status;
    ctx->sub_response_more = 0;
    ctx->async_sleep_pending = 0;
    // the value goes where the first call of the handler put it
    mrb_result = ctx->async_handler_result;
    rc_again = ngx_http_mrb_fiber_call_again(r, ctx, kind, mrb_result, &record, &outcome);
    if (rc_again == NGX_OK) {
      goto resumed;
    }
    if (rc_again != NGX_DECLINED) {
      return rc_again;
    }
  }

  // the value of the code; a resumed fiber writes it through
  // ctx->async_handler_result, so it lives in the request pool. The event
  // filter, which runs once per listed event and cannot wait, takes the same
  // one for each run.
  mrb_result =
      kind == NGX_HTTP_MRUBY_HANDLER_EVENT_FILTER ? &ctx->event_result : ngx_palloc(r->pool, sizeof(mrb_value));
  if (mrb_result == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "failed to allocate memory for the result %s:%d", __FUNCTION__,
                  __LINE__);
    return NGX_ERROR;
  }
  *mrb_result = mrb_nil_value();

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
        r->main->count--;
        return NGX_AGAIN;
      }
    }

    // The read completed at once and ngx_http_read_client_request_body has
    // called the callback already. Drop the reference that it took; a log
    // handler runs when the count is already 0, so this is not done through
    // ngx_http_finalize_request either.
    r->main->count--;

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
    rc = ngx_mrb_code_reload(state->mrb, code);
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
      // The request gets 500, as after an exception of the code: error_page
      // can replace it, and the response of an output filter that did not run,
      // which has not checked it, is refused. For NGX_ERROR, nginx closes the
      // connection without a response. The result of an mruby_set handler goes
      // to NDK, which answers 500 for NGX_ERROR and has no case for a status.
      return kind == NGX_HTTP_MRUBY_HANDLER_SET ? rc : NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
  }

  ctx->sub_response_more = 0;
  ctx->async_sleep_pending = 0;

  status = r->headers_out.status;

  outcome = ngx_mrb_start_fiber(r, state->mrb, code->proc, mrb_result, kind, &record);

resumed:
  if (outcome == NGX_MRB_FIBER_WAITS) {
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "%s INFO %s:%d: already can resume this fiber", MODULE_NAME,
                  __func__, __LINE__);

    mrb_gc_arena_restore(state->mrb, ai);

    /*
     * The fiber yielded to the timer of Nginx::Async.sleep or to the end of a
     * subrequest: the handler returns NGX_DONE, and the wake makes nginx call
     * it again, so that the checker of its phase handles its result
     * (ngx_http_mrb_fiber_call_again). For a subrequest, nginx wakes the
     * parent itself when the subrequest ends. An mruby_set handler waits
     * only for a timer: Nginx::Async::HTTP.sub_request raises there (Q5 of
     * section 9), because nginx does not wait for it.
     *
     * nginx cannot call the handler again when it runs inside another mruby
     * call (mrb->jmp is set) or when its module context is no longer the one
     * it started with (an internal redirect replaced it). Nginx::Async raises
     * in such a handler before it arms anything, and ngx_mruby runs no
     * handler inside another one since Nginx.redirect raises where it would
     * redirect inside the Ruby call (section 2.9 of
     * docs/proposals/core-alpha1.md), so the second branch is not reached:
     * it drops the wait, so that nothing resumes the fiber outside nginx's
     * phases, and the handler ends with an error.
     */
    if ((ctx->async_sleep_pending || ctx->sub_response_more) && record != NULL) {
      if (state->mrb->jmp == NULL && ngx_http_get_module_ctx(r, ngx_http_mruby_module) == ctx) {
        ngx_http_mrb_fiber_wait_on_nginx(r, ctx, record);
        return NGX_DONE;
      }

      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                    "%s ERROR %s:%d: the handler waits where nginx cannot call it again; the wait is dropped",
                    MODULE_NAME, __func__, __LINE__);
      ngx_http_mrb_fiber_drop_wait(record);
      return NGX_ERROR;
    }

    // The code called Fiber.yield itself and waits for nothing: the checker of the
    // content phase ends the request with this result.
    return ngx_mrb_end_unanswered(r, kind, NGX_DONE);
  } else {
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "%s INFO %s:%d: already finish this fiber, can not resume",
                  MODULE_NAME, __func__, __LINE__);
  }

  /*
   * An event filter runs once for each listed event of a stream whose header
   * is out (ngx_http_mruby_event.c), as a body reader does once at the end of
   * a response (ngx_http_mruby_body_reader.c): its exception, which
   * ngx_mrb_start_fiber has logged, does not change the status, and nothing
   * of its result is used. The caller gets NGX_ERROR for it: an event filter
   * with the parameter change then stops the response or passes the event on.
   * Nginx.redirect, the output methods and Nginx::Async raise in it, so it
   * has no redirect and no wait.
   */
  if (kind == NGX_HTTP_MRUBY_HANDLER_EVENT_FILTER || kind == NGX_HTTP_MRUBY_HANDLER_BODY_READER) {
    mrb_gc_arena_restore(state->mrb, ai);
    ngx_mrb_state_clean(r, state);
    return outcome == NGX_MRB_FIBER_RAISED ? NGX_ERROR : NGX_OK;
  }

  if (outcome == NGX_MRB_FIBER_RAISED) {
    // ngx_mrb_start_fiber has logged the exception and cleared mrb->exc
    raised = 1;
    r->headers_out.status = NGX_HTTP_INTERNAL_SERVER_ERROR;
    r->headers_out.status_line.len = 0;
    // drop the output of Nginx.rputs: with it, ngx_mrb_finalize_rputs would
    // send that output as a 200 response; without it, the function returns
    // the 500. The response of the request that goes on after an mruby_set
    // handler does not count it, and neither does the one that takes the place
    // of the response of a filter, also when a handler wrote the output.
    if (ctx->rputs_chain != NULL) {
      ngx_mrb_rputs_chain_uncount(r, ctx->rputs_chain);
      ctx->rputs_chain = NULL;
    }
    mrb_gc_arena_restore(state->mrb, ai);
  } else if (result != NULL) {
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "%s INFO %s:%d: fiber done in request phase", MODULE_NAME,
                  __func__, __LINE__);
    if (mrb_nil_p(*mrb_result)) {
      ngx_mrb_set_empty_result(ctx->set_var_target, result);
    } else {
      // The value as a String. A value that cannot be converted (its to_s is
      // missing, raises or does not return a String) ends the handler with
      // its exception logged, and the request gets 500: the variable cannot
      // get the value that the code returned.
      if (!ngx_mrb_var_to_string(state->mrb, *mrb_result, mrb_result)) {
        ngx_mrb_raise_error(state->mrb, *mrb_result, r);
        mrb_gc_arena_restore(state->mrb, ai);
        return NGX_ERROR;
      }
      // The result of mruby_set $args is written to r->args, which nginx sends
      // on the request line to an upstream, so a CR, an LF or a NUL in it is
      // rejected, as Nginx::Request#args= does. This runs after the handler
      // returned, where mrb->jmp can be NULL, so it does not raise: it logs the
      // exception and the request gets 500, as a value that cannot be converted
      // to a String does above.
      if (ngx_mrb_set_var_target_is_args(ctx->set_var_target) &&
          ngx_mrb_has_control_char((u_char *)RSTRING_PTR(*mrb_result), RSTRING_LEN(*mrb_result))) {
        ngx_mrb_raise_error(state->mrb, ngx_mrb_args_control_char_error(state->mrb), r);
        mrb_gc_arena_restore(state->mrb, ai);
        return NGX_ERROR;
      }
      result_len = RSTRING_LEN(*mrb_result);
      result->data = ngx_palloc(r->pool, result_len);
      if (result->data == NULL) {
        mrb_gc_arena_restore(state->mrb, ai);
        return NGX_ERROR;
      }
      ngx_memcpy(result->data, RSTRING_PTR(*mrb_result), RSTRING_LEN(*mrb_result));
      result->len = result_len;
      // see ngx_mrb_var_assign for why the value is not in the line
      ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "%s INFO %s:%d: mrb_run info: return value len:%uz",
                    MODULE_NAME, __func__, __LINE__, result->len);
      ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "mruby_set return value: \"%V\"", result);
      mrb_gc_arena_restore(state->mrb, ai);
      return NGX_OK;
    }
  }
  mrb_gc_arena_restore(state->mrb, ai);
  ngx_mrb_state_clean(r, state);

  /*
   * Nginx.redirect with a local URI takes effect here, when the handler has
   * ended (Q2 of section 9 of docs/proposals/core-stabilization.md): the
   * output and the status of the handler are not sent, and a line at the
   * warn level says so when the code set them after the call. The target's
   * handlers run in ngx_http_internal_redirect, outside the fiber of this
   * handler, and can wait like any handler. The checker of the content phase
   * drops the reference that ngx_http_internal_redirect took with the
   * NGX_DONE below; the other checkers return on NGX_DONE, so the handler
   * drops it. The request can be freed in the call, so nothing of it, of
   * its module context or of the record is used afterwards. An exception of
   * the handler wins: it answers 500 without the redirect.
   */
  if (!raised && (redirect_uri = ngx_http_mrb_fiber_redirect(record, &after_redirect)) != NULL) {
    if (after_redirect) {
      ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                    "%s WARN %s:%d: the output and the status that the handler set after Nginx.redirect are not sent",
                    MODULE_NAME, __func__, __LINE__);
    }
    if (ctx->rputs_chain != NULL) {
      ngx_mrb_rputs_chain_uncount(r, ctx->rputs_chain);
      ctx->rputs_chain = NULL;
    }
    ngx_http_internal_redirect(r, redirect_uri, &r->args);
    if (kind != NGX_HTTP_MRUBY_HANDLER_CONTENT) {
      ngx_http_finalize_request(r, NGX_DONE);
    }
    return NGX_DONE;
  }

  // Only the mruby_set handlers pass a result. When the code made a call that
  // could answer or end the request on v2 and raises there on v3
  // (ngx_http_mrb_fiber_mark_set_refusal), the request gets 500: NDK ends the
  // script for NGX_ERROR. After another exception the variable gets an empty
  // string, as for a handler that returns nil. NDK has no case for the 500
  // that ngx_mrb_finalize_rputs returns, so nginx stored whatever value was on
  // its script stack in the variable; NGX_DECLINED would do the same, because
  // ngx_http_script_set_var_code takes the length and the data of that value
  // and marks the variable as found.
  if (raised && result != NULL) {
    if (ngx_http_mrb_fiber_set_refusal(record)) {
      return NGX_ERROR;
    }
    ngx_mrb_set_empty_result(ctx->set_var_target, result);
    return NGX_OK;
  }

  // An output filter whose code raised has not checked or changed the whole
  // response: its caller refuses the response (ngx_http_mruby_filter_stop).
  if (raised && (kind == NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER || kind == NGX_HTTP_MRUBY_HANDLER_BODY_FILTER)) {
    return NGX_HTTP_INTERNAL_SERVER_ERROR;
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
      ngx_http_set_ctx(r, NULL, ngx_http_mruby_module);
    }
    ngx_mrb_filter_settle_status(r, status);
    return NGX_OK;
  }

  if (ngx_http_get_module_ctx(r, ngx_http_mruby_module) != NULL) {
    ngx_int_t rc;

    if (raised) {
      has_result = 1;
      handler_result = NGX_HTTP_INTERNAL_SERVER_ERROR;
    } else {
      has_result = ngx_http_mrb_fiber_result(record, &handler_result);
    }
    rc = ngx_mrb_finalize_rputs(r, ctx, kind, has_result, handler_result, ngx_http_mrb_fiber_status(record));
    if (kind == NGX_HTTP_MRUBY_HANDLER_BODY_FILTER) {
      ngx_mrb_filter_settle_status(r, status);
      // the status of the code is that of the response now
      return rc == NGX_ERROR ? NGX_ERROR : NGX_OK;
    }
    return ngx_mrb_end_unanswered(r, kind, rc);
  }

  return NGX_OK;
}

/*
// ngx_mruby mruby state functions
*/

static ngx_int_t ngx_http_mruby_shared_state_init(ngx_conf_t *cf, ngx_mrb_state_t *state)
{
  mrb_state *mrb;

  mrb = mrb_open();
  if (mrb == NULL) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "%s: mrb_open() failed", MODULE_NAME);
    return NGX_ERROR;
  }
  /* mruby 4.x returns the state with mrb->exc set, instead of NULL, when the
     initialization of the core or of an mrbgem raised. What comes after the
     raise is not initialized, so the state is not used. */
  if (mrb->exc != NULL) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "%s: mrb_open() failed: %s raised while initializing mruby", MODULE_NAME,
                       mrb_obj_classname(mrb, mrb_obj_value(mrb->exc)));
    mrb_close(mrb);
    return NGX_ERROR;
  }
  ngx_mrb_gc_settings(mrb);
  ngx_http_mruby_syms_init(mrb);
  ngx_mrb_class_init(mrb);
  if (ngx_mrb_gc_roots_init(mrb) != NGX_OK) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "%s: failed to make the GC root holder of the mrb_state", MODULE_NAME);
    mrb_close(mrb);
    return NGX_ERROR;
  }

  state->mrb = mrb;

  return NGX_OK;
}

/*
// ngx_mruby mruby directive functions
*/

static char *ngx_http_mruby_server_config_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_srv_conf_t *mscf = (ngx_http_mruby_srv_conf_t *)conf;
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  char *rc;

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mscf->state = mmcf->state;

  rc = ngx_mrb_code_set(cf, mmcf->state->mrb, &mscf->server_config_inline_code, NGX_MRB_CODE_TYPE_STRING,
                        MODULE_NAME, __func__);
  if (rc != NGX_CONF_OK) {
    return rc;
  }

  if (mscf->server_config_inline_code != NGX_CONF_UNSET_PTR) {
    ngx_int_t ret;
    mscf->cf = cf;
    mscf->cscf = ngx_http_conf_get_module_srv_conf(cf, ngx_http_core_module);
    ret = ngx_mrb_run_conf(cf, mmcf->state, mscf->server_config_inline_code, NGX_MRB_EXEC_HTTP_SERVER_CONTEXT, mscf);
    /* cf lives only while the configuration is parsed (see ngx_mrb_add_listener()) */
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

  return ngx_mrb_code_set(cf, mscf->state->mrb, &mscf->ssl_handshake_code, NGX_MRB_CODE_TYPE_FILE, MODULE_NAME,
                          __func__);
}

static char *ngx_http_mruby_ssl_handshake_inline(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_srv_conf_t *mscf = ngx_http_conf_get_module_srv_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);

  /* mmcf->state is initialized in ngx_http_mruby_preinit() */
  mscf->state = mmcf->state;

  return ngx_mrb_code_set(cf, mmcf->state->mrb, &mscf->ssl_handshake_inline_code, NGX_MRB_CODE_TYPE_STRING,
                          MODULE_NAME, __func__);
}
#endif /* NGX_HTTP_SSL */

/*
 * The directives of the HOOK rows of NGX_HTTP_MRUBY_CODE_TABLE: the file and
 * the inline form of a hook set one field (the offset of the command) of the
 * main configuration, and the post of the command gives the form.
 */
static char *ngx_http_mruby_hook_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = conf;
  ngx_mrb_code_t **field = (ngx_mrb_code_t **)((u_char *)conf + cmd->offset);

  return ngx_mrb_code_set(cf, mmcf->state->mrb, field, NGX_MRB_CODE_FORM_OF(cmd), MODULE_NAME, __func__);
}

static char *ngx_http_mruby_output_filter_error(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                     "mruby_output_filter{,_code} was deleted from v1.17.2, you should use "
                     "mruby_output_body_filter{,_code} for response body, or use "
                     "mruby_output_header_filter{,_code} for response headers.");
  return NGX_CONF_ERROR;
}

/*
 * The directives of the PHASE and FILTER rows of NGX_HTTP_MRUBY_CODE_TABLE.
 * The offset of the command is that of the row of the kind in code of the
 * location configuration, and its post the form. Records the kind and the
 * form in uses of the main configuration, and a filter directive sets the
 * filter handler of its location.
 */
static char *ngx_http_mruby_handler_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;
  code_type_t form = NGX_MRB_CODE_FORM_OF(cmd);
  ngx_uint_t kind = (cmd->offset - offsetof(ngx_http_mruby_loc_conf_t, code)) / sizeof(mlcf->code[0]);
  char *rv;

  /* mmcf->state is initialized in ngx_http_mruby_create_main_conf() */
  mlcf->state = mmcf->state;

  rv = ngx_mrb_code_set(cf, mmcf->state->mrb, &mlcf->code[kind][form], form, MODULE_NAME, __func__);
  if (rv != NGX_CONF_OK) {
    return rv;
  }

  mmcf->uses[kind][form] = 1;

  // the later filter directive of a location sets the handler, as before 3.0
  if (kind == NGX_HTTP_MRUBY_CODE_HEADER_FILTER) {
    mlcf->header_filter_handler = form == NGX_MRB_CODE_TYPE_FILE ? ngx_http_mruby_header_filter_handler
                                                                 : ngx_http_mruby_header_filter_inline_handler;
  } else if (kind == NGX_HTTP_MRUBY_CODE_BODY_FILTER) {
    mlcf->body_filter_handler = form == NGX_MRB_CODE_TYPE_FILE ? ngx_http_mruby_body_filter_handler
                                                               : ngx_http_mruby_body_filter_inline_handler;
  }

  return NGX_CONF_OK;
}

/*
 * mruby_add_handler: the flag of the location, and, when it is on, the use of
 * the file form of the content phase, whose handler runs the file of the
 * request path (ngx_http_mruby_run_add_handler).
 */
static char *ngx_http_mruby_add_handler_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = conf;
  char *rv;

  rv = ngx_conf_set_flag_slot(cf, cmd, conf);
  if (rv != NGX_CONF_OK) {
    return rv;
  }

  if (mlcf->add_handler) {
    mmcf->uses[NGX_HTTP_MRUBY_CODE_CONTENT][NGX_MRB_CODE_TYPE_FILE] = 1;
  }

  return NGX_CONF_OK;
}

#if defined(NDK) && NDK
static char *ngx_http_mruby_set_inner(ngx_conf_t *cf, ngx_command_t *cmd, void *conf, code_type_t type)
{
  char *msg;
  ngx_str_t *value, name;
  ndk_set_var_t filter;
  ngx_http_variable_t *variable;
  ngx_http_mruby_set_var_data_t *filter_data;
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
    filter_data->code = ngx_mrb_code_from_file(cf->pool, &filter_data->script);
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
    filter_data->code = ngx_mrb_code_from_string(cf->pool, &filter_data->script);
  }

  rc = ngx_mrb_code_compile(cf, filter_data->state->mrb, filter_data->code, MODULE_NAME, __func__);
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

  // nginx can select another location after Nginx::Request#uri= in this code
  // (ngx_http_mruby_location_selected)
  mmcf->uses[NGX_HTTP_MRUBY_CODE_REWRITE][NGX_MRB_CODE_TYPE_STRING] = 1;

  code = ngx_list_push(mlcf->set_code_list);
  *code = filter_data->code;
  filter.data = filter_data;
  ngx_conf_log_error(NGX_LOG_INFO, cf, 0, "%s INFO %s:%d: target variable=(%s)", MODULE_NAME, __FUNCTION__, __LINE__,
                     filter_data->target.data);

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
 * A log handler runs after the response was sent and before access_log
 * (ngx_http_mruby_handler_init). access_log and the later log handlers write
 * the status that was sent: the status is put back after the code, also
 * when the code raised, which sets 500, and when it set a status itself.
 * A log handler ends inside this call: Nginx::Async and a local
 * Nginx.redirect raise there, and a fiber that yields ends as after an
 * exception (ngx_mrb_start_fiber).
 */
static ngx_int_t ngx_http_mruby_run_log_handler(ngx_http_request_t *r, ngx_mrb_state_t *state, ngx_mrb_code_t *code,
                                                ngx_flag_t cached)
{
  ngx_uint_t status;
  ngx_int_t rc;

  status = r->headers_out.status;
  rc = ngx_mrb_run(r, state, code, cached, NULL, NGX_HTTP_MRUBY_HANDLER_LOG);
  r->headers_out.status = status;

  return rc;
}

/*
 * mruby_add_handler: the file handler of the content phase runs the file of
 * the request path instead of the code of the location.
 */
static ngx_int_t ngx_http_mruby_run_add_handler(ngx_http_request_t *r, ngx_mrb_state_t *state)
{
  ngx_http_mruby_ctx_t *ctx;
  ngx_mrb_code_t *code;
  size_t root;
  ngx_str_t path;

  ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
  if (ctx != NULL && ctx->wait != NULL && ctx->add_handler_code != NULL) {
    // nginx calls the handler again after a wait: the fiber goes on with the
    // code that it started. The URI can have changed since, and the file can
    // be gone, so the file is not looked up again.
    return ngx_mrb_run(r, state, ctx->add_handler_code, 0, NULL, NGX_HTTP_MRUBY_HANDLER_CONTENT);
  }

  if (ngx_http_map_uri_to_path(r, &path, &root, 0) == NULL) {
    // path is not set: nginx returns NULL before it writes to it, for example
    // for an alias when the URI was rewritten. 500 is what nginx's static
    // module answers then.
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s:%d request_file(%V) map failed", __FUNCTION__, __LINE__,
                  &r->uri);
    return NGX_HTTP_INTERNAL_SERVER_ERROR;
  }
  if (access((const char *)path.data, F_OK) != 0) {
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "%s:%d request_file(%s) not found", __FUNCTION__, __LINE__,
                  path.data);
    return NGX_HTTP_NOT_FOUND;
  }
  code = ngx_mrb_code_from_file(r->pool, &path);
  if (code == NGX_CONF_UNSET_PTR) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s:%d mrb_file(%s) open failed", __FUNCTION__, __LINE__,
                  path.data);
    return NGX_ERROR;
  }
  ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "hooked mruby file-based content code: %s", code->code.file);
  // mruby_add_handler makes this code from the request path, uncompiled, on
  // every request, so it has to be compiled on every request. Run it as not
  // cached, whatever mruby_cache the location sets: a cached run would skip
  // the compile and pass a null proc to the fiber, which ends the worker.
  ctx = ngx_mrb_http_get_module_ctx(NULL, r);
  if (ctx == NULL) {
    return NGX_ERROR;
  }
  ctx->add_handler_code = code;
  return ngx_mrb_run(r, state, code, 0, NULL, NGX_HTTP_MRUBY_HANDLER_CONTENT);
}

/*
 * The rewrite handlers call this before anything else, also in a location
 * without a rewrite handler of its own, and before the other modules of the
 * phase. When Nginx::Request#uri= has cleared r->valid_location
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

/*
 * The body of the phase handlers of NGX_HTTP_MRUBY_CODE_TABLE, which call it
 * with constants: the kind of the row (index for the code of the location,
 * and kind for ngx_mrb_run), the form of the handler and the name of the row
 * for the info line. The code of the file form runs with mruby_cache of the
 * location, that of the inline form as cached. With mruby_add_handler, the
 * file handler of the content phase runs the file of the request path
 * (ngx_http_mruby_run_add_handler), and a log handler puts the status back
 * (ngx_http_mruby_run_log_handler). A handler of a location without its
 * code returns before it reads anything else, as the handlers written out
 * before the table did: the callgrind comparison counts these returns in
 * every request. Only a rewrite handler looks at the location of the URI first
 * (ngx_http_mruby_location_selected).
 */
static ngx_inline ngx_int_t ngx_http_mruby_phase_handler(ngx_http_request_t *r, ngx_uint_t index, code_type_t form,
                                                         ngx_http_mruby_handler_kind_t kind, const char *name)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);
  ngx_mrb_code_t *code;

  if (mmcf->state == NGX_CONF_UNSET_PTR) {
    return NGX_DECLINED;
  }

  if (kind == NGX_HTTP_MRUBY_HANDLER_CONTENT && form == NGX_MRB_CODE_TYPE_FILE && mlcf->add_handler) {
    return ngx_http_mruby_run_add_handler(r, mmcf->state);
  }

  if (kind == NGX_HTTP_MRUBY_HANDLER_REWRITE) {
    ngx_http_mruby_location_selected(r);
  }

  code = mlcf->code[index][form];
  if (code == NGX_CONF_UNSET_PTR) {
    return NGX_DECLINED;
  }

  if (form == NGX_MRB_CODE_TYPE_FILE) {
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "hooked mruby file-based %s code: %s", name, code->code.file);
  } else {
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "hooked mruby inline %s code: %uz bytes", name,
                  ngx_strlen(code->code.string));
  }

  /*
   * The code is read again from the location configuration after the log
   * line, as the handlers written out before the table did, rather than kept
   * in code: the file form also needs mlcf for mruby_cache there, and on
   * x86-64 keeping both across the call to the log took one more saved
   * register in the entry and the exit of every file handler, also of those
   * that return NGX_DECLINED above (4 instructions each, in every request).
   */
  if (kind == NGX_HTTP_MRUBY_HANDLER_LOG) {
    return ngx_http_mruby_run_log_handler(r, mmcf->state, mlcf->code[index][form],
                                          form == NGX_MRB_CODE_TYPE_FILE ? mlcf->cached : 1);
  }
  return ngx_mrb_run(r, mmcf->state, mlcf->code[index][form], form == NGX_MRB_CODE_TYPE_FILE ? mlcf->cached : 1,
                     NULL, kind);
}

#define NGX_HTTP_MRUBY_DEFINE_HANDLERS(KIND, name, ...)                                                                \
  static ngx_int_t ngx_http_mruby_##name##_handler(ngx_http_request_t *r)                                              \
  {                                                                                                                    \
    return ngx_http_mruby_phase_handler(r, NGX_HTTP_MRUBY_CODE_##KIND, NGX_MRB_CODE_TYPE_FILE,                         \
                                        NGX_HTTP_MRUBY_HANDLER_##KIND, #name);                                         \
  }                                                                                                                    \
  static ngx_int_t ngx_http_mruby_##name##_inline_handler(ngx_http_request_t *r)                                       \
  {                                                                                                                    \
    return ngx_http_mruby_phase_handler(r, NGX_HTTP_MRUBY_CODE_##KIND, NGX_MRB_CODE_TYPE_STRING,                       \
                                        NGX_HTTP_MRUBY_HANDLER_##KIND, #name);                                         \
  }

NGX_HTTP_MRUBY_CODE_TABLE(NGX_HTTP_MRUBY_TABLE_SKIP, NGX_HTTP_MRUBY_DEFINE_HANDLERS, NGX_HTTP_MRUBY_TABLE_SKIP)

#if defined(NDK) && NDK
/*
 * The value v of the variable when the code of an mruby_set handler has none, for the
 * directives of the same script after it. nginx stores v in the variable for every result
 * rc, and NDK gives v a value for NGX_OK only: v would be that of an earlier directive,
 * which has used the same place on the stack of the script.
 * - The code waits (NGX_DONE): the variable keeps the value that it has. One without a
 *   value is empty.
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
  if (rc == NGX_DONE && filter_data->index != NGX_CONF_UNSET) {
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
  ctx->set_var_target = &filter_data->target;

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
  ctx->set_var_target = &filter_data->target;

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

static void ngx_http_mruby_refused_body_filter_init(void)
{
  ngx_http_next_refused_body_filter = ngx_http_top_body_filter;
  ngx_http_top_body_filter = ngx_http_mruby_refused_body_filter;
}

static void ngx_http_mruby_filter_cleanup(void *data)
{
  ngx_http_mruby_ctx_t *ctx;
  ctx = (ngx_http_mruby_ctx_t *)data;
  ngx_memzero(ctx, sizeof(ngx_http_mruby_ctx_t));
}

// Clears the header of a response that an output filter refused.
static void ngx_http_mruby_filter_clean_header(ngx_http_request_t *r)
{
  ngx_http_clean_header(r);
  r->headers_out.status = NGX_HTTP_INTERNAL_SERVER_ERROR;
}

// Clears what describes the body in the header of a response that stays, and the
// trailers.
static void ngx_http_mruby_filter_clean_body_header(ngx_http_request_t *r)
{
  ngx_http_clear_content_length(r);
  ngx_http_clear_accept_ranges(r);
  ngx_http_clear_last_modified(r);
  ngx_http_clear_etag(r);
  if (r->headers_out.content_encoding != NULL) {
    r->headers_out.content_encoding->hash = 0;
    r->headers_out.content_encoding = NULL;
  }
  if (r->headers_out.content_range != NULL) {
    r->headers_out.content_range->hash = 0;
    r->headers_out.content_range = NULL;
  }
  r->headers_out.trailers.part.nelts = 0;
  r->headers_out.trailers.part.next = NULL;
  r->headers_out.trailers.last = &r->headers_out.trailers.part;
  // the mark of the slice module, whose parts do not go on
  r->subrequest_ranges = 0;
  r->headers_out.status = 0;
  r->headers_out.status_line.len = 0;
}

/*
 * Refuses a response whose output filter did not run to its end: the filter
 * has not checked or changed what the response holds, so neither its header
 * nor its body goes out, as with on_error=stop of mruby_output_event_filter.
 * The client gets 500 instead, which error_page can handle.
 *
 * The caller of ngx_http_send_header or ngx_http_output_filter gets the 500,
 * and ngx_http_finalize_request makes the response for it, as for the status
 * with which nginx's image filter refuses a header. That filter refuses a body
 * with ngx_http_filter_finalize_request, which makes the response inside the
 * call, and nginx closes the connection when the call returns: the client then
 * loses what nginx had not written yet, and a page of error_page that comes
 * from an upstream does not arrive at all.
 *
 * The module context stays and marks the request. The response that nginx
 * makes itself passes the filters of the location without running their code
 * again (ngx_http_mruby_header_filter). The location of an error_page starts
 * with a new context and runs its own filters. When they raise too, nginx
 * answers itself, because it takes error_page once, or, with
 * recursive_error_pages, as often as it lets a request change its URI.
 */
static void ngx_http_mruby_filter_stop(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx)
{
  if (ctx->rputs_chain != NULL) {
    ngx_mrb_rputs_chain_uncount(r, ctx->rputs_chain);
    ctx->rputs_chain = NULL;
  }

  ngx_http_mruby_filter_clean_header(r);
  ctx->content_length_action = 0;
  ctx->phase = NGX_HTTP_MRUBY_FILTER_STOP;
  ctx->stop_status = NGX_HTTP_INTERNAL_SERVER_ERROR;
  // the code can have run on the response for the status of another filter
  // (ngx_http_mruby_filter_answer): it does not run on the one for the 500
  ctx->answered = 0;

  // the filter ran on the response of another header filter, such as the 412
  // of nginx: see ngx_mrb_end_replaced_response
  if (r->filter_finalize) {
    r->filter_finalize = 0;
    r->internal = 1;
  }
}

/*
 * Ends a response in the same way when a filter of nginx answered with a status
 * for the header that the body filter sent on, as the image filter does with
 * 415. In a location without a body filter, the caller of ngx_http_send_header
 * gets that status. The headers stay, as they do there, without those that
 * describe the body. The filters of the location run on the response that nginx
 * makes for the status (ngx_http_mruby_header_filter), and the module context
 * of the filter that gave it stays, with which the image filter lets that
 * response pass.
 */
static void ngx_http_mruby_filter_answer(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_int_t status)
{
  ngx_http_mruby_filter_clean_body_header(r);
  ctx->answered = 1;
  ctx->content_length_action = 0;
  ctx->phase = NGX_HTTP_MRUBY_FILTER_STOP;
  ctx->stop_status = status;
  // the run of the code can have dropped it
  ngx_http_set_ctx(r, ctx, ngx_http_mruby_module);

  if (r->filter_finalize) {
    r->filter_finalize = 0;
    r->internal = 1;
  }
}

/*
 * A call for the body of a response that an output filter refused. The buffers
 * are marked as sent, so that nginx goes on with the rest. The response of an
 * upstream ends first, so that nginx can keep the connection to it and a cache
 * gets the whole response: ngx_http_upstream_finalize_request then sends a
 * last buffer, and gives the status to ngx_http_finalize_request.
 */
static ngx_int_t ngx_http_mruby_filter_refuse_body(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx, ngx_chain_t *in)
{
  ngx_chain_t *cl;

  for (cl = in; cl != NULL; cl = cl->next) {
    cl->buf->pos = cl->buf->last;
    cl->buf->file_pos = cl->buf->file_last;
  }

  if (r->upstream != NULL && r->upstream->header_sent && r->upstream->cleanup != NULL) {
    return NGX_OK;
  }

  // nginx added the trailers of the upstream when it was done with it
  if (ctx->answered) {
    ngx_http_mruby_filter_clean_body_header(r);
  } else {
    ngx_http_mruby_filter_clean_header(r);
  }

  return ctx->stop_status;
}

/*
 * Runs before the mruby body filter, also in a configuration with header
 * filters alone. After the 500 that ngx_http_send_header returns for a
 * response that a header filter refused, most callers send no body, but nginx
 * sends that of its own response for a status
 * (ngx_http_send_special_response).
 */
static ngx_int_t ngx_http_mruby_refused_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
  ngx_http_mruby_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);

  if (ctx != NULL && ctx->phase == NGX_HTTP_MRUBY_FILTER_STOP) {
    return ngx_http_mruby_filter_refuse_body(r, ctx, in);
  }

  return ngx_http_next_refused_body_filter(r, in);
}

static ngx_int_t ngx_http_mruby_body_filter_handler_inner(ngx_http_request_t *r, ngx_chain_t *in, code_type_t type)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_ctx_t *ctx = ngx_mrb_http_get_module_ctx(NULL, r);
  ngx_http_mruby_ctx_t *next;
  ngx_mrb_code_t *code;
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

  code = mlcf->code[NGX_HTTP_MRUBY_CODE_BODY_FILTER][type];
  if (type == NGX_MRB_CODE_TYPE_FILE) {
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "hooked mruby file-based body_filter_handler code: %s",
                  code->code.file);
  } else {
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "hooked mruby inline body_filter_inline_handler code: %uz bytes",
                  ngx_strlen(code->code.string));
  }
  rc = ngx_mrb_run(r, mmcf->state, code, mlcf->cached, NULL, NGX_HTTP_MRUBY_HANDLER_BODY_FILTER);

  if (rc == NGX_ERROR) {
    return NGX_ERROR;
  }

  if (rc != NGX_OK) {
    ngx_http_mruby_filter_stop(r, ctx);
    return ngx_http_mruby_filter_refuse_body(r, ctx, in);
  }

  // Nginx.rputs adds the length of its text, which is not in the body that
  // the filter sends
  r->headers_out.content_length_n = content_length_n;
  // The length of a body that did not come can stay in the header
  // (ngx_mrb_finalize_body_filter), but not one that a script gave
  if (ctx->body_missing) {
    ngx_http_mruby_reconcile_content_length(r, ctx);
  }

  rc = ngx_mrb_finalize_body_filter(r, ctx);

  if (rc >= NGX_HTTP_SPECIAL_RESPONSE && !r->header_sent) {
    ngx_http_mruby_filter_answer(r, ctx, rc);
    return ngx_http_mruby_filter_refuse_body(r, ctx, in);
  }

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
    ngx_http_set_ctx(r, next, ngx_http_mruby_module);
  }

  return rc;
}

static ngx_int_t ngx_http_mruby_body_filter_handler(ngx_http_request_t *r, ngx_chain_t *in)
{
  return ngx_http_mruby_body_filter_handler_inner(r, in, NGX_MRB_CODE_TYPE_FILE);
}

ngx_int_t ngx_http_mruby_event_filter_run(ngx_http_request_t *r, code_type_t form)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);

  return ngx_mrb_run(r, mmcf->state, mlcf->code[NGX_HTTP_MRUBY_CODE_EVENT_FILTER][form], mlcf->cached, NULL,
                     NGX_HTTP_MRUBY_HANDLER_EVENT_FILTER);
}

ngx_int_t ngx_http_mruby_body_reader_run(ngx_http_request_t *r, code_type_t form)
{
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);

  return ngx_mrb_run(r, mmcf->state, mlcf->code[NGX_HTTP_MRUBY_CODE_BODY_READER][form], mlcf->cached, NULL,
                     NGX_HTTP_MRUBY_HANDLER_BODY_READER);
}

static ngx_int_t ngx_http_mruby_body_filter_inline_handler(ngx_http_request_t *r, ngx_chain_t *in)
{
  return ngx_http_mruby_body_filter_handler_inner(r, in, NGX_MRB_CODE_TYPE_STRING);
}

/*
 * Reconciles a Content-Length that a script set through Nginx::Headers_out
 * with the body that nginx frames (r->headers_out.content_length_n), before
 * the response headers go out. The top header filter runs this for every
 * response where []= or #delete of Content-Length ran, in any phase. []=
 * records the length in the module context and sets one list entry that
 * r->headers_out.content_length points at, without touching content_length_n;
 * the content phase (a static file, proxy_pass, or Nginx.rputs) sets
 * content_length_n to the real body length. The entry a script set is dropped,
 * so that nginx sends its own Content-Length from content_length_n, the one
 * canonical line, or sends the response chunked when the length is not known.
 * An mruby body filter that rewrites the body sets content_length_n and clears
 * the entry in ngx_mrb_finalize_body_filter instead; a body filter on a
 * response whose length is not known reaches this from ngx_http_mruby_body_filter.
 */
static void ngx_http_mruby_reconcile_content_length(ngx_http_request_t *r, ngx_http_mruby_ctx_t *ctx)
{
  ngx_int_t action = ctx->content_length_action;
  off_t set = ctx->script_content_length;

  if (action == 0) {
    return;
  }
  ctx->content_length_action = 0;

  /* Drop any entry a script set, so nginx sends its own Content-Length from
   * content_length_n, the one canonical line, as it does for a response that
   * no script touched. */
  if (r->headers_out.content_length != NULL) {
    r->headers_out.content_length->hash = 0;
    r->headers_out.content_length = NULL;
  }

  /* 204 and 304 carry no body: clear content_length_n so nginx sends no
   * Content-Length (it clears it itself for 204, not for 304). */
  if (r->headers_out.status == NGX_HTTP_NO_CONTENT || r->headers_out.status == NGX_HTTP_NOT_MODIFIED) {
    r->headers_out.content_length_n = -1;
    return;
  }

  if (action == 2) {
    /* #delete / []= nil: no Content-Length; the response is sent chunked. */
    r->headers_out.content_length_n = -1;
    return;
  }

  /* action == 1: nginx sends content_length_n (the output's length, or the
   * proxied or static length), or the response chunked when it is not known.
   * Warn when that is not the value the script asked for. */
  if (r->headers_out.content_length_n != set) {
    ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                  "%s the Content-Length %O set through Nginx::Headers_out does not match the response body of %O "
                  "bytes; sending %s instead",
                  MODULE_NAME, set, r->headers_out.content_length_n,
                  r->headers_out.content_length_n < 0 ? "the response chunked" : "the body's length");
  }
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
  ctx->content_length_action = 0;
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
  h->next = NULL;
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
 *
 * rc is the result of the code. When the code did not run to its end, the
 * response is refused. Nobody gets the response of a request in the
 * background, with which nginx updates a cache
 * (proxy_cache_background_update): it goes on, so that the cache keeps the
 * response of the upstream.
 */
static ngx_int_t ngx_http_mruby_header_filter_send(ngx_http_request_t *r, ngx_http_mruby_loc_conf_t *mlcf, ngx_int_t rc)
{
  ngx_http_mruby_ctx_t *ctx = ngx_mrb_http_get_module_ctx(NULL, r);

  if (ctx == NULL) {
    return NGX_ERROR;
  }

  if (rc != NGX_OK && !(r->background && r->header_only)) {
    // as for a status that the code sets there (ngx_http_mruby_refuse_tunnel)
    if (ngx_http_mruby_starts_tunnel(r)) {
      r->keepalive = 0;
    }
    ngx_http_mruby_filter_stop(r, ctx);
    return NGX_HTTP_INTERNAL_SERVER_ERROR;
  }

  if (ngx_http_mruby_starts_tunnel(r) && r->headers_out.status != r->upstream->headers_in.status_n) {
    return ngx_http_mruby_refuse_tunnel(r, ctx);
  }

  if (mlcf->body_filter_handler != NULL) {
    if (!ngx_http_mruby_header_goes_first(r)) {
      // Another upstream can get the body of the request later: that of an
      // error_page, when the body filter refuses the response, and that of an
      // include, whose filter (SSI, addition) gets the header only after the
      // body filter has, also for a response without a known length. nginx
      // keeps a file with the body until the request ends instead of until the
      // header of the first upstream, as it does for its own filters that make
      // subrequests.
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

  ngx_http_mruby_reconcile_content_length(r, ctx);

  return ngx_http_next_header_filter(r);
}

static ngx_int_t ngx_http_mruby_header_filter_handler(ngx_http_request_t *r)
{
  ngx_int_t rc;
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);

  rc = ngx_mrb_run(r, mmcf->state, mlcf->code[NGX_HTTP_MRUBY_CODE_HEADER_FILTER][NGX_MRB_CODE_TYPE_FILE],
                   mlcf->cached, NULL, NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER);

  return ngx_http_mruby_header_filter_send(r, mlcf, rc);
}

static ngx_int_t ngx_http_mruby_header_filter_inline_handler(ngx_http_request_t *r)
{
  ngx_int_t rc;
  ngx_http_mruby_main_conf_t *mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
  ngx_http_mruby_loc_conf_t *mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);

  rc = ngx_mrb_run(r, mmcf->state, mlcf->code[NGX_HTTP_MRUBY_CODE_HEADER_FILTER][NGX_MRB_CODE_TYPE_STRING],
                   mlcf->cached, NULL, NGX_HTTP_MRUBY_HANDLER_HEADER_FILTER);

  return ngx_http_mruby_header_filter_send(r, mlcf, rc);
}

static ngx_int_t ngx_http_mruby_header_filter(ngx_http_request_t *r)
{
  ngx_http_mruby_loc_conf_t *mlcf;
  ngx_http_mruby_ctx_t *ctx;
  ngx_pool_cleanup_t *cln;
  ngx_int_t rc;

  if (r == r->main) {
    ngx_http_mrb_check_body(r);
  }

  mlcf = ngx_http_get_module_loc_conf(r, ngx_http_mruby_module);

  if (mlcf->header_filter_handler == NULL && mlcf->body_filter_handler == NULL) {
    /* a phase handler or content handler may have set Content-Length through
     * Nginx::Headers_out without this location having an mruby filter */
    ngx_http_mruby_ctx_t *clctx = ngx_http_get_module_ctx(r, ngx_http_mruby_module);
    if (clctx != NULL) {
      ngx_http_mruby_reconcile_content_length(r, clctx);
    }
    return ngx_http_next_header_filter(r);
  }

  /*
   * Only the body filter reads the body, from the memory of its buffers, so
   * only a location with a body filter asks nginx to read a file of the
   * response into memory. With a header filter alone, nginx passes a file of
   * the response on unread, and sends it with sendfile when sendfile is on.
   */
  if (mlcf->body_filter_handler != NULL) {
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
  // nginx's own response for one that the filters of the location refused, or
  // for the status of another filter
  if (ctx->phase == NGX_HTTP_MRUBY_FILTER_STOP) {
    if (!ctx->answered) {
      ctx->phase = NGX_HTTP_MRUBY_FILTER_PASS;
      return ngx_http_next_header_filter(r);
    }
    ctx->phase = NGX_HTTP_MRUBY_FILTER_START;
    ctx->body = NULL;
    ctx->last = NULL;
    ctx->body_size = 0;
    ctx->body_missing = 0;
    ctx->body_replaced = 0;
    ctx->body_slices = 0;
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
    return ngx_http_mruby_header_filter_send(r, mlcf, NGX_OK);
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
      // not in a configuration without a body filter (ngx_http_mruby_used)
      mmcf = ngx_http_get_module_main_conf(r, ngx_http_mruby_module);
      if (ngx_http_mruby_uses(mmcf, NGX_HTTP_MRUBY_CODE_BODY_FILTER)) {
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
        /* The body filter does not run for a response whose length nginx does not
         * know (content_length_n < 0), so ngx_mrb_finalize_body_filter does not
         * reconcile a Content-Length a header or phase handler set through
         * Nginx::Headers_out. Reconcile here before the header goes out, so the
         * response is sent chunked without a stale Content-Length. */
        if (ctx != NULL) {
          ngx_http_mruby_reconcile_content_length(r, ctx);
        }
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
  ngx_int_t rc = NGX_OK;

  ai = mrb_gc_arena_save(mrb);
  if (mscf->ssl_handshake_code != NGX_CONF_UNSET_PTR && !mscf->ssl_handshake_code->cache) {
    rc = ngx_mrb_code_reload(mrb, mscf->ssl_handshake_code);
    if (rc != NGX_OK) {
      ngx_log_error(NGX_LOG_ERR, c->log, 0, MODULE_NAME " : mruby ssl handler: failed to recompile %s, rc=%d",
                    mscf->ssl_handshake_code->code.file, rc);
      ngx_mrb_state_clean(NULL, mscf->state);
      mrb_gc_arena_restore(mrb, ai);
      return NGX_DECLINED;
    }
  }

  /* the handshake handler runs outside of any request, in the execution
     context that ngx_http_mruby_ssl_cert_handler pushes */
  if (mscf->ssl_handshake_code != NGX_CONF_UNSET_PTR) {
    ngx_mrb_toplevel_run(mrb, mscf->ssl_handshake_code->proc);
  }
  if (mscf->ssl_handshake_inline_code != NGX_CONF_UNSET_PTR) {
    ngx_mrb_toplevel_run(mrb, mscf->ssl_handshake_inline_code->proc);
  }

  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mrb, mscf->ssl_handshake_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mrb, mscf->ssl_handshake_inline_code);
  if (mrb->exc) {
    ngx_mrb_log_exception(mrb, mrb_obj_value(mrb->exc), c->log, NULL, NGX_LOG_ERR,
                          MODULE_NAME " : mrb_run failed: return 500 HTTP status code to client: error: ");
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
  ngx_mrb_exec_t exec;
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
  // Nginx::SSL finds the server configuration in the execution context;
  // Nginx.log writes to the cycle's log, as before
  exec.kind = NGX_MRB_EXEC_SSL_HANDSHAKE;
  exec.on = c;
  exec.srv_conf = mscf;
  exec.record = NULL;
  exec.log = NULL;
  ngx_mrb_exec_push(mscf->state->mrb, &exec);

  rc = ngx_http_mruby_ssl_handshake_run(mscf, c);

  ngx_mrb_exec_pop(mscf->state->mrb, &exec);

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
