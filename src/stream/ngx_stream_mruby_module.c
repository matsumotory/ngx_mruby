/*
// ngx_stream_mruby_module.c - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_stream_mruby_module.h"
#include "ngx_stream_mruby_core.h"
#include "ngx_stream_mruby_async.h"

#include "ngx_stream_mruby_init.h"
#include "../http/ngx_http_mruby_gc_roots.h"
#include "../http/ngx_http_mruby_random.h"

#include <mruby/error.h>
#include <mruby/proc.h>
#include "mruby/string.h"

#define NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mrb, code)                                                                    \
  if (code != NGX_CONF_UNSET_PTR && mrb && (code)->ctx) {                                                              \
    mrbc_context_free(mrb, (code)->ctx);                                                                               \
    (code)->ctx = NULL;                                                                                                \
  }

/* stream session mruby handler */
static ngx_int_t ngx_stream_mruby_handler(ngx_stream_session_t *s);

/* stream session mruby directive functions */
static char *ngx_stream_mruby_build_file(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_stream_mruby_build_code(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_stream_mruby_server_context_code(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);

/* mruby core functions for compile */
static void ngx_stream_mrb_state_clean(mrb_state *mrb);
static ngx_mrb_code_t *ngx_stream_mruby_mrb_code_from_file(ngx_pool_t *pool, ngx_str_t *code_s);
static ngx_mrb_code_t *ngx_stream_mruby_mrb_code_from_string(ngx_pool_t *pool, ngx_str_t *code_s);
static ngx_int_t ngx_stream_mruby_shared_state_compile(ngx_conf_t *cf, mrb_state *mrb, ngx_mrb_code_t *code);
static ngx_int_t ngx_stream_mrb_run_cycle(ngx_cycle_t *cycle, mrb_state *mrb, ngx_mrb_code_t *code);
static ngx_int_t ngx_stream_mrb_run_conf(ngx_conf_t *cf, mrb_state *mrb, ngx_mrb_code_t *code);

/* mruby raise functions */
static void ngx_stream_mrb_raise_cycle_error(mrb_state *mrb, mrb_value obj, ngx_cycle_t *cycle);
static void ngx_stream_mrb_raise_conf_error(mrb_state *mrb, mrb_value obj, ngx_conf_t *cf);

/* ngx_mruby stream module init and exit handlers */
static ngx_int_t ngx_stream_mruby_init_worker(ngx_cycle_t *cycle);
static void ngx_stream_mruby_exit_worker(ngx_cycle_t *cycle);

/* ngx_mruby stream module init and exit directive functions */
static char *ngx_stream_mruby_init_build_file(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_stream_mruby_init_build_code(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_stream_mruby_init_worker_build_file(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_stream_mruby_init_worker_build_code(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_stream_mruby_exit_worker_build_file(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_stream_mruby_exit_worker_build_code(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);

/* setup main and srv configuration */
static void *ngx_stream_mruby_create_main_conf(ngx_conf_t *cf);
static char *ngx_stream_mruby_init_main_conf(ngx_conf_t *cf, void *conf);
static void *ngx_stream_mruby_create_srv_conf(ngx_conf_t *cf);
static char *ngx_stream_mruby_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child);

/* ngx_mruby stream init function after creating main and srv configuration */
static ngx_int_t ngx_stream_mruby_init(ngx_conf_t *cf);

static ngx_command_t ngx_stream_mruby_commands[] = {

    {ngx_string("mruby_stream_init"), NGX_STREAM_MAIN_CONF | NGX_CONF_TAKE1, ngx_stream_mruby_init_build_file,
     NGX_STREAM_MAIN_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_stream_init_code"), NGX_STREAM_MAIN_CONF | NGX_CONF_TAKE1, ngx_stream_mruby_init_build_code,
     NGX_STREAM_MAIN_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_stream_init_worker"), NGX_STREAM_MAIN_CONF | NGX_CONF_TAKE1,
     ngx_stream_mruby_init_worker_build_file, NGX_STREAM_MAIN_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_stream_init_worker_code"), NGX_STREAM_MAIN_CONF | NGX_CONF_TAKE1,
     ngx_stream_mruby_init_worker_build_code, NGX_STREAM_MAIN_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_stream_exit_worker"), NGX_STREAM_MAIN_CONF | NGX_CONF_TAKE1,
     ngx_stream_mruby_exit_worker_build_file, NGX_STREAM_MAIN_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_stream_exit_worker_code"), NGX_STREAM_MAIN_CONF | NGX_CONF_TAKE1,
     ngx_stream_mruby_exit_worker_build_code, NGX_STREAM_MAIN_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_stream"), NGX_STREAM_MAIN_CONF | NGX_STREAM_SRV_CONF | NGX_CONF_TAKE1,
     ngx_stream_mruby_build_file, NGX_STREAM_SRV_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_stream_code"), NGX_STREAM_MAIN_CONF | NGX_STREAM_SRV_CONF | NGX_CONF_TAKE1,
     ngx_stream_mruby_build_code, NGX_STREAM_SRV_CONF_OFFSET, 0, NULL},

    {ngx_string("mruby_stream_server_context_code"), NGX_STREAM_SRV_CONF | NGX_CONF_TAKE1,
     ngx_stream_mruby_server_context_code, NGX_STREAM_SRV_CONF_OFFSET, 0, NULL},

    ngx_null_command};

#if (nginx_version > 1011001)
static ngx_stream_module_t ngx_stream_mruby_module_ctx = {
    NULL,                  /* preconfiguration */
    ngx_stream_mruby_init, /* postconfiguration */

    ngx_stream_mruby_create_main_conf, /* create main configuration */
    ngx_stream_mruby_init_main_conf,   /* init main configuration */

    ngx_stream_mruby_create_srv_conf, /* create server configuration */
    ngx_stream_mruby_merge_srv_conf   /* merge server configuration */
};
#else
static ngx_stream_module_t ngx_stream_mruby_module_ctx = {
    ngx_stream_mruby_init, /* postconfiguration */

    ngx_stream_mruby_create_main_conf, /* create main configuration */
    ngx_stream_mruby_init_main_conf,   /* init main configuration */

    ngx_stream_mruby_create_srv_conf, /* create server configuration */
    ngx_stream_mruby_merge_srv_conf   /* merge server configuration */
};
#endif

ngx_module_t ngx_stream_mruby_module = {NGX_MODULE_V1,
                                        &ngx_stream_mruby_module_ctx, /* module context */
                                        ngx_stream_mruby_commands,    /* module directives */
                                        NGX_STREAM_MODULE,            /* module type */
                                        NULL,                         /* init master */
                                        NULL,                         /* init module */
                                        ngx_stream_mruby_init_worker, /* init process */
                                        NULL,                         /* init thread */
                                        NULL,                         /* exit thread */
                                        ngx_stream_mruby_exit_worker, /* exit process */
                                        NULL,                         /* exit master */
                                        NGX_MODULE_V1_PADDING};

static mrb_state *ngx_stream_mrb_state(ngx_stream_session_t *s)
{
  return ((ngx_stream_mruby_main_conf_t *)ngx_stream_get_module_main_conf(s, ngx_stream_mruby_module))->ctx->mrb;
}

static mrb_state *ngx_stream_mrb_state_conf(ngx_conf_t *cf)
{
  return ((ngx_stream_mruby_main_conf_t *)ngx_stream_conf_get_module_main_conf(cf, ngx_stream_mruby_module))->ctx->mrb;
}

static void ngx_stream_mruby_cleanup(void *data)
{
  ngx_stream_mruby_main_conf_t *mmcf = data;

  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mmcf->ctx->mrb, mmcf->init_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mmcf->ctx->mrb, mmcf->init_worker_code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mmcf->ctx->mrb, mmcf->exit_worker_code);

  mrb_close(mmcf->ctx->mrb);
}

static void *ngx_stream_mruby_create_main_conf(ngx_conf_t *cf)
{
  ngx_stream_mruby_main_conf_t *mmcf;
  ngx_stream_mruby_internal_ctx_t *ictx;
  ngx_pool_cleanup_t *cln;

  cln = ngx_pool_cleanup_add(cf->pool, 0);
  if (cln == NULL) {
    return NULL;
  }

  mmcf = ngx_pcalloc(cf->pool, sizeof(ngx_stream_mruby_main_conf_t));
  if (mmcf == NULL) {
    return NULL;
  }
  mmcf->ctx = ngx_pcalloc(cf->pool, sizeof(ngx_stream_mruby_conf_ctx_t));
  if (mmcf->ctx == NULL) {
    return NULL;
  }

  mmcf->init_code = NGX_CONF_UNSET_PTR;
  mmcf->init_worker_code = NGX_CONF_UNSET_PTR;
  mmcf->exit_worker_code = NGX_CONF_UNSET_PTR;

  mmcf->ctx->mrb = mrb_open();
  if (mmcf->ctx->mrb == NULL) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "%s: mrb_open() failed", MODULE_NAME);
    return NULL;
  }
  /* mruby 4.x returns the state with mrb->exc set, where 3.3 printed the
     exception and returned NULL, when the initialization of the core or of an
     mrbgem raised. What comes after the raise is not initialized, so the state
     is not used. */
  if (mmcf->ctx->mrb->exc != NULL) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "%s: mrb_open() failed: %s raised while initializing mruby", MODULE_NAME,
                       mrb_obj_classname(mmcf->ctx->mrb, mrb_obj_value(mmcf->ctx->mrb->exc)));
    mrb_print_error(mmcf->ctx->mrb);
    mrb_close(mmcf->ctx->mrb);
    mmcf->ctx->mrb = NULL;
    return NULL;
  }
  ngx_mrb_gc_settings(mmcf->ctx->mrb);
  ngx_stream_mrb_class_init(mmcf->ctx->mrb);
  if (ngx_mrb_gc_roots_init(mmcf->ctx->mrb) != NGX_OK || ngx_mrb_match_state_init(mmcf->ctx->mrb) != NGX_OK) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "%s: failed to make the GC root holder of the mrb_state", MODULE_NAME);
    mrb_close(mmcf->ctx->mrb);
    mmcf->ctx->mrb = NULL;
    return NULL;
  }

  cln->handler = ngx_stream_mruby_cleanup;
  cln->data = mmcf;

  ictx = ngx_pcalloc(cf->pool, sizeof(ngx_stream_mruby_internal_ctx_t));
  if (ictx == NULL) {
    return NULL;
  }
  ictx->s = NULL;
  ictx->stream_status = NGX_DECLINED;
  mmcf->ctx->mrb->ud = ictx;

  return mmcf;
}

static char *ngx_stream_mruby_init_main_conf(ngx_conf_t *cf, void *conf)
{
  return NGX_CONF_OK;
}

/* create directive template */

static void ngx_stream_mruby_srv_conf_cleanup(void *data)
{
  ngx_stream_mruby_srv_conf_t *mscf = data;

  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mscf->ctx->mrb, mscf->code);
}

static void *ngx_stream_mruby_create_srv_conf(ngx_conf_t *cf)
{
  ngx_stream_mruby_srv_conf_t *mscf;
  ngx_pool_cleanup_t *cln;

  cln = ngx_pool_cleanup_add(cf->pool, 0);
  if (cln == NULL) {
    return NULL;
  }

  mscf = ngx_pcalloc(cf->pool, sizeof(ngx_stream_mruby_srv_conf_t));
  if (mscf == NULL) {
    return NULL;
  }
  mscf->ctx = ngx_pcalloc(cf->pool, sizeof(ngx_stream_mruby_conf_ctx_t));
  if (mscf->ctx == NULL) {
    return NULL;
  }

  mscf->code = NGX_CONF_UNSET_PTR;

  cln->handler = ngx_stream_mruby_srv_conf_cleanup;
  cln->data = mscf;

  return mscf;
}

/* merge directive configuration */
static char *ngx_stream_mruby_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child)
{
  ngx_stream_mruby_srv_conf_t *prev = parent;
  ngx_stream_mruby_srv_conf_t *conf = child;

  if (conf->code == NGX_CONF_UNSET_PTR) {
    conf->code = prev->code;
  }

  return NGX_CONF_OK;
}

/* The longest text that names the class of an exception in place of its
   inspect. */
#define NGX_STREAM_MRB_LOG_TEXT_MAX 512

/* A call that the logging of an exception makes on an object of the script. */
typedef struct {
  mrb_value obj;
  const char *method; /* the method to call, or NULL for the name of the class of obj */
} ngx_stream_mrb_log_call_t;

static mrb_value ngx_stream_mrb_log_call_body(mrb_state *mrb, void *data)
{
  ngx_stream_mrb_log_call_t *call = data;

  if (call->method == NULL) {
    return mrb_str_new_cstr(mrb, mrb_obj_classname(mrb, call->obj));
  }
  return mrb_funcall(mrb, call->obj, call->method, 0);
}

/* Calls obj.method under mrb_protect_error, as ngx_mrb_log_call in
   ngx_http_mruby_core.c does, which says why. */
static mrb_bool ngx_stream_mrb_log_call(mrb_state *mrb, mrb_value obj, const char *method, mrb_value *result)
{
  struct RObject *exc = mrb->exc;
  ngx_stream_mrb_log_call_t call;
  mrb_bool raised;

  call.obj = obj;
  call.method = method;
  mrb->exc = NULL;
  *result = mrb_protect_error(mrb, ngx_stream_mrb_log_call_body, &call, &raised);
  ngx_mrb_match_state_drop(mrb);
  mrb->exc = exc;
  return !raised;
}

/* The name of the class of obj in *name, or "?" when taking it raised. */
static void ngx_stream_mrb_log_class_name(mrb_state *mrb, mrb_value obj, ngx_str_t *name)
{
  mrb_value s;

  ngx_str_set(name, "?");
  if (ngx_stream_mrb_log_call(mrb, obj, NULL, &s)) {
    name->data = (u_char *)RSTRING_PTR(s);
    name->len = RSTRING_LEN(s);
  }
}

/* The text of exc for its line of error.log, as ngx_mrb_exception_text in
   ngx_http_mruby_core.c makes it. */
static void ngx_stream_mrb_exception_text(mrb_state *mrb, mrb_value exc, u_char *buf, size_t size, ngx_str_t *text)
{
  mrb_value s;
  mrb_bool returned;
  ngx_str_t exc_class, raised_class;

  mrb_gc_protect(mrb, exc);
  returned = ngx_stream_mrb_log_call(mrb, exc, "inspect", &s);
  if (returned && mrb_type(s) == MRB_TT_STRING) {
    text->data = (u_char *)RSTRING_PTR(s);
    text->len = RSTRING_LEN(s);
    return;
  }
  ngx_stream_mrb_log_class_name(mrb, exc, &exc_class);
  if (returned) {
    text->len = ngx_snprintf(buf, size, "#<%V> (inspect did not return a String)", &exc_class) - buf;
  } else {
    ngx_stream_mrb_log_class_name(mrb, s, &raised_class);
    text->len = ngx_snprintf(buf, size, "#<%V> (inspect raised %V)", &exc_class, &raised_class) - buf;
  }
  text->data = buf;
}

/* raise functions */
static void ngx_stream_mruby_raise_conf_error(mrb_state *mrb, mrb_value obj, ngx_conf_t *cf)
{
  u_char buf[NGX_STREAM_MRB_LOG_TEXT_MAX];
  ngx_str_t text;

  ngx_stream_mrb_exception_text(mrb, obj, buf, sizeof(buf), &text);
  ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "mrb_run failed: ngx_mruby stream module configuration failed: error: %*s",
                     text.len, text.data);
}

void ngx_stream_mruby_raise_error(mrb_state *mrb, mrb_value obj, ngx_stream_session_t *s)
{
  u_char buf[NGX_STREAM_MRB_LOG_TEXT_MAX];
  ngx_str_t text;

  ngx_stream_mrb_exception_text(mrb, obj, buf, sizeof(buf), &text);
  ngx_log_error(NGX_LOG_ERR, s->connection->log, 0, "mrb_run failed: return NGX_ABORT to client: error: %*s", text.len,
                text.data);
}

static void ngx_stream_mrb_raise_cycle_error(mrb_state *mrb, mrb_value obj, ngx_cycle_t *cycle)
{
  u_char buf[NGX_STREAM_MRB_LOG_TEXT_MAX];
  ngx_str_t text;

  ngx_stream_mrb_exception_text(mrb, obj, buf, sizeof(buf), &text);
  ngx_log_error(NGX_LOG_ERR, cycle->log, 0, "mrb_run failed. error: %*s", text.len, text.data);
}

static void ngx_stream_mrb_raise_conf_error(mrb_state *mrb, mrb_value obj, ngx_conf_t *cf)
{
  u_char buf[NGX_STREAM_MRB_LOG_TEXT_MAX];
  ngx_str_t text;

  ngx_stream_mrb_exception_text(mrb, obj, buf, sizeof(buf), &text);
  ngx_conf_log_error(NGX_LOG_ERR, cf, 0, "mrb_run failed. error: %*s", text.len, text.data);
}

static ngx_int_t ngx_stream_mruby_init_worker(ngx_cycle_t *cycle)
{
  ngx_stream_mruby_main_conf_t *mmcf = ngx_stream_cycle_get_module_main_conf(cycle, ngx_stream_mruby_module);

  if (mmcf == NULL)
    return NGX_OK;

  ngx_mrb_seed_random(mmcf->ctx->mrb, cycle->log);

  if (mmcf->init_worker_code != NGX_CONF_UNSET_PTR)
    return ngx_stream_mrb_run_cycle(cycle, mmcf->ctx->mrb, mmcf->init_worker_code);

  return NGX_OK;
}

static void ngx_stream_mruby_exit_worker(ngx_cycle_t *cycle)
{
  ngx_stream_mruby_main_conf_t *mmcf = ngx_stream_cycle_get_module_main_conf(cycle, ngx_stream_mruby_module);

  if (mmcf == NULL)
    return;

  if (mmcf->exit_worker_code != NGX_CONF_UNSET_PTR)
    ngx_stream_mrb_run_cycle(cycle, mmcf->ctx->mrb, mmcf->exit_worker_code);
}

/* ngx_mruby stream core functions */
static void ngx_stream_mrb_state_clean(mrb_state *mrb)
{
  mrb->exc = 0;
}

static ngx_mrb_code_t *ngx_stream_mruby_mrb_code_from_file(ngx_pool_t *pool, ngx_str_t *code_file_path)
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

  return code;
}

static ngx_mrb_code_t *ngx_stream_mruby_mrb_code_from_string(ngx_pool_t *pool, ngx_str_t *code_s)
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

  return code;
}

static ngx_int_t ngx_stream_mruby_shared_state_compile(ngx_conf_t *cf, mrb_state *mrb, ngx_mrb_code_t *code)
{
  FILE *mrb_file;
  mrb_value proc;

  if (code->code_type == NGX_MRB_CODE_TYPE_FILE) {
    if ((mrb_file = fopen((char *)code->code.file, "r")) == NULL) {
      return NGX_ERROR;
    }
    NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mrb, code);
    code->ctx = mrbc_context_new(mrb);
    mrbc_filename(mrb, code->ctx, (char *)code->code.file);
    code->ctx->no_exec = TRUE;
    proc = mrb_load_file_cxt(mrb, mrb_file, code->ctx);
    fclose(mrb_file);
  } else {
    NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mrb, code);
    code->ctx = mrbc_context_new(mrb);
    mrbc_filename(mrb, code->ctx, "INLINE CODE");
    code->ctx->no_exec = TRUE;
    proc = mrb_load_string_cxt(mrb, (char *)code->code.string, code->ctx);
  }

  if (!mrb_proc_p(proc)) {
    return NGX_ERROR;
  }

  code->proc = mrb_proc_ptr(proc);

  if (code->code_type == NGX_MRB_CODE_TYPE_FILE) {
    ngx_conf_log_error(NGX_LOG_NOTICE, cf, 0, "%s NOTICE %s:%d: compile info: code->code.file=(%s)", MODULE_NAME,
                       __func__, __LINE__, code->code.file);
  } else {
    ngx_conf_log_error(NGX_LOG_NOTICE, cf, 0,
                       "%s NOTICE %s:%d: compile info: "
                       "code->code.string=(%s)",
                       MODULE_NAME, __func__, __LINE__, code->code.string);
  }

  return NGX_OK;
}

/* The code of the init, init_worker and exit_worker hooks runs outside of any
   session. */
static void ngx_stream_mrb_run_hook(mrb_state *mrb, ngx_mrb_code_t *code)
{
  ngx_stream_mruby_internal_ctx_t *ictx = mrb->ud;
  ngx_stream_session_t *prev_s = NULL;

  if (ictx != NULL) {
    prev_s = ictx->s;
    ictx->s = NULL;
  }
  mrb_toplevel_run(mrb, code->proc);
  ngx_mrb_match_state_drop(mrb);
  if (ictx != NULL) {
    ictx->s = prev_s;
  }
}

static ngx_int_t ngx_stream_mrb_run_cycle(ngx_cycle_t *cycle, mrb_state *mrb, ngx_mrb_code_t *code)
{
  mrb_int ai = mrb_gc_arena_save(mrb);

  ngx_stream_mrb_run_hook(mrb, code);
  if (mrb->exc) {
    ngx_stream_mrb_raise_cycle_error(mrb, mrb_obj_value(mrb->exc), cycle);
    mrb_gc_arena_restore(mrb, ai);
    return NGX_ERROR;
  }

  mrb_gc_arena_restore(mrb, ai);
  return NGX_OK;
}

static ngx_int_t ngx_stream_mrb_run_conf(ngx_conf_t *cf, mrb_state *mrb, ngx_mrb_code_t *code)
{
  mrb_int ai = mrb_gc_arena_save(mrb);

  ngx_stream_mrb_run_hook(mrb, code);
  if (mrb->exc) {
    ngx_stream_mrb_raise_conf_error(mrb, mrb_obj_value(mrb->exc), cf);
    mrb_gc_arena_restore(mrb, ai);
    return NGX_ERROR;
  }

  mrb_gc_arena_restore(mrb, ai);
  return NGX_OK;
}

/* ngx_mruby stream init or exit directive functions */
/* The later directive of a hook or of the server handler replaces the
 * earlier one. The compiler context of the earlier one is malloc'ed by mruby
 * and is lost with the pointer, so free it here; its proc stays with the GC
 * arena like every proc compiled while the configuration is read. */
static void ngx_stream_mruby_replace_code(mrb_state *mrb, ngx_mrb_code_t **slot, ngx_mrb_code_t *code)
{
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mrb, *slot);
  *slot = code;
}

static char *ngx_stream_mruby_init_build_file(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_int_t rc;
  ngx_stream_mruby_main_conf_t *mmcf = conf;
  ngx_str_t *value = cf->args->elts;
  ngx_mrb_code_t *code = ngx_stream_mruby_mrb_code_from_file(cf->pool, &value[1]);

  if (code == NGX_CONF_UNSET_PTR)
    return NGX_CONF_ERROR;

  rc = ngx_stream_mruby_shared_state_compile(cf, mmcf->ctx->mrb, code);
  ngx_stream_mruby_replace_code(mmcf->ctx->mrb, &mmcf->init_code, code);

  if (rc != NGX_OK) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "mrb_string(%s) load failed", value[1].data);
    return NGX_CONF_ERROR;
  }

  return NGX_CONF_OK;
}

static char *ngx_stream_mruby_init_build_code(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_int_t rc;
  ngx_stream_mruby_main_conf_t *mmcf = conf;
  ngx_str_t *value = cf->args->elts;
  ngx_mrb_code_t *code = ngx_stream_mruby_mrb_code_from_string(cf->pool, &value[1]);

  if (code == NGX_CONF_UNSET_PTR)
    return NGX_CONF_ERROR;

  rc = ngx_stream_mruby_shared_state_compile(cf, mmcf->ctx->mrb, code);
  ngx_stream_mruby_replace_code(mmcf->ctx->mrb, &mmcf->init_code, code);

  if (rc != NGX_OK) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "mrb_string(%s) load failed", value[1].data);
    return NGX_CONF_ERROR;
  }

  return NGX_CONF_OK;
}

static char *ngx_stream_mruby_init_worker_build_file(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_int_t rc;
  ngx_stream_mruby_main_conf_t *mmcf = conf;
  ngx_str_t *value = cf->args->elts;
  ngx_mrb_code_t *code = ngx_stream_mruby_mrb_code_from_file(cf->pool, &value[1]);

  if (code == NGX_CONF_UNSET_PTR)
    return NGX_CONF_ERROR;

  rc = ngx_stream_mruby_shared_state_compile(cf, mmcf->ctx->mrb, code);
  ngx_stream_mruby_replace_code(mmcf->ctx->mrb, &mmcf->init_worker_code, code);

  if (rc != NGX_OK) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "mrb_string(%s) load failed", value[1].data);
    return NGX_CONF_ERROR;
  }

  return NGX_CONF_OK;
}

static char *ngx_stream_mruby_init_worker_build_code(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_int_t rc;
  ngx_stream_mruby_main_conf_t *mmcf = conf;
  ngx_str_t *value = cf->args->elts;
  ngx_mrb_code_t *code = ngx_stream_mruby_mrb_code_from_string(cf->pool, &value[1]);

  if (code == NGX_CONF_UNSET_PTR)
    return NGX_CONF_ERROR;

  rc = ngx_stream_mruby_shared_state_compile(cf, mmcf->ctx->mrb, code);
  ngx_stream_mruby_replace_code(mmcf->ctx->mrb, &mmcf->init_worker_code, code);

  if (rc != NGX_OK) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "mrb_string(%s) load failed", value[1].data);
    return NGX_CONF_ERROR;
  }

  return NGX_CONF_OK;
}

static char *ngx_stream_mruby_exit_worker_build_file(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_int_t rc;
  ngx_stream_mruby_main_conf_t *mmcf = conf;
  ngx_str_t *value = cf->args->elts;
  ngx_mrb_code_t *code = ngx_stream_mruby_mrb_code_from_file(cf->pool, &value[1]);

  if (code == NGX_CONF_UNSET_PTR)
    return NGX_CONF_ERROR;

  rc = ngx_stream_mruby_shared_state_compile(cf, mmcf->ctx->mrb, code);
  ngx_stream_mruby_replace_code(mmcf->ctx->mrb, &mmcf->exit_worker_code, code);

  if (rc != NGX_OK) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "mrb_string(%s) load failed", value[1].data);
    return NGX_CONF_ERROR;
  }

  return NGX_CONF_OK;
}

static char *ngx_stream_mruby_exit_worker_build_code(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_int_t rc;
  ngx_stream_mruby_main_conf_t *mmcf = conf;
  ngx_str_t *value = cf->args->elts;
  ngx_mrb_code_t *code = ngx_stream_mruby_mrb_code_from_string(cf->pool, &value[1]);

  if (code == NGX_CONF_UNSET_PTR)
    return NGX_CONF_ERROR;

  rc = ngx_stream_mruby_shared_state_compile(cf, mmcf->ctx->mrb, code);
  ngx_stream_mruby_replace_code(mmcf->ctx->mrb, &mmcf->exit_worker_code, code);

  if (rc != NGX_OK) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "mrb_string(%s) load failed", value[1].data);
    return NGX_CONF_ERROR;
  }

  return NGX_CONF_OK;
}

/* set directive values from file*/
static char *ngx_stream_mruby_build_file(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  mrb_state *mrb = ngx_stream_mrb_state_conf(cf);
  ngx_stream_mruby_srv_conf_t *mscf = conf;
  ngx_str_t *value;
  ngx_mrb_code_t *code;
  ngx_int_t rc;

  mscf->ctx->mrb = mrb;

  value = cf->args->elts;
  code = ngx_stream_mruby_mrb_code_from_file(cf->pool, &value[1]);

  if (code == NGX_CONF_UNSET_PTR) {
    return NGX_CONF_ERROR;
  }

  rc = ngx_stream_mruby_shared_state_compile(cf, mrb, code);

  ngx_stream_mruby_replace_code(mrb, &mscf->code, code);

  if (rc != NGX_OK) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "mrb_string(%s) load failed", value[1].data);
    return NGX_CONF_ERROR;
  }

  return NGX_CONF_OK;
}

static char *ngx_stream_mruby_server_context_code(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  mrb_state *mrb = ngx_stream_mrb_state_conf(cf);
  ngx_stream_mruby_srv_conf_t *mscf = conf;
  ngx_str_t *value;
  ngx_mrb_code_t *code;
  ngx_int_t rc;
  mrb_int ai;
  ngx_stream_mruby_internal_ctx_t *ictx = mrb->ud;

  mscf->ctx->cf = cf;
  mscf->ctx->cscf = ngx_stream_conf_get_module_srv_conf(cf, ngx_stream_core_module);

  value = cf->args->elts;
  code = ngx_stream_mruby_mrb_code_from_string(cf->pool, &value[1]);

  if (code == NGX_CONF_UNSET_PTR) {
    return NGX_CONF_ERROR;
  }

  rc = ngx_stream_mruby_shared_state_compile(cf, mrb, code);
  NGX_MRUBY_CODE_MRBC_CONTEXT_FREE(mrb, code);

  if (rc != NGX_OK) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "mrb_string(%s) load failed", value[1].data);
    return NGX_CONF_ERROR;
  }

  ai = mrb_gc_arena_save(mrb);

  /*
   * mrb->ud stays the module's context (ngx_stream_mruby_create_main_conf),
   * which every other method reads, and points Nginx::Stream.add_listener
   * at this server configuration only while the code runs. cf is the parser
   * state of this directive, so it is cleared when the code returns.
   */
  ictx->server_context_conf = mscf;
  mrb_toplevel_run(mrb, code->proc);
  ngx_mrb_match_state_drop(mrb);
  ictx->server_context_conf = NULL;
  mscf->ctx->cf = NULL;
  mscf->ctx->cscf = NULL;

  if (mrb->exc) {
    ngx_stream_mruby_raise_conf_error(mrb, mrb_obj_value(mrb->exc), cf);
    ngx_stream_mrb_state_clean(mrb);
    mrb_gc_arena_restore(mrb, ai);
    return NGX_CONF_ERROR;
  }

  ngx_stream_mrb_state_clean(mrb);
  mrb_gc_arena_restore(mrb, ai);

  return NGX_CONF_OK;
}

/* set directive values from inline code*/
static char *ngx_stream_mruby_build_code(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  mrb_state *mrb = ngx_stream_mrb_state_conf(cf);
  ngx_stream_mruby_srv_conf_t *mscf = conf;
  ngx_str_t *value;
  ngx_mrb_code_t *code;
  ngx_int_t rc;

  mscf->ctx->mrb = mrb;

  value = cf->args->elts;
  code = ngx_stream_mruby_mrb_code_from_string(cf->pool, &value[1]);

  if (code == NGX_CONF_UNSET_PTR) {
    return NGX_CONF_ERROR;
  }

  rc = ngx_stream_mruby_shared_state_compile(cf, mrb, code);

  ngx_stream_mruby_replace_code(mrb, &mscf->code, code);

  if (rc != NGX_OK) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "mrb_string(%s) load failed", value[1].data);
    return NGX_CONF_ERROR;
  }

  return NGX_CONF_OK;
}

static ngx_int_t ngx_stream_mruby_handler(ngx_stream_session_t *s)
{
  ngx_stream_mruby_srv_conf_t *mscf;
  ngx_stream_mruby_ctx_t *ctx;
  mrb_state *mrb;
  mrb_int ai;
  ngx_stream_mruby_internal_ctx_t *ictx;
  ngx_stream_session_t *prev_s;

  mscf = ngx_stream_get_module_srv_conf(s, ngx_stream_mruby_module);
  if (mscf->code == NGX_CONF_UNSET_PTR) {
    return NGX_DECLINED;
  }

  if (s->connection->type == SOCK_DGRAM) {
    ctx = ngx_stream_get_module_ctx(s, ngx_stream_mruby_module);
    if (ctx != NULL && ctx->sleep.timer_set) {
      // A later datagram belongs to the waiting session. Leave its timer
      // and fiber in place; only the timer resumes the code. A shutdown
      // timeout ends the session through the normal phase checker.
      return s->connection->close ? NGX_STREAM_OK : NGX_DONE;
    }
  }

  mrb = ngx_stream_mrb_state(s);
  ai = mrb_gc_arena_save(mrb);
  ictx = mrb->ud;

  /*
   * Session-scoped Ruby methods find their session through ictx->s. Set it
   * only while the code runs and restore the previous value afterwards, so
   * that it never points to a finished session.
   */
  prev_s = ictx->s;
  ictx->s = s;
  ictx->stream_status = NGX_DECLINED;

  mrb_value *mrb_result = (mrb_value *)ngx_palloc(s->connection->pool, sizeof(mrb_value));
  *mrb_result = mrb_nil_value();

  if (mrb_test(ngx_stream_mrb_start_fiber(s, mrb, mscf->code->proc, mrb_result))) {
    ngx_log_error(NGX_LOG_INFO, s->connection->log, 0, "%s INFO %s:%d: already can resume this fiber", MODULE_NAME,
                  __func__, __LINE__);

    mrb_gc_arena_restore(mrb, ai);
    ictx->s = prev_s;
    return NGX_DONE;
  } else {
    ngx_log_error(NGX_LOG_INFO, s->connection->log, 0, "%s INFO %s:%d: already finish this fiber, can not resume",
                  MODULE_NAME, __func__, __LINE__);
  }

  if (mrb->exc) {
    ngx_stream_mruby_raise_error(mrb, mrb_obj_value(mrb->exc), s);
    ngx_stream_mrb_state_clean(mrb);
    mrb_gc_arena_restore(mrb, ai);
    ictx->s = prev_s;
    return NGX_ABORT;
  }

  ngx_stream_mrb_state_clean(mrb);
  mrb_gc_arena_restore(mrb, ai);
  ictx->s = prev_s;

  /* default NGX_DECLINED */
  return ictx->stream_status;
}

/* set mruby_handler to access phase and run the code of mruby_stream_init */
static ngx_int_t ngx_stream_mruby_init(ngx_conf_t *cf)
{
  ngx_stream_core_main_conf_t *cmcf = ngx_stream_conf_get_module_main_conf(cf, ngx_stream_core_module);
  ngx_stream_mruby_main_conf_t *mmcf = ngx_stream_conf_get_module_main_conf(cf, ngx_stream_mruby_module);

#if (nginx_version >= 1011005)
  ngx_stream_handler_pt *h;

  h = ngx_array_push(&cmcf->phases[NGX_STREAM_ACCESS_PHASE].handlers);
  if (h == NULL) {
    return NGX_ERROR;
  }

  *h = ngx_stream_mruby_handler;
#else
  cmcf->access_handler = ngx_stream_mruby_handler;
#endif

  /* The code runs while nginx reads the configuration, as that of mruby_init
     does, so that an exception refuses the configuration: nginx does not start
     with it, or, in a reload, goes on with the one that it has. After the
     init_module handlers begin, nginx can only exit. The process of "nginx -s"
     reads the configuration to find the pid file and does not run the code. */
  if (mmcf->init_code != NGX_CONF_UNSET_PTR && ngx_process != NGX_PROCESS_SIGNALLER) {
    return ngx_stream_mrb_run_conf(cf, mmcf->ctx->mrb, mmcf->init_code);
  }

  return NGX_OK;
}
