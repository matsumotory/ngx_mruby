/*
// ngx_http_mruby_var.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_var.c
*/

#include "ngx_http_mruby_var.h"

#include "ngx_http_mruby_core.h"
#include "ngx_http_mruby_module.h"
#include "ngx_http_mruby_match_state.h"
#include "ngx_http_mruby_request.h"

#include <ngx_log.h>
#include <mruby/array.h>
#include <mruby/error.h>
#include <mruby/presym.h>
#include <mruby/string.h>

/**
 * See the following page about nginx variables.
 * http://nginx.org/en/docs/varindex.html
 */

// c_name is the name in lowercase, and key its hash (ngx_hash_strlow)
static mrb_value ngx_mrb_var_get(mrb_state *mrb, mrb_value self, const char *c_name, size_t c_len, ngx_uint_t key,
                                 ngx_http_request_t *r)
{
  ngx_http_variable_value_t *var;
  ngx_str_t ngx_name;
  mrb_value value;

  ngx_name.len = c_len;
  ngx_name.data = (u_char *)c_name;

  var = ngx_http_get_variable(r, &ngx_name, key);
  if (var == NULL) {
    // c_name has no NUL byte at its end: log c_len bytes of it
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: %*s is NULL", MODULE_NAME, __func__, __LINE__,
                  c_len, c_name);
    return mrb_nil_value();
  }

  // return variable value wraped with mruby string
  value = var->not_found ? mrb_nil_value() : mrb_str_new(mrb, (char *)var->data, var->len);
  ngx_mrb_script_read(r, ngx_name.data, ngx_name.len);
  return value;
}

static mrb_value ngx_mrb_var_to_s(mrb_state *mrb, void *userdata)
{
  mrb_value v = mrb_funcall_id(mrb, *(mrb_value *)userdata, MRB_SYM(to_s), 0);

  return mrb_ensure_string_type(mrb, v);
}

mrb_bool ngx_mrb_var_to_string(mrb_state *mrb, mrb_value o, mrb_value *out)
{
  mrb_bool failed;

  if (mrb_string_p(o)) {
    *out = o;
    return TRUE;
  }
  *out = mrb_protect_error(mrb, ngx_mrb_var_to_s, &o, &failed);
  // the to_s of the value of mruby_set runs after the handler; in Ruby code,
  // this leaves the match to the handler
  ngx_mrb_match_state_drop(mrb);
  return !failed;
}

mrb_value ngx_mrb_var_set(mrb_state *mrb, mrb_value self, char *k, mrb_value o, ngx_http_request_t *r)
{
  // Nginx::Var#<name>= runs in Ruby code: a value that cannot be converted
  // raises the exception of the conversion in the script
  if (!ngx_mrb_var_to_string(mrb, o, &o)) {
    mrb_exc_raise(mrb, o);
  }
  // The set_handler of $args writes r->args, which nginx sends on the request
  // line to an upstream, as Nginx::Request#args= does, so a CR, an LF or a NUL
  // in a value for $args is rejected the same way. This runs in Ruby, so it
  // may raise. Other variables may hold such a byte: nginx's own set directive
  // stores it, and where the value then goes is the configuration's choice.
  if (ngx_strlen(k) == sizeof("args") - 1 && ngx_strncasecmp((u_char *)k, (u_char *)"args", sizeof("args") - 1) == 0) {
    ngx_mrb_reject_control_chars(mrb, (const u_char *)RSTRING_PTR(o), (size_t)RSTRING_LEN(o),
                                 "the request arguments must not contain CR, LF or NUL");
  }
  return ngx_mrb_var_set_vector(mrb, self, k, strlen(k), o, r);
}

mrb_value ngx_mrb_var_set_vector(mrb_state *mrb, mrb_value self, char *k, int len, mrb_value o, ngx_http_request_t *r)
{
  ngx_http_variable_t *v;
  ngx_http_variable_value_t *vv;
  ngx_http_core_main_conf_t *cmcf;
  ngx_str_t key;
  ngx_uint_t hash;
  ngx_str_t val;
  u_char *valp;

  // the callers convert the value with ngx_mrb_var_to_string()
  if (!mrb_string_p(o)) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: the value of %*s is not a String", MODULE_NAME,
                  __func__, __LINE__, (size_t)len, k);
    return mrb_nil_value();
  }

  val.data = (u_char *)RSTRING_PTR(o);
  val.len = RSTRING_LEN(o);
  key.len = len;
  key.data = (u_char *)k;

  /* RSTRING_PTR(o) is not always null-terminated */
  valp = ngx_palloc(r->pool, val.len + 1);
  if (valp == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: memory allocate failed", MODULE_NAME, __func__,
                  __LINE__);
    goto ARENA_RESTOR_AND_ERROR;
  }
  /* copy the whole value; ngx_cpystrn stops at an embedded NUL and would leave
   * the rest of valp uninitialised while vv->len keeps the full length */
  ngx_memcpy(valp, val.data, val.len);
  valp[val.len] = '\0';

  hash = ngx_hash_strlow(key.data, key.data, key.len);
  cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
  v = ngx_hash_find(&cmcf->variables_hash, hash, key.data, key.len);

  /*
   * This runs from Ruby (Nginx::Var#<name>=) and, after a wait, from an nginx
   * timer (ngx_mrb_post_fiber). A CR, an LF or a NUL in a value for $args is
   * rejected by the callers, which know whether they may raise: raising here
   * would abort the worker when mrb->jmp is NULL (the timer).
   */

  if (v) {
    if (!(v->flags & NGX_HTTP_VAR_CHANGEABLE)) {
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: %s not changeable", MODULE_NAME, __func__,
                    __LINE__, k);
      goto ARENA_RESTOR_AND_ERROR;
    } else if (v->set_handler) {
      vv = ngx_palloc(r->pool, sizeof(ngx_http_variable_value_t));
      if (vv == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: memory allocate failed", MODULE_NAME,
                      __func__, __LINE__);
        goto ARENA_RESTOR_AND_ERROR;
      }
    } else if (v->flags & NGX_HTTP_VAR_INDEXED) {
      vv = &r->variables[v->index];
    } else {
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: %s is not assinged", MODULE_NAME, __func__,
                    __LINE__, k);
      goto ARENA_RESTOR_AND_ERROR;
    }
    vv->valid = 1;
    vv->not_found = 0;
    vv->no_cacheable = 0;
    vv->escape = 0;
    vv->data = valp;
    vv->len = val.len;
    /* nginx fills the value struct before it calls a variable's set_handler;
     * do the same so a set_handler such as $limit_rate or $args reads an
     * initialised vv->len and vv->data, not the uninitialised palloc. */
    if (v->set_handler) {
      v->set_handler(r, vv, v->data);
    } else {
      ngx_mrb_script_assigned(r, v->index);
    }
    // the value can be a credential for an upstream or a value of the client:
    // only the level debug has it, as for the set directive of nginx
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "%s INFO %s:%d: set variable key:%s len:%uz", MODULE_NAME,
                  __func__, __LINE__, k, val.len);
    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "mruby set $%s: \"%*s\"", k, val.len, valp);
    return mrb_str_new(mrb, (char *)vv->data, vv->len);
  }

  ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: %s is not found", MODULE_NAME, __func__, __LINE__,
                k);

ARENA_RESTOR_AND_ERROR:
  return mrb_nil_value();
}

/*
 * A method name that names no variable gets the NoMethodError that Ruby
 * raises for a method that the receiver does not have.
 */
static mrb_noreturn void ngx_mrb_var_no_variable_error(mrb_state *mrb, mrb_sym name, const mrb_value *a, mrb_int alen)
{
  mrb_no_method_error(mrb, name, mrb_ary_new_from_values(mrb, alen, a), "undefined method '%n' for Nginx::Var", name);
}

static mrb_value ngx_mrb_var_method_missing(mrb_state *mrb, mrb_value self)
{
  mrb_sym name;
  mrb_int alen, len, start, end;
  const mrb_value *a;
  const char *p;
  char *c_name;
  ngx_uint_t key;
  ngx_http_request_t *r;

  r = ngx_mrb_get_request_or_raise(mrb);

  // get var symble from method_missing(sym, *args). The VM passes the name as
  // a Symbol, and then the arguments are read where they are: the parser of
  // mrb_get_args() would cost as much as the rest of this function. Anything
  // else, such as keywords, goes through mrb_get_args().
  alen = mrb_get_argc(mrb);
  a = mrb_get_argv(mrb);
  if (alen > 0 && !mrb->c->ci->kw && mrb_symbol_p(a[0])) {
    name = mrb_symbol(a[0]);
    a++;
    alen--;
  } else {
    mrb_get_args(mrb, "n*!", &name, &a, &alen);
  }

  // p is the name that the mrb_state keeps for the symbol, or a buffer of the
  // mrb_state for a short name, which the next call of mrb_sym_name_len()
  // overwrites: it is copied before any other call of mruby
  p = mrb_sym_name_len(mrb, name, &len);

  if (p == NULL || len == 0) {
    ngx_mrb_var_no_variable_error(mrb, name, a, alen);
  }

  if (p[len - 1] != '=') {
    // Nginx::Var#<name>: the variable is the whole name
    c_name = ngx_pnalloc(r->pool, len);
    if (c_name == NULL) {
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: memory allocate failed", MODULE_NAME, __func__,
                    __LINE__);
      return mrb_nil_value();
    }
    key = ngx_hash_strlow((u_char *)c_name, (u_char *)p, len);
    return ngx_mrb_var_get(mrb, self, c_name, len, key, r);
  }

  /*
   * Nginx::Var#<name>=: the variable is the first run of characters other
   * than '=' and NUL in the name, the token that strtok(name, "=") returned
   * here before. A name made only of '=' has none.
   */
  for (start = 0; start < len && p[start] == '='; start++) {
    /* void */
  }
  if (start == len || p[start] == '\0') {
    ngx_mrb_var_no_variable_error(mrb, name, a, alen);
  }
  if (alen == 0) {
    mrb_raisef(mrb, E_ARGUMENT_ERROR, "wrong number of arguments (given %i, expected 1) for Nginx::Var#%n", alen, name);
  }
  // the name ends with '=', so this stops inside the name
  for (end = start; p[end] != '=' && p[end] != '\0'; end++) {
    /* void */
  }

  // ngx_mrb_var_set takes a name that ends with a NUL byte
  c_name = ngx_pnalloc(r->pool, end - start + 1);
  if (c_name == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: memory allocate failed", MODULE_NAME, __func__,
                  __LINE__);
    return mrb_nil_value();
  }
  ngx_memcpy(c_name, p + start, end - start);
  c_name[end - start] = '\0';

  return ngx_mrb_var_set(mrb, self, c_name, a[0], r);
}

static mrb_value ngx_mrb_var_exist(mrb_state *mrb, mrb_value self)
{
  mrb_int m_len;
  char *c_name;

  ngx_http_request_t *r;
  ngx_http_variable_value_t *var;
  ngx_str_t ngx_name;
  ngx_uint_t key;
  mrb_bool exists;

  r = ngx_mrb_get_request_or_raise(mrb);

  mrb_get_args(mrb, "s", &c_name, &m_len);

  ngx_name.len = (size_t)m_len;
  ngx_name.data = ngx_palloc(r->pool, ngx_name.len);
  ngx_memcpy(ngx_name.data, (u_char *)c_name, ngx_name.len);

  key = ngx_hash_strlow(ngx_name.data, ngx_name.data, ngx_name.len);
  var = ngx_http_get_variable(r, &ngx_name, key);
  exists = var != NULL && !var->not_found;
  ngx_mrb_script_read(r, ngx_name.data, ngx_name.len);

  return mrb_bool_value(exists);
}

static mrb_value ngx_mrb_var_set_func(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r;
  ngx_http_variable_t *v;
  ngx_http_variable_value_t *vv;
  ngx_http_core_main_conf_t *cmcf;
  ngx_str_t key, val;
  ngx_uint_t hash;
  mrb_value k;
  mrb_value o;
  u_char *lowkey, *valp;

  mrb_get_args(mrb, "oo", &k, &o);
  // a name or a value that cannot be converted to a String raises the
  // exception of the conversion
  if (!ngx_mrb_var_to_string(mrb, k, &k)) {
    mrb_exc_raise(mrb, k);
  }
  if (!ngx_mrb_var_to_string(mrb, o, &o)) {
    mrb_exc_raise(mrb, o);
  }

  r = ngx_mrb_get_request_or_raise(mrb);

  key.data = (u_char *)RSTRING_PTR(k);
  key.len = RSTRING_LEN(k);
  val.data = (u_char *)RSTRING_PTR(o);
  val.len = RSTRING_LEN(o);

  /* RSTRING_PTR(o) is not always null-terminated */
  valp = ngx_palloc(r->pool, val.len + 1);
  if (valp == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: memory allocate failed", MODULE_NAME, __func__,
                  __LINE__);
    goto ARENA_RESTOR_AND_ERROR;
  }

  /*
   * The lookup takes the lowercased name. Lowercase a copy: k is the
   * caller's String, which can be frozen or share its bytes with other
   * Strings, or the String of a Symbol, which can share the bytes of the
   * name that the mrb_state keeps for the Symbol.
   */
  lowkey = ngx_pnalloc(r->pool, key.len);
  if (lowkey == NULL) {
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: memory allocate failed", MODULE_NAME, __func__,
                  __LINE__);
    goto ARENA_RESTOR_AND_ERROR;
  }

  /* copy the whole value; ngx_cpystrn stops at an embedded NUL and would leave
   * the rest of valp uninitialised while vv->len keeps the full length */
  ngx_memcpy(valp, val.data, val.len);
  valp[val.len] = '\0';

  /* the log lines below end the name at a NUL byte, as "%s" does */
  hash = ngx_hash_strlow(lowkey, key.data, key.len);
  cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
  v = ngx_hash_find(&cmcf->variables_hash, hash, lowkey, key.len);

  /*
   * The set_handler of $args writes r->args, which nginx sends on the request
   * line to an upstream, as Nginx::Request#args= does, so a CR, an LF or a NUL
   * in a value assigned to $args is rejected the same way. Other variables may
   * hold such a byte: nginx's own set directive stores it, and where the value
   * then goes is the configuration's choice.
   */
  if (key.len == sizeof("args") - 1 && ngx_strncmp(lowkey, (u_char *)"args", key.len) == 0) {
    ngx_mrb_reject_control_chars(mrb, val.data, val.len, "the request arguments must not contain CR, LF or NUL");
  }

  if (v) {
    if (!(v->flags & NGX_HTTP_VAR_CHANGEABLE)) {
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: %*s not changeable", MODULE_NAME, __func__,
                    __LINE__, ngx_strnlen(key.data, key.len), key.data);
      goto ARENA_RESTOR_AND_ERROR;
    } else if (v->set_handler) {
      vv = ngx_palloc(r->pool, sizeof(ngx_http_variable_value_t));
      if (vv == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: memory allocate failed", MODULE_NAME,
                      __func__, __LINE__);
        goto ARENA_RESTOR_AND_ERROR;
      }
    } else if (v->flags & NGX_HTTP_VAR_INDEXED) {
      vv = &r->variables[v->index];
    } else {
      ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: %*s is not assinged", MODULE_NAME, __func__,
                    __LINE__, ngx_strnlen(key.data, key.len), key.data);
      goto ARENA_RESTOR_AND_ERROR;
    }
    vv->valid = 1;
    vv->not_found = 0;
    vv->no_cacheable = 0;
    vv->escape = 0;
    vv->data = valp;
    vv->len = val.len;
    /* nginx fills the value struct before it calls a variable's set_handler;
     * do the same so a set_handler such as $limit_rate or $args reads an
     * initialised vv->len and vv->data, not the uninitialised palloc. */
    if (v->set_handler) {
      v->set_handler(r, vv, v->data);
    } else {
      ngx_mrb_script_assigned(r, v->index);
    }
    // see ngx_mrb_var_set_vector for why the value is not in the line
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "%s INFO %s:%d: set variable key:%*s len:%uz", MODULE_NAME,
                  __func__, __LINE__, ngx_strnlen(key.data, key.len), key.data, val.len);
    ngx_log_debug4(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "mruby set $%*s: \"%*s\"", ngx_strnlen(key.data, key.len),
                   key.data, val.len, valp);
    return mrb_str_new(mrb, (char *)vv->data, vv->len);
  }

  ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "%s ERROR %s:%d: %*s is not found", MODULE_NAME, __func__, __LINE__,
                ngx_strnlen(key.data, key.len), key.data);

ARENA_RESTOR_AND_ERROR:
  return mrb_nil_value();
}

void ngx_mrb_var_class_init(mrb_state *mrb, struct RClass *class)
{
  struct RClass *class_var;

  class_var = mrb_define_class_under(mrb, class, "Var", mrb->object_class);
  mrb_define_method(mrb, class_var, "method_missing", ngx_mrb_var_method_missing, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_var, "exist?", ngx_mrb_var_exist, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, class_var, "set", ngx_mrb_var_set_func, MRB_ARGS_REQ(2));
}
