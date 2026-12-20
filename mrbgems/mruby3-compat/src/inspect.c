/*
** inspect.c - the strings that inspect and to_s return, as in mruby 3.3
**
** Exception#inspect is also what ngx_mruby writes to error.log.
*/

#include "compat.h"
#include <mruby/array.h>
#include <mruby/error.h>
#include <mruby/hash.h>
#include <mruby/internal.h>
#include <mruby/numeric.h>
#include <mruby/string.h>

static mrb_func_t core_sym_inspect;

/* "message (Class)", and the name of the class alone without a message */
static mrb_value compat_exc_inspect(mrb_state *mrb, mrb_value self)
{
  return mrb_exc_get_output(mrb, mrb_obj_ptr(self));
}

static int hash_collect(mrb_state *mrb, mrb_value key, mrb_value val, void *data)
{
  mrb_value pairs = *(mrb_value *)data;

  mrb_ary_push(mrb, pairs, key);
  mrb_ary_push(mrb, pairs, val);
  return 0;
}

/* {:a=>1, "b"=>2}. The pairs are copied first: the inspect of a key or a value
   is Ruby code, and it may change the Hash. */
static mrb_value compat_hash_inspect(mrb_state *mrb, mrb_value self)
{
  mrb_value str, pairs;
  int ai;

  mrb->c->ci->mid = MRB_SYM(inspect);
  if (MRB_RECURSIVE_UNARY_P(mrb, MRB_SYM(inspect), self)) {
    return mrb_str_new_lit(mrb, "{...}");
  }
  str = mrb_str_new_lit(mrb, "{");
  pairs = mrb_ary_new_capa(mrb, mrb_hash_size(mrb, self) * 2);
  mrb_hash_foreach(mrb, mrb_hash_ptr(self), hash_collect, &pairs);
  ai = mrb_gc_arena_save(mrb);
  for (mrb_int i = 0; i + 1 < RARRAY_LEN(pairs); i += 2) {
    if (i > 0) {
      mrb_str_cat_lit(mrb, str, ", ");
    }
    mrb_str_cat_str(mrb, str, mrb_inspect(mrb, RARRAY_PTR(pairs)[i]));
    mrb_str_cat_lit(mrb, str, "=>");
    mrb_str_cat_str(mrb, str, mrb_inspect(mrb, RARRAY_PTR(pairs)[i + 1]));
    mrb_gc_arena_restore(mrb, ai);
  }
  mrb_str_cat_lit(mrb, str, "}");
  return str;
}

/* #<Set: {1, 2}> */
static mrb_value compat_set_inspect(mrb_state *mrb, mrb_value self)
{
  mrb_value str, elems;
  int ai;

  mrb->c->ci->mid = MRB_SYM(inspect);
  str = mrb_format(mrb, "#<%C: {", mrb_obj_class(mrb, self));
  if (MRB_RECURSIVE_UNARY_P(mrb, MRB_SYM(inspect), self)) {
    mrb_str_cat_lit(mrb, str, "...}>");
    return str;
  }
  elems = mrb_ensure_array_type(mrb, mrb_funcall_argv(mrb, self, MRB_SYM(to_a), 0, NULL));
  ai = mrb_gc_arena_save(mrb);
  for (mrb_int i = 0; i < RARRAY_LEN(elems); i++) {
    if (i > 0) {
      mrb_str_cat_lit(mrb, str, ", ");
    }
    mrb_str_cat_str(mrb, str, mrb_inspect(mrb, RARRAY_PTR(elems)[i]));
    mrb_gc_arena_restore(mrb, ai);
  }
  mrb_str_cat_lit(mrb, str, "}>");
  return str;
}

/* mruby 4.1 writes the hexadecimal digits of "\xe3" in upper case. `str` is a
   new String that mruby made; a backslash in it always begins an escape. */
static mrb_value downcase_hex(mrb_value str)
{
  char *p = RSTRING_PTR(str), *end = p + RSTRING_LEN(str);

  while (p + 1 < end) {
    if (*p != '\\') {
      p++;
      continue;
    }
    if (p[1] == 'x') {
      for (char *q = p + 2; q < end && q < p + 4; q++) {
        if (*q >= 'A' && *q <= 'F')
          *q += 'a' - 'A';
      }
    }
    p += 2;
  }
  return str;
}

static mrb_value compat_str_inspect(mrb_state *mrb, mrb_value self)
{
  return downcase_hex(mrb_str_inspect(mrb, self));
}

static mrb_value compat_str_dump(mrb_state *mrb, mrb_value self)
{
  return downcase_hex(mrb_str_dump(mrb, self));
}

static mrb_value compat_sym_inspect(mrb_state *mrb, mrb_value self)
{
  return downcase_hex(core_sym_inspect(mrb, self));
}

#ifndef MRB_NO_FLOAT
/* 15 significant digits (7 for a float of 32 bits): 0.1 + 0.2 is 0.3 and not
   0.30000000000000004 */
static mrb_value compat_flo_to_s(mrb_state *mrb, mrb_value self)
{
  mrb_float f = mrb_float(self);
  char buf[40];
  char *p;

  if (isinf(f)) {
    return f < 0 ? mrb_str_new_lit(mrb, "-Infinity") : mrb_str_new_lit(mrb, "Infinity");
  }
  if (isnan(f)) {
    return mrb_str_new_lit(mrb, "NaN");
  }
#ifdef MRB_USE_FLOAT32
  mrb_format_float(f, buf, sizeof(buf) - 3, 'g', 7, '\0');
#else
  mrb_format_float(f, buf, sizeof(buf) - 3, 'g', 15, '\0');
#endif
  for (p = buf; *p; p++) {
    if (*p == '.') {
      return mrb_str_new_cstr(mrb, buf);
    }
    if (*p == 'e') {
      /* "1e+20" is "1.0e+20". The string is built from the two parts, not by
         moving the exponent in buf: valgrind takes the memmove of a build
         with _FORTIFY_SOURCE for a memcpy, and reports the overlap. */
      mrb_value str = mrb_str_new(mrb, buf, p - buf);
      mrb_str_cat_lit(mrb, str, ".0");
      mrb_str_cat_cstr(mrb, str, p);
      return str;
    }
  }
  memcpy(p, ".0", sizeof(".0"));
  return mrb_str_new_cstr(mrb, buf);
}
#endif

void ngx_mruby_compat_init_inspect(mrb_state *mrb)
{
  mrb_define_method_id(mrb, mrb->eException_class, MRB_SYM(inspect), compat_exc_inspect, MRB_ARGS_NONE());
  mrb_define_method_id(mrb, mrb->hash_class, MRB_SYM(inspect), compat_hash_inspect, MRB_ARGS_NONE());
  mrb_define_method_id(mrb, mrb->hash_class, MRB_SYM(to_s), compat_hash_inspect, MRB_ARGS_NONE());
  mrb_define_method_id(mrb, mrb->string_class, MRB_SYM(inspect), compat_str_inspect, MRB_ARGS_NONE());
  if (ngx_mruby_compat_func(mrb, mrb->string_class, MRB_SYM(dump))) {
    mrb_define_method_id(mrb, mrb->string_class, MRB_SYM(dump), compat_str_dump, MRB_ARGS_NONE());
  }
  core_sym_inspect = ngx_mruby_compat_func(mrb, mrb->symbol_class, MRB_SYM(inspect));
  if (core_sym_inspect) {
    mrb_define_method_id(mrb, mrb->symbol_class, MRB_SYM(inspect), compat_sym_inspect, MRB_ARGS_NONE());
  }
#ifndef MRB_NO_FLOAT
  mrb_define_method_id(mrb, mrb->float_class, MRB_SYM(inspect), compat_flo_to_s, MRB_ARGS_NONE());
  mrb_define_method_id(mrb, mrb->float_class, MRB_SYM(to_s), compat_flo_to_s, MRB_ARGS_NONE());
#endif
  if (mrb_class_defined_id(mrb, MRB_SYM(Set))) {
    struct RClass *set = mrb_class_get_id(mrb, MRB_SYM(Set));
    mrb_define_method_id(mrb, set, MRB_SYM(inspect), compat_set_inspect, MRB_ARGS_NONE());
    mrb_define_method_id(mrb, set, MRB_SYM(to_s), compat_set_inspect, MRB_ARGS_NONE());
  }
}
