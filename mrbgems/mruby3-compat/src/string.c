/*
** string.c - sprintf with a single "%" at the end of the format, the methods
** of String that mruby 3.3 had or that treated a NUL byte in another way, and
** the methods of Array and Hash that accept no argument or nil
*/

#include "compat.h"
#include <mruby/array.h>
#include <mruby/hash.h>
#include <mruby/internal.h>
#include <mruby/string.h>

static mrb_func_t core_sprintf, core_strip, core_lstrip, core_strip_bang, core_lstrip_bang;
static mrb_func_t core_hash_merge, core_ary_last;

/* sprintf("%d%", 50) is "50%": a "%" that nothing follows is text. mruby 4.1
   raises ArgumentError. */
static mrb_value compat_sprintf(mrb_state *mrb, mrb_value self)
{
  const mrb_value *argv;
  mrb_int argc, len, n = 0;
  mrb_value fmt, args;

  mrb_get_args(mrb, "*!", &argv, &argc);
  if (argc == 0 || !mrb_string_p(argv[0])) {
    return core_sprintf(mrb, self);
  }
  len = RSTRING_LEN(argv[0]);
  while (n < len && RSTRING_PTR(argv[0])[len - 1 - n] == '%') {
    n++;
  }
  if (n % 2 == 0) {
    return core_sprintf(mrb, self);
  }
  fmt = mrb_str_dup(mrb, argv[0]);
  mrb_str_cat_lit(mrb, fmt, "%");
  args = mrb_ary_new_from_values(mrb, argc, argv);
  mrb_ary_set(mrb, args, 0, fmt);
  return mrb_funcall_argv(mrb, mrb_obj_value(mrb->kernel_module), MRB_SYM(sprintf), argc, RARRAY_PTR(args));
}

/* strip and lstrip do not take a NUL byte at the beginning for white space */

static mrb_bool space_p(char c)
{
  return c == ' ' || (c >= '\t' && c <= '\r');
}

/* The number of leading white space characters */
static mrb_int space_len(const char *p, mrb_int len)
{
  mrb_int i = 0;

  while (i < len && space_p(p[i])) {
    i++;
  }
  return i;
}

/* The same when a NUL byte follows them, and -1 when mruby 4.1 gives the same
   result. */
static mrb_int nul_offset(mrb_value str)
{
  const char *p = RSTRING_PTR(str);
  mrb_int len = RSTRING_LEN(str), i = space_len(p, len);

  return i < len && p[i] == '\0' ? i : -1;
}

/* The offsets are in bytes, also with MRB_UTF8_STRING. */
static mrb_value strip_from(mrb_state *mrb, mrb_value str, mrb_int beg, mrb_bool right)
{
  mrb_int end = RSTRING_LEN(str);

  if (right) {
    while (end > beg && (space_p(RSTRING_PTR(str)[end - 1]) || RSTRING_PTR(str)[end - 1] == '\0')) {
      end--;
    }
  }
  return mrb_str_byte_subseq(mrb, str, beg, end - beg);
}

static mrb_value strip_bang(mrb_state *mrb, mrb_value self, mrb_func_t core, mrb_bool right)
{
  mrb_int beg = nul_offset(self);
  mrb_value str;

  if (beg < 0) {
    return core(mrb, self);
  }
  mrb_check_frozen_value(mrb, self);
  str = strip_from(mrb, self, beg, right);
  if (RSTRING_LEN(str) == RSTRING_LEN(self)) {
    return mrb_nil_value();
  }
  return mrb_funcall_argv(mrb, self, MRB_SYM(replace), 1, &str);
}

#ifdef MRB_UTF8_STRING
/* strip and rstrip remove all the white space at the end of a String with
   multibyte characters */

static mrb_value compat_strip(mrb_state *mrb, mrb_value self)
{
  return strip_from(mrb, self, space_len(RSTRING_PTR(self), RSTRING_LEN(self)), TRUE);
}

static mrb_value compat_rstrip(mrb_state *mrb, mrb_value self)
{
  return strip_from(mrb, self, 0, TRUE);
}
#else
static mrb_value compat_strip(mrb_state *mrb, mrb_value self)
{
  mrb_int beg = nul_offset(self);

  return beg < 0 ? core_strip(mrb, self) : strip_from(mrb, self, beg, TRUE);
}
#endif

static mrb_value compat_lstrip(mrb_state *mrb, mrb_value self)
{
  mrb_int beg = nul_offset(self);

  return beg < 0 ? core_lstrip(mrb, self) : strip_from(mrb, self, beg, FALSE);
}

static mrb_value compat_strip_bang(mrb_state *mrb, mrb_value self)
{
  return strip_bang(mrb, self, core_strip_bang, TRUE);
}

static mrb_value compat_lstrip_bang(mrb_state *mrb, mrb_value self)
{
  return strip_bang(mrb, self, core_lstrip_bang, FALSE);
}

/* Without MRB_UTF8_STRING, which is the default of ngx_mruby, every String is
   valid. mruby 4.1 has this method only with mruby-encoding. */
static mrb_value compat_valid_encoding_p(mrb_state *mrb, mrb_value self)
{
#ifdef MRB_UTF8_STRING
  const char *p = RSTRING_PTR(self), *end = p + RSTRING_LEN(self);

  while (p < end) {
    mrb_int len = mrb_utf8len(p, end);
    if (len == 1 && (*p & 0x80))
      return mrb_false_value();
    p += len;
  }
#else
  (void)self;
#endif
  (void)mrb;
  return mrb_true_value();
}

/* hash.merge, hash.merge! and hash.update without an argument */
static mrb_value compat_hash_merge(mrb_state *mrb, mrb_value self)
{
  return mrb_get_argc(mrb) == 0 ? self : core_hash_merge(mrb, self);
}

/* ary.last(nil) is [], as ary.last(0) */
static mrb_value compat_ary_last(mrb_state *mrb, mrb_value self)
{
  if (mrb_get_argc(mrb) == 1 && mrb_nil_p(mrb_get_arg1(mrb))) {
    return mrb_ary_new(mrb);
  }
  return core_ary_last(mrb, self);
}

/* Array#concat and String#concat read any number of arguments and are declared
   with one, which mruby 3.3 did not compare. */
static void any_arguments(mrb_state *mrb, struct RClass *c, mrb_sym mid)
{
  mrb_func_t func = ngx_mruby_compat_func(mrb, c, mid);

  if (func) {
    mrb_define_method_id(mrb, c, mid, func, MRB_ARGS_ANY());
  }
}

static void replace_string_method(mrb_state *mrb, mrb_sym mid, mrb_func_t *core, mrb_func_t func)
{
  *core = ngx_mruby_compat_func(mrb, mrb->string_class, mid);
  if (*core) {
    mrb_define_method_id(mrb, mrb->string_class, mid, func, MRB_ARGS_NONE());
  }
}

void ngx_mruby_compat_init_string(mrb_state *mrb)
{
#ifdef MRB_UTF8_STRING
  mrb_func_t core_rstrip;

  replace_string_method(mrb, MRB_SYM(rstrip), &core_rstrip, compat_rstrip);
#endif

  core_sprintf = ngx_mruby_compat_func(mrb, mrb->kernel_module, MRB_SYM(sprintf));
  if (core_sprintf) {
    mrb_define_module_function_id(mrb, mrb->kernel_module, MRB_SYM(sprintf), compat_sprintf, MRB_ARGS_ANY());
    mrb_define_module_function_id(mrb, mrb->kernel_module, MRB_SYM(format), compat_sprintf, MRB_ARGS_ANY());
  }

  replace_string_method(mrb, MRB_SYM(strip), &core_strip, compat_strip);
  replace_string_method(mrb, MRB_SYM(lstrip), &core_lstrip, compat_lstrip);
  replace_string_method(mrb, MRB_SYM_B(strip), &core_strip_bang, compat_strip_bang);
  replace_string_method(mrb, MRB_SYM_B(lstrip), &core_lstrip_bang, compat_lstrip_bang);

  if (!ngx_mruby_compat_func(mrb, mrb->string_class, MRB_SYM_Q(valid_encoding))) {
    mrb_define_method_id(mrb, mrb->string_class, MRB_SYM_Q(valid_encoding), compat_valid_encoding_p, MRB_ARGS_NONE());
  }

  any_arguments(mrb, mrb->array_class, MRB_SYM(concat));
  any_arguments(mrb, mrb->string_class, MRB_SYM(concat));
  core_ary_last = ngx_mruby_compat_func(mrb, mrb->array_class, MRB_SYM(last));
  if (core_ary_last) {
    mrb_define_method_id(mrb, mrb->array_class, MRB_SYM(last), compat_ary_last, MRB_ARGS_OPT(1));
  }
  core_hash_merge = ngx_mruby_compat_func(mrb, mrb->hash_class, MRB_SYM(__merge));
  if (core_hash_merge) {
    mrb_define_method_id(mrb, mrb->hash_class, MRB_SYM(__merge), compat_hash_merge, MRB_ARGS_ANY());
  }
}
