/*
** numeric.c - bit operations on a Float and the size of a Range that begins
** with one, as in mruby 3.3
*/

#include "compat.h"
#include <mruby/numeric.h>
#include <mruby/range.h>

#ifndef MRB_NO_FLOAT

static mrb_func_t core_int_and, core_int_or, core_int_xor, core_range_size;

static int64_t to_int64(mrb_state *mrb, mrb_value v)
{
  if (mrb_integer_p(v)) {
    return (int64_t)mrb_integer(v);
  }
  if (mrb_float_p(v)) {
    mrb_float f = mrb_float(v);
    /* INT64_MAX is not a Float: (double)INT64_MAX is 2**63, which does not fit */
    if (f >= -9223372036854775808.0 && f < 9223372036854775808.0) {
      return (int64_t)f;
    }
  }
  mrb_raise(mrb, E_TYPE_ERROR, "cannot convert to Integer");
  return 0; /* not reached */
}

static mrb_value compat_flo_not(mrb_state *mrb, mrb_value self)
{
  return mrb_int_value(mrb, (mrb_int)~to_int64(mrb, self));
}

/* Float op other, and Integer op Float */
#define BIT_OP(name, op)                                                                                               \
  static mrb_value compat_flo_##name(mrb_state *mrb, mrb_value self)                                                   \
  {                                                                                                                    \
    mrb_value other = mrb_get_arg1(mrb);                                                                               \
    int64_t x = to_int64(mrb, self);                                                                                   \
                                                                                                                       \
    return mrb_int_value(mrb, (mrb_int)(x op to_int64(mrb, other)));                                                   \
  }                                                                                                                    \
  static mrb_value compat_int_##name(mrb_state *mrb, mrb_value self)                                                   \
  {                                                                                                                    \
    if (mrb_integer_p(self) && mrb_float_p(mrb_get_arg1(mrb))) {                                                       \
      return compat_flo_##name(mrb, self);                                                                             \
    }                                                                                                                  \
    return core_int_##name(mrb, self);                                                                                 \
  }

BIT_OP(and, &)
BIT_OP(or, |)
BIT_OP(xor, ^)

/* Multiplies or divides by 2 |width| times and drops the fraction. A shift to
   the right by more than half the bits of an Integer gives 0 or -1. */
static mrb_value flo_shift(mrb_state *mrb, mrb_value self, mrb_int width)
{
  mrb_float f = mrb_float(self);

  if (width == 0) {
    return self;
  }
  if (width < 0) {
    if (width < -MRB_INT_BIT / 2) {
      return mrb_fixnum_value(f < 0 ? -1 : 0);
    }
    for (; width < 0; width++) {
      f /= 2;
      if (f < 1.0) {
        f = 0;
        break;
      }
    }
    f = trunc(f);
    if (f == 0 && mrb_float(self) < 0) {
      return mrb_fixnum_value(-1);
    }
  } else {
    /* The result is infinite long before 2048. */
    f = ldexp(f, width > 2048 ? 2048 : (int)width);
  }
  if (FIXABLE_FLOAT(f)) {
    return mrb_int_value(mrb, (mrb_int)f);
  }
  return mrb_float_value(mrb, f);
}

static mrb_value compat_flo_lshift(mrb_state *mrb, mrb_value self)
{
  return flo_shift(mrb, self, mrb_as_int(mrb, mrb_get_arg1(mrb)));
}

static mrb_value compat_flo_rshift(mrb_state *mrb, mrb_value self)
{
  mrb_int width = mrb_as_int(mrb, mrb_get_arg1(mrb));

  return flo_shift(mrb, self, width == MRB_INT_MIN ? MRB_INT_MAX : -width);
}

/* mruby 4.1 raises TypeError for a Range without an Integer at its beginning */
static mrb_value compat_range_size(mrb_state *mrb, mrb_value self)
{
  struct RRange *r = mrb_range_ptr(mrb, self);
  mrb_value beg = RANGE_BEG(r), end = RANGE_END(r);
  mrb_float b, e, n, err;

  if (mrb_nil_p(beg)) {
    return mrb_nil_value();
  }
  if (!mrb_float_p(beg)) {
    return core_range_size(mrb, self);
  }
  if (mrb_nil_p(end)) {
    return mrb_float_value(mrb, INFINITY);
  }
  if (!mrb_float_p(end) && !mrb_integer_p(end)) {
    return mrb_nil_value();
  }
  b = mrb_float(beg);
  e = mrb_as_float(mrb, end);
  n = e - b;
  err = (fabs(b) + fabs(e) + fabs(n)) * MRB_FLOAT_EPSILON;
  if (err > 0.5) {
    err = 0.5;
  }
  if (RANGE_EXCL(r)) {
    if (n <= 0)
      return mrb_fixnum_value(0);
    n = n < 1 ? 0 : floor(n - err);
  } else {
    if (n < 0)
      return mrb_fixnum_value(0);
    n = floor(n + err);
  }
  if (!FIXABLE_FLOAT(n + 1)) {
    return mrb_float_value(mrb, n + 1);
  }
  return mrb_int_value(mrb, (mrb_int)n + 1);
}
#endif

void ngx_mruby_compat_init_numeric(mrb_state *mrb)
{
#ifndef MRB_NO_FLOAT
  struct RClass *i = mrb->integer_class, *f = mrb->float_class;

  mrb_define_method_id(mrb, f, MRB_OPSYM(neg), compat_flo_not, MRB_ARGS_NONE());
  mrb_define_method_id(mrb, f, MRB_OPSYM(and), compat_flo_and, MRB_ARGS_REQ(1));
  mrb_define_method_id(mrb, f, MRB_OPSYM(or), compat_flo_or, MRB_ARGS_REQ(1));
  mrb_define_method_id(mrb, f, MRB_OPSYM(xor), compat_flo_xor, MRB_ARGS_REQ(1));
  mrb_define_method_id(mrb, f, MRB_OPSYM(lshift), compat_flo_lshift, MRB_ARGS_REQ(1));
  mrb_define_method_id(mrb, f, MRB_OPSYM(rshift), compat_flo_rshift, MRB_ARGS_REQ(1));

  core_int_and = ngx_mruby_compat_func(mrb, i, MRB_OPSYM(and));
  core_int_or = ngx_mruby_compat_func(mrb, i, MRB_OPSYM(or));
  core_int_xor = ngx_mruby_compat_func(mrb, i, MRB_OPSYM(xor));
  if (core_int_and && core_int_or && core_int_xor) {
    mrb_define_method_id(mrb, i, MRB_OPSYM(and), compat_int_and, MRB_ARGS_REQ(1));
    mrb_define_method_id(mrb, i, MRB_OPSYM(or), compat_int_or, MRB_ARGS_REQ(1));
    mrb_define_method_id(mrb, i, MRB_OPSYM(xor), compat_int_xor, MRB_ARGS_REQ(1));
  }

  core_range_size = ngx_mruby_compat_func(mrb, mrb->range_class, MRB_SYM(size));
  if (core_range_size) {
    mrb_define_method_id(mrb, mrb->range_class, MRB_SYM(size), compat_range_size, MRB_ARGS_NONE());
  }
#else
  (void)mrb;
#endif
}
