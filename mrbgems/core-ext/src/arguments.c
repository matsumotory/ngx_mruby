/*
** arguments.c - methods that take the numbers of arguments and the nil that
** they take in Ruby
**
** Array#concat and String#concat take any number of arguments, and
** Hash#merge, #merge! and #update none as well. nil stands for an argument
** that is left out in Array#flatten, #flatten!, File.expand_path and
** Set#join. Array#fill leaves the Array as it is when it starts behind the end
** and has no length, or a negative one.
**
** The C functions of mruby do the work: those here only change what they see
** of the call.
**
** See Copyright Notice in ngx_http_mruby_module.c
*/

#include "core_ext.h"
#include <mruby/array.h>
#include <mruby/internal.h>
#include <mruby/presym.h>
#include <mruby/range.h>

static mrb_func_t core_merge, core_flatten, core_flatten_bang, core_fill_parse_arg, core_expand_path, core_join;

/* Takes the argument number n away when it is the last one and nil, so that
   the C function of mruby that runs next reads a call without it. */
static void drop_nil(mrb_state *mrb, mrb_int n)
{
  mrb_callinfo *ci = mrb->c->ci;
  const mrb_value *argv = mrb_get_argv(mrb);

  if (ci->kw || mrb_get_argc(mrb) != n || !mrb_nil_p(argv[n - 1])) {
    return;
  }
  if (ci->n == 15) { /* the arguments are in an Array */
    mrb_value args = mrb_ary_new_from_values(mrb, n - 1, argv);

    mrb->c->ci->stack[1] = args;
  } else {
    ci->n = (uint8_t)(n - 1);
  }
}

static mrb_value core_ext_ary_flatten(mrb_state *mrb, mrb_value self)
{
  drop_nil(mrb, 1);
  return core_flatten(mrb, self);
}

static mrb_value core_ext_ary_flatten_bang(mrb_state *mrb, mrb_value self)
{
  drop_nil(mrb, 1);
  return core_flatten_bang(mrb, self);
}

static mrb_value core_ext_file_expand_path(mrb_state *mrb, mrb_value self)
{
  drop_nil(mrb, 2);
  return core_expand_path(mrb, self);
}

static mrb_value core_ext_set_join(mrb_state *mrb, mrb_value self)
{
  drop_nil(mrb, 1);
  return core_join(mrb, self);
}

/* Hash#__merge(*hashes), which merge, merge! and update call without a block */
static mrb_value core_ext_hash_merge(mrb_state *mrb, mrb_value self)
{
  return mrb_get_argc(mrb) == 0 ? self : core_merge(mrb, self);
}

/* Array#__fill_parse_arg(arg0, arg1, arg2, &block), which gives [start, length]
   to Array#fill. For fill(obj, start) with a start behind the end, the length
   of mruby is negative, which raises ArgumentError; for
   fill(obj, start, length) with a negative length it is 0, and the Array grows
   to the start. */
static mrb_value core_ext_ary_fill_parse_arg(mrb_state *mrb, mrb_value self)
{
  mrb_value range = core_fill_parse_arg(mrb, self);
  mrb_value start = mrb_ary_entry(range, 0);
  const mrb_value *argv;

  if (!mrb_integer_p(start) || mrb_integer(start) <= RARRAY_LEN(self) || mrb_block_given_p(mrb)) {
    return range;
  }
  argv = mrb_get_argv(mrb);
  if (mrb_get_argc(mrb) == 3 && !mrb_range_p(argv[1]) && (mrb_nil_p(argv[2]) || mrb_as_int(mrb, argv[2]) < 0)) {
    mrb_ary_set(mrb, range, 0, mrb_fixnum_value(0));
    mrb_ary_set(mrb, range, 1, mrb_fixnum_value(0));
  }
  return range;
}

/* The functions of Array#concat and String#concat read any number of
   arguments, and are declared with one. */
static void take_any(mrb_state *mrb, struct RClass *c, mrb_sym mid)
{
  mrb_func_t func = core_ext_func(mrb, c, mid);

  if (func != NULL) {
    mrb_define_method_id(mrb, c, mid, func, MRB_ARGS_ANY());
  }
}

static void replace(mrb_state *mrb, struct RClass *c, mrb_sym mid, mrb_func_t *core, mrb_func_t func, mrb_aspec aspec)
{
  *core = core_ext_func(mrb, c, mid);
  if (*core != NULL) {
    mrb_define_method_id(mrb, c, mid, func, aspec);
  }
}

void core_ext_init_arguments(mrb_state *mrb)
{
  struct RClass *a = mrb->array_class;

  take_any(mrb, a, MRB_SYM(concat));
  take_any(mrb, mrb->string_class, MRB_SYM(concat));
  replace(mrb, mrb->hash_class, MRB_SYM(__merge), &core_merge, core_ext_hash_merge, MRB_ARGS_ANY());
  replace(mrb, a, MRB_SYM(flatten), &core_flatten, core_ext_ary_flatten, MRB_ARGS_OPT(1));
  replace(mrb, a, MRB_SYM_B(flatten), &core_flatten_bang, core_ext_ary_flatten_bang, MRB_ARGS_OPT(1));
  replace(mrb, a, MRB_SYM(__fill_parse_arg), &core_fill_parse_arg, core_ext_ary_fill_parse_arg,
          MRB_ARGS_OPT(3) | MRB_ARGS_BLOCK());
  if (mrb_class_defined_id(mrb, MRB_SYM(File))) {
    struct RClass *file = mrb_class_get_id(mrb, MRB_SYM(File));

    core_expand_path = core_ext_func(mrb, mrb_class(mrb, mrb_obj_value(file)), MRB_SYM(expand_path));
    if (core_expand_path != NULL) {
      mrb_define_class_method_id(mrb, file, MRB_SYM(expand_path), core_ext_file_expand_path, MRB_ARGS_ARG(1, 1));
    }
  }
  if (mrb_class_defined_id(mrb, MRB_SYM(Set))) {
    replace(mrb, mrb_class_get_id(mrb, MRB_SYM(Set)), MRB_SYM(join), &core_join, core_ext_set_join, MRB_ARGS_OPT(1));
  }
}
