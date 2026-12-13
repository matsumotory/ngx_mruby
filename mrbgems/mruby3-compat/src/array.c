/*
** array.c - the methods of Array that yield to a block from Ruby code
**
** Array.new, Array#index and Array#delete are C functions in mruby 4.1, and a
** Fiber cannot leave a block that a C function called: Nginx::Async.sleep and
** the subrequests of Nginx::Async::HTTP raise FiberError in it. With a block,
** these methods run the Ruby code of mrblib/mruby3.rb in the place of the
** call; without one, the C function of mruby runs as before.
**
** Array#fill is here for its arguments.
*/

#include "compat.h"
#include <mruby/array.h>
#include <mruby/internal.h>

static mrb_func_t core_initialize, core_index, core_delete, core_fill_parse_arg;

/* Continues the call of the method in the VM with the method `mid`, which
   takes the same receiver, arguments and block. */
static mrb_value run_ruby(mrb_state *mrb, mrb_value self, mrb_sym mid)
{
  struct RClass *c = mrb->array_class;
  mrb_method_t m = mrb_method_search_vm(mrb, &c, mid);

  if (MRB_METHOD_UNDEF_P(m) || MRB_METHOD_FUNC_P(m)) {
    mrb_raisef(mrb, E_NOTIMP_ERROR, "%n is not defined", mid);
  }
  return mrb_exec_irep(mrb, self, MRB_METHOD_PROC(m));
}

static mrb_value compat_ary_initialize(mrb_state *mrb, mrb_value self)
{
  if (mrb_get_argc(mrb) > 0) {
    mrb_value size = mrb_get_argv(mrb)[0];

    /* mruby 4.1 makes an empty Array for a negative size. */
    if ((mrb_integer_p(size) || mrb_float_p(size)) && mrb_as_int(mrb, size) < 0) {
      mrb_raise(mrb, E_ARGUMENT_ERROR, "negative array size");
    }
  }
  return mrb_block_given_p(mrb) ? run_ruby(mrb, self, MRB_SYM(__block_initialize)) : core_initialize(mrb, self);
}

static mrb_value compat_ary_index(mrb_state *mrb, mrb_value self)
{
  return mrb_block_given_p(mrb) ? run_ruby(mrb, self, MRB_SYM(__block_index)) : core_index(mrb, self);
}

static mrb_value compat_ary_delete(mrb_state *mrb, mrb_value self)
{
  return mrb_block_given_p(mrb) ? run_ruby(mrb, self, MRB_SYM(__block_delete)) : core_delete(mrb, self);
}

/* [start, length] for Array#fill. Two forms that start behind the end leave
   the Array as it is, as with mruby 3.3 and Ruby, where mruby 4.1 does not:
   with `fill(obj, start)`, as [1].fill(0, 2), it gives a negative length,
   which raises ArgumentError; with a negative length, as [1].fill(0, 3, -1),
   it gives the length 0, and the Array grows to the start. A Range is read by
   the function of mruby, with the change of mruby/mruby d26567b5af (the list
   of "Do not" in AGENTS.md). */
static mrb_value compat_ary_fill_parse_arg(mrb_state *mrb, mrb_value self)
{
  mrb_value range = core_fill_parse_arg(mrb, self);
  mrb_value length = mrb_ary_entry(range, 1);
  const mrb_value *argv = mrb_get_argv(mrb);
  mrb_int argc = mrb_get_argc(mrb);
  mrb_bool negative = FALSE;

  /* Array#fill passes (arg0, arg1, arg2, &block); the value form with a length
     is fill(obj, start, length). */
  if (argc >= 3 && !mrb_block_given_p(mrb) && !mrb_nil_p(argv[0]) && !mrb_nil_p(argv[1]) && !mrb_range_p(argv[1]) &&
      (mrb_integer_p(argv[2]) || mrb_float_p(argv[2]))) {
    negative = mrb_as_int(mrb, argv[2]) < 0;
  }
  if (negative || (mrb_integer_p(length) && mrb_integer(length) < 0)) {
    mrb_ary_set(mrb, range, 0, mrb_fixnum_value(0));
    mrb_ary_set(mrb, range, 1, mrb_fixnum_value(0));
  }
  return range;
}

static void replace_array_method(mrb_state *mrb, mrb_sym mid, mrb_func_t *core, mrb_func_t func, mrb_aspec aspec)
{
  *core = ngx_mruby_compat_func(mrb, mrb->array_class, mid);
  if (*core) {
    mrb_define_method_id(mrb, mrb->array_class, mid, func, aspec);
  }
}

void ngx_mruby_compat_init_array(mrb_state *mrb)
{
  replace_array_method(mrb, MRB_SYM(initialize), &core_initialize, compat_ary_initialize, MRB_ARGS_OPT(2));
  replace_array_method(mrb, MRB_SYM(index), &core_index, compat_ary_index, MRB_ARGS_OPT(1));
  replace_array_method(mrb, MRB_SYM(delete), &core_delete, compat_ary_delete, MRB_ARGS_REQ(1));
  replace_array_method(mrb, MRB_SYM(__fill_parse_arg), &core_fill_parse_arg, compat_ary_fill_parse_arg,
                       MRB_ARGS_OPT(3) | MRB_ARGS_BLOCK());
}
