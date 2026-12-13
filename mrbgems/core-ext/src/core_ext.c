/*
** core_ext.c - Array.new, Array#index and Array#delete with a block
**
** These three methods are C functions in mruby 4.1, and a fiber cannot leave
** a block that a C function called: Fiber.yield raises FiberError ("can't
** cross C function boundary"), so Nginx::Async.sleep and the subrequests of
** Nginx::Async::HTTP raised in such a block. With a block, the methods below
** continue the call in the Ruby code of mrblib/core_ext.rb, which calls the
** block from Ruby; without one, the C function of mruby runs as before.
** Array.new also raises ArgumentError for a negative size, as Ruby does.
**
** See Copyright Notice in ngx_http_mruby_module.c
*/

#include <mruby.h>
#include <mruby/array.h>
#include <mruby/class.h>
#include <mruby/internal.h>
#include <mruby/presym.h>
#include <mruby/proc.h>

static mrb_func_t core_initialize, core_index, core_delete;

/* The C function that Array has for mid when the gem is initialized, or NULL
   when it has none or the method is written in Ruby. The functions are the
   same in every mrb_state. */
static mrb_func_t core_func(mrb_state *mrb, mrb_sym mid)
{
  struct RClass *c = mrb->array_class;
  mrb_method_t m = mrb_method_search_vm(mrb, &c, mid);

  if (MRB_METHOD_UNDEF_P(m) || !MRB_METHOD_FUNC_P(m)) {
    return NULL;
  }
  return MRB_METHOD_FUNC(m);
}

/* Continues the call in the VM with the Ruby method mid of Array, which gets
   the same receiver, arguments and block. */
static mrb_value run_ruby(mrb_state *mrb, mrb_value self, mrb_sym mid)
{
  struct RClass *c = mrb->array_class;
  mrb_method_t m = mrb_method_search_vm(mrb, &c, mid);

  if (MRB_METHOD_UNDEF_P(m) || MRB_METHOD_FUNC_P(m)) {
    mrb_raisef(mrb, E_NOTIMP_ERROR, "%n is not defined", mid);
  }
  return mrb_exec_irep(mrb, self, MRB_METHOD_PROC(m));
}

static mrb_value core_ext_ary_initialize(mrb_state *mrb, mrb_value self)
{
  mrb_int argc = mrb_get_argc(mrb);

  /* mruby 4.1 makes an empty Array for a negative size, where Ruby raises. */
  if (argc > 0) {
    mrb_value size = mrb_get_argv(mrb)[0];

    if ((mrb_integer_p(size) || mrb_float_p(size)) && mrb_as_int(mrb, size) < 0) {
      mrb_raise(mrb, E_ARGUMENT_ERROR, "negative array size");
    }
  }
  /* Array.new(array) copies the Array and does not call the block, in Ruby
     and in mruby. */
  if (mrb_block_given_p(mrb) && !(argc > 0 && mrb_array_p(mrb_get_argv(mrb)[0]))) {
    return run_ruby(mrb, self, MRB_SYM(__block_initialize));
  }
  return core_initialize(mrb, self);
}

static mrb_value core_ext_ary_index(mrb_state *mrb, mrb_value self)
{
  /* With an argument, the C function compares with it. */
  if (mrb_block_given_p(mrb) && mrb_get_argc(mrb) == 0) {
    return run_ruby(mrb, self, MRB_SYM(__block_index));
  }
  return core_index(mrb, self);
}

static mrb_value core_ext_ary_delete(mrb_state *mrb, mrb_value self)
{
  if (mrb_block_given_p(mrb)) {
    return run_ruby(mrb, self, MRB_SYM(__block_delete));
  }
  return core_delete(mrb, self);
}

void mrb_core_ext_gem_init(mrb_state *mrb)
{
  struct RClass *a = mrb->array_class;

  core_initialize = core_func(mrb, MRB_SYM(initialize));
  core_index = core_func(mrb, MRB_SYM(index));
  core_delete = core_func(mrb, MRB_SYM(delete));
  if (core_initialize != NULL) {
    mrb_define_private_method_id(mrb, a, MRB_SYM(initialize), core_ext_ary_initialize, MRB_ARGS_OPT(2));
  }
  if (core_index != NULL) {
    mrb_define_method_id(mrb, a, MRB_SYM(index), core_ext_ary_index, MRB_ARGS_OPT(1));
  }
  if (core_delete != NULL) {
    mrb_define_method_id(mrb, a, MRB_SYM(delete), core_ext_ary_delete, MRB_ARGS_REQ(1));
  }
}

void mrb_core_ext_gem_final(mrb_state *mrb)
{
  (void)mrb;
}
