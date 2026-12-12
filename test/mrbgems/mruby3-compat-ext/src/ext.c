/*
** ext.c - what C extensions for mruby 3.3 did and mruby 4.1 refuses. The
** headers of mrbgems/mruby3-compat accept it (its README.md, "Gems written in
** C that are not part of mruby").
*/

#include <mruby.h>
#include <mruby/array.h>
#include <mruby/class.h>
#include <mruby/data.h>

/* Declared with one argument, and reads up to three */
static mrb_value ext_list(mrb_state *mrb, mrb_value self)
{
  mrb_value a[3] = {mrb_nil_value(), mrb_nil_value(), mrb_nil_value()};
  mrb_int n = mrb_get_args(mrb, "o|oo", &a[0], &a[1], &a[2]);

  (void)self;
  return mrb_ary_new_from_values(mrb, n, a);
}

static mrb_value ext_nothing(mrb_state *mrb, mrb_value self)
{
  (void)mrb;
  return self;
}

static const struct mrb_data_type ext_box_type = {"Mruby3CompatExt::Box", mrb_free};

/* The class of this object has no MRB_SET_INSTANCE_TT(c, MRB_TT_DATA). */
static mrb_value ext_box_new(mrb_state *mrb, mrb_value self)
{
  mrb_int *p, n;

  mrb_get_args(mrb, "i", &n);
  p = (mrb_int *)mrb_malloc(mrb, sizeof(mrb_int));
  *p = n;
  return mrb_obj_value(mrb_data_object_alloc(mrb, mrb_class_ptr(self), p, &ext_box_type));
}

static mrb_value ext_box_value(mrb_state *mrb, mrb_value self)
{
  return mrb_int_value(mrb, *(mrb_int *)mrb_data_get_ptr(mrb, self, &ext_box_type));
}

static mrb_value ext_freeze(mrb_state *mrb, mrb_value self)
{
  mrb_value obj, result[3];

  (void)self;
  mrb_get_args(mrb, "o", &obj);
  result[0] = mrb_bool_value(MRB_FROZEN_P(mrb_basic_ptr(obj)));
  MRB_SET_FROZEN_FLAG(mrb_basic_ptr(obj));
  result[1] = mrb_bool_value(MRB_FROZEN_P(mrb_basic_ptr(obj)));
  MRB_UNSET_FROZEN_FLAG(mrb_basic_ptr(obj));
  result[2] = mrb_bool_value(MRB_FROZEN_P(mrb_basic_ptr(obj)));
  return mrb_ary_new_from_values(mrb, 3, result);
}

void mrb_mruby3_compat_ext_gem_init(mrb_state *mrb)
{
  struct RClass *ext = mrb_define_module(mrb, "Mruby3CompatExt");
  struct RClass *box = mrb_define_class_under(mrb, ext, "Box", mrb->object_class);

  mrb_define_module_function(mrb, ext, "list", ext_list, MRB_ARGS_REQ(1));
  mrb_define_module_function(mrb, ext, "nothing", ext_nothing, MRB_ARGS_NONE());
  mrb_define_module_function(mrb, ext, "freeze_flag", ext_freeze, MRB_ARGS_REQ(1));
  mrb_define_class_method(mrb, box, "new", ext_box_new, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, box, "value", ext_box_value, MRB_ARGS_NONE());
}

void mrb_mruby3_compat_ext_gem_final(mrb_state *mrb)
{
  (void)mrb;
}
