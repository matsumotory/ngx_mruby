/*
** module.c - the methods of Module, Kernel and BasicObject, as in mruby 3.3
*/

#include "compat.h"
#include <mruby/array.h>
#include <mruby/error.h>
#include <mruby/internal.h>
#include <mruby/variable.h>

/* `private`, `protected` and `public` accept anything and change nothing. That
   a private method can be called with a receiver comes from headers/. */
static mrb_value compat_mod_visibility(mrb_state *mrb, mrb_value self)
{
  (void)mrb;
  return self;
}

static mrb_value compat_top_visibility(mrb_state *mrb, mrb_value self)
{
  (void)mrb;
  (void)self;
  return mrb_nil_value();
}

/* include, prepend and extend call append_features, prepend_features and
   extend_object of the module, which a module can define for itself. */

static mrb_value compat_append_features(mrb_state *mrb, mrb_value self)
{
  struct RClass *c;

  mrb_check_type(mrb, self, MRB_TT_MODULE);
  mrb_get_args(mrb, "c", &c);
  mrb_include_module(mrb, c, mrb_class_ptr(self));
  return self;
}

static mrb_value compat_prepend_features(mrb_state *mrb, mrb_value self)
{
  struct RClass *c;

  mrb_check_type(mrb, self, MRB_TT_MODULE);
  mrb_get_args(mrb, "c", &c);
  mrb_prepend_module(mrb, c, mrb_class_ptr(self));
  return self;
}

static mrb_value compat_extend_object(mrb_state *mrb, mrb_value self)
{
  mrb_value obj = mrb_get_arg1(mrb);

  mrb_check_type(mrb, self, MRB_TT_MODULE);
  mrb_include_module(mrb, mrb_class_ptr(mrb_singleton_class(mrb, obj)), mrb_class_ptr(self));
  return self;
}

/* The function of Module#included and of the other hooks, which does nothing */
static mrb_func_t core_hook;

/* Calls `add` of each module with `self` from the last one to the first, and
   then its hook. Without a method of the module's own, nothing is called. */
static mrb_value add_modules(mrb_state *mrb, mrb_value self, mrb_sym add, mrb_func_t core_add, mrb_sym hook)
{
  mrb_value args;
  const mrb_value *argv;
  mrb_int argc;
  int ai;

  mrb_get_args(mrb, "*", &argv, &argc);
  args = mrb_ary_new_from_values(mrb, argc, argv);
  ai = mrb_gc_arena_save(mrb);
  while (argc-- > 0) {
    mrb_value m = mrb_ary_entry(args, argc);

    mrb_check_type(mrb, m, MRB_TT_MODULE);
    if (!mrb_func_basic_p(mrb, m, add, core_add)) {
      mrb_funcall_argv(mrb, m, add, 1, &self);
    } else if (core_add == compat_append_features) {
      mrb_include_module(mrb, mrb_class_ptr(self), mrb_class_ptr(m));
    } else if (core_add == compat_prepend_features) {
      mrb_prepend_module(mrb, mrb_class_ptr(self), mrb_class_ptr(m));
    } else {
      mrb_include_module(mrb, mrb_class_ptr(mrb_singleton_class(mrb, self)), mrb_class_ptr(m));
    }
    if (!mrb_func_basic_p(mrb, m, hook, core_hook)) {
      mrb_funcall_argv(mrb, m, hook, 1, &self);
    }
    mrb_gc_arena_restore(mrb, ai);
  }
  /* The modules can have a `[]`. */
  if (core_add == compat_extend_object) {
    ngx_mruby_compat_guard_aref(mrb, mrb_class(mrb, self), mrb_type(self));
  } else if (mrb_class_p(self)) {
    ngx_mruby_compat_guard_aref(mrb, mrb_class_ptr(self), MRB_INSTANCE_TT(mrb_class_ptr(self)));
  }
  return self;
}

static mrb_value compat_mod_include(mrb_state *mrb, mrb_value self)
{
  return add_modules(mrb, self, MRB_SYM(append_features), compat_append_features, MRB_SYM(included));
}

static mrb_value compat_mod_prepend(mrb_state *mrb, mrb_value self)
{
  return add_modules(mrb, self, MRB_SYM(prepend_features), compat_prepend_features, MRB_SYM(prepended));
}

static mrb_value compat_obj_extend(mrb_state *mrb, mrb_value self)
{
  return add_modules(mrb, self, MRB_SYM(extend_object), compat_extend_object, MRB_SYM(extended));
}

/* "undefined method 'name'", without " for Class" */
static mrb_value compat_method_missing(mrb_state *mrb, mrb_value self)
{
  mrb_sym name;
  const mrb_value *argv;
  mrb_int argc;
  mrb_value args;

  mrb->c->ci->mid = 0; /* no line of its own in the backtrace */
  mrb_get_args(mrb, "n*!", &name, &argv, &argc);
  args = mrb_ary_new_from_values(mrb, argc, argv);
  /* The VM comes here for `super` as well: then the object has the method. */
  mrb_no_method_error(mrb, name, args,
                      mrb_respond_to(mrb, self, name) ? "no superclass method '%n'" : "undefined method '%n'", name);
  return mrb_nil_value(); /* not reached */
}

static int collect_name(mrb_state *mrb, mrb_sym mid, mrb_method_t m, void *data)
{
  (void)m;
  mrb_ary_push(mrb, *(mrb_value *)data, mrb_symbol_value(mid));
  return 0;
}

static mrb_bool listed_p(mrb_sym mid, const mrb_sym *list, size_t len)
{
  for (size_t i = 0; i < len; i++) {
    if (list[i] == mid)
      return TRUE;
  }
  return FALSE;
}

/* mruby 4.1 defines the methods of Kernel a second time on Kernel itself, so
   `Kernel.puts` did not see a `puts` that a script defines in Kernel or
   Object. Kernel answers these names with its instance methods without them.
   The names that mruby 3.3 had there stay. */
static void compat_kernel_singletons(mrb_state *mrb)
{
  const mrb_sym kept[] = {MRB_SYM(Array),         MRB_SYM(Float),  MRB_SYM(Hash),   MRB_SYM(Integer), MRB_SYM(String),
                          MRB_SYM_Q(block_given), MRB_SYM(caller), MRB_SYM(eval),   MRB_SYM(fail),    MRB_SYM(format),
                          MRB_SYM_Q(iterator),    MRB_SYM(raise),  MRB_SYM(sprintf)};
  struct RClass *kernel = mrb->kernel_module;
  struct RClass *singleton = mrb_class_ptr(mrb_singleton_class(mrb, mrb_obj_value(kernel)));
  mrb_value names = mrb_ary_new(mrb);

  mrb_mt_foreach(mrb, singleton, collect_name, &names);
  for (mrb_int i = 0; i < RARRAY_LEN(names); i++) {
    mrb_sym mid = mrb_symbol(RARRAY_PTR(names)[i]);
    struct RClass *c = kernel;

    if (listed_p(mid, kept, sizeof(kept) / sizeof(kept[0])))
      continue;
    if (MRB_METHOD_UNDEF_P(mrb_method_search_vm(mrb, &c, mid)))
      continue;
    mrb_remove_method(mrb, singleton, mid);
  }
}

/* mruby-catch makes Kernel#catch private without the macro of headers/ */
static void compat_catch(mrb_state *mrb)
{
  struct RClass *c = mrb->kernel_module;
  mrb_method_t m = mrb_method_search_vm(mrb, &c, MRB_SYM(catch));

  if (!MRB_METHOD_UNDEF_P(m)) {
    MRB_METHOD_SET_VISIBILITY(m, MRB_METHOD_PUBLIC_FL);
    mrb_define_method_raw(mrb, mrb->kernel_module, MRB_SYM(catch), m);
  }
}

static int copy_method(mrb_state *mrb, mrb_sym mid, mrb_method_t m, void *data)
{
  mrb_define_method_raw(mrb, (struct RClass *)data, mid, m);
  return 0;
}

/* FileTest is a class in mruby 3.3 and a module in mruby 4.1 */
static void compat_filetest(mrb_state *mrb)
{
  mrb_value object = mrb_obj_value(mrb->object_class);
  mrb_value old;
  struct RClass *c;

  if (!mrb_const_defined(mrb, object, MRB_SYM(FileTest)))
    return;
  old = mrb_const_get(mrb, object, MRB_SYM(FileTest));
  if (!mrb_module_p(old))
    return;
  mrb_gc_protect(mrb, old);
  mrb_const_remove(mrb, object, MRB_SYM(FileTest));
  c = mrb_define_class_id(mrb, MRB_SYM(FileTest), mrb->object_class);
  mrb_mt_foreach(mrb, mrb_class_ptr(mrb_singleton_class(mrb, old)), copy_method,
                 mrb_class_ptr(mrb_singleton_class(mrb, mrb_obj_value(c))));
}

void ngx_mruby_compat_init_module(mrb_state *mrb)
{
  struct RClass *mod = mrb->module_class;

  core_hook = ngx_mruby_compat_func(mrb, mod, MRB_SYM(included));
  mrb_define_method_id(mrb, mod, MRB_SYM(private), compat_mod_visibility, MRB_ARGS_ANY());
  mrb_define_method_id(mrb, mod, MRB_SYM(protected), compat_mod_visibility, MRB_ARGS_ANY());
  mrb_define_method_id(mrb, mod, MRB_SYM(public), compat_mod_visibility, MRB_ARGS_ANY());
  mrb_define_singleton_method_id(mrb, mrb->top_self, MRB_SYM(private), compat_top_visibility, MRB_ARGS_ANY());
  mrb_define_singleton_method_id(mrb, mrb->top_self, MRB_SYM(protected), compat_top_visibility, MRB_ARGS_ANY());
  mrb_define_singleton_method_id(mrb, mrb->top_self, MRB_SYM(public), compat_top_visibility, MRB_ARGS_ANY());

  mrb_define_method_id(mrb, mod, MRB_SYM(append_features), compat_append_features, MRB_ARGS_REQ(1));
  mrb_define_method_id(mrb, mod, MRB_SYM(prepend_features), compat_prepend_features, MRB_ARGS_REQ(1));
  mrb_define_method_id(mrb, mod, MRB_SYM(extend_object), compat_extend_object, MRB_ARGS_REQ(1));
  mrb_undef_method_id(mrb, mrb->class_class, MRB_SYM(append_features));
  mrb_undef_method_id(mrb, mrb->class_class, MRB_SYM(prepend_features));
  mrb_undef_method_id(mrb, mrb->class_class, MRB_SYM(extend_object));
  mrb_define_method_id(mrb, mod, MRB_SYM(include), compat_mod_include, MRB_ARGS_ANY());
  mrb_define_method_id(mrb, mod, MRB_SYM(prepend), compat_mod_prepend, MRB_ARGS_ANY());
  mrb_define_method_id(mrb, mrb->kernel_module, MRB_SYM(extend), compat_obj_extend, MRB_ARGS_ANY());

  mrb_define_method_id(mrb, mrb_class_get_id(mrb, MRB_SYM(BasicObject)), MRB_SYM(method_missing), compat_method_missing,
                       MRB_ARGS_ANY());

  compat_catch(mrb);
  compat_kernel_singletons(mrb);
  compat_filetest(mrb);
}
