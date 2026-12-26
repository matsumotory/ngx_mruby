/*
** aref.c - who calls a `[]` that a script defines for an Array, a Hash or a
** String
**
** The VM of mruby 3.3 read the element for `obj[key]` itself when obj is an
** Array, a Hash or a String, and looked for no method. The one of mruby 4.1
** calls the `[]` of the object. Scripts get that, which is what Ruby does. But
** many methods of mruby are Ruby code that reads an element with `self[key]`
** or `other[key]` (Array#each, Hash#merge with a block, Hash#dig), where those
** of Ruby are C code that calls no method. Such a method would return what the
** `[]` of the script makes of the element, and a `[]` that uses the method
** would call itself without end.
**
** So when a class, a module or an object gets a `[]`, a C function takes its
** place. Called by `obj[key]` in Ruby code that is compiled into the build, it
** reads the element with the function of mruby, as the VM of mruby 3.3 did.
** For every other caller it continues with the method of the script. Arrays,
** Hashes and Strings whose class has no such `[]` run as without this file.
*/

#include "compat.h"
#include <mruby/hash.h>
#include <mruby/internal.h>
#include <mruby/irep.h>
#include <mruby/opcode.h>
#include <mruby/variable.h>

static mrb_func_t core_ary_aref, core_hash_aref, core_str_aref;
static mrb_func_t core_obj_method, core_mod_instance_method;

/* The function that reads the element with the index `key`, when the VM of
   mruby 3.3 did so without calling a method, or NULL */
static mrb_func_t core_aref(mrb_value obj, mrb_value key)
{
  switch (mrb_type(obj)) {
  case MRB_TT_ARRAY:
    return mrb_integer_p(key) ? core_ary_aref : NULL;
  case MRB_TT_HASH:
    return core_hash_aref;
  case MRB_TT_STRING:
    return mrb_integer_p(key) || mrb_string_p(key) || mrb_range_p(key) ? core_str_aref : NULL;
  default:
    return NULL;
  }
}

/* Whether the Ruby code is compiled into the build. mrbc writes such code as
   constant data; what the compiler makes when nginx runs is not. */
static mrb_bool compiled_in_p(const struct RProc *p)
{
  return !MRB_PROC_CFUNC_P(p) && !MRB_PROC_ALIAS_P(p) && (p->body.irep->flags & MRB_IREP_STATIC) == MRB_IREP_STATIC;
}

/* Whether `obj[key]` in such code made the call that runs now */
static mrb_bool called_by_compiled_in_index_p(mrb_state *mrb)
{
  const mrb_callinfo *ci = mrb->c->ci, *caller = ci - 1;
  const mrb_irep *irep;
  const mrb_code *pc;
  ptrdiff_t reg, off;

  if (ci == mrb->c->cibase || ci->cci != 0 || ci->n != 1 || ci->kw || !caller->proc || !compiled_in_p(caller->proc)) {
    return FALSE;
  }
  /* The code pointer of the caller is behind the instruction and its operands,
     the first of which is the register of the receiver. `self[key]` is compiled
     to SSEND, the other ones to GETIDX and, when the key is 0, GETIDX0. */
  irep = caller->proc->body.irep;
  pc = caller->pc;
  off = pc - irep->iseq;
  reg = ci->stack - caller->stack;
  return (off >= 2 && pc[-2] == OP_GETIDX && pc[-1] == reg) || (off >= 3 && pc[-3] == OP_GETIDX0 && pc[-2] == reg) ||
         (off >= 4 && (pc[-4] == OP_SSEND || pc[-4] == OP_SEND) && pc[-3] == reg && pc[-1] == 1 &&
          pc[-2] < irep->slen && irep->syms[pc[-2]] == MRB_OPSYM(aref));
}

/* Continues the call of the running C function with the Ruby method `p`, whose
   name is `mid`: a `super` in the method looks up this name. What `alias` makes
   of a Ruby method is a proc without code, which holds the name and the proc of
   that method. mrb_exec_irep takes such a proc only when Ruby code made the
   call, and mruby calls the hooks from C. */
static mrb_value run_method(mrb_state *mrb, mrb_value self, mrb_sym mid, const struct RProc *p)
{
  while (MRB_PROC_ALIAS_P(p)) {
    mid = p->body.mid;
    p = p->upper;
  }
  mrb->c->ci->mid = mid;
  return mrb_exec_irep(mrb, self, p);
}

/* Takes the place of a `[]` of a script, which is the first value of its env */
static mrb_value compat_aref(mrb_state *mrb, mrb_value self)
{
  mrb_value method = mrb_proc_cfunc_env_get(mrb, 0);

  if (called_by_compiled_in_index_p(mrb)) {
    mrb_func_t core = core_aref(self, mrb->c->ci->stack[1]);

    if (core)
      return core(mrb, self);
  }
  return run_method(mrb, self, MRB_OPSYM(aref), mrb_proc_ptr(method));
}

/* Puts `func` in the place of the method `mid` that objects of the class `c`
   have, where it is defined, and the method in the env of `func`. The function
   `core` of mruby stays. */
static void wrap_method(mrb_state *mrb, struct RClass *c, mrb_sym mid, mrb_func_t func, mrb_func_t core)
{
  struct RClass *owner = c;
  mrb_method_t m = mrb_method_search_vm(mrb, &owner, mid);
  int ai = mrb_gc_arena_save(mrb);
  int visibility;
  struct RProc *p;
  mrb_value method;

  if (MRB_METHOD_UNDEF_P(m))
    return;
  if (MRB_METHOD_FUNC_P(m)) {
    if (MRB_METHOD_FUNC(m) == core)
      return;
    p = mrb_proc_new_cfunc(mrb, MRB_METHOD_FUNC(m));
    mrb_proc_set_cfunc_aspec(p, MRB_MT_ASPEC(m.flags));
    method = mrb_obj_value(p);
  } else {
    if (MRB_PROC_CFUNC_P(MRB_METHOD_PROC(m)) && MRB_PROC_CFUNC(MRB_METHOD_PROC(m)) == func)
      return;
    /* The String#[] of mruby-onig-regexp, which adds regular expressions to the
       one of mruby: it is for every String, and stays as it is. */
    if (owner == mrb->string_class && compiled_in_p(MRB_METHOD_PROC(m)))
      return;
    method = mrb_obj_value((void *)MRB_METHOD_PROC(m));
  }
  /* The table of a module is shared by the classes that include it. */
  if (owner->tt == MRB_TT_ICLASS)
    owner = owner->c;
  if (!mrb_frozen_p(owner)) {
    visibility = MRB_METHOD_VISIBILITY(m);
    MRB_METHOD_FROM_PROC(m, mrb_proc_new_cfunc_with_env(mrb, func, 1, &method));
    MRB_METHOD_SET_VISIBILITY(m, visibility);
    mrb_define_method_raw(mrb, owner, mid, m);
  }
  mrb_gc_arena_restore(mrb, ai);
}

void ngx_mruby_compat_guard_aref(mrb_state *mrb, struct RClass *c, enum mrb_vtype tt)
{
  mrb_func_t core = tt == MRB_TT_ARRAY    ? core_ary_aref
                    : tt == MRB_TT_HASH   ? core_hash_aref
                    : tt == MRB_TT_STRING ? core_str_aref
                                          : NULL;

  if (core) {
    wrap_method(mrb, c, MRB_OPSYM(aref), compat_aref, core);
  }
}

static mrb_bool first_arg_p(mrb_state *mrb, mrb_sym name)
{
  return mrb_get_argc(mrb) > 0 && mrb_symbol_p(mrb_get_argv(mrb)[0]) && mrb_symbol(mrb_get_argv(mrb)[0]) == name;
}

static void class_got_method(mrb_state *mrb, mrb_value self)
{
  if (first_arg_p(mrb, MRB_OPSYM(aref))) {
    ngx_mruby_compat_guard_aref(mrb, mrb_class_ptr(self), MRB_INSTANCE_TT(mrb_class_ptr(self)));
  }
}

/* Continues, as `super` does, with the method `mid` that comes after the
   running C function in the ancestors of `self`: the hook that a script defines
   for all classes or objects (Module#method_added,
   Object#singleton_method_added), or the one of mruby, which does nothing. The
   caller names the method: when a script calls the C function by an alias, the
   call info holds the alias name, and a `super` in the next method looks up the
   name of the call info. */
static mrb_value call_next_method(mrb_state *mrb, mrb_value self, mrb_sym mid)
{
  mrb_callinfo *ci = mrb->c->ci;
  struct RClass *c = mrb_vm_ci_target_class(ci);
  mrb_method_t m;

  if (!c || !c->super)
    return mrb_nil_value();
  c = c->super;
  m = mrb_method_search_vm(mrb, &c, mid);
  if (MRB_METHOD_UNDEF_P(m))
    return mrb_nil_value();
  mrb_vm_ci_target_class_set(ci, c);
  if (MRB_METHOD_FUNC_P(m)) {
    ci->mid = mid;
    return MRB_METHOD_FUNC(m)(mrb, self);
  }
  return run_method(mrb, self, mid, MRB_METHOD_PROC(m));
}

/* method_added of Array, Hash, String and their subclasses */
static mrb_value compat_method_added(mrb_state *mrb, mrb_value self)
{
  class_got_method(mrb, self);
  return call_next_method(mrb, self, MRB_SYM(method_added));
}

/* Takes the place of a `method_added` that a subclass defines for itself */
static mrb_value compat_own_method_added(mrb_state *mrb, mrb_value self)
{
  mrb_value method = mrb_proc_cfunc_env_get(mrb, 0);

  class_got_method(mrb, self);
  return run_method(mrb, self, MRB_SYM(method_added), mrb_proc_ptr(method));
}

/* singleton_method_added of these classes */
static mrb_value compat_class_singleton_method_added(mrb_state *mrb, mrb_value self)
{
  if (first_arg_p(mrb, MRB_SYM(method_added))) {
    wrap_method(mrb, mrb_class(mrb, self), MRB_SYM(method_added), compat_own_method_added, compat_method_added);
  }
  return call_next_method(mrb, self, MRB_SYM(singleton_method_added));
}

/* singleton_method_added of an Array, a Hash or a String */
static mrb_value compat_obj_singleton_method_added(mrb_state *mrb, mrb_value self)
{
  if (first_arg_p(mrb, MRB_OPSYM(aref))) {
    ngx_mruby_compat_guard_aref(mrb, mrb_class(mrb, self), mrb_type(self));
  }
  return call_next_method(mrb, self, MRB_SYM(singleton_method_added));
}

/* Kernel#method and Module#instance_method give the method of the script. */
static mrb_value script_method(mrb_state *mrb, mrb_value obj)
{
  mrb_value procval = mrb_iv_get(mrb, obj, MRB_SYM(_proc));

  if (mrb_proc_p(procval)) {
    struct RProc *p = mrb_proc_ptr(procval);

    if (MRB_PROC_CFUNC_P(p) && MRB_PROC_CFUNC(p) == compat_aref) {
      mrb_iv_set(mrb, obj, MRB_SYM(_proc), MRB_PROC_ENV(p)->stack[0]);
    }
  }
  return obj;
}

static mrb_value compat_obj_method(mrb_state *mrb, mrb_value self)
{
  return script_method(mrb, core_obj_method(mrb, self));
}

static mrb_value compat_mod_instance_method(mrb_state *mrb, mrb_value self)
{
  return script_method(mrb, core_mod_instance_method(mrb, self));
}

void ngx_mruby_compat_init_aref(mrb_state *mrb)
{
  struct RClass *classes[] = {mrb->array_class, mrb->hash_class, mrb->string_class};

  core_ary_aref = ngx_mruby_compat_func(mrb, mrb->array_class, MRB_OPSYM(aref));
  core_hash_aref = ngx_mruby_compat_func(mrb, mrb->hash_class, MRB_OPSYM(aref));
  core_str_aref = ngx_mruby_compat_func(mrb, mrb->string_class, MRB_OPSYM(aref));
  for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
    mrb_define_class_method_id(mrb, classes[i], MRB_SYM(method_added), compat_method_added, MRB_ARGS_REQ(1));
    mrb_define_class_method_id(mrb, classes[i], MRB_SYM(singleton_method_added), compat_class_singleton_method_added,
                               MRB_ARGS_REQ(1));
    mrb_define_method_id(mrb, classes[i], MRB_SYM(singleton_method_added), compat_obj_singleton_method_added,
                         MRB_ARGS_REQ(1));
  }
  core_obj_method = ngx_mruby_compat_func(mrb, mrb->kernel_module, MRB_SYM(method));
  if (core_obj_method) {
    mrb_define_method_id(mrb, mrb->kernel_module, MRB_SYM(method), compat_obj_method, MRB_ARGS_REQ(1));
  }
  core_mod_instance_method = ngx_mruby_compat_func(mrb, mrb->module_class, MRB_SYM(instance_method));
  if (core_mod_instance_method) {
    mrb_define_method_id(mrb, mrb->module_class, MRB_SYM(instance_method), compat_mod_instance_method, MRB_ARGS_REQ(1));
  }
}
