/*
** aref.c - the methods of Array, Hash and String do not call a [] that a
** script defines
**
** Many methods of these classes are Ruby code in mruby, which reads an element
** with self[key] or other[key] (Array#each, Hash#fetch, Hash#merge with a
** block). For an object whose class defines a [] of its own, that code calls
** this []. In Ruby, these methods read the element without calling a method,
** so what a [] returns does not change their results, and a [] can call them,
** as in `def [](k); fetch(k.downcase) { nil }; end` of a subclass of Hash.
**
** So when a class, a module or an object gets a [], core_ext_aref takes its
** place. Called by an index expression in the Ruby code of these methods, it
** reads the element with the function of mruby. For every other caller, such
** as a script or the Ruby code of another gem, it goes on with the [] of the
** script. An Array, a Hash or a String whose class defines no [] is read by
** the instructions of the VM, as without this file.
**
** A module that gets its [] after a class has included it is not found, and
** its [] is called as before.
**
** See Copyright Notice in ngx_http_mruby_module.c
*/

#include "core_ext.h"
#include <mruby/array.h>
#include <mruby/internal.h>
#include <mruby/irep.h>
#include <mruby/opcode.h>
#include <mruby/presym.h>
#include <mruby/variable.h>

static mrb_func_t core_include, core_prepend, core_extend, core_method, core_singleton_method, core_instance_method;

/* The [] of mruby for the objects of the type tt, which the VM keeps, or NULL */
static mrb_func_t core_aref(mrb_state *mrb, enum mrb_vtype tt)
{
  switch (tt) {
  case MRB_TT_ARRAY:
    return mrb->idx_builtin[MRB_IDX_OP_ARY_AREF].as.func;
  case MRB_TT_HASH:
    return mrb->idx_builtin[MRB_IDX_OP_HASH_AREF].as.func;
  case MRB_TT_STRING:
    return mrb->idx_builtin[MRB_IDX_OP_STR_AREF].as.func;
  default:
    return NULL;
  }
}

/* Whether p is Ruby code that is compiled into the build: mrbc writes it as
   constant data, and what the compiler makes when nginx runs is not. */
static mrb_bool compiled_in_p(const struct RProc *p)
{
  return !MRB_PROC_CFUNC_P(p) && !MRB_PROC_ALIAS_P(p) && (p->body.irep->flags & MRB_IREP_STATIC) == MRB_IREP_STATIC;
}

/* Whether p is such code of a method of Array, Hash, String, Range, Kernel or
   a module that Array includes (Enumerable). The code of other classes is that
   of a library: there, obj[key] calls the [] of the object in Ruby as well. */
static mrb_bool core_method_p(mrb_state *mrb, const struct RProc *p)
{
  const struct RClass *c, *a;

  if (!compiled_in_p(p)) {
    return FALSE;
  }
  c = MRB_PROC_TARGET_CLASS(p);
  if (c == NULL) {
    return FALSE;
  }
  if (c->tt == MRB_TT_ICLASS) {
    c = c->c;
  }
  if (c == mrb->array_class || c == mrb->hash_class || c == mrb->string_class || c == mrb->range_class ||
      c == mrb->kernel_module) {
    return TRUE;
  }
  for (a = mrb->array_class->super; a != NULL && a != mrb->object_class; a = a->super) {
    if (a->tt == MRB_TT_ICLASS && a->c == c) {
      return TRUE;
    }
  }
  return FALSE;
}

/* Whether obj[key] in the code of such a method made the call that runs now */
static mrb_bool called_by_core_index_p(mrb_state *mrb)
{
  const mrb_callinfo *ci = mrb->c->ci, *caller = ci - 1;
  const mrb_irep *irep;
  const mrb_code *pc;
  ptrdiff_t reg, off;

  if (ci == mrb->c->cibase || ci->cci != 0 || ci->n != 1 || ci->kw || caller->proc == NULL ||
      !core_method_p(mrb, caller->proc)) {
    return FALSE;
  }
  /* The code pointer of the caller is behind the instruction and its operands,
     the first of which is the register of the receiver. self[key] is compiled
     to SSEND, the other ones to GETIDX and, when the key is 0, GETIDX0. */
  irep = caller->proc->body.irep;
  pc = caller->pc;
  off = pc - irep->iseq;
  reg = ci->stack - caller->stack;
  return (off >= 2 && pc[-2] == OP_GETIDX && pc[-1] == reg) || (off >= 3 && pc[-3] == OP_GETIDX0 && pc[-2] == reg) ||
         (off >= 4 && (pc[-4] == OP_SSEND || pc[-4] == OP_SEND) && pc[-3] == reg && pc[-1] == 1 &&
          pc[-2] < irep->slen && irep->syms[pc[-2]] == MRB_OPSYM(aref));
}

/* Continues the call of the running C function with the Ruby method p, whose
   name is mid: a super in the method looks up this name. What alias makes of a
   Ruby method is a proc without code, which holds the name and the proc of that
   method. mrb_exec_irep takes such a proc only when Ruby code made the call,
   and mruby calls the hooks from C. */
static mrb_value run_method(mrb_state *mrb, mrb_value self, mrb_sym mid, const struct RProc *p)
{
  while (MRB_PROC_ALIAS_P(p)) {
    mid = p->body.mid;
    p = p->upper;
  }
  mrb->c->ci->mid = mid;
  return mrb_exec_irep(mrb, self, p);
}

/* Takes the place of the [] of a script, which is the first value of its env */
static mrb_value core_ext_aref(mrb_state *mrb, mrb_value self)
{
  mrb_value method = mrb_proc_cfunc_env_get(mrb, 0);

  if (called_by_core_index_p(mrb)) {
    mrb_func_t core = core_aref(mrb, mrb_type(self));

    if (core != NULL) {
      return core(mrb, self);
    }
  }
  return run_method(mrb, self, MRB_OPSYM(aref), mrb_proc_ptr(method));
}

/* Puts func in the place of the method mid that the objects of the class c
   have, where it is defined, with the method in its env. A method that is the
   function core of mruby stays. */
static void wrap_method(mrb_state *mrb, struct RClass *c, mrb_sym mid, mrb_func_t func, mrb_func_t core)
{
  struct RClass *owner = c;
  mrb_method_t m = mrb_method_search_vm(mrb, &owner, mid);
  int ai = mrb_gc_arena_save(mrb);
  int visibility;
  struct RProc *p;
  mrb_value method;

  if (MRB_METHOD_UNDEF_P(m)) {
    return;
  }
  if (MRB_METHOD_FUNC_P(m)) {
    if (MRB_METHOD_FUNC(m) == core) {
      return;
    }
    p = mrb_proc_new_cfunc(mrb, MRB_METHOD_FUNC(m));
    mrb_proc_set_cfunc_aspec(p, MRB_MT_ASPEC(m.flags));
    method = mrb_obj_value(p);
  } else {
    if (MRB_PROC_CFUNC_P(MRB_METHOD_PROC(m)) && MRB_PROC_CFUNC(MRB_METHOD_PROC(m)) == func) {
      return;
    }
    /* The String#[] of mruby-onig-regexp, which adds regular expressions to
       the one of mruby, is for every String, and stays. */
    if (owner == mrb->string_class && compiled_in_p(MRB_METHOD_PROC(m))) {
      return;
    }
    method = mrb_obj_value((void *)MRB_METHOD_PROC(m));
  }
  /* The classes that include a module share the methods of the module. */
  if (owner->tt == MRB_TT_ICLASS) {
    owner = owner->c;
  }
  if (!mrb_frozen_p(owner)) {
    visibility = MRB_METHOD_VISIBILITY(m);
    MRB_METHOD_FROM_PROC(m, mrb_proc_new_cfunc_with_env(mrb, func, 1, &method));
    MRB_METHOD_SET_VISIBILITY(m, visibility);
    mrb_define_method_raw(mrb, owner, mid, m);
  }
  mrb_gc_arena_restore(mrb, ai);
}

/* Called when c, the class of objects of the type tt, may have got a [] */
static void guard_aref(mrb_state *mrb, struct RClass *c, enum mrb_vtype tt)
{
  mrb_func_t core = core_aref(mrb, tt);

  if (core != NULL) {
    wrap_method(mrb, c, MRB_OPSYM(aref), core_ext_aref, core);
  }
}

static void guard_instances(mrb_state *mrb, mrb_value klass)
{
  if (mrb_class_p(klass)) {
    guard_aref(mrb, mrb_class_ptr(klass), MRB_INSTANCE_TT(mrb_class_ptr(klass)));
  }
}

static mrb_bool first_arg_p(mrb_state *mrb, mrb_sym name)
{
  return mrb_get_argc(mrb) > 0 && mrb_symbol_p(mrb_get_argv(mrb)[0]) && mrb_symbol(mrb_get_argv(mrb)[0]) == name;
}

/* Continues, as super does, with the method mid that comes after the running
   C function in the ancestors of self: the hook that a script defines for all
   classes or objects (Module#method_added, Object#singleton_method_added), or
   the one of mruby, which does nothing. */
static mrb_value call_next_method(mrb_state *mrb, mrb_value self, mrb_sym mid)
{
  mrb_callinfo *ci = mrb->c->ci;
  struct RClass *c = mrb_vm_ci_target_class(ci);
  mrb_method_t m;

  if (c == NULL || c->super == NULL) {
    return mrb_nil_value();
  }
  c = c->super;
  m = mrb_method_search_vm(mrb, &c, mid);
  if (MRB_METHOD_UNDEF_P(m)) {
    return mrb_nil_value();
  }
  mrb_vm_ci_target_class_set(ci, c);
  if (MRB_METHOD_FUNC_P(m)) {
    ci->mid = mid;
    return MRB_METHOD_FUNC(m)(mrb, self);
  }
  return run_method(mrb, self, mid, MRB_METHOD_PROC(m));
}

/* method_added of Array, Hash, String and their subclasses */
static mrb_value core_ext_method_added(mrb_state *mrb, mrb_value self)
{
  if (first_arg_p(mrb, MRB_OPSYM(aref))) {
    guard_instances(mrb, self);
  }
  return call_next_method(mrb, self, MRB_SYM(method_added));
}

/* Takes the place of a method_added that such a class defines for itself */
static mrb_value core_ext_own_method_added(mrb_state *mrb, mrb_value self)
{
  mrb_value method = mrb_proc_cfunc_env_get(mrb, 0);

  if (first_arg_p(mrb, MRB_OPSYM(aref))) {
    guard_instances(mrb, self);
  }
  return run_method(mrb, self, MRB_SYM(method_added), mrb_proc_ptr(method));
}

/* singleton_method_added of these classes */
static mrb_value core_ext_class_singleton_method_added(mrb_state *mrb, mrb_value self)
{
  if (first_arg_p(mrb, MRB_SYM(method_added))) {
    wrap_method(mrb, mrb_class(mrb, self), MRB_SYM(method_added), core_ext_own_method_added, core_ext_method_added);
  }
  return call_next_method(mrb, self, MRB_SYM(singleton_method_added));
}

/* singleton_method_added of an Array, a Hash or a String */
static mrb_value core_ext_obj_singleton_method_added(mrb_state *mrb, mrb_value self)
{
  if (first_arg_p(mrb, MRB_OPSYM(aref))) {
    guard_aref(mrb, mrb_class(mrb, self), mrb_type(self));
  }
  return call_next_method(mrb, self, MRB_SYM(singleton_method_added));
}

/* The modules of include, prepend and extend can have a []. */

static mrb_value core_ext_include(mrb_state *mrb, mrb_value self)
{
  mrb_value v = core_include(mrb, self);

  guard_instances(mrb, self);
  return v;
}

static mrb_value core_ext_prepend(mrb_state *mrb, mrb_value self)
{
  mrb_value v = core_prepend(mrb, self);

  guard_instances(mrb, self);
  return v;
}

static mrb_value core_ext_extend(mrb_state *mrb, mrb_value self)
{
  mrb_value v = core_extend(mrb, self);

  guard_aref(mrb, mrb_class(mrb, self), mrb_type(self));
  return v;
}

/* Kernel#method, #singleton_method and Module#instance_method give the method
   of the script. */
static mrb_value script_method(mrb_state *mrb, mrb_value obj)
{
  mrb_value procval = mrb_iv_get(mrb, obj, MRB_SYM(_proc));

  if (mrb_proc_p(procval)) {
    const struct RProc *p = mrb_proc_ptr(procval);

    if (MRB_PROC_CFUNC_P(p) && MRB_PROC_CFUNC(p) == core_ext_aref) {
      mrb_iv_set(mrb, obj, MRB_SYM(_proc), MRB_PROC_ENV(p)->stack[0]);
    }
  }
  return obj;
}

static mrb_value core_ext_method(mrb_state *mrb, mrb_value self)
{
  return script_method(mrb, core_method(mrb, self));
}

static mrb_value core_ext_singleton_method(mrb_state *mrb, mrb_value self)
{
  return script_method(mrb, core_singleton_method(mrb, self));
}

static mrb_value core_ext_instance_method(mrb_state *mrb, mrb_value self)
{
  return script_method(mrb, core_instance_method(mrb, self));
}

static void replace(mrb_state *mrb, struct RClass *c, mrb_sym mid, mrb_func_t *core, mrb_func_t func, mrb_aspec aspec)
{
  *core = core_ext_func(mrb, c, mid);
  if (*core != NULL) {
    mrb_define_method_id(mrb, c, mid, func, aspec);
  }
}

void core_ext_init_aref(mrb_state *mrb)
{
  struct RClass *classes[] = {mrb->array_class, mrb->hash_class, mrb->string_class};
  struct RClass *kernel = mrb->kernel_module, *module = mrb->module_class;

  for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
    struct RClass *singleton = mrb_class_ptr(mrb_singleton_class(mrb, mrb_obj_value(classes[i])));

    /* private, as the hooks of mruby are */
    mrb_define_private_method_id(mrb, singleton, MRB_SYM(method_added), core_ext_method_added, MRB_ARGS_REQ(1));
    mrb_define_private_method_id(mrb, singleton, MRB_SYM(singleton_method_added), core_ext_class_singleton_method_added,
                                 MRB_ARGS_REQ(1));
    mrb_define_private_method_id(mrb, classes[i], MRB_SYM(singleton_method_added), core_ext_obj_singleton_method_added,
                                 MRB_ARGS_REQ(1));
  }
  replace(mrb, module, MRB_SYM(include), &core_include, core_ext_include, MRB_ARGS_ANY());
  replace(mrb, module, MRB_SYM(prepend), &core_prepend, core_ext_prepend, MRB_ARGS_ANY());
  replace(mrb, kernel, MRB_SYM(extend), &core_extend, core_ext_extend, MRB_ARGS_ANY());
  /* with the gem mruby-method */
  replace(mrb, kernel, MRB_SYM(method), &core_method, core_ext_method, MRB_ARGS_REQ(1));
  replace(mrb, kernel, MRB_SYM(singleton_method), &core_singleton_method, core_ext_singleton_method, MRB_ARGS_REQ(1));
  replace(mrb, module, MRB_SYM(instance_method), &core_instance_method, core_ext_instance_method, MRB_ARGS_REQ(1));
}
