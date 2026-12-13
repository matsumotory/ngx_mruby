/*
** proc.c - the names of the keywords and of the block in Proc#parameters and
** Method#parameters
**
** mruby 4.1 reads these names from the wrong places of the table of local
** variables: for { |e:, f: 1, **g, &h| } it names the keywords h and e.
** mruby 3.3 named them right with `**` and `&`, and not or wrong without.
*/

#include "compat.h"
#include <mruby/array.h>
#include <mruby/internal.h>
#include <mruby/irep.h>
#include <mruby/opcode.h>
#include <mruby/variable.h>

static mrb_func_t core_proc_parameters, core_method_parameters, core_unbound_parameters;

static void set_name(mrb_state *mrb, mrb_value entry, const mrb_irep *irep, int pos)
{
  if (pos < irep->nlocals - 1 && irep->lv[pos]) {
    mrb_ary_set(mrb, entry, 1, mrb_symbol_value(irep->lv[pos]));
  }
}

/* The code generator lays out the table as: the positional parameters, the
   one of `**` (when there is it or a keyword), an empty one, the one of `&`,
   and the keywords. */
static mrb_value name_parameters(mrb_state *mrb, mrb_value params, mrb_value procval)
{
  const struct RProc *proc;
  const mrb_irep *irep;
  mrb_aspec aspec;
  int pos;

  if (!mrb_proc_p(procval) || !mrb_array_p(params)) {
    return params;
  }
  proc = mrb_proc_ptr(procval);
  while (MRB_PROC_ALIAS_P(proc)) {
    proc = proc->upper;
    if (!proc)
      return params;
  }
  if (MRB_PROC_CFUNC_P(proc)) {
    return params;
  }
  irep = proc->body.irep;
  if (!irep || !irep->lv || *irep->iseq != OP_ENTER) {
    return params;
  }
  aspec = PEEK_W(irep->iseq + 1);
  pos = MRB_ASPEC_REQ(aspec) + MRB_ASPEC_OPT(aspec) + MRB_ASPEC_REST(aspec) + MRB_ASPEC_POST(aspec);
  pos += (MRB_ASPEC_KEY(aspec) || MRB_ASPEC_KDICT(aspec)) + 1 + MRB_ASPEC_BLOCK(aspec);
  for (mrb_int i = 0; i < RARRAY_LEN(params); i++) {
    mrb_value entry = RARRAY_PTR(params)[i];
    mrb_sym type = mrb_symbol(RARRAY_PTR(entry)[0]);

    if (type == MRB_SYM(key)) {
      set_name(mrb, entry, irep, pos++);
    } else if (type == MRB_SYM(block)) {
      set_name(mrb, entry, irep, pos - MRB_ASPEC_KEY(aspec) - 1);
    }
  }
  return params;
}

static mrb_value compat_proc_parameters(mrb_state *mrb, mrb_value self)
{
  return name_parameters(mrb, core_proc_parameters(mrb, self), self);
}

static mrb_value compat_method_parameters(mrb_state *mrb, mrb_value self)
{
  return name_parameters(mrb, core_method_parameters(mrb, self), mrb_iv_get(mrb, self, MRB_SYM(_proc)));
}

static mrb_value compat_unbound_parameters(mrb_state *mrb, mrb_value self)
{
  return name_parameters(mrb, core_unbound_parameters(mrb, self), mrb_iv_get(mrb, self, MRB_SYM(_proc)));
}

static void replace_parameters(mrb_state *mrb, struct RClass *c, mrb_func_t *core, mrb_func_t func)
{
  *core = ngx_mruby_compat_func(mrb, c, MRB_SYM(parameters));
  if (*core) {
    mrb_define_method_id(mrb, c, MRB_SYM(parameters), func, MRB_ARGS_NONE());
  }
}

void ngx_mruby_compat_init_proc(mrb_state *mrb)
{
  replace_parameters(mrb, mrb->proc_class, &core_proc_parameters, compat_proc_parameters);
  if (mrb_class_defined_id(mrb, MRB_SYM(Method))) {
    replace_parameters(mrb, mrb_class_get_id(mrb, MRB_SYM(Method)), &core_method_parameters, compat_method_parameters);
  }
  if (mrb_class_defined_id(mrb, MRB_SYM(UnboundMethod))) {
    replace_parameters(mrb, mrb_class_get_id(mrb, MRB_SYM(UnboundMethod)), &core_unbound_parameters,
                       compat_unbound_parameters);
  }
}
