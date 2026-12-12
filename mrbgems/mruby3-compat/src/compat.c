/*
** compat.c - the behavior of mruby 3.3 for the scripts of ngx_mruby 2.x
**
** The methods are defined once, when the mrb_state is opened. They replace
** those of mruby and its gems in the same classes, so a script that defines
** one of them again replaces it as before. README.md lists them.
*/

#include "compat.h"

mrb_func_t ngx_mruby_compat_func(mrb_state *mrb, struct RClass *c, mrb_sym mid)
{
  mrb_method_t m = mrb_method_search_vm(mrb, &c, mid);

  if (MRB_METHOD_UNDEF_P(m) || !MRB_METHOD_FUNC_P(m)) {
    return NULL;
  }
  return MRB_METHOD_FUNC(m);
}

void mrb_mruby3_compat_gem_init(mrb_state *mrb)
{
  ngx_mruby_compat_init_aref(mrb);
  ngx_mruby_compat_init_array(mrb);
  ngx_mruby_compat_init_inspect(mrb);
  ngx_mruby_compat_init_module(mrb);
  ngx_mruby_compat_init_numeric(mrb);
  ngx_mruby_compat_init_proc(mrb);
  ngx_mruby_compat_init_random(mrb);
  ngx_mruby_compat_init_string(mrb);
}

void mrb_mruby3_compat_gem_final(mrb_state *mrb)
{
  (void)mrb;
}
