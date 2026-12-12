/*
// v2_compat.c - initialization of the gem v2-compat
//
// See Copyright Notice in src/http/ngx_http_mruby_module.c
*/

#include "v2_compat.h"

#include <mruby/class.h>
#include <mruby/proc.h>
#include <mruby/variable.h>

/* mruby 4.1 raises ArgumentError when a C function gets another number of
 * arguments than its declaration says; before, only a declaration of no
 * arguments was checked. mruby-acme-client declares OpenSSL::PKey::RSA#export
 * (to_pem is its alias) with -1, which reads as 62 arguments or more.
 * Declare the same function again with the two optional arguments that it
 * takes. */
static void v2_declare_rsa_export(mrb_state *mrb)
{
  struct RClass *c, *rsa;
  mrb_method_t m;

  if (!mrb_class_defined(mrb, "OpenSSL")) {
    return;
  }
  c = mrb_module_get(mrb, "OpenSSL");
  if (!mrb_const_defined_at(mrb, mrb_obj_value(c), mrb_intern_lit(mrb, "PKey"))) {
    return;
  }
  c = mrb_module_get_under(mrb, c, "PKey");
  if (!mrb_class_defined_under(mrb, c, "RSA")) {
    return;
  }
  rsa = c = mrb_class_get_under(mrb, c, "RSA");
  m = mrb_method_search_vm(mrb, &c, mrb_intern_lit(mrb, "export"));
  if (MRB_METHOD_UNDEF_P(m) || !MRB_METHOD_CFUNC_P(m)) {
    return;
  }
  mrb_define_method(mrb, rsa, "export", MRB_METHOD_CFUNC(m), MRB_ARGS_OPT(2));
  mrb_define_alias(mrb, rsa, "to_pem", "export");
}

void mrb_v2_compat_gem_init(mrb_state *mrb)
{
  v2_process_init(mrb);
  v2_declare_rsa_export(mrb);
}

void mrb_v2_compat_gem_final(mrb_state *mrb)
{
}
