/*
// rsa_export.c - OpenSSL::PKey::RSA#export of mruby-acme-client on mruby 4.1
//
// See Copyright Notice in src/http/ngx_http_mruby_module.c
//
// mruby 4.1 raises ArgumentError when a C function gets another number of
// arguments than its declaration says; mruby 3.3 checked only a declaration
// of no arguments. mruby-acme-client declares export (to_pem is its alias)
// with -1, which reads as 62 arguments or more, so every call would raise.
// The same function is declared again with the two optional arguments that it
// takes.
*/

#include <mruby.h>
#include <mruby/class.h>
#include <mruby/proc.h>

void mrb_auto_ssl_gem_init(mrb_state *mrb)
{
  struct RClass *pkey, *rsa, *owner;
  mrb_method_t export;

  pkey = mrb_module_get_under(mrb, mrb_module_get(mrb, "OpenSSL"), "PKey");
  rsa = owner = mrb_class_get_under(mrb, pkey, "RSA");
  export = mrb_method_search_vm(mrb, &owner, mrb_intern_lit(mrb, "export"));
  if (MRB_METHOD_UNDEF_P(export) || !MRB_METHOD_CFUNC_P(export)) {
    return;
  }
  mrb_define_method(mrb, rsa, "export", MRB_METHOD_CFUNC(export), MRB_ARGS_OPT(2));
  mrb_define_alias(mrb, rsa, "to_pem", "export");
}

void mrb_auto_ssl_gem_final(mrb_state *mrb)
{
}
