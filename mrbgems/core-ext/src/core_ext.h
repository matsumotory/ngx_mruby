/*
** core_ext.h - shared by the sources of core-ext
**
** See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_MRUBY_CORE_EXT_H
#define NGX_MRUBY_CORE_EXT_H

#include <mruby.h>
#include <mruby/class.h>
#include <mruby/proc.h>

/* The C function that the instances of c have for mid when the gem is
   initialized, or NULL when they have none or the method is written in Ruby.
   The functions are the same in every mrb_state. */
mrb_func_t core_ext_func(mrb_state *mrb, struct RClass *c, mrb_sym mid);

void core_ext_init_arguments(mrb_state *mrb);
void core_ext_init_aref(mrb_state *mrb);
void core_ext_init_parameters(mrb_state *mrb);

#endif
