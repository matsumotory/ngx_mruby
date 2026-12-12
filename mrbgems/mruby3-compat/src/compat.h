/*
** compat.h - shared by the sources of mruby3-compat
*/

#ifndef NGX_MRUBY_MRUBY3_COMPAT_H
#define NGX_MRUBY_MRUBY3_COMPAT_H

#include <mruby.h>
#include <mruby/class.h>
#include <mruby/proc.h>

void ngx_mruby_compat_init_aref(mrb_state *mrb);
void ngx_mruby_compat_init_array(mrb_state *mrb);
void ngx_mruby_compat_init_inspect(mrb_state *mrb);
void ngx_mruby_compat_init_module(mrb_state *mrb);
void ngx_mruby_compat_init_numeric(mrb_state *mrb);
void ngx_mruby_compat_init_proc(mrb_state *mrb);
void ngx_mruby_compat_init_random(mrb_state *mrb);
void ngx_mruby_compat_init_string(mrb_state *mrb);

/* The C function that a method of mruby has when this gem is initialized, for
   a method here that calls it. NULL when the build has no such method, or when
   it is written in Ruby. The functions are the same in every mrb_state. */
mrb_func_t ngx_mruby_compat_func(mrb_state *mrb, struct RClass *c, mrb_sym mid);

/* Called when `c`, the class of Arrays, Hashes or Strings (as `tt` says) or of
   one of them, may have got a `[]`: see aref.c. Does nothing for another `tt`. */
void ngx_mruby_compat_guard_aref(mrb_state *mrb, struct RClass *c, enum mrb_vtype tt);

#endif
