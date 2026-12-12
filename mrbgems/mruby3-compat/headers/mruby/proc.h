/*
** mruby/proc.h - the header of mruby, with methods that are always public
**
** This directory comes before mruby/include in the include path of the build
** (mrbgem.rake), so this file stands in front of the header of mruby.
**
** In mruby 3.3, `private` and `protected` did nothing. Since 3.4 the VM
** refuses to call a private or a protected method with a receiver. Every place
** that gives a method its visibility goes through MRB_SET_VISIBILITY_FLAGS();
** here it only keeps the mark "take the visibility of the scope", which
** mrb_define_method_raw() tests for, and makes every other method public. The
** VM still tests the flags and never finds them set.
*/

#include_next <mruby/proc.h>

#ifndef NGX_MRUBY_COMPAT_PROC_H
#define NGX_MRUBY_COMPAT_PROC_H

#undef MRB_SET_VISIBILITY_FLAGS
#define MRB_SET_VISIBILITY_FLAGS(f, v)                                                                                 \
  ((f) = (((f) & ~MRB_METHOD_VISIBILITY_MASK) |                                                                        \
          ((v) == MRB_METHOD_VDEFAULT_FL ? MRB_METHOD_VDEFAULT_FL : MRB_METHOD_PUBLIC_FL)))

#endif
