/*
** mruby.h - the header of mruby, for gems that were written for mruby 3.3
**
** This directory comes before mruby/include in the include path of the build.
** NGX_MRUBY_COMPAT_GEM is defined for the gems that are not in mruby's own
** tree (mrbgem.rake); for mruby and its gems nothing changes.
*/

#include_next <mruby.h>

#if defined(NGX_MRUBY_COMPAT_GEM) && !defined(NGX_MRUBY_COMPAT_MRUBY_H)
#define NGX_MRUBY_COMPAT_MRUBY_H

/* mruby 3.3 compared the number of the arguments with the declaration of a C
   function only for MRB_ARGS_NONE(), and mrb_get_args() in the function checked
   the rest. mruby 4.1 compares it for every declaration, so a function whose
   declaration does not agree with what it reads raises ArgumentError.
   While the build looks for symbols, these names are macros of mruby. */
#ifndef MRB_PRESYM_SCANNING
#define NGX_MRUBY_ASPEC(aspec) ((aspec) == MRB_ARGS_NONE() ? MRB_ARGS_NONE() : MRB_ARGS_ANY())

#define mrb_define_method(mrb, c, name, func, aspec)                                                                   \
  (mrb_define_method)((mrb), (c), (name), (func), NGX_MRUBY_ASPEC(aspec))
#define mrb_define_method_id(mrb, c, mid, func, aspec)                                                                 \
  (mrb_define_method_id)((mrb), (c), (mid), (func), NGX_MRUBY_ASPEC(aspec))
#define mrb_define_class_method(mrb, c, name, func, aspec)                                                             \
  (mrb_define_class_method)((mrb), (c), (name), (func), NGX_MRUBY_ASPEC(aspec))
#define mrb_define_class_method_id(mrb, c, mid, func, aspec)                                                           \
  (mrb_define_class_method_id)((mrb), (c), (mid), (func), NGX_MRUBY_ASPEC(aspec))
#define mrb_define_singleton_method(mrb, o, name, func, aspec)                                                         \
  (mrb_define_singleton_method)((mrb), (o), (name), (func), NGX_MRUBY_ASPEC(aspec))
#define mrb_define_singleton_method_id(mrb, o, mid, func, aspec)                                                       \
  (mrb_define_singleton_method_id)((mrb), (o), (mid), (func), NGX_MRUBY_ASPEC(aspec))
#define mrb_define_module_function(mrb, c, name, func, aspec)                                                          \
  (mrb_define_module_function)((mrb), (c), (name), (func), NGX_MRUBY_ASPEC(aspec))
#define mrb_define_module_function_id(mrb, c, mid, func, aspec)                                                        \
  (mrb_define_module_function_id)((mrb), (c), (mid), (func), NGX_MRUBY_ASPEC(aspec))

#endif /* MRB_PRESYM_SCANNING */

/* Names of mruby 3.3 for the flag `frozen` of an object */
#define MRB_FROZEN_P(o) ((o)->frozen)
#define MRB_SET_FROZEN_FLAG(o) ((o)->frozen = 1)
#define MRB_UNSET_FROZEN_FLAG(o) ((o)->frozen = 0)

#endif
