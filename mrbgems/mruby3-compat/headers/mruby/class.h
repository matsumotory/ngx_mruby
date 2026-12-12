/*
** mruby/class.h - the header of mruby, with methods that are always public
**
** The methods that mruby and its gems declare in C tables carry
** MRB_MT_PRIVATE. See mruby/proc.h in this directory.
*/

#include_next <mruby/class.h>

#ifndef NGX_MRUBY_COMPAT_CLASS_H
#define NGX_MRUBY_COMPAT_CLASS_H

#undef MRB_MT_PRIVATE
#define MRB_MT_PRIVATE MRB_MT_PUBLIC

#endif
