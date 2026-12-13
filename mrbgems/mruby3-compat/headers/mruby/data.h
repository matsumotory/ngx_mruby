/*
** mruby/data.h - the header of mruby, for gems that were written for mruby 3.3
**
** See mruby.h in the directory above.
*/

#include_next <mruby/data.h>

#if defined(NGX_MRUBY_COMPAT_GEM) && !defined(NGX_MRUBY_COMPAT_DATA_H)
#define NGX_MRUBY_COMPAT_DATA_H

#include <mruby/class.h>

/* mruby 4.1 raises "allocation failure of <class>" when an object that wraps C
   data gets a class without MRB_SET_INSTANCE_TT(klass, MRB_TT_DATA), which
   mruby 3.3 let pass. The class is declared so before its first object. */
static inline struct RData *ngx_mruby_data_object_alloc(mrb_state *mrb, struct RClass *klass, void *ptr,
                                                        const mrb_data_type *type)
{
  if (MRB_INSTANCE_TT(klass) == MRB_TT_OBJECT || MRB_INSTANCE_TT(klass) == MRB_TT_FALSE) {
    MRB_SET_INSTANCE_TT(klass, MRB_TT_DATA);
  }
  return mrb_data_object_alloc(mrb, klass, ptr, type);
}

#define mrb_data_object_alloc(mrb, klass, ptr, type) ngx_mruby_data_object_alloc((mrb), (klass), (ptr), (type))

#endif
