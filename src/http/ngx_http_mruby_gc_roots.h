/*
// ngx_http_mruby_gc_roots.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_HTTP_MRUBY_GC_ROOTS_H
#define NGX_HTTP_MRUBY_GC_ROOTS_H

#include <ngx_config.h>
#include <ngx_core.h>

#include <mruby.h>

/*
// The objects that ngx_mruby keeps from the GC while C code holds them, for
// example the fiber of a handler while nginx can resume it. Each mrb_state
// of the http module and of the stream module has one holder: an Array that
// is registered with mrb_gc_register() once, when the state is opened, and
// stays registered until mrb_close(). An object is kept by storing it in a
// slot of the Array, and released by freeing the slot, so a request does
// not call mrb_gc_register() or mrb_gc_unregister() at all. A free slot
// holds the Integer index of the next free slot (-1 for none), and freed
// slots are taken again before the Array grows, so the Array is as long as
// the largest number of objects held at the same time.
//
// ngx_mrb_gc_roots_init() returns NGX_ERROR when the holder cannot be made.
// ngx_mrb_gc_roots_add() returns the slot, or -1 when the object could not
// be stored (an immediate value needs no slot and also gets -1);
// ngx_mrb_gc_roots_get() returns the object of a slot that it returned, and
// ngx_mrb_gc_roots_remove() frees such a slot, and ignores -1.
*/
#define NGX_MRB_GC_ROOTS_NONE ((mrb_int)-1)

ngx_int_t ngx_mrb_gc_roots_init(mrb_state *mrb);
mrb_int ngx_mrb_gc_roots_add(mrb_state *mrb, mrb_value obj);
mrb_value ngx_mrb_gc_roots_get(mrb_state *mrb, mrb_int slot);
void ngx_mrb_gc_roots_remove(mrb_state *mrb, mrb_int slot);

/*
// Makes the heap of the state grow when it has no free slot, as it did up to
// mruby 4.0. Call it right after mrb_open().
//
// When no slot of the heap is free, mruby 4.1 runs a full GC, and adds a page
// of 1024 objects only when that frees none (mruby commit c009f1633, made to
// bound the heap of small fixed-arena targets). The heap then stays a few
// hundred objects larger than what the scripts keep, so a full GC runs again
// after a few hundred allocations, and each marks every object. With a Hash
// of 200000 Strings kept, 1,000,000 short Strings took 2.4 s instead of
// 0.09 s with these settings, and building the Hash 0.24 s instead of 0.03 s
// (the mruby of mruby/ built alone, with its default build_config.rb).
//
// With auto_step off, an allocation adds a page at once, and debt_limit makes
// it run the same incremental GC as before when as many objects have been
// allocated as were alive after the last one (interval_ratio). GC.start and
// the settings that Ruby code can change work as usual.
*/
static ngx_inline void ngx_mrb_gc_settings(mrb_state *mrb)
{
  mrb->gc.auto_step = FALSE;
  mrb->gc.debt_limit = 1;
}

/*
// The other condition of mruby 4.1 for a GC, which an allocation does not test
// in this mode: the memory behind the objects, such as the bytes of Strings.
// A few objects can hold much of it, for example the bodies of requests. It is
// tested before a handler runs: after GC.malloc_threshold bytes (16 MB), and
// 128 bytes for each object alive, so that the cost of the GC stays small
// against that of the allocations.
*/
static ngx_inline void ngx_mrb_gc_check_memory(mrb_state *mrb)
{
  mrb_gc *gc = &mrb->gc;

  if (gc->malloc_increase >= gc->malloc_threshold && gc->malloc_threshold > 0 &&
      gc->malloc_increase - gc->malloc_threshold >= gc->live * 128) {
    mrb_full_gc(mrb);
  }
}

#endif // NGX_HTTP_MRUBY_GC_ROOTS_H
