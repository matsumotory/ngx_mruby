/*
// ngx_http_mruby_debug.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

/*
// Nginx::Debug exposes the counters that the memory soak test (test/soak/)
// compares between samples. It exists only in builds compiled with
// -DNGX_MRUBY_DEBUG_STATS (the suite and soak builds). The default build.sh
// build does not define it, and this file then compiles to nothing. It is always
// listed in config: guarding it here keeps config free of a check on the
// compiler flags.
*/

#include "ngx_http_mruby_debug.h"

#ifdef NGX_MRUBY_DEBUG_STATS

#include "../common/ngx_mruby_fiber.h"
#include "ngx_http_mruby_core.h"

#include <mruby/array.h>
#include <mruby/hash.h>
#include <mruby/variable.h>

/*
// The global variable that mrb_gc_register() appends to in mruby 3.x and 4.0
// (GC_ROOT_SYM in mruby/src/gc.c). mruby 4.1 keeps the root set in
// mrb->gc.root instead and does not define this variable.
*/
#define NGX_MRB_DEBUG_GC_ROOT_NAME "_gc_root_"

/*
// The objects that ngx_mruby keeps from the GC, and the fibers among them:
// the objects registered with mrb_gc_register() and not yet unregistered,
// counted by the macros of ngx_http_mruby_debug.h, and the objects that
// ngx_mrb_gc_roots_add() stored in the holder of a state and
// ngx_mrb_gc_roots_remove() has not released (ngx_http_mruby_gc_roots.h), in
// every mrb_state of the process: the one of the http module and the one of
// the stream module.
// Signed, so that more unregistrations than registrations show as negative.
*/
static ngx_int_t ngx_mrb_debug_gc_root_count = 0;
static ngx_int_t ngx_mrb_debug_gc_root_fibers_count = 0;

void ngx_mrb_debug_gc_root_track(mrb_value obj, ngx_int_t n)
{
  /* mrb_gc_register() and mrb_gc_unregister() ignore immediate values */
  if (mrb_immediate_p(obj)) {
    return;
  }
  ngx_mrb_debug_gc_root_count += n;
  if (mrb_type(obj) == MRB_TT_FIBER) {
    ngx_mrb_debug_gc_root_fibers_count += n;
  }
}

/* The parentheses around the name call the mruby function, not the macro. */
void ngx_mrb_debug_gc_register(mrb_state *mrb, mrb_value obj)
{
  (mrb_gc_register)(mrb, obj);
  ngx_mrb_debug_gc_root_track(obj, 1);
}

void ngx_mrb_debug_gc_unregister(mrb_state *mrb, mrb_value obj)
{
  (mrb_gc_unregister)(mrb, obj);
  ngx_mrb_debug_gc_root_track(obj, -1);
}

static void ngx_mrb_debug_stats_set(mrb_state *mrb, mrb_value stats, const char *key, mrb_int value)
{
  mrb_hash_set(mrb, stats, mrb_symbol_value(mrb_intern_cstr(mrb, key)), mrb_int_value(mrb, value));
}

static mrb_value ngx_mrb_debug_stats(mrb_state *mrb, mrb_value self)
{
  mrb_value stats, root;
  mrb_int root_len = 0, root_fibers = 0, i;
  /* Read these before this method allocates any object. */
  mrb_int live = (mrb_int)mrb->gc.live;
  mrb_int arena_idx = (mrb_int)mrb->gc.arena_idx;

  root = mrb_gv_get(mrb, mrb_intern_lit(mrb, NGX_MRB_DEBUG_GC_ROOT_NAME));
  if (mrb_array_p(root)) {
    root_len = RARRAY_LEN(root);
    for (i = 0; i < root_len; i++) {
      if (mrb_type(RARRAY_PTR(root)[i]) == MRB_TT_FIBER) {
        root_fibers++;
      }
    }
  }

  stats = mrb_hash_new_capa(mrb, 9);
  ngx_mrb_debug_stats_set(mrb, stats, "gc_live", live);
  ngx_mrb_debug_stats_set(mrb, stats, "gc_root", (mrb_int)ngx_mrb_debug_gc_root_count);
  ngx_mrb_debug_stats_set(mrb, stats, "gc_root_fibers", (mrb_int)ngx_mrb_debug_gc_root_fibers_count);
  ngx_mrb_debug_stats_set(mrb, stats, "gc_arena_idx", arena_idx);
  ngx_mrb_debug_stats_set(mrb, stats, "timers", (mrb_int)ngx_mrb_fiber_debug_timers(NGX_MRB_FIBER_HTTP));
  /* the stream module's Nginx::Stream::Async.sleep timers, and its fibers in the GC root holder */
  ngx_mrb_debug_stats_set(mrb, stats, "stream_timers", (mrb_int)ngx_mrb_fiber_debug_timers(NGX_MRB_FIBER_STREAM));
  ngx_mrb_debug_stats_set(mrb, stats, "stream_fibers", (mrb_int)ngx_mrb_fiber_debug_held(NGX_MRB_FIBER_STREAM));
  /* mruby's own root set of this mrb_state, for as long as mruby keeps the array */
  if (mrb_array_p(root)) {
    ngx_mrb_debug_stats_set(mrb, stats, "gc_root_mruby", root_len);
    ngx_mrb_debug_stats_set(mrb, stats, "gc_root_fibers_mruby", root_fibers);
  }

  return stats;
}

static mrb_value ngx_mrb_debug_gc(mrb_state *mrb, mrb_value self)
{
  mrb_full_gc(mrb);
  return mrb_nil_value();
}

/*
// The memory of the request that the code runs for: the blocks of its pool
// (the first one included) and its large allocations that are not freed. A
// test compares two calls of the same request to tell whether the pool grew.
*/
static mrb_value ngx_mrb_debug_request_pool(mrb_state *mrb, mrb_value self)
{
  ngx_http_request_t *r = ngx_http_mrb_request(mrb, NGX_MRB_EXEC_HTTP_REQUEST, "Nginx::Debug.request_pool");
  ngx_pool_t *p;
  ngx_pool_large_t *l;
  mrb_int blocks = 0, large = 0;
  mrb_value stats;

  for (p = r->pool; p != NULL; p = p->d.next) {
    blocks++;
  }
  for (l = r->pool->large; l != NULL; l = l->next) {
    if (l->alloc != NULL) {
      large++;
    }
  }
  stats = mrb_hash_new_capa(mrb, 2);
  ngx_mrb_debug_stats_set(mrb, stats, "blocks", blocks);
  ngx_mrb_debug_stats_set(mrb, stats, "large", large);
  return stats;
}

void ngx_mrb_debug_class_init(mrb_state *mrb, struct RClass *class)
{
  struct RClass *class_debug;

  class_debug = mrb_define_class_under(mrb, class, "Debug", mrb->object_class);
  mrb_define_class_method(mrb, class_debug, "stats", ngx_mrb_debug_stats, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class_debug, "gc", ngx_mrb_debug_gc, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, class_debug, "request_pool", ngx_mrb_debug_request_pool, MRB_ARGS_NONE());
}

#endif /* NGX_MRUBY_DEBUG_STATS */
