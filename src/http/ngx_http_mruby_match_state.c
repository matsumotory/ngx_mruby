/*
// ngx_http_mruby_match_state.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_http_mruby_match_state.h"

#include "ngx_http_mruby_gc_roots.h"

#include <mruby/array.h>
#include <mruby/class.h>
#include <mruby/error.h>
#include <mruby/internal.h>
#include <mruby/variable.h>

/* The elements of the Array of a record. */
enum {
  NGX_MRB_MATCH_STATE_MATCH = 0,  /* $~ */
  NGX_MRB_MATCH_STATE_STATUS,     /* $? */
  NGX_MRB_MATCH_STATE_LAST_MATCH, /* Regexp.last_match */
  NGX_MRB_MATCH_STATE_LEN
};

/* The global variables that mruby-onig-regexp sets with $~ on a match. */
#define NGX_MRB_MATCH_STATE_COPIES 13

static const char *ngx_mrb_match_state_copy_names[NGX_MRB_MATCH_STATE_COPIES] = {
    "$&", "$`", "$'", "$+", "$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9"};

/*
// What one mrb_state needs, in a list with one entry for the state of the
// http module and one for the state of the stream module (two more for a
// while when nginx reads a new configuration), as ngx_http_mruby_core.c keeps
// the GC root holders.
*/
typedef struct ngx_mrb_match_state_conf_s {
  mrb_state *mrb;
  // the Regexp class of mruby-onig-regexp, or NULL when the Regexp of the
  // build is another one or there is none. It is kept from the GC, so that a
  // script that removes the constants Regexp and OnigRegexp leaves no pointer
  // to a class that is gone.
  struct RClass *regexp;
  mrb_sym last_match;
  mrb_sym copies[NGX_MRB_MATCH_STATE_COPIES];
  // [$~, $?] of the code that runs now: the values of the virtual global
  // variables. An Array of the GC root holder that no script can reach.
  mrb_value live;
  // the record whose values are live now: that of the handler that runs,
  // NULL outside a handler
  ngx_mrb_match_state_t *current;
  // a script, a gem or a child process has set $~, $? or Regexp.last_match
  // (through the methods below) since the values were put in place
  unsigned dirty : 1;
  // Regexp.set_global_variables is false: a match then sets
  // Regexp.last_match and nothing that marks the values dirty, so each run
  // reads the instance variable
  unsigned watch : 1;
  // the Regexp of the build is another one, such as mruby's own mruby-regexp,
  // which keeps $~ in the scope that matched (ngx_mrb_match_state_clear_frame)
  unsigned frame_match : 1;
  struct ngx_mrb_match_state_conf_s *next;
} ngx_mrb_match_state_conf_t;

struct ngx_mrb_match_state_rec_s {
  // NULL once the cleanup of the pool has freed the slot
  mrb_state *mrb;
  mrb_int slot;
  // [$~, $?, Regexp.last_match]
  mrb_value ary;
  // while orphan is set: the request (or session) and its generation, for
  // ngx_mrb_match_state_adopt
  void *owner;
  ngx_uint_t generation;
  // no module context points to the record (ngx_mrb_match_state_move)
  unsigned orphan : 1;
};

// The records of this process that wait for the next module context of their
// request (ngx_mrb_match_state_adopt looks in the pool only when one does).
static ngx_uint_t ngx_mrb_match_state_orphans = 0;

static ngx_mrb_match_state_conf_t *ngx_mrb_match_state_list = NULL;
static ngx_mrb_match_state_conf_t *ngx_mrb_match_state_last = NULL;

static ngx_mrb_match_state_conf_t *ngx_mrb_match_state_find(mrb_state *mrb)
{
  ngx_mrb_match_state_conf_t *conf;

  if (ngx_mrb_match_state_last != NULL && ngx_mrb_match_state_last->mrb == mrb) {
    return ngx_mrb_match_state_last;
  }
  for (conf = ngx_mrb_match_state_list; conf != NULL; conf = conf->next) {
    if (conf->mrb == mrb) {
      ngx_mrb_match_state_last = conf;
      return conf;
    }
  }
  return NULL;
}

static void ngx_mrb_match_state_forget(mrb_state *mrb)
{
  ngx_mrb_match_state_conf_t **p, *conf;

  ngx_mrb_match_state_last = NULL;
  for (p = &ngx_mrb_match_state_list; (conf = *p) != NULL; p = &conf->next) {
    if (conf->mrb == mrb) {
      *p = conf->next;
      mrb_free(mrb, conf);
      return;
    }
  }
}

/*
// The virtual global variables $~ and $?. mrb_ary_set raises nothing on the
// Array of live values: it has these elements, no script can reach it to
// freeze it, and it shares its memory with no other Array.
*/

static mrb_value ngx_mrb_match_state_get(mrb_state *mrb, int i)
{
  ngx_mrb_match_state_conf_t *conf = ngx_mrb_match_state_find(mrb);

  return conf == NULL ? mrb_nil_value() : RARRAY_PTR(conf->live)[i];
}

static void ngx_mrb_match_state_set(mrb_state *mrb, int i, mrb_value v)
{
  ngx_mrb_match_state_conf_t *conf = ngx_mrb_match_state_find(mrb);

  if (conf != NULL) {
    mrb_ary_set(mrb, conf->live, i, v);
    conf->dirty = 1;
  }
}

static mrb_value ngx_mrb_match_state_get_match(mrb_state *mrb)
{
  return ngx_mrb_match_state_get(mrb, NGX_MRB_MATCH_STATE_MATCH);
}

static void ngx_mrb_match_state_set_match(mrb_state *mrb, mrb_value v)
{
  ngx_mrb_match_state_set(mrb, NGX_MRB_MATCH_STATE_MATCH, v);
}

static mrb_value ngx_mrb_match_state_get_status(mrb_state *mrb)
{
  return ngx_mrb_match_state_get(mrb, NGX_MRB_MATCH_STATE_STATUS);
}

static void ngx_mrb_match_state_set_status(mrb_state *mrb, mrb_value v)
{
  ngx_mrb_match_state_set(mrb, NGX_MRB_MATCH_STATE_STATUS, v);
}

/*
// $&, $1 and the like, which mruby-onig-regexp sets with $~ on each match. No
// compiled code reads them: the compiler of mruby 4.1 reads $1 and the others
// from $~. They are removed only where the gem removes them, because to remove
// them after each match would cost more than the match.
*/
static void ngx_mrb_match_state_remove_copies(mrb_state *mrb, ngx_mrb_match_state_conf_t *conf)
{
  int i;

  for (i = 0; i < NGX_MRB_MATCH_STATE_COPIES; i++) {
    mrb_gv_remove(mrb, conf->copies[i]);
  }
}

typedef struct {
  ngx_mrb_match_state_conf_t *conf;
  mrb_value v[NGX_MRB_MATCH_STATE_LEN];
  // the slot of the Array that ngx_mrb_match_state_new made
  mrb_int slot;
} ngx_mrb_match_state_values_t;

static mrb_value ngx_mrb_match_state_new(mrb_state *mrb, void *data)
{
  ngx_mrb_match_state_values_t *values = data;
  mrb_value ary = mrb_ary_new_from_values(mrb, NGX_MRB_MATCH_STATE_LEN, values->v);

  /* hidden from ObjectSpace.each_object, as the GC root holder is, so that no
     script can freeze it */
  mrb_obj_ptr(ary)->c = NULL;
  /* the holder may grow, which can raise */
  values->slot = ngx_mrb_gc_roots_add(mrb, ary);
  return ary;
}

static void ngx_mrb_match_state_cleanup(void *data)
{
  ngx_mrb_match_state_rec_t *rec = data;

  if (rec->orphan) {
    rec->orphan = 0;
    ngx_mrb_match_state_orphans--;
  }
  if (rec->mrb != NULL) {
    ngx_mrb_gc_roots_remove(rec->mrb, rec->slot);
    rec->mrb = NULL;
  }
}

// Whether the module context points to a record whose Array holds values.
static ngx_flag_t ngx_mrb_match_state_has(ngx_mrb_match_state_t *ms)
{
  return ms != NULL && ms->rec != NULL && ms->rec->mrb != NULL;
}

/*
// Moves the live values to the record ms, or drops them when ms is NULL, and
// leaves them nil. When nothing set them since they were put in place, and
// the record has none, they are nil, and nothing is read.
//
// It runs outside Ruby code, where an exception ends the process, and raises
// nothing: mrb_ary_set raises nothing on these Arrays, mrb_gv_remove
// allocates nothing, mrb_obj_iv_set_force needs no memory for a variable
// that exists, which it does when it holds a value that is not nil, and also
// writes to a Regexp that a script has frozen, and the one allocation runs
// under mrb_protect_error.
*/
static void ngx_mrb_match_state_save(mrb_state *mrb, ngx_mrb_match_state_conf_t *conf, ngx_mrb_match_state_t *ms,
                                     mrb_value *keep)
{
  ngx_mrb_match_state_values_t values;
  ngx_mrb_match_state_rec_t *rec;
  ngx_pool_cleanup_t *cln;
  struct RObject *exc;
  mrb_value ary;
  mrb_bool raised;
  int ai, i;

  if (!conf->dirty && !conf->watch && !ngx_mrb_match_state_has(ms)) {
    return;
  }

  values.v[NGX_MRB_MATCH_STATE_MATCH] = RARRAY_PTR(conf->live)[NGX_MRB_MATCH_STATE_MATCH];
  values.v[NGX_MRB_MATCH_STATE_STATUS] = RARRAY_PTR(conf->live)[NGX_MRB_MATCH_STATE_STATUS];
  values.v[NGX_MRB_MATCH_STATE_LAST_MATCH] =
      conf->regexp != NULL ? mrb_obj_iv_get(mrb, (struct RObject *)conf->regexp, conf->last_match) : mrb_nil_value();

  if (ngx_mrb_match_state_has(ms)) {
    for (i = 0; i < NGX_MRB_MATCH_STATE_LEN; i++) {
      mrb_ary_set(mrb, ms->rec->ary, i, values.v[i]);
    }
  } else if (ms != NULL && ms->pool != NULL &&
             !(mrb_nil_p(values.v[0]) && mrb_nil_p(values.v[1]) && mrb_nil_p(values.v[2]))) {
    /* The live values keep the values from the GC while the Array is made.
       The record comes with the cleanup, whose handler stays NULL until the
       record holds a slot. */
    cln = ngx_pool_cleanup_add(ms->pool, sizeof(ngx_mrb_match_state_rec_t));
    if (cln != NULL) {
      rec = cln->data;
      ngx_memzero(rec, sizeof(ngx_mrb_match_state_rec_t));
      values.conf = conf;
      values.slot = NGX_MRB_GC_ROOTS_NONE;
      exc = mrb->exc;
      /* the allocation can run the GC: the arena of the caller keeps the
         value of the handler */
      if (keep != NULL) {
        mrb_gc_protect(mrb, *keep);
      }
      ai = mrb_gc_arena_save(mrb);
      ary = mrb_protect_error(mrb, ngx_mrb_match_state_new, &values, &raised);
      mrb->exc = exc;
      if (!raised && values.slot != NGX_MRB_GC_ROOTS_NONE) {
        rec->mrb = mrb;
        rec->slot = values.slot;
        rec->ary = ary;
        cln->handler = ngx_mrb_match_state_cleanup;
        ms->rec = rec;
      }
      mrb_gc_arena_restore(mrb, ai);
    }
  }

  mrb_ary_set(mrb, conf->live, NGX_MRB_MATCH_STATE_MATCH, mrb_nil_value());
  mrb_ary_set(mrb, conf->live, NGX_MRB_MATCH_STATE_STATUS, mrb_nil_value());
  if (!mrb_nil_p(values.v[NGX_MRB_MATCH_STATE_LAST_MATCH])) {
    mrb_obj_iv_set_force(mrb, (struct RObject *)conf->regexp, conf->last_match, mrb_nil_value());
  }
  conf->dirty = 0;
}

static mrb_value ngx_mrb_match_state_put(mrb_state *mrb, void *data)
{
  ngx_mrb_match_state_values_t *values = data;
  ngx_mrb_match_state_conf_t *conf = values->conf;

  mrb_obj_iv_set_force(mrb, (struct RObject *)conf->regexp, conf->last_match,
                       values->v[NGX_MRB_MATCH_STATE_LAST_MATCH]);
  return mrb_nil_value();
}

/*
// Puts the values of the record ms in place of the live values, which are
// nil. The instance variable may need memory, when a script has removed it,
// so it is written under mrb_protect_error; without that memory, the handler
// goes on without Regexp.last_match.
*/
static void ngx_mrb_match_state_restore(mrb_state *mrb, ngx_mrb_match_state_conf_t *conf, ngx_mrb_match_state_t *ms)
{
  ngx_mrb_match_state_values_t values;
  struct RObject *exc;
  mrb_bool raised;
  int ai;

  if (!ngx_mrb_match_state_has(ms)) {
    return;
  }
  mrb_ary_set(mrb, conf->live, NGX_MRB_MATCH_STATE_MATCH, RARRAY_PTR(ms->rec->ary)[NGX_MRB_MATCH_STATE_MATCH]);
  mrb_ary_set(mrb, conf->live, NGX_MRB_MATCH_STATE_STATUS, RARRAY_PTR(ms->rec->ary)[NGX_MRB_MATCH_STATE_STATUS]);
  values.v[NGX_MRB_MATCH_STATE_LAST_MATCH] = RARRAY_PTR(ms->rec->ary)[NGX_MRB_MATCH_STATE_LAST_MATCH];
  if (conf->regexp == NULL || mrb_nil_p(values.v[NGX_MRB_MATCH_STATE_LAST_MATCH])) {
    return;
  }
  values.conf = conf;
  exc = mrb->exc;
  ai = mrb_gc_arena_save(mrb);
  mrb_protect_error(mrb, ngx_mrb_match_state_put, &values, &raised);
  mrb_gc_arena_restore(mrb, ai);
  mrb->exc = exc;
}

/*
// mruby-regexp keeps $~ in the scope that matched (mrb_vm_svar_set). The
// scopes of a handler are in its fiber. The Ruby code that nginx runs outside
// a request (mrb_toplevel_run) runs in the first frame of the root context,
// which stays. mrb_vm_run, which starts each such run in that frame, leaves
// the container of special variables of the frame to the scope of the run
// before, which the blocks and procs written at the top level of that run
// keep: they read and write $~ in that container also when a handler calls
// them later. A block or proc made in a method or a class body keeps the $~ of
// that scope instead, which nothing here clears.
// ngx_mrb_match_state_init gives the frame its container before any code
// runs, so that all these scopes share one container.
//
// This sets $~ in that container to nil: after the code outside a request
// (ngx_mrb_match_state_drop) and when a handler that runs outside the Ruby
// code of another handler ends or waits (ngx_mrb_match_state_leave), so that
// each of these runs starts with nil there. When code is still on the frames
// of the root context, nothing is cleared: the code that ended had a frame of
// its own. mrb_vm_svar_set writes nil without allocating, and raises nothing.
*/
static void ngx_mrb_match_state_clear_frame(mrb_state *mrb)
{
  if (mrb->c == mrb->root_c && mrb->c->ci == mrb->c->cibase) {
    mrb_vm_svar_set(mrb, MRB_SVAR_BACKREF, mrb_nil_value());
  }
}

ngx_mrb_match_state_t *ngx_mrb_match_state_enter(mrb_state *mrb, ngx_mrb_match_state_t *ms)
{
  ngx_mrb_match_state_conf_t *conf = ngx_mrb_match_state_find(mrb);
  ngx_mrb_match_state_t *prev;

  if (conf == NULL) {
    return ms;
  }
  prev = conf->current;
  if (prev == ms) {
    return prev;
  }
  conf->current = ms;
  /* prev is set only inside the Ruby code of another handler */
  if (prev != NULL) {
    ngx_mrb_match_state_save(mrb, conf, prev, NULL);
  }
  ngx_mrb_match_state_restore(mrb, conf, ms);

  return prev;
}

void ngx_mrb_match_state_leave(mrb_state *mrb, ngx_mrb_match_state_t *ms, ngx_mrb_match_state_t *prev, mrb_value *keep)
{
  ngx_mrb_match_state_conf_t *conf;

  if (prev == ms) {
    return;
  }
  conf = ngx_mrb_match_state_find(mrb);
  if (conf == NULL) {
    return;
  }
  conf->current = prev;
  if (conf->frame_match && prev == NULL) {
    ngx_mrb_match_state_clear_frame(mrb);
  }
  /* a handler that set none of the values, of a request that has none */
  if (!conf->dirty && !conf->watch && !ngx_mrb_match_state_has(ms) && prev == NULL) {
    return;
  }
  ngx_mrb_match_state_save(mrb, conf, ms, keep);
  ngx_mrb_match_state_restore(mrb, conf, prev);
}

void ngx_mrb_match_state_drop(mrb_state *mrb)
{
  ngx_mrb_match_state_conf_t *conf = ngx_mrb_match_state_find(mrb);

  if (conf != NULL && conf->current == NULL) {
    ngx_mrb_match_state_save(mrb, conf, NULL, NULL);
    if (conf->frame_match) {
      ngx_mrb_match_state_clear_frame(mrb);
    }
  }
}

void ngx_mrb_match_state_move(ngx_mrb_match_state_t *from, ngx_mrb_match_state_t *to, void *owner,
                              ngx_uint_t generation)
{
  ngx_mrb_match_state_rec_t *rec = from->rec;

  if (to != NULL) {
    to->pool = from->pool;
    to->rec = rec;
    return;
  }
  if (rec == NULL || rec->mrb == NULL) {
    return;
  }
  rec->owner = owner;
  rec->generation = generation;
  if (!rec->orphan) {
    rec->orphan = 1;
    ngx_mrb_match_state_orphans++;
  }
}

void ngx_mrb_match_state_adopt(ngx_mrb_match_state_t *ms, ngx_pool_t *pool, void *owner, ngx_uint_t generation)
{
  ngx_mrb_match_state_rec_t *rec;
  ngx_pool_cleanup_t *cln;

  if (ngx_mrb_match_state_orphans == 0) {
    return;
  }
  for (cln = pool->cleanup; cln != NULL; cln = cln->next) {
    if (cln->handler != ngx_mrb_match_state_cleanup) {
      continue;
    }
    rec = cln->data;
    if (rec->orphan && rec->owner == owner && rec->generation == generation) {
      rec->orphan = 0;
      ngx_mrb_match_state_orphans--;
      ms->rec = rec;
      return;
    }
  }
}

ngx_flag_t ngx_mrb_match_state_remove(mrb_state *mrb, mrb_sym sym)
{
  ngx_mrb_match_state_conf_t *conf = ngx_mrb_match_state_find(mrb);

  if (conf == NULL) {
    return 0;
  }
  if (sym == mrb_intern_lit(mrb, "$?")) {
    ngx_mrb_match_state_set(mrb, NGX_MRB_MATCH_STATE_STATUS, mrb_nil_value());
    return 1;
  }
  if (conf->regexp != NULL && sym == mrb_intern_lit(mrb, "$~")) {
    ngx_mrb_match_state_set(mrb, NGX_MRB_MATCH_STATE_MATCH, mrb_nil_value());
    return 1;
  }
  return 0;
}

/*
// The methods of mruby-onig-regexp that write these values other than by a
// match. The gem's Regexp.clear_global_variables and
// Regexp.set_global_variables= remove $~, which would remove the virtual
// variable, and its Regexp.last_match= writes the instance variable without
// setting $~. A script sees them do what those of the gem do.
*/

static mrb_value ngx_mrb_match_state_f_set_last_match(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_match_state_conf_t *conf = ngx_mrb_match_state_find(mrb);
  mrb_value match = mrb_get_arg1(mrb);

  mrb_obj_iv_set(mrb, (struct RObject *)conf->regexp, conf->last_match, match);
  conf->dirty = 1;
  return match;
}

static void ngx_mrb_match_state_clear_variables(mrb_state *mrb, ngx_mrb_match_state_conf_t *conf)
{
  ngx_mrb_match_state_set(mrb, NGX_MRB_MATCH_STATE_MATCH, mrb_nil_value());
  ngx_mrb_match_state_remove_copies(mrb, conf);
}

static mrb_value ngx_mrb_match_state_f_clear_global_variables(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_match_state_clear_variables(mrb, ngx_mrb_match_state_find(mrb));
  return self;
}

static mrb_value ngx_mrb_match_state_f_set_global_variables(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_match_state_conf_t *conf = ngx_mrb_match_state_find(mrb);
  mrb_value ret = mrb_bool_value(mrb_test(mrb_get_arg1(mrb)));

  mrb_obj_iv_set(mrb, (struct RObject *)conf->regexp, mrb_intern_lit(mrb, "@set_global_variables"), ret);
  conf->watch = !mrb_test(ret);
  ngx_mrb_match_state_clear_variables(mrb, conf);
  return ret;
}

/*
// Looks the symbols and the class up, defines the virtual variables and the
// methods, and keeps the class, the symbols and the Array of the live values
// from the GC in an Array of the GC root holder for as long as the state:
// mruby 4.1 frees the symbols that no object refers to.
*/
static mrb_value ngx_mrb_match_state_setup(mrb_state *mrb, void *data)
{
  ngx_mrb_match_state_conf_t *conf = data;
  struct RClass *regexp;
  mrb_value kept, nils[2];
  mrb_sym match, status;
  int i;

  match = mrb_intern_lit(mrb, "$~");
  status = mrb_intern_lit(mrb, "$?");
  conf->last_match = mrb_intern_lit(mrb, "@last_match");
  for (i = 0; i < NGX_MRB_MATCH_STATE_COPIES; i++) {
    conf->copies[i] = mrb_intern_static(mrb, ngx_mrb_match_state_copy_names[i], 2);
  }
  if (mrb_class_defined(mrb, "OnigRegexp") && mrb_class_defined(mrb, "Regexp")) {
    regexp = mrb_class_get(mrb, "OnigRegexp");
    if (mrb_class_get(mrb, "Regexp") == regexp) {
      conf->regexp = regexp;
    }
  }
  conf->frame_match = conf->regexp == NULL && mrb_class_defined(mrb, "Regexp");

  nils[0] = mrb_nil_value();
  nils[1] = mrb_nil_value();
  conf->live = mrb_ary_new_from_values(mrb, 2, nils);
  mrb_obj_ptr(conf->live)->c = NULL;

  kept = mrb_ary_new_capa(mrb, NGX_MRB_MATCH_STATE_COPIES + 5);
  mrb_obj_ptr(kept)->c = NULL;
  mrb_ary_push(mrb, kept, conf->live);
  if (conf->regexp != NULL) {
    mrb_ary_push(mrb, kept, mrb_obj_value(conf->regexp));
  }
  mrb_ary_push(mrb, kept, mrb_symbol_value(match));
  mrb_ary_push(mrb, kept, mrb_symbol_value(status));
  mrb_ary_push(mrb, kept, mrb_symbol_value(conf->last_match));
  for (i = 0; i < NGX_MRB_MATCH_STATE_COPIES; i++) {
    mrb_ary_push(mrb, kept, mrb_symbol_value(conf->copies[i]));
  }
  if (ngx_mrb_gc_roots_add(mrb, kept) == NGX_MRB_GC_ROOTS_NONE) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to keep the class of regular expressions from the GC");
  }

  mrb_gv_define_virtual(mrb, status, ngx_mrb_match_state_get_status, ngx_mrb_match_state_set_status);
  if (conf->regexp != NULL) {
    mrb_gv_define_virtual(mrb, match, ngx_mrb_match_state_get_match, ngx_mrb_match_state_set_match);
    /* as the gem defines them: the last two for the class and its instances */
    mrb_define_class_method(mrb, conf->regexp, "last_match=", ngx_mrb_match_state_f_set_last_match, MRB_ARGS_REQ(1));
    mrb_define_module_function(mrb, conf->regexp, "set_global_variables=", ngx_mrb_match_state_f_set_global_variables,
                               MRB_ARGS_REQ(1));
    mrb_define_module_function(mrb, conf->regexp, "clear_global_variables",
                               ngx_mrb_match_state_f_clear_global_variables, MRB_ARGS_NONE());
    conf->watch =
        !mrb_test(mrb_obj_iv_get(mrb, (struct RObject *)conf->regexp, mrb_intern_lit(mrb, "@set_global_variables")));
  }
  /* The container of the first frame of the root context
     (ngx_mrb_match_state_clear_frame): the first value that is not nil makes
     it, and it stays when the value is nil again. No Ruby code runs here, so
     the frames above the first one, if any, are those of C functions, which
     have no special variables of their own. */
  if (conf->frame_match && mrb->c == mrb->root_c) {
    mrb_vm_svar_set(mrb, MRB_SVAR_BACKREF, mrb_true_value());
    mrb_vm_svar_set(mrb, MRB_SVAR_BACKREF, mrb_nil_value());
  }
  return mrb_nil_value();
}

ngx_int_t ngx_mrb_match_state_init(mrb_state *mrb)
{
  ngx_mrb_match_state_conf_t *conf;
  mrb_bool raised;
  int ai;

  if (ngx_mrb_match_state_find(mrb) != NULL) {
    return NGX_OK;
  }
  conf = mrb_malloc_simple(mrb, sizeof(ngx_mrb_match_state_conf_t));
  if (conf == NULL) {
    return NGX_ERROR;
  }
  ngx_memzero(conf, sizeof(ngx_mrb_match_state_conf_t));
  conf->mrb = mrb;
  conf->live = mrb_nil_value();

  /* in the list first: the setters of the virtual variables look it up */
  conf->next = ngx_mrb_match_state_list;
  ngx_mrb_match_state_list = conf;
  ngx_mrb_match_state_last = NULL;

  ai = mrb_gc_arena_save(mrb);
  mrb_protect_error(mrb, ngx_mrb_match_state_setup, conf, &raised);
  mrb_gc_arena_restore(mrb, ai);
  if (raised) {
    ngx_mrb_match_state_forget(mrb);
    return NGX_ERROR;
  }
  mrb_state_atexit(mrb, ngx_mrb_match_state_forget);

  return NGX_OK;
}
