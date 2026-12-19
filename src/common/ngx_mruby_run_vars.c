/*
// ngx_mruby_run_vars.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_mruby_run_vars.h"

#include "../http/ngx_http_mruby_debug.h" // with NGX_MRUBY_DEBUG_STATS, counts the mrb_gc_register() calls
#include "ngx_mruby_exec.h"

#include <mruby/array.h>
#include <mruby/class.h>
#include <mruby/error.h>
#include <mruby/internal.h>
#include <mruby/proc.h>
#include <mruby/variable.h>

/* The elements of the Array of a run. */
enum {
  NGX_MRB_RUN_VARS_MATCH = 0,  /* $~ */
  NGX_MRB_RUN_VARS_LAST_MATCH, /* Regexp.last_match */
  NGX_MRB_RUN_VARS_STATUS,     /* $? */
  NGX_MRB_RUN_VARS_LEN
};

static const char *ngx_mrb_run_vars_copies[NGX_MRB_RUN_VARS_COPIES] = {"$&", "$`", "$'", "$+", "$1", "$2", "$3",
                                                                       "$4", "$5", "$6", "$7", "$8", "$9"};

static ngx_mrb_run_vars_t *ngx_mrb_run_vars_of(mrb_state *mrb)
{
  return &((ngx_mrb_exec_holder_t *)mrb->ud)->vars;
}

/*
// What a match wrote to the instance variable since ngx_mrb_run_vars_clear: a
// MatchData, or nil for a match that failed. false when there was no match
// since then. mruby-onig-regexp writes no other value, and the methods below
// replace those of the gem that read it.
*/
static mrb_value ngx_mrb_run_vars_matched(mrb_state *mrb, ngx_mrb_run_vars_t *vars)
{
  if (!vars->matched) {
    return mrb_false_value();
  }
  return mrb_obj_iv_get(mrb, (struct RObject *)vars->regexp, vars->last_match);
}

/*
// Takes matched, the value that ngx_mrb_run_vars_matched returned, out of the
// instance variable.
//
// It is called outside Ruby code as well, where an exception ends the
// process, and raises none: mrb_obj_iv_set_force also writes to a class that a
// script has frozen, and needs no memory for a variable that exists. Only a
// script that removes the variable makes it read as nil without existing.
*/
static void ngx_mrb_run_vars_clear(mrb_state *mrb, ngx_mrb_run_vars_t *vars, mrb_value matched)
{
  struct RObject *regexp = (struct RObject *)vars->regexp;

  if (mrb_false_p(matched) || (mrb_nil_p(matched) && !mrb_obj_iv_defined(mrb, regexp, vars->last_match))) {
    return;
  }
  mrb_obj_iv_set_force(mrb, regexp, vars->last_match, mrb_false_value());
}

static mrb_value ngx_mrb_run_vars_new(mrb_state *mrb, void *data)
{
  ngx_mrb_run_vars_t *vars = data;
  mrb_value nils[NGX_MRB_RUN_VARS_LEN], ary;
  int i;

  for (i = 0; i < NGX_MRB_RUN_VARS_LEN; i++) {
    nils[i] = mrb_nil_value();
  }
  ary = mrb_ary_new_from_values(mrb, NGX_MRB_RUN_VARS_LEN, nils);
  /* hidden from ObjectSpace.each_object, as the GC root holder is, so that no
     script can freeze it */
  mrb_obj_ptr(ary)->c = NULL;
  vars->live = ngx_mrb_gc_roots_add(mrb, ary);
  if (vars->live == NGX_MRB_GC_ROOTS_NONE) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to keep the last match of the handler from the GC");
  }

  return mrb_nil_value();
}

/*
// Moves matched to the Array of the run, which exists. mrb_ary_set raises
// nothing here: the Array has these elements, is not frozen and shares its
// memory with no other Array.
*/
static void ngx_mrb_run_vars_keep(mrb_state *mrb, ngx_mrb_run_vars_t *vars, mrb_value matched)
{
  mrb_value ary;

  if (!mrb_false_p(matched)) {
    ary = ngx_mrb_gc_roots_get(mrb, vars->live);
    mrb_ary_set(mrb, ary, NGX_MRB_RUN_VARS_LAST_MATCH, matched);
    if (vars->set_global_variables) {
      mrb_ary_set(mrb, ary, NGX_MRB_RUN_VARS_MATCH, matched);
    }
  }
  ngx_mrb_run_vars_clear(mrb, vars, matched);
}

static mrb_value ngx_mrb_run_vars_get(mrb_state *mrb, int i)
{
  ngx_mrb_run_vars_t *vars = ngx_mrb_run_vars_of(mrb);

  return vars->live < 0 ? mrb_nil_value() : mrb_ary_entry(ngx_mrb_gc_roots_get(mrb, vars->live), i);
}

/* Called from Ruby code, and raises when the Array cannot be made. */
static void ngx_mrb_run_vars_set(mrb_state *mrb, int i, mrb_value v)
{
  ngx_mrb_run_vars_t *vars = ngx_mrb_run_vars_of(mrb);
  int ai = mrb_gc_arena_save(mrb);

  if (vars->live < 0) {
    ngx_mrb_run_vars_new(mrb, vars);
  }
  ngx_mrb_run_vars_keep(mrb, vars, ngx_mrb_run_vars_matched(mrb, vars));
  mrb_ary_set(mrb, ngx_mrb_gc_roots_get(mrb, vars->live), i, v);
  mrb_gc_arena_restore(mrb, ai);
}

/* $~ */
static mrb_value ngx_mrb_run_vars_get_match(mrb_state *mrb)
{
  ngx_mrb_run_vars_t *vars = ngx_mrb_run_vars_of(mrb);
  mrb_value matched = ngx_mrb_run_vars_matched(mrb, vars);

  if (!mrb_false_p(matched) && vars->set_global_variables) {
    return matched;
  }
  return ngx_mrb_run_vars_get(mrb, NGX_MRB_RUN_VARS_MATCH);
}

static void ngx_mrb_run_vars_set_match(mrb_state *mrb, mrb_value v)
{
  ngx_mrb_run_vars_set(mrb, NGX_MRB_RUN_VARS_MATCH, v);
  ngx_mrb_run_vars_of(mrb)->copied = 1;
}

/* $? */
static mrb_value ngx_mrb_run_vars_get_status(mrb_state *mrb)
{
  return ngx_mrb_run_vars_get(mrb, NGX_MRB_RUN_VARS_STATUS);
}

static void ngx_mrb_run_vars_set_status(mrb_state *mrb, mrb_value v)
{
  ngx_mrb_run_vars_set(mrb, NGX_MRB_RUN_VARS_STATUS, v);
}

/* mrb_gv_remove allocates nothing and raises nothing. */
static void ngx_mrb_run_vars_remove_copies(mrb_state *mrb, ngx_mrb_run_vars_t *vars)
{
  int i;

  if (!vars->copied) {
    return;
  }
  for (i = 0; i < NGX_MRB_RUN_VARS_COPIES; i++) {
    mrb_gv_remove(mrb, vars->copies[i]);
  }
  vars->copied = 0;
}

/*
// The next two functions run outside Ruby code, where an exception would
// abort the process. Everything that they call is one of: a read, which
// raises nothing; ngx_mrb_run_vars_clear, ngx_mrb_run_vars_keep and
// ngx_mrb_run_vars_remove_copies, whose comments say why they raise nothing;
// ngx_mrb_gc_roots_remove, which writes an Integer to an element that the
// Array of the holder has; and mrb_protect_error around the allocation.
*/

void ngx_mrb_run_vars_drop(mrb_state *mrb, ngx_mrb_run_vars_t *vars)
{
  if (vars->matched) {
    ngx_mrb_run_vars_clear(mrb, vars, ngx_mrb_run_vars_matched(mrb, vars));
    vars->matched = vars->unhooked;
  }
  if (vars->live != NGX_MRB_RUN_VARS_NONE) {
    ngx_mrb_gc_roots_remove(mrb, vars->live);
    vars->live = NGX_MRB_RUN_VARS_NONE;
    ngx_mrb_run_vars_remove_copies(mrb, vars);
  }
}

mrb_int ngx_mrb_run_vars_take(mrb_state *mrb, ngx_mrb_run_vars_t *vars)
{
  mrb_value matched = ngx_mrb_run_vars_matched(mrb, vars);
  mrb_int live;
  mrb_bool raised;
  int ai;

  if (vars->live < 0 && mrb_test(matched)) {
    /* Without memory for the Array, the run goes on without its last match. */
    ai = mrb_gc_arena_save(mrb);
    mrb_protect_error(mrb, ngx_mrb_run_vars_new, vars, &raised);
    mrb_gc_arena_restore(mrb, ai);
  }
  if (vars->live >= 0) {
    ngx_mrb_run_vars_keep(mrb, vars, matched);
  } else {
    ngx_mrb_run_vars_clear(mrb, vars, matched);
  }
  live = vars->live;
  vars->live = NGX_MRB_RUN_VARS_NONE;
  vars->matched = vars->unhooked;
  ngx_mrb_run_vars_remove_copies(mrb, vars);

  return live;
}

/*
// The special variables that mruby keeps for a frame ($~ of mruby-regexp,
// and $_), for a run outside Ruby code. Such a run starts on the first frame
// of the mrb_state, or a C function that it calls does: the code of a hook and
// of the SSL handshake handler runs there, and a method written in C, which
// has no scope of its own, reads and writes those of that frame. They would
// stay there after the run. Between two such runs, a block that the top level
// of a hook or of the SSL handshake handler made writes them too when a
// handler calls it, because the block takes the special variables of the
// frame where it was made. So they are cleared before and after the run.
// Clearing the pointer leaves the container to the GC; mrb_ci_svar_set
// neither allocates nor raises when it clears.
*/
static void ngx_mrb_run_vars_end_frame(mrb_state *mrb)
{
  struct mrb_context *c = mrb->root_c;

  if (mrb_ci_svar(c, c->cibase) != NULL) {
    mrb_ci_svar_set(mrb, c, c->cibase, NULL);
  }
}

void ngx_mrb_toplevel_run(mrb_state *mrb, const struct RProc *proc)
{
  if (mrb->jmp == NULL) {
    ngx_mrb_run_vars_end_frame(mrb);
  }
  mrb_toplevel_run(mrb, proc);
  ngx_mrb_run_vars_end(mrb);
  if (mrb->jmp == NULL) {
    ngx_mrb_run_vars_end_frame(mrb);
  }
}

mrb_value ngx_mrb_protect(mrb_state *mrb, mrb_protect_error_func *body, void *data, mrb_bool *raised)
{
  mrb_value v;

  if (mrb->jmp == NULL) {
    ngx_mrb_run_vars_end_frame(mrb);
  }
  v = mrb_protect_error(mrb, body, data, raised);
  if (mrb->jmp == NULL) {
    ngx_mrb_run_vars_end(mrb);
    ngx_mrb_run_vars_end_frame(mrb);
  }
  return v;
}

ngx_flag_t ngx_mrb_run_vars_remove(mrb_state *mrb, mrb_sym sym)
{
  ngx_mrb_run_vars_t *vars = ngx_mrb_run_vars_of(mrb);

  if (sym == mrb_intern_lit(mrb, "$~") && vars->regexp != NULL) {
    if (!mrb_nil_p(ngx_mrb_run_vars_get_match(mrb))) {
      ngx_mrb_run_vars_set(mrb, NGX_MRB_RUN_VARS_MATCH, mrb_nil_value());
    }
    return 1;
  }
  if (sym == mrb_intern_lit(mrb, "$?")) {
    if (!mrb_nil_p(ngx_mrb_run_vars_get_status(mrb))) {
      ngx_mrb_run_vars_set(mrb, NGX_MRB_RUN_VARS_STATUS, mrb_nil_value());
    }
    return 1;
  }
  return 0;
}

/*
// The methods of mruby-onig-regexp that read or write what is kept in another
// place here. A script sees them do what those of the gem do.
*/

static mrb_value ngx_mrb_run_vars_f_last_match(mrb_state *mrb, mrb_value self)
{
  mrb_value matched = ngx_mrb_run_vars_matched(mrb, ngx_mrb_run_vars_of(mrb));

  return mrb_false_p(matched) ? ngx_mrb_run_vars_get(mrb, NGX_MRB_RUN_VARS_LAST_MATCH) : matched;
}

static mrb_value ngx_mrb_run_vars_f_set_last_match(mrb_state *mrb, mrb_value self)
{
  mrb_value match = mrb_get_arg1(mrb);

  mrb_check_frozen(mrb, ngx_mrb_run_vars_of(mrb)->regexp);
  ngx_mrb_run_vars_set(mrb, NGX_MRB_RUN_VARS_LAST_MATCH, match);

  return match;
}

static mrb_value ngx_mrb_run_vars_f_set_global_variables_p(mrb_state *mrb, mrb_value self)
{
  return mrb_bool_value(ngx_mrb_run_vars_of(mrb)->set_global_variables);
}

/* The gem removes $~, which would remove the virtual variable. */
static mrb_value ngx_mrb_run_vars_f_clear_global_variables(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_run_vars_remove(mrb, mrb_intern_lit(mrb, "$~"));
  ngx_mrb_run_vars_remove_copies(mrb, ngx_mrb_run_vars_of(mrb));

  return self;
}

/* As in the gem, the setting is that of the worker, and $~ is nil after it. */
static mrb_value ngx_mrb_run_vars_f_set_global_variables(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_run_vars_t *vars = ngx_mrb_run_vars_of(mrb);
  mrb_bool on;

  mrb_get_args(mrb, "b", &on);
  mrb_check_frozen(mrb, vars->regexp);
  ngx_mrb_run_vars_set(mrb, NGX_MRB_RUN_VARS_MATCH, mrb_nil_value());
  ngx_mrb_run_vars_remove_copies(mrb, vars);
  vars->set_global_variables = on;

  return mrb_bool_value(on);
}

/*
// The C functions of mruby-onig-regexp that match, and the names of their
// methods: the gem defines each under its first name, and its Ruby code makes
// the second name an alias. Every other method of the gem that matches (=~,
// ===, String#[], #index, #match) calls Regexp#match. The match? methods
// write nothing.
*/
static const struct {
  int of_string;
  const char *names[2];
} ngx_mrb_run_vars_matchers[NGX_MRB_RUN_VARS_MATCHERS] = {{0, {"match", NULL}},
                                                          {1, {"onig_regexp_gsub", "gsub"}},
                                                          {1, {"onig_regexp_sub", "sub"}},
                                                          {1, {"onig_regexp_scan", "scan"}},
                                                          {1, {"onig_regexp_split", "split"}}};

#define NGX_MRB_RUN_VARS_MATCHER(i)                                                                                    \
  static mrb_value ngx_mrb_run_vars_matcher_##i(mrb_state *mrb, mrb_value self)                                        \
  {                                                                                                                    \
    ngx_mrb_run_vars_t *vars = ngx_mrb_run_vars_of(mrb);                                                               \
                                                                                                                       \
    vars->matched = 1;                                                                                                 \
    return vars->matchers[i](mrb, self);                                                                               \
  }

NGX_MRB_RUN_VARS_MATCHER(0)
NGX_MRB_RUN_VARS_MATCHER(1)
NGX_MRB_RUN_VARS_MATCHER(2)
NGX_MRB_RUN_VARS_MATCHER(3)
NGX_MRB_RUN_VARS_MATCHER(4)

static const mrb_func_t ngx_mrb_run_vars_hooks[NGX_MRB_RUN_VARS_MATCHERS] = {
    ngx_mrb_run_vars_matcher_0, ngx_mrb_run_vars_matcher_1, ngx_mrb_run_vars_matcher_2, ngx_mrb_run_vars_matcher_3,
    ngx_mrb_run_vars_matcher_4};

/*
// Puts ngx_mrb_run_vars_hooks[i] in the place of the function of the methods.
// The methods keep their flags, the number of arguments among them. A gem
// that defines one in another way leaves unhooked set.
*/
static void ngx_mrb_run_vars_hook(mrb_state *mrb, ngx_mrb_run_vars_t *vars, int i)
{
  struct RClass *c = ngx_mrb_run_vars_matchers[i].of_string ? mrb->string_class : vars->regexp, *found;
  mrb_method_t m;
  mrb_sym name;
  int n;

  for (n = 0; n < 2 && ngx_mrb_run_vars_matchers[i].names[n] != NULL; n++) {
    name = mrb_intern_cstr(mrb, ngx_mrb_run_vars_matchers[i].names[n]);
    found = c;
    m = mrb_method_search_vm(mrb, &found, name);
    if (MRB_METHOD_UNDEF_P(m) || !MRB_METHOD_FUNC_P(m) || found != c ||
        (n > 0 && MRB_METHOD_FUNC(m) != vars->matchers[i])) {
      vars->unhooked = 1;
      return;
    }
    vars->matchers[i] = MRB_METHOD_FUNC(m);
    m.as.func = ngx_mrb_run_vars_hooks[i];
    mrb_define_method_raw(mrb, c, name, m);
  }
}

static void ngx_mrb_run_vars_init_regexp(mrb_state *mrb, ngx_mrb_run_vars_t *vars, struct RClass *regexp)
{
  /* An Array registered with the GC keeps the class, whose instance variable
     a run reads through vars->regexp, and the symbols. The symbols are looked
     up here, once, because mruby searches a list for a name that is not a
     preset symbol. */
  mrb_value kept = mrb_ary_new_capa(mrb, NGX_MRB_RUN_VARS_COPIES + 2);
  int i;

  mrb_gc_register(mrb, kept);
  mrb_ary_push(mrb, kept, mrb_obj_value(regexp));
  vars->last_match = mrb_intern_lit(mrb, "@last_match");
  mrb_ary_push(mrb, kept, mrb_symbol_value(vars->last_match));
  for (i = 0; i < NGX_MRB_RUN_VARS_COPIES; i++) {
    vars->copies[i] = mrb_intern_static(mrb, ngx_mrb_run_vars_copies[i], 2);
    mrb_ary_push(mrb, kept, mrb_symbol_value(vars->copies[i]));
  }

  vars->regexp = regexp;
  vars->set_global_variables = 1;
  mrb_obj_iv_set(mrb, (struct RObject *)regexp, vars->last_match, mrb_false_value());
  /* what Regexp.set_global_variables = false sets in the gem */
  mrb_obj_iv_set(mrb, (struct RObject *)regexp, mrb_intern_lit(mrb, "@set_global_variables"), mrb_false_value());
  mrb_gv_define_virtual(mrb, mrb_intern_lit(mrb, "$~"), ngx_mrb_run_vars_get_match, ngx_mrb_run_vars_set_match);

  /* as the gem defines them: the last three for the class and its instances */
  mrb_define_class_method(mrb, regexp, "last_match", ngx_mrb_run_vars_f_last_match, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, regexp, "last_match=", ngx_mrb_run_vars_f_set_last_match, MRB_ARGS_REQ(1));
  mrb_define_module_function(mrb, regexp, "set_global_variables?", ngx_mrb_run_vars_f_set_global_variables_p,
                             MRB_ARGS_NONE());
  mrb_define_module_function(mrb, regexp, "set_global_variables=", ngx_mrb_run_vars_f_set_global_variables,
                             MRB_ARGS_REQ(1));
  mrb_define_module_function(mrb, regexp, "clear_global_variables", ngx_mrb_run_vars_f_clear_global_variables,
                             MRB_ARGS_NONE());

  for (i = 0; i < NGX_MRB_RUN_VARS_MATCHERS; i++) {
    ngx_mrb_run_vars_hook(mrb, vars, i);
  }
  vars->matched = vars->unhooked;
}

void ngx_mrb_run_vars_init(mrb_state *mrb)
{
  ngx_mrb_run_vars_t *vars = ngx_mrb_run_vars_of(mrb);
  int ai = mrb_gc_arena_save(mrb);
  struct RClass *regexp;

  vars->live = NGX_MRB_RUN_VARS_NONE;
  if (mrb_class_defined(mrb, "OnigRegexp") && mrb_class_defined(mrb, "Regexp")) {
    regexp = mrb_class_get(mrb, "OnigRegexp");
    if (mrb_class_get(mrb, "Regexp") == regexp) {
      ngx_mrb_run_vars_init_regexp(mrb, vars, regexp);
    }
  }
  mrb_gv_define_virtual(mrb, mrb_intern_lit(mrb, "$?"), ngx_mrb_run_vars_get_status, ngx_mrb_run_vars_set_status);

  mrb_gc_arena_restore(mrb, ai);
}
