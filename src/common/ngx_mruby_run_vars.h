/*
// ngx_mruby_run_vars.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_MRUBY_RUN_VARS_H
#define NGX_MRUBY_RUN_VARS_H

#include <ngx_config.h>
#include <ngx_core.h>

#include <mruby.h>
#include <mruby/error.h>
#include <mruby/proc.h>

#include "../http/ngx_http_mruby_gc_roots.h"

/*
 * The variables that Ruby code sets without naming them, and reads as its
 * own: $~, which a match with a regular expression sets and from which the
 * compiler of mruby 4.1 reads $1, $& and the like, Regexp.last_match, and $?,
 * which IO.popen and Process.wait set. CRuby keeps $~ for each method and $?
 * for each thread. mattn/mruby-onig-regexp and the gems of mruby keep them in
 * global variables and in an instance variable of the class.
 *
 * Here they belong to the run of a handler. A run starts with all of them
 * nil, has the same ones after a wait as before it, and leaves none behind.
 *
 * Where the values are:
 *
 * - $~ and $? are virtual global variables of mruby
 *   (mrb_gv_define_virtual).
 * - A match writes the instance variable of Regexp.last_match and nothing
 *   else: ngx_mrb_run_vars_init turns the other assignments of
 *   mruby-onig-regexp off ($~, $& and the like, $1 to $9). No compiled code
 *   reads $1 or $& as a global variable, and the gem would make the Strings
 *   of all of them on every match. $~ reads the instance variable too.
 *   matched tells that the run called a method of the gem that matches, so
 *   that a run without a match does not look at the instance variable.
 * - An assignment in a script ($~ = m, Regexp.last_match = m), a child
 *   process and String#split, which assigns $~ itself, give the run an Array
 *   that the GC root holder keeps (ngx_http_mruby_gc_roots.h). live is its
 *   slot. From then on, the instance variable is false until the next match.
 *
 * Between two runs, live is NGX_MRB_RUN_VARS_NONE, the instance variable is
 * false, and matched is not set. Code that uses none of the variables makes
 * nothing, and the places below only compare live and matched.
 *
 * Where a run begins, waits and ends:
 *
 * - Where nginx calls Ruby code, it does so through ngx_mrb_fiber_resume
 *   (ngx_mruby_fiber.h), ngx_mrb_toplevel_run or ngx_mrb_protect below. Each
 *   of them drops the variables when the Ruby code is over. C code that runs
 *   outside Ruby code calls Ruby code only through these three, so that each
 *   run starts with the variables nil.
 * - ngx_mrb_fiber_resume moves them to the record of the fiber when it waits
 *   (ngx_mrb_run_vars_save in ngx_mruby_exec.h) and back when it goes on
 *   (ngx_mrb_run_vars_restore). The record drops them when the owner of a
 *   waiting fiber ends (ngx_mrb_fiber_cancel).
 * - A run inside another mruby call (mrb->jmp is set) sets the variables of
 *   the code of that call aside and puts them back (ngx_mrb_exec_push and
 *   ngx_mrb_exec_pop in ngx_mruby_exec.h, and ngx_mrb_log_exception).
 *   ngx_mruby starts no handler there today (see ngx_mrb_exec_body_pt).
 *
 * A method that a handler calls runs in the run of the handler, so its match
 * is the last match of the handler as well, unlike in CRuby.
 *
 * With mruby's own mruby-regexp, $~ belongs to the scope that matched, as
 * in CRuby, where a block uses the scope that made it, and only $? is kept
 * here. The hooks and the SSL handshake handler run on the first frame of
 * the mrb_state: ngx_mrb_toplevel_run and ngx_mrb_protect clear the special
 * variables of that frame before and after the run, so that the code of a
 * hook or of the SSL handshake handler starts with $~ nil.
 */

// no Array
#define NGX_MRB_RUN_VARS_NONE NGX_MRB_GC_ROOTS_NONE

// $&, $`, $', $+ and $1 to $9
#define NGX_MRB_RUN_VARS_COPIES 13

// the C functions of mruby-onig-regexp that match
#define NGX_MRB_RUN_VARS_MATCHERS 5

typedef struct {
  // the slot of the Array of the code that runs now, or NGX_MRB_RUN_VARS_NONE
  mrb_int live;
  // the Regexp class of mruby-onig-regexp, or NULL when the Regexp of the
  // build is another one or there is none. ngx_mrb_run_vars_init keeps it from
  // the GC, so that a script that removes its constants leaves no pointer to a
  // class that is gone.
  struct RClass *regexp;
  // the instance variable of Regexp.last_match, and the global variables that
  // String#split assigns besides $~
  mrb_sym last_match;
  mrb_sym copies[NGX_MRB_RUN_VARS_COPIES];
  // those functions; ngx_mruby_run_vars.c calls them from the methods that it
  // puts in the place of theirs
  mrb_func_t matchers[NGX_MRB_RUN_VARS_MATCHERS];
  // the code that runs now has called one of them. It stays set until the run
  // waits or ends: a block of String#gsub can assign $~, and the next match of
  // the same call writes the instance variable again.
  unsigned matched : 1;
  // not each of them was found: every run looks at the instance variable
  unsigned unhooked : 1;
  // Regexp.set_global_variables?: whether a match sets $~ as well
  unsigned set_global_variables : 1;
  // $~ was assigned, maybe by String#split, which sets the copies after it
  unsigned copied : 1;
} ngx_mrb_run_vars_t;

// Called once, with mrb->ud set and before any Ruby code runs.
void ngx_mrb_run_vars_init(mrb_state *mrb);

// For ngx_mrb_run_vars_end and ngx_mrb_run_vars_save in ngx_mruby_exec.h,
// when the code that has run may have set one of the variables.
void ngx_mrb_run_vars_drop(mrb_state *mrb, ngx_mrb_run_vars_t *vars);
mrb_int ngx_mrb_run_vars_take(mrb_state *mrb, ngx_mrb_run_vars_t *vars);

static ngx_inline ngx_flag_t ngx_mrb_run_vars_used(ngx_mrb_run_vars_t *vars)
{
  return vars->matched || vars->live != NGX_MRB_RUN_VARS_NONE;
}

// For Nginx.remove_global_variable: when sym is $~ or $?, sets it to nil and
// returns 1, because mrb_gv_remove would remove the virtual variable.
ngx_flag_t ngx_mrb_run_vars_remove(mrb_state *mrb, mrb_sym sym);

// mrb_toplevel_run for the code of a hook, as a run of its own.
void ngx_mrb_toplevel_run(mrb_state *mrb, const struct RProc *proc);

// mrb_protect_error for a body that may call Ruby code. Outside any other
// mruby call, the body is a run of its own.
mrb_value ngx_mrb_protect(mrb_state *mrb, mrb_protect_error_func *body, void *data, mrb_bool *raised);

#endif // NGX_MRUBY_RUN_VARS_H
