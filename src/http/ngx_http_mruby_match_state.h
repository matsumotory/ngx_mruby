/*
// ngx_http_mruby_match_state.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_HTTP_MRUBY_MATCH_STATE_H
#define NGX_HTTP_MRUBY_MATCH_STATE_H

#include <ngx_config.h>
#include <ngx_core.h>

#include <mruby.h>

/*
// The variables that Ruby code sets without naming them and reads as its own:
// $~, which a match with a regular expression sets and from which the
// compiler of mruby 4.1 reads $1, $& and the like, Regexp.last_match, and $?,
// which IO.popen and Process.wait set. mattn/mruby-onig-regexp keeps $~ (and
// $&, $1 to $9 and the like) in global variables and Regexp.last_match in an
// instance variable of the class, and mruby-process and mruby-io keep $? in a
// global variable: one of each for the mrb_state, which all requests of a
// worker share.
//
// Here they belong to the request (in the stream module, to the session). A
// request starts with all of them nil, a handler has the same ones after a
// wait as before it, and a later handler or filter of the request reads those
// that the handler before it left.
//
// Where the values are:
//
// - $~ and $? are virtual global variables (mrb_gv_define_virtual), whose
//   values are in an Array of the mrb_state while the Ruby code of a request
//   runs. Their setters, which the gems call through mrb_gv_set on a match or
//   for a child process, mark the values as set. Regexp.last_match stays in
//   the instance variable of the class, where mruby-onig-regexp writes it.
//   ngx_mrb_match_state_enter puts the values of the request in place before
//   nginx starts or resumes a handler, and ngx_mrb_match_state_leave takes
//   them out when the handler ends or waits, and sets them to nil.
// - Between the handlers of a request, in an Array of the request
//   (ngx_mrb_match_state_rec_t), which the GC root holder of
//   ngx_http_mruby_gc_roots.h keeps. A request gets it when a handler leaves a
//   value that is not nil, and a cleanup of the pool of the request frees its
//   slot. The record is allocated with that cleanup, not in the module
//   context: the cleanup of an mruby filter clears the context before it, and
//   the context is replaced or dropped while the request goes on. A handler
//   of a request without the Array that sets none of the values costs a few
//   comparisons.
// - $&, $1 to $9 and the like, which mruby-onig-regexp sets with $~ on each
//   match, are not kept and not removed: no compiled code reads them as
//   global variables, it calls methods of $~, and to remove them after each
//   match would cost more than the match. global_variables lists them once
//   the worker has matched.
// - Regexp.clear_global_variables, Regexp.set_global_variables= and
//   Regexp.last_match= are defined here, because those of the gem remove the
//   virtual $~, or write Regexp.last_match without $~. While
//   Regexp.set_global_variables is false, a match writes only
//   Regexp.last_match, and each handler reads it when it ends or waits.
//   Nginx.remove_global_variable sets $~ and $? to nil instead of removing
//   them (ngx_mrb_match_state_remove).
//
// The module context points to the record. When ngx_mruby replaces the
// context or drops it after Nginx.rputs (ngx_mrb_finalize_rputs, the body
// filter), the record goes to the next context of the request
// (ngx_mrb_match_state_move and ngx_mrb_match_state_adopt), so that a log
// handler reads the values that the content handler or a filter left. An
// internal redirect, which gives the request a new context and changes
// r->uri_changes, leaves the next handlers without the values.
//
// A handler that runs inside the Ruby code of another one, for example in the
// location that Nginx.redirect runs from Ruby code, or a filter that
// Nginx.send_header runs, runs with the values of its own request: the
// values of the code around it go to the record of that code first, and come
// back when the inner handler ends or waits. Two handlers of the same record
// share the values that are in the variables.
//
// Between two requests, the variables are nil. Ruby code that nginx runs
// outside a request (the hooks, the server context code, the SSL handshake
// handler) and the calls that C code makes outside a handler (the to_s of the
// value of mruby_set, the methods of an exception that is logged) leave
// nothing either: ngx_mrb_match_state_drop removes what they set.
//
// These functions run outside Ruby code, where an exception would end the
// process, and raise nothing: they write the instance variable with
// mrb_obj_iv_set_force, which also writes to a Regexp that a script has
// frozen, and the allocations run under mrb_protect_error. Without memory for
// the Array, the handler goes on without the values of its request.
// global_variables lists $~ and $? always.
//
// When the Regexp of the build is another one, such as mruby's own
// mruby-regexp, only $? is kept here, and a later handler of a request does
// not read the $~ of the handler before it. mruby-regexp keeps $~ in the
// scope that matched, as Ruby does: a method, a class body, or the top level
// of a script, whose blocks share it. The scopes of the Ruby code of a handler
// are in its fiber and end with it. A block or proc keeps the $~ of the scope
// that made it, and all the handlers that call it share that $~, as they
// share a variable that the block or proc closes over:
//
// - The code that runs outside a request runs in the first frame of the root
//   context, which stays. Its matches at the top level, and the blocks and
//   procs written at its top level, use the $~ of that frame.
//   ngx_mrb_match_state_drop sets it to nil after that code, and
//   ngx_mrb_match_state_leave when a handler ends or waits, so that each run
//   of that code, and of a handler that runs outside the Ruby code of another
//   handler, starts with nil there.
// - A block or proc made in a method or a class body of that code, and one
//   that a handler makes and that a script keeps after the handler ended,
//   keep the $~ of the scope that made them. Nothing here clears it.
*/
// The values of a request or a session between its handlers: allocated with
// the cleanup of the pool that frees its slot, so that the module context,
// which nginx's filters and ngx_mruby's own code replace or clear while the
// request goes on, does not hold the only pointer to it.
typedef struct ngx_mrb_match_state_rec_s ngx_mrb_match_state_rec_t;

// What a module context holds: the record of its request, if a handler has
// left a value, and the pool where a new record goes.
typedef struct {
  // the pool whose cleanup frees the record; the caller sets it before
  // ngx_mrb_match_state_enter
  ngx_pool_t *pool;
  // NULL until a handler leaves a value that is not nil
  ngx_mrb_match_state_rec_t *rec;
} ngx_mrb_match_state_t;

// Called once for each mrb_state, after ngx_mrb_gc_roots_init and before any
// Ruby code of a request runs.
ngx_int_t ngx_mrb_match_state_init(mrb_state *mrb);

// Before nginx starts or resumes the Ruby code of a handler, with the record
// of its request or session. Returns what ngx_mrb_match_state_leave takes as
// prev.
ngx_mrb_match_state_t *ngx_mrb_match_state_enter(mrb_state *mrb, ngx_mrb_match_state_t *ms);

// After the Ruby code ended or waits. It can allocate, and keep is protected
// in the GC arena of the caller first, when not NULL.
void ngx_mrb_match_state_leave(mrb_state *mrb, ngx_mrb_match_state_t *ms, ngx_mrb_match_state_t *prev, mrb_value *keep);

// After Ruby code that does not belong to a request. Inside a handler, it
// leaves the values to that handler.
void ngx_mrb_match_state_drop(mrb_state *mrb);

// For Nginx.remove_global_variable: when sym is $~ or $?, sets it to nil and
// returns 1, because mrb_gv_remove would remove the virtual variable.
ngx_flag_t ngx_mrb_match_state_remove(mrb_state *mrb, mrb_sym sym);

// ngx_mruby's own code replaces the module context of a request (to is the
// new one) or drops it (to is NULL), for a request that goes on: the record
// goes to the new context, or, without one, waits in the pool for the next
// context of the same owner and generation (ngx_mrb_match_state_adopt).
void ngx_mrb_match_state_move(ngx_mrb_match_state_t *from, ngx_mrb_match_state_t *to, void *owner,
                              ngx_uint_t generation);

// A new module context of owner takes the record that
// ngx_mrb_match_state_move left without a context, when its generation is the
// same. An internal redirect changes the generation (r->uri_changes), so its
// handlers start without the values.
void ngx_mrb_match_state_adopt(ngx_mrb_match_state_t *ms, ngx_pool_t *pool, void *owner, ngx_uint_t generation);

#endif // NGX_HTTP_MRUBY_MATCH_STATE_H
