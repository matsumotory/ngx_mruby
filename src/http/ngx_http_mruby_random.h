/*
// ngx_http_mruby_random.h - ngx_mruby mruby module header
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#ifndef NGX_HTTP_MRUBY_RANDOM_H
#define NGX_HTTP_MRUBY_RANDOM_H

#include <ngx_config.h>
#include <ngx_core.h>

#include <mruby.h>
#include <mruby/class.h>
#include <mruby/error.h>

/* Random.__seed_worker is in mrbgems/ngx_mruby_mrblib/mrblib/mrb_nginx.rb. A
   build without mruby-random or without that gem does not have it. */
static mrb_value ngx_mrb_seed_random_body(mrb_state *mrb, void *data)
{
  mrb_value random;
  mrb_sym seed_worker = mrb_intern_lit(mrb, "__seed_worker");

  if (mrb_class_defined(mrb, "Random")) {
    random = mrb_obj_value(mrb_class_get(mrb, "Random"));
    if (mrb_respond_to(mrb, random, seed_worker)) {
      mrb_funcall_id(mrb, random, seed_worker, 1, mrb_int_value(mrb, (mrb_int)*(uint32_t *)data));
    }
  }
  return mrb_nil_value();
}

/*
// Gives the generator of Kernel#rand, Array#shuffle and Array#sample another
// seed in this process. It got its first one when nginx opened the mrb_state,
// in the process that forks the workers, so that all of them would go on with
// the same numbers. Both modules call it for their state at the start of a
// worker, before the init_worker hook. A seed that the script chose with srand
// before the fork stays.
*/
static ngx_inline void ngx_mrb_seed_random(mrb_state *mrb, ngx_log_t *log)
{
  mrb_bool raised;
  uint32_t seed;
  ngx_fd_t fd;
  ssize_t n = 0;
  int ai;

  fd = ngx_open_file("/dev/urandom", NGX_FILE_RDONLY, NGX_FILE_OPEN, 0);
  if (fd != NGX_INVALID_FILE) {
    n = ngx_read_fd(fd, &seed, sizeof(uint32_t));
    ngx_close_file(fd);
  }
  if (n != sizeof(uint32_t)) {
    /* nginx seeds random() with the pid and the time in each worker */
    seed = (uint32_t)ngx_random() ^ ((uint32_t)ngx_random() << 16) ^ (uint32_t)ngx_pid;
  }
  /* mrb_int can have 31 bits */
  seed &= 0x3fffffff;

  ai = mrb_gc_arena_save(mrb);
  mrb_protect_error(mrb, ngx_mrb_seed_random_body, &seed, &raised);
  mrb_gc_arena_restore(mrb, ai);
  if (raised) {
    ngx_log_error(NGX_LOG_WARN, log, 0, "ngx_mruby: failed to give Kernel#rand a seed for this process");
  }
}

#endif // NGX_HTTP_MRUBY_RANDOM_H
