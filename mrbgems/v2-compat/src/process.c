/*
// process.c - the methods of iij/mruby-process that the core gems of mruby
//             4.1 do not have, or have with another behavior
//
// See Copyright Notice in src/http/ngx_http_mruby_module.c
//
// Kernel#fork, Kernel#system and Process.fork are in no core gem.
// Kernel#exit and Kernel#exit! end the process at once; the core gem
// mruby-exit raises SystemExit from exit, and its exit! without an argument
// returns the status 0 instead of 1. Kernel#sleep without an argument
// waits for a signal, and the number of seconds is not bound by usleep(3),
// which the core gem mruby-sleep calls.
*/

#include <mruby.h>
#include <mruby/class.h>
#include <mruby/error.h>
#include <mruby/string.h>
#include <mruby/variable.h>

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static mrb_value v2_fork(mrb_state *mrb, mrb_value self)
{
  mrb_value block = mrb_nil_value();
  pid_t pid;

  mrb_get_args(mrb, "&", &block);

  pid = fork();
  if (pid == -1) {
    mrb_sys_fail(mrb, "fork failed");
  }
  if (pid != 0) {
    return mrb_int_value(mrb, (mrb_int)pid);
  }

  mrb_gv_set(mrb, mrb_intern_lit(mrb, "$$"), mrb_int_value(mrb, (mrb_int)getpid()));
  if (!mrb_nil_p(block)) {
    mrb_yield_argv(mrb, block, 0, NULL);
    _exit(0);
  }
  return mrb_nil_value();
}

/* Only the first argument is used: it is the command line for the shell. */
static mrb_value v2_system(mrb_state *mrb, mrb_value self)
{
  const mrb_value *argv;
  mrb_int argc;
  mrb_value command;
  const char *cmd;
  struct sigaction dfl, saved;
  int status;

  mrb_get_args(mrb, "*", &argv, &argc);
  if (argc == 0) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "wrong number of arguments");
  }
  command = argv[0];
  cmd = mrb_string_value_cstr(mrb, &command);

  fflush(stdout);
  fflush(stderr);

  /* system(3) waits for its child itself: the SIGCHLD handler of nginx must
   * not reap it. sigaction() keeps the flags of that handler (SA_SIGINFO). */
  memset(&dfl, 0, sizeof(dfl));
  dfl.sa_handler = SIG_DFL;
  sigemptyset(&dfl.sa_mask);
  sigaction(SIGCHLD, &dfl, &saved);
  status = system(cmd);
  sigaction(SIGCHLD, &saved, NULL);

  return mrb_bool_value(status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static int v2_exit_status(mrb_state *mrb, int status)
{
  mrb_value arg;

  if (mrb_get_args(mrb, "|o", &arg) == 0) {
    return status;
  }
  if (mrb_true_p(arg)) {
    return EXIT_SUCCESS;
  }
  if (mrb_false_p(arg)) {
    return EXIT_FAILURE;
  }
  return (int)mrb_as_int(mrb, arg);
}

static mrb_value v2_exit(mrb_state *mrb, mrb_value self)
{
  exit(v2_exit_status(mrb, EXIT_SUCCESS));
  return mrb_nil_value(); /* not reached */
}

static mrb_value v2_exit_bang(mrb_state *mrb, mrb_value self)
{
  _exit(v2_exit_status(mrb, EXIT_FAILURE));
  return mrb_nil_value(); /* not reached */
}

static mrb_value v2_sleep(mrb_state *mrb, mrb_value self)
{
  mrb_float sec;
  struct timeval tv;
  time_t start = time(NULL);

  if (mrb_get_args(mrb, "|f", &sec) == 0) {
    pause();
    return mrb_int_value(mrb, (mrb_int)(time(NULL) - start));
  }
  /* select() refuses a negative time, as it did in iij/mruby-process. NaN
   * and a number that time_t cannot hold are refused in the same way. */
  if (!(sec >= 0 && sec < (mrb_float)INT32_MAX)) {
    errno = EINVAL;
    mrb_sys_fail(mrb, "sleep");
  }
  tv.tv_sec = (time_t)sec;
  tv.tv_usec = (suseconds_t)((sec - (mrb_float)tv.tv_sec) * 1000000.0);
  if (select(0, NULL, NULL, NULL, &tv) < 0) {
    mrb_sys_fail(mrb, "sleep");
  }
  return mrb_int_value(mrb, (mrb_int)(time(NULL) - start));
}

void mrb_v2_compat_gem_init(mrb_state *mrb)
{
  struct RClass *process = mrb_module_get(mrb, "Process");

  mrb_define_method(mrb, mrb->kernel_module, "exit", v2_exit, MRB_ARGS_OPT(1));
  mrb_define_method(mrb, mrb->kernel_module, "exit!", v2_exit_bang, MRB_ARGS_OPT(1));
  mrb_define_method(mrb, mrb->kernel_module, "fork", v2_fork, MRB_ARGS_BLOCK());
  mrb_define_method(mrb, mrb->kernel_module, "sleep", v2_sleep, MRB_ARGS_OPT(1));
  mrb_define_method(mrb, mrb->kernel_module, "system", v2_system, MRB_ARGS_ANY());
  mrb_define_class_method(mrb, process, "fork", v2_fork, MRB_ARGS_BLOCK());
}

void mrb_v2_compat_gem_final(mrb_state *mrb)
{
}
