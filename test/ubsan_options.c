/*
 * The default options of UndefinedBehaviorSanitizer in the nginx of test.sh,
 * which links this file into a build with -fsanitize=undefined.
 *
 * The runtime of the sanitizer reads UBSAN_OPTIONS at the first report of a
 * process, from the memory where the process started with its environment.
 * nginx writes the title of a worker process ("nginx: worker process") over
 * that memory, so a worker has no UBSAN_OPTIONS left at its first report, and
 * test/ubsan.supp would not apply. The runtime takes the string of this
 * function before it reads UBSAN_OPTIONS, in every process. An option in
 * UBSAN_OPTIONS still overrides the one here where the process has it.
 *
 * test.sh defines NGX_MRUBY_UBSAN_SUPP, the absolute path of test/ubsan.supp.
 */

const char *__ubsan_default_options(void);

const char *__ubsan_default_options(void)
{
  return "print_stacktrace=1:suppressions=" NGX_MRUBY_UBSAN_SUPP;
}
