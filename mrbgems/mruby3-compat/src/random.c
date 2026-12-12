/*
** random.c - Random with the numbers of mruby 3.3
**
** mruby 3.3 generates its numbers with xoshiro128++ and mruby 4.1 with PCG, so
** a seed gives other numbers. A script of ngx_mruby 2.x may depend on them:
** Random.new(key).rand(n) always chooses the same one of n servers for a key.
** The methods here are those of mruby-random of mruby 4.1 (a Range, a Bigint
** and an Array as it is after the call are accepted) with the generator, the
** seeding and the order of the numbers of mruby 3.3. The generator is
** xoshiro128++ 1.0 by David Blackman and Sebastiano Vigna, which is in the
** public domain; on a 32-bit machine mruby 3.3 used a xorshift of 96 bits.
*/

#include "compat.h"
#include <mruby/array.h>
#include <mruby/istruct.h>
#include <mruby/numeric.h>
#include <mruby/range.h>
#include <mruby/string.h>
#include <mruby/variable.h>
#include <mruby/internal.h>

#include <time.h>

#ifdef MRB_32BIT
#define NSEEDS 3
#define SEEDPOS 2
#else
#define NSEEDS 4
#define SEEDPOS 0
#endif

typedef struct {
  uint32_t s[NSEEDS];
#ifndef MRB_32BIT
  uint32_t clock; /* seeded from the clock, and not by the script */
#endif
} rand_state;

mrb_static_assert(sizeof(rand_state) <= ISTRUCT_DATA_SIZE);

/* An object of a 32-bit machine has no room for the mark: every generator draws
   there as one that the script seeded, which is what mruby 3.3 did. */
static mrb_bool clock_seeded_p(const rand_state *t)
{
#ifdef MRB_32BIT
  (void)t;
  return FALSE;
#else
  return t->clock != 0;
#endif
}

static void set_clock_seeded(rand_state *t, mrb_bool seeded)
{
#ifdef MRB_32BIT
  (void)t;
  (void)seeded;
#else
  t->clock = seeded;
#endif
}

static uint32_t rand_uint32(rand_state *t)
{
  uint32_t *s = t->s;
#ifdef MRB_32BIT
  uint32_t v = (s[0] ^ (s[0] << 3)) ^ (s[1] ^ (s[1] >> 19)) ^ (s[2] ^ (s[2] << 6));

  s[0] = s[1];
  s[1] = s[2];
  s[2] = v;
  return v;
#else
  uint32_t sum = s[0] + s[3];
  uint32_t result = ((sum << 7) | (sum >> 25)) + s[0];
  uint32_t v = s[1] << 9;

  s[2] ^= s[0];
  s[3] ^= s[1];
  s[1] ^= s[2];
  s[0] ^= s[3];
  s[2] ^= v;
  s[3] = (s[3] << 11) | (s[3] >> 21);
  return result;
#endif
}

static void rand_init(rand_state *t)
{
  t->s[0] = 123456789;
  t->s[1] = 362436069;
  t->s[2] = 521288629;
#ifndef MRB_32BIT
  t->s[3] = 88675123;
#endif
  set_clock_seeded(t, FALSE);
}

static uint32_t rand_seed(rand_state *t, uint32_t seed)
{
  uint32_t old = t->s[SEEDPOS];

  rand_init(t);
  t->s[SEEDPOS] = seed;
  for (int i = 0; i < 10; i++) {
    rand_uint32(t);
  }
  return old;
}

static uint32_t clock_seed(rand_state *t)
{
  return (uint32_t)time(NULL) ^ (uint32_t)(uintptr_t)t;
}

static struct RClass *random_class(mrb_state *mrb)
{
  return mrb_class_get_id(mrb, MRB_SYM(mruby_Random));
}

/* A Random that a script allocated without initialize has a state of zeros,
   which is a state of the generator too: it gives only zeros. */
static rand_state *random_ptr(mrb_state *mrb, mrb_value v)
{
  if (!mrb_istruct_p(v) || !mrb_obj_is_kind_of(mrb, v, random_class(mrb))) {
    mrb_raise(mrb, E_TYPE_ERROR, "Random object required");
  }
  return (rand_state *)mrb_istruct_ptr(v);
}

static mrb_value random_default(mrb_state *mrb)
{
  return mrb_iv_get(mrb, mrb_obj_value(random_class(mrb)), MRB_SYM(mruby_Random));
}

/* 0 <= result < max; max > 0. mruby 3.3 drew 32 bits also for a larger max,
   which a script that chose the seed still gets. */
static mrb_int rand_int(rand_state *t, mrb_int max)
{
  if ((uint64_t)max > UINT32_MAX) {
    uint64_t n = rand_uint32(t);
    if (clock_seeded_p(t)) {
      n = n << 32 | rand_uint32(t);
    }
    return (mrb_int)(n % (uint64_t)max);
  }
  return (mrb_int)(rand_uint32(t) % (uint32_t)max);
}

#ifndef MRB_NO_FLOAT
static mrb_float rand_float(rand_state *t)
{
  return (mrb_float)(rand_uint32(t) * (1.0 / 4294967296.0));
}

static mrb_float range_bound(mrb_state *mrb, mrb_value v)
{
  if (!mrb_float_p(v) && !mrb_integer_p(v)) {
    mrb_raisef(mrb, E_TYPE_ERROR, "no implicit conversion of %Y into Integer", v);
  }
  return mrb_as_float(mrb, v);
}
#endif

static mrb_value rand_range(mrb_state *mrb, rand_state *t, mrb_value range)
{
  struct RRange *r = mrb_range_ptr(mrb, range);
  mrb_value beg = RANGE_BEG(r), end = RANGE_END(r);

  if (mrb_integer_p(beg) && mrb_integer_p(end)) {
    uint64_t span = (uint64_t)mrb_integer(end) - (uint64_t)mrb_integer(beg) + (RANGE_EXCL(r) ? 0 : 1);
    uint64_t n;

    if (mrb_integer(beg) > mrb_integer(end) || (RANGE_EXCL(r) && mrb_integer(beg) == mrb_integer(end))) {
      return mrb_nil_value();
    }
    n = rand_uint32(t);
    if (span == 0 || span > UINT32_MAX) { /* 0: all integers */
      n = n << 32 | rand_uint32(t);
    }
    return mrb_int_value(mrb, (mrb_int)((uint64_t)mrb_integer(beg) + (span == 0 ? n : n % span)));
  }
#ifdef MRB_NO_FLOAT
  mrb_raise(mrb, E_TYPE_ERROR, "no implicit conversion into Integer");
  return mrb_nil_value();
#else
  {
    mrb_float b = range_bound(mrb, beg), e = range_bound(mrb, end);
    return e - b > 0 ? mrb_float_value(mrb, rand_float(t) * (e - b) + b) : mrb_nil_value();
  }
#endif
}

static mrb_value random_rand(mrb_state *mrb, mrb_value random)
{
  rand_state *t = random_ptr(mrb, random);
  mrb_value arg = mrb_fixnum_value(0);
  mrb_int max;

  mrb_get_args(mrb, "|o", &arg);
  if (mrb_range_p(arg)) {
    return rand_range(mrb, t, arg);
  }
#ifdef MRB_USE_BIGINT
  if (mrb_bigint_p(arg) && mrb_bint_sign(mrb, arg) > 0) {
    mrb_int size = mrb_bint_size(mrb, arg);
    mrb_value bytes = mrb_str_new(mrb, NULL, size);

    for (mrb_int i = 0; i < size; i++) {
      RSTRING_PTR(bytes)[i] = (char)rand_uint32(t);
    }
    return mrb_bint_mod(mrb, mrb_bint_from_bytes(mrb, (const uint8_t *)RSTRING_PTR(bytes), size), arg);
  }
#endif
  max = mrb_as_int(mrb, arg);
  if (max < 0) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "invalid argument");
  }
  if (max == 0) {
#ifndef MRB_NO_FLOAT
    return mrb_float_value(mrb, rand_float(t));
#else
    max = 100;
#endif
  }
  return mrb_int_value(mrb, rand_int(t, max));
}

static mrb_value random_srand(mrb_state *mrb, mrb_value random)
{
  rand_state *t = random_ptr(mrb, random);
  mrb_int seed;
  uint32_t old;

  if (mrb_get_args(mrb, "|i", &seed) == 0) {
    old = rand_seed(t, clock_seed(t) ^ rand_uint32(t));
    set_clock_seeded(t, TRUE);
  } else {
    old = rand_seed(t, (uint32_t)seed);
  }
  return mrb_int_value(mrb, (mrb_int)old);
}

static mrb_value random_bytes(mrb_state *mrb, mrb_value random)
{
  rand_state *t = random_ptr(mrb, random);
  mrb_int len = mrb_as_int(mrb, mrb_get_arg1(mrb));
  mrb_value bytes;

  if (len < 0) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "negative string size");
  }
  bytes = mrb_str_new(mrb, NULL, len);
  for (mrb_int i = 0; i < len; i++) {
    RSTRING_PTR(bytes)[i] = (char)rand_uint32(t);
  }
  return bytes;
}

static mrb_value random_init(mrb_state *mrb, mrb_value self)
{
  rand_state *t = random_ptr(mrb, self);
  mrb_int seed;

  if (mrb_get_args(mrb, "|i", &seed) == 0) {
    rand_init(t);
  } else {
    rand_seed(t, (uint32_t)seed);
  }
  return self;
}

static mrb_value default_rand(mrb_state *mrb, mrb_value self)
{
  (void)self;
  return random_rand(mrb, random_default(mrb));
}

static mrb_value default_srand(mrb_state *mrb, mrb_value self)
{
  (void)self;
  return random_srand(mrb, random_default(mrb));
}

static mrb_value default_bytes(mrb_state *mrb, mrb_value self)
{
  (void)self;
  return random_bytes(mrb, random_default(mrb));
}

/* Every element moves with equal probability only when the generator is seeded
   from the clock: mruby 3.3 drew the second index from the whole Array, and a
   script that chose the seed gets the order that it had. */
static mrb_value ary_shuffle_bang(mrb_state *mrb, mrb_value ary)
{
  mrb_sym kname = MRB_SYM(random);
  mrb_value random;
  const mrb_kwargs kw = {1, 0, &kname, &random, NULL};
  rand_state *t;
  mrb_value *p;

  if (RARRAY_LEN(ary) <= 1) {
    return ary;
  }
  mrb_get_args(mrb, ":", &kw);
  t = random_ptr(mrb, mrb_undef_p(random) ? random_default(mrb) : random);
  mrb_ary_modify(mrb, mrb_ary_ptr(ary));
  p = RARRAY_PTR(ary);
  for (mrb_int i = RARRAY_LEN(ary) - 1; i > 0; i--) {
    mrb_int j = rand_int(t, clock_seeded_p(t) ? i + 1 : RARRAY_LEN(ary));
    mrb_value v = p[i];

    p[i] = p[j];
    p[j] = v;
  }
  return ary;
}

static mrb_value ary_shuffle(mrb_state *mrb, mrb_value ary)
{
  return ary_shuffle_bang(mrb, mrb_ary_new_from_values(mrb, RARRAY_LEN(ary), RARRAY_PTR(ary)));
}

static mrb_value ary_sample(mrb_state *mrb, mrb_value ary)
{
  mrb_int n = 0, len;
  mrb_bool given;
  mrb_sym kname = MRB_SYM(random);
  mrb_value random, result;
  const mrb_kwargs kw = {1, 0, &kname, &random, NULL};
  rand_state *t;

  mrb_get_args(mrb, "|i?:", &n, &given, &kw);
  t = random_ptr(mrb, mrb_undef_p(random) ? random_default(mrb) : random);
  len = RARRAY_LEN(ary);
  if (!given) {
    if (len == 0)
      return mrb_nil_value();
    return RARRAY_PTR(ary)[len == 1 ? 0 : rand_int(t, len)];
  }
  if (n < 0) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "negative sample number");
  }
  if (n > len) {
    n = len;
  }
  /* The indexes first, each one once. No Ruby code runs here, so the Array
     keeps its length. */
  result = mrb_ary_new_capa(mrb, n);
  while (RARRAY_LEN(result) < n) {
    mrb_int idx = rand_int(t, len), i = 0;

    while (i < RARRAY_LEN(result) && mrb_integer(RARRAY_PTR(result)[i]) != idx) {
      i++;
    }
    if (i == RARRAY_LEN(result)) {
      mrb_ary_push(mrb, result, mrb_int_value(mrb, idx));
    }
  }
  for (mrb_int i = 0; i < n; i++) {
    mrb_ary_set(mrb, result, i, RARRAY_PTR(ary)[mrb_integer(RARRAY_PTR(result)[i])]);
  }
  return result;
}

void ngx_mruby_compat_init_random(mrb_state *mrb)
{
  struct RClass *random, *array = mrb->array_class, *kernel = mrb->kernel_module;
  rand_state *t;

  if (!mrb_class_defined_id(mrb, MRB_SYM(mruby_Random))) {
    return;
  }
  random = random_class(mrb);
  mrb_define_class_method_id(mrb, random, MRB_SYM(rand), default_rand, MRB_ARGS_OPT(1));
  mrb_define_class_method_id(mrb, random, MRB_SYM(srand), default_srand, MRB_ARGS_OPT(1));
  mrb_define_class_method_id(mrb, random, MRB_SYM(bytes), default_bytes, MRB_ARGS_REQ(1));
  mrb_define_method_id(mrb, random, MRB_SYM(initialize), random_init, MRB_ARGS_OPT(1));
  mrb_define_method_id(mrb, random, MRB_SYM(rand), random_rand, MRB_ARGS_OPT(1));
  mrb_define_method_id(mrb, random, MRB_SYM(srand), random_srand, MRB_ARGS_OPT(1));
  mrb_define_method_id(mrb, random, MRB_SYM(bytes), random_bytes, MRB_ARGS_REQ(1));
  mrb_define_method_id(mrb, kernel, MRB_SYM(rand), default_rand, MRB_ARGS_OPT(1));
  mrb_define_method_id(mrb, kernel, MRB_SYM(srand), default_srand, MRB_ARGS_OPT(1));
  mrb_define_method_id(mrb, array, MRB_SYM(shuffle), ary_shuffle, MRB_ARGS_OPT(1));
  mrb_define_method_id(mrb, array, MRB_SYM_B(shuffle), ary_shuffle_bang, MRB_ARGS_OPT(1));
  mrb_define_method_id(mrb, array, MRB_SYM(sample), ary_sample, MRB_ARGS_OPT(2));

  t = random_ptr(mrb, random_default(mrb));
  rand_seed(t, clock_seed(t));
  set_clock_seeded(t, TRUE);
}
