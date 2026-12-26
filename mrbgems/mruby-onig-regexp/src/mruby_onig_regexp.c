/*
The MIT License (MIT)

Copyright (c) 2015 mattn.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <limits.h>
#include <memory.h>
#include <mruby.h>
#include <mruby/class.h>
#include <mruby/variable.h>
#include <mruby/array.h>
#include <mruby/hash.h>
#include <mruby/internal.h>
#include <mruby/string.h>
#include <mruby/data.h>
#include <mruby/variable.h>
#include <mruby/presym.h>
#ifdef _MSC_VER
#define ONIG_EXTERN extern
#endif
#ifdef HAVE_ONIGMO_H
#include <onigmo.h>
#elif defined(HAVE_ONIGURUMA_H)
#include <oniguruma.h>
#else
#include "oniguruma.h"
#endif

#ifdef MRUBY_VERSION
#define mrb_args_int mrb_int
#else
#define mrb_args_int int
#endif

// Symbol and class lookups.
//
// By default everything is resolved per call against the mrb_state actually in
// use: the special $-variable symbols via mrb_intern_lit(), and the OnigRegexp /
// OnigMatchData classes via mrb_class_get_id() (an O(1) hash lookup). This is
// the only multi-mrb_state-safe option:
//   - An RClass* is a per-mrb_state heap pointer, so caching it in a process
//     global means another VM's gem_init overwrites it and every other VM then
//     reads the wrong (or freed) class object.
//   - mrb_sym values are not guaranteed to match across mrb_states on builds
//     without presym, and caching them in process globals from gem_init is a
//     write-write data race when several VMs run mrb_open() concurrently.
// See issue #129.
//
// Defining MRB_ONIG_REGEXP_CACHE caches both in process globals to shave off the
// per-call lookups. This is ONLY safe when the whole process uses a single
// mrb_state (no mruby-thread, sandboxing, snapshotting, etc.).
#ifdef MRB_ONIG_REGEXP_CACHE
static mrb_sym sym_dollar_tilde;       // $~
static mrb_sym sym_dollar_ampersand;   // $&
static mrb_sym sym_dollar_backtick;    // $`
static mrb_sym sym_dollar_quote;       // $'
static mrb_sym sym_dollar_plus;        // $+
static mrb_sym sym_dollar_semicolon;   // $;
static mrb_sym sym_dollar_numbers[10]; // $0 to $9
static struct RClass* cls_onig_regexp_cache;
static struct RClass* cls_onig_match_data_cache;
#define ONIG_SYM_TILDE(mrb)            sym_dollar_tilde
#define ONIG_SYM_AMPERSAND(mrb)        sym_dollar_ampersand
#define ONIG_SYM_BACKTICK(mrb)         sym_dollar_backtick
#define ONIG_SYM_QUOTE(mrb)            sym_dollar_quote
#define ONIG_SYM_PLUS(mrb)             sym_dollar_plus
#define ONIG_SYM_SEMICOLON(mrb)        sym_dollar_semicolon
#define ONIG_SYM_NUMBER(mrb, idx)      sym_dollar_numbers[(idx)]
#define ONIG_REGEXP_CLASS(mrb)         cls_onig_regexp_cache
#define ONIG_MATCH_DATA_CLASS(mrb)     cls_onig_match_data_cache
#define ONIG_CACHE_REGEXP_CLASS(c)     (cls_onig_regexp_cache = (c))
#define ONIG_CACHE_MATCH_DATA_CLASS(c) (cls_onig_match_data_cache = (c))
#else
#define ONIG_SYM_TILDE(mrb)            mrb_intern_lit((mrb), "$~")
#define ONIG_SYM_AMPERSAND(mrb)        mrb_intern_lit((mrb), "$&")
#define ONIG_SYM_BACKTICK(mrb)         mrb_intern_lit((mrb), "$`")
#define ONIG_SYM_QUOTE(mrb)            mrb_intern_lit((mrb), "$'")
#define ONIG_SYM_PLUS(mrb)             mrb_intern_lit((mrb), "$+")
#define ONIG_SYM_SEMICOLON(mrb)        mrb_intern_lit((mrb), "$;")
#define ONIG_SYM_NUMBER(mrb, idx)      onig_dollar_number_sym((mrb), (idx))
#define ONIG_REGEXP_CLASS(mrb)         mrb_class_get_id((mrb), MRB_SYM(OnigRegexp))
#define ONIG_MATCH_DATA_CLASS(mrb)     mrb_class_get_id((mrb), MRB_SYM(OnigMatchData))
#define ONIG_CACHE_REGEXP_CLASS(c)     ((void)0)
#define ONIG_CACHE_MATCH_DATA_CLASS(c) ((void)0)

static mrb_sym
onig_dollar_number_sym(mrb_state* mrb, int idx) {
  char const n[] = { '$', (char)('0' + idx) };
  return mrb_intern(mrb, n, 2);
}
#endif

static const char utf8len_codepage[256] =
{
  1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
  1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
  1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
  1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
  1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
  1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
  2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
  3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,4,4,4,4,4,1,1,1,1,1,1,1,1,1,1,1,
};

static mrb_value match_data_to_a(mrb_state* mrb, mrb_value self);
static mrb_value match_data_post_match(mrb_state* mrb, mrb_value self);
static mrb_value match_data_pre_match(mrb_state* mrb, mrb_value self);

static mrb_int
utf8len(const char* p, const char* e)
{
  mrb_int len;
  mrb_int i;

  len = utf8len_codepage[(unsigned char)*p];
  if (p + len > e) return 1;
  for (i = 1; i < len; ++i)
    if ((p[i] & 0xc0) != 0x80)
      return 1;
  return len;
}

// The number of bytes of the character of str at the byte position pos: 1 at
// the end of str, and for a byte that does not start a whole character of str.
static int
char_len_at(mrb_value str, mrb_int pos)
{
  const char* const s = RSTRING_PTR(str);
  mrb_int const len = RSTRING_LEN(str);

  return pos < len ? (int)utf8len(s + pos, s + len) : 1;
}

static void
onig_regexp_free(mrb_state *mrb, void *p) {
  onig_free((OnigRegex) p);
}

static struct mrb_data_type mrb_onig_regexp_type = {
  "PosixRegexp", onig_regexp_free
};

#define ONIG_REGEXP_P(obj) \
  ((mrb_type(obj) == MRB_TT_DATA) && (DATA_TYPE(obj) == &mrb_onig_regexp_type))

static void
match_data_free(mrb_state* mrb, void* p) {
  (void)mrb;
  onig_region_free((OnigRegion*)p, 1);
}

static struct mrb_data_type mrb_onig_region_type = {
  "OnigRegion", match_data_free
};

// The bytes of str from the byte position beg to beg + len, as a new String
// that shares the memory of str when it is long: a method that takes the texts
// before and after each match does not copy str each time.
static mrb_value
onig_str_substr(mrb_state *mrb, mrb_value str, mrb_int beg, mrb_int len)
{
#ifdef MRB_UTF8_STRING
  /* mrb_str_substr below counts characters in this build, so that it would
     also go through str from its start each time.

     Clamp beg and len to the string's range. A region that did not match
     leaves ONIG_REGION_NOTPOS (-1) in its beg/end; the clamp brings such an
     index into range. mrb_str_substr clamps by itself. */
  mrb_int const slen = RSTRING_LEN(str);
  if (beg < 0) {
    beg = 0;
  } else if (beg > slen) {
    beg = slen;
  }
  if (len < 0) {
    len = 0;
  } else if (len > slen - beg) {
    len = slen - beg;
  }
  mrb_value const part = mrb_str_byte_subseq(mrb, str, beg, len);
  // The characters of a part are those of UTF-8, also when str is binary
  // (String#b).
  RSTR_ENCODING_SET(mrb_str_ptr(part), MRB_STR_ENCODING_DEFAULT);
  return part;
#else
  return mrb_str_substr(mrb, str, beg, len);
#endif
}

// A String that shares its memory with a longer one has no NUL at its end.
static mrb_bool str_has_char(mrb_value str, char c)
{
  return memchr(RSTRING_PTR(str), c, RSTRING_LEN(str)) != NULL;
}

static mrb_value
onig_regexp_initialize(mrb_state *mrb, mrb_value self) {
  mrb_value str, flag = mrb_nil_value(), code = mrb_nil_value();
  mrb_get_args(mrb, "S|oo", &str, &flag, &code);

  int cflag = 0;
  OnigEncoding enc = ONIG_ENCODING_UTF8;
  if(mrb_string_p(code)) {
    if (str_has_char(code, 'n') || str_has_char(code, 'N')) {
      enc = ONIG_ENCODING_ASCII;
    }
  }
  if(mrb_nil_p(flag)) {
  } else if(mrb_type(flag) == MRB_TT_TRUE) {
    cflag |= ONIG_OPTION_IGNORECASE;
  } else if(mrb_fixnum_p(flag)) {
    int int_flags = mrb_fixnum(flag);
    if(int_flags & 0x1) { cflag |= ONIG_OPTION_IGNORECASE; }
    if(int_flags & 0x2) { cflag |= ONIG_OPTION_EXTEND; }
    if(int_flags & 0x4) { cflag |= ONIG_OPTION_MULTILINE; }
  } else if(mrb_string_p(flag)) {
    if (str_has_char(flag, 'i')) {
      cflag |= ONIG_OPTION_IGNORECASE;
    }
    if (str_has_char(flag, 'x')) {
      cflag |= ONIG_OPTION_EXTEND;
    }
    if (str_has_char(flag, 'm')) {
      cflag |= ONIG_OPTION_MULTILINE;
    }
  } else {
    mrb_raisef(mrb, E_ARGUMENT_ERROR, "unknown regexp flag: %S", flag);
  }

  // onigmo reads the whole length of the last character of the source, also
  // when str ends inside of it: the bytes that are missing are NULs then.
  mrb_int const len = RSTRING_LEN(str);
  mrb_value source = str;
  if (len > 0 && (unsigned char)RSTRING_PTR(str)[len - 1] >= 0x80) {
    source = mrb_str_new(mrb, RSTRING_PTR(str), len);
    mrb_str_cat_lit(mrb, source, "\0\0\0");
  }

  OnigErrorInfo einfo;
  OnigRegex reg;
  int result = onig_new(&reg, (OnigUChar*)RSTRING_PTR(source), (OnigUChar*)RSTRING_PTR(source) + len,
                        cflag, enc, ONIG_SYNTAX_RUBY, &einfo);
  if (result != ONIG_NORMAL) {
    char err[ONIG_MAX_ERROR_MESSAGE_LEN] = "";
    onig_error_code_to_str((OnigUChar*)err, result, &einfo);
    mrb_raisef(mrb, E_REGEXP_ERROR, "'%S' is an invalid regular expression because %S.",
               str, mrb_str_new_cstr(mrb, err));
  }
  mrb_iv_set(mrb, self, MRB_IVSYM(source), str);

  DATA_PTR(self) = reg;
  DATA_TYPE(self) = &mrb_onig_regexp_type;

  return self;
}

static mrb_value
create_onig_region(mrb_state* mrb, mrb_value const str, mrb_value rex) {
  mrb_assert(mrb_string_p(str));
  mrb_assert(mrb_type(rex) == MRB_TT_DATA && DATA_TYPE(rex) == &mrb_onig_regexp_type);
  mrb_value const c = mrb_obj_value(mrb_data_object_alloc(
      mrb, ONIG_MATCH_DATA_CLASS(mrb), onig_region_new(), &mrb_onig_region_type));
  mrb_iv_set(mrb, c, MRB_SYM(string), mrb_str_dup(mrb, str));
  mrb_iv_set(mrb, c, MRB_SYM(regexp), rex);
  return c;
}

#define MATCH_VALUE_NIL_OR(v) (mrb_nil_p(match_value) ? mrb_nil_value() : (v))

static void
onig_gv_set(mrb_state* mrb, mrb_value match_value) {

  mrb_gv_set(mrb, ONIG_SYM_TILDE(mrb), match_value);
  mrb_gv_set(mrb, ONIG_SYM_AMPERSAND(mrb),
             MATCH_VALUE_NIL_OR(mrb_ary_entry(match_data_to_a(mrb, match_value), 0)));
  mrb_gv_set(mrb, ONIG_SYM_BACKTICK(mrb),
             MATCH_VALUE_NIL_OR(match_data_pre_match(mrb, match_value)));
  mrb_gv_set(mrb, ONIG_SYM_QUOTE(mrb),
             MATCH_VALUE_NIL_OR(match_data_post_match(mrb, match_value)));
  mrb_gv_set(mrb, ONIG_SYM_PLUS(mrb),
             MATCH_VALUE_NIL_OR(mrb_ary_entry(match_data_to_a(mrb, match_value), -1)));

  // $1 to $9
  int idx = 1;
  if (mrb_nil_p(match_value)) {
    for (; idx < 10; ++idx) {
      mrb_gv_remove(mrb, ONIG_SYM_NUMBER(mrb, idx));
    }
  } else {
    OnigRegion* const match = (OnigRegion*)DATA_PTR(match_value);

    // Set $1 to $9 based on match->num_regs
    int const idx_max = match->num_regs > 10? 10 : match->num_regs;

    // Set available capture groups ($1 to $9)
    for (; idx < 10; ++idx) {
      if (idx_max > idx) {
        mrb_gv_set(mrb, ONIG_SYM_NUMBER(mrb, idx), mrb_funcall_id(mrb, match_value, MRB_OPSYM(aref), 1, mrb_fixnum_value(idx)));
      } else {
        mrb_gv_remove(mrb, ONIG_SYM_NUMBER(mrb, idx));
      }
    }
  }
}

#define MISMATCH_NIL_OR(v) (result == ONIG_MISMATCH ? mrb_nil_value() : (v))

// The most steps that the searches of one call of a method may take: this many
// (Regexp.step_limit), and ONIG_STEPS_PER_BYTE for each byte of the String. A
// step is one way back to another alternative of the expression, one more
// round of a loop, one call of a group, one character of ".*", or one byte of a
// comparison with a group. A search in an expression with nested or adjacent
// loops can take a number of steps that grows with the square of the length of
// the String, or faster, and nginx handles no other request of the worker
// meanwhile.
#define ONIG_STEP_LIMIT 100000000
#define ONIG_STEPS_PER_BYTE 100

// Whether a script of any mrb_state of this process has set Regexp.step_limit.
// Without it, no search looks the instance variable up.
static mrb_bool step_limit_set = FALSE;

static mrb_int
onig_step_limit(mrb_state* mrb) {
  if (step_limit_set) {
    mrb_value const limit = mrb_obj_iv_get(mrb, (struct RObject*)ONIG_REGEXP_CLASS(mrb), MRB_IVSYM(step_limit));
    if (mrb_integer_p(limit)) { return mrb_integer(limit); }
  }
  return ONIG_STEP_LIMIT;
}

// The steps that are left for the searches of a method in str
static unsigned long long
onig_steps_for(mrb_state* mrb, mrb_value str) {
  mrb_int const limit = onig_step_limit(mrb);

  return limit == 0 ? ~0ULL : (unsigned long long)limit + (unsigned long long)RSTRING_LEN(str) * ONIG_STEPS_PER_BYTE;
}

// true for the error of a search that took more steps than its limit
static mrb_bool
onig_is_limit_error(int result) {
#ifdef ONIG_HAVE_SEARCH_WITH_STEP_LIMIT
  if (result == ONIGERR_SEARCH_STEP_LIMIT_OVER) { return TRUE; }
#endif
#ifdef ONIGERR_RETRY_LIMIT_IN_SEARCH_OVER
  if (result == ONIGERR_RETRY_LIMIT_IN_SEARCH_OVER) { return TRUE; }
#endif
#ifdef ONIGERR_RETRY_LIMIT_IN_MATCH_OVER
  if (result == ONIGERR_RETRY_LIMIT_IN_MATCH_OVER) { return TRUE; }
#endif
  return FALSE;
}

// Searches str from the byte position pos, and subtracts the steps that the
// search took from *steps. It sets region, and neither Regexp.last_match nor
// the global variables.
static int
onig_search_str(mrb_state* mrb, OnigRegex reg, mrb_value str, mrb_int pos, OnigRegion* region,
                unsigned long long* steps) {
  mrb_assert(mrb_string_p(str));
  OnigUChar const* str_ptr = (OnigUChar const*)RSTRING_PTR(str);
  mrb_int const len = RSTRING_LEN(str);
#ifdef ONIG_HAVE_SEARCH_WITH_STEP_LIMIT
  int const result =
      onig_search_with_step_limit(reg, str_ptr, str_ptr + len, str_ptr + pos, str_ptr + len, region, 0, steps);
#else
  // A library of the system: Oniguruma has a limit for each search, Onigmo has none.
#ifdef ONIGERR_RETRY_LIMIT_IN_SEARCH_OVER
  onig_set_retry_limit_in_search(*steps > ULONG_MAX - 1 ? 0 : (unsigned long)*steps);
#endif
  int const result = onig_search(reg, str_ptr, str_ptr + len, str_ptr + pos, str_ptr + len, region, 0);
#endif
  if (result != ONIG_MISMATCH && result < 0) {
    char err[ONIG_MAX_ERROR_MESSAGE_LEN] = "";
    onig_error_code_to_str((OnigUChar*)err, result);
    mrb_value const exc = mrb_exc_new(mrb, E_REGEXP_ERROR, err, strlen(err));
    // for the end of an mruby_set handler (ngx_mrb_is_search_limit_error)
    if (onig_is_limit_error(result)) { mrb_iv_set(mrb, exc, MRB_SYM(search_limit), mrb_true_value()); }
    mrb_exc_raise(mrb, exc);
  }
  // When str ends inside of a character, onigmo can take the whole length of
  // the character and end a match after the end of str.
  if (region && result >= 0 && len > 0 && str_ptr[len - 1] >= 0x80) {
    for (int i = 0; i < region->num_regs; ++i) {
      if (region->beg[i] > len) { region->beg[i] = len; }
      if (region->end[i] > len) { region->end[i] = len; }
    }
  }
  return result;
}

static int
onig_match_common(mrb_state* mrb, OnigRegex reg, mrb_value match_value, mrb_value str, int pos,
                  unsigned long long* steps) {
  mrb_assert(DATA_TYPE(match_value) == &mrb_onig_region_type);
  int const result = onig_search_str(mrb, reg, str, pos, (OnigRegion*)DATA_PTR(match_value), steps);

  mrb_obj_iv_set(mrb, (struct RObject*)ONIG_REGEXP_CLASS(mrb), MRB_IVSYM(last_match), MISMATCH_NIL_OR(match_value));

  if (mrb_class_get_id(mrb, MRB_SYM(Regexp)) == ONIG_REGEXP_CLASS(mrb) &&
    mrb_bool(mrb_obj_iv_get(mrb, (struct RObject*)ONIG_REGEXP_CLASS(mrb), MRB_IVSYM(set_global_variables))))
  {
    onig_gv_set(mrb, MISMATCH_NIL_OR(match_value));
  }

  return result;
}

static mrb_value
reg_operand(mrb_state *mrb, mrb_value obj) {
  mrb_value ret;

  if (mrb_symbol_p(obj)) {
    ret = mrb_sym2str(mrb, mrb_symbol(obj));
  }
  else {
    ret = mrb_string_type(mrb, obj);
  }
  return ret;
}

static mrb_value
onig_regexp_match(mrb_state *mrb, mrb_value self) {
  mrb_value str = mrb_nil_value();
  OnigRegex reg;
  mrb_int pos = 0;
  mrb_value block = mrb_nil_value();

  mrb_get_args(mrb, "o|i&", &str, &pos, &block);
  if (mrb_nil_p(str)) {
    return mrb_nil_value();
  }
  str = reg_operand(mrb, str);
  if (pos < 0 || (pos > 0 && pos >= RSTRING_LEN(str))) {
    return mrb_nil_value();
  }

  Data_Get_Struct(mrb, self, &mrb_onig_regexp_type, reg);

  mrb_value const ret = create_onig_region(mrb, str, self);
  unsigned long long steps = onig_steps_for(mrb, str);
  if (onig_match_common(mrb, reg, ret, str, pos, &steps) == ONIG_MISMATCH) {
    return mrb_nil_value();
  }

  if (mrb_nil_p(block)) {
    return ret;
  } else {
    return mrb_yield(mrb, block, ret);
  }
}

static mrb_value
onig_regexp_match_p(mrb_state *mrb, mrb_value self) {
  mrb_value str = mrb_nil_value();
  mrb_int pos = 0;
  OnigRegex reg;

  mrb_get_args(mrb, "o|i", &str, &pos);
  if (mrb_nil_p(str)) {
    return mrb_nil_value();
  }
  str = reg_operand(mrb, str);
  if (pos < 0 || (pos > 0 && pos >= RSTRING_LEN(str))) {
    return mrb_nil_value();
  }

  Data_Get_Struct(mrb, self, &mrb_onig_regexp_type, reg);
  unsigned long long steps = onig_steps_for(mrb, str);
  return mrb_bool_value(onig_search_str(mrb, reg, str, pos, NULL, &steps) != ONIG_MISMATCH);
}

static mrb_value
string_match_p(mrb_state *mrb, mrb_value self) {
  mrb_value str = self;
  mrb_value re;
  mrb_int pos = 0;
  OnigRegex reg;

  mrb_get_args(mrb, "o|i", &re, &pos);
  if (mrb_string_p(re)) {
    // a String is the source of an expression, as in CRuby
    re = mrb_obj_new(mrb, ONIG_REGEXP_CLASS(mrb), 1, &re);
  }
  Data_Get_Struct(mrb, re, &mrb_onig_regexp_type, reg);
  if (pos < 0 || (pos > 0 && pos >= RSTRING_LEN(str))) {
    return mrb_nil_value();
  }

  if (mrb_nil_p(str)) {
    return mrb_nil_value();
  }
  str = mrb_string_type(mrb, str);

  unsigned long long steps = onig_steps_for(mrb, str);
  return mrb_bool_value(onig_search_str(mrb, reg, str, pos, NULL, &steps) != ONIG_MISMATCH);
}

static mrb_value
onig_regexp_equal(mrb_state *mrb, mrb_value self) {
  mrb_value other;
  OnigRegex self_reg, other_reg;

  mrb_get_args(mrb, "o", &other);
  if (mrb_obj_equal(mrb, self, other)){
    return mrb_true_value();
  }
  if (mrb_nil_p(other)) {
    return mrb_false_value();
  }
  if (!mrb_obj_is_kind_of(mrb, other, ONIG_REGEXP_CLASS(mrb))) {
    return mrb_false_value();
  }
  Data_Get_Struct(mrb, self, &mrb_onig_regexp_type, self_reg);
  Data_Get_Struct(mrb, other, &mrb_onig_regexp_type, other_reg);

  if (!self_reg || !other_reg){
      mrb_raise(mrb, E_RUNTIME_ERROR, "Invalid OnigRegexp");
  }
  if (onig_get_options(self_reg) != onig_get_options(other_reg)){
      return mrb_false_value();
  }
  return mrb_str_equal(mrb, mrb_iv_get(mrb, self, MRB_IVSYM(source)), mrb_iv_get(mrb, other, MRB_IVSYM(source))) ?
      mrb_true_value() : mrb_false_value();
}

static mrb_value
onig_regexp_casefold_p(mrb_state *mrb, mrb_value self) {
  OnigRegex reg;

  Data_Get_Struct(mrb, self, &mrb_onig_regexp_type, reg);
  return (onig_get_options(reg) & ONIG_OPTION_IGNORECASE) ? mrb_true_value() : mrb_false_value();
}

typedef struct {
  mrb_state* mrb;
  mrb_value names;
} foreach_name_data;

static int
foreach_name(const OnigUChar* name, const OnigUChar* name_end, int num, int* num_list, OnigRegex reg, void* arg) {
  foreach_name_data* data = (foreach_name_data*)arg;
  mrb_state* mrb = data->mrb;
  mrb_value key, indexes;

  key = mrb_str_new(mrb, (const char*)name, name_end - name);
  indexes = mrb_ary_new_capa(mrb, (mrb_int)num);
  for(int i = 0; i < num; i++) {
    mrb_ary_push(mrb, indexes, mrb_int_value(mrb, num_list[i]));
  }
  mrb_hash_set(mrb, data->names, key, indexes);

  return ONIG_NORMAL;
}

static mrb_value
onig_regexp_named_captures_common(mrb_state* mrb, mrb_value self) {
  OnigRegex reg;
  foreach_name_data data;
  int count, result;

  Data_Get_Struct(mrb, self, &mrb_onig_regexp_type, reg);

  count = onig_number_of_names(reg);
  data.mrb = mrb;
  data.names = mrb_hash_new_capa(mrb, (mrb_int)count);

  result = onig_foreach_name(reg, foreach_name, &data);
  if (result != ONIG_NORMAL) {
    mrb_raisef(mrb, E_REGEXP_ERROR, "onig_foreach_name error");
  }

  return data.names;
}

static mrb_value
onig_regexp_named_captures(mrb_state* mrb, mrb_value self) {
  return onig_regexp_named_captures_common(mrb, self);
}

static mrb_value
onig_regexp_names(mrb_state* mrb, mrb_value self) {
  return mrb_hash_keys(mrb, onig_regexp_named_captures_common(mrb, self));
}
static mrb_value
onig_regexp_options(mrb_state *mrb, mrb_value self) {
  OnigRegex reg;
  Data_Get_Struct(mrb, self, &mrb_onig_regexp_type, reg);
  return mrb_fixnum_value(onig_get_options(reg));
}

static char *
option_to_str(char str[4], int options) {
  char *p = str;
  if (options & ONIG_OPTION_MULTILINE) *p++ = 'm';
  if (options & ONIG_OPTION_IGNORECASE) *p++ = 'i';
  if (options & ONIG_OPTION_EXTEND) *p++ = 'x';
  *p = 0;
  return str;
}

// Adds the source of an expression to str, as the text of one. A backslash goes
// with the character after it, so that "\/" stays as it is; a slash without one
// gets it. With space, white space stays as it is too: with the option x, it is
// no part of what the expression matches.
static mrb_value
regexp_expr_str(mrb_state *mrb, mrb_value str, const char *p, int len, mrb_bool space) {
  const char *pend;
  char buf[5];

  pend = (const char *) p + len;
  for (;p < pend; p++) {
    unsigned char c, cc;

    c = *p;
    if (c == '\\' && pend - p > 1) {
      const char *start = p;
      // written as \n and the like below, which has a backslash already
      if (!space && p[1] != ' ' && ISSPACE((unsigned char)p[1])) continue;
      p++;
      // all the bytes of a character outside ASCII
      while ((unsigned char)*p >= 0x80 && pend - p > 1 && ((unsigned char)p[1] & 0xc0) == 0x80) p++;
      mrb_str_cat(mrb, str, start, p - start + 1);
      continue;
    }
    if (c == '/') {
      buf[0] = '\\'; buf[1] = c;
      mrb_str_cat(mrb, str, buf, 2);
      continue;
    }
    if (ISPRINT(c) || (space && ISSPACE(c))) {
      buf[0] = c;
      mrb_str_cat(mrb, str, buf, 1);
      continue;
    }
    switch (c) {
      case '\n': cc = 'n'; break;
      case '\r': cc = 'r'; break;
      case '\t': cc = 't'; break;
      default: cc = 0; break;
    }
    if (cc) {
      buf[0] = '\\';
      buf[1] = (char)cc;
      mrb_str_cat(mrb, str, buf, 2);
      continue;
    }
    else {
      buf[0] = '\\';
      buf[3] = '0' + c % 8; c /= 8;
      buf[2] = '0' + c % 8; c /= 8;
      buf[1] = '0' + c % 8;
      mrb_str_cat(mrb, str, buf, 4);
      continue;
    }
  }
  return str;
}

static mrb_value
onig_regexp_inspect(mrb_state *mrb, mrb_value self) {
  OnigRegex reg;
  Data_Get_Struct(mrb, self, &mrb_onig_regexp_type, reg);
  mrb_value str = mrb_str_new_lit(mrb, "/");
  mrb_value src = mrb_iv_get(mrb, self, MRB_IVSYM(source));
  regexp_expr_str(mrb, str, (const char *)RSTRING_PTR(src), RSTRING_LEN(src), FALSE);
  mrb_str_cat_lit(mrb, str, "/");
  char opts[4];
  if (*option_to_str(opts, onig_get_options(reg))) {
    mrb_str_cat_cstr(mrb, str, opts);
  }
  if (onig_get_encoding(reg) == ONIG_ENCODING_ASCII) {
    mrb_str_cat_lit(mrb, str, "n");
  }
  return str;
}

// The options of the expression, then its whole source as it is, also when the
// source starts with options of its own: "(?-mix:(?i:a))" for /(?i:a)/. The
// source can be a part of a longer String, which has no NUL at its end, and can
// have a NUL in it.
static mrb_value
onig_regexp_to_s(mrb_state *mrb, mrb_value self) {
  int options;
  const int embeddable = ONIG_OPTION_MULTILINE|ONIG_OPTION_IGNORECASE|ONIG_OPTION_EXTEND;
  mrb_value str = mrb_str_new_lit(mrb, "(?");
  char optbuf[5];

  OnigRegex reg;
  Data_Get_Struct(mrb, self, &mrb_onig_regexp_type, reg);
  options = onig_get_options(reg);
  mrb_value src = mrb_iv_get(mrb, self, MRB_IVSYM(source));

  if (*option_to_str(optbuf, options)) mrb_str_cat_cstr(mrb, str, optbuf);

  if ((options & embeddable) != embeddable) {
    optbuf[0] = '-';
    option_to_str(optbuf + 1, ~options);
    mrb_str_cat_cstr(mrb, str, optbuf);
  }

  mrb_str_cat_cstr(mrb, str, ":");
  regexp_expr_str(mrb, str, RSTRING_PTR(src), RSTRING_LEN(src), TRUE);
  mrb_str_cat_cstr(mrb, str, ")");
  return str;
}


static mrb_value
onig_regexp_version(mrb_state* mrb, mrb_value self) {
  (void)self;
  return mrb_str_new_cstr(mrb, onig_version());
}

static mrb_value
match_data_to_a(mrb_state* mrb, mrb_value self);

static mrb_int
match_data_actual_index(mrb_state* mrb, mrb_value self, mrb_value idx_value) {
  if(mrb_fixnum_p(idx_value)) { return mrb_fixnum(idx_value); }

  char const* name = NULL;
  char const* name_end = NULL;
  if(mrb_symbol_p(idx_value)) {
    mrb_int sym_len;
    name = mrb_sym2name_len(mrb, mrb_symbol(idx_value), &sym_len);
    name_end = name + sym_len;
  } else if(mrb_string_p(idx_value)) {
    name = RSTRING_PTR(idx_value);
    name_end = name + RSTRING_LEN(idx_value);
  } else { mrb_assert(FALSE); }
  mrb_assert(name && name_end);

  mrb_value const regexp = mrb_iv_get(mrb, self, MRB_SYM(regexp));
  mrb_assert(!mrb_nil_p(regexp));
  mrb_assert(DATA_TYPE(regexp) == &mrb_onig_regexp_type);
  mrb_assert(DATA_TYPE(self) == &mrb_onig_region_type);
  int const idx = onig_name_to_backref_number(
      (OnigRegex)DATA_PTR(regexp), (OnigUChar const*)name, (OnigUChar const*)name_end,
      (OnigRegion*)DATA_PTR(self));
  if (idx < 0) {
    mrb_raisef(mrb, E_INDEX_ERROR, "undefined group name reference: %S", idx_value);
  }
  return idx;
}

// ISO 15.2.16.3.1
static mrb_value
match_data_index(mrb_state* mrb, mrb_value self) {
  mrb_value src;
  mrb_int argc; mrb_value *argv;

  mrb_get_args(mrb, "*", &argv, &argc);

  src = match_data_to_a(mrb, self);

  if (argc == 1) {
    switch (mrb_type(argv[0])) {
    case MRB_TT_FIXNUM:
    case MRB_TT_SYMBOL:
    case MRB_TT_STRING:
      return mrb_ary_entry(src, match_data_actual_index(mrb, self, argv[0]));
    default: break;
    }
  }

  return mrb_funcall_argv(mrb, src, MRB_OPSYM(aref), argc, argv);
}

#define match_data_check_index(idx) \
  if(idx < 0 || reg->num_regs <= idx) \
    mrb_raisef(mrb, E_INDEX_ERROR, "index %S out of matches", mrb_fixnum_value(idx)) \

// ISO 15.2.16.3.2
static mrb_value
match_data_begin(mrb_state* mrb, mrb_value self) {
  mrb_value idx_value;
  mrb_get_args(mrb, "o", &idx_value);
  OnigRegion* reg;
  Data_Get_Struct(mrb, self, &mrb_onig_region_type, reg);
  mrb_int const idx = match_data_actual_index(mrb, self, idx_value);
  match_data_check_index(idx);
  return mrb_fixnum_value(reg->beg[idx]);
}

// ISO 15.2.16.3.3
static mrb_value
match_data_captures(mrb_state* mrb, mrb_value self) {
  mrb_value ary = match_data_to_a(mrb, self);
  return mrb_ary_new_from_values(mrb, RARRAY_LEN(ary) - 1, RARRAY_PTR(ary) + 1);
}

// ISO 15.2.16.3.4
static mrb_value
match_data_end(mrb_state* mrb, mrb_value self) {
  mrb_value idx_value;
  mrb_get_args(mrb, "o", &idx_value);
  OnigRegion* reg;
  Data_Get_Struct(mrb, self, &mrb_onig_region_type, reg);
  mrb_int const idx = match_data_actual_index(mrb, self, idx_value);
  match_data_check_index(idx);
  return mrb_fixnum_value(reg->end[idx]);
}

// ISO 15.2.16.3.5
static mrb_value
match_data_copy(mrb_state* mrb, mrb_value self) {
  mrb_value src_val;
  mrb_get_args(mrb, "o", &src_val);

  OnigRegion* src;
  Data_Get_Struct(mrb, src_val, &mrb_onig_region_type, src);

  OnigRegion* dst = onig_region_new();
  onig_region_copy(dst, src);

  DATA_PTR(self) = dst;
  DATA_TYPE(self) = &mrb_onig_region_type;
  mrb_iv_set(mrb, self, MRB_SYM(string), mrb_iv_get(mrb, src_val, MRB_SYM(string)));
  mrb_iv_set(mrb, self, MRB_SYM(regexp), mrb_iv_get(mrb, src_val, MRB_SYM(regexp)));
  return self;
}

// ISO 15.2.16.3.6
// ISO 15.2.16.3.10
static mrb_value
match_data_length(mrb_state* mrb, mrb_value self) {
  OnigRegion* reg;
  Data_Get_Struct(mrb, self, &mrb_onig_region_type, reg);
  return mrb_fixnum_value(reg->num_regs);
}

// ISO 15.2.16.3.7
static mrb_value
match_data_offset(mrb_state* mrb, mrb_value self) {
  mrb_value idx_value;
  mrb_get_args(mrb, "o", &idx_value);
  OnigRegion* reg;
  Data_Get_Struct(mrb, self, &mrb_onig_region_type, reg);
  mrb_int const idx = match_data_actual_index(mrb, self, idx_value);
  match_data_check_index(idx);
  mrb_value ret = mrb_ary_new_capa(mrb, 2);
  mrb_ary_push(mrb, ret, mrb_fixnum_value(reg->beg[idx]));
  mrb_ary_push(mrb, ret, mrb_fixnum_value(reg->end[idx]));
  return ret;
}

// ISO 15.2.16.3.8
static mrb_value
match_data_post_match(mrb_state* mrb, mrb_value self) {
  OnigRegion* reg;
  Data_Get_Struct(mrb, self, &mrb_onig_region_type, reg);
  mrb_value str = mrb_iv_get(mrb, self, MRB_SYM(string));
  /* A region that did not match leaves ONIG_REGION_NOTPOS (-1); there is no
     text after a match that did not happen, so return nil as Ruby does. */
  if (reg->end[0] == ONIG_REGION_NOTPOS) {
    return mrb_nil_value();
  }
  return onig_str_substr(mrb, str, reg->end[0], RSTRING_LEN(str) - reg->end[0]);
}

// ISO 15.2.16.3.9
static mrb_value
match_data_pre_match(mrb_state* mrb, mrb_value self) {
  OnigRegion* reg;
  Data_Get_Struct(mrb, self, &mrb_onig_region_type, reg);
  mrb_value str = mrb_iv_get(mrb, self, MRB_SYM(string));
  /* As in match_data_post_match: nil when the region did not match
     (ONIG_REGION_NOTPOS). */
  if (reg->beg[0] == ONIG_REGION_NOTPOS) {
    return mrb_nil_value();
  }
  return onig_str_substr(mrb, str, 0, reg->beg[0]);
}

// ISO 15.2.16.3.11
static mrb_value
match_data_string(mrb_state* mrb, mrb_value self) {
  return mrb_iv_get(mrb, self, MRB_SYM(string));
}

static mrb_value
match_data_regexp(mrb_state* mrb, mrb_value self) {
  return mrb_iv_get(mrb, self, MRB_SYM(regexp));
}

// ISO 15.2.16.3.12
static mrb_value
match_data_to_a(mrb_state* mrb, mrb_value self) {
  mrb_value cache = mrb_iv_get(mrb, self, MRB_SYM(cache));
  if(!mrb_nil_p(cache)) {
    return cache;
  }

  mrb_value str = mrb_iv_get(mrb, self, MRB_SYM(string));
  OnigRegion* reg;
  Data_Get_Struct(mrb, self, &mrb_onig_region_type, reg);

  mrb_value ret = mrb_ary_new_capa(mrb, reg->num_regs);
  int i, ai = mrb_gc_arena_save(mrb);
  for(i = 0; i < reg->num_regs; ++i) {
    if(reg->beg[i] == ONIG_REGION_NOTPOS) {
      mrb_ary_push(mrb, ret, mrb_nil_value());
    } else {
      mrb_ary_push(mrb, ret, onig_str_substr(mrb, str, reg->beg[i], reg->end[i] - reg->beg[i]));
    }
    mrb_gc_arena_restore(mrb, ai);
  }

  mrb_iv_set(mrb, self, MRB_SYM(cache), ret);
  return ret;
}

// ISO 15.2.16.3.13
static mrb_value
match_data_to_s(mrb_state* mrb, mrb_value self) {
  mrb_value str = mrb_iv_get(mrb, self, MRB_SYM(string));
  OnigRegion* reg;
  Data_Get_Struct(mrb, self, &mrb_onig_region_type, reg);
  return onig_str_substr(mrb, str, reg->beg[0], reg->end[0] - reg->beg[0]);
}

/* Append src[beg, end) to result, with beg and end bounded to src. A group
 * that did not participate has beg == end == -1; the bounds bring an index
 * that falls outside src into range before the copy. */
static void
onig_cat_region(mrb_state* mrb, mrb_value result, mrb_value src, mrb_int beg, mrb_int end)
{
  mrb_int const slen = RSTRING_LEN(src);
  if (beg < 0) { beg = 0; } else if (beg > slen) { beg = slen; }
  if (end < beg) { end = beg; } else if (end > slen) { end = slen; }
  mrb_str_cat(mrb, result, RSTRING_PTR(src) + beg, end - beg);
}

static void
append_replace_str(mrb_state* mrb, mrb_value result, mrb_value replace,
                   mrb_value src, OnigRegex reg, OnigRegion* match)
{
  if (mrb_hash_p(replace)) {
    mrb_value v = mrb_hash_get(mrb, replace, onig_str_substr(mrb, src, match->beg[0], match->end[0] - match->beg[0]));
    v = mrb_str_to_str(mrb, v);
    mrb_str_cat_str(mrb, result, v);
    return;
  }

  mrb_assert(mrb_string_p(replace));
  char const* ch;
  char const* const end = RSTRING_PTR(replace) + RSTRING_LEN(replace);
  for(ch = RSTRING_PTR(replace); ch < end; ++ch) {
    if (*ch != '\\' || (ch + 1) >= end) {
      mrb_str_cat(mrb, result, ch, 1);
      continue;
    }

    switch(*(++ch)) { // skip back slash and get next char
      case 'k': { // group name
        if ((ch + 2) >= end || ch[1] != '<') { goto replace_expr_error; }
        char const* name_beg = ch += 2;
        while (*ch != '>') { if(++ch == end) { goto replace_expr_error; } }
        mrb_assert(ch < end);
        mrb_assert(*ch == '>');
        int const idx = onig_name_to_backref_number(
            reg, (OnigUChar const*)name_beg, (OnigUChar const*)ch, match);
        if (idx < 0) {
          mrb_raisef(mrb, E_INDEX_ERROR, "undefined group name reference: %S",
                     onig_str_substr(mrb, replace, name_beg - RSTRING_PTR(replace), ch - name_beg));
        }
        onig_cat_region(mrb, result, src, match->beg[idx], match->end[idx]);
      } break;

      case '\\': // escaped back slash
        mrb_str_cat(mrb, result, ch, 1);
        break;

      default:
        if (isdigit(*ch)) { // group number 0-9
          int const idx = *ch - '0';
          if (idx < match->num_regs) {
            onig_cat_region(mrb, result, src, match->beg[idx], match->end[idx]);
          }
        } else {
          char const str[] = { '\\', *ch };
          mrb_str_cat(mrb, result, str, 2);
        }
        break;
    }
  }

  if(ch == end) { return; }

replace_expr_error:
  mrb_raisef(mrb, E_REGEXP_ERROR, "invalid replace expression: %S", replace);
}

// ISO 15.2.10.5.18
static mrb_value
string_gsub(mrb_state* mrb, mrb_value self) {
  mrb_value blk, match_expr, replace_expr = mrb_nil_value();
  int const argc = mrb_get_args(mrb, "&o|o", &blk, &match_expr, &replace_expr);

  if(!ONIG_REGEXP_P(match_expr)) {
    mrb_value argv[] = { match_expr, replace_expr };
    return mrb_funcall_with_block(mrb, self, MRB_SYM(string_gsub), argc, argv, blk);
  }

  if(argc == 1 && mrb_nil_p(blk)) {
    return mrb_funcall_id(mrb, self, MRB_SYM(to_enum), 2, mrb_symbol_value(MRB_SYM(onig_regexp_gsub)), match_expr);
  }

  if(!mrb_nil_p(blk) && !mrb_nil_p(replace_expr)) {
    blk = mrb_nil_value();
  }

  if (mrb_nil_p(blk) && !mrb_hash_p(replace_expr)) {
    replace_expr = mrb_string_type(mrb, replace_expr);
  }

  OnigRegex reg;
  Data_Get_Struct(mrb, match_expr, &mrb_onig_regexp_type, reg);
  mrb_value const result = mrb_str_new(mrb, NULL, 0);
  mrb_value match_value = create_onig_region(mrb, self, match_expr);
  OnigRegion* match = (OnigRegion*)DATA_PTR(match_value);
  int last_end_pos = 0;
  int const ai = mrb_gc_arena_save(mrb);
  // Ruby code runs between two matches when there is a block, or a Hash, whose
  // default can be a block. It can read $~ and keep it, so that each match then
  // has a MatchData of its own.
  mrb_bool const runs_ruby = !mrb_nil_p(blk) || mrb_hash_p(replace_expr);
  unsigned long long steps = onig_steps_for(mrb, self);

  while(1) {
    if(onig_match_common(mrb, reg, match_value, self, last_end_pos, &steps) == ONIG_MISMATCH) { break; }

    mrb_str_cat(mrb, result, RSTRING_PTR(self) + last_end_pos, match->beg[0] - last_end_pos);

    if(mrb_nil_p(blk)) {
      append_replace_str(mrb, result, replace_expr, self, reg, match);
    } else {
      mrb_value const tmp_str = mrb_str_to_str(mrb, mrb_yield(mrb, blk, onig_str_substr(
          mrb, self, match->beg[0], match->end[0] - match->beg[0])));
      mrb_assert(mrb_string_p(tmp_str));
      mrb_str_concat(mrb, result, tmp_str);
    }

    last_end_pos = match->end[0];
    if (match->beg[0] == match->end[0]) {
      /*
       * Always consume at least one character of the input string
       * in order to prevent infinite loops.
       */
      int const len = char_len_at(self, last_end_pos);
      if (RSTRING_LEN(self) < last_end_pos + len) {
        // $~ keeps this match. When one MatchData made all the searches, its
        // cache has the groups of the first match.
        if (!runs_ruby) { mrb_iv_remove(mrb, match_value, MRB_SYM(cache)); }
        break;
      }
      mrb_str_cat(mrb, result, RSTRING_PTR(self) + last_end_pos, len);
      last_end_pos += len;
    }

    mrb_gc_arena_restore(mrb, ai);
    if (runs_ruby) {
      match_value = create_onig_region(mrb, self, match_expr);
      match = (OnigRegion*)DATA_PTR(match_value);
    }
  }

  if (RSTRING_LEN(self) < last_end_pos) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "invalid byte sequence in UTF-8");
  }
  mrb_str_cat(mrb, result, RSTRING_PTR(self) + last_end_pos, RSTRING_LEN(self) - last_end_pos);
  return result;
}

// ISO 15.2.10.5.32
static mrb_value
string_scan(mrb_state* mrb, mrb_value self) {
  mrb_value blk, match_expr;
  mrb_get_args(mrb, "&o", &blk, &match_expr);

  if(!ONIG_REGEXP_P(match_expr)) {
    return mrb_funcall_with_block(mrb, self, MRB_SYM(string_scan),
                                  1, &match_expr, blk);
  }

  OnigRegex reg;
  Data_Get_Struct(mrb, match_expr, &mrb_onig_regexp_type, reg);
  mrb_value const result = mrb_nil_p(blk)? mrb_ary_new(mrb) : self;
  mrb_value m_value = create_onig_region(mrb, self, match_expr);
  OnigRegion* m = (OnigRegion*)DATA_PTR(m_value);
  int last_end_pos = 0;
  int i;
  int const ai = mrb_gc_arena_save(mrb);
  unsigned long long steps = onig_steps_for(mrb, self);

  while (1) {
    if(onig_match_common(mrb, reg, m_value, self, last_end_pos, &steps) == ONIG_MISMATCH) { break; }

    if(mrb_nil_p(blk)) {
      mrb_assert(mrb_array_p(result));
      if(m->num_regs == 1) {
        mrb_ary_push(mrb, result, onig_str_substr(mrb, self, m->beg[0], m->end[0] - m->beg[0]));
      } else {
        mrb_value const elem = mrb_ary_new_capa(mrb, m->num_regs - 1);
        for(i = 1; i < m->num_regs; ++i) {
          mrb_ary_push(mrb, elem, onig_str_substr(mrb, self, m->beg[i], m->end[i] - m->beg[i]));
        }
        mrb_ary_push(mrb, result, elem);
      }
    } else { // call block
      mrb_assert(mrb_string_p(result));
      if(m->num_regs == 1) {
        mrb_yield(mrb, blk, onig_str_substr(mrb, self, m->beg[0], m->end[0] - m->beg[0]));
      } else {
        mrb_value argv = mrb_ary_new_capa(mrb, m->num_regs - 1);
        for(i = 1; i < m->num_regs; ++i) {
          mrb_ary_push(mrb, argv, onig_str_substr(mrb, self, m->beg[i], m->end[i] - m->beg[i]));
        }
        mrb_yield(mrb, blk, argv);
      }
    }

    if (m->beg[0] == m->end[0]) {
      /*
      * Always consume at least one character of the input string
      */
      last_end_pos = m->end[0] + char_len_at(self, m->end[0]);
    } else {
      last_end_pos = m->end[0];
    }

    mrb_gc_arena_restore(mrb, ai);
    if (!mrb_nil_p(blk)) {
      // The block can read $~ and keep it: each match has a MatchData of its
      // own, as in string_gsub().
      m_value = create_onig_region(mrb, self, match_expr);
      m = (OnigRegion*)DATA_PTR(m_value);
    }
  }

  return result;
}

// ISO 15.2.10.5.35
static mrb_value
string_split(mrb_state* mrb, mrb_value self) {
  mrb_value pattern = mrb_nil_value(); mrb_int limit = 0;
  int argc = mrb_get_args(mrb, "|oi", &pattern, &limit);
  mrb_value result, tmp;
  mrb_bool lim_p = !(argc == 2 && 0 < limit);

  if(mrb_nil_p(pattern)) { // check $; global variable
    pattern = mrb_gv_get(mrb, ONIG_SYM_SEMICOLON(mrb));
    if (mrb_nil_p(pattern)) {
      pattern = mrb_str_new_lit(mrb, " ");
    } else if (!mrb_string_p(pattern) && !ONIG_REGEXP_P(pattern)) {
      mrb_raise(mrb, E_TYPE_ERROR, "value of $; must be String or Regexp");
    }
    if (argc == 0) { argc = 1; }
  }

  if (!ONIG_REGEXP_P(pattern)) {
    /* When another Regexp implementation (e.g. mruby core mruby-regexp) is
       present, a Regexp literal is not an OnigRegexp. Convert it via its
       source so that split() still works instead of failing to coerce it
       into a String. */
    if(!mrb_nil_p(pattern) && !mrb_string_p(pattern) &&
       mrb_respond_to(mrb, pattern, MRB_SYM(source))) {
      mrb_value src = mrb_funcall_id(mrb, pattern, MRB_SYM(source), 0);
      pattern = mrb_funcall_id(mrb, mrb_obj_value(ONIG_REGEXP_CLASS(mrb)), MRB_SYM(new), 1, src);
    }
  }

  if (!ONIG_REGEXP_P(pattern)) {
    if(!mrb_nil_p(pattern)) { pattern = mrb_string_type(mrb, pattern); }
    if(mrb_string_p(pattern) && RSTRING_LEN(pattern) == 0) {
      /* Special case - split into chars */
      pattern = mrb_funcall_id(mrb, mrb_obj_value(ONIG_REGEXP_CLASS(mrb)), MRB_SYM(new), 1, pattern);
    } else {
      return mrb_funcall_id(mrb, self, MRB_SYM(string_split), argc, pattern, mrb_fixnum_value(limit));
    }
  }

  if(RSTRING_LEN(self) == 0) { return mrb_ary_new(mrb); }
  if(limit == 1) { return mrb_ary_new_from_values(mrb, 1, &self); }

  result = mrb_ary_new(mrb);

  OnigRegex reg;
  Data_Get_Struct(mrb, pattern, &mrb_onig_regexp_type, reg);
  mrb_value const match_value = create_onig_region(mrb, self, pattern);
  OnigRegion* const match = (OnigRegion*)DATA_PTR(match_value);
  char const* const ptr = RSTRING_PTR(self);
  mrb_int len = RSTRING_LEN(self);
  mrb_int start = 0, beg = 0, end = 0;
  mrb_int idx = 0, i = 0;
  mrb_int last_null = 0;
  unsigned long long steps = onig_steps_for(mrb, self);
  if (argc == 2) { i = 1; }

  // The searches do not set the match variables, which are set once, below.
  // When the method raises here, they keep the values that they had.
  while ((end = onig_search_str(mrb, reg, self, start, match, &steps)) >= 0) {
    if (start == end && match->beg[0] == match->end[0]) {
      if (last_null == 1) {
        mrb_ary_push(mrb, result, onig_str_substr(mrb, self, beg, utf8len(ptr+beg, ptr+len)));
        beg = start;
      }
      else {
        if (start == len)
          start++;
        else
          start += utf8len(ptr+start, ptr+len);
        last_null = 1;
        continue;
      }
    }
    else {
      mrb_ary_push(mrb, result, onig_str_substr(mrb, self, beg, end-beg));
      beg = start = match->end[0];
    }
    last_null = 0;

    for (idx=1; idx < match->num_regs; idx++) {
      if (match->beg[idx] == -1) continue;
      if (match->beg[idx] == match->end[idx])
        tmp = mrb_str_new_lit(mrb, "");
      else
        tmp = onig_str_substr(mrb, self, match->beg[idx], match->end[idx]-match->beg[idx]);
      mrb_ary_push(mrb, result, tmp);
    }
    if (!lim_p && limit <= ++i) break;
  }

  mrb_obj_iv_set(mrb, (struct RObject*)ONIG_REGEXP_CLASS(mrb), MRB_IVSYM(last_match),
                 end == ONIG_MISMATCH ? mrb_nil_value() : match_value);
  onig_gv_set(mrb, match_value);

  if (RSTRING_LEN(self) > 0 && (!lim_p || RSTRING_LEN(self) > beg || limit < 0)) {
    if (RSTRING_LEN(self) == beg)
      tmp = mrb_str_new_lit(mrb, "");
    else
      tmp = onig_str_substr(mrb, self, beg, RSTRING_LEN(self)-beg);
    mrb_ary_push(mrb, result, tmp);
  }
  if (lim_p && limit == 0) {
    while ((len = RARRAY_LEN(result)) > 0 &&
        (tmp = mrb_ary_ref(mrb, result, len-1), RSTRING_LEN(tmp) == 0))
      mrb_ary_pop(mrb, result);
  }

  return result;
}

// ISO 15.2.10.5.36
static mrb_value
string_sub(mrb_state* mrb, mrb_value self) {
  mrb_value blk, match_expr, replace_expr = mrb_nil_value();
  int const argc = mrb_get_args(mrb, "&o|o", &blk, &match_expr, &replace_expr);

  if(!ONIG_REGEXP_P(match_expr)) {
    mrb_value argv[] = { match_expr, replace_expr };
    return mrb_funcall_with_block(mrb, self, MRB_SYM(string_sub), argc, argv, blk);
  }

  if(argc == 1 && mrb_nil_p(blk)) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "wrong number of arguments (given 1, expected 2)");
  }

  if(!mrb_nil_p(blk) && !mrb_nil_p(replace_expr)) {
    blk = mrb_nil_value();
  }

  if (mrb_nil_p(blk) && !mrb_hash_p(replace_expr)) {
    replace_expr = mrb_string_type(mrb, replace_expr);
  }

  OnigRegex reg;
  Data_Get_Struct(mrb, match_expr, &mrb_onig_regexp_type, reg);
  mrb_value const result = mrb_str_new(mrb, NULL, 0);
  mrb_value const match_value = create_onig_region(mrb, self, match_expr);
  OnigRegion* const match = (OnigRegion*)DATA_PTR(match_value);

  unsigned long long steps = onig_steps_for(mrb, self);
  int const onig_result = onig_match_common(mrb, reg, match_value, self, 0, &steps);
  if(onig_result == ONIG_MISMATCH) { return self; }

  mrb_str_cat(mrb, result, RSTRING_PTR(self), match->beg[0]);

  if(mrb_nil_p(blk)) {
    append_replace_str(mrb, result, replace_expr, self, reg, match);
  } else {
    mrb_value const tmp_str = mrb_str_to_str(mrb, mrb_yield(mrb, blk, onig_str_substr(
        mrb, self, match->beg[0], match->end[0] - match->beg[0])));
    mrb_assert(mrb_string_p(tmp_str));
    mrb_str_concat(mrb, result, tmp_str);
  }

  int const last_end_pos = match->end[0];
  mrb_str_cat(mrb, result, RSTRING_PTR(self) + last_end_pos, RSTRING_LEN(self) - last_end_pos);

  return result;
}

static mrb_value
onig_regexp_clear_global_variables(mrb_state* mrb, mrb_value self) {
  mrb_gv_remove(mrb, ONIG_SYM_TILDE(mrb));
  mrb_gv_remove(mrb, ONIG_SYM_AMPERSAND(mrb));
  mrb_gv_remove(mrb, ONIG_SYM_BACKTICK(mrb));
  mrb_gv_remove(mrb, ONIG_SYM_QUOTE(mrb));
  mrb_gv_remove(mrb, ONIG_SYM_PLUS(mrb));

  // Remove $1 to $9 global variables
  int idx;
  for (idx = 1; idx < 10; ++idx) {
    mrb_gv_remove(mrb, ONIG_SYM_NUMBER(mrb, idx));
  }

  return self;
}

static mrb_value
onig_regexp_does_set_global_variables(mrb_state* mrb, mrb_value self) {
  (void)self;
  return mrb_obj_iv_get(mrb, (struct RObject*)ONIG_REGEXP_CLASS(mrb),
                        MRB_IVSYM(set_global_variables));
}
static mrb_value
onig_regexp_set_set_global_variables(mrb_state* mrb, mrb_value self) {
  mrb_value arg;
  mrb_get_args(mrb, "o", &arg);
  mrb_value const ret = mrb_bool_value(mrb_bool(arg));
  mrb_obj_iv_set(mrb, (struct RObject*)ONIG_REGEXP_CLASS(mrb),
                 MRB_IVSYM(set_global_variables), ret);
  onig_regexp_clear_global_variables(mrb, self);
  return ret;
}

static mrb_value
onig_regexp_get_step_limit(mrb_state* mrb, mrb_value self) {
  (void)self;
  return mrb_int_value(mrb, onig_step_limit(mrb));
}

// 0 is no limit, and nil the default
static mrb_value
onig_regexp_set_step_limit(mrb_state* mrb, mrb_value self) {
  mrb_value const arg = mrb_get_arg1(mrb);
  (void)self;
  if (!mrb_nil_p(arg)) {
    if (!mrb_integer_p(arg)) { mrb_raise(mrb, E_TYPE_ERROR, "the step limit must be an Integer or nil"); }
    if (mrb_integer(arg) < 0) { mrb_raise(mrb, E_ARGUMENT_ERROR, "the step limit must not be negative"); }
  }
  mrb_obj_iv_set(mrb, (struct RObject*)ONIG_REGEXP_CLASS(mrb), MRB_IVSYM(step_limit), arg);
  step_limit_set = TRUE;
  return arg;
}

// ISO 15.2.15.6.2
static mrb_value
onig_regexp_escape(mrb_state* mrb, mrb_value self) {
  char* str_begin; mrb_args_int str_len;
  mrb_get_args(mrb, "s", &str_begin, &str_len);

  mrb_value const ret = mrb_str_new(mrb, NULL, 0);
  char escaped_char = 0;
  int substr_count = 0;
  char const* str = str_begin;

  for(; str < (str_begin + str_len); ++str) {
    switch(*str) {
      case '\n': escaped_char = 'n'; break;
      case '\t': escaped_char = 't'; break;
      case '\r': escaped_char = 'r'; break;
      case '\f': escaped_char = 'f'; break;

      case ' ':
      case '#':
      case '$':
      case '(':
      case ')':
      case '*':
      case '+':
      case '-':
      case '.':
      case '?':
      case '[':
      case '\\':
      case ']':
      case '^':
      case '{':
      case '|':
      case '}':
        escaped_char = *str; break;

      default: ++substr_count; continue;
    }

    mrb_str_cat(mrb, ret, str - substr_count, substr_count);
    substr_count = 0;

    char const c[] = { '\\', escaped_char };
    mrb_str_cat(mrb, ret, c, 2);
  }
  mrb_str_cat(mrb, ret, str - substr_count, substr_count);
  return ret;
}

void
mrb_mruby_onig_regexp_gem_init(mrb_state* mrb) {
#ifdef MRB_ONIG_REGEXP_CACHE
  // Cache the special-character symbols. Only safe for single-mrb_state builds;
  // see the comment by the macro definition.
  sym_dollar_tilde = mrb_intern_lit(mrb, "$~");
  sym_dollar_ampersand = mrb_intern_lit(mrb, "$&");
  sym_dollar_backtick = mrb_intern_lit(mrb, "$`");
  sym_dollar_quote = mrb_intern_lit(mrb, "$'");
  sym_dollar_plus = mrb_intern_lit(mrb, "$+");
  sym_dollar_semicolon = mrb_intern_lit(mrb, "$;");

  // Initialize $0 to $9 symbols
  for (int idx = 0; idx < 10; ++idx) {
    char const n[] = { '$', '0' + idx };
    sym_dollar_numbers[idx] = mrb_intern(mrb, n, 2);
  }
#endif

  struct RClass* cls_onig_regexp = mrb_define_class(mrb, "OnigRegexp", mrb->object_class);
  ONIG_CACHE_REGEXP_CLASS(cls_onig_regexp);
  MRB_SET_INSTANCE_TT(cls_onig_regexp, MRB_TT_DATA);

  // enable global variables setting in onig_match_common by default
  mrb_obj_iv_set(mrb, (struct RObject*)cls_onig_regexp, MRB_IVSYM(set_global_variables), mrb_true_value());

  mrb_define_const(mrb, cls_onig_regexp, "IGNORECASE", mrb_fixnum_value(ONIG_OPTION_IGNORECASE));
  mrb_define_const(mrb, cls_onig_regexp, "EXTENDED", mrb_fixnum_value(ONIG_OPTION_EXTEND));
  mrb_define_const(mrb, cls_onig_regexp, "MULTILINE", mrb_fixnum_value(ONIG_OPTION_MULTILINE));
  mrb_define_const(mrb, cls_onig_regexp, "SINGLELINE", mrb_fixnum_value(ONIG_OPTION_SINGLELINE));
  mrb_define_const(mrb, cls_onig_regexp, "FIND_LONGEST", mrb_fixnum_value(ONIG_OPTION_FIND_LONGEST));
  mrb_define_const(mrb, cls_onig_regexp, "FIND_NOT_EMPTY", mrb_fixnum_value(ONIG_OPTION_FIND_NOT_EMPTY));
  mrb_define_const(mrb, cls_onig_regexp, "NEGATE_SINGLELINE", mrb_fixnum_value(ONIG_OPTION_NEGATE_SINGLELINE));
  mrb_define_const(mrb, cls_onig_regexp, "DONT_CAPTURE_GROUP", mrb_fixnum_value(ONIG_OPTION_DONT_CAPTURE_GROUP));
  mrb_define_const(mrb, cls_onig_regexp, "CAPTURE_GROUP", mrb_fixnum_value(ONIG_OPTION_CAPTURE_GROUP));
  mrb_define_const(mrb, cls_onig_regexp, "NOTBOL", mrb_fixnum_value(ONIG_OPTION_NOTBOL));
  mrb_define_const(mrb, cls_onig_regexp, "NOTEOL", mrb_fixnum_value(ONIG_OPTION_NOTEOL));
#ifdef ONIG_OPTION_POSIX_REGION
  mrb_define_const(mrb, cls_onig_regexp, "POSIX_REGION", mrb_fixnum_value(ONIG_OPTION_POSIX_REGION));
#endif
#ifdef ONIG_OPTION_ASCII_RANGE
  mrb_define_const(mrb, cls_onig_regexp, "ASCII_RANGE", mrb_fixnum_value(ONIG_OPTION_ASCII_RANGE));
#endif
#ifdef ONIG_OPTION_POSIX_BRACKET_ALL_RANGE
  mrb_define_const(mrb, cls_onig_regexp, "POSIX_BRACKET_ALL_RANGE", mrb_fixnum_value(ONIG_OPTION_POSIX_BRACKET_ALL_RANGE));
#endif
#ifdef ONIG_OPTION_WORD_BOUND_ALL_RANGE
  mrb_define_const(mrb, cls_onig_regexp, "WORD_BOUND_ALL_RANGE", mrb_fixnum_value(ONIG_OPTION_WORD_BOUND_ALL_RANGE));
#endif
#ifdef ONIG_OPTION_NEWLINE_CRLF
  mrb_define_const(mrb, cls_onig_regexp, "NEWLINE_CRLF", mrb_fixnum_value(ONIG_OPTION_NEWLINE_CRLF));
#endif
#ifdef ONIG_OPTION_NOTBOS
  mrb_define_const(mrb, cls_onig_regexp, "NOTBOS", mrb_fixnum_value(ONIG_OPTION_NOTBOS));
#endif
#ifdef ONIG_OPTION_NOTEOS
  mrb_define_const(mrb, cls_onig_regexp, "NOTEOS", mrb_fixnum_value(ONIG_OPTION_NOTEOS));
#endif

  mrb_define_method(mrb, cls_onig_regexp, "initialize", onig_regexp_initialize, MRB_ARGS_REQ(1) | MRB_ARGS_OPT(2));
  mrb_define_method(mrb, cls_onig_regexp, "==", onig_regexp_equal, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, cls_onig_regexp, "match", onig_regexp_match, MRB_ARGS_REQ(1) | MRB_ARGS_OPT(1));
  mrb_define_method(mrb, cls_onig_regexp, "match?", onig_regexp_match_p, MRB_ARGS_REQ(1) | MRB_ARGS_OPT(1));
  mrb_define_method(mrb, cls_onig_regexp, "casefold?", onig_regexp_casefold_p, MRB_ARGS_NONE());
  mrb_define_method(mrb, cls_onig_regexp, "named_captures", onig_regexp_named_captures, MRB_ARGS_NONE());
  mrb_define_method(mrb, cls_onig_regexp, "names", onig_regexp_names, MRB_ARGS_NONE());

  mrb_define_method(mrb, cls_onig_regexp, "options", onig_regexp_options, MRB_ARGS_NONE());
  mrb_define_method(mrb, cls_onig_regexp, "inspect", onig_regexp_inspect, MRB_ARGS_NONE());
  mrb_define_method(mrb, cls_onig_regexp, "to_s", onig_regexp_to_s, MRB_ARGS_NONE());

  mrb_define_module_function(mrb, cls_onig_regexp, "escape", onig_regexp_escape, MRB_ARGS_REQ(1));
  mrb_define_module_function(mrb, cls_onig_regexp, "quote", onig_regexp_escape, MRB_ARGS_REQ(1));
  mrb_define_module_function(mrb, cls_onig_regexp, "version", onig_regexp_version, MRB_ARGS_NONE());
  mrb_define_module_function(mrb, cls_onig_regexp, "set_global_variables?", onig_regexp_does_set_global_variables, MRB_ARGS_NONE());
  mrb_define_module_function(mrb, cls_onig_regexp, "set_global_variables=", onig_regexp_set_set_global_variables, MRB_ARGS_REQ(1));
  mrb_define_class_method(mrb, cls_onig_regexp, "step_limit", onig_regexp_get_step_limit, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, cls_onig_regexp, "step_limit=", onig_regexp_set_step_limit, MRB_ARGS_REQ(1));
  mrb_define_module_function(mrb, cls_onig_regexp, "clear_global_variables", onig_regexp_clear_global_variables, MRB_ARGS_NONE());

  struct RClass* cls_onig_match_data = mrb_define_class(mrb, "OnigMatchData", mrb->object_class);
  ONIG_CACHE_MATCH_DATA_CLASS(cls_onig_match_data);
  MRB_SET_INSTANCE_TT(cls_onig_match_data, MRB_TT_DATA);
  mrb_undef_class_method(mrb, cls_onig_match_data, "new");

  // mrb_define_method(mrb, cls_onig_match_data, "==", &match_data_eq);
  mrb_define_method(mrb, cls_onig_match_data, "[]", &match_data_index, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, cls_onig_match_data, "begin", &match_data_begin, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, cls_onig_match_data, "captures", &match_data_captures, MRB_ARGS_NONE());
  mrb_define_method(mrb, cls_onig_match_data, "end", &match_data_end, MRB_ARGS_REQ(1));
  // mrb_define_method(mrb, cls_onig_match_data, "eql?", &match_data_eq);
  // mrb_define_method(mrb, cls_onig_match_data, "hash", &match_data_hash);
  mrb_define_method(mrb, cls_onig_match_data, "initialize_copy", &match_data_copy, MRB_ARGS_REQ(1));
  // mrb_define_method(mrb, cls_onig_match_data, "inspect", &match_data_inspect);
  mrb_define_method(mrb, cls_onig_match_data, "length", &match_data_length, MRB_ARGS_NONE());
  mrb_define_method(mrb, cls_onig_match_data, "offset", &match_data_offset, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, cls_onig_match_data, "post_match", &match_data_post_match, MRB_ARGS_NONE());
  mrb_define_method(mrb, cls_onig_match_data, "pre_match", &match_data_pre_match, MRB_ARGS_NONE());
  mrb_define_method(mrb, cls_onig_match_data, "regexp", &match_data_regexp, MRB_ARGS_NONE());
  mrb_define_method(mrb, cls_onig_match_data, "size", &match_data_length, MRB_ARGS_NONE());
  mrb_define_method(mrb, cls_onig_match_data, "string", &match_data_string, MRB_ARGS_NONE());
  mrb_define_method(mrb, cls_onig_match_data, "to_a", &match_data_to_a, MRB_ARGS_NONE());
  mrb_define_method(mrb, cls_onig_match_data, "to_s", &match_data_to_s, MRB_ARGS_NONE());
  // mrb_define_method(mrb, cls_onig_match_data, "values_at", &match_data_values_at);

  mrb_define_method(mrb, mrb->string_class, "onig_regexp_gsub", &string_gsub, MRB_ARGS_REQ(1) | MRB_ARGS_OPT(1) | MRB_ARGS_BLOCK());
  mrb_define_method(mrb, mrb->string_class, "onig_regexp_sub", &string_sub, MRB_ARGS_REQ(1) | MRB_ARGS_OPT(1) | MRB_ARGS_BLOCK());
  mrb_define_method(mrb, mrb->string_class, "onig_regexp_split", &string_split, MRB_ARGS_OPT(2));
  mrb_define_method(mrb, mrb->string_class, "onig_regexp_scan", &string_scan, MRB_ARGS_REQ(1) | MRB_ARGS_BLOCK());
  mrb_define_method(mrb, mrb->string_class, "onig_regexp_match?", &string_match_p, MRB_ARGS_REQ(1) | MRB_ARGS_OPT(1));
}

void
mrb_mruby_onig_regexp_gem_final(mrb_state* mrb) {
  (void)mrb;
}

// vim:set et:
