/*
// ngx_http_mruby_shared_dict.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_http_mruby_shared_dict.h"

#include "ngx_http_mruby_debug.h"
#include "ngx_http_mruby_module.h"

#include <mruby/array.h>
#include <mruby/class.h>
#include <mruby/data.h>
#include <mruby/error.h>
#include <mruby/numeric.h>
#include <mruby/proc.h>
#include <mruby/string.h>

/*
 * A dictionary is a zone of nginx's shared memory, with the slab pool and the
 * mutex that nginx makes in it. The methods of Nginx::SharedDict follow one
 * order, because a longjmp between the lock and the unlock would leave the
 * mutex locked for every worker:
 *
 * 1. they check and convert the arguments, which can raise;
 * 2. they lock the mutex, read and change the entries, copy the result to
 *    memory of the worker, and unlock it. Nothing in between calls mruby,
 *    allocates outside the slab pool or logs;
 * 3. they make the Ruby result, which can allocate and raise.
 *
 * The functions from here to the methods run between lock and unlock, except
 * where they say so.
 */

// The largest key in bytes (key_len of an entry)
#define NGX_MRB_SHARED_DICT_KEY_MAX 65535
// A String value up to this many bytes is copied to the C stack by get
#define NGX_MRB_SHARED_DICT_VALUE_STACK 512
// How many expired entries set, add and incr remove each time
#define NGX_MRB_SHARED_DICT_EXPIRE 2
// How many expired entries set, add and incr remove at most while they hold
// the mutex once, when an allocation fails
#define NGX_MRB_SHARED_DICT_EXPIRE_ONCE 256
// How many live entries set, add and incr remove at most with evict
#define NGX_MRB_SHARED_DICT_EVICT_MAX 30
// How many entries keys visits while it holds the mutex once
#define NGX_MRB_SHARED_DICT_KEYS_VISIT 256
// The bytes of the keys that keys copies while it holds the mutex once: at
// least the length and the bytes of the largest key
#define NGX_MRB_SHARED_DICT_KEYS_BUFFER (2 * (sizeof(u_short) + NGX_MRB_SHARED_DICT_KEY_MAX))
// The largest time to live in milliseconds: the times at which two entries
// expire are compared by the sign of their difference
#define NGX_MRB_SHARED_DICT_TTL_MAX (NGX_MAX_INT_T_VALUE / 2)

typedef enum {
  NGX_MRB_SHARED_DICT_NONE = 0,
  NGX_MRB_SHARED_DICT_STRING,
  NGX_MRB_SHARED_DICT_INTEGER,
  NGX_MRB_SHARED_DICT_FLOAT
} ngx_mrb_shared_dict_type_t;

// An entry, one allocation of the slab pool
typedef struct {
  // in the tree of the keys; node.key is the hash of the key
  ngx_rbtree_node_t node;
  // in the tree of the times while expires is set; expire.key is the time
  ngx_rbtree_node_t expire;
  // in the order of use
  ngx_queue_t queue;
  u_char type;
  u_char expires;
  u_short key_len;
  // how many bytes a String value can have in this allocation
  uint32_t room;
  union {
    mrb_int integer;
    mrb_float number;
    // of a String, whose bytes follow the key in data
    size_t len;
  } value;
  u_char data[];
} ngx_mrb_shared_dict_entry_t;

// What the workers share, at the start of the zone
typedef struct {
  // the entries by the hash of the key, then by the key
  ngx_rbtree_t tree;
  ngx_rbtree_node_t sentinel;
  // the entries with a time to live by the time at which they expire
  ngx_rbtree_t expire_tree;
  ngx_rbtree_node_t expire_sentinel;
  // the entries in the order of use, the last used first
  ngx_queue_t queue;
  ngx_uint_t count;
} ngx_mrb_shared_dict_shared_t;

// A dictionary of a configuration (shm_zone->data, and the data of its
// Nginx::SharedDict)
typedef struct {
  ngx_str_t name;
  ngx_flag_t evict;
  ngx_http_mruby_shared_dicts_t *dicts;
  // its Nginx::SharedDict, registered with the GC
  mrb_value object;
  // the zone; NULL until nginx has made or found it, which is after it has
  // read the configuration
  ngx_slab_pool_t *shpool;
  ngx_mrb_shared_dict_shared_t *shared;
} ngx_mrb_shared_dict_t;

typedef struct {
  u_char *data;
  size_t len;
  uint32_t hash;
} ngx_mrb_shared_dict_key_t;

// A value outside the zone. data and len are those of a String.
typedef struct {
  ngx_mrb_shared_dict_type_t type;
  mrb_int integer;
  mrb_float number;
  u_char *data;
  size_t len;
} ngx_mrb_shared_dict_value_t;

#define ngx_mrb_shared_dict_entry(n) ngx_rbtree_data(n, ngx_mrb_shared_dict_entry_t, node)
#define ngx_mrb_shared_dict_lock(dict) ngx_shmtx_lock(&(dict)->shpool->mutex)
#define ngx_mrb_shared_dict_unlock(dict) ngx_shmtx_unlock(&(dict)->shpool->mutex)

// The order of the tree of the keys
static ngx_int_t ngx_mrb_shared_dict_compare(ngx_mrb_shared_dict_key_t *key, ngx_mrb_shared_dict_entry_t *e)
{
  if (key->hash != e->node.key) {
    return key->hash < e->node.key ? -1 : 1;
  }
  return ngx_memn2cmp(key->data, e->data, key->len, e->key_len);
}

static void ngx_mrb_shared_dict_insert(ngx_rbtree_node_t *temp, ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel)
{
  ngx_mrb_shared_dict_entry_t *e = ngx_mrb_shared_dict_entry(node);
  ngx_mrb_shared_dict_key_t key;
  ngx_rbtree_node_t **p;

  key.data = e->data;
  key.len = e->key_len;
  key.hash = (uint32_t)node->key;

  for (;;) {
    p = ngx_mrb_shared_dict_compare(&key, ngx_mrb_shared_dict_entry(temp)) < 0 ? &temp->left : &temp->right;
    if (*p == sentinel) {
      break;
    }
    temp = *p;
  }

  *p = node;
  node->parent = temp;
  node->left = sentinel;
  node->right = sentinel;
  ngx_rbt_red(node);
}

static ngx_flag_t ngx_mrb_shared_dict_expired(ngx_mrb_shared_dict_entry_t *e, ngx_msec_t now)
{
  return e->expires && (ngx_msec_int_t)(e->expire.key - now) <= 0;
}

// The time to live of an entry from now, 0 for none
static void ngx_mrb_shared_dict_set_ttl(ngx_mrb_shared_dict_t *dict, ngx_mrb_shared_dict_entry_t *e, ngx_msec_t ttl)
{
  if (e->expires) {
    ngx_rbtree_delete(&dict->shared->expire_tree, &e->expire);
  }
  e->expires = ttl != 0;
  if (ttl) {
    e->expire.key = ngx_current_msec + ttl;
    ngx_rbtree_insert(&dict->shared->expire_tree, &e->expire);
  }
}

static void ngx_mrb_shared_dict_remove(ngx_mrb_shared_dict_t *dict, ngx_mrb_shared_dict_entry_t *e)
{
  ngx_mrb_shared_dict_set_ttl(dict, e, 0);
  ngx_rbtree_delete(&dict->shared->tree, &e->node);
  ngx_queue_remove(&e->queue);
  dict->shared->count--;
  ngx_slab_free_locked(dict->shpool, e);
}

// Removes the entry that expired first; 0 when none has expired
static ngx_flag_t ngx_mrb_shared_dict_remove_expired(ngx_mrb_shared_dict_t *dict)
{
  ngx_rbtree_t *tree = &dict->shared->expire_tree;
  ngx_mrb_shared_dict_entry_t *e;

  if (tree->root == tree->sentinel) {
    return 0;
  }
  e = ngx_rbtree_data(ngx_rbtree_min(tree->root, tree->sentinel), ngx_mrb_shared_dict_entry_t, expire);
  if (!ngx_mrb_shared_dict_expired(e, ngx_current_msec)) {
    return 0;
  }
  ngx_mrb_shared_dict_remove(dict, e);
  return 1;
}

static void ngx_mrb_shared_dict_remove_some_expired(ngx_mrb_shared_dict_t *dict)
{
  ngx_uint_t i;

  for (i = 0; i < NGX_MRB_SHARED_DICT_EXPIRE && ngx_mrb_shared_dict_remove_expired(dict); i++) {
  }
}

// The live entry of the key, or NULL. It becomes the last used one; an
// expired one is removed.
static ngx_mrb_shared_dict_entry_t *ngx_mrb_shared_dict_find(ngx_mrb_shared_dict_t *dict,
                                                             ngx_mrb_shared_dict_key_t *key)
{
  ngx_rbtree_node_t *node = dict->shared->tree.root, *sentinel = dict->shared->tree.sentinel;
  ngx_mrb_shared_dict_entry_t *e;
  ngx_int_t rc;

  while (node != sentinel) {
    e = ngx_mrb_shared_dict_entry(node);
    rc = ngx_mrb_shared_dict_compare(key, e);
    if (rc == 0) {
      if (ngx_mrb_shared_dict_expired(e, ngx_current_msec)) {
        ngx_mrb_shared_dict_remove(dict, e);
        return NULL;
      }
      ngx_queue_remove(&e->queue);
      ngx_queue_insert_head(&dict->shared->queue, &e->queue);
      return e;
    }
    node = rc < 0 ? node->left : node->right;
  }
  return NULL;
}

// Removes the least recently used entry, but not keep; 0 when there is none
static ngx_flag_t ngx_mrb_shared_dict_evict(ngx_mrb_shared_dict_t *dict, ngx_mrb_shared_dict_entry_t *keep)
{
  ngx_mrb_shared_dict_entry_t *e;

  if (ngx_queue_empty(&dict->shared->queue)) {
    return 0;
  }
  e = ngx_queue_data(ngx_queue_last(&dict->shared->queue), ngx_mrb_shared_dict_entry_t, queue);
  // keep is the last used one, so when it is at the end, it is the only one
  if (e == keep) {
    return 0;
  }
  ngx_mrb_shared_dict_remove(dict, e);
  return 1;
}

/*
 * Allocates an entry of the key, without a value and not in the trees, or
 * returns NULL when the zone has no room for it. It makes room by removing
 * the expired entries, all of them if need be: the slab pool can give the
 * memory of small entries to a larger one only when a whole page is free, and
 * the entries that expired first may be spread over many pages. After
 * NGX_MRB_SHARED_DICT_EXPIRE_ONCE of them, it returns NULL with again set,
 * and the caller unlocks the mutex, locks it again and starts over with the
 * search for the key, since another worker may have changed any entry. Only
 * when none has expired, and with evict, it removes live entries, but never
 * keep.
 */
static ngx_mrb_shared_dict_entry_t *ngx_mrb_shared_dict_alloc(ngx_mrb_shared_dict_t *dict,
                                                              ngx_mrb_shared_dict_key_t *key, size_t value_len,
                                                              ngx_mrb_shared_dict_entry_t *keep, ngx_flag_t *again)
{
  ngx_mrb_shared_dict_entry_t *e;
  ngx_uint_t expired, evicted;
  size_t size = offsetof(ngx_mrb_shared_dict_entry_t, data) + key->len + value_len;

  // what can never fit removes nothing
  if (value_len >= (size_t)(dict->shpool->end - dict->shpool->start)) {
    return NULL;
  }

  e = ngx_slab_alloc_locked(dict->shpool, size);

  // keep was found live at the same ngx_current_msec, so it has not expired
  for (expired = 0; e == NULL && ngx_mrb_shared_dict_remove_expired(dict); expired++) {
    e = ngx_slab_alloc_locked(dict->shpool, size);
    if (e == NULL && expired + 1 == NGX_MRB_SHARED_DICT_EXPIRE_ONCE) {
      *again = 1;
      return NULL;
    }
  }

  if (dict->evict) {
    for (evicted = 0; e == NULL && evicted < NGX_MRB_SHARED_DICT_EVICT_MAX && ngx_mrb_shared_dict_evict(dict, keep);
         evicted++) {
      e = ngx_slab_alloc_locked(dict->shpool, size);
    }
  }
  if (e == NULL) {
    return NULL;
  }

  e->node.key = key->hash;
  e->expires = 0;
  e->key_len = (u_short)key->len;
  e->room = value_len <= NGX_MAX_UINT32_VALUE ? (uint32_t)value_len : NGX_MAX_UINT32_VALUE;
  ngx_memcpy(e->data, key->data, key->len);
  return e;
}

static void ngx_mrb_shared_dict_add(ngx_mrb_shared_dict_t *dict, ngx_mrb_shared_dict_entry_t *e)
{
  ngx_rbtree_insert(&dict->shared->tree, &e->node);
  ngx_queue_insert_head(&dict->shared->queue, &e->queue);
  dict->shared->count++;
}

static void ngx_mrb_shared_dict_write(ngx_mrb_shared_dict_entry_t *e, ngx_mrb_shared_dict_value_t *value)
{
  e->type = (u_char)value->type;
  switch (value->type) {
  case NGX_MRB_SHARED_DICT_INTEGER:
    e->value.integer = value->integer;
    break;
  case NGX_MRB_SHARED_DICT_FLOAT:
    e->value.number = value->number;
    break;
  default:
    e->value.len = value->len;
    ngx_memcpy(e->data + e->key_len, value->data, value->len);
    break;
  }
}

// Adds the delta to a number of an entry and leaves the sum in delta; 0 when
// an Integer cannot hold the sum
static ngx_flag_t ngx_mrb_shared_dict_sum(ngx_mrb_shared_dict_entry_t *e, ngx_mrb_shared_dict_value_t *delta)
{
  mrb_int sum;

  if (e->type == NGX_MRB_SHARED_DICT_INTEGER && delta->type == NGX_MRB_SHARED_DICT_INTEGER) {
    if (mrb_int_add_overflow(e->value.integer, delta->integer, &sum)) {
      return 0;
    }
    delta->integer = sum;
    return 1;
  }
  delta->number = (e->type == NGX_MRB_SHARED_DICT_INTEGER ? (mrb_float)e->value.integer : e->value.number) +
                  (delta->type == NGX_MRB_SHARED_DICT_INTEGER ? (mrb_float)delta->integer : delta->number);
  delta->type = NGX_MRB_SHARED_DICT_FLOAT;
  return 1;
}

/*
 * The methods. The functions from here to them run before the lock or after
 * the unlock.
 */

static const struct mrb_data_type ngx_mrb_shared_dict_data_type = {"ngx_mrb_shared_dict", NULL};

// The dictionary of an Nginx::SharedDict whose zone nginx has made
static ngx_mrb_shared_dict_t *ngx_mrb_shared_dict_get_dict(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_shared_dict_t *dict = mrb_data_check_get_ptr(mrb, self, &ngx_mrb_shared_dict_data_type);

  // an object from dup or clone
  if (dict == NULL) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "uninitialized Nginx::SharedDict");
  }
  if (dict->shared == NULL) {
    mrb_raisef(mrb, E_RUNTIME_ERROR, "the shared dictionary \"%l\" cannot be used while nginx reads the configuration",
               (char *)dict->name.data, dict->name.len);
  }
  return dict;
}

// The positional arguments of a method, a String first, in args, whose others
// keep their values where the caller gave none. mrb_get_args costs about 150
// instructions more, since it reads its format at every call.
static void ngx_mrb_shared_dict_get_args(mrb_state *mrb, mrb_value *args, mrb_int min, mrb_int max)
{
  const mrb_value *argv;
  mrb_int argc, i;

  if (mrb->c->ci->kw) {
    // the Hash of the keyword arguments counts as an argument
    mrb_get_args(mrb, "*", &argv, &argc);
  } else {
    argc = mrb_get_argc(mrb);
    argv = mrb_get_argv(mrb);
  }
  if (argc < min || argc > max) {
    mrb_argnum_error(mrb, argc, (int)min, (int)max);
  }
  for (i = 0; i < argc; i++) {
    args[i] = argv[i];
  }
  mrb_ensure_string_type(mrb, args[0]);
}

static void ngx_mrb_shared_dict_get_key(mrb_state *mrb, mrb_value obj, ngx_mrb_shared_dict_key_t *key)
{
  if (RSTRING_LEN(obj) < 1 || RSTRING_LEN(obj) > NGX_MRB_SHARED_DICT_KEY_MAX) {
    mrb_raisef(mrb, E_ARGUMENT_ERROR, "the key of an entry has 1 to 65535 bytes, not %i", RSTRING_LEN(obj));
  }
  key->data = (u_char *)RSTRING_PTR(obj);
  key->len = (size_t)RSTRING_LEN(obj);
  key->hash = ngx_murmur_hash2(key->data, key->len);
}

static mrb_noreturn void ngx_mrb_shared_dict_raise_range(mrb_state *mrb)
{
  mrb_raisef(mrb, E_RANGE_ERROR, "an Integer of a shared dictionary has %i bits", (mrb_int)MRB_INT_BIT);
}

// 0 when obj is not a number; an Integer that needs more bits raises
static ngx_flag_t ngx_mrb_shared_dict_get_number(mrb_state *mrb, mrb_value obj, ngx_mrb_shared_dict_value_t *value)
{
  if (mrb_integer_p(obj)) {
    value->type = NGX_MRB_SHARED_DICT_INTEGER;
    value->integer = mrb_integer(obj);
    return 1;
  }
  if (mrb_float_p(obj)) {
    value->type = NGX_MRB_SHARED_DICT_FLOAT;
    value->number = mrb_float(obj);
    return 1;
  }
  // an Integer of mruby-bigint; mrb_bigint_p is always false outside the
  // build of mruby, which defines MRB_USE_BIGINT
  if (mrb_type(obj) == MRB_TT_BIGINT) {
    ngx_mrb_shared_dict_raise_range(mrb);
  }
  return 0;
}

// The milliseconds of a time to live in seconds; 0 for nil
static ngx_msec_t ngx_mrb_shared_dict_get_ttl(mrb_state *mrb, mrb_value obj)
{
  mrb_float msec;

  if (mrb_nil_p(obj)) {
    return 0;
  }
  if (mrb_integer_p(obj)) {
    if (mrb_integer(obj) > 0 && mrb_integer(obj) <= NGX_MRB_SHARED_DICT_TTL_MAX / 1000) {
      return (ngx_msec_t)mrb_integer(obj) * 1000;
    }
  } else if (mrb_float_p(obj)) {
    msec = mrb_float(obj) * 1000;
    // a NaN is not in the range, and the maximum is rounded up when it
    // becomes a Float
    if (msec >= 1 && msec < (mrb_float)NGX_MRB_SHARED_DICT_TTL_MAX) {
      return (ngx_msec_t)msec;
    }
  }
  mrb_raisef(mrb, E_ARGUMENT_ERROR, "the time to live of an entry is a number of seconds from 0.001 to %i, not %v",
             (mrb_int)(NGX_MRB_SHARED_DICT_TTL_MAX / 1000), obj);
}

static mrb_value ngx_mrb_shared_dict_to_number(mrb_state *mrb, ngx_mrb_shared_dict_value_t *value)
{
  return value->type == NGX_MRB_SHARED_DICT_INTEGER ? mrb_int_value(mrb, value->integer)
                                                    : mrb_float_value(mrb, value->number);
}

static mrb_noreturn void ngx_mrb_shared_dict_raise_full(mrb_state *mrb, ngx_mrb_shared_dict_t *dict)
{
  mrb_raisef(mrb, dict->dicts->class_full, "the shared dictionary \"%l\" has no room for the entry",
             (char *)dict->name.data, dict->name.len);
}

static mrb_value ngx_mrb_shared_dict_get(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_shared_dict_t *dict = ngx_mrb_shared_dict_get_dict(mrb, self);
  ngx_mrb_shared_dict_entry_t *e;
  ngx_mrb_shared_dict_key_t key;
  ngx_mrb_shared_dict_value_t value = {NGX_MRB_SHARED_DICT_NONE, 0, 0, NULL, 0};
  mrb_value obj, str = mrb_nil_value();
  u_char stack[NGX_MRB_SHARED_DICT_VALUE_STACK];
  u_char *buf = stack;
  size_t capa = sizeof(stack);

  ngx_mrb_shared_dict_get_args(mrb, &obj, 1, 1);
  ngx_mrb_shared_dict_get_key(mrb, obj, &key);

  for (;;) {
    value.type = NGX_MRB_SHARED_DICT_NONE;
    value.len = 0;

    ngx_mrb_shared_dict_lock(dict);
    e = ngx_mrb_shared_dict_find(dict, &key);
    if (e != NULL) {
      value.type = e->type;
      if (e->type == NGX_MRB_SHARED_DICT_INTEGER) {
        value.integer = e->value.integer;
      } else if (e->type == NGX_MRB_SHARED_DICT_FLOAT) {
        value.number = e->value.number;
      } else {
        value.len = e->value.len;
        if (value.len <= capa) {
          ngx_memcpy(buf, e->data + e->key_len, value.len);
        }
      }
    }
    ngx_mrb_shared_dict_unlock(dict);

    if (value.len <= capa) {
      break;
    }
    // a String with room for the value, which another worker may replace
    // before the next lookup
    str = mrb_str_new(mrb, NULL, (mrb_int)value.len);
    buf = (u_char *)RSTRING_PTR(str);
    capa = value.len;
  }

  switch (value.type) {
  case NGX_MRB_SHARED_DICT_NONE:
    return mrb_nil_value();
  case NGX_MRB_SHARED_DICT_STRING:
    return buf == stack ? mrb_str_new(mrb, (char *)buf, (mrb_int)value.len)
                        : mrb_str_resize(mrb, str, (mrb_int)value.len);
  default:
    return ngx_mrb_shared_dict_to_number(mrb, &value);
  }
}

// set, and add with missing_only: it writes only when the key has no live
// entry, and returns whether it did
static mrb_value ngx_mrb_shared_dict_store(mrb_state *mrb, mrb_value self, ngx_flag_t missing_only)
{
  ngx_mrb_shared_dict_t *dict = ngx_mrb_shared_dict_get_dict(mrb, self);
  ngx_mrb_shared_dict_entry_t *e, *old;
  ngx_mrb_shared_dict_key_t key;
  ngx_mrb_shared_dict_value_t value = {NGX_MRB_SHARED_DICT_NONE, 0, 0, NULL, 0};
  ngx_msec_t msec;
  ngx_flag_t again;
  // the key, the value and the time to live
  mrb_value args[3] = {mrb_nil_value(), mrb_nil_value(), mrb_nil_value()};

  ngx_mrb_shared_dict_get_args(mrb, args, 2, 3);
  if (mrb_string_p(args[1])) {
    value.type = NGX_MRB_SHARED_DICT_STRING;
    value.data = (u_char *)RSTRING_PTR(args[1]);
    value.len = (size_t)RSTRING_LEN(args[1]);
  } else if (!ngx_mrb_shared_dict_get_number(mrb, args[1], &value)) {
    mrb_raisef(mrb, E_TYPE_ERROR, "the value of an entry is a String, an Integer or a Float, not %T", args[1]);
  }
  msec = ngx_mrb_shared_dict_get_ttl(mrb, args[2]);
  ngx_mrb_shared_dict_get_key(mrb, args[0], &key);

  do {
    again = 0;

    ngx_mrb_shared_dict_lock(dict);
    ngx_mrb_shared_dict_remove_some_expired(dict);
    e = old = ngx_mrb_shared_dict_find(dict, &key);
    if (e != NULL && missing_only) {
      ngx_mrb_shared_dict_unlock(dict);
      return mrb_false_value();
    }
    if (e == NULL || value.len > e->room) {
      e = ngx_mrb_shared_dict_alloc(dict, &key, value.len, old, &again);
      if (e != NULL) {
        if (old != NULL) {
          ngx_mrb_shared_dict_remove(dict, old);
        }
        ngx_mrb_shared_dict_add(dict, e);
      }
    }
    if (e != NULL) {
      ngx_mrb_shared_dict_write(e, &value);
      ngx_mrb_shared_dict_set_ttl(dict, e, msec);
    }
    ngx_mrb_shared_dict_unlock(dict);
  } while (again);

  if (e == NULL) {
    ngx_mrb_shared_dict_raise_full(mrb, dict);
  }
  return mrb_true_value();
}

static mrb_value ngx_mrb_shared_dict_set(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_shared_dict_store(mrb, self, 0);
}

static mrb_value ngx_mrb_shared_dict_add_method(mrb_state *mrb, mrb_value self)
{
  return ngx_mrb_shared_dict_store(mrb, self, 1);
}

static mrb_value ngx_mrb_shared_dict_incr(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_shared_dict_t *dict = ngx_mrb_shared_dict_get_dict(mrb, self);
  ngx_mrb_shared_dict_entry_t *e;
  ngx_mrb_shared_dict_key_t key;
  ngx_mrb_shared_dict_value_t value = {NGX_MRB_SHARED_DICT_NONE, 0, 0, NULL, 0};
  ngx_msec_t msec;
  ngx_flag_t again;
  // the key, the delta and the time to live
  mrb_value args[3] = {mrb_nil_value(), mrb_fixnum_value(1), mrb_nil_value()};
  mrb_value create = mrb_true_value();
  enum { DONE, MISSING, NOT_NUMBER, OVERFLOW_, FULL } result = DONE;

  // With ":" in the format, mrb_get_args makes a Hash also when the caller
  // gave no keyword argument.
  if (mrb->c->ci->kw) {
    mrb_kwargs kwargs = {1, 0, &dict->dicts->sym_create, &create, NULL};

    mrb_get_args(mrb, "S|oo:", &args[0], &args[1], &args[2], &kwargs);
    if (mrb_undef_p(create)) {
      create = mrb_true_value();
    }
  } else {
    ngx_mrb_shared_dict_get_args(mrb, args, 1, 3);
  }
  if (!ngx_mrb_shared_dict_get_number(mrb, args[1], &value)) {
    mrb_raisef(mrb, E_TYPE_ERROR, "the delta of an entry is an Integer or a Float, not %T", args[1]);
  }
  msec = ngx_mrb_shared_dict_get_ttl(mrb, args[2]);
  ngx_mrb_shared_dict_get_key(mrb, args[0], &key);

  do {
    again = 0;

    ngx_mrb_shared_dict_lock(dict);
    ngx_mrb_shared_dict_remove_some_expired(dict);
    e = ngx_mrb_shared_dict_find(dict, &key);
    if (e != NULL) {
      if (e->type == NGX_MRB_SHARED_DICT_STRING) {
        result = NOT_NUMBER;
      } else if (ngx_mrb_shared_dict_sum(e, &value)) {
        ngx_mrb_shared_dict_write(e, &value);
        result = DONE;
      } else {
        result = OVERFLOW_;
      }
    } else if (!mrb_test(create)) {
      result = MISSING;
    } else {
      e = ngx_mrb_shared_dict_alloc(dict, &key, 0, NULL, &again);
      if (e != NULL) {
        ngx_mrb_shared_dict_add(dict, e);
        ngx_mrb_shared_dict_write(e, &value);
        ngx_mrb_shared_dict_set_ttl(dict, e, msec);
        result = DONE;
      } else {
        result = FULL;
      }
    }
    ngx_mrb_shared_dict_unlock(dict);
  } while (again);

  switch (result) {
  case DONE:
    break;
  case MISSING:
    return mrb_nil_value();
  case NOT_NUMBER:
    mrb_raise(mrb, E_TYPE_ERROR, "incr of an entry whose value is a String");
  case OVERFLOW_:
    ngx_mrb_shared_dict_raise_range(mrb);
  case FULL:
    ngx_mrb_shared_dict_raise_full(mrb, dict);
  }
  return ngx_mrb_shared_dict_to_number(mrb, &value);
}

static mrb_value ngx_mrb_shared_dict_delete(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_shared_dict_t *dict = ngx_mrb_shared_dict_get_dict(mrb, self);
  ngx_mrb_shared_dict_entry_t *e;
  ngx_mrb_shared_dict_key_t key;
  mrb_value obj;

  ngx_mrb_shared_dict_get_args(mrb, &obj, 1, 1);
  ngx_mrb_shared_dict_get_key(mrb, obj, &key);

  ngx_mrb_shared_dict_lock(dict);
  e = ngx_mrb_shared_dict_find(dict, &key);
  if (e != NULL) {
    ngx_mrb_shared_dict_remove(dict, e);
  }
  ngx_mrb_shared_dict_unlock(dict);

  return mrb_bool_value(e != NULL);
}

static mrb_value ngx_mrb_shared_dict_size(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_shared_dict_t *dict = ngx_mrb_shared_dict_get_dict(mrb, self);
  ngx_uint_t count;

  ngx_mrb_shared_dict_lock(dict);
  count = dict->shared->count;
  ngx_mrb_shared_dict_unlock(dict);

  return mrb_int_value(mrb, (mrb_int)count);
}

/*
 * Where a walk of keys is, in memory of the worker. A worker runs one walk at
 * a time: keys runs no Ruby code.
 */
static u_char ngx_mrb_shared_dict_keys_buffer[NGX_MRB_SHARED_DICT_KEYS_BUFFER];
static u_char ngx_mrb_shared_dict_keys_last[NGX_MRB_SHARED_DICT_KEY_MAX];

/*
 * One batch of a walk, between lock and unlock: visits entries after last in
 * the order of the tree (from its start when last->len is 0), and copies the
 * lengths and the bytes of at most limit keys of live entries that start with
 * the prefix to the buffer. It removes the expired entries that it meets,
 * leaves the last key that it visited in last, or last->data NULL when the
 * walk is at its end, and returns how many bytes it copied.
 */
static size_t ngx_mrb_shared_dict_keys_batch(ngx_mrb_shared_dict_t *dict, ngx_str_t *prefix, mrb_int limit,
                                             ngx_mrb_shared_dict_key_t *last)
{
  ngx_rbtree_t *tree = &dict->shared->tree;
  ngx_rbtree_node_t *node = tree->root, *next = NULL;
  ngx_mrb_shared_dict_entry_t *e, *visited = NULL;
  ngx_uint_t i;
  size_t filled = 0;

  // the first entry after last
  while (node != tree->sentinel) {
    if (last->len == 0 || ngx_mrb_shared_dict_compare(last, ngx_mrb_shared_dict_entry(node)) < 0) {
      next = node;
      node = node->left;
    } else {
      node = node->right;
    }
  }

  for (i = 0; next != NULL && i < NGX_MRB_SHARED_DICT_KEYS_VISIT && limit > 0; i++) {
    e = ngx_mrb_shared_dict_entry(next);

    if (ngx_mrb_shared_dict_expired(e, ngx_current_msec)) {
      next = ngx_rbtree_next(tree, next);
      ngx_mrb_shared_dict_remove(dict, e);
      continue;
    }

    if (e->key_len >= prefix->len && ngx_memcmp(e->data, prefix->data, prefix->len) == 0) {
      if (filled + sizeof(u_short) + e->key_len > sizeof(ngx_mrb_shared_dict_keys_buffer)) {
        break;
      }
      ngx_memcpy(ngx_mrb_shared_dict_keys_buffer + filled, &e->key_len, sizeof(u_short));
      ngx_memcpy(ngx_mrb_shared_dict_keys_buffer + filled + sizeof(u_short), e->data, e->key_len);
      filled += sizeof(u_short) + e->key_len;
      limit--;
    }

    visited = e;
    next = ngx_rbtree_next(tree, next);
  }

  if (next == NULL) {
    last->data = NULL;
  } else if (visited != NULL) {
    ngx_memcpy(last->data, visited->data, visited->key_len);
    last->len = visited->key_len;
    last->hash = (uint32_t)visited->node.key;
  }
  return filled;
}

static mrb_value ngx_mrb_shared_dict_keys(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_shared_dict_t *dict = ngx_mrb_shared_dict_get_dict(mrb, self);
  ngx_mrb_shared_dict_key_t last = {ngx_mrb_shared_dict_keys_last, 0, 0};
  ngx_str_t prefix = ngx_string("");
  mrb_int limit = 1024;
  mrb_value keys, obj = mrb_nil_value();
  size_t filled, pos;
  u_short len;
  int ai;

  mrb_get_args(mrb, "|Si", &obj, &limit);
  if (mrb_string_p(obj)) {
    prefix.data = (u_char *)RSTRING_PTR(obj);
    prefix.len = (size_t)RSTRING_LEN(obj);
  }
  if (limit < 0) {
    mrb_raisef(mrb, E_ARGUMENT_ERROR, "the limit of keys is 0 or more, not %i", limit);
  }

  keys = mrb_ary_new(mrb);
  ai = mrb_gc_arena_save(mrb);

  while (limit > 0 && last.data != NULL) {
    ngx_mrb_shared_dict_lock(dict);
    filled = ngx_mrb_shared_dict_keys_batch(dict, &prefix, limit, &last);
    ngx_mrb_shared_dict_unlock(dict);

    for (pos = 0; pos < filled; pos += sizeof(u_short) + len) {
      ngx_memcpy(&len, ngx_mrb_shared_dict_keys_buffer + pos, sizeof(u_short));
      mrb_ary_push(mrb, keys, mrb_str_new(mrb, (char *)ngx_mrb_shared_dict_keys_buffer + pos + sizeof(u_short), len));
      mrb_gc_arena_restore(mrb, ai);
      limit--;
    }
  }

  return keys;
}

// Nginx::SharedDict[name]
static mrb_value ngx_mrb_shared_dict_aref(mrb_state *mrb, mrb_value self)
{
  ngx_http_mruby_shared_dicts_t *dicts = mrb_cptr(mrb_proc_cfunc_env_get(mrb, 0));
  ngx_mrb_shared_dict_t **dict = dicts->dicts.elts;
  mrb_value name;
  ngx_uint_t i;

  ngx_mrb_shared_dict_get_args(mrb, &name, 1, 1);

  for (i = 0; i < dicts->dicts.nelts; i++) {
    if (dict[i]->name.len == (size_t)RSTRING_LEN(name) &&
        ngx_memcmp(dict[i]->name.data, RSTRING_PTR(name), dict[i]->name.len) == 0) {
      return dict[i]->object;
    }
  }
  mrb_raisef(mrb, E_KEY_ERROR, "no mruby_shared_dict directive with the name \"%v\"", name);
}

void ngx_mrb_shared_dict_class_init(mrb_state *mrb, struct RClass *class)
{
  struct RClass *class_dict;

  class_dict = mrb_define_class_under(mrb, class, "SharedDict", mrb->object_class);
  MRB_SET_INSTANCE_TT(class_dict, MRB_TT_DATA);
  MRB_UNDEF_ALLOCATOR(class_dict);
  mrb_undef_class_method(mrb, class_dict, "new");
  mrb_define_class_under(mrb, class_dict, "FullError", E_RUNTIME_ERROR);

  mrb_define_method(mrb, class_dict, "get", ngx_mrb_shared_dict_get, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, class_dict, "set", ngx_mrb_shared_dict_set, MRB_ARGS_ARG(2, 1));
  mrb_define_method(mrb, class_dict, "add", ngx_mrb_shared_dict_add_method, MRB_ARGS_ARG(2, 1));
  mrb_define_method(mrb, class_dict, "incr", ngx_mrb_shared_dict_incr, MRB_ARGS_ARG(1, 2) | MRB_ARGS_KEY(1, 0));
  mrb_define_method(mrb, class_dict, "delete", ngx_mrb_shared_dict_delete, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, class_dict, "keys", ngx_mrb_shared_dict_keys, MRB_ARGS_OPT(2));
  mrb_define_method(mrb, class_dict, "size", ngx_mrb_shared_dict_size, MRB_ARGS_NONE());
}

ngx_http_mruby_shared_dicts_t *ngx_http_mruby_shared_dicts_create(ngx_conf_t *cf, mrb_state *mrb)
{
  ngx_http_mruby_shared_dicts_t *dicts;
  mrb_method_t method;
  mrb_value env;
  int ai;

  dicts = ngx_pcalloc(cf->pool, sizeof(ngx_http_mruby_shared_dicts_t));
  if (dicts == NULL || ngx_array_init(&dicts->dicts, cf->pool, 4, sizeof(ngx_mrb_shared_dict_t *)) != NGX_OK) {
    return NULL;
  }

  ai = mrb_gc_arena_save(mrb);
  dicts->mrb = mrb;
  dicts->class_dict = mrb_class_get_under(mrb, mrb_class_get(mrb, "Nginx"), "SharedDict");
  dicts->class_full = mrb_class_get_under(mrb, dicts->class_dict, "FullError");
  mrb_gc_register(mrb, mrb_obj_value(dicts->class_dict));
  mrb_gc_register(mrb, mrb_obj_value(dicts->class_full));

  // [] finds the dictionaries through its environment: they belong to the
  // configuration of its state, which is not the current one while a reload
  // reads a new configuration
  env = mrb_cptr_value(mrb, dicts);
  MRB_METHOD_FROM_PROC(method, mrb_proc_new_cfunc_with_env(mrb, ngx_mrb_shared_dict_aref, 1, &env));
  mrb_define_method_raw(mrb, mrb_singleton_class_ptr(mrb, mrb_obj_value(dicts->class_dict)), mrb_intern_lit(mrb, "[]"),
                        method);
  mrb_gc_arena_restore(mrb, ai);

  return dicts;
}

static ngx_int_t ngx_http_mruby_shared_dict_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
  ngx_mrb_shared_dict_t *dict = shm_zone->data, *old = data;
  ngx_mrb_shared_dict_shared_t *shared;
  ngx_slab_pool_t *shpool;
  size_t len;

  // the zone of the configuration before a reload, with its entries
  if (old != NULL) {
    dict->shpool = old->shpool;
    dict->shared = old->shared;
    return NGX_OK;
  }

  shpool = (ngx_slab_pool_t *)shm_zone->shm.addr;
  dict->shpool = shpool;

  if (shm_zone->shm.exists) {
    dict->shared = shpool->data;
    return NGX_OK;
  }

  shared = ngx_slab_calloc(shpool, sizeof(ngx_mrb_shared_dict_shared_t));
  if (shared == NULL) {
    return NGX_ERROR;
  }
  ngx_rbtree_init(&shared->tree, &shared->sentinel, ngx_mrb_shared_dict_insert);
  ngx_rbtree_init(&shared->expire_tree, &shared->expire_sentinel, ngx_rbtree_insert_timer_value);
  ngx_queue_init(&shared->queue);

  len = sizeof(" in mruby_shared_dict \"\"") + shm_zone->shm.name.len;
  shpool->log_ctx = ngx_slab_alloc(shpool, len);
  if (shpool->log_ctx == NULL) {
    return NGX_ERROR;
  }
  ngx_sprintf(shpool->log_ctx, " in mruby_shared_dict \"%V\"%Z", &shm_zone->shm.name);
  // a full zone is reported by FullError
  shpool->log_nomem = 0;

  shpool->data = shared;
  dict->shared = shared;
  return NGX_OK;
}

char *ngx_http_mruby_shared_dict(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_mruby_shared_dicts_t *dicts = ((ngx_http_mruby_main_conf_t *)conf)->shared_dicts;
  ngx_mrb_shared_dict_t *dict, **slot;
  ngx_shm_zone_t *shm_zone;
  ngx_str_t *value = cf->args->elts;
  ngx_uint_t i;
  ssize_t size;
  int ai;

  if (value[1].len == 0) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "the name of mruby_shared_dict is empty");
    return NGX_CONF_ERROR;
  }

  slot = dicts->dicts.elts;
  for (i = 0; i < dicts->dicts.nelts; i++) {
    if (slot[i]->name.len == value[1].len && ngx_memcmp(slot[i]->name.data, value[1].data, value[1].len) == 0) {
      ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "mruby_shared_dict \"%V\" is duplicate", &value[1]);
      return NGX_CONF_ERROR;
    }
  }

  size = ngx_parse_size(&value[2]);
  if (size == NGX_ERROR) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "invalid size \"%V\" of mruby_shared_dict \"%V\"", &value[2], &value[1]);
    return NGX_CONF_ERROR;
  }
  if (size < (ssize_t)(8 * ngx_pagesize)) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "mruby_shared_dict \"%V\" is too small: its size is at least %uz bytes",
                       &value[1], (size_t)(8 * ngx_pagesize));
    return NGX_CONF_ERROR;
  }

  if (cf->args->nelts == 4 && ngx_strcmp(value[3].data, "evict") != 0) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "invalid parameter \"%V\" of mruby_shared_dict \"%V\"", &value[3],
                       &value[1]);
    return NGX_CONF_ERROR;
  }

  // refuses a zone of another module
  shm_zone = ngx_shared_memory_add(cf, &value[1], (size_t)size, &ngx_http_mruby_module);
  if (shm_zone == NULL) {
    return NGX_CONF_ERROR;
  }

  dict = ngx_pcalloc(cf->pool, sizeof(ngx_mrb_shared_dict_t));
  slot = ngx_array_push(&dicts->dicts);
  if (dict == NULL || slot == NULL) {
    return NGX_CONF_ERROR;
  }
  *slot = dict;

  dict->name = value[1];
  dict->evict = cf->args->nelts == 4;
  dict->dicts = dicts;

  ai = mrb_gc_arena_save(dicts->mrb);
  dicts->sym_create = mrb_intern_lit(dicts->mrb, "create");
  dict->object =
      mrb_obj_value(mrb_data_object_alloc(dicts->mrb, dicts->class_dict, dict, &ngx_mrb_shared_dict_data_type));
  mrb_gc_register(dicts->mrb, dict->object);
  mrb_gc_arena_restore(dicts->mrb, ai);

  shm_zone->init = ngx_http_mruby_shared_dict_init_zone;
  shm_zone->data = dict;

  return NGX_CONF_OK;
}
