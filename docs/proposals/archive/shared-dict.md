# Shared dictionary

Status: implemented in [#898](https://github.com/matsumotory/ngx_mruby/pull/898),
merged into `next` on 2026-11-30 (`96d2dc9a9`), and archived on 2026-12-06. It was
designed on 2026-11-30 for part (a) of step 7 of [the plan](../v3-plan.md)
(section 6). Every section shipped; the specification is now
[mruby_shared_dict](../../directives/README.md#mruby_shared_dict) and
[Nginx::SharedDict](../../class_and_method/README.md#nginxshareddict-class).

## 1. What it is for

The workers of one nginx share no Ruby state: each has its own copy of the
`mrb_state`. A counter that all workers see (tokens and money per key and
period, a cooldown of a provider credential after a 429, counters for a
metrics endpoint) needs memory that the workers share, and an atomic update.
`mruby_shared_dict` gives one: a zone of nginx's shared memory with keys and
values, in the same way as `lua_shared_dict` of OpenResty and
`js_shared_dict_zone` of njs.

## 2. What the two other modules do

(read on 2026-11-30; URLs in section 9)

| | njs | OpenResty | Here |
|---|---|---|---|
| A full zone | without `evict`, `add`, `incr` and `replace` throw `SharedMemoryError`; with it, the oldest entry is removed | `set`, `add` and `incr` remove the least recently used entries, live ones too, and say so in a third result; `safe_set` and `safe_add` do not | without `evict`, `set` and `incr` raise; with it, the least recently used entry is removed |
| `incr` of a missing key | created from `init` (default 0) | `nil` and "not found" without `init` | created with the delta; `create: false` gives `nil` |
| The time to live of a counter | kept when `incr` gives none | given with `init_ttl`, only when the key is created | given with `incr`, only when the key is created |
| Keys | at most 1024 by default | at most 1024 by default, and a warning about the time the lock is held | at most 1024 by default, and the lock is released between batches |
| Value types | string, or number for the whole zone | boolean, number, string per entry | String, Integer, Float per entry |
| Unit of the time to live | milliseconds | seconds, resolution 1 ms | seconds, resolution 1 ms |

Why a full zone raises by default: a budget or a cooldown whose entry goes
away without a trace lets requests through that a limit should have stopped.
A handler that keeps a cache or a counter per client address, whose keys come
from outside, sets `evict`, as `limit_req_zone` always does.

## 3. Directive

```nginx
http {
    mruby_shared_dict budgets 1m;
    mruby_shared_dict clients 10m evict;
}
```

- Syntax: `mruby_shared_dict NAME SIZE [evict];`, context `http`. The directive
  may appear several times, with different names.
- Refused while nginx reads the configuration, with a message that names the
  zone where it has a name: an empty name, a size that `ngx_parse_size` does not read, a size
  below 8 pages (`8 * ngx_pagesize`, as nginx's own zones), a second directive
  with the same name, a name that another module has bound (the message of
  `ngx_shared_memory_add`), another third parameter.
- A reload keeps the entries when the name and the size are the same, and
  starts with an empty zone when the size has changed. `evict` may change at a
  reload: it belongs to the configuration, not to the zone. The entries are
  lost when nginx ends, and a binary upgrade starts with empty zones.

## 4. Ruby API

`Nginx::SharedDict[name]` returns the dictionary of the configuration with
that name. It is the same object each time, made once for each `mrb_state`
while nginx reads the configuration, so a lookup allocates nothing. An unknown
name raises `KeyError`. `Nginx::SharedDict.new` is not defined.

| Method | Result |
|---|---|
| `get(key)` | the value, or `nil` when there is no entry or it has expired |
| `set(key, value, ttl = nil)` | `true`. Replaces the value and the time to live: without `ttl` the entry does not expire |
| `incr(key, delta = 1, ttl = nil, create: true)` | the new value. A missing or expired key is created with `delta` and `ttl`; with `create: false` it is not, and the result is `nil`. The time to live of an existing entry stays |
| `delete(key)` | `true` when there was a live entry, `false` otherwise |
| `keys(prefix = "", limit = 1024)` | an Array of the keys of live entries that start with `prefix`, in no particular order, at most `limit` |
| `size` | the number of entries that the zone holds, among them expired ones that no operation has removed yet |

- `key` is a String of 1 to 65,535 bytes (any bytes), otherwise `TypeError` or
  `ArgumentError`.
- `value` is a String, an Integer or a Float, otherwise `TypeError`. A String
  comes back as a new String.
- An Integer has 64 bits, as a value and as a delta. `set` and `incr` raise
  `RangeError` for a larger one (an Integer of mruby-bigint).
- `delta` is an Integer or a Float. `incr` of a String entry raises
  `TypeError`, and an Integer result that 64 bits cannot hold
  raises `RangeError`; both leave the entry as it was. An Integer and a Float
  give a Float.
- `ttl` is a number of seconds, an Integer or a Float above 0, at least 1 ms
  after it is rounded down to milliseconds, and at most half of the largest
  `ngx_int_t` in milliseconds (the times are compared by the sign of their
  difference); otherwise `ArgumentError`. `nil`
  means that the entry does not expire. The time is nginx's cached monotonic
  time (`ngx_current_msec`), which the workers of a machine share.
- The time to live is positional, since mruby builds a Hash for the keyword
  arguments of a method written in C (`hash_new_from_regs` in
  `mruby/src/vm.c`), and `incr` runs on every request of the agent proxy.
  `create:` is used less often. `mrb_get_args` makes a Hash for `:` in its
  format also when the caller gave no keyword argument, so `incr` uses that
  format only for a call with one.
- A `limit` of `keys` below 0 raises `ArgumentError`, and 0 gives no key.
- A zone without room raises `Nginx::SharedDict::FullError` (a `RuntimeError`)
  from `set` and `incr`. The entry that was there before stays. With `evict`
  it is raised only when the new entry does not fit after the removals
  of section 5.
- The methods work in every handler and filter of a request, in
  `mruby_set`, in the SSL handshake handler and in the worker hooks
  (`mruby_init_worker`, `mruby_exit_worker`). While nginx reads the
  configuration (`mruby_init`, `mruby_server_context_handler_code`) the zone
  does not exist yet, and every method except `[]` raises `RuntimeError`.
- Not in this pull request: the stream module (its VM has no
  `Nginx::SharedDict`), `add`, `replace`, `ttl`, `expire`, `clear`, lists,
  sizes in bytes. Each can be added later without changing the above.

## 5. Zone

- One `ngx_slab_pool_t` per zone, with nginx's own mutex
  (`shpool->mutex`). `shpool->log_nomem` is 0: a full zone is reported by the
  exception.
- An entry is one slab allocation: the node of a red-black tree ordered by
  the hash of the key (`ngx_murmur_hash2`) and then by the key itself (so that keys chosen from
  outside with one hash cannot make the tree a list), the node of a second
  tree ordered by the time at which it expires (entries with a time to live
  only), a queue link in the order of use, the type, the lengths, the key and
  the value. Integers and Floats are stored in place, so `incr` does not
  allocate once the key exists.
- `set` writes a String into the existing allocation when it fits, and
  otherwise allocates the new entry before it frees the old one.
- Expired entries are removed as they are met, and each `set` and `incr`
  removes up to 2 more of the oldest expired ones. When an allocation fails,
  expired entries are removed until it succeeds or none is left: the slab
  allocator can use the memory of small entries for a larger one only when a
  whole page is free, and the entries that expired first may be spread over
  many pages. While it holds the mutex once, a call removes at most 256 of
  them; it then releases the mutex, locks it again and starts over with the
  search for the key, so that no pointer to an entry is kept over the release.
  This ends, because `ngx_current_msec` does not change during the call: only
  a worker whose time is behind by more than a time to live can add an entry
  that counts as expired, one for each time that it holds the mutex, while the
  call removes 256. Only when no expired entry is left, and with `evict`, the
  least recently used entries are removed, live ones, at most 30 in one call.
  An entry that is larger than the zone removes none to make room, and the
  entry that `set` replaces is not removed to make room for its new value.
- The order of use is updated by `get`, `set` and `incr`.

### Rules for the code

- Between lock and unlock: no call into mruby, no allocation outside the slab,
  no log call, nothing that can raise (a `longjmp` would leave the mutex
  locked). Arguments are checked and converted before the lock; results are
  built after it.
- `get` copies a String value of up to 512 bytes to the C stack under the
  lock. For a longer one it leaves the lock, makes the mruby String with that
  capacity, locks and looks up again, and repeats when the value has grown.
- `keys` walks the tree in batches: it visits at most 256 entries, fewer when
  the buffer is full, and copies matching keys to a buffer of the worker
  (128 KB, room for at least one key of any length) under the lock, releases the lock,
  makes the Strings, and goes on after the last (hash, key) it visited. The
  walk of a large zone therefore does not stop the other workers; it does
  take the time of its own worker, and the documentation says so. The result
  is not a snapshot.
- GC: the arena is restored in the loops; Strings are reachable from the
  Array before the next allocation.
- The methods check whether nginx has initialized the zone (the pointer that
  the `init` callback of the zone sets), not the execution context.

## 6. Tests

- `test/t/cases/shared_dict.rb` with `test/conf/conf.d/<n>-shared-dict.conf` on
  a port of its own: every row of section 4, each error, both forms of a full
  zone, expiry (with a short ttl), keys with a prefix over more than one
  batch, keys with NUL and non-ASCII bytes, one value that grows and shrinks,
  use in each phase (log handler and filters among them), and that the
  exceptions leave the zone usable (an operation after each).
- Several workers: the mode `shared_dict` of `test/t/cases/_workers.rb` with
  four workers; N requests that call `incr` many times each, at the same time,
  end at the sum, with keys that one worker wrote read by the others; a reload
  keeps the entries; a reload with another size starts empty; `evict` changes
  at a reload. With one `incr` for each request the case passed without the
  mutex as well, so each request makes 201.
- `nginx -t` refuses each configuration of section 3.
- A soak scenario (`shared_dict`): `incr` and `set` with a short ttl over a
  set of keys that changes, whose `size` stays below a limit in every
  response.
- Perf scenarios: `dict_base` (no dictionary), `dict_lookup`
  (`Nginx::SharedDict[name]`), `dict_get` and `dict_incr` (the lookup and one
  operation). The target is at most 0.1 H for one operation, 1,186 instructions
  per request (section 8 of the plan); the results are in "Shared dictionary
  scenarios in the comparison" of [the test docs](../../test/README.md).

## 7. Documentation

`docs/directives/` and `docs/class_and_method/`, which have no Japanese pages
(`GENERATED_REFERENCE` of the site), `docs/test/README.md` and its Japanese
page, `docs/concepts/lifetimes.md` and `docs/guides/edge-control.md` with their
Japanese pages, the "New features" and "Build and test changes" of
`docs/releases/v3.0.0.md` and `.ja.md`, the rows of the plan and of
[the ledger](../edge-control.md#use-cases-and-the-features-they-need) that name
the shared dictionary, and the queue of `docs/HANDOFF.md`.

## 8. What was not chosen

- A type for the whole zone, as njs has: one zone often holds counters and
  the name of the state beside them.
- Eviction by default, as OpenResty does: section 2.
- A tree ordered by the key alone, so that `keys(prefix)` reads one range: each
  level of every `get` and `incr` would compare the bytes of two keys, which
  often share a long prefix (`tokens:<tenant>:`), to make the rarest
  operation faster.
- A zone per worker with messages between workers: the budgets would be
  approximate.

## 9. Sources

- https://nginx.org/en/docs/http/ngx_http_js_module.html#js_shared_dict_zone and
  https://nginx.org/en/docs/njs/reference.html#ngx_shared
- https://github.com/openresty/lua-nginx-module#ngxshareddict (README of
  0.10.29)
- https://nginx.org/en/docs/http/ngx_http_limit_req_module.html
- nginx 1.31.8: `src/core/ngx_cycle.c` (reuse of a zone at a reload),
  `src/core/ngx_slab.c`, `src/http/modules/ngx_http_limit_req_module.c`
