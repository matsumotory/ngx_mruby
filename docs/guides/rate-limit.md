# Limit the rate per API key

nginx's `limit_req` counts requests per key in a shared memory zone, which
all workers use, and rejects the requests over the rate. The key is any
nginx variable. A Ruby script computes it with
[`mruby_set`](../directives/README.md#mruby_set-and-mruby_set_code), so
that the limit applies to a value that Ruby derives from the request, such
as an API key, while nginx keeps the counters.

A limit that Ruby reads and decides on, such as a number of requests a day
or a budget, needs a counter that a script can read. Since v3.0.0 a shared
dictionary holds it ([below](#count-a-daily-limit-across-workers)).

## Which one to use

- `limit_req` limits the rate: requests per second or per minute, with a
  burst that it delays or rejects. nginx counts and rejects, and no Ruby
  runs for the count.
- A shared dictionary (`mruby_shared_dict`, since v3.0.0) holds numbers that
  Ruby reads and compares: a limit a day, a budget of tokens or money, a
  different limit for each plan. The script decides what to do when the
  number is over the limit.

## The sample

The script looks the API key of the header `X-API-Key` up in a table and
returns the client of the key. For a request without a listed key it returns
the client address, so that no request has an empty key: `limit_req` does not
count a request whose key is empty. The zone allows one request per minute
and key. `limit_req_status 429` and
`error_page 429 @limited` give the rejected request the status 429 and a
JSON body.

```sample
case: test/t/cases/guides.rb
conf: test/conf/conf.d/75-guide-rate-limit.conf
script: test/html/guide_rate_limit.rb
request: test/html/guide_rate_limit.request
response: test/html/guide_rate_limit.response
```

The case sends the request twice. The first answers 200 with the body
`accepted`; the second, within the same minute, gets the response above.
It then sends three requests, each with another made-up key: they share the
limit of the address, so only the first answers 200.

## What to keep in mind

- Do not count by a value that nothing has checked. If the script returned
  the header as it came, a client that sends a new made-up key with each
  request would never reach a limit.
- `mruby_set` runs in the rewrite phase, and `limit_req` in the preaccess
  phase after it ([Request phases](../concepts/request-phases.md)), so
  the variable has its value when nginx counts the request.
- The counters live in nginx's shared memory zone, not in Ruby. Each
  worker has its own mruby state, and a counter in a Ruby global would
  count the requests of one worker only.
- `limit_req_zone` is a directive of the `http` block; `limit_req` and
  `limit_req_status` go into the `http` block, a `server` or a
  `location`.

## Count a daily limit across workers

New in v3.0.0; you can try it in the pre-releases since v3.0.0-alpha.4.
Each worker of nginx has its own mruby state, so a counter in a Ruby global
variable counts the requests of one worker only, and a limit
written with it lets through as many requests as there are workers times the
limit. On v2 a script has no counter that all workers share. A shared
dictionary, declared with
[`mruby_shared_dict`](../directives/README.md#mruby_shared_dict) in the
`http` block and read with
[`Nginx::SharedDict`](../class_and_method/README.md#nginxshareddict-class),
holds keys and values in nginx's shared memory, which every worker reads
and changes.

The access handler below gives each listed API key a number of requests a
day. `incr` adds 1 to the counter of the key and returns the new count; a
request over the limit gets 429, and `error_page 429 @over_quota` gives it
a JSON body. A key that is not in the list gets 401 and adds no entry.

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/78-guide-daily-quota.conf
script: test/html/guide_daily_quota.rb
request: test/html/guide_daily_quota.request
response: test/html/guide_daily_quota.response
```

The case sends the request of `demo-free`, whose limit is 2, three times.
The first two answer 200 with the body `accepted`; the third gets the
response above.

### What to keep in mind

- Count with `incr`, not with `get` and `set`. `incr` reads, adds and
  writes under the lock of the zone in one call. With `get` and then `set`,
  two requests that arrive at the same time in two workers read the same
  value, and one of the two counts is lost.
- The time to live is set when `incr` creates the entry, and a later `incr`
  does not change it. `86400` is therefore a window of 24 hours from the
  first request of the key, not a limit that starts again at midnight. For
  a calendar day, put the date into the key (`"day:#{key}:#{date}"`) and
  keep the time to live as long as a day.
- A reload keeps the entries when the name and the size of the zone stay
  the same. A new size starts with an empty zone, and the entries are lost
  when nginx stops and in a binary upgrade.
- When the zone has no room, `incr` raises `Nginx::SharedDict::FullError`,
  and the request gets 500 unless the handler rescues it. Checking the key
  against a list before `incr`, as the script does, keeps the number of
  entries at the number of keys. The directive reference says how large an
  entry is and when `evict` helps.
- Scripts in `stream {}` have no `Nginx::SharedDict`.
