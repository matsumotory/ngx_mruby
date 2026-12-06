# JSON body read

Status: designed and implemented on 2026-12-06 in
[#930](https://github.com/matsumotory/ngx_mruby/pull/930) for the JSON body
read of part (b) of step 7 of [the plan](../v3-plan.md) (section 6); the SSE
event filter of the same part is a PR of its own. The specification is
[Nginx::Request#body_json](../../class_and_method/README.md#nginxrequestbody_jsonpath---object).
This document keeps the reasons for the choices and the measurements.

## 1. What it is for

An agent proxy routes a request of an LLM API by the `model` of its JSON
body, and checks a few other fields (`max_tokens`, the role of a message).
Before this change a script read them with `JSON.parse(r.body)`, which has
two costs that grow with the body:

- `JSON.parse` of the whole body costs about 24,100 Ir per KB without the GC
  (section 4 of the plan), and makes Ruby objects for every value, the
  messages of the conversation included, although the script needs one
  field.
- `r.body` is a Ruby String of the whole body. A Messages request can be
  32 MB, and a String of the default build has at most 10 MiB
  (`MRB_STR_LENGTH_MAX` in `build_config.rb`). A body that nginx wrote to its
  temporary file is not in `r.body` at all.

`r.body_json("model")` returns the one value, read in C from where nginx
keeps the body.

## 2. The path

`body_json(*path)` takes the path as arguments, as `Hash#dig` does: a String
or a Symbol is the name of a member, an Integer of 0 or more the index of an
element.

| Form | Why not |
|---|---|
| a String with dots, `"metadata.user_id"` | a name with a dot (`"a.b"`) cannot be reached, and a name that is digits is ambiguous |
| a JSON Pointer (RFC 6901), `"/metadata/user_id"` | the script has to escape `~` and `/` in names; the arguments need no escaping |
| one name only | `messages`, `0`, `role` is needed to check the conversation, and the read of a nested value should not build the Array of the messages |

A path has at most 32 elements, so that the method keeps it on the C stack.

## 3. Values and errors

The value is what `JSON.parse` would give at the path: a String with the
escapes decoded, an Integer (an Integer of mruby-bigint past 64 bits), a
Float, `true`, `false`, `nil`, or a new Array or Hash. A missing member or
element, and a path that goes through a value of another type, give `nil`, as
`Hash#dig` gives for a missing key; a script that must tell `null` from a
missing member reads the enclosing object.

`Nginx::JSONError < StandardError` is raised for a body that is not valid
JSON and for a repeated name of the path (section 4). It is a class of its
own so that a handler can answer 400 for it and let other errors (the body
was not read, the temporary file cannot be read: `RuntimeError`) end as a
500. The message gives the reason and the offset in bytes, which an
operator can find in the body.

The `Content-Type` of the request is not checked. Providers differ in what
they accept, and a script that wants `application/json` checks it before.

The whole body is checked, also after the value of the path. A proxy that
let a body through because its `model` came first would send the upstream a
body that the upstream may read in another way; with the check, the method
says that the body is valid JSON, and the script can rely on it.

## 4. Repeated names

RFC 8259 (section 4) says that the names of an object should be unique, and
that receivers differ when they are not: many keep the last pair. An agent
proxy that read the first `"model"` could approve one model while the
upstream serves the last. So a name that the path takes, at the level where
the path takes it, raises `Nginx::JSONError` when it appears more than once,
after the escapes of the names are decoded (`"model"` is `"model"`).
Repeated names elsewhere are allowed: the method does not decide for the
upstream what they mean, and the plan asks only that the value it returns
is the only one. In the Array or Hash that the method returns, a repeated
name raises as well, since the Hash would keep one of the values.

## 5. Where the body is

nginx keeps a body that fits `client_body_buffer_size` in memory buffers,
and writes a larger one to a temporary file; with
`mruby_enable_read_request_body on`, `r->request_body->bufs` is then one
buffer that refers to the file. Two ways to read the file were compared:

| | Read the file (chosen) | Read the body while nginx receives it |
|---|---|---|
| How | `ngx_read_file` (`pread`) of 64 KiB at a time into a buffer of the request pool | a request body filter that parses each buffer as it arrives, before nginx writes it |
| Blocking | a read of a file that the same worker wrote a moment before, which is in the page cache; nginx's proxy module reads the same file in the same way when it sends the body to the upstream | none |
| What it needs | nothing more | the paths before the body arrives (a directive), a parser that can stop in the middle of a token and go on with the next buffer, and storage for the values it finds |
| A path given at run time, a second path | read from the file | not possible without reading the file |

The rule against blocking (AGENTS.md, "Design principles") allows a local
file on the request path when the PR gives the reason. Here the file is the
one that nginx itself wrote for this request, in its `client_body_temp_path`,
and the proxy module reads it in the same synchronous way on every proxied
request with a large body; reading it in a filter would need the paths in the
configuration and a parser that keeps its state between buffers, for no
saving on the common case of a body in memory.

The reader walks the buffers without copying them. A token that crosses the
end of a buffer or of a 64 KiB read goes on in the next one; only a number
that the method returns (at most 1024 bytes) and the decoded strings are
copied.

## 6. Several calls in one request

The first call of a request checks the whole body and records, for the
top-level object, the offset of the value of each member and how many times
each name appears (the index, up to 64 members with names of up to 256
bytes). It keeps the index in the request's module context; a later call of
the same request reads only the value of the member that its path starts
with, so that `body_json("model")` and `body_json("max_tokens")` in one
handler check the body once. A body that is not valid JSON raises the same
error at each call. A body with more members, or a path whose first name is
longer than 256 bytes while the body has such a name, is read from the
start; it is still checked once. After an internal redirect, the module
context is new and the body is read again.

## 7. Limits

| Limit | Value | Why |
|---|---|---|
| Nesting of arrays and objects | 100 | the default `max_nesting` of `JSON.parse` in CRuby; the check walks the body without recursion, with a stack of 100 bytes, and only the building of the returned Array or Hash recurses, at most 100 deep once the check has passed |
| Elements of the path | 32 | kept on the C stack |
| A number that the method returns | 1024 bytes | a bigint of a longer number costs more than its use; numbers that the method only checks have no limit |
| A string that the method returns | `MRB_STR_LENGTH_MAX` (10 MiB in the default build) | mruby raises `ArgumentError` past it |
| The size of the body | `client_max_body_size` | the method reads any size that nginx accepted |

## 8. Measurement

Measured on 2026-12-06 with the performance comparison (`sh
test/perf/compare.sh`, "JSON body read scenarios in the comparison" in
`docs/test/README.md`): the head of the PR, nginx 1.31.8, Ubuntu 22.04 (gcc
11, valgrind 3.18.1) in a container on aarch64. The scenarios send Messages
requests that `MockLLM.request_body` builds, whose size comes from a user
message of `x`; `json_read_*` has `model` first, `json_read_last_*` after the
messages. The 2 KB and 64 KB rows are of the default run (`PERF_N=20000`),
the 512 KB and 4 MB rows of a run with `PERF_N=400` (`json_read_64k` gave
190205 there).

| Scenario | Ir/req without GC | `json_read_last_*` |
|---|---|---|
| `proxy_plain_2k` (no Ruby) | 21775 | |
| `json_read_2k` | 39346 | 39403 |
| `route_json_2k` (`JSON.parse`) | 98495 | |
| `proxy_plain_64k` (no Ruby) | 22085 | |
| `json_read_64k` | 189802 | 189862 |
| `route_json_64k` (`JSON.parse`, `PERF_N=400`) | 1592651 | |
| `json_read_512k` | 1280208 | 1280124 |
| `json_read_4m` | 10000175 | 10000055 |

- Per KB: 2,427 Ir from 2 KB to 64 KB ((189802 - 39346) / 62), 2,433 from
  64 KB to 512 KB and 2,433 from 512 KB to 4 MB, nginx's own work for the
  larger body included. `JSON.parse` costs about 24,100 Ir per KB (section 4
  of the plan), so the read costs about a tenth of it per KB, and it makes no
  Ruby objects for the body.
- The place of `model` makes no difference (at most 57 Ir), since the first
  call checks the whole body either way.
- At 2 KB, the access handler with `body_json` adds 17,571 Ir to
  `proxy_plain_2k`, against 76,720 for `JSON.parse`; most of the 17,571 is the
  Ruby call of the handler (`ruby_call_1` is 10,239).
- These bodies are mostly ASCII in one string, which the reader skips 8
  bytes at a time. A body with many escapes, multi-byte characters or small
  values costs more per KB; no scenario measures one.

The other scenarios of the comparison changed by -0.88% to +1.33% without
the GC, all `ok`; `hello`, `headers`, `var`, `filter`, `sleep`,
`sub_request`, `file` and `ruby_call_1` rose by 0.54% to 1.33%. In `var`,
the one with the largest change (17157 to 17386 Ir per request, +229), the
profile gives about 200 of the 229 to glibc's `malloc` (`_int_malloc` and
`unlink_chunk`); the functions of ngx_mruby and mruby change by less than
10 Ir per request each.

## 9. Tests

- `test/t/cases/body_json.rb` with `test/conf/conf.d/99-body-json.conf`
  (port 18207): the forms of the path, each type, the escapes and UTF-8 of
  strings and names, 31 invalid bodies with the reason and offset of each,
  nesting at 99, 100 and 500 levels, numbers past 64 bits and past 1024
  bytes, repeated names at the levels of the path and in a returned value,
  an empty body, a missing body, a body that the location does not read,
  bodies in a temporary file with escapes and multi-byte characters across
  the 64 KiB reads, a 12 MB body in memory and a 32 MB body in a temporary
  file, and an access handler that routes by `model`, answers 400 for an
  invalid body and sends the body on with `proxy_pass` (checked with its
  SHA-256 at the upstream).
- The performance comparison: `json_read_*` and `json_read_last_*` (section
  8), in "JSON body read scenarios in the comparison" of
  `docs/test/README.md`.
- The soak test: `agent_json_read_file`, three reads of a 64 KB body in a
  temporary file per request.
- A fuzz run under AddressSanitizer and UndefinedBehaviorSanitizer, on the
  build of the sanitizer cell of CI, posted mutated JSON bodies to the
  locations of the case; it is not in the repository, and the PR gives its
  result.

## 10. What was not chosen

- A JSON library in C (yyjson, simdjson, jsmn): each would be a new
  third-party dependency of the build, and each builds a tree of the whole
  document or needs it in one buffer. The reader here is about 1,000 lines
  and reads the buffers and the file in place.
- Taking a value out of mruby-json, which the default build includes:
  it parses a String of the whole body and builds Ruby objects.
- Checking only up to the value of the path: a repeated name after it
  would go unseen, and the body would not be known to be valid JSON.
- Returning the first or the last of repeated names: section 4.
