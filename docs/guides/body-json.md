# Read one value of a JSON request body

New in 3.0.0, and not in a pre-release yet: it is on the v3 development
branch `next`. A gateway in front of a model API often decides by one value
of the JSON request body, such as the model. On 2.x, a handler reads the
whole body with `Nginx::Request#get_body` and parses it with `JSON.parse`,
which turns every member, the long `messages` array included, into Ruby
values that the handler does not use. A body larger than the longest Ruby
String of the build (10 MiB by default) cannot be read that way at all.

[`Nginx::Request#body_json`](../class_and_method/README.md#nginxrequestbody_jsonpath---object)
returns the value at a path of the body, as `Hash#dig` of the parsed body
would. It checks the whole body in C, where nginx keeps it, and makes Ruby
values only of what it returns. It reads a body in memory or in the
temporary file that nginx writes for a large body, up to
`client_max_body_size`.

## The sample

The access handler of `/v1/messages` reads `model`. A model on its list
passes, and the handler leaves it in the store for the content handler; in
the test, the content handler answers in place of the model API. A model
that is not on the list gets 403, and a body that is not JSON gets 400.

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/84-guide-body-json.conf
script: test/html/guide_body_json.rb
request: test/html/guide_body_json.request
response: test/html/guide_body_json.response
```

The case also sends a body with another model and a body that ends in the
middle of an object, and gets 403 and 400.

## What to keep in mind

- The location needs `mruby_enable_read_request_body on`, as for
  `get_body`. A handler that runs before nginx has read the whole body gets
  a `RuntimeError`.
- The method raises `Nginx::JSONError` for a body that is not one JSON
  text, anywhere in the body, and for a name of the path that appears more
  than once in its object: receivers of JSON disagree on which of the
  repeated names counts, so the upstream could see another model than the
  one the handler checked.
- It does not check the `Content-Type` of the request. The handler decides
  which media types it accepts.
- A value that it returns is a Ruby value like any other: a String longer
  than 10 MiB raises `ArgumentError`, and a large Array or Hash takes the
  memory of the worker. Read the values that the handler needs, not a whole
  array of messages.
- [The method reference](../class_and_method/README.md#nginxrequestbody_jsonpath---object)
  lists the forms of the path, the Ruby class of each JSON value and the
  cost of the first and later calls.
