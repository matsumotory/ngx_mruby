# Read one value of a JSON request body

New in v3.0.0; you can try it in the pre-releases since v3.0.0-beta.1. A
gateway in front of a model API often decides by one value
of the JSON request body, such as the model. On v2, a handler reads the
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
- Some receivers of JSON ignore the case of names, and take `"Model"` for
  `"model"`. With `reject_case_variants: true`, as in the sample, the method
  also raises `Nginx::JSONError` for a body that has a name of the path in
  another case. Use it where the handler decides what may pass.
- It does not check the `Content-Type` of the request. The handler decides
  which media types it accepts.
- A value that it returns takes the memory of the worker, as any Ruby value
  does. Read the values that the handler needs, not a whole array of
  messages, and keep `client_max_body_size` as small as the requests of the
  location allow. A String longer than 10 MiB raises `ArgumentError`.
- A returned value has up to 524,288 values, the names of objects included;
  with more, the method raises `Nginx::JSONError`. A body of up to 1 MiB
  never has more, and a request of 32 MB or of 128 MB that is mostly images
  in Base64 has far fewer. `max_values:` gives another limit for the call,
  such as 1 where the handler expects a String. Values that the method only
  checks do not count, so `body_json("model")` reads the model of a body with
  any number of values.
- [The method reference](../class_and_method/README.md#nginxrequestbody_jsonpath---object)
  lists the forms of the path, the Ruby class of each JSON value and the
  cost of the first and later calls.
