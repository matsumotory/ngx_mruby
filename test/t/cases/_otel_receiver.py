"""The OTLP receiver of the OpenTelemetry case (test/t/cases/guide_observability.rb).

Listens for OTLP/gRPC trace exports (the TraceService of the OpenTelemetry
protocol) and appends each span that it receives to a file, one JSON object
per line:

    python3 _otel_receiver.py PORT SPANS READY

PORT is the TCP port on 127.0.0.1. SPANS is the file of spans; each line has
"name", "trace_id" and "span_id" (lower-case hex), "kind" (the number of
the protocol), "attributes" (an object of the attributes of the span) and
"resource" (an object of the attributes of its resource). The spans of one
export are written with one write and end with a line end, so a reader that
reads only complete lines sees whole exports. READY is created once the
server listens: test.sh starts this receiver, waits for that file, and only
then starts nginx, whose ngx_otel_module exports to PORT. SIGTERM stops the
receiver.

test.sh installs grpcio and the generated code of the protocol
(test/otel/requirements.txt) and runs this file with them on PYTHONPATH
("OpenTelemetry" in docs/test/README.md).
"""

import json
import signal
import sys
import threading
from concurrent import futures

import grpc
from opentelemetry.proto.collector.trace.v1 import trace_service_pb2, trace_service_pb2_grpc


def any_value(v):
    kind = v.WhichOneof("value")
    if kind is None:
        return None
    if kind == "array_value":
        return [any_value(x) for x in v.array_value.values]
    if kind == "kvlist_value":
        return {kv.key: any_value(kv.value) for kv in v.kvlist_value.values}
    if kind == "bytes_value":
        return v.bytes_value.hex()
    return getattr(v, kind)


def attributes(kvs):
    return {kv.key: any_value(kv.value) for kv in kvs}


class Receiver(trace_service_pb2_grpc.TraceServiceServicer):
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()

    def Export(self, request, context):
        lines = []
        for rs in request.resource_spans:
            resource = attributes(rs.resource.attributes)
            for ss in rs.scope_spans:
                for s in ss.spans:
                    lines.append(json.dumps({
                        "name": s.name,
                        "trace_id": s.trace_id.hex(),
                        "span_id": s.span_id.hex(),
                        "kind": s.kind,
                        "attributes": attributes(s.attributes),
                        "resource": resource,
                    }, sort_keys=True) + "\n")
        with self.lock:
            with open(self.path, "a") as f:
                f.write("".join(lines))
        return trace_service_pb2.ExportTraceServiceResponse()


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: python3 _otel_receiver.py PORT SPANS READY")
    port, spans, ready = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    open(spans, "a").close()
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    trace_service_pb2_grpc.add_TraceServiceServicer_to_server(Receiver(spans), server)
    if server.add_insecure_port("127.0.0.1:%d" % port) != port:
        sys.exit("_otel_receiver.py: could not listen on 127.0.0.1:%d" % port)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    server.start()
    with open(ready, "w") as f:
        f.write("%d\n" % port)
    stop.wait()
    server.stop(1).wait()


if __name__ == "__main__":
    main()
