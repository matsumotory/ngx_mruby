# A header filter for this case. The case makes it return an error from
# send_header, with the header not yet sent.
Nginx::Headers_out["X-Precond-HF"] = "ok"
