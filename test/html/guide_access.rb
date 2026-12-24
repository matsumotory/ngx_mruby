# The access handler of test/conf/conf.d/74-guide-access.conf: answers 403
# when the client's address is a line of the file that $deny_list names. When
# nginx cannot read the file, File.read raises and the request gets 500, so
# that a missing list lets nobody pass.
r = Nginx::Request.new
listed = File.read(r.var.deny_list).split("\n").include?(r.var.remote_addr)
Nginx.return Nginx::HTTP_FORBIDDEN if listed
