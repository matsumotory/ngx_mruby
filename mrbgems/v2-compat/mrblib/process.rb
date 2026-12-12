module Process
  # The strings and conversions of iij/mruby-process. to_s is the raw status
  # as a number ("256" after `exit 1`), which scripts of 2.x compare.
  class Status
    def to_s
      to_i.to_s
    end

    def to_int
      to_i
    end

    # false, and not nil, for a process that a signal ended.
    def success?
      exitstatus == 0
    end

    def inspect
      s = if exited?
            "exited(#{exitstatus})"
          elsif stopped?
            "stopped(#{stopsig})"
          elsif signaled?
            coredump? ? 'coredumped' : "signaled(#{termsig})"
          else
            "status=#{to_i}"
          end
      "#<Process::Status: pid=#{pid},#{s}>"
    end
  end
end
