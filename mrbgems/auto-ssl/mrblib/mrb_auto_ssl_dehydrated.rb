class Nginx
  class SSL
    class ACME
      class Dehydrated
        class << self
          def token_filename_from_url r
            if r.uri =~ /\/([-A-Za-z0-9\\_]+)$/
              token_filename = $1
            end
            Nginx.log Nginx::LOG_INFO, "ACME chanllenge .omain:#{r.hostname} filename:#{token_filename}"
            token_filename
          end

          def secret_token r
            r.headers_in["X-Hook-Secret"]
          end

          def challenged_domain r
            r.post_args["domain"]
          end

          def challenged_token_filename r
            r.post_args["token_filename"]
          end

          def challenged_token_value r
            r.post_args["token_value"]
          end

          def deploy_cert_information r
            key_path = r.post_args["privkey"]
            fullchain_path = r.post_args["fullchain"]

            raise "not found key file: #{key_path}" unless File.exists? key_path
            raise "not found crt file: #{fullchain_path}" unless File.exists? fullchain_path

            {domain: r.post_args["domain"], key: File.open(key_path).read, crt: File.open(fullchain_path).read}
          end

          # True when name is a valid DNS host name: one or more labels of
          # letters, digits and hyphens (no leading or trailing hyphen),
          # separated by dots, with an optional single trailing dot, each
          # label at most 63 bytes and the whole name at most 253.
          # auto_cert_deploy accepts only such a name as the servername.
          def valid_servername?(name)
            return false unless name.is_a?(String)
            return false if name.empty? || name.length > 253
            labels = name.split(".", -1)
            labels.pop if labels.length > 1 && labels[-1] == "" # one trailing dot (FQDN) is allowed
            return false if labels.empty?
            labels.all? do |label|
              !label.empty? && label.length <= 63 &&
                label.bytes[0] != 45 && label.bytes[-1] != 45 && # no leading or trailing hyphen
                label.bytes.all? { |b| (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b == 45 }
            end
          end
        end

        def initialize(domain, dehydrated_opts, allow_domains=[])
          @domain = domain
          @dehydrated = dehydrated_opts
          @allow_domains = allow_domains
        end

        def allow_domain?
          @allow_domains.include? @domain
        end

        def auto_accept_terms
          command = [@dehydrated[:bin],
                      "--register",
                      "--accept-terms",
                      "--config #{@dehydrated[:conf]}",
                    ].join(" ")
          res = `#{command}`
          Nginx::SSL.log Nginx::LOG_INFO, res
        end

        def auto_cert_deploy
          # Accept only a valid host name as the servername.
          unless self.class.valid_servername? @domain
            raise "auto_cert_deploy: servername is not a valid host name: #{@domain.inspect}"
          end

          license_info_str = "To use dehydrated with this certificate authority you have to agree to their terms of service which you can find here"
          command = [@dehydrated[:bin],
                        "--cron",
                        "--lock-suffix #{@domain}",
                        "--domain #{@domain}",
                        "--challenge http-01",
                        "--hook #{@dehydrated[:hook]}",
                        "--config #{@dehydrated[:conf]}",
                    ].join(" ")

          # Accept the terms of service at most once per call: when the
          # registration fails, dehydrated removes the account key it made,
          # and the next run asks for the terms again.
          2.times do |i|
            Nginx::SSL.log Nginx::LOG_INFO, "run acme command: #{command}"
            res = `HOOK_SECRET=#{@dehydrated[:secret_token]} #{command} 2>&1`
            Nginx::SSL.log Nginx::LOG_INFO, res

            break unless i == 0 && /#{license_info_str}/ === res
            auto_accept_terms
          end
          nil
        end
      end
    end
  end
end
