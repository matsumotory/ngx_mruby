# Hook script of the mruby_set directive of
# test/conf/conf.d/100-ndk-complex-value-set.conf (port 18220), for
# test/t/cases/ndk_complex_value_set.rb. ngx_mruby does not pass the
# directive's extra arguments to the script, so this returns a fixed string,
# which becomes the value of $ndk_cv_set.
'ndk-cv-ok'
