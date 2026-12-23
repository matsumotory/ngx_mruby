# Calls that take a large number, and the milliseconds that each took. The
# answer has a line "name:result,milliseconds" for each.
large_counts = {
  'gm' => lambda { Time.gm(2147483647, 12, 24, 1, 2, 3).to_i },
  'gm_before' => lambda { Time.gm(-2147481748, 2, 3).to_i },
  'utc_offset' => lambda { Time.at(67767976233532799).utc_offset },
  'empty_array' => lambda { ([] * 1_000_000_000).size },
}
lines = large_counts.map do |name, call|
  started = Time.now
  result = call.call
  "#{name}:#{result},#{((Time.now - started) * 1000).to_i}"
end

# The seconds that Time.gm gives for a year, month and day are those of a count
# of the days by the rule of the leap years.
large_count_days = lambda do |year, month, day|
  year -= 1 if month <= 2
  era = year.div(400)
  of_era = year - era * 400
  of_year = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1
  era * 146097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719468
end
wrong = []
years = [-2147481747, -1000000, -401, -400, -300, -100, -4, -1, 0, 1, 4, 100, 400, 1582, 1599, 1600, 1700,
         1900, 1904, 1967, 1968, 1969, 1970, 1971, 1972, 1999, 2000, 2001, 2026, 2038, 2100, 2400,
         9999, 1000000, 2147483647]
years.each do |year|
  [[1, 1], [2, 28], [3, 1], [12, 31]].each do |month, day|
    seconds = Time.gm(year, month, day).to_i
    wrong << [year, month, day] if seconds != large_count_days.call(year, month, day) * 86400
  end
end
lines << "wrong:#{wrong.inspect}"
Nginx.rputs lines.join("\n")
