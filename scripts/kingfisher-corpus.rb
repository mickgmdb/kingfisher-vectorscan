# Export a local corpus for offline differential testing. Treat YAML as data
# and only write length-prefixed fields. No sample contents go to stdout.
require "yaml"
def field(mapping, key)
  mapping.children.each_slice(2) { |k, v| return v if k.value == key }
  nil
end

abort "usage: ruby scripts/kingfisher-corpus.rb RULES_DIR OUTPUT_DIR" unless ARGV.length == 2
rules = {}
examples = []
Dir[File.join(ARGV.first, "*.yml")].sort.each do |file|
  root = YAML.parse_file(file).root
  field(root, "rules").children.each do |rule|
    next if field(rule, "confidence")&.value&.downcase == "low"
    rules[field(rule, "id").value] = field(rule, "pattern").value
    %w[examples negative_examples].each do |key|
      (field(rule, key)&.children || []).each { |example| examples << example.value }
    end
  end
end
abort "no rules found" if rules.empty?
Dir.mkdir(ARGV.last, 0700) unless Dir.exist?(ARGV.last)
{ "patterns" => rules.sort.map(&:last), "examples" => examples }.each do |key, values|
  File.open(File.join(ARGV.last, key), "wb", 0600) do |output|
    values.each { |s| output.write [s.bytesize].pack("V"), s }
  end
  puts "#{values.size} #{key}"
end
