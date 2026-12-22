require "spec"
require "file_utils"
require "../src/lsm"

def with_temp_dir(prefix : String = "lsm_spec_", &block : String ->)
  dir = File.join(Dir.tempdir, "#{prefix}#{Process.pid}_#{Random.rand(1_000_000_000)}")
  Dir.mkdir_p(dir)
  begin
    yield dir
  ensure
    FileUtils.rm_rf(dir)
  end
end
