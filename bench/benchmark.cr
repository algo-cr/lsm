require "json"
require "file_utils"
require "../src/lsm"

struct BenchResult
  include JSON::Serializable

  getter name : String
  getter iterations : Int32
  getter min_ms : Float64
  getter median_ms : Float64
  getter p95_ms : Float64
  getter ops_per_sec : Float64
  getter items_per_sec : Float64
  getter unit : String

  def initialize(
    @name : String,
    @iterations : Int32,
    @min_ms : Float64,
    @median_ms : Float64,
    @p95_ms : Float64,
    @ops_per_sec : Float64,
    @items_per_sec : Float64,
    @unit : String,
  )
  end
end

struct BenchReport
  include JSON::Serializable

  getter shard : String
  getter benchmarks : Array(BenchResult)

  def initialize(@shard : String, @benchmarks : Array(BenchResult))
  end
end

def compute_result(
  name : String,
  items_per_iter : Int64,
  unit : String,
  samples : Array(Float64),
) : BenchResult
  samples.sort!
  min_ms = samples.first
  median_ms = if samples.size.odd?
                samples[samples.size // 2]
              else
                (samples[samples.size // 2 - 1] + samples[samples.size // 2]) / 2.0
              end
  p95_idx = Math.min(samples.size - 1, ((samples.size - 1) * 0.95).ceil.to_i)
  p95_ms = samples[p95_idx]

  safe_median = median_ms > 0.0 ? median_ms : 1e-6
  ops_per_sec = 1000.0 / safe_median
  items_per_sec = items_per_iter.to_f64 * ops_per_sec

  BenchResult.new(
    name: name,
    iterations: samples.size,
    min_ms: min_ms.round(3),
    median_ms: median_ms.round(3),
    p95_ms: p95_ms.round(3),
    ops_per_sec: ops_per_sec.round(1),
    items_per_sec: items_per_sec.round(1),
    unit: unit,
  )
end

def run_bench(
  name : String,
  items_per_iter : Int64,
  unit : String,
  warmup : Int32 = 2,
  iterations : Int32 = 7,
  &
) : BenchResult
  warmup.times { yield }

  samples = Array(Float64).new(iterations)
  iterations.times do
    t0 = Time.instant
    yield
    samples << (Time.instant - t0).total_milliseconds
  end

  compute_result(name, items_per_iter, unit, samples)
end

def emit_report(report : BenchReport, json_mode : Bool) : Nil
  if json_mode
    puts report.to_json
  else
    puts "Benchmark Report: #{report.shard}"
    puts sprintf("%-36s %6s %10s %10s %10s %12s %16s %s",
      "Name", "Iters", "Min(ms)", "Med(ms)", "P95(ms)", "Ops/s", "Throughput", "Unit")
    puts "-" * 116
    report.benchmarks.each do |b|
      puts sprintf("%-36s %6d %10.3f %10.3f %10.3f %12.1f %16.1f %s",
        b.name, b.iterations, b.min_ms, b.median_ms, b.p95_ms, b.ops_per_sec, b.items_per_sec, b.unit)
    end
  end
end

json_mode = ARGV.includes?("--json")
results = [] of BenchResult
sink = 0_i64

num_keys = 50_000
keys = Array(Bytes).new(num_keys) { |i| sprintf("key:%08d", i).to_slice.dup }
values = Array(Bytes).new(num_keys) do |i|
  sprintf("val:%08d:payload_data_segment_%08d_end_padding_64b", i, i * 7).to_slice.dup
end

# Deterministic shuffled order for random writes
rng = Random.new(42)
rand_order = Array(Int32).new(num_keys) { |i| i }
rand_order.shuffle!(rng)

# --- 1. lsm_seq_write_50k ---
begin
  warmup = 1
  iterations = 5
  samples = Array(Float64).new(iterations)

  (warmup + iterations).times do |run_idx|
    dir = File.tempname("lsm_bench_seq_put")
    engine = Lsm::Engine.new(dir, memtable_limit: 2_i64 * 1024 * 1024, fsync: false)
    begin
      t0 = Time.instant
      num_keys.times { |i| engine.put(keys[i], values[i]) }
      elapsed_ms = (Time.instant - t0).total_milliseconds
      samples << elapsed_ms if run_idx >= warmup
      sink &+= engine.sstable_count.to_i64 + engine.memtable_size.to_i64
    ensure
      engine.close
      FileUtils.rm_rf(dir) if Dir.exists?(dir)
    end
  end

  results << compute_result("lsm_seq_write_50k", num_keys.to_i64, "ops/s", samples)
end

# --- 2. lsm_rand_write_50k ---
begin
  warmup = 1
  iterations = 5
  samples = Array(Float64).new(iterations)

  (warmup + iterations).times do |run_idx|
    dir = File.tempname("lsm_bench_rand_put")
    engine = Lsm::Engine.new(dir, memtable_limit: 2_i64 * 1024 * 1024, fsync: false)
    begin
      t0 = Time.instant
      rand_order.each { |i| engine.put(keys[i], values[i]) }
      elapsed_ms = (Time.instant - t0).total_milliseconds
      samples << elapsed_ms if run_idx >= warmup
      sink &+= engine.sstable_count.to_i64 + engine.memtable_size.to_i64
    ensure
      engine.close
      FileUtils.rm_rf(dir) if Dir.exists?(dir)
    end
  end

  results << compute_result("lsm_rand_write_50k", num_keys.to_i64, "ops/s", samples)
end

# --- 3. lsm_batch_write_50k (50 batches of 1,000 ops) ---
begin
  warmup = 1
  iterations = 5
  batch_size = 1_000
  batches = Array(Lsm::WriteBatch).new(num_keys // batch_size) do |bidx|
    batch = Lsm::WriteBatch.new
    base = bidx * batch_size
    batch_size.times do |j|
      idx = base + j
      batch.put(keys[idx], values[idx])
    end
    batch
  end

  samples = Array(Float64).new(iterations)
  (warmup + iterations).times do |run_idx|
    dir = File.tempname("lsm_bench_batch")
    engine = Lsm::Engine.new(dir, memtable_limit: 2_i64 * 1024 * 1024, fsync: false)
    begin
      t0 = Time.instant
      batches.each { |b| engine.write_batch(b) }
      elapsed_ms = (Time.instant - t0).total_milliseconds
      samples << elapsed_ms if run_idx >= warmup
      sink &+= engine.sstable_count.to_i64 + engine.memtable_size.to_i64
    ensure
      engine.close
      FileUtils.rm_rf(dir) if Dir.exists?(dir)
    end
  end

  results << compute_result("lsm_batch_write_50k", num_keys.to_i64, "ops/s", samples)
end

# --- 4, 5, 6, 7. Point lookups (hot & cold), prefix scan, and range scan ---
read_dir = File.tempname("lsm_bench_read")
read_engine = Lsm::Engine.new(read_dir, memtable_limit: 2_i64 * 1024 * 1024, fsync: false)
begin
  num_keys.times { |i| read_engine.put(keys[i], values[i]) }
  read_engine.flush

  # 50k lookups: 40k existing keys (strided across SSTables) + 10k missing keys (Bloom filters)
  lookup_keys = Array(Bytes).new(num_keys) do |i|
    if i % 5 == 0
      sprintf("key:%08d", 900_000 + i).to_slice.dup
    else
      keys[(i * 7919) % num_keys]
    end
  end

  # 4. Hot point lookups (warm BlockCache)
  results << run_bench("lsm_point_get_hot_50k", num_keys.to_i64, "ops/s", warmup: 2, iterations: 7) do
    hits = 0_i64
    lookup_keys.each do |k|
      if v = read_engine.get(k)
        hits += v.size.to_i64
      end
    end
    raise "Expected point-get hits" unless hits > 0_i64
    sink &+= hits
  end

  # 5. Cold point lookups (BlockCache cleared before every iteration)
  begin
    warmup = 1
    iterations = 5
    samples = Array(Float64).new(iterations)
    (warmup + iterations).times do |run_idx|
      read_engine.block_cache.clear
      t0 = Time.instant
      hits = 0_i64
      lookup_keys.each do |k|
        if v = read_engine.get(k)
          hits += v.size.to_i64
        end
      end
      elapsed_ms = (Time.instant - t0).total_milliseconds
      raise "Expected cold point-get hits" unless hits > 0_i64
      samples << elapsed_ms if run_idx >= warmup
      sink &+= hits
    end
    results << compute_result("lsm_point_get_cold_50k", num_keys.to_i64, "ops/s", samples)
  end

  # 6. Prefix scan (1,000 keys with prefix "key:00012")
  prefix = "key:00012".to_slice
  results << run_bench("lsm_prefix_scan_1k", 1_000_i64, "keys/s", warmup: 2, iterations: 10) do
    scanned = read_engine.scan_prefix(prefix)
    raise "Expected 1000 prefix-scanned keys, got #{scanned.size}" unless scanned.size == 1_000
    sink &+= scanned.size.to_i64
  end

  # 7. Range scan (10,000 keys)
  start_key = "key:00010000".to_slice
  end_key = "key:00020000".to_slice
  results << run_bench("lsm_range_scan_10k", 10_000_i64, "keys/s", warmup: 2, iterations: 10) do
    scanned = read_engine.range(start_key, end_key)
    raise "Expected 10000 scanned keys, got #{scanned.size}" unless scanned.size == 10_000
    sink &+= scanned.size.to_i64
  end
ensure
  read_engine.close
  FileUtils.rm_rf(read_dir) if Dir.exists?(read_dir)
end

# --- 8. lsm_compaction_50k (merge multiple L0 SSTables into single L1 SSTable) ---
begin
  warmup = 1
  iterations = 5
  samples = Array(Float64).new(iterations)

  (warmup + iterations).times do |run_idx|
    dir = File.tempname("lsm_bench_compact")
    # High l0_compaction_trigger keeps flushed SSTables in L0 so `compact` merges all of them
    engine = Lsm::Engine.new(
      dir,
      memtable_limit: 1_i64 * 1024 * 1024,
      l0_compaction_trigger: 100,
      fsync: false,
    )
    begin
      rand_order.each { |i| engine.put(keys[i], values[i]) }
      engine.flush
      t0 = Time.instant
      engine.compact
      elapsed_ms = (Time.instant - t0).total_milliseconds
      samples << elapsed_ms if run_idx >= warmup
      sink &+= engine.sstable_count.to_i64
    ensure
      engine.close
      FileUtils.rm_rf(dir) if Dir.exists?(dir)
    end
  end

  results << compute_result("lsm_compaction_50k", num_keys.to_i64, "keys/s", samples)
end

raise "Unexpected sink" if sink == -1_i64
emit_report(BenchReport.new("lsm", results), json_mode)
