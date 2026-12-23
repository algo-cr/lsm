# lsm

Embedded pure-Crystal Log-Structured Merge-Tree (LSM) key-value storage engine built on `algo-cr/bloom-filter` and `algo-cr/lru-cache` (plus system `libzstd` for optional SSTable block compression).

## Features

- **Durable Write-Ahead Log (`Lsm::WriteAheadLog` / `Lsm::Wal`):** Append-only, mmap-backed WAL with per-record IEEE CRC32 integrity verification, optional `msync(MS_SYNC)` + `fsync`, point puts/deletes, range tombstones, atomic `WriteBatch` commits, and graceful torn-tail recovery & repair.
- **Sorted SSTables & Bloom Filters (`Lsm::SSTable`, `Lsm::SSTableWriter`, `Lsm::SSTableReader`, `Lsm::BloomFilter`):** Multi-level immutable SSTables with sparse binary-searched block indexes, per-block CRC32 checksums, optional Zstd block compression (`Lsm::Compression::Zstd`), reference-counted mmap reads, and Kirsch-Mitzenmacher double-hashed Bloom filters for fast negative lookups.
- **Bounded LRU Block Cache (`Lsm::BlockCache`):** Thread-safe byte-bounded LRU cache for verified, decompressed SSTable data blocks with hit, miss, eviction, and per-table invalidation tracking.
- **Atomic Manifest & Crash Recovery (`Lsm::Manifest`):** Versioned, CRC32-checksummed `MANIFEST-NNNNNN` + `CURRENT` atomic commits with directory `fsync` and automatic orphan SSTable / `.tmp` cleanup.
- **Leveled Compaction & MVCC Snapshots (`Lsm::Engine`, `Lsm::Snapshot`, `Lsm::Iterator`):** Automatic L0-to-Ln leveled compaction via O(K)-RAM streaming min-heap k-way merge, consistent point-in-time MVCC `Snapshot`s, range tombstones (`delete_range`), atomic `WriteBatch`, prefix & range scans, and lazy forward/reverse `Iterator`s.
- **Concurrency-Safe:** Built exclusively on `Sync::Mutex`, `Sync::RWLock`, and `Atomic` for full `-Dexecution_context` multi-threaded fiber safety.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  lsm:
    github: algo-cr/lsm
    branch: main
```

**Native prerequisites:** `libzstd-dev` and `pkg-config` (for Zstd SSTable block compression).

## Usage

```crystal
require "lsm"

engine = Lsm::Engine.new(
  "/tmp/lsm-demo",
  compression: Lsm::Compression::Zstd,
  fsync: true,
)

# Point writes & lookups
engine.put("user:1".to_slice, "alice".to_slice)
engine.put("user:2".to_slice, "bob".to_slice)

if value = engine.get("user:1".to_slice)
  puts String.new(value) # => "alice"
end

# Atomic write batches
engine.write_batch do |batch|
  batch.put("user:3".to_slice, "carol".to_slice)
  batch.delete("user:2".to_slice)
end

# Prefix & range scans
engine.scan_prefix("user:".to_slice).each do |k, v|
  puts "#{String.new(k)} => #{String.new(v)}"
end

# Point-in-time MVCC snapshots
engine.snapshot do |snap|
  engine.put("user:1".to_slice, "alice-v2".to_slice)
  puts String.new(snap.get("user:1".to_slice).not_nil!) # => "alice"
end

engine.flush
engine.compact
engine.close
```

## Testing & Benchmarking

```bash
crystal tool format --check src spec bench
crystal spec
crystal spec -Dexecution_context
crystal run --release -Dexecution_context bench/benchmark.cr
crystal run --release -Dexecution_context bench/benchmark.cr -- --json
```

## License

MIT — Copyright (c) 2026 Stephen Belanger.
