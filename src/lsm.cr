require "./lsm/errors"
require "./lsm/bloom_filter"
require "./lsm/block_cache"
require "./lsm/manifest"
require "./lsm/wal"
require "./lsm/sstable"
require "./lsm/engine"

# Embedded pure-Crystal Log-Structured Merge-Tree (LSM) key-value storage engine.
#
# Built on `algo-cr/bloom-filter`, `algo-cr/lru-cache`, and `compress-cr/zstd`,
# `Lsm` provides durable, crash-safe ordered byte-slice storage with:
#
# - `Lsm::Engine`: main thread-safe storage engine with leveled compaction
#   (`L0 -> L1 -> L2...`), MVCC snapshots, range tombstones, and atomic batches.
# - `Lsm::WriteAheadLog` (`Lsm::Wal`): append-only CRC32-checksummed WAL with
#   `msync(MS_SYNC)` + `fsync` durability and torn-tail recovery.
# - `Lsm::SSTable`, `Lsm::SSTableWriter`, `Lsm::SSTableReader`, and
#   `Lsm::SSTableIterator`: immutable sorted tables with sparse block indexes,
#   per-block CRC32 checksums, optional Zstd compression, and `Lsm::BloomFilter`s.
# - `Lsm::BlockCache`: shared thread-safe byte-bounded LRU cache for
#   decompressed SSTable data blocks.
# - `Lsm::Manifest`: atomic versioned `MANIFEST-NNNNNN` + `CURRENT` metadata.
# - `Lsm::WriteBatch`, `Lsm::Snapshot`, and `Lsm::Iterator`: atomic mutation
#   batches, consistent point-in-time reads, and lazy bidirectional iteration.
#
# ```
# require "lsm"
#
# engine = Lsm::Engine.new("/tmp/lsm-example", compression: Lsm::Compression::Zstd)
# begin
#   engine.put("user:1".to_slice, "alice".to_slice)
#   engine.write_batch do |batch|
#     batch.put("user:2".to_slice, "bob".to_slice)
#     batch.put("user:3".to_slice, "carol".to_slice)
#   end
#
#   val = engine.get("user:1".to_slice)
#   String.new(val.not_nil!) # => "alice"
#
#   engine.snapshot do |snap|
#     engine.delete("user:1".to_slice)
#     snap.get("user:1".to_slice) # => Bytes for "alice"
#   end
# ensure
#   engine.close
# end
# ```
module Lsm
  # Current semantic version of the `lsm` shard.
  VERSION = "1.0.0"
end
