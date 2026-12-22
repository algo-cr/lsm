require "./spec_helper"

# Helper that synthesizes an exact legacy v1 SSTable file (40-byte footer, no per-block CRC)
# to test backward-compatible v1 reader and pre-MANIFEST legacy directory recovery.
private def write_legacy_v1_sstable(path : String, entries : Array({Bytes, Bytes?})) : Nil
  bloom = Lsm::BloomFilter.new(Math.max(1, entries.size))
  entries.each { |k, _| bloom.add(k) }

  io = IO::Memory.new
  io.write(Lsm::SSTable::MAGIC)
  io.write_bytes(Lsm::SSTable::FORMAT_VERSION_V1, IO::ByteFormat::LittleEndian)

  block_offset = io.pos.to_u64
  entries.each do |k, v|
    flags = v.nil? ? Lsm::SSTable::FLAG_TOMBSTONE : Lsm::SSTable::FLAG_VALUE
    val = v || Bytes.empty
    io.write_byte(flags)
    io.write_bytes(k.size.to_u32, IO::ByteFormat::LittleEndian)
    io.write_bytes(val.size.to_u32, IO::ByteFormat::LittleEndian)
    io.write(k) unless k.empty?
    io.write(val) unless val.empty?
  end
  block_size = (io.pos.to_u64 - block_offset).to_u32

  index_offset = io.pos.to_u64
  io.write_bytes(entries.empty? ? 0_u32 : 1_u32, IO::ByteFormat::LittleEndian)
  unless entries.empty?
    fk = entries[0][0]
    io.write_bytes(fk.size.to_u32, IO::ByteFormat::LittleEndian)
    io.write(fk) unless fk.empty?
    io.write_bytes(block_offset, IO::ByteFormat::LittleEndian)
    io.write_bytes(block_size, IO::ByteFormat::LittleEndian)
    io.write_bytes(entries.size.to_u32, IO::ByteFormat::LittleEndian)
  end
  index_size = (io.pos.to_u64 - index_offset).to_u32

  bloom_offset = io.pos.to_u64
  bloom_bytes = bloom.to_bytes
  io.write(bloom_bytes)
  bloom_size = bloom_bytes.size.to_u32

  footer = Bytes.new(Lsm::SSTable::V1_FOOTER_SIZE)
  IO::ByteFormat::LittleEndian.encode(index_offset, footer[0, 8])
  IO::ByteFormat::LittleEndian.encode(index_size, footer[8, 4])
  IO::ByteFormat::LittleEndian.encode(bloom_offset, footer[12, 8])
  IO::ByteFormat::LittleEndian.encode(bloom_size, footer[20, 4])
  IO::ByteFormat::LittleEndian.encode(entries.size.to_u64, footer[24, 8])
  crc = Digest::CRC32.checksum(footer[0, 32])
  IO::ByteFormat::LittleEndian.encode(crc, footer[32, 4])
  Lsm::SSTable::MAGIC.copy_to(footer + 36)
  io.write(footer)

  File.write(path, io.to_slice)
end

describe "LSM Production Hardening" do
  describe "Atomic MANIFEST + CURRENT crash recovery & zero resurrection" do
    it "never resurrects deleted keys when orphaned pre-compaction SSTables remain on disk after crash" do
      with_temp_dir do |dir|
        engine1 = Lsm::Engine.new(dir, memtable_limit: 4096_i64, fsync: true)
        engine1.put("k1".to_slice, "v1".to_slice)
        engine1.put("k2".to_slice, "v2_to_delete".to_slice)
        engine1.put("k3".to_slice, "v3".to_slice)
        engine1.flush

        # Save a copy of SST #1 (which contains k2=v2_to_delete) to simulate crash leaving it behind
        sst1_name = Dir.children(dir).find(&.ends_with?(".sst")).not_nil!
        sst1_backup = File.read(File.join(dir, sst1_name)).to_slice.dup

        # Delete k2 in SST #2, then compact (commits MANIFEST with only SST #3: {k1, k3})
        engine1.delete("k2".to_slice)
        engine1.flush
        engine1.compact
        engine1.close

        # Simulate crash right after CURRENT rename before obsolete SST #1 was deleted,
        # PLUS an uncommitted orphan SST #99 containing resurrected k2!
        orphan_old_path = File.join(dir, sst1_name)
        File.write(orphan_old_path, sst1_backup)

        orphan_uncommitted_path = File.join(dir, "0000000000000099.sst")
        w = Lsm::SSTableWriter.new(orphan_uncommitted_path)
        w.add("k2".to_slice, "RESURRECTED_ZOMBIE".to_slice, seq: 999_u64)
        w.finish

        # Also leave stale tmp files
        File.write(File.join(dir, "MANIFEST-000999.tmp"), "partial")
        File.write(File.join(dir, "CURRENT.tmp"), "partial")

        # Reopen: MUST load ONLY committed MANIFEST tables, clean up orphans, and NOT resurrect k2!
        engine2 = Lsm::Engine.new(dir, fsync: true)
        begin
          String.new(engine2.get("k1".to_slice).not_nil!).should eq("v1")
          engine2.get("k2".to_slice).should be_nil
          String.new(engine2.get("k3".to_slice).not_nil!).should eq("v3")
          engine2.scan.map { |k, v| {String.new(k), String.new(v)} }.should eq([{"k1", "v1"}, {"k3", "v3"}])

          # Orphan SSTables and .tmp files must have been deleted on recovery!
          File.exists?(orphan_old_path).should be_false
          File.exists?(orphan_uncommitted_path).should be_false
          Dir.children(dir).any?(&.ends_with?(".tmp")).should be_false
        ensure
          engine2.close
        end
      end
    end

    it "detects corrupted MANIFEST CRC32 on open and supports backward-compatible v1 legacy directories" do
      with_temp_dir do |dir|
        # 1. Legacy directory with v1 SSTable and NO MANIFEST/CURRENT
        v1_path = File.join(dir, "0000000000000001.sst")
        write_legacy_v1_sstable(v1_path, [
          {"alpha".to_slice, "legacy-a".to_slice},
          {"beta".to_slice, nil},
          {"gamma".to_slice, "legacy-g".to_slice},
        ])

        engine = Lsm::Engine.new(dir)
        begin
          String.new(engine.get("alpha".to_slice).not_nil!).should eq("legacy-a")
          engine.get("beta".to_slice).should be_nil
          String.new(engine.get("gamma".to_slice).not_nil!).should eq("legacy-g")
          # Engine automatically upgraded the directory with CURRENT + MANIFEST
          Lsm::Manifest.exists?(dir).should be_true
        ensure
          engine.close
        end

        # 2. Corrupt a byte inside the committed MANIFEST file -> must raise Lsm::CorruptionError
        cur_name = File.read(File.join(dir, "CURRENT")).strip
        man_path = File.join(dir, cur_name)
        raw = File.read(man_path).to_slice.dup
        raw[raw.size - 1] ^= 0xFF_u8
        File.write(man_path, raw)

        expect_raises(Lsm::CorruptionError, /CRC32/) do
          Lsm::Engine.new(dir)
        end
      end
    end
  end

  describe "WAL durability (msync + fsync + real truncation)" do
    it "truncates wal.log to 0 bytes on flush/reset and durably syncs with fsync: true" do
      with_temp_dir do |dir|
        engine = Lsm::Engine.new(dir, memtable_limit: 4096_i64, fsync: true)
        begin
          engine.put("a".to_slice, "111111".to_slice)
          engine.put("b".to_slice, "222222".to_slice)
          engine.flush

          wal_path = File.join(dir, Lsm::Engine::WAL_FILENAME)
          File.size(wal_path).should eq(0_i64)
        ensure
          engine.close
        end
      end
    end
  end

  describe "SSTable v2 per-block CRC32, Zstd compression, and BlockCache" do
    it "detects corrupted data block, index block, and bloom filter via IEEE CRC32" do
      with_temp_dir do |dir|
        path = File.join(dir, "crc_test.sst")
        w = Lsm::SSTableWriter.new(path, block_size: 128, fsync: true)
        20.times { |i| w.add(sprintf("k%02d", i).to_slice, "payload-#{i}".to_slice, seq: (i + 1).to_u64) }
        w.finish

        orig = File.read(path).to_slice

        # 1. Corrupt byte inside first data block (right after 8-byte header + 9-byte block header)
        bad_data = orig.dup
        bad_data[20] ^= 0x55_u8
        bad_data_path = File.join(dir, "bad_data.sst")
        File.write(bad_data_path, bad_data)
        reader = Lsm::SSTableReader.open(bad_data_path)
        begin
          expect_raises(Lsm::CorruptionError, /CRC32/) do
            reader.get("k00".to_slice)
          end
        ensure
          reader.close
        end

        # 2. Corrupt byte inside footer's index block region
        footer = orig[orig.size - Lsm::SSTable::V2_FOOTER_SIZE, Lsm::SSTable::V2_FOOTER_SIZE]
        idx_off = IO::ByteFormat::LittleEndian.decode(UInt64, footer[0, 8]).to_i32
        bad_idx = orig.dup
        bad_idx[idx_off + 2] ^= 0xAA_u8
        bad_idx_path = File.join(dir, "bad_idx.sst")
        File.write(bad_idx_path, bad_idx)
        expect_raises(Lsm::CorruptionError, /index CRC32/) do
          Lsm::SSTableReader.open(bad_idx_path)
        end

        # 3. Corrupt byte inside bloom filter block
        bloom_off = IO::ByteFormat::LittleEndian.decode(UInt64, footer[12, 8]).to_i32
        bad_bloom = orig.dup
        bad_bloom[bloom_off + 1] ^= 0xAA_u8
        bad_bloom_path = File.join(dir, "bad_bloom.sst")
        File.write(bad_bloom_path, bad_bloom)
        expect_raises(Lsm::CorruptionError, /Bloom filter CRC32/) do
          Lsm::SSTableReader.open(bad_bloom_path)
        end
      end
    end

    it "supports Zstd block compression with significant size reduction and lossless round-trip" do
      with_temp_dir do |dir|
        raw_dir = File.join(dir, "raw")
        zstd_dir = File.join(dir, "zstd")

        e_raw = Lsm::Engine.new(raw_dir, memtable_limit: 256_i64 * 1024, compression: Lsm::Compression::None)
        e_zstd = Lsm::Engine.new(zstd_dir, memtable_limit: 256_i64 * 1024, compression: Lsm::Compression::Zstd)
        begin
          200.times do |i|
            k = sprintf("metric:%04d", i).to_slice
            v = ("{\"host\":\"web-01\",\"region\":\"us-east-1\",\"value\":#{i}} " * 8).to_slice
            e_raw.put(k, v)
            e_zstd.put(k, v)
          end
          e_raw.flush
          e_zstd.flush

          raw_sst = File.join(raw_dir, Dir.children(raw_dir).find(&.ends_with?(".sst")).not_nil!)
          zstd_sst = File.join(zstd_dir, Dir.children(zstd_dir).find(&.ends_with?(".sst")).not_nil!)

          File.size(zstd_sst).should be < (File.size(raw_sst) // 3)
        ensure
          e_raw.close
          e_zstd.close
        end

        # Reopen Zstd-compressed DB and verify every key matches
        reopened = Lsm::Engine.new(zstd_dir, compression: Lsm::Compression::Zstd)
        begin
          200.times do |i|
            k = sprintf("metric:%04d", i).to_slice
            expected = "{\"host\":\"web-01\",\"region\":\"us-east-1\",\"value\":#{i}} " * 8
            String.new(reopened.get(k).not_nil!).should eq(expected)
          end
        ensure
          reopened.close
        end
      end
    end

    it "caches verified blocks in bounded LRU BlockCache with hit/miss/eviction tracking" do
      with_temp_dir do |dir|
        cache = Lsm::BlockCache.new(capacity_bytes: 512_i64)
        engine = Lsm::Engine.new(dir, memtable_limit: 64_i64 * 1024, block_size: 128, block_cache: cache)
        begin
          60.times { |i| engine.put(sprintf("key_%03d", i).to_slice, "val_#{i}_padding_bytes".to_slice) }
          engine.flush

          # First read misses cache, second read hits cache!
          String.new(engine.get("key_005".to_slice).not_nil!).should eq("val_5_padding_bytes")
          misses_after_first = cache.misses
          hits_before = cache.hits

          String.new(engine.get("key_005".to_slice).not_nil!).should eq("val_5_padding_bytes")
          cache.hits.should eq(hits_before + 1)
          cache.misses.should eq(misses_after_first)

          # Reading all 60 keys across many blocks forces bounded LRU eviction
          60.times { |i| engine.get(sprintf("key_%03d", i).to_slice).should_not be_nil }
          cache.used_bytes.should be <= 512_i64
          cache.evictions.should be > 0_i64
        ensure
          engine.close
        end
      end
    end
  end

  describe "Leveled Compaction (L0 -> L1 -> L2...) & Streaming K-Way Merge" do
    it "automatically triggers L0 -> L1 -> L2 leveled compaction and preserves exact final state" do
      with_temp_dir do |dir|
        engine = Lsm::Engine.new(
          dir,
          memtable_limit: 512_i64,
          block_size: 128,
          l0_compaction_trigger: 3,
          level_base_bytes: 2048_i64,
          level_multiplier: 2,
          target_file_size: 1024_i64,
        )
        expected = {} of String => String
        begin
          250.times do |i|
            k = sprintf("rec_%04d", i)
            v = "initial_value_payload_#{i}"
            engine.put(k.to_slice, v.to_slice)
            expected[k] = v
          end
          # Overwrites & deletes across additional flushes
          250.times do |i|
            k = sprintf("rec_%04d", i)
            if i % 4 == 0
              engine.delete(k.to_slice)
              expected.delete(k)
            elsif i % 3 == 0
              v = "updated_value_payload_#{i}"
              engine.put(k.to_slice, v.to_slice)
              expected[k] = v
            end
          end
          engine.flush

          # Leveled compaction MUST have promoted files to L1 and L2 while keeping L0 bounded!
          engine.level_sstable_count(0).should be < 3
          (engine.level_sstable_count(1) + engine.level_sstable_count(2)).should be > 0
          engine.level_count.should be >= 3

          # Verify every single key matches expected state
          250.times do |i|
            k = sprintf("rec_%04d", i)
            got = engine.get(k.to_slice)
            if exp = expected[k]?
              String.new(got.not_nil!).should eq(exp)
            else
              got.should be_nil
            end
          end

          scanned = engine.scan.map { |k, v| {String.new(k), String.new(v)} }
          scanned.should eq(expected.to_a.sort_by(&.[0]))
        ensure
          engine.close
        end

        # Verify full persistence across reopen
        reopened = Lsm::Engine.new(dir)
        begin
          reopened.scan.map { |k, v| {String.new(k), String.new(v)} }.should eq(expected.to_a.sort_by(&.[0]))
        ensure
          reopened.close
        end
      end
    end
  end

  describe "MVCC Snapshots, Range Tombstones, WriteBatch, and Streaming Forward/Reverse Iterator" do
    it "provides isolated MVCC Snapshots that survive flushes and full compaction" do
      with_temp_dir do |dir|
        engine = Lsm::Engine.new(dir, memtable_limit: 512_i64, block_size: 128)
        begin
          engine.put("a".to_slice, "v1".to_slice)
          engine.put("b".to_slice, "v1".to_slice)
          engine.put("c".to_slice, "v1".to_slice)
          snap1 = engine.snapshot

          engine.put("a".to_slice, "v2".to_slice)
          engine.delete("b".to_slice)
          engine.put("d".to_slice, "v2".to_slice)
          snap2 = engine.snapshot

          engine.put("a".to_slice, "v3".to_slice)
          engine.delete_range("c".to_slice, "e".to_slice)
          engine.flush
          engine.compact

          # Even after flush + full compaction, snap1 and snap2 see their exact historical states!
          snap1.scan.map { |k, v| {String.new(k), String.new(v)} }.should eq([
            {"a", "v1"}, {"b", "v1"}, {"c", "v1"},
          ])
          String.new(snap1.get("a".to_slice).not_nil!).should eq("v1")
          String.new(snap1.get("b".to_slice).not_nil!).should eq("v1")
          String.new(snap1.get("c".to_slice).not_nil!).should eq("v1")
          snap1.get("d".to_slice).should be_nil

          snap2.scan.map { |k, v| {String.new(k), String.new(v)} }.should eq([
            {"a", "v2"}, {"c", "v1"}, {"d", "v2"},
          ])
          String.new(snap2.get("a".to_slice).not_nil!).should eq("v2")
          snap2.get("b".to_slice).should be_nil
          String.new(snap2.get("d".to_slice).not_nil!).should eq("v2")

          # Latest engine state sees all mutations
          engine.scan.map { |k, v| {String.new(k), String.new(v)} }.should eq([{"a", "v3"}])

          snap1.release
          snap2.release

          # Re-compacting after snapshots are released reclaims all old versions & tombstones
          engine.compact
          engine.scan.map { |k, v| {String.new(k), String.new(v)} }.should eq([{"a", "v3"}])
          sst_file = File.join(dir, Dir.children(dir).find(&.ends_with?(".sst")).not_nil!)
          r = Lsm::SSTableReader.open(sst_file)
          begin
            r.entry_count.should eq(1_u64)
            r.range_tombstones.should be_empty
          ensure
            r.close
          end
        ensure
          engine.close
        end
      end
    end

    it "supports durable range tombstones (delete_range) with newer re-inserts across flush, reopen, and compaction" do
      with_temp_dir do |dir|
        engine = Lsm::Engine.new(dir, memtable_limit: 4096_i64, block_size: 128)
        begin
          20.times { |i| engine.put(sprintf("k%02d", i).to_slice, "v#{i}".to_slice) }
          engine.flush

          # Delete half-open range [k05, k15)
          engine.delete_range("k05".to_slice, "k15".to_slice)
          # Re-insert k10 AFTER delete_range -> k10 must be visible!
          engine.put("k10".to_slice, "reborn".to_slice)

          # Check before flush
          String.new(engine.get("k04".to_slice).not_nil!).should eq("v4")
          engine.get("k05".to_slice).should be_nil
          engine.get("k09".to_slice).should be_nil
          String.new(engine.get("k10".to_slice).not_nil!).should eq("reborn")
          engine.get("k14".to_slice).should be_nil
          String.new(engine.get("k15".to_slice).not_nil!).should eq("v15")

          # Flush range tombstone into SSTable v2 range_del block
          engine.flush
          engine.get("k06".to_slice).should be_nil
          String.new(engine.get("k10".to_slice).not_nil!).should eq("reborn")
          String.new(engine.get("k15".to_slice).not_nil!).should eq("v15")
        ensure
          engine.close
        end

        # Reopen from disk -> range tombstone must still suppress k05..k09 & k11..k14!
        reopened = Lsm::Engine.new(dir)
        begin
          expected_keys = (0..4).map { |i| sprintf("k%02d", i) } + ["k10"] + (15..19).map { |i| sprintf("k%02d", i) }
          reopened.scan.map { |k, _| String.new(k) }.should eq(expected_keys)
          String.new(reopened.get("k10".to_slice).not_nil!).should eq("reborn")

          # Compact drops covered keys and bottom-level range tombstone cleanly
          reopened.compact
          reopened.scan.map { |k, _| String.new(k) }.should eq(expected_keys)
        ensure
          reopened.close
        end
      end
    end

    it "commits WriteBatch atomically and drops torn WriteBatch WAL records cleanly on recovery" do
      with_temp_dir do |dir|
        engine1 = Lsm::Engine.new(dir, memtable_limit: 64_i64 * 1024, fsync: true)
        batch1 = Lsm::WriteBatch.new
        batch1.put("k1".to_slice, "1".to_slice)
          .put("k2".to_slice, "2".to_slice)
          .put("k3".to_slice, "3".to_slice)
          .put("k4".to_slice, "4".to_slice)
          .delete("k2".to_slice)
          .delete_range("k3".to_slice, "k4".to_slice)
        engine1.write(batch1)

        String.new(engine1.get("k1".to_slice).not_nil!).should eq("1")
        engine1.get("k2".to_slice).should be_nil
        engine1.get("k3".to_slice).should be_nil
        String.new(engine1.get("k4".to_slice).not_nil!).should eq("4")

        # Write a second batch, then corrupt its tail in WAL (simulating crash mid-batch)
        batch2 = Lsm::WriteBatch.new
        batch2.put("atomic_a".to_slice, "A".to_slice)
          .put("atomic_b".to_slice, "B".to_slice)
        engine1.write(batch2)
        # Simulate crash without flush: copy WAL bytes before close
        wal_path = File.join(dir, Lsm::Engine::WAL_FILENAME)
        wal_logical_len = Lsm::WriteAheadLog.replay(wal_path) { }
        wal_copy = File.read(wal_path).to_slice[0, wal_logical_len.to_i32].dup
        engine1.close

        crash_dir = File.join(dir, "crashed")
        Dir.mkdir_p(crash_dir)
        # Truncate last 2 bytes of the second batch WAL record -> CRC fails -> whole batch2 dropped!
        File.write(File.join(crash_dir, Lsm::Engine::WAL_FILENAME), wal_copy[0, wal_copy.size - 2])

        recovered = Lsm::Engine.new(crash_dir)
        begin
          # batch1 recovered completely
          recovered.scan.map { |k, v| {String.new(k), String.new(v)} }.should eq([{"k1", "1"}, {"k4", "4"}])
          # batch2 was dropped ATOMICALLY (neither atomic_a nor atomic_b visible!)
          recovered.get("atomic_a".to_slice).should be_nil
          recovered.get("atomic_b".to_slice).should be_nil
        ensure
          recovered.close
        end
      end
    end

    it "supports lazy forward/reverse Iterator with seek, seek_for_prev, direction switching, and safe concurrent compaction" do
      with_temp_dir do |dir|
        engine = Lsm::Engine.new(dir, memtable_limit: 512_i64, block_size: 128)
        begin
          30.times { |i| engine.put(sprintf("k%02d", i).to_slice, "val_#{i}".to_slice) }
          engine.delete("k10".to_slice)
          engine.delete_range("k15".to_slice, "k18".to_slice)
          engine.put("k05".to_slice, "updated_5".to_slice)

          expected = [] of {String, String}
          30.times do |i|
            next if i == 10 || (i >= 15 && i < 18)
            k = sprintf("k%02d", i)
            v = i == 5 ? "updated_5" : "val_#{i}"
            expected << {k, v}
          end

          # Forward full iteration
          it = engine.iterator
          begin
            fwd = [] of {String, String}
            it.seek_to_first
            while it.valid?
              fwd << {String.new(it.key), String.new(it.value)}
              it.next
            end
            fwd.should eq(expected)

            # Reverse full iteration
            rev = [] of {String, String}
            it.seek_to_last
            while it.valid?
              rev << {String.new(it.key), String.new(it.value)}
              it.prev
            end
            rev.should eq(expected.reverse)

            # Seek & direction switching: seek("k10") lands on k11 (k10 is deleted)
            it.seek("k10".to_slice)
            it.valid?.should be_true
            String.new(it.key).should eq("k11")
            it.prev
            String.new(it.key).should eq("k09")
            it.next
            String.new(it.key).should eq("k11")

            # seek_for_prev("k16") skips range-deleted [k15..k18) and lands on k14
            it.seek_for_prev("k16".to_slice)
            it.valid?.should be_true
            String.new(it.key).should eq("k14")

            # Safe munmap: compact while iterator is actively reading pinned old SSTables!
            engine.compact
            it.seek("k20".to_slice)
            it.valid?.should be_true
            String.new(it.key).should eq("k20")
            String.new(it.value).should eq("val_20")
          ensure
            it.close
          end

          # Bounded reverse iterator [k05, k12)
          bounded = engine.iterator("k05".to_slice, "k12".to_slice)
          begin
            b_rev = [] of String
            bounded.seek_to_last
            while bounded.valid?
              b_rev << String.new(bounded.key)
              bounded.prev
            end
            b_rev.should eq(["k11", "k09", "k08", "k07", "k06", "k05"])
          ensure
            bounded.close
          end
        ensure
          engine.close
        end
      end
    end
  end
end
