require "./spec_helper"

describe Lsm::BloomFilter do
  it "guarantees zero false negatives and low false-positive rate" do
    n = 2_000
    bf = Lsm::BloomFilter.new(expected_keys: n, bits_per_key: 10)

    n.times do |i|
      bf.add("key_#{i}".to_slice)
    end

    # Zero false negatives
    n.times do |i|
      bf.might_contain?("key_#{i}".to_slice).should be_true
    end

    # Measure false-positive rate on 10,000 unseen keys (theoretical ~0.82%)
    trials = 10_000
    false_positives = 0
    trials.times do |i|
      false_positives += 1 if bf.might_contain?("missing_key_#{i}".to_slice)
    end

    fp_rate = false_positives.to_f64 / trials.to_f64
    fp_rate.should be < 0.025
  end

  it "round-trips through binary serialization and rejects corrupted headers" do
    keys = (0...250).map { |i| "item-#{i}".to_slice }
    bf = Lsm::BloomFilter.build(keys, bits_per_key: 12)

    raw = bf.to_bytes
    restored = Lsm::BloomFilter.from_bytes(raw)

    restored.num_bits.should eq(bf.num_bits)
    restored.num_hashes.should eq(bf.num_hashes)
    keys.each { |k| restored.might_contain?(k).should be_true }

    expect_raises(::BloomFilter::CorruptionError) do
      Lsm::BloomFilter.from_bytes(Bytes[1, 2, 3])
    end

    # Empty key round-trip
    bf.add(Bytes.empty)
    bf.might_contain?(Bytes.empty).should be_true
    Lsm::BloomFilter.from_bytes(bf.to_bytes).might_contain?(Bytes.empty).should be_true
  end
end

describe Lsm::BlockCache do
  it "enforces bounded-byte LRU eviction, hit/miss tracking, invalidation, and clear" do
    cache = Lsm::BlockCache.new(capacity_bytes: 20_i64)
    cache.enabled?.should be_true

    b1 = Bytes.new(8, 1_u8)
    b2 = Bytes.new(8, 2_u8)
    b3 = Bytes.new(8, 3_u8)

    cache.put(1_u64, 0_u64, b1)
    cache.put(1_u64, 8_u64, b2)
    cache.used_bytes.should eq(16_i64)
    cache.size.should eq(2)

    # Touch (1, 0) so (1, 8) becomes LRU
    cache.get(1_u64, 0_u64).should eq(b1)
    cache.hits.should eq(1_i64)

    # Inserting b3 (8 bytes) exceeds 20 bytes -> evicts (1, 8)
    cache.put(2_u64, 0_u64, b3)
    cache.used_bytes.should eq(16_i64)
    cache.evictions.should eq(1_i64)
    cache.get(1_u64, 8_u64).should be_nil
    cache.misses.should eq(1_i64)
    cache.get(1_u64, 0_u64).should eq(b1)
    cache.get(2_u64, 0_u64).should eq(b3)

    # Invalidate table 1 only
    cache.invalidate_table(1_u64)
    cache.used_bytes.should eq(8_i64)
    cache.get(1_u64, 0_u64).should be_nil
    cache.get(2_u64, 0_u64).should eq(b3)

    cache.clear
    cache.size.should eq(0)
    cache.used_bytes.should eq(0_i64)
  end

  it "disables caching cleanly when capacity_bytes is 0" do
    cache = Lsm::BlockCache.new(capacity_bytes: 0_i64)
    cache.enabled?.should be_false
    cache.put(1_u64, 0_u64, "data".to_slice)
    cache.get(1_u64, 0_u64).should be_nil
    cache.size.should eq(0)
  end
end

describe Lsm::Manifest do
  it "commits, reloads, supersedes old manifest files, and rejects corrupted files" do
    with_temp_dir do |dir|
      Lsm::Manifest.exists?(dir).should be_false
      Lsm::Manifest.load(dir).should be_nil

      state1 = Lsm::Manifest::State.new(
        manifest_number: 1_u64,
        next_sst_id: 2_u64,
        last_seq: 10_u64,
        tables: [Lsm::Manifest::TableMeta.new(1_u64, 0, "0000000000000001.sst", 1024_i64, 10_u64)],
      )
      Lsm::Manifest.commit(dir, state1, fsync: true)
      Lsm::Manifest.exists?(dir).should be_true

      loaded1 = Lsm::Manifest.load(dir).not_nil!
      loaded1.manifest_number.should eq(1_u64)
      loaded1.next_sst_id.should eq(2_u64)
      loaded1.last_seq.should eq(10_u64)
      loaded1.tables.size.should eq(1)
      loaded1.tables[0].file_name.should eq("0000000000000001.sst")

      state2 = Lsm::Manifest::State.new(
        manifest_number: 2_u64,
        next_sst_id: 3_u64,
        last_seq: 25_u64,
        tables: [Lsm::Manifest::TableMeta.new(2_u64, 1, "0000000000000002.sst", 2048_i64, 25_u64)],
      )
      Lsm::Manifest.commit(dir, state2, fsync: true)

      # Superseded MANIFEST-000001 should be removed
      File.exists?(File.join(dir, Lsm::Manifest.manifest_filename(1_u64))).should be_false
      File.exists?(File.join(dir, Lsm::Manifest.manifest_filename(2_u64))).should be_true

      loaded2 = Lsm::Manifest.load(dir).not_nil!
      loaded2.manifest_number.should eq(2_u64)
      loaded2.last_seq.should eq(25_u64)
      loaded2.tables[0].level.should eq(1)

      # Corrupt magic bytes -> raises Lsm::CorruptionError
      m2_path = File.join(dir, Lsm::Manifest.manifest_filename(2_u64))
      raw = File.read(m2_path).to_slice.dup
      raw[0] = 'X'.ord.to_u8
      File.write(m2_path, raw)
      expect_raises(Lsm::CorruptionError, /magic/) do
        Lsm::Manifest.load(dir)
      end
    end
  end
end

describe Lsm::WriteAheadLog do
  it "appends puts/deletes and replays cleanly (and exposes Lsm::Wal alias)" do
    with_temp_dir do |dir|
      wal_path = File.join(dir, "test.wal")
      wal = Lsm::Wal.new(wal_path, fsync: true)
      begin
        wal.append_put("k1".to_slice, "v1".to_slice)
        wal.append_put("k2".to_slice, "v2".to_slice)
        wal.append_delete("k1".to_slice)
      ensure
        wal.close
      end

      entries = Lsm::WriteAheadLog.replay(wal_path)
      entries.size.should eq(3)
      entries[0].op.should eq(Lsm::WriteAheadLog::Op::Put)
      String.new(entries[0].key).should eq("k1")
      String.new(entries[0].value).should eq("v1")
      entries[1].op.should eq(Lsm::WriteAheadLog::Op::Put)
      String.new(entries[1].key).should eq("k2")
      String.new(entries[1].value).should eq("v2")
      entries[2].op.should eq(Lsm::WriteAheadLog::Op::Delete)
      String.new(entries[2].key).should eq("k1")
      entries[2].value.size.should eq(0)
    end
  end

  it "gracefully stops at torn or CRC-corrupted tail records and repairs" do
    with_temp_dir do |dir|
      wal_path = File.join(dir, "torn.wal")
      wal = Lsm::WriteAheadLog.new(wal_path)
      wal.append_put("alpha".to_slice, "100".to_slice)
      wal.append_put("beta".to_slice, "200".to_slice)
      good_size = wal.size
      wal.close

      # Simulate crash leaving a partial record at the tail
      File.open(wal_path, "ab") do |f|
        f.write(Bytes[1_u8, 10_u8, 0_u8, 0_u8, 0_u8, 5_u8, 0_u8, 0_u8, 0_u8, 65_u8, 66_u8])
      end

      entries = Lsm::WriteAheadLog.replay(wal_path, repair: true)
      entries.size.should eq(2)
      String.new(entries[0].key).should eq("alpha")
      String.new(entries[1].key).should eq("beta")
      File.size(wal_path).should eq(good_size)

      # Corrupt the CRC of a newly appended record
      wal2 = Lsm::WriteAheadLog.new(wal_path)
      wal2.append_put("gamma".to_slice, "300".to_slice)
      wal2.close

      raw = File.read(wal_path).to_slice.dup
      raw[raw.size - 1] ^= 0xFF_u8
      File.write(wal_path, raw)

      recovered = Lsm::WriteAheadLog.replay(wal_path)
      recovered.size.should eq(2)
      String.new(recovered[1].key).should eq("beta")
    end
  end

  it "supports empty values, truncate, and missing WAL replay" do
    with_temp_dir do |dir|
      missing = File.join(dir, "does_not_exist.wal")
      Lsm::WriteAheadLog.replay(missing).should be_empty

      wal_path = File.join(dir, "trunc.wal")
      wal = Lsm::WriteAheadLog.new(wal_path)
      begin
        wal.append_put("empty_val".to_slice, Bytes.empty)
        wal.size.should be > 0
        wal.truncate
        wal.size.should eq(0_i64)
        wal.append_put("after_trunc".to_slice, "ok".to_slice)
      ensure
        wal.close
      end

      entries = Lsm::WriteAheadLog.replay(wal_path)
      entries.size.should eq(1)
      String.new(entries[0].key).should eq("after_trunc")
      String.new(entries[0].value).should eq("ok")
    end
  end
end

describe Lsm::SSTable do
  it "writes multi-block sorted entries with tombstones, Bloom filter, and binary-searched index" do
    Lsm::Sstable::MAGIC.should eq(Lsm::SSTable::MAGIC)

    with_temp_dir do |dir|
      path = File.join(dir, "0001.sst")
      writer = Lsm::SSTableWriter.new(path, expected_keys: 200, block_size: 128)
      200.times do |i|
        k = sprintf("key_%04d", i).to_slice
        if i % 10 == 0
          writer.add(k, nil) # Tombstone
        else
          writer.add(k, "value_payload_#{i}".to_slice)
        end
      end
      writer.finish

      reader = Lsm::SSTableReader.open(path)
      begin
        reader.entry_count.should eq(200_u64)
        reader.block_count.should be > 5

        found, val = reader.get("key_0042".to_slice)
        found.should be_true
        String.new(val.not_nil!).should eq("value_payload_42")

        # Tombstone returns {true, nil}
        t_found, t_val = reader.get("key_0020".to_slice)
        t_found.should be_true
        t_val.should be_nil

        # Absent key returns {false, nil}
        m_found, m_val = reader.get("key_9999".to_slice)
        m_found.should be_false
        m_val.should be_nil

        # Range scan [key_0018, key_0023)
        range = reader.scan("key_0018".to_slice, "key_0023".to_slice)
        range.map { |k, _| String.new(k) }.should eq(["key_0018", "key_0019", "key_0020", "key_0021", "key_0022"])
        range[2][1].should be_nil
        String.new(range[3][1].not_nil!).should eq("value_payload_21")

        # Inclusive range scan [key_0018, key_0020]
        incl = reader.scan("key_0018".to_slice, "key_0020".to_slice, end_inclusive: true)
        incl.map { |k, _| String.new(k) }.should eq(["key_0018", "key_0019", "key_0020"])
      ensure
        reader.close
      end
    end
  end

  it "rejects out-of-order keys and detects corrupted SSTable footers" do
    with_temp_dir do |dir|
      path = File.join(dir, "ordered.sst")
      writer = Lsm::SSTableWriter.new(path)
      writer.add("b".to_slice, "2".to_slice)
      expect_raises(ArgumentError) { writer.add("a".to_slice, "1".to_slice) }
      expect_raises(ArgumentError) { writer.add("b".to_slice, "dup".to_slice) }
      writer.finish

      # Flip a byte inside the footer CRC
      raw = File.read(path).to_slice.dup
      raw[raw.size - 6] ^= 0x01_u8
      corrupt_path = File.join(dir, "corrupt.sst")
      File.write(corrupt_path, raw)

      expect_raises(Lsm::CorruptionError) do
        Lsm::SSTableReader.open(corrupt_path)
      end
    end
  end
end

describe Lsm::Engine do
  it "handles put, get, overwrite, delete, range/prefix scans across flushes and compaction" do
    with_temp_dir do |dir|
      # Small memtable_limit triggers multiple automatic flushes -> multiple SSTables
      engine = Lsm::Engine.new(dir, memtable_limit: 512_i64, block_size: 128)
      begin
        # Batch 1: k000..k039
        40.times do |i|
          engine.put(sprintf("k%03d", i).to_slice, "v1_#{i}".to_slice)
        end
        engine.sstable_count.should be >= 2

        # Overwrite even keys and delete multiples of 5 across newer flushes
        40.times do |i|
          if i % 5 == 0
            engine.delete(sprintf("k%03d", i).to_slice)
          elsif i % 2 == 0
            engine.put(sprintf("k%03d", i).to_slice, "v2_#{i}".to_slice)
          end
        end

        # Verify point lookups across MemTable + multiple SSTables
        engine.get("k000".to_slice).should be_nil
        engine.get("k005".to_slice).should be_nil
        String.new(engine.get("k002".to_slice).not_nil!).should eq("v2_2")
        String.new(engine.get("k003".to_slice).not_nil!).should eq("v1_3")
        engine.get("k999".to_slice).should be_nil

        # Verify range scan [k004, k012) drops tombstones and shadowed old values
        scanned = engine.range("k004".to_slice, "k012".to_slice)
        scanned.map { |k, v| {String.new(k), String.new(v)} }.should eq([
          {"k004", "v2_4"},
          {"k006", "v2_6"},
          {"k007", "v1_7"},
          {"k008", "v2_8"},
          {"k009", "v1_9"},
          {"k011", "v1_11"},
        ])

        # Verify prefix scan for "k02" -> k021..k029 (excluding deleted k020, k025)
        prefixed = engine.scan_prefix("k02".to_slice)
        prefixed.map { |k, _| String.new(k) }.should eq([
          "k021", "k022", "k023", "k024", "k026", "k027", "k028", "k029",
        ])

        engine.sstable_count.should be > 1

        # Compact all SSTables -> single compacted SSTable with zero tombstones
        engine.compact
        engine.sstable_count.should eq(1)

        sst_files = Dir.children(dir).select(&.ends_with?(".sst"))
        sst_files.size.should eq(1)

        # Verify the compacted SSTable itself has zero tombstones and exact 32 live keys
        reader = Lsm::SSTableReader.open(File.join(dir, sst_files[0]))
        begin
          reader.entry_count.should eq(32_u64)
          raw_entries = reader.scan
          raw_entries.all? { |_, v| !v.nil? }.should be_true
        ensure
          reader.close
        end

        # Verify all 40 keys still read identically after compaction
        40.times do |i|
          res = engine.get(sprintf("k%03d", i).to_slice)
          if i % 5 == 0
            res.should be_nil
          elsif i % 2 == 0
            String.new(res.not_nil!).should eq("v2_#{i}")
          else
            String.new(res.not_nil!).should eq("v1_#{i}")
          end
        end
      ensure
        engine.close
      end
    end
  end

  it "supports write_batch with both WriteBatch instances and block helpers" do
    with_temp_dir do |dir|
      engine = Lsm::Engine.new(dir, memtable_limit: 4096_i64)
      begin
        engine.write_batch do |b|
          b.put("user:1".to_slice, "alice".to_slice)
          b.put("user:2".to_slice, "bob".to_slice)
          b.put("user:3".to_slice, "carol".to_slice)
        end

        batch = Lsm::WriteBatch.new
        batch.put("user:2".to_slice, "robert".to_slice)
          .delete("user:3".to_slice)
          .put("item:1".to_slice, "widget".to_slice)
        engine.write_batch(batch)

        engine.scan_prefix("user:".to_slice).map { |k, v| {String.new(k), String.new(v)} }.should eq([
          {"user:1", "alice"},
          {"user:2", "robert"},
        ])
        String.new(engine.get("item:1".to_slice).not_nil!).should eq("widget")
      ensure
        engine.close
      end
    end
  end

  it "recovers durably from WAL + SSTables across restart and ignores torn WAL tail" do
    with_temp_dir do |dir|
      # Session 1: write flushed SSTable data + unflushed WAL data, then simulate crash (no close)
      engine1 = Lsm::Engine.new(dir, memtable_limit: 1024_i64)
      engine1.put("a".to_slice, "1".to_slice)
      engine1.put("b".to_slice, "2".to_slice)
      engine1.put("c".to_slice, "3".to_slice)
      engine1.flush # Durable SSTable #1, WAL truncated

      # Now write to WAL + MemTable without flushing
      engine1.put("b".to_slice, "2_updated".to_slice)
      engine1.delete("c".to_slice)
      engine1.put("d".to_slice, "4_wal_only".to_slice)

      # Append a simulated torn write to wal.log before reopening
      wal_path = File.join(dir, Lsm::Engine::WAL_FILENAME)
      File.open(wal_path, "ab") do |f|
        f.write(Bytes[1_u8, 20_u8, 0_u8, 0_u8, 0_u8, 20_u8, 0_u8, 0_u8, 0_u8, 99_u8])
      end

      # Reopen from disk
      engine2 = Lsm::Engine.new(dir, memtable_limit: 1024_i64)
      begin
        String.new(engine2.get("a".to_slice).not_nil!).should eq("1")
        String.new(engine2.get("b".to_slice).not_nil!).should eq("2_updated")
        engine2.get("c".to_slice).should be_nil
        String.new(engine2.get("d".to_slice).not_nil!).should eq("4_wal_only")

        all = engine2.scan.map { |k, v| {String.new(k), String.new(v)} }
        all.should eq([
          {"a", "1"},
          {"b", "2_updated"},
          {"d", "4_wal_only"},
        ])

        # Verify further writes succeed cleanly after WAL repair
        engine2.put("e".to_slice, "5".to_slice)
      ensure
        engine2.close
      end

      # Reopen once more after clean close
      engine3 = Lsm::Engine.new(dir)
      begin
        String.new(engine3.get("e".to_slice).not_nil!).should eq("5")
        engine3.get("c".to_slice).should be_nil
      ensure
        engine3.close
      end
    end
  end

  it "reclaims all SSTables when every key is deleted and compacted, cleans up .sst.tmp, and handles concurrent multi-fiber reads/writes" do
    with_temp_dir do |dir|
      # Drop a stale temporary file that should be cleaned on open
      stale_tmp = File.join(dir, "0000000000000099.sst.tmp")
      File.write(stale_tmp, "partial")

      engine = Lsm::Engine.new(dir, memtable_limit: 256_i64, block_size: 128)
      begin
        File.exists?(stale_tmp).should be_false

        writers = 4
        readers = 4
        per_writer = 40
        done = Channel(Exception?).new(writers + readers)

        writers.times do |worker|
          spawn do
            begin
              per_writer.times do |i|
                k = "w#{worker}_k#{sprintf("%03d", i)}".to_slice
                engine.put(k, "val_#{worker}_#{i}".to_slice)
                engine.flush if i % 15 == 0
              end
              done.send(nil)
            rescue ex
              done.send(ex)
            end
          end
        end

        readers.times do |reader_id|
          spawn do
            begin
              50.times do |i|
                k = "w#{i % writers}_k#{sprintf("%03d", i % per_writer)}".to_slice
                engine.get(k)
                if i % 10 == 0
                  engine.snapshot do |snap|
                    snap.scan_prefix("w#{reader_id % writers}_".to_slice)
                  end
                end
              end
              done.send(nil)
            rescue ex
              done.send(ex)
            end
          end
        end

        (writers + readers).times do
          if err = done.receive
            raise err
          end
        end

        engine.scan.size.should eq(writers * per_writer)

        # Delete every key and compact -> 0 SSTables remaining
        engine.scan.each { |k, _| engine.delete(k) }
        engine.compact
        engine.sstable_count.should eq(0)
        engine.scan.should be_empty
      ensure
        engine.close
        engine.close # Idempotent close
      end

      expect_raises(Lsm::Error) { engine.get("anything".to_slice) }
    end
  end
end
