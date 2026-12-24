require "digest/crc32"
require "sync"
require "zstd"
{% if flag?(:unix) %}
  require "c/sys/mman"
{% end %}
require "./errors"
require "./bloom_filter"
require "./block_cache"
require "./manifest"

module Lsm
  # Block compression codec for SSTable v2 data blocks.
  enum Compression : UInt8
    # Store data blocks uncompressed.
    None = 0

    # Compress data blocks using Zstandard (`compress-cr/zstd`).
    Zstd = 1
  end

  # Half-open range tombstone `[start_key, end_key)` deleting all versions of
  # keys in `[start_key, end_key)` with `entry_seq <= seq`.
  struct RangeTombstone
    # Inclusive lower bound of the deleted key range.
    getter start_key : Bytes

    # Exclusive upper bound of the deleted key range.
    getter end_key : Bytes

    # MVCC sequence number at which this range tombstone was written.
    getter seq : UInt64

    # Creates a new half-open range tombstone `[start_key, end_key)` at `seq`.
    def initialize(@start_key : Bytes, @end_key : Bytes, @seq : UInt64)
    end

    # Returns `true` if this range tombstone is visible at `read_seq` and
    # shadows `key` at `entry_seq` (`start_key <= key < end_key` and
    # `entry_seq <= seq <= read_seq`).
    @[AlwaysInline]
    def covers?(key : Bytes, entry_seq : UInt64 = 0_u64, read_seq : UInt64 = UInt64::MAX) : Bool
      return false if @seq > read_seq
      return false if @seq < entry_seq
      Lsm.compare_bytes(key, @start_key) >= 0 && Lsm.compare_bytes(key, @end_key) < 0
    end

    # Returns `true` if `[start_key, end_key)` overlaps the closed key interval
    # `[min_key, max_key]`.
    @[AlwaysInline]
    def overlaps_range?(min_key : Bytes, max_key : Bytes) : Bool
      return false if min_key.empty? && max_key.empty?
      Lsm.compare_bytes(@start_key, max_key) <= 0 && Lsm.compare_bytes(@end_key, min_key) > 0
    end
  end

  # Immutable sorted on-disk Sorted String Table (SSTable) with sparse block
  # indexing, embedded `BloomFilter`, MVCC sequence numbers, range tombstones,
  # per-block IEEE CRC32 checksums, optional Zstd block compression, and
  # backward-compatible v1 reader support.
  #
  # On-disk v2 format (little-endian):
  # ```
  # [Header] (8 bytes)
  #   magic:   "LSST" (4 bytes)
  #   version: UInt32 (2)
  #
  # [Data Blocks]
  #   Each block:
  #     compression:       UInt8  (0 = None, 1 = Zstd)
  #     uncompressed_size: UInt32
  #     crc32:             UInt32 (CRC32 over compression + uncompressed_size + payload)
  #     payload:           Bytes (raw or Zstd-compressed entries)
  #   Each entry inside uncompressed payload:
  #     flags:   UInt8  (0 = Value, 1 = Tombstone)
  #     seq:     UInt64
  #     key_len: UInt32
  #     val_len: UInt32 (0 for Tombstone)
  #     key:     Bytes[key_len]
  #     val:     Bytes[val_len]
  #
  # [Sparse Block Index] (at index_offset, trailing 4-byte CRC32)
  # [Bloom Filter]       (at bloom_offset, trailing 4-byte CRC32)
  # [Range Tombstones]   (at range_del_offset, trailing 4-byte CRC32, omitted if empty)
  #
  # [Footer] (64 bytes at EOF for v2; 40 bytes for v1)
  #   index_offset:     UInt64 (8)
  #   index_size:       UInt32 (4)
  #   bloom_offset:     UInt64 (8)
  #   bloom_size:       UInt32 (4)
  #   range_del_offset: UInt64 (8)
  #   range_del_size:   UInt32 (4)
  #   entry_count:      UInt64 (8)
  #   max_seq:          UInt64 (8)
  #   reserved:         UInt32 (4)
  #   crc32:            UInt32 (4)
  #   magic:            "LSST" (4)
  # ```
  module SSTable
    # Four-byte magic marker (`"LSST"`) present in SSTable headers and footers.
    MAGIC = "LSST".to_slice

    # Legacy SSTable format version 1 (uncompressed blocks, no sequence numbers).
    FORMAT_VERSION_V1 = 1_u32

    # Current SSTable format version 2 (per-block CRC32, optional Zstd, MVCC sequence numbers, range tombstones).
    FORMAT_VERSION_V2 = 2_u32

    # Default SSTable format version written by `SSTableWriter`.
    FORMAT_VERSION = FORMAT_VERSION_V2

    # Fixed byte size of the SSTable file header (`magic` + `version`).
    HEADER_SIZE = 8

    # Fixed byte size of the v1 SSTable footer.
    V1_FOOTER_SIZE = 40

    # Fixed byte size of the v2 SSTable footer.
    V2_FOOTER_SIZE = 64

    # Fixed byte size of the current SSTable footer (`V2_FOOTER_SIZE`).
    FOOTER_SIZE = V2_FOOTER_SIZE

    # Fixed byte size of a v1 entry header (`flags` + `key_len` + `val_len`).
    V1_ENTRY_HEADER_SIZE = 9

    # Fixed byte size of a v2 entry header (`flags` + `seq` + `key_len` + `val_len`).
    V2_ENTRY_HEADER_SIZE = 17

    # Fixed byte size of a v2 data block header (`compression` + `uncompressed_size` + `crc32`).
    V2_BLOCK_HEADER_SIZE = 9

    # Entry flag byte indicating a live key-value entry.
    FLAG_VALUE = 0_u8

    # Entry flag byte indicating a point deletion tombstone.
    FLAG_TOMBSTONE = 1_u8

    # Default target uncompressed data block size in bytes (4 KiB).
    DEFAULT_BLOCK_SIZE = 4096

    @@next_cache_id = Atomic(UInt64).new(1_u64)

    # :nodoc:
    def self.allocate_cache_id : UInt64
      @@next_cache_id.add(1_u64)
    end

    # Compresses `src` using Zstandard at compression `level` (default `3`).
    # Raises `Lsm::Error` if libzstd reports an error.
    def self.compress_zstd(src : Bytes, level : Int32 = 3) : Bytes
      return Bytes.empty if src.empty?
      bound = Zstd.compress_bound(src.size)
      dst = Slice.new(GC.malloc_atomic(bound.to_u64).as(Pointer(UInt8)), bound)
      written = Zstd.compress_into(src, dst, level)
      dst[0, written]
    rescue ex : Zstd::Error
      raise Error.new(ex.message || "Zstd compression failed")
    end

    # Decompresses Zstandard-compressed bytes `src` expecting exactly
    # `uncompressed_size` output bytes. Raises `Lsm::CorruptionError` on size
    # mismatch or decompression failure.
    def self.decompress_zstd(src : Bytes, uncompressed_size : Int32) : Bytes
      return Bytes.empty if uncompressed_size == 0
      raise CorruptionError.new("Invalid uncompressed block size: #{uncompressed_size}") if uncompressed_size < 0
      dst = Slice.new(GC.malloc_atomic(uncompressed_size.to_u64).as(Pointer(UInt8)), uncompressed_size)
      written = Zstd.decompress_into(src, dst)
      unless written == uncompressed_size
        raise CorruptionError.new("Zstd decompressed size mismatch: expected #{uncompressed_size}, got #{written}")
      end
      dst
    rescue ex : Zstd::Error
      raise CorruptionError.new(ex.message || "Zstd decompression failed")
    end

    # Sparse index entry locating a single data block within an SSTable file.
    struct IndexEntry
      # First (smallest) key stored in the indexed data block.
      getter first_key : Bytes

      # Byte offset of the block from the start of the SSTable file.
      getter block_offset : UInt64

      # On-disk byte length of the block (header + payload).
      getter block_size : UInt32

      # Number of key-value / tombstone entries encoded in the block.
      getter entry_count : UInt32

      # Creates a new sparse block `IndexEntry`.
      def initialize(
        @first_key : Bytes,
        @block_offset : UInt64,
        @block_size : UInt32,
        @entry_count : UInt32,
      )
      end
    end

    # Lightweight view of a single decoded SSTable entry (live value or tombstone).
    struct EntryView
      # User key bytes.
      getter key : Bytes

      # Value bytes, or `nil` when this entry is a tombstone.
      getter value : Bytes?

      # MVCC sequence number (`0` for v1 SSTables).
      getter seq : UInt64

      # Creates a new `EntryView`.
      def initialize(@key : Bytes, @value : Bytes?, @seq : UInt64 = 0_u64)
      end

      # Returns `true` if this entry represents a deletion tombstone (`value.nil?`).
      def tombstone? : Bool
        @value.nil?
      end
    end
  end

  # Shorthand alias for `SSTable`.
  alias Sstable = SSTable

  # Streams sorted key-value / tombstone entries to a temporary file, builds
  # per-block checksummed (and optionally Zstd-compressed) data blocks,
  # sparse block index, `BloomFilter`, and range tombstone block, writes the
  # checksummed v2 footer, atomically renames into place, and fsyncs the parent
  # directory on `#finish`.
  #
  # ```
  # writer = Lsm::SSTableWriter.new("/tmp/0001.sst", compression: Lsm::Compression::Zstd)
  # writer.add("a".to_slice, "1".to_slice, seq: 1_u64)
  # writer.add("b".to_slice, nil, seq: 2_u64) # tombstone
  # writer.finish
  # ```
  class SSTableWriter
    # Final destination filesystem path of the SSTable.
    getter path : String

    # Total number of entries added so far.
    getter entry_count : UInt64 = 0_u64

    # Highest MVCC sequence number recorded in this SSTable so far.
    getter max_seq : UInt64 = 0_u64

    # Configured block compression codec.
    getter compression : Compression

    @tmp_path : String
    @block_size : Int32
    @fsync : Bool
    @zstd_level : Int32
    @file : File
    @bloom : BloomFilter
    @index = [] of SSTable::IndexEntry
    @range_tombstones = [] of RangeTombstone
    @block_buf : Bytes
    @block_pos : Int32 = SSTable::V2_BLOCK_HEADER_SIZE
    @block_first_key : Bytes? = nil
    @block_entry_count = 0_u32
    @last_key_buf = Bytes.new(256)
    @last_key_len = -1
    @last_seq : UInt64 = 0_u64
    @bytes_written = 0_u64
    @finished = false
    @zstd_cctx : LibZstd::CCtx = Pointer(Void).null
    @compress_buf : Bytes = Bytes.empty

    # Opens a new temporary SSTable file for writing and emits the v2 header.
    #
    # - `path`: final destination path (renamed atomically on `#finish`).
    # - `expected_keys`: approximate unique key count used to size the `BloomFilter`.
    # - `block_size`: target uncompressed data block size in bytes (must be `>= 64`).
    # - `bits_per_key`: Bloom filter bits allocated per expected key.
    # - `fsync`: when `true`, fsyncs both the file and parent directory on `#finish`.
    # - `compression`: block compression codec (`Compression::None` or `Compression::Zstd`).
    # - `zstd_level`: Zstandard compression level when `compression` is `Compression::Zstd`.
    def initialize(
      @path : String,
      expected_keys : Int32 = 1024,
      @block_size : Int32 = SSTable::DEFAULT_BLOCK_SIZE,
      bits_per_key : Int32 = BloomFilter::DEFAULT_BITS_PER_KEY,
      @fsync : Bool = false,
      @compression : Compression = Compression::None,
      @zstd_level : Int32 = 3,
    )
      raise ArgumentError.new("block_size must be >= 64, got #{@block_size}") if @block_size < 64
      parent = File.dirname(@path)
      Dir.mkdir_p(parent) unless parent.empty? || Dir.exists?(parent)

      @tmp_path = "#{@path}.tmp"
      @bloom = BloomFilter.new(Math.max(1, expected_keys), bits_per_key)
      @block_buf = Bytes.new(@block_size + 512 + SSTable::V2_BLOCK_HEADER_SIZE)
      @file = File.open(@tmp_path, "wb")
      @file.buffer_size = 65536
      if @compression.zstd?
        @zstd_cctx = Zstd.acquire_cctx
      end

      begin
        header = uninitialized UInt8[SSTable::HEADER_SIZE]
        SSTable::MAGIC.copy_to(header.to_slice)
        IO::ByteFormat::LittleEndian.encode(SSTable::FORMAT_VERSION_V2, header.to_slice[4, 4])
        @file.write(header.to_slice)
        @bytes_written = SSTable::HEADER_SIZE.to_u64
      rescue ex
        release_zstd_cctx!
        cleanup_tmp
        raise ex
      end
    end

    # :nodoc:
    def finalize : Nil
      release_zstd_cctx!
    end

    # Appends a sorted entry (`value == nil` writes a tombstone).
    # Keys must be added in ascending user-key order; duplicate user keys are
    # permitted only with strictly descending non-zero MVCC sequence numbers.
    def add(key : Bytes, value : Bytes?, seq : UInt64 = 0_u64) : Nil
      raise Error.new("SSTableWriter already finished") if @finished

      same_key = false
      if @last_key_len >= 0
        prev = Slice.new(@last_key_buf.to_unsafe, @last_key_len)
        cmp = Lsm.compare_bytes(key, prev)
        if cmp < 0
          raise ArgumentError.new("SSTableWriter keys must be added in strictly ascending order")
        elsif cmp == 0
          if seq == 0_u64 || @last_seq == 0_u64 || seq >= @last_seq
            raise ArgumentError.new("SSTableWriter keys must be added in strictly ascending order")
          end
          same_key = true
        end
      end

      # Flush completed block BEFORE starting a new user key so all MVCC versions
      # of the same user key always reside within a single block!
      if !same_key && @block_entry_count > 0 && (@block_pos - SSTable::V2_BLOCK_HEADER_SIZE) >= @block_size
        flush_block
      end

      if key.size > @last_key_buf.size
        new_cap = @last_key_buf.size * 2
        new_cap = key.size if new_cap < key.size
        @last_key_buf = Bytes.new(new_cap)
      end
      key.copy_to(@last_key_buf) unless key.empty?
      @last_key_len = key.size
      @last_seq = seq
      @max_seq = seq if seq > @max_seq

      if @block_first_key.nil?
        first_copy = Slice.new(GC.malloc_atomic(key.size.to_u64).as(Pointer(UInt8)), key.size)
        first_copy.to_unsafe.copy_from(key.to_unsafe, key.size) unless key.empty?
        @block_first_key = first_copy
      end

      flags = value.nil? ? SSTable::FLAG_TOMBSTONE : SSTable::FLAG_VALUE
      val_bytes = value || Bytes.empty
      klen = key.size
      vlen = val_bytes.size
      entry_len = SSTable::V2_ENTRY_HEADER_SIZE + klen + vlen
      needed = @block_pos + entry_len
      if needed > @block_buf.size
        new_cap = @block_buf.size * 2
        new_cap = needed if new_cap < needed
        nb = Slice.new(GC.malloc_atomic(new_cap.to_u64).as(Pointer(UInt8)), new_cap)
        nb.to_unsafe.copy_from(@block_buf.to_unsafe, @block_pos) if @block_pos > 0
        @block_buf = nb
      end

      bptr = @block_buf.to_unsafe + @block_pos
      bptr[0] = flags
      {% if flag?(:big_endian) %}
        IO::ByteFormat::LittleEndian.encode(seq, Slice.new(bptr + 1, 8))
        IO::ByteFormat::LittleEndian.encode(klen.to_u32, Slice.new(bptr + 9, 4))
        IO::ByteFormat::LittleEndian.encode(vlen.to_u32, Slice.new(bptr + 13, 4))
      {% else %}
        (bptr + 1).as(Pointer(UInt64)).value = seq
        (bptr + 9).as(Pointer(UInt32)).value = klen.to_u32
        (bptr + 13).as(Pointer(UInt32)).value = vlen.to_u32
      {% end %}
      (bptr + SSTable::V2_ENTRY_HEADER_SIZE).copy_from(key.to_unsafe, klen) if klen > 0
      (bptr + SSTable::V2_ENTRY_HEADER_SIZE + klen).copy_from(val_bytes.to_unsafe, vlen) if vlen > 0
      @block_pos = needed

      @bloom.add(key) unless same_key
      @block_entry_count += 1_u32
      @entry_count += 1_u64
    end

    # Records a half-open range tombstone `[start_key, end_key)` at `seq`.
    def add_range_tombstone(start_key : Bytes, end_key : Bytes, seq : UInt64) : Nil
      raise Error.new("SSTableWriter already finished") if @finished
      return if Lsm.compare_bytes(start_key, end_key) >= 0
      sk = Bytes.new(start_key.size)
      start_key.copy_to(sk) unless start_key.empty?
      ek = Bytes.new(end_key.size)
      end_key.copy_to(ek) unless end_key.empty?
      @range_tombstones << RangeTombstone.new(sk, ek, seq)
      @max_seq = seq if seq > @max_seq
    end

    # Records an existing `RangeTombstone` in this SSTable.
    def add_range_tombstone(rt : RangeTombstone) : Nil
      add_range_tombstone(rt.start_key, rt.end_key, rt.seq)
    end

    # Flushes remaining data, writes checksummed sparse index, Bloom filter,
    # range tombstones, and footer, fsyncs file + parent dir if enabled, and
    # atomically renames the file to `@path`. Returns total written file size.
    def finish : Int64
      raise Error.new("SSTableWriter already finished") if @finished
      @finished = true

      begin
        flush_block if @block_entry_count > 0

        # Write checksummed sparse block index
        index_offset = @bytes_written
        index_io = IO::Memory.new(@index.size * 32 + 12)
        index_io.write_bytes(@index.size.to_u32, IO::ByteFormat::LittleEndian)
        @index.each do |entry|
          index_io.write_bytes(entry.first_key.size.to_u32, IO::ByteFormat::LittleEndian)
          index_io.write(entry.first_key) unless entry.first_key.empty?
          index_io.write_bytes(entry.block_offset, IO::ByteFormat::LittleEndian)
          index_io.write_bytes(entry.block_size, IO::ByteFormat::LittleEndian)
          index_io.write_bytes(entry.entry_count, IO::ByteFormat::LittleEndian)
        end
        index_payload = index_io.to_slice
        index_crc = Digest::CRC32.checksum(index_payload)
        index_io.write_bytes(index_crc, IO::ByteFormat::LittleEndian)
        index_bytes = index_io.to_slice
        @file.write(index_bytes)
        index_size = index_bytes.size.to_u32
        @bytes_written += index_size.to_u64

        # Write checksummed Bloom filter
        bloom_offset = @bytes_written
        bloom_payload = @bloom.to_bytes
        bloom_crc = Digest::CRC32.checksum(bloom_payload)
        @file.write(bloom_payload)
        crc_buf = uninitialized UInt8[4]
        IO::ByteFormat::LittleEndian.encode(bloom_crc, crc_buf.to_slice)
        @file.write(crc_buf.to_slice)
        bloom_size = (bloom_payload.size + 4).to_u32
        @bytes_written += bloom_size.to_u64

        # Write checksummed Range Tombstones block (if any)
        range_del_offset = @bytes_written
        range_del_size = 0_u32
        unless @range_tombstones.empty?
          rd_io = IO::Memory.new(@range_tombstones.size * 32 + 8)
          rd_io.write_bytes(@range_tombstones.size.to_u32, IO::ByteFormat::LittleEndian)
          @range_tombstones.each do |rt|
            rd_io.write_bytes(rt.seq, IO::ByteFormat::LittleEndian)
            rd_io.write_bytes(rt.start_key.size.to_u32, IO::ByteFormat::LittleEndian)
            rd_io.write_bytes(rt.end_key.size.to_u32, IO::ByteFormat::LittleEndian)
            rd_io.write(rt.start_key) unless rt.start_key.empty?
            rd_io.write(rt.end_key) unless rt.end_key.empty?
          end
          rd_payload = rd_io.to_slice
          rd_crc = Digest::CRC32.checksum(rd_payload)
          rd_io.write_bytes(rd_crc, IO::ByteFormat::LittleEndian)
          rd_bytes = rd_io.to_slice
          @file.write(rd_bytes)
          range_del_size = rd_bytes.size.to_u32
          @bytes_written += range_del_size.to_u64
        end

        # Write checksummed 64-byte v2 footer
        footer = uninitialized UInt8[SSTable::V2_FOOTER_SIZE]
        fslice = footer.to_slice
        fslice.fill(0_u8)
        IO::ByteFormat::LittleEndian.encode(index_offset, fslice[0, 8])
        IO::ByteFormat::LittleEndian.encode(index_size, fslice[8, 4])
        IO::ByteFormat::LittleEndian.encode(bloom_offset, fslice[12, 8])
        IO::ByteFormat::LittleEndian.encode(bloom_size, fslice[20, 4])
        IO::ByteFormat::LittleEndian.encode(range_del_offset, fslice[24, 8])
        IO::ByteFormat::LittleEndian.encode(range_del_size, fslice[32, 4])
        IO::ByteFormat::LittleEndian.encode(@entry_count, fslice[36, 8])
        IO::ByteFormat::LittleEndian.encode(@max_seq, fslice[44, 8])
        IO::ByteFormat::LittleEndian.encode(0_u32, fslice[52, 4])
        crc = Digest::CRC32.checksum(fslice[0, 56])
        IO::ByteFormat::LittleEndian.encode(crc, fslice[56, 4])
        SSTable::MAGIC.copy_to(fslice + 60)
        @file.write(fslice)
        @bytes_written += SSTable::V2_FOOTER_SIZE.to_u64

        @file.flush
        @file.fsync if @fsync
        total_size = @bytes_written.to_i64
        @file.close

        File.rename(@tmp_path, @path)
        Lsm.fsync_dir(File.dirname(@path)) if @fsync
        total_size
      rescue ex
        cleanup_tmp
        raise ex
      ensure
        release_zstd_cctx!
      end
    end

    # Aborts writing, releases compression resources, and deletes the temporary file.
    # Safe to call multiple times or after `#finish` (no-op if already finished).
    def abort : Nil
      return if @finished
      @finished = true
      release_zstd_cctx!
      cleanup_tmp
    end

    private def release_zstd_cctx! : Nil
      unless @zstd_cctx.null?
        Zstd.release_cctx(@zstd_cctx)
        @zstd_cctx = Pointer(Void).null
      end
    end

    private def flush_block : Nil
      block_offset = @bytes_written
      raw_len = @block_pos - SSTable::V2_BLOCK_HEADER_SIZE
      raw_ptr = @block_buf.to_unsafe + SSTable::V2_BLOCK_HEADER_SIZE
      raw_bytes = Slice.new(raw_ptr, raw_len)
      uncompressed_size = raw_len.to_u32

      use_compressed = false
      comp_len = 0

      if @compression.zstd? && raw_len > 0
        bound = Zstd.compress_bound(raw_len)
        needed_cbuf = SSTable::V2_BLOCK_HEADER_SIZE + bound
        if needed_cbuf > @compress_buf.size
          @compress_buf = Slice.new(GC.malloc_atomic(needed_cbuf.to_u64).as(Pointer(UInt8)), needed_cbuf)
        end
        cctx = @zstd_cctx
        if cctx.null?
          cctx = Zstd.acquire_cctx
          @zstd_cctx = cctx
        end
        res = LibZstd.compress_cctx(
          cctx,
          (@compress_buf.to_unsafe + SSTable::V2_BLOCK_HEADER_SIZE).as(Void*),
          bound.to_u64,
          raw_ptr.as(Void*),
          raw_len.to_u64,
          @zstd_level,
        )
        if LibZstd.is_error(res) != 0_u32
          raise Error.new("Zstd compression failed: #{String.new(LibZstd.get_error_name(res))}")
        end
        comp_len = res.to_i32
        use_compressed = comp_len < raw_len
      end

      out_ptr : Pointer(UInt8)
      payload_len : Int32
      codec : Compression
      if use_compressed
        out_ptr = @compress_buf.to_unsafe
        payload_len = comp_len
        codec = Compression::Zstd
      else
        out_ptr = @block_buf.to_unsafe
        payload_len = raw_len
        codec = Compression::None
      end

      out_ptr[0] = codec.value
      {% if flag?(:big_endian) %}
        IO::ByteFormat::LittleEndian.encode(uncompressed_size, Slice.new(out_ptr + 1, 4))
      {% else %}
        (out_ptr + 1).as(Pointer(UInt32)).value = uncompressed_size
      {% end %}

      crc = Digest::CRC32.initial
      crc = Digest::CRC32.update(Slice.new(out_ptr, 5), crc)
      crc = Digest::CRC32.update(Slice.new(out_ptr + SSTable::V2_BLOCK_HEADER_SIZE, payload_len), crc) if payload_len > 0
      {% if flag?(:big_endian) %}
        IO::ByteFormat::LittleEndian.encode(crc, Slice.new(out_ptr + 5, 4))
      {% else %}
        (out_ptr + 5).as(Pointer(UInt32)).value = crc
      {% end %}

      total_block_size = SSTable::V2_BLOCK_HEADER_SIZE + payload_len
      @file.write(Slice.new(out_ptr, total_block_size))
      @bytes_written += total_block_size.to_u64

      @index << SSTable::IndexEntry.new(
        first_key: @block_first_key.not_nil!,
        block_offset: block_offset,
        block_size: total_block_size.to_u32,
        entry_count: @block_entry_count,
      )

      @block_pos = SSTable::V2_BLOCK_HEADER_SIZE
      @block_first_key = nil
      @block_entry_count = 0_u32
    end

    private def cleanup_tmp : Nil
      @file.close unless @file.closed?
    rescue
    ensure
      File.delete?(@tmp_path)
    end
  end

  # Lazy, block-at-a-time streaming iterator over an `SSTableReader` supporting
  # both forward (`seek_to_first`, `seek`, `next`) and reverse (`seek_to_last`,
  # `prev`) traversal in O(block_size) RAM.
  class SSTableIterator
    @reader : SSTableReader
    @bypass_cache : Bool
    @block_idx : Int32 = -1
    @block_bytes : Bytes = Bytes.empty
    @block_entry_count : Int32 = 0
    @block_offset : Int32 = 0
    @offsets_parsed : Bool = false
    @entry_offsets = [] of Int32
    @entry_idx : Int32 = -1
    @cur_key : Bytes = Bytes.empty
    @cur_val : Bytes? = nil
    @cur_seq : UInt64 = 0_u64
    @valid : Bool = false
    @closed : Bool = false

    # Creates a streaming iterator pinned to `reader`.
    # When `bypass_cache` is `true`, data blocks are decoded without polluting
    # the shared `BlockCache` (used during compaction).
    def initialize(@reader : SSTableReader, @bypass_cache : Bool = false)
      @reader.acquire_reader!
    end

    # :nodoc:
    def finalize : Nil
      close
    end

    # Returns `true` if the iterator is open and positioned at a valid entry.
    def valid? : Bool
      @valid && !@closed
    end

    # Returns the key bytes of the current entry. Raises `Lsm::Error` if not `#valid?`.
    def key : Bytes
      raise Error.new("SSTableIterator is not positioned at a valid entry") unless valid?
      @cur_key
    end

    # Returns the value bytes of the current entry, or `nil` if it is a tombstone.
    # Raises `Lsm::Error` if not `#valid?`.
    def value : Bytes?
      raise Error.new("SSTableIterator is not positioned at a valid entry") unless valid?
      @cur_val
    end

    # Returns the MVCC sequence number of the current entry (`0` for v1 SSTables).
    # Raises `Lsm::Error` if not `#valid?`.
    def seq : UInt64
      raise Error.new("SSTableIterator is not positioned at a valid entry") unless valid?
      @cur_seq
    end

    # Positions the iterator at the first entry in the SSTable.
    def seek_to_first : Nil
      ensure_open!
      if @reader.block_count == 0
        @valid = false
        return
      end
      load_block_lazy(0)
      if @block_entry_count == 0
        @valid = false
      else
        @entry_idx = 0
        @cur_key, @cur_val, @cur_seq, @block_offset = @reader.decode_entry_and_advance_internal(@block_bytes, 0)
        @valid = true
      end
    end

    # Positions the iterator at the last entry in the SSTable.
    def seek_to_last : Nil
      ensure_open!
      cnt = @reader.block_count
      if cnt == 0
        @valid = false
        return
      end
      load_block_with_offsets(cnt - 1)
      if @entry_offsets.empty?
        @valid = false
      else
        position_at(@entry_offsets.size - 1)
      end
    end

    # Positions at the first entry with `entry.key >= target`.
    def seek(target : Bytes) : Nil
      ensure_open!
      cnt = @reader.block_count
      if cnt == 0
        @valid = false
        return
      end

      bidx = @reader.find_block_for_key_internal(target)
      bidx = 0 if bidx < 0

      while bidx < cnt
        load_block_with_offsets(bidx)
        n = @entry_offsets.size
        if n > 0
          # Binary search within the block comparing key slices directly
          lo = 0
          hi = n
          offs = @entry_offsets.to_unsafe
          while lo < hi
            mid = lo + ((hi - lo) >> 1)
            if Lsm.compare_bytes(@reader.decode_key_at(@block_bytes, offs[mid]), target) < 0
              lo = mid + 1
            else
              hi = mid
            end
          end
          if lo < n
            position_at(lo)
            return
          end
        end
        bidx += 1
      end

      @valid = false
    end

    # Positions at the last entry with `entry.key <= target`.
    def seek_for_prev(target : Bytes) : Nil
      ensure_open!
      cnt = @reader.block_count
      if cnt == 0
        @valid = false
        return
      end

      bidx = @reader.find_block_for_key_internal(target)
      if bidx < 0
        @valid = false
        return
      end

      while bidx >= 0
        load_block_with_offsets(bidx)
        n = @entry_offsets.size
        if n > 0
          lo = 0
          hi = n
          offs = @entry_offsets.to_unsafe
          while lo < hi
            mid = lo + ((hi - lo) >> 1)
            if Lsm.compare_bytes(@reader.decode_key_at(@block_bytes, offs[mid]), target) <= 0
              lo = mid + 1
            else
              hi = mid
            end
          end
          if lo > 0
            position_at(lo - 1)
            return
          end
        end
        bidx -= 1
      end

      @valid = false
    end

    # Advances the iterator to the next entry in ascending order.
    def next : Nil
      ensure_open!
      return unless @valid
      next_idx = @entry_idx + 1
      if next_idx < @block_entry_count
        if @offsets_parsed
          position_at(next_idx)
        else
          @entry_idx = next_idx
          @cur_key, @cur_val, @cur_seq, @block_offset = @reader.decode_entry_and_advance_internal(@block_bytes, @block_offset)
        end
      elsif @block_idx + 1 < @reader.block_count
        load_block_lazy(@block_idx + 1)
        if @block_entry_count == 0
          @valid = false
        else
          @entry_idx = 0
          @cur_key, @cur_val, @cur_seq, @block_offset = @reader.decode_entry_and_advance_internal(@block_bytes, 0)
        end
      else
        @valid = false
      end
    end

    # Moves the iterator to the previous entry in descending order.
    def prev : Nil
      ensure_open!
      return unless @valid
      prev_idx = @entry_idx - 1
      if prev_idx >= 0
        ensure_offsets_parsed!
        position_at(prev_idx)
      elsif @block_idx > 0
        load_block_with_offsets(@block_idx - 1)
        if @entry_offsets.empty?
          @valid = false
        else
          position_at(@entry_offsets.size - 1)
        end
      else
        @valid = false
      end
    end

    # Closes the iterator and releases its reader pin on the underlying `SSTableReader`.
    # Idempotent.
    def close : Nil
      return if @closed
      @closed = true
      @valid = false
      @block_bytes = Bytes.empty
      @entry_offsets.clear
      @offsets_parsed = false
      @reader.release_reader!
    end

    private def ensure_open! : Nil
      raise Error.new("SSTableIterator is closed") if @closed
    end

    private def load_block_lazy(bidx : Int32) : Nil
      if @block_idx == bidx && @block_entry_count > 0
        @block_offset = 0
        return
      end
      @block_idx = bidx
      @block_bytes = @bypass_cache ? @reader.read_verified_block_uncached_by_index(bidx) : @reader.read_verified_block_by_index(bidx)
      @block_entry_count = @reader.index_entry(bidx).entry_count.to_i32
      @block_offset = 0
      @offsets_parsed = false
    end

    private def load_block_with_offsets(bidx : Int32) : Nil
      if @block_idx == bidx && @offsets_parsed
        return
      end
      if @block_idx != bidx
        @block_idx = bidx
        @block_bytes = @bypass_cache ? @reader.read_verified_block_uncached_by_index(bidx) : @reader.read_verified_block_by_index(bidx)
        @block_entry_count = @reader.index_entry(bidx).entry_count.to_i32
      end
      @entry_offsets.clear
      @reader.parse_block_offsets(@block_bytes, @block_entry_count.to_u32, @entry_offsets)
      @offsets_parsed = true
    end

    private def ensure_offsets_parsed! : Nil
      return if @offsets_parsed
      @entry_offsets.clear
      @reader.parse_block_offsets(@block_bytes, @block_entry_count.to_u32, @entry_offsets)
      @offsets_parsed = true
    end

    private def position_at(idx : Int32) : Nil
      @entry_idx = idx
      off = @entry_offsets[idx]
      @cur_key, @cur_val, @cur_seq, @block_offset = @reader.decode_entry_and_advance_internal(@block_bytes, off)
      @valid = true
    end
  end

  # Thread-safe immutable SSTable reader using 64-bit-safe mmap / pread access,
  # per-block IEEE CRC32 verification, optional Zstd decompression, shared
  # `BlockCache`, reference-counted safe `munmap`, min/max key bounds pruning,
  # Bloom filter rejection, and backward-compatible v1 + v2 format support.
  #
  # ```
  # reader = Lsm::SSTableReader.open("/tmp/0001.sst")
  # begin
  #   found, val = reader.get("a".to_slice)
  #   found # => true
  #   val   # => Bytes for "1"
  # ensure
  #   reader.close
  # end
  # ```
  class SSTableReader
    # Filesystem path of the SSTable file.
    getter path : String

    # Total number of entries (values + tombstones) stored in this SSTable.
    getter entry_count : UInt64

    # Total file size in bytes.
    getter file_size : Int64

    # On-disk format version (`SSTable::FORMAT_VERSION_V1` or `SSTable::FORMAT_VERSION_V2`).
    getter format_version : UInt32

    # Highest MVCC sequence number stored in this SSTable (`0` for v1).
    getter max_seq : UInt64

    # Embedded `BloomFilter` used to short-circuit negative point lookups.
    getter bloom_filter : BloomFilter

    # Range tombstones stored in this SSTable (empty for v1 SSTables).
    getter range_tombstones : Array(RangeTombstone)

    # Smallest user key stored in this SSTable (empty if the table has no entries).
    getter first_key : Bytes

    # Largest user key stored in this SSTable (empty if the table has no entries).
    getter last_key : Bytes

    # Unique per-reader cache namespace identifier used in `BlockCache`.
    getter cache_id : UInt64

    @file : File
    @index : Array(SSTable::IndexEntry)
    @index_cpl : Int32 = 0
    @index_suffixes : Pointer(UInt64) = Pointer(UInt64).null
    @block_indices : Pointer(Atomic(Pointer(UInt8))) = Pointer(Atomic(Pointer(UInt8))).null
    @block_cache : BlockCache?
    @mmap_ptr : Pointer(UInt8) = Pointer(UInt8).null
    @mmap_size : LibC::SizeT = 0_u64
    @io_mutex = Sync::Mutex.new
    @state_mutex = Sync::Mutex.new
    @active_readers : Int32 = 0
    @close_requested : Bool = false
    @resources_freed : Bool = false
    @unlink_on_free : Bool = false

    # Opens an existing SSTable file at `path`, validating its header, footer,
    # sparse index, Bloom filter, and range tombstone checksums.
    def self.open(path : String, block_cache : BlockCache? = nil) : SSTableReader
      new(path, block_cache: block_cache)
    end

    # Opens and verifies an SSTable at `path`, optionally backed by a shared `block_cache`.
    # Raises `Lsm::CorruptionError` if the file header, footer, index, Bloom filter,
    # or range tombstone block fails integrity checks.
    def initialize(@path : String, @block_cache : BlockCache? = nil)
      @cache_id = SSTable.allocate_cache_id
      file = File.open(@path, "rb")
      mmap_ptr = Pointer(UInt8).null
      mmap_size = 0_u64

      parsed = begin
        fsize = file.size.to_i64
        min_size = (SSTable::HEADER_SIZE + SSTable::V1_FOOTER_SIZE).to_i64
        if fsize < min_size
          raise CorruptionError.new("Corrupted SSTable #{@path}: file too small (#{fsize} bytes)")
        end

        {% if flag?(:unix) %}
          mapped = LibC.mmap(
            Pointer(Void).null,
            fsize.to_u64,
            LibC::PROT_READ,
            LibC::MAP_PRIVATE,
            file.fd,
            0,
          )
          if mapped != LibC::MAP_FAILED
            mmap_ptr = mapped.as(Pointer(UInt8))
            mmap_size = fsize.to_u64
          end
        {% end %}

        header = read_raw_slice(file, mmap_ptr, fsize, 0_i64, SSTable::HEADER_SIZE)
        unless header[0, 4] == SSTable::MAGIC
          raise CorruptionError.new("Invalid SSTable magic in header of #{@path}")
        end
        version = IO::ByteFormat::LittleEndian.decode(UInt32, header[4, 4])

        case version
        when SSTable::FORMAT_VERSION_V1
          parse_v1_metadata(file, mmap_ptr, fsize)
        when SSTable::FORMAT_VERSION_V2
          parse_v2_metadata(file, mmap_ptr, fsize)
        else
          raise CorruptionError.new("Unsupported SSTable version #{version} in #{@path}")
        end
      rescue ex
        {% if flag?(:unix) %}
          if !mmap_ptr.null?
            LibC.munmap(mmap_ptr.as(Pointer(Void)), mmap_size)
          end
        {% end %}
        file.close unless file.closed?
        raise ex
      end

      @file = file
      @mmap_ptr = mmap_ptr
      @mmap_size = mmap_size
      @file_size = parsed[0]
      @format_version = parsed[1]
      @entry_count = parsed[2]
      @max_seq = parsed[3]
      @index = parsed[4]
      @bloom_filter = parsed[5]
      @range_tombstones = parsed[6]
      @first_key = parsed[7]
      @last_key = parsed[8]

      unless @index.empty?
        n = @index.size
        # Common prefix length of the entire SSTable [first_key, last_key]
        fk_ptr = @first_key.to_unsafe
        lk_ptr = @last_key.to_unsafe
        min_fl = @first_key.size < @last_key.size ? @first_key.size : @last_key.size
        cpl = 0
        while cpl < min_fl && fk_ptr[cpl] == lk_ptr[cpl]
          cpl += 1
        end
        @index_cpl = cpl

        # Contiguous L1-friendly 8-byte big-endian suffixes starting at `@index_cpl`
        # for pure branchless upper-bound binary search over block index.
        sfx = GC.malloc_atomic((n * 8).to_u64).as(Pointer(UInt64))
        idx_ptr = @index.to_unsafe
        i = 0
        while i < n
          fk = idx_ptr[i].first_key
          sfx[i] = Lsm.load_be_prefix_u64(fk.to_unsafe, fk.size, cpl)
          i += 1
        end
        @index_suffixes = sfx

        # Allocate with GC.malloc (NOT malloc_atomic) so Boehm GC traces cached block-index pointers.
        byte_sz = (n * sizeof(Atomic(Pointer(UInt8)))).to_u64
        buf = GC.malloc(byte_sz).as(Pointer(Atomic(Pointer(UInt8))))
        buf.clear(n)
        @block_indices = buf
      end
    end

    # :nodoc:
    def finalize : Nil
      unless @resources_freed
        @resources_freed = true
        unmap_internal!
        @file.close rescue nil
      end
    end

    # Returns `true` after `#close` has been requested on this reader.
    def closed? : Bool
      @state_mutex.synchronize { @close_requested }
    end

    # Returns the number of data blocks in this SSTable.
    def block_count : Int32
      @index.size
    end

    # Returns `true` if this SSTable contains one or more range tombstones.
    def has_range_tombstones? : Bool
      !@range_tombstones.empty?
    end

    # Returns `true` if `key` falls within `[first_key, last_key]` of this SSTable.
    @[AlwaysInline]
    def key_in_range?(key : Bytes) : Bool
      return false if @index.empty?
      Lsm.compare_bytes(key, @first_key) >= 0 && Lsm.compare_bytes(key, @last_key) <= 0
    end

    # Returns the highest covering range tombstone sequence number in this SSTable
    # visible at `read_seq`, or `0_u64` if none covers `key`.
    def covering_range_tombstone_seq(key : Bytes, read_seq : UInt64 = UInt64::MAX) : UInt64
      max_rt = 0_u64
      @range_tombstones.each do |rt|
        next if rt.seq > read_seq
        if Lsm.compare_bytes(key, rt.start_key) >= 0 && Lsm.compare_bytes(key, rt.end_key) < 0
          max_rt = rt.seq if rt.seq > max_rt
        end
      end
      max_rt
    end

    # Point lookup returning `{found, value_or_nil_tombstone}` at latest seq:
    # - `{false, nil}`: key is not in this SSTable
    # - `{true, Bytes}`: key found with live value
    # - `{true, nil}`: key found as a tombstone (deleted)
    def get(key : Bytes) : {Bool, Bytes?}
      found, val, _seq = get_at(key, UInt64::MAX)
      {found, val}
    end

    # MVCC point lookup returning `{found, value_or_nil_tombstone, entry_seq}`
    # for the newest version of `key` with `entry_seq <= read_seq`.
    def get_at(key : Bytes, read_seq : UInt64 = UInt64::MAX) : {Bool, Bytes?, UInt64}
      with_reader_pin do
        return {false, nil, 0_u64} if @index.empty?
        return {false, nil, 0_u64} if Lsm.compare_bytes(key, @first_key) < 0 || Lsm.compare_bytes(key, @last_key) > 0
        return {false, nil, 0_u64} unless @bloom_filter.might_contain?(key)

        lookup_in_blocks(key, read_seq)
      end
    end

    # :nodoc:
    protected def get_with_hashes(key : Bytes, h1 : UInt64, h2 : UInt64) : {Bool, Bytes?}
      found, val, _seq = get_at_with_hashes(key, h1, h2, UInt64::MAX)
      {found, val}
    end

    # :nodoc:
    protected def get_at_with_hashes(key : Bytes, h1 : UInt64, h2 : UInt64, read_seq : UInt64 = UInt64::MAX) : {Bool, Bytes?, UInt64}
      with_reader_pin do
        return {false, nil, 0_u64} if @index.empty?
        return {false, nil, 0_u64} if Lsm.compare_bytes(key, @first_key) < 0 || Lsm.compare_bytes(key, @last_key) > 0
        return {false, nil, 0_u64} unless @bloom_filter.might_contain_hashes?(h1, h2)

        lookup_in_blocks(key, read_seq)
      end
    end

    # :nodoc:
    protected def get_at_with_hashes_fast(key : Bytes, h1 : UInt64, h2 : UInt64, read_seq : UInt64 = UInt64::MAX) : {Bool, Bytes?, UInt64}
      return {false, nil, 0_u64} unless @bloom_filter.might_contain_hashes?(h1, h2)
      lookup_in_blocks_in_range(key, read_seq)
    end

    # Creates a lazy block-at-a-time streaming iterator over this SSTable.
    def iterator(bypass_cache : Bool = false) : SSTableIterator
      SSTableIterator.new(self, bypass_cache: bypass_cache)
    end

    # Iterates entries in `[start_key, end_key)` (or inclusive if `end_inclusive`
    # is true) in ascending key order, yielding copied `{key, value_or_nil_tombstone}`.
    def each_entry(
      start_key : Bytes? = nil,
      end_key : Bytes? = nil,
      end_inclusive : Bool = false,
      & : Bytes, Bytes? ->
    ) : Nil
      each_entry_with_seq(start_key, end_key, end_inclusive) do |k, v, _seq|
        yield copy_slice(k), (v ? copy_slice(v) : nil)
      end
    end

    # :nodoc:
    protected def each_entry_with_seq(
      start_key : Bytes? = nil,
      end_key : Bytes? = nil,
      end_inclusive : Bool = false,
      & : Bytes, Bytes?, UInt64 ->
    ) : Nil
      with_reader_pin do
        return if @index.empty?

        if sk = start_key
          return if Lsm.compare_bytes(sk, @last_key) > 0
        end
        if ek = end_key
          cmp = Lsm.compare_bytes(@first_key, ek)
          return if end_inclusive ? cmp > 0 : cmp >= 0
        end

        block_idx = if sk = start_key
                      idx = find_block_for_key(sk)
                      idx < 0 ? 0 : idx
                    else
                      0
                    end

        idx_size = @index.size
        while block_idx < idx_size
          meta = @index[block_idx]
          if ek = end_key
            cmp = Lsm.compare_bytes(meta.first_key, ek)
            break if end_inclusive ? cmp > 0 : cmp >= 0
          end

          block_bytes = read_verified_block_unlocked(meta)
          offset = 0
          done = false
          count = meta.entry_count
          i = 0_u32

          while i < count
            entry_key, entry_val, entry_seq, next_off = decode_entry_and_advance(block_bytes, offset)
            offset = next_off
            i += 1_u32

            if sk = start_key
              next if Lsm.compare_bytes(entry_key, sk) < 0
            end

            if ek = end_key
              cmp = Lsm.compare_bytes(entry_key, ek)
              if end_inclusive ? cmp > 0 : cmp >= 0
                done = true
                break
              end
            end

            yield entry_key, entry_val, entry_seq
          end

          break if done
          block_idx += 1
        end
      end
    end

    # :nodoc:
    protected def each_live_entry_fast(
      start_key : Bytes?,
      end_key : Bytes?,
      end_inclusive : Bool,
      read_seq : UInt64,
      & : Bytes, Bytes ->
    ) : Nil
      return if @index.empty?

      if sk = start_key
        return if Lsm.compare_bytes(sk, @last_key) > 0
      end
      if ek = end_key
        cmp = Lsm.compare_bytes(@first_key, ek)
        return if end_inclusive ? cmp > 0 : cmp >= 0
      end

      if @format_version != SSTable::FORMAT_VERSION_V2
        last_k : Bytes? = nil
        emitted = false
        each_entry_with_seq(start_key, end_key, end_inclusive) do |k, v, s|
          if lk = last_k
            if Lsm.compare_bytes(k, lk) == 0
              next if emitted
            else
              last_k = k
              emitted = false
            end
          else
            last_k = k
            emitted = false
          end
          if s <= read_seq
            emitted = true
            yield k, v if v
          end
        end
        return
      end

      block_idx = if sk = start_key
                    idx = find_block_for_key(sk)
                    idx < 0 ? 0 : idx
                  else
                    0
                  end

      idx_ptr = @index.to_unsafe
      idx_size = @index.size
      check_start = !start_key.nil?
      sk_ptr = start_key ? start_key.to_unsafe : Pointer(UInt8).null
      sk_len = start_key ? start_key.size : 0
      has_end = !end_key.nil?
      ek_ptr = end_key ? end_key.to_unsafe : Pointer(UInt8).null
      ek_len = end_key ? end_key.size : 0

      while block_idx < idx_size
        meta = idx_ptr[block_idx]
        if has_end
          fk = meta.first_key
          cmp = Lsm.compare_bytes(fk, end_key.not_nil!)
          break if end_inclusive ? cmp > 0 : cmp >= 0
        end

        # Skip per-entry end_key comparison on interior blocks whose successor
        # block's first_key is strictly below end_key.
        check_end_in_block = has_end
        if check_end_in_block && block_idx + 1 < idx_size
          next_fk = idx_ptr[block_idx + 1].first_key
          if Lsm.compare_bytes(next_fk, end_key.not_nil!) < 0
            check_end_in_block = false
          end
        end

        block_bytes = read_verified_block_unlocked(meta)
        bptr = block_bytes.to_unsafe
        blen = block_bytes.size
        count = meta.entry_count
        offset = 0
        done = false
        has_last = false
        last_kptr = Pointer(UInt8).null
        last_klen = 0
        emitted = false
        i = 0_u32

        while i < count
          if offset + SSTable::V2_ENTRY_HEADER_SIZE > blen
            raise CorruptionError.new("Corrupted SSTable v2 block in #{@path}: truncated header")
          end
          klen = decode_u32_le(bptr + offset + 9).to_i32
          vlen = decode_u32_le(bptr + offset + 13).to_i32
          pos = offset + SSTable::V2_ENTRY_HEADER_SIZE
          next_off = pos + klen + vlen
          if klen < 0 || vlen < 0 || next_off > blen
            raise CorruptionError.new("Corrupted SSTable v2 block in #{@path}: truncated entry")
          end

          kptr = bptr + pos

          if check_start
            if Lsm.compare_ptr(kptr, klen, sk_ptr, sk_len) < 0
              offset = next_off
              i += 1_u32
              next
            end
            check_start = false
          end

          if check_end_in_block
            ecmp = Lsm.compare_ptr(kptr, klen, ek_ptr, ek_len)
            if end_inclusive ? ecmp > 0 : ecmp >= 0
              done = true
              break
            end
          end

          if has_last && Lsm.equal_ptr?(kptr, klen, last_kptr, last_klen)
            if emitted
              offset = next_off
              i += 1_u32
              next
            end
          else
            has_last = true
            last_kptr = kptr
            last_klen = klen
            emitted = false
          end

          eseq = decode_u64_le(bptr + offset + 1)
          if eseq <= read_seq
            emitted = true
            if bptr[offset] != SSTable::FLAG_TOMBSTONE
              k_slice = klen > 0 ? Slice.new(kptr, klen) : Bytes.empty
              v_slice = vlen > 0 ? Slice.new(kptr + klen, vlen) : Bytes.empty
              yield k_slice, v_slice
            end
          end

          offset = next_off
          i += 1_u32
        end

        break if done
        check_start = false
        block_idx += 1
      end
    end

    # Returns all entries in `[start_key, end_key)` (or inclusive if
    # `end_inclusive` is true) as `Array({Bytes, Bytes?})`, where `nil` value
    # indicates a tombstone.
    def scan(
      start_key : Bytes? = nil,
      end_key : Bytes? = nil,
      end_inclusive : Bool = false,
    ) : Array({Bytes, Bytes?})
      result = [] of {Bytes, Bytes?}
      each_entry(start_key, end_key, end_inclusive) do |k, v|
        result << {k, v}
      end
      result
    end

    # Marks the SSTable for closure; immediately unmaps and closes if no active
    # readers/iterators hold a pin, or defers unmap+close (and optional unlink)
    # until the last pinned reader releases!
    def close(unlink_when_unused : Bool = false) : Nil
      should_free = false
      @state_mutex.synchronize do
        @unlink_on_free = true if unlink_when_unused
        @close_requested = true
        if @active_readers == 0 && !@resources_freed
          @resources_freed = true
          should_free = true
        end
      end
      free_resources! if should_free
    end

    # :nodoc:
    protected def acquire_reader! : Nil
      @state_mutex.synchronize do
        raise Error.new("SSTableReader is closed") if @close_requested || @resources_freed
        @active_readers += 1
      end
    end

    # :nodoc:
    protected def release_reader! : Nil
      should_free = false
      @state_mutex.synchronize do
        @active_readers -= 1 if @active_readers > 0
        if @close_requested && @active_readers == 0 && !@resources_freed
          @resources_freed = true
          should_free = true
        end
      end
      free_resources! if should_free
    end

    # :nodoc:
    protected def index_entry(idx : Int32) : SSTable::IndexEntry
      @index[idx]
    end

    # :nodoc:
    protected def find_block_for_key_internal(key : Bytes) : Int32
      find_block_for_key(key)
    end

    # :nodoc:
    protected def read_verified_block_by_index(idx : Int32) : Bytes
      read_verified_block_unlocked(@index[idx])
    end

    # :nodoc:
    protected def read_verified_block_uncached_by_index(idx : Int32) : Bytes
      meta = @index[idx]
      raw = read_file_region(meta.block_offset.to_i64, meta.block_size.to_i32)
      if @format_version == SSTable::FORMAT_VERSION_V1
        raw
      else
        decode_v2_block(raw, zero_copy: true)
      end
    end

    # :nodoc:
    @[AlwaysInline]
    protected def decode_entry_and_advance_internal(block_bytes : Bytes, offset : Int32) : {Bytes, Bytes?, UInt64, Int32}
      decode_entry_and_advance(block_bytes, offset)
    end

    # :nodoc:
    protected def parse_block_offsets(block_bytes : Bytes, count : UInt32, out_offsets : Array(Int32)) : Nil
      offset = 0
      len = block_bytes.size
      hdr_size = @format_version == SSTable::FORMAT_VERSION_V1 ? SSTable::V1_ENTRY_HEADER_SIZE : SSTable::V2_ENTRY_HEADER_SIZE
      i = 0_u32
      while i < count
        if offset + hdr_size > len
          raise CorruptionError.new("Corrupted SSTable #{@path}: truncated entry header at offset #{offset}")
        end
        out_offsets << offset
        if @format_version == SSTable::FORMAT_VERSION_V1
          klen = decode_u32_le(block_bytes.to_unsafe + offset + 1).to_i64
          vlen = decode_u32_le(block_bytes.to_unsafe + offset + 5).to_i64
        else
          klen = decode_u32_le(block_bytes.to_unsafe + offset + 9).to_i64
          vlen = decode_u32_le(block_bytes.to_unsafe + offset + 13).to_i64
        end
        next_off = offset.to_i64 + hdr_size.to_i64 + klen + vlen
        if next_off > len.to_i64
          raise CorruptionError.new("Corrupted SSTable #{@path}: entry extends past block boundary")
        end
        offset = next_off.to_i32
        i += 1_u32
      end
    end

    # :nodoc:
    protected def decode_entry_at(block_bytes : Bytes, offset : Int32) : {Bytes, Bytes?, UInt64}
      k, v, seq, _ = decode_entry_and_advance(block_bytes, offset)
      {k, v, seq}
    end

    # :nodoc:
    @[AlwaysInline]
    protected def decode_key_at(block_bytes : Bytes, offset : Int32) : Bytes
      bptr = block_bytes.to_unsafe
      if @format_version == SSTable::FORMAT_VERSION_V1
        klen = decode_u32_le(bptr + offset + 1).to_i32
        Slice.new(bptr + offset + SSTable::V1_ENTRY_HEADER_SIZE, klen)
      else
        klen = decode_u32_le(bptr + offset + 9).to_i32
        Slice.new(bptr + offset + SSTable::V2_ENTRY_HEADER_SIZE, klen)
      end
    end

    private def with_reader_pin(&)
      acquire_reader!
      begin
        yield
      ensure
        release_reader!
      end
    end

    private def free_resources! : Nil
      @block_cache.try(&.invalidate_table(@cache_id))
      unmap_internal!
      @file.close rescue nil
      if @unlink_on_free
        File.delete?(@path)
      end
    end

    private def unmap_internal! : Nil
      {% if flag?(:unix) %}
        unless @mmap_ptr.null?
          LibC.munmap(@mmap_ptr.as(Pointer(Void)), @mmap_size)
          @mmap_ptr = Pointer(UInt8).null
          @mmap_size = 0_u64
        end
      {% end %}
    end

    private def lookup_in_blocks(key : Bytes, read_seq : UInt64) : {Bool, Bytes?, UInt64}
      block_idx = find_block_for_key(key)
      return {false, nil, 0_u64} if block_idx < 0

      meta = @index.to_unsafe[block_idx]
      block_bytes = read_verified_block_unlocked(meta)
      if @format_version == SSTable::FORMAT_VERSION_V2 && meta.entry_count > 0_u32
        bidx_buf = get_or_build_v2_block_index(block_idx, block_bytes, meta.entry_count)
        return binary_search_v2_block(block_bytes, bidx_buf, meta.entry_count.to_i32, key, read_seq)
      end
      scan_block_bytes(block_bytes, meta.entry_count, key, read_seq)
    end

    # Variant when caller has already verified `first_key <= key <= last_key`.
    @[AlwaysInline]
    private def lookup_in_blocks_in_range(key : Bytes, read_seq : UInt64) : {Bool, Bytes?, UInt64}
      block_idx = find_block_for_key_in_range(key)
      meta = @index.to_unsafe[block_idx]
      block_bytes = read_verified_block_unlocked(meta)
      if @format_version == SSTable::FORMAT_VERSION_V2 && meta.entry_count > 0_u32
        bidx_buf = get_or_build_v2_block_index(block_idx, block_bytes, meta.entry_count)
        return binary_search_v2_block(block_bytes, bidx_buf, meta.entry_count.to_i32, key, read_seq)
      end
      scan_block_bytes(block_bytes, meta.entry_count, key, read_seq)
    end

    @[AlwaysInline]
    private def get_or_build_v2_block_index(block_idx : Int32, block_bytes : Bytes, count : UInt32) : Pointer(UInt8)
      slot = @block_indices + block_idx
      ptr = slot.value.get(:acquire)
      return ptr unless ptr.null?
      build_v2_block_index(slot, block_bytes, count)
    end

    # Builds a compact, prefix-compressed, L1-friendly block search index:
    #   [0..4)             : cpl (Int32, common prefix length of first & last key)
    #   [4..8)             : reserved (0)
    #   [8..8+8*n)         : suffixes (UInt64[n], big-endian 8B starting at `cpl`)
    #   [8+8*n..8+12*n)    : offsets  (Int32[n], byte offset of each entry in block)
    @[NoInline]
    private def build_v2_block_index(slot : Pointer(Atomic(Pointer(UInt8))), block_bytes : Bytes, count : UInt32) : Pointer(UInt8)
      n = count.to_i32
      total_bytes = 8 + n * 12
      buf = GC.malloc_atomic(total_bytes.to_u64).as(Pointer(UInt8))
      suffixes = (buf + 8).as(Pointer(UInt64))
      offsets = (buf + 8 + n * 8).as(Pointer(Int32))

      bptr = block_bytes.to_unsafe
      blen = block_bytes.size
      offset = 0
      i = 0
      while i < n
        if offset + SSTable::V2_ENTRY_HEADER_SIZE > blen
          raise CorruptionError.new("Corrupted SSTable v2 block in #{@path}: truncated header")
        end
        offsets[i] = offset
        ek_len = decode_u32_le(bptr + offset + 9).to_i32
        ev_len = decode_u32_le(bptr + offset + 13).to_i32
        next_off = offset + SSTable::V2_ENTRY_HEADER_SIZE + ek_len + ev_len
        if ek_len < 0 || ev_len < 0 || next_off > blen
          raise CorruptionError.new("Corrupted SSTable v2 block in #{@path}: truncated entry")
        end
        offset = next_off
        i += 1
      end

      # Compute longest common prefix between first and last key in this sorted block
      first_off = offsets[0]
      last_off = offsets[n - 1]
      fk_len = decode_u32_le(bptr + first_off + 9).to_i32
      lk_len = decode_u32_le(bptr + last_off + 9).to_i32
      fk_ptr = bptr + first_off + SSTable::V2_ENTRY_HEADER_SIZE
      lk_ptr = bptr + last_off + SSTable::V2_ENTRY_HEADER_SIZE
      min_fl = fk_len < lk_len ? fk_len : lk_len
      cpl = 0
      while cpl < min_fl && fk_ptr[cpl] == lk_ptr[cpl]
        cpl += 1
      end

      buf.as(Pointer(Int32)).value = cpl
      (buf + 4).as(Pointer(Int32)).value = 0

      i = 0
      while i < n
        off = offsets[i]
        ek_len = decode_u32_le(bptr + off + 9).to_i32
        ek_ptr = bptr + off + SSTable::V2_ENTRY_HEADER_SIZE
        suffixes[i] = Lsm.load_be_prefix_u64(ek_ptr, ek_len, cpl)
        i += 1
      end

      slot.value.set(buf, :release)
      buf
    end

    @[AlwaysInline]
    private def binary_search_v2_block(
      block_bytes : Bytes,
      buf : Pointer(UInt8),
      count : Int32,
      key : Bytes,
      read_seq : UInt64,
    ) : {Bool, Bytes?, UInt64}
      bptr = block_bytes.to_unsafe
      kptr = key.to_unsafe
      ksize = key.size
      cpl = buf.as(Pointer(Int32)).value

      # Because find_block_for_key guarantees key >= first_key, any mismatch
      # within the block's common prefix means key > last_key (instant miss!).
      if cpl > 0
        return {false, nil, 0_u64} if ksize < cpl
        return {false, nil, 0_u64} unless Lsm.equal_ptr?(kptr, cpl, bptr + SSTable::V2_ENTRY_HEADER_SIZE, cpl)
      end

      key_suf = Lsm.load_be_prefix_u64(kptr, ksize, cpl)
      suffixes = (buf + 8).as(Pointer(UInt64))

      # Branchless lower-bound binary search over contiguous UInt64 suffixes
      # (zero loads from block_bytes and zero branch mispredictions!).
      lo = 0
      rem = count
      while rem > 1
        half = rem >> 1
        mid = lo + half
        lo = suffixes[mid] < key_suf ? mid : lo
        rem -= half
      end
      lo += 1 if lo < count && suffixes[lo] < key_suf

      offsets = (buf + 8 + count * 8).as(Pointer(Int32))
      while lo < count && suffixes[lo] == key_suf
        off = offsets[lo]
        ek_len = decode_u32_le(bptr + off + 9).to_i32
        ek_ptr = bptr + off + SSTable::V2_ENTRY_HEADER_SIZE
        cmp = Lsm.compare_ptr(ek_ptr + cpl, ek_len - cpl, kptr + cpl, ksize - cpl)
        if cmp < 0
          lo += 1
          next
        elsif cmp > 0
          return {false, nil, 0_u64}
        end

        eseq = decode_u64_le(bptr + off + 1)
        if eseq <= read_seq
          flags = bptr[off]
          if flags == SSTable::FLAG_TOMBSTONE
            return {true, nil, eseq}
          else
            ev_len = decode_u32_le(bptr + off + 13).to_i32
            if ev_len == 0
              return {true, Bytes.empty, eseq}
            end
            val_out = Slice.new(GC.malloc_atomic(ev_len.to_u64).as(Pointer(UInt8)), ev_len)
            val_out.to_unsafe.copy_from(ek_ptr + ek_len, ev_len)
            return {true, val_out, eseq}
          end
        end
        lo += 1
      end
      {false, nil, 0_u64}
    end

    private def read_verified_block_unlocked(meta : SSTable::IndexEntry) : Bytes
      if cache = @block_cache
        if cached = cache.get(@cache_id, meta.block_offset)
          return cached
        end
      end

      raw = read_file_region(meta.block_offset.to_i64, meta.block_size.to_i32)

      uncompressed = if @format_version == SSTable::FORMAT_VERSION_V1
                       # Copy out of mmap so block cache owns stable bytes
                       copy_slice(raw)
                     else
                       decode_v2_block(raw)
                     end

      if cache = @block_cache
        cache.put(@cache_id, meta.block_offset, uncompressed)
      end
      uncompressed
    end

    private def decode_v2_block(raw : Bytes, zero_copy : Bool = false) : Bytes
      if raw.size < SSTable::V2_BLOCK_HEADER_SIZE
        raise CorruptionError.new("Corrupted SSTable #{@path}: truncated v2 block header (#{raw.size} bytes)")
      end
      codec_byte = raw[0]
      codec = Compression.from_value?(codec_byte) || raise CorruptionError.new("Unknown SSTable block compression codec #{codec_byte} in #{@path}")
      uncompressed_size = decode_u32_le(raw.to_unsafe + 1).to_i32
      stored_crc = decode_u32_le(raw.to_unsafe + 5)
      payload = raw[SSTable::V2_BLOCK_HEADER_SIZE, raw.size - SSTable::V2_BLOCK_HEADER_SIZE]

      crc = Digest::CRC32.initial
      crc = Digest::CRC32.update(raw[0, 5], crc)
      crc = Digest::CRC32.update(payload, crc) unless payload.empty?
      unless crc == stored_crc
        raise CorruptionError.new("Corrupted SSTable data block CRC32 in #{@path}")
      end

      case codec
      when .none?
        unless payload.size == uncompressed_size
          raise CorruptionError.new("Corrupted SSTable uncompressed block size in #{@path}: expected #{uncompressed_size}, got #{payload.size}")
        end
        zero_copy ? payload : copy_slice(payload)
      when .zstd?
        SSTable.decompress_zstd(payload, uncompressed_size)
      else
        raise CorruptionError.new("Unsupported SSTable block compression codec #{codec} in #{@path}")
      end
    end

    # 64-bit safe region read (supports >2 GiB files without Int32 truncation!).
    private def read_file_region(offset : Int64, length : Int32) : Bytes
      if offset < 0_i64 || length < 0 || offset > @file_size || length.to_i64 > @file_size - offset
        raise CorruptionError.new("SSTable #{@path} out-of-bounds read: offset=#{offset}, len=#{length}, file_size=#{@file_size}")
      end
      return Bytes.empty if length == 0

      if !@mmap_ptr.null?
        Slice.new(@mmap_ptr + offset, length)
      else
        buf = Bytes.new(length)
        @io_mutex.synchronize do
          @file.seek(offset, IO::Seek::Set)
          @file.read_fully(buf)
        end
        buf
      end
    end

    private def read_raw_slice(file : File, mmap_ptr : Pointer(UInt8), fsize : Int64, offset : Int64, length : Int32) : Bytes
      if offset < 0_i64 || length < 0 || offset > fsize || length.to_i64 > fsize - offset
        raise CorruptionError.new("SSTable #{@path} out-of-bounds metadata read: offset=#{offset}, len=#{length}, file_size=#{fsize}")
      end
      return Bytes.empty if length == 0
      if !mmap_ptr.null?
        Slice.new(mmap_ptr + offset, length)
      else
        buf = Bytes.new(length)
        file.seek(offset, IO::Seek::Set)
        file.read_fully(buf)
        buf
      end
    end

    private def parse_v1_metadata(file : File, mmap_ptr : Pointer(UInt8), fsize : Int64)
      footer = read_raw_slice(file, mmap_ptr, fsize, fsize - SSTable::V1_FOOTER_SIZE, SSTable::V1_FOOTER_SIZE)
      unless footer[36, 4] == SSTable::MAGIC
        raise CorruptionError.new("Invalid SSTable magic in v1 footer of #{@path}")
      end
      stored_crc = IO::ByteFormat::LittleEndian.decode(UInt32, footer[32, 4])
      computed_crc = Digest::CRC32.checksum(footer[0, 32])
      unless stored_crc == computed_crc
        raise CorruptionError.new("Corrupted SSTable footer CRC32 in #{@path}")
      end

      index_offset = IO::ByteFormat::LittleEndian.decode(UInt64, footer[0, 8]).to_i64
      index_size = IO::ByteFormat::LittleEndian.decode(UInt32, footer[8, 4]).to_i32
      bloom_offset = IO::ByteFormat::LittleEndian.decode(UInt64, footer[12, 8]).to_i64
      bloom_size = IO::ByteFormat::LittleEndian.decode(UInt32, footer[20, 4]).to_i32
      entries = IO::ByteFormat::LittleEndian.decode(UInt64, footer[24, 8])

      index_bytes = read_raw_slice(file, mmap_ptr, fsize, index_offset, index_size)
      decoded_index = decode_index(index_bytes, fsize, verify_crc: false)

      bloom_bytes = read_raw_slice(file, mmap_ptr, fsize, bloom_offset, bloom_size)
      decoded_bloom = decode_bloom_filter(bloom_bytes)

      fk = decoded_index.empty? ? Bytes.empty : decoded_index[0].first_key
      lk = if decoded_index.empty?
             Bytes.empty
           else
             last_meta = decoded_index.last
             last_block = read_raw_slice(file, mmap_ptr, fsize, last_meta.block_offset.to_i64, last_meta.block_size.to_i32)
             extract_last_key_v1(last_block, last_meta.entry_count)
           end

      {fsize, SSTable::FORMAT_VERSION_V1, entries, 0_u64, decoded_index, decoded_bloom, [] of RangeTombstone, fk, lk}
    end

    private def parse_v2_metadata(file : File, mmap_ptr : Pointer(UInt8), fsize : Int64)
      min_v2 = (SSTable::HEADER_SIZE + SSTable::V2_FOOTER_SIZE).to_i64
      if fsize < min_v2
        raise CorruptionError.new("Corrupted SSTable v2 #{@path}: file too small (#{fsize} bytes)")
      end

      footer = read_raw_slice(file, mmap_ptr, fsize, fsize - SSTable::V2_FOOTER_SIZE, SSTable::V2_FOOTER_SIZE)
      unless footer[60, 4] == SSTable::MAGIC
        raise CorruptionError.new("Invalid SSTable magic in v2 footer of #{@path}")
      end
      stored_crc = IO::ByteFormat::LittleEndian.decode(UInt32, footer[56, 4])
      computed_crc = Digest::CRC32.checksum(footer[0, 56])
      unless stored_crc == computed_crc
        raise CorruptionError.new("Corrupted SSTable footer CRC32 in #{@path}")
      end

      index_offset = IO::ByteFormat::LittleEndian.decode(UInt64, footer[0, 8]).to_i64
      index_size = IO::ByteFormat::LittleEndian.decode(UInt32, footer[8, 4]).to_i32
      bloom_offset = IO::ByteFormat::LittleEndian.decode(UInt64, footer[12, 8]).to_i64
      bloom_size = IO::ByteFormat::LittleEndian.decode(UInt32, footer[20, 4]).to_i32
      range_del_offset = IO::ByteFormat::LittleEndian.decode(UInt64, footer[24, 8]).to_i64
      range_del_size = IO::ByteFormat::LittleEndian.decode(UInt32, footer[32, 4]).to_i32
      entries = IO::ByteFormat::LittleEndian.decode(UInt64, footer[36, 8])
      max_seq = IO::ByteFormat::LittleEndian.decode(UInt64, footer[44, 8])

      index_bytes = read_raw_slice(file, mmap_ptr, fsize, index_offset, index_size)
      decoded_index = decode_index(index_bytes, fsize, verify_crc: true)

      bloom_raw = read_raw_slice(file, mmap_ptr, fsize, bloom_offset, bloom_size)
      if bloom_raw.size < 4
        raise CorruptionError.new("Corrupted SSTable Bloom filter block in #{@path}")
      end
      bloom_payload = bloom_raw[0, bloom_raw.size - 4]
      stored_bcrc = IO::ByteFormat::LittleEndian.decode(UInt32, bloom_raw[bloom_raw.size - 4, 4])
      unless Digest::CRC32.checksum(bloom_payload) == stored_bcrc
        raise CorruptionError.new("Corrupted SSTable Bloom filter CRC32 in #{@path}")
      end
      decoded_bloom = decode_bloom_filter(bloom_payload)

      decoded_rts = if range_del_size > 0
                      rd_raw = read_raw_slice(file, mmap_ptr, fsize, range_del_offset, range_del_size)
                      decode_range_tombstones(rd_raw)
                    else
                      [] of RangeTombstone
                    end

      fk = decoded_index.empty? ? Bytes.empty : decoded_index[0].first_key
      lk = if decoded_index.empty?
             Bytes.empty
           else
             last_meta = decoded_index.last
             raw_block = read_raw_slice(file, mmap_ptr, fsize, last_meta.block_offset.to_i64, last_meta.block_size.to_i32)
             uncompressed = decode_v2_block(raw_block)
             extract_last_key_v2(uncompressed, last_meta.entry_count)
           end

      {fsize, SSTable::FORMAT_VERSION_V2, entries, max_seq, decoded_index, decoded_bloom, decoded_rts, fk, lk}
    end

    @[AlwaysInline]
    private def find_block_for_key_in_range(key : Bytes) : Int32
      n = @index.size
      return 0 if n <= 1

      key_suf = Lsm.load_be_prefix_u64(key.to_unsafe, key.size, @index_cpl)
      sfx = @index_suffixes

      # Pure branchless upper-bound binary search: largest `lo` with `sfx[lo] <= key_suf`
      lo = 0
      rem = n
      while rem > 1
        half = rem >> 1
        mid = lo + half
        lo = sfx[mid] <= key_suf ? mid : lo
        rem -= half
      end

      # Only disambiguate full key if suffix tied on keys longer than `@index_cpl + 8`
      if sfx[lo] == key_suf
        idx_ptr = @index.to_unsafe
        while lo > 0 && Lsm.compare_bytes(idx_ptr[lo].first_key, key) > 0
          lo -= 1
        end
      end
      lo
    end

    @[AlwaysInline]
    private def find_block_for_key(key : Bytes) : Int32
      n = @index.size
      return -1 if n == 0
      idx_ptr = @index.to_unsafe
      return -1 if Lsm.compare_bytes(key, idx_ptr[0].first_key) < 0
      return 0 if n == 1
      return n - 1 if Lsm.compare_bytes(key, @last_key) >= 0

      # Now `first_key <= key < last_key`, so `key` shares `@index_cpl` prefix!
      find_block_for_key_in_range(key)
    end

    private def scan_block_bytes(block_bytes : Bytes, count : UInt32, key : Bytes, read_seq : UInt64) : {Bool, Bytes?, UInt64}
      if @format_version == SSTable::FORMAT_VERSION_V2
        bptr = block_bytes.to_unsafe
        len = block_bytes.size
        kptr = key.to_unsafe
        ksize = key.size
        offset = 0
        i = 0_u32
        while i < count
          if offset + SSTable::V2_ENTRY_HEADER_SIZE > len
            raise CorruptionError.new("Corrupted SSTable v2 block in #{@path}: truncated header")
          end
          ek_len = decode_u32_le(bptr + offset + 9).to_i32
          ev_len = decode_u32_le(bptr + offset + 13).to_i32
          pos = offset + SSTable::V2_ENTRY_HEADER_SIZE
          next_off = pos + ek_len + ev_len
          if ek_len < 0 || ev_len < 0 || next_off > len
            raise CorruptionError.new("Corrupted SSTable v2 block in #{@path}: truncated entry")
          end

          ek_ptr = bptr + pos
          min_l = ek_len < ksize ? ek_len : ksize
          cmp = min_l > 0 ? ek_ptr.memcmp(kptr, min_l) : 0
          cmp = ek_len <=> ksize if cmp == 0

          if cmp == 0
            eseq = decode_u64_le(bptr + offset + 1)
            if eseq <= read_seq
              flags = bptr[offset]
              if flags == SSTable::FLAG_TOMBSTONE
                return {true, nil, eseq}
              else
                val_out = Bytes.new(ev_len)
                val_out.to_unsafe.copy_from(ek_ptr + ek_len, ev_len) if ev_len > 0
                return {true, val_out, eseq}
              end
            end
          elsif cmp > 0
            return {false, nil, 0_u64}
          end

          offset = next_off
          i += 1_u32
        end
        return {false, nil, 0_u64}
      end

      offset = 0
      i = 0_u32
      while i < count
        ek, ev, eseq, next_off = decode_entry_and_advance(block_bytes, offset)
        offset = next_off
        i += 1_u32

        cmp = Lsm.compare_bytes(ek, key)
        if cmp == 0
          next if eseq > read_seq
          return {true, (ev ? copy_slice(ev) : nil), eseq}
        elsif cmp > 0
          return {false, nil, 0_u64}
        end
      end
      {false, nil, 0_u64}
    end

    @[AlwaysInline]
    private def decode_entry_and_advance(block_bytes : Bytes, offset : Int32) : {Bytes, Bytes?, UInt64, Int32}
      bptr = block_bytes.to_unsafe
      len = block_bytes.size

      if @format_version == SSTable::FORMAT_VERSION_V1
        if offset + SSTable::V1_ENTRY_HEADER_SIZE > len
          raise CorruptionError.new("Corrupted SSTable v1 block in #{@path}: truncated header")
        end
        flags = bptr[offset]
        key_len = decode_u32_le(bptr + offset + 1).to_i32
        val_len = decode_u32_le(bptr + offset + 5).to_i32
        pos = offset + SSTable::V1_ENTRY_HEADER_SIZE
        if key_len < 0 || val_len < 0 || pos.to_i64 + key_len.to_i64 + val_len.to_i64 > len.to_i64
          raise CorruptionError.new("Corrupted SSTable v1 block in #{@path}: truncated entry")
        end
        entry_key = Slice.new(bptr + pos, key_len)
        pos += key_len
        v1_val : Bytes? = flags == SSTable::FLAG_TOMBSTONE ? nil : Slice.new(bptr + pos, val_len)
        {entry_key, v1_val, 0_u64, pos + val_len}
      else
        if offset + SSTable::V2_ENTRY_HEADER_SIZE > len
          raise CorruptionError.new("Corrupted SSTable v2 block in #{@path}: truncated header")
        end
        flags = bptr[offset]
        seq = decode_u64_le(bptr + offset + 1)
        key_len = decode_u32_le(bptr + offset + 9).to_i32
        val_len = decode_u32_le(bptr + offset + 13).to_i32
        pos = offset + SSTable::V2_ENTRY_HEADER_SIZE
        if key_len < 0 || val_len < 0 || pos.to_i64 + key_len.to_i64 + val_len.to_i64 > len.to_i64
          raise CorruptionError.new("Corrupted SSTable v2 block in #{@path}: truncated entry")
        end
        entry_key = Slice.new(bptr + pos, key_len)
        pos += key_len
        v2_val : Bytes? = flags == SSTable::FLAG_TOMBSTONE ? nil : Slice.new(bptr + pos, val_len)
        {entry_key, v2_val, seq, pos + val_len}
      end
    end

    private def extract_last_key_v1(block_bytes : Bytes, count : UInt32) : Bytes
      bptr = block_bytes.to_unsafe
      len = block_bytes.size
      offset = 0
      last_k = Bytes.empty
      count.times do
        if offset + SSTable::V1_ENTRY_HEADER_SIZE > len
          raise CorruptionError.new("Corrupted SSTable v1 last block in #{@path}")
        end
        key_len = decode_u32_le(bptr + offset + 1).to_i32
        val_len = decode_u32_le(bptr + offset + 5).to_i32
        offset += SSTable::V1_ENTRY_HEADER_SIZE
        if key_len < 0 || val_len < 0 || offset.to_i64 + key_len.to_i64 + val_len.to_i64 > len.to_i64
          raise CorruptionError.new("Corrupted SSTable v1 last block entry in #{@path}")
        end
        last_k = Slice.new(bptr + offset, key_len)
        offset += key_len + val_len
      end
      copy_slice(last_k)
    end

    private def extract_last_key_v2(block_bytes : Bytes, count : UInt32) : Bytes
      bptr = block_bytes.to_unsafe
      len = block_bytes.size
      offset = 0
      last_k = Bytes.empty
      count.times do
        if offset + SSTable::V2_ENTRY_HEADER_SIZE > len
          raise CorruptionError.new("Corrupted SSTable v2 last block in #{@path}")
        end
        key_len = decode_u32_le(bptr + offset + 9).to_i32
        val_len = decode_u32_le(bptr + offset + 13).to_i32
        offset += SSTable::V2_ENTRY_HEADER_SIZE
        if key_len < 0 || val_len < 0 || offset.to_i64 + key_len.to_i64 + val_len.to_i64 > len.to_i64
          raise CorruptionError.new("Corrupted SSTable v2 last block entry in #{@path}")
        end
        last_k = Slice.new(bptr + offset, key_len)
        offset += key_len + val_len
      end
      copy_slice(last_k)
    end

    @[AlwaysInline]
    private def decode_u32_le(ptr : Pointer(UInt8)) : UInt32
      {% if flag?(:big_endian) %}
        IO::ByteFormat::LittleEndian.decode(UInt32, Slice.new(ptr, 4))
      {% else %}
        ptr.as(Pointer(UInt32)).value
      {% end %}
    end

    @[AlwaysInline]
    private def decode_u64_le(ptr : Pointer(UInt8)) : UInt64
      {% if flag?(:big_endian) %}
        IO::ByteFormat::LittleEndian.decode(UInt64, Slice.new(ptr, 8))
      {% else %}
        ptr.as(Pointer(UInt64)).value
      {% end %}
    end

    private def decode_bloom_filter(bytes : Bytes) : BloomFilter
      BloomFilter.from_bytes(bytes)
    rescue ex : ::BloomFilter::Error
      raise CorruptionError.new(ex.message)
    end

    private def decode_index(raw : Bytes, fsize : Int64, verify_crc : Bool) : Array(SSTable::IndexEntry)
      bytes = if verify_crc
                if raw.size < 8
                  raise CorruptionError.new("Truncated SSTable v2 index in #{@path}")
                end
                payload = raw[0, raw.size - 4]
                stored_crc = IO::ByteFormat::LittleEndian.decode(UInt32, raw[raw.size - 4, 4])
                unless Digest::CRC32.checksum(payload) == stored_crc
                  raise CorruptionError.new("Corrupted SSTable index CRC32 in #{@path}")
                end
                payload
              else
                if raw.size < 4
                  raise CorruptionError.new("Truncated SSTable index in #{@path}")
                end
                raw
              end

      count = IO::ByteFormat::LittleEndian.decode(UInt32, bytes[0, 4]).to_i32
      if count < 0 || count.to_i64 * 20_i64 > (bytes.size - 4).to_i64
        raise CorruptionError.new("Corrupted SSTable index entry count #{count} in #{@path}")
      end
      offset = 4
      entries = Array(SSTable::IndexEntry).new(count)
      count.times do
        raise CorruptionError.new("Truncated SSTable index entry in #{@path}") if offset + 4 > bytes.size
        key_len = IO::ByteFormat::LittleEndian.decode(UInt32, bytes[offset, 4]).to_i32
        offset += 4
        if key_len < 0 || offset.to_i64 + key_len.to_i64 + 16_i64 > bytes.size.to_i64
          raise CorruptionError.new("Corrupted SSTable index entry bounds in #{@path}")
        end
        first_key = copy_slice(bytes[offset, key_len])
        offset += key_len
        block_offset = IO::ByteFormat::LittleEndian.decode(UInt64, bytes[offset, 8])
        offset += 8
        block_size = IO::ByteFormat::LittleEndian.decode(UInt32, bytes[offset, 4])
        offset += 4
        entry_count = IO::ByteFormat::LittleEndian.decode(UInt32, bytes[offset, 4])
        offset += 4

        if block_offset.to_i64 + block_size.to_i64 > fsize
          raise CorruptionError.new("SSTable index block extends past EOF in #{@path}")
        end
        entries << SSTable::IndexEntry.new(first_key, block_offset, block_size, entry_count)
      end
      entries
    end

    private def decode_range_tombstones(raw : Bytes) : Array(RangeTombstone)
      if raw.size < 8
        raise CorruptionError.new("Truncated SSTable range tombstone block in #{@path}")
      end
      payload = raw[0, raw.size - 4]
      stored_crc = IO::ByteFormat::LittleEndian.decode(UInt32, raw[raw.size - 4, 4])
      unless Digest::CRC32.checksum(payload) == stored_crc
        raise CorruptionError.new("Corrupted SSTable range tombstone CRC32 in #{@path}")
      end

      count = IO::ByteFormat::LittleEndian.decode(UInt32, payload[0, 4]).to_i32
      if count < 0 || count.to_i64 * 16_i64 > (payload.size - 4).to_i64
        raise CorruptionError.new("Corrupted SSTable range tombstone count #{count} in #{@path}")
      end
      offset = 4
      result = Array(RangeTombstone).new(count)
      count.times do
        raise CorruptionError.new("Truncated range tombstone header in #{@path}") if offset + 16 > payload.size
        seq = IO::ByteFormat::LittleEndian.decode(UInt64, payload[offset, 8])
        sk_len = IO::ByteFormat::LittleEndian.decode(UInt32, payload[offset + 8, 4]).to_i32
        ek_len = IO::ByteFormat::LittleEndian.decode(UInt32, payload[offset + 12, 4]).to_i32
        offset += 16
        if sk_len < 0 || ek_len < 0 || offset.to_i64 + sk_len.to_i64 + ek_len.to_i64 > payload.size.to_i64
          raise CorruptionError.new("Corrupted range tombstone payload in #{@path}")
        end
        sk = copy_slice(payload[offset, sk_len])
        offset += sk_len
        ek = copy_slice(payload[offset, ek_len])
        offset += ek_len
        result << RangeTombstone.new(sk, ek, seq)
      end
      result
    end

    @[AlwaysInline]
    private def copy_slice(src : Bytes) : Bytes
      return Bytes.empty if src.empty?
      dst = Slice.new(GC.malloc_atomic(src.size.to_u64).as(Pointer(UInt8)), src.size)
      dst.to_unsafe.copy_from(src.to_unsafe, src.size)
      dst
    end
  end
end
