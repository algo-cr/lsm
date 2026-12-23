require "digest/crc32"
require "sync"
{% if flag?(:unix) %}
  require "c/sys/mman"
{% end %}
require "./errors"
require "./bloom_filter"
require "./block_cache"
require "./manifest"

@[Link("zstd", pkg_config: "libzstd")]
lib LibLsmZstd
  fun compress = ZSTD_compress(dst : Void*, dst_capacity : LibC::SizeT, src : Void*, src_size : LibC::SizeT, level : LibC::Int) : LibC::SizeT
  fun decompress = ZSTD_decompress(dst : Void*, dst_capacity : LibC::SizeT, src : Void*, src_size : LibC::SizeT) : LibC::SizeT
  fun compress_bound = ZSTD_compressBound(src_size : LibC::SizeT) : LibC::SizeT
  fun is_error = ZSTD_isError(code : LibC::SizeT) : LibC::UInt
  fun get_error_name = ZSTD_getErrorName(code : LibC::SizeT) : LibC::Char*
end

module Lsm
  # Block compression codec for SSTable v2 data blocks.
  enum Compression : UInt8
    None = 0
    Zstd = 1
  end

  # Half-open range tombstone `[start_key, end_key)` deleting all versions of
  # keys in `[start_key, end_key)` with `entry_seq <= seq`.
  struct RangeTombstone
    getter start_key : Bytes
    getter end_key : Bytes
    getter seq : UInt64

    def initialize(@start_key : Bytes, @end_key : Bytes, @seq : UInt64)
    end

    @[AlwaysInline]
    def covers?(key : Bytes, entry_seq : UInt64 = 0_u64, read_seq : UInt64 = UInt64::MAX) : Bool
      return false if @seq > read_seq
      return false if @seq < entry_seq
      Lsm.compare_bytes(key, @start_key) >= 0 && Lsm.compare_bytes(key, @end_key) < 0
    end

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
    MAGIC                = "LSST".to_slice
    FORMAT_VERSION_V1    = 1_u32
    FORMAT_VERSION_V2    = 2_u32
    FORMAT_VERSION       = FORMAT_VERSION_V2
    HEADER_SIZE          =  8
    V1_FOOTER_SIZE       = 40
    V2_FOOTER_SIZE       = 64
    FOOTER_SIZE          = V2_FOOTER_SIZE
    V1_ENTRY_HEADER_SIZE =    9 # flags (1) + key_len (4) + val_len (4)
    V2_ENTRY_HEADER_SIZE =   17 # flags (1) + seq (8) + key_len (4) + val_len (4)
    V2_BLOCK_HEADER_SIZE =    9 # compression (1) + uncompressed_size (4) + crc32 (4)
    FLAG_VALUE           = 0_u8
    FLAG_TOMBSTONE       = 1_u8
    DEFAULT_BLOCK_SIZE   = 4096

    @@next_cache_id = Atomic(UInt64).new(1_u64)

    def self.allocate_cache_id : UInt64
      @@next_cache_id.add(1_u64)
    end

    def self.compress_zstd(src : Bytes, level : Int32 = 3) : Bytes
      return Bytes.empty if src.empty?
      bound = LibLsmZstd.compress_bound(src.size.to_u64)
      dst = Bytes.new(bound.to_i32)
      res = LibLsmZstd.compress(dst.to_unsafe.as(Void*), bound, src.to_unsafe.as(Void*), src.size.to_u64, level)
      if LibLsmZstd.is_error(res) != 0_u32
        raise Error.new("Zstd compression failed: #{String.new(LibLsmZstd.get_error_name(res))}")
      end
      dst[0, res.to_i32]
    end

    def self.decompress_zstd(src : Bytes, uncompressed_size : Int32) : Bytes
      return Bytes.empty if uncompressed_size == 0
      raise CorruptionError.new("Invalid uncompressed block size: #{uncompressed_size}") if uncompressed_size < 0
      dst = Bytes.new(uncompressed_size)
      res = LibLsmZstd.decompress(dst.to_unsafe.as(Void*), uncompressed_size.to_u64, src.to_unsafe.as(Void*), src.size.to_u64)
      if LibLsmZstd.is_error(res) != 0_u32
        raise CorruptionError.new("Zstd decompression failed: #{String.new(LibLsmZstd.get_error_name(res))}")
      end
      unless res.to_i32 == uncompressed_size
        raise CorruptionError.new("Zstd decompressed size mismatch: expected #{uncompressed_size}, got #{res}")
      end
      dst
    end

    struct IndexEntry
      getter first_key : Bytes
      getter block_offset : UInt64
      getter block_size : UInt32
      getter entry_count : UInt32

      def initialize(
        @first_key : Bytes,
        @block_offset : UInt64,
        @block_size : UInt32,
        @entry_count : UInt32,
      )
      end
    end

    struct EntryView
      getter key : Bytes
      getter value : Bytes?
      getter seq : UInt64

      def initialize(@key : Bytes, @value : Bytes?, @seq : UInt64 = 0_u64)
      end

      def tombstone? : Bool
        @value.nil?
      end
    end
  end

  alias Sstable = SSTable

  # Streams sorted key-value / tombstone entries to a temporary file, builds
  # per-block checksummed (and optionally Zstd-compressed) data blocks,
  # sparse block index, `BloomFilter`, and range tombstone block, writes the
  # checksummed v2 footer, atomically renames into place, and fsyncs the parent
  # directory on `#finish`.
  class SSTableWriter
    getter path : String
    getter entry_count : UInt64 = 0_u64
    getter max_seq : UInt64 = 0_u64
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
    @block_pos : Int32 = 0
    @block_first_key : Bytes? = nil
    @block_entry_count = 0_u32
    @last_key_buf = Bytes.new(256)
    @last_key_len = -1
    @last_seq : UInt64 = 0_u64
    @bytes_written = 0_u64
    @finished = false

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
      @block_buf = Bytes.new(@block_size + 512)
      @file = File.open(@tmp_path, "wb")
      @file.buffer_size = 65536

      begin
        header = uninitialized UInt8[SSTable::HEADER_SIZE]
        SSTable::MAGIC.copy_to(header.to_slice)
        IO::ByteFormat::LittleEndian.encode(SSTable::FORMAT_VERSION_V2, header.to_slice[4, 4])
        @file.write(header.to_slice)
        @bytes_written = SSTable::HEADER_SIZE.to_u64
      rescue ex
        cleanup_tmp
        raise ex
      end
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
      if !same_key && @block_entry_count > 0 && @block_pos >= @block_size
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
        first_copy = Bytes.new(key.size)
        key.copy_to(first_copy) unless key.empty?
        @block_first_key = first_copy
      end

      flags = value.nil? ? SSTable::FLAG_TOMBSTONE : SSTable::FLAG_VALUE
      val_bytes = value || Bytes.empty
      entry_len = SSTable::V2_ENTRY_HEADER_SIZE + key.size + val_bytes.size
      needed = @block_pos + entry_len
      if needed > @block_buf.size
        new_cap = @block_buf.size * 2
        new_cap = needed if new_cap < needed
        nb = Bytes.new(new_cap)
        nb.to_unsafe.copy_from(@block_buf.to_unsafe, @block_pos) if @block_pos > 0
        @block_buf = nb
      end

      bptr = @block_buf.to_unsafe + @block_pos
      bptr[0] = flags
      IO::ByteFormat::LittleEndian.encode(seq, Slice.new(bptr + 1, 8))
      IO::ByteFormat::LittleEndian.encode(key.size.to_u32, Slice.new(bptr + 9, 4))
      IO::ByteFormat::LittleEndian.encode(val_bytes.size.to_u32, Slice.new(bptr + 13, 4))
      (bptr + SSTable::V2_ENTRY_HEADER_SIZE).copy_from(key.to_unsafe, key.size) unless key.empty?
      (bptr + SSTable::V2_ENTRY_HEADER_SIZE + key.size).copy_from(val_bytes.to_unsafe, val_bytes.size) unless val_bytes.empty?
      @block_pos += entry_len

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
      end
    end

    def abort : Nil
      return if @finished
      @finished = true
      cleanup_tmp
    end

    private def flush_block : Nil
      block_offset = @bytes_written
      raw_bytes = Slice.new(@block_buf.to_unsafe, @block_pos)
      uncompressed_size = @block_pos.to_u32

      codec = Compression::None
      payload = raw_bytes
      if @compression.zstd? && raw_bytes.size > 0
        compressed = SSTable.compress_zstd(raw_bytes, @zstd_level)
        if compressed.size < raw_bytes.size
          codec = Compression::Zstd
          payload = compressed
        end
      end

      hdr = uninitialized UInt8[SSTable::V2_BLOCK_HEADER_SIZE]
      hslice = hdr.to_slice
      hslice[0] = codec.value
      IO::ByteFormat::LittleEndian.encode(uncompressed_size, hslice[1, 4])

      crc = Digest::CRC32.initial
      crc = Digest::CRC32.update(hslice[0, 5], crc)
      crc = Digest::CRC32.update(payload, crc) unless payload.empty?
      IO::ByteFormat::LittleEndian.encode(crc, hslice[5, 4])

      @file.write(hslice)
      @file.write(payload) unless payload.empty?

      total_block_size = SSTable::V2_BLOCK_HEADER_SIZE + payload.size
      @bytes_written += total_block_size.to_u64

      @index << SSTable::IndexEntry.new(
        first_key: @block_first_key.not_nil!,
        block_offset: block_offset,
        block_size: total_block_size.to_u32,
        entry_count: @block_entry_count,
      )

      @block_pos = 0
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
    @block_idx : Int32 = -1
    @block_bytes : Bytes = Bytes.empty
    @entry_offsets = [] of Int32
    @entry_idx : Int32 = -1
    @cur_key : Bytes = Bytes.empty
    @cur_val : Bytes? = nil
    @cur_seq : UInt64 = 0_u64
    @valid : Bool = false
    @closed : Bool = false

    def initialize(@reader : SSTableReader)
      @reader.acquire_reader!
    end

    def finalize : Nil
      close
    end

    def valid? : Bool
      @valid && !@closed
    end

    def key : Bytes
      raise Error.new("SSTableIterator is not positioned at a valid entry") unless valid?
      @cur_key
    end

    def value : Bytes?
      raise Error.new("SSTableIterator is not positioned at a valid entry") unless valid?
      @cur_val
    end

    def seq : UInt64
      raise Error.new("SSTableIterator is not positioned at a valid entry") unless valid?
      @cur_seq
    end

    def seek_to_first : Nil
      ensure_open!
      if @reader.block_count == 0
        @valid = false
        return
      end
      load_block(0)
      if @entry_offsets.empty?
        @valid = false
      else
        position_at(0)
      end
    end

    def seek_to_last : Nil
      ensure_open!
      cnt = @reader.block_count
      if cnt == 0
        @valid = false
        return
      end
      load_block(cnt - 1)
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
        load_block(bidx)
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
        load_block(bidx)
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

    def next : Nil
      ensure_open!
      return unless @valid
      next_idx = @entry_idx + 1
      if next_idx < @entry_offsets.size
        position_at(next_idx)
      elsif @block_idx + 1 < @reader.block_count
        load_block(@block_idx + 1)
        if @entry_offsets.empty?
          @valid = false
        else
          position_at(0)
        end
      else
        @valid = false
      end
    end

    def prev : Nil
      ensure_open!
      return unless @valid
      prev_idx = @entry_idx - 1
      if prev_idx >= 0
        position_at(prev_idx)
      elsif @block_idx > 0
        load_block(@block_idx - 1)
        if @entry_offsets.empty?
          @valid = false
        else
          position_at(@entry_offsets.size - 1)
        end
      else
        @valid = false
      end
    end

    def close : Nil
      return if @closed
      @closed = true
      @valid = false
      @block_bytes = Bytes.empty
      @entry_offsets.clear
      @reader.release_reader!
    end

    private def ensure_open! : Nil
      raise Error.new("SSTableIterator is closed") if @closed
    end

    private def load_block(bidx : Int32) : Nil
      return if @block_idx == bidx && !@entry_offsets.empty?
      @block_idx = bidx
      @block_bytes = @reader.read_verified_block_by_index(bidx)
      @entry_offsets.clear
      @reader.parse_block_offsets(@block_bytes, @reader.index_entry(bidx).entry_count, @entry_offsets)
    end

    private def position_at(idx : Int32) : Nil
      @entry_idx = idx
      off = @entry_offsets[idx]
      @cur_key, @cur_val, @cur_seq = @reader.decode_entry_at(@block_bytes, off)
      @valid = true
    end
  end

  # Thread-safe immutable SSTable reader using 64-bit-safe mmap / pread access,
  # per-block IEEE CRC32 verification, optional Zstd decompression, shared
  # `BlockCache`, reference-counted safe `munmap`, min/max key bounds pruning,
  # Bloom filter rejection, and backward-compatible v1 + v2 format support.
  class SSTableReader
    getter path : String
    getter entry_count : UInt64
    getter file_size : Int64
    getter format_version : UInt32
    getter max_seq : UInt64
    getter bloom_filter : BloomFilter
    getter range_tombstones : Array(RangeTombstone)
    getter first_key : Bytes
    getter last_key : Bytes
    getter cache_id : UInt64

    @file : File
    @index : Array(SSTable::IndexEntry)
    @block_cache : BlockCache?
    @mmap_ptr : Pointer(UInt8) = Pointer(UInt8).null
    @mmap_size : LibC::SizeT = 0_u64
    @io_mutex = Sync::Mutex.new
    @state_mutex = Sync::Mutex.new
    @active_readers : Int32 = 0
    @close_requested : Bool = false
    @resources_freed : Bool = false
    @unlink_on_free : Bool = false

    def self.open(path : String, block_cache : BlockCache? = nil) : SSTableReader
      new(path, block_cache: block_cache)
    end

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
    end

    def finalize : Nil
      unless @resources_freed
        @resources_freed = true
        unmap_internal!
        @file.close rescue nil
      end
    end

    def closed? : Bool
      @state_mutex.synchronize { @close_requested }
    end

    def block_count : Int32
      @index.size
    end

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

    # Point lookup reusing precomputed Bloom filter hashes `(h1, h2)`.
    protected def get_with_hashes(key : Bytes, h1 : UInt64, h2 : UInt64) : {Bool, Bytes?}
      found, val, _seq = get_at_with_hashes(key, h1, h2, UInt64::MAX)
      {found, val}
    end

    protected def get_at_with_hashes(key : Bytes, h1 : UInt64, h2 : UInt64, read_seq : UInt64 = UInt64::MAX) : {Bool, Bytes?, UInt64}
      with_reader_pin do
        return {false, nil, 0_u64} if @index.empty?
        return {false, nil, 0_u64} if Lsm.compare_bytes(key, @first_key) < 0 || Lsm.compare_bytes(key, @last_key) > 0
        return {false, nil, 0_u64} unless @bloom_filter.might_contain_hashes?(h1, h2)

        lookup_in_blocks(key, read_seq)
      end
    end

    # Fast path for `Lsm::Engine` which already holds the engine lock (preventing
    # concurrent close/unmap) and has already verified `key_in_range?(key)`.
    protected def get_at_with_hashes_fast(key : Bytes, h1 : UInt64, h2 : UInt64, read_seq : UInt64 = UInt64::MAX) : {Bool, Bytes?, UInt64}
      return {false, nil, 0_u64} unless @bloom_filter.might_contain_hashes?(h1, h2)
      lookup_in_blocks(key, read_seq)
    end

    # Creates a lazy block-at-a-time streaming iterator over this SSTable.
    def iterator : SSTableIterator
      SSTableIterator.new(self)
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

    # Fast zero-virtual-dispatch streaming scan for single-SSTable iterators
    # (caller must hold a reader pin). Yields live `{key_slice, val_slice}`
    # visible at `read_seq`, deduplicating MVCC versions and skipping tombstones.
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
            min_l = klen < sk_len ? klen : sk_len
            scmp = min_l > 0 ? kptr.memcmp(sk_ptr, min_l) : 0
            scmp = klen <=> sk_len if scmp == 0
            if scmp < 0
              offset = next_off
              i += 1_u32
              next
            end
            check_start = false
          end

          if has_end
            min_l = klen < ek_len ? klen : ek_len
            ecmp = min_l > 0 ? kptr.memcmp(ek_ptr, min_l) : 0
            ecmp = klen <=> ek_len if ecmp == 0
            if end_inclusive ? ecmp > 0 : ecmp >= 0
              done = true
              break
            end
          end

          if has_last && klen == last_klen && (klen == 0 || kptr.memcmp(last_kptr, klen) == 0)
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

    protected def acquire_reader! : Nil
      @state_mutex.synchronize do
        raise Error.new("SSTableReader is closed") if @close_requested || @resources_freed
        @active_readers += 1
      end
    end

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

    protected def index_entry(idx : Int32) : SSTable::IndexEntry
      @index[idx]
    end

    protected def find_block_for_key_internal(key : Bytes) : Int32
      find_block_for_key(key)
    end

    protected def read_verified_block_by_index(idx : Int32) : Bytes
      read_verified_block_unlocked(@index[idx])
    end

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

    protected def decode_entry_at(block_bytes : Bytes, offset : Int32) : {Bytes, Bytes?, UInt64}
      k, v, seq, _ = decode_entry_and_advance(block_bytes, offset)
      {k, v, seq}
    end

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

      meta = @index[block_idx]
      block_bytes = read_verified_block_unlocked(meta)
      scan_block_bytes(block_bytes, meta.entry_count, key, read_seq)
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

    private def decode_v2_block(raw : Bytes) : Bytes
      if raw.size < SSTable::V2_BLOCK_HEADER_SIZE
        raise CorruptionError.new("Corrupted SSTable #{@path}: truncated v2 block header (#{raw.size} bytes)")
      end
      codec_byte = raw[0]
      codec = Compression.from_value?(codec_byte) || raise CorruptionError.new("Unknown SSTable block compression codec #{codec_byte} in #{@path}")
      uncompressed_size = IO::ByteFormat::LittleEndian.decode(UInt32, raw[1, 4]).to_i32
      stored_crc = IO::ByteFormat::LittleEndian.decode(UInt32, raw[5, 4])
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
        copy_slice(payload)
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
    private def find_block_for_key(key : Bytes) : Int32
      return -1 if @index.empty?
      idx_ptr = @index.to_unsafe
      return -1 if Lsm.compare_bytes(key, idx_ptr[0].first_key) < 0

      lo = 0
      hi = @index.size - 1
      ans = 0
      while lo <= hi
        mid = lo + ((hi - lo) >> 1)
        cmp = Lsm.compare_bytes(idx_ptr[mid].first_key, key)
        if cmp <= 0
          ans = mid
          lo = mid + 1
        else
          hi = mid - 1
        end
      end
      ans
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
      dst = Bytes.new(src.size)
      src.copy_to(dst)
      dst
    end
  end
end
