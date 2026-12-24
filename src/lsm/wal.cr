require "digest/crc32"
require "sync"
{% if flag?(:unix) %}
  require "c/sys/mman"
  require "c/unistd"

  lib LibC
    {% if flag?(:darwin) || flag?(:freebsd) || flag?(:openbsd) || flag?(:netbsd) %}
      MS_SYNC = 0x0010
    {% else %}
      MS_SYNC = 4
    {% end %}
    fun msync(addr : Void*, len : SizeT, flags : Int) : Int
    fun getpagesize : Int
  end
{% end %}
require "./errors"

module Lsm
  # Append-only Write-Ahead Log (WAL) providing crash durability for `Lsm::Engine`.
  #
  # On-disk record layout (little-endian):
  # ```
  # [op : UInt8 (Put=1 | Delete=2 | DeleteRange=3 | Batch=4)]
  # [key_len : UInt32]
  # [val_len : UInt32]
  # [key : Bytes[key_len]]
  # [val : Bytes[val_len]]
  # [crc32 : UInt32]  # IEEE CRC32 over op + key_len + val_len + key + val
  # ```
  #
  # Crash recovery (`#replay`) validates every record's framing and CRC32 and
  # stops gracefully at any torn or corrupted tail record.
  #
  # On Unix systems, writes directly into a `MAP_SHARED` memory-mapped region
  # (zero-sentinel terminated), flushing dirty mapped pages with page-aligned
  # `msync(MS_SYNC)` before `fsync(2)` when durable sync is requested, and
  # cleanly truncating the file on reset (`#truncate`) and `#close`.
  #
  # ```
  # wal = Lsm::WriteAheadLog.new("/tmp/example.wal", fsync: true)
  # wal.append_put("k1".to_slice, "v1".to_slice)
  # wal.append_delete("k2".to_slice)
  # wal.close
  #
  # entries = Lsm::WriteAheadLog.replay("/tmp/example.wal")
  # entries.size # => 2
  # ```
  class WriteAheadLog
    # Record operation discriminant stored in each WAL record header.
    enum Op : UInt8
      # Point key-value insertion or overwrite.
      Put = 1

      # Point key deletion (tombstone).
      Delete = 2

      # Half-open range deletion `[start_key, end_key)`.
      DeleteRange = 3

      # Atomic encoded `WriteBatch` payload.
      Batch = 4
    end

    # Decoded WAL record returned by `WriteAheadLog.replay`.
    struct Entry
      # Operation type of this WAL record.
      getter op : Op

      # Record key (or range start key for `Op::DeleteRange`; empty for `Op::Batch`).
      getter key : Bytes

      # Record value (or range end key for `Op::DeleteRange`, encoded batch for `Op::Batch`, empty for `Op::Delete`).
      getter value : Bytes

      # Creates a new decoded WAL `Entry`.
      def initialize(@op : Op, @key : Bytes, @value : Bytes)
      end

      # Returns `true` if this entry is a `Put` record.
      def put? : Bool
        @op.put?
      end

      # Returns `true` if this entry is a `Delete` record.
      def delete? : Bool
        @op.delete?
      end

      # Returns `true` if this entry is a `DeleteRange` record.
      def delete_range? : Bool
        @op.delete_range?
      end

      # Returns `true` if this entry is an atomic `Batch` record.
      def batch? : Bool
        @op.batch?
      end
    end

    # Fixed byte size of a WAL record header (`op` + `key_len` + `val_len`).
    HEADER_SIZE = 9

    # Fixed byte size of the trailing IEEE CRC32 checksum on each WAL record.
    TRAILER_SIZE = 4

    # :nodoc:
    MMAP_INIT_SIZE = 262_144_i64

    # Filesystem path of the WAL file.
    getter path : String

    # Returns `true` if every append calls `msync(MS_SYNC)` and `fsync`.
    getter? fsync : Bool

    # Returns `true` after `#close` has been called.
    getter? closed : Bool = false

    @file : File
    @mutex = Sync::Mutex.new
    @write_buf : Bytes = Bytes.new(4096)
    @write_pos : Int64 = 0_i64
    @mmap_ptr : Pointer(UInt8) = Pointer(UInt8).null
    @mmap_size : Int64 = 0_i64
    @page_size : Int64 = 4096_i64

    # Opens (or creates) a WAL file at `path` positioned at EOF for appending.
    # When `fsync` is `true`, each write flushes dirty mapped pages via
    # `msync(MS_SYNC)` and calls `fsync(2)` on the file descriptor.
    def initialize(@path : String, @fsync : Bool = false)
      parent = File.dirname(@path)
      Dir.mkdir_p(parent) unless parent.empty? || Dir.exists?(parent)
      @file = File.open(@path, "a+")
      @file.sync = true
      @write_pos = @file.size.to_i64
      @file.seek(@write_pos, IO::Seek::Set)
      {% if flag?(:unix) %}
        ps = LibC.getpagesize.to_i64
        @page_size = ps if ps > 0
      {% end %}
    end

    # :nodoc:
    def finalize : Nil
      unmap_only!
    end

    # Appends a `Put` record to the WAL.
    def append_put(key : Bytes, value : Bytes) : Nil
      append(Op::Put, key, value)
    end

    # Appends a `Delete` (tombstone) record to the WAL.
    def append_delete(key : Bytes) : Nil
      append(Op::Delete, key, Bytes.empty)
    end

    # Appends a `DeleteRange` (`[start_key, end_key)`) tombstone record to the WAL.
    def append_delete_range(start_key : Bytes, end_key : Bytes) : Nil
      append(Op::DeleteRange, start_key, end_key)
    end

    # Appends an atomic `Batch` payload record to the WAL.
    def append_batch(payload : Bytes) : Nil
      append(Op::Batch, Bytes.empty, payload)
    end

    # Appends a framed, CRC32-checksummed record to the WAL in a single write.
    def append(op : Op, key : Bytes, value : Bytes = Bytes.empty) : Nil
      @mutex.synchronize do
        append_unlocked(op, key, value)
      end
    end

    # :nodoc:
    protected def append_unlocked(op : Op, key : Bytes, value : Bytes = Bytes.empty) : Nil
      raise Error.new("WriteAheadLog is closed") if @closed

      val_slice = op.delete? ? Bytes.empty : value
      payload_len = HEADER_SIZE + key.size + val_slice.size
      total_len = payload_len + TRAILER_SIZE

      {% if flag?(:unix) %}
        # Keep 1 trailing zero byte as EOF sentinel (`op = 0`) after the record.
        needed = @write_pos + total_len.to_i64 + 1_i64
        if @mmap_ptr.null? || needed > @mmap_size
          grow_mmap(needed)
        end

        unless @mmap_ptr.null?
          start_offset = @write_pos
          ptr = @mmap_ptr + start_offset
          ptr[0] = op.value
          {% if flag?(:big_endian) %}
            IO::ByteFormat::LittleEndian.encode(key.size.to_u32, Slice.new(ptr + 1, 4))
            IO::ByteFormat::LittleEndian.encode(val_slice.size.to_u32, Slice.new(ptr + 5, 4))
          {% else %}
            (ptr + 1).as(Pointer(UInt32)).value = key.size.to_u32
            (ptr + 5).as(Pointer(UInt32)).value = val_slice.size.to_u32
          {% end %}

          (ptr + HEADER_SIZE).copy_from(key.to_unsafe, key.size) unless key.empty?
          (ptr + HEADER_SIZE + key.size).copy_from(val_slice.to_unsafe, val_slice.size) unless val_slice.empty?

          crc = Digest::CRC32.checksum(Slice.new(ptr, payload_len))
          {% if flag?(:big_endian) %}
            IO::ByteFormat::LittleEndian.encode(crc, Slice.new(ptr + payload_len, TRAILER_SIZE))
          {% else %}
            (ptr + payload_len).as(Pointer(UInt32)).value = crc
          {% end %}

          # Write EOF sentinel byte so crash recovery stops cleanly right after this record
          ptr[total_len] = 0_u8
          @write_pos += total_len.to_i64

          if @fsync
            msync_range!(start_offset, total_len.to_i64 + 1_i64)
            @file.fsync
          end
          return
        end
      {% end %}

      # Fallback path when mmap is unavailable
      if total_len > @write_buf.size
        new_cap = @write_buf.size * 2
        new_cap = total_len if new_cap < total_len
        @write_buf = Bytes.new(new_cap)
      end

      ptr = @write_buf.to_unsafe
      ptr[0] = op.value
      {% if flag?(:big_endian) %}
        IO::ByteFormat::LittleEndian.encode(key.size.to_u32, @write_buf[1, 4])
        IO::ByteFormat::LittleEndian.encode(val_slice.size.to_u32, @write_buf[5, 4])
      {% else %}
        (ptr + 1).as(Pointer(UInt32)).value = key.size.to_u32
        (ptr + 5).as(Pointer(UInt32)).value = val_slice.size.to_u32
      {% end %}

      (ptr + HEADER_SIZE).copy_from(key.to_unsafe, key.size) unless key.empty?
      (ptr + HEADER_SIZE + key.size).copy_from(val_slice.to_unsafe, val_slice.size) unless val_slice.empty?

      crc = Digest::CRC32.checksum(Slice.new(ptr, payload_len))
      {% if flag?(:big_endian) %}
        IO::ByteFormat::LittleEndian.encode(crc, @write_buf[payload_len, TRAILER_SIZE])
      {% else %}
        (ptr + payload_len).as(Pointer(UInt32)).value = crc
      {% end %}

      @file.write(Slice.new(ptr, total_len))
      @write_pos += total_len.to_i64
      @file.fsync if @fsync
    end

    # Flushes mapped pages (`msync(MS_SYNC)`) and fsyncs the underlying WAL file.
    def sync : Nil
      @mutex.synchronize do
        return if @closed
        msync_all!
        @file.flush
        @file.fsync
      end
    end

    # Returns the current WAL logical size in bytes.
    def size : Int64
      @mutex.synchronize do
        return 0_i64 if @closed
        @write_pos
      end
    end

    # Truncates and zeros the WAL to zero bytes (called after a durable MemTable flush).
    def truncate : Nil
      @mutex.synchronize do
        truncate_unlocked
      end
    end

    # :nodoc:
    protected def truncate_unlocked : Nil
      raise Error.new("WriteAheadLog is closed") if @closed
      unless @mmap_ptr.null?
        # Zero sentinel, msync, unmap, and truly truncate the underlying file to 0
        # so no stale bytes remain on disk after reset.
        @mmap_ptr[0] = 0_u8
        msync_range!(0_i64, 1_i64) if @fsync
        unmap_only!
      end
      @file.truncate(0)
      @file.seek(0, IO::Seek::Set)
      @write_pos = 0_i64
      @file.fsync if @fsync
    end

    # Closes the WAL idempotently, msyncing and truncating any pre-extended mmap
    # tail to the exact logical `@write_pos`.
    def close : Nil
      @mutex.synchronize do
        return if @closed
        @closed = true
        was_mapped = !@mmap_ptr.null?
        msync_all! if was_mapped && @fsync
        unmap_only!
        if was_mapped
          @file.truncate(@write_pos)
        end
        @file.flush
        @file.fsync if @fsync
        @file.close
      end
    end

    private def msync_range!(offset : Int64, length : Int64) : Nil
      {% if flag?(:unix) %}
        return if @mmap_ptr.null? || length <= 0_i64
        aligned_start = (offset // @page_size) * @page_size
        end_pos = Math.min(offset + length, @mmap_size)
        sync_len = end_pos - aligned_start
        return if sync_len <= 0_i64
        LibC.msync((@mmap_ptr + aligned_start).as(Void*), sync_len.to_u64, LibC::MS_SYNC)
      {% end %}
    end

    private def msync_all! : Nil
      {% if flag?(:unix) %}
        return if @mmap_ptr.null?
        len = Math.min(@write_pos + 1_i64, @mmap_size)
        return if len <= 0_i64
        LibC.msync(@mmap_ptr.as(Void*), len.to_u64, LibC::MS_SYNC)
      {% end %}
    end

    private def grow_mmap(needed : Int64) : Nil
      {% if flag?(:unix) %}
        new_size = @mmap_size == 0_i64 ? MMAP_INIT_SIZE : @mmap_size * 2_i64
        while new_size < needed
          new_size *= 2_i64
        end

        msync_all! if !@mmap_ptr.null? && @fsync
        unmap_only!
        @file.truncate(new_size)
        mapped = LibC.mmap(
          Pointer(Void).null,
          new_size.to_u64,
          LibC::PROT_READ | LibC::PROT_WRITE,
          LibC::MAP_SHARED,
          @file.fd,
          0,
        )
        if mapped != LibC::MAP_FAILED
          @mmap_ptr = mapped.as(Pointer(UInt8))
          @mmap_size = new_size
          @mmap_ptr[@write_pos] = 0_u8 if @write_pos < new_size
        else
          # Fallback to file I/O: restore exact file size
          @file.truncate(@write_pos)
          @file.seek(@write_pos, IO::Seek::Set)
        end
      {% end %}
    end

    private def unmap_only! : Nil
      {% if flag?(:unix) %}
        unless @mmap_ptr.null?
          LibC.munmap(@mmap_ptr.as(Pointer(Void)), @mmap_size.to_u64)
          @mmap_ptr = Pointer(UInt8).null
          @mmap_size = 0_i64
        end
      {% end %}
    end

    # Replays all valid records from `path`, stopping gracefully at any torn or
    # corrupted tail record. When `repair` is true, truncates any torn tail
    # bytes after the last valid record so future appends remain cleanly aligned.
    def self.replay(path : String, repair : Bool = false, & : Entry ->) : Int64
      return 0_i64 unless File.exists?(path)

      valid_offset = 0_i64
      file_size = File.size(path).to_i64

      File.open(path, "rb") do |file|
        header = Bytes.new(HEADER_SIZE)
        crc_buf = Bytes.new(TRAILER_SIZE)

        while valid_offset < file_size
          remaining = file_size - valid_offset
          break if remaining < HEADER_SIZE + TRAILER_SIZE

          read_bytes = read_exact(file, header)
          break if read_bytes < HEADER_SIZE

          op_byte = header[0]
          op = Op.from_value?(op_byte)
          break unless op

          key_len = IO::ByteFormat::LittleEndian.decode(UInt32, header[1, 4]).to_i64
          val_len = IO::ByteFormat::LittleEndian.decode(UInt32, header[5, 4]).to_i64
          break if op.delete? && val_len != 0_i64
          break if op.batch? && key_len != 0_i64

          record_total = HEADER_SIZE.to_i64 + key_len + val_len + TRAILER_SIZE.to_i64
          break if record_total > remaining

          key = Bytes.new(key_len.to_i32)
          if key_len > 0
            break if read_exact(file, key) < key_len
          end

          val = Bytes.new(val_len.to_i32)
          if val_len > 0
            break if read_exact(file, val) < val_len
          end

          break if read_exact(file, crc_buf) < TRAILER_SIZE
          stored_crc = IO::ByteFormat::LittleEndian.decode(UInt32, crc_buf)

          crc = Digest::CRC32.initial
          crc = Digest::CRC32.update(header, crc)
          crc = Digest::CRC32.update(key, crc) unless key.empty?
          crc = Digest::CRC32.update(val, crc) unless val.empty?

          break unless crc == stored_crc

          valid_offset += record_total
          yield Entry.new(op, key, val)
        end
      end

      if repair && valid_offset < file_size
        File.open(path, "r+") do |file|
          file.truncate(valid_offset)
          file.flush
        end
      end

      valid_offset
    end

    # Replays all valid records from `path` into an `Array(Entry)`.
    def self.replay(path : String, repair : Bool = false) : Array(Entry)
      entries = [] of Entry
      replay(path, repair: repair) { |entry| entries << entry }
      entries
    end

    private def self.read_exact(io : IO, buf : Bytes) : Int32
      total = 0
      while total < buf.size
        n = io.read(buf[total, buf.size - total])
        break if n == 0
        total += n
      end
      total
    end
  end

  # Shorthand alias for `WriteAheadLog`.
  alias Wal = WriteAheadLog
end
