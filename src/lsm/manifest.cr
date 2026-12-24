require "digest/crc32"
require "json"
require "./errors"

module Lsm
  # Durably flushes a directory's metadata entries (`fsync(2)` on directory FD)
  # so atomic `rename(2)` / `unlink(2)` operations survive power loss.
  def self.fsync_dir(dir_path : String) : Nil
    {% if flag?(:unix) %}
      dir = dir_path.empty? ? "." : dir_path
      fd = LibC.open(dir, LibC::O_RDONLY)
      return if fd < 0
      begin
        LibC.fsync(fd)
      ensure
        LibC.close(fd)
      end
    {% end %}
  end

  # Atomic versioned `MANIFEST` + `CURRENT` metadata store guaranteeing crash-safe
  # flush and compaction transitions with zero deleted-key resurrection.
  #
  # On-disk format of `MANIFEST-NNNNNN`:
  # ```
  # [magic: "LMAN" (4 bytes)]
  # [version: UInt32 LE (1)]
  # [payload_len: UInt32 LE]
  # [json_payload: Bytes[payload_len]]
  # [crc32: UInt32 LE]  # IEEE CRC32 over magic + version + payload_len + json_payload
  # ```
  module Manifest
    # Four-byte magic header (`"LMAN"`) identifying manifest files.
    MAGIC = "LMAN".to_slice

    # Current on-disk manifest binary format version.
    FORMAT_VERSION = 1_u32

    # Byte size of the manifest header (`magic` + `version` + `payload_len`).
    HEADER_SIZE = 12

    # Byte size of the trailing IEEE CRC32 checksum.
    TRAILER_SIZE = 4

    # Pointer file name recording the active `MANIFEST-NNNNNN` file.
    CURRENT_FILENAME = "CURRENT"

    # Filename prefix for versioned manifest snapshots.
    MANIFEST_PREFIX = "MANIFEST-"

    # Metadata entry describing a single live SSTable committed in a `Manifest::State`.
    struct TableMeta
      include JSON::Serializable

      # Unique monotonic numeric identifier of the SSTable.
      getter id : UInt64

      # LSM level containing this SSTable (`0` for L0, `1` for L1, etc.).
      getter level : Int32

      # Basename of the `.sst` file within the engine directory.
      getter file_name : String

      # On-disk size of the SSTable file in bytes.
      getter file_size : Int64

      # Highest MVCC sequence number stored in this SSTable.
      getter max_seq : UInt64

      # Creates a new `TableMeta` descriptor.
      def initialize(
        @id : UInt64,
        @level : Int32,
        @file_name : String,
        @file_size : Int64 = 0_i64,
        @max_seq : UInt64 = 0_u64,
      )
      end
    end

    # Complete committed database metadata snapshot persisted in a `MANIFEST-NNNNNN` file.
    struct State
      include JSON::Serializable

      # Monotonic manifest generation number.
      getter manifest_number : UInt64

      # Next SSTable ID to allocate on the subsequent flush or compaction.
      getter next_sst_id : UInt64

      # Highest sequence number committed at the time of this manifest snapshot.
      getter last_seq : UInt64

      # All live SSTables belonging to this committed database state.
      getter tables : Array(TableMeta)

      # Creates a new `State` snapshot.
      def initialize(
        @manifest_number : UInt64,
        @next_sst_id : UInt64,
        @last_seq : UInt64,
        @tables : Array(TableMeta),
      )
      end
    end

    # Formats the manifest filename for `manifest_number` (e.g. `"MANIFEST-000001"`).
    def self.manifest_filename(manifest_number : UInt64) : String
      sprintf("%s%06d", MANIFEST_PREFIX, manifest_number)
    end

    # Returns the full path to the `CURRENT` pointer file inside `dir`.
    def self.current_path(dir : String) : String
      File.join(dir, CURRENT_FILENAME)
    end

    # Returns `true` if `dir` already contains a `CURRENT` manifest pointer file.
    def self.exists?(dir : String) : Bool
      File.exists?(current_path(dir))
    end

    # Atomically commits `state` to a new versioned `MANIFEST-NNNNNN` file,
    # fsyncs it, atomically updates `CURRENT`, fsyncs `dir`, and cleans up
    # superseded `MANIFEST-*` files.
    def self.commit(dir : String, state : State, fsync : Bool = true) : String
      fname = manifest_filename(state.manifest_number)
      manifest_path = File.join(dir, fname)
      manifest_tmp = "#{manifest_path}.tmp"

      payload = state.to_json.to_slice
      buf = Bytes.new(HEADER_SIZE + payload.size + TRAILER_SIZE)
      MAGIC.copy_to(buf)
      IO::ByteFormat::LittleEndian.encode(FORMAT_VERSION, buf[4, 4])
      IO::ByteFormat::LittleEndian.encode(payload.size.to_u32, buf[8, 4])
      payload.copy_to(buf + HEADER_SIZE) unless payload.empty?
      crc = Digest::CRC32.checksum(buf[0, HEADER_SIZE + payload.size])
      IO::ByteFormat::LittleEndian.encode(crc, buf[HEADER_SIZE + payload.size, TRAILER_SIZE])

      begin
        File.open(manifest_tmp, "wb") do |f|
          f.write(buf)
          f.flush
          f.fsync if fsync
        end
        File.rename(manifest_tmp, manifest_path)
      rescue ex
        File.delete?(manifest_tmp)
        raise ex
      end

      cur_path = current_path(dir)
      cur_tmp = "#{cur_path}.tmp"
      begin
        File.open(cur_tmp, "wb") do |f|
          f.print(fname)
          f.print('\n')
          f.flush
          f.fsync if fsync
        end
        File.rename(cur_tmp, cur_path)
      rescue ex
        File.delete?(cur_tmp)
        raise ex
      end

      Lsm.fsync_dir(dir) if fsync

      # Clean up superseded MANIFEST-* files (best-effort)
      Dir.each_child(dir) do |child|
        if child.starts_with?(MANIFEST_PREFIX) && child != fname
          File.delete?(File.join(dir, child))
        end
      end

      manifest_path
    end

    # Loads the committed `State` pointed to by `CURRENT`, or returns `nil`
    # if `CURRENT` does not exist (legacy pre-MANIFEST directory).
    def self.load(dir : String) : State?
      cur_path = current_path(dir)
      return nil unless File.exists?(cur_path)

      target_name = File.read(cur_path).strip
      if target_name.empty? || target_name.includes?('/') || target_name.includes?('\\')
        raise CorruptionError.new("Corrupted CURRENT file in #{dir.inspect}: #{target_name.inspect}")
      end

      manifest_path = File.join(dir, target_name)
      unless File.exists?(manifest_path)
        raise CorruptionError.new("CURRENT points to missing manifest #{manifest_path.inspect}")
      end

      raw = File.read(manifest_path).to_slice
      min_len = HEADER_SIZE + TRAILER_SIZE
      if raw.size < min_len
        raise CorruptionError.new("Truncated MANIFEST #{manifest_path.inspect} (#{raw.size} bytes)")
      end

      unless raw[0, 4] == MAGIC
        raise CorruptionError.new("Invalid MANIFEST magic in #{manifest_path.inspect}")
      end
      version = IO::ByteFormat::LittleEndian.decode(UInt32, raw[4, 4])
      unless version == FORMAT_VERSION
        raise CorruptionError.new("Unsupported MANIFEST version #{version} in #{manifest_path.inspect}")
      end

      payload_len = IO::ByteFormat::LittleEndian.decode(UInt32, raw[8, 4]).to_i32
      expected_total = HEADER_SIZE + payload_len + TRAILER_SIZE
      if raw.size != expected_total
        raise CorruptionError.new("Corrupted MANIFEST length in #{manifest_path.inspect}: expected #{expected_total}, got #{raw.size}")
      end

      stored_crc = IO::ByteFormat::LittleEndian.decode(UInt32, raw[HEADER_SIZE + payload_len, TRAILER_SIZE])
      computed_crc = Digest::CRC32.checksum(raw[0, HEADER_SIZE + payload_len])
      unless stored_crc == computed_crc
        raise CorruptionError.new("Corrupted MANIFEST CRC32 in #{manifest_path.inspect}")
      end

      State.from_json(String.new(raw[HEADER_SIZE, payload_len]))
    rescue ex : JSON::ParseException
      raise CorruptionError.new("Corrupted MANIFEST JSON in #{dir.inspect}: #{ex.message}", cause: ex)
    end
  end
end
