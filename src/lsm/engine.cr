require "sync"
require "./errors"
require "./bloom_filter"
require "./block_cache"
require "./manifest"
require "./wal"
require "./sstable"

module Lsm
  # Atomic batch of `put`, `delete`, and `delete_range` mutations committed as
  # a single CRC32-checksummed WAL record and applied atomically to `Engine`.
  #
  # ```
  # batch = Lsm::WriteBatch.new
  # batch.put("user:1".to_slice, "alice".to_slice)
  # batch.delete("user:2".to_slice)
  # batch.delete_range("tmp:0".to_slice, "tmp:9".to_slice)
  # engine.write(batch)
  # ```
  class WriteBatch
    # Operation discriminant encoded for each mutation in a `WriteBatch`.
    enum OpKind : UInt8
      # Point insertion or overwrite.
      Put = 1

      # Point deletion (tombstone).
      Delete = 2

      # Half-open range deletion `[start_key, end_key)`.
      DeleteRange = 3
    end

    # Single decoded operation inside a `WriteBatch`.
    struct Op
      # Operation kind (`Put`, `Delete`, or `DeleteRange`).
      getter kind : OpKind

      # Target key (or range start key for `OpKind::DeleteRange`).
      getter key : Bytes

      # Value bytes (or range end key for `OpKind::DeleteRange`; empty for `OpKind::Delete`).
      getter value : Bytes

      # Creates a new `Op` record.
      def initialize(@kind : OpKind, @key : Bytes, @value : Bytes = Bytes.empty)
      end
    end

    # Byte size of the batch header storing the operation count (`UInt32 LE`).
    HEADER_SIZE = 4

    # Byte size of each per-operation header (`kind` + `key_len` + `val_len`).
    OP_HEADER_SIZE = 9

    # Default initial internal buffer capacity in bytes.
    INITIAL_CAPACITY = 4096

    @buf_ptr : Pointer(UInt8)
    @buf_cap : Int32
    @pos : Int32 = HEADER_SIZE
    @count : Int32 = 0

    # Creates an empty `WriteBatch` with an initial buffer of at least
    # `initial_capacity` bytes (clamped to a minimum of 64 bytes).
    def initialize(initial_capacity : Int32 = INITIAL_CAPACITY)
      cap = initial_capacity < 64 ? 64 : initial_capacity
      @buf_ptr = GC.malloc_atomic(cap.to_u64).as(Pointer(UInt8))
      @buf_cap = cap
    end

    # Appends a key-value insertion/overwrite to the batch and returns `self`.
    def put(key : Bytes, value : Bytes) : self
      append_op(OpKind::Put, key, value)
      self
    end

    # Appends a point deletion tombstone for `key` to the batch and returns `self`.
    def delete(key : Bytes) : self
      append_op(OpKind::Delete, key, Bytes.empty)
      self
    end

    # Appends a half-open range deletion `[start_key, end_key)` to the batch
    # and returns `self`. No-op if `start_key >= end_key`.
    def delete_range(start_key : Bytes, end_key : Bytes) : self
      return self if Lsm.compare_bytes(start_key, end_key) >= 0
      append_op(OpKind::DeleteRange, start_key, end_key)
      self
    end

    # Returns the number of queued operations in the batch.
    def size : Int32
      @count
    end

    # Returns `true` if no operations have been added to the batch.
    def empty? : Bool
      @count == 0
    end

    # Resets the batch to empty while retaining its allocated buffer capacity.
    def clear : Nil
      @pos = HEADER_SIZE
      @count = 0
    end

    # Decodes and returns all queued operations as an `Array(Op)`.
    def ops : Array(Op)
      return [] of Op if @count == 0
      WriteBatch.decode(encoded_slice)
    end

    # :nodoc:
    protected def encoded_slice : Bytes
      ptr = @buf_ptr
      {% if flag?(:big_endian) %}
        IO::ByteFormat::LittleEndian.encode(@count.to_u32, Slice.new(ptr, 4))
      {% else %}
        ptr.as(Pointer(UInt32)).value = @count.to_u32
      {% end %}
      Slice.new(ptr, @pos)
    end

    # :nodoc:
    protected def each_op(& : OpKind, Bytes, Bytes ->) : Nil
      ptr = @buf_ptr
      offset = HEADER_SIZE
      remaining = @count
      while remaining > 0
        kind = OpKind.from_value(ptr[offset])
        klen = decode_u32_le(ptr + offset + 1).to_i32
        vlen = decode_u32_le(ptr + offset + 5).to_i32
        offset += OP_HEADER_SIZE
        key = klen > 0 ? Slice.new(ptr + offset, klen) : Bytes.empty
        offset += klen
        val = vlen > 0 ? Slice.new(ptr + offset, vlen) : Bytes.empty
        offset += vlen
        yield kind, key, val
        remaining -= 1
      end
    end

    @[AlwaysInline]
    private def decode_u32_le(ptr : Pointer(UInt8)) : UInt32
      {% if flag?(:big_endian) %}
        IO::ByteFormat::LittleEndian.decode(UInt32, Slice.new(ptr, 4))
      {% else %}
        ptr.as(Pointer(UInt32)).value
      {% end %}
    end

    # Encodes all batch operations into a compact binary payload for WAL storage.
    def encode : Bytes
      src = encoded_slice
      dst = Bytes.new(src.size)
      src.copy_to(dst)
      dst
    end

    # Decodes a binary payload produced by `#encode` back into an `Array(Op)`.
    # Raises `Lsm::CorruptionError` if the payload is truncated or contains an
    # invalid operation discriminant.
    def self.decode(payload : Bytes) : Array(Op)
      raise CorruptionError.new("Truncated WriteBatch payload") if payload.size < 4
      count = IO::ByteFormat::LittleEndian.decode(UInt32, payload[0, 4]).to_i32
      offset = 4
      result = Array(Op).new(count)
      count.times do
        raise CorruptionError.new("Truncated WriteBatch op header") if offset + 9 > payload.size
        kind = OpKind.from_value?(payload[offset]) || raise CorruptionError.new("Invalid WriteBatch op kind #{payload[offset]}")
        klen = IO::ByteFormat::LittleEndian.decode(UInt32, payload[offset + 1, 4]).to_i32
        vlen = IO::ByteFormat::LittleEndian.decode(UInt32, payload[offset + 5, 4]).to_i32
        offset += 9
        if klen < 0 || vlen < 0 || offset.to_i64 + klen.to_i64 + vlen.to_i64 > payload.size.to_i64
          raise CorruptionError.new("Truncated WriteBatch op payload")
        end
        key = Bytes.new(klen)
        payload[offset, klen].copy_to(key) if klen > 0
        offset += klen
        val = Bytes.new(vlen)
        payload[offset, vlen].copy_to(val) if vlen > 0
        offset += vlen
        result << Op.new(kind, key, val)
      end
      result
    end

    @[AlwaysInline]
    private def append_op(kind : OpKind, key : Bytes, value : Bytes) : Nil
      klen = key.size
      vlen = value.size
      needed = @pos + OP_HEADER_SIZE + klen + vlen
      grow_buffer(needed) if needed > @buf_cap

      ptr = @buf_ptr + @pos
      ptr[0] = kind.value
      {% if flag?(:big_endian) %}
        IO::ByteFormat::LittleEndian.encode(klen.to_u32, Slice.new(ptr + 1, 4))
        IO::ByteFormat::LittleEndian.encode(vlen.to_u32, Slice.new(ptr + 5, 4))
      {% else %}
        (ptr + 1).as(Pointer(UInt32)).value = klen.to_u32
        (ptr + 5).as(Pointer(UInt32)).value = vlen.to_u32
      {% end %}
      (ptr + OP_HEADER_SIZE).copy_from(key.to_unsafe, klen) if klen > 0
      (ptr + OP_HEADER_SIZE + klen).copy_from(value.to_unsafe, vlen) if vlen > 0
      @pos = needed
      @count += 1
    end

    @[NoInline]
    private def grow_buffer(needed : Int32) : Nil
      new_cap = @buf_cap << 2
      while new_cap < needed
        new_cap <<= 1
      end
      @buf_ptr = GC.realloc(@buf_ptr.as(Void*), new_cap.to_u64).as(Pointer(UInt8))
      @buf_cap = new_cap
    end
  end

  # Mutable in-memory write buffer holding recent puts, point tombstones,
  # MVCC version chains (when snapshots are active), and range tombstones
  # before flushing to an immutable `SSTable`.
  #
  # Uses pointer-free packed `UInt64` slab handles (`@key_locs` / `@val_locs`)
  # backed by atomic SOA buffers so Boehm GC scans only O(slabs) pointers
  # instead of O(entries) interior pointers, eliminating GC mark pauses.
  class MemTable
    # Estimated per-entry metadata overhead in bytes counted toward `#byte_size`.
    ENTRY_OVERHEAD = 32_i64

    # :nodoc:
    SLAB_SIZE = 262_144

    # :nodoc:
    INITIAL_CAP = 512

    private LOC_TOMBSTONE = 1_u64 << 63
    private LOC_OVERSIZED = 1_u64 << 62
    private LOC_EMPTY     = 1_u64 << 61
    private LEN_MASK      =  0xFFFFF_u64
    private OFF_SHIFT     =           20
    private OFF_MASK      =  0xFFFFF_u64
    private SLAB_SHIFT    =           40
    private SLAB_MASK     = 0x1FFFFF_u64

    private struct SortEntry
      property p0 : UInt64
      property p1 : UInt64
      property idx : Int32

      def initialize(@p0 : UInt64, @p1 : UInt64, @idx : Int32)
      end
    end

    # Approximate total memory usage of stored entries and tombstones in bytes.
    getter byte_size : Int64 = 0_i64

    # Range tombstones currently buffered in this `MemTable`.
    getter range_tombstones = [] of RangeTombstone

    @key_locs : Pointer(UInt64)
    @val_locs : Pointer(UInt64)
    @seqs : Pointer(UInt64)
    @next_older : Pointer(Int32)
    @len : Int32 = 0
    @cap : Int32 = INITIAL_CAP
    @buckets : Pointer(UInt64) # packed (h32 << 32) | (1-based newest entry idx)
    @bucket_cap : Int32
    @mask : Int32
    @unique_keys : Int32 = 0
    @slabs : Array(Bytes)
    @oversized : Array(Bytes)
    @slab_idx : Int32 = 0
    @slab_pos : Int32 = 0
    @cur_slab_ptr : Pointer(UInt8)
    @min_key_loc : UInt64 = LOC_EMPTY
    @max_key_loc : UInt64 = LOC_EMPTY
    @min_key_ptr : Pointer(UInt8) = Pointer(UInt8).null
    @min_key_len : Int32 = 0
    @max_key_ptr : Pointer(UInt8) = Pointer(UInt8).null
    @max_key_len : Int32 = 0
    @has_bounds : Bool = false
    @is_sorted : Bool = true

    # Creates an empty `MemTable` with a hash table sized to the next power of
    # two `>= initial_buckets`.
    def initialize(initial_buckets : Int32 = 1024)
      cap = 16
      while cap < initial_buckets
        cap <<= 1
      end
      @key_locs = GC.malloc_atomic((INITIAL_CAP * 8).to_u64).as(Pointer(UInt64))
      @val_locs = GC.malloc_atomic((INITIAL_CAP * 8).to_u64).as(Pointer(UInt64))
      @seqs = GC.malloc_atomic((INITIAL_CAP * 8).to_u64).as(Pointer(UInt64))
      @next_older = GC.malloc_atomic((INITIAL_CAP * 4).to_u64).as(Pointer(Int32))
      @buckets = Pointer(UInt64).malloc(cap)
      @bucket_cap = cap
      @mask = cap - 1
      first_slab = alloc_slab
      @slabs = [first_slab]
      @cur_slab_ptr = first_slab.to_unsafe
      @oversized = [] of Bytes
    end

    # Returns the number of buffered point entries (including MVCC versions and tombstones).
    def size : Int32
      @len
    end

    # Returns `true` if the `MemTable` contains no point entries and no range tombstones.
    def empty? : Bool
      @len == 0 && @range_tombstones.empty?
    end

    # :nodoc:
    protected def reserve_additional(add_count : Int32) : Nil
      return if add_count <= 0
      needed = @len + add_count
      grow_entries(needed) if needed > @cap
      target_unique = @unique_keys + add_count
      if target_unique * 10 >= @bucket_cap * 6
        new_cap = @bucket_cap << 1
        while target_unique * 10 >= new_cap * 6
          new_cap <<= 1
        end
        rehash(new_cap)
      end
    end

    # Inserts or updates `key` with `value` at MVCC sequence number `seq`.
    # When `keep_history` is `true` and `seq` advances, older versions are
    # chained for active snapshots instead of overwritten in place.
    def put(key : Bytes, value : Bytes, seq : UInt64 = 0_u64, keep_history : Bool = false) : Nil
      # Fast path for strictly ascending unique inserts (sequential & sorted batch ingestion)
      if @has_bounds && @is_sorted && Lsm.compare_ptr(key.to_unsafe, key.size, @max_key_ptr, @max_key_len) > 0
        h32 = fast_hash(key).to_u32!.to_u64
        bptr = @buckets
        mask = @mask
        slot = (h32 & mask.to_u64).to_i32
        while bptr[slot] != 0_u64
          slot = (slot + 1) & mask
        end
        klen = key.size
        vlen = value.size
        key_loc : UInt64
        val_loc : UInt64
        if klen > 0 && vlen > 0 && @slab_pos + klen + vlen <= SLAB_SIZE
          off = @slab_pos
          dst = @cur_slab_ptr + off
          dst.copy_from(key.to_unsafe, klen)
          (dst + klen).copy_from(value.to_unsafe, vlen)
          @slab_pos = off + klen + vlen
          key_loc = pack_slab_loc(@slab_idx, off, klen)
          val_loc = pack_slab_loc(@slab_idx, off + klen, vlen)
          @max_key_ptr = dst
          @max_key_len = klen
        else
          key_loc = arena_copy_loc(key)
          val_loc = arena_copy_loc(value)
          mk = resolve_bytes(key_loc)
          @max_key_ptr = mk.to_unsafe
          @max_key_len = mk.size
        end
        grow_entries(@len + 1) if @len == @cap
        new_idx = @len
        @key_locs[new_idx] = key_loc
        @val_locs[new_idx] = val_loc
        @seqs[new_idx] = seq
        @next_older[new_idx] = -1
        @len = new_idx + 1
        bptr[slot] = (h32 << 32) | (new_idx + 1).to_u64
        @max_key_loc = key_loc
        @unique_keys += 1
        @byte_size += klen.to_i64 + vlen.to_i64 + ENTRY_OVERHEAD
        if @unique_keys * 10 >= @bucket_cap * 6
          rehash(@bucket_cap << 1)
        end
        return
      end

      h32 = fast_hash(key).to_u32!.to_u64
      slot, existing = find_slot(key, h32)
      if existing >= 0
        if keep_history && seq > 0_u64 && seq > @seqs[existing]
          key_loc = @key_locs[existing]
          val_loc = arena_copy_loc(value)
          grow_entries(@len + 1) if @len == @cap
          new_idx = @len
          @key_locs[new_idx] = key_loc
          @val_locs[new_idx] = val_loc
          @seqs[new_idx] = seq
          @next_older[new_idx] = existing
          @len = new_idx + 1
          @buckets[slot] = (h32 << 32) | (new_idx + 1).to_u64
          @is_sorted = false
          @byte_size += value.size.to_i64 + ENTRY_OVERHEAD
        else
          old_loc = @val_locs[existing]
          old_size = loc_byte_len(old_loc)
          @byte_size -= old_size.to_i64
          new_loc = if (old_loc & (LOC_TOMBSTONE | LOC_OVERSIZED | LOC_EMPTY)) == 0_u64 && value.size <= old_size
                      if value.empty?
                        LOC_EMPTY
                      else
                        sidx = ((old_loc >> SLAB_SHIFT) & SLAB_MASK).to_i32
                        soff = ((old_loc >> OFF_SHIFT) & OFF_MASK).to_i32
                        (@slabs.to_unsafe[sidx].to_unsafe + soff).copy_from(value.to_unsafe, value.size)
                        pack_slab_loc(sidx, soff, value.size)
                      end
                    else
                      arena_copy_loc(value)
                    end
          @val_locs[existing] = new_loc
          @seqs[existing] = seq
          @byte_size += value.size.to_i64
        end
      else
        klen = key.size
        vlen = value.size
        if klen > 0 && vlen > 0 && @slab_pos + klen + vlen <= SLAB_SIZE
          off = @slab_pos
          dst = @cur_slab_ptr + off
          dst.copy_from(key.to_unsafe, klen)
          (dst + klen).copy_from(value.to_unsafe, vlen)
          @slab_pos = off + klen + vlen
          key_loc = pack_slab_loc(@slab_idx, off, klen)
          val_loc = pack_slab_loc(@slab_idx, off + klen, vlen)
        else
          key_loc = arena_copy_loc(key)
          val_loc = arena_copy_loc(value)
        end
        insert_new(slot, h32, key_loc, val_loc, seq)
        @byte_size += klen.to_i64 + vlen.to_i64 + ENTRY_OVERHEAD
      end
    end

    # Records a point deletion tombstone for `key` at MVCC sequence number `seq`.
    # Preserves older versions when `keep_history` is `true`.
    def delete(key : Bytes, seq : UInt64 = 0_u64, keep_history : Bool = false) : Nil
      h32 = fast_hash(key).to_u32!.to_u64
      slot, existing = find_slot(key, h32)
      if existing >= 0
        if keep_history && seq > 0_u64 && seq > @seqs[existing]
          key_loc = @key_locs[existing]
          grow_entries(@len + 1) if @len == @cap
          new_idx = @len
          @key_locs[new_idx] = key_loc
          @val_locs[new_idx] = LOC_TOMBSTONE
          @seqs[new_idx] = seq
          @next_older[new_idx] = existing
          @len = new_idx + 1
          @buckets[slot] = (h32 << 32) | (new_idx + 1).to_u64
          @is_sorted = false
          @byte_size += ENTRY_OVERHEAD
        else
          old_loc = @val_locs[existing]
          @byte_size -= loc_byte_len(old_loc).to_i64
          @val_locs[existing] = LOC_TOMBSTONE
          @seqs[existing] = seq
        end
      else
        key_loc = arena_copy_loc(key)
        insert_new(slot, h32, key_loc, LOC_TOMBSTONE, seq)
        @byte_size += key.size.to_i64 + ENTRY_OVERHEAD
      end
    end

    # Records a half-open range tombstone `[start_key, end_key)` at `seq`.
    # No-op if `start_key >= end_key`.
    def delete_range(start_key : Bytes, end_key : Bytes, seq : UInt64) : Nil
      return if Lsm.compare_bytes(start_key, end_key) >= 0
      sk = resolve_bytes(arena_copy_loc(start_key))
      ek = resolve_bytes(arena_copy_loc(end_key))
      @range_tombstones << RangeTombstone.new(sk, ek, seq)
      @byte_size += sk.size.to_i64 + ek.size.to_i64 + ENTRY_OVERHEAD
    end

    # Returns `{found, value_or_nil_tombstone}` at latest seq.
    def get(key : Bytes) : {Bool, Bytes?}
      found, val, _seq = get_at(key, UInt64::MAX)
      {found, val}
    end

    # MVCC lookup returning `{found, value_or_nil_tombstone, entry_seq}` for
    # the newest version of `key` with `entry_seq <= read_seq`.
    def get_at(key : Bytes, read_seq : UInt64 = UInt64::MAX) : {Bool, Bytes?, UInt64}
      return {false, nil, 0_u64} unless @has_bounds
      return {false, nil, 0_u64} if Lsm.compare_ptr(key.to_unsafe, key.size, @min_key_ptr, @min_key_len) < 0
      return {false, nil, 0_u64} if Lsm.compare_ptr(key.to_unsafe, key.size, @max_key_ptr, @max_key_len) > 0

      h32 = fast_hash(key).to_u32!.to_u64
      _, idx = find_slot(key, h32)
      while idx >= 0
        s = @seqs[idx]
        if s <= read_seq
          return {true, resolve_val(@val_locs[idx]), s}
        end
        idx = @next_older[idx]
      end
      {false, nil, 0_u64}
    end

    # Returns the highest sequence number of any buffered range tombstone
    # covering `key` with `rt.seq <= read_seq`, or `0_u64` if none covers `key`.
    def covering_range_tombstone_seq(key : Bytes, read_seq : UInt64 = UInt64::MAX) : UInt64
      return 0_u64 if @range_tombstones.empty?
      max_rt = 0_u64
      @range_tombstones.each do |rt|
        next if rt.seq > read_seq
        if Lsm.compare_bytes(key, rt.start_key) >= 0 && Lsm.compare_bytes(key, rt.end_key) < 0
          max_rt = rt.seq if rt.seq > max_rt
        end
      end
      max_rt
    end

    # :nodoc:
    protected def each_sorted_entry(& : Bytes, Bytes? ->) : Nil
      each_sorted_entry_with_seq do |k, v, _seq|
        yield k, v
      end
    end

    # :nodoc:
    protected def each_sorted_entry_with_seq(& : Bytes, Bytes?, UInt64 ->) : Nil
      n = @len
      return if n == 0

      klptr = @key_locs
      vlptr = @val_locs
      sptr = @seqs

      if @is_sorted
        i = 0
        while i < n
          yield resolve_bytes(klptr[i]), resolve_val(vlptr[i]), sptr[i]
          i += 1
        end
      else
        # Normalized 16-byte big-endian prefix sort: compares up to 16 bytes
        # inline in registers without chasing slab pointers during sorting.
        entries = GC.malloc_atomic((n * sizeof(SortEntry)).to_u64).as(Pointer(SortEntry))
        i = 0
        while i < n
          k = resolve_bytes(klptr[i])
          kp = k.to_unsafe
          kl = k.size
          p0 = Lsm.load_be_prefix_u64(kp, kl, 0)
          p1 = kl > 8 ? Lsm.load_be_prefix_u64(kp, kl, 8) : 0_u64
          entries[i] = SortEntry.new(p0, p1, i)
          i += 1
        end
        sort_entries(entries, 0, n - 1)
        i = 0
        while i < n
          idx = entries[i].idx
          yield resolve_bytes(klptr[idx]), resolve_val(vlptr[idx]), sptr[idx]
          i += 1
        end
      end
    end

    @[AlwaysInline]
    private def sort_entry_less?(a : SortEntry, b : SortEntry) : Bool
      return a.p0 < b.p0 if a.p0 != b.p0
      return a.p1 < b.p1 if a.p1 != b.p1
      cmp = Lsm.compare_bytes(resolve_bytes(@key_locs[a.idx]), resolve_bytes(@key_locs[b.idx]))
      cmp != 0 ? cmp < 0 : (@seqs[a.idx] > @seqs[b.idx])
    end

    private def sort_entries(arr : Pointer(SortEntry), lo : Int32, hi : Int32) : Nil
      while hi - lo > 24
        # Median-of-three pivot selection
        mid = lo + ((hi - lo) >> 1)
        if sort_entry_less?(arr[mid], arr[lo])
          arr[lo], arr[mid] = arr[mid], arr[lo]
        end
        if sort_entry_less?(arr[hi], arr[lo])
          arr[lo], arr[hi] = arr[hi], arr[lo]
        end
        if sort_entry_less?(arr[hi], arr[mid])
          arr[mid], arr[hi] = arr[hi], arr[mid]
        end
        pivot = arr[mid]

        i = lo - 1
        j = hi + 1
        loop do
          loop do
            i += 1
            break unless sort_entry_less?(arr[i], pivot)
          end
          loop do
            j -= 1
            break unless sort_entry_less?(pivot, arr[j])
          end
          break if i >= j
          arr[i], arr[j] = arr[j], arr[i]
        end

        # Recurse on smaller partition to bound stack depth to O(log n)
        if j - lo < hi - j
          sort_entries(arr, lo, j)
          lo = j + 1
        else
          sort_entries(arr, j + 1, hi)
          hi = j
        end
      end

      # Insertion sort for small partitions
      i = lo + 1
      while i <= hi
        key_item = arr[i]
        j = i - 1
        while j >= lo && sort_entry_less?(key_item, arr[j])
          arr[j + 1] = arr[j]
          j -= 1
        end
        arr[j + 1] = key_item
        i += 1
      end
    end

    # Returns all entries sorted by `(key ASC, seq DESC)` bounded by `[start_key, end_key)`.
    def sorted_entries(
      start_key : Bytes? = nil,
      end_key : Bytes? = nil,
      end_inclusive : Bool = false,
    ) : Array({Bytes, Bytes?})
      sorted_entries_with_seq(start_key, end_key, end_inclusive).map { |k, v, _| {k, v} }
    end

    # :nodoc:
    protected def sorted_entries_with_seq(
      start_key : Bytes? = nil,
      end_key : Bytes? = nil,
      end_inclusive : Bool = false,
      read_seq : UInt64 = UInt64::MAX,
      copy : Bool = false,
    ) : Array({Bytes, Bytes?, UInt64})
      n = @len
      return [] of {Bytes, Bytes?, UInt64} if n == 0

      if sk = start_key
        return [] of {Bytes, Bytes?, UInt64} if Lsm.compare_bytes(sk, resolve_bytes(@max_key_loc)) > 0
      end
      if ek = end_key
        cmp = Lsm.compare_bytes(resolve_bytes(@min_key_loc), ek)
        return [] of {Bytes, Bytes?, UInt64} if end_inclusive ? cmp > 0 : cmp >= 0
      end

      klptr = @key_locs
      vlptr = @val_locs
      sptr = @seqs

      result = Array({Bytes, Bytes?, UInt64}).new
      if @is_sorted
        start_idx = 0
        if sk = start_key
          lo = 0
          hi = n
          while lo < hi
            mid = lo + ((hi - lo) >> 1)
            if Lsm.compare_bytes(resolve_bytes(klptr[mid]), sk) < 0
              lo = mid + 1
            else
              hi = mid
            end
          end
          start_idx = lo
        end

        i = start_idx
        while i < n
          k = resolve_bytes(klptr[i])
          if ek = end_key
            cmp = Lsm.compare_bytes(k, ek)
            break if end_inclusive ? cmp > 0 : cmp >= 0
          end
          s = sptr[i]
          if s <= read_seq
            v = resolve_val(vlptr[i])
            if copy
              result << {dup_bytes(k), (v ? dup_bytes(v) : nil), s}
            else
              result << {k, v, s}
            end
          end
          i += 1
        end
        return result
      end

      i = 0
      while i < n
        k = resolve_bytes(klptr[i])
        v = resolve_val(vlptr[i])
        s = sptr[i]
        i += 1
        next if s > read_seq
        if sk = start_key
          next if Lsm.compare_bytes(k, sk) < 0
        end
        if ek = end_key
          cmp = Lsm.compare_bytes(k, ek)
          next if end_inclusive ? cmp > 0 : cmp >= 0
        end
        if copy
          result << {dup_bytes(k), (v ? dup_bytes(v) : nil), s}
        else
          result << {k, v, s}
        end
      end
      result.sort! do |a, b|
        cmp = Lsm.compare_bytes(a[0], b[0])
        cmp != 0 ? cmp : (b[2] <=> a[2])
      end
      result
    end

    # Empties the `MemTable` and resets byte accounting while reusing allocated slabs.
    def clear : Nil
      @len = 0
      @range_tombstones.clear
      @oversized.clear
      @buckets.clear(@bucket_cap)
      @unique_keys = 0
      @slab_idx = 0
      @slab_pos = 0
      @cur_slab_ptr = @slabs.to_unsafe[0].to_unsafe
      @min_key_loc = LOC_EMPTY
      @max_key_loc = LOC_EMPTY
      @min_key_ptr = Pointer(UInt8).null
      @min_key_len = 0
      @max_key_ptr = Pointer(UInt8).null
      @max_key_len = 0
      @has_bounds = false
      @is_sorted = true
      @byte_size = 0_i64
    end

    @[AlwaysInline]
    private def alloc_slab : Bytes
      Slice.new(GC.malloc_atomic(SLAB_SIZE.to_u64).as(Pointer(UInt8)), SLAB_SIZE)
    end

    @[NoInline]
    private def grow_entries(needed : Int32) : Nil
      new_cap = @cap << 1
      while new_cap < needed
        new_cap <<= 1
      end
      @key_locs = GC.realloc(@key_locs.as(Void*), (new_cap * 8).to_u64).as(Pointer(UInt64))
      @val_locs = GC.realloc(@val_locs.as(Void*), (new_cap * 8).to_u64).as(Pointer(UInt64))
      @seqs = GC.realloc(@seqs.as(Void*), (new_cap * 8).to_u64).as(Pointer(UInt64))
      @next_older = GC.realloc(@next_older.as(Void*), (new_cap * 4).to_u64).as(Pointer(Int32))
      @cap = new_cap
    end

    @[AlwaysInline]
    private def pack_slab_loc(slab_idx : Int32, offset : Int32, len : Int32) : UInt64
      (slab_idx.to_u64 << SLAB_SHIFT) | (offset.to_u64 << OFF_SHIFT) | len.to_u64
    end

    @[AlwaysInline]
    private def resolve_bytes(loc : UInt64) : Bytes
      return Bytes.empty if (loc & LOC_EMPTY) != 0_u64
      if (loc & LOC_OVERSIZED) != 0_u64
        return @oversized.to_unsafe[(loc & 0xFFFFFFFF_u64).to_i32]
      end
      slab_idx = ((loc >> SLAB_SHIFT) & SLAB_MASK).to_i32
      off = ((loc >> OFF_SHIFT) & OFF_MASK).to_i32
      len = (loc & LEN_MASK).to_i32
      Slice.new(@slabs.to_unsafe[slab_idx].to_unsafe + off, len)
    end

    @[AlwaysInline]
    private def resolve_val(loc : UInt64) : Bytes?
      return nil if (loc & LOC_TOMBSTONE) != 0_u64
      resolve_bytes(loc)
    end

    @[AlwaysInline]
    private def loc_byte_len(loc : UInt64) : Int32
      return 0 if (loc & (LOC_TOMBSTONE | LOC_EMPTY)) != 0_u64
      if (loc & LOC_OVERSIZED) != 0_u64
        return @oversized.to_unsafe[(loc & 0xFFFFFFFF_u64).to_i32].size
      end
      (loc & LEN_MASK).to_i32
    end

    @[AlwaysInline]
    private def insert_new(slot : Int32, h32 : UInt64, key_loc : UInt64, val_loc : UInt64, seq : UInt64) : Nil
      key_copy = resolve_bytes(key_loc)
      kp = key_copy.to_unsafe
      kl = key_copy.size
      if !@has_bounds
        @min_key_loc = key_loc
        @max_key_loc = key_loc
        @min_key_ptr = kp
        @min_key_len = kl
        @max_key_ptr = kp
        @max_key_len = kl
        @has_bounds = true
        @is_sorted = true
      else
        if @is_sorted
          if Lsm.compare_ptr(kp, kl, @max_key_ptr, @max_key_len) > 0
            @max_key_loc = key_loc
            @max_key_ptr = kp
            @max_key_len = kl
          else
            @is_sorted = false
            if Lsm.compare_ptr(kp, kl, @min_key_ptr, @min_key_len) < 0
              @min_key_loc = key_loc
              @min_key_ptr = kp
              @min_key_len = kl
            end
          end
        else
          if Lsm.compare_ptr(kp, kl, @min_key_ptr, @min_key_len) < 0
            @min_key_loc = key_loc
            @min_key_ptr = kp
            @min_key_len = kl
          elsif Lsm.compare_ptr(kp, kl, @max_key_ptr, @max_key_len) > 0
            @max_key_loc = key_loc
            @max_key_ptr = kp
            @max_key_len = kl
          end
        end
      end

      grow_entries(@len + 1) if @len == @cap
      new_idx = @len
      @key_locs[new_idx] = key_loc
      @val_locs[new_idx] = val_loc
      @seqs[new_idx] = seq
      @next_older[new_idx] = -1
      @len = new_idx + 1
      @buckets[slot] = (h32 << 32) | (new_idx + 1).to_u64
      @unique_keys += 1

      if @unique_keys * 10 >= @bucket_cap * 6
        rehash(@bucket_cap << 1)
      end
    end

    @[AlwaysInline]
    private def find_slot(key : Bytes, h32 : UInt64) : {Int32, Int32}
      bptr = @buckets
      klptr = @key_locs
      mask = @mask
      klen = key.size
      kbytes = key.to_unsafe
      slot = (h32 & mask.to_u64).to_i32

      loop do
        entry = bptr[slot]
        return {slot, -1} if entry == 0_u64
        if (entry >> 32) == h32
          idx = (entry & 0xFFFFFFFF_u64).to_i32 - 1
          ek = resolve_bytes(klptr[idx])
          if Lsm.equal_ptr?(ek.to_unsafe, ek.size, kbytes, klen)
            return {slot, idx}
          end
        end
        slot = (slot + 1) & mask
      end
    end

    private def rehash(new_cap : Int32) : Nil
      new_buckets = Pointer(UInt64).malloc(new_cap)
      old_buckets = @buckets
      old_cap = @bucket_cap
      mask = new_cap - 1
      i = 0
      while i < old_cap
        entry = old_buckets[i]
        if entry != 0_u64
          slot = ((entry >> 32) & mask.to_u64).to_i32
          while new_buckets[slot] != 0_u64
            slot = (slot + 1) & mask
          end
          new_buckets[slot] = entry
        end
        i += 1
      end
      @buckets = new_buckets
      @bucket_cap = new_cap
      @mask = mask
    end

    @[AlwaysInline]
    private def arena_copy_loc(src : Bytes) : UInt64
      len = src.size
      return LOC_EMPTY if len == 0

      if len > SLAB_SIZE
        dst = Slice.new(GC.malloc_atomic(len.to_u64).as(Pointer(UInt8)), len)
        dst.to_unsafe.copy_from(src.to_unsafe, len)
        oidx = @oversized.size
        @oversized << dst
        return LOC_OVERSIZED | oidx.to_u64
      end

      if @slab_pos + len > SLAB_SIZE
        @slab_idx += 1
        if @slab_idx >= @slabs.size
          @slabs << alloc_slab
        end
        @cur_slab_ptr = @slabs.to_unsafe[@slab_idx].to_unsafe
        @slab_pos = 0
      end

      off = @slab_pos
      (@cur_slab_ptr + off).copy_from(src.to_unsafe, len)
      @slab_pos = off + len
      pack_slab_loc(@slab_idx, off, len)
    end

    @[AlwaysInline]
    private def dup_bytes(src : Bytes) : Bytes
      return Bytes.empty if src.empty?
      dst = Slice.new(GC.malloc_atomic(src.size.to_u64).as(Pointer(UInt8)), src.size)
      dst.to_unsafe.copy_from(src.to_unsafe, src.size)
      dst
    end

    @[AlwaysInline]
    private def fast_hash(key : Bytes) : UInt64
      ptr = key.to_unsafe
      len = key.size
      h = 0x9e3779b97f4a7c15_u64 ^ len.to_u64
      if len >= 8
        i = 0
        while i + 8 <= len
          w = (ptr + i).as(Pointer(UInt64)).value
          h = (h ^ w) &* 0xbf58476d1ce4e5b9_u64
          h ^= h >> 31
          i += 8
        end
        if i < len
          w = (ptr + len - 8).as(Pointer(UInt64)).value
          h = (h ^ w) &* 0xbf58476d1ce4e5b9_u64
          h ^= h >> 31
        end
      else
        i = 0
        while i < len
          h = (h ^ ptr[i].to_u64) &* 0x100000001b3_u64
          i += 1
        end
      end
      h ^= h >> 33
      h &*= 0xff51afd7ed558ccd_u64
      h ^= h >> 33
      h
    end
  end

  # Point-in-time consistent MVCC `Snapshot` handle on `Lsm::Engine`.
  # Prevents compaction from discarding versions or tombstones visible at `#seq`
  # until `#release` is called.
  #
  # ```
  # engine.snapshot do |snap|
  #   engine.put("k".to_slice, "new".to_slice)
  #   snap.get("k".to_slice) # sees value as of snap.seq
  # end
  # ```
  class Snapshot
    # MVCC sequence number captured when this snapshot was created.
    getter seq : UInt64

    @engine : Engine
    @released = Atomic(Bool).new(false)

    # :nodoc:
    protected def initialize(@engine : Engine, @seq : UInt64)
    end

    # Returns `true` if `#release` has been called on this snapshot.
    def released? : Bool
      @released.get
    end

    # :nodoc:
    def finalize : Nil
      release
    end

    # Retrieves the live value for `key` visible at `#seq`, or `nil` if absent or deleted.
    def get(key : Bytes) : Bytes?
      ensure_active!
      @engine.get_at(key, @seq)
    end

    # Scans live `{key, value}` pairs in `[start_key, end_key)` (or inclusive
    # when `end_inclusive` is `true`) visible at `#seq` in ascending key order.
    def scan(
      start_key : Bytes? = nil,
      end_key : Bytes? = nil,
      end_inclusive : Bool = false,
    ) : Array({Bytes, Bytes})
      ensure_active!
      @engine.scan_at(start_key, end_key, end_inclusive, @seq)
    end

    # Alias for `#scan`.
    def range(
      start_key : Bytes? = nil,
      end_key : Bytes? = nil,
      end_inclusive : Bool = false,
    ) : Array({Bytes, Bytes})
      scan(start_key, end_key, end_inclusive)
    end

    # Returns all live `{key, value}` pairs whose keys start with `prefix` visible at `#seq`.
    def scan_prefix(prefix : Bytes) : Array({Bytes, Bytes})
      return scan if prefix.empty?
      scan(prefix, Lsm.prefix_upper_bound(prefix), end_inclusive: false)
    end

    # Opens a lazy bidirectional `Iterator` pinned to this snapshot's `#seq`.
    def iterator(
      start_key : Bytes? = nil,
      end_key : Bytes? = nil,
      end_inclusive : Bool = false,
    ) : Iterator
      ensure_active!
      @engine.iterator(start_key, end_key, end_inclusive, read_seq: @seq)
    end

    # Releases this snapshot so future compactions may reclaim obsolete versions
    # and tombstones at or below `#seq`. Idempotent.
    def release : Nil
      return if @released.swap(true)
      @engine.release_snapshot_seq(@seq)
    end

    private def ensure_active! : Nil
      raise Error.new("Lsm::Snapshot has been released") if @released.get
    end
  end

  # Lazy streaming iterator over an `Lsm::Engine` (or `Snapshot`) supporting
  # forward (`seek_to_first`, `seek`, `next`) and reverse (`seek_to_last`,
  # `seek_for_prev`, `prev`) traversal in O(K * block_size) memory.
  #
  # Always call `#close` when finished to release pinned SSTable readers and
  # any internally owned snapshot.
  #
  # ```
  # iter = engine.iterator(start_key: "a".to_slice, end_key: "z".to_slice)
  # begin
  #   iter.seek_to_first
  #   while iter.valid?
  #     puts "#{String.new(iter.key)} => #{String.new(iter.value)}"
  #     iter.next
  #   end
  # ensure
  #   iter.close
  # end
  # ```
  class Iterator
    # Unified internal source wrapping either an in-memory sorted array (MemTable)
    # or a lazy block-at-a-time `SSTableIterator`.
    private abstract class Source
      abstract def seek_to_first : Nil
      abstract def seek_to_last : Nil
      abstract def seek(target : Bytes) : Nil
      abstract def seek_for_prev(target : Bytes) : Nil
      abstract def next : Nil
      abstract def prev : Nil
      abstract def valid? : Bool
      abstract def key : Bytes
      abstract def value : Bytes?
      abstract def seq : UInt64
      abstract def close : Nil
    end

    private class ArraySource < Source
      @entries : Array({Bytes, Bytes?, UInt64})
      @idx : Int32 = -1

      def initialize(@entries : Array({Bytes, Bytes?, UInt64}))
      end

      def seek_to_first : Nil
        @idx = @entries.empty? ? -1 : 0
      end

      def seek_to_last : Nil
        @idx = @entries.empty? ? -1 : (@entries.size - 1)
      end

      def seek(target : Bytes) : Nil
        lo = 0
        hi = @entries.size
        while lo < hi
          mid = lo + ((hi - lo) >> 1)
          if Lsm.compare_bytes(@entries[mid][0], target) < 0
            lo = mid + 1
          else
            hi = mid
          end
        end
        @idx = lo < @entries.size ? lo : -1
      end

      def seek_for_prev(target : Bytes) : Nil
        lo = 0
        hi = @entries.size
        while lo < hi
          mid = lo + ((hi - lo) >> 1)
          if Lsm.compare_bytes(@entries[mid][0], target) <= 0
            lo = mid + 1
          else
            hi = mid
          end
        end
        @idx = lo > 0 ? (lo - 1) : -1
      end

      def next : Nil
        return if @idx < 0
        @idx += 1
        @idx = -1 if @idx >= @entries.size
      end

      def prev : Nil
        return if @idx < 0
        @idx -= 1
      end

      def valid? : Bool
        @idx >= 0 && @idx < @entries.size
      end

      def key : Bytes
        @entries[@idx][0]
      end

      def value : Bytes?
        @entries[@idx][1]
      end

      def seq : UInt64
        @entries[@idx][2]
      end

      def close : Nil
        @idx = -1
      end
    end

    private class TableSource < Source
      @iter : SSTableIterator

      def initialize(@iter : SSTableIterator)
      end

      def seek_to_first : Nil
        @iter.seek_to_first
      end

      def seek_to_last : Nil
        @iter.seek_to_last
      end

      def seek(target : Bytes) : Nil
        @iter.seek(target)
      end

      def seek_for_prev(target : Bytes) : Nil
        @iter.seek_for_prev(target)
      end

      def next : Nil
        @iter.next
      end

      def prev : Nil
        @iter.prev
      end

      def valid? : Bool
        @iter.valid?
      end

      def key : Bytes
        @iter.key
      end

      def value : Bytes?
        @iter.value
      end

      def seq : UInt64
        @iter.seq
      end

      def close : Nil
        @iter.close
      end
    end

    private enum Direction
      Forward
      Reverse
    end

    # :nodoc:
    OUT_SLAB_SIZE = 65_536

    @sources : Array(Source) # Ordered newest-first (priority 0 = MemTable, then L0 newest->oldest, L1, L2...)
    @single_reader : SSTableReader? = nil
    @range_tombstones : Array(RangeTombstone)
    @start_key : Bytes?
    @end_key : Bytes?
    @end_inclusive : Bool
    @read_seq : UInt64
    @owned_snapshot : Snapshot?
    @direction : Direction = Direction::Forward
    @cur_key : Bytes = Bytes.empty
    @cur_val : Bytes = Bytes.empty
    @valid : Bool = false
    @closed : Bool = false
    @out_slab : Bytes = Bytes.empty
    @out_pos : Int32 = 0

    # :nodoc:
    protected def initialize(
      mem_entries : Array({Bytes, Bytes?, UInt64}),
      sst_readers : Array(SSTableReader),
      @range_tombstones : Array(RangeTombstone),
      @start_key : Bytes?,
      @end_key : Bytes?,
      @end_inclusive : Bool,
      @read_seq : UInt64,
      @owned_snapshot : Snapshot?,
    )
      if mem_entries.empty? && sst_readers.size == 1 && @range_tombstones.empty?
        r = sst_readers[0]
        r.acquire_reader!
        @single_reader = r
        @sources = [] of Source
      else
        @sources = Array(Source).new(sst_readers.size + 1)
        @sources << ArraySource.new(mem_entries) unless mem_entries.empty?
        sst_readers.each do |reader|
          @sources << TableSource.new(reader.iterator)
        end
      end
    end

    # :nodoc:
    def finalize : Nil
      close
    end

    # Returns `true` if the iterator is open and positioned at a live entry.
    def valid? : Bool
      @valid && !@closed
    end

    # Returns `true` after `#close` has been called.
    def closed? : Bool
      @closed
    end

    # Returns the key bytes of the current live entry. Raises `Lsm::Error` if not `#valid?`.
    def key : Bytes
      raise Error.new("Lsm::Iterator is not positioned at a valid entry") unless valid?
      @cur_key
    end

    # Returns the value bytes of the current live entry. Raises `Lsm::Error` if not `#valid?`.
    def value : Bytes
      raise Error.new("Lsm::Iterator is not positioned at a valid entry") unless valid?
      @cur_val
    end

    # Positions the iterator at the first live key within its configured bounds.
    def seek_to_first : Nil
      ensure_open!
      materialize_single_reader!
      @direction = Direction::Forward
      if sk = @start_key
        @sources.each(&.seek(sk))
      else
        @sources.each(&.seek_to_first)
      end
      advance_forward!
    end

    # Positions the iterator at the first live key `>= target` within its configured bounds.
    def seek(target : Bytes) : Nil
      ensure_open!
      materialize_single_reader!
      @direction = Direction::Forward
      effective = if sk = @start_key
                    Lsm.compare_bytes(target, sk) < 0 ? sk : target
                  else
                    target
                  end
      @sources.each(&.seek(effective))
      advance_forward!
    end

    # Positions the iterator at the last live key within its configured bounds for reverse traversal.
    def seek_to_last : Nil
      ensure_open!
      materialize_single_reader!
      @direction = Direction::Reverse
      if ek = @end_key
        @sources.each(&.seek_for_prev(ek))
        # If exclusive upper bound, step back past any entries == ek
        unless @end_inclusive
          @sources.each do |src|
            while src.valid? && Lsm.compare_bytes(src.key, ek) >= 0
              src.prev
            end
          end
        end
      else
        @sources.each(&.seek_to_last)
      end
      advance_reverse!
    end

    # Positions the iterator at the last live key `<= target` within its configured bounds.
    def seek_for_prev(target : Bytes) : Nil
      ensure_open!
      materialize_single_reader!
      @direction = Direction::Reverse
      effective = target
      exclusive_ek = false
      if ek = @end_key
        cmp = Lsm.compare_bytes(target, ek)
        if cmp > 0 || (cmp == 0 && !@end_inclusive)
          effective = ek
          exclusive_ek = !@end_inclusive
        end
      end
      @sources.each(&.seek_for_prev(effective))
      if exclusive_ek
        @sources.each do |src|
          while src.valid? && Lsm.compare_bytes(src.key, effective) >= 0
            src.prev
          end
        end
      end
      advance_reverse!
    end

    # Advances to the next live entry in ascending key order (reversing direction
    # automatically if previously moving backward).
    def next : Nil
      ensure_open!
      return unless @valid
      if @direction != Direction::Forward
        saved = @cur_key
        @direction = Direction::Forward
        @sources.each do |src|
          src.seek(saved)
          while src.valid? && Lsm.compare_bytes(src.key, saved) <= 0
            src.next
          end
        end
      end
      advance_forward!
    end

    # Moves to the previous live entry in descending key order (reversing direction
    # automatically if previously moving forward).
    def prev : Nil
      ensure_open!
      return unless @valid
      if @direction != Direction::Reverse
        saved = @cur_key
        @direction = Direction::Reverse
        @sources.each do |src|
          src.seek_for_prev(saved)
          while src.valid? && Lsm.compare_bytes(src.key, saved) >= 0
            src.prev
          end
        end
      end
      advance_reverse!
    end

    # Iterates forward over all live `{key, value}` pairs within the iterator's bounds.
    def each(& : Bytes, Bytes ->) : Nil
      ensure_open!
      if r = @single_reader
        @valid = false
        r.each_live_entry_fast(@start_key, @end_key, @end_inclusive, @read_seq) do |k, v|
          ck = copy_bytes(k)
          cv = copy_bytes(v)
          @cur_key = ck
          @cur_val = cv
          @valid = true
          yield ck, cv
        end
        @valid = false
        return
      end

      seek_to_first
      while valid?
        yield @cur_key, @cur_val
        self.next
      end
    end

    # Closes the iterator, releasing all pinned `SSTableReader`s and any owned `Snapshot`.
    # Idempotent.
    def close : Nil
      return if @closed
      @closed = true
      @valid = false
      if r = @single_reader
        @single_reader = nil
        r.release_reader!
      end
      @sources.each(&.close)
      @sources.clear
      @owned_snapshot.try(&.release)
      @owned_snapshot = nil
    end

    @[AlwaysInline]
    private def materialize_single_reader! : Nil
      if r = @single_reader
        @sources << TableSource.new(r.iterator)
        @single_reader = nil
        r.release_reader!
      end
    end

    private def ensure_open! : Nil
      raise Error.new("Lsm::Iterator is closed") if @closed
    end

    private def advance_forward! : Nil
      @valid = false
      # Fast path: single source with no range tombstones (common case after compaction / narrow range scans)
      if @sources.size == 1 && @range_tombstones.empty?
        src = @sources.to_unsafe[0]
        ek = @end_key
        end_inc = @end_inclusive
        rseq = @read_seq
        loop do
          return unless src.valid?
          winning_key = src.key
          if ek
            cmp = Lsm.compare_bytes(winning_key, ek)
            return if end_inc ? cmp > 0 : cmp >= 0
          end

          wk_copy = copy_bytes(winning_key)
          found_visible = false
          best_val : Bytes? = nil
          best_seq = 0_u64

          # Consume first entry, then any older MVCC versions of the same user key
          loop do
            s = src.seq
            if s <= rseq && (!found_visible || s > best_seq)
              found_visible = true
              best_seq = s
              v = src.value
              best_val = v ? copy_bytes(v) : nil
            end
            src.next
            break unless src.valid? && Lsm.compare_bytes(src.key, wk_copy) == 0
          end

          next unless found_visible
          next unless val = best_val

          @cur_key = wk_copy
          @cur_val = val
          @valid = true
          return
        end
      end

      loop do
        # Find smallest user key across all valid sources
        best_key : Bytes? = nil
        @sources.each do |src|
          next unless src.valid?
          k = src.key
          if bk = best_key
            best_key = k if Lsm.compare_bytes(k, bk) < 0
          else
            best_key = k
          end
        end

        return unless winning_key = best_key

        # Check upper bound
        if ek = @end_key
          cmp = Lsm.compare_bytes(winning_key, ek)
          return if @end_inclusive ? cmp > 0 : cmp >= 0
        end

        # Copy winning_key because advancing sources may overwrite block views
        wk_copy = copy_bytes(winning_key)

        # Across all sources positioned at `wk_copy`, pick the newest visible
        # version (`seq <= @read_seq`, highest `seq`, tie-break by lowest source index)
        # and advance all sources past `wk_copy`.
        found_visible = false
        best_val : Bytes? = nil
        best_seq = 0_u64
        best_src_idx = Int32::MAX

        @sources.each_with_index do |src, sidx|
          while src.valid? && Lsm.compare_bytes(src.key, wk_copy) == 0
            s = src.seq
            if s <= @read_seq
              if !found_visible || s > best_seq || (s == best_seq && sidx < best_src_idx)
                found_visible = true
                best_seq = s
                best_src_idx = sidx
                v = src.value
                best_val = v ? copy_bytes(v) : nil
              end
            end
            src.next
          end
        end

        next unless found_visible
        next unless val = best_val
        next if covered_by_range_tombstone?(wk_copy, best_seq)

        @cur_key = wk_copy
        @cur_val = val
        @valid = true
        return
      end
    end

    private def advance_reverse! : Nil
      @valid = false
      loop do
        # Find largest user key across all valid sources
        best_key : Bytes? = nil
        @sources.each do |src|
          next unless src.valid?
          k = src.key
          if bk = best_key
            best_key = k if Lsm.compare_bytes(k, bk) > 0
          else
            best_key = k
          end
        end

        return unless winning_key = best_key

        # Check lower bound
        if sk = @start_key
          return if Lsm.compare_bytes(winning_key, sk) < 0
        end

        wk_copy = copy_bytes(winning_key)

        found_visible = false
        best_val : Bytes? = nil
        best_seq = 0_u64
        best_src_idx = Int32::MAX

        @sources.each_with_index do |src, sidx|
          while src.valid? && Lsm.compare_bytes(src.key, wk_copy) == 0
            s = src.seq
            if s <= @read_seq
              if !found_visible || s > best_seq || (s == best_seq && sidx < best_src_idx)
                found_visible = true
                best_seq = s
                best_src_idx = sidx
                v = src.value
                best_val = v ? copy_bytes(v) : nil
              end
            end
            src.prev
          end
        end

        next unless found_visible
        next unless val = best_val
        next if covered_by_range_tombstone?(wk_copy, best_seq)

        @cur_key = wk_copy
        @cur_val = val
        @valid = true
        return
      end
    end

    @[AlwaysInline]
    private def covered_by_range_tombstone?(key : Bytes, entry_seq : UInt64) : Bool
      @range_tombstones.any? { |rt| rt.covers?(key, entry_seq, @read_seq) }
    end

    @[AlwaysInline]
    private def copy_bytes(src : Bytes) : Bytes
      len = src.size
      return Bytes.empty if len == 0
      if len > OUT_SLAB_SIZE
        dst = Slice.new(GC.malloc_atomic(len.to_u64).as(Pointer(UInt8)), len)
        dst.to_unsafe.copy_from(src.to_unsafe, len)
        return dst
      end
      if @out_pos + len > @out_slab.size
        @out_slab = Slice.new(GC.malloc_atomic(OUT_SLAB_SIZE.to_u64).as(Pointer(UInt8)), OUT_SLAB_SIZE)
        @out_pos = 0
      end
      ptr = @out_slab.to_unsafe + @out_pos
      ptr.copy_from(src.to_unsafe, len)
      @out_pos += len
      Slice.new(ptr, len)
    end
  end

  # Thread-safe embedded Log-Structured Merge-Tree (LSM) key-value storage
  # engine with:
  # - Atomic versioned `MANIFEST` + `CURRENT` crash-safe metadata & orphan cleanup
  # - Append-only CRC32 `WriteAheadLog` with `msync(MS_SYNC)` + `fsync`
  # - Leveled compaction (`L0 -> L1 -> L2...`) via O(K)-RAM streaming min-heap k-way merge
  # - Bounded LRU `BlockCache` shared across all SSTable readers
  # - Monotonic sequence numbers, MVCC `Snapshot`s, lazy forward/reverse `Iterator`
  # - Range tombstones (`delete_range`), atomic `WriteBatch`, optional Zstd compression
  #
  # ```
  # engine = Lsm::Engine.new("/tmp/lsm-db", compression: Lsm::Compression::Zstd, fsync: true)
  # begin
  #   engine.put("a".to_slice, "1".to_slice)
  #   engine.put("b".to_slice, "2".to_slice)
  #   engine.get("a".to_slice) # => Bytes for "1"
  #
  #   engine.scan_prefix("a".to_slice) # => [{Bytes["a"], Bytes["1"]}]
  #   engine.flush
  #   engine.compact
  # ensure
  #   engine.close
  # end
  # ```
  class Engine
    # Default WAL filename stored inside the engine directory.
    WAL_FILENAME = "wal.log"

    # Default MemTable flush threshold in bytes (4 MiB).
    DEFAULT_MEMTABLE_LIMIT = 4_i64 * 1024 * 1024

    # Default L0 SSTable count that triggers automatic L0 -> L1 compaction.
    DEFAULT_L0_COMPACTION_TRIG = 6

    # Default maximum byte size for level 1 before spilling into level 2 (10 MiB).
    DEFAULT_LEVEL_BASE_BYTES = 10_i64 * 1024 * 1024

    # Default size growth factor between consecutive levels (`L(i+1) = L(i) * multiplier`).
    DEFAULT_LEVEL_MULTIPLIER = 10

    # Default target byte size for individual output SSTables produced by leveled compaction (2 MiB).
    DEFAULT_TARGET_FILE_SIZE = 2_i64 * 1024 * 1024

    # Default capacity in bytes for the engine's `BlockCache` (32 MiB).
    DEFAULT_BLOCK_CACHE_BYTES = BlockCache::DEFAULT_CAPACITY_BYTES

    private struct LevelTable
      getter id : UInt64
      getter reader : SSTableReader

      def initialize(@id : UInt64, @reader : SSTableReader)
      end
    end

    # Min-heap node for streaming k-way merge during compaction (O(K) RAM).
    private struct HeapItem
      getter src_idx : Int32
      getter key : Bytes
      getter value : Bytes?
      getter seq : UInt64

      def initialize(@src_idx : Int32, @key : Bytes, @value : Bytes?, @seq : UInt64)
      end
    end

    # Root directory where WAL, SSTables, and `MANIFEST` files are stored.
    getter dir : String

    # Byte threshold at which the active `MemTable` automatically flushes to L0.
    getter memtable_limit : Int64

    # Target uncompressed SSTable data block size in bytes.
    getter block_size : Int32

    # Bloom filter bits per key configured for newly written SSTables.
    getter bits_per_key : Int32

    # Returns `true` if WAL appends and SSTable flushes perform durable `fsync`.
    getter? fsync : Bool

    # Returns `true` after `#close` has been called.
    getter? closed : Bool = false

    # Block compression codec used for newly written SSTables.
    getter compression : Compression

    # Shared bounded LRU `BlockCache` used by all `SSTableReader`s in this engine.
    getter block_cache : BlockCache

    # Number of L0 SSTables that triggers automatic L0 -> L1 compaction.
    getter l0_compaction_trigger : Int32

    @mutex = Sync::RWLock.new
    @snapshots_mutex = Sync::Mutex.new
    @memtable = MemTable.new
    @levels = [[] of LevelTable] # @levels[0] = L0 (newest-first), @levels[1+] = sorted non-overlapping
    @next_sst_id : UInt64 = 1_u64
    @manifest_number : UInt64 = 0_u64
    @seq : UInt64 = 0_u64
    @active_snapshots = [] of UInt64
    @active_snapshot_count = Atomic(Int32).new(0)
    @level_base_bytes : Int64
    @level_multiplier : Int32
    @target_file_size : Int64
    @wal : WriteAheadLog

    # Opens (or initializes) an `Lsm::Engine` rooted at `dir`.
    #
    # On open, recovers committed SSTables from `MANIFEST` + `CURRENT` (or
    # migrates a legacy pre-MANIFEST directory), removes leftover `.tmp` and
    # orphan `.sst` files, and replays `wal.log` while repairing any torn tail.
    #
    # - `dir`: storage directory path (created if it does not exist).
    # - `memtable_limit`: byte size threshold triggering automatic MemTable flush.
    # - `block_size`: target uncompressed SSTable block size in bytes.
    # - `bits_per_key`: Bloom filter bits per key for new SSTables.
    # - `fsync`: enables durable `msync(MS_SYNC)` + `fsync` on WAL writes and SSTable flushes.
    # - `compression`: block compression codec (`Compression::None` or `Compression::Zstd`).
    # - `block_cache`: optional external `BlockCache` to share across engines.
    # - `block_cache_bytes`: capacity of the default `BlockCache` when `block_cache` is `nil`.
    # - `l0_compaction_trigger`: L0 SSTable count threshold for automatic L0 -> L1 compaction.
    # - `level_base_bytes`: target max size in bytes for L1.
    # - `level_multiplier`: geometric level size multiplier for L2+.
    # - `target_file_size`: target output SSTable size in bytes during leveled compaction.
    def initialize(
      @dir : String,
      @memtable_limit : Int64 = DEFAULT_MEMTABLE_LIMIT,
      @block_size : Int32 = SSTable::DEFAULT_BLOCK_SIZE,
      @bits_per_key : Int32 = BloomFilter::DEFAULT_BITS_PER_KEY,
      @fsync : Bool = false,
      @compression : Compression = Compression::None,
      block_cache : BlockCache? = nil,
      block_cache_bytes : Int64 = DEFAULT_BLOCK_CACHE_BYTES,
      @l0_compaction_trigger : Int32 = DEFAULT_L0_COMPACTION_TRIG,
      @level_base_bytes : Int64 = DEFAULT_LEVEL_BASE_BYTES,
      @level_multiplier : Int32 = DEFAULT_LEVEL_MULTIPLIER,
      @target_file_size : Int64 = DEFAULT_TARGET_FILE_SIZE,
    )
      raise ArgumentError.new("memtable_limit must be >= 1, got #{@memtable_limit}") if @memtable_limit < 1
      raise ArgumentError.new("l0_compaction_trigger must be >= 1, got #{@l0_compaction_trigger}") if @l0_compaction_trigger < 1
      @block_cache = block_cache || BlockCache.new(block_cache_bytes)

      Dir.mkdir_p(@dir)

      # Clean up any leftover temporary files from an aborted flush/compaction/manifest commit
      Dir.each_child(@dir) do |child|
        if child.ends_with?(".tmp")
          File.delete?(File.join(@dir, child))
        end
      end

      wal = begin
        if manifest_state = Manifest.load(@dir)
          recover_from_manifest(manifest_state)
        else
          recover_legacy_directory
        end

        # Replay existing WAL (gracefully stopping at & repairing any torn tail)
        wal_path = File.join(@dir, WAL_FILENAME)
        WriteAheadLog.replay(wal_path, repair: true) do |entry|
          apply_wal_entry_on_recovery(entry)
        end

        WriteAheadLog.new(wal_path, fsync: @fsync)
      rescue ex
        close_all_tables!
        raise ex
      end
      @wal = wal
    end

    # Returns the current highest assigned sequence number.
    def latest_sequence : UInt64
      @mutex.read { @seq }
    end

    # Inserts or overwrites `key` with `value`, durably logging to WAL first.
    # Automatically flushes the MemTable when `memtable_limit` is reached.
    def put(key : Bytes, value : Bytes) : Nil
      @mutex.write do
        ensure_open!
        @wal.append_unlocked(WriteAheadLog::Op::Put, key, value)
        @seq += 1_u64
        @memtable.put(key, value, seq: @seq, keep_history: has_active_snapshots?)
        flush_locked if @memtable.byte_size >= @memtable_limit
      end
    end

    # Writes a tombstone for `key`, durably logging to WAL first.
    def delete(key : Bytes) : Nil
      @mutex.write do
        ensure_open!
        @wal.append_unlocked(WriteAheadLog::Op::Delete, key, Bytes.empty)
        @seq += 1_u64
        @memtable.delete(key, seq: @seq, keep_history: has_active_snapshots?)
        flush_locked if @memtable.byte_size >= @memtable_limit
      end
    end

    # Writes a durable range tombstone deleting all keys in `[start_key, end_key)`.
    def delete_range(start_key : Bytes, end_key : Bytes) : Nil
      return if Lsm.compare_bytes(start_key, end_key) >= 0
      @mutex.write do
        ensure_open!
        @wal.append_unlocked(WriteAheadLog::Op::DeleteRange, start_key, end_key)
        @seq += 1_u64
        @memtable.delete_range(start_key, end_key, @seq)
        flush_locked if @memtable.byte_size >= @memtable_limit
      end
    end

    # Atomically commits all operations in `batch` as a single CRC32-checksummed
    # WAL record and applies them atomically under the engine lock.
    def write(batch : WriteBatch) : Nil
      return if batch.empty?
      encoded = batch.encoded_slice
      @mutex.write do
        ensure_open!
        @wal.append_unlocked(WriteAheadLog::Op::Batch, Bytes.empty, encoded)
        keep_hist = has_active_snapshots?
        @memtable.reserve_additional(batch.size)
        batch.each_op do |kind, key, val|
          @seq += 1_u64
          case kind
          when .put?
            @memtable.put(key, val, seq: @seq, keep_history: keep_hist)
          when .delete?
            @memtable.delete(key, seq: @seq, keep_history: keep_hist)
          when .delete_range?
            @memtable.delete_range(key, val, @seq)
          end
        end
        flush_locked if @memtable.byte_size >= @memtable_limit
      end
    end

    # Alias for `#write(batch)`.
    def write_batch(batch : WriteBatch) : Nil
      write(batch)
    end

    # Yields a fresh `WriteBatch` and atomically commits it to the engine.
    def write_batch(& : WriteBatch ->) : Nil
      batch = WriteBatch.new
      yield batch
      write(batch)
    end

    # Retrieves the latest live value for `key`, or `nil` if absent/deleted.
    def get(key : Bytes) : Bytes?
      get_at(key, UInt64::MAX)
    end

    # MVCC point lookup returning the latest live value visible at `read_seq`.
    def get_at(key : Bytes, read_seq : UInt64) : Bytes?
      @mutex.read do
        ensure_open!
        get_at_locked(key, read_seq)
      end
    end

    # Creates a consistent point-in-time MVCC `Snapshot`. Caller must call `#release`.
    def snapshot : Snapshot
      @mutex.read do
        ensure_open!
        snap_seq = @seq
        @snapshots_mutex.synchronize do
          @active_snapshots << snap_seq
          @active_snapshot_count.set(@active_snapshots.size, :relaxed)
        end
        Snapshot.new(self, snap_seq)
      end
    end

    # Block helper for `snapshot`: automatically releases the snapshot on exit.
    def snapshot(& : Snapshot -> T) : T forall T
      snap = snapshot
      begin
        yield snap
      ensure
        snap.release
      end
    end

    # Opens a lazy forward/reverse streaming `Iterator` over `[start_key, end_key)`.
    def iterator(
      start_key : Bytes? = nil,
      end_key : Bytes? = nil,
      end_inclusive : Bool = false,
      read_seq : UInt64? = nil,
    ) : Iterator
      owned_snap : Snapshot? = nil
      begin
        @mutex.read do
          ensure_open!
          effective_seq : UInt64
          if rs = read_seq
            effective_seq = rs
          else
            effective_seq = @seq
            @snapshots_mutex.synchronize do
              @active_snapshots << effective_seq
              @active_snapshot_count.set(@active_snapshots.size, :relaxed)
            end
            owned_snap = Snapshot.new(self, effective_seq)
          end

          mem_entries = if @memtable.empty?
                          [] of {Bytes, Bytes?, UInt64}
                        else
                          @memtable.sorted_entries_with_seq(
                            start_key,
                            end_key,
                            end_inclusive,
                            read_seq: effective_seq,
                            copy: true,
                          )
                        end

          rts = [] of RangeTombstone
          @memtable.range_tombstones.each do |rt|
            rts << rt if rt.seq <= effective_seq
          end

          readers = Array(SSTableReader).new(4)
          each_table_newest_first do |tbl|
            r = tbl.reader
            r.range_tombstones.each do |rt|
              rts << rt if rt.seq <= effective_seq
            end
            next if r.block_count == 0
            if sk = start_key
              next if Lsm.compare_bytes(sk, r.last_key) > 0
            end
            if ek = end_key
              cmp = Lsm.compare_bytes(r.first_key, ek)
              next if end_inclusive ? cmp > 0 : cmp >= 0
            end
            readers << r
          end

          Iterator.new(
            mem_entries: mem_entries,
            sst_readers: readers,
            range_tombstones: rts,
            start_key: start_key ? copy_bytes(start_key) : nil,
            end_key: end_key ? copy_bytes(end_key) : nil,
            end_inclusive: end_inclusive,
            read_seq: effective_seq,
            owned_snapshot: owned_snap,
          )
        end
      rescue ex
        owned_snap.try(&.release)
        raise ex
      end
    end

    # Range scan over `[start_key, end_key)` (or inclusive if `end_inclusive`
    # is true), returning all live `{key, value}` pairs in ascending key order.
    def scan(
      start_key : Bytes? = nil,
      end_key : Bytes? = nil,
      end_inclusive : Bool = false,
    ) : Array({Bytes, Bytes})
      scan_at(start_key, end_key, end_inclusive, UInt64::MAX)
    end

    # Alias for `#scan`.
    def range(
      start_key : Bytes? = nil,
      end_key : Bytes? = nil,
      end_inclusive : Bool = false,
    ) : Array({Bytes, Bytes})
      scan(start_key, end_key, end_inclusive)
    end

    # Prefix scan returning all live `{key, value}` pairs whose keys start with
    # `prefix`, in ascending key order.
    def scan_prefix(prefix : Bytes) : Array({Bytes, Bytes})
      return scan if prefix.empty?
      scan(prefix, Lsm.prefix_upper_bound(prefix), end_inclusive: false)
    end

    # :nodoc:
    protected def scan_at(
      start_key : Bytes?,
      end_key : Bytes?,
      end_inclusive : Bool,
      read_seq : UInt64,
    ) : Array({Bytes, Bytes})
      # Fast lock-held single-SSTable scan path (zero Snapshot finalizer, zero Iterator allocation).
      fast_result : Array({Bytes, Bytes})? = nil
      @mutex.read do
        ensure_open!
        if @memtable.empty?
          has_rt = false
          single_reader : SSTableReader? = nil
          multiple = false
          each_table_newest_first do |tbl|
            r = tbl.reader
            if r.has_range_tombstones?
              has_rt = true
              break
            end
            next if r.block_count == 0
            if sk = start_key
              next if Lsm.compare_bytes(sk, r.last_key) > 0
            end
            if ek = end_key
              cmp = Lsm.compare_bytes(r.first_key, ek)
              next if end_inclusive ? cmp > 0 : cmp >= 0
            end
            if single_reader.nil?
              single_reader = r
            else
              multiple = true
              break
            end
          end

          if !has_rt && !multiple
            if r = single_reader
              res = Array({Bytes, Bytes}).new(256)
              slab_size = 65_536
              out_slab = Slice.new(GC.malloc_atomic(slab_size.to_u64).as(Pointer(UInt8)), slab_size)
              out_pos = 0
              r.each_live_entry_fast(start_key, end_key, end_inclusive, read_seq) do |k, v|
                klen = k.size
                vlen = v.size
                ck : Bytes
                cv : Bytes
                if klen + vlen <= slab_size
                  if out_pos + klen + vlen > slab_size
                    out_slab = Slice.new(GC.malloc_atomic(slab_size.to_u64).as(Pointer(UInt8)), slab_size)
                    out_pos = 0
                  end
                  base = out_slab.to_unsafe + out_pos
                  if klen > 0
                    base.copy_from(k.to_unsafe, klen)
                    ck = Slice.new(base, klen)
                  else
                    ck = Bytes.empty
                  end
                  if vlen > 0
                    (base + klen).copy_from(v.to_unsafe, vlen)
                    cv = Slice.new(base + klen, vlen)
                  else
                    cv = Bytes.empty
                  end
                  out_pos += klen + vlen
                else
                  ck = copy_bytes(k)
                  cv = copy_bytes(v)
                end
                res << {ck, cv}
              end
              fast_result = res
            else
              fast_result = [] of {Bytes, Bytes}
            end
          end
        end
      end
      return fast_result if fast_result

      iter = iterator(start_key, end_key, end_inclusive, read_seq: read_seq == UInt64::MAX ? nil : read_seq)
      begin
        result = [] of {Bytes, Bytes}
        iter.each do |k, v|
          result << {k, v}
        end
        result
      ensure
        iter.close
      end
    end

    # Flushes the active MemTable (if non-empty) to a new L0 SSTable, commits
    # the `MANIFEST` + `CURRENT`, truncates the WAL, and triggers automatic
    # leveled compaction if L0 exceeds `l0_compaction_trigger`.
    def flush : Nil
      @mutex.write do
        ensure_open!
        flush_locked
      end
    end

    # Compacts the MemTable (if non-empty) and ALL SSTables across all levels
    # via O(K)-RAM streaming min-heap k-way merge into a single bottom-level
    # SSTable, atomically commits `MANIFEST` + `CURRENT`, and deletes obsolete
    # `.sst` files.
    def compact : Nil
      @mutex.write do
        ensure_open!
        flush_locked(trigger_auto_compact: false) unless @memtable.empty?
        all_tables = collect_all_tables_newest_first
        return if all_tables.empty?

        new_tables = streaming_merge_tables(
          input_tables: all_tables,
          target_level: 1,
          is_bottom_level: true,
          split_output: false,
        )

        old_tables = all_tables
        @levels.clear
        @levels << [] of LevelTable # L0 empty
        @levels << new_tables unless new_tables.empty?

        commit_manifest_locked!

        old_tables.each do |tbl|
          tbl.reader.close(unlink_when_unused: true)
        end
      end
    end

    # Returns the total number of live on-disk SSTable files across all levels.
    def sstable_count : Int32
      @mutex.read do
        total = 0
        @levels.each { |lvl| total += lvl.size }
        total
      end
    end

    # Returns the number of SSTable files at a specific level (0 = L0, 1 = L1, ...).
    def level_sstable_count(level : Int32) : Int32
      @mutex.read do
        return 0 if level < 0 || level >= @levels.size
        @levels[level].size
      end
    end

    # Returns the number of active levels currently populated.
    def level_count : Int32
      @mutex.read { @levels.size }
    end

    # Returns the current approximate MemTable size in bytes.
    def memtable_bytes : Int64
      @mutex.read { @memtable.byte_size }
    end

    # Returns the number of entries (puts + tombstones) in the active MemTable.
    def memtable_size : Int32
      @mutex.read { @memtable.size }
    end

    # Flushes the active MemTable cleanly and closes the WAL and all SSTables.
    # Idempotent.
    def close : Nil
      @mutex.write do
        return if @closed
        begin
          flush_locked(trigger_auto_compact: false) unless @memtable.empty?
        ensure
          @wal.close
          close_all_tables!
          @closed = true
        end
      end
    end

    # :nodoc:
    protected def release_snapshot_seq(seq : UInt64) : Nil
      @snapshots_mutex.synchronize do
        if idx = @active_snapshots.index(seq)
          @active_snapshots.delete_at(idx)
          @active_snapshot_count.set(@active_snapshots.size, :relaxed)
        end
      end
    end

    @[AlwaysInline]
    private def has_active_snapshots? : Bool
      @active_snapshot_count.get(:relaxed) > 0
    end

    private def ensure_open! : Nil
      raise Error.new("Lsm::Engine is closed") if @closed
    end

    private def recover_from_manifest(state : Manifest::State) : Nil
      @manifest_number = state.manifest_number
      @next_sst_id = state.next_sst_id
      @seq = state.last_seq

      live_files = Set(String).new
      max_level = 0
      state.tables.each { |tm| max_level = tm.level if tm.level > max_level }
      @levels = Array(Array(LevelTable)).new(max_level + 1) { [] of LevelTable }

      state.tables.each do |tm|
        full_path = File.join(@dir, tm.file_name)
        unless File.exists?(full_path)
          raise CorruptionError.new("Committed MANIFEST references missing SSTable #{full_path.inspect}")
        end
        reader = SSTableReader.open(full_path, block_cache: @block_cache)
        @levels[tm.level] << LevelTable.new(tm.id, reader)
        @seq = reader.max_seq if reader.max_seq > @seq
        @next_sst_id = tm.id + 1_u64 if tm.id >= @next_sst_id
        live_files << tm.file_name
      end

      # Ensure L0 is newest-first and L1+ are sorted by first_key ASC
      @levels[0].sort! { |a, b| b.id <=> a.id }
      (1...@levels.size).each do |lvl|
        @levels[lvl].sort! { |a, b| Lsm.compare_bytes(a.reader.first_key, b.reader.first_key) }
      end

      # Delete any orphaned/uncommitted/obsolete `.sst` files NOT in committed MANIFEST!
      Dir.each_child(@dir) do |child|
        if child.ends_with?(".sst") && !live_files.includes?(child)
          File.delete?(File.join(@dir, child))
        end
      end
    end

    # Backward-compatible recovery for pre-MANIFEST legacy directories.
    private def recover_legacy_directory : Nil
      sst_entries = [] of {UInt64, String}
      Dir.each_child(@dir) do |child|
        if child.ends_with?(".sst")
          stem = child.rchop(".sst")
          if id = stem.to_u64?
            sst_entries << {id, File.join(@dir, child)}
          end
        end
      end

      sst_entries.sort! { |a, b| b[0] <=> a[0] }
      if first = sst_entries.first?
        @next_sst_id = first[0] + 1_u64
      end

      @levels = [[] of LevelTable]
      sst_entries.each do |id, path|
        reader = SSTableReader.open(path, block_cache: @block_cache)
        @levels[0] << LevelTable.new(id, reader)
        @seq = reader.max_seq if reader.max_seq > @seq
      end

      # Commit an initial MANIFEST if legacy SSTables were discovered
      commit_manifest_locked! unless sst_entries.empty?
    end

    private def apply_wal_entry_on_recovery(entry : WriteAheadLog::Entry) : Nil
      case entry.op
      when .put?
        @seq += 1_u64
        @memtable.put(entry.key, entry.value, seq: @seq)
      when .delete?
        @seq += 1_u64
        @memtable.delete(entry.key, seq: @seq)
      when .delete_range?
        @seq += 1_u64
        @memtable.delete_range(entry.key, entry.value, @seq)
      when .batch?
        ops = WriteBatch.decode(entry.value)
        ops.each do |op|
          @seq += 1_u64
          case op.kind
          when .put?
            @memtable.put(op.key, op.value, seq: @seq)
          when .delete?
            @memtable.delete(op.key, seq: @seq)
          when .delete_range?
            @memtable.delete_range(op.key, op.value, @seq)
          end
        end
      end
    end

    private def get_at_locked(key : Bytes, read_seq : UInt64) : Bytes?
      best_rt_seq = @memtable.covering_range_tombstone_seq(key, read_seq)

      found, val, entry_seq = @memtable.get_at(key, read_seq)
      if found
        return nil if best_rt_seq > 0_u64 && best_rt_seq >= entry_seq
        return val ? copy_bytes(val) : nil
      end

      hashed = false
      h1 = 0_u64
      h2 = 0_u64

      # Search L0 newest-first (overlapping key ranges)
      @levels[0].each do |tbl|
        sst = tbl.reader
        if sst.has_range_tombstones?
          rt_seq = sst.covering_range_tombstone_seq(key, read_seq)
          best_rt_seq = rt_seq if rt_seq > best_rt_seq
        end
        next unless sst.key_in_range?(key)
        unless hashed
          h1, h2 = BloomFilter.double_hash(key)
          hashed = true
        end
        sst_found, sst_val, sst_seq = sst.get_at_with_hashes_fast(key, h1, h2, read_seq)
        if sst_found
          return nil if best_rt_seq > 0_u64 && best_rt_seq >= sst_seq
          return sst_val
        end
      end

      # Search L1, L2, ... (non-overlapping sorted runs; binary search per level)
      level_idx = 1
      while level_idx < @levels.size
        lvl = @levels[level_idx]
        unless lvl.empty?
          # Check any range tombstones on this level (rare; skip loop if none)
          lvl.each do |tbl|
            if tbl.reader.has_range_tombstones?
              rt_seq = tbl.reader.covering_range_tombstone_seq(key, read_seq)
              best_rt_seq = rt_seq if rt_seq > best_rt_seq
            end
          end

          if candidate = binary_search_level_table(lvl, key)
            sst = candidate.reader
            if sst.key_in_range?(key)
              unless hashed
                h1, h2 = BloomFilter.double_hash(key)
                hashed = true
              end
              sst_found, sst_val, sst_seq = sst.get_at_with_hashes_fast(key, h1, h2, read_seq)
              if sst_found
                return nil if best_rt_seq > 0_u64 && best_rt_seq >= sst_seq
                return sst_val
              end
            end
          end
        end
        level_idx += 1
      end

      nil
    end

    private def binary_search_level_table(lvl : Array(LevelTable), key : Bytes) : LevelTable?
      lo = 0
      hi = lvl.size - 1
      ans = -1
      while lo <= hi
        mid = lo + ((hi - lo) >> 1)
        if Lsm.compare_bytes(lvl[mid].reader.first_key, key) <= 0
          ans = mid
          lo = mid + 1
        else
          hi = mid - 1
        end
      end
      ans >= 0 ? lvl[ans] : nil
    end

    private def allocate_sst_id_and_path : {UInt64, String}
      id = @next_sst_id
      @next_sst_id += 1_u64
      {id, File.join(@dir, sprintf("%016d.sst", id))}
    end

    private def flush_locked(trigger_auto_compact : Bool = true) : Nil
      return if @memtable.empty?

      id, sst_path = allocate_sst_id_and_path
      writer = SSTableWriter.new(
        sst_path,
        expected_keys: Math.max(1, @memtable.size),
        block_size: @block_size,
        bits_per_key: @bits_per_key,
        fsync: @fsync,
        compression: @compression,
      )
      begin
        @memtable.each_sorted_entry_with_seq { |k, v, s| writer.add(k, v, seq: s) }
        @memtable.range_tombstones.each { |rt| writer.add_range_tombstone(rt) }
        writer.finish
      rescue ex
        writer.abort
        raise ex
      end

      reader = SSTableReader.open(sst_path, block_cache: @block_cache)
      @levels[0].unshift(LevelTable.new(id, reader))

      # Atomically commit new L0 SSTable to MANIFEST + CURRENT BEFORE truncating WAL!
      commit_manifest_locked!

      @wal.truncate_unlocked
      @memtable.clear

      maybe_compact_locked if trigger_auto_compact
    end

    private def maybe_compact_locked : Nil
      # 1. L0 -> L1 compaction when L0 file count reaches trigger
      if @levels[0].size >= @l0_compaction_trigger
        compact_l0_to_l1_locked
      end

      # 2. L(i) -> L(i+1) leveled size-ratio compaction
      lvl = 1
      while lvl < @levels.size
        max_bytes = max_bytes_for_level(lvl)
        break if level_bytes(lvl) <= max_bytes
        compact_level_to_next_locked(lvl)
        lvl += 1
      end
    end

    private def compact_l0_to_l1_locked : Nil
      l0_tables = @levels[0]
      return if l0_tables.empty?

      ensure_level_exists(1)
      l1_tables = @levels[1]

      # Compute key range spanned by all L0 tables (including range tombstones)
      min_k, max_k = key_bounds_of(l0_tables)

      overlapping_l1 = [] of LevelTable
      non_overlapping_l1 = [] of LevelTable
      l1_tables.each do |tbl|
        if table_overlaps?(tbl.reader, min_k, max_k)
          overlapping_l1 << tbl
        else
          non_overlapping_l1 << tbl
        end
      end

      # Input order MUST be newest-first: L0 (newest->oldest) followed by overlapping L1
      inputs = Array(LevelTable).new(l0_tables.size + overlapping_l1.size)
      inputs.concat(l0_tables)
      inputs.concat(overlapping_l1)

      is_bottom = @levels.size <= 2 || (2...@levels.size).all? { |l| @levels[l].empty? }
      outputs = streaming_merge_tables(
        input_tables: inputs,
        target_level: 1,
        is_bottom_level: is_bottom,
        split_output: true,
      )

      @levels[0] = [] of LevelTable
      new_l1 = non_overlapping_l1 + outputs
      new_l1.sort! { |a, b| Lsm.compare_bytes(a.reader.first_key, b.reader.first_key) }
      @levels[1] = new_l1

      commit_manifest_locked!

      inputs.each { |tbl| tbl.reader.close(unlink_when_unused: true) }
    end

    private def compact_level_to_next_locked(level : Int32) : Nil
      src_level = @levels[level]
      return if src_level.empty?

      next_lvl = level + 1
      ensure_level_exists(next_lvl)
      dst_level = @levels[next_lvl]

      # Pick the largest table in `level` to compact down into `next_lvl`
      victim = src_level.max_by(&.reader.file_size)
      remaining_src = src_level.reject { |t| t.id == victim.id }

      min_k, max_k = key_bounds_of([victim])
      overlapping_dst = [] of LevelTable
      non_overlapping_dst = [] of LevelTable
      dst_level.each do |tbl|
        if table_overlaps?(tbl.reader, min_k, max_k)
          overlapping_dst << tbl
        else
          non_overlapping_dst << tbl
        end
      end

      inputs = Array(LevelTable).new(1 + overlapping_dst.size)
      inputs << victim
      inputs.concat(overlapping_dst)

      is_bottom = ((next_lvl + 1)...@levels.size).all? { |l| @levels[l].empty? }
      outputs = streaming_merge_tables(
        input_tables: inputs,
        target_level: next_lvl,
        is_bottom_level: is_bottom,
        split_output: true,
      )

      @levels[level] = remaining_src
      new_dst = non_overlapping_dst + outputs
      new_dst.sort! { |a, b| Lsm.compare_bytes(a.reader.first_key, b.reader.first_key) }
      @levels[next_lvl] = new_dst

      commit_manifest_locked!

      inputs.each { |tbl| tbl.reader.close(unlink_when_unused: true) }
    end

    # Streaming O(K)-RAM min-heap k-way merge writing directly to 1 or more
    # new SSTable files without loading the entire dataset into memory!
    private def streaming_merge_tables(
      input_tables : Array(LevelTable),
      target_level : Int32,
      is_bottom_level : Bool,
      split_output : Bool,
    ) : Array(LevelTable)
      snaps = @snapshots_mutex.synchronize { @active_snapshots.dup }.sort!
      min_snap_seq = snaps.empty? ? UInt64::MAX : snaps[0]

      # Collect all range tombstones from inputs
      all_rts = [] of RangeTombstone
      input_tables.each do |tbl|
        all_rts.concat(tbl.reader.range_tombstones)
      end

      # Range tombstones to retain in output table(s)
      retained_rts = if is_bottom_level
                       all_rts.select { |rt| rt.seq > min_snap_seq }
                     else
                       all_rts
                     end

      iters = Array(SSTableIterator).new(input_tables.size)
      heap = Array(HeapItem).new(input_tables.size)

      outputs = [] of LevelTable
      current_writer : SSTableWriter? = nil
      current_id : UInt64 = 0_u64
      current_path : String = ""
      current_written_est : Int64 = 0_i64
      total_est_keys = input_tables.sum(0_u64, &.reader.entry_count).clamp(1_u64, Int32::MAX.to_u64).to_i32

      begin
        input_tables.each_with_index do |tbl, idx|
          it = tbl.reader.iterator(bypass_cache: true)
          iters << it
          it.seek_to_first
          if it.valid?
            heap_push(heap, HeapItem.new(idx, it.key, it.value, it.seq))
          end
        end

        has_snaps = !snaps.empty?
        has_rts = !all_rts.empty?
        last_key_buf = Slice.new(GC.malloc_atomic(256_u64).as(Pointer(UInt8)), 256)
        last_key_len = -1
        last_emitted_bucket : UInt64 = 0_u64
        has_emitted_bucket = false

        while !heap.empty?
          item = heap.to_unsafe[0]
          ikey = item.key
          ival = item.value
          iseq = item.seq
          src_idx = item.src_idx

          same_key = last_key_len >= 0 && Lsm.equal_ptr?(ikey.to_unsafe, ikey.size, last_key_buf.to_unsafe, last_key_len)
          unless same_key
            # Split output SSTable cleanly ONLY at user-key boundaries
            if split_output && current_writer && current_written_est >= @target_file_size
              retained_rts.each { |rt| current_writer.add_range_tombstone(rt) }
              current_writer.finish
              outputs << LevelTable.new(current_id, SSTableReader.open(current_path, block_cache: @block_cache))
              current_writer = nil
              current_written_est = 0_i64
            end

            if ikey.size > last_key_buf.size
              new_cap = last_key_buf.size << 1
              new_cap = ikey.size if new_cap < ikey.size
              last_key_buf = Slice.new(GC.malloc_atomic(new_cap.to_u64).as(Pointer(UInt8)), new_cap)
            end
            last_key_buf.to_unsafe.copy_from(ikey.to_unsafe, ikey.size) if ikey.size > 0
            last_key_len = ikey.size
            has_emitted_bucket = false
          end

          # Snapshot-aware deduplication: keep only the newest version within
          # each distinct snapshot visibility bucket.
          bucket = has_snaps ? snapshot_bucket_for(iseq, snaps) : UInt64::MAX
          should_emit = true
          if has_emitted_bucket && bucket == last_emitted_bucket
            should_emit = false
          else
            has_emitted_bucket = true
            last_emitted_bucket = bucket

            # Check if shadowed by a covering range tombstone in the same snapshot bucket
            if has_rts && shadowed_by_range_tombstone?(ikey, iseq, bucket, all_rts)
              should_emit = false
            elsif is_bottom_level && ival.nil? && iseq <= min_snap_seq
              # Drop bottom-level tombstones when no active snapshot can see older data
              should_emit = false
            end
          end

          if should_emit
            # Lazily create writer only when we have at least one live/retained entry
            unless current_writer
              current_id, current_path = allocate_sst_id_and_path
              current_writer = SSTableWriter.new(
                current_path,
                expected_keys: total_est_keys,
                block_size: @block_size,
                bits_per_key: @bits_per_key,
                fsync: @fsync,
                compression: @compression,
              )
              current_written_est = 0_i64
            end

            w = current_writer.not_nil!
            w.add(ikey, ival, seq: iseq)
            current_written_est += SSTable::V2_ENTRY_HEADER_SIZE.to_i64 + ikey.size.to_i64 + (ival ? ival.size.to_i64 : 0_i64)
          end

          # Advance the source iterator AFTER consuming zero-copy `ikey`/`ival`,
          # then sift-down in place (avoids separate pop + push!).
          src_it = iters.to_unsafe[src_idx]
          src_it.next
          if src_it.valid?
            heap_replace_top(heap, HeapItem.new(src_idx, src_it.key, src_it.value, src_it.seq))
          else
            heap_pop(heap)
          end
        end

        # Finish final writer (or create one if only retained range tombstones remain)
        if w = current_writer
          retained_rts.each { |rt| w.add_range_tombstone(rt) }
          w.finish
          outputs << LevelTable.new(current_id, SSTableReader.open(current_path, block_cache: @block_cache))
        elsif !retained_rts.empty?
          rid, rpath = allocate_sst_id_and_path
          rw = SSTableWriter.new(
            rpath,
            expected_keys: 1,
            block_size: @block_size,
            bits_per_key: @bits_per_key,
            fsync: @fsync,
            compression: @compression,
          )
          begin
            retained_rts.each { |rt| rw.add_range_tombstone(rt) }
            rw.finish
          rescue ex
            rw.abort
            raise ex
          end
          outputs << LevelTable.new(rid, SSTableReader.open(rpath, block_cache: @block_cache))
        end

        outputs
      rescue ex
        current_writer.try(&.abort)
        outputs.each { |t| t.reader.close(unlink_when_unused: true) }
        raise ex
      ensure
        iters.each(&.close)
      end
    end

    # Returns the smallest snapshot seq `>= entry_seq`, or `UInt64::MAX` if
    # `entry_seq` is newer than all active snapshots.
    @[AlwaysInline]
    private def snapshot_bucket_for(entry_seq : UInt64, sorted_snaps : Array(UInt64)) : UInt64
      sorted_snaps.each do |s|
        return s if entry_seq <= s
      end
      UInt64::MAX
    end

    @[AlwaysInline]
    private def shadowed_by_range_tombstone?(
      key : Bytes,
      entry_seq : UInt64,
      bucket : UInt64,
      rts : Array(RangeTombstone),
    ) : Bool
      rts.any? do |rt|
        rt.seq <= bucket && rt.seq >= entry_seq &&
          Lsm.compare_bytes(key, rt.start_key) >= 0 &&
          Lsm.compare_bytes(key, rt.end_key) < 0
      end
    end

    @[AlwaysInline]
    private def heap_less?(a : HeapItem, b : HeapItem) : Bool
      cmp = Lsm.compare_bytes(a.key, b.key)
      return cmp < 0 if cmp != 0
      return a.seq > b.seq if a.seq != b.seq
      a.src_idx < b.src_idx
    end

    private def heap_push(heap : Array(HeapItem), item : HeapItem) : Nil
      heap << item
      idx = heap.size - 1
      while idx > 0
        parent = (idx - 1) >> 1
        break unless heap_less?(heap[idx], heap[parent])
        heap.swap(idx, parent)
        idx = parent
      end
    end

    @[AlwaysInline]
    private def heap_replace_top(heap : Array(HeapItem), item : HeapItem) : Nil
      hptr = heap.to_unsafe
      n = heap.size
      idx = 0
      loop do
        left = (idx << 1) + 1
        break if left >= n
        smallest = left
        right = left + 1
        if right < n && heap_less?(hptr[right], hptr[left])
          smallest = right
        end
        break unless heap_less?(hptr[smallest], item)
        hptr[idx] = hptr[smallest]
        idx = smallest
      end
      hptr[idx] = item
    end

    private def heap_pop(heap : Array(HeapItem)) : HeapItem
      top = heap[0]
      last = heap.pop
      unless heap.empty?
        heap_replace_top(heap, last)
      end
      top
    end

    private def commit_manifest_locked! : Nil
      @manifest_number += 1_u64
      table_metas = [] of Manifest::TableMeta
      @levels.each_with_index do |lvl, lvl_idx|
        lvl.each do |tbl|
          table_metas << Manifest::TableMeta.new(
            id: tbl.id,
            level: lvl_idx,
            file_name: File.basename(tbl.reader.path),
            file_size: tbl.reader.file_size,
            max_seq: tbl.reader.max_seq,
          )
        end
      end

      state = Manifest::State.new(
        manifest_number: @manifest_number,
        next_sst_id: @next_sst_id,
        last_seq: @seq,
        tables: table_metas,
      )
      # Always fsync MANIFEST + CURRENT for crash-safe atomic visibility!
      Manifest.commit(@dir, state, fsync: true)
    end

    private def ensure_level_exists(level : Int32) : Nil
      while @levels.size <= level
        @levels << [] of LevelTable
      end
    end

    private def level_bytes(level : Int32) : Int64
      return 0_i64 if level >= @levels.size
      @levels[level].sum(0_i64, &.reader.file_size)
    end

    private def max_bytes_for_level(level : Int32) : Int64
      bytes = @level_base_bytes
      (level - 1).times { bytes *= @level_multiplier.to_i64 }
      bytes
    end

    private def key_bounds_of(tables : Array(LevelTable)) : {Bytes?, Bytes?}
      min_k : Bytes? = nil
      max_k : Bytes? = nil
      tables.each do |tbl|
        r = tbl.reader
        if r.block_count > 0
          min_k = min_k.nil? || Lsm.compare_bytes(r.first_key, min_k) < 0 ? r.first_key : min_k
          max_k = max_k.nil? || Lsm.compare_bytes(r.last_key, max_k) > 0 ? r.last_key : max_k
        end
        r.range_tombstones.each do |rt|
          min_k = min_k.nil? || Lsm.compare_bytes(rt.start_key, min_k) < 0 ? rt.start_key : min_k
          max_k = max_k.nil? || Lsm.compare_bytes(rt.end_key, max_k) > 0 ? rt.end_key : max_k
        end
      end
      {min_k, max_k}
    end

    private def table_overlaps?(reader : SSTableReader, min_k : Bytes?, max_k : Bytes?) : Bool
      return true if min_k.nil? || max_k.nil?
      if reader.block_count > 0
        return true if Lsm.compare_bytes(reader.first_key, max_k) <= 0 && Lsm.compare_bytes(reader.last_key, min_k) >= 0
      end
      reader.range_tombstones.any? { |rt| rt.overlaps_range?(min_k, max_k) }
    end

    private def each_table_newest_first(& : LevelTable ->) : Nil
      @levels.each do |lvl|
        lvl.each { |tbl| yield tbl }
      end
    end

    private def collect_all_tables_newest_first : Array(LevelTable)
      out_tables = [] of LevelTable
      each_table_newest_first { |t| out_tables << t }
      out_tables
    end

    private def close_all_tables! : Nil
      @levels.each do |lvl|
        lvl.each { |tbl| tbl.reader.close }
        lvl.clear
      end
      @levels = [[] of LevelTable]
    end

    @[AlwaysInline]
    private def copy_bytes(src : Bytes) : Bytes
      return Bytes.empty if src.empty?
      dst = Slice.new(GC.malloc_atomic(src.size.to_u64).as(Pointer(UInt8)), src.size)
      dst.to_unsafe.copy_from(src.to_unsafe, src.size)
      dst
    end
  end
end
