require "bloom-filter"
require "./errors"

module Lsm
  # Fast unsigned lexicographical comparison on raw byte pointers using
  # unaligned big-endian 64-bit / 32-bit word comparisons before falling back
  # to `memcmp` on long common prefixes.
  @[AlwaysInline]
  def self.compare_ptr(ap : Pointer(UInt8), alen : Int32, bp : Pointer(UInt8), blen : Int32) : Int32
    min_len = alen < blen ? alen : blen
    i = 0
    if min_len >= 8
      av = ap.as(Pointer(UInt64)).value
      bv = bp.as(Pointer(UInt64)).value
      if av != bv
        {% unless flag?(:big_endian) %}
          av = Intrinsics.bswap64(av)
          bv = Intrinsics.bswap64(bv)
        {% end %}
        return av < bv ? -1 : 1
      end
      i = 8
      if min_len >= 16
        av2 = (ap + 8).as(Pointer(UInt64)).value
        bv2 = (bp + 8).as(Pointer(UInt64)).value
        if av2 != bv2
          {% unless flag?(:big_endian) %}
            av2 = Intrinsics.bswap64(av2)
            bv2 = Intrinsics.bswap64(bv2)
          {% end %}
          return av2 < bv2 ? -1 : 1
        end
        i = 16
        if min_len > 32
          cmp = (ap + 16).memcmp(bp + 16, min_len - 16)
          return cmp < 0 ? -1 : 1 if cmp != 0
          return alen <=> blen
        end
        while i + 8 <= min_len
          av3 = (ap + i).as(Pointer(UInt64)).value
          bv3 = (bp + i).as(Pointer(UInt64)).value
          if av3 != bv3
            {% unless flag?(:big_endian) %}
              av3 = Intrinsics.bswap64(av3)
              bv3 = Intrinsics.bswap64(bv3)
            {% end %}
            return av3 < bv3 ? -1 : 1
          end
          i += 8
        end
      end
    end
    if i + 4 <= min_len
      av4 = (ap + i).as(Pointer(UInt32)).value
      bv4 = (bp + i).as(Pointer(UInt32)).value
      if av4 != bv4
        {% unless flag?(:big_endian) %}
          av4 = Intrinsics.bswap32(av4)
          bv4 = Intrinsics.bswap32(bv4)
        {% end %}
        return av4 < bv4 ? -1 : 1
      end
      i += 4
    end
    while i < min_len
      ab = ap[i]
      bb = bp[i]
      return ab < bb ? -1 : 1 if ab != bb
      i += 1
    end
    alen <=> blen
  end

  # Fast byte-range equality on raw pointers.
  @[AlwaysInline]
  def self.equal_ptr?(ap : Pointer(UInt8), alen : Int32, bp : Pointer(UInt8), blen : Int32) : Bool
    return false unless alen == blen
    return true if alen == 0
    if alen <= 16
      i = 0
      while i + 8 <= alen
        return false unless (ap + i).as(Pointer(UInt64)).value == (bp + i).as(Pointer(UInt64)).value
        i += 8
      end
      if i + 4 <= alen
        return false unless (ap + i).as(Pointer(UInt32)).value == (bp + i).as(Pointer(UInt32)).value
        i += 4
      end
      while i < alen
        return false unless ap[i] == bp[i]
        i += 1
      end
      return true
    end
    ap.memcmp(bp, alen) == 0
  end

  # Unsigned lexicographical byte-slice comparison (equivalent to C `memcmp`).
  @[AlwaysInline]
  def self.compare_bytes(a : Bytes, b : Bytes) : Int32
    compare_ptr(a.to_unsafe, a.size, b.to_unsafe, b.size)
  end

  # Packs up to 8 bytes from `ptr` starting at `offset` (bounded by `total_len`)
  # into an unsigned big-endian `UInt64` (zero-padded on the right) for
  # normalized prefix comparisons during sorting.
  @[AlwaysInline]
  def self.load_be_prefix_u64(ptr : Pointer(UInt8), total_len : Int32, offset : Int32) : UInt64
    rem = total_len - offset
    return 0_u64 if rem <= 0
    p = ptr + offset
    if rem >= 8
      v = p.as(Pointer(UInt64)).value
      {% if flag?(:big_endian) %}
        return v
      {% else %}
        return Intrinsics.bswap64(v)
      {% end %}
    end
    acc = 0_u64
    i = 0
    while i < rem
      acc |= p[i].to_u64 << ((7 - i) << 3)
      i += 1
    end
    acc
  end

  # Computes the exclusive lexicographical upper bound for all keys starting
  # with `prefix`, or `nil` if `prefix` is empty or consists solely of `0xFF`.
  def self.prefix_upper_bound(prefix : Bytes) : Bytes?
    i = prefix.size - 1
    while i >= 0
      if prefix[i] < 0xFF_u8
        bound = Bytes.new(i + 1)
        prefix[0, i + 1].copy_to(bound)
        bound[i] = prefix[i] + 1_u8
        return bound
      end
      i -= 1
    end
    nil
  end

  # Re-exported pure-Crystal Bloom filter from `algo-cr/bloom-filter`.
  alias BloomFilter = ::BloomFilter::Filter
end
