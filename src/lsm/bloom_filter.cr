require "bloom-filter"
require "./errors"

module Lsm
  # Unsigned lexicographical byte-slice comparison (equivalent to C `memcmp`).
  @[AlwaysInline]
  def self.compare_bytes(a : Bytes, b : Bytes) : Int32
    min_len = a.size < b.size ? a.size : b.size
    if min_len > 0
      cmp = a.to_unsafe.memcmp(b.to_unsafe, min_len)
      return cmp < 0 ? -1 : 1 if cmp != 0
    end
    a.size <=> b.size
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
