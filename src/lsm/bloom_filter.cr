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

  # Fast pure-Crystal Bloom filter using Kirsch-Mitzenmacher double hashing
  # over 64-bit FNV-1a + SplitMix64 / Murmur3-fmix64.
  #
  # Guarantees zero false negatives and a configurable false-positive rate
  # (`bits_per_key = 10` yields ~0.82% false-positive rate with k = 7 hashes).
  class BloomFilter
    DEFAULT_BITS_PER_KEY = 10
    MIN_BITS             = 64
    HEADER_SIZE          =  9 # num_hashes (1) + num_bits (4) + byte_len (4)

    getter num_bits : Int32
    getter num_hashes : Int32
    getter bits : Bytes

    def initialize(expected_keys : Int32 = 1024, bits_per_key : Int32 = DEFAULT_BITS_PER_KEY)
      raise ArgumentError.new("bits_per_key must be >= 1, got #{bits_per_key}") if bits_per_key < 1
      keys = Math.max(1, expected_keys)
      raw_bits = Math.max(MIN_BITS, keys * bits_per_key)
      # Round up to a whole number of bytes so every allocated bit is utilized.
      @num_bits = ((raw_bits + 7) // 8) * 8
      @num_hashes = (bits_per_key * Math.log(2.0)).round.to_i32.clamp(1, 30)
      @bits = Bytes.new(@num_bits // 8, 0_u8)
    end

    protected def initialize(@num_bits : Int32, @num_hashes : Int32, @bits : Bytes)
    end

    # Builds a populated `BloomFilter` from an enumerable of keys.
    def self.build(keys : Indexable(Bytes), bits_per_key : Int32 = DEFAULT_BITS_PER_KEY) : BloomFilter
      filter = new(Math.max(1, keys.size), bits_per_key)
      keys.each { |k| filter.add(k) }
      filter
    end

    # Adds a key to the filter.
    def add(key : Bytes) : Nil
      h1, h2 = BloomFilter.double_hash(key)
      ptr = @bits.to_unsafe
      m = @num_bits.to_u128
      h = h1
      i = 0
      k = @num_hashes
      while i < k
        bit_idx = ((h.to_u128 &* m) >> 64).to_i32
        ptr[bit_idx >> 3] |= (1_u8 << (bit_idx & 7))
        h &+= h2
        i += 1
      end
    end

    # Returns `false` if `key` is definitely absent; `true` if it may be present.
    def might_contain?(key : Bytes) : Bool
      h1, h2 = BloomFilter.double_hash(key)
      might_contain_hashes?(h1, h2)
    end

    # Zero-allocation probe using precomputed `(h1, h2)` hashes from `BloomFilter.double_hash`.
    @[AlwaysInline]
    def might_contain_hashes?(h1 : UInt64, h2 : UInt64) : Bool
      ptr = @bits.to_unsafe
      m = @num_bits.to_u128
      h = h1
      i = 0
      k = @num_hashes
      while i < k
        bit_idx = ((h.to_u128 &* m) >> 64).to_i32
        return false if (ptr[bit_idx >> 3] & (1_u8 << (bit_idx & 7))) == 0_u8
        h &+= h2
        i += 1
      end
      true
    end

    # Serializes the Bloom filter into a compact binary byte slice.
    def to_bytes : Bytes
      buf = Bytes.new(HEADER_SIZE + @bits.size)
      buf[0] = @num_hashes.to_u8
      IO::ByteFormat::LittleEndian.encode(@num_bits.to_u32, buf[1, 4])
      IO::ByteFormat::LittleEndian.encode(@bits.size.to_u32, buf[5, 4])
      @bits.copy_to(buf + HEADER_SIZE) unless @bits.empty?
      buf
    end

    # Deserializes a `BloomFilter` from bytes produced by `#to_bytes`.
    def self.from_bytes(bytes : Bytes) : BloomFilter
      if bytes.size < HEADER_SIZE
        raise CorruptionError.new("Truncated BloomFilter header: expected at least #{HEADER_SIZE} bytes, got #{bytes.size}")
      end

      num_hashes = bytes[0].to_i32
      num_bits = IO::ByteFormat::LittleEndian.decode(UInt32, bytes[1, 4]).to_i32
      byte_len = IO::ByteFormat::LittleEndian.decode(UInt32, bytes[5, 4]).to_i32

      if num_hashes < 1 || num_bits < 1 || byte_len != (num_bits + 7) // 8
        raise CorruptionError.new("Corrupted BloomFilter header (num_hashes=#{num_hashes}, num_bits=#{num_bits}, byte_len=#{byte_len})")
      end
      if bytes.size < HEADER_SIZE + byte_len
        raise CorruptionError.new("Truncated BloomFilter bitset: expected #{HEADER_SIZE + byte_len} bytes, got #{bytes.size}")
      end

      bits = Bytes.new(byte_len)
      bytes[HEADER_SIZE, byte_len].copy_to(bits)
      new(num_bits, num_hashes, bits)
    end

    # Computes two independent 64-bit hashes:
    # - `h1`: 64-bit FNV-1a finalized with SplitMix64 avalanche
    # - `h2`: 64-bit Murmur-style mix finalized with MurmurHash3 fmix64 (forced odd)
    @[AlwaysInline]
    def self.double_hash(key : Bytes) : {UInt64, UInt64}
      ptr = key.to_unsafe
      len = key.size

      h1 = 0xcbf29ce484222325_u64
      h2 = 0x9e3779b97f4a7c15_u64 ^ len.to_u64

      i = 0
      while i + 8 <= len
        word = (ptr + i).as(Pointer(UInt64)).value
        h1 = (h1 ^ word) &* 0x100000001b3_u64

        k = word &* 0x87c37b91114253d5_u64
        k = (k << 31) | (k >> 33)
        k &*= 0x4cf5ad432745937f_u64
        h2 ^= k
        h2 = ((h2 << 27) | (h2 >> 37)) &* 5_u64 &+ 0x52dce729_u64
        i += 8
      end

      while i < len
        b = ptr[i].to_u64
        h1 = (h1 ^ b) &* 0x100000001b3_u64
        h2 = (h2 ^ (b &+ 0x9e3779b97f4a7c15_u64)) &* 0xff51afd7ed558ccd_u64
        h2 = (h2 << 13) | (h2 >> 51)
        i += 1
      end

      # SplitMix64 finalizer for h1
      h1 ^= h1 >> 30
      h1 &*= 0xbf58476d1ce4e5b9_u64
      h1 ^= h1 >> 27
      h1 &*= 0x94d049bb133111eb_u64
      h1 ^= h1 >> 31

      # MurmurHash3 fmix64 finalizer for h2
      h2 ^= len.to_u64
      h2 ^= h2 >> 33
      h2 &*= 0xff51afd7ed558ccd_u64
      h2 ^= h2 >> 33
      h2 &*= 0xc4ceb9fe1a85ec53_u64
      h2 ^= h2 >> 33
      h2 |= 1_u64

      {h1, h2}
    end
  end
end
