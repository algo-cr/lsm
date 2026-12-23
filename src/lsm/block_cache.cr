require "lru-cache"

module Lsm
  # Thread-safe bounded-byte LRU cache for verified, decompressed SSTable data
  # blocks, shared across all `SSTableReader`s within an `Lsm::Engine`.
  #
  # Backed by `LruCache::ByteCache` from `algo-cr/lru-cache`.
  class BlockCache
    DEFAULT_CAPACITY_BYTES = 32_i64 * 1024 * 1024 # 32 MiB

    @cache : ::LruCache::ByteCache({UInt64, UInt64}, Bytes)

    def initialize(capacity_bytes : Int = DEFAULT_CAPACITY_BYTES)
      @cache = ::LruCache::ByteCache({UInt64, UInt64}, Bytes).new(capacity_bytes)
    end

    def capacity_bytes : Int64
      @cache.capacity_bytes
    end

    def used_bytes : Int64
      @cache.used_bytes
    end

    def size : Int32
      @cache.size
    end

    def hits : Int64
      @cache.hits
    end

    def misses : Int64
      @cache.misses
    end

    def evictions : Int64
      @cache.evictions
    end

    def enabled? : Bool
      @cache.enabled?
    end

    def get(table_id : UInt64, block_offset : UInt64) : Bytes?
      @cache.get({table_id, block_offset})
    end

    def put(table_id : UInt64, block_offset : UInt64, data : Bytes) : Nil
      @cache.put({table_id, block_offset}, data, cost: data.size.to_i64)
      nil
    end

    def invalidate_table(table_id : UInt64) : Nil
      @cache.delete_if { |k, _| k[0] == table_id }
      nil
    end

    def clear : Nil
      @cache.clear
    end
  end
end
