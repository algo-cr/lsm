require "lru-cache"

module Lsm
  # Thread-safe bounded-byte LRU cache for verified, decompressed SSTable data
  # blocks, shared across all `SSTableReader`s within an `Lsm::Engine`.
  #
  # Backed by `LruCache::ByteCache` from `algo-cr/lru-cache`. Passing
  # `capacity_bytes <= 0` creates a disabled no-op cache.
  #
  # ```
  # cache = Lsm::BlockCache.new(16_i64 * 1024 * 1024) # 16 MiB
  # engine = Lsm::Engine.new("/tmp/lsm-cached", block_cache: cache)
  # engine.close
  # cache.hits # => 0
  # ```
  class BlockCache
    # Default cache capacity in bytes (32 MiB).
    DEFAULT_CAPACITY_BYTES = 32_i64 * 1024 * 1024 # 32 MiB

    @cache : ::LruCache::ByteCache({UInt64, UInt64}, Bytes)

    # Creates a new bounded LRU block cache with the given byte budget.
    # Passing `capacity_bytes <= 0` disables caching.
    def initialize(capacity_bytes : Int = DEFAULT_CAPACITY_BYTES)
      @cache = ::LruCache::ByteCache({UInt64, UInt64}, Bytes).new(capacity_bytes)
    end

    # Maximum memory budget of the cache in bytes.
    def capacity_bytes : Int64
      @cache.capacity_bytes
    end

    # Total bytes currently occupied by cached blocks.
    def used_bytes : Int64
      @cache.used_bytes
    end

    # Number of blocks currently stored in the cache.
    def size : Int32
      @cache.size
    end

    # Cumulative count of cache hits since creation.
    def hits : Int64
      @cache.hits
    end

    # Cumulative count of cache misses since creation.
    def misses : Int64
      @cache.misses
    end

    # Cumulative count of block evictions due to capacity limits.
    def evictions : Int64
      @cache.evictions
    end

    # Returns `true` if the cache has a positive byte capacity.
    def enabled? : Bool
      @cache.enabled?
    end

    # Looks up the cached block for `{table_id, block_offset}`, returning
    # `nil` on a miss or when the cache is disabled.
    def get(table_id : UInt64, block_offset : UInt64) : Bytes?
      @cache.get({table_id, block_offset})
    end

    # Inserts or replaces the cached block `data` for `{table_id, block_offset}`,
    # charging `data.size` bytes against the cache capacity.
    def put(table_id : UInt64, block_offset : UInt64, data : Bytes) : Nil
      @cache.put({table_id, block_offset}, data, cost: data.size.to_i64)
      nil
    end

    # Evicts all cached blocks belonging to `table_id`.
    def invalidate_table(table_id : UInt64) : Nil
      @cache.delete_if { |k, _| k[0] == table_id }
      nil
    end

    # Removes all entries from the cache.
    def clear : Nil
      @cache.clear
    end
  end
end
