require "sync"

module Lsm
  # Thread-safe bounded-byte LRU cache for verified, decompressed SSTable data
  # blocks, shared across all `SSTableReader`s within an `Lsm::Engine`.
  class BlockCache
    DEFAULT_CAPACITY_BYTES = 32_i64 * 1024 * 1024 # 32 MiB

    private struct CacheKey
      getter table_id : UInt64
      getter block_offset : UInt64

      def initialize(@table_id : UInt64, @block_offset : UInt64)
      end

      def_equals_and_hash @table_id, @block_offset
    end

    private class Node
      property key : CacheKey
      property data : Bytes
      property prev : Node? = nil
      property next : Node? = nil

      def initialize(@key : CacheKey, @data : Bytes)
      end
    end

    getter capacity_bytes : Int64

    @mutex = Sync::Mutex.new
    @entries = Hash(CacheKey, Node).new
    @by_table = Hash(UInt64, Array(CacheKey)).new
    @head : Node? = nil # LRU
    @tail : Node? = nil # MRU
    @used_bytes : Int64 = 0_i64
    @hits : Int64 = 0_i64
    @misses : Int64 = 0_i64
    @evictions : Int64 = 0_i64

    def initialize(@capacity_bytes : Int64 = DEFAULT_CAPACITY_BYTES)
      raise ArgumentError.new("capacity_bytes must be non-negative, got #{@capacity_bytes}") if @capacity_bytes < 0_i64
    end

    def used_bytes : Int64
      @mutex.synchronize { @used_bytes }
    end

    def size : Int32
      @mutex.synchronize { @entries.size }
    end

    def hits : Int64
      @mutex.synchronize { @hits }
    end

    def misses : Int64
      @mutex.synchronize { @misses }
    end

    def evictions : Int64
      @mutex.synchronize { @evictions }
    end

    def enabled? : Bool
      @capacity_bytes > 0_i64
    end

    def get(table_id : UInt64, block_offset : UInt64) : Bytes?
      return nil if @capacity_bytes <= 0_i64
      key = CacheKey.new(table_id, block_offset)
      @mutex.synchronize do
        if node = @entries[key]?
          touch_locked(node)
          @hits += 1_i64
          return node.data
        end
        @misses += 1_i64
      end
      nil
    end

    def put(table_id : UInt64, block_offset : UInt64, data : Bytes) : Nil
      size = data.size.to_i64
      return if @capacity_bytes <= 0_i64 || size > @capacity_bytes

      key = CacheKey.new(table_id, block_offset)
      @mutex.synchronize do
        if existing = @entries[key]?
          @used_bytes -= existing.data.size.to_i64
          existing.data = data
          touch_locked(existing)
          while @used_bytes + size > @capacity_bytes && (head = @head) && !head.same?(existing)
            evict_node_locked(head)
          end
          @used_bytes += size
          return
        end

        while @used_bytes + size > @capacity_bytes && (head = @head)
          evict_node_locked(head)
        end

        node = Node.new(key, data)
        @entries[key] = node
        (@by_table[table_id] ||= [] of CacheKey) << key
        append_locked(node)
        @used_bytes += size
      end
    end

    def invalidate_table(table_id : UInt64) : Nil
      return if @capacity_bytes <= 0_i64
      @mutex.synchronize do
        if keys = @by_table.delete(table_id)
          keys.each do |k|
            if node = @entries.delete(k)
              unlink_locked(node)
              @used_bytes -= node.data.size.to_i64
            end
          end
        end
      end
    end

    def clear : Nil
      @mutex.synchronize do
        @entries.clear
        @by_table.clear
        @head = nil
        @tail = nil
        @used_bytes = 0_i64
      end
    end

    @[AlwaysInline]
    private def touch_locked(node : Node) : Nil
      return if node.same?(@tail)
      unlink_locked(node)
      append_locked(node)
    end

    @[AlwaysInline]
    private def append_locked(node : Node) : Nil
      node.prev = @tail
      node.next = nil
      if tail = @tail
        tail.next = node
      else
        @head = node
      end
      @tail = node
    end

    @[AlwaysInline]
    private def unlink_locked(node : Node) : Nil
      prev_n = node.prev
      next_n = node.next
      if prev_n
        prev_n.next = next_n
      else
        @head = next_n
      end
      if next_n
        next_n.prev = prev_n
      else
        @tail = prev_n
      end
      node.prev = nil
      node.next = nil
    end

    private def evict_node_locked(node : Node) : Nil
      @entries.delete(node.key)
      unlink_locked(node)
      @used_bytes -= node.data.size.to_i64
      @evictions += 1_i64
    end
  end
end
