module Lsm
  # Base exception class for all LSM storage engine errors.
  class Error < Exception
  end

  # Raised when on-disk data (SSTable, WAL, Manifest, BloomFilter, or WriteBatch)
  # fails integrity, framing, magic, format version, or IEEE CRC32 verification.
  class CorruptionError < Error
  end
end
