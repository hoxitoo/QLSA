export interface TransactionPayload {
  sender: string;      // 64-char hex address
  recipient: string;   // 64-char hex address
  amount: number;
  nonce: number;
  publicKey: string;   // hex-encoded ML-DSA public key
  signature: string;   // hex-encoded ML-DSA signature
}

export interface SubmitResult {
  accepted: boolean;
  mempoolSize: number;
  error?: string;
  /** 64-char hex SHA3-256 hash; set when accepted is true. */
  txHash?: string;
}

/**
 * Lifecycle status of a submitted transaction.
 *
 * `status` is one of:
 * - `"pending"`  — in the mempool, not yet batched
 * - `"batched"`  — included in a batch; `batchId` is set
 * - `"unknown"`  — not found in mempool or recent history
 */
export interface TransactionStatus {
  txHash: string;
  status: "pending" | "batched" | "unknown";
  batchId?: string;
}

/**
 * A transaction's proof of membership in its batch root R — the arguments of
 * `BatchInclusionV7.isIncluded(registry, merkleRoot, txHash, traceRoot10,
 * traceRoot8, index, siblings)` besides the registry, all 0x-hex. Whether R is
 * FINALIZED is the registry's answer: `isIncluded` asks it on-chain.
 *
 * `index` is not an identifier (the last member of an odd tree level also
 * verifies at index + 1); key on `txHash`.
 */
export interface TransactionInclusion {
  txHash: string;
  batchId: string;
  merkleRoot: string;
  traceRoot10: string;
  traceRoot8: string;
  index: number;
  siblings: string[];
}

export interface WitnessStatus {
  hasWitness: boolean;
  onchainCommitment?: string;  // 32-char hex — alias for vfri7CommitmentLog10 (backward compat)
  cTildeHex?: string;          // 96-char hex — legacy V3/V4 path only; undefined for VFRI7+
  maxNorms: number[];          // legacy V3/V4 path only; empty for VFRI7+
  /**
   * Commitment pair per verifier protocol, keyed by protocol name
   * ("vfri7".."vfri11"). Build against this and `protocols`: the flat
   * `hasVfriN` fields below cannot express a protocol added after they were
   * written, which is how this SDK came to report four `false`s when the
   * deployed default stack moved to VFRI11.
   */
  commitments?: Record<string, { log10_commitment: string; log8_commitment: string }>;
  /** Protocols a proof was generated under, in generation order. */
  protocols?: string[];
  // ── Legacy flat fields (deprecated) ──
  // VFRI7 cross-bound ML-DSA V23 proof commitments (MVP-5)
  hasVfri7: boolean;
  vfri7CommitmentLog10?: string;  // 32-char hex (16-byte binding, LOG=10 group)
  vfri7CommitmentLog8?: string;   // 32-char hex (16-byte binding, LOG=8 group)
  nFriQueries: number;            // FRI queries used; 0 = extension not available
  friSecurityBits: number;        // 6 × nFriQueries + 10
  // VFRI8 Poseidon2 trace commitment
  hasVfri8: boolean;
  vfri8CommitmentLog10?: string;  // 32-char hex (Poseidon2 backend)
  vfri8CommitmentLog8?: string;   // 32-char hex (Poseidon2 backend)
  // VFRI9 (last-layer FRI check, wide Poseidon2 nodes, full-root FS)
  hasVfri9: boolean;
  vfri9CommitmentLog10?: string;  // 32-char hex (Poseidon2W backend)
  vfri9CommitmentLog8?: string;   // 32-char hex (Poseidon2W backend)
  // VFRI10 (VFRI9 protocol on the Poseidon2 t=4 hash backend; num_folds=6)
  hasVfri10: boolean;
  vfri10CommitmentLog10?: string;  // 32-char hex (Poseidon2 t=4 backend)
  vfri10CommitmentLog8?: string;   // 32-char hex (Poseidon2 t=4 backend)
}

export interface BatchStatus {
  batchId: string;
  txCount: number;
  merkleRoot: string;       // hex (128 chars for SHA3-512)
  isProven: boolean;
  starkCommitment?: string;
  hasWitness: boolean;
  witnessCommitment?: string;  // 32-char hex (16-byte binding for tx[0])
  // VFRI7 cross-bound ML-DSA V23 proof commitments (MVP-5)
  /**
   * Commitment pair per verifier protocol, keyed by protocol name
   * ("vfri7".."vfri11"). Build against this and `protocols`: the flat
   * `hasVfriN` fields below cannot express a protocol added after they were
   * written, which is how this SDK came to report four `false`s when the
   * deployed default stack moved to VFRI11.
   */
  commitments?: Record<string, { log10_commitment: string; log8_commitment: string }>;
  /** Protocols a proof was generated under, in generation order. */
  protocols?: string[];
  // ── Legacy flat fields (deprecated) ──
  hasVfri7: boolean;
  vfri7CommitmentLog10?: string;  // 32-char hex (16-byte binding, LOG=10 group)
  vfri7CommitmentLog8?: string;   // 32-char hex (16-byte binding, LOG=8 group)
  // VFRI8 Poseidon2 trace commitment
  hasVfri8: boolean;
  vfri8CommitmentLog10?: string;  // 32-char hex (Poseidon2 backend)
  vfri8CommitmentLog8?: string;   // 32-char hex (Poseidon2 backend)
  // VFRI9 (last-layer FRI check, wide Poseidon2 nodes, full-root FS)
  hasVfri9: boolean;
  vfri9CommitmentLog10?: string;  // 32-char hex (Poseidon2W backend)
  vfri9CommitmentLog8?: string;   // 32-char hex (Poseidon2W backend)
  // VFRI10 (VFRI9 protocol on the Poseidon2 t=4 hash backend; num_folds=6)
  hasVfri10: boolean;
  vfri10CommitmentLog10?: string;  // 32-char hex (Poseidon2 t=4 backend)
  vfri10CommitmentLog8?: string;   // 32-char hex (Poseidon2 t=4 backend)
  /** Whether EVERY signature is covered by the tree proof (and so `getInclusion` can serve each tx). */
  hasTreeProof?: boolean;
  /** R, 0x-hex — the `merkleRoot` BatchRegistryV7 / BatchInclusionV7 take. NOT `merkleRoot` above (pre-proof SHA3 root). */
  treeMerkleRoot?: string;
}

export interface NodeStats {
  transactionsReceived: number;
  transactionsBatched: number;
  batchesCreated: number;
  proofsGenerated: number;
  pending: number;
  nFriQueries: number;      // configured FRI queries per proof group
  friSecurityBits: number;  // 6 × nFriQueries + 10
}

export interface NodeConfig {
  nFriQueries: number;      // FRI queries per proof group (on-chain security parameter)
  friSecurityBits: number;  // 6 × nFriQueries + 10
  minBatchSize: number;     // minimum transactions required to create a batch
  maxBatchSize: number;     // maximum transactions per batch
  mempoolCapacity: number;  // maximum transactions held in the mempool
  version: string;          // aggregator API version
}

/** Response from GET /batches (via AggregatorClient.listBatches). */
export interface BatchListResult {
  /** Recent batches, newest first (up to `limit` items). */
  batches: BatchStatus[];
  /** Total number of batches held in the node's in-memory history. */
  total: number;
}

/** Snapshot of the aggregator mempool (GET /mempool). */
export interface MempoolStatus {
  /** Current number of pending transactions. */
  size: number;
  /** Maximum mempool capacity configured on this node. */
  capacity: number;
  /** First `min(size, limit)` pending tx hashes in FIFO order (64-char hex). */
  txHashes: string[];
}

/** Transaction history for a sender address (GET /address/{sender}/transactions). */
export interface SenderTxHistory {
  /** The sender address (64-char hex). */
  sender: string;
  /** Transaction hashes (newest-first, pending before batched), up to `limit`. */
  txHashes: string[];
  /** How many of the returned hashes are currently pending in the mempool. */
  pendingCount: number;
  /** Total tx count for this sender (across pending + batched), before limit. */
  total: number;
  /** The limit used for this query. */
  limit: number;
}
