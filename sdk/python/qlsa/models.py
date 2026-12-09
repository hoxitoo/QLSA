from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class MempoolStatus:
    """Snapshot of the aggregator mempool.

    ``tx_hashes`` contains the first ``min(size, limit)`` pending transaction
    hashes in FIFO (submission) order.
    """
    size: int
    capacity: int
    tx_hashes: list[str] = field(default_factory=list)


@dataclass
class SenderTxHistory:
    """Transaction history for a sender address (pending + batched, newest-first).

    Retrieved from GET /address/{sender}/transactions.
    """
    sender: str          # 64-char hex address
    tx_hashes: list[str]  # newest-first, up to limit
    pending_count: int   # how many are currently pending in mempool
    total: int           # total across pending + batched (before limit)
    limit: int           # the limit used


@dataclass
class SubmitResult:
    accepted: bool
    error: str | None = None
    mempool_size: int = 0
    tx_hash: str | None = None  # hex; set when accepted=True


@dataclass
class TransactionStatus:
    """Status of a submitted transaction.

    ``status`` is one of:
    - ``"pending"``  — in mempool, not yet batched
    - ``"batched"``  — included in a batch; ``batch_id`` is set
    - ``"unknown"``  — not found in mempool or recent history
    """
    tx_hash: str
    status: str
    batch_id: str | None = None


@dataclass
class TransactionInclusion:
    """A transaction's proof of membership in its batch root R.

    The fields are the arguments of ``BatchInclusionV7.isIncluded(registry,
    merkle_root, tx_hash, trace_root10, trace_root8, index, siblings)`` besides
    the registry — all 0x-hex, ready for a web3 call. Whether R is FINALIZED is
    the registry's answer: ``isIncluded`` asks it on-chain.

    ``index`` is not an identifier (the last member of an odd tree level also
    verifies at ``index + 1``); key on ``tx_hash``.
    """
    tx_hash: str
    batch_id: str
    merkle_root: str
    trace_root10: str
    trace_root8: str
    index: int
    siblings: list[str]

    def contract_args(self) -> tuple[str, str, str, str, int, list[str]]:
        """``(merkleRoot, txHash, traceRoot10, traceRoot8, index, siblings)`` —
        pass after the registry address to ``BatchInclusionV7.isIncluded``."""
        return (self.merkle_root, self.tx_hash, self.trace_root10,
                self.trace_root8, self.index, list(self.siblings))


@dataclass
class WitnessStatus:
    """Result of an ML-DSA-65 arithmetic witness STARK proof.

    Carries a protocol-keyed view plus the historical flat fields; see
    `protocols` / `commitments`.
    """

    has_witness: bool
    # Legacy V3/V4 fields (kept for backward compatibility; None when VFRI7+ is used).
    onchain_commitment: str | None = None  # 32-char hex — mapped to vfri7_commitment_log10
    c_tilde_hex: str | None = None         # 96-char hex — not available in VFRI7+ path
    max_norms: list[int] = field(default_factory=list)
    # ── Protocol-keyed view (preferred) ───────────────────────────────────────
    #
    # `protocols` names which verifier protocols a proof was generated under, and
    # `commitments` carries each one's pair. Build against these: the flat
    # `has_vfriN` fields below cannot express a protocol added after they were
    # written, which is how this SDK came to report four `false`s when the
    # default stack moved to VFRI11.
    protocols: list[str] = field(default_factory=list)
    commitments: dict[str, dict[str, str]] = field(default_factory=dict)

    def commitment_for(self, protocol: str) -> dict[str, str] | None:
        """The (log10, log8) commitment pair for `protocol`, or None."""
        return self.commitments.get(protocol)

    def has_protocol(self, protocol: str) -> bool:
        return protocol in self.commitments

    # ── Legacy flat fields (deprecated) ───────────────────────────────────────
    # VFRI7 cross-bound fields (MVP-5)
    has_vfri7: bool = False
    vfri7_commitment_log10: str | None = None  # 32-char hex
    vfri7_commitment_log8:  str | None = None  # 32-char hex
    n_fri_queries: int = 0     # FRI queries used; 0 = extension not available
    fri_security_bits: int = 0 # 6 × n_fri_queries + 10; 0 = extension not available
    # VFRI8 Poseidon2 trace commitment fields
    has_vfri8: bool = False
    vfri8_commitment_log10: str | None = None  # 32-char hex (Poseidon2 backend)
    vfri8_commitment_log8:  str | None = None  # 32-char hex (Poseidon2 backend)
    # VFRI9 fields (last-layer FRI check, wide Poseidon2 nodes, full-root FS)
    has_vfri9: bool = False
    vfri9_commitment_log10: str | None = None  # 32-char hex (Poseidon2W backend)
    vfri9_commitment_log8:  str | None = None  # 32-char hex (Poseidon2W backend)
    # VFRI10 fields (VFRI9 protocol on the Poseidon2 t=4 hash backend; num_folds=6)
    has_vfri10: bool = False
    vfri10_commitment_log10: str | None = None  # 32-char hex (Poseidon2 t=4 backend)
    vfri10_commitment_log8:  str | None = None  # 32-char hex (Poseidon2 t=4 backend)


@dataclass
class BatchStatus:
    batch_id: str
    tx_count: int
    merkle_root: str       # hex string (128 chars for SHA3-512)
    is_proven: bool
    stark_commitment: str | None = None
    has_witness: bool = False
    witness_commitment: str | None = None  # 32-char hex (16-byte binding for tx[0])
    # ── Protocol-keyed view (preferred) ───────────────────────────────────────
    #
    # `protocols` names which verifier protocols a proof was generated under, and
    # `commitments` carries each one's pair. Build against these: the flat
    # `has_vfriN` fields below cannot express a protocol added after they were
    # written, which is how this SDK came to report four `false`s when the
    # default stack moved to VFRI11.
    protocols: list[str] = field(default_factory=list)
    commitments: dict[str, dict[str, str]] = field(default_factory=dict)

    def commitment_for(self, protocol: str) -> dict[str, str] | None:
        """The (log10, log8) commitment pair for `protocol`, or None."""
        return self.commitments.get(protocol)

    def has_protocol(self, protocol: str) -> bool:
        return protocol in self.commitments

    # ── Legacy flat fields (deprecated) ───────────────────────────────────────
    # VFRI7 cross-bound ML-DSA V23 proofs (MVP-5)
    has_vfri7: bool = False
    vfri7_commitment_log10: str | None = None  # 32-char hex
    vfri7_commitment_log8:  str | None = None  # 32-char hex
    # VFRI8 Poseidon2 trace commitment
    has_vfri8: bool = False
    vfri8_commitment_log10: str | None = None  # 32-char hex (Poseidon2 backend)
    vfri8_commitment_log8:  str | None = None  # 32-char hex (Poseidon2 backend)
    # VFRI9 (last-layer FRI check, wide Poseidon2 nodes, full-root FS)
    has_vfri9: bool = False
    vfri9_commitment_log10: str | None = None  # 32-char hex (Poseidon2W backend)
    vfri9_commitment_log8:  str | None = None  # 32-char hex (Poseidon2W backend)
    # VFRI10 (VFRI9 protocol on the Poseidon2 t=4 hash backend; num_folds=6)
    has_vfri10: bool = False
    vfri10_commitment_log10: str | None = None  # 32-char hex (Poseidon2 t=4 backend)
    vfri10_commitment_log8:  str | None = None  # 32-char hex (Poseidon2 t=4 backend)
    # ── Aggregation tree (BatchRegistryV7 path) ───────────────────────────────
    #: Whether EVERY signature in the batch is covered by the tree proof — and
    #: hence whether ``get_inclusion`` can serve each transaction's proof.
    has_tree_proof: bool = False
    #: **R**, 0x-hex — the ``merkleRoot`` BatchRegistryV7 / BatchInclusionV7
    #: take. NOT ``merkle_root`` above, which is the pre-proof SHA3 root.
    tree_merkle_root: str | None = None


@dataclass
class NodeStats:
    transactions_received: int
    transactions_batched: int
    batches_created: int
    proofs_generated: int
    pending: int
    n_fri_queries: int = 1          # configured FRI queries per proof group
    fri_security_bits: int = 16     # 6 × n_fri_queries + 10


@dataclass
class NodeConfig:
    """Static configuration parameters of the aggregator node.

    Retrieved from GET /node/config. Useful for discovering the security
    level and batch size limits without inspecting environment variables.
    """
    n_fri_queries: int       # FRI queries per proof group (on-chain security parameter)
    fri_security_bits: int   # 6 × n_fri_queries + 10
    min_batch_size: int      # minimum transactions required to create a batch
    max_batch_size: int      # maximum transactions per batch
    mempool_capacity: int    # maximum transactions held in the mempool
    version: str = "0.1.0"  # aggregator API version
