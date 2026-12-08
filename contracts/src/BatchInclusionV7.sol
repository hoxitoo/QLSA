// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import "./verifier/Poseidon2MerkleVerifierT8.sol";

/// @notice The one view of a registry this contract needs.
interface IBatchFinality {
    function isBatchFinalized(bytes32 merkleRoot) external view returns (bool);
}

/// @title BatchInclusionV7 — "is THIS transaction in a finalized batch?"
///
/// `BatchRegistryV7` knows batches, not transactions: it records that a batch
/// root R was finalized. A client contract — an exchange settling a withdrawal,
/// a bank's ledger accepting a payment — needs the per-transaction question.
/// This answers it with no storage and without touching the registry, so it
/// works against any `BatchRegistryV7` already deployed (R has had this meaning
/// since the aggregation tree landed).
///
/// # What a "yes" means
///
/// R is the aggregation tree's MEMBERSHIP root. Every leaf is
///
///     inner2 = compress_t8(traceRoot10, traceRoot8)
///     inner  = compress_t8(txId(txHash), inner2)
///     leaf   = compress_t8(LEAF_DOMAIN, inner)
///
/// (Rust `batch_tree::batch_leaf_dual`), binding the transaction hash's first
/// 124 bits to the trace roots of the two proofs that verified its signature,
/// and the aggregation tree proved every leaf's statement under R. So a path
/// from this transaction's leaf to a FINALIZED R says: this transaction's
/// signature is among those the finalized batch proof covers.
///
/// What it does not say — the limits the batch proof itself has, unchanged:
/// the FIPS 204 hash step is outside the circuit (limitation 0), and on-chain
/// verification is VFRI-partial. And `txId` is 124 bits of the hash: finding a
/// different transaction with the same 124 bits is ~2^62 work, the same bound as
/// every t=8 node in the tree.
///
/// The proof data — both trace roots, the index and the siblings — comes from
/// the aggregator (Rust `vfri2_bridge::batch_inclusion_proofs`).
///
/// **`index` is not an identifier — do not key anything on it.** The tree
/// duplicates the last node of an odd level, so the last member's path also
/// verifies at the index one past its own (pinned by the Rust test
/// `every_member_gets_an_inclusion_proof_that_lands_on_r`), and with an empty
/// path (a one-member batch) the index is not read at all. Neither lets a
/// non-member in; they only mean the same member can be shown at two indices.
/// To deduplicate, key on `txHash` — or better, on the sender's nonce, which is
/// what replay protection is for.
///
/// `registry` must be a contract exposing `isBatchFinalized`; any other address
/// makes the call revert rather than answer.
contract BatchInclusionV7 {
    uint256 private constant P = 0x7FFFFFFF; // M31

    /// @notice Rust `batch_tree::LEAF_DOMAIN`, packed as a t=8 node. It is what
    ///         keeps a leaf from being presented as an internal node.
    bytes32 public constant LEAF_DOMAIN = bytes32(
        (uint256(1421959497) << 96) | (uint256(1730427068) << 64)
            | (uint256(1993284430) << 32) | uint256(1732805141)
    );

    /// @notice The deepest path accepted — 2^32 members, far past any batch.
    uint256 public constant MAX_DEPTH = 32;

    /// @notice A transaction hash's first 124 bits as a t=8 node: the first 16
    ///         bytes read LITTLE-endian, cut into four 31-bit words.
    ///
    /// Mirrors Rust `batch_tree::words_from_hash` exactly, byte order included.
    function txIdNode(bytes32 txHash) public pure returns (bytes32) {
        uint256 bits;
        for (uint256 i = 0; i < 16; ++i) {
            bits |= uint256(uint8(txHash[i])) << (8 * i);
        }
        uint256 w0 = bits & P;
        uint256 w1 = (bits >> 31) & P;
        uint256 w2 = (bits >> 62) & P;
        uint256 w3 = (bits >> 93) & P;
        return bytes32((w0 << 96) | (w1 << 64) | (w2 << 32) | w3);
    }

    /// @notice A member's leaf (Rust `batch_tree::batch_leaf_dual`).
    function batchLeaf(bytes32 txHash, bytes32 traceRoot10, bytes32 traceRoot8)
        public
        pure
        returns (bytes32)
    {
        bytes32 inner2 = Poseidon2MerkleVerifierT8.hashPair(traceRoot10, traceRoot8);
        bytes32 inner = Poseidon2MerkleVerifierT8.hashPair(txIdNode(txHash), inner2);
        return Poseidon2MerkleVerifierT8.hashPair(LEAF_DOMAIN, inner);
    }

    /// @notice Does the leaf of `txHash` sit at `index` under `merkleRoot`?
    ///         Pure — says nothing about finalization; see `isIncluded`.
    ///
    /// A trace root must be a CANONICAL t=8 node — high 16 bytes zero, every
    /// word below P — as the prover writes it. The hash reads only the low 16
    /// bytes and reduces words mod P, so a non-canonical spelling would hash
    /// like the canonical one; refusing it keeps one encoding per proof.
    function isMember(
        bytes32 merkleRoot,
        bytes32 txHash,
        bytes32 traceRoot10,
        bytes32 traceRoot8,
        uint256 index,
        bytes32[] calldata siblings
    ) public pure returns (bool) {
        if (!_canonical(traceRoot10) || !_canonical(traceRoot8) || !_canonical(merkleRoot)) {
            return false;
        }
        if (siblings.length > MAX_DEPTH) return false;
        return Poseidon2MerkleVerifierT8.verify(
            merkleRoot,
            batchLeaf(txHash, traceRoot10, traceRoot8),
            index,
            siblings.length,
            siblings
        );
    }

    /// @notice The question a client contract asks: is `txHash` a member of a
    ///         batch that `registry` has FINALIZED?
    function isIncluded(
        IBatchFinality registry,
        bytes32 merkleRoot,
        bytes32 txHash,
        bytes32 traceRoot10,
        bytes32 traceRoot8,
        uint256 index,
        bytes32[] calldata siblings
    ) external view returns (bool) {
        return isMember(merkleRoot, txHash, traceRoot10, traceRoot8, index, siblings)
            && registry.isBatchFinalized(merkleRoot);
    }

    function _canonical(bytes32 node) private pure returns (bool) {
        uint256 v = uint256(node);
        if (v >> 128 != 0) return false;
        return ((v >> 96) & 0xFFFFFFFF) < P
            && ((v >> 64) & 0xFFFFFFFF) < P
            && ((v >> 32) & 0xFFFFFFFF) < P
            && (v & 0xFFFFFFFF) < P;
    }
}
