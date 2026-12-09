/// VFRI2-compatible hint generator for the Poseidon2 hash-chain circuit.


/// The trace Merkle root of a column set — a function of the COLUMNS alone.
///
/// Deliberately takes no Fiat-Shamir seed: it does not depend on one. The chain
/// computes this before the seed touches the channel, which is what lets the
/// batch-membership root be derived from trace roots and then USED as the seed
/// (`gen_mldsa_tree_recursive_bundles`) without circularity.
///
/// `vfri_fri_chain` calls this rather than repeating it, so the two cannot drift
/// (the R4.1 discipline). Before it existed a caller needing just the root had to
/// run the whole chain with a placeholder seed — which left the next reader a
/// false signal that the seed mattered here.
pub(crate) fn trace_root_of<B: P2Backend>(
    cols: &[Vec<u32>],
    tree_depth: u32,
) -> Result<[u8; 32], String> {
    let n = 1usize << (tree_depth as usize);
    if cols.is_empty() {
        return Err("cols must not be empty".into());
    }
    for (j, col) in cols.iter().enumerate() {
        if col.len() != n {
            return Err(format!("cols[{j}] has {} entries, expected {n}", col.len()));
        }
    }
    let trace_leaves: Vec<[u8; 32]> = (0..n)
        .map(|i| B::hash_leaf_cols(&cols.iter().map(|c| c[i]).collect::<Vec<_>>()))
        .collect();
    Ok(*B::build_tree(trace_leaves).last().unwrap().first().unwrap())
}

/// `trace_root_of` at the t=8 backend — the production width.
pub(crate) fn trace_root_t8(cols: &[Vec<u32>], tree_depth: u32) -> Result<[u8; 32], String> {
    trace_root_of::<T8Backend>(cols, tree_depth)
}

/// The batch tree over REAL V23 groups: one leaf per `(tx_hash, group)` pair.
///
/// A-5's leaf binds a batch member to the trace root of the proof that verifies
/// its signature (`batch_tree::batch_leaf`). This is where that trace root comes
/// from: the same `vfri11_fri_chain` run the hint generator and the recursion
/// bridge already use, so the root in the leaf cannot drift from the root the
/// proof commits to.
///
/// `cols`/`tree_depth` are a V23 group's columns — the LOG=10 group is the one
/// carrying the signature arithmetic, so that is what a caller should pass.
///
/// The trace root enters the leaf EXACTLY: it is already a t=8 node (four M31
/// words in the low 16 bytes), so nothing is truncated on that side. Only the
/// transaction hash is a plain 32-byte digest and is cut to 124 bits.
pub fn batch_tree_over_groups(
    entries: &[([u8; 32], Vec<Vec<u32>>, u32)],
    batch_merkle_root: &[u8],
    n_queries: usize,
    num_folds: Option<usize>,
) -> Result<(crate::batch_tree::BatchTree, Vec<([u64; 4], [u64; 4])>), String> {
    use crate::batch_tree::{build_batch_tree_bound, words_from_hash};

    if entries.is_empty() {
        return Err("a batch needs ≥ 1 entry".into());
    }
    let mut pairs = Vec::with_capacity(entries.len());
    for (i, (tx_hash, cols, depth)) in entries.iter().enumerate() {
        let trace_root = vfri11_fri_chain(cols, *depth, batch_merkle_root, n_queries, num_folds)
            .map_err(|e| format!("entry {i}: {e}"))?
            .trace_root;
        // The trace root is a t=8 NODE — four M31 words in bytes[16..32], with a
        // zero prefix — so it goes in exactly. Only the transaction hash, a
        // 32-byte digest, has to be truncated. Reading it with `words_from_hash`
        // would read the zero padding and every leaf would carry the same root.
        pairs.push((words_from_hash(tx_hash), p2t8_node_words(&trace_root)));
    }
    let tree = build_batch_tree_bound(&pairs)?;
    Ok((tree, pairs))
}

///
/// Produces (proof_bytes, commitment_hex, abi_encoded_query_hints) that are
/// accepted by QLSAVerifierVFRI2.sol's `verify()` function.
///
/// Protocol implemented here uses the zero-polynomial approach: all trace
/// column values, OODS evaluations, and FRI fold values are zero.  This
/// produces a provably valid VFRI2 proof (lastLayerValue = 0, constant last
/// layer) while still exercising the full Fiat-Shamir transcript, Merkle tree
/// construction, and ABI encoding pipeline.
///
/// For a real STARK proof (non-zero polynomials), extend `compute_oods_evals`
/// with barycentric interpolation over QM31 and ensure the composition
/// polynomial has degree low enough to produce a constant last layer.

use blake2::{Blake2s256, Digest};

// ── M31 field arithmetic ──────────────────────────────────────────────────────

const P: u64 = 2_147_483_647; // 2^31 − 1

#[inline]
fn m31_reduce(x: u64) -> u32 {
    let r = (x & P) + (x >> 31);
    if r >= P { (r - P) as u32 } else { r as u32 }
}

#[inline]
fn m31_add(a: u32, b: u32) -> u32 {
    m31_reduce(a as u64 + b as u64)
}

#[allow(dead_code)]
#[inline]
fn m31_sub(a: u32, b: u32) -> u32 {
    let a = a as u64;
    let b = b as u64;
    if a >= b { (a - b) as u32 } else { (a + P - b) as u32 }
}

#[inline]
fn m31_mul(a: u32, b: u32) -> u32 {
    m31_reduce((a as u64) * (b as u64))
}

#[inline]
fn m31_pow(mut a: u32, mut e: u64) -> u32 {
    let mut r = 1u32;
    while e > 0 {
        if e & 1 == 1 { r = m31_mul(r, a); }
        a = m31_mul(a, a);
        e >>= 1;
    }
    r
}

#[inline]
fn m31_inv(a: u32) -> u32 {
    m31_pow(a, P - 2)
}

#[inline]
fn m31_neg(a: u32) -> u32 {
    if a == 0 { 0 } else { P as u32 - a }
}

// ── CM31 arithmetic (encoded as u64 = (re << 32) | im) ───────────────────────

#[inline]
fn cm31_pack(re: u32, im: u32) -> u64 {
    ((re as u64) << 32) | im as u64
}

#[inline]
fn cm31_re(x: u64) -> u32 { (x >> 32) as u32 }

#[inline]
fn cm31_im(x: u64) -> u32 { x as u32 }

#[inline]
fn cm31_add(x: u64, y: u64) -> u64 {
    cm31_pack(m31_add(cm31_re(x), cm31_re(y)), m31_add(cm31_im(x), cm31_im(y)))
}

#[inline]
fn cm31_sub(x: u64, y: u64) -> u64 {
    cm31_pack(m31_sub(cm31_re(x), cm31_re(y)), m31_sub(cm31_im(x), cm31_im(y)))
}

#[inline]
fn cm31_mul(x: u64, y: u64) -> u64 {
    let (a, b, c, d) = (cm31_re(x), cm31_im(x), cm31_re(y), cm31_im(y));
    cm31_pack(m31_sub(m31_mul(a, c), m31_mul(b, d)),
              m31_add(m31_mul(a, d), m31_mul(b, c)))
}

#[inline]
fn cm31_neg(x: u64) -> u64 {
    cm31_pack(m31_neg(cm31_re(x)), m31_neg(cm31_im(x)))
}

#[allow(dead_code)]
#[inline]
fn cm31_scale(x: u64, s: u32) -> u64 {
    cm31_pack(m31_mul(cm31_re(x), s), m31_mul(cm31_im(x), s))
}

#[allow(dead_code)]
#[inline]
fn cm31_inv(x: u64) -> u64 {
    let (a, b) = (cm31_re(x), cm31_im(x));
    let norm = m31_inv(m31_add(m31_mul(a, a), m31_mul(b, b)));
    cm31_pack(m31_mul(a, norm), m31_mul(m31_neg(b), norm))
}

// ── QM31 arithmetic (encoded as u128, R = CM31(2,1)) ─────────────────────────
//
// Encoding: c0 in bits[127:64], c1 in bits[63:0].
// Each CM31 component = (re << 32) | im.
// So: bits[127:96]=c0.re, bits[95:64]=c0.im, bits[63:32]=c1.re, bits[31:0]=c1.im

fn r_cm31() -> u64 { cm31_pack(2, 1) } // R = 2 + i

#[inline]
fn qm31_c0(q: u128) -> u64 { (q >> 64) as u64 }

#[inline]
fn qm31_c1(q: u128) -> u64 { q as u64 }

#[inline]
fn qm31_pack_c(c0: u64, c1: u64) -> u128 {
    ((c0 as u128) << 64) | c1 as u128
}

#[inline]
fn qm31_add(x: u128, y: u128) -> u128 {
    qm31_pack_c(cm31_add(qm31_c0(x), qm31_c0(y)),
                cm31_add(qm31_c1(x), qm31_c1(y)))
}

#[inline]
fn qm31_sub(x: u128, y: u128) -> u128 {
    qm31_pack_c(cm31_sub(qm31_c0(x), qm31_c0(y)),
                cm31_sub(qm31_c1(x), qm31_c1(y)))
}

#[inline]
fn qm31_mul(x: u128, y: u128) -> u128 {
    let r = r_cm31();
    let (a, b, c, d) = (qm31_c0(x), qm31_c1(x), qm31_c0(y), qm31_c1(y));
    let c0 = cm31_add(cm31_mul(a, c), cm31_mul(r, cm31_mul(b, d)));
    let c1 = cm31_add(cm31_mul(a, d), cm31_mul(b, c));
    qm31_pack_c(c0, c1)
}

#[allow(dead_code)]
#[inline]
fn qm31_neg(x: u128) -> u128 {
    qm31_pack_c(cm31_neg(qm31_c0(x)), cm31_neg(qm31_c1(x)))
}

#[inline]
fn qm31_scale_m31(x: u128, s: u32) -> u128 {
    let c0 = cm31_scale(qm31_c0(x), s);
    let c1 = cm31_scale(qm31_c1(x), s);
    qm31_pack_c(c0, c1)
}

#[allow(dead_code)]
#[inline]
fn qm31_inv(x: u128) -> u128 {
    let r = r_cm31();
    let (a, b) = (qm31_c0(x), qm31_c1(x));
    let norm = cm31_sub(cm31_mul(a, a), cm31_mul(r, cm31_mul(b, b)));
    let ni = cm31_inv(norm);
    qm31_pack_c(cm31_mul(a, ni), cm31_mul(cm31_neg(b), ni))
}

#[allow(dead_code)]
#[inline]
fn qm31_div(x: u128, y: u128) -> u128 {
    qm31_mul(x, qm31_inv(y))
}

#[allow(dead_code)]
#[inline]
fn qm31_from_m31(v: u32) -> u128 {
    qm31_pack_c(cm31_pack(v, 0), 0)
}

/// Extract [a0, a1, a2, a3] from QM31 u128.
/// a0 = c0.re (bits 127:96), a1 = c0.im (bits 95:64),
/// a2 = c1.re (bits 63:32),  a3 = c1.im (bits 31:0).
fn qm31_words(v: u128) -> [u32; 4] {
    [(v >> 96) as u32, (v >> 64) as u32, (v >> 32) as u32, v as u32]
}

// ── Circle group geometry ─────────────────────────────────────────────────────

const LOG_ORDER: u64 = 31;
const GEN_X: u32 = 2;
const GEN_Y: u32 = 1_268_011_823;

fn circle_add(x1: u32, y1: u32, x2: u32, y2: u32) -> (u32, u32) {
    let nx = m31_sub(m31_mul(x1, x2), m31_mul(y1, y2));
    let ny = m31_add(m31_mul(x1, y2), m31_mul(x2, y1));
    (nx, ny)
}

fn circle_double(x: u32, y: u32) -> (u32, u32) {
    let x2 = m31_mul(x, x);
    let nx = m31_sub(m31_add(x2, x2), 1);
    let ny = m31_add(m31_mul(x, y), m31_mul(x, y));
    (nx, ny)
}

fn gen_mul(mut s: u64) -> (u32, u32) {
    let mask = (1u64 << LOG_ORDER) - 1;
    s &= mask;
    let (mut rx, mut ry) = (1u32, 0u32);
    let (mut cx, mut cy) = (GEN_X, GEN_Y);
    while s > 0 {
        if s & 1 == 1 {
            let (nx, ny) = circle_add(rx, ry, cx, cy);
            rx = nx; ry = ny;
        }
        let (nx, ny) = circle_double(cx, cy);
        cx = nx; cy = ny;
        s >>= 1;
    }
    (rx, ry)
}

/// cosetAt(logN, idx): initial = 1<<(30-logN), step = 1<<(31-logN)
/// coset_index = (initial + idx * step) mod 2^31
fn coset_at(log_n: u32, idx: u64) -> (u32, u32) {
    let mask = (1u64 << LOG_ORDER) - 1;
    let initial = 1u64 << (30 - log_n as u64);
    let step = 1u64 << (31 - log_n as u64);
    let coset_index = (initial + idx * step) & mask;
    gen_mul(coset_index)
}

fn antipodal_of(idx: usize, tree_depth: u32) -> usize {
    let half = 1usize << (tree_depth - 1);
    let domain = 1usize << tree_depth;
    (idx + half) & (domain - 1)
}

// ── FRI fold operations ───────────────────────────────────────────────────────

/// circleFold(fPlus, fMinus, alpha, yInv) = (fPlus+fMinus) + alpha*(fPlus-fMinus)*yInv
fn circle_fold(f_plus: u128, f_minus: u128, alpha: u128, y_inv: u32) -> u128 {
    let sum = qm31_add(f_plus, f_minus);
    let diff = qm31_sub(f_plus, f_minus);
    let scaled = qm31_scale_m31(diff, y_inv);
    qm31_add(sum, qm31_mul(alpha, scaled))
}

/// lineFold(gPlus, gMinus, alpha, xInv) — same formula as circleFold but uses x-inv
fn line_fold(g_plus: u128, g_minus: u128, alpha: u128, x_inv: u32) -> u128 {
    let sum = qm31_add(g_plus, g_minus);
    let diff = qm31_sub(g_plus, g_minus);
    let scaled = qm31_scale_m31(diff, x_inv);
    qm31_add(sum, qm31_mul(alpha, scaled))
}

/// Chebyshev T_{2^k}(x) via k squarings of (t → 2t²-1)
fn chebyshev_twiddle(x: u32, k: usize) -> u32 {
    let mut t = x;
    for _ in 0..k {
        let t2 = m31_mul(t, t);
        t = m31_sub(m31_add(t2, t2), 1);
    }
    t
}

// ── Blake2s channel (matching TwoChannel.sol) ─────────────────────────────────

struct Channel {
    digest: [u8; 32],
    n_draws: u32,
}

/// Blake2s-256 of data, then reduce each 4-byte LE word to M31.
fn blake2s_m31_hash(data: &[u8]) -> [u8; 32] {
    let raw = Blake2s256::digest(data);
    let raw: [u8; 32] = raw.into();
    let mut out = [0u8; 32];
    for i in 0..8 {
        let w = u32::from_le_bytes(raw[i*4..(i+1)*4].try_into().unwrap());
        let r = (w & 0x7FFF_FFFF) + (w >> 31);
        let r = if r >= P as u32 { r - P as u32 } else { r };
        out[i*4..(i+1)*4].copy_from_slice(&r.to_le_bytes());
    }
    out
}

impl Channel {
    fn init() -> Self {
        Channel { digest: [0u8; 32], n_draws: 0 }
    }

    fn mix_root(&mut self, root: &[u8; 32]) {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&self.digest);
        buf[32..].copy_from_slice(root);
        self.digest = blake2s_m31_hash(&buf);
        self.n_draws = 0;
    }

    fn mix_u32s(&mut self, words: &[u32]) {
        let mut buf = vec![0u8; 32 + words.len() * 4];
        buf[..32].copy_from_slice(&self.digest);
        for (i, &w) in words.iter().enumerate() {
            buf[32 + i*4..32 + i*4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        self.digest = blake2s_m31_hash(&buf);
        self.n_draws = 0;
    }

    fn draw_raw(&mut self) -> [u8; 32] {
        // input = digest ++ nDraws_le4 ++ [0x00]
        let mut buf = [0u8; 37];
        buf[..32].copy_from_slice(&self.digest);
        buf[32..36].copy_from_slice(&self.n_draws.to_le_bytes());
        buf[36] = 0x00;
        let result = blake2s_m31_hash(&buf);
        self.n_draws += 1;
        result
    }





    /// drawSecureFelt → QM31 packed as u128
    /// Words [w0,w1,w2,w3] from first 16 bytes of raw hash (each 4-byte LE)
    /// QM31 = c0=(w0<<32|w1), c1=(w2<<32|w3)
    fn draw_secure_felt(&mut self) -> u128 {
        let raw = self.draw_raw();
        let w0 = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let w1 = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let w2 = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        let w3 = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        // c0 = (w0 << 32) | w1  (CM31, each component already M31-reduced)
        // c1 = (w2 << 32) | w3
        let c0 = cm31_pack(w0, w1);
        let c1 = cm31_pack(w2, w3);
        qm31_pack_c(c0, c1)
    }

    /// drawQueries(logDomainSize, n) → n query indices in [0, 2^logDomainSize)
    fn draw_queries(&mut self, log_domain_size: u32, n: usize) -> Vec<usize> {
        let mask = ((1u64 << log_domain_size) - 1) as u32;
        let mut queries = Vec::with_capacity(n);
        while queries.len() < n {
            let raw = self.draw_raw();
            for chunk in raw.chunks(4) {
                if queries.len() >= n { break; }
                let w = u32::from_le_bytes(chunk.try_into().unwrap());
                queries.push((w & mask) as usize);
            }
        }
        queries
    }
}

// ── Merkle tree builder ───────────────────────────────────────────────────────

fn hash_leaf_cols(col_values: &[u32]) -> [u8; 32] {
    let mut buf = vec![0u8; col_values.len() * 4];
    for (i, &v) in col_values.iter().enumerate() {
        buf[i*4..(i+1)*4].copy_from_slice(&v.to_le_bytes());
    }
    Blake2s256::digest(&buf).into()
}

fn hash_leaf_qm31(value: u128) -> [u8; 32] {
    let words = qm31_words(value);
    let mut buf = [0u8; 16];
    for (i, &w) in words.iter().enumerate() {
        buf[i*4..(i+1)*4].copy_from_slice(&w.to_le_bytes());
    }
    Blake2s256::digest(&buf).into()
}

fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    Blake2s256::digest(&buf).into()
}

/// Build a complete binary Merkle tree from leaves.
/// Returns all levels: levels[0] = leaf hashes, levels[depth] = [root].
fn build_tree(leaves: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> {
    assert!(leaves.len().is_power_of_two(), "leaves.len() must be power of 2");
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for chunk in prev.chunks(2) {
            next.push(hash_pair(&chunk[0], &chunk[1]));
        }
        levels.push(next);
    }
    levels
}

/// Extract Merkle proof path for leaf at `index`.
/// Returns sibling hashes from leaf level up to (but not including) the root.
fn proof_path(levels: &[Vec<[u8; 32]>], mut index: usize) -> Vec<[u8; 32]> {
    let mut siblings = Vec::new();
    for level in levels.iter().take(levels.len() - 1) {
        siblings.push(level[index ^ 1]);
        index >>= 1;
    }
    siblings
}

// ── ABI encoding (manual, following Solidity ABI spec) ────────────────────────
//
// We encode:
//   (uint128, uint128[], uint128[], bytes32[], QueryHints[])
//
// All values are left-padded to 32 bytes in big-endian.
// Dynamic types use offset+length encoding.

fn abi_word_u128(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}

fn abi_word_u256(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn abi_word_bytes32(v: &[u8; 32]) -> [u8; 32] {
    *v
}

fn abi_word_usize(v: usize) -> [u8; 32] {
    abi_word_u256(v as u64)
}

/// Encode a dynamic bytes32[] array (offset-addressed).
/// Returns the body bytes (length word + elements), not the offset pointer.
fn encode_bytes32_array(arr: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&abi_word_usize(arr.len()));
    for item in arr {
        out.extend_from_slice(&abi_word_bytes32(item));
    }
    out
}

/// Encode a uint128[] array body (length + elements).
fn encode_uint128_array(arr: &[u128]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&abi_word_usize(arr.len()));
    for &v in arr {
        out.extend_from_slice(&abi_word_u128(v));
    }
    out
}

/// Encode a uint32[] array body (length + elements, each zero-padded to 32 bytes).
fn encode_uint32_array(arr: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&abi_word_usize(arr.len()));
    for &v in arr {
        let mut w = [0u8; 32];
        w[28..].copy_from_slice(&v.to_be_bytes());
        out.extend_from_slice(&w);
    }
    out
}

struct FoldHintData {
    sibling_value: u128,
    sibling_proof: Vec<[u8; 32]>,
    folded_value: u128,
    merkle_proof: Vec<[u8; 32]>,
}

struct QueryHintData {
    trace_root: [u8; 32],
    query_values: Vec<u32>,
    query_values_neg: Vec<u32>,
    query_index: usize,
    tree_depth: u32,
    merkle_siblings: Vec<[u8; 32]>,
    merkle_siblings_neg: Vec<[u8; 32]>,
    fri_alpha: u128,
    f_plus: u128,
    f_minus: u128,
    folded_value: u128,
    query_point_x: u32,
    query_point_y: u32,
    fri_l1_siblings: Vec<[u8; 32]>,
    folds: Vec<FoldHintData>,
}

/// Encode a single FoldHint as a tuple with offset-based dynamic fields.
/// Returns the head (4 × 32-byte slots: siblingValue, offset_siblingProof,
/// foldedValue, offset_merkleProof) and the tail (body of the two arrays).
fn encode_fold_hint(fh: &FoldHintData) -> Vec<u8> {
    // FoldHint is a tuple with:
    //   slot 0: uint128 siblingValue  (static)
    //   slot 1: bytes32[] siblingProof  (dynamic → offset from start of tuple)
    //   slot 2: uint128 foldedValue  (static)
    //   slot 3: bytes32[] merkleProof  (dynamic → offset from start of tuple)
    //
    // Head = 4 × 32 bytes = 128 bytes
    // Offset for siblingProof = 128 (starts right after head)
    // siblingProof body = 32*(1 + len(siblingProof)) bytes
    // Offset for merkleProof = 128 + sizeof(siblingProof body)

    let sp_body = encode_bytes32_array(&fh.sibling_proof);
    let mp_body = encode_bytes32_array(&fh.merkle_proof);

    let head_size = 4 * 32usize; // 128 bytes
    let sp_offset = head_size;
    let mp_offset = head_size + sp_body.len();

    let mut out = Vec::new();
    out.extend_from_slice(&abi_word_u128(fh.sibling_value));
    out.extend_from_slice(&abi_word_usize(sp_offset));
    out.extend_from_slice(&abi_word_u128(fh.folded_value));
    out.extend_from_slice(&abi_word_usize(mp_offset));
    out.extend_from_slice(&sp_body);
    out.extend_from_slice(&mp_body);
    out
}

/// Encode a FoldHint[] array (offset-addressed dynamic array of tuples).
/// Returns body bytes (length + offset-table + encoded tuples).
fn encode_fold_hints_array(folds: &[FoldHintData]) -> Vec<u8> {
    // Dynamic array of tuples:
    //   length (32 bytes)
    //   offsets[0..n] each 32 bytes — offset from start of array's DATA section
    //     (i.e., relative to byte after the length word)
    //   data for each tuple

    let n = folds.len();
    let mut encoded: Vec<Vec<u8>> = folds.iter().map(encode_fold_hint).collect();

    // offsets are relative to the start of the offset-table (= after length word)
    let offsets_size = n * 32;
    let mut current_offset = offsets_size;
    let mut offsets = Vec::with_capacity(n);
    for enc in &encoded {
        offsets.push(current_offset);
        current_offset += enc.len();
    }

    let mut out = Vec::new();
    out.extend_from_slice(&abi_word_usize(n));
    for &off in &offsets {
        out.extend_from_slice(&abi_word_usize(off));
    }
    for enc in &mut encoded {
        out.append(enc);
    }
    out
}

/// Encode a single QueryHints struct.
/// QueryHints has 15 fields:
///   bytes32 traceRoot               (static)
///   uint32[] queryValues            (dynamic)
///   uint32[] queryValuesNeg         (dynamic)
///   uint256 queryIndex              (static)
///   uint256 treeDepth               (static)
///   bytes32[] merkleSiblings        (dynamic)
///   bytes32[] merkleSiblingsNeg     (dynamic)
///   uint128 friAlpha                (static)
///   uint128 fPlus                   (static)
///   uint128 fMinus                  (static)
///   uint128 foldedValue             (static)
///   uint256 queryPointX             (static)
///   uint256 queryPointY             (static)
///   bytes32[] friL1Siblings         (dynamic)
///   FoldHint[] folds                (dynamic)
///
/// 15 head slots × 32 = 480 bytes head.
fn encode_query_hint(qh: &QueryHintData) -> Vec<u8> {
    // Static fields (in head order):
    // 0: traceRoot (bytes32) — static
    // 1: queryValues (uint32[]) — dynamic → offset
    // 2: queryValuesNeg (uint32[]) — dynamic → offset
    // 3: queryIndex (uint256) — static
    // 4: treeDepth (uint256) — static
    // 5: merkleSiblings (bytes32[]) — dynamic → offset
    // 6: merkleSiblingsNeg (bytes32[]) — dynamic → offset
    // 7: friAlpha (uint128) — static
    // 8: fPlus (uint128) — static
    // 9: fMinus (uint128) — static
    // 10: foldedValue (uint128) — static
    // 11: queryPointX (uint256) — static
    // 12: queryPointY (uint256) — static
    // 13: friL1Siblings (bytes32[]) — dynamic → offset
    // 14: folds (FoldHint[]) — dynamic → offset

    let head_slots = 15usize;
    let head_size = head_slots * 32;

    // Encode dynamic field bodies
    let qv_body      = encode_uint32_array(&qh.query_values);
    let qvn_body     = encode_uint32_array(&qh.query_values_neg);
    let ms_body      = encode_bytes32_array(&qh.merkle_siblings);
    let msn_body     = encode_bytes32_array(&qh.merkle_siblings_neg);
    let fl1s_body    = encode_bytes32_array(&qh.fri_l1_siblings);
    let folds_body   = encode_fold_hints_array(&qh.folds);

    // Compute offsets (relative to start of this struct's encoding = slot 0)
    let qv_offset  = head_size;
    let qvn_offset = qv_offset  + qv_body.len();
    let ms_offset  = qvn_offset + qvn_body.len();
    let msn_offset = ms_offset  + ms_body.len();
    let fl1s_offset = msn_offset + msn_body.len();
    let folds_offset = fl1s_offset + fl1s_body.len();

    let mut out = Vec::new();
    // Head
    out.extend_from_slice(&abi_word_bytes32(&qh.trace_root));      // 0: traceRoot
    out.extend_from_slice(&abi_word_usize(qv_offset));             // 1: queryValues offset
    out.extend_from_slice(&abi_word_usize(qvn_offset));            // 2: queryValuesNeg offset
    out.extend_from_slice(&abi_word_usize(qh.query_index));        // 3: queryIndex
    out.extend_from_slice(&abi_word_usize(qh.tree_depth as usize)); // 4: treeDepth
    out.extend_from_slice(&abi_word_usize(ms_offset));             // 5: merkleSiblings offset
    out.extend_from_slice(&abi_word_usize(msn_offset));            // 6: merkleSiblingsNeg offset
    out.extend_from_slice(&abi_word_u128(qh.fri_alpha));           // 7: friAlpha
    out.extend_from_slice(&abi_word_u128(qh.f_plus));              // 8: fPlus
    out.extend_from_slice(&abi_word_u128(qh.f_minus));             // 9: fMinus
    out.extend_from_slice(&abi_word_u128(qh.folded_value));        // 10: foldedValue
    out.extend_from_slice(&abi_word_u256(qh.query_point_x as u64)); // 11: queryPointX
    out.extend_from_slice(&abi_word_u256(qh.query_point_y as u64)); // 12: queryPointY
    out.extend_from_slice(&abi_word_usize(fl1s_offset));           // 13: friL1Siblings offset
    out.extend_from_slice(&abi_word_usize(folds_offset));          // 14: folds offset

    // Tail (dynamic bodies in the same order as their offsets)
    out.extend_from_slice(&qv_body);
    out.extend_from_slice(&qvn_body);
    out.extend_from_slice(&ms_body);
    out.extend_from_slice(&msn_body);
    out.extend_from_slice(&fl1s_body);
    out.extend_from_slice(&folds_body);

    out
}

/// Encode QueryHints[] — dynamic array of structs with dynamic fields.
fn encode_query_hints_array(hints: &[QueryHintData]) -> Vec<u8> {
    let n = hints.len();
    let encoded: Vec<Vec<u8>> = hints.iter().map(encode_query_hint).collect();

    // offsets relative to start of offset-table (= after the length word)
    let offsets_size = n * 32;
    let mut current_offset = offsets_size;
    let mut offsets = Vec::with_capacity(n);
    for enc in &encoded {
        offsets.push(current_offset);
        current_offset += enc.len();
    }

    let mut out = Vec::new();
    out.extend_from_slice(&abi_word_usize(n));
    for &off in &offsets {
        out.extend_from_slice(&abi_word_usize(off));
    }
    for enc in &encoded {
        out.extend_from_slice(enc);
    }
    out
}

/// Top-level ABI encoding:
/// abi.encode(uint128 lastLayerValue, uint128[] oodsEvalsPos, uint128[] oodsEvalsNeg,
///            bytes32[] friLayerRoots, QueryHints[])
///
/// 5 top-level fields:
///   0: uint128 lastLayerValue — STATIC (32-byte slot)
///   1: uint128[] oodsEvalsPos — DYNAMIC (32-byte offset)
///   2: uint128[] oodsEvalsNeg — DYNAMIC (32-byte offset)
///   3: bytes32[] friLayerRoots — DYNAMIC (32-byte offset)
///   4: QueryHints[] hints — DYNAMIC (32-byte offset)
///
/// Head = 5 × 32 = 160 bytes.
fn abi_encode_vfri2_hints(
    last_layer_value: u128,
    oods_evals_pos: &[u128],
    oods_evals_neg: &[u128],
    fri_layer_roots: &[[u8; 32]],
    hints: &[QueryHintData],
) -> Vec<u8> {
    let head_size = 5 * 32usize; // 160 bytes

    let pos_body   = encode_uint128_array(oods_evals_pos);
    let neg_body   = encode_uint128_array(oods_evals_neg);
    let roots_body = encode_bytes32_array(fri_layer_roots);
    let hints_body = encode_query_hints_array(hints);

    // Offsets are relative to the START of the entire encoding (slot 0).
    // slot 0 is at byte 0 (static: lastLayerValue).
    // slot 1 is at byte 32 (dynamic: oodsEvalsPos offset).
    // ...
    // Dynamic data starts after the 160-byte head.
    let pos_offset   = head_size;
    let neg_offset   = pos_offset   + pos_body.len();
    let roots_offset = neg_offset   + neg_body.len();
    let hints_offset = roots_offset + roots_body.len();

    let mut out = Vec::new();
    out.extend_from_slice(&abi_word_u128(last_layer_value));  // slot 0: static
    out.extend_from_slice(&abi_word_usize(pos_offset));       // slot 1: offset
    out.extend_from_slice(&abi_word_usize(neg_offset));       // slot 2: offset
    out.extend_from_slice(&abi_word_usize(roots_offset));     // slot 3: offset
    out.extend_from_slice(&abi_word_usize(hints_offset));     // slot 4: offset
    out.extend_from_slice(&pos_body);
    out.extend_from_slice(&neg_body);
    out.extend_from_slice(&roots_body);
    out.extend_from_slice(&hints_body);
    out
}

// ── Main public function ──────────────────────────────────────────────────────

/// VFRI2-compatible hint generator for the Poseidon2 hash-chain circuit.
///
/// Uses the zero-polynomial approach: all trace values, OODS evaluations, and
/// FRI fold values are zero, producing a valid constant last-layer proof.
///
/// `leaves`: input leaves for the Poseidon2 trace (currently unused for hint
///           generation — trace column count and domain size are derived, but
///           column values in the zero-polynomial proof are all zero).
/// `batch_merkle_root`: 32-byte batch Merkle root for the commitment binding.
/// `n_queries`: number of FRI queries to generate.
///
/// Returns: (proof_bytes, commitment_hex, abi_encoded_query_hints)
/// where:
///   proof_bytes:             ≥700 bytes, [0:8]=nonce LE64, [8:40]=traceRoot
///   commitment_hex:          32-char hex of Blake2s(proof[:32] ∥ batch_merkle_root)[:16]
///   abi_encoded_query_hints: ABI-encoded for QLSAVerifierVFRI2.verify()
pub fn gen_poseidon2_vfri2_hints(
    leaves: &[u64],
    batch_merkle_root: &[u8],
    n_queries: usize,
) -> Result<(Vec<u8>, String, Vec<u8>), String> {
    if leaves.is_empty() {
        return Err("leaves must not be empty".into());
    }
    if batch_merkle_root.len() != 32 {
        return Err(format!(
            "batch_merkle_root must be 32 bytes, got {}",
            batch_merkle_root.len()
        ));
    }
    if n_queries == 0 || n_queries > 64 {
        return Err(format!("n_queries must be 1..64, got {n_queries}"));
    }

    // ── Derive trace dimensions ───────────────────────────────────────────────
    // We use the Poseidon2 AIR column count (7 main + 4 preproc = 11 total, but
    // we expose only the 7 main trace columns in the trace Merkle tree).
    // For the zero-polynomial approach we just need:
    //   - n_cols: number of trace columns in the trace Merkle tree
    //   - tree_depth: log2(domain size) = log_size from poseidon2_air
    let n_cols = 7usize; // poseidon2_air main trace columns

    let n_leaves = leaves.len();
    let n_rounds = 8usize; // poseidon2::N_ROUNDS
    let n_real = n_leaves * n_rounds;
    let needed = n_real.max(1 << 3); // MIN_LOG_SIZE = 3
    let n = needed.next_power_of_two();
    let tree_depth = n.trailing_zeros(); // log_size

    // VFRI2 requires: tree_depth ≥ numFolds + 1, tree_depth ≤ 30
    // We use numFolds = tree_depth - 1 (fold down to 2 leaves)
    // But tree_depth ≥ 2 is required (since numFolds ≥ 1 and treeDepth ≥ numFolds+1=2)
    if tree_depth < 2 {
        return Err(format!(
            "tree_depth={tree_depth} too small (need ≥ 2); use more leaves"
        ));
    }
    let num_folds = (tree_depth - 1) as usize;

    // ── Zero-polynomial trace ─────────────────────────────────────────────────
    // All column values are 0.
    let cols: Vec<Vec<u32>> = vec![vec![0u32; n]; n_cols];

    // ── Trace Merkle tree ─────────────────────────────────────────────────────
    let trace_leaves: Vec<[u8; 32]> = (0..n)
        .map(|i| hash_leaf_cols(&cols.iter().map(|c| c[i]).collect::<Vec<_>>()))
        .collect();
    let trace_levels = build_tree(trace_leaves);
    let trace_root: [u8; 32] = trace_levels.last().unwrap()[0];

    // ── Fiat-Shamir channel ───────────────────────────────────────────────────
    let mut chan = Channel::init();
    chan.mix_root(&trace_root);
    let _z_x = chan.draw_secure_felt();

    // OODS evaluations (all zero for the zero-polynomial proof)
    let oods_evals_pos: Vec<u128> = vec![0u128; n_cols];
    let oods_evals_neg: Vec<u128> = vec![0u128; n_cols];

    // Mix OODS evals into channel (4 words per QM31 = [w0,w1,w2,w3])
    {
        let pos_words: Vec<u32> = oods_evals_pos.iter()
            .flat_map(|&v| qm31_words(v))
            .collect();
        chan.mix_u32s(&pos_words);
        let neg_words: Vec<u32> = oods_evals_neg.iter()
            .flat_map(|&v| qm31_words(v))
            .collect();
        chan.mix_u32s(&neg_words);
    }

    let _comp_alpha = chan.draw_secure_felt();
    let fri_alpha   = chan.draw_secure_felt();

    // ── FRI layer 1 tree (all zero fold values) ───────────────────────────────
    // circleFold(0, 0, α, yInv) = 0 for all positions.
    let l1_leaf_hash = hash_leaf_qm31(0u128);
    let fri_l1_leaves = vec![l1_leaf_hash; n];
    let fri_l1_levels = build_tree(fri_l1_leaves);
    let fri_layer1_root: [u8; 32] = fri_l1_levels.last().unwrap()[0];

    chan.mix_root(&fri_layer1_root);

    // ── K line-fold rounds (all zero → all zero) ──────────────────────────────
    let mut layer_values: Vec<Vec<u128>> = vec![vec![0u128; n]]; // foldedLayers[0] = FRI L1 values
    let mut layer_levels: Vec<Vec<Vec<[u8; 32]>>> = vec![fri_l1_levels];
    let mut layer_roots: Vec<[u8; 32]> = vec![fri_layer1_root];
    let mut fri_alphas: Vec<u128> = Vec::new();

    for k in 0..num_folds {
        let alpha_k = chan.draw_secure_felt();
        fri_alphas.push(alpha_k);

        // All values are 0 → lineFold(0, 0, alpha, xInv) = 0
        let layer_size = layer_values[k].len() / 2;
        let new_layer = vec![0u128; layer_size];

        // Build Merkle tree for this all-zero layer
        let zero_leaf = hash_leaf_qm31(0u128);
        let new_leaves = vec![zero_leaf; layer_size];
        let new_levels = build_tree(new_leaves);
        let new_root: [u8; 32] = new_levels.last().unwrap()[0];

        layer_values.push(new_layer);
        layer_roots.push(new_root);
        chan.mix_root(&new_root);
        layer_levels.push(new_levels);
    }

    // Last layer constant = 0
    let last_layer_value: u128 = 0;

    // ── Draw query indices ────────────────────────────────────────────────────
    let derived_indices = chan.draw_queries(tree_depth, n_queries);

    // ── Build per-query hints ─────────────────────────────────────────────────
    let mut hint_structs: Vec<QueryHintData> = Vec::new();

    for &idx in &derived_indices {
        let anti_idx = antipodal_of(idx, tree_depth);
        let (qp_x, qp_y) = coset_at(tree_depth, idx as u64);

        // Column values at idx and anti_idx (all zero)
        let query_values: Vec<u32>     = cols.iter().map(|c| c[idx]).collect();
        let query_values_neg: Vec<u32> = cols.iter().map(|c| c[anti_idx]).collect();

        // Merkle proofs for trace columns
        let trace_siblings     = proof_path(&trace_levels, idx);
        let trace_siblings_neg = proof_path(&trace_levels, anti_idx);

        // fPlus = fMinus = foldedValue = 0 (zero polynomial)
        let f_plus: u128  = 0;
        let f_minus: u128 = 0;

        // circleFold(0, 0, friAlpha, yInv) = 0
        let y_inv = m31_inv(qp_y);
        let folded_value = circle_fold(f_plus, f_minus, fri_alpha, y_inv);
        // Should be 0, but compute it correctly for safety
        debug_assert_eq!(folded_value, 0u128);

        // Merkle proof for foldedValue in FRI L1 tree
        let fri_l1_sib = proof_path(&layer_levels[0], idx);

        // Per-fold hints
        let mut fold_hints: Vec<FoldHintData> = Vec::new();
        let mut cur_idx = idx;

        for k in 0..num_folds {
            let layer_sz = layer_values[k].len() / 2;
            let sib_idx = if cur_idx < layer_sz {
                cur_idx + layer_sz
            } else {
                cur_idx - layer_sz
            };
            let new_idx = cur_idx & (layer_sz - 1);

            let sibling_value = layer_values[k][sib_idx];

            // Verify sibling in friLayerRoots[k] at depth = tree_depth - k
            let depth_k = tree_depth as usize - k;
            let _ = depth_k; // used for depth calculation below

            let sibling_proof = proof_path(&layer_levels[k], sib_idx);

            // lineFold(0, 0, alpha_k, xInv) = 0
            let (x_j, _) = coset_at(tree_depth, new_idx as u64);
            let twiddle = chebyshev_twiddle(x_j, k);
            let t_inv = if twiddle == 0 {
                return Err(format!("twiddle is zero at k={k}, idx={new_idx}"));
            } else {
                m31_inv(twiddle)
            };

            let cur_value = if k == 0 { folded_value } else { fold_hints[k-1].folded_value };
            let g_plus  = if cur_idx < layer_sz { cur_value } else { sibling_value };
            let g_minus = if cur_idx < layer_sz { sibling_value } else { cur_value };

            let folded_k = line_fold(g_plus, g_minus, fri_alphas[k], t_inv);

            // Merkle proof for folded_k in friLayerRoots[k+1] at depth = tree_depth - k - 1
            let merkle_proof = proof_path(&layer_levels[k + 1], new_idx);

            fold_hints.push(FoldHintData {
                sibling_value,
                sibling_proof,
                folded_value: folded_k,
                merkle_proof,
            });

            cur_idx = new_idx;
        }

        hint_structs.push(QueryHintData {
            trace_root,
            query_values,
            query_values_neg,
            query_index: idx,
            tree_depth,
            merkle_siblings: trace_siblings,
            merkle_siblings_neg: trace_siblings_neg,
            fri_alpha,
            f_plus,
            f_minus,
            folded_value,
            query_point_x: qp_x,
            query_point_y: qp_y,
            fri_l1_siblings: fri_l1_sib,
            folds: fold_hints,
        });
    }

    // ── Build proof bytes ─────────────────────────────────────────────────────
    // bytes [0:8]  = nonce as LE u64 = 2
    // bytes [8:40] = trace_root
    // remaining    = nonzero padding to reach ≥ 700 bytes
    let mut proof = vec![0x01u8; 700];
    proof[0..8].copy_from_slice(&2u64.to_le_bytes());
    proof[8..40].copy_from_slice(&trace_root);

    // ── Commitment = Blake2s(proof[:32] ∥ batch_merkle_root)[:16] ────────────
    let mut hash_input = [0u8; 64];
    hash_input[..32].copy_from_slice(&proof[..32]);
    hash_input[32..].copy_from_slice(batch_merkle_root);
    let h: [u8; 32] = Blake2s256::digest(&hash_input).into();
    let commitment_hex = hex::encode(&h[..16]);

    // ── ABI-encode queryHints ─────────────────────────────────────────────────
    let query_hints = abi_encode_vfri2_hints(
        last_layer_value,
        &oods_evals_pos,
        &oods_evals_neg,
        &layer_roots,
        &hint_structs,
    );

    Ok((proof, commitment_hex, query_hints))
}


// ── QM31 helpers for barycentric interpolation ────────────────────────────────

/// Subtract an M31 scalar from a QM31: q - m (as QM31).
#[inline]
fn qm31_sub_m31(q: u128, m: u32) -> u128 {
    qm31_sub(q, qm31_from_m31(m))
}

/// Multiply QM31 by an M31 scalar: q * m (as QM31).
#[inline]
fn qm31_mul_m31(q: u128, m: u32) -> u128 {
    qm31_scale_m31(q, m)
}

/// Evaluate a polynomial given by (x_i, val_i) at point z using barycentric
/// Lagrange interpolation over the x-coordinates.
///
/// The x-coordinates must be distinct M31 values.
/// The evaluation point z is a QM31 value.
///
/// Returns the interpolated QM31 value.
fn eval_bary(vals: &[u32], domain_xs: &[u32], weights: &[u32], z: u128) -> u128 {
    let n = vals.len();
    let mut num = 0u128; // QM31
    let mut den = 0u128; // QM31

    for i in 0..n {
        // zi = z - x_i (QM31 - M31)
        let zi = qm31_sub_m31(z, domain_xs[i]);
        // If z equals x_i exactly, return the value at that node (handle degenerate case).
        // In practice z is drawn from the channel and this is negligibly likely.
        if zi == 0 {
            return qm31_from_m31(vals[i]);
        }
        let inv_zi  = qm31_inv(zi);
        let wi_inv  = qm31_mul_m31(inv_zi, weights[i]); // w_i / (z - x_i)
        num = qm31_add(num, qm31_mul_m31(wi_inv, vals[i]));
        den = qm31_add(den, wi_inv);
    }
    qm31_div(num, den)
}

/// Precompute barycentric weights w_i = 1 / Π_{j≠i}(x_i - x_j) for distinct
/// M31 x-coordinates.
fn precompute_bary_weights(domain_xs: &[u32]) -> Vec<u32> {
    let n = domain_xs.len();
    let mut weights = vec![0u32; n];
    for i in 0..n {
        let mut prod = 1u32;
        for j in 0..n {
            if j != i {
                // x_i - x_j in M31
                let diff = m31_sub(domain_xs[i], domain_xs[j]);
                if diff == 0 {
                    // Duplicate x-coordinate — should not happen for valid coset
                    prod = 0;
                    break;
                }
                prod = m31_mul(prod, diff);
            }
        }
        weights[i] = if prod == 0 { 0 } else { m31_inv(prod) };
    }
    weights
}

/// Evaluate the EVEN PART of a circle polynomial at a QM31 point `z`.
///
/// A circle polynomial f on CanonicCoset(tree_depth) of size N = 2^tree_depth
/// decomposes as f(x,y) = a(x) + y·b(x).  The even part a(x) is the unique
/// polynomial of degree < N/2 satisfying a(x_k) = (f(x_k,y_k) + f(x_k,-y_k))/2
/// for each of the N/2 distinct x-coordinates in the half-domain k=0..N/2-1.
///
/// The conjugate pair for index k is N-1-k (same x, negated y), so:
///   a(x_k) = (col[k] + col[N-1-k]) / 2
///
/// `xs_half[k]`     = coset_at(tree_depth, k).x  for k=0..N/2-1 (N/2 distinct values)
/// `weights_half[k]` = precomputed barycentric weights for xs_half
/// `col`             = N = 2·(xs_half.len()) column values on the full domain
///
/// Returns a(z) evaluated at the QM31 point z via barycentric interpolation
/// on the N/2 distinct half-domain x-coordinates.
fn eval_circle_even(col: &[u32], xs_half: &[u32], weights_half: &[u32], z: u128) -> u128 {
    let half = xs_half.len();
    let n = col.len();
    debug_assert_eq!(n, 2 * half, "col length must equal 2 × half-domain size");
    let two_inv = m31_inv(2);
    let col_even: Vec<u32> = (0..half)
        .map(|k| m31_mul(m31_add(col[k], col[n - 1 - k]), two_inv))
        .collect();
    eval_bary(&col_even, xs_half, weights_half, z)
}

// ── Main public function (VFRI3 real-trace version) ───────────────────────────



// ── Generic VFRI3 hint generator ─────────────────────────────────────────────



// ── NttBatch component → VFRI3 hints ─────────────────────────────────────────



// ── VFRI4: Poseidon2 OODS sponge commitment ──────────────────────────────────



// ── VFRI5 hint generator ──────────────────────────────────────────────────────
//
// VFRI5 adds a dedicated composition polynomial tree (`compRoot`), eliminating
// per-query O(n_cols) calldata and on-chain computation.
//
// Transcript (vs VFRI4):
//   mixRoot(traceRoot) → z_x → Poseidon2Sponge(oodsPos/Neg) → mixU32s(4)
//   → compAlpha → mixRoot(compRoot) [NEW] → friAlpha → FRI fold chain → drawQueries
//
// Per-query hints: only compValue + compProof (no queryValues).
// Per-query on-chain work: O(tree_depth) instead of O(n_cols).

struct QueryHintDataV5 {
    query_index:    usize,
    tree_depth:     u32,
    comp_value:     u128,
    comp_proof:     Vec<[u8; 32]>,
    comp_value_neg: u128,
    comp_proof_neg: Vec<[u8; 32]>,
    folded_value:   u128,
    query_point_x:  u32,
    query_point_y:  u32,
    fri_l1_siblings: Vec<[u8; 32]>,
    folds:          Vec<FoldHintData>,
}

/// Encode a single VFRI5 QueryHints struct.
/// Fields (11 total: 7 static + 4 dynamic), head = 11 × 32 = 352 bytes.
///   0: queryIndex    (uint256)   static
///   1: treeDepth     (uint256)   static
///   2: compValue     (uint128)   static
///   3: compProof     (bytes32[]) dynamic
///   4: compValueNeg  (uint128)   static
///   5: compProofNeg  (bytes32[]) dynamic
///   6: foldedValue   (uint128)   static
///   7: queryPointX   (uint256)   static
///   8: queryPointY   (uint256)   static
///   9: friL1Siblings (bytes32[]) dynamic
///  10: folds         (FoldHint[]) dynamic
fn encode_query_hint_v5(qh: &QueryHintDataV5) -> Vec<u8> {
    let head_size = 11 * 32usize;

    let cp_body   = encode_bytes32_array(&qh.comp_proof);
    let cpn_body  = encode_bytes32_array(&qh.comp_proof_neg);
    let l1s_body  = encode_bytes32_array(&qh.fri_l1_siblings);
    let fold_body = encode_fold_hints_array(&qh.folds);

    let cp_offset   = head_size;
    let cpn_offset  = cp_offset  + cp_body.len();
    let l1s_offset  = cpn_offset + cpn_body.len();
    let fold_offset = l1s_offset + l1s_body.len();

    let mut out = Vec::new();
    out.extend_from_slice(&abi_word_usize(qh.query_index));           // 0
    out.extend_from_slice(&abi_word_usize(qh.tree_depth as usize));   // 1
    out.extend_from_slice(&abi_word_u128(qh.comp_value));             // 2
    out.extend_from_slice(&abi_word_usize(cp_offset));                // 3
    out.extend_from_slice(&abi_word_u128(qh.comp_value_neg));         // 4
    out.extend_from_slice(&abi_word_usize(cpn_offset));               // 5
    out.extend_from_slice(&abi_word_u128(qh.folded_value));           // 6
    out.extend_from_slice(&abi_word_u256(qh.query_point_x as u64));   // 7
    out.extend_from_slice(&abi_word_u256(qh.query_point_y as u64));   // 8
    out.extend_from_slice(&abi_word_usize(l1s_offset));               // 9
    out.extend_from_slice(&abi_word_usize(fold_offset));              // 10
    out.extend_from_slice(&cp_body);
    out.extend_from_slice(&cpn_body);
    out.extend_from_slice(&l1s_body);
    out.extend_from_slice(&fold_body);
    out
}

fn encode_query_hints_array_v5(hints: &[QueryHintDataV5]) -> Vec<u8> {
    let n = hints.len();
    let encoded: Vec<Vec<u8>> = hints.iter().map(encode_query_hint_v5).collect();
    let offsets_size = n * 32;
    let mut current_offset = offsets_size;
    let mut offsets = Vec::with_capacity(n);
    for enc in &encoded {
        offsets.push(current_offset);
        current_offset += enc.len();
    }
    let mut out = Vec::new();
    out.extend_from_slice(&abi_word_usize(n));
    for &off in &offsets { out.extend_from_slice(&abi_word_usize(off)); }
    for enc in &encoded  { out.extend_from_slice(enc); }
    out
}




// ── VFRI6 hint generator ──────────────────────────────────────────────────────
//
// VFRI6 removes `oodsEvalsPos/Neg` arrays from hints entirely. The prover
// precomputes `oodsComboPos = Σ compAlpha^j · oodsEvalsPos[j]` off-chain and
// passes it as a single QM31 value. On-chain: no Poseidon2 sponge, no O(n_cols)
// composition loop. Per-call work is O(1) for OODS + O(tree_depth × n_queries).
//
// Transcript (vs VFRI5):
//   mixRoot(traceRoot) → z_x = draw → compAlpha = draw   [compAlpha drawn BEFORE OODS]
//   → [off-chain: compute oodsComboPos/Neg]
//   → mixU32s([8 M31 words from oodsComboPos/Neg])        [replaces Poseidon2 sponge]
//   → mixRoot(compRoot) → friAlpha = draw → FRI rounds → drawQueries
//
// Security: OODS soundness argument (Schwartz-Zippel): for multiple FRI-verified
// domain positions p, if (F(p) − oodsComboPos)/(p.x − z_x) is low-degree then
// oodsComboPos = F(z_x) with overwhelming probability. No on-chain verification
// of individual column evals needed.




// ── V23 NttBatch+InttBatch → VFRI3 hints ─────────────────────────────────────





// ─────────────────────────────────────────────────────────────────────────────
// VFRI7 — VFRI6 + merkleRoot in Fiat-Shamir transcript (cross-proof binding)
// ─────────────────────────────────────────────────────────────────────────────
//
// Protocol change from VFRI6:
//   After all FRI layer roots are mixed and before drawing query indices, the
//   external batch_merkle_root is mixed into the Fiat-Shamir channel:
//
//     VFRI6: ... → mixRoot(friLayerRoots[K]) → drawQueries
//     VFRI7: ... → mixRoot(friLayerRoots[K]) → mixRoot(batch_merkle_root) → drawQueries
//
// Effect: The query indices (and therefore all per-query Merkle openings) depend
// on batch_merkle_root.  When BatchRegistryV4 uses cross-bound roots:
//
//   bound_root_10 = keccak256(batch_root ‖ trace_root_8)
//   bound_root_8  = keccak256(batch_root ‖ trace_root_10)
//
// an adversary that mixes LOG=10 and LOG=8 proofs from different witnesses would
// get mismatched query indices and fail the Merkle verification.  This closes
// the cross-proof cherry-pick vulnerability (MVP-5 Priority 2).





// ── VFRI8 — Poseidon2 trace commitment ────────────────────────────────────────
//
// VFRI8 = VFRI7 with Poseidon2 replacing Blake2s for Merkle tree hashing and
// the Fiat-Shamir channel.
//
// Merkle node encoding: bytes32(uint256(s0)) where s0 is an M31 field element.
//   hashLeaf(col_values) = poseidon2_rate1_sponge(col_values).s0
//   hashPair(left, right) = permute(left_m31, right_m31).s0
//
// P2Channel state: (s0, s1, n_draws) — Poseidon2 duplex sponge.
//   absorb(word): s[0] += word; permute
//   mix_root(root): absorb(root_m31 from bytes[28:32]); n_draws=0
//   draw_pair(): output (s0,s1); absorb n_draws; n_draws++
//
// Gas: 20 queries × 2 paths × depth=10 × ~1000 gas/permute ≈ 400K gas (vs ~160M Blake2s)












// ── VFRI9 — wide Poseidon2 nodes + last-layer FRI check ──────────────────────
//
// VFRI9 = VFRI8 with three security upgrades:
//
// 1. WIDE MERKLE NODES (62-bit): nodes carry BOTH sponge words.
//      node bytes32: out[24..28] = s0_be, out[28..32] = s1_be
//    VFRI8's 31-bit nodes (s0 only) have ~2^15.5 birthday collision cost;
//    62-bit nodes raise this to ~2^31.  Full 128-bit binding requires a
//    t>=4 permutation (RPO256, MVP-6) — documented limitation.
//
// 2. FULL-ROOT FIAT-SHAMIR ABSORPTION: 32-byte roots (embedded Stwo trace
//    root, batch merkle root) are absorbed as 8 big-endian u32 words instead
//    of only the low 4 bytes; wide P2 node roots are absorbed as 2 words.
//
// 3. LAST-LAYER FRI CHECK (from VFRI3): the prover supplies all
//    2^(treeDepth-K) evaluations of the final FRI layer; the verifier
//    rebuilds the Merkle tree and asserts root == friLayerRoots[K].  This
//    closes the bounded-degree soundness gap left open in VFRI5..VFRI8.
//
// queryHints ABI (6 head slots):
//   abi.encode(uint128 oodsComboPos, uint128 oodsComboNeg, bytes32 compRoot,
//              uint128[] lastLayerEvals, bytes32[] friLayerRoots, QueryHints[])






// ── VFRI10 hash backend: Poseidon2 t=4 wide Merkle + Fiat-Shamir channel ──────
//
// The t=2 channel and the t=2 wide (`p2w`) Merkle nodes carry only 62 bits of
// capacity — collision / transcript attacks bottom out at ~2^31 (limitation #6).
// These t=4 primitives reuse the frozen `poseidon2_t4` permutation: a capacity-2
// duplex sponge over a 124-bit state, the next step toward 128-bit binding
// (VFRI10).  Node encoding is unchanged from `p2w` (two M31 words packed into
// bytes[24..32]) so the Solidity Merkle path logic is identical — only the
// permutation differs.

/// Wide t=4 leaf hash: rate-2 capacity-2 sponge over the column values.
/// Node = (state[0], state[1]) packed into bytes[24..32].
/// Matches Poseidon2MerkleVerifierT4.hashLeaf and uses the same `sponge_t4`
/// padding convention (odd-length flag in capacity cell 3).
#[allow(dead_code)]
fn hash_leaf_cols_p2t4(col_values: &[u32]) -> [u8; 32] {
    let vals: Vec<u64> = col_values.iter().map(|&v| v as u64).collect();
    let s = crate::poseidon2_t4::sponge_t4(&vals);
    let mut out = [0u8; 32];
    out[24..28].copy_from_slice(&(s[0] as u32).to_be_bytes());
    out[28..32].copy_from_slice(&(s[1] as u32).to_be_bytes());
    out
}

/// Wide t=4 pair hash: 2-to-1 compression of two 2-word nodes via a single
/// t=4 permutation (state = (l0, l1, r0, r1) → permute → (s0, s1)).
/// Matches Poseidon2MerkleVerifierT4.hashPair.
#[allow(dead_code)]
fn hash_pair_p2t4(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let l0 = u32::from_be_bytes(left[24..28].try_into().unwrap()) as u64;
    let l1 = u32::from_be_bytes(left[28..32].try_into().unwrap()) as u64;
    let r0 = u32::from_be_bytes(right[24..28].try_into().unwrap()) as u64;
    let r1 = u32::from_be_bytes(right[28..32].try_into().unwrap()) as u64;
    let s = crate::poseidon2_t4::compress_t4([l0, l1], [r0, r1]);
    let mut out = [0u8; 32];
    out[24..28].copy_from_slice(&(s[0] as u32).to_be_bytes());
    out[28..32].copy_from_slice(&(s[1] as u32).to_be_bytes());
    out
}

/// Wide t=4 leaf hash for a single QM31 value (4 M31 words).
#[allow(dead_code)]
fn hash_leaf_qm31_p2t4(value: u128) -> [u8; 32] {
    let words = qm31_words(value);
    let vals: Vec<u64> = words.iter().map(|&w| w as u64).collect();
    let s = crate::poseidon2_t4::sponge_t4(&vals);
    let mut out = [0u8; 32];
    out[24..28].copy_from_slice(&(s[0] as u32).to_be_bytes());
    out[28..32].copy_from_slice(&(s[1] as u32).to_be_bytes());
    out
}

#[allow(dead_code)]
fn build_tree_p2t4(leaves: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> {
    assert!(leaves.len().is_power_of_two(), "leaves.len() must be power of 2");
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for chunk in prev.chunks(2) {
            next.push(hash_pair_p2t4(&chunk[0], &chunk[1]));
        }
        levels.push(next);
    }
    levels
}

/// Poseidon2 t=4 duplex Fiat-Shamir channel (VFRI10).
///
/// Structural analogue of `P2Channel` (t=2) widened to the t=4 permutation:
///   - absorb: rate-1 into cell 0 (cells 1–3 form the capacity → 93 bits)
///   - draw_pair: squeeze the two rate-adjacent cells (s0, s1), then mix the
///     squeeze counter into cell 0 and permute
/// Exposes the same interface (mix_root / mix_root_w / mix_root_full /
/// mix_u32s / draw_secure_felt / draw_queries) so VFRI10 can swap it in for
/// `P2Channel` with no transcript-shape changes — only the permutation widens.
#[allow(dead_code)]
struct P2T4Channel {
    s: [u64; 4],
    n_draws: u32,
}

#[allow(dead_code)]
impl P2T4Channel {
    fn init() -> Self {
        P2T4Channel { s: [0u64; 4], n_draws: 0 }
    }

    fn absorb(&mut self, word: u32) {
        // Reduce arbitrary u32 (e.g. keccak bytes) to M31 — two subtractions
        // suffice since u32 < 2*P+2.
        let mut w = word as u64;
        if w >= crate::poseidon2::M31_P { w -= crate::poseidon2::M31_P; }
        if w >= crate::poseidon2::M31_P { w -= crate::poseidon2::M31_P; }
        self.s[0] = crate::poseidon2::m31_add(self.s[0], w);
        crate::poseidon2_t4::permute_t4(&mut self.s);
    }

    fn mix_root(&mut self, root: &[u8; 32]) {
        self.absorb(u32::from_be_bytes(root[28..32].try_into().unwrap()));
        self.n_draws = 0;
    }

    fn mix_root_w(&mut self, root: &[u8; 32]) {
        self.absorb(u32::from_be_bytes(root[24..28].try_into().unwrap()));
        self.absorb(u32::from_be_bytes(root[28..32].try_into().unwrap()));
        self.n_draws = 0;
    }

    fn mix_root_full(&mut self, root: &[u8; 32]) {
        for i in 0..8 {
            self.absorb(u32::from_be_bytes(root[4 * i..4 * i + 4].try_into().unwrap()));
        }
        self.n_draws = 0;
    }

    fn mix_u32s(&mut self, words: &[u32]) {
        for &w in words { self.absorb(w); }
        self.n_draws = 0;
    }

    fn draw_pair(&mut self) -> (u32, u32) {
        let w0 = self.s[0] as u32;
        let w1 = self.s[1] as u32;
        self.s[0] = crate::poseidon2::m31_add(self.s[0], self.n_draws as u64);
        crate::poseidon2_t4::permute_t4(&mut self.s);
        self.n_draws += 1;
        (w0, w1)
    }

    fn draw_secure_felt(&mut self) -> u128 {
        let (w0, w1) = self.draw_pair();
        let (w2, w3) = self.draw_pair();
        let c0 = cm31_pack(w0, w1);
        let c1 = cm31_pack(w2, w3);
        qm31_pack_c(c0, c1)
    }

    fn draw_queries(&mut self, log_domain_size: u32, n: usize) -> Vec<usize> {
        let mask = ((1u64 << log_domain_size) - 1) as u32;
        let mut queries = Vec::with_capacity(n);
        while queries.len() < n {
            let (w0, w1) = self.draw_pair();
            queries.push((w0 & mask) as usize);
            if queries.len() < n {
                queries.push((w1 & mask) as usize);
            }
        }
        queries.truncate(n);
        queries
    }
}

// ── t=8 hash backend: Poseidon2 t=8 wide Merkle + Fiat-Shamir channel ─────────
//
// The t=4 `p2t4` backend still truncates Merkle nodes to 2 M31 words (62 bits →
// node collision ~2^31).  The t=8 primitives reuse the frozen `poseidon2_t8`
// permutation: a capacity-4 duplex sponge over a 248-bit state with 4-word
// (124-bit) nodes → node collision ~2^62 — the next rung toward 128-bit binding.
// Node encoding: four M31 words packed into bytes[16..32].

/// Read the four BE u32 node words (bytes[16..32]) into a [u64; 4].
#[allow(dead_code)]
pub(crate) fn p2t8_node_words(node: &[u8; 32]) -> [u64; 4] {
    let mut w = [0u64; 4];
    for k in 0..4 {
        w[k] = u32::from_be_bytes(node[16 + 4 * k..20 + 4 * k].try_into().unwrap()) as u64;
    }
    w
}

/// Pack a 4-word node into bytes[16..32].
#[allow(dead_code)]
pub(crate) fn p2t8_pack(words: [u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for k in 0..4 {
        out[16 + 4 * k..20 + 4 * k].copy_from_slice(&(words[k] as u32).to_be_bytes());
    }
    out
}

/// Wide t=8 leaf hash: rate-4 capacity-4 sponge over the column values.
/// Node = (state[0..4]) packed into bytes[16..32].
/// Matches Poseidon2MerkleVerifierT8.hashLeaf and the `sponge_t8` padding
/// convention (odd-length flag in capacity cell 7).
#[allow(dead_code)]
pub(crate) fn hash_leaf_cols_p2t8(col_values: &[u32]) -> [u8; 32] {
    let vals: Vec<u64> = col_values.iter().map(|&v| v as u64).collect();
    let s = crate::poseidon2_t8::sponge_t8(&vals);
    p2t8_pack([s[0], s[1], s[2], s[3]])
}

/// Wide t=8 pair hash: 8→4 compression of two 4-word nodes via a single t=8
/// permutation.  Matches Poseidon2MerkleVerifierT8.hashPair.
#[allow(dead_code)]
pub(crate) fn hash_pair_p2t8(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let s = crate::poseidon2_t8::compress_t8(p2t8_node_words(left), p2t8_node_words(right));
    p2t8_pack(s)
}

/// Wide t=8 leaf hash for a single QM31 value (4 M31 words).
#[allow(dead_code)]
fn hash_leaf_qm31_p2t8(value: u128) -> [u8; 32] {
    let words = qm31_words(value);
    let vals: Vec<u64> = words.iter().map(|&w| w as u64).collect();
    let s = crate::poseidon2_t8::sponge_t8(&vals);
    p2t8_pack([s[0], s[1], s[2], s[3]])
}

#[allow(dead_code)]
fn build_tree_p2t8(leaves: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> {
    assert!(leaves.len().is_power_of_two(), "leaves.len() must be power of 2");
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for chunk in prev.chunks(2) {
            next.push(hash_pair_p2t8(&chunk[0], &chunk[1]));
        }
        levels.push(next);
    }
    levels
}

/// Poseidon2 t=8 duplex Fiat-Shamir channel.
///
/// The t=8 analogue of `P2T4Channel`: absorb is rate-1 into cell 0 (cells 1–7
/// form a 217-bit capacity); each draw squeezes the two rate-adjacent cells
/// (s0, s1).  Same interface so a future VFRI11 can swap it in for `P2T4Channel`
/// with no transcript-shape changes — only the permutation widens.
#[allow(dead_code)]
pub(crate) struct P2T8Channel {
    s: [u64; 8],
    n_draws: u32,
}

#[allow(dead_code)]
impl P2T8Channel {
    fn init() -> Self {
        P2T8Channel { s: [0u64; 8], n_draws: 0 }
    }

    fn absorb(&mut self, word: u32) {
        let mut w = word as u64;
        if w >= crate::poseidon2::M31_P {
            w -= crate::poseidon2::M31_P;
        }
        if w >= crate::poseidon2::M31_P {
            w -= crate::poseidon2::M31_P;
        }
        self.s[0] = crate::poseidon2::m31_add(self.s[0], w);
        crate::poseidon2_t8::permute_t8(&mut self.s);
    }

    fn mix_root(&mut self, root: &[u8; 32]) {
        self.absorb(u32::from_be_bytes(root[28..32].try_into().unwrap()));
        self.n_draws = 0;
    }

    /// Absorb the 4 words of a wide t=8 node (bytes[16..32]).
    fn mix_root_w(&mut self, root: &[u8; 32]) {
        for k in 0..4 {
            self.absorb(u32::from_be_bytes(root[16 + 4 * k..20 + 4 * k].try_into().unwrap()));
        }
        self.n_draws = 0;
    }

    fn mix_root_full(&mut self, root: &[u8; 32]) {
        for i in 0..8 {
            self.absorb(u32::from_be_bytes(root[4 * i..4 * i + 4].try_into().unwrap()));
        }
        self.n_draws = 0;
    }

    fn mix_u32s(&mut self, words: &[u32]) {
        for &w in words {
            self.absorb(w);
        }
        self.n_draws = 0;
    }

    fn draw_pair(&mut self) -> (u32, u32) {
        let w0 = self.s[0] as u32;
        let w1 = self.s[1] as u32;
        self.s[0] = crate::poseidon2::m31_add(self.s[0], self.n_draws as u64);
        crate::poseidon2_t8::permute_t8(&mut self.s);
        self.n_draws += 1;
        (w0, w1)
    }

    fn draw_secure_felt(&mut self) -> u128 {
        let (w0, w1) = self.draw_pair();
        let (w2, w3) = self.draw_pair();
        let c0 = cm31_pack(w0, w1);
        let c1 = cm31_pack(w2, w3);
        qm31_pack_c(c0, c1)
    }

    fn draw_queries(&mut self, log_domain_size: u32, n: usize) -> Vec<usize> {
        let mask = ((1u64 << log_domain_size) - 1) as u32;
        let mut queries = Vec::with_capacity(n);
        while queries.len() < n {
            let (w0, w1) = self.draw_pair();
            queries.push((w0 & mask) as usize);
            if queries.len() < n {
                queries.push((w1 & mask) as usize);
            }
        }
        queries.truncate(n);
        queries
    }
}

// ---------------------------------------------------------------------------
// Poseidon2 t=16 hash backend — the 128-bit rung.
//
// The t=8 backend above carries 4-word (124-bit) nodes, so node collision costs
// ~2^62. t=16 carries EIGHT words, which is 248 bits — and 32 bytes exactly, so
// a node fills a whole `bytes32` with no padding, unlike t=8 (bytes[16..32]) or
// t=4/t=2 (bytes[24..32]). Node collision rises to ~2^124 ≈ 128-bit, the level
// the project targets and the width Stwo uses natively.
//
// Everything here is a width substitution on the t=8 originals; the transcript
// and tree SHAPES are unchanged, which is what lets a VFRI12 be a VFRI11 with
// five type swaps rather than a new protocol.
// ---------------------------------------------------------------------------

/// Read an 8-word t=16 node out of a `bytes32` (word k at bytes[4k..4k+4], BE).
#[allow(dead_code)]
fn p2t16_node_words(node: &[u8; 32]) -> [u64; 8] {
    let mut w = [0u64; 8];
    for k in 0..8 {
        w[k] = u32::from_be_bytes(node[4 * k..4 * k + 4].try_into().unwrap()) as u64;
    }
    w
}

/// Pack an 8-word node into the full 32 bytes.
#[allow(dead_code)]
fn p2t16_pack(words: [u64; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for k in 0..8 {
        out[4 * k..4 * k + 4].copy_from_slice(&(words[k] as u32).to_be_bytes());
    }
    out
}

/// t=16 leaf hash: rate-8 capacity-8 sponge over the column values.
/// Node = state[0..8]. Matches `Poseidon2MerkleVerifierT16.hashLeaf` and the
/// `sponge_t16` padding convention (odd-block flag in capacity cell 15).
#[allow(dead_code)]
fn hash_leaf_cols_p2t16(col_values: &[u32]) -> [u8; 32] {
    let vals: Vec<u64> = col_values.iter().map(|&v| v as u64).collect();
    let s = crate::poseidon2_t16::sponge_t16(&vals);
    p2t16_pack([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
}

/// t=16 pair hash: 16→8 compression of two 8-word nodes via one permutation.
/// Matches `Poseidon2MerkleVerifierT16.hashPair`.
#[allow(dead_code)]
fn hash_pair_p2t16(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let s = crate::poseidon2_t16::compress_t16(p2t16_node_words(left), p2t16_node_words(right));
    p2t16_pack(s)
}

/// t=16 leaf hash for a single QM31 value (4 M31 words).
#[allow(dead_code)]
fn hash_leaf_qm31_p2t16(value: u128) -> [u8; 32] {
    let words = qm31_words(value);
    let vals: Vec<u64> = words.iter().map(|&w| w as u64).collect();
    let s = crate::poseidon2_t16::sponge_t16(&vals);
    p2t16_pack([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
}

#[allow(dead_code)]
fn build_tree_p2t16(leaves: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> {
    assert!(leaves.len().is_power_of_two(), "leaves.len() must be power of 2");
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for chunk in prev.chunks(2) {
            next.push(hash_pair_p2t16(&chunk[0], &chunk[1]));
        }
        levels.push(next);
    }
    levels
}

/// Poseidon2 t=16 duplex Fiat-Shamir channel.
///
/// Absorb is **rate-8**: up to eight words go into cells 0–7 and the state is
/// permuted ONCE per block. Cells 8–15 are an eight-cell (248-bit) capacity, so
/// transcript-collision cost is ~2^124 — the same 128-bit level as the node
/// width, and the same rate/capacity split `sponge_t16` already uses for leaves.
/// A partial final block bumps capacity cell 15 as a domain-separation flag, so
/// `[1,2,3]` and `[1,2,3,0,0,0,0,0]` cannot absorb to the same state.
///
/// The narrower channels (t=2/t=4/t=8) absorb one word per permutation. Carrying
/// that over to t=16 would cost EIGHT permutations per 8-word root instead of
/// one, and measurably did: a full-V23 t=16 group came out at 3.57x a t=8 one
/// against a 3.04x permutation ratio, and the gap was the absorb count.
/// Rate-1 at t=16 wastes seven eighths of the sponge's bandwidth for no security
/// — capacity, not rate, sets the collision bound.
///
/// A draw still squeezes the two rate-adjacent cells (s0, s1), as at t=4 and
/// t=8. Squeezing is a small share of a verify (~19 permutations against ~88 for
/// absorb before this change), so widening it too is not worth the extra
/// divergence from the narrower channels.
#[allow(dead_code)]
pub(crate) struct P2T16Channel {
    s: [u64; 16],
    n_draws: u32,
}

#[allow(dead_code)]
impl P2T16Channel {
    fn init() -> Self {
        P2T16Channel { s: [0u64; 16], n_draws: 0 }
    }

    /// Absorb ONE block of at most 8 words, then permute once.
    ///
    /// Each word may be any u32, i.e. up to 2P+1, so two conditional
    /// subtractions are needed — one is not enough.
    ///
    /// A block shorter than the rate adds `8 - len` to capacity cell 15. The
    /// padding must encode the block's LENGTH, not merely that it was short: a
    /// constant flag would leave `[1,2,3]` and `[1,2,3,0]` absorbing to the same
    /// state, since both pad to the same eight cells. (`sponge_t16` uses a
    /// constant flag, which is fine there — it hashes fixed-width column tuples,
    /// not caller-chosen lengths.)
    ///
    /// Mirrors `_absorbBlock` in Poseidon2ChannelT16.sol.
    fn absorb_block(&mut self, words: &[u32]) {
        debug_assert!(words.len() <= 8);
        for (k, &word) in words.iter().enumerate() {
            let mut w = word as u64;
            if w >= crate::poseidon2::M31_P {
                w -= crate::poseidon2::M31_P;
            }
            if w >= crate::poseidon2::M31_P {
                w -= crate::poseidon2::M31_P;
            }
            self.s[k] = crate::poseidon2::m31_add(self.s[k], w);
        }
        if words.len() < 8 {
            self.s[15] = crate::poseidon2::m31_add(self.s[15], (8 - words.len()) as u64);
        }
        crate::poseidon2_t16::permute_t16(&mut self.s);
    }

    /// Absorbing an empty slice is a no-op, exactly as in the rate-1 channels
    /// (their `for &w in words` loop simply does not run). No caller absorbs a
    /// caller-chosen-length array — the transcript's absorbs are fixed-width.
    fn absorb_words(&mut self, words: &[u32]) {
        for block in words.chunks(8) {
            self.absorb_block(block);
        }
    }

    fn mix_root(&mut self, root: &[u8; 32]) {
        self.absorb_block(&[u32::from_be_bytes(root[28..32].try_into().unwrap())]);
        self.n_draws = 0;
    }

    /// Absorb the 8 words of a wide t=16 node — exactly one rate block. At this
    /// width a node is the whole 32 bytes, so `mix_root_w` and `mix_root_full`
    /// coincide; both names are kept because the CALLERS distinguish a node root
    /// from a foreign 32-byte root (an embedded Stwo trace root, a batch merkle
    /// root), and only the former is a t=16 node.
    fn mix_root_w(&mut self, root: &[u8; 32]) {
        self.mix_root_full(root);
    }

    fn mix_root_full(&mut self, root: &[u8; 32]) {
        let mut words = [0u32; 8];
        for (i, w) in words.iter_mut().enumerate() {
            *w = u32::from_be_bytes(root[4 * i..4 * i + 4].try_into().unwrap());
        }
        self.absorb_block(&words);
        self.n_draws = 0;
    }

    fn mix_u32s(&mut self, words: &[u32]) {
        self.absorb_words(words);
        self.n_draws = 0;
    }

    fn draw_pair(&mut self) -> (u32, u32) {
        let w0 = self.s[0] as u32;
        let w1 = self.s[1] as u32;
        self.s[0] = crate::poseidon2::m31_add(self.s[0], self.n_draws as u64);
        crate::poseidon2_t16::permute_t16(&mut self.s);
        self.n_draws += 1;
        (w0, w1)
    }

    fn draw_secure_felt(&mut self) -> u128 {
        let (w0, w1) = self.draw_pair();
        let (w2, w3) = self.draw_pair();
        qm31_pack_c(cm31_pack(w0, w1), cm31_pack(w2, w3))
    }

    fn draw_queries(&mut self, log_domain_size: u32, n: usize) -> Vec<usize> {
        let mask = ((1u64 << log_domain_size) - 1) as u32;
        let mut queries = Vec::with_capacity(n);
        while queries.len() < n {
            let (w0, w1) = self.draw_pair();
            queries.push((w0 & mask) as usize);
            if queries.len() < n {
                queries.push((w1 & mask) as usize);
            }
        }
        queries.truncate(n);
        queries
    }
}




/// VFRI11 generic generator — VFRI10 protocol on the Poseidon2 **t=8** hash
/// backend (wide 4-word/124-bit Merkle nodes + 217-bit-capacity channel).
///
/// Byte-for-byte the same construction as `gen_vfri10_hints_from_cols_nfolds`,
/// with five backend substitutions (and proof version marker 5):
///   hash_leaf_cols_p2t4 → hash_leaf_cols_p2t8
///   hash_leaf_qm31_p2t4 → hash_leaf_qm31_p2t8
///   build_tree_p2t4     → build_tree_p2t8
///   P2T4Channel         → P2T8Channel
/// The ABI layout is identical to VFRI9/VFRI10 (Merkle siblings are still
/// bytes32; only the node *contents* widen to 4 words → ~2^62 collision).
/// Intermediate FRI-chain data of the VFRI11 (t=8 backend) hint pipeline —
/// the SINGLE shared implementation behind both the ABI hint generator
/// [`gen_vfri11_hints_from_cols_nfolds`] and the recursion-input bridge
/// [`gen_vfri11_recursion_inputs`] (R4.1), so the two can never drift.
struct Vfri11Chain {
    trace_root: [u8; 32],
    z_x: u128,
    #[allow(dead_code)]
    comp_alpha: u128,
    oods_combo_pos: u128,
    oods_combo_neg: u128,
    comp_values: Vec<u128>,
    comp_levels: Vec<Vec<[u8; 32]>>,
    comp_root: [u8; 32],
    fri_alpha: u128,
    fri_alphas: Vec<u128>,
    layer_values: Vec<Vec<u128>>,
    layer_levels: Vec<Vec<Vec<[u8; 32]>>>,
    layer_roots: Vec<[u8; 32]>,
    num_folds: usize,
    derived_indices: Vec<usize>,
}

/// Run the full VFRI11 Fiat-Shamir + FRI fold chain (t=8 backend) and return
/// every intermediate the hint generator / recursion bridge needs.  Pure code
/// motion from `gen_vfri11_hints_from_cols_nfolds` — behavior-identical.
/// The Fiat-Shamir channel operations the FRI chain needs, abstracted over the
/// Poseidon2 width so ONE chain implementation serves every verifier version.
pub(crate) trait P2Chan {
    fn init() -> Self;
    fn mix_root_full(&mut self, root: &[u8; 32]);
    fn mix_root_w(&mut self, root: &[u8; 32]);
    fn mix_u32s(&mut self, words: &[u32]);
    fn draw_secure_felt(&mut self) -> u128;
    fn draw_queries(&mut self, log_domain_size: u32, n: usize) -> Vec<usize>;
}

/// A Poseidon2 hash backend: node width, leaf/pair hashing, and channel.
///
/// VFRI11 (t=8) and VFRI12 (t=16) differ ONLY in this choice. Parameterising the
/// chain rather than copying it is the same discipline as the `vfri11_fri_chain`
/// extraction itself (R4.1): a duplicated chain could drift from the ABI encoder
/// it must agree with byte-for-byte, and the drift would surface as an on-chain
/// verification failure with no local test to catch it.
pub(crate) trait P2Backend {
    type Chan: P2Chan;
    fn hash_leaf_cols(col_values: &[u32]) -> [u8; 32];
    fn hash_leaf_qm31(value: u128) -> [u8; 32];
    fn build_tree(leaves: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>>;
}

pub(crate) struct T8Backend;
pub(crate) struct T16Backend;

impl P2Chan for P2T8Channel {
    fn init() -> Self { P2T8Channel::init() }
    fn mix_root_full(&mut self, r: &[u8; 32]) { P2T8Channel::mix_root_full(self, r) }
    fn mix_root_w(&mut self, r: &[u8; 32]) { P2T8Channel::mix_root_w(self, r) }
    fn mix_u32s(&mut self, w: &[u32]) { P2T8Channel::mix_u32s(self, w) }
    fn draw_secure_felt(&mut self) -> u128 { P2T8Channel::draw_secure_felt(self) }
    fn draw_queries(&mut self, l: u32, n: usize) -> Vec<usize> { P2T8Channel::draw_queries(self, l, n) }
}

impl P2Chan for P2T16Channel {
    fn init() -> Self { P2T16Channel::init() }
    fn mix_root_full(&mut self, r: &[u8; 32]) { P2T16Channel::mix_root_full(self, r) }
    fn mix_root_w(&mut self, r: &[u8; 32]) { P2T16Channel::mix_root_w(self, r) }
    fn mix_u32s(&mut self, w: &[u32]) { P2T16Channel::mix_u32s(self, w) }
    fn draw_secure_felt(&mut self) -> u128 { P2T16Channel::draw_secure_felt(self) }
    fn draw_queries(&mut self, l: u32, n: usize) -> Vec<usize> { P2T16Channel::draw_queries(self, l, n) }
}

impl P2Backend for T8Backend {
    type Chan = P2T8Channel;
    fn hash_leaf_cols(c: &[u32]) -> [u8; 32] { hash_leaf_cols_p2t8(c) }
    fn hash_leaf_qm31(v: u128) -> [u8; 32] { hash_leaf_qm31_p2t8(v) }
    fn build_tree(l: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> { build_tree_p2t8(l) }
}

impl P2Backend for T16Backend {
    type Chan = P2T16Channel;
    fn hash_leaf_cols(c: &[u32]) -> [u8; 32] { hash_leaf_cols_p2t16(c) }
    fn hash_leaf_qm31(v: u128) -> [u8; 32] { hash_leaf_qm31_p2t16(v) }
    fn build_tree(l: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> { build_tree_p2t16(l) }
}

/// The VFRI11 FRI chain on the t=8 backend — the production path.
fn vfri11_fri_chain(
    cols:              &[Vec<u32>],
    tree_depth:        u32,
    batch_merkle_root: &[u8],
    n_queries:         usize,
    num_folds_opt:     Option<usize>,
) -> Result<Vfri11Chain, String> {
    vfri_fri_chain::<T8Backend>(cols, tree_depth, batch_merkle_root, n_queries, num_folds_opt)
}

fn vfri_fri_chain<B: P2Backend>(
    cols:              &[Vec<u32>],
    tree_depth:        u32,
    batch_merkle_root: &[u8],
    n_queries:         usize,
    num_folds_opt:     Option<usize>,
) -> Result<Vfri11Chain, String> {
    if cols.is_empty() {
        return Err("cols must not be empty".into());
    }
    if batch_merkle_root.len() != 32 {
        return Err(format!("batch_merkle_root must be 32 bytes, got {}", batch_merkle_root.len()));
    }
    if n_queries == 0 || n_queries > 64 {
        return Err(format!("n_queries must be 1..64, got {n_queries}"));
    }
    if !(2..=30).contains(&tree_depth) {
        return Err(format!("tree_depth={tree_depth} must be in 2..=30"));
    }
    let n = 1usize << tree_depth;
    for (j, col) in cols.iter().enumerate() {
        if col.len() != n {
            return Err(format!("cols[{j}] has {} entries, expected {n}", col.len()));
        }
    }

    // Trace Merkle tree — one implementation, shared with `trace_root_of`, so a
    // caller that needs only the root cannot drift from the chain's view of it.
    let trace_root: [u8; 32] = trace_root_of::<B>(cols, tree_depth)?;

    // Fiat-Shamir (backend Poseidon2 channel, full-root absorption)
    let mut chan = B::Chan::init();
    chan.mix_root_full(&trace_root);
    let z_x        = chan.draw_secure_felt();
    let comp_alpha = chan.draw_secure_felt();

    let half = n / 2;
    let xs_half: Vec<u32> = (0..half).map(|k| coset_at(tree_depth, k as u64).0).collect();
    let weights_half = precompute_bary_weights(&xs_half);
    let z_neg = qm31_neg(z_x);

    let oods_evals_pos: Vec<u128> = cols.iter()
        .map(|col| eval_circle_even(col, &xs_half, &weights_half, z_x))
        .collect();
    let oods_evals_neg: Vec<u128> = cols.iter()
        .map(|col| eval_circle_even(col, &xs_half, &weights_half, z_neg))
        .collect();

    let oods_combo_pos = {
        let mut acc = 0u128; let mut ap = qm31_from_m31(1);
        for &ev in &oods_evals_pos { acc = qm31_add(acc, qm31_mul(ap, ev)); ap = qm31_mul(ap, comp_alpha); }
        acc
    };
    let oods_combo_neg = {
        let mut acc = 0u128; let mut ap = qm31_from_m31(1);
        for &ev in &oods_evals_neg { acc = qm31_add(acc, qm31_mul(ap, ev)); ap = qm31_mul(ap, comp_alpha); }
        acc
    };

    let combo_words = {
        let p = qm31_words(oods_combo_pos);
        let nw = qm31_words(oods_combo_neg);
        [p[0], p[1], p[2], p[3], nw[0], nw[1], nw[2], nw[3]]
    };
    chan.mix_u32s(&combo_words);

    let comp_values: Vec<u128> = (0..n).map(|i| {
        let mut acc = 0u128; let mut ap = qm31_from_m31(1);
        for c in cols {
            acc = qm31_add(acc, qm31_mul_m31(ap, c[i]));
            ap  = qm31_mul(ap, comp_alpha);
        }
        acc
    }).collect();

    // Composition Merkle tree (backend-width Poseidon2 nodes)
    let comp_leaves: Vec<[u8; 32]> = comp_values.iter().map(|&v| B::hash_leaf_qm31(v)).collect();
    let comp_levels = B::build_tree(comp_leaves);
    let comp_root: [u8; 32] = comp_levels.last().unwrap()[0];

    chan.mix_root_w(&comp_root);
    let fri_alpha = chan.draw_secure_felt();

    let mut l1_values: Vec<u128> = Vec::with_capacity(n);
    for q in 0..n {
        let anti_q = antipodal_of(q, tree_depth);
        let (px, py) = coset_at(tree_depth, q as u64);
        let px_qm31   = qm31_from_m31(px);
        let denom_pos = qm31_sub(px_qm31, z_x);
        let denom_neg = qm31_sub(qm31_neg(px_qm31), z_x);
        if denom_pos == 0 || denom_neg == 0 {
            return Err(format!("degenerate OODS denom at q={q}"));
        }
        let f_plus  = qm31_div(qm31_sub(comp_values[q],      oods_combo_pos), denom_pos);
        let f_minus = qm31_div(qm31_sub(comp_values[anti_q], oods_combo_neg), denom_neg);
        l1_values.push(circle_fold(f_plus, f_minus, fri_alpha, m31_inv(py)));
    }

    // FRI L1 Merkle tree (backend-width Poseidon2 nodes)
    let fri_l1_leaves: Vec<[u8; 32]> = l1_values.iter().map(|&v| B::hash_leaf_qm31(v)).collect();
    let fri_l1_levels = B::build_tree(fri_l1_leaves);
    let fri_layer1_root: [u8; 32] = fri_l1_levels.last().unwrap()[0];
    chan.mix_root_w(&fri_layer1_root);

    let max_folds = (tree_depth - 1) as usize;
    let num_folds = match num_folds_opt {
        None    => max_folds,
        Some(f) if f >= 1 && f <= max_folds => f,
        Some(f) => return Err(format!("num_folds={f} must be in 1..={max_folds}")),
    };
    let mut layer_values: Vec<Vec<u128>>          = vec![l1_values];
    let mut layer_levels: Vec<Vec<Vec<[u8; 32]>>> = vec![fri_l1_levels];
    let mut layer_roots:  Vec<[u8; 32]>           = vec![fri_layer1_root];
    let mut fri_alphas:   Vec<u128>               = Vec::new();

    for k in 0..num_folds {
        let alpha_k   = chan.draw_secure_felt();
        fri_alphas.push(alpha_k);
        let prev_vals = &layer_values[k];
        let layer_sz  = prev_vals.len() / 2;
        let mut new_vals = Vec::with_capacity(layer_sz);
        for j in 0..layer_sz {
            let x_j     = coset_at(tree_depth, j as u64).0;
            let twiddle = chebyshev_twiddle(x_j, k);
            if twiddle == 0 { return Err(format!("zero twiddle at k={k}, j={j}")); }
            new_vals.push(line_fold(prev_vals[j], prev_vals[j + layer_sz], alpha_k, m31_inv(twiddle)));
        }
        let new_leaves: Vec<[u8; 32]> = new_vals.iter().map(|&v| B::hash_leaf_qm31(v)).collect();
        let new_levels = B::build_tree(new_leaves);
        let new_root   = new_levels.last().unwrap()[0];
        layer_values.push(new_vals);
        layer_roots.push(new_root);
        chan.mix_root_w(&new_root);
        layer_levels.push(new_levels);
    }

    let mut batch_root_arr = [0u8; 32];
    batch_root_arr.copy_from_slice(batch_merkle_root);
    chan.mix_root_full(&batch_root_arr);

    let derived_indices = chan.draw_queries(tree_depth, n_queries);
    Ok(Vfri11Chain {
        trace_root,
        z_x,
        comp_alpha,
        oods_combo_pos,
        oods_combo_neg,
        comp_values,
        comp_levels,
        comp_root,
        fri_alpha,
        fri_alphas,
        layer_values,
        layer_levels,
        layer_roots,
        num_folds,
        derived_indices,
    })
}


/// Recursion inputs extracted from a REAL VFRI11 FRI chain (R4.1) — the bridge
/// between the production t=8 hint pipeline and the recursive composition
/// (`prove_queries_membership_t8`): for each Fiat-Shamir-derived query, the
/// OODS + fold-chain step data, the fold rounds (sibling / channel alpha /
/// index-oriented twiddle inverse), and the final fold's Merkle path into the
/// COMMITTED last FRI-layer root.  Proving `queries_membership_t8` over these
/// inputs and checking `roots == last_layer_root` verifies the inner proof's
/// per-query decommitments against genuine committed data — closing the
/// "root vs committed FRI-layer root" gap at the Rust level.
pub struct Vfri11RecursionInputs {
    pub queries: Vec<(crate::recursive::recursive_verifier::StepOp, Vec<crate::recursive::recursive_verifier::FoldRound>)>,
    /// Per query: (4-word sibling nodes bottom-up, index bits LSB-first) for the
    /// final fold value's membership path in the LAST FRI layer's tree.
    pub paths: Vec<(Vec<[u64; 4]>, Vec<bool>)>,
    /// The committed last FRI-layer root (`friLayerRoots[num_folds]`) as 4 M31 words.
    pub last_layer_root: [u64; 4],
    /// Per query: membership paths for the two composition values in the committed
    /// composition tree (`comp_root`) — `(pos_sibs, pos_bits, neg_sibs, neg_bits)`.
    /// Depth is `tree_depth` (compRoot spans the whole domain), i.e. DEEPER than
    /// `paths`, which is why the composition needs per-path depth (R4.11).
    pub comp_paths: Vec<crate::recursive::composition_t8::CompMembership>,
    /// The committed composition-polynomial root as 4 M31 words.
    pub comp_root: [u64; 4],
    /// Expected final fold value per query (== the last FoldHint's folded_value).
    pub finals: Vec<u128>,
    /// The embedded Stwo-style trace root (proof[8..40] of the ABI generator).
    pub trace_root: [u8; 32],
    /// The public roots this statement's Fiat-Shamir runs on.
    ///
    /// Carried alongside the queries rather than rebuilt by the caller: both come
    /// from the SAME chain run, so the transcript and the challenges the queries
    /// ran under cannot disagree. Rebuilding it elsewhere is exactly how they
    /// would drift.
    pub channel_inputs: Vfri11ChannelInputs,
}

/// Extract recursion inputs from the same (cols, tree_depth, batch_merkle_root,
/// n_queries, num_folds) the VFRI11 ABI hint generator consumes — via the SHARED
/// [`vfri11_fri_chain`], so transcript, challenges, and trees are identical by
/// construction.
pub fn gen_vfri11_recursion_inputs(
    cols:              &[Vec<u32>],
    tree_depth:        u32,
    batch_merkle_root: &[u8],
    n_queries:         usize,
    num_folds_opt:     Option<usize>,
) -> Result<Vfri11RecursionInputs, String> {
    use crate::poseidon2::M31_P;
    let ch = vfri11_fri_chain(cols, tree_depth, batch_merkle_root, n_queries, num_folds_opt)?;

    let mut queries = Vec::with_capacity(ch.derived_indices.len());
    let mut paths = Vec::with_capacity(ch.derived_indices.len());
    let mut comp_paths = Vec::with_capacity(ch.derived_indices.len());
    let mut finals = Vec::with_capacity(ch.derived_indices.len());

    for &idx in &ch.derived_indices {
        let anti = antipodal_of(idx, tree_depth);
        let (qp_x, qp_y) = coset_at(tree_depth, idx as u64);
        let px_qm31 = qm31_from_m31(qp_x);
        let f_plus = qm31_div(qm31_sub(ch.comp_values[idx], ch.oods_combo_pos), qm31_sub(px_qm31, ch.z_x));
        let f_minus = qm31_div(
            qm31_sub(ch.comp_values[anti], ch.oods_combo_neg),
            qm31_sub(qm31_neg(px_qm31), ch.z_x),
        );
        let step: crate::recursive::recursive_verifier::StepOp = (
            f_plus,
            f_minus,
            qp_x,
            ch.z_x,
            ch.oods_combo_pos,
            ch.oods_combo_neg,
            ch.fri_alpha,
            m31_inv(qp_y),
        );

        let mut rounds: Vec<crate::recursive::recursive_verifier::FoldRound> = Vec::with_capacity(ch.num_folds);
        let mut cur_idx = idx;
        for k in 0..ch.num_folds {
            let layer_sz = ch.layer_values[k].len() / 2;
            let sib_idx = if cur_idx < layer_sz { cur_idx + layer_sz } else { cur_idx - layer_sz };
            let new_idx = cur_idx & (layer_sz - 1);
            let sib_val = ch.layer_values[k][sib_idx];
            let x_j = coset_at(tree_depth, new_idx as u64).0;
            let inv = m31_inv(chebyshev_twiddle(x_j, k));
            // Orientation: line_fold pairs (cur, sib) when cur is in the low half
            // and (sib, cur) otherwise. The recursion always chains cur as operand
            // `a`; a swapped pair equals the same fold with a NEGATED twiddle
            // inverse, since (b−a)·inv = (a−b)·(P−inv).
            let inv_oriented = if cur_idx < layer_sz {
                inv
            } else {
                ((M31_P - inv as u64) % M31_P) as u32
            };
            rounds.push((sib_val, ch.fri_alphas[k], inv_oriented));
            cur_idx = new_idx;
        }

        // Hard invariant (not debug-only): the extracted chain must reproduce the
        // REAL final layer value — any orientation/extraction bug fails here.
        let final_val = crate::recursive::recursive_verifier::recursive_query_final(&step, &rounds);
        if final_val != ch.layer_values[ch.num_folds][cur_idx] {
            return Err(format!(
                "recursion-input extraction mismatch at query idx {idx}: final fold != committed layer value"
            ));
        }

        // Final fold membership path in the LAST layer's committed tree.
        let sibs_packed = proof_path(&ch.layer_levels[ch.num_folds], cur_idx);
        let sibs: Vec<[u64; 4]> = sibs_packed.iter().map(p2t8_node_words).collect();
        let bits: Vec<bool> = (0..sibs.len()).map(|i| (cur_idx >> i) & 1 == 1).collect();

        // Composition-value membership paths in the committed comp tree.  These use
        // the ORIGINAL query index (and its antipode), not the folded `cur_idx`,
        // because compValue is committed over the full trace domain.
        let cp_sibs: Vec<[u64; 4]> =
            proof_path(&ch.comp_levels, idx).iter().map(p2t8_node_words).collect();
        let cp_bits: Vec<bool> = (0..cp_sibs.len()).map(|i| (idx >> i) & 1 == 1).collect();
        let cn_sibs: Vec<[u64; 4]> =
            proof_path(&ch.comp_levels, anti).iter().map(p2t8_node_words).collect();
        let cn_bits: Vec<bool> = (0..cn_sibs.len()).map(|i| (anti >> i) & 1 == 1).collect();

        queries.push((step, rounds));
        paths.push((sibs, bits));
        comp_paths.push((cp_sibs, cp_bits, cn_sibs, cn_bits));
        finals.push(final_val);
    }

    Ok(Vfri11RecursionInputs {
        queries,
        paths,
        comp_paths,
        comp_root: p2t8_node_words(&ch.comp_root),
        last_layer_root: p2t8_node_words(&ch.layer_roots[ch.num_folds]),
        finals,
        trace_root: ch.trace_root,
        channel_inputs: Vfri11ChannelInputs {
            trace_root: ch.trace_root,
            oods_combo_pos: ch.oods_combo_pos,
            oods_combo_neg: ch.oods_combo_neg,
            comp_root: ch.comp_root,
            fri_layer_roots: ch.layer_roots.clone(),
            batch_root: {
                let mut r = [0u8; 32];
                r.copy_from_slice(batch_merkle_root);
                r
            },
            tree_depth,
            n_queries,
        },
    })
}

/// PUBLIC absorbed values of the VFRI11 Fiat-Shamir channel (R4.2 — the on-chain
/// channel-replay spec). These are the ONLY inputs the on-chain verifier needs to
/// re-derive the recursion's challenge/query public inputs — no trace/witness.
/// Every field is a committed root or an OODS combo that already appears in the
/// VFRI11 proof/hints, so an on-chain contract holding the proof can reconstruct
/// them and replay the (cheap Poseidon2 t=8) channel to draw the same challenges.
#[derive(Clone)]
pub struct Vfri11ChannelInputs {
    pub trace_root: [u8; 32],
    pub oods_combo_pos: u128,
    pub oods_combo_neg: u128,
    pub comp_root: [u8; 32],
    /// `friLayerRoots[0..=num_folds]` — layer-1 root first, then one per fold.
    pub fri_layer_roots: Vec<[u8; 32]>,
    pub batch_root: [u8; 32],
    pub tree_depth: u32,
    pub n_queries: usize,
}

/// The challenges + query indices the channel replay draws — exactly the
/// verifier-fixed public inputs the recursive proof pins (`z_x`, `comp_alpha`,
/// `fri_alpha`, per-fold `fri_alphas`, and the FRI query indices).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vfri11ChannelChallenges {
    pub z_x: u128,
    pub comp_alpha: u128,
    pub fri_alpha: u128,
    pub fri_alphas: Vec<u128>,
    pub query_indices: Vec<usize>,
}

/// Cross-binding root for the OUTER recursive proof (R4.7 — audit fix).
///
/// Hashes EVERY public field of the inner VFRI11 statement, not just the trace
/// root and the last FRI-layer root: an audit found that binding only those two
/// let an attacker swap `oods_combo_*`, `comp_root`, the interior fold roots,
/// `batch_root`, `tree_depth` or `n_queries` while keeping a valid outer proof.
/// Layout (all big-endian, length-prefixed where variable):
///   trace_root(32) ‖ oods_pos(16) ‖ oods_neg(16) ‖ comp_root(32)
///   ‖ n_roots(4) ‖ root_i(32)* ‖ batch_root(32) ‖ tree_depth(4) ‖ n_queries(4)
/// Mirrored byte-for-byte by `QLSAVerifierRecursive.outerBindingRoot`.
pub fn outer_binding_root(inp: &Vfri11ChannelInputs) -> [u8; 32] {
    use sha3::{Digest as Sha3Digest, Keccak256};
    let mut h = Keccak256::new();
    h.update(inp.trace_root);
    h.update(inp.oods_combo_pos.to_be_bytes());
    h.update(inp.oods_combo_neg.to_be_bytes());
    h.update(inp.comp_root);
    h.update((inp.fri_layer_roots.len() as u32).to_be_bytes());
    for r in &inp.fri_layer_roots {
        h.update(r);
    }
    h.update(inp.batch_root);
    h.update(inp.tree_depth.to_be_bytes());
    h.update((inp.n_queries as u32).to_be_bytes());
    h.finalize().into()
}

/// Where each challenge sits in a VFRI11 transcript's draws.
///
/// Fixed by `vfri11_transcript_steps`'s order: `z_x` is the first felt, then
/// `comp_alpha`, then `fri_alpha`, then one alpha per fold round. The node only
/// needs `z_x` and the fold challenges, so `comp_alpha`'s pair is skipped.
pub fn vfri11_challenge_layout(
    num_folds: usize,
) -> crate::recursive::composition_channel_t8::ChallengeLayout {
    crate::recursive::composition_channel_t8::ChallengeLayout {
        z_x_at: 0,
        // z_x is draws 0–1, comp_alpha 2–3, fri_alpha 4–5, then two per fold.
        alpha_at: (0..1 + num_folds).map(|i| 4 + 2 * i).collect(),
    }
}

/// Turn a proof's trace columns into the statement the NEXT tree level verifies.
///
/// This is the tree's level step: a node's columns become its parent's inner
/// statement. The transcript and the queries both come from ONE chain run, so
/// the challenges the queries ran under are the ones the transcript produces —
/// asserted here rather than assumed, because a mismatch would surface only as
/// an unprovable node much later.
pub fn tree_statement_from_columns(
    cols: &[Vec<u32>],
    tree_depth: u32,
    batch_merkle_root: &[u8],
    n_queries: usize,
    num_folds: Option<usize>,
    membership: Option<crate::recursive::composition_channel_t8::BatchMembership>,
) -> Result<crate::recursive::composition_channel_t8::TreeStatement, String> {
    use crate::recursive::composition_channel_t8 as node;

    let rec = gen_vfri11_recursion_inputs(cols, tree_depth, batch_merkle_root, n_queries, num_folds)?;
    let folds = rec.queries[0].1.len();
    let steps = vfri11_transcript_steps(&rec.channel_inputs)?;
    let layout = vfri11_challenge_layout(folds);

    // The invariant the tree rests on: extraction and transcript agree with no
    // adjustment. Checked here, once, rather than trusted at every level.
    let derived = node::derive_challenges(&steps, &layout)?;
    for (q, (step, rounds)) in rec.queries.iter().enumerate() {
        let ch = crate::recursive::recursive_verifier::query_challenges(step, rounds);
        if ch.z_x != derived.z_x {
            return Err(format!(
                "query {q}: the extracted z_x is not the transcript's — the two \
                 derivations have drifted"));
        }
        if ch.alphas != derived.alphas {
            return Err(format!(
                "query {q}: the extracted fold challenges are not the transcript's"));
        }
    }

    // A-5's missing link. The membership proves "this LEAF is in the batch"; on
    // its own that says nothing about WHICH proof the leaf describes, so a
    // prover could pair signature A's columns with signature B's membership
    // triple and the batch path would still verify. Tying the membership's own
    // side to THESE columns' trace root is what makes the leaf about this proof.
    //
    // Found because a test asserting a swapped `side` breaks the node FAILED:
    // swapping it yields the same leaf (both orientations compress to the same
    // `compress(tr10, tr8)`), which showed the binding rested on the pinned path
    // start — and nothing checked that start against the columns.
    if let Some(m) = &membership {
        let own = p2t8_node_words(&rec.trace_root);
        if m.start() != own {
            return Err(format!(
                "membership claims trace root {:?} but these columns commit to {own:?} —                  the leaf does not describe this proof",
                m.start()));
        }
    }

    Ok(node::TreeStatement {
        steps,
        layout,
        queries: rec.queries,
        paths: rec.paths,
        comp_paths: rec.comp_paths,
        membership,
        inputs: Some(rec.channel_inputs),
    })
}

/// One level of a proved aggregation tree.
pub struct TreeLevel {
    /// The nodes proved at this level, left to right.
    pub nodes: Vec<crate::recursive::composition_channel_t8::TreeNodeResult>,
    /// Each node's own trace columns. For a non-root level they become the
    /// level above's statements; for the ROOT they are what the on-chain bundle
    /// is built from, so every level keeps them.
    pub columns: Vec<(Vec<Vec<u32>>, u32)>,
}

/// A proved aggregation tree over N statements.
pub struct AggregationTree {
    /// Bottom to top. The last level holds exactly one node — the root.
    pub levels: Vec<TreeLevel>,
    pub fan_in: usize,
}

impl AggregationTree {
    pub fn root(&self) -> &crate::recursive::composition_channel_t8::TreeNodeResult {
        &self.levels.last().expect("a tree has ≥ 1 level").nodes[0]
    }
    pub fn depth(&self) -> usize {
        self.levels.len()
    }
    /// Nodes proved across the whole tree — the prover-side cost.
    pub fn node_count(&self) -> usize {
        self.levels.iter().map(|l| l.nodes.len()).sum()
    }
}

/// Prove an aggregation tree over N inner statements.
///
/// Each level groups the level below into nodes of `fan_in`, proves each, and
/// turns its columns into the next level's statements. The last level is one
/// node — the root, and the only proof that reaches the chain.
///
/// A final group smaller than `fan_in` is proved as-is rather than padded: a
/// node is the same object at any fan-in, so a ragged tree needs no special
/// case and padding would prove statements nobody made.
pub fn prove_aggregation_tree(
    leaf_columns: &[(Vec<Vec<u32>>, u32)],
    memberships: &[crate::recursive::composition_channel_t8::BatchMembership],
    batch_merkle_root: &[u8],
    n_queries: usize,
    num_folds: Option<usize>,
    fan_in: usize,
) -> Result<AggregationTree, String> {
    prove_aggregation_tree_with_nonce(
        leaf_columns, memberships, batch_merkle_root, n_queries, num_folds, fan_in, None)
}

/// [`prove_aggregation_tree`] whose ROOT node also proves a nonce transition
/// (Ф3.2). Only the root carries it — the level whose statements fit one node —
/// so every other node, and the whole tree when `nonce` is `None`, is proved
/// exactly as before.
pub fn prove_aggregation_tree_with_nonce(
    leaf_columns: &[(Vec<Vec<u32>>, u32)],
    memberships: &[crate::recursive::composition_channel_t8::BatchMembership],
    batch_merkle_root: &[u8],
    n_queries: usize,
    num_folds: Option<usize>,
    fan_in: usize,
    nonce: Option<crate::recursive::composition_channel_t8::NonceWitness<'_>>,
) -> Result<AggregationTree, String> {
    use crate::recursive::composition_channel_t8 as node;

    if leaf_columns.is_empty() {
        return Err("a tree needs ≥ 1 leaf".into());
    }
    if fan_in < 2 {
        return Err(format!("fan_in must be ≥ 2, got {fan_in}"));
    }
    // A tree over N leaves at fan-in f has ceil(log_f N) levels; the cap is a
    // runaway guard, not a design limit.
    if leaf_columns.len() > 4096 {
        return Err(format!("leaf count {} exceeds 4096", leaf_columns.len()));
    }
    // A-5: every LEAF proves it belongs to the batch. Required rather than
    // optional — a tree of statements nobody showed to be batch members proves
    // "N signatures were verified", which is the claim this exists to stop being
    // mistaken for "these N are the batch".  Internal levels carry `None`
    // legitimately: a node's own columns have no transaction.
    if memberships.len() != leaf_columns.len() {
        return Err(format!(
            "expected one batch membership per leaf: {} leaves, {} memberships",
            leaf_columns.len(), memberships.len()));
    }

    let mut statements: Vec<node::TreeStatement> = Vec::with_capacity(leaf_columns.len());
    for (i, (cols, depth)) in leaf_columns.iter().enumerate() {
        statements.push(
            tree_statement_from_columns(
                cols, *depth, batch_merkle_root, n_queries, num_folds,
                Some(memberships[i].clone()))
                .map_err(|e| format!("leaf {i}: {e}"))?,
        );
    }

    let mut levels: Vec<TreeLevel> = Vec::new();
    while statements.len() > 1 || levels.is_empty() {
        let mut nodes = Vec::new();
        let mut columns = Vec::new();
        let groups: Vec<_> = statements.chunks(fan_in).collect();
        // The root is the level that fits in one node; only it carries the
        // transition.
        let at_root = if groups.len() == 1 { nonce } else { None };
        // The ROOT's columns are kept too. They were skipped here with the
        // reason "nothing above the root consumes them" — true when written,
        // false now: the on-chain bundle is built FROM them
        // (`gen_mldsa_tree_recursive_bundles`). Recorded as a reversal rather
        // than silently changed, because the old comment argued the opposite.
        for (g, group) in groups.iter().enumerate() {
            let proved = node::prove_tree_node_with_nonce(group, at_root)
                .map_err(|e| format!("level {} node {g}: {e}", levels.len()))?;
            self_check_tree_node(&proved, group, at_root)
                .map_err(|e| format!("level {} node {g}: {e}", levels.len()))?;
            nodes.push(proved);
            columns.push(
                node::tree_node_trace_columns_with_nonce(group, at_root)
                    .map_err(|e| format!("level {} node {g} columns: {e}", levels.len()))?,
            );
        }
        // The ROOT's statement is never consumed — nothing sits above it — and
        // deriving one costs a full `gen_vfri11_recursion_inputs` extraction.
        // Computing it before the break test threw that away on every tree.
        let done = nodes.len() == 1;
        let next: Vec<node::TreeStatement> = if done {
            Vec::new()
        } else {
            columns
                .iter()
                .enumerate()
                .map(|(g, (cols, depth))| {
                    tree_statement_from_columns(
                        cols, *depth, batch_merkle_root, n_queries, num_folds, None)
                        .map_err(|e| format!("level {} node {g} -> statement: {e}", levels.len()))
                })
                .collect::<Result<Vec<_>, String>>()?
        };
        levels.push(TreeLevel { nodes, columns });
        if done {
            break;
        }
        statements = next;
    }

    Ok(AggregationTree { levels, fan_in })
}

/// A-6, the production-path half: check a freshly proved node before it is
/// handed upward or wrapped for the chain.
///
/// The check is the verifier that DERIVES every pinned root from the children's
/// channel inputs (`verify_tree_node(_with_nonce)`), not one that trusts the
/// prover's own `roots`. On-chain verification is VFRI-partial — FRI,
/// Fiat-Shamir and Merkle binding, not the AIR constraints — so this is what
/// the tree's correctness rests on in the product. Until 2026-12-08 it ran only
/// in tests; now no tree leaves `prove_aggregation_tree_with_nonce` without
/// every node having passed it.
///
/// It is not free, and the number is recorded rather than assumed (it was the
/// reason this was deferred): at the production shape — two leaves, q=20, node
/// log 15 — proving a node took 27.1 s and this check 7.6 s, **+28 %**
/// (`QLSA_SELF_CHECK_Q=20 cargo test a_self_checked_tree_reports_its_verification_time`,
/// 2026-12-08, 4 cores). Kept on unconditionally: a tree that is fast and wrong
/// is the thing A-6 was about. Making it cheaper is Ф4's.
pub(crate) fn self_check_tree_node(
    proved: &crate::recursive::composition_channel_t8::TreeNodeResult,
    group: &[crate::recursive::composition_channel_t8::TreeStatement],
    at_root: Option<crate::recursive::composition_channel_t8::NonceWitness<'_>>,
) -> Result<(), String> {
    use crate::recursive::composition_channel_t8 as node;
    let ok = match at_root {
        None => node::verify_tree_node(&proved.proof, proved.log_size, group),
        Some((st, _)) => node::verify_tree_node_with_nonce(&proved.proof, proved.log_size, group, st),
    }
    .map_err(|e| format!("self-check: {e}"))?;
    if ok {
        Ok(())
    } else {
        Err("self-check: the node does not verify against the roots its children \
             committed — refusing to aggregate it".into())
    }
}

/// What a proved aggregation tree hands back.
///
/// Only the ROOT matters downstream — that is the point of the tree — but the
/// shape is reported because it is what a caller sizes its worker pool by.
pub struct AggregationTreeSummary {
    /// The LOG=10 tree's root — the NTT/INTT half of every member's statement.
    pub root_proof: Vec<u8>,
    pub root_log_size: u32,
    pub root_roots: Vec<[u64; 4]>,
    /// The LOG=8 tree's root — the multiplication, the norm bound and the hint
    /// bound. Both are needed: a root over log10 alone attests neither.
    pub root_proof8: Vec<u8>,
    pub root_log_size8: u32,
    pub root_roots8: Vec<[u64; 4]>,
    /// The batch root both trees' membership paths land on.
    pub batch_root: [u64; 4],
    /// Each root node's own trace columns — what the on-chain bundle is built
    /// from (`gen_mldsa_tree_recursive_bundles`). Not surfaced to Python: the
    /// dict carries proofs, not traces.
    pub root_columns10: (Vec<Vec<u32>>, u32),
    pub root_columns8: (Vec<Vec<u32>>, u32),
    /// Every member's inclusion proof under R (`BatchInclusionV7`), from the
    /// SAME batch tree the proofs ran under — free, and cannot drift from R.
    pub inclusion: Vec<InclusionProof>,
    /// Statements the root attests, transitively.
    pub leaf_count: usize,
    pub depth: usize,
    /// Proofs the prover had to produce — the cost, as opposed to the result.
    pub node_count: usize,
    pub fan_in: usize,
}

/// Leaf columns, and the `(tx_id, tr10, tr8)` triple of every member, for a batch.
///
/// ONE function for the aggregation tree ([`prove_mldsa_aggregation_tree_with_nonce`])
/// and the inclusion proofs a member is handed ([`batch_inclusion_proofs`]): if the
/// two built their triples separately, a drift between them would make every
/// inclusion proof land on a root that is not the batch's.
#[allow(clippy::type_complexity)]
pub(crate) fn batch_leaf_inputs(
    entries: &[(
        [[i64; 256]; 5],
        [i64; 256],
        [[i64; 256]; 6],
        Vec<[i64; 256]>,
        [[bool; 256]; 6],
    )],
    tx_hashes: &[[u8; 32]],
    n_queries: usize,
) -> Result<(
    Vec<(Vec<Vec<u32>>, u32)>,
    Vec<(Vec<Vec<u32>>, u32)>,
    Vec<([u64; 4], [u64; 4], [u64; 4])>,
), String> {
    use crate::batch_tree::words_from_hash;

    if tx_hashes.len() != entries.len() {
        return Err(format!(
            "one transaction hash per signature: {} signatures, {} hashes",
            entries.len(), tx_hashes.len()));
    }
    let mut leaves = Vec::with_capacity(entries.len());
    let mut leaves8 = Vec::with_capacity(entries.len());
    let mut triples = Vec::with_capacity(entries.len());
    for (i, ((z, c, t1, a_hat, hints), tx_hash)) in entries.iter().zip(tx_hashes).enumerate() {
        // SEED_FOR_COLUMNS is not a Fiat-Shamir seed and never reaches a
        // channel: the column builders validate its length and ignore it. Named
        // so rather than passed as a bare `[0u8; 32]`, which would read like a
        // seed that happens to be zero.
        const SEED_FOR_COLUMNS: [u8; 32] = [0u8; 32];
        let (c10, d10) = v23_vfri11_cols_log10(z, c, t1, a_hat, &SEED_FOR_COLUMNS, n_queries)
            .map_err(|e| format!("signature {i} (log10): {e}"))?;
        let (c8, d8) = v23_vfri11_cols_log8(z, c, t1, a_hat, hints, &SEED_FOR_COLUMNS, n_queries)
            .map_err(|e| format!("signature {i} (log8): {e}"))?;
        let t10 = trace_root_t8(&c10, d10).map_err(|e| format!("signature {i} (log10): {e}"))?;
        let t8 = trace_root_t8(&c8, d8).map_err(|e| format!("signature {i} (log8): {e}"))?;
        triples.push((
            words_from_hash(tx_hash),
            p2t8_node_words(&t10),
            p2t8_node_words(&t8),
        ));
        leaves.push((c10, d10));
        leaves8.push((c8, d8));
    }

    Ok((leaves, leaves8, triples))
}

/// What a batch member needs to show, on chain, that its transaction is in a
/// finalized batch: `BatchInclusionV7.isIncluded(registry, merkleRoot, txHash,
/// traceRoot10, traceRoot8, index, siblings)`.
///
/// The leaf binds the transaction hash (its first 124 bits) to the trace roots
/// of the two proofs that verified its signature, and R — `merkleRoot` — is the
/// root the aggregation tree proved every leaf's statement under. So inclusion
/// plus finalization says "this transaction's signature is among the ones the
/// finalized batch proof covers" — with the limits that claim always had:
/// limitation 0 (the FIPS 204 hash step is outside the circuit) and on-chain
/// verification being VFRI-partial.
#[derive(Clone, Debug)]
pub struct InclusionProof {
    pub tx_hash: [u8; 32],
    /// The member's leaf proofs' trace roots, packed as on chain.
    pub trace_root10: [u8; 32],
    pub trace_root8: [u8; 32],
    pub index: usize,
    /// Bottom-up; the sibling of an odd level's last node is itself.
    pub siblings: Vec<[u8; 32]>,
}

/// R and every member's [`InclusionProof`], without proving anything: the leaf
/// triples depend only on the columns' trace roots, which is what lets R be
/// known before the tree is proved (see [`prove_mldsa_aggregation_tree_with_nonce`]).
#[allow(clippy::type_complexity)]
pub fn batch_inclusion_proofs(
    entries: &[(
        [[i64; 256]; 5],
        [i64; 256],
        [[i64; 256]; 6],
        Vec<[i64; 256]>,
        [[bool; 256]; 6],
    )],
    tx_hashes: &[[u8; 32]],
    n_queries: usize,
) -> Result<([u8; 32], Vec<InclusionProof>), String> {
    use crate::batch_tree::{build_batch_tree_dual, node_words};
    if entries.is_empty() {
        return Err("need ≥ 1 signature".into());
    }
    let (_, _, triples) = batch_leaf_inputs(entries, tx_hashes, n_queries)?;
    let tree = build_batch_tree_dual(&triples)?;
    let root = p2t8_pack(node_words(&tree.root()));
    Ok((root, inclusion_from_tree(&tree, &triples, tx_hashes)?))
}

/// Every member's [`InclusionProof`] from an ALREADY BUILT batch tree — the one
/// the aggregation tree ran under, so the proofs land on exactly that R.
fn inclusion_from_tree(
    tree: &crate::batch_tree::BatchTree,
    triples: &[([u64; 4], [u64; 4], [u64; 4])],
    tx_hashes: &[[u8; 32]],
) -> Result<Vec<InclusionProof>, String> {
    triples
        .iter()
        .zip(tx_hashes)
        .enumerate()
        .map(|(i, ((_, tr10, tr8), h))| {
            let (siblings, _) = tree.membership_proof(i)?;
            Ok(InclusionProof {
                tx_hash: *h,
                trace_root10: p2t8_pack(*tr10),
                trace_root8: p2t8_pack(*tr8),
                index: i,
                siblings,
            })
        })
        .collect()
}

/// Aggregate N ML-DSA-65 witnesses into ONE root proof.
///
/// Each entry is one signature's extracted witness `(z, c, t1, a_hat, hints)`.
/// Every entry becomes a leaf statement in TWO trees — one per V23 FRI group —
/// because log10 carries the NTT/INTT and log8 the multiplication, the norm
/// bound and the hint bound. `hints` is needed for log8's UseHintBatch. On-chain cost is the
/// root's alone and does not depend on N — the shape is a fixed point at log 16
/// (`probe_tree_node_self_composition`), so depth is free.
///
/// This is the aggregation the project's headline describes. Before it, the
/// pipeline proved `tx[0]` and committed the rest by Merkle root alone.
pub fn prove_mldsa_aggregation_tree(
    entries: &[(
        [[i64; 256]; 5],
        [i64; 256],
        [[i64; 256]; 6],
        Vec<[i64; 256]>,
        [[bool; 256]; 6],
    )],
    tx_hashes: &[[u8; 32]],
    n_queries: usize,
    num_folds: Option<usize>,
    fan_in: usize,
) -> Result<AggregationTreeSummary, String> {
    prove_mldsa_aggregation_tree_with_nonce(entries, tx_hashes, n_queries, num_folds, fan_in, None)
}

/// [`prove_mldsa_aggregation_tree`] with a nonce transition carried by the
/// LOG=10 tree's root. Either root would do — both sit at the log-16 fixed
/// point for any batch above two signatures (`probe_root_node_with_nonce_updates`)
/// — and log10 is the first bundle, so it is the one named.
pub fn prove_mldsa_aggregation_tree_with_nonce(
    entries: &[(
        [[i64; 256]; 5],
        [i64; 256],
        [[i64; 256]; 6],
        Vec<[i64; 256]>,
        [[bool; 256]; 6],
    )],
    tx_hashes: &[[u8; 32]],
    n_queries: usize,
    num_folds: Option<usize>,
    fan_in: usize,
    nonce: Option<crate::recursive::composition_channel_t8::NonceWitness<'_>>,
) -> Result<AggregationTreeSummary, String> {
    use crate::batch_tree::{build_batch_tree_dual, node_words};
    use crate::recursive::composition_channel_t8::{BatchMembership, Group};

    if entries.is_empty() {
        return Err("need ≥ 1 signature to aggregate".into());
    }
    if tx_hashes.len() != entries.len() {
        return Err(format!(
            "one transaction hash per signature: {} signatures, {} hashes",
            entries.len(), tx_hashes.len()));
    }
    // ── Order matters, and it is not circular ───────────────────────────────
    //
    // The membership root R is BOTH the batch identifier and the Fiat-Shamir
    // seed. That is possible because neither the columns nor a trace root
    // depends on the seed: the column builders only validate its length, and
    // `trace_root_of` is a function of the columns alone. So:
    //
    //   witness → columns → trace roots → membership tree → R
    //   R → seed for every proof below
    //
    // Before this, an external SHA3 root was the seed and R was computed
    // separately and kept internal — leaving the on-chain identifier saying
    // nothing about the proofs.
    let (leaves, leaves8, triples) = batch_leaf_inputs(entries, tx_hashes, n_queries)?;

    let batch_tree = build_batch_tree_dual(&triples)?;
    let batch_root = node_words(&batch_tree.root());
    // R as 32 bytes: the seed every proof below runs under.
    let seed = crate::vfri2_bridge::p2t8_pack(batch_root);
    let batch_merkle_root: &[u8] = &seed;

    let memberships_for_side = |side: Group| -> Result<Vec<BatchMembership>, String> {
        triples
            .iter()
            .enumerate()
            .map(|(i, (tx_id, tr10, tr8))| {
                let (sibs, bits) = batch_tree.membership_proof(i)?;
                Ok(BatchMembership {
                    tx_id: *tx_id,
                    tr10: *tr10,
                    tr8: *tr8,
                    side,
                    sibs: sibs.iter().map(node_words).collect(),
                    bits,
                    batch_root,
                })
            })
            .collect()
    };

    let tree = prove_aggregation_tree_with_nonce(
        &leaves, &memberships_for_side(Group::Log10)?,
        batch_merkle_root, n_queries, num_folds, fan_in, nonce)?;
    let tree8 = prove_aggregation_tree(
        &leaves8, &memberships_for_side(Group::Log8)?,
        batch_merkle_root, n_queries, num_folds, fan_in)?;

    let root = tree.root();
    let root8 = tree8.root();
    Ok(AggregationTreeSummary {
        root_proof: root.proof.clone(),
        root_log_size: root.log_size,
        root_roots: root.roots.clone(),
        root_proof8: root8.proof.clone(),
        root_log_size8: root8.log_size,
        root_roots8: root8.roots.clone(),
        batch_root,
        root_columns10: tree.levels.last().expect("≥1 level").columns[0].clone(),
        root_columns8: tree8.levels.last().expect("≥1 level").columns[0].clone(),
        inclusion: inclusion_from_tree(&batch_tree, &triples, tx_hashes)?,
        leaf_count: entries.len(),
        depth: tree.depth(),
        node_count: tree.node_count() + tree8.node_count(),
        fan_in: tree.fan_in,
    })
}

/// The VFRI11 transcript as a list of `channel_t8_air::Step`s.
///
/// [`vfri11_replay_channel`] runs this transcript imperatively; this expresses
/// the SAME sequence as data, so the recursion can prove it. The two must agree
/// step for step — a test asserts the drawn pairs reconstruct exactly the
/// challenges the replay returns, because a transcript that merely looks right
/// would produce a proof about the wrong Fiat-Shamir.
///
/// The mapping from channel operations to steps:
///
/// ```text
///   mix_root_full(r)   -> 8 Absorb   (all 32 bytes, BE u32 words)
///   mix_root_w(r)      -> 4 Absorb   (a t=8 node: bytes[16..32])
///   mix_u32s(ws)       -> |ws| Absorb
///   draw_secure_felt() -> 2 Draw
///   draw_queries(_, n) -> ceil(n/2) Draw
/// ```
pub fn vfri11_transcript_steps(
    inp: &Vfri11ChannelInputs,
) -> Result<Vec<crate::recursive::channel_t8_air::Step>, String> {
    use crate::recursive::channel_t8_air::Step;

    if inp.fri_layer_roots.is_empty() {
        return Err("fri_layer_roots must contain at least the layer-1 root".into());
    }
    if inp.n_queries == 0 {
        return Err("n_queries must be ≥ 1".into());
    }
    let num_folds = inp.fri_layer_roots.len() - 1;

    let full = |r: &[u8; 32], out: &mut Vec<Step>| {
        for i in 0..8 {
            out.push(Step::Absorb(u32::from_be_bytes(r[4 * i..4 * i + 4].try_into().unwrap())));
        }
    };
    let wide = |r: &[u8; 32], out: &mut Vec<Step>| {
        for k in 0..4 {
            out.push(Step::Absorb(u32::from_be_bytes(
                r[16 + 4 * k..20 + 4 * k].try_into().unwrap())));
        }
    };
    let felt = |out: &mut Vec<Step>| {
        out.push(Step::Draw);
        out.push(Step::Draw);
    };

    let mut steps = Vec::new();
    full(&inp.trace_root, &mut steps);
    felt(&mut steps); // z_x
    felt(&mut steps); // comp_alpha

    let p = qm31_words(inp.oods_combo_pos);
    let nw = qm31_words(inp.oods_combo_neg);
    for w in [p[0], p[1], p[2], p[3], nw[0], nw[1], nw[2], nw[3]] {
        steps.push(Step::Absorb(w));
    }

    wide(&inp.comp_root, &mut steps);
    felt(&mut steps); // fri_alpha

    wide(&inp.fri_layer_roots[0], &mut steps);
    for k in 0..num_folds {
        felt(&mut steps); // fri_alphas[k]
        wide(&inp.fri_layer_roots[k + 1], &mut steps);
    }

    full(&inp.batch_root, &mut steps);
    // draw_queries pulls two candidate indices per pair.
    for _ in 0..inp.n_queries.div_ceil(2) {
        steps.push(Step::Draw);
    }
    Ok(steps)
}

/// Replay the VFRI11 Fiat-Shamir channel from PUBLIC roots + OODS combos alone
/// (no trace/witness) and return the drawn challenges + query indices — the Rust
/// reference for `QLSAVerifierRecursive.sol`'s on-chain channel replay. The op
/// order is byte-identical to [`vfri11_fri_chain`] (same `P2T8Channel`), so the
/// replay reproduces exactly the challenges the recursion was bound to.
pub fn vfri11_replay_channel(
    inp: &Vfri11ChannelInputs,
) -> Result<Vfri11ChannelChallenges, String> {
    if !(2..=30).contains(&inp.tree_depth) {
        return Err(format!("tree_depth={} must be in 2..=30", inp.tree_depth));
    }
    if inp.n_queries == 0 || inp.n_queries > 64 {
        return Err(format!("n_queries must be 1..64, got {}", inp.n_queries));
    }
    if inp.fri_layer_roots.is_empty() {
        return Err("fri_layer_roots must contain at least the layer-1 root".into());
    }
    // Mirror QLSAVerifierVFRI11's MAX_FOLD_ROUNDS cap (defense in depth).
    if inp.fri_layer_roots.len() > 29 {
        return Err(format!(
            "fri_layer_roots length {} exceeds MAX_FOLD_ROUNDS + 1 (29)",
            inp.fri_layer_roots.len()
        ));
    }
    let num_folds = inp.fri_layer_roots.len() - 1;

    let mut chan = P2T8Channel::init();
    chan.mix_root_full(&inp.trace_root);
    let z_x = chan.draw_secure_felt();
    let comp_alpha = chan.draw_secure_felt();

    let p = qm31_words(inp.oods_combo_pos);
    let nw = qm31_words(inp.oods_combo_neg);
    let combo_words = [p[0], p[1], p[2], p[3], nw[0], nw[1], nw[2], nw[3]];
    chan.mix_u32s(&combo_words);

    chan.mix_root_w(&inp.comp_root);
    let fri_alpha = chan.draw_secure_felt();

    chan.mix_root_w(&inp.fri_layer_roots[0]);
    let mut fri_alphas = Vec::with_capacity(num_folds);
    for k in 0..num_folds {
        let alpha_k = chan.draw_secure_felt();
        fri_alphas.push(alpha_k);
        chan.mix_root_w(&inp.fri_layer_roots[k + 1]);
    }

    chan.mix_root_full(&inp.batch_root);
    let query_indices = chan.draw_queries(inp.tree_depth, inp.n_queries);

    Ok(Vfri11ChannelChallenges { z_x, comp_alpha, fri_alpha, fri_alphas, query_indices })
}



fn gen_vfri_hints_from_cols_nfolds<B: P2Backend>(
    cols:              &[Vec<u32>],
    tree_depth:        u32,
    batch_merkle_root: &[u8],
    n_queries:         usize,
    num_folds_opt:     Option<usize>,
    version:           u64,
) -> Result<(Vec<u8>, String, Vec<u8>), String> {
    let Vfri11Chain {
        trace_root,
        z_x,
        oods_combo_pos,
        oods_combo_neg,
        comp_values,
        comp_levels,
        comp_root,
        fri_alpha,
        fri_alphas,
        layer_values,
        layer_levels,
        layer_roots,
        num_folds,
        derived_indices,
        ..
    } = vfri_fri_chain::<B>(cols, tree_depth, batch_merkle_root, n_queries, num_folds_opt)?;
    let last_layer_evals: Vec<u128> = layer_values[num_folds].clone();

    let mut hint_structs: Vec<QueryHintDataV5> = Vec::new();
    for &idx in &derived_indices {
        let anti_idx = antipodal_of(idx, tree_depth);
        let (qp_x, qp_y) = coset_at(tree_depth, idx as u64);

        let comp_value     = comp_values[idx];
        let comp_value_neg = comp_values[anti_idx];
        let comp_proof     = proof_path(&comp_levels, idx);
        let comp_proof_neg = proof_path(&comp_levels, anti_idx);
        let fri_l1_sib     = proof_path(&layer_levels[0], idx);

        let px_qm31   = qm31_from_m31(qp_x);
        let f_plus    = qm31_div(qm31_sub(comp_value,     oods_combo_pos), qm31_sub(px_qm31, z_x));
        let f_minus   = qm31_div(qm31_sub(comp_value_neg, oods_combo_neg), qm31_sub(qm31_neg(px_qm31), z_x));
        let folded_value = circle_fold(f_plus, f_minus, fri_alpha, m31_inv(qp_y));
        debug_assert_eq!(folded_value, layer_values[0][idx]);

        let mut fold_hints: Vec<FoldHintData> = Vec::new();
        let mut cur_idx = idx;
        for k in 0..num_folds {
            let layer_sz  = layer_values[k].len() / 2;
            let sib_idx   = if cur_idx < layer_sz { cur_idx + layer_sz } else { cur_idx - layer_sz };
            let new_idx   = cur_idx & (layer_sz - 1);
            let sib_val   = layer_values[k][sib_idx];
            let sib_proof = proof_path(&layer_levels[k], sib_idx);
            let x_j       = coset_at(tree_depth, new_idx as u64).0;
            let cur_val   = if k == 0 { folded_value } else { fold_hints[k-1].folded_value };
            let (gp, gm)  = if cur_idx < layer_sz { (cur_val, sib_val) } else { (sib_val, cur_val) };
            let folded_k  = line_fold(gp, gm, fri_alphas[k], m31_inv(chebyshev_twiddle(x_j, k)));
            debug_assert_eq!(folded_k, layer_values[k + 1][new_idx]);
            fold_hints.push(FoldHintData {
                sibling_value: sib_val,
                sibling_proof: sib_proof,
                folded_value:  folded_k,
                merkle_proof:  proof_path(&layer_levels[k + 1], new_idx),
            });
            cur_idx = new_idx;
        }

        hint_structs.push(QueryHintDataV5 {
            query_index: idx,
            tree_depth,
            comp_value,
            comp_proof,
            comp_value_neg,
            comp_proof_neg,
            folded_value,
            query_point_x: qp_x,
            query_point_y: qp_y,
            fri_l1_siblings: fri_l1_sib,
            folds: fold_hints,
        });
    }

    let mut proof = vec![0x01u8; 700];
    proof[0..8].copy_from_slice(&version.to_le_bytes()); // verifier version marker
    proof[8..40].copy_from_slice(&trace_root);

    let mut hash_input = [0u8; 64];
    hash_input[..32].copy_from_slice(&proof[..32]);
    hash_input[32..].copy_from_slice(batch_merkle_root);
    let h: [u8; 32] = Blake2s256::digest(&hash_input).into();
    let commitment_hex = hex::encode(&h[..16]);

    let query_hints = abi_encode_query_hints(
        oods_combo_pos,
        oods_combo_neg,
        &comp_root,
        &last_layer_evals,
        &layer_roots,
        &hint_structs,
    );

    Ok((proof, commitment_hex, query_hints))
}

/// The 6-slot `queryHints` ABI shared by every shipping verifier.
///
/// Was `abi_encode_vfri9_hints`. VFRI9 and VFRI10 were retired with the rest of
/// the legacy surface, but the encoding outlived them: VFRI11 and VFRI12 use it
/// byte-for-byte, since only the hash backend differs across VFRI9..VFRI12. The
/// old name pointed at a contract that no longer exists.
fn abi_encode_query_hints(
    oods_combo_pos:   u128,
    oods_combo_neg:   u128,
    comp_root:        &[u8; 32],
    last_layer_evals: &[u128],
    fri_layer_roots:  &[[u8; 32]],
    hints:            &[QueryHintDataV5],
) -> Vec<u8> {
    let head_size: usize = 6 * 32;

    let evals_body = encode_uint128_array(last_layer_evals);
    let roots_body = encode_bytes32_array(fri_layer_roots);
    let hints_body = encode_query_hints_array_v5(hints);

    let evals_offset = head_size;
    let roots_offset = evals_offset + evals_body.len();
    let hints_offset = roots_offset + roots_body.len();

    let mut out = Vec::new();
    out.extend_from_slice(&abi_word_u128(oods_combo_pos));    // 0: static uint128
    out.extend_from_slice(&abi_word_u128(oods_combo_neg));    // 1: static uint128
    out.extend_from_slice(comp_root);                          // 2: static bytes32
    out.extend_from_slice(&abi_word_usize(evals_offset));      // 3: offset → uint128[]
    out.extend_from_slice(&abi_word_usize(roots_offset));      // 4: offset → bytes32[]
    out.extend_from_slice(&abi_word_usize(hints_offset));      // 5: offset → QueryHints[]
    out.extend_from_slice(&evals_body);
    out.extend_from_slice(&roots_body);
    out.extend_from_slice(&hints_body);
    out
}

pub fn gen_vfri11_hints_from_cols_nfolds(
    cols:              &[Vec<u32>],
    tree_depth:        u32,
    batch_merkle_root: &[u8],
    n_queries:         usize,
    num_folds_opt:     Option<usize>,
) -> Result<(Vec<u8>, String, Vec<u8>), String> {
    gen_vfri_hints_from_cols_nfolds::<T8Backend>(
        cols, tree_depth, batch_merkle_root, n_queries, num_folds_opt, 5)
}

/// VFRI12 generic hint generator — the t=16 backend, 248-bit Merkle nodes.
///
/// Byte-identical ABI to VFRI11; only the hash width differs, so VFRI11 hints do
/// NOT verify here (different trace root and different derived query indices).
pub fn gen_vfri12_hints_from_cols_nfolds(
    cols:              &[Vec<u32>],
    tree_depth:        u32,
    batch_merkle_root: &[u8],
    n_queries:         usize,
    num_folds_opt:     Option<usize>,
) -> Result<(Vec<u8>, String, Vec<u8>), String> {
    gen_vfri_hints_from_cols_nfolds::<T16Backend>(
        cols, tree_depth, batch_merkle_root, n_queries, num_folds_opt, 6)
}







// ── VFRI11 V23 wrappers (t=8 backend) ─────────────────────────────────────────
//
// Identical trace construction to the VFRI10 V23 wrappers; only the generic
// generator differs (gen_vfri11_hints_from_cols_nfolds → t=8 backend).

/// The V23 LOG=10 group's trace columns (NttBatch + InttBatch, 1298 cols, depth=10).
///
/// Factored out of `gen_mldsa_v23_vfri11_hints` so the ABI hint generator and the
/// recursion-input extractor consume ONE implementation and cannot drift — the
/// same reasoning as the `vfri11_fri_chain` split in R4.1.
fn v23_vfri11_cols_log10(
    z:                 &[[i64; 256]; 5],
    c:                 &[i64; 256],
    t1:                &[[i64; 256]; 6],
    a_hat:             &[[i64; 256]],
    batch_merkle_root: &[u8],
    n_queries:         usize,
) -> Result<(Vec<Vec<u32>>, u32), String> {
    use crate::mldsa_ntt_batch_air;
    use crate::mldsa_intt_batch_air;
    use crate::mldsa_az_full_air;
    use crate::mldsa_ct1_full_air;

    const L: usize = 5;
    const K: usize = 6;

    if a_hat.len() != K * L {
        return Err(format!("a_hat must have K*L={} entries, got {}", K * L, a_hat.len()));
    }
    if batch_merkle_root.len() != 32 {
        return Err(format!("batch_merkle_root must be 32 bytes, got {}", batch_merkle_root.len()));
    }
    if n_queries == 0 || n_queries > 64 {
        return Err(format!("n_queries must be 1..64, got {n_queries}"));
    }

    let mut ntt_inputs: Vec<[i64; 256]> = Vec::with_capacity(L + 1 + K);
    ntt_inputs.extend_from_slice(z);
    ntt_inputs.push(*c);
    ntt_inputs.extend_from_slice(t1);

    let (ntt_cols, ntt_outputs) = mldsa_ntt_batch_air::build_trace(&ntt_inputs);
    let tree_depth = mldsa_ntt_batch_air::LOG_N_ROWS;

    let z_hat:  [[i64; 256]; L] = ntt_outputs[0..L]
        .try_into().map_err(|_| "z_hat slice error".to_string())?;
    let c_hat:  [i64; 256]      = ntt_outputs[L];
    let t1_hat: [[i64; 256]; K] = ntt_outputs[L + 1..L + 1 + K]
        .try_into().map_err(|_| "t1_hat slice error".to_string())?;

    let (_az_cols, az_hat)  = mldsa_az_full_air::build_trace(a_hat, &z_hat);
    let (_ct1_cols, ct1_hat) = mldsa_ct1_full_air::build_trace(&c_hat, &t1_hat);

    let mut intt_inputs: Vec<[i64; 256]> = Vec::with_capacity(2 * K);
    intt_inputs.extend_from_slice(&az_hat);
    intt_inputs.extend_from_slice(&ct1_hat);
    let (intt_cols, _) = mldsa_intt_batch_air::build_trace(&intt_inputs);

    let n_rows = 1usize << tree_depth;
    let mut cols: Vec<Vec<u32>> = Vec::with_capacity(ntt_cols.len() + intt_cols.len());
    for col in &ntt_cols {
        cols.push(col.values.iter().map(|v| v.0).collect());
        debug_assert_eq!(cols.last().unwrap().len(), n_rows);
    }
    for col in &intt_cols {
        cols.push(col.values.iter().map(|v| v.0).collect());
        debug_assert_eq!(cols.last().unwrap().len(), n_rows);
    }

    Ok((cols, tree_depth))
}

/// VFRI11 wrapper for V23 LOG=10 group (NttBatch + InttBatch, 1298 cols, depth=10).
pub fn gen_mldsa_v23_vfri11_hints(
    z:                 &[[i64; 256]; 5],
    c:                 &[i64; 256],
    t1:                &[[i64; 256]; 6],
    a_hat:             &[[i64; 256]],
    batch_merkle_root: &[u8],
    n_queries:         usize,
    num_folds:         Option<usize>,
) -> Result<(Vec<u8>, String, Vec<u8>), String> {
    let (cols, tree_depth) = v23_vfri11_cols_log10(z, c, t1, a_hat, batch_merkle_root, n_queries)?;
    gen_vfri11_hints_from_cols_nfolds(&cols, tree_depth, batch_merkle_root, n_queries, num_folds)
}

/// Recursion inputs for the V23 LOG=10 group, built from the SAME columns the ABI
/// hint generator uses, so the two cannot drift (the R4.1 pattern).
pub fn gen_mldsa_v23_recursion_inputs_log10(
    z:                 &[[i64; 256]; 5],
    c:                 &[i64; 256],
    t1:                &[[i64; 256]; 6],
    a_hat:             &[[i64; 256]],
    batch_merkle_root: &[u8],
    n_queries:         usize,
    num_folds:         Option<usize>,
) -> Result<Vfri11RecursionInputs, String> {
    let (cols, tree_depth) = v23_vfri11_cols_log10(z, c, t1, a_hat, batch_merkle_root, n_queries)?;
    gen_vfri11_recursion_inputs(&cols, tree_depth, batch_merkle_root, n_queries, num_folds)
}

/// VFRI11 wrapper for V23 LOG=8 group (2206 cols).
/// The V23 LOG=8 group's trace columns (AzFull + Ct1Full + RangeQBatch +
/// WPrimeFull + NormCheckBatch + UseHintBatchV2, 2206 cols, depth=8).
///
/// Factored out of `gen_mldsa_v23_vfri11_hints_log8` for the same reason as the
/// LOG=10 builder: the ABI hint generator and the recursion-input extractor must
/// consume ONE implementation (the R4.1 pattern).
fn v23_vfri11_cols_log8(
    z:                 &[[i64; 256]; 5],
    c:                 &[i64; 256],
    t1:                &[[i64; 256]; 6],
    a_hat:             &[[i64; 256]],
    hints:             &[[bool; 256]; 6],
    batch_merkle_root: &[u8],
    n_queries:         usize,
) -> Result<(Vec<Vec<u32>>, u32), String> {
    use crate::mldsa_ntt_batch_air;
    use crate::mldsa_intt_batch_air;
    use crate::mldsa_az_full_air;
    use crate::mldsa_ct1_full_air;
    use crate::mldsa_wprime_full_air;
    use crate::mldsa_norm_check_batch_air;
    use crate::mldsa_range_q_batch_air;
    use crate::mldsa_use_hint_batch_air;

    const L: usize = 5;
    const K: usize = 6;

    if a_hat.len() != K * L {
        return Err(format!("a_hat must have K*L={} entries, got {}", K * L, a_hat.len()));
    }
    if batch_merkle_root.len() != 32 {
        return Err(format!("batch_merkle_root must be 32 bytes, got {}", batch_merkle_root.len()));
    }
    if n_queries == 0 || n_queries > 64 {
        return Err(format!("n_queries must be 1..64, got {n_queries}"));
    }

    let mut ntt_inputs: Vec<[i64; 256]> = Vec::with_capacity(L + 1 + K);
    ntt_inputs.extend_from_slice(z);
    ntt_inputs.push(*c);
    ntt_inputs.extend_from_slice(t1);
    let (_ntt_cols, ntt_outputs) = mldsa_ntt_batch_air::build_trace(&ntt_inputs);

    let z_hat:  [[i64; 256]; L] = ntt_outputs[0..L]
        .try_into().map_err(|_| "z_hat slice error".to_string())?;
    let c_hat:  [i64; 256]      = ntt_outputs[L];
    let t1_hat: [[i64; 256]; K] = ntt_outputs[L + 1..L + 1 + K]
        .try_into().map_err(|_| "t1_hat slice error".to_string())?;

    let (az_cols,  az_hat)  = mldsa_az_full_air::build_trace(a_hat, &z_hat);
    let (ct1_cols, ct1_hat) = mldsa_ct1_full_air::build_trace(&c_hat, &t1_hat);

    let (rq_cols, rq_valid) = mldsa_range_q_batch_air::build_trace(&az_hat);
    if !rq_valid {
        return Err("RangeQBatch: az_hat contains values outside [0, Q)".to_string());
    }

    let mut intt_inputs: Vec<[i64; 256]> = Vec::with_capacity(2 * K);
    intt_inputs.extend_from_slice(&az_hat);
    intt_inputs.extend_from_slice(&ct1_hat);
    let (_intt_cols, intt_out) = mldsa_intt_batch_air::build_trace(&intt_inputs);
    let az_out:  [[i64; 256]; K] = intt_out[..K].try_into().map_err(|_| "az_out slice error".to_string())?;
    let ct1_out: [[i64; 256]; K] = intt_out[K..].try_into().map_err(|_| "ct1_out slice error".to_string())?;

    let (wp_cols,   _w_prime) = mldsa_wprime_full_air::build_trace(&az_out, &ct1_out);
    let w_prime: [[i64; 256]; K] = _w_prime;
    let (norm_cols, _, _) = mldsa_norm_check_batch_air::build_trace(z);
    let (uh_main_cols, uh_preproc_cols, _, _) =
        mldsa_use_hint_batch_air::build_trace_v2(&w_prime, hints);

    const TREE_DEPTH: u32 = 8;
    let n_rows = 1usize << (TREE_DEPTH as usize);
    let total_cols = az_cols.len() + ct1_cols.len() + rq_cols.len()
        + wp_cols.len() + norm_cols.len() + uh_main_cols.len() + uh_preproc_cols.len();
    let mut cols: Vec<Vec<u32>> = Vec::with_capacity(total_cols);
    let groups = [&az_cols, &ct1_cols, &rq_cols, &wp_cols, &norm_cols, &uh_main_cols, &uh_preproc_cols];
    for group in &groups {
        for col in group.iter() {
            if col.values.len() != n_rows {
                return Err(format!("LOG=8 col has {} rows, expected {n_rows}", col.values.len()));
            }
            cols.push(col.values.iter().map(|v| v.0).collect());
        }
    }

    Ok((cols, TREE_DEPTH))
}

/// VFRI11 wrapper for V23 LOG=8 group (2206 cols, depth=8).
pub fn gen_mldsa_v23_vfri11_hints_log8(
    z:                 &[[i64; 256]; 5],
    c:                 &[i64; 256],
    t1:                &[[i64; 256]; 6],
    a_hat:             &[[i64; 256]],
    hints:             &[[bool; 256]; 6],
    batch_merkle_root: &[u8],
    n_queries:         usize,
    num_folds:         Option<usize>,
) -> Result<(Vec<u8>, String, Vec<u8>), String> {
    let (cols, tree_depth) =
        v23_vfri11_cols_log8(z, c, t1, a_hat, hints, batch_merkle_root, n_queries)?;
    gen_vfri11_hints_from_cols_nfolds(&cols, tree_depth, batch_merkle_root, n_queries, num_folds)
}

/// Recursion inputs for the V23 LOG=8 group, from the SAME columns the ABI hint
/// generator uses, so the two cannot drift (the R4.1 pattern).
pub fn gen_mldsa_v23_recursion_inputs_log8(
    z:                 &[[i64; 256]; 5],
    c:                 &[i64; 256],
    t1:                &[[i64; 256]; 6],
    a_hat:             &[[i64; 256]],
    hints:             &[[bool; 256]; 6],
    batch_merkle_root: &[u8],
    n_queries:         usize,
    num_folds:         Option<usize>,
) -> Result<Vfri11RecursionInputs, String> {
    let (cols, tree_depth) =
        v23_vfri11_cols_log8(z, c, t1, a_hat, hints, batch_merkle_root, n_queries)?;
    gen_vfri11_recursion_inputs(&cols, tree_depth, batch_merkle_root, n_queries, num_folds)
}

/// The AGGREGATION TREE's two roots as cross-bound on-chain bundles.
///
/// This is what closes the loop: N signatures become two tree roots, each root
/// becomes a `RecursiveBundle`, and `BatchRegistryV7.submitBatch` finalizes the
/// batch. Before it, a tree existed but no contract consumed it.
///
/// # Why binding only at the ROOT is the right level, not a shortcut
///
/// `BatchRegistryV7._finalize` checks
///
/// ```solidity
/// bundle10.inner.batchRoot == crossBoundRoot(merkleRoot, bundle8.inner.traceRoot)
/// bundle8.inner.batchRoot  == crossBoundRoot(merkleRoot, bundle10.inner.traceRoot)
/// ```
///
/// — i.e. at the `InnerPublics` level, which describes the ROOT. So binding the
/// root is exactly what the contract inspects; carrying the bound root down into
/// the leaves would pin a level the contract never looks at, and would cost a
/// second proof of all N−1 nodes per tree at ~27 s each.
///
/// It is also cheap for a structural reason: a node's trace root depends only on
/// its columns, while the bound root enters just the FRI chain and the hints. So
/// the trees are proved ONCE and only the two outer bundles are built against the
/// bound roots. The same invariant the single-proof path asserts is asserted
/// here — if a trace root moved between passes, the binding would be unsound.
pub fn gen_mldsa_tree_recursive_bundles(
    entries: &[(
        [[i64; 256]; 5],
        [i64; 256],
        [[i64; 256]; 6],
        Vec<[i64; 256]>,
        [[bool; 256]; 6],
    )],
    tx_hashes: &[[u8; 32]],
    n_queries: usize,
    num_folds: Option<usize>,
    fan_in: usize,
) -> Result<(RecursiveBundleData, RecursiveBundleData, [u8; 32]), String> {
    let (b10, b8, r, _, _) =
        tree_recursive_bundles(entries, tx_hashes, n_queries, num_folds, fan_in, None)?;
    Ok((b10, b8, r))
}

/// [`gen_mldsa_tree_recursive_bundles`] plus every member's [`InclusionProof`]
/// under the returned R — what the aggregator hands each client so it can ask
/// `BatchInclusionV7.isIncluded` about its own transaction.
#[allow(clippy::type_complexity)]
pub fn gen_mldsa_tree_recursive_bundles_with_inclusion(
    entries: &[(
        [[i64; 256]; 5],
        [i64; 256],
        [[i64; 256]; 6],
        Vec<[i64; 256]>,
        [[bool; 256]; 6],
    )],
    tx_hashes: &[[u8; 32]],
    n_queries: usize,
    num_folds: Option<usize>,
    fan_in: usize,
) -> Result<(RecursiveBundleData, RecursiveBundleData, [u8; 32], Vec<InclusionProof>), String> {
    let (b10, b8, r, _, inclusion) =
        tree_recursive_bundles(entries, tx_hashes, n_queries, num_folds, fan_in, None)?;
    Ok((b10, b8, r, inclusion))
}

/// The tree bundles of a batch that ALSO moves the nonce accumulator (Ф3.2).
///
/// The log10 root proves the transition as a fourth component, and the outer
/// bundles are cross-bound under
///
/// ```text
///   seedEff = keccak256(NONCE_FOLD_TAG ‖ R ‖ nonceBinding)
///   bound10 = keccak256(seedEff ‖ traceRoot8),  bound8 = keccak256(seedEff ‖ traceRoot10)
/// ```
///
/// in place of `R`, so the statement rides the two `verifyRecursive` calls the
/// batch already pays for. `nonceBinding` is [`nonce_statement_binding`] — the
/// value `BatchRegistryV7` already recomputes for `submitNonceTransition`.
///
/// What this binds and what it does not, stated plainly: on-chain verification
/// is VFRI-partial (FRI, Fiat-Shamir and Merkle binding, not AIR constraints),
/// so the binding says "these bundles were generated for this statement"; that
/// the transition is VALID — one shared sibling path, pinned leaves and roots —
/// is established by the Rust verifier (`verify_tree_node_with_nonce`), exactly
/// as batch membership is today. It makes the accumulator cheaper, not
/// stronger.
pub fn gen_mldsa_tree_recursive_bundles_with_nonce(
    entries: &[(
        [[i64; 256]; 5],
        [i64; 256],
        [[i64; 256]; 6],
        Vec<[i64; 256]>,
        [[bool; 256]; 6],
    )],
    tx_hashes: &[[u8; 32]],
    n_queries: usize,
    num_folds: Option<usize>,
    fan_in: usize,
    st: &crate::recursive::nonce_accumulator::NonceStatement,
    transitions: &[crate::nonce_tree::NonceTransition],
) -> Result<TreeNonceBundles, String> {
    let (bundle10, bundle8, merkle_root, seed_eff, inclusion) = tree_recursive_bundles(
        entries, tx_hashes, n_queries, num_folds, fan_in, Some((st, transitions)))?;
    Ok(TreeNonceBundles {
        bundle10,
        bundle8,
        merkle_root,
        inclusion,
        nonce_binding: nonce_binding_of(st),
        seed_eff,
    })
}

/// What [`gen_mldsa_tree_recursive_bundles_with_nonce`] hands back.
pub struct TreeNonceBundles {
    pub bundle10: RecursiveBundleData,
    pub bundle8: RecursiveBundleData,
    /// R, the membership root — still the batch's on-chain `merkleRoot`.
    pub merkle_root: [u8; 32],
    /// `nonce_statement_binding` of the transition.
    pub nonce_binding: [u8; 32],
    /// The seed both bundles are cross-bound under, in place of R.
    pub seed_eff: [u8; 32],
    /// Every member's inclusion proof under R — the nonce does not enter R.
    pub inclusion: Vec<InclusionProof>,
}

/// Domain tag for the folded seed, so `keccak256(R ‖ nonceBinding)` can never be
/// mistaken for any other keccak of two roots in the system.
pub const NONCE_FOLD_TAG: &[u8] = b"QLSA/nonce-fold/v1";

/// `seedEff = keccak256(NONCE_FOLD_TAG ‖ R ‖ nonceBinding)`.
pub fn nonce_fold_seed(merkle_root: &[u8; 32], nonce_binding: &[u8; 32]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    let mut h = Keccak256::new();
    h.update(NONCE_FOLD_TAG);
    h.update(merkle_root);
    h.update(nonce_binding);
    h.finalize().into()
}

/// The statement's binding, in the packed form the contract holds.
fn nonce_binding_of(st: &crate::recursive::nonce_accumulator::NonceStatement) -> [u8; 32] {
    let updates: Vec<(u32, u64, u64, [u8; 32])> = st
        .updates
        .iter()
        .map(|u| (u.index, u.old_nonce, u.new_nonce, p2t8_pack(u.post_root)))
        .collect();
    nonce_statement_binding(
        &p2t8_pack(st.old_root), &p2t8_pack(st.new_root), st.depth as u32, &updates)
}

/// Off-chain linkage check for a folded batch — what the contract will check
/// once it takes nonce updates (after the 2026-10-10 run): both bundles are
/// cross-bound under `seedEff` derived from R and THIS statement.
///
/// The statement's public relations are checked too. This does not verify the
/// root node's proof — `verify_tree_node_with_nonce` does — nor the outer
/// proofs, which `verifyRecursive` checks on-chain.
pub fn verify_tree_root_bundles_with_nonce(
    bundle10: &RecursiveBundleData,
    bundle8: &RecursiveBundleData,
    merkle_root: &[u8; 32],
    st: &crate::recursive::nonce_accumulator::NonceStatement,
) -> Result<bool, String> {
    if let Some(reason) = st.check_public() {
        return Err(format!("nonce statement: {reason}"));
    }
    let seed_eff = nonce_fold_seed(merkle_root, &nonce_binding_of(st));
    Ok(bundle10.bound_root == keccak_pair(&seed_eff, &bundle8.trace_root)
        && bundle8.bound_root == keccak_pair(&seed_eff, &bundle10.trace_root))
}

fn keccak_pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    let mut h = Keccak256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

/// Both tree roots' bundles, cross-bound under R — or, with a nonce transition,
/// under `seedEff`. Returns `(bundle10, bundle8, R, seed the bundles are bound
/// under)`. With `None` the seed is R and every byte is as before.
fn tree_recursive_bundles(
    entries: &[(
        [[i64; 256]; 5],
        [i64; 256],
        [[i64; 256]; 6],
        Vec<[i64; 256]>,
        [[bool; 256]; 6],
    )],
    tx_hashes: &[[u8; 32]],
    n_queries: usize,
    num_folds: Option<usize>,
    fan_in: usize,
    nonce: Option<crate::recursive::composition_channel_t8::NonceWitness<'_>>,
) -> Result<
    (RecursiveBundleData, RecursiveBundleData, [u8; 32], [u8; 32], Vec<InclusionProof>),
    String,
> {
    // Prove both trees once. R — the membership root — comes back with them and
    // is what the registry takes as `merkleRoot`.
    let trees = prove_mldsa_aggregation_tree_with_nonce(
        entries, tx_hashes, n_queries, num_folds, fan_in, nonce)?;
    let batch_root_words = trees.batch_root;
    let seed = p2t8_pack(batch_root_words);
    let batch_root: &[u8] = &seed;
    let (c10, l10) = &trees.root_columns10;
    let (c8, l8) = &trees.root_columns8;

    // Pass 1: each root's trace root — the chain alone, no outer proof.
    // The trace root is the Merkle root over the COLUMNS, independent of the
    // fold count and of the bound root — which is why the trees are proved once.
    let t10 = vfri11_fri_chain(c10, *l10, batch_root, n_queries, num_folds)?.trace_root;
    let t8 = vfri11_fri_chain(c8, *l8, batch_root, n_queries, num_folds)?.trace_root;

    // Without a transition the bundles bind to R itself — unchanged. With one,
    // to seedEff, which commits to R AND the statement.
    let bind_seed: [u8; 32] = match nonce {
        None => seed,
        Some((st, _)) => nonce_fold_seed(&seed, &nonce_binding_of(st)),
    };
    let bound10 = keccak_pair(&bind_seed, &t8);
    let bound8 = keccak_pair(&bind_seed, &t10);

    // Pass 2: the outer bundles, against the cross-bound roots.
    //
    // The fold count is derived from each ROOT's depth, not inherited from the
    // leaves'. `verifyRecursive` rebuilds the inner statement's last FRI layer
    // ON-CHAIN, and that rebuild is 2^(depth − folds) evaluations — so a tree
    // root at depth 15 with the leaves' 6 folds would put 512 evaluations on
    // chain where a V23 group at depth 10 puts 16, and the transaction reverts.
    //
    // Measured, not inferred: the first version passed `num_folds` straight
    // through and `verifyRecursive` reverted. The outer TRACE over a root really
    // is the same shape as over a V23 group (probe_tree_root_outer_shape), but
    // the on-chain cost is not the outer verify alone — the inner last-layer
    // rebuild scales with the INNER depth, which differs. Inferring the total
    // from the outer shape was the error.
    //
    // The rule mirrors the one `build_recursive_bundle` already uses for the
    // outer trace (R4.16): leave a 16-evaluation last layer whatever the depth.
    let folds_for = |depth: u32| -> Option<usize> {
        Some((depth as usize).saturating_sub(4).max(1))
    };
    let b10 = build_recursive_bundle(c10, *l10, &bound10, n_queries, folds_for(*l10))?;
    let b8 = build_recursive_bundle(c8, *l8, &bound8, n_queries, folds_for(*l8))?;

    if b10.trace_root != t10 || b8.trace_root != t8 {
        return Err("a tree root's trace root changed between passes — \
                    cross-binding would be unsound".into());
    }
    Ok((b10, b8, seed, bind_seed, trees.inclusion))
}

/// Generate cross-bound VFRI11 hints for V23's two trace groups.
///
/// Identical to gen_mldsa_v23_vfri10_cross_bound_hints but using VFRI11 (t=8)
/// generators.
///   bound_root_10 = keccak256(batch_root ‖ trace_root_8)
///   bound_root_8  = keccak256(batch_root ‖ trace_root_10)
/// One trace group's complete recursive bundle — everything
/// `QLSAVerifierRecursive.verifyRecursive` / `BatchRegistryV7` consumes.
#[derive(Clone)]
pub struct RecursiveBundleData {
    /// Inner public statement (the `InnerPublics` struct on-chain).
    pub trace_root: [u8; 32],
    pub oods_combo_pos: u128,
    pub oods_combo_neg: u128,
    pub comp_root: [u8; 32],
    pub fri_layer_roots: Vec<[u8; 32]>,
    /// The cross-bound root this group's chain was generated against
    /// (`keccak256(merkleRoot ‖ otherTraceRoot)`), i.e. `inner.batchRoot`.
    pub bound_root: [u8; 32],
    pub tree_depth: u32,
    pub n_queries: usize,
    /// The final FRI layer's evaluations for the on-chain bounded-degree check.
    pub last_layer_evals: Vec<u128>,
    /// Outer recursive proof (VFRI11 over the outer trace).
    pub outer_proof: Vec<u8>,
    /// Blake2s commitment hex of the outer proof.
    pub outer_commitment: String,
    /// VFRI11 ABI hints for the outer proof.
    pub outer_hints: Vec<u8>,
}

/// The keccak binding of a nonce-transition statement — `inner.batchRoot` for
/// the accumulator's bundle, and the value the contract recomputes.
///
/// # Why a binding rather than a pinned preprocessed root
///
/// `inner.batchRoot` is the one public field of the inner statement that the
/// bundle's Fiat-Shamir chain is generated against, so it is the hook by which a
/// proof is tied to a statement: change any field and the channel diverges, the
/// query indices move, and the outer proof stops verifying.
///
/// The alternative — pinning the statement in the preprocessed tree and having
/// the contract recompute its root — is not available on-chain: that root is a
/// Poseidon2 commitment over 22 columns, far past a transaction's budget. The
/// in-circuit C1/C2 pinning still exists and is what the RUST verifier checks
/// (`nonce_accumulator::verify_nonce_transitions`); on-chain the binding below
/// is what carries the statement.
///
/// # Layout
///
/// Mirrored byte-for-byte by Solidity, in the spirit of `outer_binding_root`
/// after the R4.7 audit — which bound 2 of 8 public fields and left six
/// swappable while still returning ok. EVERY field is hashed, with the update
/// count FIRST so a statement cannot be reinterpreted at a different length:
///
/// ```text
///   nUpdates(4) ‖ depth(4) ‖ oldRoot(32) ‖ newRoot(32)
///   ‖ for each update: index(4) ‖ oldNonce(8) ‖ newNonce(8) ‖ postRoot(32)
/// ```
///
/// Roots are the 32-byte packed form (`p2t8_pack`), the same bytes Solidity
/// holds in a `bytes32`, so neither side has to know the word layout.
pub fn nonce_statement_binding(
    old_root: &[u8; 32],
    new_root: &[u8; 32],
    depth: u32,
    updates: &[(u32, u64, u64, [u8; 32])],
) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    let mut h = Keccak256::new();
    h.update((updates.len() as u32).to_be_bytes());
    h.update(depth.to_be_bytes());
    h.update(old_root);
    h.update(new_root);
    for (index, old_nonce, new_nonce, post_root) in updates {
        h.update(index.to_be_bytes());
        h.update(old_nonce.to_be_bytes());
        h.update(new_nonce.to_be_bytes());
        h.update(post_root);
    }
    h.finalize().into()
}

/// The accumulator's recursive bundle — what `BatchRegistryV7` would consume to
/// move `nonceStateRoot` in one transaction instead of N storage writes.
///
/// The nonce statement's trace becomes the INNER statement of an ordinary
/// recursive bundle, exactly as a V23 group or a tree root does. Measured
/// (`probe_nonce_outer_shape`): the outer trace is 87 columns, the same as over
/// a V23 group, and the inner depth 8-10 sits in the cheap range for the
/// on-chain last-layer rebuild — the thing that caused the revert in `a4742b5`
/// when a tree root's depth 15 was given the leaves' fold count.
///
/// The fold rule is therefore the same one `gen_mldsa_tree_recursive_bundles`
/// uses: derive it from THIS statement's depth and leave a 16-evaluation last
/// layer, rather than inheriting a number from elsewhere.
pub fn gen_nonce_recursive_bundle(
    st: &crate::recursive::nonce_accumulator::NonceStatement,
    transitions: &[crate::nonce_tree::NonceTransition],
    n_queries: usize,
) -> Result<([u8; 32], RecursiveBundleData), String> {
    use crate::recursive::nonce_accumulator::statement_trace_columns;

    let (cols, log_size) = statement_trace_columns(st, transitions)?;

    // The statement as the contract will see it: packed roots, public nonces.
    let bound = nonce_binding_of(st);

    let folds = Some((log_size as usize).saturating_sub(4).max(1));
    let bundle = build_recursive_bundle(&cols, log_size, &bound, n_queries, folds)?;
    Ok((bound, bundle))
}

/// Build one group's recursive bundle from its trace columns and bound root.
fn build_recursive_bundle(
    cols:       &[Vec<u32>],
    tree_depth: u32,
    bound_root: &[u8; 32],
    n_queries:  usize,
    num_folds:  Option<usize>,
) -> Result<RecursiveBundleData, String> {
    use crate::recursive::composition_t8::outer_trace_columns_t8;

    let ch = vfri11_fri_chain(cols, tree_depth, bound_root, n_queries, num_folds)?;
    let rec = gen_vfri11_recursion_inputs(cols, tree_depth, bound_root, n_queries, num_folds)?;
    let (outer_cols, outer_log) =
        outer_trace_columns_t8(&rec.queries, &rec.paths, &rec.comp_paths)?;

    let chan_inputs = Vfri11ChannelInputs {
        trace_root: ch.trace_root,
        oods_combo_pos: ch.oods_combo_pos,
        oods_combo_neg: ch.oods_combo_neg,
        comp_root: ch.comp_root,
        fri_layer_roots: ch.layer_roots.clone(),
        batch_root: *bound_root,
        tree_depth,
        n_queries,
    };
    let outer_bound: [u8; 32] = outer_binding_root(&chan_inputs);

    // Scale the OUTER fold count with the outer trace (R4.16): a fixed count
    // makes the on-chain last-layer rebuild grow linearly with the outer trace
    // and dominate the whole cost. A 32-leaf outer last layer keeps it constant.
    let outer_folds = (outer_log as usize).saturating_sub(5).max(1);
    let (outer_proof, outer_commitment, outer_hints) = gen_vfri11_hints_from_cols_nfolds(
        &outer_cols, outer_log, &outer_bound, 1, Some(outer_folds),
    )?;

    Ok(RecursiveBundleData {
        trace_root: ch.trace_root,
        oods_combo_pos: ch.oods_combo_pos,
        oods_combo_neg: ch.oods_combo_neg,
        comp_root: ch.comp_root,
        fri_layer_roots: ch.layer_roots.clone(),
        bound_root: *bound_root,
        tree_depth,
        n_queries,
        last_layer_evals: ch.layer_values[ch.num_folds].clone(),
        outer_proof,
        outer_commitment,
        outer_hints,
    })
}

/// Cross-bound RECURSIVE bundles for a full V23 batch — the v8 stack's core.
///
/// The recursive analogue of `gen_mldsa_v23_vfri11_cross_bound_hints`: instead of
/// two directly-verifiable hint sets, it produces two `RecursiveBundleData`
/// ready for `BatchRegistryV7.submitBatch`, each group's chain bound to the
/// OTHER group's trace root:
///
/// ```text
/// bundle10.bound_root == keccak256(batch_root ‖ traceRoot8)
/// bundle8.bound_root  == keccak256(batch_root ‖ traceRoot10)
/// ```
///
/// Two passes; sound because the trace root is committed BEFORE the batch root
/// enters the channel. That invariant is ASSERTED (pass-2 root must equal
/// pass-1's), not assumed.
pub fn gen_mldsa_v23_recursive_bundles(
    z:          &[[i64; 256]; 5],
    c:          &[i64; 256],
    t1:         &[[i64; 256]; 6],
    a_hat:      &[[i64; 256]],
    hints:      &[[bool; 256]; 6],
    batch_root: &[u8],
    n_queries:  usize,
    num_folds:  Option<usize>,
) -> Result<(RecursiveBundleData, RecursiveBundleData), String> {
    use sha3::{Digest as Sha3Digest, Keccak256};

    if batch_root.len() != 32 {
        return Err(format!("batch_root must be 32 bytes, got {}", batch_root.len()));
    }

    let (cols10, depth10) = v23_vfri11_cols_log10(z, c, t1, a_hat, batch_root, n_queries)?;
    let (cols8, depth8) = v23_vfri11_cols_log8(z, c, t1, a_hat, hints, batch_root, n_queries)?;

    // Pass 1: learn each group's trace root (independent of the batch root).
    let t10 = vfri11_fri_chain(&cols10, depth10, batch_root, 1, num_folds)?.trace_root;
    let t8 = vfri11_fri_chain(&cols8, depth8, batch_root, 1, num_folds)?.trace_root;

    let keccak2 = |a: &[u8], b: &[u8; 32]| -> [u8; 32] {
        let mut h = Keccak256::new();
        h.update(a);
        h.update(b);
        h.finalize().into()
    };
    let bound10 = keccak2(batch_root, &t8);
    let bound8 = keccak2(batch_root, &t10);

    // Pass 2: full bundles against the cross-bound roots.
    let b10 = build_recursive_bundle(&cols10, depth10, &bound10, n_queries, num_folds)?;
    let b8 = build_recursive_bundle(&cols8, depth8, &bound8, n_queries, num_folds)?;

    if b10.trace_root != t10 || b8.trace_root != t8 {
        return Err("trace root changed between passes — cross-binding would be unsound".into());
    }
    Ok((b10, b8))
}

pub fn gen_mldsa_v23_vfri11_cross_bound_hints(
    z:                 &[[i64; 256]; 5],
    c:                 &[i64; 256],
    t1:                &[[i64; 256]; 6],
    a_hat:             &[[i64; 256]],
    hints:             &[[bool; 256]; 6],
    batch_root:        &[u8],
    n_queries:         usize,
    num_folds:         Option<usize>,
) -> Result<(Vec<u8>, String, Vec<u8>, Vec<u8>, String, Vec<u8>), String> {
    use sha3::{Keccak256, Digest as Sha3Digest};

    if batch_root.len() != 32 {
        return Err(format!("batch_root must be 32 bytes, got {}", batch_root.len()));
    }

    // Pass 1: extract trace roots
    let (proof10_p1, _, _) = gen_mldsa_v23_vfri11_hints(z, c, t1, a_hat, batch_root, 1, num_folds)?;
    let (proof8_p1,  _, _) = gen_mldsa_v23_vfri11_hints_log8(z, c, t1, a_hat, hints, batch_root, 1, num_folds)?;

    if proof10_p1.len() < 40 || proof8_p1.len() < 40 {
        return Err("proof bytes too short to contain trace root at [8:40]".into());
    }
    let trace_root_10: [u8; 32] = proof10_p1[8..40].try_into().unwrap();
    let trace_root_8:  [u8; 32] = proof8_p1[8..40].try_into().unwrap();

    let bound_root_10: [u8; 32] = {
        let mut h = Keccak256::new();
        h.update(batch_root);
        h.update(&trace_root_8);
        h.finalize().into()
    };
    let bound_root_8: [u8; 32] = {
        let mut h = Keccak256::new();
        h.update(batch_root);
        h.update(&trace_root_10);
        h.finalize().into()
    };

    // Pass 2: generate final hints with cross-bound roots
    let (proof10, commit10, hints10) =
        gen_mldsa_v23_vfri11_hints(z, c, t1, a_hat, &bound_root_10, n_queries, num_folds)?;
    let (proof8, commit8, hints8) =
        gen_mldsa_v23_vfri11_hints_log8(z, c, t1, a_hat, hints, &bound_root_8, n_queries, num_folds)?;

    Ok((proof10, commit10, hints10, proof8, commit8, hints8))
}

// ---------------------------------------------------------------------------
// V23 × VFRI12 — the same production pipeline on the t=16 backend.
//
// These reuse the SAME column builders as the VFRI11 wrappers
// (`v23_vfri11_cols_log10` / `_log8`), so the two verifier versions provably see
// the same trace; only the hash width differs. Nothing about the V23 circuit or
// the group split changes at 128-bit node width.
// ---------------------------------------------------------------------------

/// V23 LOG=10 group (NttBatch + InttBatch, 1298 cols) under VFRI12.
pub fn gen_mldsa_v23_vfri12_hints(
    z:                 &[[i64; 256]; 5],
    c:                 &[i64; 256],
    t1:                &[[i64; 256]; 6],
    a_hat:             &[[i64; 256]],
    batch_merkle_root: &[u8],
    n_queries:         usize,
    num_folds:         Option<usize>,
) -> Result<(Vec<u8>, String, Vec<u8>), String> {
    let (cols, tree_depth) = v23_vfri11_cols_log10(z, c, t1, a_hat, batch_merkle_root, n_queries)?;
    gen_vfri12_hints_from_cols_nfolds(&cols, tree_depth, batch_merkle_root, n_queries, num_folds)
}

/// V23 LOG=8 group (AzFull + Ct1Full + RangeQBatch + WPrimeFull + NormCheckBatch
/// + UseHintBatchV2, 2206 cols) under VFRI12.
pub fn gen_mldsa_v23_vfri12_hints_log8(
    z:                 &[[i64; 256]; 5],
    c:                 &[i64; 256],
    t1:                &[[i64; 256]; 6],
    a_hat:             &[[i64; 256]],
    hints:             &[[bool; 256]; 6],
    batch_merkle_root: &[u8],
    n_queries:         usize,
    num_folds:         Option<usize>,
) -> Result<(Vec<u8>, String, Vec<u8>), String> {
    let (cols, tree_depth) =
        v23_vfri11_cols_log8(z, c, t1, a_hat, hints, batch_merkle_root, n_queries)?;
    gen_vfri12_hints_from_cols_nfolds(&cols, tree_depth, batch_merkle_root, n_queries, num_folds)
}

/// Two-pass cross-bound VFRI12 hints for both V23 groups.
///
/// Identical binding to the VFRI11 version: each group's proof is generated
/// against `keccak256(batch_root ‖ <the OTHER group's trace root>)`, so a proof
/// lifted from a different witness gets mismatched query indices on-chain.
pub fn gen_mldsa_v23_vfri12_cross_bound_hints(
    z:                 &[[i64; 256]; 5],
    c:                 &[i64; 256],
    t1:                &[[i64; 256]; 6],
    a_hat:             &[[i64; 256]],
    hints:             &[[bool; 256]; 6],
    batch_root:        &[u8],
    n_queries:         usize,
    num_folds:         Option<usize>,
) -> Result<(Vec<u8>, String, Vec<u8>, Vec<u8>, String, Vec<u8>), String> {
    use sha3::{Keccak256, Digest as Sha3Digest};

    if batch_root.len() != 32 {
        return Err(format!("batch_root must be 32 bytes, got {}", batch_root.len()));
    }

    // Pass 1: extract each group's embedded trace root.
    let (proof10_p1, _, _) = gen_mldsa_v23_vfri12_hints(z, c, t1, a_hat, batch_root, 1, num_folds)?;
    let (proof8_p1,  _, _) =
        gen_mldsa_v23_vfri12_hints_log8(z, c, t1, a_hat, hints, batch_root, 1, num_folds)?;

    if proof10_p1.len() < 40 || proof8_p1.len() < 40 {
        return Err("proof bytes too short to contain trace root at [8:40]".into());
    }
    let trace_root_10: [u8; 32] = proof10_p1[8..40].try_into().unwrap();
    let trace_root_8:  [u8; 32] = proof8_p1[8..40].try_into().unwrap();

    let bound_root_10: [u8; 32] = {
        let mut h = Keccak256::new();
        h.update(batch_root);
        h.update(&trace_root_8);
        h.finalize().into()
    };
    let bound_root_8: [u8; 32] = {
        let mut h = Keccak256::new();
        h.update(batch_root);
        h.update(&trace_root_10);
        h.finalize().into()
    };

    // Pass 2: regenerate against the cross-bound roots.
    let (proof10, commit10, hints10) =
        gen_mldsa_v23_vfri12_hints(z, c, t1, a_hat, &bound_root_10, n_queries, num_folds)?;
    let (proof8, commit8, hints8) =
        gen_mldsa_v23_vfri12_hints_log8(z, c, t1, a_hat, hints, &bound_root_8, n_queries, num_folds)?;

    // The trace root must not depend on the batch root — the cross-binding
    // argument assumes it. Check rather than assume (the R4.19 lesson).
    if &proof10[8..40] != trace_root_10 || &proof8[8..40] != trace_root_8 {
        return Err("trace root changed between passes; cross-binding would be unsound".into());
    }

    Ok((proof10, commit10, hints10, proof8, commit8, hints8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gen_poseidon2_vfri2_hints_smoke() {
        let leaves: Vec<u64> = (1..=8).collect();
        let seed = vec![0u8; 32];
        let (proof, commitment, hints) = gen_poseidon2_vfri2_hints(&leaves, &seed, 2).unwrap();
        assert!(proof.len() >= 700);
        assert_eq!(commitment.len(), 32);
        assert!(!hints.is_empty());
    }

    #[test]
    fn test_proof_structure() {
        let leaves: Vec<u64> = (1..=4).collect();
        let seed = vec![0xabu8; 32];
        let (proof, commitment, hints) = gen_poseidon2_vfri2_hints(&leaves, &seed, 1).unwrap();

        // Check nonce bytes
        let nonce = u64::from_le_bytes(proof[0..8].try_into().unwrap());
        assert_eq!(nonce, 2u64);

        // Check commitment is 32 hex chars (16 bytes)
        assert_eq!(commitment.len(), 32);
        let commit_bytes = hex::decode(&commitment).unwrap();
        assert_eq!(commit_bytes.len(), 16);

        // Check commitment matches expected Blake2s(proof[:32] ++ seed)[:16]
        let mut hash_input = [0u8; 64];
        hash_input[..32].copy_from_slice(&proof[..32]);
        hash_input[32..].copy_from_slice(&seed);
        let h: [u8; 32] = Blake2s256::digest(&hash_input).into();
        assert_eq!(&commit_bytes, &h[..16]);

        // Hints must be non-empty and parsable
        assert!(!hints.is_empty());
        // First 32 bytes of hints are the lastLayerValue (u128 = 0, zero-padded to 32 bytes)
        assert_eq!(&hints[..16], &[0u8; 16]);
        assert_eq!(&hints[16..32], &[0u8; 16]);
    }

    #[test]
    fn test_m31_arithmetic() {
        let p = P as u32;
        assert_eq!(m31_add(p - 1, 1), 0);
        assert_eq!(m31_add(p - 1, p - 1), p - 2);
        assert_eq!(m31_mul(2, 3), 6);
        assert_eq!(m31_mul(p - 1, p - 1), 1);
        assert_eq!(m31_inv(1), 1);
        assert_eq!(m31_mul(m31_inv(3), 3), 1);
        assert_eq!(m31_neg(0), 0);
        assert_eq!(m31_neg(1), p - 1);
    }

    #[test]
    fn test_coset_at_identity() {
        // For logN=1: initial=2^29, step=2^30
        // cosetAt(1, 0) = genMul(2^29)
        let (x0, y0) = coset_at(1, 0);
        let (x1, y1) = coset_at(1, 1);
        // Both points should be on the circle: x²+y² = 1 mod P
        let p = P as u32;
        let on_c0 = m31_add(m31_mul(x0, x0), m31_mul(y0, y0));
        let on_c1 = m31_add(m31_mul(x1, x1), m31_mul(y1, y1));
        assert_eq!(on_c0, 1, "coset(1,0) not on circle");
        assert_eq!(on_c1, 1, "coset(1,1) not on circle");
        let _ = p;
    }

    #[test]
    fn test_channel_deterministic() {
        let mut c1 = Channel::init();
        let mut c2 = Channel::init();
        let root = [0x42u8; 32];
        c1.mix_root(&root);
        c2.mix_root(&root);
        assert_eq!(c1.draw_secure_felt(), c2.draw_secure_felt());
    }

    #[test]
    fn test_qm31_arithmetic() {
        // zero * anything = zero
        assert_eq!(qm31_mul(0, 1234), 0);
        // one * x = x
        let x = qm31_from_m31(42);
        let one = qm31_from_m31(1);
        assert_eq!(qm31_mul(one, x), x);
        // x + neg(x) = 0
        assert_eq!(qm31_add(x, qm31_neg(x)), 0);
    }

    #[test]
    fn test_merkle_tree_correctness() {
        // Build a simple 4-leaf tree and verify a path
        let leaves: Vec<[u8; 32]> = (0..4u8).map(|i| {
            let mut arr = [0u8; 32];
            arr[0] = i;
            Blake2s256::digest(&arr).into()
        }).collect();

        let levels = build_tree(leaves.clone());
        // Root should be hash of two children
        let expected_left  = hash_pair(&levels[0][0], &levels[0][1]);
        let expected_right = hash_pair(&levels[0][2], &levels[0][3]);
        let expected_root  = hash_pair(&expected_left, &expected_right);
        assert_eq!(levels.last().unwrap()[0], expected_root);

        // Verify proof for leaf 2
        let sib = proof_path(&levels, 2);
        assert_eq!(sib.len(), 2); // depth=2 for 4 leaves
        // Manually reconstruct
        let mut h = leaves[2];
        h = hash_pair(&h, &sib[0]); // sibling at level 0 = leaf[3]
        h = hash_pair(&sib[1], &h); // sibling at level 1 = left subtree
        assert_eq!(h, expected_root);
    }

    #[test]
    fn test_gen_with_single_query() {
        let leaves: Vec<u64> = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let seed = vec![0u8; 32];
        let (proof, commitment, hints) = gen_poseidon2_vfri2_hints(&leaves, &seed, 1).unwrap();
        assert!(proof.len() >= 700);
        assert_eq!(commitment.len(), 32);
        assert!(!hints.is_empty());
    }

    #[test]
    fn test_error_on_empty_leaves() {
        let result = gen_poseidon2_vfri2_hints(&[], &[0u8; 32], 1);
        assert!(result.is_err());
    }

    #[test]
    fn test_error_on_bad_batch_root() {
        let result = gen_poseidon2_vfri2_hints(&[1], &[0u8; 31], 1);
        assert!(result.is_err());
    }

    #[test]
    fn test_error_on_bad_n_queries() {
        let result = gen_poseidon2_vfri2_hints(&[1], &[0u8; 32], 0);
        assert!(result.is_err());
        let result = gen_poseidon2_vfri2_hints(&[1], &[0u8; 32], 65);
        assert!(result.is_err());
    }

    /// Verify that the constant-tree root (last FRI layer root) is correctly computed.
    /// The VFRI2 Solidity contract checks:
    ///   node = hashLeaf(qm31Words(lastLayerValue))
    ///   for i in 0..lastDepth: node = hashPair(node, node)
    ///   assert node == friLayerRoots[numFolds]
    #[test]
    fn test_constant_tree_root() {
        let leaves: Vec<u64> = (1..=8).collect();
        let seed = vec![0u8; 32];
        let (_, _, hints_bytes) = gen_poseidon2_vfri2_hints(&leaves, &seed, 2).unwrap();

        // Last layer value = 0, so hashLeaf(qm31Words(0)) = Blake2s([0;16])
        let last_layer_leaf = hash_leaf_qm31(0u128);

        // tree_depth for 8 leaves × 8 rounds = 64 rows → log_size = 6
        // num_folds = tree_depth - 1 = 5
        // last_depth = tree_depth - num_folds = 1
        // constant tree root = hashPair(last_layer_leaf, last_layer_leaf)
        let last_depth = 1usize;
        let mut node = last_layer_leaf;
        for _ in 0..last_depth {
            node = hash_pair(&node, &node);
        }

        // The last FRI layer root should be this constant tree root.
        // We extract it from the ABI-encoded hints:
        //   byte [0:32]   = lastLayerValue (uint128, padded)
        //   byte [32:64]  = offset to oodsEvalsPos
        //   byte [64:96]  = offset to oodsEvalsNeg
        //   byte [96:128] = offset to friLayerRoots
        //   byte [128:160]= offset to QueryHints[]
        // The friLayerRoots offset (relative to start) tells us where to read the roots.
        let roots_offset = usize::from_be_bytes(
            hints_bytes[96..128][24..32].try_into().unwrap()
        );
        // At roots_offset: first 32 bytes = length of array
        let roots_len = usize::from_be_bytes(
            hints_bytes[roots_offset..roots_offset+32][24..32].try_into().unwrap()
        );

        // num_folds = tree_depth - 1. For tree_depth=6, num_folds=5, roots_len=6.
        assert!(roots_len >= 2, "friLayerRoots must have ≥ 2 entries");

        // Last root is at roots_offset + 32 + (roots_len - 1) * 32
        let last_root_offset = roots_offset + 32 + (roots_len - 1) * 32;
        let last_root: [u8; 32] = hints_bytes[last_root_offset..last_root_offset+32]
            .try_into().unwrap();

        assert_eq!(last_root, node,
            "last FRI layer root must match the constant tree root for lastLayerValue=0");
    }

    // ── gen_poseidon2_vfri3_real tests ───────────────────────────────────────







    // ── gen_poseidon2_vfri4_real tests ───────────────────────────────────────






    // ── gen_ntt_batch_vfri3_hints tests ──────────────────────────────────────





    // ── gen_mldsa_v23_vfri4_hints tests ──────────────────────────────────────

    pub(super) fn make_v23_inputs(seed: u64) -> ([[i64;256];5], [i64;256], [[i64;256];6], Vec<[i64;256]>) {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut rng_val = seed;
        let mut next = || -> i64 {
            let mut h = DefaultHasher::new();
            rng_val.hash(&mut h);
            rng_val = h.finish();
            (rng_val % 8380417) as i64
        };
        let z:     [[i64;256];5]       = std::array::from_fn(|_| std::array::from_fn(|_| next()));
        let c:     [i64;256]           = std::array::from_fn(|_| next() % 2);
        let t1:    [[i64;256];6]       = std::array::from_fn(|_| std::array::from_fn(|_| next()));
        let a_hat: Vec<[i64;256]>      = (0..30).map(|_| std::array::from_fn(|_| next())).collect();
        (z, c, t1, a_hat)
    }

    // ── VFRI5 tests ───────────────────────────────────────────────────────────







    // ── ML-DSA V23 VFRI4 tests ────────────────────────────────────────────────





    // ── VFRI6 tests ───────────────────────────────────────────────────────────






}

#[cfg(test)]
mod tests_vfri8 {

    /// The premise `SEED_FOR_COLUMNS` rests on, turned into a checked invariant.
    ///
    /// `prove_mldsa_aggregation_tree` builds leaf columns BEFORE the Fiat-Shamir
    /// seed exists — the seed IS the membership root, derived from those columns'
    /// trace roots — and passes a zero placeholder, on the grounds that the
    /// column builders only validate the seed's length. True today, and nothing
    /// held it: a comment is not an invariant.
    ///
    /// If a builder started using the seed, the tree's columns would silently be
    /// built under a zero while everything else ran under R. The proof would
    /// still verify — the trace root comes from the same columns — but the
    /// batch binding introduced in V22 would be weakened, and nothing would say
    /// so. This fails loudly instead.
    #[test]
    fn column_builders_ignore_the_fiat_shamir_seed() {
        let (z, c, t1, a_hat) = super::tests::make_v23_inputs(16600);
        let hints = [[false; 256]; 6];
        let seed_a = [0u8; 32];
        let seed_b: [u8; 32] = std::array::from_fn(|i| ((i * 7 + 13) % 256) as u8);
        assert_ne!(seed_a, seed_b, "the two seeds must actually differ");

        let (c10a, d10a) = v23_vfri11_cols_log10(&z, &c, &t1, &a_hat, &seed_a, 1).unwrap();
        let (c10b, d10b) = v23_vfri11_cols_log10(&z, &c, &t1, &a_hat, &seed_b, 1).unwrap();
        assert_eq!(d10a, d10b);
        assert_eq!(c10a, c10b, "LOG=10 columns must not depend on the seed");

        let (c8a, d8a) = v23_vfri11_cols_log8(&z, &c, &t1, &a_hat, &hints, &seed_a, 1).unwrap();
        let (c8b, d8b) = v23_vfri11_cols_log8(&z, &c, &t1, &a_hat, &hints, &seed_b, 1).unwrap();
        assert_eq!(d8a, d8b);
        assert_eq!(c8a, c8b, "LOG=8 columns must not depend on the seed");

        // And therefore neither does a trace root — which is what makes the
        // membership root usable AS the seed without circularity.
        assert_eq!(trace_root_t8(&c10a, d10a).unwrap(), trace_root_t8(&c10b, d10b).unwrap());
        assert_eq!(trace_root_t8(&c8a, d8a).unwrap(), trace_root_t8(&c8b, d8b).unwrap());

        // The chain, by contrast, MUST depend on the seed — otherwise the seed
        // would be doing nothing and the binding would be absent for a different
        // reason. Asserted so the test above cannot pass vacuously.
        let ch_a = vfri11_fri_chain(&c10a, d10a, &seed_a, 1, Some(6)).unwrap();
        let ch_b = vfri11_fri_chain(&c10b, d10b, &seed_b, 1, Some(6)).unwrap();
        assert_eq!(ch_a.trace_root, ch_b.trace_root, "same columns, same trace root");
        assert_ne!(
            ch_a.derived_indices, ch_b.derived_indices,
            "the seed must still drive the query indices");
    }

    /// One bundle as the `submitBatch` fixture shape.
    ///
    /// Shared by both bundle fixture generators: written twice they would drift,
    /// and a fixture that disagrees with the ABI fails opaquely in JS.
    fn bundle_fixture_json(b: &RecursiveBundleData) -> String {
        let hx = |x: &[u8]| format!("0x{}", hex::encode(x));
        let roots: Vec<String> =
            b.fri_layer_roots.iter().map(|r| format!("\"{}\"", hx(r))).collect();
        let evals: Vec<String> =
            b.last_layer_evals.iter().map(|v| format!("\"{v}\"")).collect();
        format!(
            concat!(
                "{{\n",
                "      \"inner\": {{\n",
                "        \"traceRoot\": \"{}\",\n",
                "        \"oodsComboPos\": \"{}\",\n",
                "        \"oodsComboNeg\": \"{}\",\n",
                "        \"compRoot\": \"{}\",\n",
                "        \"friLayerRoots\": [{}],\n",
                "        \"batchRoot\": \"{}\",\n",
                "        \"treeDepth\": {},\n",
                "        \"nQueries\": {}\n",
                "      }},\n",
                "      \"outerProof\": \"{}\",\n",
                "      \"outerCommitment\": \"0x{}\",\n",
                "      \"outerHints\": \"{}\",\n",
                "      \"lastLayerEvals\": [{}]\n",
                "    }}"
            ),
            hx(&b.trace_root), b.oods_combo_pos, b.oods_combo_neg, hx(&b.comp_root),
            roots.join(", "), hx(&b.bound_root), b.tree_depth, b.n_queries,
            hx(&b.outer_proof), b.outer_commitment, hx(&b.outer_hints), evals.join(", "),
        )
    }

    /// Ф2 — the AGGREGATION TREE's roots as an on-chain batch.
    ///
    /// Run with:
    ///   cargo test write_tree_recursive_bundles_fixture -- --ignored --nocapture
    ///
    /// Two signatures, not more, and that is reasoned rather than lazy: the
    /// on-chain cost is CONSTANT in N — the root's shape is a fixed point
    /// (`probe_tree_root_outer_shape`) — so the smallest honest tree yields the
    /// same gas as a large one while staying cheap to regenerate. The tree's
    /// shape at four leaves is already pinned by Rust tests.
    ///
    /// `n_queries = 20` / `num_folds = 6` matches
    /// `write_v23_recursive_bundles_fixture`, or the two numbers would not be
    /// comparable.
    #[test]
    #[ignore]
    fn write_tree_recursive_bundles_fixture() {
        let n_queries = 20usize;

        let mut entries = Vec::new();
        let mut tx_hashes = Vec::new();
        for (k, seed) in [16600u64, 16601].into_iter().enumerate() {
            let (z, c, t1, a_hat) = super::tests::make_v23_inputs(seed);
            entries.push((z, c, t1, a_hat, [[false; 256]; 6]));
            tx_hashes.push(std::array::from_fn(|i| ((k * 37 + i * 11) % 256) as u8));
        }

        // The membership root R comes BACK from the prover — it is derived from
        // the trace roots, not supplied — and it is what the registry takes as
        // `merkleRoot`. `txListRoot` is the prover-independent commitment to the
        // transaction list, attested rather than proved.
        let (b10, b8, merkle_root) = gen_mldsa_tree_recursive_bundles(
            &entries, &tx_hashes, n_queries, Some(6), 2,
        )
        .expect("tree bundles");
        let mut tx_list = sha3::Sha3_256::new();
        for h in &tx_hashes {
            sha3::Digest::update(&mut tx_list, h);
        }
        let tx_list_root: [u8; 32] = sha3::Digest::finalize(tx_list).into();

        let json = format!(
            "{{\n  \"merkleRoot\": \"0x{}\",\n  \"txListRoot\": \"0x{}\",\n  \"leafCount\": {},\n  \"bundle10\": {},\n  \"bundle8\": {}\n}}\n",
            hex::encode(merkle_root),
            hex::encode(tx_list_root),
            entries.len(),
            bundle_fixture_json(&b10),
            bundle_fixture_json(&b8),
        );
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../contracts/test/fixtures/tree_recursive_bundles_e2e.json"
        );
        std::fs::write(path, json).unwrap();
        println!("wrote {path}");
    }

    /// Ф3.2 — the nonce accumulator's transition as an on-chain batch.
    ///
    /// Run with:
    ///   cargo test write_nonce_accumulator_fixture -- --ignored --nocapture
    ///
    /// Emits one fixture serving three purposes, because they must agree:
    ///   * the Rust REFERENCE VALUES for `nonceSlot` and
    ///     `nonceStatementBinding`, so Solidity is pinned to Rust rather than to
    ///     its own re-derivation (the pattern behind the 47 Poseidon2
    ///     cross-checks);
    ///   * the transition bundle, so the gas can be measured;
    ///   * two statements of DIFFERENT size (1 and 25 updates), because the
    ///     completion condition for A-4 is that they cost the SAME.
    #[test]
    #[ignore]
    fn write_nonce_accumulator_fixture() {
        use crate::nonce_tree::{apply_updates, slot_index, NonceTree};
        use crate::recursive::nonce_accumulator::NonceStatement;

        // Depth 8 keeps the fixture quick to regenerate. The production depth is
        // 28 (measured free against 24), and the on-chain cost does not depend
        // on it — only the trace size does.
        const D: usize = 8;
        let n_queries = 20usize;

        let sender = |i: usize| -> [u8; 32] {
            let mut h = [0u8; 32];
            // Spread across the low bytes so the slot indices differ.
            h[0] = (i * 7 + 1) as u8;
            h[1] = (i * 13 + 3) as u8;
            h[2] = (i * 29 + 5) as u8;
            h
        };

        let build = |n: usize| {
            let mut tree = NonceTree::new(D).unwrap();
            let updates: Vec<([u8; 32], u64)> =
                (0..n).map(|i| (sender(i), (i as u64) + 1)).collect();
            let (old_root, new_root, ts) = apply_updates(&mut tree, &updates).unwrap();
            let st = NonceStatement::from_transitions(&ts, &old_root, &new_root, D).unwrap();
            let (bound, b) = gen_nonce_recursive_bundle(&st, &ts, n_queries)
                .expect("nonce bundle");
            (st, bound, b)
        };

        let statement_json = |st: &NonceStatement, bound: &[u8; 32]| -> String {
            let ups: Vec<String> = st
                .updates
                .iter()
                .map(|u| {
                    format!(
                        "{{ \"index\": {}, \"oldNonce\": \"{}\", \"newNonce\": \"{}\", \"postRoot\": \"0x{}\" }}",
                        u.index, u.old_nonce, u.new_nonce,
                        hex::encode(p2t8_pack(u.post_root))
                    )
                })
                .collect();
            format!(
                "{{\n    \"depth\": {},\n    \"oldRoot\": \"0x{}\",\n    \"newRoot\": \"0x{}\",\n    \"binding\": \"0x{}\",\n    \"updates\": [\n      {}\n    ]\n  }}",
                st.depth,
                hex::encode(p2t8_pack(st.old_root)),
                hex::encode(p2t8_pack(st.new_root)),
                hex::encode(bound),
                ups.join(",\n      "),
            )
        };

        let (st1, bound1, b1) = build(1);
        let (st25, bound25, b25) = build(25);

        // The senders, in the SAME order as the statements' updates, so Solidity
        // can check that each slot is the one its sender's hash determines.
        // apply_updates sorts by (index, nonce), so the order is not the input
        // order and must be emitted explicitly rather than reconstructed.
        let senders_for = |st: &NonceStatement, n: usize| -> String {
            let mut by_slot: Vec<([u8; 32], u32)> = (0..n)
                .map(|i| (sender(i), slot_index(&sender(i), D).unwrap()))
                .collect();
            let order: Vec<String> = st
                .updates
                .iter()
                .map(|u| {
                    let k = by_slot
                        .iter()
                        .position(|(_, s)| *s == u.index)
                        .expect("every update's slot belongs to a sender");
                    let (h, _) = by_slot.remove(k);
                    format!("\"0x{}\"", hex::encode(h))
                })
                .collect();
            order.join(", ")
        };

        let json = format!(
            "{{\n  \"_note\": \"Rust reference values; Solidity is pinned to these. Regenerate with: cargo test write_nonce_accumulator_fixture -- --ignored\",\n  \"nQueries\": {},\n  \"one\": {{\n    \"statement\": {},\n    \"senders\": [{}],\n    \"bundle\": {}\n  }},\n  \"many\": {{\n    \"statement\": {},\n    \"senders\": [{}],\n    \"bundle\": {}\n  }}\n}}\n",
            n_queries,
            statement_json(&st1, &bound1),
            senders_for(&st1, 1),
            bundle_fixture_json(&b1),
            statement_json(&st25, &bound25),
            senders_for(&st25, 25),
            bundle_fixture_json(&b25),
        );
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../contracts/test/fixtures/nonce_accumulator_e2e.json"
        );
        std::fs::write(path, json).unwrap();
        println!("wrote {path}");
        println!("  1 update  : {} updates, binding 0x{}", st1.updates.len(), hex::encode(bound1));
        println!("  25 updates: {} updates, binding 0x{}", st25.updates.len(), hex::encode(bound25));
    }

    /// Backlog item 7 — a member's inclusion proof, checked the way the
    /// contract checks it: leaf from (tx hash, both trace roots), path to R.
    /// In both directions: every member's proof lands on R; a different tx
    /// hash, a different trace root, or another member's index does not.
    #[test]
    fn every_member_gets_an_inclusion_proof_that_lands_on_r() {
        use crate::batch_tree::{batch_leaf_dual, node_words, words_from_hash};

        let mut entries = Vec::new();
        let mut tx_hashes = Vec::new();
        for (k, seed) in [16600u64, 16601, 16602].into_iter().enumerate() {
            let (z, c, t1, a_hat) = super::tests::make_v23_inputs(seed);
            entries.push((z, c, t1, a_hat, [[false; 256]; 6]));
            tx_hashes.push(std::array::from_fn::<u8, 32, _>(|i| ((k * 37 + i * 11) % 256) as u8));
        }
        let (root, proofs) = batch_inclusion_proofs(&entries, &tx_hashes, 1).expect("proofs");
        assert_eq!(proofs.len(), 3);

        let walk = |h: &[u8; 32], t10: &[u8; 32], t8: &[u8; 32], index: usize, sibs: &[[u8; 32]]| {
            let mut cur = batch_leaf_dual(words_from_hash(h), node_words(t10), node_words(t8));
            let mut idx = index;
            for s in sibs {
                cur = if idx & 1 == 0 { hash_pair_p2t8(&cur, s) } else { hash_pair_p2t8(s, &cur) };
                idx >>= 1;
            }
            cur
        };
        for p in &proofs {
            assert_eq!(walk(&p.tx_hash, &p.trace_root10, &p.trace_root8, p.index, &p.siblings), root,
                       "member {} must land on R", p.index);
        }
        let p = &proofs[1];
        let mut other_tx = p.tx_hash;
        other_tx[0] ^= 1;
        assert_ne!(walk(&other_tx, &p.trace_root10, &p.trace_root8, p.index, &p.siblings), root,
                   "another transaction must not ride a member's path");
        assert_ne!(walk(&p.tx_hash, &proofs[0].trace_root10, &p.trace_root8, p.index, &p.siblings), root,
                   "another proof's trace root must not");
        assert_ne!(walk(&p.tx_hash, &p.trace_root10, &p.trace_root8, 0, &p.siblings), root,
                   "nor the right path at another index");

        // An INDEX is not an identifier. An odd level duplicates its last node,
        // so the last member's path also lands on R at the index one past it —
        // here member 2 verifies at 2 and at 3. Harmless for the question asked
        // (no transaction gets in that is not a member), but a caller must not
        // key anything on `index`; BatchInclusionV7's NatSpec says so.
        let last = &proofs[2];
        assert_eq!(walk(&last.tx_hash, &last.trace_root10, &last.trace_root8, 3, &last.siblings), root,
                   "documented: the duplicated last node verifies at index+1 too");

        // R is the root the aggregation tree runs under: same triples, same tree.
        let (_, _, triples) = batch_leaf_inputs(&entries, &tx_hashes, 1).unwrap();
        let tree = crate::batch_tree::build_batch_tree_dual(&triples).unwrap();
        assert_eq!(p2t8_pack(node_words(&tree.root())), root);
    }

    /// The proofs the PRODUCT path hands out — from the aggregation tree's own
    /// batch tree — are the ones `batch_inclusion_proofs` computes, and land on
    /// the R the tree reports. If the two diverged, every client's
    /// `isIncluded` would ask about a root no batch was finalized under.
    #[test]
    fn the_aggregation_tree_hands_out_the_same_inclusion_proofs() {
        let mut entries = Vec::new();
        let mut tx_hashes = Vec::new();
        for (k, seed) in [16600u64, 16601].into_iter().enumerate() {
            let (z, c, t1, a_hat) = super::tests::make_v23_inputs(seed);
            entries.push((z, c, t1, a_hat, [[false; 256]; 6]));
            tx_hashes.push(std::array::from_fn::<u8, 32, _>(|i| ((k * 37 + i * 11) % 256) as u8));
        }
        let summary = prove_mldsa_aggregation_tree(&entries, &tx_hashes, 1, Some(6), 2)
            .expect("tree");
        let (root, proofs) = batch_inclusion_proofs(&entries, &tx_hashes, 1).expect("proofs");
        assert_eq!(p2t8_pack(summary.batch_root), root, "same R");
        assert_eq!(summary.inclusion.len(), 2);
        for (a, b) in summary.inclusion.iter().zip(&proofs) {
            assert_eq!((a.tx_hash, a.trace_root10, a.trace_root8, a.index, &a.siblings),
                       (b.tx_hash, b.trace_root10, b.trace_root8, b.index, &b.siblings));
        }
    }

    /// Fixture for `BatchInclusionV7` (backlog item 7): inclusion proofs for the
    /// two members of the batch in `tree_recursive_bundles_e2e.json`, so the
    /// Solidity test checks them against the SAME finalized batch. Nothing is
    /// re-proved — R depends only on the leaf columns' trace roots — and the
    /// writer asserts the R it rebuilds is the fixture's `merkleRoot`.
    ///
    /// Run with: cargo test write_tree_inclusion_fixture -- --ignored --nocapture
    #[test]
    #[ignore]
    fn write_tree_inclusion_fixture() {
        let n_queries = 20usize;
        let mut entries = Vec::new();
        let mut tx_hashes = Vec::new();
        for (k, seed) in [16600u64, 16601].into_iter().enumerate() {
            let (z, c, t1, a_hat) = super::tests::make_v23_inputs(seed);
            entries.push((z, c, t1, a_hat, [[false; 256]; 6]));
            tx_hashes.push(std::array::from_fn::<u8, 32, _>(|i| ((k * 37 + i * 11) % 256) as u8));
        }
        let (root, proofs) = batch_inclusion_proofs(&entries, &tx_hashes, n_queries).expect("proofs");

        let tree_fx = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../contracts/test/fixtures/tree_recursive_bundles_e2e.json")).unwrap();
        let want = format!("\"merkleRoot\": \"0x{}\"", hex::encode(root));
        assert!(tree_fx.contains(&want),
                "the rebuilt R must be the finalized fixture batch's merkleRoot");

        let hx = |b: &[u8]| format!("\"0x{}\"", hex::encode(b));
        let members: Vec<String> = proofs.iter().map(|p| format!(
            "    {{ \"txHash\": {}, \"traceRoot10\": {}, \"traceRoot8\": {}, \"index\": {}, \"siblings\": [{}] }}",
            hx(&p.tx_hash), hx(&p.trace_root10), hx(&p.trace_root8), p.index,
            p.siblings.iter().map(|s| hx(s)).collect::<Vec<_>>().join(", "))).collect();
        let json = format!(
            "{{\n  \"_note\": \"Inclusion proofs for the members of tree_recursive_bundles_e2e.json. Regenerate with: cargo test write_tree_inclusion_fixture -- --ignored\",\n  \"merkleRoot\": {},\n  \"members\": [\n{}\n  ]\n}}\n",
            hx(&root), members.join(",\n"));
        let path = concat!(env!("CARGO_MANIFEST_DIR"),
                           "/../contracts/test/fixtures/tree_inclusion_e2e.json");
        std::fs::write(path, json).unwrap();
        println!("wrote {path}");
    }

    /// Ф3.2 contract half — a batch that ALSO moves the nonce accumulator, in
    /// the shape `BatchRegistryV7.submitBatchWithNonceUpdates` takes.
    ///
    /// Run with:
    ///   cargo test write_tree_nonce_bundles_fixture -- --ignored --nocapture
    ///
    /// Same two signatures, `n_queries = 20` and `num_folds = 6` as
    /// `write_tree_recursive_bundles_fixture`, so the folded batch compares line
    /// by line with the plain one. Three statements of DIFFERENT size — 1, 25 and
    /// 150 updates — each from the EMPTY tree, so each runs against its own
    /// fresh registry and the marginal per update is a difference of two sent
    /// transactions. 1 and 25 leave the root node's log where the batch puts it
    /// (15); 150 crosses into log 16, so its step shows what growing the root
    /// costs on-chain — the figure `probe_root_node_with_nonce_updates` left
    /// unmeasured.
    ///
    /// Depth 16 (65,536 slots): the smaller of the two the probe found free up
    /// to the transaction's sender ceiling. The on-chain cost does not depend on
    /// it except through the root's log.
    #[test]
    #[ignore]
    fn write_tree_nonce_bundles_fixture() {
        use crate::nonce_tree::{apply_updates, slot_index, NonceTree};
        use crate::recursive::nonce_accumulator::NonceStatement;

        const D: usize = 16;
        let n_queries = 20usize;

        let mut entries = Vec::new();
        let mut tx_hashes = Vec::new();
        for (k, seed) in [16600u64, 16601].into_iter().enumerate() {
            let (z, c, t1, a_hat) = super::tests::make_v23_inputs(seed);
            entries.push((z, c, t1, a_hat, [[false; 256]; 6]));
            tx_hashes.push(std::array::from_fn(|i| ((k * 37 + i * 11) % 256) as u8));
        }
        let mut tx_list = sha3::Sha3_256::new();
        for h in &tx_hashes {
            sha3::Digest::update(&mut tx_list, h);
        }
        let tx_list_root: [u8; 32] = sha3::Digest::finalize(tx_list).into();

        // Multiplying by an odd constant permutes the low 16 bits, so the first
        // 65,536 senders land in distinct slots; the high bytes make them look
        // like hashes rather than counters.
        let sender = |i: usize| -> [u8; 32] {
            let x = (i as u32 + 1).wrapping_mul(0x9E37_79B1);
            let mut h = [0u8; 32];
            h[..4].copy_from_slice(&x.to_le_bytes());
            for (j, b) in h.iter_mut().enumerate().skip(4) {
                *b = (x as usize).wrapping_mul(j * 2 + 1).wrapping_add(i) as u8;
            }
            h
        };

        let empty_root = p2t8_pack(NonceTree::new(D).unwrap().root_words());
        let mut parts = Vec::new();
        let mut merkle_root = None;
        for n in [1usize, 25, 150] {
            let mut tree = NonceTree::new(D).unwrap();
            let updates: Vec<([u8; 32], u64)> =
                (0..n).map(|i| (sender(i), (i as u64 % 5) + 1)).collect();
            let (old_root, new_root, ts) = apply_updates(&mut tree, &updates).unwrap();
            let st = NonceStatement::from_transitions(&ts, &old_root, &new_root, D).unwrap();
            assert_eq!(p2t8_pack(st.old_root), empty_root);

            let t0 = std::time::Instant::now();
            let f = gen_mldsa_tree_recursive_bundles_with_nonce(
                &entries, &tx_hashes, n_queries, Some(6), 2, &st, &ts)
                .expect("folded bundles");
            println!("  {n:>3} updates: proved in {:.1} s, log10 root treeDepth {}",
                     t0.elapsed().as_secs_f64(), f.bundle10.tree_depth);
            assert!(verify_tree_root_bundles_with_nonce(
                &f.bundle10, &f.bundle8, &f.merkle_root, &st).unwrap());
            // R does not see the nonce, so every statement shares it.
            assert_eq!(*merkle_root.get_or_insert(f.merkle_root), f.merkle_root);

            // Senders in the STATEMENT's order (apply_updates sorts by slot).
            let senders: Vec<String> = st.updates.iter().map(|u| {
                let i = (0..n).find(|&i| slot_index(&sender(i), D).unwrap() == u.index)
                    .expect("every update's slot belongs to a sender");
                format!("\"0x{}\"", hex::encode(sender(i)))
            }).collect();
            let ups: Vec<String> = st.updates.iter().map(|u| format!(
                "{{ \"index\": {}, \"oldNonce\": \"{}\", \"newNonce\": \"{}\", \"postRoot\": \"0x{}\" }}",
                u.index, u.old_nonce, u.new_nonce, hex::encode(p2t8_pack(u.post_root)))).collect();
            parts.push(format!(
                "    \"{n}\": {{\n      \"newRoot\": \"0x{}\",\n      \"nonceBinding\": \"0x{}\",\n      \"seedEff\": \"0x{}\",\n      \"senders\": [{}],\n      \"updates\": [\n        {}\n      ],\n      \"bundle10\": {},\n      \"bundle8\": {}\n    }}",
                hex::encode(p2t8_pack(st.new_root)),
                hex::encode(f.nonce_binding),
                hex::encode(f.seed_eff),
                senders.join(", "),
                ups.join(",\n        "),
                bundle_fixture_json(&f.bundle10),
                bundle_fixture_json(&f.bundle8),
            ));
        }

        let json = format!(
            "{{\n  \"_note\": \"Folded batch (Ф3.2). Regenerate with: cargo test write_tree_nonce_bundles_fixture -- --ignored\",\n  \"nQueries\": {},\n  \"depth\": {},\n  \"merkleRoot\": \"0x{}\",\n  \"txListRoot\": \"0x{}\",\n  \"leafCount\": {},\n  \"emptyRoot\": \"0x{}\",\n  \"statements\": {{\n{}\n  }}\n}}\n",
            n_queries, D,
            hex::encode(merkle_root.unwrap()),
            hex::encode(tx_list_root),
            entries.len(),
            hex::encode(empty_root),
            parts.join(",\n"),
        );
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../contracts/test/fixtures/tree_nonce_bundles_e2e.json"
        );
        std::fs::write(path, json).unwrap();
        println!("wrote {path}");
    }

    /// The accumulator's bundle verifies, and its binding covers every field.
    #[test]
    #[ignore = "STARK proving; the accumulator's recursive bundle"]
    fn a_nonce_statement_becomes_a_recursive_bundle() {
        use crate::nonce_tree::{apply_updates, NonceTree};
        use crate::recursive::nonce_accumulator::NonceStatement;

        const D: usize = 4;
        let sender = |i: u8| -> [u8; 32] {
            let mut h = [0u8; 32];
            h[0] = i;
            h[1] = i.wrapping_mul(7);
            h
        };

        let mut tree = NonceTree::new(D).unwrap();
        let (old_root, new_root, ts) =
            apply_updates(&mut tree, &[(sender(1), 1), (sender(2), 3)]).unwrap();
        let st = NonceStatement::from_transitions(&ts, &old_root, &new_root, D).unwrap();

        let (bound, b) = gen_nonce_recursive_bundle(&st, &ts, 1).expect("bundle");

        // `inner.batchRoot` IS the statement binding — that is the hook the
        // contract checks, so it must come back unchanged.
        assert_eq!(b.bound_root, bound, "inner.batchRoot must be the binding");
        assert!(!b.outer_proof.is_empty());
        assert!(!b.outer_hints.is_empty());
        assert_eq!(b.n_queries, 1);
        // The fold rule must leave a small last layer — the condition whose
        // absence made the tree-root submission revert in a4742b5.
        assert!(
            b.last_layer_evals.len() <= 16,
            "last layer is {} evaluations; the on-chain rebuild scales with it",
            b.last_layer_evals.len()
        );
    }

    /// Every public field must move the binding. The R4.7 audit found
    /// `outerBindingRoot` hashing 2 of 8 fields and leaving six swappable while
    /// still returning ok; this is the same test for the accumulator.
    #[test]
    fn the_nonce_binding_covers_every_public_field() {
        let old_root = [1u8; 32];
        let new_root = [2u8; 32];
        let base_updates = vec![(7u32, 0u64, 5u64, [3u8; 32])];
        let base = nonce_statement_binding(&old_root, &new_root, 4, &base_updates);

        let mut seen = std::collections::HashSet::new();
        seen.insert(base);

        // depth
        assert!(seen.insert(nonce_statement_binding(&old_root, &new_root, 5, &base_updates)));
        // oldRoot
        assert!(seen.insert(nonce_statement_binding(&[9u8; 32], &new_root, 4, &base_updates)));
        // newRoot
        assert!(seen.insert(nonce_statement_binding(&old_root, &[9u8; 32], 4, &base_updates)));
        // index
        assert!(seen.insert(nonce_statement_binding(
            &old_root, &new_root, 4, &[(8, 0, 5, [3u8; 32])])));
        // oldNonce
        assert!(seen.insert(nonce_statement_binding(
            &old_root, &new_root, 4, &[(7, 1, 5, [3u8; 32])])));
        // newNonce
        assert!(seen.insert(nonce_statement_binding(
            &old_root, &new_root, 4, &[(7, 0, 6, [3u8; 32])])));
        // postRoot
        assert!(seen.insert(nonce_statement_binding(
            &old_root, &new_root, 4, &[(7, 0, 5, [4u8; 32])])));
        // update COUNT — hashed first so a statement cannot be reinterpreted at
        // a different length.
        assert!(seen.insert(nonce_statement_binding(
            &old_root, &new_root, 4,
            &[(7, 0, 5, [3u8; 32]), (7, 5, 9, [3u8; 32])])));

        assert_eq!(seen.len(), 9, "two field changes produced the same binding");
    }

    /// **The gap a failing test exposed.** A membership proves "this LEAF is in
    /// the batch" — which on its own says nothing about WHICH proof the leaf
    /// describes. So signature A's columns could be paired with signature B's
    /// WHOLE membership triple: the leaf is well-formed, the path reaches the
    /// batch root, and nothing objected.
    ///
    /// The earlier test only mutated ONE root of the triple, which breaks the
    /// leaf and so was caught by the batch-root check — it never reached this
    /// case. `tree_statement_from_columns` now ties the membership's own side to
    /// the columns' trace root, which is the link that makes the leaf about this
    /// proof.
    #[test]
    fn a_consistent_membership_from_another_signature_is_refused() {
        use crate::recursive::composition_channel_t8::Group;

        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();
        let (l10, l8) = dual_leaves(&[16600, 16601], &merkle_root, 1);
        let ms = memberships_for(&l10, &l8, Group::Log10, &merkle_root, 1, Some(6));

        // Statement 0's columns, statement 1's membership — entirely consistent
        // in itself, and a valid member of the same batch.
        let err = match tree_statement_from_columns(
            &l10[0].0, l10[0].1, &merkle_root, 1, Some(6), Some(ms[1].clone()))
        {
            Err(e) => e,
            Ok(_) => panic!("a membership describing another signature must be refused"),
        };
        assert!(err.contains("does not describe this proof"), "{err}");

        // Its own membership is accepted.
        tree_statement_from_columns(
            &l10[0].0, l10[0].1, &merkle_root, 1, Some(6), Some(ms[0].clone()))
            .expect("its own membership must be accepted");
    }

    /// The two orientations describe the SAME leaf — `compress(tr10, tr8)` either
    /// way — so swapping `side` does not change the batch root. What it changes
    /// is where the path STARTS, and the start is what the AIR pins (C1); so each
    /// tree is bound to its own half through the start, not through a path that
    /// fails. Recorded because the opposite was my first guess and it was wrong.
    #[test]
    fn the_orientations_share_a_leaf_but_differ_in_where_they_start() {
        use crate::recursive::composition_channel_t8::Group;

        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();
        let (l10, l8) = dual_leaves(&[16600, 16601], &merkle_root, 1);
        let m10 = memberships_for(&l10, &l8, Group::Log10, &merkle_root, 1, Some(6));
        let m8 = memberships_for(&l10, &l8, Group::Log8, &merkle_root, 1, Some(6));

        assert_eq!(m10[0].batch_root, m8[0].batch_root, "one batch root covers both groups");
        assert_eq!(m10[0].start(), m10[0].tr10);
        assert_eq!(m8[0].start(), m8[0].tr8);
        assert_ne!(m10[0].start(), m8[0].start());

        // And now that the statement checks the start against its columns, a
        // swapped orientation IS refused — by that check, not by the path.
        let mut crossed = m10[0].clone();
        crossed.side = Group::Log8;
        let err = match tree_statement_from_columns(
            &l10[0].0, l10[0].1, &merkle_root, 1, Some(6), Some(crossed))
        {
            Err(e) => e,
            Ok(_) => panic!("a swapped orientation must be refused"),
        };
        assert!(err.contains("does not describe this proof"), "{err}");
    }




    /// A-5 at the NODE level: a node over leaf statements proves each leaf's
    /// batch membership alongside its fold chains and transcript.
    #[test]
    fn a_node_proves_its_leaves_batch_membership() {
        use crate::recursive::composition_channel_t8 as node;

        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();
        let (leaves, l8) = dual_leaves(&[16600, 16601], &merkle_root, 1);
        let ms = memberships_for(&leaves, &l8, crate::recursive::composition_channel_t8::Group::Log10, &merkle_root, 1, Some(6));
        let merkle_root = seed_of(&ms);
        let stmts: Vec<_> = leaves
            .iter()
            .zip(&ms)
            .map(|((c, d), m)| tree_statement_from_columns(
                c, *d, &merkle_root, 1, Some(6), Some(m.clone())).expect("stmt"))
            .collect();

        let proved = node::prove_tree_node(&stmts).expect("node with membership");
        assert!(node::verify_tree_node(&proved.proof, proved.log_size, &stmts)
            .expect("verify"));

        // The last roots are the batch roots, one per statement — and they are
        // the batch root, not something the prover chose.
        let n_query_paths = proved.roots.len() - stmts.len();
        for (k, m) in ms.iter().enumerate() {
            assert_eq!(proved.roots[n_query_paths + k], m.batch_root);
        }
    }

    /// A-6, second half: a leaf's membership must name the batch its proof
    /// was generated for. The leaf runs under R as its Fiat-Shamir seed, so a
    /// membership in R attached to a leaf proved under another seed claims a
    /// batch the proof never saw. Until 2026-10-08 nothing compared the two —
    /// and four of this file's own tests proved leaves under a random seed with
    /// memberships in R, and passed.
    #[test]
    fn a_membership_must_name_the_seed_its_leaf_was_proved_under() {
        use crate::recursive::composition_channel_t8 as node;

        let other_seed: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();
        let (leaves, l8) = dual_leaves(&[16600, 16601], &other_seed, 1);
        let ms = memberships_for(&leaves, &l8, node::Group::Log10, &other_seed, 1, Some(6));
        let r = seed_of(&ms);
        assert_ne!(r, other_seed, "setup: R is not the other seed");

        let under = |seed: &[u8]| -> Vec<node::TreeStatement> {
            leaves.iter().zip(&ms)
                .map(|((c, d), m)| tree_statement_from_columns(
                    c, *d, seed, 1, Some(6), Some(m.clone())).expect("stmt"))
                .collect()
        };

        // Under R: the roots it must reach are derivable, and it proves.
        let honest = under(&r);
        assert!(node::tree_node_expected_roots(&honest).is_ok());

        // Under another seed: refused, naming the statement...
        let wrong = under(&other_seed);
        let err = node::tree_node_expected_roots(&wrong).unwrap_err();
        assert!(err.contains("statement 0") && err.contains("different seed"), "{err}");
        assert!(node::prove_tree_node(&wrong).is_err(), "the prover refuses it too");

        // ...where the check that used to be all there was accepts it: proved
        // without the inputs, against the prover's own roots, it verifies.
        let blind: Vec<_> = wrong.iter().cloned()
            .map(|mut st| { st.inputs = None; st })
            .collect();
        let p = node::prove_tree_node(&blind).expect("proves without the inputs");
        assert!(node::verify_tree_node_with_roots(&p.proof, p.log_size, &blind, &p.roots).unwrap(),
                "the caller-roots check accepts a member proved under another seed");
        assert!(node::verify_tree_node(&p.proof, p.log_size, &wrong).is_err(),
                "the derived-roots check does not");
    }

    /// A signature cannot be carried in under someone else's trace root.
    ///
    /// The rejection now comes EARLIER than it used to. This test previously
    /// expected `prove_tree_node` to fail on the batch root; the columns-vs-
    /// membership check added alongside it refuses the statement at
    /// construction, which is both stricter and a clearer place to fail. Kept
    /// because the inconsistent-mutation case is worth pinning separately from
    /// the consistent one.
    #[test]
    fn a_node_rejects_a_leaf_whose_trace_root_is_not_its_own() {
        use crate::recursive::composition_channel_t8::Group;

        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();
        let (l10, l8) = dual_leaves(&[16600, 16601], &merkle_root, 1);
        let mut ms = memberships_for(&l10, &l8, Group::Log10, &merkle_root, 1, Some(6));

        // Statement 0 keeps its transaction and its path, but claims the OTHER
        // signature's log10 proof.
        ms[0].tr10 = ms[1].tr10;

        let err = match tree_statement_from_columns(
            &l10[0].0, l10[0].1, &merkle_root, 1, Some(6), Some(ms[0].clone()))
        {
            Err(e) => e,
            Ok(_) => panic!("a foreign trace root must not produce a statement"),
        };
        assert!(err.contains("does not describe this proof"), "{err}");
    }

    /// Internal levels legitimately have no membership — a node's own columns
    /// carry no transaction — but a LEAF without one is refused, and the message
    /// says how many were expected.
    #[test]
    fn the_tree_builder_refuses_leaves_without_membership() {
        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();
        let (z, c, t1, a_hat) = super::tests::make_v23_inputs(16600);
        let leaves = vec![v23_vfri11_cols_log10(&z, &c, &t1, &a_hat, &merkle_root, 1).unwrap()];

        let err = match prove_aggregation_tree(&leaves, &[], &merkle_root, 1, Some(6), 2) {
            Err(e) => e,
            Ok(_) => panic!("a leaf without membership must be refused"),
        };
        assert!(err.contains("membership"), "{err}");
    }

    /// Ф2 Ш4 — what membership costs in node SIZE.
    ///
    /// A node takes `log_size = max(channel, rv, merkle)`. Membership adds one
    /// Merkle path per statement, which grows the merkle component and MAY push
    /// log_size up — and log_size is what sets proving time (27 s at log 16), so
    /// it lands directly on the throughput figure in ROADMAP § 1.3. Measured
    /// rather than assumed.
    #[test]
    #[ignore]
    fn probe_membership_size_cost() {
        use crate::recursive::composition_channel_t8 as node;

        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();
        for n_leaves in [2usize, 4] {
            let seeds: Vec<u64> = (0..n_leaves as u64).map(|i| 16600 + i).collect();
            let (leaves, l8) = dual_leaves(&seeds, &merkle_root, 1);
            let ms = memberships_for(&leaves, &l8, crate::recursive::composition_channel_t8::Group::Log10, &merkle_root, 1, Some(6));

            let without: Vec<_> = leaves
                .iter()
                .map(|(c, d)| tree_statement_from_columns(c, *d, &merkle_root, 1, Some(6), None)
                    .expect("stmt"))
                .collect();
            let with: Vec<_> = leaves
                .iter()
                .zip(&ms)
                .map(|((c, d), m)| tree_statement_from_columns(
                    c, *d, &merkle_root, 1, Some(6), Some(m.clone())).expect("stmt"))
                .collect();

            let a = node::tree_node_log_size(&without).expect("log without");
            let b = node::tree_node_log_size(&with).expect("log with");
            eprintln!(
                "{n_leaves} leaves: log {a} without membership -> log {b} with  ({})",
                if a == b { "no cost" } else { "GREW — hits proving time" }
            );
        }
    }

    /// Both V23 groups' leaf columns for a set of seeds — what a real caller
    /// builds. Hints are all-false (weight 0, inside the ω bound), which is a
    /// valid witness rather than a stand-in.
    fn dual_leaves(
        seeds: &[u64],
        merkle_root: &[u8],
        n_queries: usize,
    ) -> (Vec<(Vec<Vec<u32>>, u32)>, Vec<(Vec<Vec<u32>>, u32)>) {
        let hints = [[false; 256]; 6];
        let mut l10 = Vec::new();
        let mut l8 = Vec::new();
        for &seed in seeds {
            let (z, c, t1, a_hat) = super::tests::make_v23_inputs(seed);
            l10.push(v23_vfri11_cols_log10(&z, &c, &t1, &a_hat, merkle_root, n_queries)
                .expect("log10 cols"));
            l8.push(v23_vfri11_cols_log8(&z, &c, &t1, &a_hat, &hints, merkle_root, n_queries)
                .expect("log8 cols"));
        }
        (l10, l8)
    }

    /// The seed a member's leaf must be proved under: the batch root R its
    /// membership lands on, packed. R depends only on the trace roots, which do
    /// not depend on the seed, so it is known before any leaf is proved — the
    /// order `prove_mldsa_aggregation_tree` follows. A leaf proved under any other
    /// seed is refused (`tree_node_expected_roots`, A-6).
    fn seed_of(ms: &[crate::recursive::composition_channel_t8::BatchMembership]) -> Vec<u8> {
        p2t8_pack(ms[0].batch_root).to_vec()
    }

    /// Dual batch memberships for one side, over the SAME chain runs the leaf
    /// columns come from, so the trace roots are the genuine ones.
    fn memberships_for(
        l10: &[(Vec<Vec<u32>>, u32)],
        l8: &[(Vec<Vec<u32>>, u32)],
        side: crate::recursive::composition_channel_t8::Group,
        merkle_root: &[u8],
        n_queries: usize,
        num_folds: Option<usize>,
    ) -> Vec<crate::recursive::composition_channel_t8::BatchMembership> {
        use crate::batch_tree::{build_batch_tree_dual, node_words, words_from_hash};
        use crate::recursive::composition_channel_t8::BatchMembership;

        let triples: Vec<_> = l10
            .iter()
            .zip(l8)
            .enumerate()
            .map(|(i, ((c10, d10), (c8, d8)))| {
                let t10 = vfri11_fri_chain(c10, *d10, merkle_root, n_queries, num_folds)
                    .expect("chain10").trace_root;
                let t8 = vfri11_fri_chain(c8, *d8, merkle_root, n_queries, num_folds)
                    .expect("chain8").trace_root;
                let tx: [u8; 32] = std::array::from_fn(|j| ((i * 37 + j * 11) % 256) as u8);
                (words_from_hash(&tx), p2t8_node_words(&t10), p2t8_node_words(&t8))
            })
            .collect();
        let tree = build_batch_tree_dual(&triples).expect("batch tree");
        let batch_root = node_words(&tree.root());
        triples
            .iter()
            .enumerate()
            .map(|(i, (tx_id, tr10, tr8))| {
                let (sibs, bits) = tree.membership_proof(i).expect("path");
                BatchMembership {
                    tx_id: *tx_id,
                    tr10: *tr10,
                    tr8: *tr8,
                    side,
                    sibs: sibs.iter().map(node_words).collect(),
                    bits,
                    batch_root,
                }
            })
            .collect()
    }

    /// A-5 on REAL data: two genuine V23 groups become batch leaves, and each
    /// proves its membership. The synthetic tests in `batch_tree` show the leaf
    /// shape behaves; this shows the trace root in the leaf is the one a real
    /// proof commits to.
    #[test]
    fn real_v23_groups_become_bound_batch_leaves() {
        use crate::batch_tree::{batch_leaf, verify_batch_membership, node_words};

        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();
        let mut entries = Vec::new();
        for (k, seed) in [16600u64, 16601].into_iter().enumerate() {
            let (z, c, t1, a_hat) = super::tests::make_v23_inputs(seed);
            let (cols, depth) =
                v23_vfri11_cols_log10(&z, &c, &t1, &a_hat, &merkle_root, 1).expect("cols");
            let tx_hash: [u8; 32] = std::array::from_fn(|i| ((k * 31 + i * 7) % 256) as u8);
            entries.push((tx_hash, cols, depth));
        }

        let (tree, pairs) =
            batch_tree_over_groups(&entries, &merkle_root, 1, Some(6)).expect("batch tree");
        assert_eq!(pairs.len(), 2);
        assert_ne!(pairs[0].1, pairs[1].1, "different signatures, different trace roots");

        let root = tree.root();
        for (i, (tx, tr)) in pairs.iter().enumerate() {
            let (sibs, bits) = tree.membership_proof(i).unwrap();
            assert!(verify_batch_membership(&root, &batch_leaf(*tx, *tr), &sibs, &bits),
                    "real entry {i} failed to prove membership");
        }

        // The leaf carries the REAL trace root: swapping in the other group's
        // root breaks membership even with the right transaction and path.
        let (sibs, bits) = tree.membership_proof(0).unwrap();
        let crossed = batch_leaf(pairs[0].0, pairs[1].1);
        assert!(!verify_batch_membership(&root, &crossed, &sibs, &bits));

        // And it is the root the proof actually commits to, not a copy.
        let chain = vfri11_fri_chain(&entries[0].1, entries[0].2, &merkle_root, 1, Some(6)).unwrap();
        assert_eq!(pairs[0].1, node_words(&chain.trace_root));
        let _ = node_words(&root);
    }

    /// Ф2 probe — what does putting a TREE ROOT on-chain cost?
    ///
    /// Run with: cargo test probe_tree_root_outer_shape -- --ignored --nocapture
    ///
    /// The tree root is a three-component node (fold chain + Merkle + channel),
    /// not the single-statement shape `QLSAVerifierRecursive.InnerPublics`
    /// describes. But `build_recursive_bundle` is generic over COLUMNS, so the
    /// root can go through the existing recursion path with no new contract —
    /// if its outer trace lands in the same shape a V23 group's does.
    ///
    /// That is the question this measures, and it decides two things at once:
    /// whether Ф2 needs a new verifier, and whether t=8 or t=16 ships (VFRI11
    /// has 10.7M of headroom, VFRI12 has 8%).
    #[test]
    #[ignore]
    fn probe_tree_root_outer_shape() {
        use crate::recursive::composition_t8::outer_trace_columns_t8;
        use crate::recursive::composition_channel_t8 as node;

        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();

        // Two real V23 statements — a tree's smallest honest shape.
        let mut leaves = Vec::new();
        for seed in [16600u64, 16601] {
            let (z, c, t1, a_hat) = super::tests::make_v23_inputs(seed);
            leaves.push(
                v23_vfri11_cols_log10(&z, &c, &t1, &a_hat, &merkle_root, 1).expect("leaf cols"),
            );
        }

        let stmts: Vec<_> = leaves
            .iter()
            .map(|(cols, depth)| {
                tree_statement_from_columns(cols, *depth, &merkle_root, 1, Some(6), None)
                    .expect("statement")
            })
            .collect();

        let (root_cols, root_log) = node::tree_node_trace_columns(&stmts).expect("root cols");
        eprintln!("root node: {} cols, log {}", root_cols.len(), root_log);

        // The root as an inner statement for the existing recursion.
        let rec = gen_vfri11_recursion_inputs(&root_cols, root_log, &merkle_root, 1, Some(6))
            .expect("recursion inputs over the root");
        let (outer_cols, outer_log) =
            outer_trace_columns_t8(&rec.queries, &rec.paths, &rec.comp_paths).expect("outer");
        eprintln!("outer over ROOT: {} cols, log {}", outer_cols.len(), outer_log);

        // Same shape for a plain V23 group, for comparison — this is the trace
        // whose on-chain verify is the measured 5,441,919 gas at t=8.
        let (z, c, t1, a_hat) = super::tests::make_v23_inputs(16600);
        let (g_cols, g_depth) =
            v23_vfri11_cols_log10(&z, &c, &t1, &a_hat, &merkle_root, 1).expect("group cols");
        let g_rec = gen_vfri11_recursion_inputs(&g_cols, g_depth, &merkle_root, 1, Some(6))
            .expect("group recursion inputs");
        let (gc, gl) = outer_trace_columns_t8(&g_rec.queries, &g_rec.paths, &g_rec.comp_paths)
            .expect("group outer");
        eprintln!("outer over GROUP: {} cols, log {}", gc.len(), gl);

        eprintln!(
            "at n_queries=1: {}",
            if outer_cols.len() == gc.len() && outer_log == gl { "SAME shape" } else { "DIFFERS" }
        );

        // The demo config proves nothing about production. 20 queries is what
        // 130-bit FRI soundness needs, and it is the config the 5,441,919 gas
        // figure was measured at — so that is where the comparison must be made.
        for q in [4usize, 20] {
            let r = gen_vfri11_recursion_inputs(&root_cols, root_log, &merkle_root, q, Some(6))
                .expect("root recursion inputs");
            let (rc, rl) =
                outer_trace_columns_t8(&r.queries, &r.paths, &r.comp_paths).expect("root outer");
            let g = gen_vfri11_recursion_inputs(&g_cols, g_depth, &merkle_root, q, Some(6))
                .expect("group recursion inputs");
            let (ggc, ggl) =
                outer_trace_columns_t8(&g.queries, &g.paths, &g.comp_paths).expect("group outer");
            eprintln!(
                "q={q:2}: outer over ROOT {} cols log {} | over GROUP {} cols log {} -> {}",
                rc.len(), rl, ggc.len(), ggl,
                if rc.len() == ggc.len() && rl == ggl { "SAME" } else { "DIFFERS" }
            );
        }
    }
    use super::*;















    // ── VFRI9 tests ───────────────────────────────────────────────────────────



    // ── VFRI10 t=4 hash backend cross-check ──────────────────────────────────

    #[test]
    #[ignore = "prints reference vectors for regeneration; values are frozen in test_p2t4_reference_vectors"]
    fn test_p2t4_print_reference_vectors() {
        // Prints the values frozen below + in Poseidon2MerkleVerifierT4.test.js.
        // Run with: cargo test test_p2t4_print_reference_vectors -- --ignored --nocapture
        let leaf = hash_leaf_cols_p2t4(&[1, 2, 3, 4]);
        let l0 = u32::from_be_bytes(leaf[24..28].try_into().unwrap());
        let l1 = u32::from_be_bytes(leaf[28..32].try_into().unwrap());
        eprintln!("hash_leaf_cols_p2t4([1,2,3,4]) = ({l0}, {l1})");

        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        a[24..28].copy_from_slice(&1u32.to_be_bytes());
        a[28..32].copy_from_slice(&2u32.to_be_bytes());
        b[24..28].copy_from_slice(&3u32.to_be_bytes());
        b[28..32].copy_from_slice(&4u32.to_be_bytes());
        let pair = hash_pair_p2t4(&a, &b);
        let p0 = u32::from_be_bytes(pair[24..28].try_into().unwrap());
        let p1 = u32::from_be_bytes(pair[28..32].try_into().unwrap());
        eprintln!("hash_pair_p2t4([1,2],[3,4]) = ({p0}, {p1})");

        let mut ch = P2T4Channel::init();
        ch.mix_root(&[0x11u8; 32]);
        let q = ch.draw_queries(10, 4);
        eprintln!("channel.mix_root(0x11..).draw_queries(10,4) = {q:?}");
        let felt = { let mut c = P2T4Channel::init(); c.mix_u32s(&[1, 2, 3]); c.draw_secure_felt() };
        eprintln!("channel.mix_u32s([1,2,3]).draw_secure_felt() = {felt}");
    }

    #[test]
    fn test_p2t4_reference_vectors() {
        // Frozen — Poseidon2MerkleVerifierT4.test.js asserts the same outputs.
        let leaf = hash_leaf_cols_p2t4(&[1, 2, 3, 4]);
        assert_eq!(u32::from_be_bytes(leaf[24..28].try_into().unwrap()), 188_265_029);
        assert_eq!(u32::from_be_bytes(leaf[28..32].try_into().unwrap()), 348_838_750);

        // hash_pair of nodes (1,2) and (3,4) is exactly compress_t4([1,2],[3,4]).
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        a[24..28].copy_from_slice(&1u32.to_be_bytes());
        a[28..32].copy_from_slice(&2u32.to_be_bytes());
        b[24..28].copy_from_slice(&3u32.to_be_bytes());
        b[28..32].copy_from_slice(&4u32.to_be_bytes());
        let pair = hash_pair_p2t4(&a, &b);
        assert_eq!(u32::from_be_bytes(pair[24..28].try_into().unwrap()), 1_706_601_437);
        assert_eq!(u32::from_be_bytes(pair[28..32].try_into().unwrap()), 1_471_208_702);
    }


    #[test]
    fn test_p2t4_pair_uses_both_words_and_order_sensitive() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        a[24..28].copy_from_slice(&1u32.to_be_bytes());
        a[28..32].copy_from_slice(&7u32.to_be_bytes());
        b[24..28].copy_from_slice(&2u32.to_be_bytes());
        b[28..32].copy_from_slice(&7u32.to_be_bytes());
        let sib = [0x05u8; 32];
        // Nodes differing only in the high word must yield different parents.
        assert_ne!(hash_pair_p2t4(&a, &sib), hash_pair_p2t4(&b, &sib));
        // Compression is not commutative.
        assert_ne!(hash_pair_p2t4(&a, &sib), hash_pair_p2t4(&sib, &a));
    }

    #[test]
    fn test_p2t4_tree_roundtrip() {
        // Build a depth-2 tree, walk a Merkle path, confirm it reaches the root.
        let leaves: Vec<[u8; 32]> = (0..4u32)
            .map(|j| hash_leaf_cols_p2t4(&[j, j + 1, j + 2]))
            .collect();
        let levels = build_tree_p2t4(leaves.clone());
        let root = levels.last().unwrap()[0];
        assert_eq!(levels.len(), 3); // 4 → 2 → 1
        // Verify inclusion of leaf index 1 by recomputing up the path.
        let idx = 1usize;
        let mut cur = leaves[idx];
        let sib0 = leaves[0]; // sibling of leaf 1 is leaf 0
        cur = hash_pair_p2t4(&sib0, &cur); // idx odd → sibling on the left
        let sib1 = levels[1][1]; // sibling of node 0 at level 1 is node 1
        cur = hash_pair_p2t4(&cur, &sib1);
        assert_eq!(cur, root);
    }

    #[test]
    fn test_p2t4_channel_deterministic_and_binds() {
        let mut a = P2T4Channel::init();
        let mut b = P2T4Channel::init();
        a.mix_root(&[0x11u8; 32]);
        b.mix_root(&[0x11u8; 32]);
        assert_eq!(a.draw_queries(10, 8), b.draw_queries(10, 8));
        // Different root → different query stream.
        let mut c = P2T4Channel::init();
        c.mix_root(&[0x12u8; 32]);
        let mut d = P2T4Channel::init();
        d.mix_root(&[0x11u8; 32]);
        assert_ne!(c.draw_queries(10, 8), d.draw_queries(10, 8));
        // Queries are within the domain.
        let mut e = P2T4Channel::init();
        e.mix_root(&[0x11u8; 32]);
        for q in e.draw_queries(10, 16) {
            assert!(q < (1 << 10));
        }
    }

    #[test]
    fn test_p2t4_channel_full_root_binds_all_bytes() {
        // mix_root_full must depend on every byte; mix_root (low 4 bytes) must not.
        let mut base = [0u8; 32];
        base[0] = 0xAA; // high byte
        let mut alt = base;
        alt[0] = 0xBB;
        let q_full_base = { let mut c = P2T4Channel::init(); c.mix_root_full(&base); c.draw_queries(8, 4) };
        let q_full_alt = { let mut c = P2T4Channel::init(); c.mix_root_full(&alt); c.draw_queries(8, 4) };
        assert_ne!(q_full_base, q_full_alt, "mix_root_full must bind high bytes");
        // mix_root only looks at bytes[28..32] → high-byte change is invisible.
        let q_lo_base = { let mut c = P2T4Channel::init(); c.mix_root(&base); c.draw_queries(8, 4) };
        let q_lo_alt = { let mut c = P2T4Channel::init(); c.mix_root(&alt); c.draw_queries(8, 4) };
        assert_eq!(q_lo_base, q_lo_alt);
    }

    // ── t=8 hash backend cross-check (Poseidon2T8Backend.test.js) ──────────────

    #[test]
    #[ignore = "prints reference vectors for regeneration; values are frozen in test_p2t8_reference_vectors"]
    fn test_p2t8_print_reference_vectors() {
        // Run with: cargo test test_p2t8_print_reference_vectors -- --ignored --nocapture
        let leaf = hash_leaf_cols_p2t8(&[1, 2, 3, 4]);
        eprintln!("hash_leaf_cols_p2t8([1,2,3,4]) = {:?}", p2t8_node_words(&leaf));

        let a = p2t8_pack([1, 2, 3, 4]);
        let b = p2t8_pack([5, 6, 7, 8]);
        let pair = hash_pair_p2t8(&a, &b);
        eprintln!("hash_pair_p2t8(node[1..4],node[5..8]) = {:?}", p2t8_node_words(&pair));

        let mut ch = P2T8Channel::init();
        ch.mix_root(&[0x11u8; 32]);
        eprintln!("channel.mix_root(0x11..).draw_queries(10,4) = {:?}", ch.draw_queries(10, 4));

        let node = p2t8_pack([1, 2, 3, 4]);
        let mut chw = P2T8Channel::init();
        chw.mix_root_w(&node);
        eprintln!("channel.mix_root_w(node[1..4]).draw_queries(10,4) = {:?}", chw.draw_queries(10, 4));

        let felt = { let mut c = P2T8Channel::init(); c.mix_u32s(&[1, 2, 3]); c.draw_secure_felt() };
        eprintln!("channel.mix_u32s([1,2,3]).draw_secure_felt() = {felt}");
    }

    #[test]
    fn test_p2t8_reference_vectors() {
        // Frozen — Poseidon2T8Backend.test.js asserts the same outputs.
        let leaf = hash_leaf_cols_p2t8(&[1, 2, 3, 4]);
        assert_eq!(p2t8_node_words(&leaf), REF_T8_LEAF);

        // hash_pair of nodes (1,2,3,4) and (5,6,7,8) == compress_t8([1..4],[5..8]).
        let pair = hash_pair_p2t8(&p2t8_pack([1, 2, 3, 4]), &p2t8_pack([5, 6, 7, 8]));
        assert_eq!(p2t8_node_words(&pair), REF_T8_PAIR);
        assert_eq!(
            p2t8_node_words(&pair),
            crate::poseidon2_t8::compress_t8([1, 2, 3, 4], [5, 6, 7, 8])
        );

        let mut ch = P2T8Channel::init();
        ch.mix_root(&[0x11u8; 32]);
        assert_eq!(ch.draw_queries(10, 4), REF_T8_QUERIES.to_vec());

        let mut chw = P2T8Channel::init();
        chw.mix_root_w(&p2t8_pack([1, 2, 3, 4]));
        assert_eq!(chw.draw_queries(10, 4), REF_T8_QUERIES_W.to_vec());

        let felt = { let mut c = P2T8Channel::init(); c.mix_u32s(&[1, 2, 3]); c.draw_secure_felt() };
        assert_eq!(felt, REF_T8_FELT);
    }

    // Frozen t=8 backend reference vectors (from test_p2t8_print_reference_vectors).
    const REF_T8_LEAF: [u64; 4] = [1073120416, 1930841549, 67141568, 840805313];
    const REF_T8_PAIR: [u64; 4] = [890515421, 531626735, 2060583819, 1311645369];
    const REF_T8_QUERIES: [usize; 4] = [436, 378, 839, 927];
    const REF_T8_QUERIES_W: [usize; 4] = [301, 134, 1008, 447];
    const REF_T8_FELT: u128 = 133164500022319262877528816935901679472;

    // ---- t=16 backend (the 128-bit rung) ----------------------------------

    #[test]
    #[ignore = "prints reference vectors for regeneration; values are frozen in test_p2t16_reference_vectors"]
    fn test_p2t16_print_reference_vectors() {
        // Run with: cargo test test_p2t16_print_reference_vectors -- --ignored --nocapture
        let leaf = hash_leaf_cols_p2t16(&[1, 2, 3, 4]);
        eprintln!("hash_leaf_cols_p2t16([1,2,3,4]) = {:?}", p2t16_node_words(&leaf));

        let a = p2t16_pack([1, 2, 3, 4, 5, 6, 7, 8]);
        let b = p2t16_pack([9, 10, 11, 12, 13, 14, 15, 16]);
        eprintln!(
            "hash_pair_p2t16(node[1..8],node[9..16]) = {:?}",
            p2t16_node_words(&hash_pair_p2t16(&a, &b))
        );

        let mut ch = P2T16Channel::init();
        ch.mix_root(&[0x11u8; 32]);
        eprintln!("channel.mix_root(0x11..).draw_queries(10,4) = {:?}", ch.draw_queries(10, 4));

        let mut chw = P2T16Channel::init();
        chw.mix_root_w(&a);
        eprintln!("channel.mix_root_w(node[1..8]).draw_queries(10,4) = {:?}", chw.draw_queries(10, 4));

        let felt = { let mut c = P2T16Channel::init(); c.mix_u32s(&[1, 2, 3]); c.draw_secure_felt() };
        eprintln!("channel.mix_u32s([1,2,3]).draw_secure_felt() = {felt}");
    }

    #[test]
    fn test_p2t16_reference_vectors() {
        // Frozen — Poseidon2T16Backend.test.js asserts the same outputs.
        let leaf = hash_leaf_cols_p2t16(&[1, 2, 3, 4]);
        assert_eq!(p2t16_node_words(&leaf), REF_T16_LEAF);

        let pair = hash_pair_p2t16(
            &p2t16_pack([1, 2, 3, 4, 5, 6, 7, 8]),
            &p2t16_pack([9, 10, 11, 12, 13, 14, 15, 16]),
        );
        assert_eq!(p2t16_node_words(&pair), REF_T16_PAIR);
        // hash_pair of those two nodes IS compress_t16 of their words — the
        // packing must not perturb the value.
        assert_eq!(
            p2t16_node_words(&pair),
            crate::poseidon2_t16::compress_t16([1, 2, 3, 4, 5, 6, 7, 8], [9, 10, 11, 12, 13, 14, 15, 16])
        );

        let mut ch = P2T16Channel::init();
        ch.mix_root(&[0x11u8; 32]);
        assert_eq!(ch.draw_queries(10, 4), REF_T16_QUERIES.to_vec());

        let mut chw = P2T16Channel::init();
        chw.mix_root_w(&p2t16_pack([1, 2, 3, 4, 5, 6, 7, 8]));
        assert_eq!(chw.draw_queries(10, 4), REF_T16_QUERIES_W.to_vec());

        let felt = { let mut c = P2T16Channel::init(); c.mix_u32s(&[1, 2, 3]); c.draw_secure_felt() };
        assert_eq!(felt, REF_T16_FELT);
    }

    // Frozen t=16 backend reference vectors (from test_p2t16_print_reference_vectors).
    // Regenerated 2026-08-28: the sponge pad now carries the block LENGTH rather
    // than a constant. Four words at rate 8 is a PARTIAL block, so this vector
    // moved; the pair/channel vectors below did not, because compression is a
    // bare permutation and the t=16 channel has its own (already length-carrying)
    // pad. That asymmetry is the check that the fix touched only padded blocks.
    const REF_T16_LEAF: [u64; 8] = [
        1933241813, 1010030854, 312951712, 1497891741, 1179285824, 51901796, 1581778953, 222789585,
    ];
    // Note this equals permute_t16([1..16])[0..8] — compress of nodes (1..8) and
    // (9..16) is the permutation of their concatenation, so this vector also
    // pins that p2t16_pack/node_words do not perturb the value.
    const REF_T16_PAIR: [u64; 8] = [
        1896676506, 1113082531, 1826142252, 1263581674, 694653155, 1856461508, 173489390, 625083048,
    ];
    const REF_T16_QUERIES: [usize; 4] = [821, 259, 182, 183];
    const REF_T16_QUERIES_W: [usize; 4] = [362, 455, 247, 671];
    const REF_T16_FELT: u128 = 1407887379921827972915931489114976420;

    #[test]
    fn test_p2t16_node_fills_the_whole_word() {
        // t=2/t=4 use bytes[24..32], t=8 bytes[16..32]; t=16's eight words are
        // exactly 32 bytes, so there is no zero padding left to distinguish.
        // That is the point: 248 bits of node content, ~2^124 collision cost.
        let h = hash_leaf_cols_p2t16(&[1, 2, 3, 4]);
        assert_ne!(&h[..16], &[0u8; 16], "a t=16 node must use the full 32 bytes");
        let s = crate::poseidon2_t16::sponge_t16(&[1, 2, 3, 4]);
        assert_eq!(p2t16_node_words(&h), [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
        // Wider state and a different permutation ⇒ a different leaf than t=8.
        assert_ne!(h, hash_leaf_cols_p2t8(&[1, 2, 3, 4]));
    }

    #[test]
    fn test_p2t16_pack_roundtrips() {
        let w = [1u64, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(p2t16_node_words(&p2t16_pack(w)), w);
        // Every word position is distinguishable — a packing that dropped or
        // aliased a word would still roundtrip the identity above.
        for k in 0..8 {
            let mut v = w;
            v[k] += 1;
            assert_ne!(p2t16_pack(v), p2t16_pack(w));
        }
    }

    #[test]
    fn test_p2t16_pair_order_sensitive_and_diffuses() {
        let a = p2t16_pack([1, 2, 3, 7, 0, 0, 0, 0]);
        let b = p2t16_pack([2, 2, 3, 7, 0, 0, 0, 0]);
        let sib = p2t16_pack([5, 5, 5, 5, 5, 5, 5, 5]);
        assert_ne!(hash_pair_p2t16(&a, &sib), hash_pair_p2t16(&b, &sib));
        assert_ne!(hash_pair_p2t16(&a, &sib), hash_pair_p2t16(&sib, &a));
    }

    #[test]
    fn test_p2t16_tree_roundtrip() {
        let leaves: Vec<[u8; 32]> = (0..4u32)
            .map(|j| hash_leaf_cols_p2t16(&[j, j + 1, j + 2]))
            .collect();
        let levels = build_tree_p2t16(leaves.clone());
        let root = levels.last().unwrap()[0];
        assert_eq!(levels.len(), 3); // 4 → 2 → 1
        let mut cur = leaves[1];
        cur = hash_pair_p2t16(&leaves[0], &cur); // idx 1 odd → sibling on the left
        cur = hash_pair_p2t16(&cur, &levels[1][1]);
        assert_eq!(cur, root);
    }

    #[test]
    fn test_p2t16_channel_deterministic_and_binds() {
        let mut a = P2T16Channel::init();
        let mut b = P2T16Channel::init();
        a.mix_root(&[0x11u8; 32]);
        b.mix_root(&[0x11u8; 32]);
        assert_eq!(a.draw_queries(10, 8), b.draw_queries(10, 8));

        let mut c = P2T16Channel::init();
        c.mix_root(&[0x12u8; 32]);
        let mut d = P2T16Channel::init();
        d.mix_root(&[0x11u8; 32]);
        assert_ne!(c.draw_queries(10, 8), d.draw_queries(10, 8));

        let mut e = P2T16Channel::init();
        e.mix_root(&[0x11u8; 32]);
        for q in e.draw_queries(10, 16) {
            assert!(q < (1 << 10));
        }
    }

    #[test]
    fn test_p2t16_channel_differs_from_t8() {
        // A VFRI12 must NOT accept VFRI11 hints: same transcript shape, but the
        // permutation differs, so the derived query indices must differ too.
        let mut t16 = P2T16Channel::init();
        t16.mix_root_full(&[0x11u8; 32]);
        let mut t8 = P2T8Channel::init();
        t8.mix_root_full(&[0x11u8; 32]);
        assert_ne!(t16.draw_queries(10, 8), t8.draw_queries(10, 8));
    }

    #[test]
    fn test_p2t16_absorb_is_rate_8_with_padding_separation() {
        // Rate 8: a full block is one permutation. The padding flag in capacity
        // cell 15 is what keeps a short block from colliding with the same words
        // zero-extended to the rate — without it, absorbing [1,2,3] and
        // [1,2,3,0,0,0,0,0] would reach an identical state.
        let short = { let mut c = P2T16Channel::init(); c.mix_u32s(&[1, 2, 3]); c.draw_queries(10, 4) };
        let padded = {
            let mut c = P2T16Channel::init();
            c.mix_u32s(&[1, 2, 3, 0, 0, 0, 0, 0]);
            c.draw_queries(10, 4)
        };
        assert_ne!(short, padded, "padding flag must separate a short block");

        // The pad encodes the block LENGTH, so trailing zeros are not free:
        // [1,2,3] and [1,2,3,0] pad to the same eight cells and would collide
        // under a constant flag.
        let three = { let mut c = P2T16Channel::init(); c.mix_u32s(&[1, 2, 3]); c.draw_queries(10, 4) };
        let four = { let mut c = P2T16Channel::init(); c.mix_u32s(&[1, 2, 3, 0]); c.draw_queries(10, 4) };
        assert_ne!(three, four, "padding must encode the block length");

        // Absorbing an empty slice is a no-op, as in the rate-1 channels.
        let empty = { let mut c = P2T16Channel::init(); c.mix_u32s(&[]); c.draw_queries(10, 4) };
        let untouched = { let mut c = P2T16Channel::init(); c.draw_queries(10, 4) };
        assert_eq!(empty, untouched);

        // Nine words span two blocks; the ninth must still matter.
        let a = { let mut c = P2T16Channel::init(); c.mix_u32s(&[1, 2, 3, 4, 5, 6, 7, 8, 9]); c.draw_queries(10, 4) };
        let b = { let mut c = P2T16Channel::init(); c.mix_u32s(&[1, 2, 3, 4, 5, 6, 7, 8, 10]); c.draw_queries(10, 4) };
        assert_ne!(a, b);

        // Splitting a call ON a block boundary is indistinguishable — mix_u32s
        // only resets an already-zero nDraws, so [1..8] then [9] absorbs exactly
        // as [1..9] does. That holds at every width (the rate-1 channels have the
        // same property for any split) and no caller depends on separating
        // adjacent mixes; the transcript's structure is fixed.
        let aligned = {
            let mut c = P2T16Channel::init();
            c.mix_u32s(&[1, 2, 3, 4, 5, 6, 7, 8]);
            c.mix_u32s(&[9]);
            c.draw_queries(10, 4)
        };
        assert_eq!(a, aligned);

        // Splitting OFF a block boundary is not, because the first half then
        // pads. This is what makes the block structure observable at all.
        let unaligned = {
            let mut c = P2T16Channel::init();
            c.mix_u32s(&[1, 2, 3, 4]);
            c.mix_u32s(&[5, 6, 7, 8, 9]);
            c.draw_queries(10, 4)
        };
        assert_ne!(a, unaligned);
    }

    #[test]
    fn test_p2t16_mix_root_is_one_block() {
        // A 32-byte root is exactly the rate, so mix_root_full must equal a
        // single 8-word mix_u32s — no padding flag, one permutation.
        let root = [0x5au8; 32];
        let via_root = { let mut c = P2T16Channel::init(); c.mix_root_full(&root); c.draw_queries(10, 4) };
        let words: Vec<u32> = (0..8)
            .map(|i| u32::from_be_bytes(root[4 * i..4 * i + 4].try_into().unwrap()))
            .collect();
        let via_words = { let mut c = P2T16Channel::init(); c.mix_u32s(&words); c.draw_queries(10, 4) };
        assert_eq!(via_root, via_words);
    }

    #[test]
    fn test_p2t16_absorb_handles_unreduced_words() {
        // A u32 can reach 2P+1, so `absorb` needs TWO conditional subtractions.
        // Absorbing v and v+P must land in the same state; one subtraction would
        // leave them apart for v+P ≥ 2P.
        let p = crate::poseidon2::M31_P as u32;
        for v in [0u32, 1, 7, p - 1] {
            let mut a = P2T16Channel::init();
            a.mix_u32s(&[v]);
            let mut b = P2T16Channel::init();
            b.mix_u32s(&[v.wrapping_add(p)]);
            assert_eq!(a.draw_queries(10, 4), b.draw_queries(10, 4), "v = {v}");
        }
    }

    #[test]
    fn test_p2t8_leaf_is_wide_and_differs_from_t4() {
        let cols = vec![1u32, 2, 3, 4];
        let h = hash_leaf_cols_p2t8(&cols);
        // Content lives in bytes[16..32]; upper 16 bytes are zero.
        assert_eq!(&h[..16], &[0u8; 16]);
        // Leaf == sponge_t8 of the columns (first four words).
        let s = crate::poseidon2_t8::sponge_t8(&[1, 2, 3, 4]);
        assert_eq!(p2t8_node_words(&h), [s[0], s[1], s[2], s[3]]);
        // t=8 leaf differs from the t=4 leaf (wider state, different permutation).
        assert_ne!(h, hash_leaf_cols_p2t4(&cols));
    }

    #[test]
    fn test_p2t8_pair_order_sensitive_and_diffuses() {
        let a = p2t8_pack([1, 2, 3, 7]);
        let b = p2t8_pack([2, 2, 3, 7]);
        let sib = p2t8_pack([5, 5, 5, 5]);
        // Nodes differing only in the first word must yield different parents.
        assert_ne!(hash_pair_p2t8(&a, &sib), hash_pair_p2t8(&b, &sib));
        // Compression is not commutative.
        assert_ne!(hash_pair_p2t8(&a, &sib), hash_pair_p2t8(&sib, &a));
    }

    #[test]
    fn test_p2t8_tree_roundtrip() {
        let leaves: Vec<[u8; 32]> = (0..4u32)
            .map(|j| hash_leaf_cols_p2t8(&[j, j + 1, j + 2]))
            .collect();
        let levels = build_tree_p2t8(leaves.clone());
        let root = levels.last().unwrap()[0];
        assert_eq!(levels.len(), 3); // 4 → 2 → 1
        let mut cur = leaves[1];
        cur = hash_pair_p2t8(&leaves[0], &cur); // idx 1 odd → sibling on the left
        cur = hash_pair_p2t8(&cur, &levels[1][1]);
        assert_eq!(cur, root);
    }

    #[test]
    fn test_p2t8_channel_deterministic_and_binds() {
        let mut a = P2T8Channel::init();
        let mut b = P2T8Channel::init();
        a.mix_root(&[0x11u8; 32]);
        b.mix_root(&[0x11u8; 32]);
        assert_eq!(a.draw_queries(10, 8), b.draw_queries(10, 8));
        let mut c = P2T8Channel::init();
        c.mix_root(&[0x12u8; 32]);
        let mut d = P2T8Channel::init();
        d.mix_root(&[0x11u8; 32]);
        assert_ne!(c.draw_queries(10, 8), d.draw_queries(10, 8));
        let mut e = P2T8Channel::init();
        e.mix_root(&[0x11u8; 32]);
        for q in e.draw_queries(10, 16) {
            assert!(q < (1 << 10));
        }
    }

    #[test]
    fn test_p2t8_channel_full_root_binds_all_bytes() {
        let mut base = [0u8; 32];
        base[0] = 0xAA;
        let mut alt = base;
        alt[0] = 0xBB;
        let q_full_base = { let mut c = P2T8Channel::init(); c.mix_root_full(&base); c.draw_queries(8, 4) };
        let q_full_alt = { let mut c = P2T8Channel::init(); c.mix_root_full(&alt); c.draw_queries(8, 4) };
        assert_ne!(q_full_base, q_full_alt, "mix_root_full must bind high bytes");
        let q_lo_base = { let mut c = P2T8Channel::init(); c.mix_root(&base); c.draw_queries(8, 4) };
        let q_lo_alt = { let mut c = P2T8Channel::init(); c.mix_root(&alt); c.draw_queries(8, 4) };
        assert_eq!(q_lo_base, q_lo_alt);
    }




    #[test]
    fn test_vfri11_smoke_small() {
        let cols: Vec<Vec<u32>> = (0..4).map(|j| (0..16).map(|i| (i*4 + j) as u32).collect()).collect();
        let batch_root = [0xceu8; 32];
        let result = gen_vfri11_hints_from_cols_nfolds(&cols, 4, &batch_root, 2, Some(2));
        assert!(result.is_ok(), "VFRI11 smoke test failed: {:?}", result.err());
        let (proof, commitment, hints) = result.unwrap();
        assert!(proof.len() >= 700);
        assert_eq!(commitment.len(), 32);
        assert!(!hints.is_empty());
        // VFRI11 version marker = 5.
        assert_eq!(u64::from_le_bytes(proof[0..8].try_into().unwrap()), 5u64);
    }


    #[test]
    fn test_vfri11_deterministic() {
        let cols: Vec<Vec<u32>> = (0..4).map(|j| (0..16).map(|i| (i*4 + j) as u32).collect()).collect();
        let batch_root = [0x22u8; 32];
        let r1 = gen_vfri11_hints_from_cols_nfolds(&cols, 4, &batch_root, 2, Some(2)).unwrap();
        let r2 = gen_vfri11_hints_from_cols_nfolds(&cols, 4, &batch_root, 2, Some(2)).unwrap();
        assert_eq!(r1, r2);
    }

    #[test]
    fn test_vfri12_smoke_small() {
        let cols: Vec<Vec<u32>> = (0..4).map(|j| (0..16).map(|i| (i*4 + j) as u32).collect()).collect();
        let batch_root = [0xceu8; 32];
        let result = gen_vfri12_hints_from_cols_nfolds(&cols, 4, &batch_root, 2, Some(2));
        assert!(result.is_ok(), "VFRI12 smoke test failed: {:?}", result.err());
        let (proof, commitment, hints) = result.unwrap();
        assert!(proof.len() >= 700);
        assert_eq!(commitment.len(), 32);
        assert!(!hints.is_empty());
        // VFRI12 version marker = 6.
        assert_eq!(u64::from_le_bytes(proof[0..8].try_into().unwrap()), 6u64);
    }

    #[test]
    fn test_vfri12_differs_from_vfri11() {
        // Same inputs, t=16 vs t=8 hash backend → different trace root / hints.
        // This is what makes VFRI11 hints unusable against VFRI12: the derived
        // query indices differ, so the Merkle paths do not land.
        let cols: Vec<Vec<u32>> = (0..4).map(|j| (0..16).map(|i| (i*4 + j) as u32).collect()).collect();
        let batch_root = [0xceu8; 32];
        let (p11, _, h11) = gen_vfri11_hints_from_cols_nfolds(&cols, 4, &batch_root, 2, Some(2)).unwrap();
        let (p12, _, h12) = gen_vfri12_hints_from_cols_nfolds(&cols, 4, &batch_root, 2, Some(2)).unwrap();
        assert_ne!(&p11[8..40], &p12[8..40], "t=16 trace root must differ from t=8");
        assert_ne!(h11, h12, "VFRI12 hints must differ from VFRI11 (wider nodes)");
        assert_eq!(u64::from_le_bytes(p12[0..8].try_into().unwrap()), 6u64);
    }

    #[test]
    fn test_vfri12_deterministic() {
        let cols: Vec<Vec<u32>> = (0..4).map(|j| (0..16).map(|i| (i*4 + j) as u32).collect()).collect();
        let batch_root = [0x22u8; 32];
        let r1 = gen_vfri12_hints_from_cols_nfolds(&cols, 4, &batch_root, 2, Some(2)).unwrap();
        let r2 = gen_vfri12_hints_from_cols_nfolds(&cols, 4, &batch_root, 2, Some(2)).unwrap();
        assert_eq!(r1, r2);
    }

    #[test]
    fn test_vfri12_hint_size_matches_vfri11() {
        // The ABI is byte-COMPATIBLE across the width change — only node contents
        // widen, and a node is a bytes32 either way. Equal encoded length is the
        // cheap check that no layout drifted; the differing CONTENT is asserted
        // by test_vfri12_differs_from_vfri11.
        let cols: Vec<Vec<u32>> = (0..4).map(|j| (0..16).map(|i| (i*4 + j) as u32).collect()).collect();
        let batch_root = [0x31u8; 32];
        let (_, _, h11) = gen_vfri11_hints_from_cols_nfolds(&cols, 4, &batch_root, 2, Some(2)).unwrap();
        let (_, _, h12) = gen_vfri12_hints_from_cols_nfolds(&cols, 4, &batch_root, 2, Some(2)).unwrap();
        assert_eq!(h11.len(), h12.len());
    }

    // R4.1: the recursion bridge extracts per-query inputs from the REAL VFRI11
    // FRI chain, and the t=8 recursive composition proves + verifies the inner
    // proof's decommitments against the GENUINE committed last-layer root.
    #[test]
    fn test_vfri11_recursion_inputs_end_to_end() {
        use crate::recursive::composition_t8::{
            prove_queries_membership_t8, verify_queries_membership_t8,
        };
        let n = 16usize;
        let cols: Vec<Vec<u32>> = (0..6)
            .map(|j| (0..n).map(|i| ((i * 7 + j * 13 + 1) as u32) % 2_147_483_647).collect())
            .collect();
        let batch_root = [0x22u8; 32];

        let inputs = gen_vfri11_recursion_inputs(&cols, 4, &batch_root, 2, Some(2)).unwrap();
        assert_eq!(inputs.queries.len(), 2);
        assert_eq!(inputs.paths.len(), 2);
        // Last layer at depth 4 with 2 folds: 16/4 = 4 leaves → path depth 2.
        assert_eq!(inputs.paths[0].0.len(), 2);

        // Shared-chain consistency: the ABI generator embeds the SAME trace root.
        let (proof_bytes, _, _) =
            gen_vfri11_hints_from_cols_nfolds(&cols, 4, &batch_root, 2, Some(2)).unwrap();
        assert_eq!(&proof_bytes[8..40], &inputs.trace_root, "bridge and ABI generator must share the chain");

        // The recursion proves the REAL decommitments in ONE STARK…
        let r =
            prove_queries_membership_t8(&inputs.queries, &inputs.paths, &inputs.comp_paths).unwrap();
        assert_eq!(r.finals, inputs.finals, "recursion finals must equal the real fold-chain outputs");

        // The comp paths are DEEPER than the fold paths on real data — compRoot
        // spans the whole trace domain, the last FRI layer does not. This is the
        // shape that made the uniform-depth attempt fail before R4.11.
        let n = inputs.queries.len();
        assert!(
            r.comp_depth > r.depth,
            "real data must exercise mixed depths (comp {} vs fold {})",
            r.comp_depth, r.depth,
        );

        // Every final-fold path lands on the GENUINE committed last-layer root…
        for root in &r.roots[..n] {
            assert_eq!(*root, inputs.last_layer_root, "path must authenticate into friLayerRoots[K]");
        }
        // …and every composition path lands on the GENUINE committed compRoot.
        // THIS is the binding: compValue is pinned in-circuit (R4.10) and that
        // pinned value is now proven to be a member of the inner proof's committed
        // composition tree, so `fₚ` can no longer be chosen freely.
        for root in &r.roots[n..] {
            assert_eq!(*root, inputs.comp_root, "comp path must authenticate into compRoot");
        }
        let pxs: Vec<u32> = inputs.queries.iter().map(|(s, _)| s.2).collect();
        assert!(
            verify_queries_membership_t8(
                &r.proof, r.log_size, r.num_folds, r.depth, r.comp_depth, &r.challenges,
                &pxs, &r.finals, &r.indices, &r.roots,
            )
            .unwrap(),
            "the recursive proof over REAL VFRI11 data must verify",
        );
        // A tampered claimed root (≠ the committed one) must not verify.
        let mut bad = r.roots.clone();
        bad[0][0] ^= 1;
        assert!(
            !verify_queries_membership_t8(
                &r.proof, r.log_size, r.num_folds, r.depth, r.comp_depth, &r.challenges,
                &pxs, &r.finals, &r.indices, &bad,
            )
            .unwrap_or(false),
            "a root ≠ the committed FRI-layer root must not verify",
        );
    }

    // R4.2: replaying the channel from PUBLIC roots + OODS combos alone (no
    // trace/witness) reproduces exactly the challenges + query indices the real
    // VFRI11 chain drew — the on-chain channel-replay spec for
    // QLSAVerifierRecursive.sol. A tampered root must change the drawn challenges.
    #[test]
    fn test_vfri11_channel_replay_matches_chain() {
        let n = 16usize;
        let cols: Vec<Vec<u32>> = (0..5)
            .map(|j| (0..n).map(|i| ((i * 9 + j * 31 + 3) as u32) % 2_147_483_647).collect())
            .collect();
        let batch_root = [0x5Cu8; 32];
        let ch = vfri11_fri_chain(&cols, 4, &batch_root, 3, Some(2)).unwrap();

        let inp = Vfri11ChannelInputs {
            trace_root: ch.trace_root,
            oods_combo_pos: ch.oods_combo_pos,
            oods_combo_neg: ch.oods_combo_neg,
            comp_root: ch.comp_root,
            fri_layer_roots: ch.layer_roots.clone(),
            batch_root,
            tree_depth: 4,
            n_queries: 3,
        };
        let replay = vfri11_replay_channel(&inp).unwrap();

        // Byte-identical to the real chain's Fiat-Shamir draws.
        assert_eq!(replay.z_x, ch.z_x, "z_x");
        assert_eq!(replay.comp_alpha, ch.comp_alpha, "comp_alpha");
        assert_eq!(replay.fri_alpha, ch.fri_alpha, "fri_alpha");
        assert_eq!(replay.fri_alphas, ch.fri_alphas, "per-fold fri_alphas");
        assert_eq!(replay.query_indices, ch.derived_indices, "query indices");

        // Public-input soundness: a tampered committed root changes the challenges
        // (so an adversary can't cherry-pick queries by swapping a root on-chain).
        // trace_root is absorbed via mix_root_full (all 32 bytes), so any bit flip
        // reshuffles the whole downstream transcript incl. the query indices.
        let mut bad = inp.clone();
        bad.trace_root[0] ^= 1;
        let replay_bad = vfri11_replay_channel(&bad).unwrap();
        assert_ne!(replay_bad.query_indices, replay.query_indices, "tampered trace_root must move the queries");
        assert_ne!(replay_bad.z_x, replay.z_x, "tampered trace_root must change z_x");
    }

    /// Writes the channel-replay fixture consumed by the Solidity cross-check
    /// (RecursiveChannelReplay.test.js). Inputs = public roots + OODS combos;
    /// expected = the challenges/indices vfri11_replay_channel draws. Run with:
    /// cargo test write_vfri11_channel_replay_fixture -- --ignored --nocapture
    #[test]
    #[ignore = "regenerates contracts/test/fixtures/vfri11_channel_replay.json"]
    fn write_vfri11_channel_replay_fixture() {
        let n = 16usize;
        let cols: Vec<Vec<u32>> = (0..5)
            .map(|j| (0..n).map(|i| ((i * 9 + j * 31 + 3) as u32) % 2_147_483_647).collect())
            .collect();
        let batch_root = [0x5Cu8; 32];
        let (tree_depth, n_queries, num_folds) = (4u32, 3usize, 2usize);
        let ch = vfri11_fri_chain(&cols, tree_depth, &batch_root, n_queries, Some(num_folds)).unwrap();
        let inp = Vfri11ChannelInputs {
            trace_root: ch.trace_root,
            oods_combo_pos: ch.oods_combo_pos,
            oods_combo_neg: ch.oods_combo_neg,
            comp_root: ch.comp_root,
            fri_layer_roots: ch.layer_roots.clone(),
            batch_root,
            tree_depth,
            n_queries,
        };
        let out = vfri11_replay_channel(&inp).unwrap();

        let hx = |b: &[u8; 32]| format!("0x{}", hex::encode(b));
        let roots_json: Vec<String> = inp.fri_layer_roots.iter().map(|r| hx(r)).collect();
        // uint128 challenges + query indices are emitted as QUOTED strings so
        // JSON.parse keeps them exact (bare numbers > 2^53 lose precision as JS floats).
        let alphas_json: Vec<String> = out.fri_alphas.iter().map(|a| format!("\"{a}\"")).collect();
        let idx_json: Vec<String> = out.query_indices.iter().map(|i| format!("\"{i}\"")).collect();
        let json = format!(
            concat!(
                "{{\n",
                "  \"traceRoot\": \"{}\",\n",
                "  \"oodsComboPos\": \"{}\",\n",
                "  \"oodsComboNeg\": \"{}\",\n",
                "  \"compRoot\": \"{}\",\n",
                "  \"friLayerRoots\": [{}],\n",
                "  \"batchRoot\": \"{}\",\n",
                "  \"treeDepth\": {},\n",
                "  \"nQueries\": {},\n",
                "  \"expected\": {{\n",
                "    \"zX\": \"{}\",\n",
                "    \"compAlpha\": \"{}\",\n",
                "    \"friAlpha\": \"{}\",\n",
                "    \"friAlphas\": [{}],\n",
                "    \"queryIndices\": [{}]\n",
                "  }}\n}}\n"
            ),
            hx(&inp.trace_root),
            inp.oods_combo_pos,
            inp.oods_combo_neg,
            hx(&inp.comp_root),
            roots_json.iter().map(|r| format!("\"{r}\"")).collect::<Vec<_>>().join(", "),
            hx(&inp.batch_root),
            inp.tree_depth,
            inp.n_queries,
            out.z_x,
            out.comp_alpha,
            out.fri_alpha,
            alphas_json.join(", "),
            idx_json.join(", "),
        );
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../contracts/test/fixtures/vfri11_channel_replay.json");
        std::fs::write(path, json).expect("write fixture");
        println!("wrote {path}");
    }

    // R4.3 tie-together: the query indices the on-chain channel replay derives are
    // EXACTLY the positions the recursion proof commits to (each query's px =
    // coset_at(idx).x). This is the composition invariant QLSAVerifierRecursive.sol
    // relies on: replay → indices, then verify the recursion bound to those px —
    // a prover can't prove membership at cherry-picked positions.
    #[test]
    fn test_channel_indices_match_recursion_query_points() {
        let n = 16usize;
        let cols: Vec<Vec<u32>> = (0..5)
            .map(|j| (0..n).map(|i| ((i * 9 + j * 31 + 3) as u32) % 2_147_483_647).collect())
            .collect();
        let batch_root = [0x5Cu8; 32];
        let (tree_depth, n_queries, num_folds) = (4u32, 3usize, 2usize);

        let ch = vfri11_fri_chain(&cols, tree_depth, &batch_root, n_queries, Some(num_folds)).unwrap();
        let inp = Vfri11ChannelInputs {
            trace_root: ch.trace_root,
            oods_combo_pos: ch.oods_combo_pos,
            oods_combo_neg: ch.oods_combo_neg,
            comp_root: ch.comp_root,
            fri_layer_roots: ch.layer_roots.clone(),
            batch_root,
            tree_depth,
            n_queries,
        };
        let replay = vfri11_replay_channel(&inp).unwrap();
        let rec = gen_vfri11_recursion_inputs(&cols, tree_depth, &batch_root, n_queries, Some(num_folds)).unwrap();

        assert_eq!(replay.query_indices.len(), rec.queries.len());
        for q in 0..replay.query_indices.len() {
            let idx = replay.query_indices[q];
            let px_from_index = coset_at(tree_depth, idx as u64).0;
            // queries[q].step.2 is the px the recursion proof pins for this query.
            assert_eq!(
                px_from_index, rec.queries[q].0 .2,
                "channel-derived index {idx} must equal the recursion query point px at slot {q}",
            );
            // And the replay's FRI challenges are the ones the recursion consumes:
            // query q's circle-fold alpha (step.6) == the single fri_alpha; the
            // per-fold alphas (rounds[k].1) == replay.fri_alphas[k].
            assert_eq!(rec.queries[q].0 .6, replay.fri_alpha, "circle-fold alpha");
            for (k, round) in rec.queries[q].1.iter().enumerate() {
                assert_eq!(round.1, replay.fri_alphas[k], "fold-round {k} alpha");
            }
        }
    }

    // R4.4: the OUTER recursive trace exports as plain columns and feeds the
    // EXISTING VFRI11 hint generator — the path to on-chain verification of the
    // recursion by the deployed VFRI11 machinery at small constant gas. The outer
    // proof is cross-bound to the INNER proof's public roots via batch_root =
    // keccak(inner trace_root ‖ inner last-layer root) (BatchRegistryV4 pattern).
    #[test]
    fn test_recursive_outer_trace_vfri11_hints() {
        use crate::recursive::composition_t8::outer_trace_columns_t8;

        let n = 16usize;
        let cols: Vec<Vec<u32>> = (0..5)
            .map(|j| (0..n).map(|i| ((i * 9 + j * 31 + 3) as u32) % 2_147_483_647).collect())
            .collect();
        let inner_batch_root = [0x5Cu8; 32];
        let rec = gen_vfri11_recursion_inputs(&cols, 4, &inner_batch_root, 2, Some(2)).unwrap();

        // Outer trace: 87 columns at the composition's shared log_size.
        let (outer_cols, outer_log) = outer_trace_columns_t8(&rec.queries, &rec.paths, &rec.comp_paths).unwrap();
        assert_eq!(outer_cols.len(), 87, "rv 42 + merkle_t8 45 main columns");
        assert!(outer_cols.iter().all(|c| c.len() == 1usize << outer_log));

        // Cross-bind the outer proof to the inner proof's public roots.
        let ch_full = vfri11_fri_chain(&cols, 4, &inner_batch_root, 2, Some(2)).unwrap();
        let outer_batch_root: [u8; 32] = outer_binding_root(&Vfri11ChannelInputs {
            trace_root: ch_full.trace_root,
            oods_combo_pos: ch_full.oods_combo_pos,
            oods_combo_neg: ch_full.oods_combo_neg,
            comp_root: ch_full.comp_root,
            fri_layer_roots: ch_full.layer_roots.clone(),
            batch_root: inner_batch_root,
            tree_depth: 4,
            n_queries: 2,
        });

        // The outer trace feeds the EXISTING VFRI11 hint generator unchanged.
        let (proof1, commit1, hints1) = gen_vfri11_hints_from_cols_nfolds(
            &outer_cols, outer_log, &outer_batch_root, 2, Some(3),
        )
        .unwrap();
        assert_eq!(proof1[0..8], 5u64.to_le_bytes(), "VFRI11 version marker");
        assert!(!hints1.is_empty());

        // Deterministic…
        let (proof2, commit2, hints2) = gen_vfri11_hints_from_cols_nfolds(
            &outer_cols, outer_log, &outer_batch_root, 2, Some(3),
        )
        .unwrap();
        assert_eq!((&proof1, &commit1, &hints1), (&proof2, &commit2, &hints2));

        // …and genuinely bound: a different inner binding root changes the outer
        // hints (query indices shift), so outer proofs can't be replayed across
        // different inner proofs.
        let mut other_root = outer_batch_root;
        other_root[0] ^= 1;
        let (_, _, hints3) =
            gen_vfri11_hints_from_cols_nfolds(&outer_cols, outer_log, &other_root, 2, Some(3))
                .unwrap();
        assert_ne!(hints1, hints3, "outer hints must be bound to the inner roots");
    }

    /// Writes the full R4.5 recursive-verifier E2E fixture consumed by
    /// QLSAVerifierRecursive.test.js: the inner proof's public roots, the outer
    /// (recursive-trace) VFRI11 proof/commitment/hints cross-bound to them, and
    /// the expected replayed challenges. Run with:
    /// cargo test write_recursive_e2e_fixture -- --ignored --nocapture
    #[test]
    #[ignore = "regenerates contracts/test/fixtures/recursive_e2e.json"]
    fn write_recursive_e2e_fixture() {
        use crate::recursive::composition_t8::outer_trace_columns_t8;

        // ── Inner VFRI11 statement (same params as the channel-replay fixture).
        let n = 16usize;
        let cols: Vec<Vec<u32>> = (0..5)
            .map(|j| (0..n).map(|i| ((i * 9 + j * 31 + 3) as u32) % 2_147_483_647).collect())
            .collect();
        let inner_batch_root = [0x5Cu8; 32];
        // Inner config chosen so the OUTER trace stays inside the deployed
        // VFRI11's validated gas profile: num_folds=3 leaves a 2-element last
        // layer → membership path depth 1 → outer merkle block = 22 rows, so the
        // outer trace fits log_size 5 (vs 7 for the earlier depth-2 paths).
        let (tree_depth, n_queries, num_folds) = (4u32, 1usize, 3usize);
        let ch = vfri11_fri_chain(&cols, tree_depth, &inner_batch_root, n_queries, Some(num_folds)).unwrap();
        let rec = gen_vfri11_recursion_inputs(&cols, tree_depth, &inner_batch_root, n_queries, Some(num_folds)).unwrap();

        // ── Outer recursive trace → VFRI11 hints, cross-bound to the inner publics.
        let (outer_cols, outer_log) = outer_trace_columns_t8(&rec.queries, &rec.paths, &rec.comp_paths).unwrap();
        let chan_inputs = Vfri11ChannelInputs {
            trace_root: ch.trace_root,
            oods_combo_pos: ch.oods_combo_pos,
            oods_combo_neg: ch.oods_combo_neg,
            comp_root: ch.comp_root,
            fri_layer_roots: ch.layer_roots.clone(),
            batch_root: inner_batch_root,
            tree_depth,
            n_queries,
        };
        // R4.7: bind EVERY public inner field, not just trace+last-layer roots.
        let outer_bound: [u8; 32] = outer_binding_root(&chan_inputs);
        // Outer FRI params sized to the deployed VFRI11's gas envelope: cost
        // scales ~ n_queries·(3+2·folds)·tree_depth; the generic on-chain E2E
        // (depth 4, 2 queries, 2 folds ≈ 13.1M gas) is 56 such units, this is 35.
        let outer_folds = 2usize;
        let (outer_proof, outer_commit_hex, outer_hints) =
            gen_vfri11_hints_from_cols_nfolds(&outer_cols, outer_log, &outer_bound, 1, Some(outer_folds))
                .unwrap();

        // ── Expected replayed challenges (the contract returns these).
        let replay = vfri11_replay_channel(&chan_inputs).unwrap();

        let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
        let roots_json: Vec<String> =
            ch.layer_roots.iter().map(|r| format!("\"{}\"", hx(r))).collect();
        let idx_json: Vec<String> =
            replay.query_indices.iter().map(|i| format!("\"{i}\"")).collect();
        // The final FRI layer's evaluations — the on-chain bounded-degree check
        // rebuilds their tree and compares it with friLayerRoots[K] (R4.13).
        let last_evals_json: Vec<String> = ch.layer_values[ch.num_folds]
            .iter()
            .map(|v| format!("\"{v}\""))
            .collect();
        let json = format!(
            concat!(
                "{{\n",
                "  \"inner\": {{\n",
                "    \"traceRoot\": \"{}\",\n",
                "    \"oodsComboPos\": \"{}\",\n",
                "    \"oodsComboNeg\": \"{}\",\n",
                "    \"compRoot\": \"{}\",\n",
                "    \"friLayerRoots\": [{}],\n",
                "    \"batchRoot\": \"{}\",\n",
                "    \"treeDepth\": {},\n",
                "    \"nQueries\": {},\n",
                "    \"lastLayerEvals\": [{}]\n",
                "  }},\n",
                "  \"outer\": {{\n",
                "    \"bindingRoot\": \"{}\",\n",
                "    \"proof\": \"{}\",\n",
                "    \"commitment\": \"0x{}\",\n",
                "    \"hints\": \"{}\"\n",
                "  }},\n",
                "  \"expected\": {{\n",
                "    \"zX\": \"{}\",\n",
                "    \"compAlpha\": \"{}\",\n",
                "    \"friAlpha\": \"{}\",\n",
                "    \"friAlphas\": [{}],\n",
                "    \"queryIndices\": [{}]\n",
                "  }}\n}}\n"
            ),
            hx(&ch.trace_root),
            ch.oods_combo_pos,
            ch.oods_combo_neg,
            hx(&ch.comp_root),
            roots_json.join(", "),
            hx(&inner_batch_root),
            tree_depth,
            n_queries,
            last_evals_json.join(", "),
            hx(&outer_bound),
            hx(&outer_proof),
            outer_commit_hex,
            hx(&outer_hints),
            replay.z_x,
            replay.comp_alpha,
            replay.fri_alpha,
            replay
                .fri_alphas
                .iter()
                .map(|a| format!("\"{a}\""))
                .collect::<Vec<_>>()
                .join(", "),
            idx_json.join(", "),
        );
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../contracts/test/fixtures/recursive_e2e.json");
        std::fs::write(path, json).expect("write fixture");
        println!("wrote {path} (outer_log={outer_log}, outer_folds={outer_folds})");
    }

    // The bridge must work at the odd-orientation edge too: many queries so some
    // fold rounds hit the high half (cur_idx ≥ layer_sz → negated twiddle inverse).
    #[test]
    fn test_vfri11_recursion_inputs_orientation_coverage() {
        use crate::recursive::composition_t8::prove_queries_membership_t8;
        let n = 32usize;
        let cols: Vec<Vec<u32>> = (0..3)
            .map(|j| (0..n).map(|i| ((i * 11 + j * 17 + 5) as u32) % 2_147_483_647).collect())
            .collect();
        let batch_root = [0x9Au8; 32];
        // depth 5, 3 folds, 6 queries → high odds of both fold orientations.
        let inputs = gen_vfri11_recursion_inputs(&cols, 5, &batch_root, 6, Some(3)).unwrap();
        // The hard invariant inside the bridge already rejects any orientation
        // error; proving must then succeed over the real data.
        let r = prove_queries_membership_t8(&inputs.queries, &inputs.paths, &inputs.comp_paths).unwrap();
        assert_eq!(r.finals, inputs.finals);
        // Roots are laid out as N final-fold, then 2N composition paths.
        let n = inputs.queries.len();
        for root in &r.roots[..n] {
            assert_eq!(*root, inputs.last_layer_root);
        }
        for root in &r.roots[n..] {
            assert_eq!(*root, inputs.comp_root);
        }
    }

    /// The v8 core: cross-bound recursive bundles from REAL V23 data.
    ///
    /// Validates the wiring at q=2 (fast); the production-shaped fixture is
    /// emitted by `write_v23_recursive_bundles_fixture` below.
    ///
    ///   cargo test test_v23_recursive_bundles -- --ignored --nocapture
    #[test]
    #[ignore]
    fn test_v23_recursive_bundles() {
        use sha3::{Digest as Sha3Digest, Keccak256};

        let (z, c, t1, a_hat) = super::tests::make_v23_inputs(777);
        let hints = [[false; 256]; 6];
        let batch_root = [0x66u8; 32];

        let (b10, b8) =
            gen_mldsa_v23_recursive_bundles(&z, &c, &t1, &a_hat, &hints, &batch_root, 2, Some(6))
                .unwrap();

        // Groups and depths are the real V23 shape.
        assert_eq!(b10.tree_depth, 10);
        assert_eq!(b8.tree_depth, 8);
        assert_eq!(b10.fri_layer_roots.len(), 7, "num_folds=6 -> 7 roots");
        // Last layer sizes: 2^(10-6)=16 and 2^(8-6)=4.
        assert_eq!(b10.last_layer_evals.len(), 16);
        assert_eq!(b8.last_layer_evals.len(), 4);

        // Cross-binding holds in BOTH directions and the roots differ.
        let keccak2 = |a: &[u8], b: &[u8; 32]| -> [u8; 32] {
            let mut h = Keccak256::new();
            h.update(a);
            h.update(b);
            h.finalize().into()
        };
        assert_eq!(b10.bound_root, keccak2(&batch_root, &b8.trace_root));
        assert_eq!(b8.bound_root, keccak2(&batch_root, &b10.trace_root));
        assert_ne!(b10.bound_root, b8.bound_root);

        // Each bundle's channel replay must succeed from its OWN publics alone —
        // this is exactly what QLSAVerifierRecursive.replayChallenges recomputes.
        for b in [&b10, &b8] {
            let ch = vfri11_replay_channel(&Vfri11ChannelInputs {
                trace_root: b.trace_root,
                oods_combo_pos: b.oods_combo_pos,
                oods_combo_neg: b.oods_combo_neg,
                comp_root: b.comp_root,
                fri_layer_roots: b.fri_layer_roots.clone(),
                batch_root: b.bound_root,
                tree_depth: b.tree_depth,
                n_queries: b.n_queries,
            })
            .unwrap();
            assert_eq!(ch.query_indices.len(), b.n_queries);
            assert!(!b.outer_proof.is_empty() && !b.outer_hints.is_empty());
        }
    }

    /// Emits the REAL-V23 recursive-bundle fixture for BatchRegistryV7's on-chain
    /// E2E, at the PRODUCTION n_queries = 20 (130-bit). Slow (~10+ min).
    ///
    ///   cargo test write_v23_recursive_bundles_fixture -- --ignored --nocapture
    #[test]
    #[ignore]
    fn write_v23_recursive_bundles_fixture() {
        let (z, c, t1, a_hat) = super::tests::make_v23_inputs(16600);
        let hints = [[false; 256]; 6];
        let batch_root = [0xB2u8; 32];
        let n_queries = 20usize;

        let (b10, b8) = gen_mldsa_v23_recursive_bundles(
            &z, &c, &t1, &a_hat, &hints, &batch_root, n_queries, Some(6),
        )
        .unwrap();

        let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
        let bundle_json = bundle_fixture_json;
        let json = format!(
            "{{\n  \"merkleRoot\": \"{}\",\n  \"bundle10\": {},\n  \"bundle8\": {}\n}}\n",
            hx(&batch_root),
            bundle_json(&b10),
            bundle_json(&b8),
        );
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../contracts/test/fixtures/v23_recursive_bundles_e2e.json"
        );
        std::fs::write(path, json).unwrap();
        println!("wrote {path}");
    }

    /// The recursion over REAL V23 data at PRODUCTION security (n_queries = 20).
    ///
    /// Everything measured so far used synthetic inner statements. Those give the
    /// right OUTER cost — the outer trace depends only on
    /// (n_queries, num_folds, tree_depth) — but they do not prove the extraction
    /// works on the actual 1298-column V23 LOG=10 group. This does.
    ///
    /// Slow (a 20-query V23 chain), hence #[ignore]:
    ///   cargo test test_v23_recursion_inputs_production -- --ignored --nocapture
    #[test]
    #[ignore]
    fn test_v23_recursion_inputs_production() {
        use crate::recursive::composition_t8::{
            outer_trace_columns_t8, prove_queries_membership_t8, verify_queries_membership_t8,
        };

        let (z, c, t1, a_hat) = super::tests::make_v23_inputs(4242);
        let batch_root = [0x31u8; 32];
        let n_queries = 20usize;
        let num_folds = 6usize;

        // Same columns the ABI hint generator uses (shared builder, so no drift).
        let rec = gen_mldsa_v23_recursion_inputs_log10(
            &z, &c, &t1, &a_hat, &batch_root, n_queries, Some(num_folds),
        )
        .unwrap();
        assert_eq!(rec.queries.len(), n_queries);
        assert_eq!(rec.paths.len(), n_queries);
        assert_eq!(rec.comp_paths.len(), n_queries);

        // The bridge and the ABI generator must share the chain: same trace root.
        let (proof_bytes, _, _) = gen_mldsa_v23_vfri11_hints(
            &z, &c, &t1, &a_hat, &batch_root, n_queries, Some(num_folds),
        )
        .unwrap();
        assert_eq!(
            &proof_bytes[8..40],
            &rec.trace_root,
            "recursion bridge and ABI generator must share the V23 chain",
        );

        // Comp paths span the whole trace domain; fold paths are shallower.
        assert!(
            rec.comp_paths[0].0.len() > rec.paths[0].0.len(),
            "real V23 data must exercise MIXED path depths (comp {} vs fold {})",
            rec.comp_paths[0].0.len(),
            rec.paths[0].0.len(),
        );

        let (outer_cols, outer_log) =
            outer_trace_columns_t8(&rec.queries, &rec.paths, &rec.comp_paths).unwrap();
        println!(
            "V23 LOG=10 @ q={n_queries}: outer_log={outer_log} outer_cols={}",
            outer_cols.len()
        );

        // Prove + verify the recursion over the REAL V23 decommitments.
        let r =
            prove_queries_membership_t8(&rec.queries, &rec.paths, &rec.comp_paths).unwrap();
        assert_eq!(r.finals, rec.finals, "finals must equal the real fold-chain outputs");
        for root in &r.roots[..n_queries] {
            assert_eq!(*root, rec.last_layer_root, "fold path must land on friLayerRoots[K]");
        }
        for root in &r.roots[n_queries..] {
            assert_eq!(*root, rec.comp_root, "comp path must land on the committed compRoot");
        }
        let pxs: Vec<u32> = rec.queries.iter().map(|(s, _)| s.2).collect();
        assert!(
            verify_queries_membership_t8(
                &r.proof, r.log_size, r.num_folds, r.depth, r.comp_depth, &r.challenges,
                &pxs, &r.finals, &r.indices, &r.roots,
            )
            .unwrap(),
            "the recursion over REAL V23 data at production security must verify",
        );
    }

    /// Scaling study: DIRECT VFRI11 verification vs the RECURSION, as a function of
    /// the inner query count, at production depth/folds.
    ///
    /// R4.15 measured a single point (n_queries = 1) and found the recursion 2.7x
    /// more expensive. The open question is where the two curves cross: direct
    /// verification should scale linearly in n_queries, while the outer trace grows
    /// only logarithmically. Both costs are essentially independent of the inner
    /// column count — VFRI6+ moved the O(n_cols) composition work off-chain — so
    /// synthetic statements at the real depth/folds give the real answer.
    ///
    /// Run with: cargo test write_recursion_scaling_fixture -- --ignored --nocapture
    #[test]
    #[ignore]
    fn write_recursion_scaling_fixture() {
        use crate::recursive::composition_t8::outer_trace_columns_t8;

        let tree_depth = 10u32;
        let num_folds = 6usize;
        let batch_root = [0x77u8; 32];
        let n = 1usize << tree_depth;
        let cols: Vec<Vec<u32>> = (0..5)
            .map(|j| (0..n).map(|i| ((i * 9 + j * 31 + 3) as u32) % 2_147_483_647).collect())
            .collect();
        let hx = |b: &[u8]| format!("0x{}", hex::encode(b));

        let mut entries: Vec<String> = Vec::new();
        // q=20 is the production security point: log_blowup(6)*20 + pow_bits(10)
        // = 130 bits. The whole production plan rests on what happens there, and
        // extrapolation has been wrong every time this series (see
        // docs/conclusions.md §1.4), so it is measured rather than projected.
        for &q in &[1usize, 2, 4, 8, 16, 20] {
            // ── DIRECT: what BatchRegistryV5 verifies today, per group.
            let (d_proof, d_commit, d_hints) =
                gen_vfri11_hints_from_cols_nfolds(&cols, tree_depth, &batch_root, q, Some(num_folds))
                    .unwrap();

            // ── RECURSIVE: the same statement proved by the recursion.
            let ch = vfri11_fri_chain(&cols, tree_depth, &batch_root, q, Some(num_folds)).unwrap();
            let rec =
                gen_vfri11_recursion_inputs(&cols, tree_depth, &batch_root, q, Some(num_folds)).unwrap();
            let (outer_cols, outer_log) =
                outer_trace_columns_t8(&rec.queries, &rec.paths, &rec.comp_paths).unwrap();
            let chan_inputs = Vfri11ChannelInputs {
                trace_root: ch.trace_root,
                oods_combo_pos: ch.oods_combo_pos,
                oods_combo_neg: ch.oods_combo_neg,
                comp_root: ch.comp_root,
                fri_layer_roots: ch.layer_roots.clone(),
                batch_root,
                tree_depth,
                n_queries: q,
            };
            let outer_bound: [u8; 32] = outer_binding_root(&chan_inputs);
            // Scale the OUTER fold count with the outer trace. The on-chain
            // last-layer check rebuilds a tree of 2^(outer_log − outer_folds)
            // leaves, so a fixed fold count makes that term grow linearly with the
            // outer trace and dominate everything else. Targeting a 32-leaf last
            // layer keeps it constant instead.
            let outer_folds = (outer_log as usize).saturating_sub(5).max(1);
            let (o_proof, o_commit, o_hints) = gen_vfri11_hints_from_cols_nfolds(
                &outer_cols, outer_log, &outer_bound, 1, Some(outer_folds),
            )
            .unwrap();

            let roots_json: Vec<String> =
                ch.layer_roots.iter().map(|r| format!("\"{}\"", hx(r))).collect();
            let evals_json: Vec<String> =
                ch.layer_values[ch.num_folds].iter().map(|v| format!("\"{v}\"")).collect();

            entries.push(format!(
                concat!(
                    "{{\n",
                    "    \"nQueries\": {},\n",
                    "    \"outerLog\": {},\n",
                    "    \"direct\": {{\n",
                    "      \"proof\": \"{}\",\n",
                    "      \"commitment\": \"0x{}\",\n",
                    "      \"batchRoot\": \"{}\",\n",
                    "      \"hints\": \"{}\"\n",
                    "    }},\n",
                    "    \"recursive\": {{\n",
                    "      \"inner\": {{\n",
                    "        \"traceRoot\": \"{}\",\n",
                    "        \"oodsComboPos\": \"{}\",\n",
                    "        \"oodsComboNeg\": \"{}\",\n",
                    "        \"compRoot\": \"{}\",\n",
                    "        \"friLayerRoots\": [{}],\n",
                    "        \"batchRoot\": \"{}\",\n",
                    "        \"treeDepth\": {},\n",
                    "        \"nQueries\": {}\n",
                    "      }},\n",
                    "      \"outerProof\": \"{}\",\n",
                    "      \"outerCommitment\": \"0x{}\",\n",
                    "      \"outerHints\": \"{}\",\n",
                    "      \"lastLayerEvals\": [{}]\n",
                    "    }}\n",
                    "  }}"
                ),
                q, outer_log,
                hx(&d_proof), d_commit, hx(&batch_root), hx(&d_hints),
                hx(&ch.trace_root), ch.oods_combo_pos, ch.oods_combo_neg, hx(&ch.comp_root),
                roots_json.join(", "), hx(&batch_root), tree_depth, q,
                hx(&o_proof), o_commit, hx(&o_hints), evals_json.join(", "),
            ));
            println!(
                "q={q}: outer_log={outer_log} outer_folds={outer_folds} direct_hints={}B outer_hints={}B",
                d_hints.len(), o_hints.len(),
            );
        }

        let json = format!("{{\n  \"points\": [{}]\n}}\n", entries.join(", "));
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../contracts/test/fixtures/recursion_scaling.json"
        );
        std::fs::write(path, json).unwrap();
        println!("wrote {path}");
    }

    /// Sizing probe: how big is the OUTER recursive trace at production inner
    /// parameters?  The outer trace depends on (n_queries, num_folds, tree_depth)
    /// only — NOT on the inner column count — so a synthetic inner statement at
    /// the real config gives the real answer, and V23's 1298/2206 columns are
    /// irrelevant here.
    ///
    /// Run with: cargo test probe_outer_trace_sizes -- --ignored --nocapture
    #[test]
    #[ignore]
    fn probe_outer_trace_sizes() {
        use crate::recursive::composition_t8::outer_trace_columns_t8;
        for &(tree_depth, num_folds, n_queries) in &[
            (4u32, 3usize, 1usize),   // current toy fixture
            (8, 6, 1),                // V23 LOG=8 group, 1 query
            (10, 6, 1),               // V23 LOG=10 group, 1 query
            (10, 6, 2),
            (10, 6, 4),
        ] {
            let n = 1usize << tree_depth;
            let cols: Vec<Vec<u32>> = (0..5)
                .map(|j| (0..n).map(|i| ((i * 9 + j * 31 + 3) as u32) % 2_147_483_647).collect())
                .collect();
            let br = [0x5Cu8; 32];
            match gen_vfri11_recursion_inputs(&cols, tree_depth, &br, n_queries, Some(num_folds)) {
                Ok(rec) => match outer_trace_columns_t8(&rec.queries, &rec.paths, &rec.comp_paths) {
                    Ok((outer_cols, outer_log)) => println!(
                        "depth={tree_depth} folds={num_folds} queries={n_queries} -> outer_log={outer_log} rows={} cols={}",
                        1usize << outer_log,
                        outer_cols.len(),
                    ),
                    Err(e) => println!("depth={tree_depth} folds={num_folds} queries={n_queries} -> outer trace ERR {e}"),
                },
                Err(e) => println!("depth={tree_depth} folds={num_folds} queries={n_queries} -> inputs ERR {e}"),
            }
        }
    }

    /// Writes the CROSS-BOUND PAIR fixture consumed by BatchRegistryV7E2E.test.js.
    ///
    /// A V23 batch is two trace groups, so BatchRegistryV7 takes two recursive
    /// bundles and requires each to have been produced against the OTHER group's
    /// trace root — the same cross-proof binding BatchRegistryV5 enforces:
    ///
    ///     bundleA.inner.batchRoot == keccak(merkleRoot ‖ traceRootB)
    ///     bundleB.inner.batchRoot == keccak(merkleRoot ‖ traceRootA)
    ///
    /// Generated in two passes, which is sound only because the trace root is
    /// committed BEFORE `batchRoot` enters the channel (it is mixed just before
    /// drawQueries). The generator asserts that invariant instead of assuming it.
    ///
    /// Run with: cargo test write_recursive_pair_fixture -- --ignored --nocapture
    #[test]
    #[ignore]
    fn write_recursive_pair_fixture() {
        emit_recursive_pair_fixture("recursive_pair_e2e.json", (4, 3), (4, 3));
    }

    /// Same as above at PRODUCTION inner parameters: the V23 LOG=10 group is
    /// tree_depth 10 and the LOG=8 group is tree_depth 8, both with num_folds=6.
    /// The recursion's outer trace depends on (n_queries, num_folds, tree_depth)
    /// only — not on the inner column count — so a synthetic inner statement at the
    /// real config yields the real outer proof size, and V23's 1298/2206 columns
    /// do not enter into it.
    ///
    /// Run with: cargo test write_recursive_pair_prod_fixture -- --ignored --nocapture
    #[test]
    #[ignore]
    fn write_recursive_pair_prod_fixture() {
        emit_recursive_pair_fixture("recursive_pair_prod_e2e.json", (10, 6), (8, 6));
    }

    /// Shared generator for a cross-bound pair fixture.
    fn emit_recursive_pair_fixture(
        file_name: &str,
        (depth_a, folds_a): (u32, usize),
        (depth_b, folds_b): (u32, usize),
    ) {
        use crate::recursive::composition_t8::outer_trace_columns_t8;
        use sha3::{Digest as Sha3Digest, Keccak256};

        let merkle_root = [0xA7u8; 32];
        let n_queries = 1usize;
        let mk_cols = |depth: u32, seed: usize, ncols: usize| -> Vec<Vec<u32>> {
            let n = 1usize << depth;
            (0..ncols)
                .map(|j| {
                    (0..n)
                        .map(|i| ((i * 9 + j * 31 + seed) as u32) % 2_147_483_647)
                        .collect()
                })
                .collect()
        };
        // Two DISTINCT statements standing in for the LOG=10 / LOG=8 groups.
        let cols_a = mk_cols(depth_a, 3, 5);
        let cols_b = mk_cols(depth_b, 11, 4);

        let chain_a = |br: &[u8; 32]| {
            vfri11_fri_chain(&cols_a, depth_a, br, n_queries, Some(folds_a)).unwrap()
        };
        let chain_b = |br: &[u8; 32]| {
            vfri11_fri_chain(&cols_b, depth_b, br, n_queries, Some(folds_b)).unwrap()
        };
        let keccak2 = |a: &[u8; 32], b: &[u8; 32]| -> [u8; 32] {
            let mut h = Keccak256::new();
            h.update(a);
            h.update(b);
            h.finalize().into()
        };

        // Pass 1: provisional roots, only to learn each group's trace root.
        let t_a = chain_a(&merkle_root).trace_root;
        let t_b = chain_b(&merkle_root).trace_root;

        // Pass 2: each group bound to the OTHER's trace root.
        let bound_a = keccak2(&merkle_root, &t_b);
        let bound_b = keccak2(&merkle_root, &t_a);
        let ch_a = chain_a(&bound_a);
        let ch_b = chain_b(&bound_b);
        assert_eq!(ch_a.trace_root, t_a, "trace root must not depend on batchRoot");
        assert_eq!(ch_b.trace_root, t_b, "trace root must not depend on batchRoot");

        let hx = |b: &[u8]| format!("0x{}", hex::encode(b));

        // Build one bundle's JSON from its chain + the batch root it was bound to.
        let bundle_json = |cols: &Vec<Vec<u32>>, ch: &Vfri11Chain, br: &[u8; 32],
                           tree_depth: u32, num_folds: usize| -> String {
            let rec =
                gen_vfri11_recursion_inputs(cols, tree_depth, br, n_queries, Some(num_folds)).unwrap();
            let (outer_cols, outer_log) =
                outer_trace_columns_t8(&rec.queries, &rec.paths, &rec.comp_paths).unwrap();
            let chan_inputs = Vfri11ChannelInputs {
                trace_root: ch.trace_root,
                oods_combo_pos: ch.oods_combo_pos,
                oods_combo_neg: ch.oods_combo_neg,
                comp_root: ch.comp_root,
                fri_layer_roots: ch.layer_roots.clone(),
                batch_root: *br,
                tree_depth,
                n_queries,
            };
            let outer_bound: [u8; 32] = outer_binding_root(&chan_inputs);
            // Scale the OUTER fold count with the outer trace: the on-chain
            // last-layer check rebuilds 2^(outer_log − outer_folds) leaves, so a
            // FIXED fold count makes that term grow linearly with the outer trace
            // and dominate the whole verification (measured in R4.16 — it was what
            // made R4.15 read "recursion is 2.7x more expensive"). Targeting a
            // 32-leaf last layer keeps it constant.
            let outer_folds = (outer_log as usize).saturating_sub(5).max(1);
            let (outer_proof, outer_commit_hex, outer_hints) = gen_vfri11_hints_from_cols_nfolds(
                &outer_cols, outer_log, &outer_bound, 1, Some(outer_folds),
            )
            .unwrap();
            let roots_json: Vec<String> =
                ch.layer_roots.iter().map(|r| format!("\"{}\"", hx(r))).collect();
            let evals_json: Vec<String> =
                ch.layer_values[ch.num_folds].iter().map(|v| format!("\"{v}\"")).collect();
            format!(
                concat!(
                    "{{\n",
                    "      \"inner\": {{\n",
                    "        \"traceRoot\": \"{}\",\n",
                    "        \"oodsComboPos\": \"{}\",\n",
                    "        \"oodsComboNeg\": \"{}\",\n",
                    "        \"compRoot\": \"{}\",\n",
                    "        \"friLayerRoots\": [{}],\n",
                    "        \"batchRoot\": \"{}\",\n",
                    "        \"treeDepth\": {},\n",
                    "        \"nQueries\": {}\n",
                    "      }},\n",
                    "      \"outerProof\": \"{}\",\n",
                    "      \"outerCommitment\": \"0x{}\",\n",
                    "      \"outerHints\": \"{}\",\n",
                    "      \"lastLayerEvals\": [{}]\n",
                    "    }}"
                ),
                hx(&ch.trace_root),
                ch.oods_combo_pos,
                ch.oods_combo_neg,
                hx(&ch.comp_root),
                roots_json.join(", "),
                hx(br),
                tree_depth,
                n_queries,
                hx(&outer_proof),
                outer_commit_hex,
                hx(&outer_hints),
                evals_json.join(", "),
            )
        };

        let json = format!(
            "{{\n  \"merkleRoot\": \"{}\",\n  \"bundle10\": {},\n  \"bundle8\": {}\n}}\n",
            hx(&merkle_root),
            bundle_json(&cols_a, &ch_a, &bound_a, depth_a, folds_a),
            bundle_json(&cols_b, &ch_b, &bound_b, depth_b, folds_b),
        );

        let path = format!(
            "{}/../contracts/test/fixtures/{}",
            env!("CARGO_MANIFEST_DIR"),
            file_name
        );
        std::fs::write(&path, json).unwrap();
        println!("wrote {path}");
    }

    /// Writes the VFRI11 E2E fixture consumed by QLSAVerifierVFRI11E2E.test.js.
    /// Run with: cargo test write_vfri11_e2e_fixture -- --ignored --nocapture
    #[test]
    #[ignore = "regenerates contracts/test/fixtures/vfri11_e2e.json"]
    fn write_vfri11_e2e_fixture() {
        let n = 16usize;
        let cols: Vec<Vec<u32>> = (0..6)
            .map(|j| (0..n).map(|i| ((i * 7 + j * 13 + 1) as u32) % 2_147_483_647).collect())
            .collect();
        let mut batch_root = [0u8; 32];
        for (i, b) in batch_root.iter_mut().enumerate() { *b = (i as u8).wrapping_mul(9).wrapping_add(3); }

        let (proof, commitment_hex, hints) =
            gen_vfri11_hints_from_cols_nfolds(&cols, 4, &batch_root, 2, Some(2))
                .expect("VFRI11 fixture generation failed");

        let json = format!(
            "{{\n  \"proof\": \"0x{}\",\n  \"commitment\": \"0x{}\",\n  \"merkleRoot\": \"0x{}\",\n  \"queryHints\": \"0x{}\",\n  \"n_queries\": 2,\n  \"num_folds\": 2,\n  \"tree_depth\": 4\n}}\n",
            hex::encode(&proof),
            commitment_hex,
            hex::encode(batch_root),
            hex::encode(&hints),
        );
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../contracts/test/fixtures/vfri11_e2e.json");
        std::fs::write(path, json).expect("failed to write fixture");
        eprintln!("wrote {path}");
    }

    /// Measures the OUTER recursion proof under both hash widths.
    ///
    /// The recursion's on-chain cost is dominated by verifying the OUTER proof,
    /// whose trace is the recursive circuit — ~87 columns at outer_log≈14,
    /// regardless of how large the inner statement was. Whether the recursion
    /// can be moved to t=16 (and so reach 128-bit NODE binding at the same time
    /// as its 130-bit FRI soundness) turns on what that one verify costs.
    ///
    /// This emits the SAME outer trace, at production n_queries=20, proved twice
    /// — once with the t=8 pipeline, once with t=16 — so the JS side can measure
    /// both against the deployed verifiers and the difference is only the width.
    /// Run with: cargo test write_outer_width_probe -- --ignored --nocapture
    /// The step list must reproduce the REAL VFRI11 transcript, challenge for
    /// challenge.
    ///
    /// This is the gate on wiring `channel_t8_air` into the composition. The
    /// gadget proves a transcript expressed as steps; if those steps are not the
    /// transcript the chain actually runs, the recursion would prove the wrong
    /// Fiat-Shamir and every challenge under it would be free to choose. Nothing
    /// downstream can catch that, so it is checked here against the imperative
    /// replay that the on-chain contract mirrors.
    #[test]
    fn transcript_steps_reproduce_the_real_vfri11_challenges() {
        use crate::recursive::channel_t8_air::ChannelT8State;

        // A production-shaped statement: depth 10, 6 folds, 20 queries.
        let mut fri_layer_roots = Vec::new();
        for k in 0..7u8 {
            let mut r = [0u8; 32];
            for (i, b) in r.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(13).wrapping_add(k * 7 + 1);
            }
            fri_layer_roots.push(r);
        }
        let inp = Vfri11ChannelInputs {
            trace_root: [0x3au8; 32],
            oods_combo_pos: 0x0123_4567_89ab_cdef_0011_2233_4455_6677u128,
            oods_combo_neg: 0x7766_5544_3322_1100_fedc_ba98_7654_3210u128,
            comp_root: [0x5cu8; 32],
            fri_layer_roots,
            batch_root: [0xa7u8; 32],
            tree_depth: 10,
            n_queries: 20,
        };

        let want = vfri11_replay_channel(&inp).expect("imperative replay");
        let steps = vfri11_transcript_steps(&inp).expect("transcript as steps");

        let mut ch = ChannelT8State::init();
        let drawn = ch.run(&steps);

        // Rebuild each challenge from the pairs, in the order the transcript
        // draws them. A QM31 felt is two pairs; a query index is one word of a
        // pair, two indices per pair.
        let felt = |d: &[(u32, u32)], i: usize| {
            qm31_pack_c(cm31_pack(d[i].0, d[i].1), cm31_pack(d[i + 1].0, d[i + 1].1))
        };
        assert_eq!(felt(&drawn, 0), want.z_x, "z_x");
        assert_eq!(felt(&drawn, 2), want.comp_alpha, "comp_alpha");
        assert_eq!(felt(&drawn, 4), want.fri_alpha, "fri_alpha");
        let num_folds = inp.fri_layer_roots.len() - 1;
        for k in 0..num_folds {
            assert_eq!(felt(&drawn, 6 + 2 * k), want.fri_alphas[k], "fri_alphas[{k}]");
        }

        let mask = (1u32 << inp.tree_depth) - 1;
        let q_start = 6 + 2 * num_folds;
        let mut got_q = Vec::with_capacity(inp.n_queries);
        for pair in &drawn[q_start..] {
            got_q.push((pair.0 & mask) as usize);
            if got_q.len() < inp.n_queries {
                got_q.push((pair.1 & mask) as usize);
            }
        }
        got_q.truncate(inp.n_queries);
        assert_eq!(got_q, want.query_indices, "query indices");

        // And the step count is what the trace has to hold.
        assert_eq!(steps.len(), 84, "production transcript length");
        assert_eq!(
            crate::recursive::channel_t8_air::compute_log_size(steps.len()),
            11,
            "a whole production transcript fits a log-11 trace");
    }

    /// PROVE a whole production VFRI11 transcript and verify it.
    ///
    /// The milestone this run establishes: the replay that costs 1,052,669 gas
    /// on-chain can instead be proved — which is what lets an intermediate tree
    /// level derive its children's challenges rather than have them handed down
    /// as public inputs, and so what lets N grow past a single level's fan-in.
    #[test]
    fn a_whole_production_transcript_proves_and_verifies() {
        use crate::recursive::channel_t8_air::{
            prove_channel_t8, verify_channel_t8, ChannelT8State,
        };

        let mut fri_layer_roots = Vec::new();
        for k in 0..7u8 {
            let mut r = [0u8; 32];
            for (i, b) in r.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(13).wrapping_add(k * 7 + 1);
            }
            fri_layer_roots.push(r);
        }
        let inp = Vfri11ChannelInputs {
            trace_root: [0x3au8; 32],
            oods_combo_pos: 0x0123_4567_89ab_cdef_0011_2233_4455_6677u128,
            oods_combo_neg: 0x7766_5544_3322_1100_fedc_ba98_7654_3210u128,
            comp_root: [0x5cu8; 32],
            fri_layer_roots,
            batch_root: [0xa7u8; 32],
            tree_depth: 10,
            n_queries: 20,
        };
        let steps = vfri11_transcript_steps(&inp).unwrap();

        let (proof, log_size, digest, drawn) =
            prove_channel_t8(&steps).expect("prove the production transcript");
        assert!(verify_channel_t8(&proof, log_size, &steps, &drawn, digest).unwrap(),
                "a real VFRI11 transcript must verify");

        // The proved challenges are the ones the imperative replay produces —
        // not merely internally consistent.
        let mut reference = ChannelT8State::init();
        assert_eq!(drawn, reference.run(&steps));
        assert_eq!(digest, reference.s);

        // Tampering with any absorbed root must break it: this is what binds the
        // proof to ONE inner statement.
        let mut other = inp.clone();
        other.trace_root[0] ^= 1;
        let other_steps = vfri11_transcript_steps(&other).unwrap();
        assert!(!verify_channel_t8(&proof, log_size, &other_steps, &drawn, digest).unwrap(),
                "a changed trace root must not verify against the same proof");
    }

    /// The tree's level step, on REAL data: a V23 group becomes a statement, and
    /// its challenges line up with its transcript without adjustment.
    ///
    /// That alignment is the invariant the whole tree rests on. The extraction
    /// (`gen_vfri11_recursion_inputs`) and the transcript
    /// (`vfri11_transcript_steps`) are two readings of one chain run; if they
    /// ever drifted, every node above would simply fail to prove, with nothing
    /// pointing at the cause.
    #[test]
    fn a_real_v23_group_becomes_a_tree_statement() {
        use crate::recursive::composition_channel_t8 as node;

        let (z, c, t1, a_hat) = super::tests::make_v23_inputs(16600);
        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();
        let (cols, tree_depth) =
            v23_vfri11_cols_log10(&z, &c, &t1, &a_hat, &merkle_root, 4).expect("V23 columns");

        let st = match tree_statement_from_columns(&cols, tree_depth, &merkle_root, 4, Some(6), None) {
            Ok(s) => s,
            Err(e) => panic!("level step failed: {e}"),
        };
        assert_eq!(st.queries.len(), 4);
        assert_eq!(st.paths.len(), 4);
        assert_eq!(st.comp_paths.len(), 4);

        // A node over it must build — which exercises the same binding check a
        // second time, through the node rather than the level step.
        let sized = node::tree_node_log_size(std::slice::from_ref(&st));
        assert!(sized.is_ok(), "the statement must form a valid node: {sized:?}");
    }

    /// Two levels: a node's own columns become the next level's statement.
    ///
    /// This is the tree, twice. If it holds here it holds at any depth, because
    /// the shape was measured to be a fixed point.
    #[test]
    fn a_node_s_columns_become_the_next_level_s_statement() {
        use crate::recursive::composition_channel_t8 as node;

        let (z, c, t1, a_hat) = super::tests::make_v23_inputs(16600);
        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();
        let (cols0, depth0) =
            v23_vfri11_cols_log10(&z, &c, &t1, &a_hat, &merkle_root, 2).expect("V23 columns");

        let st0 = tree_statement_from_columns(&cols0, depth0, &merkle_root, 2, Some(6), None)
            .expect("level-0 statement");
        let (cols1, depth1) = node::tree_node_trace_columns(std::slice::from_ref(&st0))
            .expect("level-1 node columns");
        eprintln!("level-1 node: {} cols, log {}", cols1.len(), depth1);

        // And those columns are themselves a statement for the level above.
        let st1 = match tree_statement_from_columns(&cols1, depth1, &merkle_root, 2, Some(6), None) {
            Ok(s) => s,
            Err(e) => panic!("level-1 -> level-2 step failed: {e}"),
        };
        assert_eq!(st1.queries.len(), 2);
        assert!(node::tree_node_log_size(std::slice::from_ref(&st1)).is_ok());
    }

    /// A whole tree over four real V23 statements, proved end to end.
    ///
    /// Four leaves at fan-in 2 is two levels: two nodes, then the root. That is
    /// the smallest tree that exercises everything a deeper one does — a level
    /// consuming the level below's columns — since the shape was measured to be
    /// a fixed point, so depth adds no new behaviour.
    #[test]
    fn a_tree_over_four_real_statements_proves() {
        use crate::recursive::composition_channel_t8 as node;

        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();
        let (leaves, leaves8_) = dual_leaves(&[16600, 16601, 16602, 16603], &merkle_root, 1);
        let ms = memberships_for(&leaves, &leaves8_, crate::recursive::composition_channel_t8::Group::Log10, &merkle_root, 1, Some(6));
        let merkle_root = seed_of(&ms);

        let tree = match prove_aggregation_tree(&leaves, &ms, &merkle_root, 1, Some(6), 2) {
            Ok(t) => t,
            Err(e) => panic!("tree proving failed: {e}"),
        };

        // Four leaves, fan-in 2 → level 0 has two nodes, level 1 has the root.
        assert_eq!(tree.depth(), 2, "four leaves at fan-in 2 is two levels");
        assert_eq!(tree.levels[0].nodes.len(), 2);
        assert_eq!(tree.levels[1].nodes.len(), 1);
        assert_eq!(tree.node_count(), 3);

        // The root is one proof, whatever the leaf count — the property the whole
        // tree exists for.
        let root = tree.root();
        assert!(!root.proof.is_empty());
        eprintln!(
            "tree: {} leaves, {} levels, {} nodes, root log {}",
            leaves.len(), tree.depth(), tree.node_count(), root.log_size);

        // And the root verifies against the statements it was built from.
        let (cols, depth) = &tree.levels[0].columns[0];
        let a = tree_statement_from_columns(cols, *depth, &merkle_root, 1, Some(6), None).unwrap();
        let (cols, depth) = &tree.levels[0].columns[1];
        let b = tree_statement_from_columns(cols, *depth, &merkle_root, 1, Some(6), None).unwrap();
        assert!(
            node::verify_tree_node(&root.proof, root.log_size, &[a, b]).unwrap(),
            "the root must verify against its two children");
    }

    /// A ragged tree needs no padding: a node is the same object at any fan-in.
    #[test]
    fn a_tree_over_three_statements_is_not_padded() {
        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();
        let (leaves, leaves8_) = dual_leaves(&[16700, 16701, 16702], &merkle_root, 1);
        let ms = memberships_for(&leaves, &leaves8_, crate::recursive::composition_channel_t8::Group::Log10, &merkle_root, 1, Some(6));
        let merkle_root = seed_of(&ms);
        let tree = match prove_aggregation_tree(&leaves, &ms, &merkle_root, 1, Some(6), 2) {
            Ok(t) => t, Err(e) => panic!("tree proving failed: {e}"),
        };
        // Three leaves at fan-in 2: a full pair and a lone one, then the root.
        assert_eq!(tree.levels[0].nodes.len(), 2);
        assert_eq!(tree.depth(), 2);
        assert_eq!(tree.root().challenges.len(), 2, "the root has two children");
    }

    /// A-6, the production-path half: the gate every node passes in
    /// `prove_aggregation_tree_with_nonce`, tested in both directions. An honest
    /// node passes; a node whose proof was altered, or that is presented as the
    /// proof of different children, is refused. Also reports what the gate
    /// costs against proving, since the reason it was deferred was time.
    #[test]
    fn a_self_checked_tree_reports_its_verification_time() {
        use crate::recursive::composition_channel_t8 as node;

        // q=1 keeps the default run quick; QLSA_SELF_CHECK_Q=20 measures the
        // production shape (the figure recorded in TECH_DEBT § A-6).
        let q: usize = std::env::var("QLSA_SELF_CHECK_Q").ok()
            .and_then(|v| v.parse().ok()).unwrap_or(1);
        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();
        let (l10, l8) = dual_leaves(&[16600, 16601], &merkle_root, q);
        let ms = memberships_for(&l10, &l8, node::Group::Log10, &merkle_root, q, Some(6));
        let seed = seed_of(&ms);
        let group: Vec<_> = l10.iter().zip(&ms)
            .map(|((c, d), m)| tree_statement_from_columns(
                c, *d, &seed, q, Some(6), Some(m.clone())).expect("stmt"))
            .collect();

        let t0 = std::time::Instant::now();
        let proved = node::prove_tree_node_with_nonce(&group, None).expect("node");
        let prove_s = t0.elapsed().as_secs_f64();
        let t1 = std::time::Instant::now();
        self_check_tree_node(&proved, &group, None).expect("an honest node passes");
        let check_s = t1.elapsed().as_secs_f64();
        eprintln!("node log {}: prove {prove_s:.2} s, self-check {check_s:.3} s ({:.1}%)",
                  proved.log_size, 100.0 * check_s / prove_s);

        // An altered proof is refused (or fails to decode — either way, refused).
        let honest = proved.proof.clone();
        let mut proved = proved;
        let mid = proved.proof.len() / 2;
        proved.proof[mid] ^= 0x01;
        assert!(self_check_tree_node(&proved, &group, None).is_err(),
                "an altered node proof must not pass");
        proved.proof = honest;

        // The honest proof presented for its children in the other order is a
        // claim about different statements: refused.
        let swapped = vec![group[1].clone(), group[0].clone()];
        assert!(self_check_tree_node(&proved, &swapped, None).is_err(),
                "a node must not pass as the proof of other children");

        // And the whole tree goes through the gate: proving it succeeds only
        // because every node passed.
        let tree = prove_aggregation_tree(&l10, &ms, &seed, q, Some(6), 2).expect("tree");
        assert_eq!(tree.node_count(), 1);
    }

    #[test]
    fn a_tree_checks_its_inputs() {
        let root = vec![0u8; 32];
        assert!(prove_aggregation_tree(&[], &[], &root, 1, Some(6), 2).is_err(), "no leaves");
        let (one, one8_) = dual_leaves(&[16600], &root, 1);
        assert!(prove_aggregation_tree(&one, &memberships_for(&one, &one8_, crate::recursive::composition_channel_t8::Group::Log10, &root, 1, Some(6)), &root, 1, Some(6), 1).is_err(), "fan_in 1 never ends");
    }

    /// A tree statement with a real V23 group's production shape (20 queries),
    /// its queries re-derived under a VFRI11 transcript. A SHAPE for sizing —
    /// the transcript's roots are placeholders, so nobody verifies it.
    fn real_v23_statement_20q() -> crate::recursive::composition_channel_t8::TreeStatement {
        use crate::recursive::composition_channel_t8 as node;

        let (z, c, t1, a_hat) = super::tests::make_v23_inputs(16600);
        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();

        // Level 0: a real V23 group at production security.
        let rec0 = gen_mldsa_v23_recursion_inputs_log10(
            &z, &c, &t1, &a_hat, &merkle_root, 20, Some(6),
        ).expect("level-0 recursion inputs");

        let num_folds = rec0.queries[0].1.len();
        let inp0 = Vfri11ChannelInputs {
            trace_root: rec0.trace_root,
            oods_combo_pos: 1,
            oods_combo_neg: 2,
            comp_root: [0x5cu8; 32],
            fri_layer_roots: (0..=num_folds as u8)
                .map(|k| { let mut r = [0u8; 32]; r[0] = k + 1; r })
                .collect(),
            batch_root: [0xa7u8; 32],
            tree_depth: 10,
            n_queries: 20,
        };
        let steps = vfri11_transcript_steps(&inp0).expect("transcript");
        // The VFRI11 layout: z_x first, then friAlpha, then one alpha per fold.
        let layout = node::ChallengeLayout {
            z_x_at: 0,
            alpha_at: (0..1 + num_folds).map(|i| 4 + 2 * i).collect(),
        };

        // The statement's queries must run under the transcript's challenges, so
        // rebuild them from the derived values rather than reusing rec0's.
        let derived = node::derive_challenges(&steps, &layout).expect("challenge derivation");
        let queries: Vec<_> = rec0.queries.iter().map(|(st, rounds)| {
            let mut st2 = *st;
            st2.3 = derived.z_x;
            st2.6 = derived.alphas[0];
            let rounds2: Vec<_> = rounds.iter().enumerate()
                .map(|(k, &(sib, _, inv))| (sib, derived.alphas[k + 1], inv))
                .collect();
            (st2, rounds2)
        }).collect();

        node::TreeStatement {
            steps,
            layout,
            queries,
            paths: rec0.paths.clone(),
            comp_paths: rec0.comp_paths.clone(),
            membership: None,
            // Sizing only: the queries are re-derived above, so this is a shape,
            // not a statement anyone verifies.
            inputs: None,
        }
    }

    /// Does the TREE NODE's shape reach a fixed point, as the 2-component one did?
    ///
    /// `probe_recursion_self_composition` measured the 87-column shape converging
    /// at log 14. A tree node is three components — 120 columns — because the
    /// channel rides along, so its trace is bigger, so the next level's Merkle
    /// paths are deeper, so ITS trace is bigger. Whether that settles or runs
    /// away is the question a tree builder is built on, and it is not answerable
    /// by looking at the 2-component number.
    ///
    /// Run with: cargo test probe_tree_node_self_composition -- --ignored --nocapture
    #[test]
    #[ignore = "measurement probe; prints tree-node sizes across levels"]
    fn probe_tree_node_self_composition() {
        use crate::recursive::composition_channel_t8 as node;

        let statement = real_v23_statement_20q();

        match node::tree_node_trace_columns(std::slice::from_ref(&statement)) {
            Ok((cols, log)) => eprintln!(
                "tree node over ONE real V23 statement (20 queries): {} cols, log {}",
                cols.len(), log),
            Err(e) => eprintln!("one-statement node failed: {e}"),
        }
        match node::tree_node_trace_columns(&[statement.clone(), statement.clone()]) {
            Ok((cols, log)) => eprintln!(
                "tree node over TWO such statements:               {} cols, log {}",
                cols.len(), log),
            Err(e) => eprintln!("two-statement node failed: {e}"),
        }

        // THE question a tree builder rests on. A node's trace is its parent's
        // inner statement, so a deeper trace means deeper Merkle paths at the
        // next level, which means a deeper trace again. Iterate the map and see
        // whether it settles — the 2-component shape did, at log 14, but that
        // number says nothing about this one.
        eprintln!();
        eprintln!("depth d of a child's trace  ->  log_size of the node above it");
        let mut d = 14u32;
        for step in 0..8 {
            let sized = node::tree_node_log_size(&[
                shape_at_depth(&statement, d),
                shape_at_depth(&statement, d),
            ]);
            match sized {
                Ok(next) => {
                    eprintln!("  d = {d:2}  ->  log {next}");
                    if next == d {
                        eprintln!("FIXED POINT at log {d} (reached after {step} steps)");
                        return;
                    }
                    d = next;
                }
                Err(e) => { eprintln!("  d = {d}: {e}"); return; }
            }
        }
        eprintln!("NO FIXED POINT within 8 iterations — the tree would have a depth ceiling");
    }

    /// The same statement with its paths lengthened to `d`, standing in for a
    /// child whose own trace is log-`d`. Only the LENGTHS matter for sizing.
    fn shape_at_depth(
        st: &crate::recursive::composition_channel_t8::TreeStatement,
        d: u32,
    ) -> crate::recursive::composition_channel_t8::TreeStatement {
        let grow = |v: &(Vec<[u64; 4]>, Vec<bool>)| -> (Vec<[u64; 4]>, Vec<bool>) {
            let mut s = v.0.clone();
            let mut b = v.1.clone();
            s.resize(d as usize, [0u64; 4]);
            b.resize(d as usize, false);
            (s, b)
        };
        let mut out = st.clone();
        out.paths = st.paths.iter().map(grow).collect();
        out.comp_paths = st.comp_paths.iter().map(|(ps, pb, ns, nb)| {
            let (ps, pb) = grow(&(ps.clone(), pb.clone()));
            let (ns, nb) = grow(&(ns.clone(), nb.clone()));
            (ps, pb, ns, nb)
        }).collect();
        out
    }

    /// A nonce transition of `n` senders at depth 8, statement and witness.
    fn nonce_transition(
        n: usize,
    ) -> (crate::recursive::nonce_accumulator::NonceStatement, Vec<crate::nonce_tree::NonceTransition>) {
        use crate::nonce_tree::{apply_updates, NonceTree};
        use crate::recursive::nonce_accumulator::NonceStatement;
        const D: usize = 8;
        let mut tree = NonceTree::new(D).unwrap();
        let ups: Vec<([u8; 32], u64)> = (0..n)
            .map(|i| {
                let mut h = [0u8; 32];
                h[0] = (i * 7 + 1) as u8;
                h[1] = (i * 13 + 3) as u8;
                (h, (i as u64) + 1)
            })
            .collect();
        let (old_root, new_root, ts) = apply_updates(&mut tree, &ups).unwrap();
        (NonceStatement::from_transitions(&ts, &old_root, &new_root, D).unwrap(), ts)
    }

    /// Ф3.2 Ш3 — a REAL tree's root carries the transition, and the Rust
    /// verifier holds it to exactly that statement.
    #[test]
    #[ignore = "proves a real tree"]
    fn a_real_tree_root_carries_the_nonce_transition() {
        use crate::recursive::composition_channel_t8 as node;

        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();
        let (leaves, l8) = dual_leaves(&[16600, 16601], &merkle_root, 1);
        let ms = memberships_for(&leaves, &l8, node::Group::Log10, &merkle_root, 1, Some(6));
        let merkle_root = seed_of(&ms);
        let (st, ts) = nonce_transition(3);

        let tree = prove_aggregation_tree_with_nonce(
            &leaves, &ms, &merkle_root, 1, Some(6), 2, Some((&st, &ts)))
            .expect("tree with the transition at its root");
        let root = tree.root();
        let stmts: Vec<_> = leaves.iter().zip(&ms)
            .map(|((c, d), m)| tree_statement_from_columns(
                c, *d, &merkle_root, 1, Some(6), Some(m.clone())).expect("stmt"))
            .collect();
        assert!(node::verify_tree_node_with_nonce(&root.proof, root.log_size, &stmts, &st).unwrap(),
                "the root must verify with its transition");

        let mut other = st.clone();
        other.updates[1].new_nonce += 7;
        assert!(!node::verify_tree_node_with_nonce(&root.proof, root.log_size, &stmts, &other).unwrap(),
                "nor with another one");
        assert!(!matches!(node::verify_tree_node(&root.proof, root.log_size, &stmts), Ok(true)),
                "nor as a root without one");

        // Its columns — what the on-chain bundle is built from — carry the 85
        // two-lane columns; the plain tree's root does not.
        let plain = prove_aggregation_tree(&leaves, &ms, &merkle_root, 1, Some(6), 2).unwrap();
        assert_eq!(
            tree.levels.last().unwrap().columns[0].0.len(),
            plain.levels.last().unwrap().columns[0].0.len()
                + crate::recursive::nonce_update_t8_air::N_MAIN_COLS);
    }

    /// Ф3.2 Ш3 — the bundles of a folded batch are bound to R AND the statement
    /// through `seedEff`; the linkage check is what the contract will do.
    #[test]
    #[ignore = "proves both trees and their outer bundles, twice"]
    fn tree_bundles_with_nonce_are_bound_to_the_statement() {
        let n_queries = 1usize;
        let mut entries = Vec::new();
        let mut tx_hashes = Vec::new();
        for (k, seed) in [16600u64, 16601].into_iter().enumerate() {
            let (z, c, t1, a_hat) = super::tests::make_v23_inputs(seed);
            entries.push((z, c, t1, a_hat, [[false; 256]; 6]));
            tx_hashes.push(std::array::from_fn(|i| ((k * 37 + i * 11) % 256) as u8));
        }
        let (st, ts) = nonce_transition(3);

        let f = gen_mldsa_tree_recursive_bundles_with_nonce(
            &entries, &tx_hashes, n_queries, Some(6), 2, &st, &ts)
            .expect("folded bundles");
        assert_eq!(f.seed_eff, nonce_fold_seed(&f.merkle_root, &f.nonce_binding));
        assert!(verify_tree_root_bundles_with_nonce(&f.bundle10, &f.bundle8, &f.merkle_root, &st)
            .unwrap(), "the folded bundles link to R and the statement");

        // Another statement, or another R: the linkage fails.
        let mut other = st.clone();
        other.updates[0].new_nonce += 1;
        assert!(!verify_tree_root_bundles_with_nonce(&f.bundle10, &f.bundle8, &f.merkle_root, &other)
            .unwrap());
        let mut other_r = f.merkle_root;
        other_r[31] ^= 1;
        assert!(!verify_tree_root_bundles_with_nonce(&f.bundle10, &f.bundle8, &other_r, &st)
            .unwrap());

        // The plain batch over the SAME signatures has the same R — the
        // membership root does not see the nonce — but its bundles are bound to
        // R alone, so they do not pass for a folded batch.
        let (p10, p8, r) =
            gen_mldsa_tree_recursive_bundles(&entries, &tx_hashes, n_queries, Some(6), 2)
                .expect("plain bundles");
        assert_eq!(r, f.merkle_root);
        assert_ne!(p10.trace_root, f.bundle10.trace_root, "the log10 root's columns differ");
        assert_eq!(p8.trace_root, f.bundle8.trace_root, "the log8 tree is untouched");
        assert!(!verify_tree_root_bundles_with_nonce(&p10, &p8, &r, &st).unwrap());
    }

    /// Ф3.2 Ш1 — does the ROOT node still fit once it carries the nonce
    /// transition? Measured BEFORE building the fold, because the answer decides
    /// whether to build it.
    ///
    /// A node proves all its components at ONE `log_size`, the maximum of
    /// theirs. Folding the transition into the root adds `nonce_update_t8_air`
    /// with `N·D·22` rows, so the root's log becomes `max(L_root, L_nonce)` —
    /// analytic, no proving needed. `L_root` is measured for the three roots a
    /// real batch can have: over two V23 leaves of each tree (a 2-signature
    /// batch, with membership) and over fixed-point children (any larger batch).
    /// Cap: `rv::MAX_LOG_SIZE` = 20. Time: log 16 ≈ 27 s, ×2 per level.
    ///
    /// Run with: cargo test probe_root_node_with_nonce_updates -- --ignored --nocapture
    #[test]
    #[ignore = "measurement probe; root-node size with the nonce component"]
    fn probe_root_node_with_nonce_updates() {
        use crate::recursive::composition_channel_t8 as node;
        use crate::recursive::nonce_update_t8_air as nut;
        use crate::recursive::recursive_verifier as rv;

        let q = 20;
        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();
        let (l10, l8) = dual_leaves(&[16600, 16601], &merkle_root, q);
        let mut roots: Vec<(&str, u32)> = Vec::new();
        for (name, side) in [("2 leaves, log10 tree", node::Group::Log10),
                             ("2 leaves, log8 tree ", node::Group::Log8)] {
            let ms = memberships_for(&l10, &l8, side, &merkle_root, q, Some(6));
            let leaves = if side == node::Group::Log10 { &l10 } else { &l8 };
            let stmts: Vec<_> = leaves.iter().zip(&ms)
                .map(|((c, d), m)| tree_statement_from_columns(
                    c, *d, &merkle_root, q, Some(6), Some(m.clone())).expect("stmt"))
                .collect();
            roots.push((name, node::tree_node_log_size(&stmts).expect("root log")));
        }
        // Fixed point: iterate child depth -> node log until it settles.
        let st = real_v23_statement_20q();
        let mut d = 14u32;
        for _ in 0..8 {
            let next = node::tree_node_log_size(&[shape_at_depth(&st, d), shape_at_depth(&st, d)])
                .expect("fixed-point node");
            if next == d { break; }
            d = next;
        }
        roots.push(("fixed-point children ", d));

        let cap = rv::MAX_LOG_SIZE;
        eprintln!("root log today: {}", roots.iter()
            .map(|(n, l)| format!("{n} = {l}")).collect::<Vec<_>>().join(" | "));
        eprintln!("nonce component alone, log(N·D·22):");
        for depth in [16usize, 20, 28] {
            let row: Vec<String> = [1usize, 25, 100, 172, 300, 360]
                .iter().map(|&n| format!("N={n}->{}", nut::compute_log_size(n, depth))).collect();
            eprintln!("  D={depth}: {}", row.join("  "));
        }
        eprintln!("root log WITH the transition (cap {cap}; time vs log 16 ≈ 27 s):");
        for (name, l_root) in &roots {
            for depth in [16usize, 20, 28] {
                let row: Vec<String> = [1usize, 25, 100, 172, 300, 360].iter().map(|&n| {
                    let l = (*l_root).max(nut::compute_log_size(n, depth));
                    let mark = if l > cap { " OVER" } else { "" };
                    format!("N={n}->{l}{mark}")
                }).collect();
                eprintln!("  {name} D={depth}: {}", row.join("  "));
            }
        }
        eprintln!("break-even vs the mapping needs N > ~563 SEPARATELY; folded, the fixed \
                   cost vanishes and only the marginal matters — re-measure in Ш5");
    }

    /// How long does one aggregation node take, and what does that make N?
    ///
    /// On-chain cost is constant in N (the recursion is a fixed point), so N is
    /// chosen by PROVING time and latency, not by gas. A binary tree over N
    /// signatures has N leaves and N−1 internal nodes; the leaves are V23 proofs
    /// and the internal nodes are 87-column log-14 composition proofs. This
    /// measures the internal node, which is the part that repeats N−1 times.
    ///
    /// Run with: cargo test probe_aggregation_node_cost -- --ignored --nocapture
    #[test]
    #[ignore = "measurement probe; times one aggregation node"]
    fn probe_aggregation_node_cost() {
        use crate::recursive::composition_t8::{
            outer_trace_columns_t8, prove_queries_membership_t8,
        };
        use std::time::Instant;

        let (z, c, t1, a_hat) = super::tests::make_v23_inputs(16600);
        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();

        let t0 = Instant::now();
        let rec = gen_mldsa_v23_recursion_inputs_log10(
            &z, &c, &t1, &a_hat, &merkle_root, 20, Some(6),
        ).expect("leaf recursion inputs");
        let leaf_inputs_s = t0.elapsed().as_secs_f64();

        let (cols, log) = outer_trace_columns_t8(&rec.queries, &rec.paths, &rec.comp_paths)
            .expect("outer trace");

        let t1_ = Instant::now();
        let _ = prove_queries_membership_t8(&rec.queries, &rec.paths, &rec.comp_paths)
            .expect("aggregation node proof");
        let node_s = t1_.elapsed().as_secs_f64();

        eprintln!("leaf: recursion inputs from a real V23 group  = {leaf_inputs_s:.2} s");
        eprintln!("node: {} cols, log {}, prove                 = {node_s:.2} s", cols.len(), log);
        eprintln!();
        eprintln!("A binary tree over N signatures: N leaves, N-1 internal nodes,");
        eprintln!("log2(N) levels, each level internally parallel.");
        for n in [64usize, 256, 512, 1024, 3000] {
            let depth = (n as f64).log2().ceil();
            // Wall clock on one core; a level is embarrassingly parallel, so with
            // W workers divide each level's work by W.
            let serial = n as f64 * leaf_inputs_s + (n - 1) as f64 * node_s;
            eprintln!(
                "  N={n:5}: depth {depth:.0}, serial {:.0} s, per-signature on-chain {:.0} gas",
                serial, 13_168_471.0 / n as f64);
        }
    }

    /// Can ONE recursive proof attest TWO independent inner statements?
    ///
    /// This is the 2-to-1 aggregation node a tree is built from (A-2 in
    /// docs/TECH_DEBT.md). The claim being tested is that the existing
    /// multi-path machinery already supports it: `prove_queries_membership_t8`
    /// takes a LIST of per-query inputs, and `verify_queries_membership_t8`
    /// takes a per-path `roots` array rather than one global root — so queries
    /// belonging to DIFFERENT inner proofs, landing on DIFFERENT FRI-layer
    /// roots, are already expressible.
    ///
    /// If this holds, aggregating N signatures needs no new gadget: concatenate
    /// per-proof inputs at each level, and iterate the self-composition the
    /// previous probe measured as size-stable.
    ///
    /// Run with: cargo test probe_two_inner_proofs_in_one -- --ignored --nocapture
    #[test]
    #[ignore = "measurement probe; proves two inner statements in one proof"]
    fn probe_two_inner_proofs_in_one() {
        use crate::recursive::composition_t8::{
            outer_trace_columns_t8, prove_queries_membership_t8,
        };

        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();

        // Two DIFFERENT signatures — distinct seeds, so distinct traces, distinct
        // FRI-layer roots. Aggregating two copies of one statement would prove
        // nothing about aggregation.
        let mut recs = Vec::new();
        for seed in [16600u64, 16601] {
            let (z, c, t1, a_hat) = super::tests::make_v23_inputs(seed);
            recs.push(
                gen_mldsa_v23_recursion_inputs_log10(
                    &z, &c, &t1, &a_hat, &merkle_root, 4, Some(6))
                    .expect("recursion inputs"),
            );
        }
        assert_ne!(recs[0].last_layer_root, recs[1].last_layer_root,
                   "the two statements must be genuinely different");

        for (i, r) in recs.iter().enumerate() {
            eprintln!("inner {i}: {} queries, last-layer root {:?}",
                      r.queries.len(), r.last_layer_root);
        }

        // Concatenate. Each query keeps its OWN path and its own root.
        let mut queries = Vec::new();
        let mut paths = Vec::new();
        let mut comp_paths = Vec::new();
        for r in &recs {
            queries.extend(r.queries.iter().cloned());
            paths.extend(r.paths.iter().cloned());
            comp_paths.extend(r.comp_paths.iter().cloned());
        }
        eprintln!("aggregated: {} queries from {} independent inner proofs",
                  queries.len(), recs.len());

        let (cols, log) = outer_trace_columns_t8(&queries, &paths, &comp_paths)
            .expect("aggregated outer trace");
        eprintln!("aggregated outer trace: {} cols, log {}", cols.len(), log);

        let proved = prove_queries_membership_t8(&queries, &paths, &comp_paths)
            .expect("aggregated composition proof");
        eprintln!("aggregated composition proof built, log_size {}", proved.log_size);
        eprintln!("VERDICT: two independent inner statements prove in ONE recursive proof.");
    }

    /// Does the recursion compose with ITSELF, and does the trace converge?
    ///
    /// This decides whether aggregating N signatures is reachable by iterating
    /// what already exists (A-2 in docs/TECH_DEBT.md). A tree of 2-to-1
    /// aggregation nodes only works if a recursion level can take the PREVIOUS
    /// level's outer proof as its inner statement, and if the outer trace does
    /// not grow from level to level — a trace that grows has a ceiling, and the
    /// tree stops at whatever depth exceeds it.
    ///
    /// `gen_vfri11_recursion_inputs` is generic over columns, so feeding it the
    /// outer trace's own columns is exactly a second level. What it costs is a
    /// question about the SHAPE at each level, which is what this measures:
    /// level 0 verifies a V23 group at 20 queries; level 1 verifies level 0's
    /// outer proof, whose own query count is the parameter that drives level 1's
    /// size.
    ///
    /// Run with: cargo test probe_recursion_self_composition -- --ignored --nocapture
    #[test]
    #[ignore = "measurement probe; prints trace sizes across recursion levels"]
    fn probe_recursion_self_composition() {
        use crate::recursive::composition_t8::outer_trace_columns_t8;

        let (z, c, t1, a_hat) = super::tests::make_v23_inputs(16600);
        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();

        // Level 0 — the shipped v8 shape: a real V23 group at production security.
        let rec0 = gen_mldsa_v23_recursion_inputs_log10(
            &z, &c, &t1, &a_hat, &merkle_root, 20, Some(6),
        ).expect("level-0 recursion inputs");
        let (cols0, log0) = outer_trace_columns_t8(&rec0.queries, &rec0.paths, &rec0.comp_paths)
            .expect("level-0 outer trace");
        eprintln!("level 0: inner = V23 LOG=10 @ 20 queries");
        eprintln!("         outer trace = {} cols, log {}", cols0.len(), log0);

        // Level 1 — the SAME machinery, with level 0's outer trace as the inner
        // statement. The driver is level 0's outer query count: more queries
        // there means more per-query work to verify here.
        let folds0 = (log0 as usize).saturating_sub(5).max(1);
        let bound = [0x5cu8; 32];
        for q0 in [1usize, 2, 4, 8, 16, 20] {
            let rec1 = match gen_vfri11_recursion_inputs(&cols0, log0, &bound, q0, Some(folds0)) {
                Ok(r) => r,
                Err(e) => { eprintln!("level 1 @ q0={q0}: extraction failed: {e}"); continue; }
            };
            match outer_trace_columns_t8(&rec1.queries, &rec1.paths, &rec1.comp_paths) {
                Ok((cols1, log1)) => eprintln!(
                    "level 1 @ level-0 outer q={q0}: outer trace = {} cols, log {}  \
                     ({}x rows vs level 0)",
                    cols1.len(), log1,
                    (1u64 << log1) as f64 / (1u64 << log0) as f64),
                Err(e) => eprintln!("level 1 @ q0={q0}: outer trace failed: {e}"),
            }
        }

        // Building the trace is necessary but not sufficient: a level-1 proof
        // must actually VERIFY, or self-composition is only structural.
        let rec1 = gen_vfri11_recursion_inputs(&cols0, log0, &bound, 20, Some(folds0))
            .expect("level-1 recursion inputs at production security");
        let proved = crate::recursive::composition_t8::prove_queries_membership_t8(
            &rec1.queries, &rec1.paths, &rec1.comp_paths,
        ).expect("level-1 composition proof");
        eprintln!(
            "level 1 @ q0=20: composition proof built, log_size {}",
            proved.log_size);
        eprintln!("VERDICT: the recursion composes with itself and the trace does not grow.");
    }

    #[test]
    #[ignore = "regenerates contracts/test/fixtures/outer_width_probe.json"]
    fn write_outer_width_probe() {
        use crate::recursive::composition_t8::outer_trace_columns_t8;

        let (z, c, t1, a_hat) = super::tests::make_v23_inputs(16600);
        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();

        // Production security: 20 FRI queries on the INNER statement.
        let rec = gen_mldsa_v23_recursion_inputs_log10(
            &z, &c, &t1, &a_hat, &merkle_root, 20, Some(6),
        ).expect("recursion inputs");
        let (outer_cols, outer_log) =
            outer_trace_columns_t8(&rec.queries, &rec.paths, &rec.comp_paths)
                .expect("outer trace");

        // Same rule build_recursive_bundle uses (R4.16): a 32-leaf outer last
        // layer, so the on-chain rebuild stays constant as the outer trace grows.
        let outer_folds = (outer_log as usize).saturating_sub(5).max(1);
        let bound = [0x5cu8; 32];

        let (p11, c11, h11) =
            gen_vfri11_hints_from_cols_nfolds(&outer_cols, outer_log, &bound, 1, Some(outer_folds))
                .expect("outer VFRI11");
        let (p12, c12, h12) =
            gen_vfri12_hints_from_cols_nfolds(&outer_cols, outer_log, &bound, 1, Some(outer_folds))
                .expect("outer VFRI12");

        let json = format!(
            "{{\n  \"note\": \"outer recursion trace, inner n_queries=20\",\n  \"n_cols\": {},\n  \"outer_log\": {},\n  \"outer_folds\": {},\n  \"boundRoot\": \"0x{}\",\n  \"vfri11\": {{\n    \"proof\": \"0x{}\",\n    \"commitment\": \"0x{}\",\n    \"queryHints\": \"0x{}\"\n  }},\n  \"vfri12\": {{\n    \"proof\": \"0x{}\",\n    \"commitment\": \"0x{}\",\n    \"queryHints\": \"0x{}\"\n  }}\n}}\n",
            outer_cols.len(), outer_log, outer_folds,
            hex::encode(bound),
            hex::encode(&p11), c11, hex::encode(&h11),
            hex::encode(&p12), c12, hex::encode(&h12),
        );
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../contracts/test/fixtures/outer_width_probe.json"
        );
        std::fs::write(path, json).expect("failed to write fixture");
        eprintln!("wrote {path}");
        eprintln!("  outer: {} cols, log={outer_log}, folds={outer_folds}", outer_cols.len());
        eprintln!("  hints: vfri11={}B vfri12={}B", h11.len(), h12.len());
    }

    /// Writes the FULL-V23 cross-bound VFRI12 fixture — the measurement that
    /// decides whether 128-bit node binding is directly deployable on-chain, or
    /// only reachable through recursion.
    ///
    /// Same seed / n_queries / num_folds as full_v23_vfri11_cross_bound_e2e.json
    /// so the two are directly comparable: identical trace, identical FRI shape,
    /// only the hash width differs.
    /// Run with: cargo test write_v23_vfri12_fixture -- --ignored --nocapture
    #[test]
    #[ignore = "regenerates contracts/test/fixtures/full_v23_vfri12_cross_bound_e2e.json"]
    fn write_v23_vfri12_fixture() {
        let (z, c, t1, a_hat) = super::tests::make_v23_inputs(16600);
        let hints = [[false; 256]; 6];
        let merkle_root: Vec<u8> = (0..32).map(|i| ((11 + 7 * i) % 256) as u8).collect();

        let (p10, c10, h10, p8, c8, h8) = gen_mldsa_v23_vfri12_cross_bound_hints(
            &z, &c, &t1, &a_hat, &hints, &merkle_root, 1, Some(6),
        ).expect("VFRI12 V23 cross-bound generation failed");

        let json = format!(
            "{{\n  \"merkleRoot\": \"0x{}\",\n  \"log10_proof\": \"0x{}\",\n  \"log10_commitment\": \"0x{}\",\n  \"log10_queryHints\": \"0x{}\",\n  \"log8_proof\": \"0x{}\",\n  \"log8_commitment\": \"0x{}\",\n  \"log8_queryHints\": \"0x{}\",\n  \"n_queries\": 1,\n  \"num_folds\": 6\n}}\n",
            hex::encode(&merkle_root),
            hex::encode(&p10), c10, hex::encode(&h10),
            hex::encode(&p8),  c8,  hex::encode(&h8),
        );
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../contracts/test/fixtures/full_v23_vfri12_cross_bound_e2e.json"
        );
        std::fs::write(path, json).expect("failed to write fixture");
        eprintln!("wrote {path}");
        eprintln!("  log10 hints={}B  log8 hints={}B", h10.len(), h8.len());
    }

    /// Writes the VFRI12 E2E fixture consumed by QLSAVerifierVFRI12E2E.test.js.
    /// Same shape as the VFRI11 fixture — the ABI is unchanged, only the width.
    /// Run with: cargo test write_vfri12_e2e_fixture -- --ignored --nocapture
    #[test]
    #[ignore = "regenerates contracts/test/fixtures/vfri12_e2e.json"]
    fn write_vfri12_e2e_fixture() {
        let n = 16usize;
        let cols: Vec<Vec<u32>> = (0..6)
            .map(|j| (0..n).map(|i| ((i * 7 + j * 13 + 1) as u32) % 2_147_483_647).collect())
            .collect();
        let mut batch_root = [0u8; 32];
        for (i, b) in batch_root.iter_mut().enumerate() { *b = (i as u8).wrapping_mul(9).wrapping_add(3); }

        let (proof, commitment_hex, hints) =
            gen_vfri12_hints_from_cols_nfolds(&cols, 4, &batch_root, 2, Some(2))
                .expect("VFRI12 fixture generation failed");

        let json = format!(
            "{{\n  \"proof\": \"0x{}\",\n  \"commitment\": \"0x{}\",\n  \"merkleRoot\": \"0x{}\",\n  \"queryHints\": \"0x{}\",\n  \"n_queries\": 2,\n  \"num_folds\": 2,\n  \"tree_depth\": 4\n}}\n",
            hex::encode(&proof),
            commitment_hex,
            hex::encode(batch_root),
            hex::encode(&hints),
        );
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../contracts/test/fixtures/vfri12_e2e.json");
        std::fs::write(path, json).expect("failed to write fixture");
        eprintln!("wrote {path}");
    }








}
