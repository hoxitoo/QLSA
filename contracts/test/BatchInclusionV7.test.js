/**
 * Backlog item 7 — "is THIS transaction in a finalized batch?"
 *
 * BatchRegistryV7 records batches; BatchInclusionV7 answers per transaction:
 * a path from the transaction's leaf — (tx hash, the trace roots of the two
 * proofs that verified its signature) — to R, plus R finalized in the registry.
 *
 * Checked against the SAME batch the tree E2E finalizes: the inclusion fixture
 * is generated from the same signatures and its writer asserts the R it
 * rebuilds is that batch's merkleRoot, so a "yes" here is about a real
 * finalized batch, not a tree built for the test.
 *
 * Fixtures: tree_inclusion_e2e.json (cargo test write_tree_inclusion_fixture
 * -- --ignored), tree_recursive_bundles_e2e.json.
 */
"use strict";

const { expect } = require("chai");
const { ethers } = require("hardhat");
const fs = require("fs");
const path = require("path");
const { bundleTuple } = require("../scripts/_testnet");

const INC_FX = path.join(__dirname, "fixtures", "tree_inclusion_e2e.json");
const TREE_FX = path.join(__dirname, "fixtures", "tree_recursive_bundles_e2e.json");
const HAVE = fs.existsSync(INC_FX) && fs.existsSync(TREE_FX);

describe("[item 7] BatchInclusionV7 — one transaction's membership in a finalized batch", function () {
  this.timeout(900_000);
  let inc, tree, incl, registry;

  const args = (m, over = {}) => [
    over.merkleRoot ?? inc.merkleRoot,
    over.txHash ?? m.txHash,
    over.traceRoot10 ?? m.traceRoot10,
    over.traceRoot8 ?? m.traceRoot8,
    over.index ?? m.index,
    over.siblings ?? m.siblings,
  ];

  before(async function () {
    if (!HAVE) return;
    inc = JSON.parse(fs.readFileSync(INC_FX, "utf8"));
    tree = JSON.parse(fs.readFileSync(TREE_FX, "utf8"));
    const [owner] = await ethers.getSigners();
    const v11 = await (await ethers.getContractFactory("QLSAVerifierVFRI11")).deploy();
    const rec = await (await ethers.getContractFactory("QLSAVerifierRecursive")).deploy(await v11.getAddress());
    registry = await (await ethers.getContractFactory("BatchRegistryV7"))
      .deploy(owner.address, await rec.getAddress(), ethers.ZeroHash, 0);
    incl = await (await ethers.getContractFactory("BatchInclusionV7")).deploy();
  });

  it("the fixture is about the finalized fixture batch", function () {
    if (!HAVE) { this.skip(); return; }
    expect(inc.merkleRoot).to.equal(tree.merkleRoot);
    expect(inc.members.length).to.equal(tree.leafCount);
  });

  it("every member's path lands on R (pure check)", async function () {
    if (!HAVE) { this.skip(); return; }
    for (const m of inc.members) {
      expect(await incl.isMember(...args(m))).to.equal(true, `member ${m.index}`);
    }
  });

  it("is NOT included until the registry has finalized R", async function () {
    if (!HAVE) { this.skip(); return; }
    const reg = await registry.getAddress();
    for (const m of inc.members) {
      expect(await incl.isIncluded(reg, ...args(m))).to.equal(false);
    }
    await (await registry.submitBatch(tree.merkleRoot, tree.txListRoot,
      bundleTuple(tree.bundle10), bundleTuple(tree.bundle8), { gasLimit: 16_777_215n })).wait();
    for (const m of inc.members) {
      expect(await incl.isIncluded(reg, ...args(m))).to.equal(true, `member ${m.index}`);
    }
  });

  describe("refusals", function () {
    let m, reg;
    before(async function () {
      if (!HAVE) { this.skip(); return; }
      m = inc.members[1];
      reg = await registry.getAddress();
    });

    it("another transaction on a member's path", async function () {
      const other = ethers.hexlify(Uint8Array.from(ethers.getBytes(m.txHash), (b, i) => (i === 0 ? b ^ 1 : b)));
      expect(await incl.isIncluded(reg, ...args(m, { txHash: other }))).to.equal(false);
    });

    it("bytes 16..31 of the tx hash are NOT bound (124-bit tx_id) — stated, not hidden", async function () {
      // The leaf takes the first 124 bits; this pins that boundary so a change
      // to it is a decision rather than an accident.
      const tail = ethers.getBytes(m.txHash);
      tail[31] ^= 1;
      expect(await incl.isMember(...args(m, { txHash: ethers.hexlify(tail) }))).to.equal(true);
      const head = ethers.getBytes(m.txHash);
      head[15] ^= 0x08; // bit 123 — inside the 124
      expect(await incl.isMember(...args(m, { txHash: ethers.hexlify(head) }))).to.equal(false);
    });

    it("another member's trace roots, or the two swapped", async function () {
      const o = inc.members[0];
      expect(await incl.isIncluded(reg, ...args(m, { traceRoot10: o.traceRoot10 }))).to.equal(false);
      expect(await incl.isIncluded(reg, ...args(m, { traceRoot8: o.traceRoot8 }))).to.equal(false);
      expect(await incl.isIncluded(reg, ...args(m, {
        traceRoot10: m.traceRoot8, traceRoot8: m.traceRoot10 }))).to.equal(false);
    });

    it("the right path at another index, or out of range", async function () {
      expect(await incl.isIncluded(reg, ...args(m, { index: 0 }))).to.equal(false);
      expect(await incl.isIncluded(reg, ...args(m, { index: 2 }))).to.equal(false);
    });

    it("another root, even a finalized-looking one", async function () {
      expect(await incl.isIncluded(reg, ...args(m, {
        merkleRoot: "0x" + "00".repeat(16) + "11".repeat(16) }))).to.equal(false);
    });

    it("a non-canonical spelling of a canonical trace root", async function () {
      // High bytes set: the hash ignores them, so without the check this
      // would pass as the same leaf.
      const high = "0x01" + m.traceRoot10.slice(4);
      expect(await incl.isMember(...args(m, { traceRoot10: high }))).to.equal(false);
    });

    it("the leaf itself presented as R with an empty path is not a batch", async function () {
      const leaf = await incl.batchLeaf(m.txHash, m.traceRoot10, m.traceRoot8);
      expect(await incl.isIncluded(reg, ...args(m, { merkleRoot: leaf, index: 0, siblings: [] })))
        .to.equal(false, "pure membership holds, but no such batch is finalized");
    });
  });

  it("[gas] what a client contract pays to ask", async function () {
    if (!HAVE) { this.skip(); return; }
    const reg = await registry.getAddress();
    const m = inc.members[0];
    // Smallest gas limit at which the view still answers true.
    let lo = 21_000n, hi = 2_000_000n;
    while (hi - lo > 100n) {
      const mid = (lo + hi) / 2n;
      let ok = false;
      try { ok = await incl.isIncluded.staticCall(reg, ...args(m), { gasLimit: mid }); } catch { ok = false; }
      if (ok) hi = mid; else lo = mid;
    }
    console.log(`        [gas] isIncluded, depth ${m.siblings.length}: <= ${hi} (call, incl. 21,000 base)`);
    expect(hi).to.be.lessThan(500_000n);
  });
});
