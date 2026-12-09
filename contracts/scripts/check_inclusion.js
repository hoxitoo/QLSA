// The end of the client's path, on-chain: does BatchInclusionV7 say "yes" for
// each transaction, using exactly what the aggregator handed out?
//
// Input: the JSON written by
//   QLSA_EXPORT_INCLUSION=<path> python3 -m pytest \
//     tests/test_inclusion_delivery.py -k real_batch
// — a batch of REAL ML-DSA-65 signatures, submitted through HttpClient,
// flushed with prove_tree=True, and each member's proof fetched back through
// GET /transaction/{hash}/inclusion.
//
// Steps (hardhat's in-process network unless --network is given):
//   1. deploy QLSAVerifierVFRI11 + QLSAVerifierRecursive (or reuse VERIFIER_ADDRESS),
//      a mapping-mode BatchRegistryV7 and BatchInclusionV7;
//   2. isIncluded is false for every member BEFORE the batch is finalized;
//   3. submitBatch(merkleRoot, txListRoot, bundle10, bundle8);
//   4. isIncluded is true for every member, and false for a tampered tx hash.
// Exits non-zero on any mismatch.
//
// Usage: INCLUSION_JSON=<path> npx hardhat run scripts/check_inclusion.js
"use strict";

const hre = require("hardhat");
const fs = require("fs");
const { bundleTuple } = require("./_testnet");

async function main() {
  const { ethers } = hre;
  const file = (process.env.INCLUSION_JSON || "").trim();
  if (!file) throw new Error("INCLUSION_JSON must name the exported batch");
  const x = JSON.parse(fs.readFileSync(file, "utf8"));
  const [owner] = await ethers.getSigners();

  let verifier = (process.env.VERIFIER_ADDRESS || "").trim();
  if (!verifier) {
    const v11 = await (await ethers.getContractFactory("QLSAVerifierVFRI11")).deploy();
    const rec = await (await ethers.getContractFactory("QLSAVerifierRecursive")).deploy(await v11.getAddress());
    verifier = await rec.getAddress();
  }
  const registry = await (await ethers.getContractFactory("BatchRegistryV7"))
    .deploy(owner.address, verifier, ethers.ZeroHash, 0);
  const incl = await (await ethers.getContractFactory("BatchInclusionV7")).deploy();
  const reg = await registry.getAddress();

  const ask = (m, txHash = m.tx_hash) => incl.isIncluded(
    reg, m.merkle_root, txHash, m.trace_root10, m.trace_root8, m.index, m.siblings);
  let failures = 0;
  const expect = (cond, what) => {
    console.log(`  ${cond ? "ok  " : "FAIL"} ${what}`);
    if (!cond) failures++;
  };

  console.log(`batch R ${x.merkleRoot}, ${x.members.length} members, q=${x.nQueries}`);
  for (const m of x.members) {
    expect(m.merkle_root === x.merkleRoot, `member ${m.index}: proof names the batch's R`);
    expect(!(await ask(m)), `member ${m.index}: NOT included before finalization`);
  }

  const tx = await registry.submitBatch(x.merkleRoot, x.txListRoot,
    bundleTuple(x.bundle10), bundleTuple(x.bundle8), { gasLimit: 16_777_215n });
  const rc = await tx.wait();
  expect(rc.status === 1 && (await registry.isBatchFinalized(x.merkleRoot)),
    `submitBatch finalized the batch (${rc.gasUsed} gas)`);

  for (const m of x.members) {
    expect(await ask(m), `member ${m.index} (${m.tx_hash.slice(0, 10)}…): included`);
    // Flip a bit in the FIRST byte — inside the 124-bit tx_id the leaf binds
    // (the last bytes are outside it; BatchInclusionV7.test.js pins that).
    const inside = "0x" + (parseInt(m.tx_hash.slice(2, 4), 16) ^ 1).toString(16).padStart(2, "0")
      + m.tx_hash.slice(4);
    expect(!(await ask(m, inside)), `member ${m.index}: a different transaction is refused`);
  }

  if (failures) {
    console.error(`${failures} check(s) failed`);
    process.exitCode = 1;
  } else {
    console.log("all checks passed");
  }
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
