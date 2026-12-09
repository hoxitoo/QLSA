"""Backlog item 7, delivery: a client gets ITS transaction's inclusion proof.

`BatchInclusionV7.isIncluded` answers "is this transaction in a finalized
batch" on-chain; this file covers the path that hands a client the arguments:
extension -> `TreeRecursiveBundlesResult.inclusion` -> `BatchResult` ->
`AggregatorNode.get_inclusion` -> `GET /transaction/{hash}/inclusion` -> SDK
(`LocalClient` / `HttpClient.get_inclusion`).

Most tests stub the proof — proving a real tree takes ~40 s per signature —
and check the plumbing and the HTTP contract (400 / 404 / 409 / 200). The one
real test (needs the PyO3 extension) checks what the stubs cannot: that the
proofs the prover hands back are in batch order and about the right
transactions. That the proofs LAND ON R is checked where the hashing lives:
Rust `the_aggregation_tree_hands_out_the_same_inclusion_proofs` and the
Solidity `BatchInclusionV7.test.js`.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from stark.prover import InclusionProof, TreeRecursiveBundlesResult, _inclusion_from_ext

try:
    import qlsa_stark_stwo  # noqa: F401

    HAVE_EXT = True
except ImportError:
    HAVE_EXT = False

needs_ext = pytest.mark.skipif(not HAVE_EXT, reason="PyO3 extension not installed")

H = lambda b: bytes([b]) * 32  # noqa: E731
ROOT = bytes(16) + bytes([0x11]) * 16
PROOF = InclusionProof(
    tx_hash=H(0xAB),
    trace_root10=bytes(16) + bytes([0x22]) * 16,
    trace_root8=bytes(16) + bytes([0x33]) * 16,
    index=1,
    siblings=(bytes(16) + bytes([0x44]) * 16,),
)


def _stub_found() -> tuple[SimpleNamespace, InclusionProof]:
    return SimpleNamespace(batch=SimpleNamespace(batch_id="b-1"), tree_merkle_root=ROOT), PROOF


# ── the Python types ──────────────────────────────────────────────────────────


def test_to_json_is_the_contract_argument_shape() -> None:
    j = PROOF.to_json()
    assert j["tx_hash"] == "0x" + "ab" * 32
    assert j["index"] == 1
    assert j["siblings"] == ["0x" + "00" * 16 + "44" * 16]


def test_the_extension_dict_is_parsed_and_lengths_are_checked() -> None:
    d = {
        "txHash": "0x" + "ab" * 32, "traceRoot10": "0x" + "22" * 32,
        "traceRoot8": "0x" + "33" * 32, "index": 0, "siblings": ["0x" + "44" * 32],
    }
    p = _inclusion_from_ext(d)
    assert p.tx_hash == H(0xAB) and p.index == 0 and len(p.siblings) == 1
    with pytest.raises(RuntimeError, match="32"):
        _inclusion_from_ext({**d, "traceRoot8": "0x" + "33" * 31})


def test_inclusion_for_finds_by_tx_hash_not_by_position() -> None:
    other = InclusionProof(H(1), PROOF.trace_root10, PROOF.trace_root8, 0, ())
    res = TreeRecursiveBundlesResult(
        log10=None, log8=None, merkle_root=ROOT, leaf_count=2, n_queries=1,  # type: ignore[arg-type]
        inclusion=(other, PROOF),
    )
    assert res.inclusion_for(H(0xAB)) is PROOF
    assert res.inclusion_for(H(1)) is other
    assert res.inclusion_for(H(2)) is None


# ── GET /transaction/{hash}/inclusion ─────────────────────────────────────────


@pytest.fixture()
def api():  # type: ignore[no-untyped-def]
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    import aggregator.api as api_mod
    from aggregator.api import app

    with api_mod._rate_lock:
        api_mod._tx_windows.clear()
        api_mod._batch_windows.clear()
        api_mod._read_windows.clear()
    with TestClient(app) as c:
        yield c


def test_api_refuses_a_malformed_hash(api) -> None:  # type: ignore[no-untyped-def]
    assert api.get("/transaction/deadbeef/inclusion").status_code == 400


def test_api_unknown_transaction_is_404(api) -> None:  # type: ignore[no-untyped-def]
    assert api.get(f"/transaction/{'a' * 64}/inclusion").status_code == 404


def test_api_serves_the_proof_with_the_batch_root(api, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    node = api.app.state.node
    monkeypatch.setattr(node, "get_inclusion", lambda h: _stub_found() if h == "ab" * 32 else None)
    resp = api.get(f"/transaction/{'AB' * 32}/inclusion")  # case-insensitive
    assert resp.status_code == 200
    d = resp.json()
    assert d["batch_id"] == "b-1"
    assert d["merkle_root"] == "0x" + ROOT.hex()
    assert d["tx_hash"] == "0x" + "ab" * 32
    assert d["trace_root10"].endswith("22" * 16)
    assert d["index"] == 1 and len(d["siblings"]) == 1


def test_api_pending_transaction_is_409(api, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    node = api.app.state.node
    monkeypatch.setattr(node.mempool, "contains", lambda h: True)
    assert api.get(f"/transaction/{'a' * 64}/inclusion").status_code == 409


# ── SDK ───────────────────────────────────────────────────────────────────────


def test_local_client_returns_none_for_unknown_and_the_proof_when_found(monkeypatch) -> None:
    from sdk.python.qlsa import LocalClient, TransactionInclusion

    client = LocalClient()
    assert client.get_inclusion("a" * 64) is None
    monkeypatch.setattr(client._node, "get_inclusion", lambda h: _stub_found())
    inc = client.get_inclusion("ab" * 32)
    assert isinstance(inc, TransactionInclusion)
    assert inc.merkle_root == "0x" + ROOT.hex()
    root, tx, t10, t8, idx, sibs = inc.contract_args()
    assert (root, tx, idx) == ("0x" + ROOT.hex(), "0x" + "ab" * 32, 1)
    assert t10.endswith("22" * 16) and t8.endswith("33" * 16) and len(sibs) == 1


def test_http_client_maps_404_and_409_to_none_and_200_to_the_proof(monkeypatch) -> None:
    pytest.importorskip("fastapi")
    from starlette.testclient import TestClient

    import aggregator.api as api_mod
    from aggregator.api import app
    from sdk.python.qlsa import HttpClient

    with api_mod._rate_lock:
        api_mod._read_windows.clear()
    with TestClient(app, base_url="http://test") as tc:
        client = HttpClient("http://test", _client=tc)
        assert client.get_inclusion("a" * 64) is None  # 404
        node = app.state.node
        monkeypatch.setattr(node.mempool, "contains", lambda h: h == "c" * 64)
        assert client.get_inclusion("c" * 64) is None  # 409
        monkeypatch.setattr(node, "get_inclusion", lambda h: _stub_found())
        inc = client.get_inclusion("ab" * 32)
        assert inc is not None and inc.batch_id == "b-1" and inc.index == 1


def test_api_batch_endpoints_pass_prove_tree_to_the_node(api, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Without this, `GET .../inclusion` could never return a proof through the
    API: `/batch/run` and `/batch/flush` did not take `prove_tree` at all
    (found 2026-12-09, while wiring this file's end-to-end test)."""
    node = api.app.state.node
    seen: dict[str, object] = {}

    def capture(**kw: object) -> None:
        seen.update(kw)
        return None

    monkeypatch.setattr(node, "force_cycle", capture)
    monkeypatch.setattr(node, "run_cycle", capture)
    api.post("/batch/flush?prove_tree=true")
    assert seen.get("prove_tree") is True
    seen.clear()
    api.post("/batch/run")
    assert seen.get("prove_tree") is False


# ── the real thing ────────────────────────────────────────────────────────────


@needs_ext
def test_a_real_batch_hands_every_member_its_own_proof(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """The client's whole path, with real ML-DSA-65 signatures: `HttpClient`
    submits two signed transactions, flushes with `prove_tree=True`, and asks
    for each one's inclusion proof. Each proof must be about ITS transaction,
    under the batch's R as `BatchStatus.tree_merkle_root` reports it — the
    property a shifted list would break silently.

    With `QLSA_EXPORT_INCLUSION=<path>` it also writes the finalizable batch and
    the proofs as JSON, for `contracts/scripts/check_inclusion.js` to verify
    on-chain (submitBatch, then isIncluded per member)."""
    import json
    import os

    pytest.importorskip("fastapi")
    from starlette.testclient import TestClient

    import aggregator.api as api_mod
    from aggregator.api import app
    from sdk.python.qlsa import HttpClient, TransactionBuilder, Wallet

    with api_mod._rate_lock:
        api_mod._tx_windows.clear()
        api_mod._batch_windows.clear()
        api_mod._read_windows.clear()
    with TestClient(app, base_url="http://test") as tc:
        client = HttpClient("http://test", _client=tc)
        hashes = []
        for i in range(2):
            with Wallet.generate() as wallet:
                tx = TransactionBuilder(wallet).build(recipient="%064x" % (i + 7), amount=i + 1)
                r = client.submit(tx)
            assert r.accepted and r.tx_hash is not None
            hashes.append(r.tx_hash)
            # Before batching: pending, no proof yet.
            assert client.get_inclusion(r.tx_hash) is None

        status = client.flush(prove_tree=True)
        assert status is not None and status.has_tree_proof
        assert status.tree_merkle_root is not None

        proofs = [client.get_inclusion(h) for h in hashes]
        for h, p in zip(hashes, proofs):
            assert p is not None
            assert p.tx_hash == "0x" + h
            assert p.merkle_root == status.tree_merkle_root
            assert p.batch_id == status.batch_id
        assert sorted(p.index for p in proofs if p) == [0, 1]

        out = os.environ.get("QLSA_EXPORT_INCLUSION")
        if out:
            result = app.state.node.get_batch(status.batch_id)
            tb = result.tree_bundles

            def bundle(b):  # type: ignore[no-untyped-def]
                return {
                    "inner": b.as_inner_publics(),
                    "outerProof": "0x" + bytes(b.outer_proof).hex(),
                    "outerCommitment": b.outer_commitment if b.outer_commitment.startswith("0x")
                    else "0x" + b.outer_commitment,
                    "outerHints": "0x" + bytes(b.outer_hints).hex(),
                    "lastLayerEvals": list(b.last_layer_evals),
                }

            with open(out, "w") as f:
                json.dump({
                    "merkleRoot": status.tree_merkle_root,
                    "txListRoot": "0x" + result.tx_list_root.hex(),
                    "nQueries": tb.n_queries,
                    "bundle10": bundle(tb.log10),
                    "bundle8": bundle(tb.log8),
                    "members": [p.__dict__ for p in proofs],
                }, f, indent=2)


def test_a_hash_read_back_from_a_proof_can_be_passed_in(monkeypatch) -> None:
    """`TransactionInclusion.tx_hash` carries `0x`; the API keys on bare
    lowercase hex and answers 400 to anything else. Found in review
    (2026-12-09): passing a proof's own hash back in failed."""
    pytest.importorskip("fastapi")
    from starlette.testclient import TestClient

    import aggregator.api as api_mod
    from aggregator.api import app
    from sdk.python.qlsa import HttpClient, LocalClient

    seen: list[str] = []

    def lookup(h: str):  # type: ignore[no-untyped-def]
        seen.append(h)
        return _stub_found()

    local = LocalClient()
    monkeypatch.setattr(local._node, "get_inclusion", lookup)
    assert local.get_inclusion("0x" + "AB" * 32) is not None
    with api_mod._rate_lock:
        api_mod._read_windows.clear()
    with TestClient(app, base_url="http://test") as tc:
        monkeypatch.setattr(app.state.node, "get_inclusion", lookup)
        inc = HttpClient("http://test", _client=tc).get_inclusion("0x" + "AB" * 32)
        assert inc is not None
    assert seen == ["ab" * 32, "ab" * 32]
