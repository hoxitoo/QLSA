from __future__ import annotations

import hmac
import ipaddress
import logging
import os
import threading
import time
import uuid as _uuid_mod
from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, field_validator
from starlette.middleware.base import BaseHTTPMiddleware

from aggregator.mempool import DuplicateTxError, MempoolFullError
from aggregator.node import AggregatorNode, ReplayedTxError
from core.keys import derive_address
from core.signing import verify as sig_verify
from core.transaction import Transaction

logger = logging.getLogger(__name__)


# ── Rate-limit configuration ──────────────────────────────────────────────────
# Sliding-window counters keyed by client IP.  No external dependencies.

_TX_LIMIT = 100          # max POST /transactions per IP per minute
_BATCH_LIMIT = 20        # max POST /batch/* per IP per minute
_READ_LIMIT = 200        # max GET /batch/* per IP per minute
_WINDOW_SECS = 60.0
_EVICT_EVERY = 500       # evict stale entries every N calls to avoid unbounded growth

# {ip: deque[timestamp]}  — one deque per IP per bucket
_tx_windows: dict[str, deque[float]] = {}
_batch_windows: dict[str, deque[float]] = {}
_read_windows: dict[str, deque[float]] = {}
_rate_lock = threading.Lock()
_rate_call_count = 0


def _parse_trusted_proxies() -> frozenset[str]:
    """Build the trusted-proxy set from the TRUSTED_PROXIES env var.

    Loopback addresses are always included.  Each comma-separated entry is
    validated with ipaddress.ip_address(); invalid entries are skipped with
    a warning so a misconfigured env var does not silently block all traffic.
    """
    import logging as _log
    _logger = _log.getLogger(__name__)
    base: set[str] = {"127.0.0.1", "::1"}
    raw = os.environ.get("TRUSTED_PROXIES", "")
    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            ipaddress.ip_address(token)
            base.add(token)
        except ValueError:
            _logger.warning("TRUSTED_PROXIES: ignoring invalid IP address %r", token)
    return frozenset(base)


# IPs that route through trusted reverse proxies (read X-Forwarded-For).
# Always includes loopback; extend via TRUSTED_PROXIES env var (comma-separated IPs).
_TRUSTED_PROXIES: frozenset[str] = _parse_trusted_proxies()


def _get_client_ip(request: Request) -> str:
    """Return the real client IP, honouring X-Forwarded-For behind trusted proxies.

    When the immediate peer is a trusted proxy we read X-Forwarded-For and take
    the *rightmost* (last) entry — that is the IP the trusted proxy itself appended
    and therefore cannot be spoofed by the client.  Taking the first entry would
    allow an attacker to inject an arbitrary IP before the proxy sees the request.
    """
    host = request.client.host if request.client else "unknown"
    if host in _TRUSTED_PROXIES:
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            parts = [p.strip() for p in forwarded.split(",") if p.strip()]
            if parts:
                return parts[-1]
    return host


def _check_batch_auth(request: Request) -> JSONResponse | None:
    """Enforce Bearer-token auth on POST /batch/* when QLSA_API_TOKEN is set.

    Batch operations trigger STARK proving (CPU-seconds per call), so on any
    deployment beyond a local demo they must not be publicly invocable.
    When the env var is unset the endpoints stay open (research-prototype
    default) and a warning is logged at startup.

    Returns None when the request is allowed, or a 401/403 JSONResponse.
    """
    expected = os.environ.get("QLSA_API_TOKEN", "")
    if not expected:
        return None
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return JSONResponse(
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
            content={"detail": "missing bearer token"},
        )
    supplied = header[len("Bearer "):]
    if not hmac.compare_digest(supplied.encode(), expected.encode()):
        return JSONResponse(
            status_code=403,
            content={"detail": "invalid bearer token"},
        )
    return None


def _evict_stale(windows: dict[str, deque[float]], cutoff: float) -> None:
    """Remove entries whose last timestamp is older than *cutoff*."""
    stale = [ip for ip, dq in windows.items() if not dq or dq[-1] < cutoff]
    for ip in stale:
        windows.pop(ip, None)  # pop avoids KeyError on concurrent eviction


def _check_rate(windows: dict[str, deque[float]], ip: str, limit: int) -> bool:
    """Return True if the request is allowed, False if the limit is exceeded."""
    global _rate_call_count
    now = time.monotonic()
    cutoff = now - _WINDOW_SECS
    with _rate_lock:
        _rate_call_count += 1
        if _rate_call_count >= _EVICT_EVERY:
            # Evict all window dicts so none grows unboundedly.
            _evict_stale(_tx_windows, cutoff)
            _evict_stale(_batch_windows, cutoff)
            _evict_stale(_read_windows, cutoff)
            _rate_call_count = 0
        dq = windows.setdefault(ip, deque())
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(now)
        return True


class _RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Any) -> Any:
        ip = _get_client_ip(request)
        path = request.url.path
        method = request.method

        if method == "POST" and path == "/transactions":
            if not _check_rate(_tx_windows, ip, _TX_LIMIT):
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": "60"},
                    content={"detail": "rate limit exceeded: max 100 transaction submissions per minute"},
                )
        elif method == "POST" and path.startswith("/batch/"):
            if not _check_rate(_batch_windows, ip, _BATCH_LIMIT):
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": "60"},
                    content={"detail": "rate limit exceeded: max 20 batch operations per minute"},
                )
            auth_error = _check_batch_auth(request)
            if auth_error is not None:
                return auth_error
        elif method == "GET" and path.startswith("/batch/"):
            if not _check_rate(_read_windows, ip, _READ_LIMIT):
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": "60"},
                    content={"detail": "rate limit exceeded: max 200 batch reads per minute"},
                )
        elif method == "GET" and path == "/batches":
            if not _check_rate(_read_windows, ip, _READ_LIMIT):
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": "60"},
                    content={"detail": "rate limit exceeded: max 200 batch reads per minute"},
                )
        elif method == "GET" and path.startswith("/transaction/"):
            if not _check_rate(_read_windows, ip, _READ_LIMIT):
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": "60"},
                    content={"detail": "rate limit exceeded: max 200 reads per minute"},
                )
        elif method == "GET" and path == "/mempool":
            if not _check_rate(_read_windows, ip, _READ_LIMIT):
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": "60"},
                    content={"detail": "rate limit exceeded: max 200 reads per minute"},
                )
        elif method == "GET" and path.startswith("/address/"):
            if not _check_rate(_read_windows, ip, _READ_LIMIT):
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": "60"},
                    content={"detail": "rate limit exceeded: max 200 reads per minute"},
                )
        elif method == "GET" and path in ("/stats", "/node/config"):
            if not _check_rate(_read_windows, ip, _READ_LIMIT):
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": "60"},
                    content={"detail": "rate limit exceeded: max 200 reads per minute"},
                )

        return await call_next(request)


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    if not os.environ.get("QLSA_API_TOKEN"):
        import logging as _log
        _log.getLogger(__name__).warning(
            "QLSA_API_TOKEN is not set — POST /batch/run and /batch/flush are "
            "unauthenticated; anyone can trigger STARK proving (compute DoS). "
            "Set QLSA_API_TOKEN on any non-local deployment."
        )
    app.state.node = AggregatorNode()
    yield


app = FastAPI(title="QLSA Aggregator", version="0.1.0", lifespan=_lifespan)
app.add_middleware(_RateLimitMiddleware)


def _check_batch_id(batch_id: str) -> None:
    """Raise HTTP 400 if batch_id is not a valid UUID."""
    try:
        _uuid_mod.UUID(batch_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="batch_id must be a valid UUID")


def _check_tx_hash(tx_hash: str) -> None:
    """Raise HTTP 400 if tx_hash is not a 64-char lowercase hex string (SHA3-256)."""
    if len(tx_hash) != 64:
        raise HTTPException(status_code=400, detail="tx_hash must be a 64-char hex string")
    try:
        bytes.fromhex(tx_hash)
    except ValueError:
        raise HTTPException(status_code=400, detail="tx_hash must be a valid hex string")


def _check_sender(sender: str) -> None:
    """Raise HTTP 400 if sender is not a 64-char hex address string."""
    if len(sender) != 64:
        raise HTTPException(status_code=400, detail="sender must be a 64-character hex address")
    try:
        bytes.fromhex(sender)
    except ValueError:
        raise HTTPException(status_code=400, detail="sender must be a 64-character hex address")


# ── Request / Response models ─────────────────────────────────────────────────

class TxPayload(BaseModel):
    sender: str
    recipient: str
    amount: int
    nonce: int
    public_key: str   # hex
    signature: str    # hex

    @field_validator("sender", "recipient")
    @classmethod
    def must_be_address(cls, v: str) -> str:
        if len(v) != 64:
            raise ValueError("must be a 64-character hex string (SHA3-256 address)")
        try:
            bytes.fromhex(v)
        except ValueError as exc:
            raise ValueError("must be a valid hex string") from exc
        return v.lower()

    @field_validator("public_key")
    @classmethod
    def must_be_valid_pubkey(cls, v: str) -> str:
        try:
            b = bytes.fromhex(v)
        except ValueError as exc:
            raise ValueError("must be a valid hex string") from exc
        # FIPS 204 ML-DSA public key sizes: 44→1312, 65→1952, 87→2592 bytes
        if len(b) not in {1312, 1952, 2592}:
            raise ValueError(
                f"public_key length {len(b)} B is not a valid ML-DSA key size "
                "(expected 1312, 1952, or 2592 bytes)"
            )
        return v.lower()

    @field_validator("signature")
    @classmethod
    def must_be_valid_signature(cls, v: str) -> str:
        try:
            b = bytes.fromhex(v)
        except ValueError as exc:
            raise ValueError("must be a valid hex string") from exc
        # FIPS 204 ML-DSA signature sizes: 44→2420, 65→3309, 87→4627 bytes
        if len(b) not in {2420, 3309, 4627}:
            raise ValueError(
                f"signature length {len(b)} B is not a valid ML-DSA signature size "
                "(expected 2420, 3309, or 4627 bytes)"
            )
        return v.lower()

    @field_validator("amount", "nonce")
    @classmethod
    def must_be_non_negative(cls, v: int) -> int:
        if v < 0:
            raise ValueError("must be non-negative")
        if v > (1 << 64) - 1:
            raise ValueError("must fit in uint64")
        return v

    @field_validator("amount")
    @classmethod
    def amount_must_be_positive(cls, v: int) -> int:
        if v == 0:
            raise ValueError("amount must be positive (non-zero)")
        return v


class SubmitResponse(BaseModel):
    accepted: bool
    mempool_size: int
    error: str | None = None
    tx_hash: str | None = None  # 64-char hex; set when accepted=True


# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/node/config")
def node_config(request: Request) -> dict[str, Any]:
    """Return static node configuration parameters.

    Useful for operators and SDK clients to discover the security level
    and batch size limits the node was started with.
    """
    node: AggregatorNode = request.app.state.node
    n = node.n_fri_queries
    return {
        "n_fri_queries": n,
        "fri_security_bits": 6 * n + 10,
        "min_batch_size": node.batcher.min_batch_size,
        "max_batch_size": node.batcher.max_batch_size,
        "mempool_capacity": node.mempool.max_size,
        "version": request.app.version,
    }


@app.get("/stats")
def stats(request: Request) -> dict[str, Any]:
    node: AggregatorNode = request.app.state.node
    s = node.stats()
    n = node.n_fri_queries
    return {
        "transactions_received": s.transactions_received,
        "transactions_batched": s.transactions_batched,
        "batches_created": s.batches_created,
        "proofs_generated": s.proofs_generated,
        "pending": node.pending_count(),
        "mempool_dropped": node.mempool.dropped_count,  # txs lost to overflow on recovery
        "n_fri_queries": n,
        "fri_security_bits": 6 * n + 10,  # log_blowup(6) × n + pow_bits(10)
    }


#: Protocols whose flat `has_vfriN` keys predate `witness_protocols`. Frozen —
#: new protocols appear under `witness`, not as new flat keys.
_LEGACY_WITNESS_KEYS = ['vfri7', 'vfri8', 'vfri9', 'vfri10']


def _witness_fields(r: Any) -> dict[str, Any]:
    """Witness-proof fields for a batch response.

    Emits both shapes on purpose.

    `witness_protocols` / `witness` are the ones to build against: they name the
    protocol a proof was generated under, so a client can tell whether what the
    aggregator produced is what the registry it targets will accept. That
    question could not previously be asked — the response enumerated
    VFRI7..VFRI10 as fixed keys, so when the default stack moved to VFRI11 the
    API kept reporting four `false`s and no field said why.

    The flat `has_vfriN` / `vfriN_commitment_*` keys are kept for existing
    clients and are now DERIVED from the protocol registry rather than written
    out by hand, so a new protocol appears here without editing this function.
    """
    fields: dict[str, Any] = {
        "witness_protocols": r.witness_protocols,
        "witness": {
            name: {
                "log10_commitment": w.log10.commitment,
                "log8_commitment": w.log8.commitment,
                # Which registry SHAPE this proof can be submitted to. A client
                # cannot infer it from the name, and submitting to the wrong one
                # fails inside the transaction rather than at the boundary.
                #
                # Derived from the PAYLOAD, not from a list of names: `inner`
                # carries the inner publics that only BatchRegistryV7 takes, so
                # the label cannot disagree with what is actually there. A name
                # list would be a second place to update, and forgetting it would
                # mislabel a recursive proof as direct — the precise failure this
                # field exists to prevent.
                "registry": "recursive" if w.log10.inner is not None else "direct",
            }
            for name, w in r.witness_proofs.items()
        },
    }
    # Legacy flat keys. Only the protocols that existed when clients were written
    # are emitted, so the response shape does not change under them.
    for name in _LEGACY_WITNESS_KEYS:
        w = r.witness_proofs.get(name)
        fields[f"has_{name}"] = w is not None
        fields[f"{name}_commitment_log10"] = w.log10.commitment if w else None
        fields[f"{name}_commitment_log8"] = w.log8.commitment if w else None
    return fields


@app.get("/batches")
def list_batches(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    proven: bool | None = Query(default=None),
) -> dict[str, Any]:
    """Return recent batches, newest first.

    ``limit`` caps the number returned (1–200, default 50).
    ``proven`` filters by proof status when provided: ``true`` returns only proven batches,
    ``false`` returns only unproven batches.  ``total`` reflects the filtered count.
    """
    node: AggregatorNode = request.app.state.node
    results = node.history()          # oldest → newest; thread-safe snapshot
    if proven is not None:
        results = [r for r in results if r.is_proven == proven]
    sliced = results[-limit:][::-1]   # take newest N from filtered, then reverse to newest-first
    return {
        "batches": [
            {
                "batch_id": r.batch.batch_id,
                "tx_count": len(r.batch.transactions),
                "merkle_root": r.batch.merkle_root.hex(),
                "is_proven": r.is_proven,
                "stark_commitment": r.commitment,
                "has_witness": r.has_witness,
                "witness_commitment": r.witness_commitment,
                **_witness_fields(r),
            }
            for r in sliced
        ],
        "total": len(results),
    }


@app.get("/transaction/{tx_hash}")
def transaction_status(tx_hash: str, request: Request) -> dict[str, Any]:
    """Look up a transaction by its SHA3-256 hex hash.

    Returns the transaction's current lifecycle status:
    - ``"pending"``  — in the mempool, not yet batched
    - ``"batched"``  — included in a batch (``batch_id`` is set)

    Returns 400 if tx_hash is not a 64-char hex string.
    Returns 404 if the transaction is not found in the mempool or recent history.
    """
    _check_tx_hash(tx_hash)
    node: AggregatorNode = request.app.state.node
    if node.mempool.contains(tx_hash):
        return {"tx_hash": tx_hash, "status": "pending", "batch_id": None}
    batch_id = node.get_transaction_batch(tx_hash)
    if batch_id is not None:
        return {"tx_hash": tx_hash, "status": "batched", "batch_id": batch_id}
    raise HTTPException(status_code=404, detail=f"transaction {tx_hash!r} not found")


@app.get("/transaction/{tx_hash}/inclusion")
def transaction_inclusion(tx_hash: str, request: Request) -> dict[str, Any]:
    """This transaction's proof of membership in its batch root R.

    The fields are the arguments of ``BatchInclusionV7.isIncluded(registry,
    merkleRoot, txHash, traceRoot10, traceRoot8, index, siblings)`` besides the
    registry. Whether R is FINALIZED is the registry's answer, not this node's —
    ``isIncluded`` asks it on-chain.

    Returns 409 while the transaction is still pending, 404 when it is unknown
    or its batch carries no tree proof (``prove_tree`` was off).
    """
    _check_tx_hash(tx_hash)
    tx_hash = tx_hash.lower()
    node: AggregatorNode = request.app.state.node
    if node.mempool.contains(tx_hash):
        raise HTTPException(status_code=409, detail="transaction is pending, not yet batched")
    found = node.get_inclusion(tx_hash)
    if found is None:
        raise HTTPException(
            status_code=404,
            detail="no inclusion proof: transaction unknown, or its batch has no tree proof",
        )
    result, proof = found
    merkle_root = result.tree_merkle_root
    if merkle_root is None:  # get_inclusion returns only tree-proved batches
        raise HTTPException(status_code=500, detail="batch lost its tree proof")
    return {
        "batch_id": result.batch.batch_id,
        "merkle_root": "0x" + merkle_root.hex(),
        **proof.to_json(),
    }


@app.get("/mempool")
def mempool_status(
    request: Request,
    limit: int = Query(default=100, ge=1, le=1000),
) -> dict[str, Any]:
    """Return a snapshot of the current mempool.

    ``size`` is the current number of pending transactions.
    ``capacity`` is the maximum size configured for this node.
    ``tx_hashes`` contains the first ``min(size, limit)`` pending transaction
    hashes in FIFO (submission) order.
    """
    node: AggregatorNode = request.app.state.node
    return {
        "size": node.mempool.size(),
        "capacity": node.mempool.max_size,
        "tx_hashes": node.mempool.peek_hashes(limit),
    }


@app.get("/address/{sender}/transactions")
def sender_transactions(
    sender: str,
    request: Request,
    limit: int = Query(default=100, ge=1, le=1000),
) -> dict[str, Any]:
    """Return tx_hashes for a sender address (pending + batched, newest-first).

    ``sender`` must be a 64-character hex address (SHA3-256 of the public key).
    ``limit`` caps the total returned (1–1000, default 100).
    ``pending_count`` indicates how many of the returned hashes are currently in
    the mempool.  ``total`` is the sender's total tx count (pending + batched)
    before the limit is applied.

    Returns 400 if ``sender`` is not a 64-char hex string.
    """
    sender_lc = sender.lower()
    _check_sender(sender_lc)
    node: AggregatorNode = request.app.state.node
    # Pending txs: linear scan of mempool, oldest-first; reverse to newest-first
    pending_oldest_first = node.mempool.get_pending_by_sender(sender_lc)
    pending = list(reversed(pending_oldest_first))
    # Batched txs: already newest-first, up to _MAX_SENDER_HISTORY
    batched = node.get_sender_transactions(sender_lc, limit=500)
    total = len(pending) + len(batched)
    combined = (pending + batched)[:limit]
    return {
        "sender": sender_lc,
        "tx_hashes": combined,
        "pending_count": len(pending),
        "total": total,
        "limit": limit,
    }


@app.get("/batch/{batch_id}/transactions")
def batch_transactions(batch_id: str, request: Request) -> dict[str, Any]:
    """Return the ordered list of transaction hashes in a batch.

    Returns 400 if batch_id is not a valid UUID.
    Returns 404 if the batch is not found in recent history.
    """
    _check_batch_id(batch_id)
    node: AggregatorNode = request.app.state.node
    result = node.get_batch(batch_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"batch {batch_id!r} not found")
    return {
        "batch_id": batch_id,
        "tx_count": len(result.batch.transactions),
        "tx_hashes": [tx.tx_hash().hex() for tx in result.batch.transactions],
    }


@app.post("/transactions", response_model=SubmitResponse)
def submit_transaction(payload: TxPayload, request: Request) -> SubmitResponse:
    node: AggregatorNode = request.app.state.node
    try:
        pub_key = bytes.fromhex(payload.public_key)
        sig_bytes = bytes.fromhex(payload.signature)
        tx = Transaction(
            sender=payload.sender,
            recipient=payload.recipient,
            amount=payload.amount,
            nonce=payload.nonce,
            public_key=pub_key,
        )
        # Verify signature at ingestion time — prevents mempool flooding with
        # invalid transactions that would cause batch creation to fail later.
        if not sig_verify(tx.to_bytes(), sig_bytes, pub_key):
            return SubmitResponse(
                accepted=False,
                mempool_size=node.pending_count(),
                error="invalid signature",
            )
        if payload.sender != derive_address(pub_key):
            return SubmitResponse(
                accepted=False,
                mempool_size=node.pending_count(),
                error="sender does not match public key",
            )
        tx.signature = sig_bytes
        node.submit(tx)
        return SubmitResponse(
            accepted=True,
            mempool_size=node.pending_count(),
            tx_hash=tx.tx_hash().hex(),
        )
    except DuplicateTxError:
        return SubmitResponse(
            accepted=False,
            mempool_size=node.pending_count(),
            error="duplicate transaction: already in mempool",
        )
    except ReplayedTxError:
        return SubmitResponse(
            accepted=False,
            mempool_size=node.pending_count(),
            error="transaction already batched",
        )
    except MempoolFullError:
        return SubmitResponse(
            accepted=False, mempool_size=node.pending_count(), error="mempool full",
        )
    except ValueError:
        # Do not echo internal validation text to the client; log it server-side.
        logger.warning("rejected malformed transaction submission", exc_info=True)
        return SubmitResponse(
            accepted=False, mempool_size=node.pending_count(),
            error="invalid transaction",
        )


def _tree_fields(result: Any) -> dict[str, Any]:
    """Whether the batch carries the aggregation-tree proof, and its R — the
    ``merkleRoot`` ``BatchRegistryV7`` and ``BatchInclusionV7`` take. Not the
    same value as ``merkle_root`` above, which is the pre-proof SHA3 root."""
    r = result.tree_merkle_root
    return {
        "has_tree_proof": result.has_tree_proof,
        "tree_merkle_root": None if r is None else "0x" + r.hex(),
        "tree_leaf_count": result.tree_leaf_count,
    }


@app.post("/batch/run")
def batch_run(
    request: Request,
    prove_witnesses: bool = Query(default=False),
    prove_tree: bool = Query(default=False),
) -> dict[str, Any]:
    """``prove_tree=true`` aggregates EVERY signature into the tree proof for
    ``BatchRegistryV7`` and gives each transaction an inclusion proof
    (``GET /transaction/{tx_hash}/inclusion``); without it there is none."""
    node: AggregatorNode = request.app.state.node
    result = node.run_cycle(prove_witnesses=prove_witnesses, prove_tree=prove_tree)
    if result is None:
        return {"status": "no_batch", "reason": "insufficient transactions in mempool"}
    return {
        "status": "ok",
        "batch_id": result.batch.batch_id,
        "tx_count": len(result.batch.transactions),
        "merkle_root": result.batch.merkle_root.hex(),
        "is_proven": result.is_proven,
        "stark_commitment": result.commitment,
        "has_witness": result.has_witness,
        "witness_commitment": result.witness_commitment,
        **_witness_fields(result),
        **_tree_fields(result),
    }


@app.get("/batch/{batch_id}")
def batch_status(batch_id: str, request: Request) -> dict[str, Any]:
    """Return status for a previously created batch.

    Returns 400 if batch_id is not a valid UUID.
    Returns 404 if the batch_id is unknown to this node.
    """
    _check_batch_id(batch_id)
    node: AggregatorNode = request.app.state.node
    result = node.get_batch(batch_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"batch {batch_id!r} not found")
    return {
        "batch_id": batch_id,
        "tx_count": len(result.batch.transactions),
        "merkle_root": result.batch.merkle_root.hex(),
        "is_proven": result.is_proven,
        "stark_commitment": result.commitment,
        "has_witness": result.has_witness,
        "witness_commitment": result.witness_commitment,
        **_witness_fields(result),
        **_tree_fields(result),
    }


@app.get("/batch/{batch_id}/witness")
def batch_witness(batch_id: str, request: Request) -> dict[str, Any]:
    """Return witness proof metadata for a previously created batch.

    Returns 400 if batch_id is not a valid UUID.
    Returns 404 if the batch_id is unknown to this node.
    Returns has_witness=false if the batch exists but was created without
    prove_witnesses=true.
    """
    _check_batch_id(batch_id)
    node: AggregatorNode = request.app.state.node
    result = node.get_batch(batch_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"batch {batch_id!r} not found")
    n = node.n_fri_queries
    if not result.has_witness:
        return {
            "batch_id": batch_id, "has_witness": False,
            "witness_protocols": [],
            "witness": {},
            "has_vfri7": False, "has_vfri8": False, "has_vfri9": False, "has_vfri10": False,
            "n_fri_queries": n, "fri_security_bits": 6 * n + 10,
        }
    return {
        "batch_id": batch_id,
        "has_witness": True,
        "onchain_commitment": result.witness_commitment,
        "c_tilde_hex": result.witness_c_tilde_hex,
        "max_norms": result.witness_max_norms,
        **_witness_fields(result),
        "n_fri_queries": n,
        "fri_security_bits": 6 * n + 10,
    }

@app.post("/batch/flush")
def batch_flush(
    request: Request,
    prove_witnesses: bool = Query(default=False),
    prove_tree: bool = Query(default=False),
) -> dict[str, Any]:
    """``prove_tree=true`` aggregates EVERY signature into the tree proof for
    ``BatchRegistryV7`` and gives each transaction an inclusion proof
    (``GET /transaction/{tx_hash}/inclusion``); without it there is none."""
    node: AggregatorNode = request.app.state.node
    result = node.force_cycle(prove_witnesses=prove_witnesses, prove_tree=prove_tree)
    if result is None:
        return {"status": "empty"}
    return {
        "status": "ok",
        "batch_id": result.batch.batch_id,
        "tx_count": len(result.batch.transactions),
        "merkle_root": result.batch.merkle_root.hex(),
        "is_proven": result.is_proven,
        "stark_commitment": result.commitment,
        "has_witness": result.has_witness,
        "witness_commitment": result.witness_commitment,
        **_witness_fields(result),
        **_tree_fields(result),
    }
