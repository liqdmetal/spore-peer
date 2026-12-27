# spore-peer (m³)

P2P long-body transport for **Spore (m³)** — the no-relay, multi-chain private messenger (the project was called mycelium before it was renamed; older notes and history still use that name). Clean-room, BSD-3. Standalone — no derohe dependency.

This is the Rust half. The `spore` messenger binary carries a drop-in Go peer on the same wire protocol (`spore serve --dir <hold> --listen <addr>`, used with `-store sporepeer://host:port`), and the two implementations are exercised against each other in both directions by spore's `scripts/gates.sh`. Shared wire contract: spore's `docs/WIRE_SPEC.md` §5 (frames), §7 (hold layout), §9 (fuzzing); user setup: `docs/PEER_SETUP.md`.

Long bodies never ride a chain block. The sender holds the ECDH-encrypted
body on their own node and advertises only a pointer (whisper); the
recipient fetches the body peer-to-peer over this transport when both are
online, then keys rotate + erase. Nobody but sender and receiver ever holds
the bytes.

Serves and fetches ECDH-encrypted bodies by CID with sha256 integrity on
both sides.

## Build
    cargo build --release

## Usage
Sender holds an encrypted body by CID — written into the hold by the spore
messenger (`spore msg send-e2 ... -store-dir <hold>`, or a `spore share -store
sporepeer://…` upload) — and serves it:
    spore-peer serve --listen 0.0.0.0:8099 --dir <hold>
Recipient fetches it peer-to-peer:
    spore-peer fetch --addr <sender-host:port> --cid <64hex> [--out file]

Relay operators run the daemon under a process manager (the -fabric flag
family serves the relay-fabric verbs on the same socket):
    spore-peer serve --dir <hold> -fabric --pidfile /run/spore-peer/spore-peer.pid \
        --announce-addr relay.example.org:8099
`--pidfile` is written atomically before the bind (parent dirs created);
a graceful stop removes it, a SIGKILL leaves it — the supervisor's
dead-run signal. `--announce-addr` echoes the operator-facing address
(NAT/container boundary) on stderr in the same parse convention as the
`listening on` line.

Peers can also run the DERO rpc2 sync subset on the same port — one node
exchanges its whole store with another in a single pass:
    spore-peer sync --addr <peer-host:port> --dir <store-dir>
    spore-peer push --addr <peer-host:port> --dir <store-dir>   # inverse: ship the peer what it lacks

Stores converge bidirectionally across a managed peer list: add peers once,
then let the loop pull what each peer has and push what it lacks, over one
socket per peer per pass. A dead peer is logged and skipped — convergence
never depends on every peer being online:
    spore-peer peers --dir <store-dir> add <peer-host:port>
    spore-peer peers --dir <store-dir> list
    spore-peer sync-loop --dir <store-dir> --interval 30      # or --once

Integrity is enforced both directions: a body whose sha256 != requested CID
is rejected (`500 cid mismatch`), so a tampered or hostile peer can never
hand you bytes you did not ask for. Pushes are judged by the receiver: the
server recomputes sha256(BODY), stores under the hash it COMPUTED (never the
caller's claimed name), rejects mismatches (`400 body sha256 != BLID`),
enforces a 32 MiB size cap, and writes atomically via temp-file + rename.

The rpc2 subset speaks the reference DERO wire protocol (clean-room): a CBOR
header map `{M: method, S: seq, E: error}` followed by a CBOR payload item,
with `Peer.Handshake`, `Peer.Chain` (topoheight/blid list — the body store is
the ledger, ordered by mtime), `Peer.GetObject` (sha256-verified body fetch)
and `Peer.PutObject` (sha256-verified body push). It coexists with the legacy
JSON cid-fetch protocol per-frame on the same connection.

## Status

- **Release:** `v0.2.0` (the previous tag was `v0.1.0`, 2026-09-13) ships the
  five Rust peer binaries — linux amd64/arm64 (static musl), windows amd64
  (gnu), darwin amd64/arm64 — built by `.github/workflows/release.yml` with
  per-asset `.sha256`, `SHA256SUMS` and SLSA provenance.
- **Since v0.1.0, in v0.2.0:** relay-fabric verbs behind `-fabric`
  (F1 `freg`/`fput`/`fpop`, the operator knobs, `--pidfile`, `--announce-addr`,
  graceful shutdown), the rpc2/CBOR method family on the same socket (F4a),
  write-path hardening (store quota, per-IP put rate limit, optional write
  token), hostile-frame tests, a systemd unit and Windows service wrapper, and
  a libFuzzer target (`fuzz/fuzz_targets/fuzz_p2p_decode.rs`) driven by the
  ClusterFuzzLite batch/cron workflows. Coverage:
  <https://liqdmetal.github.io/spore-peer/coverage/latest/report/linux/report.html>.
- **Elsewhere in the stack, not here:** cover traffic (F4b) is in the spore
  messenger (`internal/fabric/cover.go`); onion publish (F4c) and the Iroh
  sidecar (F4d) are designed in spore's `docs/RELAY_FABRIC_F4.md` and not
  built.

## License
BSD-3-Clause. Standalone clean-room — the framing primitives are vendored in
`src/p2p.rs`.
