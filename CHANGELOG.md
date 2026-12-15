# Changelog

## [Unreleased]

### Security and network exposure
- Prometheus metrics (`/metrics`, `/health`) now bind `127.0.0.1` by default (previously `0.0.0.0`), with `--metricsbind=<addr>` to override, per-client deadlines, and strict route filtering.
- BIP-78 PayJoin receiver (`POST /payjoin`) is now opt-in via `--payjoin-receiver` / `payjoin-receiver=1` (off by default).
- Enforced an overall request-header deadline on the RPC server, restrictive permissions on wallet files, and locked-wallet checks in `importdescriptors` (storing only public descriptors); `walletpassphrase` now relocks on expiry.
- Hardened P2P ingestion: PoW verification on received headers, decode allocation caps, compact-block and `inv` throttling, handshake and receive deadlines, bounded v2 shortid discard loop, low-work header queue and block-buffer byte caps, serving `getdata` transactions only after announcing them, honouring `fRelay=false` and block-relay-only peers, and never banning local peers on receive errors.
- Retained the RocksDB directory lock across the lifetime of the node.

### Consensus, script, and validation
- Added a persistent script-verification thread pool (`--par`), precomputed BIP-143/BIP-341 sighash digests per transaction, O(n log n) duplicate-input checking, an O(1) tapscript condition stack, and witness-keyed script caching.
- Fixed BIP-68 coin median-time-past ancestor walk and unsigned version check, empty-signature `FindAndDelete` in `CHECKMULTISIG`, empty-signature encoding checks, lax DER long-form handling, compact-target rejection (negative, zero, overflow), and obsolete `nVersion` header rejection (`bad-version`).
- Added a real chain lock (`cs_main`) across P2P, RPC, REST, and pruner threads; fixed BIP-30 duplicate handling, MTP ring rewind on disconnect, failed-reorg recovery, and persistence of invalid-block status across restarts.
- Verified mainnet UTXO-set parity (`gettxoutsetinfo` `hash_serialized_3`) against Bitcoin Core v31.1 from genesis to height 958,794 with `--noassumevalid`.

### Mempool and policy
- Added cluster/chunk linearization, package RBF and staged RBF conflict eviction (only after all policy gates pass), ephemeral-dust policy, and P2A witness dust threshold.
- Aligned single-transaction and package `testmempoolaccept` / `submitpackage`, `maxmempool` enforcement, zero-input conservation checks, P2SH redeemScript sigop limits, reject reason strings, and post-reorg mempool eviction with Bitcoin Core.

### Storage, pruning, and shutdown
- Took `cs_main` in pruners and deleted undo data alongside pruned block bodies; implemented `dumptxoutset` rollback via `TemporaryRollback` on undo data and snapshot hash verification in `--load-snapshot`.
- Improved shutdown responsiveness by routing `stop` through the `SIGTERM` path, interrupting blocking P2P sockets, and using WAL fsync.

### RPC, REST, and wallet
- Added `setmocktime` (regtest only; 140 dispatched RPC methods total), `send`, `backupwallet`, `restorewallet`, and `--fallbackfee=<BTC/kvB>`.
- Fixed `listtransactions`, `listunspent` maturity and filters, `getwalletinfo` balances and transaction counts, `tr()` descriptor script-tree merkle root, `multi()` bounds, PSBT `TAP_BIP32_DERIVATION` leaf-hash bounds, and per-request wallet lifetime.
- Improved Core parity for `getblocktemplate` (segwit fields), `getrawtransaction` (prevout/fee), `getpeerinfo`, `getblockheader`, `submitblock`, `stop`, and REST `/rest/mempool/contents.json` verbose output and filter-header walks.

### Build and documentation
- Added `zig build test-unit` (honouring `-Dtest-filter`); switched recommended release builds to `zig build -Doptimize=ReleaseSafe` and refreshed `README.md` and `docs/`.

## v1.0.2 — 2026-09-16

Changes since `v1.0.0`:

- feat: background backfill of genesis→snapshot-base after `--load-snapshot` (headers and bodies into the height index so historical heights become available once the gap closes).
- fix: `getblockchaininfo` reports `pruned=true` and `pruneheight` when the height index has a snapshot prefix gap; `getblockhash` of an unretained height returns `-1` ("Block not available (pruned data)").
- fix: reject invalid RPC inputs that Core rejects (`combinerawtransaction`, `deriveaddresses`, `getindexinfo`, `signrawtransactionwithkey`, `gettxoutsetinfo`, `addnode`, `clearbanned`, `getnetworkhashps`, `getblocktemplate`, `testmempoolaccept`).
- fix: rate-limit repeated/unresolvable `REORG-CANDIDATE` header announcements and avoid re-requesting too-deep genesis-rooted batches with the active-chain locator.
- fix: enforce minimum chainwork at assumeUTXO height and verify checkpoints in `insertHeader` and `validateBlockForIBD`.
- fix: persist and reconstruct genesis-scale `nChainWork` (Core `GetBlockProof`) so `getblockchaininfo.chainwork`, IBD, and `getnetworkhashps` match Core.
- fix: root the aggregate test module at the project root so all unit tests run.
- fix: check proof of work on header bands and persist the snapshot base's real header.
- feat: announce when assumevalid is disabled; support `HASHHOG_UNSAFE_SNAPSHOT_HEIGHT` for testing un-anchored snapshots.

