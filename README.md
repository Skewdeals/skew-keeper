# Skew Permissionless Keeper

A 0-custody, permissionless keeper for Skew's on-chain derivatives factory: anyone can run it to drive the liveness legs the protocol exposes — posting the firewalled reference price, advancing the funding epoch, and settling matured contracts — without ever touching user funds.

### Overview

Every instruction this keeper calls is permissionless and liveness-only by design: `validate_reference_snapshot` posts a collar-clamped, on-chain-derived price; `advance_funding_epoch` rolls the funding index forward; `settle_piecewise_contract` and the forward/perp settle legs close out matured positions. None of it is a custody path — funds stay in escrow, withdrawals are self-signed, and safety holds whether or not anyone runs the keeper at all. The keeper is not a party to any trade; its only role is nudging the chain's own state machine forward.

The instruction wire format (a `u16`-LE band discriminator followed by a hand-rolled Borsh descriptor) is locked three independent ways: an independent Python oracle re-derives the same bytes, the PDA derivers reproduce the live on-chain account addresses, and every wire is checked by simulating against the deployed program before it's ever sent for real.

The autonomous mode discovers its own work rather than targeting a hardcoded account: it pages through settlable contracts and funding-due accounts (bounded per run) and recovers a piecewise contract's settlement terms directly from its on-chain formation transaction, with no off-chain order-book database.

### Scope of this release

This release covers the keeper's instruction-building/relay layer (`relay.rs`) and the standalone keeper binary (`skew-keeper.rs`) that drives one liveness cycle end to end. It depends on the wider on-chain program and its own on-chain read layer for full context — see the companion releases for the on-chain side.

### Structure

```
src/relay.rs           builds + relays real skew_otc instructions to Solana: PDA derivation,
                        Borsh descriptor encoding, discovery/cohort-drive queries, simulate/send
src/bin/skew-keeper.rs  the standalone binary — drives one liveness cycle (reference post,
                        funding advance, settlement) against the deployed program
```

### License

Business Source License 1.1 (BUSL-1.1). See [`LICENSE`](./LICENSE). You may copy, modify, and use this code for non-production purposes (review, research, integration-building) freely; production use requires a commercial license from Skew Labs until the Change Date (2030-07-02), after which it converts to GPL v2.0 or later.

### Status

Live on Solana devnet. Not yet audited by a third party.

### Links

- Technical whitepaper: see the Skew Technical Whitepaper for the full protocol design, including the parts of the system not covered by this release.
- [skew.deals](https://skew.deals)
