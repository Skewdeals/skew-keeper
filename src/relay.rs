//! `relay` — the WRITE twin of [`crate::onchain`]: builds + relays real `skew_otc` Anchor
//! instructions to Solana L1 (the permissionless **keeper** outbound path).
//!
//! ## Why this module exists
//! [`crate::onchain::OnchainReader`] READS the deployed `skew_otc` program; this module is the
//! WRITE half: a full `Instruction { program_id, accounts: Vec<AccountMeta>, data }` builder + an
//! `RpcClient` relay. The keeper drives the **permissionless, liveness-only** handlers —
//! `validate_reference_snapshot`(0x64, the price firewall), `advance_funding_epoch`
//! (0x6D, the funding-index advance), `settle_piecewise_contract`(0x88, crankless option settle).
//! It is NEVER a custody path: anyone runs it, safety holds without it (funds in escrow, self-signed
//! withdraw, collar-bounded). Aggregate solvency is the program's per-tx vault invariant
//! (unchanged); per-user safety is native `is_signer` (the keeper is not a party). This module
//! asserts no soundness — it only builds well-formed wires for the deployed program to accept or reject.
//!
//! ## Wire-format lock (hand-roll + oracle + devnet simulate)
//! The `skew_otc` instruction wire is `[band_lo, band_hi] ‖ borsh(descriptor)` — a **u16 LE band**
//! (Anchor `#[instruction(discriminator = [lo, hi])]`, NOT an 8-byte sighash). The descriptors are
//! HAND-ROLLED here (borsh = LE-packed fields; `Vec` = u32-LE len + elements) and locked three ways:
//! (1) an independent Python oracle re-derives the SAME bytes (Rust == Python, the golden hex
//! below); (2) the PDA derivers reproduce the LIVE devnet pubkeys (seeds + program_id == chain —
//! the strongest lock); (3) `simulate` against the DEPLOYED program is the ultimate authority — a
//! wrong disc/account/borsh fails to dispatch.

use std::str::FromStr;

use solana_account_decoder::UiAccountEncoding;
use solana_rpc_client::rpc_client::RpcClient;
// Term recovery: decode a contract's FORMATION instruction from its on-chain tx.
use solana_rpc_client_api::config::{
    RpcAccountInfoConfig, RpcProgramAccountsConfig, RpcSimulateTransactionConfig,
};
use solana_rpc_client_api::filter::{Memcmp, RpcFilterType};
use solana_sdk::commitment_config::CommitmentConfig;
use solana_sdk::instruction::{AccountMeta, Instruction};
use solana_sdk::message::Message;
use solana_sdk::pubkey::Pubkey;
use solana_sdk::signature::{Keypair, Signature, Signer};
use solana_sdk::transaction::Transaction;
use solana_transaction_status::{EncodedTransaction, UiMessage, UiTransactionEncoding};

// Discovery (read side): reuse the single-source codecs + the live-confirmed discriminators
// from [`crate::onchain`] (the read-through), so discovery and the owner-scoped reads agree byte-for-byte.
use skew_kernel::state::perp_position::PERP_POSITION_PDA_SPACE;
use skew_kernel::state::piecewise_contract::{PiecewiseContractPda, PIECEWISE_CONTRACT_PDA_SPACE};

use crate::onchain::{
    PERP_POSITION_DISCRIMINATOR, PIECEWISE_CONTRACT_DISCRIMINATOR, SKEW_OTC_PROGRAM_ID_DEFAULT,
};

// ── Instruction band discriminators (u16 LE) — lib.rs `#[instruction(discriminator=[lo,hi])]` ──
/// `validate_reference_snapshot` — dispatcher_band.rs:118 + lib.rs:1000 (`[0x64, 0x00]`).
pub const BAND_VALIDATE_REFERENCE_SNAPSHOT: u16 = 0x0064;
/// `advance_funding_epoch` — dispatcher_band.rs:158 + lib.rs:1110 (`[0x6D, 0x00]`).
pub const BAND_ADVANCE_FUNDING_EPOCH: u16 = 0x006D;
/// `settle_piecewise_contract` — lib.rs:685 (`[0x88, 0x00]`; the on-wire literal is load-bearing,
/// it is NOT a named const in dispatcher_band.rs — the PROTOCOL_PERP array tops at 0x86).
pub const BAND_SETTLE_PIECEWISE_CONTRACT: u16 = 0x0088;
/// `settle_batch_contract` — dispatcher_band.rs:75 + lib.rs:833 (`[0x5A, 0x00]`); forward/affine settle.
pub const BAND_SETTLE_BATCH_CONTRACT: u16 = 0x005A;
/// `settle_account_funding` — dispatcher_band.rs:183 + lib.rs:1168 (`[0x72, 0x00]`); lazy funding settle.
pub const BAND_SETTLE_ACCOUNT_FUNDING: u16 = 0x0072;
/// `form_piecewise_contract` — lib.rs:667 (`[0x87, 0x00]`); the keeper decodes THIS ix from a
/// contract's formation tx to recover the settle terms (legs + declared_b are hash-bound).
pub const BAND_FORM_PIECEWISE_CONTRACT: u16 = 0x0087;
/// `open_perp_batch` — lib.rs:709 (`[0x89, 0x00]`). NOT in the dispatcher_band.rs
/// PROTOCOL_PERP array yet (like piecewise 0x87/0x88, its cross-language registration is deferred);
/// the on-wire literal is the load-bearing dispatch key.
pub const BAND_OPEN_PERP_BATCH: u16 = 0x0089;
/// `close_perp_batch` — lib.rs:726 (`[0x8A, 0x00]`; PERP P1 Slice 1; Open->Closed + settle scaffolding).
pub const BAND_CLOSE_PERP_BATCH: u16 = 0x008A;
/// `submit_perp_order` — dispatcher_band.rs + lib.rs (`[0x71, 0x00]`; the RollingPerp order intake:
/// reserve free->locked + init OrderPda).
pub const BAND_SUBMIT_PERP_ORDER: u16 = 0x0071;
/// `settle_perp_batch_lc` — lib.rs:1417 (`[0x7E, 0x00]`; PERP crown-jewel settle: user-user netting +
/// maker-surface materialize -> BatchResultPda + OrderPda.filled_qty; Closed->Settled).
pub const BAND_SETTLE_PERP_BATCH_LC: u16 = 0x007E;

/// S15 multishard settle phase selector (descriptor byte @42; mirrors the program's `SettleBatchPhase`,
/// settle_batch.rs:119-130). Sharded (Ingest/Clear/Fill) telescope a large surface==0 book across shard
/// txs; SinglePass = the F.2 whole-batch single-tx flow (any surface_count).
pub const SETTLE_PHASE_INGEST: u8 = 0;
pub const SETTLE_PHASE_CLEAR: u8 = 1;
pub const SETTLE_PHASE_FILL: u8 = 2;
pub const SETTLE_PHASE_SINGLE_PASS: u8 = 3;
/// `apply_perp_fill` — lib.rs:1173 (`[0x6F, 0x00]`; PERP crown-jewel fold: Filled OrderPda -> per-
/// (market, owner) PerpPositionPda net position; Order Filled->Claimed; NO token CPI).
pub const BAND_APPLY_PERP_FILL: u16 = 0x006F;
/// `update_parametric_surface` — (`[0x7D, 0x00]`; the maker HLP counter-liquidity WRITE: init_if_needed the
/// per-(market, maker-URA, surface_policy_id) `ParametricLiquiditySurfacePda` + move `reserved_wcl` INCREASE
/// `free -> locked`. surface_hash is computed ON-CHAIN — no client hash).
pub const BAND_UPDATE_PARAMETRIC_SURFACE: u16 = 0x007D;
/// `apply_surface_fill` — (`[0x7F, 0x00]`; the maker-surface position FOLD: read a Settled
/// `SurfaceFillReceiptPda` -> maker `PerpPositionPda` net + release surplus reserve; latch Settled->Folded).
pub const BAND_APPLY_SURFACE_FILL: u16 = 0x007F;
/// `open_risk_account` — lib.rs:987 (`[0x60, 0x00]`; init the per-(owner,mint) URA + init_if_needed the
/// per-mint pool/vault; NO descriptor — data is just the 2-byte band).
pub const BAND_OPEN_RISK_ACCOUNT: u16 = 0x0060;
/// `deposit_margin` — lib.rs:996 (`[0x61, 0x00]`; move `amount` atoms depositor-ATA -> omnibus vault +
/// credit `free_collateral`; descriptor = amount u64).
pub const BAND_DEPOSIT_MARGIN: u16 = 0x0061;

// ── PDA seed labels (byte-mirror skew-mainnet pda.rs; locked by the live-PDA-derivation tests) ──
const SEED_REFERENCE_POLICY: &[u8] = b"reference_policy"; // pda.rs:507
const SEED_REFERENCE_SNAPSHOT: &[u8] = b"reference_snapshot"; // pda.rs:513
const SEED_PERP_MARKET: &[u8] = b"perp_market"; // pda.rs:532
const SEED_RISK_EPOCH: &[u8] = b"risk_epoch"; // pda.rs:537 (3 seeds: label, market_id, epoch_seq_le)
const SEED_FUNDING_STATE: &[u8] = b"funding_state"; // pda.rs:542
const SEED_PIECEWISE_CONTRACT: &[u8] = b"piecewise_contract"; // pda.rs:242
const SEED_PIECEWISE_VAULT: &[u8] = b"piecewise_vault"; // pda.rs:249
const SEED_PIECEWISE_VAULT_AUTHORITY: &[u8] = b"piecewise_vault_authority"; // pda.rs:254
                                                                            // settle_batch_contract (forward) + settle_account_funding seeds (byte-mirror pda.rs).
const SEED_OTC_CONTRACT: &[u8] = b"otc_contract"; // pda.rs:121
const SEED_PRODUCT_TEMPLATE: &[u8] = b"product_template"; // pda.rs:116
const SEED_SETTLEMENT_RECEIPT: &[u8] = b"settlement_receipt"; // pda.rs:76
const SEED_COLLATERAL_VAULT: &[u8] = b"collateral_vault"; // pda.rs:221
const SEED_COLLATERAL_VAULT_AUTHORITY: &[u8] = b"collateral_vault_authority"; // pda.rs:236 (2 seeds: label, contract_id)
const SEED_PERP_POSITION: &[u8] = b"perp_position"; // pda.rs:553 (3 seeds: label, market_id, owner)
const SEED_UNIFIED_RISK_ACCOUNT: &[u8] = b"unified_risk_account"; // pda.rs:478 (3 seeds: label, owner, mint)
const SEED_PERP_FUNDING_POOL: &[u8] = b"perp_funding_pool"; // pda.rs:559
                                                            // PERP P1 Slice 1 — batch lifecycle seeds (byte-mirror skew-mainnet pda.rs SEED_LABEL_BATCH/RESULT/HISTOGRAM).
const SEED_BATCH: &[u8] = b"batch"; // pda.rs:344 (3 seeds: label, market_id, batch_slot_le)
const SEED_BATCH_RESULT: &[u8] = b"batch_result"; // pda.rs:400 (3 seeds: label, market_id, batch_slot_le)
const SEED_HISTOGRAM: &[u8] = b"histogram"; // pda.rs:389 (4 seeds: label, market_id, batch_slot_le, [side])
/// Histogram side-discriminator seed tails (matching::dfba SIDE_ASK/SIDE_BID; close_batch.rs:20).
const SIDE_ASK: u8 = 1;
const SIDE_BID: u8 = 0;
// submit_perp_order seeds (byte-mirror skew-mainnet pda.rs).
const SEED_ORDER: &[u8] = b"order"; // pda.rs:352 (5 seeds: label, market_id, batch_slot_le, owner, nonce_le)
const SEED_PARAMETRIC_SURFACE: &[u8] = b"parametric_surface"; // pda.rs:647 (4 seeds: label, market_id, ura_key, policy_id_le)
const SEED_SURFACE_FILL_RECEIPT: &[u8] = b"surface_fill_receipt"; // pda.rs:672 (4 seeds: label, market_id, batch_slot_le, surface_key)
const SEED_BATCH_EPOCH_BIND: &[u8] = b"batch_epoch_bind"; // pda.rs:663 (3 seeds: label, market_id, batch_slot_le)
                                                          // open_risk_account / deposit_margin — per-mint pool + omnibus vault seeds (byte-mirror pda.rs; 2 seeds: label, mint).
const SEED_UNIFIED_MARGIN_POOL: &[u8] = b"unified_margin_pool"; // pda.rs:485
const SEED_PERP_MARGIN_VAULT: &[u8] = b"perp_margin_vault"; // pda.rs:494
const SEED_PERP_MARGIN_VAULT_AUTHORITY: &[u8] = b"perp_margin_vault_authority"; // pda.rs:501

/// The SPL Token program id (the `token_program` account `settle_piecewise_contract` requires).
pub const SPL_TOKEN_PROGRAM_ID: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
/// The Associated-Token-Account program id (for deriving a party's settlement-mint ATA).
pub const ATA_PROGRAM_ID: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
/// The Rent sysvar id (`open_risk_account` requires it for the `init_if_needed` SPL vault).
const RENT_SYSVAR_ID: &str = "SysvarRent111111111111111111111111111111111";
/// The System program id (32 zero bytes) — required by `validate_reference_snapshot`'s
/// `init_if_needed` on the snapshot PDA. Spelled out to avoid the 2.3 `system_program` deprecation.
const SYSTEM_PROGRAM_ID: &str = "11111111111111111111111111111111";

// ── Discovery (cohort-drive): scan for matured-unsettled contracts + position holders ──
/// `OtcContractPda` Anchor account discriminator = `sha256("account:OtcContractPda")[..8]`
/// (Python + LIVE-confirmed on devnet). The keeper scans forward contracts with this disc.
pub const OTC_CONTRACT_DISCRIMINATOR: [u8; 8] = [0x3f, 0x32, 0x63, 0x1d, 0x12, 0xaa, 0xce, 0x89];
/// `OtcContractPda` raw-account field offsets (8 disc + 459 body; live-decode-confirmed). Only the 5
/// fields the keeper needs to discover a settlable forward (otc_contract.rs:1184-1208 body offsets +8).
const OTC_CONTRACT_SPACE: usize = 467;
const OTC_CONTRACT_ID_OFF: usize = 8;
const OTC_TEMPLATE_ID_OFF: usize = 40;
const OTC_SETTLEMENT_MINT_OFF: usize = 201;
const OTC_MATURITY_OFF: usize = 273; // i64 LE
const OTC_STATUS_OFF: usize = 297; // u8 ContractStatus
/// `ContractStatus` discriminants the keeper filters on (shared piecewise + otc; the C-1 carve's
/// `0..=10`). A settle is admitted for Active (both) + SettlementPending (forward/batch).
const CONTRACT_STATUS_ACTIVE: u8 = 1;
const CONTRACT_STATUS_SETTLEMENT_PENDING: u8 = 5;
/// `owner` account offset in a `PerpPositionPda` (8 disc + `market_id` 32; mirrors onchain.rs).
const PERP_POSITION_OWNER_OFF: usize = 40;

// ── P2 multishard settle discovery — byte-locked to skew_otc `state/{batch_state,order,batch_result}.rs`
//    (their `*_layout_locked` tests pin body offsets + SPACE; account offset = body offset + 8 disc). The
//    discriminators are `sha256("account:<Name>")[..8]` — the Anchor scheme, formula-verified against the
//    live `OTC_CONTRACT_DISCRIMINATOR` (the test below reproduces all three); a scan returning the live
//    crown-jewel orders on devnet is the end-to-end confirmation. Additive; NO kernel/.so touch.
/// `OrderPda` Anchor discriminator = `sha256("account:OrderPda")[..8]`.
pub const ORDER_DISCRIMINATOR: [u8; 8] = [0xd1, 0xff, 0xfb, 0xa0, 0xba, 0x4e, 0xfa, 0x23];
/// `BatchStatePda` Anchor discriminator = `sha256("account:BatchStatePda")[..8]`.
pub const BATCH_STATE_DISCRIMINATOR: [u8; 8] = [0xfa, 0xb1, 0xf3, 0x5e, 0x25, 0xf1, 0xbb, 0xc4];
/// `BatchResultPda` Anchor discriminator = `sha256("account:BatchResultPda")[..8]`.
pub const BATCH_RESULT_DISCRIMINATOR: [u8; 8] = [0x9b, 0x4a, 0x3d, 0xbd, 0x05, 0x00, 0xc7, 0x46];

/// `OrderPda` rent-relevant size = 8 disc + 114 body (order.rs `ORDER_PDA_SPACE`).
const ORDER_PDA_SPACE: usize = 122;
const ORDER_OWNER_OFF: usize = 8; // body@0 (submitter/owner) — the apply-fanout target
const ORDER_TEMPLATE_ID_OFF: usize = 40; // body@32 (`template_id` = `market_id` in the perp role)
const ORDER_BATCH_SLOT_OFF: usize = 72; // body@64, u64 LE
const ORDER_FILLED_QTY_OFF: usize = 104; // body@96, u64 LE (settle-written lazy-claim fill)
const ORDER_SIDE_OFF: usize = 116; // body@108, u8 (0=Bid, 1=Ask)
const ORDER_STATUS_OFF: usize = 120; // body@112, u8 (0=Open,1=Filled,2=Claimed,3=Refunded)

/// `BatchStatePda` rent-relevant size = 8 disc + 178 body (batch_state.rs `BATCH_STATE_PDA_SPACE`, S15).
const BATCH_STATE_PDA_SPACE: usize = 186;
const BATCH_STATE_TEMPLATE_ID_OFF: usize = 8; // body@0 (`template_id` = `market_id`)
const BATCH_STATE_SETTLEMENT_MINT_OFF: usize = 40; // body@32, Pubkey (== perp_market.settlement_mint)
const BATCH_STATE_BATCH_SLOT_OFF: usize = 72; // body@64, u64 LE
const BATCH_STATE_ORDER_COUNT_OFF: usize = 80; // body@72, u64 LE
const BATCH_STATE_SETTLE_PROCESSED_OFF: usize = 88; // body@80, u64 LE (FILL counter)
const BATCH_STATE_STATUS_OFF: usize = 112; // body@104, u8 (0=Open,1=Closed,2=Settled)
const BATCH_STATE_INGEST_PROCESSED_OFF: usize = 114; // body@106, u64 LE (INGEST counter)
const BATCH_STATE_LAST_INGESTED_KEY_OFF: usize = 122; // body@114, Pubkey (INGEST high-water)
const BATCH_STATE_LAST_FILLED_KEY_OFF: usize = 154; // body@146, Pubkey (FILL high-water)

/// `BatchResultPda` rent-relevant size = 8 disc + 103 body (batch_result.rs `BATCH_RESULT_PDA_SPACE`, S15).
const BATCH_RESULT_PDA_SPACE: usize = 111;
const BATCH_RESULT_MATCHED_VOLUME_OFF: usize = 48; // body@40, u64 LE
const BATCH_RESULT_ORDER_COUNT_OFF: usize = 60; // body@52, u32 LE
const BATCH_RESULT_STATUS_OFF: usize = 64; // body@56, u8 (0=Uninit,1=Settled,2=Cleared)

/// `OrderStatus` byte (order.rs). Filled ⇒ settle wrote the fill, apply-eligible; Claimed ⇒ apply folded it.
const ORDER_STATUS_FILLED: u8 = 1;
const ORDER_STATUS_CLAIMED: u8 = 2;
/// `BatchStatus` byte (batch_state.rs). Open ⇒ intake (closable once the window passes); Closed ⇒
/// settle-eligible; Settled ⇒ done.
const BATCH_STATUS_OPEN: u8 = 0;
const BATCH_STATUS_CLOSED: u8 = 1;
const BATCH_STATUS_SETTLED: u8 = 2;
/// `BatchResultStatus` byte (batch_result.rs). Uninit ⇒ Clear not run; Cleared ⇒ Fill can run; Settled ⇒
/// the last Fill latched (lifecycle Uninit→Cleared→Settled; discriminant order ≠ lifecycle order).
const BATCH_RESULT_STATUS_UNINIT: u8 = 0;
const BATCH_RESULT_STATUS_SETTLED: u8 = 1;
const BATCH_RESULT_STATUS_CLEARED: u8 = 2;

/// Errors from the keeper relay (fail-closed — a malformed market/pubkey or a failed RPC never
/// silently produces a bogus tx).
#[derive(Debug)]
pub enum RelayError {
    /// A pubkey string was not valid base58.
    BadPubkey(String),
    /// The market label was > 32 bytes (cannot become a `[u8; 32]` market_id seed).
    BadMarket(String),
    /// The RPC call (simulate / send / fetch / blockhash) failed.
    Rpc(String),
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RelayError::BadPubkey(s) => write!(f, "bad pubkey: {s}"),
            RelayError::BadMarket(s) => write!(f, "market label > 32 bytes: {s}"),
            RelayError::Rpc(e) => write!(f, "rpc: {e}"),
        }
    }
}
impl std::error::Error for RelayError {}

/// Pad an ASCII market label into the 32-byte `market_id` used as a PDA seed (zero-padded, the
/// `aether-perp-devnet-1` convention). Fail-closed on > 32 bytes.
pub fn market_id_from_str(s: &str) -> Result<[u8; 32], RelayError> {
    let b = s.as_bytes();
    if b.len() > 32 {
        return Err(RelayError::BadMarket(s.to_string()));
    }
    let mut m = [0u8; 32];
    m[..b.len()].copy_from_slice(b);
    Ok(m)
}

// ── Descriptor input structs (the keeper supplies these; encoders below pack them to borsh) ──

/// A firewall observation for `validate_reference_snapshot` (descriptor 113B,
/// validate_reference_snapshot.rs:47-67). The keeper reads the on-chain price source and fills this;
/// the on-chain §17 firewall (9 guards) accepts it only on ALL_PASS.
#[derive(Clone, Debug)]
pub struct ValidateObservation {
    pub market_id: [u8; 32],
    pub source_id: u32,
    pub observed_slot: u64,
    pub numerator_atoms: u128,
    pub divisor_atoms: u128,
    pub confidence_bps: u16,
    pub bid_ask_spread_bps: u16,
    pub exponent: u8,
    pub source_payload_hash: [u8; 32],
}

/// One affine segment of a piecewise payoff leg (mode_c.rs:733-742; 48B: three i128 LE).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PieceSegment {
    pub x_hi: i128,
    pub coeff: i128,
    pub konst: i128,
}

/// A piecewise-affine settlement leg (mode_c.rs:759-770; 52 + 48·m bytes). NOTE: `tau` is **u128**
/// (unsigned), `lo`/`hi` are **i128** (signed) — locked vs source; `segments` is a borsh `Vec`
/// (u32-LE length prefix).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PiecewiseLeg {
    pub lo: i128,
    pub hi: i128,
    pub tau: u128,
    pub segments: Vec<PieceSegment>,
}

/// The `settle_piecewise_contract` descriptor (settle_piecewise_contract.rs:60-77). `settlement_reference`
/// is **i128** (signed). The price is caller-supplied + collar-clamped on-chain — not yet a
/// firewalled-PDA read; that hardening is program-side work still pending.
#[derive(Clone, Debug)]
pub struct SettlePiecewiseDescriptor {
    pub contract_id: [u8; 32],
    pub leg_long: PiecewiseLeg,
    pub leg_short: PiecewiseLeg,
    pub declared_b_long: u128,
    pub declared_b_short: u128,
    pub settlement_reference: i128,
}

/// The `settle_batch_contract` descriptor (settle_batch_contract.rs:83-98; 96B). The
/// `settlement_price` is caller-supplied; the `{collar_lo, collar_hi, tick_tau}` triple is a
/// terms_hash-bound RE-SUPPLY (the collar is not stored on the 467B `OtcContractPda`). §4 honest-gap:
/// the price is caller-supplied + collar-clamped on-chain (not a firewalled-PDA read).
#[derive(Clone, Debug)]
pub struct SettleBatchDescriptor {
    pub contract_id: [u8; 32],
    pub settlement_price: u128,
    pub collar_lo: i128,
    pub collar_hi: i128,
    pub tick_tau: u128,
}

/// The `settle_account_funding` descriptor (settle_account_funding.rs:75-85; 104B). Lazy per-account
/// funding settle keyed by `(market, mint, owner, epoch_seq)`.
#[derive(Clone, Debug)]
pub struct SettleAccountFundingDescriptor {
    pub market_id: [u8; 32],
    pub settlement_mint: [u8; 32],
    pub owner: [u8; 32],
    pub epoch_seq: u64,
}

/// `submit_perp_order` descriptor (PERP P1) — 102-byte Borsh wire (market_id 32 + settlement_mint 32 +
/// batch_slot u64 + epoch_seq u64 + nonce u64 + limit_tick u32 + qty u64 + side u8 + intent_flags u8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitPerpOrderDescriptor {
    pub market_id: [u8; 32],
    pub settlement_mint: [u8; 32],
    pub batch_slot: u64,
    pub epoch_seq: u64,
    pub nonce: u64,
    pub limit_tick: u32,
    pub qty: u64,
    /// `0` = Bid/long, `1` = Ask/short.
    pub side: u8,
    /// OrderIntentFlags bitfield (bit0 = reduce_only; `0` = ordinary order).
    pub intent_flags: u8,
}

/// `apply_perp_fill` descriptor (PERP crown-jewel) — 120-byte Borsh wire (market_id 32 +
/// settlement_mint 32 + owner 32 + batch_slot u64 + epoch_seq u64 + nonce u64; all LE). Byte-mirrors
/// skew-mainnet apply_perp_fill.rs:111-131. `owner` is IN the descriptor (apply is PERMISSIONLESS —
/// the caller need not be the owner; the position is owner-seed-bound so it cannot be redirected).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyPerpFillDescriptor {
    pub market_id: [u8; 32],
    pub settlement_mint: [u8; 32],
    pub owner: [u8; 32],
    pub batch_slot: u64,
    pub epoch_seq: u64,
    pub nonce: u64,
}

/// `update_parametric_surface`(0x7D) descriptor — the maker HLP counter-liquidity quote. Borsh wire =
/// **168 bytes** (update_parametric_surface.rs:47-52, all LE). `surface_hash` is computed ON-CHAIN (masked
/// content-address), so it is NOT a wire field. `surface_policy_id` MUST be nonzero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateParametricSurfaceDescriptor {
    pub market_id: [u8; 32],
    pub settlement_mint: [u8; 32],
    pub surface_policy_id: u16,
    pub surface_seq: u64,
    pub mid_tick: i32,
    pub bid_spread_ticks: u32,
    pub ask_spread_ticks: u32,
    pub slope_bps: u32,
    pub inventory_skew_bps: i32,
    pub max_base_lots: u64,
    pub max_quote_atoms: u128,
    pub min_fill_lots: u64,
    pub expire_slot: u64,
    pub reserved_wcl_atoms: u128,
    pub collateral_commitment_atoms: u128,
    pub side_mask: u8,
    pub reduce_only_mask: u8,
}

/// `apply_surface_fill`(0x7F) descriptor — the maker-surface position fold. Borsh wire = **106 bytes**
/// (apply_surface_fill.rs:56, all LE): market_id[32] + batch_slot u64 + maker_owner[32] + settlement_mint[32]
/// + surface_policy_id u16.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplySurfaceFillDescriptor {
    pub market_id: [u8; 32],
    pub batch_slot: u64,
    pub maker_owner: [u8; 32],
    pub settlement_mint: [u8; 32],
    pub surface_policy_id: u16,
}

/// The 4-account `remaining_accounts` tuple (stride 4) for ONE maker surface in `settle_perp_batch_lc`
/// (settle_perp_batch_lc.rs:189-194): `surface`(W; the handler `load_mut`s filled_epoch_lots) · maker
/// `unified_risk_account`(ro; epoch pin) · maker `risk_epoch`(ro) · `surface_fill_receipt`(W; created at
/// settle via the RECEIPT-AT-SETTLE `create_account` CPI). A user-user-only batch passes NONE of these
/// (`surface_count == 0` ≡ `settle_batch`), which is the crown-jewel 2-party path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerpSurfaceAccounts {
    pub surface: Pubkey,
    pub maker_unified_risk_account: Pubkey,
    pub maker_risk_epoch: Pubkey,
    pub surface_fill_receipt: Pubkey,
}

/// A matured-unsettled piecewise contract the keeper discovered (status Active ∧ maturity ≤ now). The
/// actual settle still needs the off-chain payoff legs (hash-bound, NOT on the PDA) — a terms-store
/// dependency, documented; this discovery identifies WHAT to settle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PiecewiseSettleTarget {
    pub contract_id: [u8; 32],
    pub long_party: [u8; 32],
    pub short_party: [u8; 32],
    pub settlement_mint: [u8; 32],
    pub maturity: i64,
}

/// A matured-unsettled forward contract the keeper discovered (status Active|SettlementPending ∧
/// maturity ≤ now). The settle still needs the terms_hash-bound collar (re-supplied, NOT on the PDA).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardSettleTarget {
    pub contract_id: [u8; 32],
    pub template_id: [u8; 32],
    pub settlement_mint: [u8; 32],
    pub maturity: i64,
    pub status: u8,
}

/// The settle terms the keeper RECOVERED from a piecewise contract's formation tx (form_piecewise
/// 0x87): the off-chain payoff legs + bounds that hash-bind `payoff_descriptor_hash`. With these the
/// keeper builds a `SettlePiecewiseDescriptor` that passes the on-chain G4 gate — fully autonomous,
/// NO off-chain order-book DB (the terms live on-chain in the form tx). form & settle share these 4
/// fields in identical type + relative order (form_piecewise_contract.rs:81-88).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PiecewiseTerms {
    pub leg_long: PiecewiseLeg,
    pub leg_short: PiecewiseLeg,
    pub declared_b_long: u128,
    pub declared_b_short: u128,
}

/// The P2 multishard-settle progress projected from a raw `BatchStatePda` (byte-locked to
/// `batch_state.rs`). The keeper reads these to drive + RESUME the Ingest→Clear→Fill shard loop: it sends
/// each phase's ascending order-slice whose keys exceed the on-chain high-water key (`last_ingested_key` /
/// `last_filled_key`), which advances monotonically ⇒ the processed set is always the ascending prefix ⇒
/// "keys > high-water" is exactly the unprocessed tail (idempotent across crashes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchProgress {
    /// `order_count` — the frozen book size (settle-completeness base; the discovered tail must match).
    pub order_count: u64,
    /// `settle_processed` — FILL-phase counter (`== order_count` ⇒ Settled latched).
    pub settle_processed: u64,
    /// batch `status` byte (0=Open, 1=Closed, 2=Settled).
    pub status: u8,
    /// `ingest_processed` — INGEST-phase counter (`== order_count` ⇒ ready to Clear).
    pub ingest_processed: u64,
    /// INGEST high-water order pubkey (the next Ingest shard's first key MUST exceed this; zero on a fresh
    /// batch, and every real PDA key `> [0; 32]`).
    pub last_ingested_key: Pubkey,
    /// FILL high-water order pubkey (the next Fill shard's first key MUST exceed this).
    pub last_filled_key: Pubkey,
    /// the batch's settlement mint (`== perp_market.settlement_mint`) — the `apply_perp_fill` /
    /// `unified_risk_account` descriptor field (Slice 2 apply fan-out; body@32 ⇒ acct@40).
    pub settlement_mint: [u8; 32],
}

impl BatchProgress {
    /// The batch is still Open (order intake) — the keeper may CLOSE it once `clock.slot > batch_slot`
    /// (a stranded Open batch whose window passed; `close_perp_batch` fail-closes an in-window close).
    pub fn is_open(&self) -> bool {
        self.status == BATCH_STATUS_OPEN
    }
    /// The batch is Closed (no more orders; settle-eligible) — the [`run_perp_multishard_settle`] precondition.
    pub fn is_closed(&self) -> bool {
        self.status == BATCH_STATUS_CLOSED
    }
    /// The batch is Settled (the last Fill latched) — terminal; nothing left to drive.
    pub fn is_settled(&self) -> bool {
        self.status == BATCH_STATUS_SETTLED
    }
    /// The whole frozen book has been bucketed (INGEST complete) ⇒ Clear may run.
    pub fn ingest_complete(&self) -> bool {
        self.ingest_processed >= self.order_count
    }
    /// Every order has been cascade-filled (FILL complete) ⇒ the batch is (or is about to be) Settled.
    pub fn fill_complete(&self) -> bool {
        self.settle_processed >= self.order_count
    }
}

/// A discovered perp batch for the market cadence: `(batch_slot, order_count, status)` where `status` is
/// the [`BatchStatePda`]-status byte (0=Open, 1=Closed, 2=Settled). See [`OnchainRelay::find_all_perp_batches`].
pub type PerpBatchRow = (u64, u64, u8);

/// One discovered perp-batch `OrderPda` — the settle-tail pubkey + the projected body fields the keeper
/// needs. The settle phases use ONLY `order` (no nonce); the Slice 2 apply fan-out uses `owner` + `status`
/// (filter to Filled) + recovers `nonce` by enumeration ([`OnchainRelay::recover_order_nonce`]). ★ `nonce`
/// is a PDA SEED (`[b"order", market_id, batch_slot, owner, nonce]`), NOT a stored body field — the
/// `apply_perp_fill` handler seeds-validates the OrderPda from it, so it must be re-derived, not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerpBatchOrder {
    /// The `OrderPda` pubkey (the settle-tail account; ascending-sorted by `find_batch_orders`).
    pub order: Pubkey,
    /// The order `owner` (body@0) — the apply-fanout target + the `nonce`-enumeration seed.
    pub owner: [u8; 32],
    /// `side` byte (@108: 0=Bid/long, 1=Ask/short) — for the e2e conservation cross-check + logging.
    pub side: u8,
    /// `filled_qty` (@96) — the settle-written lazy-claim fill (0 until settle; `<= qty`).
    pub filled_qty: u64,
    /// `status` byte (@112: 0=Open, 1=Filled, 2=Claimed, 3=Refunded). apply consumes Filled ⇒ Claimed.
    pub status: u8,
}

impl PerpBatchOrder {
    /// The order has a settle-written fill awaiting the apply fold (apply-eligible).
    pub fn is_filled(&self) -> bool {
        self.status == ORDER_STATUS_FILLED
    }
    /// The order's fill has already been folded into its owner's position (apply is idempotent — skip).
    pub fn is_claimed(&self) -> bool {
        self.status == ORDER_STATUS_CLAIMED
    }
}

/// The clearing result projected from a raw `BatchResultPda` (byte-locked to `batch_result.rs`). The
/// keeper reads `status` to skip a redundant Clear on resume; `matched_volume` / `order_count` are for the
/// e2e conservation cross-check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchResultView {
    /// `status` byte (0=Uninit, 1=Settled, 2=Cleared). Lifecycle is Uninit→Cleared→Settled (the
    /// discriminant order ≠ lifecycle order — append-only bytes).
    pub status: u8,
    /// matched volume `V` (== `sum_bid_fill` == `sum_ask_fill` at completion — the Σf=0 conservation).
    pub matched_volume: u64,
    /// settled order count (== `BatchStatePda.order_count` at the completed settle).
    pub order_count: u32,
}

impl BatchResultView {
    /// Clear has NOT run yet (Uninit) ⇒ the keeper must send the Clear phase.
    pub fn needs_clear(&self) -> bool {
        self.status == BATCH_RESULT_STATUS_UNINIT
    }
    /// Clear ran (the clearing carry is written) ⇒ Fill shards may run.
    pub fn is_cleared(&self) -> bool {
        self.status == BATCH_RESULT_STATUS_CLEARED
    }
    /// The last Fill latched Settled.
    pub fn is_settled(&self) -> bool {
        self.status == BATCH_RESULT_STATUS_SETTLED
    }
}

// ── Hand-rolled borsh encoders (Rust == Python golden; locked by tests + the oracle) ──

/// Borsh-encode `ValidateReferenceSnapshotDescriptor` → 113 bytes (field order from
/// validate_reference_snapshot.rs:48-66; total asserted there at :284-291).
pub fn encode_validate_descriptor(obs: &ValidateObservation) -> Vec<u8> {
    let mut out = Vec::with_capacity(113);
    out.extend_from_slice(&obs.market_id); // [u8;32]
    out.extend_from_slice(&obs.source_id.to_le_bytes()); // u32
    out.extend_from_slice(&obs.observed_slot.to_le_bytes()); // u64
    out.extend_from_slice(&obs.numerator_atoms.to_le_bytes()); // u128
    out.extend_from_slice(&obs.divisor_atoms.to_le_bytes()); // u128
    out.extend_from_slice(&obs.confidence_bps.to_le_bytes()); // u16
    out.extend_from_slice(&obs.bid_ask_spread_bps.to_le_bytes()); // u16
    out.push(obs.exponent); // u8
    out.extend_from_slice(&obs.source_payload_hash); // [u8;32]
    debug_assert_eq!(out.len(), 113, "validate descriptor must be 113B");
    out
}

/// Borsh-encode `AdvanceFundingEpochDescriptor` → 40 bytes (advance_funding_epoch.rs:38-40; total
/// asserted there at :240-247). `epoch_seq` is the ACTIVE epoch = `perp_market.risk_epoch_seq - 1`
/// (the market exposes only the next-to-assign seq — see the keeper binary).
pub fn encode_advance_descriptor(market_id: &[u8; 32], epoch_seq: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(market_id); // [u8;32]
    out.extend_from_slice(&epoch_seq.to_le_bytes()); // u64
    debug_assert_eq!(out.len(), 40, "advance descriptor must be 40B");
    out
}

/// `OpenPerpBatchDescriptor` / `ClosePerpBatchDescriptor` (PERP P1 Slice 1) — Borsh wire = 40 bytes
/// (`market_id [u8;32]` + `batch_slot u64` LE; identical shape to the advance descriptor). Both the
/// open and close instructions carry this same descriptor.
pub fn encode_perp_batch_descriptor(market_id: &[u8; 32], batch_slot: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(market_id); // [u8;32]
    out.extend_from_slice(&batch_slot.to_le_bytes()); // u64 LE
    debug_assert_eq!(out.len(), 40, "perp batch descriptor must be 40B");
    out
}

/// `SubmitPerpOrderDescriptor` — 102-byte Borsh wire (all little-endian; field order byte-mirrors
/// skew-mainnet submit_perp_order.rs:84-114).
pub fn encode_submit_perp_order_descriptor(d: &SubmitPerpOrderDescriptor) -> Vec<u8> {
    let mut out = Vec::with_capacity(102);
    out.extend_from_slice(&d.market_id); // [u8;32]
    out.extend_from_slice(&d.settlement_mint); // [u8;32]
    out.extend_from_slice(&d.batch_slot.to_le_bytes()); // u64
    out.extend_from_slice(&d.epoch_seq.to_le_bytes()); // u64
    out.extend_from_slice(&d.nonce.to_le_bytes()); // u64
    out.extend_from_slice(&d.limit_tick.to_le_bytes()); // u32
    out.extend_from_slice(&d.qty.to_le_bytes()); // u64
    out.push(d.side); // u8
    out.push(d.intent_flags); // u8
    debug_assert_eq!(out.len(), 102, "submit_perp_order descriptor must be 102B");
    out
}

/// Borsh-encode `SettlePerpBatchLcDescriptor` → 43 bytes (settle_perp_batch_lc.rs:100-118): market_id
/// [u8;32] @0 + batch_slot u64 LE @32 + surface_count u16 LE @40 + phase u8 @42 (S15 multishard selector;
/// APPEND-ONLY over the F.2 42B prefix). `order_count` is NOT in the descriptor — the handler reads it
/// from `BatchStatePda` (G4). For the sharded phases (Ingest/Fill) the caller supplies THIS shard's
/// OrderPda slice; Clear supplies none; SinglePass supplies the full book (+ surface tuples). See
/// [`OnchainRelay::ix_settle_perp_batch_lc`].
pub fn encode_settle_perp_batch_lc_descriptor(
    market_id: &[u8; 32],
    batch_slot: u64,
    surface_count: u16,
    phase: u8,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(43);
    out.extend_from_slice(market_id); // [u8;32] @0
    out.extend_from_slice(&batch_slot.to_le_bytes()); // u64 LE @32
    out.extend_from_slice(&surface_count.to_le_bytes()); // u16 LE @40
    out.push(phase); // u8 @42 (S15 phase selector; APPEND-ONLY)
    debug_assert_eq!(out.len(), 43, "settle_perp_batch_lc descriptor must be 43B");
    out
}

/// Borsh-encode `ApplyPerpFillDescriptor` → 120 bytes (apply_perp_fill.rs:111-131; all little-endian;
/// field order byte-mirrors the on-chain `#[derive(AnchorDeserialize)]` struct).
pub fn encode_apply_perp_fill_descriptor(d: &ApplyPerpFillDescriptor) -> Vec<u8> {
    let mut out = Vec::with_capacity(120);
    out.extend_from_slice(&d.market_id); // [u8;32]
    out.extend_from_slice(&d.settlement_mint); // [u8;32]
    out.extend_from_slice(&d.owner); // [u8;32]
    out.extend_from_slice(&d.batch_slot.to_le_bytes()); // u64
    out.extend_from_slice(&d.epoch_seq.to_le_bytes()); // u64
    out.extend_from_slice(&d.nonce.to_le_bytes()); // u64
    debug_assert_eq!(out.len(), 120, "apply_perp_fill descriptor must be 120B");
    out
}

/// Borsh-encode `UpdateParametricSurfaceDescriptor` → 168 bytes (update_parametric_surface.rs:47-52; all LE).
pub fn encode_update_parametric_surface_descriptor(
    d: &UpdateParametricSurfaceDescriptor,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(168);
    out.extend_from_slice(&d.market_id); // [u8;32]
    out.extend_from_slice(&d.settlement_mint); // [u8;32]
    out.extend_from_slice(&d.surface_policy_id.to_le_bytes()); // u16
    out.extend_from_slice(&d.surface_seq.to_le_bytes()); // u64
    out.extend_from_slice(&d.mid_tick.to_le_bytes()); // i32
    out.extend_from_slice(&d.bid_spread_ticks.to_le_bytes()); // u32
    out.extend_from_slice(&d.ask_spread_ticks.to_le_bytes()); // u32
    out.extend_from_slice(&d.slope_bps.to_le_bytes()); // u32
    out.extend_from_slice(&d.inventory_skew_bps.to_le_bytes()); // i32
    out.extend_from_slice(&d.max_base_lots.to_le_bytes()); // u64
    out.extend_from_slice(&d.max_quote_atoms.to_le_bytes()); // u128
    out.extend_from_slice(&d.min_fill_lots.to_le_bytes()); // u64
    out.extend_from_slice(&d.expire_slot.to_le_bytes()); // u64
    out.extend_from_slice(&d.reserved_wcl_atoms.to_le_bytes()); // u128
    out.extend_from_slice(&d.collateral_commitment_atoms.to_le_bytes()); // u128
    out.push(d.side_mask); // u8
    out.push(d.reduce_only_mask); // u8
    debug_assert_eq!(
        out.len(),
        168,
        "update_parametric_surface descriptor must be 168B"
    );
    out
}

/// Borsh-encode `ApplySurfaceFillDescriptor` → 106 bytes (apply_surface_fill.rs:56; all LE).
pub fn encode_apply_surface_fill_descriptor(d: &ApplySurfaceFillDescriptor) -> Vec<u8> {
    let mut out = Vec::with_capacity(106);
    out.extend_from_slice(&d.market_id); // [u8;32]
    out.extend_from_slice(&d.batch_slot.to_le_bytes()); // u64
    out.extend_from_slice(&d.maker_owner); // [u8;32]
    out.extend_from_slice(&d.settlement_mint); // [u8;32]
    out.extend_from_slice(&d.surface_policy_id.to_le_bytes()); // u16
    debug_assert_eq!(out.len(), 106, "apply_surface_fill descriptor must be 106B");
    out
}

/// Borsh-encode `DepositMarginDescriptor` → 8 bytes (deposit_margin.rs:35-38): `amount` u64 LE. The
/// atoms the depositor moves from its own token account into the per-mint omnibus vault.
pub fn encode_deposit_margin_descriptor(amount: u64) -> Vec<u8> {
    amount.to_le_bytes().to_vec()
}

fn encode_leg(leg: &PiecewiseLeg, out: &mut Vec<u8>) {
    out.extend_from_slice(&leg.lo.to_le_bytes()); // i128
    out.extend_from_slice(&leg.hi.to_le_bytes()); // i128
    out.extend_from_slice(&leg.tau.to_le_bytes()); // u128 (unsigned — mode_c.rs:766)
    out.extend_from_slice(&(leg.segments.len() as u32).to_le_bytes()); // Vec borsh u32 len
    for s in &leg.segments {
        out.extend_from_slice(&s.x_hi.to_le_bytes());
        out.extend_from_slice(&s.coeff.to_le_bytes());
        out.extend_from_slice(&s.konst.to_le_bytes());
    }
}

/// Borsh-encode `SettlePiecewiseContractDescriptor` (variable: 184 + 48·(m_long+m_short) bytes; the
/// minimal empty-leg form is 184B and reaches the `ContractNotActive` status gate — checked before
/// the payoff-hash gate). Byte-parity with the SDK `encodeSettlePiecewiseContractDescriptor`
/// (encoder.ts:1213-1224) confirmed: `tau` u128, `settlement_reference` i128, no discrepancy.
pub fn encode_settle_piecewise_descriptor(d: &SettlePiecewiseDescriptor) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&d.contract_id); // [u8;32]
    encode_leg(&d.leg_long, &mut out);
    encode_leg(&d.leg_short, &mut out);
    out.extend_from_slice(&d.declared_b_long.to_le_bytes()); // u128
    out.extend_from_slice(&d.declared_b_short.to_le_bytes()); // u128
    out.extend_from_slice(&d.settlement_reference.to_le_bytes()); // i128 (signed)
    out
}

/// Borsh-encode `SettleBatchContractDescriptor` → 96 bytes (settle_batch_contract.rs:85-97).
pub fn encode_settle_batch_descriptor(d: &SettleBatchDescriptor) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(&d.contract_id); // [u8;32]
    out.extend_from_slice(&d.settlement_price.to_le_bytes()); // u128
    out.extend_from_slice(&d.collar_lo.to_le_bytes()); // i128
    out.extend_from_slice(&d.collar_hi.to_le_bytes()); // i128
    out.extend_from_slice(&d.tick_tau.to_le_bytes()); // u128
    debug_assert_eq!(out.len(), 96, "settle_batch descriptor must be 96B");
    out
}

/// Borsh-encode `SettleAccountFundingDescriptor` → 104 bytes (settle_account_funding.rs:78-84).
pub fn encode_settle_account_funding_descriptor(d: &SettleAccountFundingDescriptor) -> Vec<u8> {
    let mut out = Vec::with_capacity(104);
    out.extend_from_slice(&d.market_id); // [u8;32]
    out.extend_from_slice(&d.settlement_mint); // [u8;32]
    out.extend_from_slice(&d.owner); // [u8;32]
    out.extend_from_slice(&d.epoch_seq.to_le_bytes()); // u64
    debug_assert_eq!(
        out.len(),
        104,
        "settle_account_funding descriptor must be 104B"
    );
    out
}

/// Frame an instruction's data: `[band_lo, band_hi] ‖ descriptor` (u16 LE band prefix).
fn ix_data(band: u16, descriptor: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + descriptor.len());
    v.extend_from_slice(&band.to_le_bytes());
    v.extend_from_slice(descriptor);
    v
}

fn const_pubkey(s: &str) -> Pubkey {
    Pubkey::from_str(s).expect("hardcoded program id is valid base58")
}

/// Derive a party's Associated Token Account for `mint` (`[owner, token_program, mint]` under the
/// ATA program) — the `settle_piecewise_contract` long/short token accounts (a self-cross uses the
/// same ATA for both, the live `CFapve…` precedent).
pub fn associated_token_address(owner: &Pubkey, mint: &Pubkey) -> Pubkey {
    let token = const_pubkey(SPL_TOKEN_PROGRAM_ID);
    let ata = const_pubkey(ATA_PROGRAM_ID);
    Pubkey::find_program_address(&[owner.as_ref(), token.as_ref(), mint.as_ref()], &ata).0
}

/// Project the 5 keeper-needed fields from a raw 467B `OtcContractPda` account (offsets live-confirmed
/// and oracle-locked). The caller guarantees `data.len() == OTC_CONTRACT_SPACE` (the
/// `getProgramAccounts` dataSize filter pins it). The `OtcContractPda` is not carved into skew-kernel,
/// so this read-only projection of contract_id/template_id/settlement_mint/maturity/status is
/// hand-rolled (locked via an independent oracle plus live devnet confirmation).
fn decode_forward_target(data: &[u8]) -> ForwardSettleTarget {
    let field32 = |o: usize| -> [u8; 32] { data[o..o + 32].try_into().unwrap() };
    ForwardSettleTarget {
        contract_id: field32(OTC_CONTRACT_ID_OFF),
        template_id: field32(OTC_TEMPLATE_ID_OFF),
        settlement_mint: field32(OTC_SETTLEMENT_MINT_OFF),
        maturity: i64::from_le_bytes(
            data[OTC_MATURITY_OFF..OTC_MATURITY_OFF + 8]
                .try_into()
                .unwrap(),
        ),
        status: data[OTC_STATUS_OFF],
    }
}

/// A piecewise contract is keeper-settlable iff Active ∧ matured (settle_piecewise G2 status + G3
/// maturity). Pure ⇒ hermetically falsifiable (the live cohort filter is non-vacuous).
fn piecewise_is_settlable(status: u8, maturity: i64, now_ts: i64) -> bool {
    status == CONTRACT_STATUS_ACTIVE && maturity <= now_ts
}

/// A forward contract is keeper-settlable iff (Active ∨ SettlementPending) ∧ matured (settle_batch G2
/// status + G3 maturity). Excludes PendingCollateral(0)/Settled(6)/Closed(8) + future-dated.
fn forward_is_settlable(t: &ForwardSettleTarget, now_ts: i64) -> bool {
    (t.status == CONTRACT_STATUS_ACTIVE || t.status == CONTRACT_STATUS_SETTLEMENT_PENDING)
        && t.maturity <= now_ts
}

/// Project the P2 multishard progress from a raw `BatchStatePda` account. `None` on a wrong-length buffer
/// (fail-closed — a truncated / foreign account yields no progress, never a wrong shard drive). Offsets =
/// body+8, byte-locked to `batch_state.rs`; the decoder test writes at HARDCODED offsets + reads via the
/// CONSTS, so a wrong const fails NON-VACUOUSLY.
fn decode_batch_progress(data: &[u8]) -> Option<BatchProgress> {
    if data.len() != BATCH_STATE_PDA_SPACE {
        return None;
    }
    let u64at = |o: usize| -> u64 { u64::from_le_bytes(data[o..o + 8].try_into().unwrap()) };
    let keyat =
        |o: usize| -> Pubkey { Pubkey::new_from_array(data[o..o + 32].try_into().unwrap()) };
    Some(BatchProgress {
        order_count: u64at(BATCH_STATE_ORDER_COUNT_OFF),
        settle_processed: u64at(BATCH_STATE_SETTLE_PROCESSED_OFF),
        status: data[BATCH_STATE_STATUS_OFF],
        ingest_processed: u64at(BATCH_STATE_INGEST_PROCESSED_OFF),
        last_ingested_key: keyat(BATCH_STATE_LAST_INGESTED_KEY_OFF),
        last_filled_key: keyat(BATCH_STATE_LAST_FILLED_KEY_OFF),
        settlement_mint: data
            [BATCH_STATE_SETTLEMENT_MINT_OFF..BATCH_STATE_SETTLEMENT_MINT_OFF + 32]
            .try_into()
            .unwrap(),
    })
}

/// Project (status, matched_volume, order_count) from a raw `BatchResultPda` account. `None` on a
/// wrong-length buffer (fail-closed). Offsets = body+8, byte-locked to `batch_result.rs`.
fn decode_batch_result(data: &[u8]) -> Option<BatchResultView> {
    if data.len() != BATCH_RESULT_PDA_SPACE {
        return None;
    }
    Some(BatchResultView {
        status: data[BATCH_RESULT_STATUS_OFF],
        matched_volume: u64::from_le_bytes(
            data[BATCH_RESULT_MATCHED_VOLUME_OFF..BATCH_RESULT_MATCHED_VOLUME_OFF + 8]
                .try_into()
                .unwrap(),
        ),
        order_count: u32::from_le_bytes(
            data[BATCH_RESULT_ORDER_COUNT_OFF..BATCH_RESULT_ORDER_COUNT_OFF + 4]
                .try_into()
                .unwrap(),
        ),
    })
}

/// Max segments per recovered leg — a defensive cap on the untrusted tx data (a real piecewise leg has
/// ≤ a handful; this prevents a malformed/hostile tx from forcing a huge allocation).
const MAX_RECOVERED_SEGMENTS: usize = 64;

/// Decode one `PiecewiseAffine1D` leg from `data` at `*off`, advancing `*off` — the inverse of
/// [`encode_leg`] (lo i128, hi i128, tau u128, u32-LE seg count, 48·m segments). `None` on a short or
/// over-large buffer (fail-closed; a non-decodable form tx yields no terms, never a wrong settle).
fn decode_piecewise_leg(data: &[u8], off: &mut usize) -> Option<PiecewiseLeg> {
    let lo = i128::from_le_bytes(data.get(*off..*off + 16)?.try_into().ok()?);
    *off += 16;
    let hi = i128::from_le_bytes(data.get(*off..*off + 16)?.try_into().ok()?);
    *off += 16;
    let tau = u128::from_le_bytes(data.get(*off..*off + 16)?.try_into().ok()?);
    *off += 16;
    let m = u32::from_le_bytes(data.get(*off..*off + 4)?.try_into().ok()?) as usize;
    *off += 4;
    if m > MAX_RECOVERED_SEGMENTS {
        return None;
    }
    let mut segments = Vec::with_capacity(m);
    for _ in 0..m {
        let x_hi = i128::from_le_bytes(data.get(*off..*off + 16)?.try_into().ok()?);
        *off += 16;
        let coeff = i128::from_le_bytes(data.get(*off..*off + 16)?.try_into().ok()?);
        *off += 16;
        let konst = i128::from_le_bytes(data.get(*off..*off + 16)?.try_into().ok()?);
        *off += 16;
        segments.push(PieceSegment { x_hi, coeff, konst });
    }
    Some(PiecewiseLeg {
        lo,
        hi,
        tau,
        segments,
    })
}

/// Decode the 4 settle-terms from a `form_piecewise_contract`(0x87) instruction's FULL data
/// (`[0x87,0x00] ‖ contract_id[32] ‖ template_id[32] ‖ leg_long ‖ leg_short ‖ b_long ‖ b_short ‖
/// maturity`). `None` unless the band matches and the buffer is well-formed (fail-closed).
pub fn decode_piecewise_form_terms(ix_data: &[u8]) -> Option<PiecewiseTerms> {
    let band = BAND_FORM_PIECEWISE_CONTRACT.to_le_bytes();
    if ix_data.len() < 2 + 64 || ix_data[0] != band[0] || ix_data[1] != band[1] {
        return None;
    }
    let mut off = 2 + 32 + 32; // band + contract_id + template_id
    let leg_long = decode_piecewise_leg(ix_data, &mut off)?;
    let leg_short = decode_piecewise_leg(ix_data, &mut off)?;
    let declared_b_long = u128::from_le_bytes(ix_data.get(off..off + 16)?.try_into().ok()?);
    off += 16;
    let declared_b_short = u128::from_le_bytes(ix_data.get(off..off + 16)?.try_into().ok()?);
    Some(PiecewiseTerms {
        leg_long,
        leg_short,
        declared_b_long,
        declared_b_short,
    })
}

/// Find the first instruction (in a Json-encoded tx) that invokes `program_id` with data beginning
/// `band` (u16 LE), returning the bs58-decoded data. `None` if absent / not Json-encoded.
fn extract_skew_ix_data(
    tx: &solana_transaction_status::EncodedConfirmedTransactionWithStatusMeta,
    program_id: &Pubkey,
    band: u16,
) -> Option<Vec<u8>> {
    let EncodedTransaction::Json(ui) = &tx.transaction.transaction else {
        return None;
    };
    let UiMessage::Raw(raw) = &ui.message else {
        return None;
    };
    let pid = program_id.to_string();
    let want = band.to_le_bytes();
    for ix in &raw.instructions {
        let Some(prog) = raw.account_keys.get(ix.program_id_index as usize) else {
            continue;
        };
        if prog != &pid {
            continue;
        }
        let Ok(data) = bs58::decode(&ix.data).into_vec() else {
            continue;
        };
        if data.len() >= 2 && data[0] == want[0] && data[1] == want[1] {
            return Some(data);
        }
    }
    None
}

/// The outcome of a `simulate` against the deployed program — fail-closed honesty: `err`/`logs`
/// surface exactly what the program returned (never a fabricated success).
#[derive(Debug, Clone)]
pub struct SimOutcome {
    /// `None` ⇒ the simulated tx succeeded; `Some(_)` ⇒ the (debug-formatted) `TransactionError`.
    pub err: Option<String>,
    /// The program logs (carry the dispatched handler + any AnchorError name/code).
    pub logs: Vec<String>,
    /// Compute units the simulation consumed (a measured number, when the runtime reports it).
    pub units_consumed: Option<u64>,
    /// Whether a log line shows THIS program id was `invoke`d (the dispatch proof).
    pub program_invoked: bool,
}

impl SimOutcome {
    /// The simulated tx executed with no error (the strong success signal).
    pub fn is_ok(&self) -> bool {
        self.err.is_none()
    }
    /// Whether any log line contains `needle` (e.g. a specific AnchorError name like
    /// `"ContractNotActive"`) — used to assert an EXPECTED honest business-gate revert.
    pub fn log_contains(&self, needle: &str) -> bool {
        self.logs.iter().any(|l| l.contains(needle))
    }
}

/// A write-through into the deployed `skew_otc` program: builds + simulates/sends keeper
/// instructions. Holds a BLOCKING [`RpcClient`] (call its methods on `spawn_blocking` from async).
pub struct OnchainRelay {
    client: RpcClient,
    program_id: Pubkey,
}

impl OnchainRelay {
    /// Build a relay against `rpc_url` for the `skew_otc` `program_id`, at `confirmed` commitment
    /// (matching the reader). The PDA derivers + ix builders make NO RPC call (pure derivation).
    pub fn new(rpc_url: String, program_id: Pubkey) -> Self {
        Self {
            client: RpcClient::new_with_commitment(rpc_url, CommitmentConfig::confirmed()),
            program_id,
        }
    }

    /// Build from env: `SKEW_RPC_URL` (required; absent ⇒ `None`) + `SKEW_OTC_ID`
    /// (default [`SKEW_OTC_PROGRAM_ID_DEFAULT`]) — mirrors [`crate::onchain::OnchainReader::from_env`].
    pub fn from_env() -> Option<Self> {
        let url = std::env::var("SKEW_RPC_URL")
            .ok()
            .filter(|u| !u.trim().is_empty())?;
        let pid = std::env::var("SKEW_OTC_ID")
            .unwrap_or_else(|_| SKEW_OTC_PROGRAM_ID_DEFAULT.to_string());
        let program_id = Pubkey::from_str(pid.trim()).ok()?;
        Some(Self::new(url, program_id))
    }

    /// The `skew_otc` program id this relay targets.
    pub fn program_id(&self) -> Pubkey {
        self.program_id
    }

    fn pda(&self, seeds: &[&[u8]]) -> Pubkey {
        Pubkey::find_program_address(seeds, &self.program_id).0
    }

    /// `ReferencePolicyPda` `[b"reference_policy", market_id]`.
    pub fn reference_policy_pda(&self, market_id: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_REFERENCE_POLICY, market_id])
    }
    /// `ReferenceSnapshotPda` `[b"reference_snapshot", market_id]`.
    pub fn reference_snapshot_pda(&self, market_id: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_REFERENCE_SNAPSHOT, market_id])
    }
    /// `PerpMarketPda` `[b"perp_market", market_id]`.
    pub fn perp_market_pda(&self, market_id: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_PERP_MARKET, market_id])
    }
    /// `RiskEpochPda` `[b"risk_epoch", market_id, epoch_seq_le]`.
    pub fn risk_epoch_pda(&self, market_id: &[u8; 32], epoch_seq: u64) -> Pubkey {
        let seq = epoch_seq.to_le_bytes();
        self.pda(&[SEED_RISK_EPOCH, market_id, &seq])
    }
    /// `FundingStatePda` `[b"funding_state", market_id]`.
    pub fn funding_state_pda(&self, market_id: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_FUNDING_STATE, market_id])
    }
    /// `BatchStatePda` `[b"batch", market_id, batch_slot_le]` (PERP P1 Slice 1; `market_id` plays the
    /// `template_id` role — same convention as `submit_perp_order` / `settle_perp_batch_lc`).
    pub fn batch_state_pda(&self, market_id: &[u8; 32], batch_slot: u64) -> Pubkey {
        let slot = batch_slot.to_le_bytes();
        self.pda(&[SEED_BATCH, market_id, &slot])
    }
    /// `BatchResultPda` `[b"batch_result", market_id, batch_slot_le]` (settle output; `close_perp_batch` inits).
    pub fn batch_result_pda(&self, market_id: &[u8; 32], batch_slot: u64) -> Pubkey {
        let slot = batch_slot.to_le_bytes();
        self.pda(&[SEED_BATCH_RESULT, market_id, &slot])
    }
    /// `HistogramScratchU64` `[b"histogram", market_id, batch_slot_le, [side]]` (`side` = `SIDE_ASK`=1 /
    /// `SIDE_BID`=0; the two per-batch settle scratch accounts `close_perp_batch` inits).
    pub fn histogram_pda(&self, market_id: &[u8; 32], batch_slot: u64, side: u8) -> Pubkey {
        let slot = batch_slot.to_le_bytes();
        let s = [side];
        self.pda(&[SEED_HISTOGRAM, market_id, &slot, &s])
    }
    /// `OrderPda` `[b"order", market_id, batch_slot_le, owner, nonce_le]` (perp: market_id plays the
    /// `template_id` role; the per-owner order account `submit_perp_order` inits).
    pub fn order_pda(
        &self,
        market_id: &[u8; 32],
        batch_slot: u64,
        owner: &[u8; 32],
        nonce: u64,
    ) -> Pubkey {
        let slot = batch_slot.to_le_bytes();
        let n = nonce.to_le_bytes();
        self.pda(&[SEED_ORDER, market_id, &slot, owner, &n])
    }
    /// `BatchEpochBindPda` `[b"batch_epoch_bind", market_id, batch_slot_le]` (the single-epoch bind;
    /// `submit_perp_order` `init_if_needed`s it on the batch's first order).
    pub fn batch_epoch_bind_pda(&self, market_id: &[u8; 32], batch_slot: u64) -> Pubkey {
        let slot = batch_slot.to_le_bytes();
        self.pda(&[SEED_BATCH_EPOCH_BIND, market_id, &slot])
    }
    /// `PiecewiseContractPda` `[b"piecewise_contract", contract_id]`.
    pub fn piecewise_contract_pda(&self, contract_id: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_PIECEWISE_CONTRACT, contract_id])
    }
    /// `collateral_vault` `[b"piecewise_vault", contract_id]`.
    pub fn piecewise_vault_pda(&self, contract_id: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_PIECEWISE_VAULT, contract_id])
    }
    /// `collateral_vault_authority` `[b"piecewise_vault_authority", contract_id]`.
    pub fn piecewise_vault_authority_pda(&self, contract_id: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_PIECEWISE_VAULT_AUTHORITY, contract_id])
    }

    /// `validate_reference_snapshot`(0x64) — 4 accounts: caller(S+W, pays init rent) ·
    /// reference_policy(ro) · reference_snapshot(W, init_if_needed) · system_program(ro).
    /// validate_reference_snapshot.rs:70-97.
    pub fn ix_validate_reference_snapshot(
        &self,
        caller: &Pubkey,
        obs: &ValidateObservation,
    ) -> Instruction {
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*caller, true),
                AccountMeta::new_readonly(self.reference_policy_pda(&obs.market_id), false),
                AccountMeta::new(self.reference_snapshot_pda(&obs.market_id), false),
                AccountMeta::new_readonly(const_pubkey(SYSTEM_PROGRAM_ID), false),
            ],
            data: ix_data(
                BAND_VALIDATE_REFERENCE_SNAPSHOT,
                &encode_validate_descriptor(obs),
            ),
        }
    }

    /// `advance_funding_epoch`(0x6D) — 5 accounts: caller(**S only**, no rent) · perp_market(ro) ·
    /// reference_snapshot(ro) · risk_epoch(ro) · funding_state(W). advance_funding_epoch.rs:44-82.
    pub fn ix_advance_funding_epoch(
        &self,
        caller: &Pubkey,
        market_id: &[u8; 32],
        epoch_seq: u64,
    ) -> Instruction {
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new_readonly(*caller, true),
                AccountMeta::new_readonly(self.perp_market_pda(market_id), false),
                AccountMeta::new_readonly(self.reference_snapshot_pda(market_id), false),
                AccountMeta::new_readonly(self.risk_epoch_pda(market_id, epoch_seq), false),
                AccountMeta::new(self.funding_state_pda(market_id), false),
            ],
            data: ix_data(
                BAND_ADVANCE_FUNDING_EPOCH,
                &encode_advance_descriptor(market_id, epoch_seq),
            ),
        }
    }

    /// `open_perp_batch`(0x89, PERP P1 Slice 1) — 4 accounts: opener(S+W, pays BatchStatePda rent) ·
    /// perp_market(ro; handler gates Active + RollingPerp) · batch_state(W, init) · system_program(ro).
    /// NO per-batch vault (perp escrow lives in the URA). Mirrors the OpenPerpBatch Anchor context.
    pub fn ix_open_perp_batch(
        &self,
        opener: &Pubkey,
        market_id: &[u8; 32],
        batch_slot: u64,
    ) -> Instruction {
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*opener, true),
                AccountMeta::new_readonly(self.perp_market_pda(market_id), false),
                AccountMeta::new(self.batch_state_pda(market_id, batch_slot), false),
                AccountMeta::new_readonly(const_pubkey(SYSTEM_PROGRAM_ID), false),
            ],
            data: ix_data(
                BAND_OPEN_PERP_BATCH,
                &encode_perp_batch_descriptor(market_id, batch_slot),
            ),
        }
    }

    /// `close_perp_batch`(0x8A, PERP P1 Slice 1) — 6 accounts: cranker(S+W, pays scaffolding rent) ·
    /// batch_state(W; Open->Closed) · batch_result(W, init) · histogram_supply(W, init; SIDE_ASK) ·
    /// histogram_demand(W, init; SIDE_BID) · system_program(ro). Mirrors the ClosePerpBatch context.
    pub fn ix_close_perp_batch(
        &self,
        cranker: &Pubkey,
        market_id: &[u8; 32],
        batch_slot: u64,
    ) -> Instruction {
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*cranker, true),
                AccountMeta::new(self.batch_state_pda(market_id, batch_slot), false),
                AccountMeta::new(self.batch_result_pda(market_id, batch_slot), false),
                AccountMeta::new(self.histogram_pda(market_id, batch_slot, SIDE_ASK), false),
                AccountMeta::new(self.histogram_pda(market_id, batch_slot, SIDE_BID), false),
                AccountMeta::new_readonly(const_pubkey(SYSTEM_PROGRAM_ID), false),
            ],
            data: ix_data(
                BAND_CLOSE_PERP_BATCH,
                &encode_perp_batch_descriptor(market_id, batch_slot),
            ),
        }
    }

    /// `submit_perp_order`(0x71, RollingPerp order intake) — 8 accounts: owner(S+W, pays OrderPda +
    /// BatchEpochBind rent) · perp_market(ro; Active+RollingPerp) · risk_epoch(ro; Active band) ·
    /// unified_risk_account(W; free->locked reserve) · batch_state(W; order_count+=1) · order(W, init) ·
    /// batch_epoch_bind(W, init_if_needed) · system_program(ro). Mirrors the SubmitPerpOrder context.
    pub fn ix_submit_perp_order(
        &self,
        owner: &Pubkey,
        d: &SubmitPerpOrderDescriptor,
    ) -> Instruction {
        let m = &d.market_id;
        let ob = owner.to_bytes();
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*owner, true),
                AccountMeta::new_readonly(self.perp_market_pda(m), false),
                AccountMeta::new_readonly(self.risk_epoch_pda(m, d.epoch_seq), false),
                AccountMeta::new(
                    self.unified_risk_account_pda(&ob, &d.settlement_mint),
                    false,
                ),
                AccountMeta::new(self.batch_state_pda(m, d.batch_slot), false),
                AccountMeta::new(self.order_pda(m, d.batch_slot, &ob, d.nonce), false),
                AccountMeta::new(self.batch_epoch_bind_pda(m, d.batch_slot), false),
                AccountMeta::new_readonly(const_pubkey(SYSTEM_PROGRAM_ID), false),
            ],
            data: ix_data(
                BAND_SUBMIT_PERP_ORDER,
                &encode_submit_perp_order_descriptor(d),
            ),
        }
    }

    /// `settle_perp_batch_lc`(0x7E, PERP crown-jewel settle) — 8 NAMED accounts + `remaining_accounts`.
    /// Named (settle_perp_batch_lc.rs:112-195, EXACT order): cranker(S+W; pays receipt+scratch rent, is
    /// the scratch refund recipient) · perp_market(ro; Active+RollingPerp) · batch_state(W; settle_processed
    /// += order_count, Closed->Settled) · batch_result(W; pc1/V1/order_count) · histogram_supply(W; SIDE_ASK)
    /// · histogram_demand(W; SIDE_BID) · batch_epoch_bind(ro; the per-batch bind PDA — every perp batch has
    /// one [submit_perp_order created it], and the handler only *requires* it when surface_count>0) ·
    /// system_program(ro; the RECEIPT-AT-SETTLE create_account CPI).
    ///
    /// `remaining_accounts` (settle_perp_batch_lc.rs:189-194) = `[order_pdas, pubkey-ASCENDING]` (each
    /// OrderPda is W — the handler `load_mut`s filled_qty + marks Filled) `++` `[surfaces × (surface W,
    /// maker_URA ro, maker_epoch ro, receipt W)]` (stride 4). `order_count` is read from BatchStatePda
    /// on-chain, so the caller supplies the exact OrderPda set; this builder SORTS them ascending (the
    /// handler requires strict-ascending). The crown-jewel 2-party path passes `surfaces = &[]`.
    ///
    /// `phase` (S15 multishard, descriptor @42): `SETTLE_PHASE_SINGLE_PASS` (3) = the whole-batch
    /// single-tx flow (any surface_count; `order_pdas` = the full book). `SETTLE_PHASE_INGEST` / `_FILL` =
    /// `order_pdas` is THIS shard's ascending slice (surface==0-first ⇒ `surfaces` MUST be empty);
    /// `SETTLE_PHASE_CLEAR` = both empty (sweeps the persistent histogram once). The keeper drives
    /// Ingest*→Clear→Fill* for a large surface==0 book.
    pub fn ix_settle_perp_batch_lc(
        &self,
        cranker: &Pubkey,
        market_id: &[u8; 32],
        batch_slot: u64,
        phase: u8,
        order_pdas: &[Pubkey],
        surfaces: &[PerpSurfaceAccounts],
    ) -> Instruction {
        // The handler requires the order tail strict-ASCENDING by pubkey (anti-double-process); sort a
        // copy so a caller may pass them in any order.
        let mut orders = order_pdas.to_vec();
        orders.sort();
        // Mirror the order tail: the handler ALSO requires the surface tail strict-ASCENDING by the
        // surface account key (F2-SEC-01 anti-duplicate, settle_perp_batch_lc.rs:656-660) — sort a copy
        // so a caller may pass surfaces in any order (else the handler fails closed SurfacesNotAscending).
        let mut surfaces = surfaces.to_vec();
        surfaces.sort_by_key(|s| s.surface);
        let surface_count = u16::try_from(surfaces.len()).unwrap_or(u16::MAX);
        let mut accounts = vec![
            AccountMeta::new(*cranker, true),
            AccountMeta::new_readonly(self.perp_market_pda(market_id), false),
            AccountMeta::new(self.batch_state_pda(market_id, batch_slot), false),
            AccountMeta::new(self.batch_result_pda(market_id, batch_slot), false),
            AccountMeta::new(self.histogram_pda(market_id, batch_slot, SIDE_ASK), false),
            AccountMeta::new(self.histogram_pda(market_id, batch_slot, SIDE_BID), false),
            AccountMeta::new_readonly(self.batch_epoch_bind_pda(market_id, batch_slot), false),
            AccountMeta::new_readonly(const_pubkey(SYSTEM_PROGRAM_ID), false),
        ];
        for o in &orders {
            accounts.push(AccountMeta::new(*o, false)); // OrderPda mut (settle marks Filled)
        }
        for s in &surfaces {
            accounts.push(AccountMeta::new(s.surface, false)); // W: filled_epoch_lots
            accounts.push(AccountMeta::new_readonly(
                s.maker_unified_risk_account,
                false,
            )); // ro: epoch pin
            accounts.push(AccountMeta::new_readonly(s.maker_risk_epoch, false)); // ro
            accounts.push(AccountMeta::new(s.surface_fill_receipt, false)); // W: created at settle
        }
        Instruction {
            program_id: self.program_id,
            accounts,
            data: ix_data(
                BAND_SETTLE_PERP_BATCH_LC,
                &encode_settle_perp_batch_lc_descriptor(
                    market_id,
                    batch_slot,
                    surface_count,
                    phase,
                ),
            ),
        }
    }

    /// `apply_perp_fill`(0x6F, PERP crown-jewel fold) — 9 accounts (apply_perp_fill.rs:134-223, EXACT
    /// order): caller(S+W; pays PerpPositionPda rent on the first fill) · order(W; Filled->Claimed) ·
    /// batch_result(ro; the clearing pc_tick) · perp_market(W; open_interest_long/short) · risk_epoch(ro;
    /// band+Fmax) · funding_state(ro; funding-index snapshot) · unified_risk_account(W; release surplus
    /// free<->locked + re-lock E_epoch) · perp_position(W, init_if_needed) · system_program(ro). Folds the
    /// Filled order's `filled_qty` (signed by side) into the per-(market, owner) net position. NO token CPI.
    pub fn ix_apply_perp_fill(&self, caller: &Pubkey, d: &ApplyPerpFillDescriptor) -> Instruction {
        let m = &d.market_id;
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*caller, true),
                AccountMeta::new(self.order_pda(m, d.batch_slot, &d.owner, d.nonce), false),
                AccountMeta::new_readonly(self.batch_result_pda(m, d.batch_slot), false),
                AccountMeta::new(self.perp_market_pda(m), false),
                AccountMeta::new_readonly(self.risk_epoch_pda(m, d.epoch_seq), false),
                AccountMeta::new_readonly(self.funding_state_pda(m), false),
                AccountMeta::new(
                    self.unified_risk_account_pda(&d.owner, &d.settlement_mint),
                    false,
                ),
                AccountMeta::new(self.perp_position_pda(m, &d.owner), false),
                AccountMeta::new_readonly(const_pubkey(SYSTEM_PROGRAM_ID), false),
            ],
            data: ix_data(BAND_APPLY_PERP_FILL, &encode_apply_perp_fill_descriptor(d)),
        }
    }

    /// `update_parametric_surface`(0x7D, maker HLP quote) — 5 accounts (update_parametric_surface.rs:97-142,
    /// EXACT order): maker(S+W; reserve payer + rent on first init) · perp_market(ro; Active+RollingPerp) ·
    /// unified_risk_account(W; free→locked reserve; the surface seed-2) · surface(W, init_if_needed) ·
    /// system_program(ro). The maker IS the URA owner (owner-seed-bound). `surface_hash` is computed on-chain.
    pub fn ix_update_parametric_surface(
        &self,
        maker: &Pubkey,
        d: &UpdateParametricSurfaceDescriptor,
    ) -> Instruction {
        let m = &d.market_id;
        let ura = self.unified_risk_account_pda(&maker.to_bytes(), &d.settlement_mint);
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*maker, true),
                AccountMeta::new_readonly(self.perp_market_pda(m), false),
                AccountMeta::new(ura, false),
                AccountMeta::new(
                    self.parametric_surface_pda(m, &ura, d.surface_policy_id),
                    false,
                ),
                AccountMeta::new_readonly(const_pubkey(SYSTEM_PROGRAM_ID), false),
            ],
            data: ix_data(
                BAND_UPDATE_PARAMETRIC_SURFACE,
                &encode_update_parametric_surface_descriptor(d),
            ),
        }
    }

    /// `apply_surface_fill`(0x7F, maker-surface fold) — 10 accounts (apply_surface_fill.rs:75-165, EXACT
    /// order): cranker(S+W; PerpPositionPda rent) · perp_market(W; OI) · batch_epoch_bind(ro; BOUND frame) ·
    /// bound_epoch(ro; the batch's pinned RiskEpochPda = `risk_epoch_pda(market, bound_epoch_seq)` — NOT
    /// Anchor-seeded, address-validated in-handler) · maker_risk_account(W; free⇄locked) · surface(ro;
    /// surface_seq gate) · surface_fill_receipt(W; Settled→Folded) · maker_perp_position(W, init_if_needed) ·
    /// funding_state(ro) · system_program(ro). `bound_epoch_seq` = the batch's bound epoch (== the active
    /// epoch when the batch was opened; for a fresh same-epoch batch, the keeper's active epoch_seq).
    pub fn ix_apply_surface_fill(
        &self,
        cranker: &Pubkey,
        d: &ApplySurfaceFillDescriptor,
        bound_epoch_seq: u64,
    ) -> Instruction {
        let m = &d.market_id;
        let ura = self.unified_risk_account_pda(&d.maker_owner, &d.settlement_mint);
        let surface = self.parametric_surface_pda(m, &ura, d.surface_policy_id);
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*cranker, true),
                AccountMeta::new(self.perp_market_pda(m), false),
                AccountMeta::new_readonly(self.batch_epoch_bind_pda(m, d.batch_slot), false),
                AccountMeta::new_readonly(self.risk_epoch_pda(m, bound_epoch_seq), false),
                AccountMeta::new(ura, false),
                AccountMeta::new_readonly(surface, false),
                AccountMeta::new(
                    self.surface_fill_receipt_pda(m, d.batch_slot, &surface),
                    false,
                ),
                AccountMeta::new(self.perp_position_pda(m, &d.maker_owner), false),
                AccountMeta::new_readonly(self.funding_state_pda(m), false),
                AccountMeta::new_readonly(const_pubkey(SYSTEM_PROGRAM_ID), false),
            ],
            data: ix_data(
                BAND_APPLY_SURFACE_FILL,
                &encode_apply_surface_fill_descriptor(d),
            ),
        }
    }

    /// `settle_piecewise_contract`(0x88) — 7 accounts: caller(S) · piecewise_contract(W) ·
    /// collateral_vault(W) · collateral_vault_authority(ro) · long_token(W) · short_token(W) ·
    /// token_program(ro). NO system_program (settle creates no account).
    /// settle_piecewise_contract.rs:142-184.
    pub fn ix_settle_piecewise_contract(
        &self,
        caller: &Pubkey,
        d: &SettlePiecewiseDescriptor,
        long_token: &Pubkey,
        short_token: &Pubkey,
    ) -> Instruction {
        let cid = &d.contract_id;
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new_readonly(*caller, true),
                AccountMeta::new(self.piecewise_contract_pda(cid), false),
                AccountMeta::new(self.piecewise_vault_pda(cid), false),
                AccountMeta::new_readonly(self.piecewise_vault_authority_pda(cid), false),
                AccountMeta::new(*long_token, false),
                AccountMeta::new(*short_token, false),
                AccountMeta::new_readonly(const_pubkey(SPL_TOKEN_PROGRAM_ID), false),
            ],
            data: ix_data(
                BAND_SETTLE_PIECEWISE_CONTRACT,
                &encode_settle_piecewise_descriptor(d),
            ),
        }
    }

    // ── PDA derivers: forward settle (otc_contract / product_template / settlement_receipt /
    //    collateral_vault[_authority]) + funding settle (perp_position / URA / perp_funding_pool) ──
    /// `OtcContractPda` `[b"otc_contract", contract_id]`.
    pub fn otc_contract_pda(&self, contract_id: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_OTC_CONTRACT, contract_id])
    }
    /// `ProductTemplatePda` `[b"product_template", template_id]`.
    pub fn product_template_pda(&self, template_id: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_PRODUCT_TEMPLATE, template_id])
    }
    /// `SettlementReceiptPda` `[b"settlement_receipt", contract_id]` (`init` — double-settle guard).
    pub fn settlement_receipt_pda(&self, contract_id: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_SETTLEMENT_RECEIPT, contract_id])
    }
    /// `collateral_vault` `[b"collateral_vault", contract_id]` (the forward per-contract vault).
    pub fn collateral_vault_pda(&self, contract_id: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_COLLATERAL_VAULT, contract_id])
    }
    /// `collateral_vault_authority` `[b"collateral_vault_authority", contract_id]`.
    pub fn collateral_vault_authority_pda(&self, contract_id: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_COLLATERAL_VAULT_AUTHORITY, contract_id])
    }
    /// `PerpPositionPda` `[b"perp_position", market_id, owner]`.
    pub fn perp_position_pda(&self, market_id: &[u8; 32], owner: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_PERP_POSITION, market_id, owner])
    }
    /// `ParametricLiquiditySurfacePda` `[b"parametric_surface", market_id, ura_key, surface_policy_id_le]`.
    /// ★ seed-2 is the maker's URA KEY (not the maker pubkey) — derive it via [`Self::unified_risk_account_pda`].
    pub fn parametric_surface_pda(
        &self,
        market_id: &[u8; 32],
        ura_key: &Pubkey,
        surface_policy_id: u16,
    ) -> Pubkey {
        let pid = surface_policy_id.to_le_bytes();
        self.pda(&[SEED_PARAMETRIC_SURFACE, market_id, ura_key.as_ref(), &pid])
    }
    /// `SurfaceFillReceiptPda` `[b"surface_fill_receipt", market_id, batch_slot_le, surface_key]` (the
    /// RECEIPT-AT-SETTLE record for ONE surface's share; `settle_perp_batch_lc` inits it, `apply_surface_fill`
    /// consumes it).
    pub fn surface_fill_receipt_pda(
        &self,
        market_id: &[u8; 32],
        batch_slot: u64,
        surface_key: &Pubkey,
    ) -> Pubkey {
        let slot = batch_slot.to_le_bytes();
        self.pda(&[
            SEED_SURFACE_FILL_RECEIPT,
            market_id,
            &slot,
            surface_key.as_ref(),
        ])
    }
    /// `UnifiedRiskAccountPda` `[b"unified_risk_account", owner, settlement_mint]`.
    pub fn unified_risk_account_pda(&self, owner: &[u8; 32], settlement_mint: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_UNIFIED_RISK_ACCOUNT, owner, settlement_mint])
    }
    /// `PerpFundingPoolPda` `[b"perp_funding_pool", market_id]` (`init_if_needed` on first settle).
    pub fn perp_funding_pool_pda(&self, market_id: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_PERP_FUNDING_POOL, market_id])
    }

    // ── open_risk_account / deposit_margin — per-mint shared PDAs (seeds = label, settlement_mint) ──
    /// `[b"unified_margin_pool", settlement_mint]` — the per-mint classified accumulator.
    pub fn unified_margin_pool_pda(&self, settlement_mint: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_UNIFIED_MARGIN_POOL, settlement_mint])
    }
    /// `[b"perp_margin_vault", settlement_mint]` — the per-mint program-owned omnibus SPL vault.
    pub fn perp_margin_vault_pda(&self, settlement_mint: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_PERP_MARGIN_VAULT, settlement_mint])
    }
    /// `[b"perp_margin_vault_authority", settlement_mint]` — the vault authority PDA (CHECK; no data).
    pub fn perp_margin_vault_authority_pda(&self, settlement_mint: &[u8; 32]) -> Pubkey {
        self.pda(&[SEED_PERP_MARGIN_VAULT_AUTHORITY, settlement_mint])
    }

    /// `open_risk_account`(0x60) — 9 accounts (open_risk_account.rs:41-104, EXACT order): owner(S+W, pays
    /// URA rent) · settlement_mint(ro Mint) · unified_risk_account(W, init) · margin_pool(W, init_if_needed)
    /// · perp_margin_vault(W, init_if_needed SPL) · perp_margin_vault_authority(ro CHECK) · token_program(ro)
    /// · system_program(ro) · rent(ro). NO descriptor (data = the 2-byte band only). The per-mint pool/vault
    /// are shared: init_if_needed no-ops once they exist (the FIRST owner of a mint creates them).
    pub fn ix_open_risk_account(&self, owner: &Pubkey, settlement_mint: &Pubkey) -> Instruction {
        let m = settlement_mint.to_bytes();
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*owner, true),
                AccountMeta::new_readonly(*settlement_mint, false),
                AccountMeta::new(self.unified_risk_account_pda(&owner.to_bytes(), &m), false),
                AccountMeta::new(self.unified_margin_pool_pda(&m), false),
                AccountMeta::new(self.perp_margin_vault_pda(&m), false),
                AccountMeta::new_readonly(self.perp_margin_vault_authority_pda(&m), false),
                AccountMeta::new_readonly(const_pubkey(SPL_TOKEN_PROGRAM_ID), false),
                AccountMeta::new_readonly(const_pubkey(SYSTEM_PROGRAM_ID), false),
                AccountMeta::new_readonly(const_pubkey(RENT_SYSVAR_ID), false),
            ],
            data: ix_data(BAND_OPEN_RISK_ACCOUNT, &[]),
        }
    }

    /// `deposit_margin`(0x61) — 7 accounts (deposit_margin.rs:41-85, EXACT order): owner(S+W, the depositor)
    /// · settlement_mint(ro Mint) · unified_risk_account(W) · margin_pool(W) · perp_margin_vault(W) ·
    /// depositor_token_account(W = owner's ATA) · token_program(ro). Moves `amount` atoms owner-ATA -> vault
    /// (owner signs the IN transfer) + credits `free_collateral`.
    pub fn ix_deposit_margin(
        &self,
        owner: &Pubkey,
        settlement_mint: &Pubkey,
        amount: u64,
    ) -> Instruction {
        let m = settlement_mint.to_bytes();
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*owner, true),
                AccountMeta::new_readonly(*settlement_mint, false),
                AccountMeta::new(self.unified_risk_account_pda(&owner.to_bytes(), &m), false),
                AccountMeta::new(self.unified_margin_pool_pda(&m), false),
                AccountMeta::new(self.perp_margin_vault_pda(&m), false),
                AccountMeta::new(associated_token_address(owner, settlement_mint), false),
                AccountMeta::new_readonly(const_pubkey(SPL_TOKEN_PROGRAM_ID), false),
            ],
            data: ix_data(
                BAND_DEPOSIT_MARGIN,
                &encode_deposit_margin_descriptor(amount),
            ),
        }
    }

    /// `settle_batch_contract`(0x5A) — 10 accounts: signer(S+W, pays receipt rent) · otc_contract(W) ·
    /// product_template(ro) · settlement_receipt(W, init) · collateral_vault(W) ·
    /// collateral_vault_authority(ro) · receiver_token(W) · token_mint(ro) · token_program(ro) ·
    /// system_program(ro). settle_batch_contract.rs:104-180. `template_id` derives the product_template.
    pub fn ix_settle_batch_contract(
        &self,
        signer: &Pubkey,
        d: &SettleBatchDescriptor,
        template_id: &[u8; 32],
        receiver_token: &Pubkey,
        token_mint: &Pubkey,
    ) -> Instruction {
        let cid = &d.contract_id;
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*signer, true),
                AccountMeta::new(self.otc_contract_pda(cid), false),
                AccountMeta::new_readonly(self.product_template_pda(template_id), false),
                AccountMeta::new(self.settlement_receipt_pda(cid), false),
                AccountMeta::new(self.collateral_vault_pda(cid), false),
                AccountMeta::new_readonly(self.collateral_vault_authority_pda(cid), false),
                AccountMeta::new(*receiver_token, false),
                AccountMeta::new_readonly(*token_mint, false),
                AccountMeta::new_readonly(const_pubkey(SPL_TOKEN_PROGRAM_ID), false),
                AccountMeta::new_readonly(const_pubkey(SYSTEM_PROGRAM_ID), false),
            ],
            data: ix_data(
                BAND_SETTLE_BATCH_CONTRACT,
                &encode_settle_batch_descriptor(d),
            ),
        }
    }

    /// `settle_account_funding`(0x72) — 8 accounts: caller(S+W, pays pool init rent) · perp_market(ro) ·
    /// risk_epoch(ro) · funding_state(ro) · perp_position(W) · unified_risk_account(W) ·
    /// perp_funding_pool(W, init_if_needed) · system_program(ro). settle_account_funding.rs:88-146.
    pub fn ix_settle_account_funding(
        &self,
        caller: &Pubkey,
        d: &SettleAccountFundingDescriptor,
    ) -> Instruction {
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*caller, true),
                AccountMeta::new_readonly(self.perp_market_pda(&d.market_id), false),
                AccountMeta::new_readonly(self.risk_epoch_pda(&d.market_id, d.epoch_seq), false),
                AccountMeta::new_readonly(self.funding_state_pda(&d.market_id), false),
                AccountMeta::new(self.perp_position_pda(&d.market_id, &d.owner), false),
                AccountMeta::new(
                    self.unified_risk_account_pda(&d.owner, &d.settlement_mint),
                    false,
                ),
                AccountMeta::new(self.perp_funding_pool_pda(&d.market_id), false),
                AccountMeta::new_readonly(const_pubkey(SYSTEM_PROGRAM_ID), false),
            ],
            data: ix_data(
                BAND_SETTLE_ACCOUNT_FUNDING,
                &encode_settle_account_funding_descriptor(d),
            ),
        }
    }

    /// The current confirmed slot (the keeper stamps `observed_slot` with this). BLOCKING.
    pub fn current_slot(&self) -> Result<u64, RelayError> {
        self.client
            .get_slot()
            .map_err(|e| RelayError::Rpc(e.to_string()))
    }

    /// Fetch a raw account's data (e.g. the perp_market, to derive the active epoch_seq). BLOCKING.
    pub fn fetch_account(&self, pubkey: &Pubkey) -> Result<Vec<u8>, RelayError> {
        self.client
            .get_account_data(pubkey)
            .map_err(|e| RelayError::Rpc(e.to_string()))
    }

    fn scan(&self, filters: Vec<RpcFilterType>) -> Result<Vec<(Pubkey, Vec<u8>)>, RelayError> {
        let cfg = RpcProgramAccountsConfig {
            filters: Some(filters),
            account_config: RpcAccountInfoConfig {
                encoding: Some(UiAccountEncoding::Base64),
                ..Default::default()
            },
            ..Default::default()
        };
        self.client
            .get_program_accounts_with_config(&self.program_id, cfg)
            .map(|v| v.into_iter().map(|(pk, a)| (pk, a.data)).collect())
            .map_err(|e| RelayError::Rpc(e.to_string()))
    }

    /// Discover the distinct `owner`s holding a `PerpPositionPda` in `market_id` — the keeper's
    /// funding-settle cohort. Returns up to `max_n` (sorted, deduped) + the TOTAL found (the caller
    /// logs truncation; NO silent cap). ★ This cohort is TERMS-FREE: `settle_account_funding`'s
    /// descriptor is fully derivable from (market, mint, owner, epoch) — no off-chain payoff needed.
    /// BLOCKING.
    pub fn find_position_holders(
        &self,
        market_id: &[u8; 32],
        max_n: usize,
    ) -> Result<(Vec<[u8; 32]>, usize), RelayError> {
        let rows = self.scan(vec![
            RpcFilterType::DataSize(PERP_POSITION_PDA_SPACE as u64),
            RpcFilterType::Memcmp(Memcmp::new_raw_bytes(
                0,
                PERP_POSITION_DISCRIMINATOR.to_vec(),
            )),
            // market_id is body field @0 ⇒ account offset 8 (perp keys (market_id, owner)).
            RpcFilterType::Memcmp(Memcmp::new_raw_bytes(8, market_id.to_vec())),
        ])?;
        let mut owners: Vec<[u8; 32]> = Vec::with_capacity(rows.len());
        for (_pk, data) in rows {
            if data.len() != PERP_POSITION_PDA_SPACE {
                continue; // defensive (the dataSize filter already pins this)
            }
            owners.push(
                data[PERP_POSITION_OWNER_OFF..PERP_POSITION_OWNER_OFF + 32]
                    .try_into()
                    .unwrap(),
            );
        }
        owners.sort();
        owners.dedup();
        let total = owners.len();
        owners.truncate(max_n);
        Ok((owners, total))
    }

    /// P2 multishard — discover ALL `OrderPda`s in the perp batch `(market_id, batch_slot)` (the settle
    /// tail). Returns them SORTED ASCENDING by pubkey (the handler requires strict-ascending shards; the
    /// keeper chunks this list) + the TOTAL found (the caller cross-checks `== order_count`; NO silent
    /// cap). Each carries the order `owner` (for a later apply fan-out; the settle uses only the pubkey).
    /// BLOCKING.
    pub fn find_batch_orders(
        &self,
        market_id: &[u8; 32],
        batch_slot: u64,
        max_n: usize,
    ) -> Result<(Vec<PerpBatchOrder>, usize), RelayError> {
        let rows = self.scan(vec![
            RpcFilterType::DataSize(ORDER_PDA_SPACE as u64),
            RpcFilterType::Memcmp(Memcmp::new_raw_bytes(0, ORDER_DISCRIMINATOR.to_vec())),
            // template_id (= perp market_id) @ account offset 40; batch_slot LE @ 72 — pins the batch.
            RpcFilterType::Memcmp(Memcmp::new_raw_bytes(
                ORDER_TEMPLATE_ID_OFF,
                market_id.to_vec(),
            )),
            RpcFilterType::Memcmp(Memcmp::new_raw_bytes(
                ORDER_BATCH_SLOT_OFF,
                batch_slot.to_le_bytes().to_vec(),
            )),
        ])?;
        let mut orders: Vec<PerpBatchOrder> = Vec::with_capacity(rows.len());
        for (pk, data) in rows {
            if data.len() != ORDER_PDA_SPACE {
                continue; // defensive (the DataSize filter already pins this)
            }
            let owner: [u8; 32] = data[ORDER_OWNER_OFF..ORDER_OWNER_OFF + 32]
                .try_into()
                .unwrap();
            let filled_qty = u64::from_le_bytes(
                data[ORDER_FILLED_QTY_OFF..ORDER_FILLED_QTY_OFF + 8]
                    .try_into()
                    .unwrap(),
            );
            orders.push(PerpBatchOrder {
                order: pk,
                owner,
                side: data[ORDER_SIDE_OFF],
                filled_qty,
                status: data[ORDER_STATUS_OFF],
            });
        }
        orders.sort_by_key(|o| o.order); // strict-ascending settle tail (handler requirement)
        let total = orders.len();
        orders.truncate(max_n);
        Ok((orders, total))
    }

    /// P2 Slice 2 — recover an `OrderPda`'s `nonce` (the seed tail) by bounded enumeration: try
    /// `nonce = 0..cap`, re-derive `order_pda(market_id, batch_slot, owner, nonce)`, return the first that
    /// matches `order_pda`. `nonce` is a PDA SEED (not stored in the body) and `apply_perp_fill`
    /// seeds-validates the OrderPda from it, so it MUST be re-derived. PURE (no RPC) ⇒ offline +
    /// hermetically testable. `None` if not found within `cap` — an exotic nonce ⇒ the keeper defers that
    /// order to owner-apply (apply is permissionless + per-owner, so a not-found is safe: never a fund/brick
    /// vector, just an un-folded fill the owner claims themselves). The natural per-`(owner, batch)` nonce
    /// convention is small sequential (`batch_slot` already disambiguates orders across batches), so a
    /// well-behaved client's nonce is found early; `cap` only bounds the exotic/hostile tail.
    pub fn recover_order_nonce(
        &self,
        market_id: &[u8; 32],
        batch_slot: u64,
        owner: &[u8; 32],
        order_pda: &Pubkey,
        cap: u64,
    ) -> Option<u64> {
        (0..cap).find(|&n| self.order_pda(market_id, batch_slot, owner, n) == *order_pda)
    }

    /// P2 multishard — discover Closed-but-unsettled perp batches in `market_id` (status == Closed).
    /// Returns `(batch_slot, order_count)` SORTED by `batch_slot` + the TOTAL. The keeper drives each to
    /// Settled via [`run_perp_multishard_settle`] (in the keeper bin). BLOCKING.
    pub fn find_settlable_perp_batches(
        &self,
        market_id: &[u8; 32],
        max_n: usize,
    ) -> Result<(Vec<(u64, u64)>, usize), RelayError> {
        let rows = self.scan(vec![
            RpcFilterType::DataSize(BATCH_STATE_PDA_SPACE as u64),
            RpcFilterType::Memcmp(Memcmp::new_raw_bytes(0, BATCH_STATE_DISCRIMINATOR.to_vec())),
            RpcFilterType::Memcmp(Memcmp::new_raw_bytes(
                BATCH_STATE_TEMPLATE_ID_OFF,
                market_id.to_vec(),
            )),
            RpcFilterType::Memcmp(Memcmp::new_raw_bytes(
                BATCH_STATE_STATUS_OFF,
                vec![BATCH_STATUS_CLOSED],
            )),
        ])?;
        let mut batches: Vec<(u64, u64)> = Vec::with_capacity(rows.len());
        for (_pk, data) in rows {
            let Some(p) = decode_batch_progress(&data) else {
                continue; // defensive (DataSize already pins the length)
            };
            let slot = u64::from_le_bytes(
                data[BATCH_STATE_BATCH_SLOT_OFF..BATCH_STATE_BATCH_SLOT_OFF + 8]
                    .try_into()
                    .unwrap(),
            );
            batches.push((slot, p.order_count));
        }
        batches.sort();
        let total = batches.len();
        batches.truncate(max_n);
        Ok((batches, total))
    }

    /// Market-cadence discovery — ALL perp batches in `market_id` (any status), each as
    /// `(batch_slot, order_count, status)` SORTED by `batch_slot` + the TOTAL. The keeper's continuous
    /// intake loop categorizes: `status==Open ∧ slot > now` = the LIVE intake batch the frontend submits
    /// into; `status==Open ∧ slot <= now` (window passed) OR `status==Closed` = settle-eligible; `Settled`
    /// = done. One scan (no status memcmp) ⇒ the whole market picture in a single RPC. BLOCKING.
    pub fn find_all_perp_batches(
        &self,
        market_id: &[u8; 32],
        max_n: usize,
    ) -> Result<(Vec<PerpBatchRow>, usize), RelayError> {
        let rows = self.scan(vec![
            RpcFilterType::DataSize(BATCH_STATE_PDA_SPACE as u64),
            RpcFilterType::Memcmp(Memcmp::new_raw_bytes(0, BATCH_STATE_DISCRIMINATOR.to_vec())),
            RpcFilterType::Memcmp(Memcmp::new_raw_bytes(
                BATCH_STATE_TEMPLATE_ID_OFF,
                market_id.to_vec(),
            )),
        ])?;
        let mut batches: Vec<(u64, u64, u8)> = Vec::with_capacity(rows.len());
        for (_pk, data) in rows {
            let Some(p) = decode_batch_progress(&data) else {
                continue;
            };
            let slot = u64::from_le_bytes(
                data[BATCH_STATE_BATCH_SLOT_OFF..BATCH_STATE_BATCH_SLOT_OFF + 8]
                    .try_into()
                    .unwrap(),
            );
            batches.push((slot, p.order_count, p.status));
        }
        batches.sort();
        let total = batches.len();
        // Keep the NEWEST `max_n` (drop the OLDEST) — the recently-active batches (live intake +
        // recently-expired to settle + recently-Settled to re-apply) are what the cadence acts on. A
        // long-lived market accretes ancient Settled batches that sort LOW by slot and would otherwise
        // crowd out the new ones under a fixed cap. `sort()` is ascending, so drain the front.
        if batches.len() > max_n {
            batches.drain(0..batches.len() - max_n);
        }
        Ok((batches, total))
    }

    /// Fetch + decode a perp batch's [`BatchProgress`] by `(market_id, batch_slot)`. Errs if the
    /// `BatchStatePda` is absent (batch never opened) or malformed. BLOCKING.
    pub fn fetch_batch_progress(
        &self,
        market_id: &[u8; 32],
        batch_slot: u64,
    ) -> Result<BatchProgress, RelayError> {
        let pda = self.batch_state_pda(market_id, batch_slot);
        let data = self.fetch_account(&pda)?;
        decode_batch_progress(&data).ok_or_else(|| {
            RelayError::Rpc(format!("batch_state {pda} malformed (len {})", data.len()))
        })
    }

    /// Fetch + decode a perp batch's [`BatchResultView`] by `(market_id, batch_slot)`. `Ok(None)` if the
    /// `BatchResultPda` is absent (batch not closed yet — `close_perp_batch` inits it) or the RPC fetch
    /// failed; the caller then attempts Clear (the on-chain phase gates protect against a premature Clear).
    /// BLOCKING.
    pub fn fetch_batch_result(
        &self,
        market_id: &[u8; 32],
        batch_slot: u64,
    ) -> Result<Option<BatchResultView>, RelayError> {
        let pda = self.batch_result_pda(market_id, batch_slot);
        match self.fetch_account(&pda) {
            Ok(data) => Ok(decode_batch_result(&data)),
            Err(_) => Ok(None), // absent / transient — treat as "unknown", let the phase gate decide
        }
    }

    /// Discover matured-unsettled PIECEWISE contracts (status Active ∧ maturity ≤ `now_ts`) — decoded
    /// via the single-source skew-kernel codec. Returns up to `max_n` (sorted by maturity) + the total.
    /// The actual settle needs the off-chain payoff legs (hash-bound, not on the PDA) — a terms-store
    /// dependency; this identifies WHAT to settle. BLOCKING.
    pub fn find_settlable_piecewise(
        &self,
        now_ts: i64,
        max_n: usize,
    ) -> Result<(Vec<PiecewiseSettleTarget>, usize), RelayError> {
        let rows = self.scan(vec![
            RpcFilterType::DataSize(PIECEWISE_CONTRACT_PDA_SPACE as u64),
            RpcFilterType::Memcmp(Memcmp::new_raw_bytes(
                0,
                PIECEWISE_CONTRACT_DISCRIMINATOR.to_vec(),
            )),
        ])?;
        let mut out = Vec::new();
        for (_pk, data) in rows {
            if data.len() != PIECEWISE_CONTRACT_PDA_SPACE {
                continue;
            }
            let Ok(c) = PiecewiseContractPda::try_decode(&data[8..]) else {
                continue; // fail-closed: a non-decodable account is skipped, never mis-settled
            };
            if piecewise_is_settlable(c.status, c.maturity_timestamp, now_ts) {
                out.push(PiecewiseSettleTarget {
                    contract_id: c.contract_id,
                    long_party: c.long_party,
                    short_party: c.short_party,
                    settlement_mint: c.settlement_mint,
                    maturity: c.maturity_timestamp,
                });
            }
        }
        out.sort_by_key(|t| t.maturity);
        let total = out.len();
        out.truncate(max_n);
        Ok((out, total))
    }

    /// Discover matured-unsettled FORWARD contracts (status Active|SettlementPending ∧ maturity ≤
    /// `now_ts`) via the hand-rolled [`decode_forward_target`] projection. Returns up to `max_n`
    /// (sorted by maturity) + the total. The settle needs the terms_hash-bound collar (re-supplied,
    /// not on the PDA) — a terms-store dependency. BLOCKING.
    pub fn find_settlable_forward(
        &self,
        now_ts: i64,
        max_n: usize,
    ) -> Result<(Vec<ForwardSettleTarget>, usize), RelayError> {
        let rows = self.scan(vec![
            RpcFilterType::DataSize(OTC_CONTRACT_SPACE as u64),
            RpcFilterType::Memcmp(Memcmp::new_raw_bytes(
                0,
                OTC_CONTRACT_DISCRIMINATOR.to_vec(),
            )),
        ])?;
        let mut out = Vec::new();
        for (_pk, data) in rows {
            if data.len() != OTC_CONTRACT_SPACE {
                continue;
            }
            let t = decode_forward_target(&data);
            if forward_is_settlable(&t, now_ts) {
                out.push(t);
            }
        }
        out.sort_by_key(|t| t.maturity);
        let total = out.len();
        out.truncate(max_n);
        Ok((out, total))
    }

    /// Recover a piecewise contract's SETTLE TERMS from its on-chain FORMATION tx — closing the
    /// terms-store gap WITHOUT an off-chain order-book DB. Scans `getSignaturesForAddress(contract_pda)`
    /// for the tx carrying a `form_piecewise_contract`(0x87) ix and decodes its {leg_long, leg_short,
    /// declared_b_long, declared_b_short} — the exact 4 fields settle re-supplies (G4-hash-bound). With
    /// these the keeper builds a `SettlePiecewiseDescriptor` and settles ANY discovered contract
    /// autonomously. `Ok(None)` if no form tx is in the RPC's signature window (an old/pruned contract
    /// then needs a persistent indexer — the documented scale fallback). BLOCKING.
    pub fn recover_piecewise_terms(
        &self,
        contract_pda: &Pubkey,
    ) -> Result<Option<PiecewiseTerms>, RelayError> {
        let sigs = self
            .client
            .get_signatures_for_address(contract_pda)
            .map_err(|e| RelayError::Rpc(e.to_string()))?;
        for s in sigs {
            if s.err.is_some() {
                continue; // a failed tx never formed the contract
            }
            let sig = Signature::from_str(&s.signature)
                .map_err(|e| RelayError::Rpc(format!("bad signature: {e}")))?;
            let tx = self
                .client
                .get_transaction(&sig, UiTransactionEncoding::Json)
                .map_err(|e| RelayError::Rpc(e.to_string()))?;
            if let Some(data) =
                extract_skew_ix_data(&tx, &self.program_id, BAND_FORM_PIECEWISE_CONTRACT)
            {
                if let Some(terms) = decode_piecewise_form_terms(&data) {
                    return Ok(Some(terms));
                }
            }
        }
        Ok(None)
    }

    /// SIMULATE an instruction against the deployed program — the CI gate (no signature needed:
    /// `sig_verify=false` + `replace_recent_blockhash=true`, so any `fee_payer` pubkey works without
    /// its key). Surfaces the program's real err/logs/units (numbers-from-a-run). BLOCKING.
    pub fn simulate(&self, ix: Instruction, fee_payer: &Pubkey) -> Result<SimOutcome, RelayError> {
        let msg = Message::new(&[ix], Some(fee_payer));
        let tx = Transaction::new_unsigned(msg);
        let cfg = RpcSimulateTransactionConfig {
            sig_verify: false,
            replace_recent_blockhash: true,
            commitment: Some(CommitmentConfig::confirmed()),
            ..Default::default()
        };
        let resp = self
            .client
            .simulate_transaction_with_config(&tx, cfg)
            .map_err(|e| RelayError::Rpc(e.to_string()))?;
        let v = resp.value;
        let logs = v.logs.unwrap_or_default();
        let pid = self.program_id.to_string();
        let program_invoked = logs
            .iter()
            .any(|l| l.contains(&pid) && l.contains("invoke"));
        Ok(SimOutcome {
            err: v.err.map(|e| format!("{e:?}")),
            units_consumed: v.units_consumed,
            program_invoked,
            logs,
        })
    }

    /// SEND a real signed keeper tx (the permissionless caller signs + pays). Owner-run on devnet
    /// (the keeper keypair = `4nANvajB…`). Non-custodial: the keeper only drives liveness handlers.
    /// BLOCKING.
    pub fn send_signed(&self, ix: Instruction, signer: &Keypair) -> Result<Signature, RelayError> {
        let bh = self
            .client
            .get_latest_blockhash()
            .map_err(|e| RelayError::Rpc(e.to_string()))?;
        let tx = Transaction::new_signed_with_payer(&[ix], Some(&signer.pubkey()), &[signer], bh);
        self.client
            .send_and_confirm_transaction(&tx)
            .map_err(|e| RelayError::Rpc(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MARKET: &str = "aether-perp-devnet-1";
    /// The deployed-program-owner / default keeper caller (live devnet) — also the CFapve party.
    const KEEPER_CALLER: &str = "4nANvajB5mHh5wJ4NwG8DbTd3YoKDqrHgWPSHigPFwoi";
    /// The one live devnet piecewise contract (Settled) — `contract_id` decoded from `CFapve…`.
    const CFAPVE_CONTRACT_ID_HEX: &str =
        "af897ecea125aceb83a561c7d7f01fe1557e969041b7c896c0ab504760af20c8";
    /// A live forward `OtcContractPda` (`AqThp…`, status Pending, receipt absent) +
    /// its product_template + the market's settlement mint (all live-confirmed on devnet).
    const AQTHP_CONTRACT_ID_HEX: &str =
        "9fc98e8e389f3067bb7863be3dfa310353a5fa575b7b07e90c9a233b4dc14d16";
    const FWD_TEMPLATE_ID_HEX: &str =
        "6165746865722d6465766e65742d626f6f7473747261702d6677642d76310000";
    const MARKET_MINT: &str = "CKxSFfRFqeW1mBGMUA3uVxxjwKDHWKsosS3RiMMmhhDC";

    fn relay() -> OnchainRelay {
        // Hermetic: PDA derivers + ix builders make NO RPC call. The URL is never dialed.
        OnchainRelay::new(
            "http://invalid.local".to_string(),
            Pubkey::from_str(SKEW_OTC_PROGRAM_ID_DEFAULT).unwrap(),
        )
    }
    fn hex32(s: &str) -> [u8; 32] {
        let v = hex::decode(s).unwrap();
        let mut a = [0u8; 32];
        a.copy_from_slice(&v);
        a
    }
    fn passing_obs() -> ValidateObservation {
        // The fixed golden obs (observed_slot=0) — the live-policy PASSING template.
        ValidateObservation {
            market_id: market_id_from_str(MARKET).unwrap(),
            source_id: 1,
            observed_slot: 0,
            numerator_atoms: 1_000_000,
            divisor_atoms: 1,
            confidence_bps: 0,
            bid_ask_spread_bps: 0,
            exponent: 0,
            source_payload_hash: [0x55; 32],
        }
    }

    // ── 1. descriptor encoders == Python oracle goldens (Rust == Python byte-lock) ──
    #[test]
    fn validate_descriptor_matches_oracle_golden() {
        let enc = encode_validate_descriptor(&passing_obs());
        assert_eq!(enc.len(), 113);
        // GOLDEN_VALIDATE_113 — single-line, byte-identical to keeper_wire_oracle.py.
        assert_eq!(
            hex::encode(&enc),
            "6165746865722d706572702d6465766e65742d3100000000000000000000000001000000000000000000000040420f000000000000000000000000000100000000000000000000000000000000000000005555555555555555555555555555555555555555555555555555555555555555"
        );
    }
    #[test]
    fn advance_descriptor_matches_oracle_golden() {
        let enc = encode_advance_descriptor(&market_id_from_str(MARKET).unwrap(), 0);
        assert_eq!(enc.len(), 40);
        assert_eq!(
            hex::encode(&enc),
            "6165746865722d706572702d6465766e65742d31000000000000000000000000\
             0000000000000000"
                .replace(['\n', ' '], "")
        );
    }
    #[test]
    fn settle_minimal_descriptor_matches_oracle_golden() {
        // Minimal empty-leg descriptor = 32×0xc0 ‖ 152×0x00 (the FULL 184B content — a complete
        // lock, identical to the oracle GOLDEN_SETTLE_MIN_184).
        let d = SettlePiecewiseDescriptor {
            contract_id: [0xc0; 32],
            leg_long: PiecewiseLeg {
                lo: 0,
                hi: 0,
                tau: 0,
                segments: vec![],
            },
            leg_short: PiecewiseLeg {
                lo: 0,
                hi: 0,
                tau: 0,
                segments: vec![],
            },
            declared_b_long: 0,
            declared_b_short: 0,
            settlement_reference: 0,
        };
        let enc = encode_settle_piecewise_descriptor(&d);
        assert_eq!(enc.len(), 184, "minimal piecewise descriptor = 184B");
        assert_eq!(&enc[..32], &[0xc0u8; 32]);
        assert!(
            enc[32..].iter().all(|&b| b == 0),
            "empty legs + zero scalars"
        );
    }
    #[test]
    fn settle_descriptor_locks_segment_and_signed_widths() {
        // One segment per leg + negative settlement_reference — locks i128/u128 widths + Vec prefix.
        let leg = PiecewiseLeg {
            lo: -5,
            hi: 100,
            tau: 10,
            segments: vec![PieceSegment {
                x_hi: 50,
                coeff: -1,
                konst: 42,
            }],
        };
        let d = SettlePiecewiseDescriptor {
            contract_id: [0xAB; 32],
            leg_long: leg.clone(),
            leg_short: leg,
            declared_b_long: 8,
            declared_b_short: 42,
            settlement_reference: -7,
        };
        let enc = encode_settle_piecewise_descriptor(&d);
        // 32 + (52 + 48) + (52 + 48) + 16 + 16 + 16
        assert_eq!(enc.len(), 32 + 100 + 100 + 48);
        // tau is unsigned u128 (== 10), at leg_long offset 32 + 32 (lo,hi) .. +16
        assert_eq!(&enc[64..80], &10u128.to_le_bytes());
        // settlement_reference = -7 i128 two's-complement LE (final 16 bytes)
        assert_eq!(&enc[enc.len() - 16..], &(-7i128).to_le_bytes());
    }

    // ── 2. PDA derivers reproduce the LIVE devnet pubkeys (seeds+program_id == chain) ──
    #[test]
    fn pda_derivers_reproduce_live_devnet_pubkeys() {
        let r = relay();
        let m = market_id_from_str(MARKET).unwrap();
        assert_eq!(
            r.funding_state_pda(&m).to_string(),
            "Gcd9j71NVDNaqPKNzFwzL8JRbdqWX8AYHiM331Fhm1w2"
        );
        assert_eq!(
            r.risk_epoch_pda(&m, 0).to_string(),
            "3A4WAeabWu4hYcKCU76XA32Bed9LyFLpfapXy1N83hqS"
        );
        assert_eq!(
            r.reference_snapshot_pda(&m).to_string(),
            "3zQAKWiEvJQ8FmwVPqkGJ9LWe2kNkPn2aWU44mWvLii5"
        );
        assert_eq!(
            r.reference_policy_pda(&m).to_string(),
            "9siReEHqKJFyei1o5VniMhmwvpc46h8BStF9vz14NkrX"
        );
        assert_eq!(
            r.perp_market_pda(&m).to_string(),
            "6GKx5cpB9dhDzZVRNSEdZwBYhRK9dthc7K7RoVnAApez"
        );
        assert_eq!(
            r.piecewise_contract_pda(&hex32(CFAPVE_CONTRACT_ID_HEX))
                .to_string(),
            "CFapveBCZgPPQmRjMjmPuc3WVRm9PJss3ehuwqZLRjST"
        );
    }

    // ── 3. ix builders: band prefix + account count/order/flags per leg ──
    #[test]
    fn ix_validate_accounts_and_band() {
        let r = relay();
        let caller = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let obs = passing_obs();
        let ix = r.ix_validate_reference_snapshot(&caller, &obs);
        assert_eq!(ix.program_id, r.program_id());
        assert_eq!(&ix.data[..2], &[0x64, 0x00]);
        assert_eq!(ix.data.len(), 2 + 113);
        assert_eq!(ix.accounts.len(), 4);
        assert!(ix.accounts[0].is_signer && ix.accounts[0].is_writable); // caller S+W
        assert_eq!(ix.accounts[0].pubkey, caller);
        assert!(!ix.accounts[1].is_signer && !ix.accounts[1].is_writable); // policy ro
        assert_eq!(
            ix.accounts[1].pubkey,
            r.reference_policy_pda(&obs.market_id)
        );
        assert!(!ix.accounts[2].is_signer && ix.accounts[2].is_writable); // snapshot W
        assert_eq!(
            ix.accounts[2].pubkey,
            r.reference_snapshot_pda(&obs.market_id)
        );
        assert_eq!(ix.accounts[3].pubkey, const_pubkey(SYSTEM_PROGRAM_ID)); // system
    }
    #[test]
    fn ix_advance_accounts_and_band() {
        let r = relay();
        let caller = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let m = market_id_from_str(MARKET).unwrap();
        let ix = r.ix_advance_funding_epoch(&caller, &m, 0);
        assert_eq!(&ix.data[..2], &[0x6D, 0x00]);
        assert_eq!(ix.data.len(), 2 + 40);
        assert_eq!(ix.accounts.len(), 5);
        assert!(ix.accounts[0].is_signer && !ix.accounts[0].is_writable); // caller S only
        assert_eq!(ix.accounts[1].pubkey, r.perp_market_pda(&m));
        assert_eq!(ix.accounts[2].pubkey, r.reference_snapshot_pda(&m));
        assert_eq!(ix.accounts[3].pubkey, r.risk_epoch_pda(&m, 0));
        assert!(!ix.accounts[4].is_signer && ix.accounts[4].is_writable); // funding_state W
        assert_eq!(ix.accounts[4].pubkey, r.funding_state_pda(&m));
    }
    #[test]
    fn ix_open_perp_batch_accounts_and_band() {
        let r = relay();
        let opener = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let m = market_id_from_str(MARKET).unwrap();
        let slot = 0x0123_4567_89AB_CDEF_u64;
        let ix = r.ix_open_perp_batch(&opener, &m, slot);
        assert_eq!(&ix.data[..2], &[0x89, 0x00]); // BAND_OPEN_PERP_BATCH
        assert_eq!(ix.data.len(), 2 + 40); // disc + 40B descriptor
        assert_eq!(&ix.data[2..34], &m[..]); // descriptor: market_id
        assert_eq!(&ix.data[34..42], &slot.to_le_bytes()); // descriptor: batch_slot LE
        assert_eq!(ix.accounts.len(), 4);
        assert!(ix.accounts[0].is_signer && ix.accounts[0].is_writable); // opener S+W
        assert_eq!(ix.accounts[0].pubkey, opener);
        assert!(!ix.accounts[1].is_signer && !ix.accounts[1].is_writable); // perp_market ro
        assert_eq!(ix.accounts[1].pubkey, r.perp_market_pda(&m));
        assert!(!ix.accounts[2].is_signer && ix.accounts[2].is_writable); // batch_state W (init)
        assert_eq!(ix.accounts[2].pubkey, r.batch_state_pda(&m, slot));
        assert!(!ix.accounts[3].is_writable); // system_program ro
    }
    #[test]
    fn ix_close_perp_batch_accounts_and_band() {
        let r = relay();
        let cranker = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let m = market_id_from_str(MARKET).unwrap();
        let slot = 7_u64;
        let ix = r.ix_close_perp_batch(&cranker, &m, slot);
        assert_eq!(&ix.data[..2], &[0x8A, 0x00]); // BAND_CLOSE_PERP_BATCH
        assert_eq!(ix.data.len(), 2 + 40);
        assert_eq!(ix.accounts.len(), 6);
        assert!(ix.accounts[0].is_signer && ix.accounts[0].is_writable); // cranker S+W
        assert!(ix.accounts[1].is_writable); // batch_state W (Open->Closed)
        assert_eq!(ix.accounts[1].pubkey, r.batch_state_pda(&m, slot));
        assert_eq!(ix.accounts[2].pubkey, r.batch_result_pda(&m, slot)); // batch_result W (init)
        assert_eq!(ix.accounts[3].pubkey, r.histogram_pda(&m, slot, 1)); // histogram_supply SIDE_ASK=1
        assert_eq!(ix.accounts[4].pubkey, r.histogram_pda(&m, slot, 0)); // histogram_demand SIDE_BID=0
        assert!(!ix.accounts[5].is_writable); // system_program ro
                                              // the two histograms MUST be distinct accounts (side-discriminated seed tail).
        assert_ne!(ix.accounts[3].pubkey, ix.accounts[4].pubkey);
    }
    #[test]
    fn ix_submit_perp_order_accounts_and_band() {
        let r = relay();
        let owner = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let m = market_id_from_str(MARKET).unwrap();
        let mint = Pubkey::from_str(MARKET_MINT).unwrap().to_bytes();
        let d = SubmitPerpOrderDescriptor {
            market_id: m,
            settlement_mint: mint,
            batch_slot: 100,
            epoch_seq: 0,
            nonce: 1,
            limit_tick: 128,
            qty: 10,
            side: 0,
            intent_flags: 0,
        };
        let ix = r.ix_submit_perp_order(&owner, &d);
        assert_eq!(&ix.data[..2], &[0x71, 0x00]); // BAND_SUBMIT_PERP_ORDER
        assert_eq!(ix.data.len(), 2 + 102); // disc + 102B descriptor
        assert_eq!(ix.accounts.len(), 8);
        assert!(ix.accounts[0].is_signer && ix.accounts[0].is_writable); // owner S+W
        assert_eq!(ix.accounts[1].pubkey, r.perp_market_pda(&m)); // perp_market ro
        assert!(!ix.accounts[1].is_writable);
        assert_eq!(ix.accounts[2].pubkey, r.risk_epoch_pda(&m, 0)); // risk_epoch ro
        assert_eq!(
            ix.accounts[3].pubkey,
            r.unified_risk_account_pda(&owner.to_bytes(), &mint)
        ); // URA W
        assert!(ix.accounts[3].is_writable);
        assert_eq!(ix.accounts[4].pubkey, r.batch_state_pda(&m, 100)); // batch_state W
        assert_eq!(
            ix.accounts[5].pubkey,
            r.order_pda(&m, 100, &owner.to_bytes(), 1)
        ); // order W (init)
        assert_eq!(ix.accounts[6].pubkey, r.batch_epoch_bind_pda(&m, 100)); // batch_epoch_bind W
        assert!(!ix.accounts[7].is_writable); // system_program ro
                                              // descriptor byte spot-checks (LE field order).
        assert_eq!(&ix.data[2..34], &m[..]); // market_id
        assert_eq!(&ix.data[34..66], &mint[..]); // settlement_mint
        assert_eq!(ix.data[2 + 100], 0); // side
        assert_eq!(ix.data[2 + 101], 0); // intent_flags
    }
    #[test]
    fn ix_settle_perp_batch_lc_accounts_and_band() {
        let r = relay();
        let cranker = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let m = market_id_from_str(MARKET).unwrap();
        let slot = 100_u64;
        // two user OrderPdas (crown-jewel 2-party path: surface_count == 0). Passed DESCENDING to prove
        // the builder SORTS them ascending (the handler requires strict-ascending remaining_accounts).
        let o_a = r.order_pda(&m, slot, &[0xAA; 32], 1);
        let o_b = r.order_pda(&m, slot, &[0xBB; 32], 2);
        let mut expect = [o_a, o_b];
        expect.sort();
        let ix = r.ix_settle_perp_batch_lc(
            &cranker,
            &m,
            slot,
            SETTLE_PHASE_SINGLE_PASS,
            &[o_b, o_a],
            &[],
        ); // reversed input
        assert_eq!(&ix.data[..2], &[0x7E, 0x00]); // BAND_SETTLE_PERP_BATCH_LC
        assert_eq!(ix.data.len(), 2 + 43); // disc + 43B descriptor (S15 phase appended)
        assert_eq!(&ix.data[2..34], &m[..]); // descriptor: market_id
        assert_eq!(&ix.data[34..42], &slot.to_le_bytes()); // descriptor: batch_slot LE
        assert_eq!(&ix.data[42..44], &0u16.to_le_bytes()); // descriptor: surface_count LE (0)
        assert_eq!(ix.data[44], SETTLE_PHASE_SINGLE_PASS); // descriptor: phase @42 (SinglePass=3)
        assert_eq!(ix.accounts.len(), 8 + 2); // 8 named + 2 order remaining
        assert!(ix.accounts[0].is_signer && ix.accounts[0].is_writable); // cranker S+W
        assert_eq!(ix.accounts[1].pubkey, r.perp_market_pda(&m)); // perp_market ro
        assert!(!ix.accounts[1].is_writable);
        assert!(ix.accounts[2].is_writable); // batch_state W
        assert_eq!(ix.accounts[2].pubkey, r.batch_state_pda(&m, slot));
        assert_eq!(ix.accounts[3].pubkey, r.batch_result_pda(&m, slot)); // batch_result W
        assert_eq!(ix.accounts[4].pubkey, r.histogram_pda(&m, slot, 1)); // supply ASK
        assert_eq!(ix.accounts[5].pubkey, r.histogram_pda(&m, slot, 0)); // demand BID
        assert_eq!(ix.accounts[6].pubkey, r.batch_epoch_bind_pda(&m, slot)); // bind ro
        assert!(!ix.accounts[6].is_writable);
        assert!(!ix.accounts[7].is_writable); // system_program ro
                                              // remaining: the order tail, ASCENDING (builder sorted the reversed input), each W.
        assert_eq!(ix.accounts[8].pubkey, expect[0]);
        assert_eq!(ix.accounts[9].pubkey, expect[1]);
        assert!(ix.accounts[8].is_writable && ix.accounts[9].is_writable);
        assert!(ix.accounts[8].pubkey < ix.accounts[9].pubkey); // strict-ascending
    }
    #[test]
    fn ix_settle_perp_batch_lc_sharded_phases_43b_wire_and_surface_count_zero() {
        // S15 surface==0-first: a sharded phase (Ingest/Fill) encodes the 43B descriptor with phase @42
        // and surface_count == 0 (surfaces empty), remaining = THIS shard's ascending order slice; Clear
        // carries no orders (it sweeps the persistent histogram once).
        let r = relay();
        let cranker = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let m = market_id_from_str(MARKET).unwrap();
        let slot = 7_u64;
        let o_a = r.order_pda(&m, slot, &[0x01; 32], 1);
        let o_b = r.order_pda(&m, slot, &[0x02; 32], 2);
        for phase in [SETTLE_PHASE_INGEST, SETTLE_PHASE_FILL] {
            let ix = r.ix_settle_perp_batch_lc(&cranker, &m, slot, phase, &[o_b, o_a], &[]);
            assert_eq!(&ix.data[..2], &[0x7E, 0x00]);
            assert_eq!(ix.data.len(), 2 + 43); // 43B descriptor
            assert_eq!(&ix.data[42..44], &0u16.to_le_bytes()); // surface_count == 0 (sharded)
            assert_eq!(ix.data[44], phase); // phase @42
            assert_eq!(ix.accounts.len(), 8 + 2); // 8 named + 2-order ascending shard slice
            assert!(ix.accounts[8].pubkey < ix.accounts[9].pubkey); // builder sorted the slice
        }
        // Clear: no orders in remaining_accounts.
        let ix = r.ix_settle_perp_batch_lc(&cranker, &m, slot, SETTLE_PHASE_CLEAR, &[], &[]);
        assert_eq!(ix.data[44], SETTLE_PHASE_CLEAR);
        assert_eq!(ix.accounts.len(), 8); // 8 named, no remaining
    }
    #[test]
    fn ix_settle_perp_batch_lc_surface_tuple_stride4_and_sorted() {
        // surface_count == 2 ⇒ remaining = order_count + 8: 1 order + 2×[surface W, maker_URA ro,
        // maker_epoch ro, receipt W] (stride 4). Surfaces passed DESCENDING prove the builder sorts them
        // ASCENDING by surface key (the handler F2-SEC-01 gate, settle_perp_batch_lc.rs:656-660; mirrors
        // the order tail) + per-account writability holds for the (sorted) tuples.
        let r = relay();
        let cranker = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let m = market_id_from_str(MARKET).unwrap();
        let slot = 5_u64;
        let order = r.order_pda(&m, slot, &[0x11; 32], 1);
        let mk = |surface: Pubkey| PerpSurfaceAccounts {
            surface,
            maker_unified_risk_account: Pubkey::new_unique(),
            maker_risk_epoch: Pubkey::new_unique(),
            surface_fill_receipt: Pubkey::new_unique(),
        };
        let a = mk(Pubkey::new_unique());
        let b = mk(Pubkey::new_unique());
        // canonical ASCENDING-by-surface-key pair.
        let (lo, hi) = if a.surface < b.surface {
            (a, b)
        } else {
            (b, a)
        };
        // pass DESCENDING (hi, lo); the builder MUST emit ASCENDING (lo, hi).
        let ix = r.ix_settle_perp_batch_lc(
            &cranker,
            &m,
            slot,
            SETTLE_PHASE_SINGLE_PASS,
            &[order],
            &[hi.clone(), lo.clone()],
        );
        assert_eq!(&ix.data[42..44], &2u16.to_le_bytes()); // surface_count == 2
        assert_eq!(ix.data[44], SETTLE_PHASE_SINGLE_PASS); // phase @42 (SinglePass; surface path)
        assert_eq!(ix.accounts.len(), 8 + 1 + 8); // named + 1 order + 2×4 surface
        assert_eq!(ix.accounts[8].pubkey, order); // order tail first
                                                  // first (sorted) surface tuple = lo, stride 4, correct writability.
        assert_eq!(ix.accounts[9].pubkey, lo.surface);
        assert!(ix.accounts[9].is_writable); // surface W
        assert_eq!(ix.accounts[10].pubkey, lo.maker_unified_risk_account);
        assert!(!ix.accounts[10].is_writable); // maker_URA ro
        assert_eq!(ix.accounts[11].pubkey, lo.maker_risk_epoch);
        assert!(!ix.accounts[11].is_writable); // maker_epoch ro
        assert_eq!(ix.accounts[12].pubkey, lo.surface_fill_receipt);
        assert!(ix.accounts[12].is_writable); // receipt W (created at settle)
                                              // second surface tuple = hi (ascending order); surface keys strictly increasing.
        assert_eq!(ix.accounts[13].pubkey, hi.surface);
        assert!(ix.accounts[9].pubkey < ix.accounts[13].pubkey); // strict-ascending by surface key
    }
    #[test]
    fn ix_apply_perp_fill_accounts_and_band() {
        let r = relay();
        let caller = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let m = market_id_from_str(MARKET).unwrap();
        let mint = Pubkey::from_str(MARKET_MINT).unwrap().to_bytes();
        let owner = [0x22; 32];
        let d = ApplyPerpFillDescriptor {
            market_id: m,
            settlement_mint: mint,
            owner,
            batch_slot: 100,
            epoch_seq: 0,
            nonce: 1,
        };
        let ix = r.ix_apply_perp_fill(&caller, &d);
        assert_eq!(&ix.data[..2], &[0x6F, 0x00]); // BAND_APPLY_PERP_FILL
        assert_eq!(ix.data.len(), 2 + 120); // disc + 120B descriptor
        assert_eq!(ix.accounts.len(), 9);
        assert!(ix.accounts[0].is_signer && ix.accounts[0].is_writable); // caller S+W
        assert_eq!(ix.accounts[1].pubkey, r.order_pda(&m, 100, &owner, 1)); // order W
        assert!(ix.accounts[1].is_writable);
        assert_eq!(ix.accounts[2].pubkey, r.batch_result_pda(&m, 100)); // batch_result ro
        assert!(!ix.accounts[2].is_writable);
        assert_eq!(ix.accounts[3].pubkey, r.perp_market_pda(&m)); // perp_market W (OI)
        assert!(ix.accounts[3].is_writable);
        assert_eq!(ix.accounts[4].pubkey, r.risk_epoch_pda(&m, 0)); // risk_epoch ro
        assert!(!ix.accounts[4].is_writable);
        assert_eq!(ix.accounts[5].pubkey, r.funding_state_pda(&m)); // funding_state ro
        assert!(!ix.accounts[5].is_writable);
        assert_eq!(
            ix.accounts[6].pubkey,
            r.unified_risk_account_pda(&owner, &mint)
        ); // URA W
        assert!(ix.accounts[6].is_writable);
        assert_eq!(ix.accounts[7].pubkey, r.perp_position_pda(&m, &owner)); // perp_position W
        assert!(ix.accounts[7].is_writable);
        assert!(!ix.accounts[8].is_writable); // system_program ro
                                              // descriptor byte spot-checks (LE field order): 3×[u8;32] then 3×u64.
        assert_eq!(&ix.data[2..34], &m[..]); // market_id
        assert_eq!(&ix.data[34..66], &mint[..]); // settlement_mint
        assert_eq!(&ix.data[66..98], &owner[..]); // owner
        assert_eq!(&ix.data[98..106], &100u64.to_le_bytes()); // batch_slot
        assert_eq!(&ix.data[106..114], &0u64.to_le_bytes()); // epoch_seq
        assert_eq!(&ix.data[114..122], &1u64.to_le_bytes()); // nonce
    }
    #[test]
    fn ix_open_risk_account_accounts_and_band() {
        let r = relay();
        let owner = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let mint = Pubkey::from_str(MARKET_MINT).unwrap();
        let mb = mint.to_bytes();
        let ix = r.ix_open_risk_account(&owner, &mint);
        assert_eq!(&ix.data[..2], &[0x60, 0x00]); // BAND_OPEN_RISK_ACCOUNT
        assert_eq!(ix.data.len(), 2); // NO descriptor (band only)
        assert_eq!(ix.accounts.len(), 9);
        assert!(ix.accounts[0].is_signer && ix.accounts[0].is_writable); // owner S+W
        assert_eq!(ix.accounts[0].pubkey, owner);
        assert_eq!(ix.accounts[1].pubkey, mint); // settlement_mint ro
        assert!(!ix.accounts[1].is_writable);
        assert_eq!(
            ix.accounts[2].pubkey,
            r.unified_risk_account_pda(&owner.to_bytes(), &mb)
        ); // URA W init
        assert!(ix.accounts[2].is_writable);
        assert_eq!(ix.accounts[3].pubkey, r.unified_margin_pool_pda(&mb)); // pool W
        assert_eq!(ix.accounts[4].pubkey, r.perp_margin_vault_pda(&mb)); // vault W
        assert_eq!(
            ix.accounts[5].pubkey,
            r.perp_margin_vault_authority_pda(&mb)
        ); // vault_auth ro
        assert!(!ix.accounts[5].is_writable);
        assert_eq!(ix.accounts[6].pubkey, const_pubkey(SPL_TOKEN_PROGRAM_ID));
        assert_eq!(ix.accounts[7].pubkey, const_pubkey(SYSTEM_PROGRAM_ID));
        assert_eq!(ix.accounts[8].pubkey, const_pubkey(RENT_SYSVAR_ID)); // rent ro
        assert!(!ix.accounts[8].is_writable);
    }
    #[test]
    fn ix_deposit_margin_accounts_and_band() {
        let r = relay();
        let owner = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let mint = Pubkey::from_str(MARKET_MINT).unwrap();
        let mb = mint.to_bytes();
        let amount = 1_000_000_000u64;
        let ix = r.ix_deposit_margin(&owner, &mint, amount);
        assert_eq!(&ix.data[..2], &[0x61, 0x00]); // BAND_DEPOSIT_MARGIN
        assert_eq!(ix.data.len(), 2 + 8); // band + amount u64
        assert_eq!(&ix.data[2..10], &amount.to_le_bytes()); // descriptor: amount LE
        assert_eq!(ix.accounts.len(), 7);
        assert!(ix.accounts[0].is_signer && ix.accounts[0].is_writable); // owner S+W
        assert_eq!(ix.accounts[1].pubkey, mint); // settlement_mint ro
        assert!(!ix.accounts[1].is_writable);
        assert_eq!(
            ix.accounts[2].pubkey,
            r.unified_risk_account_pda(&owner.to_bytes(), &mb)
        ); // URA W
        assert!(ix.accounts[2].is_writable);
        assert_eq!(ix.accounts[3].pubkey, r.unified_margin_pool_pda(&mb)); // pool W
        assert_eq!(ix.accounts[4].pubkey, r.perp_margin_vault_pda(&mb)); // vault W
        assert_eq!(
            ix.accounts[5].pubkey,
            associated_token_address(&owner, &mint)
        ); // depositor ATA W
        assert!(ix.accounts[5].is_writable);
        assert_eq!(ix.accounts[6].pubkey, const_pubkey(SPL_TOKEN_PROGRAM_ID)); // token_program ro
        assert!(!ix.accounts[6].is_writable);
    }
    #[test]
    fn ix_settle_accounts_and_band() {
        let r = relay();
        let caller = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let cid = hex32(CFAPVE_CONTRACT_ID_HEX);
        let long_tok = Pubkey::new_unique();
        let short_tok = Pubkey::new_unique();
        let d = SettlePiecewiseDescriptor {
            contract_id: cid,
            leg_long: PiecewiseLeg {
                lo: 0,
                hi: 0,
                tau: 0,
                segments: vec![],
            },
            leg_short: PiecewiseLeg {
                lo: 0,
                hi: 0,
                tau: 0,
                segments: vec![],
            },
            declared_b_long: 0,
            declared_b_short: 0,
            settlement_reference: 0,
        };
        let ix = r.ix_settle_piecewise_contract(&caller, &d, &long_tok, &short_tok);
        assert_eq!(&ix.data[..2], &[0x88, 0x00]);
        assert_eq!(ix.data.len(), 2 + 184);
        assert_eq!(ix.accounts.len(), 7);
        assert!(ix.accounts[0].is_signer && !ix.accounts[0].is_writable); // caller S
        assert!(ix.accounts[1].is_writable); // contract W
        assert_eq!(ix.accounts[1].pubkey, r.piecewise_contract_pda(&cid));
        assert!(ix.accounts[2].is_writable); // vault W
        assert_eq!(ix.accounts[2].pubkey, r.piecewise_vault_pda(&cid));
        assert_eq!(ix.accounts[3].pubkey, r.piecewise_vault_authority_pda(&cid)); // authority ro
        assert!(ix.accounts[4].is_writable && ix.accounts[4].pubkey == long_tok); // long_token W
        assert!(ix.accounts[5].is_writable && ix.accounts[5].pubkey == short_tok); // short_token W
        assert_eq!(ix.accounts[6].pubkey, const_pubkey(SPL_TOKEN_PROGRAM_ID)); // token_program
    }

    // ── settle_batch (0x5A forward) + settle_account_funding (0x72) ──
    #[test]
    fn settle_batch_descriptor_field_locked() {
        let d = SettleBatchDescriptor {
            contract_id: [0xab; 32],
            settlement_price: 1_000_000,
            collar_lo: -1000,
            collar_hi: 1000,
            tick_tau: 10,
        };
        let enc = encode_settle_batch_descriptor(&d);
        assert_eq!(enc.len(), 96);
        let cid: [u8; 32] = enc[0..32].try_into().unwrap();
        let price: [u8; 16] = enc[32..48].try_into().unwrap();
        let lo: [u8; 16] = enc[48..64].try_into().unwrap();
        let hi: [u8; 16] = enc[64..80].try_into().unwrap();
        let tau: [u8; 16] = enc[80..96].try_into().unwrap();
        assert_eq!(cid, [0xab; 32]);
        assert_eq!(price, 1_000_000u128.to_le_bytes());
        assert_eq!(lo, (-1000i128).to_le_bytes()); // signed two's-complement
        assert_eq!(hi, 1000i128.to_le_bytes());
        assert_eq!(tau, 10u128.to_le_bytes()); // unsigned
    }
    #[test]
    fn settle_funding_descriptor_field_locked() {
        let mid = market_id_from_str(MARKET).unwrap();
        let d = SettleAccountFundingDescriptor {
            market_id: mid,
            settlement_mint: [0x11; 32],
            owner: [0x22; 32],
            epoch_seq: 0,
        };
        let enc = encode_settle_account_funding_descriptor(&d);
        assert_eq!(enc.len(), 104);
        let m: [u8; 32] = enc[0..32].try_into().unwrap();
        let mint: [u8; 32] = enc[32..64].try_into().unwrap();
        let owner: [u8; 32] = enc[64..96].try_into().unwrap();
        let seq: [u8; 8] = enc[96..104].try_into().unwrap();
        assert_eq!(m, mid);
        assert_eq!(mint, [0x11; 32]);
        assert_eq!(owner, [0x22; 32]);
        assert_eq!(seq, 0u64.to_le_bytes());
    }
    #[test]
    fn p3k2_pda_derivers_reproduce_live_devnet_pubkeys() {
        let r = relay();
        let m = market_id_from_str(MARKET).unwrap();
        let owner = Pubkey::from_str(KEEPER_CALLER).unwrap().to_bytes();
        let mint = Pubkey::from_str(MARKET_MINT).unwrap().to_bytes();
        // forward OtcContractPda (AqThp) + its product_template (fwd bootstrap).
        assert_eq!(
            r.otc_contract_pda(&hex32(AQTHP_CONTRACT_ID_HEX))
                .to_string(),
            "AqThpHGXdPGUYybFD7BnSPkQP4z6vp6yu4aDJtq5xstN"
        );
        assert_eq!(
            r.product_template_pda(&hex32(FWD_TEMPLATE_ID_HEX))
                .to_string(),
            "6pQfuEBMJvNRytszTG7WkUme6tEXTHPPyYs36VZqxzyC"
        );
        // funding-settle PDAs for the live owner (perp_position seed = [label, market, owner];
        // URA seed = [label, owner, mint] — distinct order, both live-confirmed).
        assert_eq!(
            r.perp_position_pda(&m, &owner).to_string(),
            "37rszcX1cQhe6sHdASoJrvq4qjycaoKzbwTsBRuZQYEp"
        );
        assert_eq!(
            r.unified_risk_account_pda(&owner, &mint).to_string(),
            "3xssxU2kJkb2Gz5a4hWctShUsDqoq8owBw8QJsSCM1z4"
        );
    }
    #[test]
    fn ix_settle_batch_accounts_and_band() {
        let r = relay();
        let signer = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let cid = hex32(AQTHP_CONTRACT_ID_HEX);
        let tid = hex32(FWD_TEMPLATE_ID_HEX);
        let recv = Pubkey::new_unique();
        let mint = Pubkey::from_str(MARKET_MINT).unwrap();
        let d = SettleBatchDescriptor {
            contract_id: cid,
            settlement_price: 1000,
            collar_lo: -1,
            collar_hi: 1,
            tick_tau: 1,
        };
        let ix = r.ix_settle_batch_contract(&signer, &d, &tid, &recv, &mint);
        assert_eq!(&ix.data[..2], &[0x5A, 0x00]);
        assert_eq!(ix.data.len(), 2 + 96);
        assert_eq!(ix.accounts.len(), 10);
        assert!(ix.accounts[0].is_signer && ix.accounts[0].is_writable); // signer S+W
        assert_eq!(ix.accounts[1].pubkey, r.otc_contract_pda(&cid));
        assert!(ix.accounts[1].is_writable);
        assert_eq!(ix.accounts[2].pubkey, r.product_template_pda(&tid));
        assert!(!ix.accounts[2].is_writable); // product_template ro
        assert_eq!(ix.accounts[3].pubkey, r.settlement_receipt_pda(&cid));
        assert!(ix.accounts[3].is_writable); // settlement_receipt W (init)
        assert_eq!(ix.accounts[4].pubkey, r.collateral_vault_pda(&cid));
        assert!(ix.accounts[4].is_writable);
        assert_eq!(
            ix.accounts[5].pubkey,
            r.collateral_vault_authority_pda(&cid)
        );
        assert!(!ix.accounts[5].is_writable); // authority ro
        assert!(ix.accounts[6].is_writable && ix.accounts[6].pubkey == recv); // receiver_token W
        assert_eq!(ix.accounts[7].pubkey, mint); // token_mint ro
        assert_eq!(ix.accounts[8].pubkey, const_pubkey(SPL_TOKEN_PROGRAM_ID));
        assert_eq!(ix.accounts[9].pubkey, const_pubkey(SYSTEM_PROGRAM_ID));
    }
    #[test]
    fn ix_settle_account_funding_accounts_and_band() {
        let r = relay();
        let caller = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let m = market_id_from_str(MARKET).unwrap();
        let owner = caller.to_bytes();
        let mint = Pubkey::from_str(MARKET_MINT).unwrap().to_bytes();
        let d = SettleAccountFundingDescriptor {
            market_id: m,
            settlement_mint: mint,
            owner,
            epoch_seq: 0,
        };
        let ix = r.ix_settle_account_funding(&caller, &d);
        assert_eq!(&ix.data[..2], &[0x72, 0x00]);
        assert_eq!(ix.data.len(), 2 + 104);
        assert_eq!(ix.accounts.len(), 8);
        assert!(ix.accounts[0].is_signer && ix.accounts[0].is_writable); // caller S+W
        assert_eq!(ix.accounts[1].pubkey, r.perp_market_pda(&m));
        assert!(!ix.accounts[1].is_writable);
        assert_eq!(ix.accounts[2].pubkey, r.risk_epoch_pda(&m, 0));
        assert_eq!(ix.accounts[3].pubkey, r.funding_state_pda(&m));
        assert!(!ix.accounts[3].is_writable); // funding_state ro (read in this leg)
        assert_eq!(ix.accounts[4].pubkey, r.perp_position_pda(&m, &owner));
        assert!(ix.accounts[4].is_writable); // perp_position W
        assert_eq!(
            ix.accounts[5].pubkey,
            r.unified_risk_account_pda(&owner, &mint)
        );
        assert!(ix.accounts[5].is_writable); // URA W
        assert_eq!(ix.accounts[6].pubkey, r.perp_funding_pool_pda(&m));
        assert!(ix.accounts[6].is_writable); // perp_funding_pool W (init_if_needed)
        assert_eq!(ix.accounts[7].pubkey, const_pubkey(SYSTEM_PROGRAM_ID));
    }

    /// LIVE devnet (opt-in: SKEW_LIVE_RPC). settle_account_funding should SUCCEED
    /// (all accounts exist; perp_funding_pool init_if_needed; URA.risk_config_hash == epoch hash);
    /// settle_batch dispatches into SettleBatchContract against the live Pending forward `AqThp`.
    #[test]
    fn live_devnet_p3k2_legs() {
        let Ok(url) = std::env::var("SKEW_LIVE_RPC") else {
            eprintln!("SKIP live_devnet_p3k2_legs: SKEW_LIVE_RPC unset (hermetic run)");
            return;
        };
        let r = OnchainRelay::new(url, Pubkey::from_str(SKEW_OTC_PROGRAM_ID_DEFAULT).unwrap());
        let caller = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let m = market_id_from_str(MARKET).unwrap();
        let mint = Pubkey::from_str(MARKET_MINT).unwrap();

        // settle_account_funding(0x72) — completes the funding loop after advance_funding_epoch.
        let fd = SettleAccountFundingDescriptor {
            market_id: m,
            settlement_mint: mint.to_bytes(),
            owner: caller.to_bytes(),
            epoch_seq: 0,
        };
        let f = r
            .simulate(r.ix_settle_account_funding(&caller, &fd), &caller)
            .expect("simulate settle_account_funding");
        assert!(
            f.program_invoked,
            "settle_account_funding must invoke skew_otc"
        );
        eprintln!(
            "SETTLE_FUNDING invoked={} ok={} units={:?} err={:?}",
            f.program_invoked,
            f.is_ok(),
            f.units_consumed,
            f.err
        );

        // settle_batch(0x5A) — dispatch proof against the live Pending forward AqThp (receipt absent).
        let cid = hex32(AQTHP_CONTRACT_ID_HEX);
        let tid = hex32(FWD_TEMPLATE_ID_HEX);
        let recv = associated_token_address(&caller, &mint);
        let bd = SettleBatchDescriptor {
            contract_id: cid,
            settlement_price: 1_000_000,
            collar_lo: 0,
            collar_hi: 2_000_000,
            tick_tau: 1,
        };
        let b = r
            .simulate(
                r.ix_settle_batch_contract(&caller, &bd, &tid, &recv, &mint),
                &caller,
            )
            .expect("simulate settle_batch");
        assert!(
            b.program_invoked,
            "settle_batch must invoke skew_otc (dispatch proof)"
        );
        eprintln!(
            "SETTLE_BATCH invoked={} ok={} units={:?} err={:?}",
            b.program_invoked,
            b.is_ok(),
            b.units_consumed,
            b.err
        );
    }

    // ── Discovery + cohort-drive (pagination / honest bounding) ──
    #[test]
    fn otc_contract_discriminator_is_anchor_scheme() {
        // sha256("account:OtcContractPda")[..8], live-confirmed on devnet.
        assert_eq!(hex::encode(OTC_CONTRACT_DISCRIMINATOR), "3f32631d12aace89");
    }
    #[test]
    fn decode_forward_target_projects_fields() {
        // NON-VACUOUS: write the fields at HARDCODED (live-confirmed) offsets, decode via the CONSTS —
        // so a wrong OTC_*_OFF const reads the wrong bytes and the assert fails (not self-consistent).
        let mut d = vec![0u8; 467];
        d[0..8].copy_from_slice(&OTC_CONTRACT_DISCRIMINATOR);
        d[8..40].copy_from_slice(&[0xA1; 32]); // contract_id
        d[40..72].copy_from_slice(&[0xB2; 32]); // template_id
        d[201..233].copy_from_slice(&[0xC3; 32]); // settlement_mint
        d[273..281].copy_from_slice(&1_782_000_000i64.to_le_bytes()); // maturity i64
        d[297] = 5; // status SettlementPending
        let t = decode_forward_target(&d);
        assert_eq!(t.contract_id, [0xA1; 32]);
        assert_eq!(t.template_id, [0xB2; 32]);
        assert_eq!(t.settlement_mint, [0xC3; 32]);
        assert_eq!(t.maturity, 1_782_000_000);
        assert_eq!(t.status, 5);
    }
    #[test]
    fn forward_settle_filter_discriminates() {
        // The live devnet cases: AqThp/GyfFP2 PendingColl(0), B42pj Active+future, 7pCp/9QGf Settled(6)
        // — all EXCLUDED; a hypothetical Active|SettlementPending + matured is INCLUDED. Non-vacuous.
        let now = 1_782_451_472i64;
        let mk = |status, maturity| ForwardSettleTarget {
            contract_id: [0; 32],
            template_id: [0; 32],
            settlement_mint: [0; 32],
            maturity,
            status,
        };
        assert!(forward_is_settlable(&mk(1, now - 1), now)); // Active + matured
        assert!(forward_is_settlable(&mk(5, now), now)); // SettlementPending + matured (boundary ==)
        assert!(!forward_is_settlable(&mk(0, now - 1), now)); // PendingCollateral (AqThp/GyfFP2)
        assert!(!forward_is_settlable(&mk(6, now - 1), now)); // Settled (7pCp/9QGf)
        assert!(!forward_is_settlable(&mk(1, now + 1), now)); // Active but future (B42pj)
    }
    #[test]
    fn piecewise_settle_filter_discriminates() {
        let now = 1_782_451_472i64;
        assert!(piecewise_is_settlable(1, now - 1, now)); // Active + matured
        assert!(!piecewise_is_settlable(6, now - 1, now)); // Settled (CFapve)
        assert!(!piecewise_is_settlable(1, now + 1, now)); // Active but future
        assert!(!piecewise_is_settlable(0, now - 1, now)); // PendingCollateral
    }

    // ── P2 multishard settle discovery (batch/order scan + progress decoders) ──
    #[test]
    fn perp_scan_discriminators_are_anchor_scheme() {
        // sha256("account:<Name>")[..8] — the same scheme as the LIVE-confirmed OTC disc (test above);
        // computed in Python, reproduced here. A scan returning the crown-jewel orders on devnet is the
        // end-to-end confirmation.
        assert_eq!(hex::encode(ORDER_DISCRIMINATOR), "d1fffba0ba4efa23");
        assert_eq!(hex::encode(BATCH_STATE_DISCRIMINATOR), "fab1f35e25f1bbc4");
        assert_eq!(hex::encode(BATCH_RESULT_DISCRIMINATOR), "9b4a3dbd0500c746");
    }

    #[test]
    fn decode_batch_progress_projects_fields() {
        // NON-VACUOUS: write each field at its HARDCODED (batch_state.rs-locked) account offset, decode
        // via the CONSTS — a wrong BATCH_STATE_*_OFF reads the wrong bytes ⇒ the assert fails.
        let mut d = vec![0u8; 186];
        d[0..8].copy_from_slice(&BATCH_STATE_DISCRIMINATOR);
        d[40..72].copy_from_slice(&[0x9C; 32]); // settlement_mint @40
        d[80..88].copy_from_slice(&64u64.to_le_bytes()); // order_count @80
        d[88..96].copy_from_slice(&16u64.to_le_bytes()); // settle_processed @88
        d[112] = 1; // status @112 = Closed
        d[114..122].copy_from_slice(&48u64.to_le_bytes()); // ingest_processed @114
        d[122..154].copy_from_slice(&[0x7A; 32]); // last_ingested_key @122
        d[154..186].copy_from_slice(&[0x5B; 32]); // last_filled_key @154
        let p = decode_batch_progress(&d).expect("186B decodes");
        assert_eq!(p.order_count, 64);
        assert_eq!(p.settle_processed, 16);
        assert_eq!(p.status, BATCH_STATUS_CLOSED);
        assert_eq!(p.ingest_processed, 48);
        assert_eq!(p.last_ingested_key, Pubkey::new_from_array([0x7A; 32]));
        assert_eq!(p.last_filled_key, Pubkey::new_from_array([0x5B; 32]));
        assert_eq!(p.settlement_mint, [0x9C; 32]);
        // fail-closed on a wrong length (a foreign / truncated account).
        assert!(decode_batch_progress(&d[..185]).is_none());
        assert!(decode_batch_progress(&[0u8; 111]).is_none());
    }

    #[test]
    fn decode_batch_result_projects_fields() {
        // NON-VACUOUS byte fixture (batch_result.rs-locked offsets).
        let mut d = vec![0u8; 111];
        d[0..8].copy_from_slice(&BATCH_RESULT_DISCRIMINATOR);
        d[48..56].copy_from_slice(&5u64.to_le_bytes()); // matched_volume @48
        d[60..64].copy_from_slice(&64u32.to_le_bytes()); // order_count @60
        d[64] = 2; // status @64 = Cleared
        let v = decode_batch_result(&d).expect("111B decodes");
        assert_eq!(v.matched_volume, 5);
        assert_eq!(v.order_count, 64);
        assert_eq!(v.status, 2); // Cleared
        assert!(decode_batch_result(&d[..110]).is_none());
        assert!(decode_batch_result(&[0u8; 186]).is_none());
    }

    #[test]
    fn settle_perp_wire_matches_python_golden() {
        // Rust == Python (keeper_wire_oracle.py §11 GOLDEN_SETTLE_PERP_INGEST_43): market
        // "aether-perp-devnet-1", batch_slot=7, surface_count=0, phase=Ingest(0). Locks the 43B wire
        // cross-language (market_id@0 · batch_slot u64@32 · surface_count u16@40 · phase u8@42).
        let mid = market_id_from_str("aether-perp-devnet-1").unwrap();
        let d = encode_settle_perp_batch_lc_descriptor(&mid, 7, 0, SETTLE_PHASE_INGEST);
        assert_eq!(
            hex::encode(&d),
            "6165746865722d706572702d6465766e65742d310000000000000000000000000700000000000000000000"
        );
        assert_eq!(d.len(), 43);
        assert_eq!(d[42], SETTLE_PHASE_INGEST); // phase byte @42 (APPEND-ONLY over the F.2 42B prefix)
                                                // per-phase byte is the ONLY delta across phases (0..=41 identical) — the append-only cutover.
        for ph in [
            SETTLE_PHASE_INGEST,
            SETTLE_PHASE_CLEAR,
            SETTLE_PHASE_FILL,
            SETTLE_PHASE_SINGLE_PASS,
        ] {
            let dp = encode_settle_perp_batch_lc_descriptor(&mid, 7, 0, ph);
            assert_eq!(dp[..42], d[..42], "0..=41 prefix identical across phases");
            assert_eq!(dp[42], ph);
        }
    }

    #[test]
    fn recover_order_nonce_round_trips() {
        // PURE (no RPC — RpcClient is lazy, order_pda never touches it): derive an OrderPda at a known
        // nonce, then invert it via enumeration. The Slice 2 apply fan-out relies on this exact inversion.
        let r = OnchainRelay::new(
            "http://localhost:8899".to_string(),
            Pubkey::from_str(SKEW_OTC_PROGRAM_ID_DEFAULT).unwrap(),
        );
        let market = market_id_from_str("aether-perp-devnet-1").unwrap();
        let owner = [0x33u8; 32];
        let batch_slot = 471_591_431u64;
        // every in-range nonce round-trips.
        for n in [0u64, 1, 2, 7, 63, 127] {
            let pda = r.order_pda(&market, batch_slot, &owner, n);
            assert_eq!(
                r.recover_order_nonce(&market, batch_slot, &owner, &pda, 128),
                Some(n),
                "nonce {n} recovered by enumeration"
            );
        }
        // out-of-cap nonce ⇒ None (defer to owner-apply; NEVER a wrong nonce).
        let big = r.order_pda(&market, batch_slot, &owner, 9999);
        assert_eq!(
            r.recover_order_nonce(&market, batch_slot, &owner, &big, 128),
            None
        );
        // a foreign pubkey (not an order) ⇒ None.
        assert_eq!(
            r.recover_order_nonce(
                &market,
                batch_slot,
                &owner,
                &Pubkey::new_from_array([0xEE; 32]),
                64
            ),
            None
        );
        // a DIFFERENT owner's order is NOT mis-attributed (enumeration is owner-scoped in the seed).
        let other = r.order_pda(&market, batch_slot, &[0x44u8; 32], 1);
        assert_eq!(
            r.recover_order_nonce(&market, batch_slot, &owner, &other, 128),
            None
        );
    }

    #[test]
    fn apply_perp_wire_matches_python_golden() {
        // Rust == Python (keeper_wire_oracle.py §13 GOLDEN_APPLY_PERP_120): market "aether-perp-devnet-1",
        // settlement_mint=[0x9c;32], owner=[0x33;32], batch_slot=7, epoch_seq=0, nonce=1. Locks the 120B
        // apply wire (market_id@0 · settlement_mint@32 · owner@64 · batch_slot@96 · epoch_seq@104 · nonce@112).
        let mid = market_id_from_str("aether-perp-devnet-1").unwrap();
        let d = ApplyPerpFillDescriptor {
            market_id: mid,
            settlement_mint: [0x9c; 32],
            owner: [0x33; 32],
            batch_slot: 7,
            epoch_seq: 0,
            nonce: 1,
        };
        let w = encode_apply_perp_fill_descriptor(&d);
        assert_eq!(w.len(), 120);
        assert_eq!(
            hex::encode(&w),
            "6165746865722d706572702d6465766e65742d310000000000000000000000009c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c3333333333333333333333333333333333333333333333333333333333333333070000000000000000000000000000000100000000000000"
        );
        assert_eq!(w[112..120], 1u64.to_le_bytes()); // nonce @112
    }

    /// LIVE devnet (opt-in: SKEW_LIVE_RPC) — the keeper's cohort discovery. The position-holder cohort
    /// is the TERMS-FREE funding-settle cohort (the live market has 1 holder, 4nANvajB). The settlable
    /// contract scans return 0 (all live contracts are Settled / future-dated / PendingCollateral) —
    /// the honest current devnet state; the discovery framework filters correctly.
    #[test]
    fn live_devnet_p3k3_discovery() {
        let Ok(url) = std::env::var("SKEW_LIVE_RPC") else {
            eprintln!("SKIP live_devnet_p3k3_discovery: SKEW_LIVE_RPC unset (hermetic run)");
            return;
        };
        let r = OnchainRelay::new(url, Pubkey::from_str(SKEW_OTC_PROGRAM_ID_DEFAULT).unwrap());
        let m = market_id_from_str(MARKET).unwrap();
        let now = r.current_slot().map(|_| 1_900_000_000i64).unwrap(); // a far-future ts ⇒ "matured" is permissive

        let (holders, n_holders) = r.find_position_holders(&m, 64).expect("holders");
        assert_eq!(
            n_holders, 1,
            "the devnet market has exactly one position holder"
        );
        assert_eq!(
            hex::encode(holders[0]),
            hex::encode(Pubkey::from_str(KEEPER_CALLER).unwrap().to_bytes()),
            "the holder is 4nANvajB (the $1,000 owner)"
        );

        let (pw, n_pw) = r.find_settlable_piecewise(now, 64).expect("piecewise scan");
        let (fwd, n_fwd) = r.find_settlable_forward(now, 64).expect("forward scan");
        // With a permissive (far-future) `now`, the live forwards are 2 Settled(6) + 2
        // PendingCollateral(0) + 1 Active(1)-but-future ⇒ none are Active|SettlementPending-and-matured
        // ⇒ 0 settlable; CFapve is Settled. Honest current devnet state (the filter discriminates).
        assert_eq!(n_pw, 0, "CFapve is Settled — 0 settlable piecewise");
        assert_eq!(
            n_fwd, 0,
            "no live forward is Active|SettlementPending AND matured"
        );
        eprintln!(
            "P3K3_DISCOVERY holders={n_holders} settlable_piecewise={} settlable_forward={}",
            pw.len(),
            fwd.len()
        );
        let _ = (pw, fwd);
    }

    // ── Term recovery from the formation tx (close the terms-store gap autonomously) ──
    #[test]
    fn decode_piecewise_form_terms_round_trips() {
        // Build a synthetic form_piecewise(0x87) ix the way form does, decode the 4 settle-terms back.
        let leg_long = PiecewiseLeg {
            lo: -5,
            hi: 100,
            tau: 10,
            segments: vec![
                PieceSegment {
                    x_hi: 50,
                    coeff: -1,
                    konst: 42,
                },
                PieceSegment {
                    x_hi: 100,
                    coeff: 1,
                    konst: -58,
                },
            ],
        };
        let leg_short = PiecewiseLeg {
            lo: 0,
            hi: 200,
            tau: 5,
            segments: vec![PieceSegment {
                x_hi: 100,
                coeff: 2,
                konst: 7,
            }],
        };
        let (b_long, b_short) = (500_000_000u128, 19_500_000_000u128);
        let mut ix = vec![0x87u8, 0x00];
        ix.extend_from_slice(&[0xC1; 32]); // contract_id
        ix.extend_from_slice(&[0xD2; 32]); // template_id
        encode_leg(&leg_long, &mut ix);
        encode_leg(&leg_short, &mut ix);
        ix.extend_from_slice(&b_long.to_le_bytes());
        ix.extend_from_slice(&b_short.to_le_bytes());
        ix.extend_from_slice(&1_782_000_000i64.to_le_bytes()); // maturity (not a settle term)
        let terms = decode_piecewise_form_terms(&ix).expect("decode form terms");
        assert_eq!(terms.leg_long, leg_long);
        assert_eq!(terms.leg_short, leg_short);
        assert_eq!(terms.declared_b_long, b_long);
        assert_eq!(terms.declared_b_short, b_short);
        // wrong band ⇒ None (fail-closed).
        let mut wrong = ix.clone();
        wrong[0] = 0x88;
        assert!(decode_piecewise_form_terms(&wrong).is_none());
        // maturity is trailing slack (the decoder stops after declared_b_short) ⇒ dropping it still decodes.
        assert!(decode_piecewise_form_terms(&ix[..ix.len() - 8]).is_some());
        // cutting into declared_b_short ⇒ None (fail-closed on a short buffer).
        assert!(decode_piecewise_form_terms(&ix[..ix.len() - 9]).is_none());
    }
    #[test]
    fn recovered_terms_rebuild_a_settle_descriptor() {
        // The recovered terms feed a SettlePiecewiseDescriptor (the same 4 fields settle re-supplies).
        let terms = PiecewiseTerms {
            leg_long: PiecewiseLeg {
                lo: 0,
                hi: 100,
                tau: 10,
                segments: vec![PieceSegment {
                    x_hi: 50,
                    coeff: -1,
                    konst: 42,
                }],
            },
            leg_short: PiecewiseLeg {
                lo: 0,
                hi: 100,
                tau: 10,
                segments: vec![PieceSegment {
                    x_hi: 50,
                    coeff: 1,
                    konst: -58,
                }],
            },
            declared_b_long: 8,
            declared_b_short: 42,
        };
        let d = SettlePiecewiseDescriptor {
            contract_id: [0xAB; 32],
            leg_long: terms.leg_long.clone(),
            leg_short: terms.leg_short.clone(),
            declared_b_long: terms.declared_b_long,
            declared_b_short: terms.declared_b_short,
            settlement_reference: 50,
        };
        let enc = encode_settle_piecewise_descriptor(&d);
        // 32 + (52+48) + (52+48) + 16 + 16 + 16 = 280 — the recovered legs make a non-minimal descriptor.
        assert_eq!(enc.len(), 32 + 100 + 100 + 48);
    }

    /// LIVE devnet (opt-in: SKEW_LIVE_RPC) — recover the live CFapve contract's settle terms from its
    /// on-chain FORMATION tx (no off-chain DB). Python-proven values: 2 segments per leg, declared_b =
    /// 500000000 / 19500000000 (== CFapve's escrows). Proves the keeper autonomously recovers the exact
    /// terms settle re-supplies.
    #[test]
    fn live_devnet_recover_cfapve_terms() {
        let Ok(url) = std::env::var("SKEW_LIVE_RPC") else {
            eprintln!("SKIP live_devnet_recover_cfapve_terms: SKEW_LIVE_RPC unset (hermetic run)");
            return;
        };
        let r = OnchainRelay::new(url, Pubkey::from_str(SKEW_OTC_PROGRAM_ID_DEFAULT).unwrap());
        let cfapve = Pubkey::from_str("CFapveBCZgPPQmRjMjmPuc3WVRm9PJss3ehuwqZLRjST").unwrap();
        let terms = r
            .recover_piecewise_terms(&cfapve)
            .expect("recover RPC")
            .expect("CFapve's form tx is in the devnet signature window");
        assert_eq!(
            terms.leg_long.segments.len(),
            2,
            "CFapve leg_long has 2 segments"
        );
        assert_eq!(
            terms.leg_short.segments.len(),
            2,
            "CFapve leg_short has 2 segments"
        );
        assert_eq!(
            terms.declared_b_long, 500_000_000,
            "declared_b_long (== escrow_long)"
        );
        assert_eq!(
            terms.declared_b_short, 19_500_000_000,
            "declared_b_short (== escrow_short)"
        );
        eprintln!(
            "RECOVERED_CFAPVE_TERMS leg_long_segs={} leg_short_segs={} declared_b={}/{}",
            terms.leg_long.segments.len(),
            terms.leg_short.segments.len(),
            terms.declared_b_long,
            terms.declared_b_short
        );
    }

    // ── 4. LIVE devnet keeper cycle (opt-in: SKEW_LIVE_RPC) — numbers-from-a-run ──
    #[test]
    fn live_devnet_keeper_cycle() {
        let Ok(url) = std::env::var("SKEW_LIVE_RPC") else {
            eprintln!("SKIP live_devnet_keeper_cycle: SKEW_LIVE_RPC unset (hermetic run)");
            return;
        };
        let r = OnchainRelay::new(url, Pubkey::from_str(SKEW_OTC_PROGRAM_ID_DEFAULT).unwrap());
        let caller = Pubkey::from_str(KEEPER_CALLER).unwrap();
        let m = market_id_from_str(MARKET).unwrap();

        // Leg 1 — validate_reference_snapshot: passing obs, observed_slot = live slot.
        let mut obs = passing_obs();
        obs.observed_slot = r.current_slot().expect("slot");
        let v = r
            .simulate(r.ix_validate_reference_snapshot(&caller, &obs), &caller)
            .expect("simulate validate");
        assert!(v.program_invoked, "validate must invoke skew_otc");
        eprintln!(
            "VALIDATE invoked={} err={:?} units={:?}",
            v.program_invoked, v.err, v.units_consumed
        );

        // Leg 2 — advance_funding_epoch: active epoch = 0 (risk_epoch_seq 1 - 1). Predict SUCCESS.
        let a = r
            .simulate(r.ix_advance_funding_epoch(&caller, &m, 0), &caller)
            .expect("simulate advance");
        assert!(a.program_invoked, "advance must invoke skew_otc");
        eprintln!(
            "ADVANCE invoked={} err={:?} units={:?}",
            a.program_invoked, a.err, a.units_consumed
        );

        // Leg 3 — settle_piecewise vs the already-Settled CFapve: dispatch proof → ContractNotActive.
        let cid = hex32(CFAPVE_CONTRACT_ID_HEX);
        // CFapve settlement_mint (decoded) + its self-cross party ATA.
        let mint = Pubkey::new_from_array(hex32(
            "b4702cb1d6f4864f71b6fd2ecfa83316176ffe75869917ba5fc53c2035a5da7f",
        ));
        let party = Pubkey::new_from_array(hex32(
            "3824cd093e9b6d1fbd48fb2a6c5a79953118ce759160ee1626fe571a6cc8d25d",
        ));
        let ata = associated_token_address(&party, &mint);
        let d = SettlePiecewiseDescriptor {
            contract_id: cid,
            leg_long: PiecewiseLeg {
                lo: 0,
                hi: 0,
                tau: 0,
                segments: vec![],
            },
            leg_short: PiecewiseLeg {
                lo: 0,
                hi: 0,
                tau: 0,
                segments: vec![],
            },
            declared_b_long: 0,
            declared_b_short: 0,
            settlement_reference: 0,
        };
        let s = r
            .simulate(
                r.ix_settle_piecewise_contract(&caller, &d, &ata, &ata),
                &caller,
            )
            .expect("simulate settle");
        assert!(
            s.program_invoked,
            "settle must invoke skew_otc (dispatch proof)"
        );
        // Dispatch proof: the program parses disc 0x88, dispatches into SettlePiecewiseContract, and
        // validates accounts — the synthetic party ATA does not exist on devnet, so it honestly
        // reverts AccountNotInitialized (Custom 3012) before the contract-status gate. A REAL settle
        // (fresh matured contract + real token accounts) is owner-run.
        eprintln!(
            "SETTLE invoked={} err={:?} units={:?} (dispatch proof: reverts on synthetic ATA)",
            s.program_invoked, s.err, s.units_consumed
        );
    }
}
