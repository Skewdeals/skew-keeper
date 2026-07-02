//! `skew-keeper` — the permissionless keeper.
//!
//! Drives ONE liveness cycle against the deployed `skew_otc` program via the [`OnchainRelay`] write
//! path: `validate_reference_snapshot`(0x64, post the firewalled price) →
//! `advance_funding_epoch`(0x6D, advance the funding index) → `settle_piecewise_contract`(0x88,
//! crankless option settle). PERMISSIONLESS + liveness-only — anyone runs it; safety holds without it
//! (funds in escrow, self-signed withdraw, collar-bounded). It is NOT a custody path.
//!
//! Default mode = devnet **SIMULATE** (no signature; `sig_verify=false`) — the CI/dispatch gate,
//! numbers-from-a-run. `SKEW_KEEPER_SIGN=1` + `SKEW_KEEPER_KEYPAIR=<path>` = real SIGNED send
//! (owner-run on devnet, the keeper keypair = `4nANvajB…`).
//!
//! Env: SKEW_RPC_URL (required; absent ⇒ exit) · SKEW_OTC_ID (default = deployed devnet id) ·
//!      SKEW_KEEPER_MARKET (default aether-perp-devnet-1) · SKEW_KEEPER_CALLER (default 4nANvajB…,
//!      the sim fee-payer) · SKEW_KEEPER_SIGN (1/true ⇒ send) · SKEW_KEEPER_KEYPAIR (signer path) ·
//!      SKEW_KEEPER_SETTLE_CONTRACT (hex32 contract_id; default = the live CFapve dispatch proof).

use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use skew_runtime::{
    associated_token_address, market_id_from_str, ApplyPerpFillDescriptor,
    ApplySurfaceFillDescriptor, OnchainRelay, PerpSurfaceAccounts, PiecewiseLeg,
    PiecewiseSettleTarget, SettleAccountFundingDescriptor, SettleBatchDescriptor,
    SettlePiecewiseDescriptor, SubmitPerpOrderDescriptor, UpdateParametricSurfaceDescriptor,
    ValidateObservation, SETTLE_PHASE_CLEAR, SETTLE_PHASE_FILL, SETTLE_PHASE_INGEST,
    SETTLE_PHASE_SINGLE_PASS,
};
use solana_sdk::instruction::Instruction;
use solana_sdk::pubkey::Pubkey;
use solana_sdk::signature::{read_keypair_file, Keypair, Signer};

const DEFAULT_MARKET: &str = "aether-perp-devnet-1";
/// The deployed-program owner / default keeper caller (also the live CFapve self-cross party).
const DEFAULT_CALLER: &str = "4nANvajB5mHh5wJ4NwG8DbTd3YoKDqrHgWPSHigPFwoi";

// ── P2 multishard settle orchestration bounds ──
/// Orders per sharded settle tx. ★ The BINDING limit is the WIRE, not the heap: `send_signed` builds a
/// LEGACY `Transaction` (1232-byte packet), and a shard tx = 9+n account keys + the 43B descriptor ⇒
/// size(n) = 65+3+(1+(9+n)·32)+32+(1+1+1+(8+n)+1+45) = 446+33n ≤ 1232 ⇒ **n ≤ 23** (Python-verified;
/// n=24 ⇒ 1238B over). The CU#1 heap edge (50 ok / 51 OOM, 32KB BPF bump-heap) never binds through this
/// keeper — the packet cap hits first. 16 = comfortable margin under 23 (and Mollusk-measured CU at 16
/// is ~74k ≪ 1.4M). NOT the on-chain MAX_SETTLE_ORDERS=256 (whole-batch cap) — this is the PER-SHARD cap.
const SHARD_CAP: usize = 16;
/// Discovery bound for a single batch's order tail — the whole frozen book fits in the on-chain
/// MAX_SETTLE_ORDERS=256, so this drains any valid batch; a larger book is rejected on-chain.
const DISCOVERY_MAX_ORDERS: usize = 256;
/// Bounded cap for the per-tick batch scan — the NEWEST this many batches (live intake + recently-
/// expired/Settled). `find_all_perp_batches` keeps the newest (drops ancient Settled), so this bounds the
/// per-tick decode/act set, not total history. 128 covers a busy market's active window comfortably.
const DISCOVERY_MAX_BATCHES: usize = 128;
/// Slice 2 apply fan-out — the `nonce`-enumeration cap per order (the nonce is a PDA seed, not stored;
/// [`OnchainRelay::recover_order_nonce`] inverts it). The natural per-`(owner, batch)` nonce is small
/// sequential, so a legit order is found early; this only bounds the exotic/hostile tail (a not-found ⇒
/// DEFER that order to owner-apply — apply is permissionless + per-owner, never a fund/brick risk).
const NONCE_SCAN_CAP: u64 = 128;
/// The one live devnet piecewise contract (Settled) — the default settle dispatch-proof target.
const CFAPVE_CONTRACT_ID_HEX: &str =
    "af897ecea125aceb83a561c7d7f01fe1557e969041b7c896c0ab504760af20c8";
/// CFapve's settlement mint + self-cross party (decoded live) — for the settle token-account ATAs.
const CFAPVE_MINT_HEX: &str = "b4702cb1d6f4864f71b6fd2ecfa83316176ffe75869917ba5fc53c2035a5da7f";
const CFAPVE_PARTY_HEX: &str = "3824cd093e9b6d1fbd48fb2a6c5a79953118ce759160ee1626fe571a6cc8d25d";
/// The perp market's settlement mint (CKxSFf…) + a live Pending forward `OtcContractPda`
/// (`AqThp…`, receipt absent) + its product_template id, for the funding + batch settle legs.
const MARKET_MINT: &str = "CKxSFfRFqeW1mBGMUA3uVxxjwKDHWKsosS3RiMMmhhDC";
const FWD_CONTRACT_ID_HEX: &str =
    "9fc98e8e389f3067bb7863be3dfa310353a5fa575b7b07e90c9a233b4dc14d16";
const FWD_TEMPLATE_ID_HEX: &str =
    "6165746865722d6465766e65742d626f6f7473747261702d6677642d76310000";

fn hex32(s: &str) -> [u8; 32] {
    let v = hex::decode(s).unwrap_or_else(|e| panic!("bad hex32 `{s}`: {e}"));
    assert_eq!(v.len(), 32, "hex32 must be 32 bytes");
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    a
}

fn env_bool(key: &str) -> bool {
    std::env::var(key)
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// The EFFECTIVE per-shard order cap: `SKEW_SHARD_CAP` env clamped to `1..=SHARD_CAP`, default
/// [`SHARD_CAP`]. Lowering it forces MORE shards over a small book — the cross-shard high-water e2e knob
/// (e.g. 14 orders at cap 4 ⇒ 4 Ingest + 4 Fill shards; the wire cap 16 stays the hard ceiling).
fn shard_cap() -> usize {
    std::env::var("SKEW_SHARD_CAP")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|v| v.clamp(1, SHARD_CAP))
        .unwrap_or(SHARD_CAP)
}

fn empty_leg() -> PiecewiseLeg {
    PiecewiseLeg {
        lo: 0,
        hi: 0,
        tau: 0,
        segments: vec![],
    }
}

/// Settle a discovered piecewise contract AUTONOMOUSLY: recover its terms (legs + declared_b)
/// from the on-chain FORMATION tx, build the settle descriptor, sim/send. No off-chain order-book DB.
/// (settlement_reference: production reads the firewalled snapshot; the on-chain clamp_then_snap bounds
/// it to the leg domain regardless — here the recovered leg-collar midpoint.)
fn settle_recovered_piecewise(
    relay: &OnchainRelay,
    caller: &Pubkey,
    sign: bool,
    keypair: Option<&Keypair>,
    t: &PiecewiseSettleTarget,
) {
    let pda = relay.piecewise_contract_pda(&t.contract_id);
    match relay.recover_piecewise_terms(&pda) {
        Ok(Some(terms)) => {
            let s_ref = terms.leg_long.lo.saturating_add(terms.leg_long.hi) / 2;
            let d = SettlePiecewiseDescriptor {
                contract_id: t.contract_id,
                leg_long: terms.leg_long,
                leg_short: terms.leg_short,
                declared_b_long: terms.declared_b_long,
                declared_b_short: terms.declared_b_short,
                settlement_reference: s_ref,
            };
            let mint = Pubkey::new_from_array(t.settlement_mint);
            let long_tok = associated_token_address(&Pubkey::new_from_array(t.long_party), &mint);
            let short_tok = associated_token_address(&Pubkey::new_from_array(t.short_party), &mint);
            run_leg(
                relay,
                caller,
                sign,
                keypair,
                "  settle_piecewise[recovered]",
                relay.ix_settle_piecewise_contract(caller, &d, &long_tok, &short_tok),
            );
        }
        Ok(None) => println!(
            "  settle_piecewise: form tx not in RPC window (indexer needed for old contracts)"
        ),
        Err(e) => println!("  settle_piecewise recover ERR: {e}"),
    }
}

/// The cohort drive (pagination / honest bounding): the keeper DISCOVERS work and processes
/// it bounded, instead of hardcoding a single target. The funding cohort is TERMS-FREE (fully
/// autonomous); the settlable-contract cohorts identify WHAT to settle (the settle itself consumes
/// off-chain terms — legs/collar hash-bound, not on the PDA — a documented terms-store dependency).
#[allow(clippy::too_many_arguments)]
fn run_cohort(
    relay: &OnchainRelay,
    caller: &Pubkey,
    market: &[u8; 32],
    market_mint: &Pubkey,
    epoch_seq: u64,
    sign: bool,
    keypair: Option<&Keypair>,
) {
    const MAX_N: usize = 64; // pagination cap (the ~64-account tx limit / per-run bound)
    println!("== cohort drive (pagination max_n={MAX_N}) ==");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(i64::MAX);
    let trunc = |shown: usize, total: usize| -> String {
        if total > shown {
            format!(" (TRUNCATED from {total} — re-run to drain the rest)")
        } else {
            String::new()
        }
    };

    // (1) TERMS-FREE funding cohort: discover position holders, settle funding for each.
    match relay.find_position_holders(market, MAX_N) {
        Ok((holders, total)) => {
            println!(
                "funding cohort: {} position holder(s){}",
                holders.len(),
                trunc(holders.len(), total)
            );
            for (i, owner) in holders.iter().enumerate() {
                let d = SettleAccountFundingDescriptor {
                    market_id: *market,
                    settlement_mint: market_mint.to_bytes(),
                    owner: *owner,
                    epoch_seq,
                };
                run_leg(
                    relay,
                    caller,
                    sign,
                    keypair,
                    &format!("  funding[{i}] {}", Pubkey::new_from_array(*owner)),
                    relay.ix_settle_account_funding(caller, &d),
                );
            }
        }
        Err(e) => println!("funding cohort discovery ERR: {e}"),
    }

    // (2) PIECEWISE settle cohort — AUTONOMOUS: for each settlable contract, recover its terms from the
    // formation tx + settle. No off-chain order-book DB.
    match relay.find_settlable_piecewise(now, MAX_N) {
        Ok((targets, total)) => {
            println!(
                "settlable piecewise: {} found{} — terms recovered from the formation tx (autonomous)",
                targets.len(),
                trunc(targets.len(), total)
            );
            for t in &targets {
                settle_recovered_piecewise(relay, caller, sign, keypair, t);
            }
        }
        Err(e) => println!("piecewise discovery ERR: {e}"),
    }

    // (3) FORWARD settle cohort — the batch-form collar is recoverable the same way (form_batch 0x58
    // long_wcc_params); the settle-batch wiring of recovered collars is a follow-on (the piecewise path
    // proves the recovery mechanism end-to-end).
    match relay.find_settlable_forward(now, MAX_N) {
        Ok((v, total)) => println!(
            "settlable forward: {} found{}",
            v.len(),
            trunc(v.len(), total)
        ),
        Err(e) => println!("forward discovery ERR: {e}"),
    }

    // (4) term-recovery DEMO — recover the live CFapve contract's terms from its FORMATION tx (the
    // gap-closer; shown on the one live contract since 0 are currently settlable). Proves the keeper
    // recovers the exact settle terms autonomously, no off-chain DB.
    let cfapve = Pubkey::from_str("CFapveBCZgPPQmRjMjmPuc3WVRm9PJss3ehuwqZLRjST").unwrap();
    match relay.recover_piecewise_terms(&cfapve) {
        Ok(Some(t)) => println!(
            "term-recovery DEMO: CFapve form tx → leg_long {} segs · leg_short {} segs · declared_b {}/{} (AUTONOMOUS, no off-chain DB)",
            t.leg_long.segments.len(),
            t.leg_short.segments.len(),
            t.declared_b_long,
            t.declared_b_short
        ),
        Ok(None) => println!("term-recovery DEMO: CFapve form tx not in the RPC signature window"),
        Err(e) => println!("term-recovery DEMO ERR: {e}"),
    }
}

fn run_leg(
    relay: &OnchainRelay,
    caller: &Pubkey,
    sign: bool,
    keypair: Option<&Keypair>,
    label: &str,
    ix: Instruction,
) {
    if sign {
        match keypair {
            Some(kp) => match relay.send_signed(ix, kp) {
                Ok(sig) => println!("[{label}] SENT sig={sig}"),
                Err(e) => println!("[{label}] SEND-ERR {e}"),
            },
            None => {
                println!("[{label}] SKIP — SKEW_KEEPER_SIGN set but SKEW_KEEPER_KEYPAIR missing")
            }
        }
        return;
    }
    match relay.simulate(ix, caller) {
        Ok(o) => {
            println!(
                "[{label}] sim invoked={} ok={} units={:?} err={:?}",
                o.program_invoked,
                o.is_ok(),
                o.units_consumed,
                o.err
            );
            // On success print the last 3 logs (Instruction/consumed/success); on a revert print
            // ALL logs so the dispatched-instruction line + the exact gate are on the record.
            let lines: Vec<&String> = if o.is_ok() {
                o.logs
                    .iter()
                    .rev()
                    .take(3)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect()
            } else {
                o.logs.iter().collect()
            };
            for l in lines {
                println!("    log: {l}");
            }
        }
        Err(e) => println!("[{label}] SIM-ERR {e}"),
    }
}

/// One signed leg: send + confirm with retry/backoff (Helius free-tier bursts 429 on the confirm poll),
/// print the sig or error, return success. A create/send that ALREADY landed (a prior attempt's confirm
/// 429'd) surfaces as "already in use / already processed" on the re-send — treated as success (the
/// intended state exists). Idempotent-enough for the devnet e2e; over-spending is harmless here.
fn signed(relay: &OnchainRelay, kp: &Keypair, label: &str, ix: Instruction) -> bool {
    for attempt in 1..=6u64 {
        std::thread::sleep(std::time::Duration::from_millis(1200)); // space RPC bursts (free-tier 429)
        match relay.send_signed(ix.clone(), kp) {
            Ok(sig) => {
                println!("[{label}] OK sig={sig}");
                return true;
            }
            Err(e) => {
                let s = e.to_string();
                if s.contains("already in use") || s.contains("already processed") {
                    println!("[{label}] OK (already applied: {s})");
                    return true;
                }
                let backoff = 3 * attempt;
                println!("[{label}] attempt {attempt}/6 ERR {s} — retry in {backoff}s");
                std::thread::sleep(std::time::Duration::from_secs(backoff));
            }
        }
    }
    println!("[{label}] FAILED after 6 attempts");
    false
}

/// Read a party's net `PerpPositionPda.signed_qty` (i64 @ body 64 ⇒ account offset 72). `None` = the
/// position account does not exist yet (no fill applied). perp_position.rs layout.
fn read_signed_qty(relay: &OnchainRelay, market: &[u8; 32], owner: &Pubkey) -> Option<i64> {
    let pda = relay.perp_position_pda(market, &owner.to_bytes());
    let d = relay.fetch_account(&pda).ok()?;
    if d.len() < 8 + 146 {
        return None;
    }
    Some(i64::from_le_bytes(d[72..80].try_into().ok()?))
}

/// The funded 2-party signed perp e2e (crown jewel). Party A = the keeper keypair (long/BID); party B =
/// a 2nd funded trader (short/ASK), keypair `SKEW_PERP_E2E_B_KEYPAIR` (default skew-lister.json). Both
/// orders at the SAME mid-band tick + qty ⇒ they cross and clear; each fill folds into its owner's net
/// position. Every leg is a REAL signed devnet transaction. Party B must have SOL + MARKET_MINT tokens
/// in its ATA before running (funded via the CLI: `solana transfer` + `spl-token mint`).
fn run_perp_e2e(
    relay: &OnchainRelay,
    a_kp_opt: Option<&Keypair>,
    market: &[u8; 32],
    epoch_seq: u64,
) {
    let Some(a_kp) = a_kp_opt else {
        println!("PERP-E2E FATAL: needs SKEW_KEEPER_SIGN=1 + SKEW_KEEPER_KEYPAIR (party A)");
        return;
    };
    let party_a = a_kp.pubkey();
    let b_path = std::env::var("SKEW_PERP_E2E_B_KEYPAIR").unwrap_or_else(|_| {
        format!(
            "{}/.config/solana/skew-lister.json",
            std::env::var("HOME").unwrap_or_default()
        )
    });
    let b_kp = match read_keypair_file(&b_path) {
        Ok(k) => k,
        Err(e) => {
            println!("PERP-E2E FATAL: read party B keypair `{b_path}`: {e}");
            return;
        }
    };
    let party_b = b_kp.pubkey();
    let mint = Pubkey::from_str(MARKET_MINT).expect("MARKET_MINT pubkey");
    // Orders per side (k): each party submits nonces 1..=k at the SAME crossing tick+qty ⇒ demand 5k ==
    // supply 5k ⇒ everything fills at the uniform clearing (no zero-fill). k>1 = the MULTISHARD e2e sizing
    // knob (2k orders; k=20 ⇒ 40 orders ⇒ ⌈40/SHARD_CAP⌉=3 Ingest + 3 Fill shards = cross-shard high-water).
    let k: u64 = std::env::var("SKEW_PERP_E2E_ORDERS_PER_SIDE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
        .max(1);
    // SETTLE PATH: multishard (Ingest→Clear→Fill via run_perp_multishard_settle + the apply fan-out) vs the
    // crown-jewel inline SinglePass. k>1 REQUIRES multishard (the SinglePass branch is kept byte-verbatim
    // for the proven 2-party path).
    let multishard = env_bool("SKEW_PERP_E2E_MULTISHARD");
    if k > 1 && !multishard {
        println!(
            "PERP-E2E FATAL: SKEW_PERP_E2E_ORDERS_PER_SIDE>1 requires SKEW_PERP_E2E_MULTISHARD=1"
        );
        return;
    }
    // margin (slots until the batch window closes): 2k submits × (1.2s pace + ~1-2s confirm) must land
    // BEFORE batch_slot ⇒ auto-scale for k>1 (≈0.4s/slot ⇒ 30 slots ≈ 12s per order-pair, generous).
    let margin: u64 = std::env::var("SKEW_PERP_E2E_MARGIN")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(if k == 1 { 60 } else { 60 + 30 * k });
    let deposit_atoms: u64 = 100_000_000; // 1e8 atoms; WCL(q5,cs1,band-width-2) ≈ 10000 ≪ this
    let qty: u64 = 5;
    // limit_tick is a BUCKET INDEX in [0, hi_tick-lo_tick] (submit_perp_order.rs:353-364), NOT the
    // absolute price tick. Band {lo=999,hi=1001} ⇒ width 2 ⇒ valid {0,1,2}. A (BID/long) at bucket 2
    // (max price = hi) crosses B (ASK/short) at bucket 0 (min price = lo) — a strong cross ⇒ both fill.
    let tick_bid: u32 = 2;
    let tick_ask: u32 = 0;
    let (na, nb): (u64, u64) = (1, 1);

    println!(
        "== PERP E2E — A(long)={party_a} B(short)={party_b} mint={mint} bid_tick={tick_bid} ask_tick={tick_ask} qty={qty} k={k} margin={margin} settle={} ==",
        if multishard { "MULTISHARD" } else { "SinglePass" }
    );
    // positions BEFORE (delta verification at the end; None = no position account yet).
    let (a_before, b_before) = (
        read_signed_qty(relay, market, &party_a),
        read_signed_qty(relay, market, &party_b),
    );
    println!(
        "positions before: A={a_before:?} B={b_before:?} (expected delta: A +{0} B -{0})",
        5 * k
    );

    // (0) party B: open URA + deposit margin if fresh (free_collateral @ account offset 72).
    let b_ura = relay.unified_risk_account_pda(&party_b.to_bytes(), &mint.to_bytes());
    match relay.fetch_account(&b_ura) {
        Ok(d) if d.len() >= 8 + 199 => {
            let free = u128::from_le_bytes(d[72..88].try_into().unwrap());
            println!("party B URA exists (free_collateral={free}) — skip open/deposit");
        }
        _ => {
            println!("party B URA fresh — open_risk_account + deposit_margin");
            if !signed(
                relay,
                &b_kp,
                "  B.open_risk_account(0x60)",
                relay.ix_open_risk_account(&party_b, &mint),
            ) {
                return;
            }
            if !signed(
                relay,
                &b_kp,
                "  B.deposit_margin(0x61)",
                relay.ix_deposit_margin(&party_b, &mint, deposit_atoms),
            ) {
                return;
            }
        }
    }

    // (1) open batch at a FUTURE slot (submit needs clock.slot <= batch_slot).
    let cur = relay.current_slot().unwrap_or(0);
    let batch_slot = cur.saturating_add(margin);
    println!("cur_slot={cur} batch_slot={batch_slot}");
    if !signed(
        relay,
        a_kp,
        "open_perp_batch(0x89)",
        relay.ix_open_perp_batch(&party_a, market, batch_slot),
    ) {
        return;
    }

    // (2) submit k order-pairs: A (BID/long, side 0) + B (ASK/short, side 1), nonces 1..=k — matching
    // tick+qty ⇒ demand 5k == supply 5k ⇒ full cross (no zero-fill). k==1 ≡ the crown-jewel pair verbatim.
    for n in 1..=k {
        let da = SubmitPerpOrderDescriptor {
            market_id: *market,
            settlement_mint: mint.to_bytes(),
            batch_slot,
            epoch_seq,
            nonce: n,
            limit_tick: tick_bid,
            qty,
            side: 0,
            intent_flags: 0,
        };
        if !signed(
            relay,
            a_kp,
            &format!("A.submit_perp_order(BID n{n}/{k})"),
            relay.ix_submit_perp_order(&party_a, &da),
        ) {
            return;
        }
        let db = SubmitPerpOrderDescriptor {
            market_id: *market,
            settlement_mint: mint.to_bytes(),
            batch_slot,
            epoch_seq,
            nonce: n,
            limit_tick: tick_ask,
            qty,
            side: 1,
            intent_flags: 0,
        };
        if !signed(
            relay,
            &b_kp,
            &format!("B.submit_perp_order(ASK n{n}/{k})"),
            relay.ix_submit_perp_order(&party_b, &db),
        ) {
            return;
        }
    }

    // SUBMIT-ONLY (SKEW_PERP_E2E_SUBMIT_ONLY=1): stop after the submits and let the DEPLOYED cadence
    // close+settle+apply the (now-populated) batch autonomously — the full deployed-loop proof
    // (submit here → fly cadence settles → gateway serves the position).
    if env_bool("SKEW_PERP_E2E_SUBMIT_ONLY") {
        println!(
            "SUBMIT-ONLY: {k} order-pair(s) submitted into batch {batch_slot} (window closes ~when slot > {batch_slot}). The running cadence will close+settle+apply it. == submit-only done =="
        );
        return;
    }

    // (3) wait until clock.slot > batch_slot (close/settle require the batch window closed).
    loop {
        let s = relay.current_slot().unwrap_or(0);
        if s > batch_slot {
            println!("slot {s} > batch_slot {batch_slot} — proceeding to close/settle");
            break;
        }
        println!("  waiting for batch_slot: slot {s} <= {batch_slot}");
        std::thread::sleep(std::time::Duration::from_secs(3));
    }

    // (4) close, then settle via the selected path.
    if !signed(
        relay,
        a_kp,
        "close_perp_batch(0x8A)",
        relay.ix_close_perp_batch(&party_a, market, batch_slot),
    ) {
        return;
    }
    if multishard {
        // (4m) MULTISHARD: Ingest×⌈2k/CAP⌉ → Clear → Fill×⌈2k/CAP⌉ (the first ON-CHAIN exercise of the
        // sharded phases), then the apply fan-out (nonce recovered by enumeration). The settle discovers
        // the book via getProgramAccounts — retry a few times for RPC indexing lag right after the
        // submits (the count cross-check aborts fail-closed on a partial view; a re-run is idempotent).
        let mut settled = false;
        for attempt in 1..=3 {
            if run_perp_multishard_settle(relay, a_kp, market, batch_slot) {
                settled = true;
                break;
            }
            println!("  multishard settle attempt {attempt}/3 incomplete — retry in 10s (indexing lag / resume)");
            std::thread::sleep(std::time::Duration::from_secs(10));
        }
        if !settled {
            println!(
                "PERP-E2E: multishard settle NOT completed after 3 attempts — re-run to resume"
            );
            return;
        }
        run_perp_apply_fills(relay, a_kp, market, batch_slot, epoch_seq);
        if let Ok(Some(v)) = relay.fetch_batch_result(market, batch_slot) {
            println!(
                "batch_result: status={} matched_volume={} order_count={} (expected V={} = full cross)",
                v.status,
                v.matched_volume,
                v.order_count,
                5 * k
            );
        }
    } else {
        // (4s) SinglePass (k==1; the crown-jewel path, byte-verbatim): settle (2 OrderPdas asc,
        // surface_count 0) → apply×2.
        let order_a = relay.order_pda(market, batch_slot, &party_a.to_bytes(), na);
        let order_b = relay.order_pda(market, batch_slot, &party_b.to_bytes(), nb);
        if !signed(
            relay,
            a_kp,
            "settle_perp_batch_lc(0x7E)",
            relay.ix_settle_perp_batch_lc(
                &party_a,
                market,
                batch_slot,
                SETTLE_PHASE_SINGLE_PASS,
                &[order_a, order_b],
                &[],
            ),
        ) {
            return;
        }
        let apply_a = ApplyPerpFillDescriptor {
            market_id: *market,
            settlement_mint: mint.to_bytes(),
            owner: party_a.to_bytes(),
            batch_slot,
            epoch_seq,
            nonce: na,
        };
        signed(
            relay,
            a_kp,
            "apply_perp_fill(A)",
            relay.ix_apply_perp_fill(&party_a, &apply_a),
        );
        let apply_b = ApplyPerpFillDescriptor {
            market_id: *market,
            settlement_mint: mint.to_bytes(),
            owner: party_b.to_bytes(),
            batch_slot,
            epoch_seq,
            nonce: nb,
        };
        signed(
            relay,
            a_kp,
            "apply_perp_fill(B)",
            relay.ix_apply_perp_fill(&party_a, &apply_b),
        );
    }

    // (5) read positions — the e2e proof: delta == +5k (A, long) / −5k (B, short), Σdelta = 0.
    let (a_after, b_after) = (
        read_signed_qty(relay, market, &party_a),
        read_signed_qty(relay, market, &party_b),
    );
    let delta = |before: Option<i64>, after: Option<i64>| -> Option<i64> {
        Some(after?.wrapping_sub(before.unwrap_or(0)))
    };
    println!("== positions after e2e ==");
    println!(
        "  A({party_a}) signed_qty = {a_after:?} (before {a_before:?}, delta {:?}; expected +{})",
        delta(a_before, a_after),
        5 * k
    );
    println!(
        "  B({party_b}) signed_qty = {b_after:?} (before {b_before:?}, delta {:?}; expected -{})",
        delta(b_before, b_after),
        5 * k
    );
    println!("== PERP E2E complete ==");
}

/// SURFACE E2E (the autonomous maker HLP) — prove a USER Bid fills against a KEEPER-posted maker
/// parametric surface with NO user counterparty. MAKER = party A (keeper `4nANvajB`; already admitted to
/// the active epoch as the long side in every prior 2-party e2e). USER = party B (`SKEW_PERP_E2E_B_KEYPAIR`).
///
/// Flow (all REAL signed devnet txs): read `cs`/`tick_size` + the active epoch band → maker posts an ASK
/// surface at bucket 0 (`mid_tick == lo_tick`, `ask_spread == 0`, `slope == 0` ⇒ ONE depth block at the
/// band low ⇒ crosses ANY user Bid) reserving `reserved_wcl` backing ≥ `qty` lots → open batch → user
/// submits ONE Bid at the top bucket (`hi-lo`, max price) → wait for the window → close → settle
/// `SinglePass` with `surface_count == 1` (RECEIPT-AT-SETTLE creates the `SurfaceFillReceiptPda` in-CPI)
/// → `apply_perp_fill(user)` folds the user to +qty long → `apply_surface_fill(maker)` folds the maker to
/// −qty short → read positions (Σ delta == 0). Gate-5/5b: the maker + user + batch all pin to the SAME
/// active epoch (epoch never rolls on this devnet), so the surface materializes in the users' frame.
fn run_perp_surface_e2e(
    relay: &OnchainRelay,
    a_kp_opt: Option<&Keypair>,
    market: &[u8; 32],
    epoch_seq: u64,
) {
    let Some(a_kp) = a_kp_opt else {
        println!(
            "SURFACE-E2E FATAL: needs SKEW_KEEPER_SIGN=1 + SKEW_KEEPER_KEYPAIR (maker = keeper 4nANvajB)"
        );
        return;
    };
    let maker = a_kp.pubkey(); // MAKER — posts the surface + settles
    let b_path = std::env::var("SKEW_PERP_E2E_B_KEYPAIR").unwrap_or_else(|_| {
        format!(
            "{}/.config/solana/skew-lister.json",
            std::env::var("HOME").unwrap_or_default()
        )
    });
    let b_kp = match read_keypair_file(&b_path) {
        Ok(k) => k,
        Err(e) => {
            println!("SURFACE-E2E FATAL: read user keypair `{b_path}`: {e}");
            return;
        }
    };
    let user = b_kp.pubkey(); // USER — submits the Bid the surface fills
    let mint = Pubkey::from_str(MARKET_MINT).expect("MARKET_MINT pubkey");
    let mint_b = mint.to_bytes();
    let qty: u64 = 5;
    let policy_id: u16 = 1;

    // (0) market params — contract_size u128 @acct72 (body64), tick_size u64 @acct128 (body120).
    let mkt = match relay.fetch_account(&relay.perp_market_pda(market)) {
        Ok(d) if d.len() >= 8 + 145 => d,
        other => {
            println!("SURFACE-E2E FATAL: perp_market read/len bad: {other:?}");
            return;
        }
    };
    let contract_size = u128::from_le_bytes(mkt[72..88].try_into().unwrap());
    let tick_size = u64::from_le_bytes(mkt[128..136].try_into().unwrap());

    // (1) active epoch band — RiskEpochPda: risk_config_hash @acct40, max_funding_rate u64 @acct144,
    //     lo_tick i32 @acct152, hi_tick i32 @acct156, status @acct162.
    let ep = match relay.fetch_account(&relay.risk_epoch_pda(market, epoch_seq)) {
        Ok(d) if d.len() >= 8 + 155 => d,
        other => {
            println!("SURFACE-E2E FATAL: risk_epoch read/len bad: {other:?}");
            return;
        }
    };
    let epoch_config_hash: [u8; 32] = ep[40..72].try_into().unwrap();
    let max_funding_rate = u64::from_le_bytes(ep[144..152].try_into().unwrap());
    let lo_tick = i32::from_le_bytes(ep[152..156].try_into().unwrap());
    let hi_tick = i32::from_le_bytes(ep[156..160].try_into().unwrap());
    let ep_status = ep[162];
    let band_width: u32 = (hi_tick - lo_tick).max(0) as u32;
    println!(
        "== SURFACE E2E — maker(HLP)={maker} user={user} mint={mint} ==\n  market: cs={contract_size} tick_size={tick_size} | epoch {epoch_seq}: band [{lo_tick},{hi_tick}] width={band_width} fmax={max_funding_rate} status={ep_status}"
    );
    if ep_status != 2 {
        // RiskEpochStatus::Active == 2 (0=Uninit, 1=PendingBand, 2=Active, 3=Closed).
        println!("SURFACE-E2E FATAL: active epoch status {ep_status} != Active(2)");
        return;
    }
    if band_width == 0 {
        println!("SURFACE-E2E FATAL: degenerate band (width 0) — cannot place a crossing surface");
        return;
    }

    // per-lot worst-case loss over the band == epoch_wcl_linear(-1, cs, lo, lo, hi, fmax) =
    // cs·(hi_price − lo_price) + fmax, price = tick·tick_size. reserved_wcl backs (qty+5) lots so the
    // 3-way MAKER GATE capacity (floor(reserved/per_lot_worst)) is ≥ qty.
    let per_lot_worst = contract_size
        .saturating_mul((band_width as u128).saturating_mul(tick_size as u128))
        .saturating_add(max_funding_rate as u128)
        .max(1);
    // Match the cadence HLP reserve (HLP_SURFACE_LOTS) so re-posting the SAME policy_id surface never
    // trips the monotone `ReserveCannotDecrease` gate (the e2e + cadence share policy_id=1).
    let reserved_wcl = per_lot_worst.saturating_mul(HLP_SURFACE_LOTS as u128);
    println!(
        "  per_lot_worst={per_lot_worst} reserved_wcl={reserved_wcl} (backs {} lots ≥ qty {qty})",
        reserved_wcl / per_lot_worst
    );

    // (2) MAKER URA — must exist, be admitted to the active epoch (gate-5), and hold free ≥ reserved_wcl
    //     (the surface post moves free→locked). free_collateral u128 @acct72, risk_config_hash @acct168.
    let maker_ura = relay.unified_risk_account_pda(&maker.to_bytes(), &mint_b);
    let maker_free: u128 = match relay.fetch_account(&maker_ura) {
        Ok(d) if d.len() >= 8 + 199 => {
            let free = u128::from_le_bytes(d[72..88].try_into().unwrap());
            let rch: [u8; 32] = d[168..200].try_into().unwrap();
            if rch != epoch_config_hash {
                println!(
                    "  ⚠ maker URA risk_config_hash != active epoch (admitted to a DIFFERENT epoch) — gate-5 will reject the surface fill. rch={} epoch={}",
                    hex16(&rch),
                    hex16(&epoch_config_hash)
                );
            } else {
                println!("  maker URA admitted to active epoch ✓ (free_collateral={free})");
            }
            free
        }
        _ => {
            println!("  maker URA fresh — open_risk_account + deposit_margin");
            if !signed(
                relay,
                a_kp,
                "  maker.open_risk_account(0x60)",
                relay.ix_open_risk_account(&maker, &mint),
            ) {
                return;
            }
            if !signed(
                relay,
                a_kp,
                "  maker.deposit_margin(0x61)",
                relay.ix_deposit_margin(&maker, &mint, 100_000_000),
            ) {
                return;
            }
            0
        }
    };
    if maker_free < reserved_wcl {
        let topup = (reserved_wcl - maker_free).saturating_add(1_000_000) as u64;
        println!(
            "  maker free {maker_free} < reserved_wcl {reserved_wcl} — deposit_margin +{topup}"
        );
        if !signed(
            relay,
            a_kp,
            "  maker.deposit_margin(top-up)",
            relay.ix_deposit_margin(&maker, &mint, topup),
        ) {
            return;
        }
    }

    // (3) MAKER posts the ASK surface — mid=lo_tick, ask_spread=0, slope=0 ⇒ ONE depth block at bucket 0
    //     (the cheapest ASK; crosses any Bid). surface_seq = current slot (monotone). side_mask ASK+BID.
    let cur = relay.current_slot().unwrap_or(0);
    let surf = UpdateParametricSurfaceDescriptor {
        market_id: *market,
        settlement_mint: mint_b,
        surface_policy_id: policy_id,
        surface_seq: cur,
        mid_tick: lo_tick,
        bid_spread_ticks: 0,
        ask_spread_ticks: 0,
        slope_bps: 0,
        inventory_skew_bps: 0,
        max_base_lots: qty.saturating_mul(4).max(qty),
        max_quote_atoms: reserved_wcl.saturating_mul(4),
        min_fill_lots: 1,
        expire_slot: cur.saturating_add(1_000_000),
        reserved_wcl_atoms: reserved_wcl,
        collateral_commitment_atoms: reserved_wcl,
        side_mask: 0b0000_0011, // BID | ASK
        reduce_only_mask: 0,
    };
    let surf_ix = relay.ix_update_parametric_surface(&maker, &surf);
    // pre-flight simulate — confirm 0x7D is LIVE on the deployed program + the accounts/descriptor parse
    // BEFORE committing to the batch lifecycle (a missing handler / bad account fails here, cheaply).
    match relay.simulate(surf_ix.clone(), &maker) {
        Ok(o) => {
            println!(
                "  [surface sim] invoked={} err={:?} CU={:?}",
                o.program_invoked, o.err, o.units_consumed
            );
            if !o.program_invoked {
                println!("SURFACE-E2E FATAL: program NOT invoked on surface post — 0x7D may not be deployed. logs:");
                for l in o.logs.iter().take(12) {
                    println!("    {l}");
                }
                return;
            }
        }
        Err(e) => println!("  [surface sim] simulate RPC error (proceeding to real send): {e}"),
    }
    if !signed(relay, a_kp, "update_parametric_surface(0x7D)", surf_ix) {
        return;
    }

    // (4) open batch at a future slot; USER submits ONE Bid at the top bucket (max price ⇒ crosses).
    let margin: u64 = std::env::var("SKEW_PERP_SURFACE_MARGIN")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(80);
    let batch_slot = cur.saturating_add(margin);
    println!("  cur_slot={cur} batch_slot={batch_slot} user_bid_bucket={band_width}");
    let (user_before, maker_before) = (
        read_signed_qty(relay, market, &user),
        read_signed_qty(relay, market, &maker),
    );
    println!("  positions before: user={user_before:?} maker={maker_before:?}");
    if !signed(
        relay,
        a_kp,
        "open_perp_batch(0x89)",
        relay.ix_open_perp_batch(&maker, market, batch_slot),
    ) {
        return;
    }
    let user_nonce: u64 = 1;
    let du = SubmitPerpOrderDescriptor {
        market_id: *market,
        settlement_mint: mint_b,
        batch_slot,
        epoch_seq,
        nonce: user_nonce,
        limit_tick: band_width, // top bucket = max price ⇒ crosses the bucket-0 ASK surface
        qty,
        side: 0, // Bid / long
        intent_flags: 0,
    };
    // USER needs a funded+admitted URA — open+deposit if fresh (the submit's G-EP admits + binds the batch).
    let user_ura = relay.unified_risk_account_pda(&user.to_bytes(), &mint_b);
    if relay
        .fetch_account(&user_ura)
        .map(|d| d.len() >= 8 + 199)
        .unwrap_or(false)
    {
        println!("  user URA exists — skip open/deposit");
    } else {
        println!("  user URA fresh — open_risk_account + deposit_margin");
        if !signed(
            relay,
            &b_kp,
            "  user.open_risk_account(0x60)",
            relay.ix_open_risk_account(&user, &mint),
        ) {
            return;
        }
        if !signed(
            relay,
            &b_kp,
            "  user.deposit_margin(0x61)",
            relay.ix_deposit_margin(&user, &mint, 100_000_000),
        ) {
            return;
        }
    }
    if !signed(
        relay,
        &b_kp,
        "user.submit_perp_order(BID)",
        relay.ix_submit_perp_order(&user, &du),
    ) {
        return;
    }

    // SUBMIT-ONLY (SKEW_PERP_E2E_SUBMIT_ONLY=1): leave the surface posted + the lone-Bid batch OPEN and
    // exit — the running HLP cadence will close+settle it against the surface autonomously (the true
    // end-to-end proof: an independently-submitted lone user order filled by the deployed keeper HLP).
    if env_bool("SKEW_PERP_E2E_SUBMIT_ONLY") {
        println!("SUBMIT-ONLY: surface posted + lone user Bid in batch {batch_slot} (bucket {band_width}); the HLP cadence will settle+fill it. == submit-only done ==");
        return;
    }

    // (5) wait for the batch window to close, then close.
    loop {
        let s = relay.current_slot().unwrap_or(0);
        if s > batch_slot {
            println!("  slot {s} > batch_slot {batch_slot} — close/settle");
            break;
        }
        println!("  waiting for batch_slot: slot {s} <= {batch_slot}");
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
    if !signed(
        relay,
        a_kp,
        "close_perp_batch(0x8A)",
        relay.ix_close_perp_batch(&maker, market, batch_slot),
    ) {
        return;
    }

    // (6) settle SinglePass with surface_count=1. remaining = [user_order, (surface, maker_URA,
    //     maker_epoch, surface_fill_receipt)]. The handler creates the receipt (RECEIPT-AT-SETTLE).
    let user_order = relay.order_pda(market, batch_slot, &user.to_bytes(), user_nonce);
    let surface_pda = relay.parametric_surface_pda(market, &maker_ura, policy_id);
    let receipt_pda = relay.surface_fill_receipt_pda(market, batch_slot, &surface_pda);
    let maker_epoch_pda = relay.risk_epoch_pda(market, epoch_seq);
    let surfaces = [PerpSurfaceAccounts {
        surface: surface_pda,
        maker_unified_risk_account: maker_ura,
        maker_risk_epoch: maker_epoch_pda,
        surface_fill_receipt: receipt_pda,
    }];
    if !signed(
        relay,
        a_kp,
        "settle_perp_batch_lc(0x7E, surface_count=1)",
        relay.ix_settle_perp_batch_lc(
            &maker,
            market,
            batch_slot,
            SETTLE_PHASE_SINGLE_PASS,
            &[user_order],
            &surfaces,
        ),
    ) {
        return;
    }

    // (7) fold: apply_perp_fill(user) → +qty long ; apply_surface_fill(maker) → −qty short.
    let apply_user = ApplyPerpFillDescriptor {
        market_id: *market,
        settlement_mint: mint_b,
        owner: user.to_bytes(),
        batch_slot,
        epoch_seq,
        nonce: user_nonce,
    };
    signed(
        relay,
        a_kp,
        "apply_perp_fill(user)",
        relay.ix_apply_perp_fill(&maker, &apply_user),
    );
    let apply_surface = ApplySurfaceFillDescriptor {
        market_id: *market,
        batch_slot,
        maker_owner: maker.to_bytes(),
        settlement_mint: mint_b,
        surface_policy_id: policy_id,
    };
    signed(
        relay,
        a_kp,
        "apply_surface_fill(maker)",
        relay.ix_apply_surface_fill(&maker, &apply_surface, epoch_seq),
    );

    // (8) read positions — the proof: user +qty long, maker −qty short, Σ delta == 0.
    let (user_after, maker_after) = (
        read_signed_qty(relay, market, &user),
        read_signed_qty(relay, market, &maker),
    );
    let delta =
        |b: Option<i64>, a: Option<i64>| -> Option<i64> { Some(a?.wrapping_sub(b.unwrap_or(0))) };
    if let Ok(Some(v)) = relay.fetch_batch_result(market, batch_slot) {
        println!(
            "  batch_result: status={} matched_volume={} order_count={}",
            v.status, v.matched_volume, v.order_count
        );
    }
    println!("== positions after surface e2e ==");
    println!("  user({user}) signed_qty = {user_after:?} (before {user_before:?}, delta {:?}; expected +{qty})", delta(user_before, user_after));
    println!("  maker({maker}) signed_qty = {maker_after:?} (before {maker_before:?}, delta {:?}; expected -{qty})", delta(maker_before, maker_after));
    println!("== SURFACE E2E complete ==");
}

/// Short hex prefix of a 32-byte hash (for diagnostics).
fn hex16(b: &[u8; 32]) -> String {
    b.iter().take(8).map(|x| format!("{x:02x}")).collect()
}

/// The unprocessed ASCENDING tail of a settle book: given the FULL tail sorted ascending + the on-chain
/// high-water key, return the suffix of keys STRICTLY GREATER than it (the orders this phase still needs).
/// ★ Soundness: the on-chain high-water gate (`key > last_*_key`) FORCES ascending processing, so the
/// processed set is exactly the prefix `<= high_water` ⇒ this suffix is precisely the remaining orders
/// (idempotent across crashes / partial shards). A fresh batch's high-water is `[0; 32]` and every real PDA
/// key `> [0; 32]` ⇒ the whole tail. Binary-search (the tail is sorted) ⇒ O(log n), returns a contiguous
/// slice ready to `.chunks(SHARD_CAP)`.
fn unprocessed_tail<'a>(sorted_keys: &'a [Pubkey], high_water: &Pubkey) -> &'a [Pubkey] {
    let start = sorted_keys.partition_point(|k| k <= high_water);
    &sorted_keys[start..]
}

/// P2 multishard settle — drive a large `surface_count == 0` Closed perp batch to Settled across shard txs:
/// Ingest×⌈N/CAP⌉ → Clear → Fill×⌈N/CAP⌉. AUTONOMOUS (discovers the order tail on-chain) + idempotent-
/// RESUMABLE (re-reads the on-chain high-water keys + counters, sends only the unprocessed ascending tail,
/// skips completed phases). ★ SIGNED-only — the sharded phases are PERMISSIONED to
/// `PERP_SETTLE_SHARD_AUTHORITY`, so `kp` MUST be the keeper authority (`4nANvajB…`). Uses ONLY OrderPda
/// pubkeys (no nonce — the settle phases never touch it). Returns `true` on Settled. (The per-order
/// `apply_perp_fill` fold into each owner's net position is a SEPARATE permissionless step — a follow-on
/// slice, since it needs each order's `nonce`, a PDA seed NOT stored in the account body.)
fn run_perp_multishard_settle(
    relay: &OnchainRelay,
    kp: &Keypair,
    market: &[u8; 32],
    batch_slot: u64,
) -> bool {
    let cranker = kp.pubkey();
    let cap = shard_cap();

    // (1) progress snapshot — require Closed (Settled ⇒ already done; a stranded Open batch whose window
    // passed gets CLOSED first — close_perp_batch fail-closes an in-window close on-chain).
    let mut prog = match relay.fetch_batch_progress(market, batch_slot) {
        Ok(p) => p,
        Err(e) => {
            println!("[settle {batch_slot}] batch_state fetch ERR {e}");
            return false;
        }
    };
    if prog.is_settled() {
        println!(
            "[settle {batch_slot}] already Settled (order_count={}) — nothing to do",
            prog.order_count
        );
        return true;
    }
    if prog.is_open() {
        let cur = relay.current_slot().unwrap_or(0);
        if cur <= batch_slot {
            println!(
                "[settle {batch_slot}] Open with a LIVE window (slot {cur} <= {batch_slot}) — not closable yet"
            );
            return false;
        }
        if !signed(
            relay,
            kp,
            &format!("  settle[{batch_slot}].close_perp_batch(0x8A)"),
            relay.ix_close_perp_batch(&cranker, market, batch_slot),
        ) {
            return false;
        }
        prog = match relay.fetch_batch_progress(market, batch_slot) {
            Ok(p) => p,
            Err(e) => {
                println!("[settle {batch_slot}] post-close progress fetch ERR {e}");
                return false;
            }
        };
    }
    if !prog.is_closed() {
        println!(
            "[settle {batch_slot}] not Closed (status={}) — open + close the batch window first",
            prog.status
        );
        return false;
    }
    let order_count = prog.order_count;
    println!(
        "[settle {batch_slot}] Closed: order_count={order_count} ingest_processed={} settle_processed={}",
        prog.ingest_processed, prog.settle_processed
    );
    // ★ EMPTY batch (order_count == 0): no submit ever ran, so the BatchEpochBindPda was NEVER created
    // (submit_perp_order init_if_needed's it on the first order). The settle account context needs a
    // program-owned batch_epoch_bind ⇒ Clear reverts AccountOwnedByWrongProgram (3007). An empty batch has
    // NO orders / NO fills / NO positions to settle, so SKIP it (harmless clutter; the frontend's
    // findOpenPerpBatch ignores expired windows). Returns false = "not driven" (the cadence filters these out).
    if order_count == 0 {
        println!("[settle {batch_slot}] EMPTY (order_count=0) — no batch_epoch_bind / nothing to settle; skipping");
        return false;
    }

    // (2) discover the full ascending order tail; cross-check the count (fail-closed on an incomplete book
    // — discovery lag / >256 — so we NEVER drive a partial book to a wrong clearing).
    let (orders, total) = match relay.find_batch_orders(market, batch_slot, DISCOVERY_MAX_ORDERS) {
        Ok(x) => x,
        Err(e) => {
            println!("[settle {batch_slot}] find_batch_orders ERR {e}");
            return false;
        }
    };
    // Gate on the USABLE set (`orders`, truncated to DISCOVERY_MAX_ORDERS), NOT the pre-truncate `total`:
    // this catches BOTH discovery lag (usable < count) AND truncation (order_count > cap). Truncation is
    // on-chain-impossible today (MAX_SETTLE_ORDERS == DISCOVERY_MAX_ORDERS == 256, submit gates
    // order_count < 256), but gating here future-proofs a constant drift to fail-closed HERE, not at Clear.
    if orders.len() as u64 != order_count {
        println!(
            "[settle {batch_slot}] usable {} orders (of {total} discovered) != order_count {order_count} — incomplete / truncated book; ABORT (fail-closed, re-run when the indexer catches up)",
            orders.len()
        );
        return false;
    }
    let keys: Vec<Pubkey> = orders.iter().map(|o| o.order).collect(); // find_batch_orders sorts ascending

    // (3) INGEST — send the unprocessed ascending tail (keys > last_ingested_key) in SHARD_CAP chunks. Each
    // chunk's first key exceeds the prior chunk's last (globally ascending) ⇒ the high-water gate passes
    // shard-to-shard with NO re-fetch; a mid-run failure aborts and the next run re-syncs off the chain.
    if prog.ingest_complete() {
        println!("[settle {batch_slot}] Ingest already complete (ingest_processed == order_count)");
    } else {
        let tail = unprocessed_tail(&keys, &prog.last_ingested_key);
        let shards = tail.len().div_ceil(cap);
        println!(
            "[settle {batch_slot}] Ingest: {} order(s) in {shards} shard(s) (cap {cap})",
            tail.len()
        );
        for (i, chunk) in tail.chunks(cap).enumerate() {
            if !signed(
                relay,
                kp,
                &format!("  settle[{batch_slot}].Ingest#{i} ({} orders)", chunk.len()),
                relay.ix_settle_perp_batch_lc(
                    &cranker,
                    market,
                    batch_slot,
                    SETTLE_PHASE_INGEST,
                    chunk,
                    &[],
                ),
            ) {
                return false;
            }
        }
    }

    // (4) CLEAR — once, only while no Fill has started. `settle_processed > 0` ⇒ a Fill ran ⇒ Clear already
    // happened (the handler requires Cleared before any Fill), so skip Clear ROBUSTLY even if the BatchResult
    // fetch transiently 429s (else a redundant Clear would revert ClearAfterFillStarted → spurious abort).
    // Otherwise Clear iff the result is Uninit / unreadable (the on-chain gate protects a premature Clear).
    let need_clear = prog.settle_processed == 0
        && relay
            .fetch_batch_result(market, batch_slot)
            .ok()
            .flatten()
            .map(|v| v.needs_clear())
            .unwrap_or(true);
    if need_clear {
        if !signed(
            relay,
            kp,
            &format!("  settle[{batch_slot}].Clear"),
            relay.ix_settle_perp_batch_lc(
                &cranker,
                market,
                batch_slot,
                SETTLE_PHASE_CLEAR,
                &[],
                &[],
            ),
        ) {
            return false;
        }
    } else {
        println!("[settle {batch_slot}] Clear already done (BatchResult Cleared/Settled)");
    }

    // (5) FILL — re-read progress (prior shards advanced settle_processed + last_filled_key); send the
    // unprocessed tail (keys > last_filled_key). The last Fill latches Settled. (order_count == 0 is handled
    // by the early EMPTY skip above — a truly-empty batch has no batch_epoch_bind and nothing to fill.)
    let prog2 = match relay.fetch_batch_progress(market, batch_slot) {
        Ok(p) => p,
        Err(e) => {
            println!("[settle {batch_slot}] progress re-fetch ERR {e}");
            return false;
        }
    };
    if !prog2.is_settled() {
        {
            let tail = unprocessed_tail(&keys, &prog2.last_filled_key);
            let shards = tail.len().div_ceil(cap);
            println!(
                "[settle {batch_slot}] Fill: {} order(s) in {shards} shard(s) (cap {cap})",
                tail.len()
            );
            for (i, chunk) in tail.chunks(cap).enumerate() {
                if !signed(
                    relay,
                    kp,
                    &format!("  settle[{batch_slot}].Fill#{i} ({} orders)", chunk.len()),
                    relay.ix_settle_perp_batch_lc(
                        &cranker,
                        market,
                        batch_slot,
                        SETTLE_PHASE_FILL,
                        chunk,
                        &[],
                    ),
                ) {
                    return false;
                }
            }
        }
    }

    // (6) verify Settled (the batch-terminal proof).
    match relay.fetch_batch_progress(market, batch_slot) {
        Ok(p) if p.is_settled() => {
            let mv = relay
                .fetch_batch_result(market, batch_slot)
                .ok()
                .flatten()
                .map(|v| v.matched_volume);
            println!(
                "[settle {batch_slot}] SETTLED ✔ (settle_processed={}/{}, matched_volume={mv:?})",
                p.settle_processed, p.order_count
            );
            true
        }
        Ok(p) => {
            println!(
                "[settle {batch_slot}] NOT settled (status={} settle_processed={}/{}) — re-run to resume",
                p.status, p.settle_processed, p.order_count
            );
            false
        }
        Err(e) => {
            println!("[settle {batch_slot}] final progress fetch ERR {e}");
            false
        }
    }
}

/// P2 Slice 2 — the apply fan-out: fold every matched-Filled order in a SETTLED batch into its owner's
/// `PerpPositionPda` via `apply_perp_fill` (0x6F). Discovers the orders, applies those that are Filled AND
/// `filled_qty > 0` (skips already-Claimed = idempotent resume; skips unmatched `filled_qty==0` = 0x0075's
/// job, NOT apply's), recovers each `nonce` by enumeration, and applies. PERMISSIONLESS (caller = keeper;
/// the descriptor `owner` is validated `== order.owner`), so the keeper folds on every trader's behalf. A
/// nonce not found within `NONCE_SCAN_CAP` is DEFERRED to owner-apply (logged, NEVER a wrong fold).
///
/// ★ `epoch_seq` LIMITATION: the caller passes the market's GLOBAL active epoch
/// (`risk_epoch_seq − 1`). apply's G6 requires `URA.risk_config_hash == RiskEpochPda[epoch_seq]
/// .risk_config_hash`, and that hash is epoch_seq-EXACT — so the active epoch is correct ONLY for
/// a batch whose orders' URAs are still pinned to it (always true on a SINGLE-EPOCH market: devnet + early
/// mainnet; the crown-jewel e2e path). On a MULTI-EPOCH market, a batch reserved at an older (still-Active)
/// epoch fails closed `ConfigMismatch` → that fold DEFERS to owner-apply (or `renew_epoch_margin`), NEVER a
/// wrong fold. FOLLOW-ON: resolve the epoch per-owner from `URA.risk_config_hash` (enumerate Active epochs,
/// match the hash) instead of the global active epoch. Returns true iff every matched order was applied (or
/// already Claimed) — no defer / no failure.
fn run_perp_apply_fills(
    relay: &OnchainRelay,
    kp: &Keypair,
    market: &[u8; 32],
    batch_slot: u64,
    epoch_seq: u64,
) -> bool {
    let caller = kp.pubkey();

    // (1) progress — apply needs the batch Settled (all orders Filled) + the settlement_mint for the descriptor.
    let prog = match relay.fetch_batch_progress(market, batch_slot) {
        Ok(p) => p,
        Err(e) => {
            println!("[apply {batch_slot}] batch_state fetch ERR {e}");
            return false;
        }
    };
    if !prog.is_settled() {
        println!(
            "[apply {batch_slot}] not Settled (status={}) — settle the batch first",
            prog.status
        );
        return false;
    }
    let settlement_mint = prog.settlement_mint;

    // (2) discover the batch's orders.
    let (orders, total) = match relay.find_batch_orders(market, batch_slot, DISCOVERY_MAX_ORDERS) {
        Ok(x) => x,
        Err(e) => {
            println!("[apply {batch_slot}] find_batch_orders ERR {e}");
            return false;
        }
    };
    println!(
        "[apply {batch_slot}] {total} order(s); folding Filled → positions (epoch_seq={epoch_seq}, cap={NONCE_SCAN_CAP})"
    );

    let (mut applied, mut claimed, mut deferred, mut failed, mut unmatched) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    for o in &orders {
        if o.is_claimed() {
            claimed += 1; // already folded — idempotent resume (apply marks Filled→Claimed)
            continue;
        }
        if !o.is_filled() {
            continue; // Open / Refunded — no fill to apply (defensive; a Settled batch is all Filled/Claimed)
        }
        // ★ settle marks EVERY order Filled — including unmatched ones with filled_qty==0 (a non-crossing
        // limit in an N-party batch). apply's G1 requires filled_qty > 0 (NoFillToApply), so a filled_qty==0
        // order would REVERT every attempt (fee + backoff waste + a keeper-griefing amplifier). Skip them:
        // their submit-time reserve is released by `release_unfilled_perp_order` (0x0075), NOT folded here.
        if o.filled_qty == 0 {
            unmatched += 1;
            continue;
        }
        let Some(nonce) =
            relay.recover_order_nonce(market, batch_slot, &o.owner, &o.order, NONCE_SCAN_CAP)
        else {
            println!(
                "  [apply {batch_slot}] {} owner={} — nonce not found within {NONCE_SCAN_CAP}; DEFER to owner-apply",
                o.order,
                Pubkey::new_from_array(o.owner)
            );
            deferred += 1;
            continue;
        };
        let d = ApplyPerpFillDescriptor {
            market_id: *market,
            settlement_mint,
            owner: o.owner,
            batch_slot,
            epoch_seq,
            nonce,
        };
        let label = format!(
            "  apply[{batch_slot}] {} (owner={} side={} filled={} nonce={nonce})",
            o.order,
            Pubkey::new_from_array(o.owner),
            if o.side == 0 { "Bid" } else { "Ask" },
            o.filled_qty
        );
        if signed(relay, kp, &label, relay.ix_apply_perp_fill(&caller, &d)) {
            applied += 1;
        } else {
            failed += 1;
        }
    }
    println!(
        "[apply {batch_slot}] applied={applied} already-claimed={claimed} unmatched(no-fill)={unmatched} deferred={deferred} failed={failed}"
    );
    deferred == 0 && failed == 0
}

/// Discover every Closed-unsettled perp batch in `market` + drive each to Settled (bounded pagination —
/// NO silent cap; logs truncation), then fold its fills into positions (unless `settle_only`). The keeper's
/// autonomous P2 settle+apply mode.
fn run_perp_multishard_discover(
    relay: &OnchainRelay,
    kp: &Keypair,
    market: &[u8; 32],
    epoch_seq: u64,
    settle_only: bool,
) {
    match relay.find_settlable_perp_batches(market, DISCOVERY_MAX_BATCHES) {
        Ok((batches, total)) => {
            let trunc = if total > batches.len() {
                format!(" (TRUNCATED from {total} — re-run to drain the rest)")
            } else {
                String::new()
            };
            println!(
                "== P2 multishard settle cohort: {} Closed batch(es){trunc} ==",
                batches.len()
            );
            for (slot, oc) in batches {
                println!("-- batch_slot={slot} order_count={oc} --");
                let settled = run_perp_multishard_settle(relay, kp, market, slot);
                if settled && !settle_only {
                    run_perp_apply_fills(relay, kp, market, slot, epoch_seq);
                }
            }
        }
        Err(e) => println!("perp Closed-batch discovery ERR: {e}"),
    }
}

/// The HLP maker-surface budget (lots the reserve backs per refresh) + its policy id. One DUAL-SIDED
/// surface (side_mask = BID|ASK, mid = lo_tick, spreads 0) materializes BOTH the ASK block (at bucket 0 ⇒
/// fills any market BID) and the BID block (at bucket 0 ⇒ fills any market ASK), so a lone user market
/// order on EITHER side fills against the keeper HLP with no user counterparty.
const HLP_POLICY_ID: u16 = 1;
const HLP_SURFACE_LOTS: u64 = 200;

/// Read the live market + active-epoch parameters the surface math needs: `(contract_size, tick_size,
/// lo_tick, hi_tick, funding_cap, epoch risk_config_hash, epoch status)`. `None` on a bad read/len.
/// Offsets (account = body + 8): PerpMarketPda cs u128 @72, tick_size u64 @128; RiskEpochPda
/// risk_config_hash @40, max_funding_rate u64 @144, lo_tick i32 @152, hi_tick i32 @156, status @162.
#[allow(clippy::type_complexity)]
fn read_epoch_params(
    relay: &OnchainRelay,
    market: &[u8; 32],
    epoch_seq: u64,
) -> Option<(u128, u64, i32, i32, u64, [u8; 32], u8)> {
    let mkt = relay.fetch_account(&relay.perp_market_pda(market)).ok()?;
    if mkt.len() < 8 + 145 {
        return None;
    }
    let contract_size = u128::from_le_bytes(mkt[72..88].try_into().ok()?);
    let tick_size = u64::from_le_bytes(mkt[128..136].try_into().ok()?);
    let ep = relay
        .fetch_account(&relay.risk_epoch_pda(market, epoch_seq))
        .ok()?;
    if ep.len() < 8 + 155 {
        return None;
    }
    let config_hash: [u8; 32] = ep[40..72].try_into().ok()?;
    let fmax = u64::from_le_bytes(ep[144..152].try_into().ok()?);
    let lo = i32::from_le_bytes(ep[152..156].try_into().ok()?);
    let hi = i32::from_le_bytes(ep[156..160].try_into().ok()?);
    let status = ep[162];
    Some((contract_size, tick_size, lo, hi, fmax, config_hash, status))
}

/// HLP surface refresh — keep a LIVE dual-sided keeper surface (`HLP_POLICY_ID`) posted so any lone user
/// market order fills against it. Re-posts (fresh `surface_seq = slot` ⇒ resets the `filled_epoch_lots`
/// budget + extends `expire_slot`) ONLY when the surface is missing / not Active / expiring within
/// `2*intake_window` / past half its per-refresh lot budget (so a steady tick is cheap — 1 tx only when a
/// refresh is actually due). Returns `(surface_pda, maker_ura)` on success (posted or still-good), `None`
/// on a hard failure. `reserved_wcl` backs `HLP_SURFACE_LOTS` lots (monotone non-decreasing — constant here).
fn ensure_maker_surface(
    relay: &OnchainRelay,
    kp: &Keypair,
    market: &[u8; 32],
    epoch_seq: u64,
    mint: &Pubkey,
    intake_window: u64,
) -> Option<(Pubkey, Pubkey)> {
    let maker = kp.pubkey();
    let mint_b = mint.to_bytes();
    let maker_ura = relay.unified_risk_account_pda(&maker.to_bytes(), &mint_b);
    let (cs, tick_size, lo, hi, fmax, epoch_hash, ep_status) =
        read_epoch_params(relay, market, epoch_seq)?;
    if ep_status != 2 {
        println!("[HLP] active epoch status {ep_status} != Active(2) — cannot post surface");
        return None;
    }
    let band_width = (hi - lo).max(0) as u32;
    if band_width == 0 {
        println!("[HLP] degenerate band (width 0) — cannot post surface");
        return None;
    }
    let per_lot_worst = cs
        .saturating_mul((band_width as u128).saturating_mul(tick_size as u128))
        .saturating_add(fmax as u128)
        .max(1);
    let reserved_wcl = per_lot_worst.saturating_mul(HLP_SURFACE_LOTS as u128);
    let surface_pda = relay.parametric_surface_pda(market, &maker_ura, HLP_POLICY_ID);
    let cur = relay.current_slot().unwrap_or(0);

    // decide whether a (re-)post is due (surface account = body + 8): max_base_lots u64 @160,
    // filled_epoch_lots u64 @176, expire_slot u64 @184, status @216. ★ On a TRANSIENT read failure
    // (429/timeout) DON'T churn a re-post — assume the surface is live (a needless re-post storms the
    // free-tier RPC); only post on a definitive missing/short/due signal.
    let need_post = match relay.fetch_account(&surface_pda) {
        Ok(d) if d.len() >= 8 + 202 => {
            let status = d[216];
            let max_base = u64::from_le_bytes(d[160..168].try_into().unwrap_or([0; 8]));
            let filled = u64::from_le_bytes(d[176..184].try_into().unwrap_or([0; 8]));
            let expire = u64::from_le_bytes(d[184..192].try_into().unwrap_or([0; 8]));
            // ParametricSurfaceStatus::Active == 1 (0=Uninit, 1=Active, 2=Expired, 3=Cancelled, 4=Released).
            let due = status != 1
                || expire <= cur.saturating_add(intake_window.saturating_mul(2))
                || filled.saturating_mul(2) >= max_base.max(1);
            println!("[HLP] surface read: len={} status={status} max_base={max_base} filled={filled} expire={expire} cur={cur} due={due}", d.len());
            due
        }
        Ok(d) => {
            println!("[HLP] surface read SHORT len={} — re-post", d.len());
            true
        } // short / corrupt ⇒ re-post
        Err(e) => {
            let s = e.to_string().to_lowercase();
            if s.contains("not found") || s.contains("accountnotfound") {
                println!("[HLP] surface read: NOT FOUND — post ({e})");
                true // genuinely missing ⇒ post
            } else {
                // 429 / timeout / other transient — assume the surface is live; skip (no churn).
                println!(
                    "[HLP] surface read transient ({e}) — assume live, skip refresh this tick"
                );
                return Some((surface_pda, maker_ura));
            }
        }
    };
    if !need_post {
        return Some((surface_pda, maker_ura));
    }

    // the maker MUST be admitted to the active epoch (gate-5/5b) or its surface fill fails closed.
    match relay.fetch_account(&maker_ura) {
        Ok(d) if d.len() >= 8 + 199 => {
            let rch: [u8; 32] = d[168..200].try_into().unwrap_or([0; 32]);
            if rch != epoch_hash {
                println!("[HLP] maker URA admitted to a DIFFERENT epoch (rch={} epoch={}) — surface would gate-5 reject; skip post", hex16(&rch), hex16(&epoch_hash));
                return None;
            }
        }
        _ => {
            println!("[HLP] maker URA missing/short — fund the keeper URA first; skip post");
            return None;
        }
    }

    let surf = UpdateParametricSurfaceDescriptor {
        market_id: *market,
        settlement_mint: mint_b,
        surface_policy_id: HLP_POLICY_ID,
        surface_seq: cur,
        mid_tick: lo, // ASK block @ bucket 0 (fills any BID) + BID block @ bucket 0 (fills any market ASK)
        bid_spread_ticks: 0,
        ask_spread_ticks: 0,
        slope_bps: 0,
        inventory_skew_bps: 0,
        max_base_lots: HLP_SURFACE_LOTS,
        max_quote_atoms: reserved_wcl.saturating_mul(4),
        min_fill_lots: 1,
        expire_slot: cur.saturating_add(500_000),
        reserved_wcl_atoms: reserved_wcl,
        collateral_commitment_atoms: reserved_wcl,
        side_mask: 0b0000_0011, // BID | ASK
        reduce_only_mask: 0,
    };
    println!("[HLP] refresh surface seq={cur} reserved_wcl={reserved_wcl} backs {HLP_SURFACE_LOTS} lots @ band [{lo},{hi}]");
    if signed(
        relay,
        kp,
        "[HLP] update_parametric_surface(refresh)",
        relay.ix_update_parametric_surface(&maker, &surf),
    ) {
        Some((surface_pda, maker_ura))
    } else {
        None
    }
}

/// HLP settle — drive ONE matured batch to Settled via `SinglePass` with the keeper surface
/// (`surface_count == 1`) so a lone user order fills against the HLP, then fold every user fill
/// (`run_perp_apply_fills`) + the maker surface fill (`apply_surface_fill`, IF the surface cleared a
/// share). Falls back to the user-user `run_perp_multishard_settle` for a book too large for a single
/// SinglePass tx (`order_count > SHARD_CAP`; those large books have their own user counterparties). Returns
/// `true` when the batch reached Settled (via either path).
fn run_perp_surface_settle(
    relay: &OnchainRelay,
    kp: &Keypair,
    market: &[u8; 32],
    batch_slot: u64,
    epoch_seq: u64,
    surface_pda: &Pubkey,
    maker_ura: &Pubkey,
) -> bool {
    let maker = kp.pubkey();

    // (1) progress — require Closed (close an expired-Open batch first; skip Settled/empty).
    let mut prog = match relay.fetch_batch_progress(market, batch_slot) {
        Ok(p) => p,
        Err(e) => {
            println!("[HLP settle {batch_slot}] batch_state fetch ERR {e}");
            return false;
        }
    };
    if prog.is_settled() {
        // already Settled (idempotent resume) — fold any un-applied user fills + the surface fill.
        run_perp_apply_fills(relay, kp, market, batch_slot, epoch_seq);
        maybe_apply_surface_fill(relay, kp, market, batch_slot, epoch_seq, surface_pda);
        return true;
    }
    if prog.is_open() {
        let cur = relay.current_slot().unwrap_or(0);
        if cur <= batch_slot {
            return false; // live window — not closable yet
        }
        if !signed(
            relay,
            kp,
            &format!("  HLP[{batch_slot}].close_perp_batch(0x8A)"),
            relay.ix_close_perp_batch(&maker, market, batch_slot),
        ) {
            return false;
        }
        prog = match relay.fetch_batch_progress(market, batch_slot) {
            Ok(p) => p,
            Err(_) => return false,
        };
    }
    if !prog.is_closed() {
        println!(
            "[HLP settle {batch_slot}] not Closed (status={}) — skip",
            prog.status
        );
        return false;
    }
    let order_count = prog.order_count;
    if order_count == 0 {
        println!("[HLP settle {batch_slot}] EMPTY — skip");
        return false;
    }
    // A sharded settle already STARTED on this batch (a prior/racing multishard Ingest set the persistent
    // histogram + high-water) ⇒ SinglePass would revert SinglePassAfterShardStarted (6046). COMPLETE it
    // via multishard (no surface fill for THIS batch — it was already committed to the user-user path).
    // A book too large for ONE SinglePass tx likewise settles user-user (those have counterparties).
    if prog.ingest_processed != 0 || prog.settle_processed != 0 {
        println!("[HLP settle {batch_slot}] sharded settle already started (ingest={} settle={}) — user-user multishard complete (no surface this batch)", prog.ingest_processed, prog.settle_processed);
        let ok = run_perp_multishard_settle(relay, kp, market, batch_slot);
        if ok {
            run_perp_apply_fills(relay, kp, market, batch_slot, epoch_seq);
        }
        return ok;
    }
    if order_count as usize > shard_cap() {
        println!("[HLP settle {batch_slot}] order_count {order_count} > SHARD_CAP — user-user multishard fallback");
        let ok = run_perp_multishard_settle(relay, kp, market, batch_slot);
        if ok {
            run_perp_apply_fills(relay, kp, market, batch_slot, epoch_seq);
        }
        return ok;
    }

    // (2) discover the ascending order book; cross-check the count (fail-closed on a partial view).
    let (orders, total) = match relay.find_batch_orders(market, batch_slot, DISCOVERY_MAX_ORDERS) {
        Ok(x) => x,
        Err(e) => {
            println!("[HLP settle {batch_slot}] find_batch_orders ERR {e}");
            return false;
        }
    };
    if orders.len() as u64 != order_count {
        println!("[HLP settle {batch_slot}] usable {} (of {total}) != order_count {order_count} — incomplete book; ABORT", orders.len());
        return false;
    }
    let order_keys: Vec<Pubkey> = orders.iter().map(|o| o.order).collect();

    // (3) settle SinglePass with the keeper surface (RECEIPT-AT-SETTLE creates the receipt on a share > 0).
    let receipt_pda = relay.surface_fill_receipt_pda(market, batch_slot, surface_pda);
    let maker_epoch = relay.risk_epoch_pda(market, epoch_seq);
    let surfaces = [PerpSurfaceAccounts {
        surface: *surface_pda,
        maker_unified_risk_account: *maker_ura,
        maker_risk_epoch: maker_epoch,
        surface_fill_receipt: receipt_pda,
    }];
    if !signed(
        relay,
        kp,
        &format!("  HLP[{batch_slot}].settle_perp_batch_lc(surface_count=1, {order_count} orders)"),
        relay.ix_settle_perp_batch_lc(
            &maker,
            market,
            batch_slot,
            SETTLE_PHASE_SINGLE_PASS,
            &order_keys,
            &surfaces,
        ),
    ) {
        return false;
    }

    // (4) fold user fills + the maker surface fill.
    run_perp_apply_fills(relay, kp, market, batch_slot, epoch_seq);
    maybe_apply_surface_fill(relay, kp, market, batch_slot, epoch_seq, surface_pda);
    true
}

/// Fold the keeper's surface fill for `batch_slot` IF the settle cleared a share (the
/// `SurfaceFillReceiptPda` exists + is `Settled`, status byte @101 == 1). A balanced batch (users crossed
/// each other) writes NO receipt ⇒ nothing to fold ⇒ returns false (not an error). Idempotent: a `Folded`
/// (status 2) receipt is skipped.
fn maybe_apply_surface_fill(
    relay: &OnchainRelay,
    kp: &Keypair,
    market: &[u8; 32],
    batch_slot: u64,
    epoch_seq: u64,
    surface_pda: &Pubkey,
) -> bool {
    let maker = kp.pubkey();
    let mint = Pubkey::from_str(MARKET_MINT).expect("MARKET_MINT pubkey");
    let receipt_pda = relay.surface_fill_receipt_pda(market, batch_slot, surface_pda);
    match relay.fetch_account(&receipt_pda) {
        Ok(d) if d.len() >= 8 + 95 => {
            let status = d[101]; // SurfaceFillReceiptStatus: 1=Settled, 2=Folded
            let share = u64::from_le_bytes(d[88..96].try_into().unwrap_or([0; 8]));
            if status != 1 {
                if status == 2 {
                    println!("[HLP settle {batch_slot}] surface fill already Folded — skip");
                }
                return false;
            }
            println!("[HLP settle {batch_slot}] surface cleared share={share} — apply_surface_fill(maker)");
            let d_surf = ApplySurfaceFillDescriptor {
                market_id: *market,
                batch_slot,
                maker_owner: maker.to_bytes(),
                settlement_mint: mint.to_bytes(),
                surface_policy_id: HLP_POLICY_ID,
            };
            signed(
                relay,
                kp,
                &format!("  HLP[{batch_slot}].apply_surface_fill(maker)"),
                relay.ix_apply_surface_fill(&maker, &d_surf, epoch_seq),
            )
        }
        _ => false, // no receipt ⇒ the surface did not fill this batch (balanced / user-user)
    }
}

/// P4 — the continuous PERP MARKET CADENCE (the "keeper opens intake batches" the frontend waits on). Each
/// tick: (0) if `hlp`, refresh the keeper maker-surface so lone user orders fill against the HLP; (1) ensure
/// a LIVE intake batch exists (an Open batch with `batch_slot > now + margin` that the UI's
/// `findOpenPerpBatch` submits into) — open a fresh one at `now + intake_window` if none; (2) drive every
/// settle-eligible batch (Closed, OR Open whose window passed) to Settled + fold the fills — via
/// `run_perp_surface_settle` (surface fill) when `hlp`, else `run_perp_multishard_settle` (user-user). This
/// is what makes a UI perp trade land + auto-settle. SIGNED-only (open + sharded settle are the keeper
/// authority's). `iters == 0` ⇒ run forever (the deployed service); `iters > 0` ⇒ bounded (a demo).
#[allow(clippy::too_many_arguments)]
fn run_perp_market_cadence(
    relay: &OnchainRelay,
    kp: &Keypair,
    market: &[u8; 32],
    epoch_seq: u64,
    intake_window: u64,
    open_margin: u64,
    sleep_secs: u64,
    iters: u64,
    hlp: bool,
) {
    let opener = kp.pubkey();
    let mint = Pubkey::from_str(MARKET_MINT).expect("MARKET_MINT pubkey");
    println!(
        "== PERP MARKET CADENCE — intake_window={intake_window} slots · open_margin={open_margin} · sleep={sleep_secs}s · iters={} · HLP={} ==",
        if iters == 0 { "∞".into() } else { iters.to_string() },
        if hlp { "ON (maker surface fills lone user orders)" } else { "off (user-user only)" }
    );
    let mut tick = 0u64;
    loop {
        tick += 1;
        let cur = match relay.current_slot() {
            Ok(s) => s,
            Err(e) => {
                println!("[cadence #{tick}] current_slot ERR {e} — sleep + retry");
                std::thread::sleep(std::time::Duration::from_secs(sleep_secs));
                continue;
            }
        };
        let (batches, total) = match relay.find_all_perp_batches(market, DISCOVERY_MAX_BATCHES) {
            Ok(x) => x,
            Err(e) => {
                println!("[cadence #{tick}] batch scan ERR {e} — sleep + retry");
                std::thread::sleep(std::time::Duration::from_secs(sleep_secs));
                continue;
            }
        };
        // LIVE intake = Open with a BOUNDED comfortable window (cur+margin < slot <= cur+intake_window):
        // ignores far-future orphan batches (a stale huge-window Open batch) so we still open a proper
        // short-window intake the frontend's findOpenPerpBatch (picks the SOONEST) will prefer.
        let live_intake: Vec<u64> = batches
            .iter()
            .filter(|(slot, _, st)| {
                *st == 0 && *slot > cur + open_margin && *slot <= cur + intake_window
            })
            .map(|(slot, _, _)| *slot)
            .collect();
        // SETTLE-eligible = Closed OR Open-expired, and NON-EMPTY (order_count > 0): an empty batch has no
        // batch_epoch_bind (settle would revert 3007) + nothing to settle ⇒ skip it (harmless clutter).
        let settle_eligible: Vec<u64> = batches
            .iter()
            .filter(|(slot, count, st)| *count > 0 && (*st == 1 || (*st == 0 && *slot <= cur)))
            .map(|(slot, _, _)| *slot)
            .collect();
        println!(
            "[cadence #{tick}] slot={cur} batches={total} live_intake={live_intake:?} settle_eligible={settle_eligible:?}"
        );

        // (0) HLP — keep a live keeper maker-surface posted so a lone user order fills against it (the
        // autonomous market-maker). Refresh is due-gated (cheap on a steady tick). None ⇒ settle user-user.
        let hlp_surface: Option<(Pubkey, Pubkey)> = if hlp {
            ensure_maker_surface(relay, kp, market, epoch_seq, &mint, intake_window)
        } else {
            None
        };

        // (1) keep a live intake batch available for the UI.
        if live_intake.is_empty() {
            let new_slot = cur + intake_window;
            if signed(
                relay,
                kp,
                &format!("  cadence.open_perp_batch(intake @ {new_slot})"),
                relay.ix_open_perp_batch(&opener, market, new_slot),
            ) {
                println!("[cadence #{tick}] opened intake batch {new_slot} (window {intake_window} slots)");
            }
        }

        // (2) settle every matured batch + fold its fills. With a live HLP surface, settle via SinglePass
        // surface_count=1 (lone user orders fill against the maker); else user-user multishard.
        for slot in settle_eligible {
            match hlp_surface {
                Some((surface_pda, maker_ura)) => {
                    run_perp_surface_settle(
                        relay,
                        kp,
                        market,
                        slot,
                        epoch_seq,
                        &surface_pda,
                        &maker_ura,
                    );
                }
                None => {
                    if run_perp_multishard_settle(relay, kp, market, slot) {
                        run_perp_apply_fills(relay, kp, market, slot, epoch_seq);
                    }
                }
            }
        }

        if iters != 0 && tick >= iters {
            println!("[cadence] {iters} tick(s) done — stopping (bounded run)");
            return;
        }
        std::thread::sleep(std::time::Duration::from_secs(sleep_secs));
    }
}

/// ONE-OFF recovery: fold FILLED-but-unappliable orders (submitted by the frontend with a `Date.now()`
/// millisecond nonce, which the keeper's 0..128 nonce-recovery can't find) into positions. Brute-forces
/// the nonce OFFLINE by deriving the OrderPda over a `Date.now()` window anchored on the batch's block
/// time, then applies. Env: `SKEW_RECOVER_OWNER` (base58), `SKEW_RECOVER_SPEC` ("slot:blocktime,slot:blocktime,…"),
/// `SKEW_RECOVER_WINDOW_MS` (default 900000 = ±15min around blocktime). SIGNED (apply is permissionless).
fn run_perp_recover_apply(
    relay: &OnchainRelay,
    a_kp_opt: Option<&Keypair>,
    market: &[u8; 32],
    epoch_seq: u64,
) {
    let Some(kp) = a_kp_opt else {
        println!("RECOVER FATAL: needs SKEW_KEEPER_SIGN=1 + SKEW_KEEPER_KEYPAIR");
        return;
    };
    let caller = kp.pubkey();
    let mint = Pubkey::from_str(MARKET_MINT).expect("MARKET_MINT");
    let owner = match std::env::var("SKEW_RECOVER_OWNER").ok().and_then(|s| Pubkey::from_str(s.trim()).ok()) {
        Some(o) => o,
        None => {
            println!("RECOVER FATAL: set SKEW_RECOVER_OWNER=<base58>");
            return;
        }
    };
    let owner_bytes = owner.to_bytes();
    let spec = std::env::var("SKEW_RECOVER_SPEC").unwrap_or_default();
    let window_ms: u64 = std::env::var("SKEW_RECOVER_WINDOW_MS").ok().and_then(|s| s.parse().ok()).unwrap_or(900_000);
    println!("== RECOVER-APPLY owner={owner} epoch_seq={epoch_seq} window=±{window_ms}ms ==");
    for pair in spec.split(',').filter(|s| !s.trim().is_empty()) {
        let mut it = pair.split(':');
        let (Some(slot_s), Some(bt_s)) = (it.next(), it.next()) else {
            println!("  bad spec entry `{pair}` (want slot:blocktime)");
            continue;
        };
        let (Ok(slot), Ok(bt)) = (slot_s.trim().parse::<u64>(), bt_s.trim().parse::<u64>()) else {
            println!("  bad numbers in `{pair}`");
            continue;
        };
        // find the owner's FILLED order in this batch (its known OrderPda address is the match target).
        let (orders, _) = match relay.find_batch_orders(market, slot, DISCOVERY_MAX_ORDERS) {
            Ok(x) => x,
            Err(e) => {
                println!("  [{slot}] find_batch_orders ERR {e}");
                continue;
            }
        };
        let Some(o) = orders.iter().find(|o| o.owner == owner_bytes && o.filled_qty > 0) else {
            println!("  [{slot}] no FILLED order for owner (already applied / none)");
            continue;
        };
        let target = o.order;
        // brute-force the ms nonce around blocktime (submit ran shortly BEFORE the batch slot).
        let center = bt.saturating_mul(1000);
        let lo = center.saturating_sub(window_ms);
        let hi = center.saturating_add(window_ms);
        println!("  [{slot}] scanning nonce [{lo},{hi}] for {target} (filled={})…", o.filled_qty);
        let mut found: Option<u64> = None;
        let mut n = lo;
        while n <= hi {
            if relay.order_pda(market, slot, &owner_bytes, n) == target {
                found = Some(n);
                break;
            }
            n += 1;
        }
        match found {
            Some(nonce) => {
                println!("  [{slot}] ✓ recovered nonce={nonce} — applying");
                let d = ApplyPerpFillDescriptor {
                    market_id: *market,
                    settlement_mint: mint.to_bytes(),
                    owner: owner_bytes,
                    batch_slot: slot,
                    epoch_seq,
                    nonce,
                };
                signed(relay, kp, &format!("  apply_perp_fill(recovered {slot})"), relay.ix_apply_perp_fill(&caller, &d));
            }
            None => println!("  [{slot}] ✗ nonce NOT in window (widen SKEW_RECOVER_WINDOW_MS / clock skew)"),
        }
    }
    let after = read_signed_qty(relay, market, &owner);
    println!("== RECOVER-APPLY done — owner signed_qty now = {after:?} ==");
}

fn main() {
    let Some(relay) = OnchainRelay::from_env() else {
        eprintln!("FATAL: SKEW_RPC_URL unset — the keeper needs a devnet RPC. Set SKEW_RPC_URL.");
        std::process::exit(2);
    };
    let market_label =
        std::env::var("SKEW_KEEPER_MARKET").unwrap_or_else(|_| DEFAULT_MARKET.into());
    let market = market_id_from_str(&market_label).expect("market label <= 32 bytes");
    let caller_str = std::env::var("SKEW_KEEPER_CALLER").unwrap_or_else(|_| DEFAULT_CALLER.into());
    let caller = Pubkey::from_str(caller_str.trim()).expect("SKEW_KEEPER_CALLER must be a pubkey");
    let sign = env_bool("SKEW_KEEPER_SIGN");
    let keypair = std::env::var("SKEW_KEEPER_KEYPAIR").ok().map(|p| {
        read_keypair_file(&p).unwrap_or_else(|e| panic!("read keeper keypair `{p}`: {e}"))
    });

    println!(
        "== skew-keeper P3 cycle — program={} market={:?} caller={} mode={} ==",
        relay.program_id(),
        market_label,
        caller,
        if sign { "SIGNED-SEND" } else { "SIMULATE" }
    );

    // Active epoch_seq = perp_market.risk_epoch_seq (body@128 ⇒ account@136) − 1. The market exposes
    // only the NEXT-to-assign seq; the live epoch is one below (grounded: risk_epoch_seq=1 ⇒ epoch 0).
    let epoch_seq = match relay.fetch_account(&relay.perp_market_pda(&market)) {
        Ok(d) if d.len() >= 144 => {
            let next = u64::from_le_bytes(d[136..144].try_into().unwrap());
            let active = next.saturating_sub(1);
            println!("perp_market.risk_epoch_seq(next)={next} ⇒ active epoch_seq={active}");
            active
        }
        Ok(d) => {
            eprintln!(
                "WARN perp_market len {} < 144 — defaulting epoch_seq=0",
                d.len()
            );
            0
        }
        Err(e) => {
            eprintln!("WARN perp_market read failed ({e}) — defaulting epoch_seq=0");
            0
        }
    };

    // ── PERP E2E MODE (SKEW_KEEPER_PERP_E2E=1) — the funded 2-party signed CROWN-JEWEL trade. Runs the
    // real signed lifecycle (fund B → open → submit×2 → wait → close → settle → apply×2 → read positions)
    // and RETURNS (skips the liveness cycle). Party A = the keeper keypair (4nANvajB); party B = a 2nd
    // funded trader (SKEW_PERP_E2E_B_KEYPAIR, default skew-lister.json).
    if env_bool("SKEW_KEEPER_PERP_E2E") {
        run_perp_e2e(&relay, keypair.as_ref(), &market, epoch_seq);
        return;
    }

    // ── SURFACE E2E MODE (SKEW_KEEPER_PERP_SURFACE_E2E=1) — the autonomous maker HLP proof: a keeper-posted
    // ASK surface FILLS a lone user Bid (no user counterparty). Maker = the keeper key (4nANvajB); user =
    // SKEW_PERP_E2E_B_KEYPAIR. Runs the full signed lifecycle (post surface → open → user Bid → close →
    // settle SinglePass surface_count=1 → apply_perp_fill + apply_surface_fill → read positions) + RETURNS.
    if env_bool("SKEW_KEEPER_PERP_SURFACE_E2E") {
        run_perp_surface_e2e(&relay, keypair.as_ref(), &market, epoch_seq);
        return;
    }

    // ── RECOVER-APPLY MODE (SKEW_KEEPER_RECOVER_APPLY=1) — one-off: fold frontend Date.now()-nonce
    // FILLED orders into positions by brute-forcing the nonce (offline) then applying. See fn docstring.
    if env_bool("SKEW_KEEPER_RECOVER_APPLY") {
        run_perp_recover_apply(&relay, keypair.as_ref(), &market, epoch_seq);
        return;
    }

    // ── PERP MARKET CADENCE MODE (SKEW_KEEPER_PERP_CADENCE=1) — the continuous "keeper opens intake batches"
    // loop the frontend waits on: keep a LIVE intake batch open (the UI's findOpenPerpBatch target) + drive
    // every matured batch to Settled + fold fills, every `SKEW_PERP_CADENCE_SLEEP`s. This is what makes a UI
    // perp trade land + auto-settle. SIGNED-only. Env: SKEW_PERP_INTAKE_WINDOW (slots the intake batch stays
    // open, default 150 ≈ 60s) · SKEW_PERP_OPEN_MARGIN (open a fresh one when the soonest live batch has <
    // this many slots left, default 40) · SKEW_PERP_CADENCE_SLEEP (default 20s) · SKEW_PERP_CADENCE_ITERS
    // (0 = run forever [the deployed service], N = bounded [a demo]).
    if env_bool("SKEW_KEEPER_PERP_CADENCE") {
        let Some(kp) = keypair.as_ref() else {
            println!(
                "PERP-CADENCE FATAL: needs SKEW_KEEPER_SIGN=1 + SKEW_KEEPER_KEYPAIR (the 4nANvajB authority)"
            );
            return;
        };
        let envu = |k: &str, d: u64| -> u64 {
            std::env::var(k)
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(d)
        };
        run_perp_market_cadence(
            &relay,
            kp,
            &market,
            epoch_seq,
            envu("SKEW_PERP_INTAKE_WINDOW", 150),
            envu("SKEW_PERP_OPEN_MARGIN", 40),
            envu("SKEW_PERP_CADENCE_SLEEP", 20),
            envu("SKEW_PERP_CADENCE_ITERS", 0),
            env_bool("SKEW_PERP_HLP"), // ON ⇒ keeper maker-surface fills lone user orders (autonomous HLP)
        );
        return;
    }

    // ── PERP MULTISHARD SETTLE+APPLY MODE (SKEW_KEEPER_PERP_MULTISHARD=1) — drive Closed batches to Settled
    // via Ingest→Clear→Fill shards, then FOLD each fill into positions via apply_perp_fill, then RETURN (skips
    // the liveness cycle). ★ SIGNED-only (the sharded phases are PERMISSIONED to the keeper authority
    // 4nANvajB). `SKEW_PERP_BATCH_SLOT=<n>` targets ONE batch; otherwise the keeper discovers + drives every
    // Closed batch. `SKEW_KEEPER_PERP_SETTLE_ONLY=1` stops after Settled (skips the apply fan-out).
    // ★ The 43B multishard `settle_perp_batch_lc` handler IS LIVE on BD4DSsED (43B cutover done 2026-07-02,
    //   byte-verified + on-chain Ingest→Clear→Fill proven N=2/N=14). ★ SCOPE = user-user (`surface_count == 0`) batches:
    //   the sharded phases send surface_count=0, so a maker-surface batch settles user-user-only (a valid,
    //   no-fund-loss settle — makers release reserve via 0x0080; the full-surface multishard is a follow-on).
    // ★ RESUMABLE: any shard whose confirm-poll 429s aborts this run (the re-send hits the on-chain ascending
    //   gate), but the NEXT run re-syncs off the on-chain high-water + counters and continues — no state is
    //   lost and no batch bricks (fail-closed by design). apply is idempotent (skips already-Claimed orders).
    if env_bool("SKEW_KEEPER_PERP_MULTISHARD") {
        let Some(kp) = keypair.as_ref() else {
            println!(
                "PERP-MULTISHARD FATAL: needs SKEW_KEEPER_SIGN=1 + SKEW_KEEPER_KEYPAIR (the 4nANvajB shard authority)"
            );
            return;
        };
        let settle_only = env_bool("SKEW_KEEPER_PERP_SETTLE_ONLY");
        match std::env::var("SKEW_PERP_BATCH_SLOT")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            Some(slot) => {
                let settled = run_perp_multishard_settle(&relay, kp, &market, slot);
                if settled && !settle_only {
                    run_perp_apply_fills(&relay, kp, &market, slot, epoch_seq);
                }
            }
            None => run_perp_multishard_discover(&relay, kp, &market, epoch_seq, settle_only),
        }
        return;
    }

    // Leg 1 — validate_reference_snapshot: a passing observation (live policy is wide-open; the only
    // binding floor is divisor ≥ 1), observed_slot = the live slot.
    let observed_slot = relay.current_slot().unwrap_or(0);
    let obs = ValidateObservation {
        market_id: market,
        source_id: 1,
        observed_slot,
        numerator_atoms: 1_000_000,
        divisor_atoms: 1,
        confidence_bps: 0,
        bid_ask_spread_bps: 0,
        exponent: 0,
        source_payload_hash: [0x55; 32],
    };
    run_leg(
        &relay,
        &caller,
        sign,
        keypair.as_ref(),
        "validate_reference_snapshot(0x64)",
        relay.ix_validate_reference_snapshot(&caller, &obs),
    );

    // Leg 2 — advance_funding_epoch: advances the funding index (devnet max_rate=0 ⇒ +0; machinery
    // runs, last_snapshot_slot advances). Predict SUCCESS at the live epoch.
    run_leg(
        &relay,
        &caller,
        sign,
        keypair.as_ref(),
        "advance_funding_epoch(0x6D)",
        relay.ix_advance_funding_epoch(&caller, &market, epoch_seq),
    );

    // Leg 3 — settle_piecewise_contract: the crankless option settle. Default target = the live
    // (already-Settled) CFapve ⇒ a DISPATCH proof: the program parses disc 0x88, dispatches into
    // SettlePiecewiseContract, and validates accounts — the synthetic party ATA does not exist on
    // devnet, so it honestly reverts (AccountNotInitialized) before the status gate. A REAL settle
    // needs a fresh matured contract (owner-formed) + its real legs/token accounts (owner-run).
    let cid = std::env::var("SKEW_KEEPER_SETTLE_CONTRACT")
        .map(|s| hex32(s.trim()))
        .unwrap_or_else(|_| hex32(CFAPVE_CONTRACT_ID_HEX));
    let mint = Pubkey::new_from_array(hex32(CFAPVE_MINT_HEX));
    let party = Pubkey::new_from_array(hex32(CFAPVE_PARTY_HEX));
    let ata = associated_token_address(&party, &mint);
    let settle_desc = SettlePiecewiseDescriptor {
        contract_id: cid,
        leg_long: empty_leg(),
        leg_short: empty_leg(),
        declared_b_long: 0,
        declared_b_short: 0,
        settlement_reference: 0,
    };
    run_leg(
        &relay,
        &caller,
        sign,
        keypair.as_ref(),
        "settle_piecewise_contract(0x88)",
        relay.ix_settle_piecewise_contract(&caller, &settle_desc, &ata, &ata),
    );

    // Leg 4 — settle_account_funding: completes the funding loop after advance_funding_epoch (lazy
    // per-account settle of the funding owed/received). All accounts exist on devnet; the
    // perp_funding_pool is init_if_needed on the market's first settle. Predict SUCCESS.
    let market_mint = Pubkey::from_str(MARKET_MINT).expect("MARKET_MINT pubkey");
    let funding_desc = SettleAccountFundingDescriptor {
        market_id: market,
        settlement_mint: market_mint.to_bytes(),
        owner: caller.to_bytes(),
        epoch_seq,
    };
    run_leg(
        &relay,
        &caller,
        sign,
        keypair.as_ref(),
        "settle_account_funding(0x72)",
        relay.ix_settle_account_funding(&caller, &funding_desc),
    );

    // Leg 5 — settle_batch_contract: the forward/affine settle. Default target = the live Pending
    // forward AqThp (settlement_receipt absent ⇒ the `init` succeeds and the program dispatches into
    // SettleBatchContract before an honest business gate). A real settle = a matured forward (owner-run).
    let fwd_cid = hex32(FWD_CONTRACT_ID_HEX);
    let fwd_tid = hex32(FWD_TEMPLATE_ID_HEX);
    let fwd_recv = associated_token_address(&caller, &market_mint);
    let batch_desc = SettleBatchDescriptor {
        contract_id: fwd_cid,
        settlement_price: 1_000_000,
        collar_lo: 0,
        collar_hi: 2_000_000,
        tick_tau: 1,
    };
    run_leg(
        &relay,
        &caller,
        sign,
        keypair.as_ref(),
        "settle_batch_contract(0x5A)",
        relay.ix_settle_batch_contract(&caller, &batch_desc, &fwd_tid, &fwd_recv, &market_mint),
    );

    // Leg 6/7 — PERP P1 Slice 1 dispatch proof: open_perp_batch(0x89) + close_perp_batch(0x8A) against
    // the market. batch_slot = a FUTURE slot (observed_slot + margin) so the batch_slot-not-in-past gate
    // passes; the sim reveals the dispatch (Anchor logs "Instruction: OpenPerpBatch") + the gate reached
    // (market Active + RollingPerp -> BatchStatePda init, else the honest business gate). This validates
    // the freshly-deployed 0x89/0x8A instructions actually dispatch on the live devnet program.
    let batch_slot = observed_slot.saturating_add(150);
    run_leg(
        &relay,
        &caller,
        sign,
        keypair.as_ref(),
        "open_perp_batch(0x89)",
        relay.ix_open_perp_batch(&caller, &market, batch_slot),
    );
    run_leg(
        &relay,
        &caller,
        sign,
        keypair.as_ref(),
        "close_perp_batch(0x8A)",
        relay.ix_close_perp_batch(&caller, &market, batch_slot),
    );

    // Leg 8 — submit_perp_order(0x71) dispatch proof. In sim (the sim'd open did not persist) the
    // batch_state is absent -> the honest "batch not created" gate, but the program still dispatches
    // (logs "Instruction: SubmitPerpOrder"). A real submit joins a signed-open batch within its window.
    // caller has a URA on devnet (the funding cohort found it) so the reservation path is reachable
    // once the batch exists; limit_tick 128 = mid-lattice.
    let submit_desc = SubmitPerpOrderDescriptor {
        market_id: market,
        settlement_mint: market_mint.to_bytes(),
        batch_slot,
        epoch_seq,
        nonce: 1,
        limit_tick: 128,
        qty: 1,
        side: 0, // long
        intent_flags: 0,
    };
    run_leg(
        &relay,
        &caller,
        sign,
        keypair.as_ref(),
        "submit_perp_order(0x71)",
        relay.ix_submit_perp_order(&caller, &submit_desc),
    );

    // Leg 9 — settle_perp_batch_lc(0x7E) dispatch proof (PERP crown-jewel settle). In sim the batch_state
    // (a signed open would create it) is absent ⇒ account validation fails AFTER the dispatch, but the
    // program logs "Instruction: SettlePerpBatchLc" ⇒ disc 0x7E dispatches on the freshly-deployed program.
    // surface_count = 0 (the 2-party user-user path ≡ settle_batch); no order/surface remaining in sim.
    run_leg(
        &relay,
        &caller,
        sign,
        keypair.as_ref(),
        "settle_perp_batch_lc(0x7E)",
        relay.ix_settle_perp_batch_lc(
            &caller,
            &market,
            batch_slot,
            SETTLE_PHASE_SINGLE_PASS,
            &[],
            &[],
        ),
    );

    // Leg 9b/c/d — S15 MULTISHARD phase dispatch proofs (Ingest/Clear/Fill). In sim the batch_state is
    // absent ⇒ validation fails at G1 AFTER dispatch; the "Instruction: SettlePerpBatchLc" log proves disc
    // 0x7E dispatches with each phase byte (@42) decoding. surface_count=0 (the sharded phases require it);
    // caller=4nANvajB == PERP_SETTLE_SHARD_AUTHORITY (so a SIGNED run would clear the permission gate). The
    // real Ingest→Clear→Fill loop over a large book is SKEW_KEEPER_PERP_MULTISHARD (signed).
    for (label, phase) in [
        ("settle_perp_batch_lc Ingest(0x7E ph0)", SETTLE_PHASE_INGEST),
        ("settle_perp_batch_lc Clear(0x7E ph1)", SETTLE_PHASE_CLEAR),
        ("settle_perp_batch_lc Fill(0x7E ph2)", SETTLE_PHASE_FILL),
    ] {
        run_leg(
            &relay,
            &caller,
            sign,
            keypair.as_ref(),
            label,
            relay.ix_settle_perp_batch_lc(&caller, &market, batch_slot, phase, &[], &[]),
        );
    }

    // Leg 10 — apply_perp_fill(0x6F) dispatch proof (PERP crown-jewel fold). In sim the OrderPda (a signed
    // submit + settle would create/Fill it) is absent ⇒ the honest OrderInvalid gate AFTER dispatch; the
    // "Instruction: ApplyPerpFill" log proves disc 0x6F dispatches. owner = caller (has a live URA +
    // position on devnet); nonce 1 mirrors the submit leg.
    let apply_desc = ApplyPerpFillDescriptor {
        market_id: market,
        settlement_mint: market_mint.to_bytes(),
        owner: caller.to_bytes(),
        batch_slot,
        epoch_seq,
        nonce: 1,
    };
    run_leg(
        &relay,
        &caller,
        sign,
        keypair.as_ref(),
        "apply_perp_fill(0x6F)",
        relay.ix_apply_perp_fill(&caller, &apply_desc),
    );

    // The cohort drive: discover work + process bounded (pagination), the keeper's real mode.
    run_cohort(
        &relay,
        &caller,
        &market,
        &market_mint,
        epoch_seq,
        sign,
        keypair.as_ref(),
    );

    println!("== keeper cycle complete ==");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> Pubkey {
        Pubkey::new_from_array([b; 32])
    }

    /// `unprocessed_tail` is the P2 multishard resume core: given the ascending settle book + the on-chain
    /// high-water key, it returns EXACTLY the orders a phase still needs (keys strictly greater). These
    /// cover the four resume states (fresh / partial / complete / between-keys) the Ingest + Fill loops
    /// rely on — a wrong split would re-send a processed order (→ on-chain OrdersNotAscending) or skip one.
    #[test]
    fn unprocessed_tail_resume_states() {
        let book = [key(1), key(2), key(3), key(4), key(5)]; // ascending (find_batch_orders sorts)

        // fresh batch: high-water == default [0;32] ⇒ the WHOLE book (every real PDA key > [0;32]).
        assert_eq!(unprocessed_tail(&book, &Pubkey::default()), &book[..]);

        // partial: high-water == an ingested key ⇒ the strict suffix after it.
        assert_eq!(unprocessed_tail(&book, &key(2)), &book[2..]); // {3,4,5}
        assert_eq!(unprocessed_tail(&book, &key(4)), &book[4..]); // {5}

        // complete: high-water == the last key ⇒ empty (nothing left; the loop sends no shard).
        assert_eq!(unprocessed_tail(&book, &key(5)), &[] as &[Pubkey]);

        // between-keys (a high-water not itself in the book, e.g. a stale/foreign value) ⇒ correct split.
        // Byte-lex order: [2,3,2,..,2] > key(2)=[2;32] (2nd byte 3>2) and < key(3)=[3;32] (1st byte 2<3).
        let mut hw = [2u8; 32];
        hw[1] = 3; // strictly between key(2) and key(3)
        assert_eq!(
            unprocessed_tail(&book, &Pubkey::new_from_array(hw)),
            &book[2..]
        );

        // empty book (order_count == 0) ⇒ empty tail regardless of high-water.
        assert_eq!(unprocessed_tail(&[], &Pubkey::default()), &[] as &[Pubkey]);
    }

    /// The tail chunks by `SHARD_CAP` into ascending, disjoint, covering slices — the Ingest/Fill shard
    /// plan. Each chunk's first key exceeds the prior chunk's last (globally ascending) ⇒ the on-chain
    /// high-water gate passes shard-to-shard.
    #[test]
    fn shard_chunking_is_ascending_and_covering() {
        let book: Vec<Pubkey> = (1u8..=100).map(key).collect();
        let tail = unprocessed_tail(&book, &Pubkey::default());
        let chunks: Vec<&[Pubkey]> = tail.chunks(SHARD_CAP).collect();
        assert_eq!(chunks.len(), 100_usize.div_ceil(SHARD_CAP)); // ⌈100/32⌉ = 4
                                                                 // covering: concatenated chunks == the tail.
        let flat: Vec<Pubkey> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
        assert_eq!(flat, tail);
        // each non-first chunk's first key > the prior chunk's last (ascending, disjoint).
        for w in chunks.windows(2) {
            assert!(w[1][0] > w[0][w[0].len() - 1]);
        }
        // every chunk within the per-shard cap.
        assert!(chunks.iter().all(|c| c.len() <= SHARD_CAP));
    }
}
