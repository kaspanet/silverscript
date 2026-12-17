//! Consume-on-last-read tests: roll-class final reads, the block-end drop
//! skip, region discipline (sibling arms decline, whole-lifetime-in-one-arm
//! fires), and the fault-forced verify fallback.

mod common;

use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::mass::units::SigopCount;
use kaspa_consensus_core::tx::{
    PopulatedTransaction, ScriptPublicKey, Transaction, TransactionInput, TransactionOutpoint, TransactionOutput, UtxoEntry,
};
use kaspa_txscript::caches::Cache;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::{EngineCtx, EngineFlags, TxScriptEngine};
use kaspa_txscript_errors::TxScriptError;
use silverscript_abi::ArtifactValue;
use silverscript_lang::compiler::CompileOptions;
use std::sync::Mutex;

fn compile(source: &str) -> Vec<u8> {
    let artifact = common::compile_contract(source, &[], CompileOptions::default()).expect("compile succeeds");
    common::bytecode(&artifact)
}

fn count_opcode(bytecode: &[u8], opcode: u8) -> usize {
    bytecode.iter().filter(|byte| **byte == opcode).count()
}

/// Runs `bytecode` as the spent UTXO script with the given sigscript.
fn execute_with_sigscript(bytecode: &[u8], sigscript: Vec<u8>) -> Result<(), TxScriptError> {
    let reused_values = SigHashReusedValuesUnsync::new();
    let sig_cache = Cache::new(128);
    let input = TransactionInput {
        previous_outpoint: TransactionOutpoint { transaction_id: Default::default(), index: 0 },
        signature_script: sigscript,
        sequence: 0,
        compute_commit: SigopCount(0).into(),
    };
    let tx_outputs =
        vec![TransactionOutput { value: 1000, script_public_key: ScriptPublicKey::new(0, bytecode.to_vec().into()), covenant: None }];
    let tx = Transaction::new(1, vec![input.clone()], tx_outputs, 0, Default::default(), 0, vec![]);
    let utxo_entry = UtxoEntry::new(1000, ScriptPublicKey::new(0, bytecode.to_vec().into()), 0, tx.is_coinbase(), None);
    let populated_tx = PopulatedTransaction::new(&tx, vec![utxo_entry.clone()]);
    let mut vm = TxScriptEngine::from_transaction_input(
        &populated_tx,
        &input,
        0,
        &utxo_entry,
        EngineCtx::new(&sig_cache).with_reused(&reused_values),
        EngineFlags::default(),
    );
    vm.execute()
}

fn run_entry(bytecode: &[u8], source: &str, args: &[ArtifactValue]) -> Result<(), TxScriptError> {
    let artifact = common::compile_contract(source, &[], CompileOptions::default()).expect("compile succeeds");
    let sigscript = common::encode_single_entry_sig_script(&artifact, args).expect("sigscript builds");
    execute_with_sigscript(bytecode, sigscript)
}

/// Serializes every fault-injection test against the other compiles in this
/// binary: the fault is delivered through a process-wide environment variable.
static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Compiles with the last-read plan-match fault armed, so the verify
/// fallback must decline and the body re-emits without consumption.
fn compile_faulted(source: &str) -> Vec<u8> {
    // SAFETY: guarded by ENV_LOCK so no other compile in this test binary
    // observes the faulted environment, and the wider test process performs
    // no other multithreaded environment access.
    unsafe {
        std::env::set_var("SILVERSCRIPT_DEBUG_FAULT_LAST_READ_PLAN_MISMATCH", "1");
    }
    let bytecode = compile(source);
    unsafe {
        std::env::remove_var("SILVERSCRIPT_DEBUG_FAULT_LAST_READ_PLAN_MISMATCH");
    }
    bytecode
}

const LAST_READ_FIRE: &str = r#"
    contract LastReadFire() {
        entry spend(int a) {
            int acc = 0;
            {
                int u = a + 1;
                int v = a + 2;
                acc = acc + u + v;
                acc = acc + u - v;
            }
            require(acc == 2 * a + 2);
            require(a < 10);
        }
    }
"#;

/// (a) A doubly-read let under a rebound survivor: the planned final reads
/// consume with roll-class ops (no pick at the final read site), the
/// block-end Nip/Rot+Drop cleanups for both bindings vanish, and the engine
/// still accepts the solving vector.
#[test]
fn last_read_consume_fires_roll_and_removes_block_end_cleanup() {
    let _guard = ENV_LOCK.lock().unwrap();
    let clean = compile(LAST_READ_FIRE);
    let faulted = compile_faulted(LAST_READ_FIRE);

    assert_eq!(count_opcode(&faulted, OpNip), 2, "sanity: the declined path drops u and v with a Nip each under acc");
    assert_eq!(count_opcode(&clean, OpNip), 0, "the block-end Nip for the consumed binding must be gone");
    assert!(
        count_opcode(&clean, OpRot) + count_opcode(&clean, OpSwap) + count_opcode(&clean, OpRoll) >= 2,
        "the final reads must emit roll-class ops"
    );
    assert_ne!(clean, faulted, "the last-read plan must change the bytecode");
    assert!(clean.len() < faulted.len(), "the shipped plan must strictly shrink the body ({} vs {})", clean.len(), faulted.len());

    // acc == 2*a + 2 and a < 10 hold exactly at a == 1.
    run_entry(&clean, LAST_READ_FIRE, &[1.into()]).expect("consume-on-last-read body accepts the solving vector");
    assert!(run_entry(&clean, LAST_READ_FIRE, &[20.into()]).is_err(), "consume-on-last-read body must still reject");
    // Determinism across the fixpoint loop.
    assert_eq!(clean, compile(LAST_READ_FIRE));
}

const REGION_SHARED: &str = r#"
    contract RegionShared() {
        entry spend(int a, int b) {
            int shared = a + b;
            if (a > b) {
                require(shared == a - b + 2 * b);
            } else {
                require(shared == b - a + 2 * a);
            }
        }
    }
"#;

/// (b, decline arm) A binding whose final access sits in a sibling if-arm
/// while its death drains at the root does NOT consume: consuming on one arm
/// only would break the join's model set equality, so it declines.
#[test]
fn sibling_arm_final_read_does_not_consume() {
    let _guard = ENV_LOCK.lock().unwrap();
    let clean = compile(REGION_SHARED);
    let faulted = compile_faulted(REGION_SHARED);

    assert_eq!(clean, faulted, "the region-disciplined body must not consume");

    // a=2, b=1: shared=3, then-arm requires a-b+2b = 3. Accepts.
    run_entry(&clean, REGION_SHARED, &[2.into(), 1.into()]).expect("region-disciplined body accepts");
}

const ARM_LOCAL_FIRE: &str = r#"
    contract ArmLocalFire() {
        entry spend(int a, int b) {
            if (a > b) {
                int t = a * 2;
                require(t == a + a);
                require(t < 1000);
            }
            require(a != b);
        }
    }
"#;

/// (b, fire arm) A binding whose whole lifetime (def, reads, block-end
/// death) sits inside one arm DOES consume.
#[test]
fn whole_lifetime_in_one_arm_consumes() {
    let _guard = ENV_LOCK.lock().unwrap();
    let clean = compile(ARM_LOCAL_FIRE);
    let faulted = compile_faulted(ARM_LOCAL_FIRE);

    assert_ne!(clean, faulted, "the arm-local lifetime must consume");
    assert!(clean.len() < faulted.len(), "the arm-local consume must strictly shrink the body");

    // a=2, b=1: t=4 == 2+2 and 4 < 1000. Accepts.
    run_entry(&clean, ARM_LOCAL_FIRE, &[2.into(), 1.into()]).expect("arm-local consume body accepts");
    assert!(run_entry(&clean, ARM_LOCAL_FIRE, &[1000.into(), 1.into()]).is_err(), "arm-local consume body must still reject");
}

const REBIND_DECLINES: &str = r#"
    contract RebindDeclinesLR() {
        entry spend(int a) {
            int w = a + 1;
            if (a > 0) {
                require(w == a + 1);
                w = w * 3;
            }
        }
    }
"#;

/// (c) Read-then-rebind declines: the rebind's consume roll is the
/// binding's final access (consume-on-rebind owns that shape), so no
/// consume fires; the parameter's own final read sits in the arm while its
/// death drains at the root, so it declines on region discipline too.
#[test]
fn read_then_rebind_declines_consume() {
    let _guard = ENV_LOCK.lock().unwrap();
    let clean = compile(REBIND_DECLINES);
    let faulted = compile_faulted(REBIND_DECLINES);

    assert_eq!(clean, faulted, "the rebound binding must not consume");

    // w == a + 1 holds for any a > 0; a=1 accepts.
    run_entry(&clean, REBIND_DECLINES, &[1.into()]).expect("rebind-declined body accepts");
}

/// (d) The fault-injection twin: a forced plan-match mismatch declines the
/// last-read plan; the fallback output must differ from the fired compile
/// and still accept the solving vector.
#[test]
fn last_read_plan_mismatch_falls_back_to_declined_output() {
    let _guard = ENV_LOCK.lock().unwrap();
    let faulted = compile_faulted(LAST_READ_FIRE);
    drop(_guard);

    let clean = compile(LAST_READ_FIRE);
    assert_ne!(faulted, clean, "the faulted compile must decline rather than ship the mismatching plan");
    assert!(faulted.len() > clean.len(), "the declined output must lack the consume savings");
    run_entry(&faulted, LAST_READ_FIRE, &[1.into()]).expect("fallback bytecode accepts the solving vector");
}

const NO_CANDIDATES: &str = r#"
    contract NoCandidatesLR() {
        entry spend(int a, int b) {
            if (a > b) {
                int u = a + b;
                u = u + 1;
                u = u + 1;
            }
        }
    }
"#;

/// (e) A body where no binding qualifies (the local's final access is the
/// last rebind's consume roll, the parameters' final reads sit in the arm
/// while their deaths drain at the root) attaches no plan. This is the ship
/// gate's declined edge as reachable in practice: with the corrected
/// roll-cost arithmetic every structurally eligible conversion saves >= 1B,
/// so a byte-growth decline needs a reshape the plan-match verify already
/// catches; the empty-plan path is the observable all-or-nothing decline.
#[test]
fn body_without_candidates_emits_exact_base_output() {
    let _guard = ENV_LOCK.lock().unwrap();
    let clean = compile(NO_CANDIDATES);
    let faulted = compile_faulted(NO_CANDIDATES);

    assert_eq!(clean, faulted, "no plan may attach");

    // No requirements beyond the branch shape: any pair accepts.
    run_entry(&clean, NO_CANDIDATES, &[3.into(), 1.into()]).expect("plan-free body accepts");
}

const FLIP_TRANSPOSE: &str = r#"
    contract FlipTranspose() {
        entry spend(int a) {
            int x = a + 1;
            int q = a + 2;
            int y = a + 3;
            int z = a + 4;
            require(z != a);
            require(x + y == 2 * a + 4);
            require(a < 5);
        }
    }
"#;

/// (f) Consuming z shallows y across the operand-scheduling depth-1
/// boundary, so the `4 + y` flip decision changes between the planning and
/// verified replays and the two operand reads transpose. The plan-match
/// comparison is a sorted multiset over (binding, kind) — a pure operand
/// transposition with intact per-binding counts must still ship.
#[test]
fn operand_transposition_from_flip_reshape_still_ships() {
    let _guard = ENV_LOCK.lock().unwrap();
    let clean = compile(FLIP_TRANSPOSE);
    let faulted = compile_faulted(FLIP_TRANSPOSE);

    assert_ne!(clean, faulted, "the transposed plan must ship, not decline");
    assert!(clean.len() < faulted.len(), "the shipped plan must strictly shrink the body");

    // 4 + y == a + 6 holds identically for every a; a < 5 rejects a = 5.
    run_entry(&clean, FLIP_TRANSPOSE, &[1.into()]).expect("transposition body accepts the solving vector");
    assert!(run_entry(&clean, FLIP_TRANSPOSE, &[5.into()]).is_err(), "transposition body must still reject");
    assert_eq!(clean, compile(FLIP_TRANSPOSE), "determinism across the fixpoint loop");
}

const LANE_MASS: &str = r#"
    contract LaneMass() {
        entry spend(int a) {
            int acc = 0;
            for (i, 0, 3, 3) {
                int u = a + i;
                int v = a * i;
                acc = acc + u + v;
            }
            require(acc == (a + 0) + (a * 0) + (a + 1) + (a * 1) + (a + 2) + (a * 2));
        }
    }
"#;

/// (g) A constant-bound loop lowers to root-region Blocks,
/// so `u` and `v` live three disjoint same-region lifetimes (one Def per
/// unrolled iteration). Per-lifetime qualification consumes each lifetime's
/// final read and skips each lifetime's block-end drop; the name-keyed
/// single-Def guard used to decline all of them.
#[test]
fn multi_def_lane_locals_consume_per_lifetime() {
    let _guard = ENV_LOCK.lock().unwrap();
    let clean = compile(LANE_MASS);
    let faulted = compile_faulted(LANE_MASS);

    assert_ne!(clean, faulted, "the per-lifetime plan must ship, not decline");
    assert!(clean.len() < faulted.len(), "the per-lifetime plan must strictly shrink the body");
    // Each iteration drops u and v with a Nip under the rebound acc; all six
    // lane deaths must vanish when every lifetime consumes.
    assert_eq!(count_opcode(&faulted, OpNip), 9, "sanity: the declined path Nips all lane deaths (u, v, i per iteration)");
    assert_eq!(count_opcode(&clean, OpNip), 0, "every lane lifetime's block-end drop must be skipped");

    // The identity holds for every a.
    run_entry(&clean, LANE_MASS, &[4.into()]).expect("lane-mass body accepts");
    assert_eq!(clean, compile(LANE_MASS), "determinism across the fixpoint loop");
}
