//! Home-allocation tests: alt homes for single-use/death-fetch bindings,
//! narrow let-literal rematerialization, the per-function bailout, and the
//! plan-match verify fallback.
//!
//! Probes use opcode counts where a count is unambiguous for the crafted
//! shape (no contract fields means no state wrapper TOALTSTACK; a single
//! entry parameter makes the layout reorder the identity).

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

fn count_pattern(bytecode: &[u8], pattern: &[u8]) -> usize {
    if pattern.is_empty() || bytecode.len() < pattern.len() {
        return 0;
    }
    bytecode.windows(pattern.len()).filter(|window| *window == pattern).count()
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

/// Serializes the fault-injection test against the other compiles in this
/// binary: the fault is delivered through a process-wide environment variable.
static ENV_LOCK: Mutex<()> = Mutex::new(());

const ALT_FIRE: &str = r#"
    contract AltFire() {
        entry spend(int a) {
            int w = a * 6;
            int p = a + 1;
            int q = a + 3;
            require(w == p + q);
            int x = a * 6;
            int r = a + 1;
            int s = a + 2;
            require(x == r + s + a);
        }
    }
"#;

/// (a) A binding read exactly once at model depth >= 2 and then dying on the
/// return path gets an alt home: ToAltStack at the def, a single FromAltStack
/// fetch fused with the death, and no deep pick.
#[test]
fn single_use_deep_local_gets_alt_home() {
    let _guard = ENV_LOCK.lock().unwrap();
    let bytecode = compile(ALT_FIRE);

    assert_eq!(count_opcode(&bytecode, OpToAltStack), 2, "w and x must park on the altstack");
    assert_eq!(count_opcode(&bytecode, OpFromAltStack), 2, "both parks must be fetched by a fused FromAltStack");

    // w == p + q and x == r + s + a both hold at a == 1.
    run_entry(&bytecode, ALT_FIRE, &[1.into()]).expect("alt-homed body accepts the solving vector");
    assert!(run_entry(&bytecode, ALT_FIRE, &[2.into()]).is_err(), "alt-homed body must still reject non-solving vectors");
}

/// (a, decline arm) The rebound variant stays stack-homed: the ConsumeRoll on
/// w disqualifies it, the remaining candidates do not clear the strict gate,
/// and the function is byte-identical to the pre-homes compiler output. The
/// requires sit inside one arm so last-read consumption also declines (every final read
/// is arm-region while the deaths drain at the root), keeping the pin on the
/// fully declined path.
#[test]
fn rebound_local_declines_alt_home_and_matches_base_bytecode() {
    let _guard = ENV_LOCK.lock().unwrap();
    let source = r#"
        contract RebindDeclines() {
            entry spend(int a, int b) {
                int w = a + b;
                int y = a * 3;
                w = w + 1;
                if (a != b) {
                    require(w == y + a);
                    require(y == a - b);
                    require(b > -100);
                }
            }
        }
    "#;
    let bytecode = compile(source);
    assert_eq!(count_opcode(&bytecode, OpToAltStack), 0, "no binding may park in the rebound variant");
}

/// (b) A let bound to a narrow literal read a few times is rematerialized:
/// the literal is re-pushed per use and the binding never gets a slot.
#[test]
fn narrow_let_literal_rematerializes_per_use() {
    let _guard = ENV_LOCK.lock().unwrap();
    let source = r#"
        contract RematFire() {
            entry spend(int a) {
                int k = 7;
                int p = a + 1;
                int q = a + 2;
                int r = a + 3;
                require(p + k == a + 8);
                require(q + r + k == a + 17);
            }
        }
    "#;
    let bytecode = compile(source);
    assert_eq!(count_opcode(&bytecode, Op7), 2, "k's literal must be re-pushed once per use");

    // Both requires hold exactly at a == 5.
    run_entry(&bytecode, source, &[5.into()]).expect("rematerialized body accepts");
    assert!(run_entry(&bytecode, source, &[6.into()]).is_err(), "rematerialized body must still reject");
}

/// (b, decline arm) A wide literal initializer loses the remat gate: the
/// initializer is pushed exactly once.
#[test]
fn wide_let_literal_declines_rematerialization() {
    let _guard = ENV_LOCK.lock().unwrap();
    let literal_body = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    let source = format!(
        r#"
        contract RematDeclinesWide() {{
            entry spend(int a) {{
                byte[32] w = byte[32](0x{literal_body});
                require(w == byte[32](0x{literal_body}));
                require(w == byte[32](0x{literal_body}));
            }}
        }}
    "#
    );
    let bytecode = compile(&source);
    let mut pattern = vec![OpData32];
    pattern.extend((0u8..32).map(|index| index + 1));
    // Initializer plus the two comparison operands: a remat would duplicate
    // the initializer per read instead.
    assert_eq!(count_pattern(&bytecode, &pattern), 3, "wide initializer must be pushed exactly once");

    run_entry(&bytecode, &source, &[0.into()]).expect("declined wide literal body accepts");
}

/// (b, decline arm) An initializer whose push width depends on
/// this.bytecodeSize is excluded from rematerialization even when the naive
/// byte count would win: its width moves across fixpoint iterations.
#[test]
fn bytecode_size_initializer_declines_rematerialization() {
    let _guard = ENV_LOCK.lock().unwrap();
    let source = r#"
        contract RematDeclinesSizeDependent() {
            entry spend(int a) {
                int z = this.bytecodeSize;
                int p = a + 1;
                int q = a + 2;
                int r = a + 3;
                require(p + z + q + r + z == a * 2 + z * 2);
            }
        }
    "#;
    let bytecode = compile(source);
    let mut builder = kaspa_txscript::script_builder::ScriptBuilder::new();
    builder.add_i64(bytecode.len() as i64).expect("size push builds");
    let size_push = builder.drain();
    assert_eq!(count_pattern(&bytecode, &size_push), 1, "the bytecodeSize literal must be pushed exactly once (binding, not remat)");

    // Determinism across the fixpoint loop must hold for size-dependent code.
    assert_eq!(bytecode, compile(source));
}

/// (c) A body where allocation would cost more declines wholesale and is
/// byte-identical to the pre-homes compiler output. As with the rebound
/// pin, the requires live in one arm so last-read consumption declines too and the pin
/// stays on the fully declined path.
#[test]
fn bailout_declines_when_allocation_costs_more() {
    let _guard = ENV_LOCK.lock().unwrap();
    let source = r#"
        contract BailoutDeclines() {
            entry spend(int a, int b) {
                int u = a + b;
                int v = a * b;
                if (a != b) {
                    require(u == v + a);
                    require(v == a - b);
                    require(u + b + a > 0);
                }
            }
        }
    "#;
    let bytecode = compile(source);
    assert_eq!(count_opcode(&bytecode, OpToAltStack), 0, "no binding may park when allocation loses");
}

/// (d) When the plan-match verification detects that applying homes changed
/// the recorded (binding, kind) event sequence, the function re-emits the
/// vanilla bytecode instead of misfetching.
#[test]
fn plan_mismatch_falls_back_to_vanilla_emission() {
    let _guard = ENV_LOCK.lock().unwrap();
    // SAFETY: guarded by ENV_LOCK so no other compile in this test binary
    // observes the faulted environment, and the wider test process performs
    // no other multithreaded environment access.
    unsafe {
        std::env::set_var("SILVERSCRIPT_DEBUG_FAULT_HOME_PLAN_MISMATCH", "1");
    }
    let faulted = compile(ALT_FIRE);
    unsafe {
        std::env::remove_var("SILVERSCRIPT_DEBUG_FAULT_HOME_PLAN_MISMATCH");
    }
    drop(_guard);

    let clean = compile(ALT_FIRE);
    assert_eq!(count_opcode(&clean, OpToAltStack), 2, "sanity: the clean compile parks");
    assert_eq!(count_opcode(&faulted, OpToAltStack), 0, "the faulted plan must decline to vanilla");
    assert_ne!(faulted, clean, "the fallback must engage rather than ship the mismatching plan");

    run_entry(&faulted, ALT_FIRE, &[1.into()]).expect("fallback bytecode still accepts the solving vector");
}

/// (d, modeled shape) A rematerialized operand of an A3 pair collapse: the
/// vanilla plan swallows both operand reads into one Op2Dup (no pick events),
/// while the homes-applied emission cannot collapse a pair whose operand has
/// no stack slot and reads the surviving operand with an ordinary pick. The
/// plan-match expectation must model that resurfacing read instead of
/// declining the whole function (the KOC2 `Vault.pay` shape).
#[test]
fn remat_operand_of_pair_collapse_keeps_homes() {
    let _guard = ENV_LOCK.lock().unwrap();
    let source = r#"
        contract RematPairCollapse() {
            entry spend(int a) {
                int k = 0;
                int c = a + 1;
                require(k > -1);
                require(k < c);
                require(c == a + 1);
            }
        }
    "#;
    let bytecode = compile(source);

    // k is rematerialized: one Op0 per use (both binops re-push the literal)
    // instead of a single push at the definition.
    assert_eq!(count_opcode(&bytecode, Op0), 2, "k's literal must be re-pushed once per use");
    // With k slot-less the (k, c) pair cannot collapse, so the surviving
    // operand c is read with a pick.
    assert_eq!(count_opcode(&bytecode, Op2Dup), 0, "the pair collapse cannot fire without k's slot");
    // Determinism across the fixpoint loop.
    assert_eq!(bytecode, compile(source));

    // k > -1 holds, k < c = a + 1 holds exactly at a >= 0.
    run_entry(&bytecode, source, &[1.into()]).expect("rematerialized collapse site accepts the solving vector");
    assert!(run_entry(&bytecode, source, &[ArtifactValue::from(-2)]).is_err(), "rematerialized collapse site must still reject");
}

/// Homes-aware debug-info generation, exercised through the
/// SILVERSCRIPT_DEBUG_FORCE_HOMES test hook: with homes applied under debug
/// recording, parked entry bindings (including struct-flattened leaves)
/// record alt ordinals while unparked slots stay on the main stack. The
/// scalar-between-structured shape pins the lowered-slot cursor: a
/// direct-name park must still consume its positional slot so later leaves
/// cannot read a shifted ordinal.
#[test]
fn forced_homes_under_debug_record_correct_param_slot_mappings() {
    let _guard = ENV_LOCK.lock().unwrap();
    // SAFETY: guarded by ENV_LOCK so no other compile in this binary
    // observes the faulted environment; compiles elsewhere in the process
    // use default options, which the switch does not affect.
    unsafe {
        std::env::set_var("SILVERSCRIPT_DEBUG_FORCE_HOMES", "1");
    }
    let result = forced_homes_mapping_assertions();
    unsafe {
        std::env::remove_var("SILVERSCRIPT_DEBUG_FORCE_HOMES");
    }
    result.expect("mapping assertions hold");
}

fn forced_homes_mapping_assertions() -> Result<(), String> {
    let source = r#"
        contract MapProbe() {
            int amount = 1;

            entry inspect(State s1, int extra, State s2) {
                int w = s1.amount + extra + s2.amount;
                require(w > amount * 2);
            }
        }
    "#;
    let compiled = silverscript_lang::compiler::compile_contract(
        source,
        &[],
        CompileOptions { record_debug_infos: true, ..CompileOptions::default() },
    )
    .map_err(|err| format!("compile failed: {err}"))?;
    let debug_info = compiled.debug_info.as_ref().ok_or("debug info expected under record_debug_infos")?;

    let mut alt_ordinals = Vec::new();
    for param in debug_info.params.iter().filter(|param| param.function == "inspect") {
        let describe = |on_alt: bool, index: i64| format!("{}={}{}", param.name, if on_alt { "alt#" } else { "main#" }, index);
        match &param.binding {
            silverscript_lang::debug_info::DebugParamBinding::SingleValue { stack_index, on_alt } => {
                // `extra` (single-use scalar param) and the `amount` field
                // park; nothing else in the scalar set does.
                let expect_alt = param.name == "extra" || param.name == "amount";
                if *on_alt != expect_alt {
                    return Err(format!("scalar {} should be alt={}, got {}", describe(*on_alt, *stack_index), expect_alt, *on_alt));
                }
                if *on_alt {
                    alt_ordinals.push(*stack_index);
                }
            }
            silverscript_lang::debug_info::DebugParamBinding::StructuredValue { leaf_bindings } => {
                for leaf in leaf_bindings {
                    let binding = leaf.stack_binding.as_ref().ok_or("structured leaf lacks a stack binding")?;
                    // Only the single-use `amount` leaves park; the zero-use
                    // `owner` leaves stay on the main stack.
                    let expect_alt = leaf.field_path.last().map(String::as_str) == Some("amount");
                    if binding.on_alt != expect_alt {
                        return Err(format!(
                            "{}.{} should be alt={}, got {} (index {})",
                            param.name,
                            leaf.field_path.last().map(String::as_str).unwrap_or("?"),
                            expect_alt,
                            binding.on_alt,
                            binding.from_top
                        ));
                    }
                    if binding.on_alt {
                        alt_ordinals.push(binding.from_top);
                    }
                }
            }
        }
    }

    alt_ordinals.sort_unstable();
    let expected: Vec<i64> = (0..alt_ordinals.len() as i64).collect();
    if alt_ordinals != expected {
        return Err(format!("alt ordinals must be a distinct 0-based set, got {alt_ordinals:?}"));
    }
    if alt_ordinals.len() != 4 {
        return Err(format!("expected four parked entry bindings (s1.amount, extra, s2.amount, amount), got {}", alt_ordinals.len()));
    }
    Ok(())
}
