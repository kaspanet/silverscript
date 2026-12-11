//! Consume-on-last-read over the binding timeline.
//!
//! Runs once per contract, after home allocation and outside the fixpoint
//! loop. Per entrypoint body:
//!
//! 1. replay with the layout target and verified homes applied, producing
//!    the planning tape and the without-plan bytecode length;
//! 2. qualify lifetimes: the final access must be a plain pick, the
//!    def/read/death trio must share one branch region, the binding must
//!    be single-Def, and it must be neither alt-homed nor rematerialized
//!    (those produce no main-model pick the roll could replace);
//! 3. order by measured saving (final pick bytes + death bytes - roll
//!    cost); every structurally eligible conversion saves at least 1B;
//! 4. replay with the plan attached: the multiset of (binding, kind)
//!    events must match the expectation and the body must be strictly
//!    shorter, else decline to the without-plan path.
//!
//! The shipped plan is the verified one, never the greedy candidate. All
//! inputs are width-independent, so the decision cannot oscillate. Debug
//! switches: `SILVERSCRIPT_DEBUG_FAULT_LAST_READ_PLAN_MISMATCH` (force the
//! fallback), `SILVERSCRIPT_DEBUG_LAST_READ_STATS` (fire/decline table).
//! Debug recording opts out through the same gate as homes: a consumed
//! value vanishes at its final read, which mid-session debugger snapshots
//! cannot describe.

use std::collections::HashSet;
use std::rc::Rc;

use indexmap::IndexMap;

use super::home_allocation::FunctionHomes;
use super::layout_planning::{
    EntryLayoutPlan, LayoutDirective, LayoutEvent, LayoutEventKind, LayoutRecorderHandle, consume_roll_cost,
};
use super::*;

/// Name-level consume plan, shared with the `StackBindings` choke point.
/// Qualification is per LIFETIME (one Def..Death span per name), so the
/// plan carries one spec per (binding, def-ordinal) with the
/// specs of each name contiguous and ordered by ordinal.
#[derive(Debug, Clone, Default)]
pub(in crate::compiler) struct LastReadDecisions {
    pub(in crate::compiler) consumes: Vec<LastReadSpec>,
}

#[derive(Debug, Clone)]
pub(in crate::compiler) struct LastReadSpec {
    pub(in crate::compiler) binding: String,
    /// 0-based ordinal of this lifetime among the binding's Def events.
    pub(in crate::compiler) def_ordinal: usize,
    /// ReadPick events on this binding inside the lifetime's tape window;
    /// the consume fires at the last one.
    pub(in crate::compiler) total_reads: usize,
    /// Entry bindings never re-enter the model after the plan attaches, so
    /// their ordinal-0 lifetime is seeded at attach time instead of at an
    /// `insert_binding` reseed.
    pub(in crate::compiler) entry: bool,
}

/// One qualified candidate awaiting greedy pricing.
struct Candidate {
    spec: LastReadSpec,
    saving: i64,
    birth: usize,
}

/// One (name, def-ordinal) lifetime sliced out of the planning tape: opened
/// at a Def, closed at the next Def of the same name or the tape end.
struct Lifetime {
    name: String,
    def_ordinal: usize,
    def_index: usize,
    def_region: Vec<u32>,
    /// (tape index, bytes, kind, region) of the window's access events.
    uses: Vec<(usize, u64, LayoutEventKind, Vec<u32>)>,
    /// Tape index of the window's last pair-collapse marker on this name.
    last_marker_index: Option<usize>,
    /// (region, bytes, tape index) of the window's last Death.
    death: Option<(Vec<u32>, u64, usize)>,
}

/// Slices the tape into per-lifetime spans. The name-keyed `tape_bindings`
/// view keeps only the last Def/Death per name (last-wins overwrites), which
/// cannot price or qualify unrolled loop lanes; lifetimes can.
fn tape_lifetimes(tape: &[LayoutEvent]) -> Vec<Lifetime> {
    let mut ordinals: HashMap<&str, usize> = HashMap::new();
    let mut open: HashMap<&str, Lifetime> = HashMap::new();
    let mut finished: Vec<Lifetime> = Vec::new();
    for (index, event) in tape.iter().enumerate() {
        let name = event.binding.as_str();
        match event.kind {
            LayoutEventKind::Def => {
                if let Some(lifetime) = open.remove(name) {
                    finished.push(lifetime);
                }
                let def_ordinal = ordinals.entry(name).or_insert(0);
                open.insert(
                    name,
                    Lifetime {
                        name: event.binding.clone(),
                        def_ordinal: *def_ordinal,
                        def_index: index,
                        def_region: event.region.clone(),
                        uses: Vec::new(),
                        last_marker_index: None,
                        death: None,
                    },
                );
                *def_ordinal += 1;
            }
            LayoutEventKind::Death => {
                if let Some(lifetime) = open.get_mut(name) {
                    lifetime.death = Some((event.region.clone(), event.actual_bytes, index));
                }
            }
            LayoutEventKind::PairCollapseRead => {
                if let Some(lifetime) = open.get_mut(name) {
                    lifetime.last_marker_index = Some(index);
                }
            }
            kind if kind.is_access() => {
                if let Some(lifetime) = open.get_mut(name) {
                    lifetime.uses.push((index, event.actual_bytes, kind, event.region.clone()));
                }
            }
            _ => {}
        }
    }
    finished.extend(open.into_values());
    finished.sort_by_key(|lifetime| lifetime.def_index);
    finished
}

fn decide_last_read(tape: &[LayoutEvent], homes: Option<&FunctionHomes<'_>>, entry_names: &[String]) -> Vec<Candidate> {
    let (alt_names, remat_names): (HashSet<&str>, HashSet<&str>) = homes
        .map(|homes| {
            (
                homes.decisions.alts.iter().map(|alt| alt.binding.as_str()).collect(),
                homes.decisions.remat.iter().map(String::as_str).collect(),
            )
        })
        .unwrap_or_default();

    let mut candidates = Vec::new();
    for lifetime in tape_lifetimes(tape) {
        let name = lifetime.name.as_str();
        if alt_names.contains(name) || remat_names.contains(name) {
            continue;
        }
        // The final access in the lifetime window must be a plain pick: a
        // ConsumeRoll/RebindCleanup tail means a consume-on-rebind (or the
        // vanilla rebind path) already owns the slot's end of life.
        let final_use = lifetime.uses.last();
        let Some(final_use) = final_use else { continue };
        let (final_read_index, final_read_bytes, kind, final_read_region) = (final_use.0, final_use.1, final_use.2, &final_use.3);
        if !matches!(kind, LayoutEventKind::ReadPick) {
            continue;
        }
        // A pair-collapse-swallowed read after the final pick is still a
        // read: the collapse fires only while both operands hold slots, so
        // consuming at the pick would break the later site (its partner
        // would resurface as an extra tick and this binding's own read
        // would find no slot). Scoped to the lifetime window.
        if lifetime.last_marker_index.is_some_and(|marker| marker > final_read_index) {
            continue;
        }
        let Some((death_region, death_bytes, _)) = &lifetime.death else { continue };
        let (death_region, death_bytes) = (death_region.clone(), *death_bytes);
        // Same-region trio per lifetime: consuming on one branch arm only
        // would break the join's set-equality, so the def, the final read
        // and the death must share one straight-line region (covers
        // root-region lanes and whole-lifetime arm locals alike).
        if *final_read_region != death_region || lifetime.def_region != death_region {
            continue;
        }
        // The planning tape's own depth for that final read prices the
        // replacing roll (depths are per-event on the tape).
        let saving = final_read_bytes as i64 + death_bytes as i64 - consume_roll_cost(tape[final_read_index].depth);
        let total_reads = lifetime.uses.iter().filter(|(_, _, kind, _)| matches!(kind, LayoutEventKind::ReadPick)).count();
        candidates.push(Candidate {
            spec: LastReadSpec {
                binding: lifetime.name.clone(),
                def_ordinal: lifetime.def_ordinal,
                total_reads,
                entry: entry_names.iter().any(|entry| entry == name),
            },
            saving,
            birth: lifetime.def_index,
        });
    }

    // Greedy ordering: saving descending, ties by birth order (never name).
    candidates.sort_by(|a, b| b.saving.cmp(&a.saving).then(a.birth.cmp(&b.birth)));
    let mut accepted = Vec::new();
    for candidate in candidates {
        if candidate.saving <= 0 {
            break;
        }
        accepted.push(candidate);
    }
    accepted
}

/// Plan-match expectation: the planning tape with each PLANNED LIFETIME's
/// final ReadPick replaced by ConsumeLastRead and that lifetime's Death
/// event filtered (both the block-end drop skip and the return-drain loop
/// simply never see a consumed binding). Deaths and final picks of the same
/// NAME's other lifetimes pass through untouched: only planned lifetimes
/// consume. Pair-collapse markers pass through unchanged (a collapse site
/// reads its operands before the planned final read can remove them).
fn last_read_expectation(tape: &[LayoutEvent], decisions: &LastReadDecisions) -> Vec<(String, LayoutEventKind)> {
    let planned: HashSet<(&str, usize)> = decisions.consumes.iter().map(|spec| (spec.binding.as_str(), spec.def_ordinal)).collect();
    let mut final_read_at: HashSet<usize> = HashSet::new();
    let mut death_at: HashSet<usize> = HashSet::new();
    for lifetime in tape_lifetimes(tape) {
        if !planned.contains(&(lifetime.name.as_str(), lifetime.def_ordinal)) {
            continue;
        }
        if let Some(&(index, _, LayoutEventKind::ReadPick, _)) = lifetime.uses.last() {
            final_read_at.insert(index);
        }
        if let Some((_, _, index)) = lifetime.death {
            death_at.insert(index);
        }
    }
    let mut expectation = Vec::with_capacity(tape.len());
    for (index, event) in tape.iter().enumerate() {
        if death_at.contains(&index) {
            continue;
        }
        if final_read_at.contains(&index) {
            expectation.push((event.binding.clone(), LayoutEventKind::ConsumeLastRead));
            continue;
        }
        expectation.push((event.binding.clone(), event.kind));
    }
    expectation
}

/// Extends the home plans with the consume-on-last-read
/// decisions: one planning replay (layout target + homes applied, recorder on),
/// the qualification and greedy pricing, and one verification replay with
/// the candidate plan attached. Runs per entrypoint, once per contract,
/// outside the fixpoint loop.
#[allow(clippy::too_many_arguments)]
pub(super) fn plan_last_read_consumption<'i>(
    lowered_contract: &ContractAst<'i>,
    lowered_constants: &HashMap<String, Expr<'i>>,
    bytecode_size: Option<i64>,
    structs: &StructRegistry,
    struct_array_param_groups: &StructArrayParamGroups,
    mut plans: IndexMap<String, EntryLayoutPlan<'i>>,
) -> Result<IndexMap<String, EntryLayoutPlan<'i>>, CompilerError> {
    let (_field_values, state_push_bytecode) = compile_contract_fields(&lowered_contract.fields, lowered_constants)?;
    let state_start = if state_push_bytecode.is_empty() { 0 } else { 1 };
    let state_end = checked_add(state_start, state_push_bytecode.len())?;

    let fault = std::env::var("SILVERSCRIPT_DEBUG_FAULT_LAST_READ_PLAN_MISMATCH").is_ok();
    let stats = std::env::var("SILVERSCRIPT_DEBUG_LAST_READ_STATS").is_ok();

    let mut dry_recorder = DebugRecorder::new(CompileOptions::default(), lowered_contract)?;
    for function in &lowered_contract.functions {
        if !function.entrypoint {
            continue;
        }
        let Some(plan) = plans.get_mut(&function.name) else { continue };
        let layout_target = plan.target.clone();
        let homes = plan.homes.clone();
        let constants: &HashMap<String, Expr<'i>> =
            homes.as_ref().and_then(|homes| homes.remat_overlay.as_ref()).unwrap_or(lowered_constants);

        // Planning replay: layout target + homes applied, no last-read plan.
        let handle: LayoutRecorderHandle = Rc::default();
        let (_, bytecode_without) = compile_entrypoint_function(
            function,
            &lowered_contract.params,
            &lowered_contract.fields,
            &lowered_contract.constants,
            state_end,
            constants,
            structs,
            bytecode_size,
            struct_array_param_groups.get(&function.name).map(Vec::as_slice).unwrap_or_default(),
            &mut dry_recorder,
            LayoutDirective::Apply {
                target: layout_target.clone(),
                homes: homes.clone().map(Rc::new),
                last_read: None,
                verify: Some(handle.clone()),
            },
        )?;
        let tape = handle.borrow().events.clone();

        let entry_names = vanilla_entry_bindings(function, &lowered_contract.fields).binding_order();
        let accepted = decide_last_read(&tape, homes.as_ref(), &entry_names);
        let candidate_count = accepted.len();

        let mut shipped: Option<Rc<LastReadDecisions>> = None;
        if !accepted.is_empty() {
            // Specs of one name must be contiguous and ordinal-ordered for
            // the ReadCounter cursor; order names by first accepted birth.
            let mut specs = accepted.iter().map(|candidate| candidate.spec.clone()).collect::<Vec<_>>();
            let mut first_birth: HashMap<String, usize> = HashMap::new();
            for (position, spec) in specs.iter().enumerate() {
                first_birth.entry(spec.binding.clone()).or_insert(position);
            }
            specs.sort_by(|a, b| {
                first_birth[a.binding.as_str()].cmp(&first_birth[b.binding.as_str()]).then(a.def_ordinal.cmp(&b.def_ordinal))
            });
            let decisions = Rc::new(LastReadDecisions { consumes: specs });
            let mut expectation = last_read_expectation(&tape, &decisions);
            if fault {
                fault_corrupt_expectation(&mut expectation);
            }
            // Verification replay: everything applied, plan-match comparison
            // plus the exact byte ship gate. Any emission error declines.
            let verify_handle: LayoutRecorderHandle = Rc::default();
            let verify_result = compile_entrypoint_function(
                function,
                &lowered_contract.params,
                &lowered_contract.fields,
                &lowered_contract.constants,
                state_end,
                constants,
                structs,
                bytecode_size,
                struct_array_param_groups.get(&function.name).map(Vec::as_slice).unwrap_or_default(),
                &mut dry_recorder,
                LayoutDirective::Apply {
                    target: layout_target.clone(),
                    homes: homes.clone().map(Rc::new),
                    last_read: Some(decisions.clone()),
                    verify: Some(verify_handle.clone()),
                },
            );
            let kinds = verify_handle.borrow().events.iter().map(|event| (event.binding.clone(), event.kind)).collect::<Vec<_>>();
            // A consume shallows neighbors across the operand-scheduling
            // depth-1 boundary, so operand reads of a flipped commutative
            // binop can transpose between the planning and verified replays
            // with intact per-binding counts. Compare sorted multisets over
            // (binding, kind): every real divergence is count-visible
            // (extra/missing reads, unplanned Deaths, pair-collapse swallows) or caught
            // emit-side (an early consume surfaces as a compile error).
            let kinds_ok = multiset_eq(&kinds, &expectation);
            let verified =
                matches!(&verify_result, Ok((_, bytecode_with)) if kinds_ok && bytecode_with.len() < bytecode_without.len());
            if stats && !verified {
                eprintln!(
                    "[last-read-verify] {}: kinds_ok={kinds_ok} len_without={} err={:?}",
                    function.name,
                    bytecode_without.len(),
                    verify_result.err()
                );
                let mut counts: std::collections::BTreeMap<(String, LayoutEventKind), i64> = Default::default();
                for entry in &kinds {
                    *counts.entry((entry.0.clone(), entry.1)).or_insert(0) += 1;
                }
                for entry in &expectation {
                    *counts.entry((entry.0.clone(), entry.1)).or_insert(0) -= 1;
                }
                let drift: Vec<String> = counts.iter().filter(|(_, v)| **v != 0).map(|(k, v)| format!("{k:?}x{v}")).collect();
                if !drift.is_empty() {
                    eprintln!("[last-read-verify] count drift: {}", drift.join(" "));
                }
                if let Some(index) = kinds.iter().zip(&expectation).position(|(actual, expected)| actual != expected) {
                    let around = |slice: &Vec<(String, LayoutEventKind)>| {
                        slice[index.saturating_sub(3)..(index + 4).min(slice.len())]
                            .iter()
                            .map(|(binding, kind)| format!("{binding}:{kind:?}"))
                            .collect::<Vec<_>>()
                            .join(" ")
                    };
                    eprintln!(
                        "[last-read-verify] divergence at {index}: actual [{}] expected [{}]",
                        around(&kinds),
                        around(&expectation)
                    );
                }
            }
            if verified {
                shipped = Some(decisions);
            }
        }

        if stats {
            eprintln!(
                "[last-read-plan] {}: candidates={} fires={} declined={}",
                function.name,
                candidate_count,
                shipped.as_ref().map_or(0, |plan| plan.consumes.len()),
                candidate_count - shipped.as_ref().map_or(0, |plan| plan.consumes.len()),
            );
        }

        plan.last_read = shipped;
    }
    Ok(plans)
}

/// Sorted-multiset equality over (binding, kind) pairs. Deterministic:
/// sorts by (binding, kind discriminant), never compares name-ordered tape
/// positions.
fn multiset_eq(actual: &[(String, LayoutEventKind)], expected: &[(String, LayoutEventKind)]) -> bool {
    let key = |(binding, kind): &(String, LayoutEventKind)| (binding.clone(), *kind);
    let mut actual: Vec<_> = actual.iter().map(key).collect();
    let mut expected: Vec<_> = expected.iter().map(key).collect();
    actual.sort();
    expected.sort();
    actual == expected
}

/// Debug-only fault injection for the verify-fallback test: corrupt the
/// expectation so the multiset plan-match comparison must fail. A pure
/// transposition would be invisible under multiset comparison, so the fault
/// DROPS an element (a count divergence, the failure class the comparison
/// actually guards).
fn fault_corrupt_expectation(expectation: &mut Vec<(String, LayoutEventKind)>) {
    if expectation.pop().is_none() {
        expectation.push(("<fault>".to_string(), LayoutEventKind::ReadPick));
    }
}
