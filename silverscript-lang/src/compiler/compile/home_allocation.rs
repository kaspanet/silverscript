//! Home allocation over the binding timeline: altstack parking and let
//! rematerialization.
//!
//! Runs once per contract, after layout ordering and outside the fixpoint
//! loop. Per entrypoint body:
//!
//! 1. replay vanilla with the layout target and a recorder, producing the
//!    planning tape;
//! 2. price each candidate from the tape. An alt fetch is a move, so a
//!    copy-fetch costs FromAlt+Dup+ToAlt = 3B: alt homes win only when the
//!    fetch fuses with the binding's death, or via narrow literal
//!    rematerialization (no bytecodeSize-dependent widths);
//! 3. accept greedily by saving (ties by birth order) while the altstack
//!    LIFO simulation stays feasible; ship only on strictly positive
//!    total savings, else bail out the whole function;
//! 4. replay with the homes applied and require the emitted (binding,
//!    kind) sequence to match the expectation; any mismatch or emission
//!    error declines to the vanilla path. The comparison is
//!    width-independent, so the decision cannot oscillate.
//!
//! Debug switches: `SILVERSCRIPT_DEBUG_FAULT_HOME_PLAN_MISMATCH` (corrupt
//! the expectation, forcing the fallback), `SILVERSCRIPT_DEBUG_HOME_STATS`
//! (per-function fire/decline table), `SILVERSCRIPT_DEBUG_FORCE_HOMES`
//! (homes under debug recording, for debug-info tests).

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use indexmap::IndexMap;

use super::layout_planning::{
    EntryLayoutPlan, LayoutDirective, LayoutEvent, LayoutEventKind, LayoutRecorderHandle, consume_roll_cost,
};
use super::*;

/// Name-level home decisions, shared with the `StackBindings` model so the
/// choke points follow the plan without branching in the emitter.
#[derive(Debug, Clone, Default)]
pub(in crate::compiler) struct HomeDecisions {
    /// Alt-homed bindings in birth order.
    pub(in crate::compiler) alts: Vec<AltHomeSpec>,
    /// Rematerialized let bindings in birth order.
    pub(in crate::compiler) remat: Vec<String>,
}

#[derive(Debug, Clone)]
pub(in crate::compiler) struct AltHomeSpec {
    pub(in crate::compiler) binding: String,
    /// Total ReadPick events on this binding in the planning tape.
    pub(in crate::compiler) total_reads: usize,
    /// 1-based read occurrence that fetches with a bare FromAlt and unparks
    /// (death fused into the last use); 0 = the death site unparks with
    /// FromAlt+Drop instead.
    pub(in crate::compiler) fuse_at: usize,
}

/// Per-function plan: the home decisions, the constants overlay carrying the
/// rematerialized initializers, and the plan-match expectation.
#[derive(Debug, Clone)]
pub(in crate::compiler) struct FunctionHomes<'i> {
    pub(in crate::compiler) decisions: Rc<HomeDecisions>,
    pub(in crate::compiler) remat_overlay: Option<HashMap<String, Expr<'i>>>,
    /// The (binding, kind) sequence the final emission must reproduce.
    pub(in crate::compiler) expectation: Vec<(String, LayoutEventKind)>,
}

impl FunctionHomes<'_> {
    fn is_empty(&self) -> bool {
        self.decisions.alts.is_empty() && self.decisions.remat.is_empty()
    }
}

/// Telemetry captured next to the decision for the debug stats switch.
struct HomesStats {
    alt_candidates: usize,
    remat_candidates: usize,
    total_saving: i64,
}

struct HomesDecision<'i> {
    homes: FunctionHomes<'i>,
    stats: HomesStats,
}

/// One binding's timeline slice extracted from the planning tape.
pub(in crate::compiler) struct TapeBinding {
    pub(in crate::compiler) birth: usize,
    pub(in crate::compiler) defs: usize,
    pub(in crate::compiler) def_region: Option<Vec<u32>>,
    pub(in crate::compiler) def_bytes: u64,
    pub(in crate::compiler) death: Option<(Vec<u32>, u64)>,
    /// (bytes, kind, region) in tape order.
    pub(in crate::compiler) uses: Vec<(u64, LayoutEventKind, Vec<u32>)>,
}

pub(in crate::compiler) fn tape_bindings(tape: &[LayoutEvent]) -> Vec<(String, TapeBinding)> {
    let mut order: Vec<String> = Vec::new();
    let mut by_name: HashMap<&str, TapeBinding> = HashMap::new();
    for (index, event) in tape.iter().enumerate() {
        let entry = by_name.entry(event.binding.as_str()).or_insert_with(|| {
            order.push(event.binding.clone());
            TapeBinding { birth: index, defs: 0, def_region: None, def_bytes: 0, death: None, uses: Vec::new() }
        });
        match event.kind {
            LayoutEventKind::Def => {
                entry.defs += 1;
                entry.def_region = Some(event.region.clone());
                entry.def_bytes = event.actual_bytes;
            }
            LayoutEventKind::Death => {
                entry.death = Some((event.region.clone(), event.actual_bytes));
            }
            // The collapse marker is not an access: the read it stands for
            // never touched a choke point, so it must not count as a use.
            LayoutEventKind::PairCollapseRead => {}
            kind => entry.uses.push((event.actual_bytes, kind, event.region.clone())),
        }
    }
    order
        .into_iter()
        .map(|name| {
            let binding = by_name.remove(name.as_str()).expect("just inserted");
            (name, binding)
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CandidateKind {
    Alt,
    Remat,
}

#[derive(Clone)]
struct Candidate {
    name: String,
    kind: CandidateKind,
    saving: i64,
    birth: usize,
    fuse_at: usize,
    total_reads: usize,
}

/// A binding is never-rebound when no taped use is a rebind event; any
/// ConsumeRoll or RebindCleanup disqualifies it from every home class.
fn never_rebound(binding: &TapeBinding) -> bool {
    binding.uses.iter().all(|(_, kind, _)| matches!(kind, LayoutEventKind::ReadPick))
}

fn entry_park_bytes(entry_depth: Option<i64>) -> i64 {
    // Roll the entry binding out of its (post-reorder) slot, then park. Pricing
    // uses the un-parked depth, which overestimates once higher slots are
    // parked first: conservative for the strict gate.
    consume_roll_cost(entry_depth.unwrap_or(0)) + 1
}

fn decide_homes<'i>(
    tape: &[LayoutEvent],
    function: &FunctionAst<'i>,
    entry_names: &[String],
    layout_target: Option<&StackBindings>,
    constants: &HashMap<String, Expr<'i>>,
) -> HomesDecision<'i> {
    let bindings = tape_bindings(tape);
    let mut let_initializers: HashMap<String, Option<Expr<'i>>> = HashMap::new();
    collect_let_initializers(&function.body, &mut let_initializers);

    let mut candidates: Vec<Candidate> = Vec::new();
    for (name, binding) in &bindings {
        let death = binding.death.as_ref();
        let Some((death_region, death_bytes)) = death else { continue };
        let Some(def_region) = binding.def_region.as_ref() else { continue };
        if binding.defs != 1 || binding.uses.is_empty() || !never_rebound(binding) {
            continue;
        }
        let old_bytes: i64 = binding.uses.iter().map(|(bytes, _, _)| *bytes as i64).sum::<i64>() + *death_bytes as i64;
        let n_reads = binding.uses.len();
        let is_entry = entry_names.iter().any(|entry| entry == name);

        // Alt home: park and death must share one branch region so joins see
        // balanced alt heights and sibling arms never share a home.
        if def_region == death_region {
            let last_use_region = binding.uses.last().expect("uses nonempty").2.as_slice();
            let fused = last_use_region == death_region.as_slice();
            let park = if is_entry { entry_park_bytes(layout_target.and_then(|target| target.depth(name))) } else { 1 };
            let new_bytes = park + 3 * (n_reads as i64 - i64::from(fused)) + i64::from(fused) + 2 * i64::from(!fused);
            candidates.push(Candidate {
                name: name.clone(),
                kind: CandidateKind::Alt,
                saving: old_bytes - new_bytes,
                birth: binding.birth,
                fuse_at: if fused { n_reads } else { 0 },
                total_reads: n_reads,
            });
        }

        // Remat: let-bound literal-foldable initializer with no binding
        // reads, excluding bytecodeSize-dependent widths.
        if !is_entry
            && let Some(Some(initializer)) = let_initializers.get(name)
            && let_initializer_is_pushable(initializer, constants)
        {
            candidates.push(Candidate {
                name: name.clone(),
                kind: CandidateKind::Remat,
                saving: old_bytes - (binding.def_bytes as i64 * n_reads as i64),
                birth: binding.birth,
                fuse_at: 0,
                total_reads: 0,
            });
        }
    }

    let alt_candidates = candidates.iter().filter(|candidate| candidate.kind == CandidateKind::Alt).count();
    let remat_candidates = candidates.len() - alt_candidates;

    // Greedy: saving descending, ties by birth order (never by name).
    candidates.sort_by(|a, b| b.saving.cmp(&a.saving).then(a.birth.cmp(&b.birth)));

    let mut accepted_alt: Vec<Candidate> = Vec::new();
    let mut accepted_remat: Vec<String> = Vec::new();
    let mut total_saving = 0i64;
    for candidate in candidates {
        if candidate.saving <= 0 {
            break;
        }
        let already = accepted_alt.iter().any(|alt| alt.name == candidate.name) || accepted_remat.contains(&candidate.name);
        if already {
            continue;
        }
        match candidate.kind {
            CandidateKind::Remat => {
                accepted_remat.push(candidate.name.clone());
                total_saving += candidate.saving;
            }
            CandidateKind::Alt => {
                let mut tentative = accepted_alt.clone();
                tentative.push(candidate.clone());
                if simulation_feasible(tape, &tentative) {
                    accepted_alt = tentative;
                    total_saving += candidate.saving;
                }
            }
        }
    }

    // Whole-function gate: ship only on a strictly positive total saving.
    let mut alts = Vec::new();
    let mut remat = accepted_remat;
    if total_saving > 0 {
        alts = accepted_alt
            .iter()
            .map(|candidate| AltHomeSpec {
                binding: candidate.name.clone(),
                total_reads: candidate.total_reads,
                fuse_at: candidate.fuse_at,
            })
            .collect();
    } else {
        remat.clear();
    }

    let remat_overlay = (!remat.is_empty()).then(|| {
        let mut overlay = constants.clone();
        for name in &remat {
            if let Some(Some(initializer)) = let_initializers.get(name) {
                overlay.insert(name.clone(), initializer.clone());
            }
        }
        overlay
    });

    let alt_names: HashSet<&str> = alts.iter().map(|alt| alt.binding.as_str()).collect();
    let remat_set: HashSet<&str> = remat.iter().map(String::as_str).collect();
    // Expectation = the vanilla tape minus remat bindings' events and fused
    // alt deaths. Pair-collapse markers: a home on either operand breaks the
    // collapse (an alt fetch records a ReadPick, so both operands resurface
    // as ordinary picks); with neither homed the collapse fires unchanged
    // and the markers stay.
    let mut expectation: Vec<(String, LayoutEventKind)> = Vec::with_capacity(tape.len());
    let mut index = 0;
    while index < tape.len() {
        let event = &tape[index];
        if event.kind == LayoutEventKind::PairCollapseRead {
            let pair: &[&LayoutEvent] = match tape.get(index + 1) {
                Some(next) if next.kind == LayoutEventKind::PairCollapseRead => &[event, next],
                _ => &[event],
            };
            let any_homed = pair
                .iter()
                .any(|operand| alt_names.contains(operand.binding.as_str()) || remat_set.contains(operand.binding.as_str()));
            for operand in pair {
                if !any_homed {
                    expectation.push((operand.binding.clone(), LayoutEventKind::PairCollapseRead));
                } else if !remat_set.contains(operand.binding.as_str()) {
                    expectation.push((operand.binding.clone(), LayoutEventKind::ReadPick));
                }
            }
            index += pair.len();
            continue;
        }
        if !remat_set.contains(event.binding.as_str())
            && !(alt_names.contains(event.binding.as_str()) && event.kind == LayoutEventKind::Death)
        {
            expectation.push((event.binding.clone(), event.kind));
        }
        index += 1;
    }

    let mut decisions = HomeDecisions { alts, remat };
    decisions.alts.sort_by_key(|alt| bindings.iter().find(|(name, _)| name == &alt.binding).map_or(usize::MAX, |(_, b)| b.birth));
    HomesDecision {
        homes: FunctionHomes { decisions: Rc::new(decisions), remat_overlay, expectation },
        stats: HomesStats { alt_candidates, remat_candidates, total_saving },
    }
}

/// LIFO simulation over the planning tape: park accepted alt homes at their
/// defs, require every fetch and every death to address the model altstack
/// top, and require the altstack to drain by the end of the tape.
fn simulation_feasible(tape: &[LayoutEvent], alts: &[Candidate]) -> bool {
    let fuse_at: HashMap<&str, usize> = alts.iter().map(|alt| (alt.name.as_str(), alt.fuse_at)).collect();
    let mut model: Vec<&str> = Vec::new();
    let mut parked: HashMap<&str, bool> = HashMap::new();
    let mut reads_seen: HashMap<&str, usize> = HashMap::new();
    for event in tape {
        let Some(fuse) = fuse_at.get(event.binding.as_str()) else { continue };
        let is_parked = parked.get(event.binding.as_str()).copied().unwrap_or(false);
        match event.kind {
            LayoutEventKind::Def => {
                parked.insert(event.binding.as_str(), true);
                model.push(event.binding.as_str());
            }
            LayoutEventKind::Death => {
                if !is_parked {
                    continue; // fused fetch already unparked this home
                }
                if model.last().copied() != Some(event.binding.as_str()) {
                    return false;
                }
                model.pop();
                parked.insert(event.binding.as_str(), false);
            }
            kind if kind.is_access() => {
                if !is_parked {
                    return false; // a read after the binding's death
                }
                if model.last().copied() != Some(event.binding.as_str()) {
                    return false;
                }
                let seen = reads_seen.entry(event.binding.as_str()).or_insert(0);
                *seen += 1;
                if *seen == *fuse && *fuse > 0 {
                    model.pop();
                    parked.insert(event.binding.as_str(), false);
                }
            }
            _ => {}
        }
    }
    model.is_empty()
}

/// Collects plain `let` initializers by name. Names declared more than once
/// (sibling-block reuse is legal) map to None: home decisions are per unique
/// binding name, so ambiguous ones stay stack-homed.
fn collect_let_initializers<'i>(statements: &[Statement<'i>], map: &mut HashMap<String, Option<Expr<'i>>>) {
    for statement in statements {
        match statement {
            Statement::VariableDefinition { name, expr, .. } => {
                let entry = if map.contains_key(name) { None } else { expr.clone() };
                map.insert(name.clone(), entry);
            }
            Statement::Block { body, .. } => collect_let_initializers(body, map),
            Statement::If { then_branch, else_branch, .. } => {
                collect_let_initializers(then_branch, map);
                if let Some(else_branch) = else_branch {
                    collect_let_initializers(else_branch, map);
                }
            }
            _ => {}
        }
    }
}

/// Remat eligibility: the lowered initializer is a literal-foldable
/// expression with no binding reads and no this.bytecodeSize dependence (a
/// size-dependent push width would move across fixpoint iterations).
fn let_initializer_is_pushable<'i>(expr: &Expr<'i>, constants: &HashMap<String, Expr<'i>>) -> bool {
    !expr_uses_bytecode_size(expr) && expr_is_pushable(expr, constants, &mut HashSet::new())
}

fn expr_is_pushable<'i>(expr: &Expr<'i>, constants: &HashMap<String, Expr<'i>>, visiting: &mut HashSet<String>) -> bool {
    match &expr.kind {
        ExprKind::Int(_)
        | ExprKind::Temporal(_)
        | ExprKind::Bool(_)
        | ExprKind::Byte(_)
        | ExprKind::String(_)
        | ExprKind::DateLiteral(_) => true,
        ExprKind::Identifier(name) => {
            !visiting.contains(name)
                && constants.get(name).is_some_and(|resolved| {
                    visiting.insert(name.clone());
                    let pushable = expr_is_pushable(resolved, constants, visiting);
                    visiting.remove(name);
                    pushable
                })
        }
        ExprKind::Unary { expr, .. } => expr_is_pushable(expr, constants, visiting),
        ExprKind::Binary { left, right, .. } => {
            expr_is_pushable(left, constants, visiting) && expr_is_pushable(right, constants, visiting)
        }
        ExprKind::Array { values, .. } => values.iter().all(|value| expr_is_pushable(value, constants, visiting)),
        _ => false,
    }
}

fn tape_kinds(handle: &LayoutRecorderHandle) -> Vec<(String, LayoutEventKind)> {
    handle.borrow().events.iter().map(|event| (event.binding.clone(), event.kind)).collect()
}

/// Debug-only fault injection for the verify-fallback test: corrupt the
/// expectation so the plan-match comparison must fail.
fn fault_corrupt_expectation(expectation: &mut Vec<(String, LayoutEventKind)>) {
    if expectation.len() >= 2 {
        expectation.swap(0, 1);
    } else {
        expectation.push(("<fault>".to_string(), LayoutEventKind::ReadPick));
    }
}

/// Extends the layout-order plans with the home decisions: one
/// planning pass (vanilla, layout target applied, extended recorder), the
/// decision, and one verification pass with the homes applied. All passes
/// run per entrypoint, once per contract, outside the fixpoint loop.
#[allow(clippy::too_many_arguments)]
pub(super) fn plan_home_allocation<'i>(
    lowered_contract: &ContractAst<'i>,
    lowered_constants: &HashMap<String, Expr<'i>>,
    bytecode_size: Option<i64>,
    structs: &StructRegistry,
    struct_array_param_groups: &StructArrayParamGroups,
    entry_plans: IndexMap<String, EntryLayoutPlan<'i>>,
) -> Result<IndexMap<String, EntryLayoutPlan<'i>>, CompilerError> {
    let (_field_values, state_push_bytecode) = compile_contract_fields(&lowered_contract.fields, lowered_constants)?;
    let state_start = if state_push_bytecode.is_empty() { 0 } else { 1 };
    let state_end = checked_add(state_start, state_push_bytecode.len())?;

    let fault = std::env::var("SILVERSCRIPT_DEBUG_FAULT_HOME_PLAN_MISMATCH").is_ok();
    let stats = std::env::var("SILVERSCRIPT_DEBUG_HOME_STATS").is_ok();

    let mut dry_recorder = DebugRecorder::new(CompileOptions::default(), lowered_contract)?;
    let mut plans = IndexMap::new();
    for function in &lowered_contract.functions {
        if !function.entrypoint {
            continue;
        }
        let layout_target = entry_plans.get(&function.name).and_then(|plan| plan.target.clone());

        // Planning pass: vanilla emission with the layout target applied.
        let handle: LayoutRecorderHandle = Rc::default();
        compile_entrypoint_function(
            function,
            &lowered_contract.params,
            &lowered_contract.fields,
            &lowered_contract.constants,
            state_end,
            lowered_constants,
            structs,
            bytecode_size,
            struct_array_param_groups.get(&function.name).map(Vec::as_slice).unwrap_or_default(),
            &mut dry_recorder,
            LayoutDirective::Record { recorder: handle.clone(), apply_layout: layout_target.clone() },
        )?;
        let tape = handle.borrow().events.clone();

        let entry_names = vanilla_entry_bindings(function, &lowered_contract.fields).binding_order();
        let decision = decide_homes(&tape, function, &entry_names, layout_target.as_ref(), lowered_constants);

        let mut homes = None;
        let mut verified = false;
        if !decision.homes.is_empty() {
            let mut candidate = decision.homes.clone();
            if fault {
                fault_corrupt_expectation(&mut candidate.expectation);
            }
            // Verification pass: emit with homes applied and compare the
            // (binding, kind) sequence against the plan-match expectation.
            // Any emission error also declines: the fallback must never
            // surface as a user-facing compile failure.
            let verify_handle: LayoutRecorderHandle = Rc::default();
            let verify_constants = candidate.remat_overlay.as_ref().unwrap_or(lowered_constants);
            let verify_result = compile_entrypoint_function(
                function,
                &lowered_contract.params,
                &lowered_contract.fields,
                &lowered_contract.constants,
                state_end,
                verify_constants,
                structs,
                bytecode_size,
                struct_array_param_groups.get(&function.name).map(Vec::as_slice).unwrap_or_default(),
                &mut dry_recorder,
                LayoutDirective::Apply {
                    target: layout_target.clone(),
                    homes: Some(Rc::new(candidate.clone())),
                    last_read: None,
                    verify: Some(verify_handle.clone()),
                },
            );
            let compiled_ok = verify_result.is_ok();
            let kinds = tape_kinds(&verify_handle);
            let tapes_ok = kinds == candidate.expectation;
            if (!compiled_ok || !tapes_ok) && std::env::var("SILVERSCRIPT_DEBUG_HOME_STATS").is_ok() {
                eprintln!(
                    "[home-verify] {}: compiled_ok={} tapes_ok={} expected={:?} actual={:?} err={:?}",
                    function.name,
                    compiled_ok,
                    tapes_ok,
                    candidate.expectation,
                    kinds,
                    verify_result.err()
                );
            }
            let verified_ok = compiled_ok && tapes_ok;
            verified = verified_ok;
            if verified_ok {
                homes = Some(candidate);
            }
        }

        if stats {
            eprintln!(
                "[home-plan] {}: alt_fires={} alt_declines={} remat_fires={} remat_declines={} total_saving={}b verified={}",
                function.name,
                homes.as_ref().map_or(0, |h| h.decisions.alts.len()),
                decision.stats.alt_candidates.saturating_sub(homes.as_ref().map_or(0, |h| h.decisions.alts.len())),
                homes.as_ref().map_or(0, |h| h.decisions.remat.len()),
                decision.stats.remat_candidates.saturating_sub(homes.as_ref().map_or(0, |h| h.decisions.remat.len())),
                if homes.is_some() { decision.stats.total_saving } else { 0 },
                verified || homes.is_none(),
            );
        }

        plans.insert(function.name.clone(), EntryLayoutPlan { target: layout_target, homes, last_read: None });
    }
    Ok(plans)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(binding: &str, kind: LayoutEventKind, region: &[u32]) -> LayoutEvent {
        LayoutEvent { binding: binding.to_string(), depth: 0, actual_bytes: 2, kind, region: region.to_vec() }
    }

    fn candidate(name: &str, fuse_at: usize) -> Candidate {
        Candidate { name: name.to_string(), kind: CandidateKind::Alt, saving: 1, birth: 0, fuse_at, total_reads: 1 }
    }

    #[test]
    fn simulation_accepts_nested_laminar_lifetimes() {
        let tape = [
            event("outer", LayoutEventKind::Def, &[]),
            event("outer", LayoutEventKind::ReadPick, &[]),
            event("inner", LayoutEventKind::Def, &[1]),
            event("inner", LayoutEventKind::ReadPick, &[1]),
            event("inner", LayoutEventKind::Death, &[1]),
            event("outer", LayoutEventKind::Death, &[]),
        ];
        assert!(simulation_feasible(&tape, &[candidate("outer", 0), candidate("inner", 0)]));
        // Fusing the outer death into its read pops early; the death event
        // then becomes a no-op.
        assert!(simulation_feasible(&tape, &[candidate("outer", 1)]));
    }

    #[test]
    fn simulation_rejects_crossing_lifetimes_and_early_pops() {
        let crossing = [
            event("a", LayoutEventKind::Def, &[]),
            event("b", LayoutEventKind::Def, &[]),
            event("a", LayoutEventKind::ReadPick, &[]),
            event("b", LayoutEventKind::ReadPick, &[]),
            event("a", LayoutEventKind::Death, &[]),
            event("b", LayoutEventKind::Death, &[]),
        ];
        assert!(!simulation_feasible(&crossing, &[candidate("a", 0), candidate("b", 0)]));

        // A fused read that pops while later reads remain is infeasible.
        let late_read = [
            event("a", LayoutEventKind::Def, &[]),
            event("a", LayoutEventKind::ReadPick, &[]),
            event("a", LayoutEventKind::ReadPick, &[]),
            event("a", LayoutEventKind::Death, &[]),
        ];
        assert!(!simulation_feasible(&late_read, &[candidate("a", 1)]));

        // An undrained altstack at tape end is infeasible.
        let leaked = [event("a", LayoutEventKind::Def, &[]), event("a", LayoutEventKind::ReadPick, &[])];
        assert!(!simulation_feasible(&leaked, &[candidate("a", 0)]));
    }

    #[test]
    fn pushable_initializers_exclude_reads_and_bytecode_size() {
        let mut constants = HashMap::new();
        constants.insert("SEVEN".to_string(), Expr::int(7));
        assert!(let_initializer_is_pushable(&Expr::int(7), &constants));
        assert!(let_initializer_is_pushable(&Expr::identifier("SEVEN".to_string()), &constants));
        let sum = Expr::new(
            ExprKind::Binary { op: BinaryOp::Add, left: Box::new(Expr::int(1)), right: Box::new(Expr::int(2)) },
            span::Span::default(),
        );
        assert!(let_initializer_is_pushable(&sum, &constants));
        assert!(!let_initializer_is_pushable(&Expr::identifier("some_binding".to_string()), &constants));
        let size = Expr::new(ExprKind::Introspection(IntrospectionKind::ThisBytecodeSize), span::Span::default());
        assert!(!let_initializer_is_pushable(&size, &constants));
    }
}
