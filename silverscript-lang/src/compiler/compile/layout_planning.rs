//! Usage-weighted stack layout ordering.
//!
//! One region per entrypoint body. `plan_entry_layouts` replays each
//! entrypoint once in vanilla mode with a recorder on the `StackBindings`
//! choke points, then `decide_layout` picks a target entry order under a
//! strict gate: the billable savings S (measured access bytes minus their
//! projected post-reorder cost, up to the region's first entry rebind)
//! must exceed C, the exact byte cost of the reorder opcodes; S == C
//! emits nothing. The projection ignores peephole interactions; honest
//! old-cost billing plus the strict gate absorb that bounded error.
//!
//! Decisions are width-independent and computed once per contract outside
//! the bytecode-size fixpoint loop, so they cannot oscillate.
//! Param-validation reads precede the reorder point and are excluded
//! (the recorder is paused around them).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use indexmap::IndexMap;

use super::home_allocation::FunctionHomes;
use super::last_read::LastReadDecisions;

use super::*;

/// One choke-point access recorded during the dry pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::compiler) enum LayoutEventKind {
    /// `emit_copy_binding_to_top`: Dup/Over/Pick read of a live binding.
    ReadPick,
    /// `emit_move_binding_to_top`: consume roll preceding a rebind.
    ConsumeRoll,
    /// `emit_update_stack_for_rebinding`: vanilla or missed-consume rebind
    /// cleanup.
    RebindCleanup,
    /// Def marker: entry bindings at the layout gate, lets at their push. `actual_bytes` carries the let-initializer width.
    Def,
    /// Death marker: block-end drops and return-path cleanups.
    /// `actual_bytes` carries the death-site emission width.
    Death,
    /// Pair-collapse marker: the binding's read was served by one Op2Dup
    /// duplicating the top two model slots, so no individual pick exists for
    /// it. Recorded in operand compile order, always as an adjacent pair.
    /// Not an access: layout billing and home-allocation eligibility skip
    /// it; only the plan-match expectation builder consumes it (a home on either operand breaks the collapse and resurfaces the
    /// other operand's read as an ordinary pick).
    PairCollapseRead,
    /// Consume-on-last-read: `emit_copy_binding_to_top` served the
    /// binding's planned final read with a roll (removing the model slot)
    /// instead of a pick. Only verify passes with a last-read plan attached
    /// can record it.
    ConsumeLastRead,
}

impl LayoutEventKind {
    /// The choke-point access kinds the layout bill prices.
    pub(in crate::compiler) fn is_access(self) -> bool {
        matches!(
            self,
            LayoutEventKind::ReadPick
                | LayoutEventKind::ConsumeRoll
                | LayoutEventKind::RebindCleanup
                | LayoutEventKind::ConsumeLastRead
        )
    }
}

#[derive(Debug, Clone)]
pub(in crate::compiler) struct LayoutEvent {
    pub(in crate::compiler) binding: String,
    /// Physical depth the emitter addressed (model depth plus transients).
    pub(in crate::compiler) depth: i64,
    /// Exact bytes the choke point emitted.
    pub(in crate::compiler) actual_bytes: u64,
    pub(in crate::compiler) kind: LayoutEventKind,
    /// Branch-region path: one id per enclosing if/ternary arm.
    pub(in crate::compiler) region: Vec<u32>,
}

/// Ordered event tape shared with the choke points. `paused` excludes the
/// param-size validation reads from S. The region stack tags events with the
/// straight-line region they were emitted in; sibling arms get fresh ids so
/// `region` equality means "same region" exactly.
#[derive(Debug, Default)]
pub(in crate::compiler) struct LayoutEventLog {
    pub(in crate::compiler) events: Vec<LayoutEvent>,
    paused: bool,
    region: Vec<u32>,
    next_region_id: u32,
}

impl LayoutEventLog {
    pub(in crate::compiler) fn record(&mut self, event: LayoutEvent) {
        if !self.paused {
            self.events.push(event);
        }
    }

    pub(in crate::compiler) fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    pub(in crate::compiler) fn push_region(&mut self) {
        self.region.push(self.next_region_id);
        self.next_region_id = self.next_region_id.wrapping_add(1);
    }

    pub(in crate::compiler) fn pop_region(&mut self) {
        self.region.pop();
    }

    pub(in crate::compiler) fn region_path(&self) -> Vec<u32> {
        self.region.clone()
    }
}

pub(in crate::compiler) type LayoutRecorderHandle = Rc<RefCell<LayoutEventLog>>;

/// What `compile_entrypoint_function` should do with the region layout.
pub(super) enum LayoutDirective<'i> {
    /// Dry pass: record access events through the vanilla emission path,
    /// optionally with the layout target applied (home-planning replay).
    Record { recorder: LayoutRecorderHandle, apply_layout: Option<StackBindings> },
    /// Final pass: apply the precomputed decisions. `verify` attaches a
    /// recorder so the caller can compare the emitted (binding, kind)
    /// sequence against the plan-match expectation. `last_read` attaches the
    /// verified consume-on-last-read plan.
    Apply {
        target: Option<StackBindings>,
        homes: Option<Rc<FunctionHomes<'i>>>,
        last_read: Option<Rc<LastReadDecisions>>,
        verify: Option<LayoutRecorderHandle>,
    },
}

/// Per-entrypoint decision, computed once per contract.
pub(super) struct EntryLayoutPlan<'i> {
    pub(super) target: Option<StackBindings>,
    pub(super) homes: Option<FunctionHomes<'i>>,
    pub(super) last_read: Option<Rc<LastReadDecisions>>,
}

/// readcost(d): `pick_from_depth` cost. `add_i64` pushes 1..=16 in one byte
/// and 17..=127 in two.
fn read_pick_cost(depth: i64) -> i64 {
    if depth <= 1 {
        1
    } else if depth <= 16 {
        2
    } else {
        3
    }
}

/// rollCost(d): `roll_from_depth` cost (0B at depth 0, OpSwap/OpRot at 1-2).
pub(in crate::compiler) fn consume_roll_cost(depth: i64) -> i64 {
    if depth == 0 {
        0
    } else if depth <= 2 {
        1
    } else if depth <= 16 {
        2
    } else {
        3
    }
}

/// rebindcost(d): cleanup `drop_from_depth(d + 1)` cost.
fn rebind_cleanup_cost(depth: i64) -> i64 {
    if depth == 0 {
        1
    } else if depth == 1 {
        2
    } else if depth <= 15 {
        3
    } else {
        4
    }
}

fn step_cost(kind: LayoutEventKind, depth: i64) -> i64 {
    match kind {
        LayoutEventKind::ReadPick => read_pick_cost(depth),
        LayoutEventKind::ConsumeRoll | LayoutEventKind::ConsumeLastRead => consume_roll_cost(depth),
        LayoutEventKind::RebindCleanup => rebind_cleanup_cost(depth),
        // Def/Death and pair-collapse markers are not accesses; callers
        // filter them first.
        LayoutEventKind::Def | LayoutEventKind::Death | LayoutEventKind::PairCollapseRead => 0,
    }
}

/// Best-case cost for an event kind once its binding sits at depth 0.
fn floor_cost(kind: LayoutEventKind) -> i64 {
    match kind {
        LayoutEventKind::ReadPick => read_pick_cost(0),
        LayoutEventKind::ConsumeRoll | LayoutEventKind::ConsumeLastRead => consume_roll_cost(0),
        LayoutEventKind::RebindCleanup => rebind_cleanup_cost(0),
        LayoutEventKind::Def | LayoutEventKind::Death | LayoutEventKind::PairCollapseRead => 0,
    }
}

/// Picks the target entry order and applies the S > C gate to one dry-pass
/// tape.
///
/// Events on bindings outside the entry set (locals born in the body) never
/// move relative to the values above them, so they contribute zero. The
/// billable window ends at, and includes, the first rebind event on an entry
/// binding: that event bills its cleanup, all later events contribute zero.
/// Def/death markers are not accesses and are skipped.
pub(super) fn decide_layout(events: &[LayoutEvent], vanilla_entry: &StackBindings) -> Result<EntryLayoutPlan<'static>, CompilerError> {
    let entry_names = vanilla_entry.binding_order();

    let mut billable: Vec<(&LayoutEvent, usize)> = Vec::new();
    for event in events.iter().filter(|event| event.kind.is_access()) {
        let Some(entry_index) = entry_names.iter().position(|entry| entry == &event.binding) else {
            continue;
        };
        billable.push((event, entry_index));
        if !matches!(event.kind, LayoutEventKind::ReadPick) {
            break;
        }
    }

    // Weighted bytes-at-stake: each billable event weighs by how far its cost
    // sits above the depth-0 floor, i.e. what repositioning its binding
    // could actually save.
    let mut stake = vec![0i64; entry_names.len()];
    for (event, entry_index) in &billable {
        stake[*entry_index] += event.actual_bytes as i64 - floor_cost(event.kind);
    }

    // Target order: descending stake, ties by birth order (vanilla entry
    // order), never by name, so renames cannot change the layout.
    let mut order: Vec<usize> = (0..entry_names.len()).collect();
    order.sort_by(|a, b| stake[*b].cmp(&stake[*a]).then(a.cmp(b)));
    if order.iter().enumerate().all(|(position, index)| position == *index) {
        return Ok(EntryLayoutPlan { target: None, homes: None, last_read: None });
    }

    let shift =
        |entry_index: usize| order.iter().position(|index| *index == entry_index).unwrap_or(entry_index) as i64 - entry_index as i64;
    let savings: i64 = billable
        .iter()
        .map(|(event, entry_index)| event.actual_bytes as i64 - step_cost(event.kind, event.depth + shift(*entry_index)))
        .sum();

    let target = StackBindings::from_order(order.iter().map(|index| entry_names[*index].clone()).collect());
    let mut scratch = script_builder();
    vanilla_entry.emit_stack_reordering(&target, &mut scratch)?;
    let reorder_cost = scratch.drain().len() as i64;

    Ok(EntryLayoutPlan { target: (savings > reorder_cost).then_some(target), homes: None, last_read: None })
}

/// Runs one instrumented vanilla emission per entrypoint body and computes
/// the per-function layout decisions, once per contract and before the
/// bytecode-size fixpoint loop. Every fixpoint iteration then reuses the
/// identical target (the layout inputs are width-independent), so the decision
/// is never recomputed inside the loop.
pub(super) fn plan_entry_layouts<'i>(
    lowered_contract: &ContractAst<'i>,
    lowered_constants: &HashMap<String, Expr<'i>>,
    bytecode_size: Option<i64>,
    structs: &StructRegistry,
    struct_array_param_groups: &StructArrayParamGroups,
) -> Result<IndexMap<String, EntryLayoutPlan<'i>>, CompilerError> {
    let (_field_values, state_push_bytecode) = compile_contract_fields(&lowered_contract.fields, lowered_constants)?;
    let state_start = if state_push_bytecode.is_empty() { 0 } else { 1 };
    let state_end = checked_add(state_start, state_push_bytecode.len())?;

    let mut dry_recorder = DebugRecorder::new(CompileOptions::default(), lowered_contract)?;
    let mut plans = IndexMap::new();
    for function in &lowered_contract.functions {
        if !function.entrypoint {
            continue;
        }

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
            LayoutDirective::Record { recorder: handle.clone(), apply_layout: None },
        )?;

        let log = handle.borrow();
        let plan = decide_layout(&log.events, &vanilla_entry_bindings(function, &lowered_contract.fields))?;
        drop(log);
        plans.insert(function.name.clone(), plan);
    }
    Ok(plans)
}
