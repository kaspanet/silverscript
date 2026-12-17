use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::CompilerError;
use super::compile::home_allocation::{AltHomeSpec, HomeDecisions};
use super::compile::last_read::LastReadDecisions;
use super::compile::layout_planning::{LayoutEvent, LayoutEventKind, LayoutEventLog};
use indexmap::IndexSet;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::script_builder::ScriptBuilder;

trait ScriptBuilderStackBindingExt {
    fn drop_from_depth(&mut self, depth: i64) -> Result<(), CompilerError>;
    fn pick_from_depth(&mut self, depth: i64) -> Result<(), CompilerError>;
    fn roll_from_depth(&mut self, depth: i64) -> Result<(), CompilerError>;
}

impl ScriptBuilderStackBindingExt for ScriptBuilder {
    fn drop_from_depth(&mut self, depth: i64) -> Result<(), CompilerError> {
        // read: [a, ..., c] = [bottom ... top]
        match depth {
            // [x] -> []
            0 => {
                self.add_op(OpDrop)?;
            }
            // [x, a] -> [a]
            1 => {
                self.add_op(OpNip)?;
            }
            // [x, a, b] -> [a, b]
            2 => {
                self.add_op(OpRot)?;
                self.add_op(OpDrop)?;
            }
            _ => {
                // [..., x, ..., top] -> [..., ..., top]
                self.add_i64(depth)?;
                self.add_op(OpRoll)?;
                self.add_op(OpDrop)?;
            }
        }

        Ok(())
    }

    fn pick_from_depth(&mut self, depth: i64) -> Result<(), CompilerError> {
        // read: [a, ..., c] = [bottom ... top]
        match depth {
            // [x] -> [x, x]
            0 => {
                self.add_op(OpDup)?;
            }
            // [x, a] -> [x, a, x]
            1 => {
                self.add_op(OpOver)?;
            }
            _ => {
                // [..., x, ..., top] -> [..., x, ..., top, x]
                self.add_i64(depth)?;
                self.add_op(OpPick)?;
            }
        }

        Ok(())
    }

    fn roll_from_depth(&mut self, depth: i64) -> Result<(), CompilerError> {
        // read: [a, ..., c] = [bottom ... top]
        match depth {
            // [x] -> [x]
            0 => {}
            // [x, a] -> [a, x]
            1 => {
                self.add_op(OpSwap)?;
            }
            // [x, a, b] -> [a, b, x]
            2 => {
                self.add_op(OpRot)?;
            }
            _ => {
                // [..., x, ..., top] -> [..., ..., top, x]
                self.add_i64(depth)?;
                self.add_op(OpRoll)?;
            }
        }

        Ok(())
    }
}

/// One parked alt home. `reads_remaining` counts down from the
/// planned total as fetches fire, so branch clones of `StackBindings` track
/// their own path.
#[derive(Debug, Clone)]
struct AltSlot {
    name: String,
    total_reads: usize,
    reads_remaining: usize,
    fuse_at: usize,
}

/// Read countdown for one planned name. The plan carries one spec per
/// (binding, def-ordinal) lifetime, so the
/// counter also tracks a cursor into the plan's per-name spec run; every
/// model insert of a planned name re-seeds the countdown from the next
/// lifetime's spec (`reseed_last_read_counter`). Entry bindings never pass
/// through `insert_binding` after the plan attaches, so their first
/// lifetime is seeded directly at attach time.
#[derive(Debug, Clone)]
struct ReadCounter {
    name: String,
    /// Index of this name's first spec in `LastReadDecisions::consumes`
    /// (specs of one name are contiguous, ordered by def-ordinal).
    first_spec: usize,
    /// How many of this name's lifetimes have been seeded so far.
    next_offset: usize,
    reads_remaining: usize,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct StackBindings {
    // Logical equivalent of the runtime stack, stored top-to-bottom so index
    // equals depth (from top). Interior mutability because the
    // consume-on-last-read choke point removes bindings while holding `&self` (bindings
    // flow by shared reference through `ExprEnv`), mirroring the alt pattern
    // below; branch clones of `StackBindings` copy the set, so model state
    // stays per-path.
    stack: RefCell<IndexSet<String>>,
    /// Alt homes parked on the alternate stack, bottom-to-top.
    /// Interior mutability because the copy-fetch choke point holds `&self`
    /// (bindings flow by shared reference through `ExprEnv`); branch clones
    /// of `StackBindings` copy the slots, so fetch state stays per-path.
    alt: RefCell<Vec<AltSlot>>,
    /// Home decisions for this function (name-level data only).
    homes: Option<Rc<HomeDecisions>>,
    /// Consume-on-last-read plan, attached like the homes.
    last_read: Option<Rc<LastReadDecisions>>,
    /// Read countdowns for the planned bindings, initialized from the plan. SHARED across branch clones (`Rc`): the planning tape is a
    /// linear record of the both-arms emission, so a sibling arm's ticks
    /// count toward a root-defined binding's fuse exactly as the tape did;
    /// per-clone state would silently lose them and defuse the plan.
    read_counters: Rc<RefCell<Vec<ReadCounter>>>,
    /// Layout dry-pass recorder. `None` in every real emission pass, so the
    /// choke-point instrumentation below costs one `Option` check; when set,
    /// the layout planner is replaying this body to measure per-binding
    /// access costs. Shared through `Rc` so branch clones record into one
    /// tape in emission order.
    layout_recorder: Option<Rc<RefCell<LayoutEventLog>>>,
}

impl PartialEq for StackBindings {
    fn eq(&self, other: &Self) -> bool {
        // `IndexSet`'s default equality is set equality, which ignores order.
        // `StackBindings` equality should mean full stack-layout equality, so
        // we compare the ordered slices directly. Use `set_eq` for relaxed
        // same-bindings comparison.
        self.stack.borrow().as_slice() == other.stack.borrow().as_slice()
    }
}

impl Eq for StackBindings {}

impl StackBindings {
    pub(crate) fn from_order(ordered_names: Vec<String>) -> Self {
        let input_len = ordered_names.len();
        let stack: IndexSet<_> = ordered_names.into_iter().collect();
        assert_eq!(input_len, stack.len(), "stack binding order should not contain duplicates");
        Self { stack: RefCell::new(stack), ..Default::default() }
    }

    pub(crate) fn from_depths(depths: HashMap<String, i64>) -> Self {
        let mut ordered = depths.into_iter().collect::<Vec<_>>();
        ordered.sort_by_key(|(_, depth)| *depth);
        assert!(
            ordered.iter().enumerate().all(|(expected_depth, (_, depth))| *depth == expected_depth as i64),
            "illegal stack binding depths"
        );
        Self { stack: RefCell::new(ordered.into_iter().map(|(name, _)| name).collect()), ..Default::default() }
    }

    /// Attaches the layout dry-pass recorder for the next emission calls.
    pub(in crate::compiler) fn set_layout_recorder(&mut self, recorder: Option<Rc<RefCell<LayoutEventLog>>>) {
        self.layout_recorder = recorder;
    }

    /// Attaches the home decisions; must be set before the entry
    /// parks run at the layout gate.
    pub(in crate::compiler) fn set_homes(&mut self, homes: Option<Rc<HomeDecisions>>) {
        debug_assert!(self.alt.borrow().is_empty(), "homes must be attached before any parking");
        self.homes = homes;
    }

    /// Attaches the consume-on-last-read plan (after the param
    /// validation reads, which the plan must not count) and seeds one read
    /// countdown per planned binding.
    pub(in crate::compiler) fn set_last_read(&mut self, plan: Option<Rc<LastReadDecisions>>) {
        self.last_read = plan;
        let mut counters = Vec::new();
        if let Some(plan) = &self.last_read {
            let specs = &plan.consumes;
            let mut index = 0;
            while index < specs.len() {
                let name = specs[index].binding.clone();
                let first_spec = index;
                let mut counter = ReadCounter { name: name.clone(), first_spec, next_offset: 0, reads_remaining: 0 };
                if specs[index].entry {
                    // Entry bindings are inserted before the plan attaches;
                    // seed their (ordinal-0) lifetime here.
                    counter.reads_remaining = specs[index].total_reads;
                    counter.next_offset = 1;
                }
                while index < specs.len() && specs[index].binding == name {
                    index += 1;
                }
                counters.push(counter);
            }
        }
        *self.read_counters.borrow_mut() = counters;
    }

    /// Whether `name` has a planned consume (drop-skip gate).
    pub(in crate::compiler) fn is_planned_consume(&self, name: &str) -> bool {
        self.last_read.as_ref().is_some_and(|plan| plan.consumes.iter().any(|spec| spec.binding == name))
    }

    /// Whether `name` is an alt home whose death fuses into its final fetch
    /// (the fetch unparks it, so the death site legitimately finds no slot).
    fn is_fused_alt_home(&self, name: &str) -> bool {
        self.alt_home_spec(name).is_some_and(|spec| spec.fuse_at > 0)
    }

    pub(in crate::compiler) fn is_alt_home(&self, name: &str) -> bool {
        self.homes.as_ref().is_some_and(|homes| homes.alts.iter().any(|alt| alt.binding == name))
    }

    pub(in crate::compiler) fn is_remat(&self, name: &str) -> bool {
        self.homes.as_ref().is_some_and(|homes| homes.remat.iter().any(|remat| *remat == name))
    }

    fn alt_home_spec(&self, name: &str) -> Option<AltHomeSpec> {
        self.homes.as_ref().and_then(|homes| homes.alts.iter().find(|alt| alt.binding == name).cloned())
    }

    /// Opens/closes one branch region on the shared tape.
    pub(crate) fn push_layout_region(&self) {
        if let Some(recorder) = &self.layout_recorder {
            recorder.borrow_mut().push_region();
        }
    }

    pub(crate) fn pop_layout_region(&self) {
        if let Some(recorder) = &self.layout_recorder {
            recorder.borrow_mut().pop_region();
        }
    }

    /// Records a def marker with the initializer's emission width.
    pub(crate) fn record_def(&self, name: &str, actual_bytes: u64) {
        if let Some(recorder) = &self.layout_recorder {
            let region = recorder.borrow().region_path();
            recorder.borrow_mut().record(LayoutEvent {
                binding: name.to_string(),
                depth: self.depth(name).unwrap_or(0),
                actual_bytes,
                kind: LayoutEventKind::Def,
                region,
            });
        }
    }

    pub(crate) fn record_death(&self, name: &str, depth: i64, actual_bytes: u64) {
        if let Some(recorder) = &self.layout_recorder {
            let region = recorder.borrow().region_path();
            recorder.borrow_mut().record(LayoutEvent {
                binding: name.to_string(),
                depth,
                actual_bytes,
                kind: LayoutEventKind::Death,
                region,
            });
        }
    }

    /// Records a pair-collapse marker: the binding's read was served
    /// by one Op2Dup duplicating the top two model slots instead of an
    /// individual pick, so the tape marks the swallowed read for the
    /// plan-match expectation.
    pub(crate) fn record_pair_collapse_read(&self, name: &str) {
        if let Some(recorder) = &self.layout_recorder {
            let region = recorder.borrow().region_path();
            recorder.borrow_mut().record(LayoutEvent {
                binding: name.to_string(),
                depth: self.depth(name).unwrap_or(0),
                actual_bytes: 0,
                kind: LayoutEventKind::PairCollapseRead,
                region,
            });
        }
    }

    /// Parks a freshly defined let on the alternate stack: the
    /// initializer's value sits on the main-stack top and moves with one
    /// ToAltStack; the binding never enters the main model.
    pub(in crate::compiler) fn park_let_binding(&mut self, name: &str, builder: &mut ScriptBuilder) -> Result<(), CompilerError> {
        let spec = self.alt_home_spec(name).expect("park_let_binding requires an alt home");
        builder.add_op(OpToAltStack)?;
        self.alt.borrow_mut().push(AltSlot {
            name: name.to_string(),
            total_reads: spec.total_reads,
            reads_remaining: spec.total_reads,
            fuse_at: spec.fuse_at,
        });
        Ok(())
    }

    /// Parks the alt-homed entry bindings at the layout gate, topmost first,
    /// so each roll addresses the binding's current slot. Parked values
    /// leave the main model; survivors keep their relative order.
    pub(in crate::compiler) fn park_entry_homes(&mut self, builder: &mut ScriptBuilder) -> Result<(), CompilerError> {
        for name in self.binding_order() {
            if !self.is_alt_home(&name) {
                continue;
            }
            let depth = self.depth(&name).expect("entry binding exists before parking");
            builder.roll_from_depth(depth)?;
            builder.add_op(OpToAltStack)?;
            let spec = self.alt_home_spec(&name).expect("is_alt_home checked");
            self.remove_binding(&name);
            self.alt.borrow_mut().push(AltSlot {
                name: name.clone(),
                total_reads: spec.total_reads,
                reads_remaining: spec.total_reads,
                fuse_at: spec.fuse_at,
            });
        }
        Ok(())
    }

    /// Emits FromAlt+Drop for every still-parked home (death
    /// cleanup). Homes whose death was fused into their last fetch are
    /// already unparked and emit nothing.
    pub(in crate::compiler) fn emit_alt_home_cleanups(&self, builder: &mut ScriptBuilder) -> Result<(), CompilerError> {
        while self.alt.borrow_mut().pop().is_some() {
            builder.add_op(OpFromAltStack)?;
            builder.add_op(OpDrop)?;
        }
        Ok(())
    }

    /// Alt-home position from the alternate stack top, for debugger
    /// snapshots of parked bindings.
    pub(crate) fn alt_position(&self, name: &str) -> Option<i64> {
        let alt = self.alt.borrow();
        let index = alt.iter().rposition(|slot| slot.name == name)?;
        Some((alt.len() - 1 - index) as i64)
    }

    /// Number of bindings parked on the alternate stack right now.
    pub(crate) fn alt_len(&self) -> usize {
        self.alt.borrow().len()
    }

    /// Emits `emit(builder)` and, when a layout recorder is attached and not
    /// paused, logs one access event with the exact byte count it produced.
    fn emit_and_record(
        &self,
        name: &str,
        depth: i64,
        kind: LayoutEventKind,
        builder: &mut ScriptBuilder,
        emit: impl FnOnce(&mut ScriptBuilder) -> Result<(), CompilerError>,
    ) -> Result<(), CompilerError> {
        let start = builder.script().len();
        emit(builder)?;
        if let Some(recorder) = &self.layout_recorder {
            let region = recorder.borrow().region_path();
            recorder.borrow_mut().record(LayoutEvent {
                binding: name.to_string(),
                depth,
                actual_bytes: (builder.script().len() - start) as u64,
                kind,
                region,
            });
        }
        Ok(())
    }

    pub(crate) fn len(&self) -> usize {
        self.stack.borrow().len()
    }

    pub(crate) fn contains(&self, name: &str) -> bool {
        self.stack.borrow().contains(name)
    }

    pub(crate) fn depth(&self, name: &str) -> Option<i64> {
        self.stack.borrow().get_index_of(name).map(|index| index as i64)
    }

    #[allow(dead_code)]
    pub(crate) fn names(&self) -> Vec<String> {
        self.stack.borrow().iter().cloned().collect()
    }

    #[allow(dead_code)]
    pub(crate) fn clone_depths(&self) -> HashMap<String, i64> {
        self.stack.borrow().iter().cloned().enumerate().map(|(depth, name)| (name, depth as i64)).collect()
    }

    pub(crate) fn binding_order(&self) -> Vec<String> {
        self.stack.borrow().iter().cloned().collect()
    }

    pub(crate) fn set_eq(&self, other: &Self) -> bool {
        // default `IndexSet` equality is set equality (i.e., order can differ)
        *self.stack.borrow() == *other.stack.borrow()
    }

    pub(crate) fn insert_binding(&mut self, name: &str, depth: i64) {
        {
            let mut stack = self.stack.borrow_mut();
            assert!((0..=stack.len() as i64).contains(&depth), "depth out of bounds: {depth}");
            let target_index = depth as usize;
            assert!(stack.insert_before(target_index, name.to_string()).1, "binding already exists: {name}");
        }
        // Every model insert of a planned name opens
        // its next lifetime; re-seed the countdown from that lifetime's
        // spec. No-op for unplanned names and plan-free passes.
        self.reseed_last_read_counter(name);
    }

    /// Re-seeds `name`'s countdown for its next planned lifetime. Exhausting
    /// the name's spec run defuses the counter (reads stay picks; a
    /// misaligned plan declines at the verify pass, never emits wrong code).
    fn reseed_last_read_counter(&self, name: &str) {
        let Some(plan) = self.last_read.clone() else { return };
        let mut counters = self.read_counters.borrow_mut();
        let Some(counter) = counters.iter_mut().find(|counter| counter.name == name) else { return };
        let index = counter.first_spec + counter.next_offset;
        match plan.consumes.get(index) {
            Some(spec) if spec.binding == name => {
                counter.reads_remaining = spec.total_reads;
                counter.next_offset += 1;
            }
            _ => counter.reads_remaining = 0,
        }
    }

    pub(crate) fn push_binding(&mut self, name: &str) {
        self.insert_binding(name, 0);
    }

    pub(in crate::compiler) fn remove_binding(&mut self, name: &str) {
        assert!(self.stack.borrow_mut().shift_remove(name), "removed binding {name} should exist");
    }

    fn move_binding_to_top(&mut self, name: &str) {
        let mut stack = self.stack.borrow_mut();
        let from = stack.get_index_of(name).expect("binding should exist before moving to top");
        stack.move_index(from, 0);
    }

    /// Emits stack ops to remove the named bindings while preserving the
    /// relative order of all surviving bindings.
    ///
    /// The removal order is current top-to-bottom among the bindings being
    /// removed, which minimizes the total `ROLL+DROP` strategy cost.
    /// Alt-homed members are not in the main model: a still-parked
    /// home unparks with FromAlt+Drop (its death records no tape event; the
    /// plan-match expectation filters those out), and a fused-death home is
    /// already unparked and emits nothing.
    pub(crate) fn emit_drop_bindings(&mut self, names: &[String], builder: &mut ScriptBuilder) -> Result<(), CompilerError> {
        if names.is_empty() {
            return Ok(());
        }

        let names_to_remove = names.iter().cloned().collect::<HashSet<_>>();
        // Last-read gate: a name that already left the model must be a
        // planned consume (its final read rolled it away, so the death is
        // skipped and only the types cleanup remains). Anything else is a
        // real model bug and must surface, not silently leak a stack value.
        let mut skipped: Vec<&String> = Vec::new();
        for name in names {
            if self.contains(name) || self.alt.borrow().iter().any(|slot| slot.name == *name) {
                continue;
            }
            // Legitimate absences: a planned consume (rolled away at its
            // final read) or an alt home whose death was fused
            // into its last fetch (unparked there, so neither the model nor
            // the alt list still holds it). Anything else is a real model
            // bug and must surface, not silently leak a stack value.
            if !self.is_planned_consume(name) && !self.is_fused_alt_home(name) {
                return Err(CompilerError::Unsupported(format!("binding '{name}' left the model before its drop")));
            }
            skipped.push(name);
        }
        debug_assert!(
            skipped.iter().all(|name| self.is_planned_consume(name) || self.is_fused_alt_home(name)),
            "drop skips must all be planned consumes or fused homes: {skipped:?}"
        );
        for name in self.binding_order() {
            if !names_to_remove.contains(&name) {
                continue;
            }

            let depth = self.depth(&name).expect("binding should exist before dropping");
            let start = builder.script().len();
            builder.drop_from_depth(depth)?;
            self.record_death(&name, depth, (builder.script().len() - start) as u64);

            self.remove_binding(&name);
        }

        let mut parked: Vec<String> = Vec::new();
        for name in names {
            if self.alt.borrow().iter().any(|slot| slot.name == *name) {
                parked.push(name.clone());
            }
        }
        // Unparking emits pure discards (FromAlt+Drop) that address no
        // main-stack depth, so they can follow the main drops in any order;
        // the homes being dropped are necessarily alt-stack tops because the
        // LIFO simulation forbids a home dying beneath a live one.
        for name in parked {
            let index = self.alt.borrow().iter().rposition(|slot| slot.name == name).expect("membership checked above");
            self.alt.borrow_mut().remove(index);
            builder.add_op(OpFromAltStack)?;
            builder.add_op(OpDrop)?;
        }

        Ok(())
    }

    /// Rewrites the physical stack after rebinding an existing binding and
    /// updates the binding model to reflect the new stack shape.
    ///
    /// Assumptions:
    /// - `name` is already bound in this `StackBindings`
    /// - the newly computed RHS value is currently on top of the stack
    /// - the compiler wants the rebound name to move to depth `0`
    ///
    /// Operationally, this rolls the old bound value to the top, drops it, and
    /// leaves the newly computed RHS value at the top. The binding model is
    /// then updated so:
    /// - `name` becomes depth `0`
    /// - bindings that were above the old slot shift by `+1`
    /// - deeper bindings keep their previous depths
    pub(crate) fn emit_update_stack_for_rebinding(&mut self, name: &str, builder: &mut ScriptBuilder) -> Result<(), CompilerError> {
        if self.alt_home_spec(name).is_some() {
            // Unreachable by construction (rebound bindings are rebind-ineligible
            // for alt homes), but degrade to an error instead of a panic so a
            // diverging plan surfaces as a verify-fallback decline.
            return Err(CompilerError::Unsupported(format!("alt-homed binding '{name}' cannot be rebound in place")));
        }
        let depth = self.depth(name).expect("binding should exist before stack rebinding");

        self.emit_and_record(name, depth, LayoutEventKind::RebindCleanup, builder, |builder| builder.drop_from_depth(depth + 1))?;

        self.move_binding_to_top(name);

        Ok(())
    }

    /// Moves an existing binding to the runtime stack top and updates the
    /// binding model to match. This is useful for in-place updates where the
    /// old bound value is about to be consumed to compute the new one.
    pub(crate) fn emit_move_binding_to_top(&mut self, name: &str, builder: &mut ScriptBuilder) -> Result<(), CompilerError> {
        if self.alt_home_spec(name).is_some() {
            // See emit_update_stack_for_rebinding: plan divergence declines
            // through the verify fallback rather than panicking here.
            return Err(CompilerError::Unsupported(format!("alt-homed binding '{name}' cannot be rolled to top")));
        }
        let depth = self.depth(name).expect("binding should exist before moving to top");
        self.emit_and_record(name, depth, LayoutEventKind::ConsumeRoll, builder, |builder| builder.roll_from_depth(depth))?;
        self.move_binding_to_top(name);
        Ok(())
    }

    /// Emits a copy of the named binding onto the runtime stack top.
    ///
    /// `stack_depth` accounts for transient values already pushed above the
    /// logical binding layout during expression compilation.
    ///
    /// Alt-home branch: the home must be the alternate-stack top
    /// (the LIFO simulation guarantees this for the planned read order). A
    /// non-final fetch copies with FromAlt+Dup+ToAlt (net main-stack +1,
    /// home intact, same contract as a pick); the planned final fetch of a
    /// fused death moves with a bare FromAlt and unparks the home.
    pub(crate) fn emit_copy_binding_to_top(
        &self,
        name: &str,
        stack_depth: &mut i64,
        builder: &mut ScriptBuilder,
    ) -> Result<bool, CompilerError> {
        let alt_position = self.alt.borrow().iter().rposition(|slot| slot.name == name);
        if let Some(position) = alt_position {
            let alt_len = self.alt.borrow().len();
            if position != alt_len - 1 {
                return Err(CompilerError::Unsupported(format!(
                    "alt home for '{name}' is not on the alternate-stack top; home plan diverged from the emitted read order"
                )));
            }
            let (total_reads, reads_remaining, fuse_at) = {
                let alt = self.alt.borrow();
                let slot = &alt[position];
                (slot.total_reads, slot.reads_remaining, slot.fuse_at)
            };
            let occurrence = total_reads.saturating_sub(reads_remaining) + 1;
            let fused = fuse_at > 0 && occurrence == fuse_at;
            let start = builder.script().len();
            builder.add_op(OpFromAltStack)?;
            if fused {
                self.alt.borrow_mut().remove(position);
            } else {
                builder.add_op(OpDup)?;
                builder.add_op(OpToAltStack)?;
                self.alt.borrow_mut()[position].reads_remaining = reads_remaining.saturating_sub(1);
            }
            if let Some(recorder) = &self.layout_recorder {
                let region = recorder.borrow().region_path();
                recorder.borrow_mut().record(LayoutEvent {
                    binding: name.to_string(),
                    depth: (alt_len - 1 - position) as i64,
                    actual_bytes: (builder.script().len() - start) as u64,
                    kind: LayoutEventKind::ReadPick,
                    region,
                });
            }
            *stack_depth += 1;
            return Ok(true);
        }

        // The planned final read consumes the binding. The
        // countdown ticks only at main-model reads (alt fetches returned
        // above; in-place and pair-collapse reads never reach this choke
        // point), matching the ReadPick events the planning tape
        // counted.
        if self.tick_last_read(name)? {
            let Some(index) = self.depth(name) else {
                // Degrade, don't panic: a plan divergence surfaces as a
                // compile error inside the verify pass and declines there.
                return Err(CompilerError::Unsupported(format!("planned last-read consume on missing binding '{name}'")));
            };
            let access_depth = index + *stack_depth;
            self.emit_and_record(name, access_depth, LayoutEventKind::ConsumeLastRead, builder, |builder| {
                builder.roll_from_depth(access_depth)
            })?;
            assert!(self.stack.borrow_mut().shift_remove(name), "consumed binding {name} should exist");
            *stack_depth += 1;
            return Ok(true);
        }

        let Some(index) = self.depth(name) else {
            return Ok(false);
        };

        let access_depth = index + *stack_depth;
        self.emit_and_record(name, access_depth, LayoutEventKind::ReadPick, builder, |builder| builder.pick_from_depth(access_depth))?;
        *stack_depth += 1;
        Ok(true)
    }

    /// Ticks the countdown for `name` and returns whether this
    /// read is the planned final one. The caller turns the fuse into a
    /// `CompilerError::Unsupported` when the binding already left the model
    /// (plan divergence; the verify pass declines on it).
    fn tick_last_read(&self, name: &str) -> Result<bool, CompilerError> {
        let Some(plan) = &self.last_read else { return Ok(false) };
        if !plan.consumes.iter().any(|spec| spec.binding == name) {
            return Ok(false);
        }
        let mut counters = self.read_counters.borrow_mut();
        let Some(counter) = counters.iter_mut().find(|counter| counter.name == name) else {
            return Ok(false);
        };
        if counter.reads_remaining == 0 {
            // An extra read beyond the plan: keep the value pickable (the
            // wire stays correct) and let the plan-match verify decline.
            return Ok(false);
        }
        counter.reads_remaining -= 1;
        Ok(counter.reads_remaining == 0)
    }

    /// Emits code to transform the current runtime stack layout into
    /// `target_bindings`.
    ///
    /// This first tries the bounded local-op fast path, then falls back to the
    /// suffix-rebuild strategy using altstack.
    pub(crate) fn emit_stack_reordering(&self, target_bindings: &Self, builder: &mut ScriptBuilder) -> Result<(), CompilerError> {
        if self == target_bindings {
            return Ok(());
        }

        let permutation = Permutation::from_orders(self, target_bindings);

        if let Some(opcodes) = permutation.local_stack_reordering_opcodes() {
            builder.add_ops(&opcodes)?;
            return Ok(());
        }

        let keep_start = permutation.longest_keepable_suffix_start();
        let move_prefix: Vec<String> = target_bindings.stack.borrow().iter().take(keep_start).cloned().collect();
        let mut remaining_stack = self.stack.borrow().clone();

        for name in &move_prefix {
            let index = remaining_stack.get_index_of(name).expect("binding existence was asserted above");
            let depth = index as i64;

            builder.roll_from_depth(depth)?;
            builder.add_op(OpToAltStack)?;

            remaining_stack.shift_remove_index(index);
        }

        debug_assert!(remaining_stack.iter().eq(target_bindings.stack.borrow()[move_prefix.len()..].iter()));

        for _ in 0..move_prefix.len() {
            builder.add_op(OpFromAltStack)?;
        }
        Ok(())
    }
}

/// A permutation over stack positions, represented in target-indexed form.
///
/// Read as:
/// `target[i] = current[indices[i]]`
///
/// So `indices[i]` tells us which current slot should fill target slot `i`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Permutation {
    indices: Vec<usize>,
}

impl Permutation {
    fn identity(len: usize) -> Self {
        Self { indices: (0..len).collect() }
    }

    /// Builds the permutation that transforms `current_order` into
    /// `target_order`.
    ///
    /// Example:
    /// - current: [a, b, c, d]
    /// - target:  [c, d, a, b]
    /// - indices: [2, 3, 0, 1]
    fn from_orders(current_order: &StackBindings, target_order: &StackBindings) -> Self {
        assert!(current_order.set_eq(target_order), "stack reconciliation requires both layouts to contain the same bindings");
        Self {
            indices: target_order
                .stack
                .borrow()
                .iter()
                .map(|name| current_order.stack.borrow().get_index_of(name).expect("set equal"))
                .collect(),
        }
    }

    fn len(&self) -> usize {
        self.indices.len()
    }

    /// Returns the start index of the longest keepable target suffix.
    ///
    /// Once the target layout is expressed as positions in the current layout,
    /// a keepable suffix is exactly a suffix whose positions stay strictly
    /// increasing left-to-right.
    ///
    /// Example:
    /// - `current = [a, b, c, d, e]`
    /// - `target  = [c, a, b, d, e]`
    /// - permutation indices are `[2, 0, 1, 3, 4]`
    /// - the longest increasing suffix is `[0, 1, 3, 4]`
    /// - so the function returns `1`, meaning only `[c]` must move
    fn longest_keepable_suffix_start(&self) -> usize {
        let mut j = self.indices.len();
        while j > 1 && self.indices[j - 2] < self.indices[j - 1] {
            j -= 1;
        }
        j.saturating_sub(1)
    }

    /// Searches the bounded local opcode space and returns the first 1- or 2-op
    /// sequence that exactly realizes this permutation.
    fn local_stack_reordering_opcodes(&self) -> Option<Vec<u8>> {
        let local_ops = [OpSwap, OpRot, Op2Swap, Op2Rot];
        let identity = Self::identity(self.len());

        for opcode in local_ops {
            if let Some(next) = identity.apply_local_opcode(opcode)
                && next == *self
            {
                return Some(vec![opcode]);
            }
        }

        for first in local_ops {
            let Some(mid) = identity.apply_local_opcode(first) else {
                continue;
            };
            for second in local_ops {
                if let Some(next) = mid.apply_local_opcode(second)
                    && next == *self
                {
                    return Some(vec![first, second]);
                }
            }
        }

        None
    }

    /// Applies one local stack opcode to this target-as-current-index
    /// permutation.
    ///
    /// This is the symbolic counterpart of the small bounded search used by
    /// `local_stack_reordering_opcodes`: it predicts what `SWAP`, `ROT`,
    /// `2SWAP`, or `2ROT` would do to the top portion of the current layout.
    ///
    /// Returns `None` when:
    /// - the opcode is not part of that local search space, or
    /// - the current stack is too short for the opcode to apply.
    #[allow(non_upper_case_globals)]
    fn apply_local_opcode(&self, opcode: u8) -> Option<Self> {
        let mut next = self.indices.clone();
        match opcode {
            OpSwap if next.len() >= 2 => {
                next.swap(0, 1);
            }
            OpRot if next.len() >= 3 => {
                next[..3].rotate_right(1);
            }
            Op2Swap if next.len() >= 4 => {
                next[..4].rotate_left(2);
            }
            Op2Rot if next.len() >= 6 => {
                next[..6].rotate_right(2);
            }
            _ => return None,
        }
        Some(Self { indices: next })
    }

    #[cfg(test)]
    fn apply_to<T: Clone>(&self, canonical_order: &[T]) -> Vec<T> {
        self.indices.iter().map(|&index| canonical_order[index].clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use super::{Permutation, StackBindings};
    use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
    use kaspa_consensus_core::tx::PopulatedTransaction;
    use kaspa_txscript::caches::Cache;
    use kaspa_txscript::opcodes::codes::*;
    use kaspa_txscript::script_builder::ScriptBuilder;
    use kaspa_txscript::{EngineFlags, TxScriptEngine, deserialize_i64};

    fn bindings(depths: &[(&str, i64)]) -> StackBindings {
        StackBindings::from_depths(depths.iter().map(|(name, depth)| ((*name).to_string(), *depth)).collect::<HashMap<_, _>>())
    }

    fn names(order: &[&str]) -> Vec<String> {
        order.iter().map(|name| (*name).to_string()).collect()
    }

    fn permutation(current: &[&str], target: &[&str]) -> Permutation {
        let current_bindings = StackBindings::from_order(names(current));
        let target_bindings = StackBindings::from_order(names(target));
        Permutation::from_orders(&current_bindings, &target_bindings)
    }

    /// Executes a raw script and decodes the resulting main stack as integers.
    ///
    /// The returned order matches txscript's raw stack iteration order, which
    /// is bottom-to-top in `Stack::inner`.
    fn execute_script_and_decode_stack(script: Vec<u8>) -> Vec<i64> {
        let reused_values = SigHashReusedValuesUnsync::new();
        let sig_cache = Cache::new(128);
        let stacks = TxScriptEngine::<PopulatedTransaction, SigHashReusedValuesUnsync>::from_script(
            &script,
            &reused_values,
            &sig_cache,
            EngineFlags::default(),
        )
        .execute_and_return_stacks()
        .expect("script executes");

        stacks.dstack.iter().map(|entry| deserialize_i64(entry).expect("stack entry decodes to int")).collect()
    }

    /// Executes local stack ops against a logical top-to-bottom test stack.
    ///
    /// This helper bridges between the test model and txscript's push/stack
    /// ordering so the rest of the test can stay in top-to-bottom terms.
    fn execute_local_opcode_sequence_top_to_bottom(values_top_to_bottom: &[i64], opcodes: &[u8]) -> Vec<i64> {
        let mut script = ScriptBuilder::new();
        for value in values_top_to_bottom.iter().rev() {
            script.add_i64(*value).expect("push test value");
        }
        script.add_ops(opcodes).expect("append local opcodes");
        let mut result = execute_script_and_decode_stack(script.drain());
        // Normalize the engine's raw bottom-to-top order back into the logical
        // top-to-bottom order used by `StackBindings` and `apply_local_opcode`.
        result.reverse();
        result
    }

    /// Enumerates the one- and two-op local sequences in planner search order.
    ///
    /// The sweep test uses this to compare the planner against the same
    /// canonical ordering it uses internally.
    fn local_opcode_sequences_in_search_order() -> Vec<Vec<u8>> {
        let local_ops = [OpSwap, OpRot, Op2Swap, Op2Rot];
        let mut sequences = Vec::new();
        sequences.extend(local_ops.iter().map(|opcode| vec![*opcode]));
        for first in local_ops {
            for second in local_ops {
                sequences.push(vec![first, second]);
            }
        }
        sequences
    }

    #[test]
    fn rebinding_moves_name_to_top_and_shifts_shallower_bindings() {
        let mut stack_bindings = bindings(&[("a", 0), ("b", 1), ("c", 2)]);
        let mut builder = ScriptBuilder::new();

        stack_bindings.emit_update_stack_for_rebinding("b", &mut builder).expect("rebind stack slot");

        assert_eq!(builder.drain(), vec![OpRot, OpDrop]);
        assert_eq!(stack_bindings.binding_order(), names(&["b", "a", "c"]));
        assert_eq!(stack_bindings.depth("b"), Some(0));
        assert_eq!(stack_bindings.depth("a"), Some(1));
        assert_eq!(stack_bindings.depth("c"), Some(2));
    }

    #[test]
    fn drop_bindings_uses_drop_for_top_and_roll_for_deeper_entries() {
        let mut stack_bindings = bindings(&[("a", 0), ("b", 1), ("c", 2)]);
        let mut builder = ScriptBuilder::new();

        stack_bindings.emit_drop_bindings(&names(&["a", "c"]), &mut builder).expect("drop selected bindings");

        assert_eq!(builder.drain(), vec![OpDrop, OpNip]);
        assert_eq!(stack_bindings.binding_order(), names(&["b"]));
    }

    #[test]
    fn stack_reordering_uses_local_swap_when_available() {
        let stack_bindings = bindings(&[("a", 0), ("b", 1)]);
        let target_bindings = bindings(&[("b", 0), ("a", 1)]);
        let mut builder = ScriptBuilder::new();

        stack_bindings.emit_stack_reordering(&target_bindings, &mut builder).expect("reorder with swap");

        assert_eq!(builder.drain(), vec![OpSwap]);
    }

    #[test]
    fn stack_reordering_uses_suffix_rebuild_for_non_local_permutation() {
        let current_order = names(&["a", "b", "c", "e", "d"]);
        let target_order = names(&["a", "b", "c", "d", "e"]);
        let current_bindings = StackBindings::from_order(current_order.clone());
        let target_bindings = StackBindings::from_order(target_order.clone());
        assert_eq!(Permutation::from_orders(&current_bindings, &target_bindings).local_stack_reordering_opcodes(), None);

        let mut builder = ScriptBuilder::new();

        current_bindings.emit_stack_reordering(&target_bindings, &mut builder).expect("reorder with suffix rebuild");

        let script = builder.drain();
        assert!(script.contains(&OpToAltStack));
        assert!(script.contains(&OpFromAltStack));

        let mut script_builder = ScriptBuilder::new();
        for value in [5, 4, 3, 2, 1] {
            script_builder.add_i64(value).expect("push test value");
        }
        script_builder.add_ops(&script).expect("append reordering ops");

        assert_eq!(execute_script_and_decode_stack(script_builder.drain()), vec![4, 5, 3, 2, 1]);
    }

    #[test]
    fn longest_keepable_suffix_start_finds_maximal_target_suffix() {
        let cases = [
            (vec!["a", "b", "c"], vec!["a", "b", "c"], 0),
            (vec!["a", "c", "b", "d"], vec!["a", "b", "c", "d"], 2),
            // move:        ↓
            // current: [a, b, c]
            // target:  [b, a, c]
            // keep:        ^^^^
            (vec!["a", "b", "c"], vec!["b", "a", "c"], 1),
            // move:           ↓
            // current: [a, b, c]
            // target:  [c, a, b]
            // keep:        ^^^^
            (vec!["a", "b", "c"], vec!["c", "a", "b"], 1),
            (vec!["a", "b", "c"], vec!["a", "c", "b"], 2),
            // move:        ↓  ↓  ↓
            // current: [a, b, c, d]
            // target:  [b, c, d, a]
            // keep:              ^
            (vec!["a", "b", "c", "d"], vec!["b", "c", "d", "a"], 3),
            (vec!["a", "b", "c", "d"], vec!["a", "d", "b", "c"], 2),
            (vec!["a", "b", "c", "d"], vec!["c", "d", "a", "b"], 2),
            (vec!["x"], vec!["x"], 0),
            (vec!["x", "y"], vec!["y", "x"], 1),
            (vec!["a", "b", "c", "d"], vec!["a", "b", "d", "c"], 3),
            // move:           ↓
            // current: [a, b, c, d, e]
            // target:  [c, a, b, d, e]
            // keep:        ^^^^^^^^^^
            (vec!["a", "b", "c", "d", "e"], vec!["c", "a", "b", "d", "e"], 1),
            // move:              ↓
            // current: [a, b, c, d]
            // target:  [d, a, b, c]
            // keep:        ^^^^^^^
            (vec!["a", "b", "c", "d"], vec!["d", "a", "b", "c"], 1),
            // move:        ↓  ↓  ↓
            // current: [a, b, c, d]
            // target:  [d, c, b, a]
            // keep:              ^
            (vec!["a", "b", "c", "d"], vec!["d", "c", "b", "a"], 3),
            // move:                 ↓
            // current: [a, b, c, d, e]
            // target:  [e, a, b, c, d]
            // keep:        ^^^^^^^^^^
            (vec!["a", "b", "c", "d", "e"], vec!["e", "a", "b", "c", "d"], 1),
            // move:        ↓     ↓
            // current: [a, b, c, d, e, f]
            // target:  [b, d, a, c, e, f]
            // keep:           ^^^^^^^^^^
            (vec!["a", "b", "c", "d", "e", "f"], vec!["b", "d", "a", "c", "e", "f"], 2),
        ];

        for (current, target, expected_start) in cases {
            let actual_start = permutation(&current, &target).longest_keepable_suffix_start();
            assert_eq!(actual_start, expected_start, "current={current:?} target={target:?}");
        }
    }

    #[test]
    fn local_stack_reordering_search_finds_two_op_sequence() {
        let current = names(&["a", "b", "c"]);
        let target = names(&["b", "c", "a"]);

        let current_bindings = StackBindings::from_order(current.clone());
        let target_bindings = StackBindings::from_order(target.clone());
        let opcodes = Permutation::from_orders(&current_bindings, &target_bindings)
            .local_stack_reordering_opcodes()
            .expect("two-op local sequence");
        assert_eq!(opcodes.len(), 2);

        let mut reordered = Permutation::identity(current.len());
        for opcode in opcodes {
            reordered = reordered.apply_local_opcode(opcode).expect("planned local opcode should apply");
        }
        assert_eq!(reordered.apply_to(&current), target);
    }

    #[test]
    fn apply_local_opcode_matches_stack_machine_rotation_direction() {
        assert_eq!(Permutation::identity(3).apply_local_opcode(OpRot).map(|p| p.indices), Some(vec![2, 0, 1]));
        assert_eq!(Permutation::identity(4).apply_local_opcode(Op2Swap).map(|p| p.indices), Some(vec![2, 3, 0, 1]));
        assert_eq!(Permutation::identity(6).apply_local_opcode(Op2Rot).map(|p| p.indices), Some(vec![4, 5, 0, 1, 2, 3]));
        assert_eq!(Permutation::identity(1).apply_local_opcode(OpSwap), None);
    }

    #[test]
    fn apply_local_opcode_check_against_script_engine() {
        let executable_cases =
            [(2, OpSwap), (10, OpSwap), (3, OpRot), (10, OpRot), (4, Op2Swap), (10, Op2Swap), (6, Op2Rot), (10, Op2Rot)];

        for (stack_len, opcode) in executable_cases {
            let values = (0..stack_len).map(i64::from).collect::<Vec<_>>();
            let current_order = values.iter().map(ToString::to_string).collect::<Vec<_>>();
            let expected_order = Permutation::identity(current_order.len())
                .apply_local_opcode(opcode)
                .expect("opcode should apply to labeled stack")
                .apply_to(&current_order);
            let actual_order = execute_local_opcode_sequence_top_to_bottom(&values, &[opcode])
                .into_iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>();

            assert_eq!(actual_order, expected_order, "opcode {opcode} should match apply_local_opcode permutation");
        }

        assert_eq!(Permutation::identity(1).apply_local_opcode(OpSwap), None);
    }

    /// This test validates the local stack-reordering fast path in four steps:
    ///
    /// 1. Start from a named stack longer than any local opcode touches.
    /// 2. Sweep every one- and two-op local sequence in planner search order.
    /// 3. Use the script engine as the ground truth for the target order each
    ///    sequence actually reaches, and only keep the first sequence that
    ///    reaches each distinct target.
    /// 4. For each non-identity target, assert that both
    ///    `local_stack_reordering_opcodes` and `emit_stack_reordering`
    ///    choose exactly that same sequence. For identity targets, only
    ///    check the outer `emit_stack_reordering` fast path.
    #[test]
    fn local_stack_reordering_and_emit_match_canonical_one_or_two_op_sequences() {
        let initial_values = vec![11, 22, 33, 44, 55, 66, 77, 88];
        let initial_order = (0..initial_values.len()).map(|index| format!("v{index}")).collect::<Vec<_>>();
        let value_to_label = initial_values.iter().copied().zip(initial_order.iter().cloned()).collect::<HashMap<_, _>>();
        let mut seen_targets = HashSet::new();

        for source_opcodes in local_opcode_sequences_in_search_order() {
            // Derive the target layout from the real engine.
            let target_values = execute_local_opcode_sequence_top_to_bottom(&initial_values, &source_opcodes);
            let target_order = target_values
                .iter()
                .map(|value| value_to_label.get(value).expect("target value should map to initial label").clone())
                .collect::<Vec<_>>();
            // Only test the first sequence that reaches each target, which is
            // the same sequence the planner should pick for that target.
            if !seen_targets.insert(target_order.clone()) {
                continue;
            }

            let current_bindings = StackBindings::from_order(initial_order.clone());
            let target_bindings = StackBindings::from_order(target_order.clone());

            if target_order != initial_order {
                assert_eq!(
                    Permutation::from_orders(&current_bindings, &target_bindings).local_stack_reordering_opcodes(),
                    Some(source_opcodes.clone()),
                    "planner should choose the first matching local sequence for target {target_order:?}"
                );
            }

            let mut builder = ScriptBuilder::new();
            current_bindings.emit_stack_reordering(&target_bindings, &mut builder).expect("emit stack reordering");

            assert_eq!(
                builder.drain(),
                if target_order == initial_order { vec![] } else { source_opcodes.clone() },
                "emit_stack_reordering should emit the first matching local sequence for target {target_order:?}"
            );
        }
    }

    #[test]
    fn emitted_stack_reordering_matches_engine_execution() {
        let stack_bindings = bindings(&[("a", 0), ("b", 1), ("c", 2), ("e", 3), ("d", 4)]);
        let target_bindings = bindings(&[("a", 0), ("b", 1), ("c", 2), ("d", 3), ("e", 4)]);

        let mut reorder_builder = ScriptBuilder::new();
        stack_bindings.emit_stack_reordering(&target_bindings, &mut reorder_builder).expect("emit stack reordering");

        let mut script = ScriptBuilder::new();
        for value in [5, 4, 3, 2, 1] {
            script.add_i64(value).expect("push test value");
        }
        script.add_ops(&reorder_builder.drain()).expect("append reordering ops");

        assert_eq!(execute_script_and_decode_stack(script.drain()), vec![4, 5, 3, 2, 1]);
    }

    #[test]
    fn emitted_rebinding_matches_engine_execution() {
        let mut stack_bindings = bindings(&[("a", 0), ("b", 1), ("c", 2)]);
        let mut rebinding_builder = ScriptBuilder::new();
        stack_bindings.emit_update_stack_for_rebinding("b", &mut rebinding_builder).expect("emit rebinding update");

        let mut script = ScriptBuilder::new();
        for value in [3, 2, 1, 9] {
            script.add_i64(value).expect("push test value");
        }
        script.add_ops(&rebinding_builder.drain()).expect("append rebinding ops");

        assert_eq!(execute_script_and_decode_stack(script.drain()), vec![3, 1, 9]);
        assert_eq!(stack_bindings.binding_order(), names(&["b", "a", "c"]));
    }
}
