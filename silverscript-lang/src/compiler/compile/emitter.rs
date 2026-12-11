use super::*;

/// Emits bytecode while tracking the number of temporary stack values.
///
/// Named values are tracked separately by `StackBindings`; this type only
/// accounts for values produced and consumed while compiling an expression or
/// another self-contained bytecode fragment.
pub(super) struct ScriptEmitter<'a> {
    builder: &'a mut ScriptBuilder,
    stack_depth: i64,
    /// Set when an identifier read consumed a rolled binding slot in place
    /// instead of emitting a pick (consume-on-rebind mode). The consumed slot
    /// still counts as the expression's net-produced value, so the
    /// exactly-one-value assertion adds it back.
    consumed_in_place: bool,
}

impl<'a> ScriptEmitter<'a> {
    pub(super) fn new(builder: &'a mut ScriptBuilder, stack_depth: i64) -> Self {
        Self { builder, stack_depth, consumed_in_place: false }
    }

    pub(super) fn stack_depth(&self) -> i64 {
        self.stack_depth
    }

    pub(super) fn consumed_in_place(&self) -> bool {
        self.consumed_in_place
    }

    pub(super) fn mark_consumed_in_place(&mut self) {
        self.consumed_in_place = true;
    }

    pub(super) fn set_stack_depth(&mut self, stack_depth: i64) {
        self.stack_depth = stack_depth;
    }

    pub(super) fn push_int(&mut self, value: i64) -> Result<(), CompilerError> {
        self.builder.add_i64(value)?;
        self.stack_depth += 1;
        Ok(())
    }

    pub(super) fn push_data(&mut self, value: &[u8]) -> Result<(), CompilerError> {
        // Canonical encoding: a single byte in 1..=16 (and 0x81) becomes the
        // element-identical OpN/Op1Negate instead of a 2-byte OpData# push.
        // `[0x00]` keeps OpData1 — Op0 pushes an empty element, not a 1-byte
        // zero, so the two are not interchangeable.
        self.builder.add_data(value)?;
        self.stack_depth += 1;
        Ok(())
    }

    pub(super) fn emit_op(&mut self, opcode: u8, stack_delta: i64) -> Result<(), CompilerError> {
        self.builder.add_op(opcode)?;
        self.stack_depth += stack_delta;
        Ok(())
    }

    pub(super) fn parts(&mut self) -> (&mut ScriptBuilder, &mut i64) {
        (self.builder, &mut self.stack_depth)
    }
}
