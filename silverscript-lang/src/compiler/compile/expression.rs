use std::iter::once;

use super::*;
use crate::compiler::builtin_types::constructor_parameters;
use kaspa_txscript::opcodes::{OP_DATA_MAX_VAL, OP_DATA_MIN_VAL};
use kaspa_txscript::script_builder::ScriptBuilderError;
use kaspa_txscript::{MAX_SCRIPT_ELEMENT_SIZE, MAX_SCRIPTS_SIZE};

mod builtin;

use builtin::compile_call_expr;

pub(super) fn compile_void_builtin_call<'i>(
    name: &str,
    args: &[Expr<'i>],
    env: &ExprEnv<'_, 'i>,
    emitter: &mut ScriptEmitter<'_>,
) -> Result<(), CompilerError> {
    let initial_depth = emitter.stack_depth();
    let mut visiting = HashSet::new();
    let mut ctx = CompileExprContext { env, emitter, visiting: &mut visiting };
    compile_call_expr(&mut ctx, name, args)?;
    assert!(ctx.emitter.stack_depth() == initial_depth, "void builtin compilation should leave stack depth unchanged");
    Ok(())
}

pub(super) struct ExprEnv<'a, 'i> {
    pub constants: &'a HashMap<String, Expr<'i>>,
    pub stack_bindings: &'a StackBindings,
    pub types: &'a TypeMap,
    pub bytecode_size: Option<i64>,
    pub contract_constants: &'a HashMap<String, Expr<'i>>,
    /// Consume-on-rebind mode: when set, reading this binding with no transient
    /// values above the binding region consumes the binding's own (already
    /// rolled-to-top) slot instead of emitting a pick.
    pub consume_binding: Option<&'a str>,
}

pub(super) fn compile_expr<'i>(
    expr: &Expr<'i>,
    expected_type: Option<&TypeRef>,
    env: &ExprEnv<'_, 'i>,
    emitter: &mut ScriptEmitter<'_>,
) -> Result<(), CompilerError> {
    let initial_depth = emitter.stack_depth();
    let mut visiting = HashSet::new();
    let mut ctx = CompileExprContext { env, emitter, visiting: &mut visiting };
    compile_expr_with_context(&mut ctx, expr, expected_type)?;
    let consumed = i64::from(ctx.emitter.consumed_in_place());
    assert!(
        ctx.emitter.stack_depth() + consumed == initial_depth + 1,
        "expression compilation should leave exactly one additional value on the stack"
    );
    Ok(())
}

fn compile_expr_with_context<'i>(
    ctx: &mut CompileExprContext<'_, '_, 'i>,
    expr: &Expr<'i>,
    expected_type: Option<&TypeRef>,
) -> Result<(), CompilerError> {
    match &expr.kind {
        ExprKind::Int(value) | ExprKind::Temporal(value) => compile_int_expr(ctx, *value, expected_type),
        ExprKind::Bool(value) => compile_bool_expr(ctx, *value),
        ExprKind::Byte(byte) => compile_byte_expr(ctx, *byte),
        ExprKind::Array { type_ref, values, .. } => compile_array_expr(ctx, values, Some(type_ref)),
        ExprKind::StructLiteral { .. } => compile_state_object_expr(),
        ExprKind::FieldAccess { .. } => compile_field_access_expr(),
        ExprKind::String(value) => compile_string_expr(ctx, value),
        ExprKind::Identifier(name) => compile_identifier_expr(ctx, name, expected_type),
        ExprKind::Ternary { condition, then_expr, else_expr } => {
            compile_ternary_expr(ctx, condition, then_expr, else_expr, expected_type)
        }
        ExprKind::Call { name, args, .. } => compile_call_expr(ctx, name, args),
        ExprKind::New { name, args, .. } => compile_new_expr(ctx, name, args),
        ExprKind::Unary { op, expr } => compile_unary_expr(ctx, *op, expr),
        ExprKind::Binary { op, left, right } => compile_binary_expr(ctx, *op, left, right),
        ExprKind::Append { .. } => {
            Err(CompilerError::Unsupported("internal error: array append was not lowered before expression compilation".to_string()))
        }
        ExprKind::Split { source, index, part, .. } => compile_split_part(ctx, source, index, *part),
        ExprKind::UnarySuffix { source, kind, .. } => compile_unary_suffix_expr(ctx, source, *kind),
        ExprKind::ArrayIndex { source, index } => compile_array_index_expr(ctx, source, index),
        ExprKind::Slice { source, start, end, .. } => compile_slice_expr(ctx, source, start, end),
        ExprKind::Introspection(op) => compile_introspection_expr(ctx, *op),
        ExprKind::IndexedIntrospection { kind, index, .. } => compile_indexed_introspection_expr(ctx, *kind, index),
        ExprKind::DateLiteral(value) => compile_date_literal_expr(ctx, *value),
        ExprKind::NumberWithUnit { .. } => compile_number_with_unit_expr(),
    }
}

struct CompileExprContext<'a, 'b, 'i> {
    env: &'a ExprEnv<'a, 'i>,
    emitter: &'a mut ScriptEmitter<'b>,
    visiting: &'a mut HashSet<String>,
}

impl CompileExprContext<'_, '_, '_> {
    fn push_int(&mut self, value: i64) -> Result<(), CompilerError> {
        self.emitter.push_int(value)
    }

    fn push_data(&mut self, value: &[u8]) -> Result<(), CompilerError> {
        self.emitter.push_data(value)
    }

    fn emit_op(&mut self, opcode: u8, stack_delta: i64) -> Result<(), CompilerError> {
        self.emitter.emit_op(opcode, stack_delta)
    }
}

fn scalar_type(base: TypeBase) -> TypeRef {
    TypeRef { base, array_dims: Vec::new() }
}

fn compile_int_expr<'i>(
    ctx: &mut CompileExprContext<'_, '_, 'i>,
    value: i64,
    expected_type: Option<&TypeRef>,
) -> Result<(), CompilerError> {
    if expected_type.is_some_and(TypeRef::is_byte) {
        let byte = u8::try_from(value)
            .map_err(|_| CompilerError::Unsupported(format!("integer literal {value} is out of range for byte")))?;
        ctx.push_data(&[byte])?;
    } else {
        ctx.push_int(value)?;
    }
    Ok(())
}

fn compile_bool_expr<'i>(ctx: &mut CompileExprContext<'_, '_, 'i>, value: bool) -> Result<(), CompilerError> {
    ctx.emit_op(if value { OpTrue } else { OpFalse }, 1)?;
    Ok(())
}

fn compile_byte_expr<'i>(ctx: &mut CompileExprContext<'_, '_, 'i>, byte: u8) -> Result<(), CompilerError> {
    ctx.push_data(&[byte])?;
    Ok(())
}

fn compile_array_expr<'i>(
    ctx: &mut CompileExprContext<'_, '_, 'i>,
    values: &[Expr<'i>],
    expected_type: Option<&TypeRef>,
) -> Result<(), CompilerError> {
    if values.is_empty() {
        ctx.push_data(&[])?;
        return Ok(());
    }
    let array_type = if let Some(expected_type) = expected_type.filter(|type_ref| type_ref.is_array()) {
        expected_type.clone()
    } else {
        infer_array_literal_type(values, ctx.env.constants, ctx.env.types)?
            .ok_or_else(|| CompilerError::Unsupported("array literal type cannot be inferred".to_string()))?
    };

    // A non-constant element cannot be encoded ahead of time and uses runtime lowering. Actual encoding failures must not be
    // mistaken for that expected fallback.
    match encode_array_literal(values, &array_type, ctx.env.constants) {
        Ok(encoded) => {
            ctx.push_data(&encoded)?;
            return Ok(());
        }
        Err(CompilerError::RuntimeEvaluationRequired) => {}
        Err(err) => return Err(err),
    }
    compile_runtime_array_literal(ctx, values, &array_type)
}

fn compile_runtime_array_literal<'i>(
    ctx: &mut CompileExprContext<'_, '_, 'i>,
    values: &[Expr<'i>],
    array_type: &TypeRef,
) -> Result<(), CompilerError> {
    let element_type = array_type
        .array_element_type()
        .ok_or_else(|| CompilerError::Unsupported("array literal type cannot be inferred".to_string()))?;
    for (index, value) in values.iter().enumerate() {
        compile_array_literal_element(ctx, value, &element_type)?;
        if index > 0 {
            ctx.emit_op(OpCat, -1)?;
        }
    }
    Ok(())
}

fn compile_array_literal_element<'i>(
    ctx: &mut CompileExprContext<'_, '_, 'i>,
    value: &Expr<'i>,
    element_type: &TypeRef,
) -> Result<(), CompilerError> {
    match (&element_type.base, element_type.array_dims.as_slice()) {
        (TypeBase::Int | TypeBase::Temporal, []) => {
            compile_expr_with_context(ctx, value, Some(element_type))?;
            ctx.push_int(8)?;
            ctx.emit_op(OpNum2Bin, -1)?;
            Ok(())
        }
        (TypeBase::Bool, []) => {
            compile_expr_with_context(ctx, value, Some(element_type))?;
            ctx.emit_op(Op0NotEqual, 0)?;
            ctx.push_int(1)?;
            ctx.emit_op(OpNum2Bin, -1)?;
            Ok(())
        }
        _ => compile_expr_with_context(ctx, value, Some(element_type)),
    }
}

fn infer_array_literal_type<'i>(
    values: &[Expr<'i>],
    constants: &HashMap<String, Expr<'i>>,
    types: &TypeMap,
) -> Result<Option<TypeRef>, CompilerError> {
    let Some(first) = values.first() else { return Ok(None) };
    let first_type = infer_expr_type(first, constants, types)?;
    if fixed_type_size(&first_type, constants)?.is_none() {
        return Ok(None);
    }
    for value in values.iter().skip(1) {
        let type_ref = infer_expr_type(value, constants, types)?;
        if !type_refs_equal(&type_ref, &first_type, constants)? {
            return Ok(None);
        }
    }
    let mut array_type = first_type;
    array_type.array_dims.push(ArrayDim::Dynamic);
    Ok(Some(array_type))
}

fn compile_state_object_expr() -> Result<(), CompilerError> {
    Err(CompilerError::Unsupported("state object literals are only supported in validateOutputState-style builtins".to_string()))
}

fn compile_field_access_expr() -> Result<(), CompilerError> {
    Err(CompilerError::Unsupported("struct field access should be lowered before compilation".to_string()))
}

fn compile_string_expr<'i>(ctx: &mut CompileExprContext<'_, '_, 'i>, value: &str) -> Result<(), CompilerError> {
    ctx.push_data(value.as_bytes())?;
    Ok(())
}

fn compile_identifier_expr<'i>(
    ctx: &mut CompileExprContext<'_, '_, 'i>,
    name: &str,
    expected_type: Option<&TypeRef>,
) -> Result<(), CompilerError> {
    if !ctx.visiting.insert(name.to_string()) {
        return Err(CompilerError::CyclicIdentifier(name.to_string()));
    }

    // Consume-on-rebind mode: the binding was rolled to the top before the RHS
    // started compiling and no transient value sits above it, so the read can
    // claim that very slot as its produced value without emitting anything.
    if ctx.env.consume_binding.is_some_and(|consume| consume == name)
        && ctx.emitter.stack_depth() == 0
        && ctx.env.stack_bindings.contains(name)
    {
        ctx.emitter.mark_consumed_in_place();
        ctx.visiting.remove(name);
        return Ok(());
    }

    // This will be false if the identifier is a constant that is not stored on the stack.
    let copied_to_stack_top = {
        let (builder, stack_depth) = ctx.emitter.parts();
        ctx.env.stack_bindings.emit_copy_binding_to_top(name, stack_depth, builder)?
    };
    if copied_to_stack_top {
        ctx.visiting.remove(name);
        return Ok(());
    }

    if let Some(resolved_expr) = ctx.env.constants.get(name) {
        compile_expr_with_context(ctx, resolved_expr, expected_type)?;
        ctx.visiting.remove(name);
        return Ok(());
    }

    ctx.visiting.remove(name);
    Err(CompilerError::UndefinedIdentifier(name.to_string()))
}

fn compile_ternary_expr<'i>(
    ctx: &mut CompileExprContext<'_, '_, 'i>,
    condition: &Expr<'i>,
    then_expr: &Expr<'i>,
    else_expr: &Expr<'i>,
    expected_type: Option<&TypeRef>,
) -> Result<(), CompilerError> {
    let bool_type = scalar_type(TypeBase::Bool);
    compile_expr_with_context(ctx, condition, Some(&bool_type))?;
    ctx.emit_op(OpIf, -1)?;
    let depth_before = ctx.emitter.stack_depth();
    let branch_type = match expected_type {
        Some(type_ref) => Some(type_ref.clone()),
        None => Some(infer_expr_type(then_expr, ctx.env.constants, ctx.env.types)?),
    };
    ctx.env.stack_bindings.push_layout_region();
    compile_expr_with_context(ctx, then_expr, branch_type.as_ref())?;
    ctx.env.stack_bindings.pop_layout_region();
    ctx.emit_op(OpElse, 0)?;
    ctx.emitter.set_stack_depth(depth_before);
    ctx.env.stack_bindings.push_layout_region();
    compile_expr_with_context(ctx, else_expr, branch_type.as_ref())?;
    ctx.env.stack_bindings.pop_layout_region();
    ctx.emit_op(OpEndIf, 0)?;
    ctx.emitter.set_stack_depth(depth_before + 1);
    Ok(())
}

fn compile_constructor_args<'i>(ctx: &mut CompileExprContext<'_, '_, 'i>, name: &str, args: &[Expr<'i>]) -> Result<(), CompilerError> {
    let parameters =
        constructor_parameters(name).ok_or_else(|| CompilerError::Unsupported(format!("missing signature for constructor {name}")))?;
    if parameters.len() != args.len() {
        return Err(CompilerError::Unsupported(format!("{name} expects {} argument(s)", parameters.len())));
    }
    for (arg, (_, expected_type)) in args.iter().zip(&parameters) {
        compile_expr_with_context(ctx, arg, Some(expected_type))?;
    }
    Ok(())
}

fn compile_new_expr<'i>(ctx: &mut CompileExprContext<'_, '_, 'i>, name: &str, args: &[Expr<'i>]) -> Result<(), CompilerError> {
    match name {
        "ScriptPubKeyP2PK" => {
            ctx.push_data(&[0x00, 0x00, OpData32])?;
            compile_constructor_args(ctx, name, args)?;
            ctx.emit_op(OpCat, -1)?;
            ctx.push_data(&[OpCheckSig])?;
            ctx.emit_op(OpCat, -1)?;
            Ok(())
        }
        "ScriptPubKeyP2SH" => {
            compile_constructor_args(ctx, name, args)?;
            emit_p2sh_locking_script(ctx)
        }
        "ScriptPubKeyP2SHFromRedeemScript" => {
            compile_constructor_args(ctx, name, args)?;
            ctx.emit_op(OpBlake2b, 0)?;
            emit_p2sh_locking_script(ctx)
        }
        other => Err(CompilerError::Unsupported(format!("unknown constructor: {other}"))),
    }
}

fn emit_p2sh_locking_script(ctx: &mut CompileExprContext<'_, '_, '_>) -> Result<(), CompilerError> {
    ctx.push_data(&[0x00, 0x00])?;
    ctx.push_data(&[OpBlake2b])?;
    ctx.emit_op(OpCat, -1)?;
    ctx.push_data(&[0x20])?;
    ctx.emit_op(OpCat, -1)?;
    ctx.emit_op(OpSwap, 0)?;
    ctx.emit_op(OpCat, -1)?;
    ctx.push_data(&[OpEqual])?;
    ctx.emit_op(OpCat, -1)
}

fn compile_unary_expr<'i>(ctx: &mut CompileExprContext<'_, '_, 'i>, op: UnaryOp, expr: &Expr<'i>) -> Result<(), CompilerError> {
    let operand_type = scalar_type(match op {
        UnaryOp::Not => TypeBase::Bool,
        UnaryOp::Neg => infer_expr_type(expr, ctx.env.constants, ctx.env.types)?.base,
    });
    compile_expr_with_context(ctx, expr, Some(&operand_type))?;
    match op {
        UnaryOp::Not => ctx.emit_op(OpNot, 0)?,
        UnaryOp::Neg => ctx.emit_op(OpNegate, 0)?,
    };
    Ok(())
}

/// Visits every subexpression of `expr` (including `expr` itself), parents
/// before children. The match is exhaustive so a new `ExprKind` variant
/// fails to compile here instead of silently skipping nodes the codegen
/// predicates below reason about.
pub(super) fn visit_subexprs(expr: &Expr<'_>, f: &mut impl FnMut(&Expr<'_>)) {
    f(expr);
    let children: Vec<&Expr<'_>> = match &expr.kind {
        ExprKind::Int(_)
        | ExprKind::Temporal(_)
        | ExprKind::Bool(_)
        | ExprKind::Byte(_)
        | ExprKind::String(_)
        | ExprKind::DateLiteral(_)
        | ExprKind::NumberWithUnit { .. }
        | ExprKind::Introspection(_)
        | ExprKind::Identifier(_) => Vec::new(),
        ExprKind::Ternary { condition, then_expr, else_expr } => vec![&**condition, &**then_expr, &**else_expr],
        ExprKind::Call { args, .. } | ExprKind::New { args, .. } => args.iter().collect(),
        ExprKind::Append { source, args, .. } => std::iter::once(&**source).chain(args.iter()).collect(),
        ExprKind::Unary { expr, .. } | ExprKind::UnarySuffix { source: expr, .. } => vec![&**expr],
        ExprKind::Binary { left, right, .. } | ExprKind::ArrayIndex { source: left, index: right } => vec![&**left, &**right],
        ExprKind::Slice { source, start, end, .. } => vec![&**source, &**start, &**end],
        ExprKind::Split { source, index, .. } => vec![&**source, &**index],
        ExprKind::Array { values, .. } => values.iter().collect(),
        ExprKind::IndexedIntrospection { index, .. } => vec![&**index],
        ExprKind::StructLiteral { fields, .. } => fields.iter().map(|field| &field.expr).collect(),
        ExprKind::FieldAccess { source, .. } => vec![&**source],
    };
    for child in children {
        visit_subexprs(child, f);
    }
}

/// Number of `Identifier(name)` nodes anywhere in the tree, including
/// occurrences a compiler form might skip (`.length` on a fixed-size array)
/// or rebuild (ternaries): conservative on purpose, since a hidden second
/// read would pick from a slot the consume path no longer owns.
pub(super) fn count_identifier_occurrences(expr: &Expr<'_>, name: &str) -> usize {
    let mut count = 0;
    visit_subexprs(expr, &mut |sub| count += usize::from(matches!(&sub.kind, ExprKind::Identifier(n) if n == name)));
    count
}

/// Whether any identifier in the tree resolves to a stack binding (an
/// operand free of binding reads compiles the same at any stack depth).
pub(super) fn contains_stack_binding_read(expr: &Expr<'_>, stack_bindings: &StackBindings) -> bool {
    let mut found = false;
    visit_subexprs(expr, &mut |sub| found |= matches!(&sub.kind, ExprKind::Identifier(n) if stack_bindings.contains(n)));
    found
}

/// Operations whose engine semantics are exactly preserved under operand
/// swap. Comparisons flip together with their mirror (Lt <-> Gt, Le <-> Ge).
/// Sub/Div/Mod are forbidden, and Add on byte sequences compiles to
/// order-sensitive OpCat, so it never flips.
fn binop_flip_legal(op: BinaryOp, bytes_add: bool) -> bool {
    match op {
        BinaryOp::And
        | BinaryOp::Or
        | BinaryOp::BitAnd
        | BinaryOp::BitOr
        | BinaryOp::BitXor
        | BinaryOp::Eq
        | BinaryOp::Ne
        | BinaryOp::Mul
        | BinaryOp::Lt
        | BinaryOp::Le
        | BinaryOp::Gt
        | BinaryOp::Ge => true,
        BinaryOp::Add => !bytes_add,
        BinaryOp::Sub | BinaryOp::Div | BinaryOp::Mod => false,
    }
}

/// Flip shape: the right operand is a bare read of the model-depth-1 binding,
/// `y` does not occur in the left subtree, and the left is either free of
/// stack-binding reads or a bare identifier that is not the depth-0 binding
/// (the both-bare top-two shape belongs to the pair collapse).
fn binop_flip_shape(stack_bindings: &StackBindings, left: &Expr<'_>, right: &Expr<'_>) -> bool {
    let ExprKind::Identifier(y) = &right.kind else {
        return false;
    };
    if stack_bindings.depth(y) != Some(1) || count_identifier_occurrences(left, y) > 0 {
        return false;
    }
    match &left.kind {
        ExprKind::Identifier(z) => stack_bindings.depth(z) != Some(0),
        _ => !contains_stack_binding_read(left, stack_bindings),
    }
}

fn mirror_comparison_op(op: BinaryOp) -> BinaryOp {
    match op {
        BinaryOp::Lt => BinaryOp::Gt,
        BinaryOp::Gt => BinaryOp::Lt,
        BinaryOp::Le => BinaryOp::Ge,
        BinaryOp::Ge => BinaryOp::Le,
        other => other,
    }
}

/// Pair-duplication collapse shape: with nothing in flight, both
/// operands are bare stack-binding reads and the two bindings occupy model
/// depths {0, 1} (either order). Op2Dup duplicates the top two slots at once,
/// delivering the depth-1 value below the depth-0 value. Returns whether an
/// OpSwap is needed to restore operand order for an order-sensitive op
/// (OpCat addition is order-sensitive, so it is included).
fn pair_dup_collapse_shape<'i>(
    ctx: &CompileExprContext<'_, '_, 'i>,
    op: BinaryOp,
    left: &Expr<'i>,
    right: &Expr<'i>,
    bytes_add: bool,
) -> Option<bool> {
    if ctx.env.consume_binding.is_some() || ctx.emitter.stack_depth() != 0 {
        return None;
    }
    let (ExprKind::Identifier(a), ExprKind::Identifier(b)) = (&left.kind, &right.kind) else {
        return None;
    };
    let (depth_left, depth_right) = (ctx.env.stack_bindings.depth(a), ctx.env.stack_bindings.depth(b));
    if !matches!((depth_left, depth_right), (Some(0), Some(1)) | (Some(1), Some(0))) {
        return None;
    }
    // Operand order matches the Op2Dup arrival order only when the syntactic
    // left binding sits at model depth 1 (below the depth-0 value).
    let arrival_matches = depth_left == Some(1);
    let order_sensitive =
        matches!(op, BinaryOp::Sub | BinaryOp::Div | BinaryOp::Mod | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge)
            || bytes_add;
    Some(order_sensitive && !arrival_matches)
}

fn compile_binary_expr<'i>(
    ctx: &mut CompileExprContext<'_, '_, 'i>,
    op: BinaryOp,
    left: &Expr<'i>,
    right: &Expr<'i>,
) -> Result<(), CompilerError> {
    let left_value_type = Some(infer_expr_type(left, ctx.env.constants, ctx.env.types)?);
    let right_value_type = if matches!(op, BinaryOp::Add)
        && let Some(element_type) = left_value_type.as_ref().and_then(TypeRef::array_element_type)
        && let ExprKind::Array { values, .. } = &right.kind
    {
        let mut type_ref = element_type;
        type_ref.array_dims.push(ArrayDim::Fixed(values.len()));
        Some(type_ref)
    } else {
        Some(infer_expr_type(right, ctx.env.constants, ctx.env.types)?)
    };
    debug_assert!(
        !matches!(op, BinaryOp::Add)
            || (!left_value_type.as_ref().is_some_and(TypeRef::is_byte) && !right_value_type.as_ref().is_some_and(TypeRef::is_byte)),
        "type_check must reject byte addition"
    );
    let bool_eq = matches!(op, BinaryOp::Eq | BinaryOp::Ne)
        && left_value_type.as_ref().is_some_and(TypeRef::is_bool)
        && right_value_type.as_ref().is_some_and(TypeRef::is_bool);
    let bytes_eq = matches!(op, BinaryOp::Eq | BinaryOp::Ne) && left_value_type.as_ref().is_some_and(uses_bytewise_equality);
    let bytes_add = matches!(op, BinaryOp::Add) && left_value_type.as_ref().is_some_and(uses_concat_for_add);
    // Operand-scheduling flip decision: schedule the right operand first when that turns
    // its pick from a 2-byte depth-2 pick into OpOver.
    let flip = binop_flip_legal(op, bytes_add)
        && ctx.env.consume_binding.is_none()
        && ctx.emitter.stack_depth() == 0
        && binop_flip_shape(ctx.env.stack_bindings, left, right);
    // Pair-duplication collapse: both operands are bare reads of the
    // top two bindings, so Op2Dup replaces the two picks outright.
    if let Some(needs_swap) = pair_dup_collapse_shape(ctx, op, left, right, bytes_add) {
        // Plan-match modeling: the collapse swallows both operand
        // reads, so the tape marks them (compile order) instead of recording
        // picks; a home on either operand breaks the collapse later.
        if let (ExprKind::Identifier(a), ExprKind::Identifier(b)) = (&left.kind, &right.kind) {
            ctx.env.stack_bindings.record_pair_collapse_read(a);
            ctx.env.stack_bindings.record_pair_collapse_read(b);
        }
        ctx.emit_op(Op2Dup, 2)?;
        if needs_swap {
            ctx.emit_op(OpSwap, 0)?;
        }
    } else if bytes_add {
        compile_expr_with_context(ctx, left, left_value_type.as_ref())?;
        compile_expr_with_context(ctx, right, right_value_type.as_ref())?;
    } else {
        let bool_type = scalar_type(TypeBase::Bool);
        let numeric_type = left_value_type.clone().filter(TypeRef::is_int_like);
        let operand_type = match op {
            BinaryOp::Or | BinaryOp::And => Some(&bool_type),
            BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => numeric_type.as_ref(),
            BinaryOp::BitOr | BinaryOp::BitXor | BinaryOp::BitAnd => left_value_type.as_ref(),
            BinaryOp::Eq | BinaryOp::Ne | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => None,
        };
        let right_expected_type =
            if matches!(op, BinaryOp::Eq | BinaryOp::Ne | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge) {
                left_value_type.as_ref()
            } else {
                operand_type
            };
        if flip {
            // Each operand keeps its own expected type; only the compile order
            // (and, for comparisons, the emitted mirror) swaps.
            compile_expr_with_context(ctx, right, right_expected_type)?;
            compile_expr_with_context(ctx, left, operand_type)?;
        } else {
            compile_expr_with_context(ctx, left, operand_type)?;
            compile_expr_with_context(ctx, right, right_expected_type)?;
        }
    }

    if bool_eq {
        // Normalize operands to 0 or 1, so that we can use OpNumEqual and OpNumNotEqual for both equality and inequality.
        ctx.emit_op(Op0NotEqual, 0)?;
        ctx.emit_op(OpSwap, 0)?;
        ctx.emit_op(Op0NotEqual, 0)?;
    }

    match if flip { mirror_comparison_op(op) } else { op } {
        BinaryOp::Or => {
            ctx.emit_op(OpBoolOr, -1)?;
        }
        BinaryOp::And => {
            ctx.emit_op(OpBoolAnd, -1)?;
        }
        BinaryOp::BitOr => {
            ctx.emit_op(OpOr, -1)?;
        }
        BinaryOp::BitXor => {
            ctx.emit_op(OpXor, -1)?;
        }
        BinaryOp::BitAnd => {
            ctx.emit_op(OpAnd, -1)?;
        }
        BinaryOp::Eq => {
            ctx.emit_op(if bytes_eq { OpEqual } else { OpNumEqual }, -1)?;
        }
        BinaryOp::Ne => {
            if bytes_eq {
                ctx.emit_op(OpEqual, -1)?;
                ctx.emit_op(OpNot, 0)?;
            } else {
                ctx.emit_op(OpNumNotEqual, -1)?;
            }
        }
        BinaryOp::Lt => {
            ctx.emit_op(OpLessThan, -1)?;
        }
        BinaryOp::Le => {
            ctx.emit_op(OpLessThanOrEqual, -1)?;
        }
        BinaryOp::Gt => {
            ctx.emit_op(OpGreaterThan, -1)?;
        }
        BinaryOp::Ge => {
            ctx.emit_op(OpGreaterThanOrEqual, -1)?;
        }
        BinaryOp::Add => {
            ctx.emit_op(if bytes_add { OpCat } else { OpAdd }, -1)?;
        }
        BinaryOp::Sub => {
            ctx.emit_op(OpSub, -1)?;
        }
        BinaryOp::Mul => {
            ctx.emit_op(OpMul, -1)?;
        }
        BinaryOp::Div => {
            ctx.emit_op(OpDiv, -1)?;
        }
        BinaryOp::Mod => {
            ctx.emit_op(OpMod, -1)?;
        }
    }
    Ok(())
}

fn compile_unary_suffix_expr<'i>(
    ctx: &mut CompileExprContext<'_, '_, 'i>,
    source: &Expr<'i>,
    kind: UnarySuffixKind,
) -> Result<(), CompilerError> {
    match kind {
        UnarySuffixKind::Length => compile_length_expr(ctx, source),
    }
}

fn compile_array_index_expr<'i>(
    ctx: &mut CompileExprContext<'_, '_, 'i>,
    source: &Expr<'i>,
    index: &Expr<'i>,
) -> Result<(), CompilerError> {
    let source_type = infer_expr_type(source, ctx.env.constants, ctx.env.types)?;
    let element_type = source_type
        .array_element_type()
        .ok_or_else(|| CompilerError::Unsupported(format!("array index requires array source, got {}", source_type.type_name())))?;
    let element_size = i64::try_from(
        fixed_type_size(&element_type, ctx.env.constants)?
            .ok_or_else(|| CompilerError::Unsupported("array element type must have known size".to_string()))?,
    )
    .map_err(|_| CompilerError::Unsupported("array element size is too large".to_string()))?;
    compile_expr_with_context(ctx, source, Some(&source_type))?;
    let int_type = scalar_type(TypeBase::Int);
    compile_expr_with_context(ctx, index, Some(&int_type))?;
    ctx.push_int(element_size)?;
    ctx.emit_op(OpMul, -1)?;
    ctx.emit_op(OpDup, 1)?;
    ctx.push_int(element_size)?;
    ctx.emit_op(OpAdd, -1)?;
    ctx.emit_op(OpSubstr, -2)?;
    Ok(())
}

fn compile_slice_expr<'i>(
    ctx: &mut CompileExprContext<'_, '_, 'i>,
    source: &Expr<'i>,
    start: &Expr<'i>,
    end: &Expr<'i>,
) -> Result<(), CompilerError> {
    let source_type = infer_expr_type(source, ctx.env.constants, ctx.env.types)?;
    let element_size = array_element_size(&source_type, ctx.env.contract_constants)?;
    let int_type = scalar_type(TypeBase::Int);
    compile_expr_with_context(ctx, source, Some(&source_type))?;
    compile_expr_with_context(ctx, start, Some(&int_type))?;
    if let Some(element_size) = element_size.filter(|size| *size != 1) {
        ctx.push_int(element_size)?;
        ctx.emit_op(OpMul, -1)?;
    }
    compile_expr_with_context(ctx, end, Some(&int_type))?;
    if let Some(element_size) = element_size.filter(|size| *size != 1) {
        ctx.push_int(element_size)?;
        ctx.emit_op(OpMul, -1)?;
    }
    ctx.emit_op(OpSubstr, -2)?;
    Ok(())
}

fn compile_introspection_expr<'i>(ctx: &mut CompileExprContext<'_, '_, 'i>, op: IntrospectionKind) -> Result<(), CompilerError> {
    match op {
        IntrospectionKind::ActiveInputIndex => {
            ctx.emit_op(OpTxInputIndex, 1)?;
        }
        IntrospectionKind::ActiveScriptPubKey => {
            ctx.emit_op(OpTxInputIndex, 1)?;
            ctx.emit_op(OpTxInputSpk, 0)?;
        }
        IntrospectionKind::ThisBytecodeSize => {
            let size = ctx
                .env
                .bytecode_size
                .ok_or_else(|| CompilerError::Unsupported("this.bytecodeSize is only available at compile time".to_string()))?;
            ctx.push_int(size)?;
        }
        IntrospectionKind::ThisBytecodeSizeDataPrefix => {
            let size = ctx.env.bytecode_size.ok_or_else(|| {
                CompilerError::Unsupported("this.bytecodeSizeDataPrefix is only available at compile time".to_string())
            })?;
            let size: usize = size.try_into().map_err(|_| {
                CompilerError::Unsupported("this.bytecodeSizeDataPrefix requires a non-negative bytecode size".to_string())
            })?;
            let prefix = data_prefix(size)?;
            ctx.push_data(&prefix)?;
        }
        IntrospectionKind::TxInputsLength => {
            ctx.emit_op(OpTxInputCount, 1)?;
        }
        IntrospectionKind::TxOutputsLength => {
            ctx.emit_op(OpTxOutputCount, 1)?;
        }
        IntrospectionKind::TxVersion => {
            ctx.emit_op(OpTxVersion, 1)?;
        }
    }
    Ok(())
}

fn compile_indexed_introspection_expr<'i>(
    ctx: &mut CompileExprContext<'_, '_, 'i>,
    kind: IndexedIntrospectionKind,
    index: &Expr<'i>,
) -> Result<(), CompilerError> {
    let int_type = scalar_type(TypeBase::Int);
    compile_expr_with_context(ctx, index, Some(&int_type))?;
    match kind {
        IndexedIntrospectionKind::InputValue => {
            ctx.emit_op(OpTxInputAmount, 0)?;
        }
        IndexedIntrospectionKind::InputScriptPubKey => {
            ctx.emit_op(OpTxInputSpk, 0)?;
        }
        IndexedIntrospectionKind::InputSigScript => {
            ctx.emit_op(OpDup, 1)?;
            ctx.emit_op(OpTxInputScriptSigLen, 0)?;
            ctx.push_int(0)?;
            ctx.emit_op(OpSwap, 0)?;
            ctx.emit_op(OpTxInputScriptSigSubstr, -2)?;
        }
        IndexedIntrospectionKind::InputOutpointTxId => {
            ctx.emit_op(OpOutpointTxId, 0)?;
        }
        IndexedIntrospectionKind::InputOutpointIndex => {
            ctx.emit_op(OpOutpointIndex, 0)?;
        }
        IndexedIntrospectionKind::OutputValue => {
            ctx.emit_op(OpTxOutputAmount, 0)?;
        }
        IndexedIntrospectionKind::OutputScriptPubKey => {
            ctx.emit_op(OpTxOutputSpk, 0)?;
        }
    }
    Ok(())
}

fn compile_date_literal_expr<'i>(ctx: &mut CompileExprContext<'_, '_, 'i>, value: i64) -> Result<(), CompilerError> {
    ctx.push_int(value)?;
    Ok(())
}

fn compile_number_with_unit_expr() -> Result<(), CompilerError> {
    Err(CompilerError::Unsupported("number units must be normalized during parsing".to_string()))
}

fn compile_split_part<'i>(
    ctx: &mut CompileExprContext<'_, '_, 'i>,
    source: &Expr<'i>,
    index: &Expr<'i>,
    part: SplitPart,
) -> Result<(), CompilerError> {
    let source_type = infer_expr_type(source, ctx.env.constants, ctx.env.types)?;
    let element_size = array_element_size(&source_type, ctx.env.contract_constants)?;
    let int_type = scalar_type(TypeBase::Int);
    compile_expr_with_context(ctx, source, Some(&source_type))?;
    match part {
        SplitPart::Left => {
            ctx.push_int(0)?;
            compile_expr_with_context(ctx, index, Some(&int_type))?;
            if let Some(element_size) = element_size.filter(|size| *size != 1) {
                ctx.push_int(element_size)?;
                ctx.emit_op(OpMul, -1)?;
            }
            ctx.emit_op(OpSubstr, -2)?;
            Ok(())
        }
        SplitPart::Right => {
            ctx.emit_op(OpSize, 1)?;
            compile_expr_with_context(ctx, index, Some(&int_type))?;
            if let Some(element_size) = element_size.filter(|size| *size != 1) {
                ctx.push_int(element_size)?;
                ctx.emit_op(OpMul, -1)?;
            }
            ctx.emit_op(OpSwap, 0)?;
            ctx.emit_op(OpSubstr, -2)?;
            Ok(())
        }
    }
}

fn compile_length_expr<'i>(ctx: &mut CompileExprContext<'_, '_, 'i>, expr: &Expr<'i>) -> Result<(), CompilerError> {
    let expr_type = infer_expr_type(expr, ctx.env.constants, ctx.env.types)?;
    if let Some(size) = array_type_size(&expr_type, ctx.env.contract_constants)? {
        let is_literal_or_identifier = matches!(expr.kind, ExprKind::Identifier(_) | ExprKind::Array { .. });
        if !is_literal_or_identifier {
            compile_expr_with_context(ctx, expr, Some(&expr_type))?;
            ctx.emit_op(OpDrop, -1)?;
        }
        ctx.push_int(size as i64)?;
        return Ok(());
    }
    if let Some(element_size) = array_element_size(&expr_type, ctx.env.contract_constants)? {
        compile_expr_with_context(ctx, expr, Some(&expr_type))?;
        ctx.emit_op(OpSize, 1)?;
        ctx.emit_op(OpSwap, 0)?;
        ctx.emit_op(OpDrop, -1)?;
        ctx.push_int(element_size)?;
        ctx.emit_op(OpDiv, -1)?;
        return Ok(());
    }
    compile_expr_with_context(ctx, expr, None)?;
    ctx.emit_op(OpSize, 1)?;
    ctx.emit_op(OpSwap, 0)?;
    ctx.emit_op(OpDrop, -1)?;
    Ok(())
}

fn uses_bytewise_equality(type_ref: &TypeRef) -> bool {
    type_ref.is_byte()
        || type_ref.is_string()
        || type_ref.base.fixed_byte_sequence_len().is_some()
        || (type_ref.is_array() && (matches!(type_ref.base, TypeBase::Byte) || type_ref.base.fixed_byte_sequence_len().is_some()))
}

fn uses_concat_for_add(type_ref: &TypeRef) -> bool {
    type_ref.is_array() || type_ref.is_string()
}

fn byte_sequence_cast_size<'i>(
    type_ref: &TypeRef,
    constants: &HashMap<String, Expr<'i>>,
) -> Result<Option<Option<i64>>, CompilerError> {
    if type_ref.is_string() {
        return Ok(Some(None));
    }
    if type_ref.is_byte() {
        return Ok(Some(Some(1)));
    }
    if !type_ref.is_array()
        && let Some(size) = type_ref.base.fixed_byte_sequence_len()
    {
        let size = i64::try_from(size)
            .map_err(|_| CompilerError::ArithmeticOverflow(format!("byte sequence size {size} does not fit in i64")))?;
        return Ok(Some(Some(size)));
    }
    Ok(match type_ref.array_element_type() {
        Some(element) if element.is_byte() => match array_type_size(type_ref, constants)? {
            Some(size) => Some(Some(
                i64::try_from(size)
                    .map_err(|_| CompilerError::ArithmeticOverflow(format!("byte sequence size {size} does not fit in i64")))?,
            )),
            None => Some(None),
        },
        _ => None,
    })
}

/// Size of a payload and its explicit push-data prefix, following ScriptBuilder.
fn explicit_push_encoded_size(data_len: usize) -> Result<usize, CompilerError> {
    // TODO: Remove this copy once rusty-kaspa exposes ScriptBuilder::explicit_push_encoded_size publicly.
    let prefix_len = if data_len <= OP_DATA_MAX_VAL as usize {
        1
    } else if data_len <= u8::MAX as usize {
        2
    } else if data_len <= u16::MAX as usize {
        3
    } else {
        5
    };
    checked_add(data_len, prefix_len)
}

pub(super) fn data_prefix(data_len: usize) -> Result<Vec<u8>, CompilerError> {
    let encoded_size = explicit_push_encoded_size(data_len)?;
    // Match the covenant-enabled script builder's validation order without allocating the payload.
    let script_limit = MAX_SCRIPTS_SIZE;
    if encoded_size > script_limit {
        return Err(ScriptBuilderError::DataRejected(encoded_size, script_limit).into());
    }
    let element_limit = MAX_SCRIPT_ELEMENT_SIZE;
    if data_len > element_limit {
        return Err(ScriptBuilderError::ElementExceedsMaxSize(data_len, element_limit).into());
    }

    let mut prefix = Vec::new();
    if data_len <= OP_DATA_MAX_VAL as usize {
        prefix.push((OP_DATA_MIN_VAL - 1) + data_len as u8);
    } else if data_len <= u8::MAX as usize {
        prefix.extend(once(OpPushData1).chain(once(data_len as u8)));
    } else if data_len <= u16::MAX as usize {
        prefix.extend(once(OpPushData2).chain((data_len as u16).to_le_bytes()));
    } else {
        prefix.extend(once(OpPushData4).chain((data_len as u32).to_le_bytes()));
    }
    Ok(prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_prefix_matches_builder_encoding_and_size_errors() {
        let limit = MAX_SCRIPTS_SIZE;
        for data_len in [0, 1, 74, 75, 76, 254, 255, 256, 65534, 65535, 65536, limit - 5, limit - 4, limit, limit + 1] {
            let mut builder = script_builder();
            let data = vec![0; data_len];
            let expected =
                builder.add_data_with_push_opcode(&data).map(|builder| builder.script()[..builder.script().len() - data_len].to_vec());
            match (data_prefix(data_len), expected) {
                (Ok(actual), Ok(expected)) => assert_eq!(actual, expected, "length {data_len}"),
                (Err(CompilerError::ScriptBuild(actual)), Err(expected)) => assert_eq!(actual, expected, "length {data_len}"),
                (actual, expected) => panic!("length {data_len}: got {actual:?}, expected {expected:?}"),
            }
        }
    }

    #[test]
    fn data_prefix_rejects_huge_lengths() {
        let huge = usize::MAX / 2;
        assert!(matches!(data_prefix(huge), Err(CompilerError::ScriptBuild(ScriptBuilderError::DataRejected(_, _)))));
        assert!(matches!(data_prefix(usize::MAX), Err(CompilerError::ArithmeticOverflow(_))));
    }

    #[test]
    fn data_prefix_encodes_pushdata4() {
        assert_eq!(data_prefix(65536).unwrap(), vec![OpPushData4, 0x00, 0x00, 0x01, 0x00]);
        assert_eq!(data_prefix(0x12345).unwrap(), vec![OpPushData4, 0x45, 0x23, 0x01, 0x00]);
    }

    #[test]
    fn data_prefix_encodes_small_pushes() {
        assert_eq!(data_prefix(0).unwrap(), vec![Op0]);
        assert_eq!(data_prefix(1).unwrap(), vec![OpData1]);
        assert_eq!(data_prefix(2).unwrap(), vec![2u8]);
        assert_eq!(data_prefix(75).unwrap(), vec![75u8]);
    }

    #[test]
    fn data_prefix_encodes_pushdata1() {
        assert_eq!(data_prefix(76).unwrap(), vec![OpPushData1, 76u8]);
        assert_eq!(data_prefix(255).unwrap(), vec![OpPushData1, 255u8]);
    }

    #[test]
    fn data_prefix_encodes_pushdata2() {
        assert_eq!(data_prefix(256).unwrap(), vec![OpPushData2, 0x00, 0x01]);
    }
}
