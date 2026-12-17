use std::borrow::Borrow;
use std::collections::HashMap;
use std::fmt;

use chrono::NaiveDateTime;
use pest::iterators::Pair;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::checked_arithmetic::{checked_mul, checked_pow};
use crate::errors::CompilerError;
use crate::parser::{
    Rule, parse_expression as parse_expression_rule, parse_function as parse_function_rule, parse_source_file,
    parse_statement as parse_statement_rule, parse_type_name as parse_type_name_rule,
};
pub use crate::span::{Span, SpanUtils};

pub mod visit;

pub const STATE_TYPE_NAME: &str = "State";

#[derive(Debug, Clone)]
struct Identifier<'i> {
    name: String,
    span: Span<'i>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractAst<'i> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pragma: Option<PragmaDirectiveAst<'i>>,
    pub name: String,
    pub params: Vec<ParamAst<'i>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structs: Vec<StructAst<'i>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<ContractFieldAst<'i>>,
    pub constants: Vec<ConstantAst<'i>>,
    pub functions: Vec<FunctionAst<'i>>,
    #[serde(skip_deserializing)]
    pub span: Span<'i>,
    #[serde(skip_deserializing)]
    pub name_span: Span<'i>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PragmaDirectiveAst<'i> {
    pub name: String,
    pub value: String,
    #[serde(skip_deserializing)]
    pub span: Span<'i>,
    #[serde(skip_deserializing)]
    pub name_span: Span<'i>,
    #[serde(skip_deserializing)]
    pub value_span: Span<'i>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructAst<'i> {
    pub name: String,
    pub fields: Vec<StructFieldAst<'i>>,
    #[serde(skip_deserializing)]
    pub span: Span<'i>,
    #[serde(skip_deserializing)]
    pub name_span: Span<'i>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructFieldAst<'i> {
    pub type_ref: TypeRef,
    pub name: String,
    #[serde(skip_deserializing)]
    pub span: Span<'i>,
    #[serde(skip_deserializing)]
    pub type_span: Span<'i>,
    #[serde(skip_deserializing)]
    pub name_span: Span<'i>,
}

impl<'i> fmt::Display for ContractAst<'i> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pretty = serde_json::to_string_pretty(self).map_err(|_| fmt::Error)?;
        f.write_str(&pretty)
    }
}

/// Location in a [`ContractAst`] where a leading line comment can be attached.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CommentAnchor {
    Contract,
    Struct(usize),
    Fields,
    Field(usize),
    Constant(usize),
    Function(usize),
    Statement { function: usize, path: Vec<StatementStep> },
}

/// Step down a function body into nested statements for [`CommentAnchor::Statement`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StatementStep {
    Body(usize),
    Then,
    Else,
}

/// Out-of-band line comment attached to a [`ContractAst`] node for formatting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstComment {
    pub anchor: CommentAnchor,
    pub text: String,
}

pub fn format_contract_ast(contract: &ContractAst<'_>) -> String {
    format_contract_ast_with_comments(contract, &[])
}

pub fn format_contract_ast_with_comments(contract: &ContractAst<'_>, comments: &[AstComment]) -> String {
    let mut formatter = SourceFormatter::new(comments);
    formatter.write_contract(contract);
    formatter.finish()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractFieldAst<'i> {
    pub type_ref: TypeRef,
    pub name: String,
    pub expr: Expr<'i>,
    #[serde(skip_deserializing)]
    pub span: Span<'i>,
    #[serde(skip_deserializing)]
    pub type_span: Span<'i>,
    #[serde(skip_deserializing)]
    pub name_span: Span<'i>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionAst<'i> {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<FunctionAttributeAst<'i>>,
    pub params: Vec<ParamAst<'i>>,
    pub entrypoint: bool,
    #[serde(default)]
    pub return_types: Vec<TypeRef>,
    #[serde(default)]
    pub returns_tuple: bool,
    pub body: Vec<Statement<'i>>,
    #[serde(skip_deserializing)]
    pub return_type_spans: Vec<Span<'i>>,
    #[serde(skip_deserializing)]
    pub span: Span<'i>,
    #[serde(skip_deserializing)]
    pub name_span: Span<'i>,
    #[serde(skip_deserializing)]
    pub body_span: Span<'i>,
}

impl FunctionAst<'_> {
    pub fn return_type(&self) -> Option<TypeRef> {
        match self.return_types.as_slice() {
            [] => None,
            [single] if !self.returns_tuple => Some(single.clone()),
            elements => Some(TypeRef::tuple(elements.to_vec())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionAttributeAst<'i> {
    pub path: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<FunctionAttributeArgAst<'i>>,
    #[serde(skip_deserializing)]
    pub span: Span<'i>,
    #[serde(skip_deserializing)]
    pub path_spans: Vec<Span<'i>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionAttributeArgAst<'i> {
    pub name: String,
    pub expr: Expr<'i>,
    #[serde(skip_deserializing)]
    pub span: Span<'i>,
    #[serde(skip_deserializing)]
    pub name_span: Span<'i>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamAst<'i> {
    pub type_ref: TypeRef,
    pub name: String,
    #[serde(skip_deserializing)]
    pub span: Span<'i>,
    #[serde(skip_deserializing)]
    pub type_span: Span<'i>,
    #[serde(skip_deserializing)]
    pub name_span: Span<'i>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructBindingAst<'i> {
    pub field_name: String,
    pub type_ref: TypeRef,
    pub name: String,
    #[serde(skip_deserializing)]
    pub span: Span<'i>,
    #[serde(skip_deserializing)]
    pub field_span: Span<'i>,
    #[serde(skip_deserializing)]
    pub type_span: Span<'i>,
    #[serde(skip_deserializing)]
    pub name_span: Span<'i>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TypeRef {
    pub base: TypeBase,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub array_dims: Vec<ArrayDim>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeBase {
    Int,
    Temporal,
    Bool,
    String,
    Pubkey,
    Sig,
    Datasig,
    Byte,
    Tuple(Vec<TypeRef>),
    Custom(String),
}

pub const PUBKEY_BYTE_LEN: usize = 32;
pub const SIG_BYTE_LEN: usize = 65;
pub const DATASIG_BYTE_LEN: usize = 64;

impl TypeBase {
    pub fn fixed_byte_sequence_len(&self) -> Option<usize> {
        match self {
            TypeBase::Pubkey => Some(PUBKEY_BYTE_LEN),
            TypeBase::Sig => Some(SIG_BYTE_LEN),
            TypeBase::Datasig => Some(DATASIG_BYTE_LEN),
            _ => None,
        }
    }

    pub fn type_name(&self) -> String {
        match self {
            TypeBase::Int => "int".to_string(),
            TypeBase::Temporal => "temporal".to_string(),
            TypeBase::Bool => "bool".to_string(),
            TypeBase::String => "string".to_string(),
            TypeBase::Pubkey => "pubkey".to_string(),
            TypeBase::Sig => "sig".to_string(),
            TypeBase::Datasig => "datasig".to_string(),
            TypeBase::Byte => "byte".to_string(),
            TypeBase::Tuple(elements) => {
                format!("({})", elements.iter().map(TypeRef::type_name).collect::<Vec<_>>().join(", "))
            }
            TypeBase::Custom(name) => name.clone(),
        }
    }
}

impl Serialize for TypeBase {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.type_name())
    }
}

impl<'de> Deserialize<'de> for TypeBase {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Ok(match value.as_str() {
            "int" => TypeBase::Int,
            "temporal" => TypeBase::Temporal,
            "bool" => TypeBase::Bool,
            "string" => TypeBase::String,
            "pubkey" => TypeBase::Pubkey,
            "sig" => TypeBase::Sig,
            "datasig" => TypeBase::Datasig,
            "byte" => TypeBase::Byte,
            value if value.starts_with('(') && value.ends_with(')') => parse_type_ref(value).map_err(serde::de::Error::custom)?.base,
            other => TypeBase::Custom(other.to_string()),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ArrayDim {
    Dynamic,
    Inferred,
    Fixed(usize),
    Constant(String),
}

const AS_CAST_PREFIX: &str = "__as_cast_";

pub(crate) fn as_cast_call_name(type_ref: &TypeRef) -> String {
    format!("{AS_CAST_PREFIX}{}", type_ref.type_name())
}

pub(crate) fn as_cast_type(name: &str) -> Option<TypeRef> {
    parse_type_ref(name.strip_prefix(AS_CAST_PREFIX)?).ok()
}

impl TypeRef {
    pub fn is_int(&self) -> bool {
        self.array_dims.is_empty() && matches!(self.base, TypeBase::Int)
    }

    pub fn is_temporal(&self) -> bool {
        self.array_dims.is_empty() && matches!(self.base, TypeBase::Temporal)
    }

    pub fn is_int_like(&self) -> bool {
        self.array_dims.is_empty() && matches!(self.base, TypeBase::Int | TypeBase::Temporal)
    }

    pub fn is_bool(&self) -> bool {
        self.array_dims.is_empty() && matches!(self.base, TypeBase::Bool)
    }

    pub fn is_string(&self) -> bool {
        self.array_dims.is_empty() && matches!(self.base, TypeBase::String)
    }

    pub fn is_pubkey(&self) -> bool {
        self.array_dims.is_empty() && matches!(self.base, TypeBase::Pubkey)
    }

    pub fn is_sig(&self) -> bool {
        self.array_dims.is_empty() && matches!(self.base, TypeBase::Sig)
    }

    pub fn is_datasig(&self) -> bool {
        self.array_dims.is_empty() && matches!(self.base, TypeBase::Datasig)
    }

    pub fn is_byte(&self) -> bool {
        self.array_dims.is_empty() && matches!(self.base, TypeBase::Byte)
    }

    pub fn is_tuple(&self) -> bool {
        self.array_dims.is_empty() && matches!(self.base, TypeBase::Tuple(_))
    }

    pub fn is_custom(&self) -> bool {
        self.array_dims.is_empty() && matches!(self.base, TypeBase::Custom(_))
    }

    pub fn type_name(&self) -> String {
        let mut out = self.base.type_name();
        for dim in &self.array_dims {
            match dim {
                ArrayDim::Dynamic => out.push_str("[]"),
                ArrayDim::Inferred => out.push_str("[_]"),
                ArrayDim::Fixed(size) => out.push_str(&format!("[{size}]")),
                ArrayDim::Constant(name) => out.push_str(&format!("[{name}]")),
            }
        }
        out
    }

    pub fn is_array(&self) -> bool {
        !self.array_dims.is_empty()
    }

    /// Returns whether any array dimension has an inferred length.
    pub fn is_inferred_array(&self) -> bool {
        self.array_dims.contains(&ArrayDim::Inferred)
    }

    /// Returns whether the outermost array dimension has a runtime-defined length.
    pub fn is_dynamic_array(&self) -> bool {
        matches!(self.array_size(), Some(ArrayDim::Dynamic))
    }

    // This returns the type of the array elements, or None if this is not an array type.
    // e.g.
    // int       → None
    // int[]     → Some(int)
    // int[][]   → Some(int[])
    // byte[32]  → Some(byte)
    pub fn array_element_type(&self) -> Option<Self> {
        if self.array_dims.is_empty() {
            return None;
        }
        let mut element = self.clone();
        element.array_dims.pop();
        Some(element)
    }

    pub fn array_size(&self) -> Option<&ArrayDim> {
        self.array_dims.last()
    }

    pub fn tuple(elements: Vec<TypeRef>) -> Self {
        Self { base: TypeBase::Tuple(elements), array_dims: Vec::new() }
    }

    pub fn tuple_elements(&self) -> Option<&[TypeRef]> {
        if self.is_array() {
            return None;
        }
        match &self.base {
            TypeBase::Tuple(elements) => Some(elements),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum Statement<'i> {
    VariableDefinition {
        type_ref: TypeRef,
        #[serde(default)]
        modifiers: Vec<String>,
        name: String,
        expr: Option<Expr<'i>>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
        #[serde(skip_deserializing)]
        type_span: Span<'i>,
        #[serde(skip_deserializing)]
        modifier_spans: Vec<Span<'i>>,
        #[serde(skip_deserializing)]
        name_span: Span<'i>,
    },
    TupleAssignment {
        left_type_ref: TypeRef,
        left_name: String,
        right_type_ref: TypeRef,
        right_name: String,
        expr: Expr<'i>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
        #[serde(skip_deserializing)]
        left_type_span: Span<'i>,
        #[serde(skip_deserializing)]
        left_name_span: Span<'i>,
        #[serde(skip_deserializing)]
        right_type_span: Span<'i>,
        #[serde(skip_deserializing)]
        right_name_span: Span<'i>,
    },
    FunctionCall {
        name: String,
        args: Vec<Expr<'i>>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
        #[serde(skip_deserializing)]
        name_span: Span<'i>,
    },
    FunctionCallAssign {
        bindings: Vec<ParamAst<'i>>,
        name: String,
        args: Vec<Expr<'i>>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
        #[serde(skip_deserializing)]
        name_span: Span<'i>,
    },
    StateFunctionCallAssign {
        /// Struct selected by a typed assignment before its fields were flattened.
        target_struct: String,
        bindings: Vec<StructBindingAst<'i>>,
        name: String,
        args: Vec<Expr<'i>>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
        #[serde(skip_deserializing)]
        target_struct_span: Span<'i>,
        #[serde(skip_deserializing)]
        name_span: Span<'i>,
    },
    StructDestructure {
        struct_name: String,
        bindings: Vec<StructBindingAst<'i>>,
        expr: Expr<'i>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
        #[serde(skip_deserializing)]
        struct_name_span: Span<'i>,
    },
    Assign {
        name: String,
        expr: Expr<'i>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
        #[serde(skip_deserializing)]
        name_span: Span<'i>,
    },
    RequireAgeDaa {
        expr: Expr<'i>,
        message: Option<String>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
        #[serde(skip_deserializing)]
        target_span: Span<'i>,
        #[serde(skip_deserializing)]
        message_span: Option<Span<'i>>,
    },
    RequireTxDaa {
        expr: Expr<'i>,
        message: Option<String>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
        #[serde(skip_deserializing)]
        target_span: Span<'i>,
        #[serde(skip_deserializing)]
        message_span: Option<Span<'i>>,
    },
    RequireTxTime {
        expr: Expr<'i>,
        message: Option<String>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
        #[serde(skip_deserializing)]
        target_span: Span<'i>,
        #[serde(skip_deserializing)]
        message_span: Option<Span<'i>>,
    },
    Require {
        expr: Expr<'i>,
        message: Option<String>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
        #[serde(skip_deserializing)]
        message_span: Option<Span<'i>>,
    },
    Block {
        body: Vec<Statement<'i>>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
    },
    If {
        condition: Expr<'i>,
        then_branch: Vec<Statement<'i>>,
        else_branch: Option<Vec<Statement<'i>>>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
        #[serde(skip_deserializing)]
        then_span: Span<'i>,
        #[serde(skip_deserializing)]
        else_span: Option<Span<'i>>,
    },
    For {
        ident: String,
        start: Expr<'i>,
        end: Expr<'i>,
        max_iterations: Expr<'i>,
        body: Vec<Statement<'i>>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
        #[serde(skip_deserializing)]
        ident_span: Span<'i>,
        #[serde(skip_deserializing)]
        body_span: Span<'i>,
    },
    Return {
        exprs: Vec<Expr<'i>>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
    },
    Console {
        args: Vec<Expr<'i>>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
    },
}

impl<'i> Statement<'i> {
    pub fn span(&self) -> Span<'i> {
        match self {
            Statement::VariableDefinition { span, .. }
            | Statement::TupleAssignment { span, .. }
            | Statement::FunctionCall { span, .. }
            | Statement::FunctionCallAssign { span, .. }
            | Statement::StateFunctionCallAssign { span, .. }
            | Statement::StructDestructure { span, .. }
            | Statement::Assign { span, .. }
            | Statement::Return { span, .. }
            | Statement::RequireAgeDaa { span, .. }
            | Statement::RequireTxDaa { span, .. }
            | Statement::RequireTxTime { span, .. }
            | Statement::Require { span, .. }
            | Statement::Block { span, .. }
            | Statement::If { span, .. }
            | Statement::For { span, .. }
            | Statement::Console { span, .. } => *span,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expr<'i> {
    // TODO: evaluate splitting kind in two:
    //   - actual Expressions
    //   - user defined primitive Values
    #[serde(flatten)]
    pub kind: ExprKind<'i>,
    #[serde(skip_deserializing)]
    pub span: Span<'i>,
}

impl<'i> Expr<'i> {
    pub fn new(kind: ExprKind<'i>, span: Span<'i>) -> Self {
        Self { kind, span }
    }

    pub fn int(value: i64) -> Self {
        Self::new(ExprKind::Int(value), Span::default())
    }

    pub fn temporal(value: i64) -> Self {
        Self::new(ExprKind::Temporal(value), Span::default())
    }

    pub fn bool(value: bool) -> Self {
        Self::new(ExprKind::Bool(value), Span::default())
    }

    pub fn byte(value: u8) -> Self {
        Self::new(ExprKind::Byte(value), Span::default())
    }

    pub fn bytes(value: Vec<u8>) -> Self {
        let type_ref = TypeRef { base: TypeBase::Byte, array_dims: vec![ArrayDim::Fixed(value.len())] };
        Self::array(type_ref, value.into_iter().map(Expr::byte).collect())
    }

    pub fn dynamic_bytes(value: Vec<u8>) -> Self {
        let type_ref = TypeRef { base: TypeBase::Byte, array_dims: vec![ArrayDim::Dynamic] };
        Self::array(type_ref, value.into_iter().map(Expr::byte).collect())
    }

    pub fn string(value: impl Into<String>) -> Self {
        Self::new(ExprKind::String(value.into()), Span::default())
    }

    pub fn identifier(value: impl Into<String>) -> Self {
        Self::new(ExprKind::Identifier(value.into()), Span::default())
    }

    pub fn call(name: impl Into<String>, args: Vec<Expr<'i>>) -> Self {
        Self::new(ExprKind::Call { name: name.into(), args, name_span: Span::default() }, Span::default())
    }

    pub fn array(mut type_ref: TypeRef, values: Vec<Expr<'i>>) -> Self {
        if matches!(type_ref.array_dims.last(), Some(ArrayDim::Inferred)) {
            *type_ref.array_dims.last_mut().unwrap() = ArrayDim::Fixed(values.len());
        }
        Self::new(ExprKind::Array { type_ref, values, type_span: Span::default() }, Span::default())
    }

    pub fn inferred_array(values: Vec<Expr<'i>>) -> Option<Self> {
        let mut type_ref = intrinsic_expr_type(values.first()?)?;
        if values.iter().skip(1).any(|value| intrinsic_expr_type(value).as_ref() != Some(&type_ref)) {
            return None;
        }
        type_ref.array_dims.push(ArrayDim::Fixed(values.len()));
        Some(Self::array(type_ref, values))
    }
}

fn intrinsic_expr_type(expr: &Expr<'_>) -> Option<TypeRef> {
    let base = match &expr.kind {
        ExprKind::Int(_) => TypeBase::Int,
        ExprKind::Temporal(_) | ExprKind::DateLiteral(_) => TypeBase::Temporal,
        ExprKind::NumberWithUnit { unit, .. } if is_temporal_unit(unit) => TypeBase::Temporal,
        ExprKind::NumberWithUnit { .. } => TypeBase::Int,
        ExprKind::Bool(_) => TypeBase::Bool,
        ExprKind::Byte(_) => TypeBase::Byte,
        ExprKind::String(_) => TypeBase::String,
        ExprKind::Array { type_ref, .. } => return Some(type_ref.clone()),
        ExprKind::StructLiteral { name, .. } | ExprKind::New { name, .. } => TypeBase::Custom(name.clone()),
        ExprKind::Call { name, .. } => return parse_type_ref(name).ok(),
        _ => return None,
    };
    Some(TypeRef { base, array_dims: Vec::new() })
}

impl<'i> From<i64> for Expr<'i> {
    fn from(value: i64) -> Self {
        Expr::int(value)
    }
}

impl<'i> From<bool> for Expr<'i> {
    fn from(value: bool) -> Self {
        Expr::bool(value)
    }
}

impl<'i> From<Vec<u8>> for Expr<'i> {
    fn from(value: Vec<u8>) -> Self {
        Expr::bytes(value)
    }
}

impl<'i> From<String> for Expr<'i> {
    fn from(value: String) -> Self {
        Expr::string(value)
    }
}

impl<'i> From<&str> for Expr<'i> {
    fn from(value: &str) -> Self {
        Expr::string(value)
    }
}

impl<'i> From<Vec<i64>> for Expr<'i> {
    fn from(values: Vec<i64>) -> Self {
        let type_ref = TypeRef { base: TypeBase::Int, array_dims: vec![ArrayDim::Dynamic] };
        let exprs = values.into_iter().map(Expr::int).collect();
        Expr::array(type_ref, exprs)
    }
}

impl<'i> TryFrom<Vec<Expr<'i>>> for Expr<'i> {
    type Error = CompilerError;

    fn try_from(values: Vec<Expr<'i>>) -> Result<Self, Self::Error> {
        Expr::inferred_array(values).ok_or_else(|| CompilerError::Unsupported("array element type cannot be inferred".to_string()))
    }
}

impl<'i> TryFrom<Vec<Vec<u8>>> for Expr<'i> {
    type Error = CompilerError;

    fn try_from(values: Vec<Vec<u8>>) -> Result<Self, Self::Error> {
        let inner_len = values.first().map(Vec::len).ok_or_else(|| {
            CompilerError::Unsupported("nested array element type cannot be inferred from an empty array".to_string())
        })?;
        if values.iter().any(|value| value.len() != inner_len) {
            return Err(CompilerError::Unsupported("nested array elements must have equal lengths".to_string()));
        }
        let type_ref = TypeRef { base: TypeBase::Byte, array_dims: vec![ArrayDim::Fixed(inner_len), ArrayDim::Fixed(values.len())] };
        let exprs = values.into_iter().map(Expr::bytes).collect();
        Ok(Expr::array(type_ref, exprs))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum ExprKind<'i> {
    Int(i64),
    Temporal(i64),
    Bool(bool),
    Byte(u8),
    String(String),
    DateLiteral(i64),
    Identifier(String),
    Array {
        type_ref: TypeRef,
        values: Vec<Expr<'i>>,
        #[serde(skip_deserializing)]
        type_span: Span<'i>,
    },
    Call {
        name: String,
        args: Vec<Expr<'i>>,
        #[serde(skip_deserializing)]
        name_span: Span<'i>,
    },
    New {
        name: String,
        args: Vec<Expr<'i>>,
        #[serde(skip_deserializing)]
        name_span: Span<'i>,
    },
    Split {
        source: Box<Expr<'i>>,
        index: Box<Expr<'i>>,
        part: SplitPart,
        #[serde(skip_deserializing)]
        span: Span<'i>,
    },
    Slice {
        source: Box<Expr<'i>>,
        start: Box<Expr<'i>>,
        end: Box<Expr<'i>>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
    },
    Append {
        source: Box<Expr<'i>>,
        args: Vec<Expr<'i>>,
        #[serde(skip_deserializing)]
        span: Span<'i>,
    },
    ArrayIndex {
        source: Box<Expr<'i>>,
        index: Box<Expr<'i>>,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr<'i>>,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr<'i>>,
        right: Box<Expr<'i>>,
    },
    Ternary {
        condition: Box<Expr<'i>>,
        then_expr: Box<Expr<'i>>,
        else_expr: Box<Expr<'i>>,
    },
    Introspection(IntrospectionKind),
    IndexedIntrospection {
        kind: IndexedIntrospectionKind,
        index: Box<Expr<'i>>,
        #[serde(skip_deserializing)]
        field_span: Span<'i>,
    },
    StructLiteral {
        name: String,
        fields: Vec<StateFieldExpr<'i>>,
        #[serde(skip_deserializing)]
        name_span: Span<'i>,
    },
    FieldAccess {
        source: Box<Expr<'i>>,
        field: String,
        #[serde(skip_deserializing)]
        field_span: Span<'i>,
    },
    NumberWithUnit {
        value: i64,
        unit: String,
    },
    UnarySuffix {
        source: Box<Expr<'i>>,
        kind: UnarySuffixKind,
        #[serde(skip_deserializing)]
        span: Span<'i>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateFieldExpr<'i> {
    pub name: String,
    pub expr: Expr<'i>,
    #[serde(skip_deserializing)]
    pub span: Span<'i>,
    #[serde(skip_deserializing)]
    pub name_span: Span<'i>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitPart {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnaryOp {
    Not,
    Neg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryOp {
    Or,
    And,
    BitOr,
    BitXor,
    BitAnd,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntrospectionKind {
    ActiveInputIndex,
    ActiveScriptPubKey,
    ThisBytecodeSize,
    ThisBytecodeSizeDataPrefix,
    TxInputsLength,
    TxOutputsLength,
    TxVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexedIntrospectionKind {
    InputValue,
    InputScriptPubKey,
    InputSigScript,
    InputOutpointTxId,
    InputOutpointIndex,
    OutputValue,
    OutputScriptPubKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstantAst<'i> {
    pub type_ref: TypeRef,
    pub name: String,
    pub expr: Expr<'i>,
    #[serde(skip_deserializing)]
    pub span: Span<'i>,
    #[serde(skip_deserializing)]
    pub type_span: Span<'i>,
    #[serde(skip_deserializing)]
    pub name_span: Span<'i>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnarySuffixKind {
    Length,
}

#[derive(Clone, Copy)]
enum ContractItemRef<'a, 'i> {
    Struct(usize, &'a StructAst<'i>),
    Field(usize, &'a ContractFieldAst<'i>),
    Constant(usize, &'a ConstantAst<'i>),
    Function(usize, &'a FunctionAst<'i>),
}

const INDENT_WIDTH: usize = 4;
const MAX_LINE_WIDTH: usize = 100;

struct SourceFormatter<'a> {
    out: String,
    indent: usize,
    comments: HashMap<CommentAnchor, Vec<&'a str>>,
    emitted_fields_comment: bool,
}

impl<'a> SourceFormatter<'a> {
    fn new(comments: &'a [AstComment]) -> Self {
        let mut by_anchor: HashMap<CommentAnchor, Vec<&'a str>> = HashMap::new();
        for comment in comments {
            by_anchor.entry(comment.anchor.clone()).or_default().push(comment.text.as_str());
        }
        Self { out: String::new(), indent: 0, comments: by_anchor, emitted_fields_comment: false }
    }

    fn finish(self) -> String {
        self.out
    }

    fn write_comments(&mut self, anchor: &CommentAnchor) {
        let Some(entries) = self.comments.get(anchor) else {
            return;
        };
        for text in entries.clone() {
            for line in text.split('\n') {
                let line = line.strip_suffix('\r').unwrap_or(line);
                if line.is_empty() {
                    self.line("//");
                } else {
                    self.line(&format!("// {line}"));
                }
            }
        }
    }

    fn has_item_comments(&self, item: ContractItemRef<'_, '_>) -> bool {
        match item {
            ContractItemRef::Struct(index, _) => self.comments.contains_key(&CommentAnchor::Struct(index)),
            ContractItemRef::Field(index, _) => {
                (!self.emitted_fields_comment && self.comments.contains_key(&CommentAnchor::Fields))
                    || self.comments.contains_key(&CommentAnchor::Field(index))
            }
            ContractItemRef::Constant(index, _) => self.comments.contains_key(&CommentAnchor::Constant(index)),
            ContractItemRef::Function(index, _) => self.comments.contains_key(&CommentAnchor::Function(index)),
        }
    }

    fn write_contract(&mut self, contract: &ContractAst<'_>) {
        if let Some(pragma) = &contract.pragma {
            self.line(&format!("pragma {} {};", pragma.name, pragma.value));
            self.out.push('\n');
        }

        self.write_comments(&CommentAnchor::Contract);
        self.write_header_with_params(&format!("contract {}", contract.name), &contract.params, " {");
        self.indent += 1;

        let items = ordered_contract_items(contract);
        let mut previous: Option<ContractItemRef<'_, '_>> = None;
        for item in items {
            if let Some(prev) = previous
                && (needs_blank_line_between_items(prev, item) || self.has_item_comments(item))
            {
                self.out.push('\n');
            }
            self.write_contract_item(item);
            previous = Some(item);
        }

        self.indent = self.indent.saturating_sub(1);
        self.line("}");
    }

    fn write_contract_item(&mut self, item: ContractItemRef<'_, '_>) {
        match item {
            ContractItemRef::Struct(index, item) => {
                self.write_comments(&CommentAnchor::Struct(index));
                self.write_struct(item);
            }
            ContractItemRef::Field(index, field) => {
                if !self.emitted_fields_comment {
                    self.emitted_fields_comment = true;
                    self.write_comments(&CommentAnchor::Fields);
                }
                self.write_comments(&CommentAnchor::Field(index));
                self.write_assignment(&format!("{} {}", field.type_ref.type_name(), field.name), &field.expr);
            }
            ContractItemRef::Constant(index, constant) => {
                self.write_comments(&CommentAnchor::Constant(index));
                self.write_assignment(&format!("{} constant {}", constant.type_ref.type_name(), constant.name), &constant.expr);
            }
            ContractItemRef::Function(index, function) => {
                self.write_comments(&CommentAnchor::Function(index));
                self.write_function(index, function);
            }
        }
    }

    fn write_struct(&mut self, item: &StructAst<'_>) {
        self.line(&format!("struct {} {{", item.name));
        self.indent += 1;
        for field in &item.fields {
            self.line(&format!("{} {};", field.type_ref.type_name(), field.name));
        }
        self.indent = self.indent.saturating_sub(1);
        self.line("}");
    }

    fn write_function(&mut self, function_index: usize, function: &FunctionAst<'_>) {
        for attribute in &function.attributes {
            self.line(&format_function_attribute(attribute, self.indent));
        }

        let head = if function.entrypoint { format!("entry {}", function.name) } else { format!("function {}", function.name) };
        let mut suffix = String::new();
        if !function.return_types.is_empty() {
            if function.returns_tuple {
                suffix.push_str(": (");
                suffix.push_str(&function.return_types.iter().map(TypeRef::type_name).collect::<Vec<_>>().join(", "));
                suffix.push(')');
            } else {
                suffix.push_str(": ");
                suffix.push_str(&function.return_types[0].type_name());
            }
        }
        suffix.push_str(" {");

        self.write_header_with_params(&head, &function.params, &suffix);
        self.indent += 1;
        let mut path = Vec::new();
        self.write_statements(function_index, &mut path, &function.body);
        self.indent = self.indent.saturating_sub(1);
        self.line("}");
    }

    fn write_statements(&mut self, function_index: usize, path: &mut Vec<StatementStep>, statements: &[Statement<'_>]) {
        for (index, statement) in statements.iter().enumerate() {
            path.push(StatementStep::Body(index));
            self.write_comments(&CommentAnchor::Statement { function: function_index, path: path.clone() });
            self.write_statement(function_index, path, statement);
            path.pop();
        }
    }

    fn write_header_with_params(&mut self, head: &str, params: &[ParamAst<'_>], suffix: &str) {
        let single = format!("{head}({}){suffix}", format_params(params));
        if params.is_empty() || fits_on_line(self.indent, &single) {
            self.line(&single);
            return;
        }
        let child_indent = indent_str(self.indent + 1);
        let base_indent = indent_str(self.indent);
        let formatted_params = params
            .iter()
            .map(|param| format!("{child_indent}{} {}", param.type_ref.type_name(), param.name))
            .collect::<Vec<_>>()
            .join(",\n");
        self.line(&format!("{head}(\n{formatted_params}\n{base_indent}){suffix}"));
    }

    fn write_statement(&mut self, function_index: usize, path: &mut Vec<StatementStep>, statement: &Statement<'_>) {
        match statement {
            Statement::VariableDefinition { type_ref, modifiers, name, expr, .. } => {
                let modifiers = if modifiers.is_empty() { String::new() } else { format!(" {}", modifiers.join(" ")) };
                if let Some(expr) = expr {
                    self.write_assignment(&format!("{}{} {}", type_ref.type_name(), modifiers, name), expr);
                } else {
                    self.line(&format!("{}{} {};", type_ref.type_name(), modifiers, name));
                }
            }
            Statement::TupleAssignment { left_type_ref, left_name, right_type_ref, right_name, expr, .. } => {
                let lhs = format!("({} {}, {} {})", left_type_ref.type_name(), left_name, right_type_ref.type_name(), right_name);
                self.write_assignment(&lhs, expr);
            }
            Statement::FunctionCall { name, args, .. } => {
                let rendered = format_call_indented(name, args, self.indent, self.col_after(""), 1);
                self.line(&format!("{rendered};"));
            }
            Statement::FunctionCallAssign { bindings, name, args, .. } => {
                let lhs = format_delimited_items(
                    "(",
                    &bindings.iter().map(|b| format!("{} {}", b.type_ref.type_name(), b.name)).collect::<Vec<_>>(),
                    ") = ",
                    self.indent,
                    self.col_after(""),
                );
                let rhs_col = col_after(self.col_after(""), &lhs);
                let rhs = format_call_indented(name, args, self.indent, rhs_col, 1);
                self.line(&format!("{lhs}{rhs};"));
            }
            Statement::StateFunctionCallAssign { target_struct, bindings, name, args, .. } => {
                let lhs = format_state_bindings_lhs(target_struct, bindings, self.indent, self.col_after(""));
                let rhs_col = col_after(self.col_after(""), &lhs);
                let rhs = format_call_indented(name, args, self.indent, rhs_col, 1);
                self.line(&format!("{lhs}{rhs};"));
            }
            Statement::StructDestructure { struct_name, bindings, expr, .. } => {
                let lhs = format_state_bindings_lhs(struct_name, bindings, self.indent, self.col_after(""));
                let rhs_col = col_after(self.col_after(""), &lhs);
                let rhs = format_expr_with_suffix_width(expr, 0, false, self.indent, rhs_col, 1);
                self.line(&format!("{lhs}{rhs};"));
            }
            Statement::Assign { name, expr, .. } => {
                self.write_assignment(name, expr);
            }
            Statement::RequireAgeDaa { expr, message, .. } => self.write_lock_requirement("this.ageDaa", expr, message),
            Statement::RequireTxDaa { expr, message, .. } => self.write_lock_requirement("tx.daa", expr, message),
            Statement::RequireTxTime { expr, message, .. } => self.write_lock_requirement("tx.time", expr, message),
            Statement::Require { expr, message, .. } => {
                let message_str = message.as_ref().map(|message| format!(", {}", format_string_literal(message))).unwrap_or_default();
                let single = format!("require({}{});", format_expr(expr), message_str);
                if fits_on_line(self.indent, &single) {
                    self.line(&single);
                } else {
                    let child_indent = self.indent + 1;
                    let child_pad = indent_str(child_indent);
                    let base_pad = indent_str(self.indent);
                    let cond = format_expr_indented(expr, 0, false, child_indent, child_indent * INDENT_WIDTH);
                    if let Some(message) = message {
                        self.line(&format!(
                            "require(\n{child_pad}{cond},\n{child_pad}{}\n{base_pad});",
                            format_string_literal(message)
                        ));
                    } else {
                        self.line(&format!("require(\n{child_pad}{cond}\n{base_pad});"));
                    }
                }
            }
            Statement::Block { body, .. } => {
                self.line("{");
                self.indent += 1;
                self.write_statements(function_index, path, body);
                self.indent = self.indent.saturating_sub(1);
                self.line("}");
            }
            Statement::If { condition, then_branch, else_branch, .. } => {
                let single = format!("if ({}) {{", format_expr(condition));
                if fits_on_line(self.indent, &single) {
                    self.line(&single);
                } else {
                    let child_indent = self.indent + 1;
                    let child_pad = indent_str(child_indent);
                    let base_pad = indent_str(self.indent);
                    let cond = format_expr_indented(condition, 0, false, child_indent, child_indent * INDENT_WIDTH);
                    self.line(&format!("if (\n{child_pad}{cond}\n{base_pad}) {{"));
                }
                self.indent += 1;
                path.push(StatementStep::Then);
                self.write_statements(function_index, path, then_branch);
                path.pop();
                self.indent = self.indent.saturating_sub(1);

                if let Some(else_branch) = else_branch {
                    self.indented_raw("} else {\n");
                    self.indent += 1;
                    path.push(StatementStep::Else);
                    self.write_statements(function_index, path, else_branch);
                    path.pop();
                    self.indent = self.indent.saturating_sub(1);
                    self.line("}");
                } else {
                    self.line("}");
                }
            }
            Statement::For { ident, start, end, max_iterations, body, .. } => {
                let single =
                    format!("for ({}, {}, {}, {}) {{", ident, format_expr(start), format_expr(end), format_expr(max_iterations));
                if fits_on_line(self.indent, &single) {
                    self.line(&single);
                } else {
                    let child_indent = self.indent + 1;
                    let child_pad = indent_str(child_indent);
                    let base_pad = indent_str(self.indent);
                    let col = child_indent * INDENT_WIDTH;
                    let start = format_expr_indented(start, 0, false, child_indent, col);
                    let end = format_expr_indented(end, 0, false, child_indent, col);
                    let max_iterations = format_expr_indented(max_iterations, 0, false, child_indent, col);
                    self.line(&format!("for (\n{child_pad}{ident},\n{child_pad}{start},\n{child_pad}{end},\n{child_pad}{max_iterations}\n{base_pad}) {{"));
                }
                self.indent += 1;
                self.write_statements(function_index, path, body);
                self.indent = self.indent.saturating_sub(1);
                self.line("}");
            }
            Statement::Return { exprs, .. } => {
                let rendered = format_call_indented("return", exprs, self.indent, self.col_after(""), 1);
                self.line(&format!("{rendered};"));
            }
            Statement::Console { args, .. } => {
                let rendered = format_call_indented("console.log", args, self.indent, self.col_after(""), 1);
                self.line(&format!("{rendered};"));
            }
        }
    }

    fn write_assignment(&mut self, lhs: &str, expr: &Expr<'_>) {
        let prefix = format!("{lhs} = ");
        let col = self.col_after(&prefix);
        let value = format_expr_with_suffix_width(expr, 0, false, self.indent, col, 1);
        let first_line_width = match value.split_once('\n') {
            Some((first, _)) => first.len(),
            None => value.len() + 1,
        };
        if col + first_line_width > MAX_LINE_WIDTH {
            let child_indent = self.indent + 1;
            let value = format_expr_with_suffix_width(expr, 0, false, child_indent, child_indent * INDENT_WIDTH, 1);
            self.line(&format!("{lhs} =\n{}{value};", indent_str(child_indent)));
        } else {
            self.line(&format!("{prefix}{value};"));
        }
    }

    fn write_lock_requirement(&mut self, target: &str, expr: &Expr<'_>, message: &Option<String>) {
        let message_str = message.as_ref().map(|message| format!(", {}", format_string_literal(message))).unwrap_or_default();
        let single = format!("require({target} >= {}{message_str});", format_expr(expr));
        if fits_on_line(self.indent, &single) {
            self.line(&single);
        } else {
            let child_indent = self.indent + 1;
            let child_pad = indent_str(child_indent);
            let base_pad = indent_str(self.indent);
            let prefix = format!("{target} >= ");
            let rhs = format_expr_indented(expr, 0, false, child_indent, child_indent * INDENT_WIDTH + prefix.len());
            if let Some(message) = message {
                self.line(&format!(
                    "require(\n{child_pad}{prefix}{rhs},\n{child_pad}{}\n{base_pad});",
                    format_string_literal(message)
                ));
            } else {
                self.line(&format!("require(\n{child_pad}{prefix}{rhs}\n{base_pad});"));
            }
        }
    }

    fn col_after(&self, prefix: &str) -> usize {
        self.indent * INDENT_WIDTH + prefix.len()
    }

    fn line(&mut self, content: &str) {
        self.indented_raw(content);
        self.out.push('\n');
    }

    fn indented_raw(&mut self, content: &str) {
        for _ in 0..self.indent {
            self.out.push_str("    ");
        }
        self.out.push_str(content);
    }
}

fn indent_str(indent: usize) -> String {
    "    ".repeat(indent)
}

fn fits_on_line(indent: usize, text: &str) -> bool {
    !text.contains('\n') && indent * INDENT_WIDTH + text.len() <= MAX_LINE_WIDTH
}

fn col_after(start_col: usize, text: &str) -> usize {
    match text.rsplit_once('\n') {
        Some((_, tail)) => tail.len(),
        None => start_col + text.len(),
    }
}

fn needs_blank_line_between_items(prev: ContractItemRef<'_, '_>, next: ContractItemRef<'_, '_>) -> bool {
    !matches!(
        (prev, next),
        (ContractItemRef::Field(_, _), ContractItemRef::Field(_, _))
            | (ContractItemRef::Constant(_, _), ContractItemRef::Constant(_, _))
    )
}

fn ordered_contract_items<'a, 'i>(contract: &'a ContractAst<'i>) -> Vec<ContractItemRef<'a, 'i>> {
    // Require all items to be spanned: sorting a mixed AST would move synthetic
    // zero-span items before parsed items and could change semantic vector order.
    let all_spanned = contract.structs.iter().all(|item| !item.span.is_empty())
        && contract.fields.iter().all(|field| !field.span.is_empty())
        && contract.constants.iter().all(|constant| !constant.span.is_empty())
        && contract.functions.iter().all(|function| !function.span.is_empty());

    let mut items =
        Vec::with_capacity(contract.structs.len() + contract.fields.len() + contract.constants.len() + contract.functions.len());
    for (index, item) in contract.structs.iter().enumerate() {
        items.push((item.span.start(), ContractItemRef::Struct(index, item)));
    }
    for (index, field) in contract.fields.iter().enumerate() {
        items.push((field.span.start(), ContractItemRef::Field(index, field)));
    }
    for (index, constant) in contract.constants.iter().enumerate() {
        items.push((constant.span.start(), ContractItemRef::Constant(index, constant)));
    }
    for (index, function) in contract.functions.iter().enumerate() {
        items.push((function.span.start(), ContractItemRef::Function(index, function)));
    }

    if all_spanned {
        items.sort_by_key(|(start, _)| *start);
    }

    items.into_iter().map(|(_, item)| item).collect()
}

fn format_function_attribute(attribute: &FunctionAttributeAst<'_>, indent: usize) -> String {
    let path = attribute.path.join(".");
    if attribute.args.is_empty() {
        return format!("#[{path}]");
    }

    let inline_args =
        attribute.args.iter().map(|arg| format!("{} = {}", arg.name, format_expr(&arg.expr))).collect::<Vec<_>>().join(", ");
    let single = format!("#[{path}({inline_args})]");
    if fits_on_line(indent, &single) {
        return single;
    }

    let child_indent = indent + 1;
    let child_pad = indent_str(child_indent);
    let base_pad = indent_str(indent);
    let args = attribute
        .args
        .iter()
        .map(|arg| {
            let prefix = format!("{} = ", arg.name);
            let value = format_expr_indented(&arg.expr, 0, false, child_indent, child_indent * INDENT_WIDTH + prefix.len());
            format!("{child_pad}{prefix}{value}")
        })
        .collect::<Vec<_>>()
        .join(",\n");
    format!("#[{path}(\n{args}\n{base_pad})]")
}

fn format_params(params: &[ParamAst<'_>]) -> String {
    params.iter().map(|param| format!("{} {}", param.type_ref.type_name(), param.name)).collect::<Vec<_>>().join(", ")
}

fn format_delimited_items(open: &str, items: &[String], close: &str, indent: usize, first_line_col: usize) -> String {
    let single = format!("{open}{}{close}", items.join(", "));
    if items.is_empty() || (!single.contains('\n') && first_line_col + single.len() <= MAX_LINE_WIDTH) {
        return single;
    }
    let child_pad = indent_str(indent + 1);
    let base_pad = indent_str(indent);
    let body = items.iter().map(|item| format!("{child_pad}{item}")).collect::<Vec<_>>().join(",\n");
    format!("{open}\n{body}\n{base_pad}{close}")
}

fn format_state_bindings_lhs(struct_name: &str, bindings: &[StructBindingAst<'_>], indent: usize, first_line_col: usize) -> String {
    let items = bindings
        .iter()
        .map(|binding| format!("{}: {} {}", binding.field_name, binding.type_ref.type_name(), binding.name))
        .collect::<Vec<_>>();
    format_delimited_items(&format!("{struct_name} {{"), &items, "} = ", indent, first_line_col)
}

fn format_expr_list<'i>(exprs: &[impl Borrow<Expr<'i>>]) -> String {
    exprs.iter().map(|expr| format_expr(expr.borrow())).collect::<Vec<_>>().join(", ")
}

fn format_call_indented<'i>(
    callee: &str,
    args: &[impl Borrow<Expr<'i>>],
    indent: usize,
    first_line_col: usize,
    suffix_width: usize,
) -> String {
    let single = format!("{callee}({})", format_expr_list(args));
    if args.is_empty() || col_after(first_line_col, &single) + suffix_width <= MAX_LINE_WIDTH {
        return single;
    }
    let child_indent = indent + 1;
    let child_pad = indent_str(child_indent);
    let base_pad = indent_str(indent);
    let formatted_args = args
        .iter()
        .enumerate()
        .map(|(i, arg)| {
            let comma_width = usize::from(i + 1 < args.len());
            let value = format_expr_with_suffix_width(arg.borrow(), 0, false, child_indent, child_indent * INDENT_WIDTH, comma_width);
            format!("{child_pad}{value}")
        })
        .collect::<Vec<_>>()
        .join(",\n");
    format!("{callee}(\n{formatted_args}\n{base_pad})")
}

fn format_index_indented(
    opening: &str,
    index: &Expr<'_>,
    closing: &str,
    indent: usize,
    first_line_col: usize,
    suffix_width: usize,
) -> String {
    let inline_index = format_expr(index);
    if col_after(first_line_col, opening) + inline_index.len() + closing.len() + suffix_width <= MAX_LINE_WIDTH {
        return format!("{opening}{inline_index}{closing}");
    }
    let index = format_expr_indented(index, 0, false, indent + 1, (indent + 1) * INDENT_WIDTH);
    format!("{opening}\n{}{index}\n{}{closing}", indent_str(indent + 1), indent_str(indent))
}

fn format_expr(expr: &Expr<'_>) -> String {
    format_expr_with_prec(expr, 0, false)
}

fn format_expr_indented(expr: &Expr<'_>, parent_prec: u8, right_child: bool, indent: usize, first_line_col: usize) -> String {
    format_expr_with_suffix_width(expr, parent_prec, right_child, indent, first_line_col, 0)
}

fn format_expr_with_suffix_width(
    expr: &Expr<'_>,
    parent_prec: u8,
    right_child: bool,
    indent: usize,
    first_line_col: usize,
    suffix_width: usize,
) -> String {
    let inline = format_expr_with_prec(expr, parent_prec, right_child);
    if first_line_col + inline.len() + suffix_width <= MAX_LINE_WIDTH {
        return inline;
    }

    let prec = expr_precedence(&expr.kind);
    let needs_parens = prec < parent_prec || (right_child && prec == parent_prec);
    let inner_indent = if needs_parens { indent + 1 } else { indent };
    let inner_col = if needs_parens { inner_indent * INDENT_WIDTH } else { first_line_col };
    let inner_suffix_width = if needs_parens { 0 } else { suffix_width };

    let rendered = match &expr.kind {
        ExprKind::StructLiteral { name, fields, .. } if !fields.is_empty() => {
            let child_indent = inner_indent + 1;
            let child_pad = indent_str(child_indent);
            let base_pad = indent_str(inner_indent);
            let body = fields
                .iter()
                .map(|field| {
                    let prefix = format!("{}: ", field.name);
                    let value = format_expr_indented(&field.expr, 0, false, child_indent, child_indent * INDENT_WIDTH + prefix.len());
                    format!("{child_pad}{prefix}{value}")
                })
                .collect::<Vec<_>>()
                .join(",\n");
            format!("{name} {{\n{body}\n{base_pad}}}")
        }
        ExprKind::Call { name, args, .. } => {
            if let (Some(type_ref), [source]) = (as_cast_type(name), args.as_slice()) {
                let suffix = format!(" as {}", type_ref.type_name());
                let source = format_expr_with_suffix_width(
                    source,
                    PREC_POSTFIX,
                    false,
                    inner_indent,
                    inner_col,
                    suffix.len() + inner_suffix_width,
                );
                format!("{source}{suffix}")
            } else {
                format_call_indented(name, args, inner_indent, inner_col, inner_suffix_width)
            }
        }
        ExprKind::New { name, args, .. } => {
            format_call_indented(&format!("new {name}"), args, inner_indent, inner_col, inner_suffix_width)
        }
        ExprKind::Append { source, args, .. } => {
            let source_str = format_expr_with_suffix_width(source, PREC_POSTFIX, false, inner_indent, inner_col, ".append(".len());
            let callee = format!("{source_str}.append");
            format_call_indented(&callee, args, inner_indent, inner_col, inner_suffix_width)
        }
        ExprKind::Slice { source, start, end, .. } => {
            let source_str = format_expr_with_suffix_width(source, PREC_POSTFIX, false, inner_indent, inner_col, ".slice(".len());
            let callee = format!("{source_str}.slice");
            format_call_indented(&callee, &[start.as_ref(), end.as_ref()], inner_indent, inner_col, inner_suffix_width)
        }
        ExprKind::Split { source, index, part, .. } => {
            let source = format_expr_with_suffix_width(source, PREC_POSTFIX, false, inner_indent, inner_col, ".split(".len());
            let closing = match part {
                SplitPart::Left => ").0",
                SplitPart::Right => ").1",
            };
            format_index_indented(&format!("{source}.split("), index, closing, inner_indent, inner_col, inner_suffix_width)
        }
        ExprKind::ArrayIndex { source, index } => {
            let source = format_expr_with_suffix_width(source, PREC_POSTFIX, false, inner_indent, inner_col, 1);
            format_index_indented(&format!("{source}["), index, "]", inner_indent, inner_col, inner_suffix_width)
        }
        ExprKind::IndexedIntrospection { kind, index, .. } => {
            let opening = format!("{}[", indexed_introspection_root(*kind));
            let closing = format!("]{}", indexed_introspection_field(*kind));
            format_index_indented(&opening, index, &closing, inner_indent, inner_col, inner_suffix_width)
        }
        ExprKind::FieldAccess { source, field, .. } => {
            let source = format_expr_with_suffix_width(
                source,
                PREC_POSTFIX,
                false,
                inner_indent,
                inner_col,
                field.len() + 1 + inner_suffix_width,
            );
            format!("{source}.{field}")
        }
        ExprKind::UnarySuffix { source, kind, .. } => {
            let suffix = unary_suffix_str(*kind);
            let source =
                format_expr_with_suffix_width(source, PREC_POSTFIX, false, inner_indent, inner_col, suffix.len() + inner_suffix_width);
            format!("{source}{suffix}")
        }
        ExprKind::Array { type_ref, values, .. } if !values.is_empty() && byte_array_values(type_ref, values).is_none() => {
            let child_indent = inner_indent + 1;
            let child_pad = indent_str(child_indent);
            let base_pad = indent_str(inner_indent);
            let body = values
                .iter()
                .map(|value| {
                    format!("{child_pad}{}", format_expr_indented(value, 0, false, child_indent, child_indent * INDENT_WIDTH))
                })
                .collect::<Vec<_>>()
                .join(",\n");
            format!("{}{{\n{body}\n{base_pad}}}", type_ref.type_name())
        }
        ExprKind::Unary { op, expr } => {
            let op_str = unary_op_str(*op);
            let value =
                format_expr_with_suffix_width(expr, PREC_UNARY, false, inner_indent, inner_col + op_str.len(), inner_suffix_width);
            format!("{op_str}{value}")
        }
        ExprKind::Binary { op, .. } => format_binary_indented(expr, *op, prec, inner_indent, inner_col, inner_suffix_width),
        ExprKind::Ternary { condition, then_expr, else_expr } => {
            let cont_indent = inner_indent + 1;
            let cont_pad = indent_str(cont_indent);
            let cont_col = cont_indent * INDENT_WIDTH + 2;
            let cond_str = format_expr_indented(condition, binary_precedence(BinaryOp::Or), false, inner_indent, inner_col);
            let then_str = format_expr_indented(then_expr, 0, false, cont_indent, cont_col);
            let else_str = format_expr_with_suffix_width(else_expr, prec, false, cont_indent, cont_col, inner_suffix_width);
            format!("{cond_str}\n{cont_pad}? {then_str}\n{cont_pad}: {else_str}")
        }
        _ => return inline,
    };

    if needs_parens { format!("(\n{}{rendered}\n{})", indent_str(inner_indent), indent_str(indent)) } else { rendered }
}

fn is_associative_binary_op(op: BinaryOp) -> bool {
    matches!(op, BinaryOp::Or | BinaryOp::And | BinaryOp::BitOr | BinaryOp::BitXor | BinaryOp::BitAnd | BinaryOp::Add | BinaryOp::Mul)
}

fn binary_left_chain<'a, 'i>(mut expr: &'a Expr<'i>, prec: u8) -> (&'a Expr<'i>, Vec<(BinaryOp, &'a Expr<'i>)>) {
    let mut tail = Vec::new();
    while let ExprKind::Binary { op, left, right } = &expr.kind
        && binary_precedence(*op) == prec
    {
        tail.push((*op, right.as_ref()));
        expr = left;
    }
    (expr, tail)
}

fn format_binary_indented(
    expr: &Expr<'_>,
    root_op: BinaryOp,
    prec: u8,
    indent: usize,
    first_line_col: usize,
    suffix_width: usize,
) -> String {
    let (head, tail) = binary_left_chain(expr, prec);
    let mut out = format_expr_indented(head, prec, false, indent, first_line_col);
    // Keep a fitting prefix when the outermost operator is non-associative. The right operands
    // still use equal-precedence parentheses to preserve the AST.
    let mut wrap = is_associative_binary_op(root_op) || out.contains('\n');
    let cont_indent = indent + 1;
    let cont_pad = indent_str(cont_indent);
    let last = tail.len() - 1;
    for (i, (op, operand)) in tail.into_iter().rev().enumerate() {
        let op = binary_op_str(op);
        let operand_suffix_width = if i == last { suffix_width } else { 0 };
        if !wrap {
            let inline = format_expr_with_prec(operand, prec, true);
            if first_line_col + out.len() + op.len() + 2 + inline.len() + operand_suffix_width <= MAX_LINE_WIDTH {
                out.push(' ');
                out.push_str(op);
                out.push(' ');
                out.push_str(&inline);
                continue;
            }
            wrap = true;
        }
        out.push('\n');
        out.push_str(&cont_pad);
        out.push_str(op);
        out.push(' ');
        let col = cont_pad.len() + op.len() + 1;
        out.push_str(&format_expr_with_suffix_width(operand, prec, true, cont_indent, col, operand_suffix_width));
    }
    out
}

fn format_expr_with_prec(expr: &Expr<'_>, parent_prec: u8, right_child: bool) -> String {
    let prec = expr_precedence(&expr.kind);
    let rendered = match &expr.kind {
        ExprKind::Int(value) => value.to_string(),
        ExprKind::Temporal(value) => format!("temporal({value})"),
        ExprKind::Bool(value) => value.to_string(),
        ExprKind::Byte(value) => format!("0x{value:02x}"),
        ExprKind::String(value) => format_string_literal(value),
        ExprKind::DateLiteral(value) => format!("temporal({value})"),
        ExprKind::Identifier(value) => value.clone(),
        ExprKind::Array { type_ref, values, .. } => format_array(type_ref, values),
        ExprKind::Call { name, args, .. } => {
            if let (Some(type_ref), [source]) = (as_cast_type(name), args.as_slice()) {
                format!("{} as {}", format_expr_with_prec(source, PREC_POSTFIX, false), type_ref.type_name())
            } else {
                format!("{}({})", name, format_expr_list(args))
            }
        }
        ExprKind::New { name, args, .. } => format!("new {}({})", name, format_expr_list(args)),
        ExprKind::Split { source, index, part, .. } => {
            format!(
                "{}.split({}).{}",
                format_expr_with_prec(source, PREC_POSTFIX, false),
                format_expr(index),
                match part {
                    SplitPart::Left => 0,
                    SplitPart::Right => 1,
                }
            )
        }
        ExprKind::Slice { source, start, end, .. } => {
            format!("{}.slice({}, {})", format_expr_with_prec(source, PREC_POSTFIX, false), format_expr(start), format_expr(end))
        }
        ExprKind::Append { source, args, .. } => {
            format!("{}.append({})", format_expr_with_prec(source, PREC_POSTFIX, false), format_expr_list(args))
        }
        ExprKind::ArrayIndex { source, index } => {
            format!("{}[{}]", format_expr_with_prec(source, PREC_POSTFIX, false), format_expr(index))
        }
        ExprKind::Unary { op, expr } => format!("{}{}", unary_op_str(*op), format_expr_with_prec(expr, PREC_UNARY, false)),
        ExprKind::Binary { .. } => {
            let (head, tail) = binary_left_chain(expr, prec);
            let mut out = format_expr_with_prec(head, prec, false);
            for (op, operand) in tail.into_iter().rev() {
                out.push(' ');
                out.push_str(binary_op_str(op));
                out.push(' ');
                out.push_str(&format_expr_with_prec(operand, prec, true));
            }
            out
        }
        ExprKind::Ternary { condition, then_expr, else_expr } => format!(
            "{} ? {} : {}",
            format_expr_with_prec(condition, binary_precedence(BinaryOp::Or), false),
            format_expr(then_expr),
            format_expr_with_prec(else_expr, expr_precedence(&expr.kind), false)
        ),
        ExprKind::Introspection(op) => introspection_str(*op).to_string(),
        ExprKind::IndexedIntrospection { kind, index, .. } => {
            format!("{}[{}]{}", indexed_introspection_root(*kind), format_expr(index), indexed_introspection_field(*kind))
        }
        ExprKind::StructLiteral { name, fields, .. } => format!("{} {}", name, format_state_object(fields)),
        ExprKind::FieldAccess { source, field, .. } => {
            format!("{}.{}", format_expr_with_prec(source, PREC_POSTFIX, false), field)
        }
        ExprKind::NumberWithUnit { value, unit } => format!("{value}{unit}"),
        ExprKind::UnarySuffix { source, kind, .. } => {
            format!("{}{}", format_expr_with_prec(source, PREC_POSTFIX, false), unary_suffix_str(*kind))
        }
    };

    if prec < parent_prec || (right_child && prec == parent_prec) { format!("({rendered})") } else { rendered }
}

fn format_array(type_ref: &TypeRef, items: &[Expr<'_>]) -> String {
    if let Some(bytes) = byte_array_values(type_ref, items) {
        let mut hex = String::from("0x");
        for byte in bytes {
            hex.push_str(&format!("{byte:02x}"));
        }
        return format!("{}({hex})", type_ref.type_name());
    }
    format!("{}{{{}}}", type_ref.type_name(), format_expr_list(items))
}

fn byte_array_values(type_ref: &TypeRef, items: &[Expr<'_>]) -> Option<Vec<u8>> {
    if !matches!(type_ref.base, TypeBase::Byte) || type_ref.array_dims.len() != 1 {
        return None;
    }
    items
        .iter()
        .map(|item| match item.kind {
            ExprKind::Byte(byte) => Some(byte),
            _ => None,
        })
        .collect()
}

fn format_state_object(fields: &[StateFieldExpr<'_>]) -> String {
    let fields = fields.iter().map(|field| format!("{}: {}", field.name, format_expr(&field.expr))).collect::<Vec<_>>().join(", ");
    format!("{{{fields}}}")
}

fn format_string_literal(value: &str) -> String {
    serde_json::to_string(value).expect("serializing a Rust string as a JSON string cannot fail")
}

const PREC_POSTFIX: u8 = 11;
const PREC_UNARY: u8 = 10;

fn expr_precedence(kind: &ExprKind<'_>) -> u8 {
    match kind {
        ExprKind::Ternary { .. } => 1,
        ExprKind::Binary { op, .. } => binary_precedence(*op),
        ExprKind::Unary { .. } => PREC_UNARY,
        ExprKind::Call { .. }
        | ExprKind::New { .. }
        | ExprKind::Split { .. }
        | ExprKind::Slice { .. }
        | ExprKind::Append { .. }
        | ExprKind::ArrayIndex { .. }
        | ExprKind::FieldAccess { .. }
        | ExprKind::UnarySuffix { .. }
        | ExprKind::IndexedIntrospection { .. } => PREC_POSTFIX,
        _ => 12,
    }
}

fn binary_precedence(op: BinaryOp) -> u8 {
    match op {
        BinaryOp::Or => 2,
        BinaryOp::And => 3,
        BinaryOp::BitOr => 4,
        BinaryOp::BitXor => 5,
        BinaryOp::BitAnd => 6,
        BinaryOp::Eq | BinaryOp::Ne => 7,
        BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => 8,
        BinaryOp::Add | BinaryOp::Sub => 9,
        BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => 10,
    }
}

fn unary_op_str(op: UnaryOp) -> &'static str {
    match op {
        UnaryOp::Not => "!",
        UnaryOp::Neg => "-",
    }
}

fn binary_op_str(op: BinaryOp) -> &'static str {
    match op {
        BinaryOp::Or => "||",
        BinaryOp::And => "&&",
        BinaryOp::BitOr => "|",
        BinaryOp::BitXor => "^",
        BinaryOp::BitAnd => "&",
        BinaryOp::Eq => "==",
        BinaryOp::Ne => "!=",
        BinaryOp::Lt => "<",
        BinaryOp::Le => "<=",
        BinaryOp::Gt => ">",
        BinaryOp::Ge => ">=",
        BinaryOp::Add => "+",
        BinaryOp::Sub => "-",
        BinaryOp::Mul => "*",
        BinaryOp::Div => "/",
        BinaryOp::Mod => "%",
    }
}

fn introspection_str(op: IntrospectionKind) -> &'static str {
    match op {
        IntrospectionKind::ActiveInputIndex => "this.activeInputIndex",
        IntrospectionKind::ActiveScriptPubKey => "this.activeScriptPubKey",
        IntrospectionKind::ThisBytecodeSize => "this.bytecodeSize",
        IntrospectionKind::ThisBytecodeSizeDataPrefix => "this.bytecodeSizeDataPrefix",
        IntrospectionKind::TxInputsLength => "tx.inputs.length",
        IntrospectionKind::TxOutputsLength => "tx.outputs.length",
        IntrospectionKind::TxVersion => "tx.version",
    }
}

fn indexed_introspection_root(kind: IndexedIntrospectionKind) -> &'static str {
    match kind {
        IndexedIntrospectionKind::InputValue
        | IndexedIntrospectionKind::InputScriptPubKey
        | IndexedIntrospectionKind::InputSigScript
        | IndexedIntrospectionKind::InputOutpointTxId
        | IndexedIntrospectionKind::InputOutpointIndex => "tx.inputs",
        IndexedIntrospectionKind::OutputValue | IndexedIntrospectionKind::OutputScriptPubKey => "tx.outputs",
    }
}

fn indexed_introspection_field(kind: IndexedIntrospectionKind) -> &'static str {
    match kind {
        IndexedIntrospectionKind::InputValue | IndexedIntrospectionKind::OutputValue => ".value",
        IndexedIntrospectionKind::InputScriptPubKey | IndexedIntrospectionKind::OutputScriptPubKey => ".scriptPubKey",
        IndexedIntrospectionKind::InputSigScript => ".sigScript",
        IndexedIntrospectionKind::InputOutpointTxId => ".outpointTxId",
        IndexedIntrospectionKind::InputOutpointIndex => ".outpointIndex",
    }
}

fn unary_suffix_str(kind: UnarySuffixKind) -> &'static str {
    match kind {
        UnarySuffixKind::Length => ".length",
    }
}

pub fn parse_type_ref(type_name: &str) -> Result<TypeRef, CompilerError> {
    let type_name = type_name.trim();
    if type_name.starts_with('(') && type_name.ends_with(')') {
        let inner = &type_name[1..type_name.len() - 1];
        let elements = split_tuple_type_names(inner).into_iter().map(parse_type_ref).collect::<Result<Vec<_>, _>>()?;
        if elements.is_empty() {
            return Err(CompilerError::Unsupported("tuple type must contain at least one element".to_string()));
        }
        return Ok(TypeRef::tuple(elements));
    }
    let mut pairs = parse_type_name_rule(type_name)?;
    let pair = pairs.next().ok_or_else(|| CompilerError::Unsupported("missing type name".to_string()))?;
    parse_type_name_pair(pair)
}

fn split_tuple_type_names(value: &str) -> Vec<&str> {
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut parts = Vec::new();
    for (index, ch) in value.char_indices() {
        match ch {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(value[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    let tail = value[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn parse_type_name_pair(pair: Pair<'_, Rule>) -> Result<TypeRef, CompilerError> {
    if pair.as_rule() != Rule::type_name {
        return Err(CompilerError::Unsupported("expected type name".to_string()));
    }

    let mut inner = pair.into_inner();
    let base = match inner.next().ok_or_else(|| CompilerError::Unsupported("missing base type".to_string()))?.as_str() {
        "int" => TypeBase::Int,
        "temporal" => TypeBase::Temporal,
        "bool" => TypeBase::Bool,
        "string" => TypeBase::String,
        "pubkey" => TypeBase::Pubkey,
        "sig" => TypeBase::Sig,
        "datasig" => TypeBase::Datasig,
        "byte" => TypeBase::Byte,
        other => TypeBase::Custom(other.to_string()),
    };

    let mut array_dims = Vec::new();
    for suffix in inner {
        if suffix.as_rule() != Rule::array_suffix {
            continue;
        }
        let mut suffix_inner = suffix.into_inner();
        let dim = match suffix_inner.next() {
            None => ArrayDim::Dynamic,
            Some(size_pair) => match size_pair.as_rule() {
                Rule::array_size => {
                    let raw = size_pair.as_str().trim();
                    if raw == "_" {
                        ArrayDim::Inferred
                    } else if let Ok(size) = raw.parse::<usize>() {
                        ArrayDim::Fixed(size)
                    } else {
                        ArrayDim::Constant(raw.to_string())
                    }
                }
                Rule::Identifier => ArrayDim::Constant(size_pair.as_str().to_string()),
                _ => return Err(CompilerError::Unsupported("invalid array dimension".to_string())),
            },
        };
        array_dims.push(dim);
    }

    Ok(TypeRef { base, array_dims })
}

pub fn parse_contract_ast<'i>(source: &'i str) -> Result<ContractAst<'i>, CompilerError> {
    let mut pairs = parse_source_file(source)?;
    let source_pair = pairs.next().ok_or_else(|| CompilerError::Unsupported("empty source".to_string()))?;
    let mut pragma = None;
    let mut contract = None;

    for pair in source_pair.into_inner() {
        match pair.as_rule() {
            Rule::pragma_directive => {
                if pragma.is_some() {
                    let span = Span::from(pair.as_span());
                    return Err(
                        CompilerError::Unsupported("multiple pragma directives are not supported".to_string()).with_span(&span)
                    );
                }
                pragma = Some(parse_pragma_directive(pair)?);
            }
            Rule::contract_definition => contract = Some(parse_contract_definition(pair, pragma.clone())?),
            _ => {}
        }
    }

    contract.ok_or_else(|| CompilerError::Unsupported("no contract definition".to_string()))
}

/// Parses one standalone function or entrypoint definition.
pub fn parse_function_ast<'i>(source: &'i str) -> Result<FunctionAst<'i>, CompilerError> {
    let mut pairs = parse_function_rule(source)?;
    let source_pair = pairs.next().ok_or_else(|| CompilerError::Unsupported("empty function source".to_string()))?;
    let function_pair = source_pair
        .into_inner()
        .find(|pair| pair.as_rule() == Rule::function_definition)
        .ok_or_else(|| CompilerError::Unsupported("no function definition".to_string()))?;
    parse_function_definition(function_pair)
}

/// Parses exactly one standalone statement.
pub fn parse_statement_ast<'i>(source: &'i str) -> Result<Statement<'i>, CompilerError> {
    let mut pairs = parse_statement_rule(source)?;
    let source_pair = pairs.next().ok_or_else(|| CompilerError::Unsupported("empty statement source".to_string()))?;
    let statement_pair = source_pair.into_inner().next().ok_or_else(|| CompilerError::Unsupported("no statement".to_string()))?;
    parse_statement(statement_pair)
}

pub fn parse_expression_ast<'i>(source: &'i str) -> Result<Expr<'i>, CompilerError> {
    let mut pairs = parse_expression_rule(source)?;
    let expr_pair = pairs.next().ok_or_else(|| CompilerError::Unsupported("empty expression".to_string()))?;
    let span = expr_pair.as_span();
    if !source[..span.start()].trim().is_empty() || !source[span.end()..].trim().is_empty() {
        return Err(CompilerError::Unsupported("unexpected trailing tokens in expression".to_string()));
    }
    parse_expression(expr_pair)
}

fn parse_pragma_directive<'i>(pair: Pair<'i, Rule>) -> Result<PragmaDirectiveAst<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();
    let name_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing pragma name".to_string()))?;
    let name_span = Span::from(name_pair.as_span());
    let name = name_pair.as_str().to_string();
    let value_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing pragma value".to_string()))?;
    let value_span = Span::from(value_pair.as_span());
    let value = value_pair.as_str().trim().to_string();

    Ok(PragmaDirectiveAst { name, value, span, name_span, value_span })
}

fn parse_contract_definition<'i>(
    pair: Pair<'i, Rule>,
    pragma: Option<PragmaDirectiveAst<'i>>,
) -> Result<ContractAst<'i>, CompilerError> {
    let span = Span::from(pair.as_span());

    let mut inner = pair.into_inner();
    let name_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing contract name".to_string()))?;
    let params_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing contract parameters".to_string()))?;

    let Identifier { name, span: name_span } = parse_identifier(name_pair)?;
    let params = parse_typed_parameter_list(params_pair)?;

    let mut structs = Vec::new();
    let mut functions = Vec::new();
    let mut fields = Vec::new();
    let mut constants = Vec::new();

    for item_pair in inner {
        if item_pair.as_rule() != Rule::contract_item {
            continue;
        }
        let mut item_inner = item_pair.into_inner();
        if let Some(inner_item) = item_inner.next() {
            match inner_item.as_rule() {
                Rule::struct_definition => structs.push(parse_struct_definition(inner_item)?),
                Rule::function_definition => functions.push(parse_function_definition(inner_item)?),
                Rule::contract_field_definition => fields.push(parse_contract_field_definition(inner_item)?),
                Rule::constant_definition => constants.push(parse_constant_definition(inner_item)?),
                _ => {}
            }
        }
    }

    Ok(ContractAst { pragma, name, params, structs, fields, constants, functions, span, name_span })
}

fn parse_struct_definition<'i>(pair: Pair<'i, Rule>) -> Result<StructAst<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();
    let name_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing struct name".to_string()))?;
    let Identifier { name, span: name_span } = parse_identifier(name_pair)?;
    if name == STATE_TYPE_NAME {
        return Err(CompilerError::Unsupported(format!("'{}' is a reserved struct name", STATE_TYPE_NAME)).with_span(&span));
    }
    let mut fields = Vec::new();
    for field_pair in inner {
        if field_pair.as_rule() == Rule::struct_field_definition {
            fields.push(parse_struct_field_definition(field_pair)?);
        }
    }
    Ok(StructAst { name, fields, span, name_span })
}

fn parse_struct_field_definition<'i>(pair: Pair<'i, Rule>) -> Result<StructFieldAst<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();
    let type_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing struct field type".to_string()))?;
    let type_span = Span::from(type_pair.as_span());
    let type_ref = parse_type_name_pair(type_pair)?;
    let name_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing struct field name".to_string()))?;
    let Identifier { name, span: name_span } = parse_identifier(name_pair)?;
    Ok(StructFieldAst { type_ref, name, span, type_span, name_span })
}

fn parse_function_definition<'i>(pair: Pair<'i, Rule>) -> Result<FunctionAst<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();
    let mut attributes = Vec::new();

    while let Some(next) = inner.peek() {
        if next.as_rule() != Rule::function_attribute {
            break;
        }
        let attr_pair = inner.next().expect("checked");
        attributes.push(parse_function_attribute(attr_pair)?);
    }

    let first = inner.next().ok_or_else(|| CompilerError::Unsupported("missing function name".to_string()))?;
    let (entrypoint, name_pair) = if first.as_rule() == Rule::entry {
        let name_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing function name".to_string()))?;
        (true, name_pair)
    } else {
        (false, first)
    };

    let params_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing function parameters".to_string()))?;
    let params = parse_typed_parameter_list(params_pair)?;

    let mut return_types = Vec::new();
    let mut returns_tuple = false;
    let mut return_type_spans = Vec::new();
    if let Some(next) = inner.peek()
        && next.as_rule() == Rule::return_type_list
    {
        let return_pair = inner.next().expect("checked");
        returns_tuple = return_pair.as_str().trim_start_matches(':').trim_start().starts_with('(');
        let (types, spans) = parse_return_type_list(return_pair)?;
        return_types = types;
        return_type_spans = spans;
    }

    let Identifier { name, span: name_span } = parse_identifier(name_pair)?;

    let mut body = Vec::new();
    let mut body_span: Option<Span<'i>> = None;
    for stmt_pair in inner {
        let stmt = parse_statement(stmt_pair)?;
        let stmt_span = stmt.span();
        body_span = Some(match body_span {
            None => stmt_span,
            Some(prev) => prev.join(&stmt_span),
        });
        body.push(stmt);
    }
    let body_span = body_span.unwrap_or(span);

    Ok(FunctionAst {
        name,
        attributes,
        entrypoint,
        params,
        return_types,
        returns_tuple,
        return_type_spans,
        body,
        span,
        name_span,
        body_span,
    })
}

fn parse_function_attribute<'i>(pair: Pair<'i, Rule>) -> Result<FunctionAttributeAst<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();

    let path_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing attribute path".to_string()))?;
    let (path, path_spans) = parse_attribute_path(path_pair)?;

    let mut args = Vec::new();
    if let Some(args_pair) = inner.next() {
        args = parse_attribute_args(args_pair)?;
    }

    Ok(FunctionAttributeAst { path, args, span, path_spans })
}

fn parse_attribute_path<'i>(pair: Pair<'i, Rule>) -> Result<(Vec<String>, Vec<Span<'i>>), CompilerError> {
    if pair.as_rule() != Rule::attribute_path {
        return Err(CompilerError::Unsupported("expected attribute path".to_string()));
    }
    let mut path = Vec::new();
    let mut spans = Vec::new();
    for inner in pair.into_inner() {
        if inner.as_rule() != Rule::Identifier {
            continue;
        }
        path.push(inner.as_str().to_string());
        spans.push(Span::from(inner.as_span()));
    }
    if path.is_empty() {
        return Err(CompilerError::Unsupported("attribute path must not be empty".to_string()));
    }
    Ok((path, spans))
}

fn parse_attribute_args<'i>(pair: Pair<'i, Rule>) -> Result<Vec<FunctionAttributeArgAst<'i>>, CompilerError> {
    if pair.as_rule() != Rule::attribute_args {
        return Err(CompilerError::Unsupported("expected attribute arguments".to_string()));
    }
    let mut out = Vec::new();
    for inner in pair.into_inner() {
        if inner.as_rule() != Rule::attribute_arg {
            continue;
        }
        out.push(parse_attribute_arg(inner)?);
    }
    Ok(out)
}

fn parse_attribute_arg<'i>(pair: Pair<'i, Rule>) -> Result<FunctionAttributeArgAst<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    if pair.as_rule() != Rule::attribute_arg {
        return Err(CompilerError::Unsupported("expected attribute argument".to_string()));
    }
    let mut inner = pair.into_inner();
    let name_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing attribute argument name".to_string()))?;
    let expr_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing attribute argument value".to_string()))?;

    let name = name_pair.as_str().to_string();
    let name_span = Span::from(name_pair.as_span());
    let expr = parse_expression(expr_pair)?;

    Ok(FunctionAttributeArgAst { name, expr, span, name_span })
}

fn parse_constant_definition<'i>(pair: Pair<'i, Rule>) -> Result<ConstantAst<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();

    let type_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing constant type".to_string()))?;
    let type_span = Span::from(type_pair.as_span());
    let type_ref = parse_type_name_pair(type_pair)?;

    let name_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing constant name".to_string()))?;
    let expr_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing constant initializer".to_string()))?;

    let expr = parse_expression(expr_pair)?;
    let Identifier { name, span: name_span } = parse_identifier(name_pair)?;

    Ok(ConstantAst { type_ref, name, expr, span, type_span, name_span })
}

fn parse_contract_field_definition<'i>(pair: Pair<'i, Rule>) -> Result<ContractFieldAst<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();

    let type_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing field type".to_string()))?;
    let type_span = Span::from(type_pair.as_span());
    let type_ref = parse_type_name_pair(type_pair)?;
    let name_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing field name".to_string()))?;
    let expr_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing field initializer".to_string()))?;

    let expr = parse_expression(expr_pair)?;
    let Identifier { name, span: name_span } = parse_identifier(name_pair)?;

    Ok(ContractFieldAst { type_ref, name, expr, span, type_span, name_span })
}

fn parse_statement<'i>(pair: Pair<'i, Rule>) -> Result<Statement<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    match pair.as_rule() {
        Rule::statement => {
            if let Some(inner) = pair.into_inner().next() {
                parse_statement(inner)
            } else {
                Err(CompilerError::Unsupported("empty statement".to_string()).with_span(&span))
            }
        }
        Rule::variable_definition => {
            let mut inner = pair.into_inner();
            let type_pair =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing variable type".to_string()).with_span(&span))?;
            let type_span = Span::from(type_pair.as_span());
            let type_ref = parse_type_name_pair(type_pair).map_err(|err| err.with_span(&span))?;

            let mut modifiers = Vec::new();
            let mut modifier_spans = Vec::new();
            while let Some(p) = inner.peek() {
                if p.as_rule() != Rule::modifier {
                    break;
                }
                let modifier = inner.next().expect("checked");
                modifiers.push(modifier.as_str().to_string());
                modifier_spans.push(Span::from(modifier.as_span()));
            }

            let ident =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing variable name".to_string()).with_span(&span))?;
            let Identifier { name, span: name_span } = parse_identifier(ident).map_err(|err| err.with_span(&span))?;
            let expr = match inner.next() {
                Some(expr_pair) => Some(parse_expression(expr_pair).map_err(|err| err.with_span(&span))?),
                None => None,
            };
            Ok(Statement::VariableDefinition { type_ref, modifiers, name, expr, span, type_span, modifier_spans, name_span })
        }
        Rule::tuple_assignment => {
            let mut inner = pair.into_inner();
            let left_type_pair =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing left tuple type".to_string()).with_span(&span))?;
            let left_ident =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing left tuple name".to_string()).with_span(&span))?;
            let right_type_pair =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing right tuple type".to_string()).with_span(&span))?;
            let right_ident =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing right tuple name".to_string()).with_span(&span))?;
            let expr_pair =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing tuple expression".to_string()).with_span(&span))?;

            let Identifier { name: left_name, span: left_name_span } =
                parse_identifier(left_ident).map_err(|err| err.with_span(&span))?;
            let Identifier { name: right_name, span: right_name_span } =
                parse_identifier(right_ident).map_err(|err| err.with_span(&span))?;

            let right_type_span = Span::from(right_type_pair.as_span());
            let right_type_ref = parse_type_name_pair(right_type_pair).map_err(|err| err.with_span(&span))?;

            let left_type_span = Span::from(left_type_pair.as_span());
            let left_type_ref = parse_type_name_pair(left_type_pair).map_err(|err| err.with_span(&span))?;

            let expr = parse_expression(expr_pair).map_err(|err| err.with_span(&span))?;
            Ok(Statement::TupleAssignment {
                left_type_ref,
                left_name,
                right_type_ref,
                right_name,
                expr,
                span,
                left_type_span,
                left_name_span,
                right_type_span,
                right_name_span,
            })
        }
        Rule::function_call_assignment => {
            let mut inner = pair.into_inner();
            let mut bindings = Vec::new();
            while let Some(p) = inner.peek() {
                if p.as_rule() != Rule::typed_binding {
                    break;
                }
                let binding = inner.next().expect("checked");
                bindings.push(parse_typed_binding(binding).map_err(|err| err.with_span(&span))?);
            }
            let call_pair =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing function call".to_string()).with_span(&span))?;
            let (Identifier { name, span: name_span }, args) =
                parse_function_call_parts(call_pair).map_err(|err| err.with_span(&span))?;
            Ok(Statement::FunctionCallAssign { bindings, name, args, span, name_span })
        }
        Rule::state_function_call_assignment => {
            let mut inner = pair.into_inner();
            let struct_pair = inner
                .next()
                .ok_or_else(|| CompilerError::Unsupported("missing destructuring struct name".to_string()).with_span(&span))?;
            let Identifier { name: target_struct, span: target_struct_span } = parse_identifier(struct_pair)?;
            let mut bindings = Vec::new();
            while let Some(p) = inner.peek() {
                if p.as_rule() != Rule::state_typed_binding {
                    break;
                }
                let binding = inner.next().expect("checked");
                bindings.push(parse_state_typed_binding(binding).map_err(|err| err.with_span(&span))?);
            }
            let call_pair =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing function call".to_string()).with_span(&span))?;
            let (Identifier { name, span: name_span }, args) =
                parse_function_call_parts(call_pair).map_err(|err| err.with_span(&span))?;
            Ok(Statement::StateFunctionCallAssign { target_struct, bindings, name, args, span, target_struct_span, name_span })
        }
        Rule::struct_destructure_assignment => {
            let mut inner = pair.into_inner();
            let struct_pair = inner
                .next()
                .ok_or_else(|| CompilerError::Unsupported("missing destructuring struct name".to_string()).with_span(&span))?;
            let Identifier { name: struct_name, span: struct_name_span } = parse_identifier(struct_pair)?;
            let mut bindings = Vec::new();
            while let Some(p) = inner.peek() {
                if p.as_rule() != Rule::state_typed_binding {
                    break;
                }
                let binding = inner.next().expect("checked");
                bindings.push(parse_state_typed_binding(binding).map_err(|err| err.with_span(&span))?);
            }
            let expr_pair = inner
                .next()
                .ok_or_else(|| CompilerError::Unsupported("missing destructuring expression".to_string()).with_span(&span))?;
            let expr = parse_expression(expr_pair).map_err(|err| err.with_span(&span))?;
            Ok(Statement::StructDestructure { struct_name, bindings, expr, span, struct_name_span })
        }
        Rule::call_statement => {
            let mut inner = pair.into_inner();
            let call_pair =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing call statement".to_string()).with_span(&span))?;
            let (Identifier { name, span: name_span }, args) =
                parse_function_call_parts(call_pair).map_err(|err| err.with_span(&span))?;
            Ok(Statement::FunctionCall { name, args, span, name_span })
        }
        Rule::assign_statement => {
            let mut inner = pair.into_inner();
            let ident =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing assignment name".to_string()).with_span(&span))?;
            let expr_pair = inner
                .next()
                .ok_or_else(|| CompilerError::Unsupported("missing assignment expression".to_string()).with_span(&span))?;
            let expr = parse_expression(expr_pair).map_err(|err| err.with_span(&span))?;
            let Identifier { name, span: name_span } = parse_identifier(ident).map_err(|err| err.with_span(&span))?;
            Ok(Statement::Assign { name, expr, span, name_span })
        }
        Rule::return_statement => {
            let mut inner = pair.into_inner();
            let value_pair =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing return values".to_string()).with_span(&span))?;
            let exprs = match value_pair.as_rule() {
                Rule::expression_list => parse_expression_list(value_pair).map_err(|err| err.with_span(&span))?,
                _ => vec![parse_expression(value_pair).map_err(|err| err.with_span(&span))?],
            };
            Ok(Statement::Return { exprs, span })
        }
        Rule::lock_requirement_statement => {
            let mut inner = pair.into_inner();
            let tx_var = inner
                .next()
                .ok_or_else(|| CompilerError::Unsupported("missing lock requirement target".to_string()).with_span(&span))?;
            let expr_pair = inner
                .next()
                .ok_or_else(|| CompilerError::Unsupported("missing lock requirement expression".to_string()).with_span(&span))?;
            let message = inner.next().map(parse_require_message).transpose().map_err(|err| err.with_span(&span))?;

            let expr = parse_expression(expr_pair).map_err(|err| err.with_span(&span))?;
            let target_span = Span::from(tx_var.as_span());
            let (message, message_span) = message.unzip();
            match tx_var.as_str() {
                "this.ageDaa" => Ok(Statement::RequireAgeDaa { expr, message, span, target_span, message_span }),
                "tx.daa" => Ok(Statement::RequireTxDaa { expr, message, span, target_span, message_span }),
                "tx.time" => Ok(Statement::RequireTxTime { expr, message, span, target_span, message_span }),
                other => Err(CompilerError::Unsupported(format!("unsupported lock target: {other}")).with_span(&target_span)),
            }
        }
        Rule::require_statement => {
            let mut inner = pair.into_inner();
            let expr_pair =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing require expression".to_string()).with_span(&span))?;
            let message = inner.next().map(parse_require_message).transpose().map_err(|err| err.with_span(&span))?;
            let expr = parse_expression(expr_pair).map_err(|err| err.with_span(&span))?;
            let (message, message_span) = message.unzip();
            Ok(Statement::Require { expr, message, span, message_span })
        }
        Rule::braced_block => {
            let (body, block_span) = parse_block(pair).map_err(|err| err.with_span(&span))?;
            Ok(Statement::Block { body, span: block_span })
        }
        Rule::if_statement => {
            let mut inner = pair.into_inner();
            let cond_pair =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing if condition".to_string()).with_span(&span))?;
            let cond_expr = parse_expression(cond_pair).map_err(|err| err.with_span(&span))?;
            let then_block =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing if block".to_string()).with_span(&span))?;
            let (then_branch, then_span) = parse_block(then_block).map_err(|err| err.with_span(&span))?;
            let else_data = inner.next().map(parse_block).transpose().map_err(|err| err.with_span(&span))?;
            let (else_branch, else_span) = match else_data {
                Some((branch, span)) => (Some(branch), Some(span)),
                None => (None, None),
            };
            Ok(Statement::If { condition: cond_expr, then_branch, else_branch, span, then_span, else_span })
        }
        Rule::for_statement => {
            let mut inner = pair.into_inner();
            let ident =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing for loop identifier".to_string()).with_span(&span))?;
            let start_pair =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing for loop start".to_string()).with_span(&span))?;
            let end_pair =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing for loop end".to_string()).with_span(&span))?;
            let max_iterations_pair = inner
                .next()
                .ok_or_else(|| CompilerError::Unsupported("missing for loop max iterations".to_string()).with_span(&span))?;
            let block_pair =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing for loop body".to_string()).with_span(&span))?;

            let start_expr = parse_expression(start_pair).map_err(|err| err.with_span(&span))?;
            let end_expr = parse_expression(end_pair).map_err(|err| err.with_span(&span))?;
            let max_iterations_expr = parse_expression(max_iterations_pair).map_err(|err| err.with_span(&span))?;
            let (body, body_span) = parse_block(block_pair).map_err(|err| err.with_span(&span))?;
            let Identifier { name: ident, span: ident_span } = parse_identifier(ident).map_err(|err| err.with_span(&span))?;

            Ok(Statement::For {
                ident,
                start: start_expr,
                end: end_expr,
                max_iterations: max_iterations_expr,
                body,
                span,
                ident_span,
                body_span,
            })
        }
        Rule::console_statement => {
            let mut inner = pair.into_inner();
            let list_pair =
                inner.next().ok_or_else(|| CompilerError::Unsupported("missing console arguments".to_string()).with_span(&span))?;
            let args = parse_console_parameter_list(list_pair).map_err(|err| err.with_span(&span))?;
            Ok(Statement::Console { args, span })
        }
        _ => Err(CompilerError::Unsupported(format!("unexpected statement: {:?}", pair.as_rule())).with_span(&span)),
    }
}

fn parse_block<'i>(pair: Pair<'i, Rule>) -> Result<(Vec<Statement<'i>>, Span<'i>), CompilerError> {
    let span = Span::from(pair.as_span());
    match pair.as_rule() {
        Rule::block => {
            let inner =
                pair.into_inner().next().ok_or_else(|| CompilerError::Unsupported("empty block".to_string()).with_span(&span))?;
            parse_block(inner)
        }
        Rule::braced_block => {
            let mut statements = Vec::new();
            let mut block_span: Option<Span<'i>> = None;
            for stmt_pair in pair.into_inner() {
                let stmt = parse_statement(stmt_pair)?;
                let stmt_span = stmt.span();
                block_span = Some(match block_span {
                    None => stmt_span,
                    Some(prev) => prev.join(&stmt_span),
                });
                statements.push(stmt);
            }
            Ok((statements, block_span.unwrap_or(span)))
        }
        _ => {
            let stmt = parse_statement(pair)?;
            let stmt_span = stmt.span();
            Ok((vec![stmt], stmt_span))
        }
    }
}

fn parse_console_parameter_list<'i>(pair: Pair<'i, Rule>) -> Result<Vec<Expr<'i>>, CompilerError> {
    let mut args = Vec::new();

    for param in pair.into_inner() {
        args.push(parse_expression(param)?);
    }
    Ok(args)
}

fn parse_typed_binding<'i>(pair: Pair<'i, Rule>) -> Result<ParamAst<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();

    let type_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing binding type".to_string()))?;
    let ident_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing binding name".to_string()))?;

    let type_span = Span::from(type_pair.as_span());
    let type_ref = parse_type_name_pair(type_pair)?;
    let Identifier { name, span: name_span } = parse_identifier(ident_pair)?;

    Ok(ParamAst { type_ref, name, span, type_span, name_span })
}

fn parse_require_message<'i>(pair: Pair<'i, Rule>) -> Result<(String, Span<'i>), CompilerError> {
    let inner = single_inner(pair)?;
    match parse_string_literal(inner)? {
        Expr { kind: ExprKind::String(value), span } => Ok((value, span)),
        _ => Err(CompilerError::Unsupported("require message must be a string literal".to_string())),
    }
}

fn parse_state_typed_binding<'i>(pair: Pair<'i, Rule>) -> Result<StructBindingAst<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();

    let field_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing state field name".to_string()))?;
    let type_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing binding type".to_string()))?;
    let ident_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing binding name".to_string()))?;

    let Identifier { name: field_name, span: field_span } = parse_identifier(field_pair)?;
    let type_span = Span::from(type_pair.as_span());
    let type_ref = parse_type_name_pair(type_pair)?;
    let Identifier { name, span: name_span } = parse_identifier(ident_pair)?;

    Ok(StructBindingAst { field_name, type_ref, name, span, field_span, type_span, name_span })
}

fn parse_expression<'i>(mut pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    // These grammar rules only forward their operand when they have one child.
    // Skip them in this frame instead of recursing through every precedence level
    // again for each nested argument or parenthesized expression. Calls, casts,
    // and other meaningful single-child nodes must still build their AST nodes.
    while matches!(
        pair.as_rule(),
        Rule::expression
            | Rule::conditional
            | Rule::logical_or
            | Rule::logical_and
            | Rule::bit_or
            | Rule::bit_xor
            | Rule::bit_and
            | Rule::equality
            | Rule::comparison
            | Rule::term
            | Rule::factor
            | Rule::unary
            | Rule::postfix
            | Rule::primary
            | Rule::parenthesized
    ) {
        let mut inner = pair.clone().into_inner();
        let Some(child) = inner.next() else {
            break;
        };
        if inner.next().is_some() {
            break;
        }
        pair = child;
    }

    match pair.as_rule() {
        Rule::expression => parse_expression(single_inner(pair)?),
        Rule::conditional => parse_conditional(pair),
        Rule::logical_or => parse_infix(pair, parse_expression, map_logical_or),
        Rule::logical_and => parse_infix(pair, parse_expression, map_logical_and),
        Rule::bit_or => parse_infix(pair, parse_expression, map_bit_or),
        Rule::bit_xor => parse_infix(pair, parse_expression, map_bit_xor),
        Rule::bit_and => parse_infix(pair, parse_expression, map_bit_and),
        Rule::equality => parse_infix(pair, parse_expression, map_equality),
        Rule::comparison => parse_infix(pair, parse_expression, map_comparison),
        Rule::term => parse_infix(pair, parse_expression, map_term),
        Rule::factor => parse_infix(pair, parse_expression, map_factor),
        Rule::unary => parse_unary(pair),
        Rule::postfix => parse_postfix(pair),
        Rule::primary => parse_primary(single_inner(pair)?),
        Rule::parenthesized => parse_expression(single_inner(pair)?),
        Rule::literal => parse_literal(single_inner(pair)?),
        Rule::number_literal => parse_number_literal(pair),
        Rule::NumberLiteral => parse_number_expr(pair),
        Rule::BooleanLiteral => Ok(Expr::new(ExprKind::Bool(pair.as_str() == "true"), Span::from(pair.as_span()))),
        Rule::HexLiteral => parse_hex_literal(pair),
        Rule::Identifier => {
            let Identifier { name, span } = parse_identifier(pair)?;
            Ok(Expr::new(ExprKind::Identifier(name), span))
        }
        Rule::Introspection => parse_introspection(pair.as_str(), Span::from(pair.as_span())),
        Rule::indexed_introspection => parse_indexed_introspection(pair),
        Rule::typed_array => parse_typed_array(pair),
        Rule::function_call => parse_function_call(pair),
        Rule::instantiation => parse_instantiation(pair),
        Rule::cast => parse_cast(pair),
        Rule::struct_literal => parse_struct_literal(pair),
        Rule::field_access
        | Rule::append_call
        | Rule::split_call
        | Rule::slice_call
        | Rule::tuple_index
        | Rule::unary_suffix
        | Rule::StringLiteral
        | Rule::DateLiteral
        | Rule::type_name
        | Rule::state_entry => Err(CompilerError::Unsupported(format!("expression not supported: {:?}", pair.as_rule()))),
        _ => Err(CompilerError::Unsupported(format!("unexpected expression: {:?}", pair.as_rule()))),
    }
}

fn parse_conditional<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();
    let condition_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing conditional condition".to_string()))?;
    let condition = parse_expression(condition_pair)?;
    let Some(then_pair) = inner.next() else {
        return Ok(condition);
    };
    let then_expr = parse_expression(then_pair)?;
    let else_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing conditional else expression".to_string()))?;
    let else_expr = parse_expression(else_pair)?;
    Ok(Expr::new(
        ExprKind::Ternary { condition: Box::new(condition), then_expr: Box::new(then_expr), else_expr: Box::new(else_expr) },
        span,
    ))
}

fn parse_unary<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();
    let mut ops = Vec::new();
    while let Some(op) = inner.peek() {
        if op.as_rule() != Rule::unary_op {
            break;
        }
        let op = inner.next().expect("checked").as_str();
        let op = match op {
            "!" => UnaryOp::Not,
            "-" => UnaryOp::Neg,
            _ => return Err(CompilerError::Unsupported(format!("unary operator '{op}'"))),
        };
        ops.push(op);
    }

    let mut expr = parse_expression(inner.next().ok_or_else(|| CompilerError::Unsupported("missing unary operand".to_string()))?)?;
    for op in ops.into_iter().rev() {
        expr = Expr::new(ExprKind::Unary { op, expr: Box::new(expr) }, span);
    }
    Ok(expr)
}

fn parse_postfix<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    let mut inner = pair.into_inner();
    let primary = inner.next().ok_or_else(|| CompilerError::Unsupported("missing primary in postfix".to_string()))?;
    let mut source_span = Span::from(primary.as_span());
    let mut expr = parse_primary(primary)?;
    for postfix in inner {
        let postfix_span = Span::from(postfix.as_span());
        let span = source_span.join(&postfix_span);
        match postfix.as_rule() {
            Rule::split_call => {
                let mut split_inner = postfix.into_inner();
                let index_expr = split_inner.next().ok_or_else(|| CompilerError::Unsupported("missing split index".to_string()))?;
                let index = Box::new(parse_expression(index_expr)?);
                expr = Expr::new(ExprKind::Split { source: Box::new(expr), index, part: SplitPart::Left, span: postfix_span }, span);
            }
            Rule::slice_call => {
                let mut slice_inner = postfix.into_inner();
                let start_expr = slice_inner.next().ok_or_else(|| CompilerError::Unsupported("missing slice start".to_string()))?;
                let end_expr = slice_inner.next().ok_or_else(|| CompilerError::Unsupported("missing slice end".to_string()))?;
                let start = Box::new(parse_expression(start_expr)?);
                let end = Box::new(parse_expression(end_expr)?);
                expr = Expr::new(ExprKind::Slice { source: Box::new(expr), start, end, span: postfix_span }, span);
            }
            Rule::append_call => {
                let mut append_inner = postfix.into_inner();
                let list_pair =
                    append_inner.next().ok_or_else(|| CompilerError::Unsupported("missing append expressions".to_string()))?;
                let args = parse_expression_list(list_pair)?;
                if args.is_empty() {
                    return Err(
                        CompilerError::Unsupported("append requires at least one expression".to_string()).with_span(&postfix_span)
                    );
                }
                expr = Expr::new(ExprKind::Append { source: Box::new(expr), args, span: postfix_span }, span);
            }
            Rule::tuple_index => {
                let mut index_inner = postfix.into_inner();
                let index_pair = index_inner.next().ok_or_else(|| CompilerError::Unsupported("missing tuple index".to_string()))?;
                let index_expr = parse_expression(index_pair)?;
                if matches!(&expr.kind, ExprKind::Split { .. }) {
                    return Err(CompilerError::Unsupported("split() results must be accessed with .0 or .1".to_string())
                        .with_span(&postfix_span));
                }
                expr = Expr::new(ExprKind::ArrayIndex { source: Box::new(expr), index: Box::new(index_expr) }, span);
            }
            Rule::unary_suffix => {
                let kind = match postfix.as_str() {
                    ".length" => UnarySuffixKind::Length,
                    other => return Err(CompilerError::Unsupported(format!("unknown unary suffix '{other}'"))),
                };
                expr = Expr::new(ExprKind::UnarySuffix { source: Box::new(expr), kind, span: postfix_span }, span);
            }
            Rule::tuple_field_access => {
                let raw = postfix.as_str().trim().trim_start_matches('.');
                let index = raw
                    .parse::<usize>()
                    .map_err(|_| CompilerError::Unsupported(format!("invalid tuple field index '{raw}'")).with_span(&postfix_span))?;
                if let ExprKind::Split { source, index: split_index, span: split_span, .. } = &expr.kind {
                    let part = match index {
                        0 => SplitPart::Left,
                        1 => SplitPart::Right,
                        _ => {
                            return Err(
                                CompilerError::Unsupported("split() index must be 0 or 1".to_string()).with_span(&postfix_span)
                            );
                        }
                    };
                    expr = Expr::new(
                        ExprKind::Split { source: source.clone(), index: split_index.clone(), part, span: *split_span },
                        span,
                    );
                } else {
                    expr = Expr::new(
                        ExprKind::FieldAccess { source: Box::new(expr), field: index.to_string(), field_span: postfix_span },
                        span,
                    );
                }
            }
            Rule::field_access => {
                if matches!(&expr.kind, ExprKind::IndexedIntrospection { .. }) || expr_root_identifier(&expr).as_deref() == Some("tx")
                {
                    return Err(CompilerError::Unsupported("field access on transaction introspection is not supported".to_string()));
                }
                let field_pair =
                    postfix.into_inner().next().ok_or_else(|| CompilerError::Unsupported("missing field access name".to_string()))?;
                let Identifier { name: field, span: field_span } = parse_identifier(field_pair)?;
                expr = Expr::new(ExprKind::FieldAccess { source: Box::new(expr), field, field_span }, span);
            }
            Rule::as_cast => {
                let mut cast_inner = postfix.into_inner();
                let type_pair = cast_inner.next().ok_or_else(|| CompilerError::Unsupported("missing type after 'as'".to_string()))?;
                let type_span = Span::from(type_pair.as_span());
                let type_ref = parse_type_name_pair(type_pair)?;
                expr = Expr::new(ExprKind::Call { name: as_cast_call_name(&type_ref), args: vec![expr], name_span: type_span }, span);
            }
            _ => {
                return Err(CompilerError::Unsupported("postfix operators are not supported".to_string()));
            }
        }
        source_span = span;
    }
    Ok(expr)
}

fn expr_root_identifier(expr: &Expr<'_>) -> Option<String> {
    match &expr.kind {
        ExprKind::Identifier(name) => Some(name.clone()),
        ExprKind::FieldAccess { source, .. }
        | ExprKind::Append { source, .. }
        | ExprKind::ArrayIndex { source, .. }
        | ExprKind::UnarySuffix { source, .. }
        | ExprKind::Split { source, .. }
        | ExprKind::Slice { source, .. } => expr_root_identifier(source),
        _ => None,
    }
}

fn parse_typed_parameter_list<'i>(pair: Pair<'i, Rule>) -> Result<Vec<ParamAst<'i>>, CompilerError> {
    let mut params = Vec::new();
    for param in pair.into_inner() {
        if param.as_rule() != Rule::parameter {
            continue;
        }

        let param_span = Span::from(param.as_span());
        let mut inner = param.into_inner();

        let type_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing parameter type".to_string()))?;
        let ident_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing parameter name".to_string()))?;

        let Identifier { name, span: name_span } = parse_identifier(ident_pair)?;
        let type_span = Span::from(type_pair.as_span());
        let type_ref = parse_type_name_pair(type_pair)?;

        params.push(ParamAst { type_ref, name, span: param_span, type_span, name_span });
    }
    Ok(params)
}

fn parse_return_type_list<'i>(pair: Pair<'i, Rule>) -> Result<(Vec<TypeRef>, Vec<Span<'i>>), CompilerError> {
    let mut return_types = Vec::new();
    let mut return_spans = Vec::new();
    for user_type in pair.into_inner() {
        match user_type.as_rule() {
            Rule::type_name => {
                let type_span = Span::from(user_type.as_span());
                return_types.push(parse_type_name_pair(user_type)?);
                return_spans.push(type_span);
            }
            Rule::return_type_list => {
                let (nested_types, nested_spans) = parse_return_type_list(user_type)?;
                return_types.extend(nested_types);
                return_spans.extend(nested_spans);
            }
            _ => {}
        }
    }
    Ok((return_types, return_spans))
}

fn parse_primary<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    match pair.as_rule() {
        Rule::parenthesized => parse_expression(single_inner(pair)?),
        Rule::literal => parse_literal(single_inner(pair)?),
        Rule::Identifier => {
            let Identifier { name, span } = parse_identifier(pair)?;
            Ok(Expr::new(ExprKind::Identifier(name), span))
        }
        Rule::Introspection => parse_introspection(pair.as_str(), Span::from(pair.as_span())),
        Rule::indexed_introspection => parse_indexed_introspection(pair),
        Rule::typed_array => parse_typed_array(pair),
        Rule::function_call => parse_function_call(pair),
        Rule::instantiation => parse_instantiation(pair),
        Rule::cast => parse_cast(pair),
        Rule::struct_literal => parse_struct_literal(pair),
        Rule::expression => parse_expression(pair),
        _ => Err(CompilerError::Unsupported(format!("primary not supported: {:?}", pair.as_rule()))),
    }
}

fn parse_struct_literal<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();
    let name_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing struct literal name".to_string()))?;
    let Identifier { name, span: name_span } = parse_identifier(name_pair)?;
    let mut fields = Vec::new();
    for field_pair in inner {
        if field_pair.as_rule() != Rule::state_entry {
            continue;
        }
        let field_span = Span::from(field_pair.as_span());
        let mut inner = field_pair.into_inner();
        let name_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing state field name".to_string()))?;
        let expr_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing state field expression".to_string()))?;
        let Identifier { name, span: name_span } = parse_identifier(name_pair)?;
        let expr = parse_expression(expr_pair)?;
        fields.push(StateFieldExpr { name, expr, span: field_span, name_span });
    }
    Ok(Expr::new(ExprKind::StructLiteral { name, fields, name_span }, span))
}

fn parse_literal<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    match pair.as_rule() {
        Rule::BooleanLiteral => Ok(Expr::new(ExprKind::Bool(pair.as_str() == "true"), Span::from(pair.as_span()))),
        Rule::number_literal => parse_number_literal(pair),
        Rule::NumberLiteral => parse_number_expr(pair),
        Rule::HexLiteral => parse_hex_literal(pair),
        Rule::StringLiteral => parse_string_literal(pair),
        Rule::DateLiteral => parse_date_literal(pair),
        _ => Err(CompilerError::Unsupported(format!("literal not supported: {:?}", pair.as_rule()))),
    }
}

fn parse_number_expr<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let value = parse_number(pair.as_str())?;
    Ok(Expr::new(ExprKind::Int(value), span))
}

fn parse_number(raw: &str) -> Result<i64, CompilerError> {
    let raw = raw.trim();
    let mut parts = raw.split(['e', 'E']);
    let base_raw = parts.next().unwrap_or("");
    let exp_raw = parts.next();

    // nothing allowed after having the exponent
    if parts.next().is_some() {
        return Err(CompilerError::InvalidLiteral(format!("invalid number literal '{raw}'")));
    }

    let base_clean = base_raw.replace('_', "");
    if base_clean.is_empty() || base_clean == "-" {
        return Err(CompilerError::InvalidLiteral(format!("invalid number literal '{raw}'")));
    }
    let mut value =
        base_clean.parse::<i128>().map_err(|_| CompilerError::InvalidLiteral(format!("invalid number literal '{raw}'")))?;

    if let Some(exp_raw) = exp_raw {
        let exp_clean = exp_raw.replace('_', "");

        // rejects negative exponent
        let exp = exp_clean.parse::<u32>().map_err(|_| CompilerError::InvalidLiteral(format!("invalid number literal '{raw}'")))?;
        let pow = checked_pow(10i128, exp)?;
        value = checked_mul(value, pow)?;
    }

    if value < i64::MIN as i128 || value > i64::MAX as i128 {
        return Err(CompilerError::InvalidLiteral(format!("number literal overflow '{raw}'")));
    }

    Ok(value as i64)
}

fn parse_typed_array<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();
    let type_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing array literal type".to_string()))?;
    let type_span = Span::from(type_pair.as_span());
    let mut type_ref = parse_type_name_pair(type_pair)?;
    let mut values = Vec::new();
    for expr_pair in inner {
        values.push(parse_expression(expr_pair)?);
    }
    let Some(outer_dim) = type_ref.array_dims.last_mut() else {
        return Err(CompilerError::Unsupported("array literal type must include an outer array dimension".to_string()));
    };
    match outer_dim {
        ArrayDim::Dynamic | ArrayDim::Constant(_) => {}
        ArrayDim::Inferred => *outer_dim = ArrayDim::Fixed(values.len()),
        ArrayDim::Fixed(expected) if *expected != values.len() => {
            return Err(CompilerError::Unsupported(format!("array literal size mismatch: expected {expected}, got {}", values.len())));
        }
        ArrayDim::Fixed(_) => {}
    }
    Ok(Expr::new(ExprKind::Array { type_ref, values, type_span }, span))
}

fn parse_function_call_parts<'i>(pair: Pair<'i, Rule>) -> Result<(Identifier<'i>, Vec<Expr<'i>>), CompilerError> {
    let mut inner = pair.into_inner();
    let name_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing function name".to_string()))?;
    let args = match inner.next() {
        Some(list) => parse_expression_list(list)?,
        None => Vec::new(),
    };
    let name = parse_function_name(name_pair)?;
    Ok((name, args))
}

fn parse_function_name<'i>(pair: Pair<'i, Rule>) -> Result<Identifier<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    match pair.as_rule() {
        Rule::Identifier => parse_identifier(pair),
        Rule::function_name => {
            let name_pair = pair.into_inner().next().ok_or_else(|| CompilerError::Unsupported("missing function name".to_string()))?;
            parse_function_name(name_pair)
        }
        Rule::r0_groth16_verify_name | Rule::r0_succinct_verify_name | Rule::g16_verify_name => {
            Ok(Identifier { name: pair.as_str().to_string(), span })
        }
        _ => Err(CompilerError::Unsupported(format!("unexpected function name: {:?}", pair.as_rule())).with_span(&span)),
    }
}

fn parse_function_call<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let (Identifier { name, span: name_span }, args) = parse_function_call_parts(pair)?;
    Ok(Expr::new(ExprKind::Call { name, args, name_span }, span))
}

fn parse_instantiation<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();
    let name_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing constructor name".to_string()))?;
    let args = match inner.next() {
        Some(list) => parse_expression_list(list)?,
        None => Vec::new(),
    };
    let Identifier { name, span: name_span } = parse_identifier(name_pair)?;
    Ok(Expr::new(ExprKind::New { name, args, name_span }, span))
}

fn parse_expression_list<'i>(pair: Pair<'i, Rule>) -> Result<Vec<Expr<'i>>, CompilerError> {
    let mut args = Vec::new();
    for expr_pair in pair.into_inner() {
        args.push(parse_expression(expr_pair)?);
    }
    Ok(args)
}

fn parse_cast<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();

    let type_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing cast type".to_string()))?;
    let type_name = type_pair.as_str().trim().to_string();
    let type_span = Span::from(type_pair.as_span());

    let cast_type = parse_type_ref(&type_name).ok();
    let parts = inner.collect::<Vec<_>>();
    if let [part] = parts.as_slice()
        && let Some(hex_pair) = immediate_hex_literal(part)
        && let Some(cast_type) = cast_type.as_ref()
    {
        let bytes = parse_hex_bytes(&hex_pair)?;
        let byte_span = Span::from(hex_pair.as_span());
        let values = bytes.into_iter().map(|byte| Expr::new(ExprKind::Byte(byte), byte_span)).collect::<Vec<_>>();
        if matches!(cast_type.base, TypeBase::Byte) && cast_type.array_dims.len() == 1 {
            let mut type_ref = cast_type.clone();
            if matches!(type_ref.array_size(), Some(ArrayDim::Inferred)) {
                type_ref.array_dims[0] = ArrayDim::Fixed(values.len());
            }
            return Ok(Expr::new(ExprKind::Array { type_ref, values, type_span }, span));
        }
        if let Some(expected_len) = cast_type.base.fixed_byte_sequence_len() {
            if values.len() != expected_len {
                return Err(CompilerError::InvalidLiteral(format!(
                    "{} hex literal size mismatch: expected {expected_len} bytes, got {}",
                    cast_type.type_name(),
                    values.len()
                )));
            }
            let value = Expr::new(
                ExprKind::Array {
                    type_ref: TypeRef { base: TypeBase::Byte, array_dims: vec![ArrayDim::Fixed(expected_len)] },
                    values,
                    type_span: Span::default(),
                },
                byte_span,
            );
            return Ok(Expr::new(ExprKind::Call { name: cast_type.type_name(), args: vec![value], name_span: type_span }, span));
        }
    }

    let args = parts.into_iter().map(parse_expression).collect::<Result<Vec<_>, _>>()?;

    let type_name = cast_type.map_or(type_name, |type_ref| type_ref.type_name());

    if matches!(type_name.as_str(), "byte" | "int" | "sig" | "pubkey" | "datasig") {
        return Ok(Expr::new(ExprKind::Call { name: type_name, args, name_span: type_span }, span));
    }

    if parse_type_ref(&type_name).is_ok() {
        return Ok(Expr::new(ExprKind::Call { name: type_name, args, name_span: type_span }, span));
    }

    Err(CompilerError::Unsupported(format!("cast type not supported: {type_name}")))
}

fn parse_number_literal<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();
    let number = inner.next().ok_or_else(|| CompilerError::InvalidLiteral("missing number literal".to_string()))?;
    let value = parse_number(number.as_str())?;
    let expr = Expr::new(ExprKind::Int(value), span);
    if let Some(unit) = inner.next() {
        return apply_number_unit(expr, unit.as_str());
    }
    Ok(expr)
}

fn parse_hex_literal<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let raw = pair.as_str();
    let bytes = parse_hex_bytes(&pair)?;
    if bytes.is_empty() {
        return Err(CompilerError::InvalidLiteral(format!("invalid hex literal '{raw}'")));
    }
    if bytes.len() > 8 {
        return Err(CompilerError::InvalidLiteral(format!(
            "hex literal '{raw}' exceeds 8 bytes; cast it directly to a byte array or fixed byte-sequence type"
        )));
    }
    let value = u64::from_str_radix(raw.trim_start_matches("0x").trim_start_matches("0X"), 16)
        .ok()
        .and_then(|value| i64::try_from(value).ok())
        .ok_or_else(|| CompilerError::InvalidLiteral(format!("hex literal '{raw}' is out of range for int")))?;
    Ok(Expr::new(ExprKind::Int(value), span))
}

fn parse_hex_bytes(pair: &Pair<'_, Rule>) -> Result<Vec<u8>, CompilerError> {
    let raw = pair.as_str();
    let trimmed = raw.trim_start_matches("0x").trim_start_matches("0X");
    let normalized = if !trimmed.len().is_multiple_of(2) { format!("0{trimmed}") } else { trimmed.to_string() };
    (0..normalized.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&normalized[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CompilerError::InvalidLiteral(format!("invalid hex literal '{raw}'")))
}

fn immediate_hex_literal<'i>(pair: &Pair<'i, Rule>) -> Option<Pair<'i, Rule>> {
    if pair.as_rule() == Rule::HexLiteral {
        return Some(pair.clone());
    }
    let mut inner = pair.clone().into_inner();
    let only = inner.next()?;
    if inner.next().is_some() {
        return None;
    }
    immediate_hex_literal(&only)
}

fn apply_number_unit<'i>(expr: Expr<'i>, unit: &str) -> Result<Expr<'i>, CompilerError> {
    let span = expr.span;
    let value = match expr.kind {
        ExprKind::Int(value) => value,
        _ => return Err(CompilerError::InvalidLiteral("number literal is not an int".to_string())),
    };
    let multiplier = match unit {
        "seconds" => 1_000,
        "minutes" => 60_000,
        "hours" => 60 * 60_000,
        "days" => 24 * 60 * 60_000,
        "weeks" => 7 * 24 * 60 * 60_000,
        "litras" => 1,
        "grains" => 100_000,
        "kas" => 100_000_000,
        _ => return Err(CompilerError::Unsupported(format!("number unit '{unit}' not supported"))),
    };
    let scaled = checked_mul(value, multiplier)?;
    let kind = if is_temporal_unit(unit) { ExprKind::Temporal(scaled) } else { ExprKind::Int(scaled) };
    Ok(Expr::new(kind, span))
}

pub(crate) fn is_temporal_unit(unit: &str) -> bool {
    matches!(unit, "seconds" | "minutes" | "hours" | "days" | "weeks")
}

fn parse_date_literal<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let mut inner = pair.into_inner();
    let string_pair = inner.next().ok_or_else(|| CompilerError::InvalidLiteral("missing date literal".to_string()))?;
    let value = match parse_string_literal(string_pair)? {
        Expr { kind: ExprKind::String(value), .. } => value,
        _ => return Err(CompilerError::InvalidLiteral("invalid date literal".to_string())),
    };
    let timestamp = NaiveDateTime::parse_from_str(&value, "%Y-%m-%dT%H:%M:%S")
        .map_err(|_| CompilerError::InvalidLiteral(format!("invalid date literal '{value}'")))?
        .and_utc()
        .timestamp_millis();
    Ok(Expr::new(ExprKind::DateLiteral(timestamp), span))
}

fn parse_string_literal<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let raw = pair.as_str();
    let value =
        serde_json::from_str::<String>(raw).map_err(|err| CompilerError::InvalidLiteral(format!("invalid string literal: {err}")))?;
    Ok(Expr::new(ExprKind::String(value), span))
}

fn parse_introspection<'i>(raw: &str, span: Span<'i>) -> Result<Expr<'i>, CompilerError> {
    let op = match raw {
        "this.activeInputIndex" => IntrospectionKind::ActiveInputIndex,
        "this.activeScriptPubKey" => IntrospectionKind::ActiveScriptPubKey,
        "this.bytecodeSize" => IntrospectionKind::ThisBytecodeSize,
        "this.bytecodeSizeDataPrefix" => IntrospectionKind::ThisBytecodeSizeDataPrefix,
        "tx.inputs.length" => IntrospectionKind::TxInputsLength,
        "tx.outputs.length" => IntrospectionKind::TxOutputsLength,
        "tx.version" => IntrospectionKind::TxVersion,
        _ => return Err(CompilerError::Unsupported(format!("unknown introspection field: {raw}"))),
    };
    Ok(Expr::new(ExprKind::Introspection(op), span))
}

fn parse_indexed_introspection<'i>(pair: Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let text = pair.as_str();
    let mut inner = pair.into_inner();
    let index_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing introspection index".to_string()))?;
    let field_pair = inner.next().ok_or_else(|| CompilerError::Unsupported("missing introspection field".to_string()))?;

    let index = Box::new(parse_expression(index_pair)?);
    let field_raw = field_pair.as_str();
    let kind = if text.starts_with("tx.inputs") {
        match field_raw {
            ".value" => IndexedIntrospectionKind::InputValue,
            ".scriptPubKey" => IndexedIntrospectionKind::InputScriptPubKey,
            ".sigScript" => IndexedIntrospectionKind::InputSigScript,
            ".outpointTxId" => IndexedIntrospectionKind::InputOutpointTxId,
            ".outpointIndex" => IndexedIntrospectionKind::InputOutpointIndex,
            _ => return Err(CompilerError::Unsupported(format!("input field '{field_raw}' not supported"))),
        }
    } else if text.starts_with("tx.outputs") {
        match field_raw {
            ".value" => IndexedIntrospectionKind::OutputValue,
            ".scriptPubKey" => IndexedIntrospectionKind::OutputScriptPubKey,
            _ => return Err(CompilerError::Unsupported(format!("output field '{field_raw}' not supported"))),
        }
    } else {
        return Err(CompilerError::Unsupported("unknown introspection root".to_string()));
    };

    Ok(Expr::new(ExprKind::IndexedIntrospection { kind, index, field_span: Span::from(field_pair.as_span()) }, span))
}

fn single_inner(pair: Pair<'_, Rule>) -> Result<Pair<'_, Rule>, CompilerError> {
    pair.into_inner().next().ok_or_else(|| CompilerError::Unsupported("expected inner pair".to_string()))
}

fn parse_infix<'i, F, G>(pair: Pair<'i, Rule>, mut parse_operand: F, mut map_op: G) -> Result<Expr<'i>, CompilerError>
where
    F: FnMut(Pair<'i, Rule>) -> Result<Expr<'i>, CompilerError>,
    G: FnMut(Pair<'_, Rule>) -> Result<BinaryOp, CompilerError>,
{
    let mut inner = pair.into_inner();
    let first = inner.next().ok_or_else(|| CompilerError::Unsupported("missing infix operand".to_string()))?;
    let mut source_span = Span::from(first.as_span());
    let mut expr = parse_operand(first)?;

    while let Some(op_pair) = inner.next() {
        let rhs = inner.next().ok_or_else(|| CompilerError::Unsupported("missing infix rhs".to_string()))?;
        let op = map_op(op_pair)?;
        let rhs_span = Span::from(rhs.as_span());
        let rhs_expr = parse_operand(rhs)?;
        let span = source_span.join(&rhs_span);
        expr = Expr::new(ExprKind::Binary { op, left: Box::new(expr), right: Box::new(rhs_expr) }, span);
        source_span = span;
    }

    Ok(expr)
}

fn map_logical_or(pair: Pair<'_, Rule>) -> Result<BinaryOp, CompilerError> {
    match pair.as_rule() {
        Rule::logical_or_op => Ok(BinaryOp::Or),
        _ => Err(CompilerError::Unsupported("unexpected logical_or operator".to_string())),
    }
}

fn map_logical_and(pair: Pair<'_, Rule>) -> Result<BinaryOp, CompilerError> {
    match pair.as_rule() {
        Rule::logical_and_op => Ok(BinaryOp::And),
        _ => Err(CompilerError::Unsupported("unexpected logical_and operator".to_string())),
    }
}

fn map_bit_or(pair: Pair<'_, Rule>) -> Result<BinaryOp, CompilerError> {
    match pair.as_rule() {
        Rule::bit_or_op => Ok(BinaryOp::BitOr),
        _ => Err(CompilerError::Unsupported("unexpected bit_or operator".to_string())),
    }
}

fn map_bit_xor(pair: Pair<'_, Rule>) -> Result<BinaryOp, CompilerError> {
    match pair.as_rule() {
        Rule::bit_xor_op => Ok(BinaryOp::BitXor),
        _ => Err(CompilerError::Unsupported("unexpected bit_xor operator".to_string())),
    }
}

fn map_bit_and(pair: Pair<'_, Rule>) -> Result<BinaryOp, CompilerError> {
    match pair.as_rule() {
        Rule::bit_and_op => Ok(BinaryOp::BitAnd),
        _ => Err(CompilerError::Unsupported("unexpected bit_and operator".to_string())),
    }
}

fn map_equality(pair: Pair<'_, Rule>) -> Result<BinaryOp, CompilerError> {
    match pair.as_rule() {
        Rule::equality_op => match pair.as_str() {
            "==" => Ok(BinaryOp::Eq),
            "!=" => Ok(BinaryOp::Ne),
            _ => Err(CompilerError::Unsupported("unexpected equality operator".to_string())),
        },
        _ => Err(CompilerError::Unsupported("unexpected equality operator".to_string())),
    }
}

fn map_comparison(pair: Pair<'_, Rule>) -> Result<BinaryOp, CompilerError> {
    match pair.as_rule() {
        Rule::comparison_op => match pair.as_str() {
            "<" => Ok(BinaryOp::Lt),
            "<=" => Ok(BinaryOp::Le),
            ">" => Ok(BinaryOp::Gt),
            ">=" => Ok(BinaryOp::Ge),
            _ => Err(CompilerError::Unsupported("unexpected comparison operator".to_string())),
        },
        _ => Err(CompilerError::Unsupported("unexpected comparison operator".to_string())),
    }
}

fn map_term(pair: Pair<'_, Rule>) -> Result<BinaryOp, CompilerError> {
    match pair.as_rule() {
        Rule::term_op => match pair.as_str() {
            "+" => Ok(BinaryOp::Add),
            "-" => Ok(BinaryOp::Sub),
            _ => Err(CompilerError::Unsupported("unexpected term operator".to_string())),
        },
        _ => Err(CompilerError::Unsupported("unexpected term operator".to_string())),
    }
}

fn map_factor(pair: Pair<'_, Rule>) -> Result<BinaryOp, CompilerError> {
    match pair.as_rule() {
        Rule::factor_op => match pair.as_str() {
            "*" => Ok(BinaryOp::Mul),
            "/" => Ok(BinaryOp::Div),
            "%" => Ok(BinaryOp::Mod),
            _ => Err(CompilerError::Unsupported("unexpected factor operator".to_string())),
        },
        _ => Err(CompilerError::Unsupported("unexpected factor operator".to_string())),
    }
}

// validate user input
fn parse_identifier<'i>(pair: Pair<'i, Rule>) -> Result<Identifier<'i>, CompilerError> {
    let span = Span::from(pair.as_span());
    let value = pair.as_str().to_string();

    if value.starts_with("__") {
        return Err(CompilerError::Unsupported("identifiers starting with '__' are reserved".to_string()));
    }

    Ok(Identifier { name: value, span })
}
