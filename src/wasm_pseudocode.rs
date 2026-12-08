// Changed in the AlpaGit/zword fork; see "About this fork" in README.md.
use std::fmt::Write;

use anyhow::{Context, Result};
use wasmparser::{BlockType, FuncType, MemArg, MemArgTarget, Operator, WasmModuleResources};

const MAX_NESTING: usize = 4096;
const MAX_TABLE_TARGETS: u32 = 64;
// Relative depths are at most four digits under MAX_NESTING, so even a
// chunk full of these tables fits the pack's existing byte bound.
const MAX_WIDE_TABLE_TARGETS: u32 = 512;
const MAX_FOLDED_EXPR_BYTES: usize = 72;
const MAX_FOLDED_EXPR_DEPTH: u8 = 5;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Profile {
    V1,
    V2,
    V3,
    V4,
}

impl Profile {
    pub(crate) const CURRENT: Self = Self::V4;

    pub(crate) fn plan_name(self) -> &'static str {
        match self {
            Self::V1 => "wasm_pseudocode-v1",
            Self::V2 => "wasm_pseudocode-v2",
            Self::V3 => "wasm_pseudocode-v3",
            Self::V4 => "wasm_pseudocode-v4",
        }
    }

    pub(crate) fn from_plan(name: &str) -> Option<Self> {
        match name {
            "wasm_pseudocode-v1" => Some(Self::V1),
            "wasm_pseudocode-v2" => Some(Self::V2),
            "wasm_pseudocode-v3" => Some(Self::V3),
            "wasm_pseudocode-v4" => Some(Self::V4),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Function,
    Block,
    Loop,
    If,
}

struct Frame {
    kind: Kind,
    index: usize,
    base_depth: usize,
    params: usize,
    results: usize,
}

impl Frame {
    fn label(&self) -> String {
        match self.kind {
            Kind::Function => "F".to_owned(),
            _ => format!("L{}", self.index),
        }
    }
}

#[derive(Clone, Copy, Default)]
struct VarMask {
    low: u64,
    any_high: bool,
}

impl VarMask {
    fn single(index: u32) -> Self {
        if index < 64 {
            Self {
                low: 1u64 << index,
                any_high: false,
            }
        } else {
            Self {
                low: 0,
                any_high: true,
            }
        }
    }

    fn contains(self, index: u32) -> bool {
        if index < 64 {
            (self.low & (1u64 << index)) != 0
        } else {
            self.any_high
        }
    }

    fn union(self, other: Self) -> Self {
        Self {
            low: self.low | other.low,
            any_high: self.any_high | other.any_high,
        }
    }
}

#[derive(Clone)]
struct FoldedExpr {
    text: String,
    reads_locals: VarMask,
    reads_globals: VarMask,
    depth: u8,
}

impl FoldedExpr {
    fn pure(text: String, depth: u8) -> Self {
        Self {
            text,
            reads_locals: VarMask::default(),
            reads_globals: VarMask::default(),
            depth,
        }
    }

    fn temp(name: String) -> Self {
        Self {
            text: name,
            reads_locals: VarMask::default(),
            reads_globals: VarMask::default(),
            depth: 0,
        }
    }
}

/// This models the same operand stack at a finer granularity than the rendered
/// statements. Each control frame records its identity while the validator
/// supplies arities and confirms nesting before any line is emitted.
pub(crate) struct Control {
    frames: Vec<Frame>,
    results: usize,
    opaque_control: bool,
    profile: Profile,
    exprs: Vec<FoldedExpr>,
    next_temp: usize,
}

impl Control {
    pub(crate) fn new(
        resources: &impl WasmModuleResources,
        index: u32,
        profile: Profile,
    ) -> Result<Self> {
        let results = function_type(resources, index)?.results().len();
        Ok(Self {
            frames: vec![Frame {
                kind: Kind::Function,
                index: 0,
                base_depth: 0,
                params: 0,
                results,
            }],
            results,
            opaque_control: false,
            profile,
            exprs: Vec::new(),
            next_temp: 0,
        })
    }

    pub(crate) fn render(
        &mut self,
        op: &Operator<'_>,
        index: usize,
        resources: &impl WasmModuleResources,
        before: usize,
        after: usize,
    ) -> Result<(usize, Option<String>)> {
        if self.opaque_control || self.frames.len() != before {
            self.opaque_control = true;
            return Ok((0, None));
        }
        if self.profile == Profile::V4 {
            return self.render_folded(op, index, resources, before, after);
        }
        let mut indent = before.saturating_sub(1);
        let text = match op {
            Operator::Block { blockty } | Operator::Loop { blockty } | Operator::If { blockty } => {
                if before >= MAX_NESTING {
                    self.opaque_control = true;
                    return Ok((indent, None));
                }
                let (params, results) = block_arity(*blockty, resources)?;
                let (kind, name, condition) = match op {
                    Operator::Loop { .. } => (Kind::Loop, "loop", ""),
                    Operator::If { .. } => (Kind::If, "if", ", pop()"),
                    _ => (Kind::Block, "block", ""),
                };
                self.frames.push(Frame {
                    kind,
                    index,
                    base_depth: 0,
                    params,
                    results,
                });
                Some(format!(
                    "{name} L{index}({params}, {results}{condition}) {{"
                ))
            }
            Operator::Else => {
                indent = indent.saturating_sub(1);
                Some("} else {".to_owned())
            }
            Operator::End => {
                self.frames.pop();
                if self.frames.is_empty() {
                    Some(self.return_values())
                } else {
                    indent = indent.saturating_sub(1);
                    Some("}".to_owned())
                }
            }
            Operator::Br { relative_depth } => Some(self.transfer(*relative_depth)?),
            Operator::BrIf { relative_depth } => {
                Some(format!("if (pop()) {}", self.transfer(*relative_depth)?))
            }
            Operator::BrTable { targets } if targets.len() <= MAX_TABLE_TARGETS => {
                let labels = targets
                    .targets()
                    .map(|depth| Ok(self.target(depth?)?.label()))
                    .collect::<Result<Vec<_>>>()?;
                let default = self.target(targets.default())?.label();
                Some(format!(
                    "branch_table(pop(), [{}], {default});",
                    labels.join(", ")
                ))
            }
            Operator::BrTable { targets }
                if self.profile == Profile::V3 && targets.len() <= MAX_WIDE_TABLE_TARGETS =>
            {
                let mut text = String::with_capacity(targets.len() as usize * 6 + 40);
                text.push_str("branch_table_depths(pop(), [");
                for (index, depth) in targets.targets().enumerate() {
                    if index != 0 {
                        text.push_str(", ");
                    }
                    write!(text, "{}", depth?)?;
                }
                write!(text, "], {});", targets.default())?;
                Some(text)
            }
            Operator::Return => Some(self.return_values()),
            Operator::Call { function_index } | Operator::ReturnCall { function_index } => {
                let ty = function_type(resources, *function_index)?;
                let name = if matches!(op, Operator::ReturnCall { .. }) {
                    "return_call"
                } else {
                    "call"
                };
                Some(format!(
                    "{name}(f_{function_index}, {}, {});",
                    ty.params().len(),
                    ty.results().len()
                ))
            }
            Operator::CallIndirect {
                type_index,
                table_index,
            }
            | Operator::ReturnCallIndirect {
                type_index,
                table_index,
            } => {
                let ty = indexed_type(resources, *type_index)?;
                let name = if matches!(op, Operator::ReturnCallIndirect { .. }) {
                    "return_call_indirect"
                } else {
                    "call_indirect"
                };
                Some(format!(
                    "{name}(table[{table_index}], {type_index}, {}, {});",
                    ty.params().len(),
                    ty.results().len()
                ))
            }
            Operator::MemoryCopy { dst_mem, src_mem } if self.profile == Profile::V3 => {
                // The intrinsic checks both ranges before copying and supports overlap.
                Some(format!(
                    "memory_copy(memory[{dst_mem}], memory[{src_mem}], top(2), top(1), top(0)); pop_n(3);"
                ))
            }
            Operator::MemoryFill { mem } if self.profile == Profile::V3 => Some(format!(
                "memory_fill(memory[{mem}], top(2), top(1), top(0)); pop_n(3);"
            )),
            Operator::Unreachable => Some("trap();".to_owned()),
            _ => crate::wasm_scalar::render(op).or_else(|| match self.profile {
                Profile::V1 => None,
                Profile::V2 | Profile::V3 | Profile::V4 => crate::wasm_scalar::render_float(op),
            }),
        };
        if self.frames.len() != after {
            self.opaque_control = true;
            return Ok((indent, None));
        }
        Ok((indent, text))
    }

    fn alloc_temp(&mut self) -> String {
        let id = self.next_temp;
        self.next_temp += 1;
        format!("v{id}")
    }

    fn current_base(&self) -> usize {
        self.frames.last().map_or(0, |frame| frame.base_depth)
    }

    fn pop_expr(&mut self) -> FoldedExpr {
        let base = self.current_base();
        if self.exprs.len() > base {
            self.exprs.pop().expect("non-empty frame stack")
        } else {
            FoldedExpr::temp("pop()".to_owned())
        }
    }

    fn pop_args(&mut self, count: usize) -> Vec<String> {
        let mut args = vec![String::new(); count];
        for slot in args.iter_mut().rev() {
            *slot = self.pop_expr().text;
        }
        args
    }

    fn materialize_conflicting_local(&mut self, local_index: u32, prefix: &mut String) {
        let base = self.current_base();
        for slot in &mut self.exprs[base..] {
            if slot.reads_locals.contains(local_index) {
                let tmp = format!("v{}", self.next_temp);
                self.next_temp += 1;
                let _ = write!(prefix, "{tmp} = {}; ", slot.text);
                *slot = FoldedExpr::temp(tmp);
            }
        }
    }

    fn materialize_conflicting_global(&mut self, global_index: u32, prefix: &mut String) {
        let base = self.current_base();
        for slot in &mut self.exprs[base..] {
            if slot.reads_globals.contains(global_index) {
                let tmp = format!("v{}", self.next_temp);
                self.next_temp += 1;
                let _ = write!(prefix, "{tmp} = {}; ", slot.text);
                *slot = FoldedExpr::temp(tmp);
            }
        }
    }

    fn push_or_materialize(&mut self, expr: FoldedExpr, pure: bool) -> String {
        if pure && expr.text.len() <= MAX_FOLDED_EXPR_BYTES && expr.depth <= MAX_FOLDED_EXPR_DEPTH {
            let comment = format!("// {}", expr.text);
            self.exprs.push(expr);
            comment
        } else {
            let tmp = self.alloc_temp();
            let stmt = format!("{tmp} = {};", expr.text);
            self.exprs.push(FoldedExpr::temp(tmp));
            stmt
        }
    }

    fn render_folded(
        &mut self,
        op: &Operator<'_>,
        index: usize,
        resources: &impl WasmModuleResources,
        before: usize,
        after: usize,
    ) -> Result<(usize, Option<String>)> {
        use Operator::*;

        let mut indent = before.saturating_sub(1);
        let text = match op {
            Nop => Some(";".to_owned()),
            Block { blockty } | Loop { blockty } | If { blockty } => {
                if before >= MAX_NESTING {
                    self.opaque_control = true;
                    return Ok((indent, None));
                }
                let (params, results) = block_arity(*blockty, resources)?;
                let cond = if matches!(op, If { .. }) {
                    Some(self.pop_expr().text)
                } else {
                    None
                };
                let base_depth = self.exprs.len().saturating_sub(params);
                let kind = match op {
                    Loop { .. } => Kind::Loop,
                    If { .. } => Kind::If,
                    _ => Kind::Block,
                };
                self.frames.push(Frame {
                    kind,
                    index,
                    base_depth,
                    params,
                    results,
                });
                let line = match (op, cond) {
                    (If { .. }, Some(cond)) => format!("if ({cond}) {{ // L{index}"),
                    (Loop { .. }, _) => format!("loop L{index} {{"),
                    _ => format!("block L{index} {{"),
                };
                Some(line)
            }
            Else => {
                indent = indent.saturating_sub(1);
                if let Some(frame) = self.frames.last() {
                    let base = frame.base_depth;
                    let params = frame.params;
                    self.exprs.truncate(base);
                    for _ in 0..params {
                        let tmp = self.alloc_temp();
                        self.exprs.push(FoldedExpr::temp(tmp));
                    }
                }
                Some("} else {".to_owned())
            }
            End => {
                let popped = self.frames.pop().expect("validated frame");
                if self.frames.is_empty() {
                    Some(self.folded_return())
                } else {
                    indent = indent.saturating_sub(1);
                    let base = popped.base_depth;
                    if popped.results == 0 {
                        self.exprs.truncate(base);
                    } else if self.exprs.len() > base + popped.results {
                        self.exprs.truncate(base + popped.results);
                    } else {
                        while self.exprs.len() < base + popped.results {
                            let tmp = self.alloc_temp();
                            self.exprs.push(FoldedExpr::temp(tmp));
                        }
                    }
                    Some("}".to_owned())
                }
            }
            Br { relative_depth } => {
                let stmt = self.folded_transfer(*relative_depth)?;
                self.exprs.truncate(self.current_base());
                Some(stmt)
            }
            BrIf { relative_depth } => {
                let cond = self.pop_expr().text;
                Some(format!(
                    "if ({cond}) {}",
                    self.folded_transfer(*relative_depth)?
                ))
            }
            BrTable { targets } if targets.len() <= MAX_TABLE_TARGETS => {
                let selector = self.pop_expr().text;
                let labels = targets
                    .targets()
                    .map(|depth| Ok(self.target(depth?)?.label()))
                    .collect::<Result<Vec<_>>>()?;
                let default = self.target(targets.default())?.label();
                self.exprs.truncate(self.current_base());
                Some(format!(
                    "branch_table({selector}, [{}], {default});",
                    labels.join(", ")
                ))
            }
            BrTable { targets } if targets.len() <= MAX_WIDE_TABLE_TARGETS => {
                let selector = self.pop_expr().text;
                let mut text = String::with_capacity(targets.len() as usize * 6 + 48);
                write!(text, "branch_table_depths({selector}, [")?;
                for (i, depth) in targets.targets().enumerate() {
                    if i != 0 {
                        text.push_str(", ");
                    }
                    write!(text, "{}", depth?)?;
                }
                write!(text, "], {});", targets.default())?;
                self.exprs.truncate(self.current_base());
                Some(text)
            }
            Return => {
                let stmt = self.folded_return();
                self.exprs.truncate(self.current_base());
                Some(stmt)
            }
            Unreachable => {
                self.exprs.truncate(self.current_base());
                Some("trap();".to_owned())
            }
            Call { function_index } | ReturnCall { function_index } => {
                let ty = function_type(resources, *function_index)?;
                let args = self.pop_args(ty.params().len());
                let call = format!("f_{function_index}({})", args.join(", "));
                if matches!(op, ReturnCall { .. }) {
                    self.exprs.truncate(self.current_base());
                    Some(format!("return {call};"))
                } else {
                    Some(self.emit_call_results(call, ty.results().len()))
                }
            }
            CallIndirect {
                type_index,
                table_index,
            }
            | ReturnCallIndirect {
                type_index,
                table_index,
            } => {
                let ty = indexed_type(resources, *type_index)?;
                let callee = self.pop_expr().text;
                let args = self.pop_args(ty.params().len());
                let call = if args.is_empty() {
                    format!("call_indirect(table[{table_index}], {callee})")
                } else {
                    format!(
                        "call_indirect(table[{table_index}], {callee}, {})",
                        args.join(", ")
                    )
                };
                if matches!(op, ReturnCallIndirect { .. }) {
                    self.exprs.truncate(self.current_base());
                    Some(format!("return {call};"))
                } else {
                    Some(self.emit_call_results(call, ty.results().len()))
                }
            }
            MemoryCopy { dst_mem, src_mem } => {
                let len = self.pop_expr().text;
                let src = self.pop_expr().text;
                let dst = self.pop_expr().text;
                Some(format!(
                    "memory_copy(memory[{dst_mem}], memory[{src_mem}], {dst}, {src}, {len});"
                ))
            }
            MemoryFill { mem } => {
                let len = self.pop_expr().text;
                let val = self.pop_expr().text;
                let dst = self.pop_expr().text;
                Some(format!("memory_fill(memory[{mem}], {dst}, {val}, {len});"))
            }
            MemorySize { mem } => {
                let tmp = self.alloc_temp();
                self.exprs.push(FoldedExpr::temp(tmp.clone()));
                Some(format!("{tmp} = memory_size(memory[{mem}]);"))
            }
            MemoryGrow { mem } => {
                let delta = self.pop_expr().text;
                let tmp = self.alloc_temp();
                self.exprs.push(FoldedExpr::temp(tmp.clone()));
                Some(format!("{tmp} = memory_grow(memory[{mem}], {delta});"))
            }
            I32Const { value } => {
                let lit = format_i32_const(*value);
                Some(self.push_or_materialize(FoldedExpr::pure(lit, 0), true))
            }
            I64Const { value } => {
                let lit = format_i64_const(*value);
                Some(self.push_or_materialize(FoldedExpr::pure(lit, 0), true))
            }
            F32Const { value } => {
                let lit = format!("f32_bits(0x{:08x})", value.bits());
                Some(self.push_or_materialize(FoldedExpr::pure(lit, 0), true))
            }
            F64Const { value } => {
                let lit = format!("f64_bits(0x{:016x})", value.bits());
                Some(self.push_or_materialize(FoldedExpr::pure(lit, 0), true))
            }
            LocalGet { local_index } => {
                let expr = FoldedExpr {
                    text: format!("local[{local_index}]"),
                    reads_locals: VarMask::single(*local_index),
                    reads_globals: VarMask::default(),
                    depth: 0,
                };
                Some(self.push_or_materialize(expr, true))
            }
            LocalSet { local_index } => {
                let value = self.pop_expr().text;
                let mut prefix = String::new();
                self.materialize_conflicting_local(*local_index, &mut prefix);
                Some(format!("{prefix}local[{local_index}] = {value};"))
            }
            LocalTee { local_index } => {
                let value = self.pop_expr().text;
                let mut prefix = String::new();
                self.materialize_conflicting_local(*local_index, &mut prefix);
                self.exprs.push(FoldedExpr {
                    text: format!("local[{local_index}]"),
                    reads_locals: VarMask::single(*local_index),
                    reads_globals: VarMask::default(),
                    depth: 0,
                });
                Some(format!("{prefix}local[{local_index}] = {value};"))
            }
            GlobalGet { global_index } => {
                let expr = FoldedExpr {
                    text: format!("global[{global_index}]"),
                    reads_locals: VarMask::default(),
                    reads_globals: VarMask::single(*global_index),
                    depth: 0,
                };
                Some(self.push_or_materialize(expr, true))
            }
            GlobalSet { global_index } => {
                let value = self.pop_expr().text;
                let mut prefix = String::new();
                self.materialize_conflicting_global(*global_index, &mut prefix);
                Some(format!("{prefix}global[{global_index}] = {value};"))
            }
            Drop => {
                let value = self.pop_expr().text;
                Some(format!("(void)({value});"))
            }
            Select | TypedSelect { .. } => {
                let cond = self.pop_expr();
                let rhs = self.pop_expr();
                let lhs = self.pop_expr();
                let depth = lhs.depth.max(rhs.depth).max(cond.depth).saturating_add(1);
                let reads_locals = lhs
                    .reads_locals
                    .union(rhs.reads_locals)
                    .union(cond.reads_locals);
                let reads_globals = lhs
                    .reads_globals
                    .union(rhs.reads_globals)
                    .union(cond.reads_globals);
                let expr = FoldedExpr {
                    text: format!("({} ? {} : {})", cond.text, lhs.text, rhs.text),
                    reads_locals,
                    reads_globals,
                    depth,
                };
                Some(self.push_or_materialize(expr, true))
            }
            _ => self.render_folded_scalar(op),
        };
        if self.frames.len() != after {
            self.opaque_control = true;
            return Ok((indent, None));
        }
        if text.is_none() {
            self.exprs.truncate(self.current_base());
        }
        Ok((indent, text))
    }

    fn emit_call_results(&mut self, call: String, result_count: usize) -> String {
        match result_count {
            0 => format!("{call};"),
            1 => {
                let tmp = self.alloc_temp();
                self.exprs.push(FoldedExpr::temp(tmp.clone()));
                format!("{tmp} = {call};")
            }
            count => {
                let mut names = Vec::with_capacity(count);
                for _ in 0..count {
                    let tmp = self.alloc_temp();
                    self.exprs.push(FoldedExpr::temp(tmp.clone()));
                    names.push(tmp);
                }
                format!("({}) = {call};", names.join(", "))
            }
        }
    }

    fn folded_transfer(&self, depth: u32) -> Result<String> {
        let target = self.target(depth)?;
        Ok(match target.kind {
            Kind::Function => self.folded_return_peek(),
            Kind::Loop => format!("continue_at({});", target.label()),
            Kind::Block | Kind::If => format!("break_to({});", target.label()),
        })
    }

    fn folded_return_peek(&self) -> String {
        match self.results {
            0 => "return;".to_owned(),
            1 => {
                let val = self
                    .exprs
                    .last()
                    .map_or("top(0)", |expr| expr.text.as_str());
                format!("return {val};")
            }
            n => format!("return_values({n});"),
        }
    }

    fn folded_return(&mut self) -> String {
        match self.results {
            0 => "return;".to_owned(),
            1 => {
                let val = self.pop_expr().text;
                format!("return {val};")
            }
            n => {
                let vals = self.pop_args(n);
                format!("return ({});", vals.join(", "))
            }
        }
    }

    fn render_folded_scalar(&mut self, op: &Operator<'_>) -> Option<String> {
        use Operator::*;
        // Memory loads (always materialized to preserve load-before-store order).
        let load_op: Option<(&str, &MemArg)> = match op {
            I32Load { memarg } => Some(("i32_load", memarg)),
            I64Load { memarg } => Some(("i64_load", memarg)),
            I32Load8S { memarg } => Some(("i32_load8_s", memarg)),
            I32Load8U { memarg } => Some(("i32_load8_u", memarg)),
            I32Load16S { memarg } => Some(("i32_load16_s", memarg)),
            I32Load16U { memarg } => Some(("i32_load16_u", memarg)),
            I64Load8S { memarg } => Some(("i64_load8_s", memarg)),
            I64Load8U { memarg } => Some(("i64_load8_u", memarg)),
            I64Load16S { memarg } => Some(("i64_load16_s", memarg)),
            I64Load16U { memarg } => Some(("i64_load16_u", memarg)),
            I64Load32S { memarg } => Some(("i64_load32_s", memarg)),
            I64Load32U { memarg } => Some(("i64_load32_u", memarg)),
            F32Load { memarg } => Some(("f32_load", memarg)),
            F64Load { memarg } => Some(("f64_load", memarg)),
            _ => None,
        };
        if let Some((name, memarg)) = load_op {
            let (mem, offset) = plain_memarg(memarg)?;
            let addr = self.pop_expr().text;
            let tmp = self.alloc_temp();
            self.exprs.push(FoldedExpr::temp(tmp.clone()));
            return Some(if offset == 0 {
                format!("{tmp} = {name}(memory[{mem}], {addr});")
            } else {
                format!("{tmp} = {name}(memory[{mem}], {addr}, 0x{offset:x});")
            });
        }
        // Memory stores.
        let store_op: Option<(&str, &MemArg)> = match op {
            I32Store { memarg } => Some(("i32_store", memarg)),
            I64Store { memarg } => Some(("i64_store", memarg)),
            I32Store8 { memarg } => Some(("i32_store8", memarg)),
            I32Store16 { memarg } => Some(("i32_store16", memarg)),
            I64Store8 { memarg } => Some(("i64_store8", memarg)),
            I64Store16 { memarg } => Some(("i64_store16", memarg)),
            I64Store32 { memarg } => Some(("i64_store32", memarg)),
            F32Store { memarg } => Some(("f32_store", memarg)),
            F64Store { memarg } => Some(("f64_store", memarg)),
            _ => None,
        };
        if let Some((name, memarg)) = store_op {
            let (mem, offset) = plain_memarg(memarg)?;
            let val = self.pop_expr().text;
            let addr = self.pop_expr().text;
            return Some(if offset == 0 {
                format!("{name}(memory[{mem}], {addr}, {val});")
            } else {
                format!("{name}(memory[{mem}], {addr}, 0x{offset:x}, {val});")
            });
        }
        // Pure infix binary ops.
        let infix: Option<&str> = match op {
            I32Add | I64Add | F32Add | F64Add => Some("+"),
            I32Sub | I64Sub | F32Sub | F64Sub => Some("-"),
            I32Mul | I64Mul | F32Mul | F64Mul => Some("*"),
            I32And | I64And => Some("&"),
            I32Or | I64Or => Some("|"),
            I32Xor | I64Xor => Some("^"),
            I32Shl | I64Shl => Some("<<"),
            I32ShrU | I64ShrU => Some(">>>"),
            I32ShrS | I64ShrS => Some(">>"),
            I32Eq | I64Eq | F32Eq | F64Eq => Some("=="),
            I32Ne | I64Ne | F32Ne | F64Ne => Some("!="),
            I32LtS | I64LtS | F32Lt | F64Lt => Some("<"),
            I32LeS | I64LeS | F32Le | F64Le => Some("<="),
            I32GtS | I64GtS | F32Gt | F64Gt => Some(">"),
            I32GeS | I64GeS | F32Ge | F64Ge => Some(">="),
            I32LtU | I64LtU => Some("<u"),
            I32LeU | I64LeU => Some("<=u"),
            I32GtU | I64GtU => Some(">u"),
            I32GeU | I64GeU => Some(">=u"),
            _ => None,
        };
        if let Some(sym) = infix {
            let rhs = self.pop_expr();
            let lhs = self.pop_expr();
            let expr = FoldedExpr {
                text: format!("({} {sym} {})", lhs.text, rhs.text),
                reads_locals: lhs.reads_locals.union(rhs.reads_locals),
                reads_globals: lhs.reads_globals.union(rhs.reads_globals),
                depth: lhs.depth.max(rhs.depth).saturating_add(1),
            };
            return Some(self.push_or_materialize(expr, true));
        }
        // Unary and named binary ops (trapping div/rem/trunc always materialized).
        let (name, arity, pure): (&str, usize, bool) = match op {
            I32Eqz | I64Eqz => {
                let arg = self.pop_expr();
                let expr = FoldedExpr {
                    text: format!("({} == 0)", arg.text),
                    reads_locals: arg.reads_locals,
                    reads_globals: arg.reads_globals,
                    depth: arg.depth.saturating_add(1),
                };
                return Some(self.push_or_materialize(expr, true));
            }
            I32DivS => ("i32_div_s", 2, false),
            I32DivU => ("i32_div_u", 2, false),
            I32RemS => ("i32_rem_s", 2, false),
            I32RemU => ("i32_rem_u", 2, false),
            I64DivS => ("i64_div_s", 2, false),
            I64DivU => ("i64_div_u", 2, false),
            I64RemS => ("i64_rem_s", 2, false),
            I64RemU => ("i64_rem_u", 2, false),
            F32Div => ("f32_div", 2, true),
            F64Div => ("f64_div", 2, true),
            I32Rotl => ("i32_rotl", 2, true),
            I32Rotr => ("i32_rotr", 2, true),
            I64Rotl => ("i64_rotl", 2, true),
            I64Rotr => ("i64_rotr", 2, true),
            F32Min => ("f32_min", 2, true),
            F32Max => ("f32_max", 2, true),
            F32Copysign => ("f32_copysign", 2, true),
            F64Min => ("f64_min", 2, true),
            F64Max => ("f64_max", 2, true),
            F64Copysign => ("f64_copysign", 2, true),
            I32Clz => ("i32_clz", 1, true),
            I32Ctz => ("i32_ctz", 1, true),
            I32Popcnt => ("i32_popcnt", 1, true),
            I32WrapI64 => ("i32_wrap_i64", 1, true),
            I32Extend8S => ("i32_extend8_s", 1, true),
            I32Extend16S => ("i32_extend16_s", 1, true),
            I64Clz => ("i64_clz", 1, true),
            I64Ctz => ("i64_ctz", 1, true),
            I64Popcnt => ("i64_popcnt", 1, true),
            I64ExtendI32S => ("i64_extend_i32_s", 1, true),
            I64ExtendI32U => ("i64_extend_i32_u", 1, true),
            I64Extend8S => ("i64_extend8_s", 1, true),
            I64Extend16S => ("i64_extend16_s", 1, true),
            I64Extend32S => ("i64_extend32_s", 1, true),
            F32Abs => ("f32_abs", 1, true),
            F32Neg => ("f32_neg", 1, true),
            F32Ceil => ("f32_ceil", 1, true),
            F32Floor => ("f32_floor", 1, true),
            F32Trunc => ("f32_trunc", 1, true),
            F32Nearest => ("f32_nearest", 1, true),
            F32Sqrt => ("f32_sqrt", 1, true),
            F64Abs => ("f64_abs", 1, true),
            F64Neg => ("f64_neg", 1, true),
            F64Ceil => ("f64_ceil", 1, true),
            F64Floor => ("f64_floor", 1, true),
            F64Trunc => ("f64_trunc", 1, true),
            F64Nearest => ("f64_nearest", 1, true),
            F64Sqrt => ("f64_sqrt", 1, true),
            I32TruncF32S => ("i32_trunc_f32_s", 1, false),
            I32TruncF32U => ("i32_trunc_f32_u", 1, false),
            I32TruncF64S => ("i32_trunc_f64_s", 1, false),
            I32TruncF64U => ("i32_trunc_f64_u", 1, false),
            I64TruncF32S => ("i64_trunc_f32_s", 1, false),
            I64TruncF32U => ("i64_trunc_f32_u", 1, false),
            I64TruncF64S => ("i64_trunc_f64_s", 1, false),
            I64TruncF64U => ("i64_trunc_f64_u", 1, false),
            I32TruncSatF32S => ("i32_trunc_sat_f32_s", 1, true),
            I32TruncSatF32U => ("i32_trunc_sat_f32_u", 1, true),
            I32TruncSatF64S => ("i32_trunc_sat_f64_s", 1, true),
            I32TruncSatF64U => ("i32_trunc_sat_f64_u", 1, true),
            I64TruncSatF32S => ("i64_trunc_sat_f32_s", 1, true),
            I64TruncSatF32U => ("i64_trunc_sat_f32_u", 1, true),
            I64TruncSatF64S => ("i64_trunc_sat_f64_s", 1, true),
            I64TruncSatF64U => ("i64_trunc_sat_f64_u", 1, true),
            F32ConvertI32S => ("f32_convert_i32_s", 1, true),
            F32ConvertI32U => ("f32_convert_i32_u", 1, true),
            F32ConvertI64S => ("f32_convert_i64_s", 1, true),
            F32ConvertI64U => ("f32_convert_i64_u", 1, true),
            F64ConvertI32S => ("f64_convert_i32_s", 1, true),
            F64ConvertI32U => ("f64_convert_i32_u", 1, true),
            F64ConvertI64S => ("f64_convert_i64_s", 1, true),
            F64ConvertI64U => ("f64_convert_i64_u", 1, true),
            F32DemoteF64 => ("f32_demote_f64", 1, true),
            F64PromoteF32 => ("f64_promote_f32", 1, true),
            I32ReinterpretF32 => ("i32_reinterpret_f32", 1, true),
            I64ReinterpretF64 => ("i64_reinterpret_f64", 1, true),
            F32ReinterpretI32 => ("f32_reinterpret_i32", 1, true),
            F64ReinterpretI64 => ("f64_reinterpret_i64", 1, true),
            _ => return None,
        };
        let expr = if arity == 1 {
            let arg = self.pop_expr();
            FoldedExpr {
                text: format!("{name}({})", arg.text),
                reads_locals: arg.reads_locals,
                reads_globals: arg.reads_globals,
                depth: arg.depth.saturating_add(1),
            }
        } else {
            let rhs = self.pop_expr();
            let lhs = self.pop_expr();
            FoldedExpr {
                text: format!("{name}({}, {})", lhs.text, rhs.text),
                reads_locals: lhs.reads_locals.union(rhs.reads_locals),
                reads_globals: lhs.reads_globals.union(rhs.reads_globals),
                depth: lhs.depth.max(rhs.depth).saturating_add(1),
            }
        };
        Some(self.push_or_materialize(expr, pure))
    }

    fn target(&self, depth: u32) -> Result<&Frame> {
        self.frames
            .iter()
            .rev()
            .nth(depth as usize)
            .context("validated branch target is missing")
    }

    fn transfer(&self, depth: u32) -> Result<String> {
        let target = self.target(depth)?;
        Ok(match target.kind {
            Kind::Function => self.return_values(),
            Kind::Loop => format!("continue_at({});", target.label()),
            Kind::Block | Kind::If => format!("break_to({});", target.label()),
        })
    }

    fn return_values(&self) -> String {
        format!("return_values({});", self.results)
    }
}

fn block_arity(ty: BlockType, resources: &impl WasmModuleResources) -> Result<(usize, usize)> {
    Ok(match ty {
        BlockType::Empty => (0, 0),
        BlockType::Type(_) => (0, 1),
        BlockType::FuncType(index) => {
            let ty = indexed_type(resources, index)?;
            (ty.params().len(), ty.results().len())
        }
    })
}

fn indexed_type(resources: &impl WasmModuleResources, index: u32) -> Result<&FuncType> {
    Ok(resources
        .sub_type_at(index)
        .context("validated function type is missing")?
        .unwrap_func())
}

fn function_type(resources: &impl WasmModuleResources, index: u32) -> Result<&FuncType> {
    let id = resources
        .type_id_of_function(index)
        .context("validated function type is missing")?;
    Ok(resources.sub_type_at_id(id).unwrap_func())
}

fn plain_memarg(memarg: &MemArg) -> Option<(u32, u64)> {
    match memarg {
        MemArg {
            target: MemArgTarget::Memory(memory),
            ordering: None,
            offset,
            ..
        } => Some((*memory, *offset)),
        _ => None,
    }
}

fn format_i32_const(value: i32) -> String {
    if (-16..=255).contains(&value) {
        value.to_string()
    } else {
        format!("0x{:x}", value as u32)
    }
}

fn format_i64_const(value: i64) -> String {
    if (-16..=255).contains(&value) {
        format!("{value}LL")
    } else {
        format!("0x{:x}ULL", value as u64)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::Profile;
    use crate::wasm::visit_pseudocode;

    #[test]
    fn v4_folds_stack_expressions_while_v3_keeps_raw_stack_listing() {
        // Function (i32, i32) -> i32:
        //   local.get 0; i32.const 4; i32.add; local.set 1;
        //   local.get 1; local.get 0; i32.eq; if (empty) { local.get 1; return; }
        //   local.get 1; end
        let mut body: Vec<u8> = vec![
            0, // 0 local groups
            0x20, 0, // local.get 0
            0x41, 4,    // i32.const 4
            0x6a, // i32.add
            0x21, 1, // local.set 1
            0x20, 1, // local.get 1
            0x20, 0,    // local.get 0
            0x46, // i32.eq
            0x04, 0x40, // if (empty)
            0x20, 1,    // local.get 1
            0x0f, // return
            0x0b, // end if
            0x20, 1,    // local.get 1
            0x0b, // end fn
        ];
        let mut code_sec = vec![1u8, body.len() as u8];
        code_sec.append(&mut body);
        let mut module = vec![
            0,
            97,
            115,
            109,
            1,
            0,
            0,
            0, // magic + version
            1,
            7,
            1,
            0x60,
            2,
            0x7f,
            0x7f,
            1,
            0x7f, // type 0: (i32, i32) -> i32
            3,
            2,
            1,
            0, // func 0 -> type 0
            10,
            code_sec.len() as u8,
        ];
        module.extend_from_slice(&code_sec);

        let collect = |profile: Profile| {
            let mut lines = Vec::new();
            let summary = visit_pseudocode(Path::new("fold.wasm"), &module, 0, profile, |line| {
                lines.push(line);
                Ok(())
            })
            .unwrap();
            assert_eq!(summary.unmodeled_operator_count, 0);
            lines
        };
        let v4 = collect(Profile::V4);
        let v3 = collect(Profile::V3);
        assert_eq!(v4.len(), v3.len());
        let v4_texts: Vec<&str> = v4.iter().map(|l| l.text.as_str()).collect();
        assert!(
            v4_texts.contains(&"local[1] = (local[0] + 4);"),
            "{v4_texts:?}"
        );
        assert!(
            v4_texts.contains(&"if ((local[1] == local[0])) { // L7"),
            "{v4_texts:?}"
        );
        assert!(v4_texts.contains(&"return local[1];"), "{v4_texts:?}");
        // V3 stays untouched.
        assert_eq!(v3[0].text, "push(local[0]);");
        assert_eq!(v3[2].text, "replace(2, i32_add(top(1), top(0)));");
    }
}
