// Changed in the AlpaGit/zword fork; see "About this fork" in README.md.
//! Types inferred from use (semantic profiles with
//! `PassSet::INFERRED_TYPES`, the twin at id offset 0x2000000 over the
//! readable-text layer; docs/pseudocode-semantics.md "Inferred types").
//!
//! The analysis half of the layer: which variables and parameters the text
//! can declare narrower than their width, as `bool`, or as a pointer,
//! without changing a value. The printing half is `emit_text_inferred.rs`.
//!
//! - **Narrow integers.** A variable (or parameter) whose every printed read
//!   is a cut to its low N bits or fewer (N of 8, 16 or 32, below its
//!   width) is declared `uintN_t`. C converts what is assigned to it modulo
//!   2^N, which keeps exactly the bits the reads take; a read of N bits is
//!   then the variable itself.
//! - **Booleans.** A variable every assignment of which is 0 or 1 (a
//!   comparison, a one-bit value, a constant 0 or 1, an unsigned extension
//!   or cut of one of those, a join of them), and which is read only by
//!   comparisons, cuts, unsigned extensions, stores and returns, is declared
//!   `bool`. C converts 0 and 1 to `bool` and back unchanged.
//! - **Signed 32-bit variables.** A 32-bit variable whose 32-bit reads are
//!   signed comparisons and sign extensions (at least one), equalities with
//!   a constant, 32-bit stores and cuts is declared `int32_t`; those reads
//!   take the same 32 bits without an `(int32_t)` cast.
//! - **Pointers.** A 64-bit variable or header parameter joined and
//!   stepped with others into a group is declared `uintN_t *` for the N
//!   that saves the most casts, when that is more than it costs: an access
//!   of N bits at the pointer or a step of whole elements saves its cast
//!   (`*p`, `p[k]`); a step of whole elements is printed in elements (C
//!   scales it by the element's size, so every address is the same byte
//!   address); a read as an integer costs a cast (`(uint64_t)p`), as does
//!   an access at a step that is no whole number of elements and an
//!   assignment that is not a load of the pointer (`*(uintN_t **)address`),
//!   a step or join of the group, or 0. A call argument and an equality
//!   with 0 take the pointer as it is.
//!
//! - **Frame slots and globals** (`Pass::named_memory`): a frame slot
//!   accessed at one offset and width, stored before every load, in a frame
//!   whose addresses are only accessed, stepped or let go of as whole
//!   objects, is `local_<offset>`; a constant address no symbol names,
//!   accessed at one width, is `extern uintN_t g_<address>`.
//!
//! Every type the layer gives is inferred; the reply's `library_types`
//! metadata lists each with its evidence (`inferred_from_use`). A variable
//! that a library type already types keeps its type.

use std::collections::BTreeMap;

use crate::fast_hash::{FastHashMap as HashMap, FastHashSet as HashSet};

use super::calls::CallTable;
use super::emit::{self, Node, Tree, VarIx};
use super::hir::{Class, Function, Op, Pred, Target, Terminator, ValueId, VarId};
use crate::ir::BinaryOp;
pub use propagated::{PropagateInputs, STRING_TYPE, is_string_constant, string_choice};
pub use structs::{StructDef, StructField};

/// A declaration the layer infers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decl {
    /// `uintN_t`, narrower than the value.
    Uint(u16),
    /// `bool`, for a value that is only ever 0 or 1.
    Bool,
    /// `uintN_t *`: a pointer every access through which reads or writes N
    /// bits.
    Pointer(u16),
    /// `int32_t`: a 32-bit value read as a signed number.
    Int32,
    /// `int64_t`: a 64-bit value read as a signed number (the cast-types
    /// layer).
    Int64,
    /// `struct s_<entry>_<n> *`: a pointer to the structure of this index
    /// (`Inferred::structs`, the struct-types layer).
    Struct(u16),
    /// `const char *`: a variable given only strings and read only as a
    /// pointer (the propagated-types layer).
    String,
}

impl Decl {
    pub fn spelling(self) -> String {
        match self {
            Decl::Uint(bits) => format!("uint{bits}_t"),
            Decl::Bool => "bool".to_owned(),
            Decl::Pointer(bits) => format!("uint{bits}_t *"),
            Decl::Int32 => "int32_t".to_owned(),
            Decl::Int64 => "int64_t".to_owned(),
            // Spelled by `Inferred::spelling`, which knows the name.
            Decl::Struct(index) => format!("struct s_{index} *"),
            Decl::String => STRING_TYPE.to_owned(),
        }
    }

    /// What the reply's metadata says the type rests on.
    pub fn evidence(self) -> &'static str {
        match self {
            Decl::Uint(_) => "every read takes only these low bits",
            Decl::Bool => "every value given is 0 or 1",
            Decl::Pointer(_) => "every access through it is of this width",
            Decl::Int32 | Decl::Int64 => "its reads are signed comparisons and sign extensions",
            Decl::Struct(_) => "every access is a field at a constant offset",
            Decl::String => "every value given is a string and every read a pointer",
        }
    }
}

/// How far a pointer step goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// A constant number of elements (negative for a step back).
    Elements(i64),
    /// A byte pointer plus an integer value.
    Bytes(ValueId),
    /// A pointer plus an index scaled by exactly the size of its elements
    /// (the array-types layer): the value is the index, `p[i]`, `p + i`.
    Index(ValueId),
}

/// A fixed-address array of structures recovered by the field-types layer
/// (`extern struct s_<entry>_<n> <name>[];`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalStructArray {
    /// Start address of element 0.
    pub base: u64,
    /// Symbol name when the image gives one; otherwise `g_<base>`.
    pub name: Option<String>,
    /// Index of the element structure in `Inferred::structs`.
    pub structure: usize,
}

impl GlobalStructArray {
    pub fn display_name(&self) -> String {
        match &self.name {
            Some(name) => name.clone(),
            None => format!("g_{:x}", self.base),
        }
    }
}

/// How an address expression indexes a [`GlobalStructArray`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructArrayRef {
    /// Index in `Inferred::struct_arrays`.
    pub array: usize,
    /// Element index expression printed inside `[...]`.
    pub index: ValueId,
    /// Byte offset inside the element (`0` for element base or a field offset).
    pub offset: u64,
    /// When true, `offset` names a field of the element structure
    /// (`arr[i].field_k` on deref, `&arr[i].field_k` as an address).
    /// When false, `offset == 0` and this is the element address (`&arr[i]`).
    pub field: bool,
}

/// A recovered local structure in the function's frame (field-types layer,
/// `struct s_<entry>_<n> local_<hex>;`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackStruct {
    /// Negative byte offset from the entry stack pointer.
    pub offset: i64,
    /// Index of the structure definition in `Inferred::structs`.
    pub structure: usize,
}

impl StackStruct {
    pub fn name(&self) -> String {
        format!("local_{:x}", self.offset.unsigned_abs())
    }
}

/// Layer switches and callbacks for [`infer`].
pub struct InferOptions<'a> {
    pub pointers: bool,
    pub frame: Option<FrameInputs<'a>>,
    pub exact: bool,
    pub structs: Option<u64>,
    pub propagate: Option<PropagateInputs<'a>>,
    pub arrays: bool,
    pub casts: bool,
    pub fields: bool,
}

/// What the layer infers for one function's tree.
#[derive(Debug, Clone, Default)]
pub struct Inferred {
    /// The inferred declaration of each variable of the tree, by index.
    pub vars: Vec<Option<Decl>>,
    /// The inferred declaration of each parameter, by its register.
    pub params: HashMap<VarId, Decl>,
    /// Arithmetic on a typed pointer, printed in its elements: the value,
    /// the pointer it steps from, and the step.
    pub steps: HashMap<ValueId, (ValueId, Step)>,
    /// Loads of the value of a typed pointer variable, with the width of
    /// the pointer's elements (`*(uintN_t **)address`).
    pub pointer_loads: HashMap<ValueId, u16>,
    /// The frame slots and globals the text names (`local_28`, `g_6b094`).
    pub named: Vec<Named>,
    /// Symbol names for named scalar globals when the image provides one
    /// (the field-types layer, keyed by index in `named`).
    pub named_symbols: HashMap<usize, String>,
    /// The address values of their accesses, with the slot.
    pub named_at: HashMap<ValueId, usize>,
    /// The exact-casts layer: accesses of a frame slot reused at several
    /// widths, by address value and width, with the slot (`local_28_32`).
    pub split_at: HashMap<(ValueId, u16), usize>,
    /// Address values of slots passed to a call (`&local_20`).
    pub taken: HashSet<ValueId>,
    /// Whether naming the frame rests on the assumption that a callee
    /// given a frame address touches only the object there.
    pub escapes_assumed: bool,
    /// The structures the struct-types layer declares (`struct_types`).
    pub structs: Vec<StructDef>,
    /// The address values of their field accesses: the pointer the field
    /// is relative to, the structure and the field's offset.
    pub fields: HashMap<ValueId, (ValueId, usize, u64)>,
    /// The field-types layer: values printed as `&base->field_<offset>`,
    /// either a field-address variable (`uint32_t *v3 = &v2->field_18;`) or
    /// an inline field address passed to a call (`f(&p->field_18)`).
    pub field_addrs: HashMap<ValueId, (ValueId, usize, u64)>,
    /// The field-types layer: fixed-address arrays of structures.
    pub struct_arrays: Vec<GlobalStructArray>,
    /// The field-types layer: addresses indexing a [`GlobalStructArray`].
    pub struct_array_at: HashMap<ValueId, StructArrayRef>,
    /// The field-types layer: single-definition scaled index variables whose
    /// RHS (`idx << k` or `idx * S`) prints unscaled (`idx`) because every
    /// printed use indexes one [`GlobalStructArray`].
    pub unscaled_vars: HashMap<ValueId, ValueId>,
    /// The field-types layer: local stack structures whose addresses escape.
    pub stack_structs: Vec<StackStruct>,
    /// The field-types layer: frame address values printed as `&local_<hex>`.
    pub stack_struct_addrs: HashMap<ValueId, usize>,
    /// The field-types layer: frame address values accessing a field of a
    /// local stack structure (`(stack_struct_index, relative_byte_offset)`).
    pub stack_struct_fields: HashMap<ValueId, (usize, u64)>,
    /// The propagated-types layer: the declared types of named slots and
    /// globals that hold only strings or values of one library type, by
    /// slot.
    pub named_types: HashMap<usize, String>,
    /// The array-types layer: loads of a typed pointer's value from a
    /// named global only ever so loaded, which is declared that pointer
    /// (`extern uint16_t *g_6b094;`) and printed by its name.
    pub named_pointers: HashSet<ValueId>,
    /// The array-types layer: arrays at fixed addresses no symbol names,
    /// each with the width of its elements (`extern uint64_t g_78bda0[];`).
    pub global_arrays: Vec<(u64, u16)>,
    /// The address values of their accesses: the array and the index
    /// (`g_78bda0[i]` for the 64 bits at `0x78bda0 + i * 8`).
    pub array_at: HashMap<ValueId, (usize, ValueId)>,
    /// The cast-types layer: named slots and globals that hold only one
    /// inferred pointer type, declared with it, by slot.
    pub named_decls: HashMap<usize, Decl>,
}

impl Inferred {
    pub fn var(&self, var: VarIx) -> Option<Decl> {
        self.vars.get(var as usize).copied().flatten()
    }

    pub fn param(&self, var: VarId) -> Option<Decl> {
        self.params.get(&var).copied()
    }

    /// The named slot or global an access of `bits` at `address` reads or
    /// writes, with its index.
    pub fn named_access(&self, address: ValueId, bits: u16) -> Option<(usize, &Named)> {
        if let Some(&index) = self.split_at.get(&(address, bits)) {
            return Some((index, self.named.get(index)?));
        }
        let &index = self.named_at.get(&address)?;
        let named = self.named.get(index)?;
        (named.bits == bits).then_some((index, named))
    }

    /// The slot whose address `address` is, when it is passed to a call.
    pub fn taken_slot(&self, address: ValueId) -> Option<(usize, &Named)> {
        if !self.taken.contains(&address) {
            return None;
        }
        let &index = self.named_at.get(&address)?;
        Some((index, self.named.get(index)?))
    }

    /// The pointer step `id` is, if any.
    pub fn step(&self, id: ValueId) -> Option<(ValueId, Step)> {
        self.steps.get(&id).copied()
    }

    /// The type a named slot or global is declared with.
    pub fn named_spelling(&self, index: usize) -> String {
        match self.named_types.get(&index) {
            Some(ty) => ty.clone(),
            None => self.named[index].spelling(),
        }
    }

    /// The printed identifier of a named slot or global: its symbol name
    /// when the image provides one (field-types layer), else `local_<hex>`
    /// or `g_<hex>`.
    pub fn named_name(&self, index: usize) -> String {
        match self.named_symbols.get(&index) {
            Some(name) => name.clone(),
            None => self.named[index].name(),
        }
    }

    /// The global struct-array field accessed at `address` with `bits`.
    pub fn struct_array_field(
        &self,
        address: ValueId,
        bits: u16,
    ) -> Option<(StructArrayRef, &GlobalStructArray, StructField)> {
        let entry = *self.struct_array_at.get(&address)?;
        if !entry.field {
            return None;
        }
        let array = self.struct_arrays.get(entry.array)?;
        let structure = self.structs.get(array.structure)?;
        let field = structure
            .fields
            .iter()
            .copied()
            .find(|f| f.offset == entry.offset && f.bits == bits)?;
        Some((entry, array, field))
    }

    /// The global struct-array element or field whose address `id` computes.
    pub fn struct_array_addr(
        &self,
        id: ValueId,
    ) -> Option<(StructArrayRef, &GlobalStructArray, Option<StructField>)> {
        let entry = *self.struct_array_at.get(&id)?;
        let array = self.struct_arrays.get(entry.array)?;
        let field = if entry.field {
            let structure = self.structs.get(array.structure)?;
            Some(
                structure
                    .fields
                    .iter()
                    .copied()
                    .find(|f| f.offset == entry.offset)?,
            )
        } else {
            None
        };
        Some((entry, array, field))
    }

    /// The unscaled index expression of a single-def scaled index variable.
    pub fn unscaled_var(&self, id: ValueId) -> Option<ValueId> {
        self.unscaled_vars.get(&id).copied()
    }

    /// The local stack structure field accessed at `address` with `bits`.
    pub fn stack_struct_field(
        &self,
        address: ValueId,
        bits: u16,
    ) -> Option<(usize, StackStruct, StructField)> {
        let &(ss_idx, rel) = self.stack_struct_fields.get(&address)?;
        let ss = *self.stack_structs.get(ss_idx)?;
        let structure = self.structs.get(ss.structure)?;
        let field = structure
            .fields
            .iter()
            .copied()
            .find(|f| f.offset == rel && f.bits == bits)?;
        Some((ss_idx, ss, field))
    }

    /// The local stack structure whose address `id` computes (`&local_<hex>`).
    pub fn stack_struct_addr(&self, id: ValueId) -> Option<(usize, StackStruct)> {
        let &ss_idx = self.stack_struct_addrs.get(&id)?;
        Some((ss_idx, *self.stack_structs.get(ss_idx)?))
    }
}

/// Who reads a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum User {
    Value(ValueId),
    /// A terminator (by its block), a switch, a register set for a call
    /// (`u32::MAX`), or anything else that prints the value as it is.
    Whole(u32),
    /// A call that passes the value as an argument.
    Argument,
}

/// Steps of the 0-or-1 search per variable.
const MAX_BOOL_STEPS: usize = 64;

struct Pass<'a> {
    function: &'a Function,
    tree: &'a Tree,
    users: HashMap<ValueId, Vec<User>>,
    /// The readers the text prints: `users` without the operands the HIR
    /// keeps for state the text does not show (a call's or a return's
    /// stack pointer and preserved registers).
    printed: HashMap<ValueId, Vec<User>>,
    /// The exact-casts layer: a narrow declaration reads only the readers
    /// the text prints.
    exact: bool,
    /// The array-types layer: a step by an index scaled by the element
    /// size is a whole number of elements.
    arrays: bool,
    /// The cast-types layer: a signed variable may also be compared for
    /// equality with another value of its width.
    casts: bool,
    /// The field-types layer: a constant the image names as an address is
    /// no step, and structure pointers step by their size.
    fields: bool,
    /// The constants the text prints as what they point at, and the data
    /// addresses the names layer found.
    constants: &'a super::literals::Constants,
}

/// A variable or a parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Owner {
    Var(VarIx),
    Param(VarId),
}

/// What one variable or parameter says about its pointer type.
#[derive(Debug, Default, Clone)]
struct Evidence {
    /// Its accesses at the pointer itself: their widths (bits).
    accesses: Vec<(u16, Stepped)>,
    /// Steps printed in place, with the widths of the accesses at them.
    steps: Vec<(Stepped, Vec<u16>)>,
    /// Reads printed as an integer, with a cast, if it is typed.
    casts: usize,
    /// A use or assignment the text could not print typed.
    refused: bool,
}

/// Infer the declarations of `tree`. `typed(var)` says whether a library
/// type already types a variable; `refinable(var)` says whether a variable's
/// library type is an untyped or byte pointer (`char *`, `void *`) that the
/// field-types layer may refine into a structure pointer when every field is
/// wider than a byte; `typed_param(register)` whether a register's entry
/// value cannot take a type: a library type types it, or the header does not
/// declare it as a parameter (any other entry value is the register
/// `include/zword.h` declares, whatever the text says).
pub fn infer(
    function: &Function,
    calls: &CallTable,
    tree: &Tree,
    typed: impl Fn(VarIx) -> bool,
    refinable: impl Fn(VarIx) -> bool,
    typed_param: impl Fn(VarId) -> bool,
    options: InferOptions<'_>,
) -> Inferred {
    let InferOptions {
        pointers,
        frame,
        exact,
        structs,
        propagate,
        arrays,
        casts,
        fields,
    } = options;
    let mut pass = Pass {
        function,
        tree,
        users: HashMap::default(),
        printed: HashMap::default(),
        exact,
        arrays,
        casts,
        fields,
        constants: &calls.constants,
    };
    pass.index(calls);
    let mut members: Vec<Vec<ValueId>> = vec![Vec::new(); tree.vars.len()];
    for (id, _) in function.values.iter().enumerate() {
        if let Some(var) = tree.var(id as ValueId)
            && let Some(slot) = members.get_mut(var as usize)
        {
            slot.push(id as ValueId);
        }
    }
    let var_defs: Vec<u32> = members.iter().map(|values| values.len() as u32).collect();
    let mut vars: Vec<Option<Decl>> = members
        .iter()
        .enumerate()
        .map(|(var, values)| {
            let info = tree.vars[var];
            if info.class != Class::Int || values.is_empty() || typed(var as VarIx) {
                return None;
            }
            if info.bits > 1 && pass.boolean(var as VarIx, values) {
                return Some(Decl::Bool);
            }
            pass.narrow(info.bits, values, Some(var as VarIx))
                .map(Decl::Uint)
        })
        .collect();
    // Signed 32-bit variables, among the 32-bit ones.
    for (var, values) in members.iter().enumerate() {
        let info = tree.vars[var];
        let width = match vars[var] {
            Some(Decl::Uint(32)) => 32,
            None if info.class == Class::Int && info.bits == 32 && !typed(var as VarIx) => 32,
            _ => continue,
        };
        if width == 32 && !values.is_empty() && pass.signed(var as VarIx, values, 32) {
            vars[var] = Some(Decl::Int32);
        }
    }
    // The cast-types layer: signed 64-bit variables, among the 64-bit ones
    // no rule above typed, by the same rule.
    if casts {
        for (var, values) in members.iter().enumerate() {
            let info = tree.vars[var];
            if vars[var].is_none()
                && info.class == Class::Int
                && info.bits == 64
                && !typed(var as VarIx)
                && !values.is_empty()
                && pass.signed(var as VarIx, values, 64)
            {
                vars[var] = Some(Decl::Int64);
            }
        }
    }
    let mut entry: Vec<(VarId, Vec<ValueId>)> = Vec::new();
    for (id, value) in function.values.iter().enumerate() {
        if let Op::LiveIn(var) = value.op
            && value.class == Class::Int
        {
            match entry.iter_mut().find(|(register, _)| *register == var) {
                Some((_, values)) => values.push(id as ValueId),
                None => entry.push((var, vec![id as ValueId])),
            }
        }
    }
    let mut inferred = Inferred::default();
    for (var, values) in &entry {
        if typed_param(*var) {
            continue;
        }
        let bits = function.value(values[0]).bits;
        if values.iter().any(|&id| function.value(id).bits != bits) {
            continue;
        }
        if let Some(width) = pass.narrow(bits, values, None) {
            inferred.params.insert(*var, Decl::Uint(width));
        }
    }
    // Pointers, among the variables and parameters no rule above typed.
    // Under the field-types layer, generic/byte pointers from library types
    // (`char *`, `void *`) also enter struct recovery so non-byte field
    // layouts refine them; any that do not become structures are dropped
    // before the plain pointer rule so their library type stays untouched.
    let mut nodes: Vec<(Owner, Vec<ValueId>)> = Vec::new();
    let mut refined: Vec<bool> = Vec::new();
    for (var, values) in members.into_iter().enumerate() {
        let info = tree.vars[var];
        if info.class == Class::Int && info.bits == 64 && vars[var].is_none() && !values.is_empty()
        {
            let is_typed = typed(var as VarIx);
            if !is_typed {
                nodes.push((Owner::Var(var as VarIx), values));
                refined.push(false);
            } else if fields && structs.is_some() && refinable(var as VarIx) {
                nodes.push((Owner::Var(var as VarIx), values));
                refined.push(true);
            }
        }
    }
    for (register, values) in entry {
        if !inferred.params.contains_key(&register)
            && !typed_param(register)
            && values.iter().all(|&id| function.value(id).bits == 64)
        {
            nodes.push((Owner::Param(register), values));
            refined.push(false);
        }
    }
    if !pointers {
        nodes.clear();
        refined.clear();
    }
    let sp = (0..function.vars.len())
        .filter_map(|index| VarId::try_from(index).ok())
        .find(|&var| matches!(function.var_name(var).as_str(), "rsp" | "sp" | "esp"));
    // Pointers to structures (struct-types layer), before the pointer rule,
    // which then skips them. `structs` is the function's entry address,
    // which names them.
    if let Some(entry) = structs {
        let typed = pass.structs(&nodes, &refined, entry, sp, &mut inferred);
        for &(owner, decl) in &typed {
            match owner {
                Owner::Var(var) => vars[var as usize] = Some(decl),
                Owner::Param(register) => {
                    inferred.params.insert(register, decl);
                }
            }
        }
        let mut keep = refined.into_iter();
        nodes.retain(|(owner, _)| {
            let is_refined = keep.next().unwrap_or(false);
            !is_refined && !typed.iter().any(|(typed, _)| typed == owner)
        });
    }
    for (owner, bits) in pass.pointers(calls, &nodes, &mut inferred) {
        match owner {
            Owner::Var(var) => vars[var as usize] = Some(Decl::Pointer(bits)),
            Owner::Param(register) => {
                inferred.params.insert(register, Decl::Pointer(bits));
            }
        }
    }
    inferred.vars = vars;
    if fields && let Some(entry) = structs {
        pass.nested_field_structs(entry, &typed, &mut inferred);
        pass.typed_pointer_fields(&typed, &mut inferred);
    }
    if pointers {
        pass.named_memory(calls, sp, frame.as_ref(), exact, structs, &mut inferred);
    }
    // The propagated-types layer, over what the rules above decided.
    if let Some(inputs) = propagate {
        pass.propagate(calls, &inputs, &typed, &mut inferred);
    }
    if arrays {
        pass.pointer_globals(&mut inferred);
        pass.global_arrays(calls, &mut inferred);
    }
    if fields
        && arrays
        && let Some(entry) = structs
    {
        pass.global_struct_arrays(calls, entry, &typed, &var_defs, &mut inferred);
    }
    if casts && pointers {
        pass.pointer_slots(&mut inferred);
    }
    inferred
}

#[path = "struct_types.rs"]
mod structs;

#[path = "propagated_types.rs"]
mod propagated;

#[path = "cast_slots.rs"]
mod cast_slots;

/// Union-find root.
fn find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

impl Pass<'_> {
    fn index(&mut self, calls: &CallTable) {
        let function = self.function;
        let push = |users: &mut HashMap<ValueId, Vec<User>>, operand: ValueId, user: User| {
            let list = users.entry(operand).or_default();
            if !list.contains(&user) {
                list.push(user);
            }
        };
        let mut operands = Vec::new();
        for (index, block) in function.blocks.iter().enumerate() {
            for &id in block.phis.iter().chain(&block.body) {
                let value = function.value(id);
                value
                    .op
                    .for_each_operand(|operand| push(&mut self.users, operand, User::Value(id)));
                if let Op::Phi { inputs, .. } = &value.op {
                    for &(_, input) in inputs.iter() {
                        push(&mut self.users, input, User::Value(id));
                        push(&mut self.printed, input, User::Value(id));
                    }
                } else {
                    emit::printed_operands(function, calls, id, &mut operands);
                    for &operand in &operands {
                        push(&mut self.users, operand, User::Value(id));
                        push(&mut self.printed, operand, User::Value(id));
                    }
                }
            }
            // A tail call's arguments are arguments; anything else a
            // terminator reads it reads whole.
            let tail = match &block.term {
                Terminator::TailCall { site, .. } => Some((
                    calls.of_block(index as u32),
                    match site.target {
                        Target::Indirect { value } => Some(value),
                        Target::Direct { .. } => None,
                    },
                )),
                _ => None,
            };
            match tail {
                Some((call, target)) => {
                    if let Some(call) = call {
                        for arg in &call.args {
                            push(&mut self.users, arg.value, User::Argument);
                            push(&mut self.printed, arg.value, User::Argument);
                        }
                    }
                    if let Some(target) = target {
                        push(&mut self.users, target, User::Whole(index as u32));
                        push(&mut self.printed, target, User::Whole(index as u32));
                    }
                    let args: Vec<ValueId> = call
                        .map(|call| call.args.iter().map(|arg| arg.value).collect())
                        .unwrap_or_default();
                    block.term.for_each_operand(|operand| {
                        if !args.contains(&operand) {
                            push(&mut self.users, operand, User::Whole(index as u32));
                        }
                    });
                }
                None => {
                    block.term.for_each_operand(|operand| {
                        push(&mut self.users, operand, User::Whole(index as u32))
                    });
                    emit::terminator_operands(function, calls, index as u32, &mut operands);
                    for &operand in &operands {
                        push(&mut self.users, operand, User::Whole(index as u32));
                        push(&mut self.printed, operand, User::Whole(index as u32));
                    }
                }
            }
        }
        // A call whose arguments are hidden still passes them whole; a
        // register set for a call is no argument.
        for call in &calls.calls {
            for arg in &call.args {
                push(&mut self.users, arg.value, User::Argument);
                push(&mut self.printed, arg.value, User::Argument);
            }
            if let Some(arg) = call.carried {
                push(&mut self.users, arg.value, User::Whole(u32::MAX));
                push(&mut self.printed, arg.value, User::Whole(u32::MAX));
            }
        }
        let mut sels = Vec::new();
        switch_selectors(&self.tree.nodes, &mut sels);
        for sel in sels {
            push(&mut self.users, sel, User::Whole(u32::MAX));
            push(&mut self.printed, sel, User::Whole(u32::MAX));
        }
    }

    fn users(&self, id: ValueId) -> &[User] {
        self.users.get(&id).map_or(&[][..], Vec::as_slice)
    }

    /// The width every read of `values` (the members of `var`, or a
    /// parameter's entry values) cuts them to, when it is a standard width
    /// below `bits`.
    fn narrow(&self, bits: u16, values: &[ValueId], var: Option<VarIx>) -> Option<u16> {
        if !matches!(bits, 16 | 32 | 64) {
            return None;
        }
        let mut widest = 0u16;
        for &member in values {
            let users = if self.exact {
                self.printed.get(&member).map_or(&[][..], Vec::as_slice)
            } else {
                self.users(member)
            };
            for &user in users {
                let User::Value(reader) = user else {
                    return None;
                };
                let value = self.function.value(reader);
                match value.op {
                    // A join into the variable itself.
                    Op::Phi { .. } if var.is_some() && self.tree.var(reader) == var => {}
                    // The exact-casts layer: a join the text gives no
                    // variable is never printed.
                    Op::Phi { .. } if self.exact && self.tree.var(reader).is_none() => {}
                    Op::Extract { lo: 0, v }
                        if v == member && matches!(value.bits, 8 | 16 | 32) =>
                    {
                        widest = widest.max(value.bits);
                    }
                    _ => return None,
                }
            }
        }
        (widest > 0 && widest < bits).then_some(widest)
    }

    /// Whether `var` (`width` bits, or cut to them at every read) reads
    /// better as `int32_t` (`int64_t`): its reads at the width are signed
    /// comparisons and sign extensions (which then need no `(int32_t)`
    /// cast), equalities with a constant, stores of the width and cuts to
    /// fewer bits (which C computes on the same bits), and the first kind
    /// outnumbers none.
    fn signed(&self, var: VarIx, values: &[ValueId], width: u16) -> bool {
        let function = self.function;
        // The values that hold the variable's `width` bits.
        let mut reads: Vec<ValueId> = Vec::new();
        for &member in values {
            if function.value(member).bits == width {
                reads.push(member);
                continue;
            }
            for &user in self.users(member) {
                match user {
                    User::Value(reader) => match function.value(reader).op {
                        Op::Phi { .. } if self.tree.var(reader) == Some(var) => {}
                        Op::Extract { lo: 0, .. } if function.value(reader).bits == width => {
                            if self.tree.var(reader).is_some() {
                                return false;
                            }
                            reads.push(reader);
                        }
                        Op::Extract { lo: 0, .. } if function.value(reader).bits < width => {}
                        _ => return false,
                    },
                    _ => return false,
                }
            }
        }
        let mut saved = 0;
        for &read in &reads {
            for &user in self.users(read) {
                let reader = match user {
                    User::Value(reader) => reader,
                    // The cast-types layer: a return converts to the return
                    // type by the same bits; so does a 64-bit argument,
                    // which the call reads whole.
                    User::Whole(_) if self.casts && self.returned_only(read) => continue,
                    User::Argument if self.casts && width == 64 => continue,
                    _ => return false,
                };
                let value = function.value(reader);
                match &value.op {
                    Op::Phi { .. } if self.tree.var(reader) == Some(var) => {}
                    Op::Cmp {
                        pred: Pred::Slt | Pred::Sle | Pred::Sgt | Pred::Sge,
                        ..
                    } => saved += 1,
                    Op::Cmp {
                        pred: Pred::Eq | Pred::Ne,
                        a,
                        b,
                    } => {
                        let other = if *a == read { *b } else { *a };
                        // The cast-types layer: an equality compares the
                        // same bits whatever the other operand's type.
                        if (self.constant(other).is_none() && !self.casts) || *a == *b {
                            return false;
                        }
                    }
                    Op::Store { addr, v, .. } if *v == read && *addr != read => {}
                    Op::Extract { lo: 0, .. } if value.bits < width => {}
                    Op::Ext { signed: true, .. } if value.bits == 2 * width => saved += 1,
                    _ => return false,
                }
            }
        }
        saved > 0
    }

    /// Whether every assignment of `var` is 0 or 1 and every read of it
    /// takes it as a number.
    fn boolean(&self, var: VarIx, values: &[ValueId]) -> bool {
        let mut steps = 0;
        let mut memo = HashMap::default();
        for &member in values {
            let value = self.function.value(member);
            let defined = match &value.op {
                Op::Phi { inputs, .. } => inputs.iter().all(|&(_, input)| {
                    self.tree.var(input) == Some(var)
                        || self.zero_or_one(input, &mut steps, &mut memo)
                }),
                _ => self.zero_or_one(member, &mut steps, &mut memo),
            };
            if !defined {
                return false;
            }
        }
        values.iter().all(|&member| {
            self.users(member).iter().all(|&user| match user {
                User::Whole(_) => self.returned_only(member),
                User::Argument => false,
                User::Value(reader) => {
                    let value = self.function.value(reader);
                    match &value.op {
                        Op::Phi { .. } => self.tree.var(reader) == Some(var),
                        Op::Extract { lo: 0, .. } | Op::Ext { signed: false, .. } => true,
                        Op::Cmp { pred, .. } => matches!(pred, Pred::Eq | Pred::Ne),
                        Op::Store { v, addr, .. } => *v == member && *addr != member,
                        _ => false,
                    }
                }
            })
        })
    }

    /// Whether the only whole reads of `member` are returns of it.
    fn returned_only(&self, member: ValueId) -> bool {
        let function = self.function;
        let mut whole = false;
        for block in &function.blocks {
            let mut found = false;
            block
                .term
                .for_each_operand(|operand| found |= operand == member);
            if found {
                match &block.term {
                    Terminator::Return { values, .. }
                        if emit::returned(function, values) == Some(member) => {}
                    _ => return false,
                }
                whole = true;
            }
        }
        // A read outside the terminators (a switch, a register set for a
        // call).
        whole
            && !self
                .tree
                .nodes
                .iter()
                .any(|node| matches!(node, Node::Switch { sel, .. } if *sel == member))
    }

    /// Whether `id` is 0 or 1 whatever the inputs. `memo` holds what was
    /// decided, and `None` for a join being decided: a cycle of joins is
    /// 0 or 1 when every way into it is.
    fn zero_or_one(
        &self,
        id: ValueId,
        steps: &mut usize,
        memo: &mut HashMap<ValueId, Option<bool>>,
    ) -> bool {
        *steps += 1;
        if *steps > MAX_BOOL_STEPS {
            return false;
        }
        let value = self.function.value(id);
        if value.class != Class::Int {
            return false;
        }
        if value.bits == 1 {
            return true;
        }
        match memo.get(&id) {
            Some(Some(known)) => return *known,
            Some(None) => return true,
            None => {}
        }
        memo.insert(id, None);
        let one = |x: ValueId| matches!(self.function.value(x).op, Op::Const(c) if c.get() == 1);
        let result = match &value.op {
            Op::Const(constant) => constant.get() <= 1,
            Op::Cmp { .. } => true,
            Op::Ext { signed: false, v } | Op::Extract { lo: 0, v } => {
                self.zero_or_one(*v, steps, memo)
            }
            Op::Bin(BinaryOp::And, a, b) => {
                one(*a)
                    || one(*b)
                    || self.zero_or_one(*a, steps, memo)
                    || self.zero_or_one(*b, steps, memo)
            }
            Op::Bin(BinaryOp::Or | BinaryOp::Xor, a, b) => {
                self.zero_or_one(*a, steps, memo) && self.zero_or_one(*b, steps, memo)
            }
            Op::Select { t, f, .. } => {
                self.zero_or_one(*t, steps, memo) && self.zero_or_one(*f, steps, memo)
            }
            Op::Phi { inputs, .. } => inputs
                .iter()
                .all(|&(_, input)| self.zero_or_one(input, steps, memo)),
            _ => false,
        };
        memo.insert(id, Some(result));
        result
    }

    /// A constant printed as a literal, as a signed number of bytes.
    fn constant(&self, id: ValueId) -> Option<i64> {
        match self.function.value(id).op {
            Op::Const(constant) if self.tree.var(id).is_none() => {
                Some(constant.get() as u64 as i64)
            }
            _ => None,
        }
    }

    /// The field-types layer: whether `id` is a constant the image names as
    /// an address (a string, a data object, mapped data). Added to a value,
    /// it is the base the value indexes, never a step of that value.
    fn image_address(&self, id: ValueId) -> bool {
        self.fields && self.constant(id).is_some() && self.constants.image_address(id)
    }

    /// How `reader` steps from `pointer`: a constant number of bytes, or
    /// an integer value added.
    fn step_of(
        &self,
        reader: ValueId,
        pointer: ValueId,
        node_of: &HashMap<ValueId, usize>,
    ) -> Option<Stepped> {
        self.step_of_with_index(reader, pointer, node_of, &[])
    }

    /// The field-types layer: whether `value` is an inline addition or
    /// subtraction anchored on a node already identified as a pointer.
    fn is_inline_ptr_step(
        &self,
        value: ValueId,
        node_of: &HashMap<ValueId, usize>,
        has_ptr: &[bool],
    ) -> bool {
        if self.tree.var(value).is_some() {
            return false;
        }
        let is_ptr = |id: ValueId| {
            node_of
                .get(&id)
                .is_some_and(|&node| has_ptr.get(node).copied().unwrap_or(false))
        };
        match self.function.value(value).op {
            Op::Bin(BinaryOp::Add, a, b) => (is_ptr(a) && !is_ptr(b)) || (is_ptr(b) && !is_ptr(a)),
            Op::Bin(BinaryOp::Subtract, a, b) => {
                is_ptr(a) && self.constant(b).is_some() && !self.image_address(b)
            }
            _ => false,
        }
    }

    /// The field-types layer: classify which pointer-candidate nodes behave as
    /// pointers (rather than 64-bit integer indexes or counters) so `p + idx`
    /// can be recognized when both `p` and `idx` are 64-bit variables.
    fn compute_pointer_nodes(
        &self,
        nodes: &[(Owner, Vec<ValueId>)],
        node_of: &HashMap<ValueId, usize>,
    ) -> Vec<bool> {
        if !self.fields {
            return Vec::new();
        }
        let function = self.function;
        let small_nonzero = |id: ValueId| {
            self.constant(id)
                .is_some_and(|c| c >= 1 && (c as u128) < MIN_GLOBAL)
        };
        // Pass 1: direct dereferences and constant-offset dereferences.
        let mut direct_ptr = vec![false; nodes.len()];
        for (index, (_, values)) in nodes.iter().enumerate() {
            'node: for &member in values {
                for &user in self.printed.get(&member).map_or(&[][..], Vec::as_slice) {
                    let User::Value(reader) = user else {
                        continue;
                    };
                    if self.access_width(reader, member).is_some() {
                        direct_ptr[index] = true;
                        break 'node;
                    }
                    if matches!(
                        function.value(reader).op,
                        Op::Bin(BinaryOp::Add | BinaryOp::Subtract, ..)
                    ) && self.tree.var(reader).is_none()
                        && matches!(self.step_of(reader, member, node_of), Some(Stepped::Bytes(_)))
                        && self
                            .printed
                            .get(&reader)
                            .map_or(&[][..], Vec::as_slice)
                            .iter()
                            .any(|&next| {
                                matches!(
                                    next,
                                    User::Value(access) if self.access_width(access, reader).is_some()
                                )
                            })
                    {
                        direct_ptr[index] = true;
                        break 'node;
                    }
                }
            }
        }
        // Pass 2: nodes with unmistakable integer-counter / index behavior.
        let mut clearly_int = vec![false; nodes.len()];
        for (index, (owner, values)) in nodes.iter().enumerate() {
            if direct_ptr[index] {
                continue;
            }
            let mut is_int = false;
            for &member in values {
                if let Owner::Var(_) = owner {
                    match &function.value(member).op {
                        Op::Const(c) if c.get() >= 1 && c.get() < MIN_GLOBAL => is_int = true,
                        Op::Ext { .. } => is_int = true,
                        Op::Phi { inputs, .. }
                            if inputs.iter().any(|&(_, input)| small_nonzero(input)) =>
                        {
                            is_int = true;
                        }
                        _ => {}
                    }
                }
                for &user in self.printed.get(&member).map_or(&[][..], Vec::as_slice) {
                    if let User::Value(reader) = user {
                        match function.value(reader).op {
                            Op::Cmp { a, b, .. } => {
                                let other = if a == member { b } else { a };
                                if small_nonzero(other) {
                                    is_int = true;
                                }
                            }
                            Op::Bin(
                                BinaryOp::Multiply
                                | BinaryOp::ShiftLeft
                                | BinaryOp::X86ShiftLeft
                                | BinaryOp::ShiftRight
                                | BinaryOp::X86ShiftRight
                                | BinaryOp::ShiftArithmeticRight
                                | BinaryOp::X86ShiftArithmeticRight,
                                ..,
                            ) => is_int = true,
                            _ => {}
                        }
                    }
                }
            }
            clearly_int[index] = is_int;
        }
        // Pass 3: dereferenced `node + non_pointer_expr` / `node + clearly_int`.
        let mut has_ptr = direct_ptr.clone();
        for (index, (_, values)) in nodes.iter().enumerate() {
            if has_ptr[index] || clearly_int[index] {
                continue;
            }
            'seed: for &member in values {
                for &user in self.printed.get(&member).map_or(&[][..], Vec::as_slice) {
                    let User::Value(reader) = user else {
                        continue;
                    };
                    let Op::Bin(BinaryOp::Add, a, b) = function.value(reader).op else {
                        continue;
                    };
                    if (a == member) == (b == member) || self.tree.var(reader).is_some() {
                        continue;
                    }
                    let derefed = self
                        .printed
                        .get(&reader)
                        .map_or(&[][..], Vec::as_slice)
                        .iter()
                        .any(|&next| {
                            matches!(
                                next,
                                User::Value(access) if self.access_width(access, reader).is_some()
                            )
                        });
                    if !derefed {
                        continue;
                    }
                    let other = if a == member { b } else { a };
                    if self.image_address(other) {
                        continue;
                    }
                    let index_like = match node_of.get(&other) {
                        Some(&other_node) => clearly_int[other_node],
                        None => !self.is_inline_ptr_step(other, node_of, &direct_ptr),
                    };
                    if index_like {
                        has_ptr[index] = true;
                        break 'seed;
                    }
                }
            }
        }
        // Pass 4: propagate pointer classification across phis and `ptr + non_ptr`.
        for _ in 0..8 {
            let mut changed = false;
            for (index, (owner, values)) in nodes.iter().enumerate() {
                if !matches!(owner, Owner::Var(_)) {
                    continue;
                }
                for &member in values {
                    match &function.value(member).op {
                        Op::Phi { inputs, .. } => {
                            if !has_ptr[index] && !clearly_int[index] {
                                let from_ptr = inputs.iter().any(|&(_, input)| {
                                    node_of.get(&input).is_some_and(|&other| has_ptr[other])
                                        || self.is_inline_ptr_step(input, node_of, &has_ptr)
                                });
                                if from_ptr {
                                    has_ptr[index] = true;
                                    changed = true;
                                }
                            }
                            if has_ptr[index] {
                                for &(_, input) in inputs.iter() {
                                    if let Some(&other) = node_of.get(&input)
                                        && !has_ptr[other]
                                        && !clearly_int[other]
                                    {
                                        has_ptr[other] = true;
                                        changed = true;
                                    }
                                }
                            }
                        }
                        Op::Bin(BinaryOp::Add, a, b) if !has_ptr[index] && !clearly_int[index] => {
                            let pa = node_of.get(a).is_some_and(|&n| has_ptr[n]);
                            let pb = node_of.get(b).is_some_and(|&n| has_ptr[n]);
                            if (pa && !pb && !self.image_address(*b))
                                || (pb && !pa && !self.image_address(*a))
                            {
                                has_ptr[index] = true;
                                changed = true;
                            }
                        }
                        Op::Bin(BinaryOp::Subtract, a, b)
                            if !has_ptr[index]
                                && !clearly_int[index]
                                && node_of.get(a).is_some_and(|&n| has_ptr[n])
                                && self.constant(*b).is_some()
                                && !self.image_address(*b) =>
                        {
                            has_ptr[index] = true;
                            changed = true;
                        }
                        _ => {}
                    }
                }
            }
            if !changed {
                break;
            }
        }
        has_ptr
    }

    /// How `reader` steps from `pointer`, admitting a 64-bit integer index
    /// variable under `self.fields` when `has_ptr` distinguishes pointer and
    /// index.
    fn step_of_with_index(
        &self,
        reader: ValueId,
        pointer: ValueId,
        node_of: &HashMap<ValueId, usize>,
        has_ptr: &[bool],
    ) -> Option<Stepped> {
        match self.function.value(reader).op {
            Op::Bin(BinaryOp::Add, a, b) if (a == pointer) != (b == pointer) => {
                let other = if a == pointer { b } else { a };
                if self.image_address(other) {
                    return None;
                }
                if let Some(bytes) = self.constant(other) {
                    return Some(Stepped::Bytes(bytes));
                }
                if let Some(&other_node) = node_of.get(&other) {
                    if !self.fields || has_ptr.is_empty() {
                        return None;
                    }
                    let ptr_is_ptr = node_of
                        .get(&pointer)
                        .is_some_and(|&node| has_ptr.get(node).copied().unwrap_or(false));
                    if !ptr_is_ptr || has_ptr.get(other_node).copied().unwrap_or(false) {
                        return None;
                    }
                    return Some(Stepped::Integer(other));
                }
                if self.fields
                    && !has_ptr.is_empty()
                    && self.is_inline_ptr_step(other, node_of, has_ptr)
                {
                    return None;
                }
                Some(Stepped::Integer(other))
            }
            Op::Bin(BinaryOp::Subtract, a, b)
                if a == pointer && b != pointer && !self.image_address(b) =>
            {
                self.constant(b)
                    .map(|bytes| Stepped::Bytes(bytes.wrapping_neg()))
            }
            _ => None,
        }
    }

    /// The array-types layer: a named global every access of which is a
    /// load of a typed pointer's value, all of one element width, is
    /// declared that pointer; its loads print as its name, without the
    /// `*(uintN_t **)` they would need otherwise. A global any store
    /// writes, or loaded as pointers of two widths, is left as it is.
    fn pointer_globals(&self, inferred: &mut Inferred) {
        let mut loads: HashMap<usize, (Option<u16>, Vec<ValueId>)> = HashMap::default();
        for (index, value) in self.function.values.iter().enumerate() {
            let id = index as ValueId;
            let (address, load) = match value.op {
                Op::Load { addr, .. } => (addr, true),
                Op::Store { addr, .. } => (addr, false),
                _ => continue,
            };
            let Some(&slot) = inferred.named_at.get(&address) else {
                continue;
            };
            let entry = loads.entry(slot).or_insert((None, Vec::new()));
            match inferred.pointer_loads.get(&id) {
                Some(&width) if load && entry.0.is_none_or(|known| known == width) => {
                    entry.0 = Some(width);
                    entry.1.push(id);
                }
                // A store, a plain load or another width: refused.
                _ => entry.0 = Some(0),
            }
        }
        let mut slots: Vec<_> = loads.into_iter().collect();
        slots.sort_unstable_by_key(|(slot, _)| *slot);
        for (slot, (width, ids)) in slots {
            let Some(width @ (8 | 16 | 32 | 64)) = width else {
                continue;
            };
            let Some(named) = inferred.named.get(slot) else {
                continue;
            };
            if !matches!(named.place, Place::Global(_))
                || named.bits != 64
                || named.split
                || inferred.named_types.contains_key(&slot)
                || inferred.split_at.values().any(|&other| other == slot)
            {
                continue;
            }
            inferred
                .named_types
                .insert(slot, format!("uint{width}_t *"));
            inferred.named_pointers.extend(ids);
        }
    }

    /// The array-types layer: arrays at fixed addresses. An address
    /// `C + i * N/8` (N of 16, 32 or 64), where `C` is a constant no symbol
    /// or string names, every reader of the address is a load or store of
    /// N bits at it, and the sum and the scaled index are printed nowhere
    /// else, is element `i` of `extern uintN_t g_C[];`. Every access with
    /// one base must have one width, and no other constant address of the
    /// function may lie within 0x10000 bytes after `C` (the array's extent
    /// is unknown; another object there could be the same memory). A load
    /// of a typed pointer's value keeps its form.
    fn global_arrays(&self, calls: &CallTable, inferred: &mut Inferred) {
        const EXTENT: u64 = 0x10000;
        let function = self.function;
        // Every constant at a global address the function uses.
        let mut constants: Vec<u64> = Vec::new();
        for (index, value) in function.values.iter().enumerate() {
            if let Op::Const(constant) = value.op
                && value.bits == 64
            {
                let constant = constant.get();
                // A constant the names layer printed is still another
                // object's address here, as it was before that layer.
                if constant >= MIN_GLOBAL
                    && constant <= u128::from(u64::MAX)
                    && (calls.constants.get(index as ValueId).is_none()
                        || calls.constants.hooked(index as ValueId))
                {
                    constants.push(constant as u64);
                }
            }
        }
        for named in &inferred.named {
            if let Place::Global(address) = named.place {
                constants.push(address);
            }
        }
        constants.sort_unstable();
        constants.dedup();
        // (base, width, address, index) of each candidate access.
        let mut found: Vec<(u64, u16, ValueId, ValueId)> = Vec::new();
        let mut refused: Vec<u64> = Vec::new();
        for (index, value) in function.values.iter().enumerate() {
            let id = index as ValueId;
            let Op::Bin(BinaryOp::Add, a, b) = value.op else {
                continue;
            };
            if value.bits != 64 || self.tree.var(id).is_some() {
                continue;
            }
            let (base, other) = match (self.constant(a), self.constant(b)) {
                (Some(c), None) => (c as u64, b),
                (None, Some(c)) => (c as u64, a),
                _ => continue,
            };
            let constant_id = if self.constant(a).is_some() { a } else { b };
            if u128::from(base) < MIN_GLOBAL
                || calls.constants.get(constant_id).is_some()
                || inferred.named_at.contains_key(&id)
            {
                continue;
            }
            let readers = self.printed.get(&id).map_or(&[][..], Vec::as_slice);
            let mut widths: Vec<u16> = Vec::new();
            let mut plain = !readers.is_empty();
            for &reader in readers {
                match reader {
                    User::Value(access) => match self.access_width(access, id) {
                        Some(bits)
                            if matches!(bits, 8 | 16 | 32 | 64)
                                && function.value(access).class == Class::Int
                                && !inferred.pointer_loads.contains_key(&access) =>
                        {
                            let stored = match function.value(access).op {
                                Op::Store { v, .. } => function.value(v).class == Class::Int,
                                _ => true,
                            };
                            plain &= stored;
                            widths.push(bits);
                        }
                        _ => plain = false,
                    },
                    _ => plain = false,
                }
            }
            widths.sort_unstable();
            widths.dedup();
            let [bits] = widths[..] else {
                continue;
            };
            if !plain {
                refused.push(base);
                continue;
            }
            // Bytes are left alone: `C + x` may as well be a pointer `x`
            // plus a large offset `C`; a scaled index is an index.
            let element = self
                .scaled_index(other)
                .filter(|&(_, bytes)| bits > 8 && bytes == u64::from(bits / 8))
                .map(|(index, _)| index);
            match element {
                Some(element) => found.push((base, bits, id, element)),
                None => refused.push(base),
            }
        }
        let mut bases: Vec<(u64, u16)> = Vec::new();
        for &(base, bits, ..) in &found {
            match bases.iter_mut().find(|(known, _)| *known == base) {
                Some((_, known)) if *known != bits => refused.push(base),
                Some(_) => {}
                None => bases.push((base, bits)),
            }
        }
        bases.retain(|&(base, _)| {
            !refused.contains(&base)
                && !constants
                    .iter()
                    .any(|&other| other > base && other - base < EXTENT)
        });
        bases.sort_unstable();
        for &(base, bits, address, element) in &found {
            if let Some(index) = bases.iter().position(|&(known, _)| known == base) {
                debug_assert_eq!(bases[index].1, bits);
                inferred.array_at.insert(address, (index, element));
            }
        }
        inferred.global_arrays = bases;
    }

    /// The array-types layer: `value` as an index scaled by 2, 4 or 8 bytes
    /// (`i * 4`, `i << 2`), printed only where it is added to a pointer:
    /// the index and the scale. The scaled value has no variable and one
    /// printed reader, so printing `p[i]` leaves nothing of it out.
    fn scaled_index(&self, value: ValueId) -> Option<(ValueId, u64)> {
        if !self.arrays || self.tree.var(value).is_some() {
            return None;
        }
        let shown = self.function.value(value);
        if shown.class != Class::Int || shown.bits != 64 {
            return None;
        }
        let (index, bytes) = match shown.op {
            Op::Bin(BinaryOp::Multiply, a, b) => match (self.constant(a), self.constant(b)) {
                (None, Some(c)) => (a, c),
                (Some(c), None) => (b, c),
                _ => return None,
            },
            Op::Bin(BinaryOp::ShiftLeft | BinaryOp::X86ShiftLeft, a, b) => {
                match (self.constant(a), self.constant(b)) {
                    (None, Some(k @ 1..=3)) => (a, 1i64 << k),
                    _ => return None,
                }
            }
            _ => return None,
        };
        if !matches!(bytes, 2 | 4 | 8) || self.function.value(index).bits != 64 {
            return None;
        }
        match self.printed.get(&value).map(Vec::as_slice) {
            Some([User::Value(_)]) => Some((index, bytes as u64)),
            _ => None,
        }
    }

    /// Whether a value read as an address by `access` is its address (not
    /// the value stored), and the width of the access.
    fn access_width(&self, access: ValueId, address: ValueId) -> Option<u16> {
        let value = self.function.value(access);
        match value.op {
            Op::Load { addr, .. } if addr == address => Some(value.bits),
            Op::Store { addr, v, .. } if addr == address && v != address => {
                Some(self.function.value(v).bits)
            }
            _ => None,
        }
    }

    /// Whether `id` is an integer operation the text prints as one: given to
    /// a pointer variable, it is converted by a cast.
    fn integer(&self, id: ValueId) -> bool {
        let value = self.function.value(id);
        value.class == Class::Int
            && value.bits == 64
            && matches!(
                value.op,
                Op::Bin(..)
                    | Op::Ext { .. }
                    | Op::Select { .. }
                    | Op::Const(_)
                    | Op::Load { .. }
                    | Op::LiveIn(_)
                    | Op::Not(_)
                    | Op::Neg(_)
                    | Op::Insert { .. }
            )
    }

    /// Whether `reader` passes `value` to a call, other than as the target.
    fn passes(&self, reader: ValueId, value: ValueId) -> bool {
        matches!(&self.function.value(reader).op, Op::Call(site)
            if !matches!(site.target, Target::Indirect { value: target } if target == value))
    }

    /// The variables and parameters printed as typed pointers, with the
    /// width of their elements; the steps and loads of their values go to
    /// `inferred`.
    ///
    /// Joins and steps of whole elements connect variables and parameters
    /// into groups typed alike. A group takes the element width that saves
    /// the most casts: an access of that width at a whole number of elements
    /// saves its cast (`*p`, `p[k]`); an access of another width at a whole
    /// number of elements keeps one (`*(uint64_t*)(p + 2)`); an access at a
    /// byte offset that is not one, and any read of the pointer as an
    /// integer (arithmetic, a comparison other than with 0, a store of it,
    /// a return), costs one (`(uint64_t)p`). Call arguments, comparisons
    /// with 0, joins and steps cost nothing. A group is typed only when the
    /// saving is positive and every assignment of its variables is a load
    /// of the pointer (printed `*(uintN_t **)address`), a step or join of
    /// the group, or 0.
    fn pointers(
        &self,
        calls: &CallTable,
        nodes: &[(Owner, Vec<ValueId>)],
        inferred: &mut Inferred,
    ) -> Vec<(Owner, u16)> {
        let _ = calls;
        let function = self.function;
        let mut node_of: HashMap<ValueId, usize> = HashMap::default();
        for (index, (_, values)) in nodes.iter().enumerate() {
            for &value in values {
                node_of.insert(value, index);
            }
        }
        let has_ptr = self.compute_pointer_nodes(nodes, &node_of);
        let mut evidence: Vec<Evidence> = vec![Evidence::default(); nodes.len()];
        // Steps and joins between nodes: (from, to, how far).
        let mut links: Vec<(usize, usize, Stepped)> = Vec::new();
        // Steps printed in place: the step, its pointer, the node, how far.
        let mut inline: Vec<(ValueId, ValueId, usize, Stepped, Vec<u16>)> = Vec::new();
        let mut loads: Vec<(ValueId, usize)> = Vec::new();
        // Loads and stores of 64-bit non-pointee struct fields that may become
        // `uintN_t *field_<off>` under the field-types layer.
        let mut field_loads: Vec<(ValueId, usize, usize, u64)> = Vec::new();
        let mut field_stores: Vec<(ValueId, usize, usize, u64)> = Vec::new();
        // Unsigned comparisons between two candidate nodes (field-types layer):
        // 0 casts when both sides land in the same typed pointer group.
        let mut peer_cmps: Vec<(usize, usize)> = Vec::new();
        for (index, (owner, values)) in nodes.iter().enumerate() {
            let mut ev = Evidence::default();
            for &member in values {
                // Assignments.
                if let Owner::Var(_) = owner {
                    match &function.value(member).op {
                        Op::Phi { inputs, .. } => {
                            for &(_, input) in inputs.iter() {
                                match node_of.get(&input) {
                                    Some(&other) => {
                                        links.push((other, index, Stepped::Bytes(0)));
                                    }
                                    None if self.constant(input) == Some(0) => {}
                                    // The field-types layer: an inline step of
                                    // a node fed straight into the phi
                                    // (`v = v + 1`, `v = v + x`) is linked from
                                    // its read side and prints without a cast.
                                    None if self.fields
                                        && self.tree.var(input).is_none()
                                        && matches!(
                                            function.value(input).op,
                                            Op::Bin(_, a, b)
                                                if [a, b].into_iter().any(|operand| {
                                                    node_of.contains_key(&operand)
                                                        && self
                                                            .step_of_with_index(
                                                                input, operand, &node_of, &has_ptr,
                                                            )
                                                            .is_some()
                                                })
                                        ) => {}
                                    // Any other value is given to the
                                    // variable under a cast to its type.
                                    None if self.integer(input) => ev.casts += 1,
                                    None => ev.refused = true,
                                }
                            }
                        }
                        Op::Load { addr, .. } if function.value(member).bits == 64 => {
                            // Under the field-types layer, a load of a struct
                            // field declared as an integer needs a pointer cast
                            // unless the field itself becomes a typed pointer.
                            if self.fields && inferred.fields.contains_key(addr) {
                                if let Some(&(_, sidx, off)) = inferred.fields.get(addr)
                                    && inferred
                                        .structs
                                        .get(sidx)
                                        .and_then(|s| {
                                            s.fields
                                                .iter()
                                                .find(|f| f.offset == off && f.bits == 64)
                                        })
                                        .is_some_and(|f| {
                                            f.pointee.is_none() && f.typed_pointee.is_none()
                                        })
                                {
                                    field_loads.push((member, index, sidx, off));
                                }
                                ev.casts += 1;
                            } else {
                                loads.push((member, index));
                            }
                        }
                        // The first result of a call, under a cast.
                        Op::CallResult {
                            loc: super::hir::RetLoc::Integer(_),
                            ..
                        } => ev.casts += 1,
                        // A step of another node, linked from its side; any
                        // other operation under a cast.
                        Op::Bin(_, a, b)
                            if [*a, *b].into_iter().any(|operand| {
                                node_of.contains_key(&operand)
                                    && self
                                        .step_of_with_index(member, operand, &node_of, &has_ptr)
                                        .is_some()
                            }) => {}
                        _ if self.integer(member) => ev.casts += 1,
                        _ => ev.refused = true,
                    }
                }
                // Reads.
                let readers = if self.fields {
                    self.printed.get(&member).map_or(&[][..], Vec::as_slice)
                } else {
                    self.users(member)
                };
                for &user in readers {
                    let reader = match user {
                        User::Argument => continue,
                        User::Whole(_) => {
                            ev.casts += 1;
                            continue;
                        }
                        User::Value(reader) => reader,
                    };
                    if let Some(width) = self.access_width(reader, member) {
                        ev.accesses.push((width, Stepped::Bytes(0)));
                        continue;
                    }
                    match &function.value(reader).op {
                        Op::Cmp {
                            pred: Pred::Eq | Pred::Ne,
                            a,
                            b,
                        } if self.constant(if *a == member { *b } else { *a }) == Some(0) => {}
                        Op::Cmp {
                            pred:
                                Pred::Eq | Pred::Ne | Pred::Ult | Pred::Ule | Pred::Ugt | Pred::Uge,
                            a,
                            b,
                        } if self.fields => {
                            let other = if *a == member { *b } else { *a };
                            let peer = node_of.get(&other).copied().or_else(|| {
                                if self.tree.var(other).is_some() {
                                    return None;
                                }
                                let Op::Bin(_, x, y) = function.value(other).op else {
                                    return None;
                                };
                                [x, y].into_iter().find_map(|operand| {
                                    let &node = node_of.get(&operand)?;
                                    self.step_of_with_index(other, operand, &node_of, &has_ptr)
                                        .map(|_| node)
                                })
                            });
                            if let Some(other_node) = peer {
                                peer_cmps.push((index, other_node));
                            } else {
                                ev.casts += 1;
                            }
                        }
                        Op::Call(_) => {
                            // A call through the pointer would call through
                            // an integer.
                            if !self.passes(reader, member) {
                                ev.refused = true;
                            }
                        }
                        Op::Phi { .. } => match node_of.get(&reader) {
                            Some(&other) => links.push((index, other, Stepped::Bytes(0))),
                            // The exact-casts layer: a join the text gives
                            // no variable is never printed.
                            None if (self.exact && self.tree.var(reader).is_none())
                                || (self.fields && self.unprinted_join(reader, 0)) => {}
                            None => ev.refused = true,
                        },
                        Op::Bin(..) => {
                            let Some(stepped) =
                                self.step_of_with_index(reader, member, &node_of, &has_ptr)
                            else {
                                ev.casts += 1;
                                continue;
                            };
                            if let Some(&other) = node_of.get(&reader) {
                                links.push((index, other, stepped));
                                continue;
                            }
                            if self.tree.var(reader).is_some() {
                                // A step another rule keeps as an integer.
                                ev.casts += 1;
                                continue;
                            }
                            // A step printed in place: its own readers.
                            let mut widths = Vec::new();
                            let mut non_phi_reader = false;
                            let step_readers = if self.fields {
                                self.printed.get(&reader).map_or(&[][..], Vec::as_slice)
                            } else {
                                self.users(reader)
                            };
                            for &next in step_readers {
                                match next {
                                    User::Argument => non_phi_reader = true,
                                    User::Whole(_) => {
                                        non_phi_reader = true;
                                        ev.casts += 1;
                                    }
                                    User::Value(access) => {
                                        if let Some(width) = self.access_width(access, reader) {
                                            widths.push(width);
                                        } else if self.fields
                                            && matches!(function.value(access).op, Op::Phi { .. })
                                            && let Some(&other) = node_of.get(&access)
                                        {
                                            links.push((index, other, stepped));
                                        } else if self.fields
                                            && matches!(function.value(access).op, Op::Phi { .. })
                                            && self.unprinted_join(access, 0)
                                        {
                                        } else if !self.passes(access, reader) {
                                            non_phi_reader = true;
                                            ev.casts += 1;
                                        } else {
                                            non_phi_reader = true;
                                        }
                                    }
                                }
                            }
                            if !self.fields || !widths.is_empty() || non_phi_reader {
                                ev.steps.push((stepped, widths.clone()));
                            }
                            inline.push((reader, member, index, stepped, widths));
                        }
                        Op::Store { addr, v, .. }
                            if self.fields && *v == member && *addr != member =>
                        {
                            if let Some(&(_, sidx, off)) = inferred.fields.get(addr)
                                && inferred
                                    .structs
                                    .get(sidx)
                                    .and_then(|s| {
                                        s.fields.iter().find(|f| f.offset == off && f.bits == 64)
                                    })
                                    .is_some_and(|f| {
                                        f.pointee.is_none() && f.typed_pointee.is_none()
                                    })
                            {
                                field_stores.push((reader, index, sidx, off));
                            }
                            ev.casts += 1;
                        }
                        _ => ev.casts += 1,
                    }
                }
            }
            evidence[index] = ev;
        }
        let mut parent: Vec<usize> = (0..nodes.len()).collect();
        for &(a, b, _) in &links {
            let (x, y) = (find(&mut parent, a), find(&mut parent, b));
            if x != y {
                parent[x.max(y)] = x.min(y);
            }
        }
        let mut groups: HashMap<usize, Evidence> = HashMap::default();
        for (index, ev) in evidence.iter().enumerate() {
            let root = find(&mut parent, index);
            let group = groups.entry(root).or_default();
            group.accesses.extend(ev.accesses.iter().copied());
            group.steps.extend(ev.steps.iter().cloned());
            group.casts += ev.casts;
            group.refused |= ev.refused;
        }
        for &(a, b) in &peer_cmps {
            let (ra, rb) = (find(&mut parent, a), find(&mut parent, b));
            if ra != rb {
                groups.entry(ra).or_default().casts += 1;
            }
        }
        // The field-types layer: when every load and store of a 64-bit struct
        // field belongs to one pointer group (or standalone node), declaring
        // the field `uintN_t *` saves those casts.
        let mut field_pointees: Vec<(usize, u64, usize, Option<usize>)> = Vec::new();
        let mut node_field_credits: Vec<usize> = vec![0; nodes.len()];
        if self.fields && !field_loads.is_empty() {
            let mut candidate_fields: Vec<(usize, u64)> = field_loads
                .iter()
                .map(|&(_, _, sidx, off)| (sidx, off))
                .collect();
            candidate_fields.sort_unstable();
            candidate_fields.dedup();
            let candidate_set: HashSet<(usize, u64)> = candidate_fields.iter().copied().collect();
            let mut accesses_by_field: HashMap<(usize, u64), Vec<ValueId>> = HashMap::default();
            for (ix, value) in function.values.iter().enumerate() {
                let id = ix as ValueId;
                let (addr, bits) = match value.op {
                    Op::Load { addr, .. } => (addr, value.bits),
                    Op::Store { addr, v, .. } => (addr, function.value(v).bits),
                    _ => continue,
                };
                if bits != 64 {
                    continue;
                }
                if let Some(&(_, sidx, off)) = inferred.fields.get(&addr)
                    && candidate_set.contains(&(sidx, off))
                {
                    accesses_by_field.entry((sidx, off)).or_default().push(id);
                }
            }
            for (sidx, off) in candidate_fields {
                let Some(field_accesses) = accesses_by_field.get(&(sidx, off)) else {
                    continue;
                };
                let mut target_root: Option<usize> = None;
                let mut single_node: Option<Option<usize>> = None;
                let mut ok = true;
                let mut load_count = 0usize;
                for &access_id in field_accesses {
                    let node = match function.value(access_id).op {
                        Op::Load { .. } => {
                            load_count += 1;
                            node_of.get(&access_id).copied()
                        }
                        Op::Store { v, .. } if self.constant(v) == Some(0) => continue,
                        Op::Store { v, .. } => node_of.get(&v).copied(),
                        _ => None,
                    };
                    let Some(node) = node else {
                        ok = false;
                        break;
                    };
                    let root = find(&mut parent, node);
                    if target_root.is_some_and(|known| known != root) {
                        ok = false;
                        break;
                    }
                    target_root = Some(root);
                    single_node = match single_node {
                        None => Some(Some(node)),
                        Some(Some(known)) if known == node => Some(Some(node)),
                        _ => Some(None),
                    };
                }
                if ok
                    && load_count > 0
                    && let Some(root) = target_root
                {
                    let credit = field_loads
                        .iter()
                        .filter(|&&(_, _, s, o)| s == sidx && o == off)
                        .count()
                        + field_stores
                            .iter()
                            .filter(|&&(_, _, s, o)| s == sidx && o == off)
                            .count();
                    let group = groups.entry(root).or_default();
                    group.casts = group.casts.saturating_sub(credit);
                    let only_node = single_node.flatten();
                    if let Some(node) = only_node {
                        node_field_credits[node] += credit;
                    }
                    field_pointees.push((sidx, off, root, only_node));
                }
            }
        }
        let mut group_links: HashMap<usize, Vec<Stepped>> = HashMap::default();
        for &(a, _, stepped) in &links {
            let root = find(&mut parent, a);
            group_links.entry(root).or_default().push(stepped);
        }
        // Whether a step is a whole number of elements of `width` bits.
        let whole = |stepped: Stepped, width: u16| match stepped {
            Stepped::Bytes(bytes) => bytes % i64::from(width / 8) == 0,
            Stepped::Integer(value) => {
                width == 8
                    || self
                        .scaled_index(value)
                        .is_some_and(|(_, bytes)| bytes == u64::from(width / 8))
            }
        };
        let best_width =
            |group: &Evidence, link_steps: &[Stepped], extra_casts: usize, saved_casts: usize| {
                if group.refused {
                    return None;
                }
                let mut best: Option<(i64, u16)> = None;
                for width in [8u16, 16, 32, 64] {
                    if link_steps.iter().any(|&step| !whole(step, width)) {
                        continue;
                    }
                    // At the pointer itself an access of another width keeps
                    // its cast (`*(uint64_t*)p`).
                    let mut saved: i64 = 0;
                    for &(access, _) in &group.accesses {
                        if access == width {
                            saved += 1;
                        }
                    }
                    // A step of whole elements prints in elements (`p + k`,
                    // with its bytes in a comment); an access of the width there
                    // saves its cast (`p[k]`), one of another width keeps it
                    // (`*(uint64_t*)(p + 2 /* 0x10 */)`). Any other step is the
                    // byte arithmetic of the integer the pointer converts to,
                    // which costs a cast at each access
                    // (`*(uint64_t*)((uint64_t)p + 3)`).
                    for (stepped, widths) in &group.steps {
                        if whole(*stepped, width) {
                            saved +=
                                widths.iter().filter(|&&access| access == width).count() as i64;
                        } else {
                            saved -= (widths.len() as i64).max(1);
                        }
                    }
                    saved -= (group.casts + extra_casts).saturating_sub(saved_casts) as i64;
                    if saved > 0 && best.is_none_or(|(most, _)| saved > most) {
                        best = Some((saved, width));
                    }
                }
                best.map(|(_, width)| width)
            };
        let mut width_of: HashMap<usize, u16> = HashMap::default();
        for (&root, group) in &groups {
            let link_steps = group_links.get(&root).map_or(&[][..], Vec::as_slice);
            if let Some(width) = best_width(group, link_steps, 0, 0) {
                width_of.insert(root, width);
            }
        }
        let mut width_by_node: Vec<Option<u16>> = (0..nodes.len())
            .map(|index| width_of.get(&find(&mut parent, index)).copied())
            .collect();
        // The field-types layer: when a merged group fails (a base node is
        // cast-heavy or refused), retry clean member nodes standalone so a
        // derived pointer (`v4 = v3 + 8`) still saves its own dereferences.
        if self.fields {
            let mut self_steps: Vec<Stepped> = Vec::new();
            let mut seen_edges: Vec<(usize, usize)> = Vec::new();
            for index in 0..nodes.len() {
                if width_by_node[index].is_some() || evidence[index].refused {
                    continue;
                }
                self_steps.clear();
                seen_edges.clear();
                let mut extra_casts = 0usize;
                for &(from, to, stepped) in &links {
                    if from == index && to == index {
                        self_steps.push(stepped);
                    } else if from == index || to == index {
                        // A phi edge is recorded from both the assignment and
                        // the read side; count each external edge once.
                        if !seen_edges.contains(&(from, to)) {
                            seen_edges.push((from, to));
                            extra_casts += 1;
                        }
                    }
                }
                for &(a, b) in &peer_cmps {
                    if a == index && b != index {
                        extra_casts += 1;
                    }
                }
                if let Some(width) = best_width(
                    &evidence[index],
                    &self_steps,
                    extra_casts,
                    node_field_credits[index],
                ) {
                    width_by_node[index] = Some(width);
                }
            }
        }
        for (sidx, off, root, only_node) in field_pointees {
            let width = width_of
                .get(&root)
                .copied()
                .or_else(|| only_node.and_then(|node| width_by_node[node]));
            if let Some(width) = width
                && let Some(structure) = inferred.structs.get_mut(sidx)
                && let Some(field) = structure
                    .fields
                    .iter_mut()
                    .find(|f| f.offset == off && f.bits == 64)
            {
                field.typed_pointee = Some(width);
            }
        }
        let step = |stepped: Stepped, width: u16| match stepped {
            Stepped::Bytes(bytes) => Step::Elements(bytes / i64::from(width / 8)),
            Stepped::Integer(value) => match self.scaled_index(value) {
                Some((index, bytes)) if width > 8 && bytes == u64::from(width / 8) => {
                    Step::Index(index)
                }
                _ => Step::Bytes(value),
            },
        };
        for (value, pointer, node, stepped, _) in &inline {
            if let Some(width) = width_by_node[*node]
                && whole(*stepped, width)
            {
                inferred
                    .steps
                    .insert(*value, (*pointer, step(*stepped, width)));
            }
        }
        // Steps from one typed variable or parameter into another.
        for (index, (_, values)) in nodes.iter().enumerate() {
            let Some(width) = width_by_node[index] else {
                continue;
            };
            for &member in values {
                if let Op::Bin(_, a, b) = function.value(member).op
                    && let Some(pointer) = [a, b].into_iter().find(|operand| {
                        node_of
                            .get(operand)
                            .is_some_and(|&from| width_by_node[from] == Some(width))
                    })
                    && let Some(stepped) =
                        self.step_of_with_index(member, pointer, &node_of, &has_ptr)
                    && whole(stepped, width)
                {
                    inferred
                        .steps
                        .insert(member, (pointer, step(stepped, width)));
                }
            }
        }
        for &(load, node) in &loads {
            if let Some(width) = width_by_node[node] {
                inferred.pointer_loads.insert(load, width);
            }
        }
        nodes
            .iter()
            .enumerate()
            .filter_map(|(index, (owner, _))| width_by_node[index].map(|width| (*owner, width)))
            .collect()
    }
}

/// How a pointer value steps from another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stepped {
    /// A constant number of bytes.
    Bytes(i64),
    /// An integer value added.
    Integer(ValueId),
}

/// The selectors of every switch of the tree.
fn switch_selectors(nodes: &[Node], out: &mut Vec<ValueId>) {
    for node in nodes {
        match node {
            Node::Switch {
                sel,
                cases,
                default,
                ..
            } => {
                out.push(*sel);
                for case in cases {
                    switch_selectors(&case.body, out);
                }
                if let Some(default) = default {
                    switch_selectors(default, out);
                }
            }
            Node::If { then_, else_, .. } => {
                switch_selectors(then_, out);
                switch_selectors(else_, out);
            }
            Node::While { prelude, body, .. } => {
                switch_selectors(prelude, out);
                switch_selectors(body, out);
            }
            Node::DoWhile { body, .. } | Node::Loop { body, .. } => switch_selectors(body, out),
            _ => {}
        }
    }
}

/// A frame slot or a fixed-address global the text names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named {
    /// Bytes from the entry stack pointer (negative), or the address.
    pub place: Place,
    /// The width of every access, in bits.
    pub bits: u16,
    /// Whether the slot's address is passed to a call (`&local_20`).
    pub taken: bool,
    /// The exact-casts layer: one of several widths a frame slot is reused
    /// at, every load of which reads the store of its own width; named
    /// with the width (`local_28_32`).
    pub split: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Frame(i64),
    Global(u64),
}

impl Named {
    /// `local_<hex>` (the bytes below the entry stack pointer) or
    /// `g_<hex>` (the address).
    pub fn name(&self) -> String {
        match self.place {
            Place::Frame(offset) if self.split => {
                format!("local_{:x}_{}", offset.unsigned_abs(), self.bits)
            }
            Place::Frame(offset) => format!("local_{:x}", offset.unsigned_abs()),
            Place::Global(address) => format!("g_{address:x}"),
        }
    }

    /// The declaration's type.
    pub fn spelling(&self) -> String {
        format!("uint{}_t", self.bits)
    }

    fn bytes(&self) -> (i128, i128) {
        let start = match self.place {
            Place::Frame(offset) => i128::from(offset),
            Place::Global(address) => i128::from(address),
        };
        (start, start + i128::from(self.bits / 8))
    }
}

/// What the frame analysis needs from the library-types layer.
pub struct FrameInputs<'a> {
    /// Whether a frame address lies inside a declared stack buffer.
    pub in_buffer: &'a dyn Fn(ValueId) -> bool,
    /// The declared stack buffers: offset and size.
    pub buffers: Vec<(i64, u64)>,
    /// The width a typed pointer argument gives a stack slot.
    pub typed_slot: &'a dyn Fn(i64) -> Option<u16>,
}

/// A sort key of a place.
fn place_key(place: Place) -> (u8, i128) {
    match place {
        Place::Frame(offset) => (0, i128::from(offset)),
        Place::Global(address) => (1, i128::from(address)),
    }
}

/// Globals are named from this address up: lower constants are no data.
const MIN_GLOBAL: u128 = 0x1000;

impl Pass<'_> {
    /// The frame slots and fixed-address globals the text can name, and
    /// the address values that name them.
    ///
    /// Frame slots: every value the function computes from the entry stack
    /// pointer must be read only as the address of a load or store, as a
    /// further constant step (itself such a value), as an argument inside a
    /// declared stack buffer, or as an argument to a call whose prototype
    /// types the slot it points at (the slot is then `&local_N`, of that
    /// type's width). Any other use (arithmetic, a store of the address, a
    /// comparison, an argument the prototype does not size) leaves the whole
    /// frame as memory: a callee could reach any slot through it. A slot is
    /// named when it lies below the entry stack pointer, every access to
    /// it has one offset and width, no other access or buffer overlaps it,
    /// and (unless its address is taken) every path to a load of it stores
    /// it first: C leaves an automatic variable read before any assignment
    /// undefined, where the machine reads what the stack held.
    ///
    /// Globals: a load or store at a constant address no symbol names,
    /// every access to it of one width and no other access overlapping it,
    /// is `g_<address>`, declared `extern`: the name stands for the object
    /// at that address, so other code's accesses to it are still the same
    /// memory.
    fn named_memory(
        &self,
        calls: &CallTable,
        sp: Option<VarId>,
        frame: Option<&FrameInputs<'_>>,
        exact: bool,
        structs: Option<u64>,
        inferred: &mut Inferred,
    ) {
        let function = self.function;
        // (place, width, address value) of each access.
        let mut accesses: Vec<(Place, u16, ValueId)> = Vec::new();
        // Frame accesses with their access ValueId (for stack struct recovery).
        let mut frame_records: Vec<(i64, u16, ValueId, ValueId)> = Vec::new();
        // Frame offsets loaded at 128 bits (for read-and-written uint128_t locals).
        let mut loaded_128: HashSet<i64> = HashSet::default();
        let mut taken: Vec<(i64, u16, ValueId)> = Vec::new();
        // Frame addresses passed to calls: the offset and the value.
        let mut escapes: Vec<(i64, ValueId)> = Vec::new();
        let mut frame_ok = sp.is_some() && frame.is_some();
        let mut seen: HashMap<ValueId, ()> = HashMap::default();
        for block in &function.blocks {
            for &id in block.phis.iter().chain(&block.body) {
                let value = function.value(id);
                let (address, bits) = match value.op {
                    Op::Load { addr, .. } => (addr, value.bits),
                    Op::Store { addr, v, .. } => (addr, function.value(v).bits),
                    _ => continue,
                };
                if !matches!(bits, 8 | 16 | 32 | 64) {
                    continue;
                }
                if let Op::Const(constant) = function.value(address).op
                    && self.tree.var(address).is_none()
                {
                    let constant = constant.get();
                    let ok = match calls.constants.get(address) {
                        None => true,
                        Some(_) if self.fields => calls
                            .constants
                            .symbol(address)
                            .is_some_and(|(start, _)| u128::from(start) == constant),
                        Some(_) => false,
                    };
                    if ok && constant >= MIN_GLOBAL && constant <= u128::from(u64::MAX) {
                        accesses.push((Place::Global(constant as u64), bits, address));
                    }
                }
            }
        }
        // Every frame address and how it is used.
        if let (Some(sp), Some(frame)) = (sp, frame) {
            for (index, _) in function.values.iter().enumerate() {
                let id = index as ValueId;
                let Some(offset) = super::calls::entry_stack_offset(function, id, sp) else {
                    continue;
                };
                if seen.insert(id, ()).is_some() {
                    continue;
                }
                for &user in self.printed.get(&id).map_or(&[][..], Vec::as_slice) {
                    match user {
                        User::Value(reader) => {
                            if let Some(bits) = self.access_width(reader, id) {
                                if bits == 128
                                    && matches!(function.value(reader).op, Op::Load { .. })
                                {
                                    loaded_128.insert(offset);
                                }
                                frame_records.push((offset, bits, id, reader));
                                if matches!(bits, 8 | 16 | 32 | 64) {
                                    accesses.push((Place::Frame(offset), bits, id));
                                } else {
                                    // A vector access: the slot stays memory
                                    // unless admitted as a read-and-written
                                    // uint128_t local under the field-types layer.
                                    accesses.push((Place::Frame(offset), bits, id));
                                }
                                continue;
                            }
                            let step = matches!(function.value(reader).op, Op::Bin(..))
                                && super::calls::entry_stack_offset(function, reader, sp).is_some();
                            if step {
                                continue;
                            }
                            // Passed to a call, stored, or joined into a
                            // variable: the address of one object.
                            let kept = match function.value(reader).op {
                                Op::Store { addr, v, .. } => v == id && addr != id,
                                Op::Phi { .. } => true,
                                _ => self.passes(reader, id),
                            };
                            if kept {
                                if !(frame.in_buffer)(id) {
                                    escapes.push((offset, id));
                                }
                                continue;
                            }
                            frame_ok = false;
                        }
                        User::Argument => {
                            if !(frame.in_buffer)(id) {
                                escapes.push((offset, id));
                            }
                        }
                        User::Whole(_) => frame_ok = false,
                    }
                }
            }
            // A slot promoted to a value of its own is no plain memory, and
            // an instruction whose effects are not modeled may write any.
            if function
                .values
                .iter()
                .any(|value| matches!(value.op, Op::SlotAddr(_) | Op::OpaqueEffect { .. }))
            {
                frame_ok = false;
            }
        }
        if !frame_ok {
            accesses.retain(|(place, ..)| matches!(place, Place::Global(_)));
            frame_records.clear();
            loaded_128.clear();
            escapes.clear();
        }
        // A frame address passed to a call, stored or kept in a variable is
        // the address of one object. Where a prototype gives the pointer a
        // sized type, the object is that type's bytes. Otherwise it may be an
        // aggregate the callee fills: it reaches up to the next frame address
        // the function lets go of, or to the entry stack pointer, and every
        // byte of it stays memory, unless it is exactly the slot at the
        // address (one width, the next object starting right after it):
        // that slot is the object, `&local_N`. A callee is taken to write only the object
        // it is given (`a callee given a frame address touches only the
        // object there` in the text's assumptions).
        let mut refused: Vec<(i128, i128)> = Vec::new();
        if !escapes.is_empty() {
            let mut lets_go: Vec<i64> = escapes.iter().map(|&(offset, _)| offset).collect();
            lets_go.sort_unstable();
            lets_go.dedup();
            let frame_accesses: Vec<(i64, u16)> = accesses
                .iter()
                .filter_map(|&(place, bits, _)| match place {
                    Place::Frame(offset) => Some((offset, bits)),
                    Place::Global(_) => None,
                })
                .collect();
            let mut struct_regions: Vec<(i64, i64)> = Vec::new();
            for &(offset, address) in &escapes {
                let typed = frame
                    .and_then(|frame| (frame.typed_slot)(offset))
                    .map(|bits| i64::from(bits / 8));
                let end = match typed {
                    Some(bytes) => offset + bytes,
                    None => lets_go
                        .iter()
                        .copied()
                        .find(|&other| other > offset)
                        .unwrap_or(0)
                        .min(0),
                };
                let mut widths: Vec<u16> = Vec::new();
                let mut elsewhere = false;
                for &(at, bits) in &frame_accesses {
                    let last = at + i64::from(bits / 8);
                    if at == offset {
                        widths.push(bits);
                    } else if at < end && last > offset {
                        elsewhere = true;
                    }
                }
                widths.sort_unstable();
                widths.dedup();
                match widths[..] {
                    // The slot is the whole object: C passes the address
                    // of an object of exactly the bytes the callee may use.
                    [bits] if !elsewhere && offset + i64::from(bits / 8) == end => {
                        taken.push((offset, bits, address));
                    }
                    _ => {
                        refused.push((i128::from(offset), i128::from(end.max(offset + 1))));
                        if self.fields
                            && typed.is_none()
                            && offset < 0
                            && end > offset
                            && end - offset <= structs::MAX_OFFSET
                        {
                            struct_regions.push((offset, end));
                        }
                    }
                }
            }
            // The field-types layer: recover an escaped frame region as a
            // local structure (`struct s_<entry>_<n> local_<hex>;`) when every
            // access intersecting it lays out cleanly as aligned scalar fields.
            if self.fields
                && let Some(entry) = structs
                && !struct_regions.is_empty()
            {
                struct_regions.sort_unstable();
                struct_regions.dedup();
                for (cand_offset, end) in struct_regions {
                    if inferred.structs.len() >= structs::MAX_STRUCTS {
                        break;
                    }
                    let size = (end - cand_offset) as u64;
                    let escapes_inline = escapes
                        .iter()
                        .filter(|&&(eo, _)| eo == cand_offset)
                        .all(|&(_, eid)| self.tree.var(eid).is_none());
                    if !escapes_inline {
                        continue;
                    }
                    let hits_buffer = frame.is_some_and(|f| {
                        f.buffers.iter().any(|&(boff, bsize)| {
                            let bend = boff.saturating_add(bsize as i64);
                            cand_offset < bend && boff < end
                        })
                    });
                    let hits_taken = taken.iter().any(|&(toff, tbits, _)| {
                        let tend = toff + i64::from(tbits / 8);
                        cand_offset < tend && toff < end
                    });
                    if hits_buffer || hits_taken {
                        continue;
                    }
                    let mut layout: BTreeMap<u64, u16> = BTreeMap::new();
                    let mut region_records: Vec<(i64, ValueId, ValueId)> = Vec::new();
                    let mut ok = true;
                    for &(at, bits, addr_id, access_id) in &frame_records {
                        let bytes = i64::from(bits / 8);
                        let last = at + bytes;
                        if at >= end || last <= cand_offset {
                            continue;
                        }
                        let val_class = match function.value(access_id).op {
                            Op::Load { .. } => function.value(access_id).class,
                            Op::Store { v, .. } => function.value(v).class,
                            _ => Class::Flags,
                        };
                        if at < cand_offset
                            || last > end
                            || !matches!(bits, 8 | 16 | 32 | 64)
                            || val_class != Class::Int
                        {
                            ok = false;
                            break;
                        }
                        let rel = (at - cand_offset) as u64;
                        let ubytes = u64::from(bits / 8);
                        if !rel.is_multiple_of(ubytes)
                            || layout.insert(rel, bits).is_some_and(|known| known != bits)
                        {
                            ok = false;
                            break;
                        }
                        region_records.push((at, addr_id, access_id));
                    }
                    if !ok || layout.len() < 2 || layout.len() > structs::MAX_FIELDS {
                        continue;
                    }
                    let mut fields = Vec::with_capacity(layout.len());
                    let mut field_end = 0u64;
                    let mut max_align = 1u64;
                    for (&rel, &bits) in &layout {
                        if rel < field_end {
                            ok = false;
                            break;
                        }
                        let ubytes = u64::from(bits / 8);
                        field_end = rel + ubytes;
                        max_align = max_align.max(ubytes);
                        fields.push(StructField {
                            offset: rel,
                            bits,
                            pointee: None,
                            typed_pointee: None,
                        });
                    }
                    if !ok || field_end > size || !size.is_multiple_of(max_align) {
                        continue;
                    }
                    let sidx = inferred.structs.len();
                    inferred.structs.push(StructDef {
                        name: format!("s_{entry:x}_{}", sidx + 1),
                        fields,
                        accesses: region_records.len(),
                        size: Some(size),
                    });
                    let ss_idx = inferred.stack_structs.len();
                    inferred.stack_structs.push(StackStruct {
                        offset: cand_offset,
                        structure: sidx,
                    });
                    for &(eo, eid) in &escapes {
                        if eo == cand_offset {
                            inferred.stack_struct_addrs.insert(eid, ss_idx);
                        }
                    }
                    for (at, addr_id, access_id) in region_records {
                        inferred
                            .stack_struct_fields
                            .insert(addr_id, (ss_idx, (at - cand_offset) as u64));
                        inferred.pointer_loads.remove(&access_id);
                    }
                }
            }
            inferred.escapes_assumed = true;
        }
        // The candidate places, each with one width.
        let mut named: Vec<Named> = Vec::new();
        // Further widths of frame places (exact casts).
        let mut multi: Vec<(Place, u16)> = Vec::new();
        let mut add = |place: Place, bits: u16, is_taken: bool| {
            let candidate = Named {
                place,
                bits,
                taken: is_taken,
                split: false,
            };
            match named.iter_mut().find(|known| known.place == place) {
                Some(known) if known.bits == bits => known.taken |= is_taken,
                Some(known) => {
                    // The exact-casts layer: a frame slot reused at several
                    // integer widths is decided below, by what each load
                    // reads.
                    let reused = exact
                        && matches!(place, Place::Frame(_))
                        && !is_taken
                        && !known.taken
                        && matches!(bits, 8 | 16 | 32 | 64)
                        && matches!(known.bits, 8 | 16 | 32 | 64);
                    if reused {
                        multi.push((place, bits));
                    } else {
                        refused.push(known.bytes());
                        refused.push(candidate.bytes());
                    }
                }
                None => named.push(candidate),
            }
        };
        for &(place, bits, _) in &accesses {
            add(place, bits, false);
        }
        for &(offset, bits, ..) in &taken {
            add(Place::Frame(offset), bits, true);
        }
        // A place reused at several widths: each width is a slot of its
        // own, provided no access of it is taken and every load reads the
        // store of its own width (`reads_other_writes`, below).
        multi.sort_unstable_by_key(|&(place, bits)| (place_key(place), bits));
        multi.dedup();
        let mut splits: Vec<Named> = Vec::new();
        for known in named.iter_mut() {
            let extra: Vec<u16> = multi
                .iter()
                .filter(|&&(place, bits)| place == known.place && bits != known.bits)
                .map(|&(_, bits)| bits)
                .collect();
            if extra.is_empty() {
                continue;
            }
            if known.taken {
                refused.push(known.bytes());
                for &bits in &extra {
                    refused.push(Named { bits, ..*known }.bytes());
                }
                continue;
            }
            known.split = true;
            for bits in extra {
                splits.push(Named {
                    place: known.place,
                    bits,
                    taken: false,
                    split: true,
                });
            }
        }
        named.extend(splits);
        if let Some(frame) = frame {
            for &(offset, size) in &frame.buffers {
                refused.push((i128::from(offset), i128::from(offset) + i128::from(size)));
            }
        }
        // The field-types layer: a data symbol addressed at an interior
        // offset or used as an arithmetic base is an aggregate or array,
        // never a scalar global.
        if self.fields {
            for (index, value) in function.values.iter().enumerate() {
                let id = index as ValueId;
                let Some((start, _)) = calls.constants.symbol(id) else {
                    continue;
                };
                let interior = matches!(value.op, Op::Const(c) if c.get() != u128::from(start));
                let stepped = self
                    .printed
                    .get(&id)
                    .map_or(&[][..], Vec::as_slice)
                    .iter()
                    .any(|&user| {
                        matches!(
                            user,
                            User::Value(reader) if matches!(function.value(reader).op, Op::Bin(..))
                        )
                    });
                if interior || stepped {
                    refused.push((i128::from(start), i128::from(start) + 1));
                }
            }
        }
        let overlaps = |a: (i128, i128), b: (i128, i128)| a.0 < b.1 && b.0 < a.1;
        let frame_part = |named: &Named| matches!(named.place, Place::Frame(_));
        let all = named.clone();
        named.retain(|candidate| {
            let bytes = candidate.bytes();
            let below = match candidate.place {
                Place::Frame(_) => bytes.1 <= 0,
                Place::Global(_) => true,
            };
            let width_ok = matches!(candidate.bits, 8 | 16 | 32 | 64)
                || (self.fields
                    && candidate.bits == 128
                    && !candidate.taken
                    && matches!(candidate.place, Place::Frame(offset) if loaded_128.contains(&offset)));
            below
                && width_ok
                && !refused.iter().any(|&other| overlaps(bytes, other))
                && !all.iter().any(|other| {
                    other.place != candidate.place
                        && frame_part(other) == frame_part(candidate)
                        && overlaps(bytes, other.bytes())
                })
        });
        // Every load of a slot whose address is not taken is preceded on
        // every path by a store to it.
        let uninitialised = if exact {
            self.reads_other_writes(&named, sp)
        } else {
            self.read_before_written(&named, sp)
        };
        named.retain(|candidate| candidate.taken || !uninitialised.contains(&candidate.place));
        for (index, candidate) in named.iter().enumerate() {
            for &(place, bits, address) in &accesses {
                if place == candidate.place && bits == candidate.bits {
                    if candidate.split {
                        inferred.split_at.insert((address, bits), index);
                    } else {
                        inferred.named_at.insert(address, index);
                    }
                    if self.fields
                        && let Place::Global(global) = place
                        && !inferred.named_symbols.contains_key(&index)
                        && let Some((start, name)) = calls.constants.symbol(address)
                        && start == global
                    {
                        inferred.named_symbols.insert(index, name.to_owned());
                    }
                }
            }
            for &(offset, _, address) in &taken {
                if Place::Frame(offset) == candidate.place {
                    inferred.named_at.insert(address, index);
                    inferred.taken.insert(address);
                }
            }
        }
        inferred.named = named;
    }

    /// The exact-casts layer's form of [`Pass::read_before_written`]: the
    /// frame places among `named` some load of which reads, on some path,
    /// no store, or a last store to the place of another width. A place
    /// passes when every load of each width reads, on every path, a last
    /// store to the place made at that width: its widths then hold the
    /// values of separate objects, one per width.
    fn reads_other_writes(&self, named: &[Named], sp: Option<VarId>) -> Vec<Place> {
        const NONE: u16 = 0;
        const CONFLICT: u16 = u16::MAX;
        let Some(sp) = sp else {
            return Vec::new();
        };
        let function = self.function;
        // The places, each with its widths.
        let mut places: Vec<(i64, Vec<u16>)> = Vec::new();
        for candidate in named.iter().filter(|candidate| !candidate.taken) {
            if let Place::Frame(offset) = candidate.place {
                match places.iter_mut().find(|(at, _)| *at == offset) {
                    Some((_, widths)) => widths.push(candidate.bits),
                    None => places.push((offset, vec![candidate.bits])),
                }
            }
        }
        if places.is_empty() {
            return Vec::new();
        }
        let place_of = |address: ValueId, bits: u16| {
            let offset = super::calls::entry_stack_offset(function, address, sp)?;
            places
                .iter()
                .position(|(at, widths)| *at == offset && widths.contains(&bits))
        };
        // The width of the last store to each place, NONE before any, and
        // CONFLICT where paths disagree.
        let blocks = &function.blocks;
        let mut out: Vec<Option<Vec<u16>>> = vec![None; blocks.len()];
        let mut bad = vec![false; places.len()];
        for round in 0..=blocks.len() + 1 {
            let mut changed = false;
            for (index, block) in blocks.iter().enumerate() {
                let mut current = if index == 0 {
                    vec![NONE; places.len()]
                } else {
                    let mut meet: Option<Vec<u16>> = None;
                    for &pred in &block.preds {
                        if let Some(Some(set)) = out.get(pred as usize) {
                            meet = Some(match meet {
                                None => set.clone(),
                                Some(known) => known
                                    .iter()
                                    .zip(set)
                                    .map(|(a, b)| if a == b { *a } else { CONFLICT })
                                    .collect(),
                            });
                        }
                    }
                    match meet {
                        Some(meet) => meet,
                        None => continue,
                    }
                };
                for &id in &block.body {
                    let value = function.value(id);
                    match value.op {
                        Op::Store { addr, v, .. } => {
                            let bits = function.value(v).bits;
                            if let Some(place) = place_of(addr, bits) {
                                current[place] = bits;
                            }
                        }
                        Op::Load { addr, .. } => {
                            if let Some(place) = place_of(addr, value.bits)
                                && current[place] != value.bits
                                && round > 0
                            {
                                bad[place] = true;
                            }
                        }
                        _ => {}
                    }
                }
                if out[index].as_ref() != Some(&current) {
                    out[index] = Some(current);
                    changed = true;
                }
            }
            if !changed && round > 0 {
                break;
            }
        }
        places
            .iter()
            .zip(bad)
            .filter(|(_, bad)| *bad)
            .map(|(&(offset, _), _)| Place::Frame(offset))
            .collect()
    }

    /// The frame slots among `named` some load reads on a path that has
    /// not stored them.
    fn read_before_written(&self, named: &[Named], sp: Option<VarId>) -> Vec<Place> {
        let Some(sp) = sp else {
            return Vec::new();
        };
        let function = self.function;
        let slots: Vec<(i64, u16)> = named
            .iter()
            .filter(|candidate| !candidate.taken)
            .filter_map(|candidate| match candidate.place {
                Place::Frame(offset) => Some((offset, candidate.bits)),
                Place::Global(_) => None,
            })
            .collect();
        if slots.is_empty() {
            return Vec::new();
        }
        let slot_of = |address: ValueId, bits: u16| {
            let offset = super::calls::entry_stack_offset(function, address, sp)?;
            slots.iter().position(|&slot| slot == (offset, bits))
        };
        let blocks = &function.blocks;
        let mut out: Vec<Option<Vec<bool>>> = vec![None; blocks.len()];
        let mut bad = vec![false; slots.len()];
        for round in 0..=blocks.len() + 1 {
            let mut changed = false;
            for (index, block) in blocks.iter().enumerate() {
                let mut current = if index == 0 {
                    vec![false; slots.len()]
                } else {
                    let mut meet: Option<Vec<bool>> = None;
                    for &pred in &block.preds {
                        if let Some(Some(set)) = out.get(pred as usize) {
                            meet = Some(match meet {
                                None => set.clone(),
                                Some(known) => {
                                    known.iter().zip(set).map(|(a, b)| *a && *b).collect()
                                }
                            });
                        }
                    }
                    match meet {
                        Some(meet) => meet,
                        None => continue,
                    }
                };
                for &id in &block.body {
                    let value = function.value(id);
                    match value.op {
                        Op::Store { addr, v, .. } => {
                            if let Some(slot) = slot_of(addr, function.value(v).bits) {
                                current[slot] = true;
                            }
                        }
                        Op::Load { addr, .. } => {
                            if let Some(slot) = slot_of(addr, value.bits)
                                && !current[slot]
                                && round > 0
                            {
                                bad[slot] = true;
                            }
                        }
                        _ => {}
                    }
                }
                if out[index].as_ref() != Some(&current) {
                    out[index] = Some(current);
                    changed = true;
                }
            }
            if !changed && round > 0 {
                break;
            }
        }
        slots
            .iter()
            .zip(bad)
            .filter(|(_, bad)| *bad)
            .map(|(&(offset, _), _)| Place::Frame(offset))
            .collect()
    }
}
