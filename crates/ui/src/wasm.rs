//! A WebAssembly interpreter (MVP + sign-extension, multi-value,
//! bulk-memory and saturating-truncation proposals), std-only.
//!
//! This is the sandbox plugins run in. Safety does not depend on the
//! module being well-typed: every memory/table access is bounds
//! checked, operand types are checked at runtime, call depth and
//! operand-stack size are capped, and execution runs on a fuel budget
//! so a plugin cannot spin forever. Structural validation (section
//! order, index spaces, block nesting, branch depths, alignment caps)
//! happens at parse time; ill-typed bodies trap instead of being
//! rejected at load, which is the one deliberate deviation from the
//! spec's validation algorithm.
//!
//! Supported: i32/i64/f32/f64, funcref tables, one or more memories,
//! globals, host-function imports, imported memories/globals,
//! active/passive/declarative element and data segments, start
//! functions. Not supported: threads/atomics, SIMD, GC, exceptions,
//! tail calls, memory64, externref, component model.

use std::collections::HashMap;
use std::fmt;
use std::rc::Rc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WasmError {
    /// Malformed module (parse/structural validation).
    Invalid(String),
    /// Valid WebAssembly outside the supported subset.
    Unsupported(String),
    /// Runtime trap (bounds, division, fuel, unreachable, ...).
    Trap(String),
    /// A host function reported an error.
    Host(String),
}

impl fmt::Display for WasmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WasmError::Invalid(m) => write!(f, "invalid wasm module: {m}"),
            WasmError::Unsupported(m) => write!(f, "unsupported wasm feature: {m}"),
            WasmError::Trap(m) => write!(f, "wasm trap: {m}"),
            WasmError::Host(m) => write!(f, "wasm host error: {m}"),
        }
    }
}
impl std::error::Error for WasmError {}

pub type Result<T> = std::result::Result<T, WasmError>;

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(WasmError::Invalid(msg.into()))
}
fn trap<T>(msg: impl Into<String>) -> Result<T> {
    Err(WasmError::Trap(msg.into()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValType {
    I32,
    I64,
    F32,
    F64,
    FuncRef,
}

impl ValType {
    fn from_byte(b: u8) -> Result<ValType> {
        Ok(match b {
            0x7f => ValType::I32,
            0x7e => ValType::I64,
            0x7d => ValType::F32,
            0x7c => ValType::F64,
            0x70 => ValType::FuncRef,
            0x6f => return Err(WasmError::Unsupported("externref".into())),
            _ => return invalid(format!("bad value type {b:#04x}")),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value {
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
    FuncRef(Option<u32>),
}

impl Value {
    pub fn ty(&self) -> ValType {
        match self {
            Value::I32(_) => ValType::I32,
            Value::I64(_) => ValType::I64,
            Value::F32(_) => ValType::F32,
            Value::F64(_) => ValType::F64,
            Value::FuncRef(_) => ValType::FuncRef,
        }
    }
    pub fn default_for(ty: ValType) -> Value {
        match ty {
            ValType::I32 => Value::I32(0),
            ValType::I64 => Value::I64(0),
            ValType::F32 => Value::F32(0.0),
            ValType::F64 => Value::F64(0.0),
            ValType::FuncRef => Value::FuncRef(None),
        }
    }
    pub fn as_i32(&self) -> Result<i32> {
        match self {
            Value::I32(v) => Ok(*v),
            _ => trap("expected i32 operand"),
        }
    }
    pub fn as_i64(&self) -> Result<i64> {
        match self {
            Value::I64(v) => Ok(*v),
            _ => trap("expected i64 operand"),
        }
    }
    pub fn as_f32(&self) -> Result<f32> {
        match self {
            Value::F32(v) => Ok(*v),
            _ => trap("expected f32 operand"),
        }
    }
    pub fn as_f64(&self) -> Result<f64> {
        match self {
            Value::F64(v) => Ok(*v),
            _ => trap("expected f64 operand"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FuncType {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
}

impl FuncType {
    pub fn new(params: Vec<ValType>, results: Vec<ValType>) -> Self {
        FuncType { params, results }
    }
}

/// Resource caps for instantiation and execution.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Maximum memory size in 64 KiB pages (initial and grown).
    pub max_memory_pages: u32,
    pub max_table_elems: u32,
    pub max_call_depth: usize,
    /// Instructions per top-level call.
    pub fuel: u64,
    /// Total operand-stack values across all frames.
    pub max_stack: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_memory_pages: 1024, // 64 MiB
            max_table_elems: 1_000_000,
            max_call_depth: 256,
            fuel: 50_000_000,
            max_stack: 1_000_000,
        }
    }
}

/// What a host function sees of the calling instance: its first
/// memory (the plugin ABI memory), with checked accessors.
pub struct Caller<'a> {
    memory: Option<&'a mut Vec<u8>>,
}

impl Caller<'_> {
    pub fn memory_len(&self) -> usize {
        self.memory.as_ref().map_or(0, |m| m.len())
    }
    pub fn read(&self, ptr: u32, len: u32) -> Result<&[u8]> {
        let mem = self
            .memory
            .as_ref()
            .ok_or_else(|| WasmError::Trap("host call with no memory".into()))?;
        let start = ptr as usize;
        let end = start
            .checked_add(len as usize)
            .ok_or_else(|| WasmError::Trap("host memory read out of bounds".into()))?;
        mem.get(start..end)
            .ok_or_else(|| WasmError::Trap("host memory read out of bounds".into()))
    }
    pub fn read_string(&self, ptr: u32, len: u32) -> Result<String> {
        let bytes = self.read(ptr, len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| WasmError::Trap("host string is not valid UTF-8".into()))
    }
    pub fn write(&mut self, ptr: u32, bytes: &[u8]) -> Result<()> {
        let mem = self
            .memory
            .as_mut()
            .ok_or_else(|| WasmError::Trap("host call with no memory".into()))?;
        let start = ptr as usize;
        let end = start
            .checked_add(bytes.len())
            .ok_or_else(|| WasmError::Trap("host memory write out of bounds".into()))?;
        let slice = mem
            .get_mut(start..end)
            .ok_or_else(|| WasmError::Trap("host memory write out of bounds".into()))?;
        slice.copy_from_slice(bytes);
        Ok(())
    }
}

pub type HostFunc = Box<dyn FnMut(&mut Caller, &[Value]) -> Result<Vec<Value>>>;

pub enum ImportKind {
    Func(FuncType, HostFunc),
    Memory {
        initial_pages: u32,
        max_pages: Option<u32>,
    },
    Global {
        ty: ValType,
        mutable: bool,
        value: Value,
    },
}

pub struct Import {
    pub module: String,
    pub name: String,
    pub kind: ImportKind,
}

impl Import {
    pub fn func(
        module: &str,
        name: &str,
        ty: FuncType,
        f: impl FnMut(&mut Caller, &[Value]) -> Result<Vec<Value>> + 'static,
    ) -> Import {
        Import {
            module: module.to_string(),
            name: name.to_string(),
            kind: ImportKind::Func(ty, Box::new(f)),
        }
    }
}

// ---- module representation -------------------------------------------

#[derive(Clone, Copy, Debug)]
enum BlockType {
    Empty,
    Val(ValType),
    Func(u32),
}

#[derive(Clone, Debug)]
enum Instr {
    Unreachable,
    Nop,
    Block {
        ty: BlockType,
        end_pc: usize,
    },
    Loop {
        ty: BlockType,
        end_pc: usize,
    },
    If {
        ty: BlockType,
        else_pc: Option<usize>,
        end_pc: usize,
    },
    Else {
        end_pc: usize,
    },
    End,
    Br(u32),
    BrIf(u32),
    BrTable(Vec<u32>, u32),
    Return,
    Call(u32),
    CallIndirect {
        ty: u32,
        table: u32,
    },
    Drop,
    Select,
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    GlobalGet(u32),
    GlobalSet(u32),
    TableGet(u32),
    TableSet(u32),
    Load {
        op: u8,
        offset: u64,
    },
    Store {
        op: u8,
        offset: u64,
    },
    MemorySize(u32),
    MemoryGrow(u32),
    Const(Value),
    RefNull,
    RefIsNull,
    RefFunc(u32),
    /// No-immediate numeric/parametric opcode. 0xFC-prefixed ops are
    /// encoded as 0xFC00 | sub-opcode.
    Simple(u16),
    MemoryInit {
        data: u32,
        mem: u32,
    },
    DataDrop(u32),
    MemoryCopy {
        dst: u32,
        src: u32,
    },
    MemoryFill(u32),
    TableInit {
        elem: u32,
        table: u32,
    },
    ElemDrop(u32),
    TableCopy {
        dst: u32,
        src: u32,
    },
    TableGrow(u32),
    TableSize(u32),
    TableFill(u32),
}

#[derive(Clone, Debug)]
enum ConstExpr {
    Value(Value),
    GlobalGet(u32),
    RefFunc(u32),
}

struct DefinedFunc {
    locals: Vec<ValType>,
    code: Vec<Instr>,
}

#[derive(Clone, Copy, Debug)]
struct LimitsDecl {
    min: u32,
    max: Option<u32>,
}

#[derive(Clone, Debug)]
struct ImportDecl {
    module: String,
    name: String,
    kind: ImportDeclKind,
}

#[derive(Clone, Debug)]
enum ImportDeclKind {
    Func(u32),
    Table,
    Memory(LimitsDecl),
    Global(ValType, bool),
}

#[derive(Clone, Debug)]
enum ElemKind {
    Active { table: u32, offset: ConstExpr },
    Passive,
    Declarative,
}

#[derive(Clone, Debug)]
struct ElemSegment {
    kind: ElemKind,
    items: Vec<Option<u32>>,
}

#[derive(Clone, Debug)]
enum DataKind {
    Active { mem: u32, offset: ConstExpr },
    Passive,
}

#[derive(Clone, Debug)]
struct DataSegment {
    kind: DataKind,
    bytes: Vec<u8>,
}

pub struct Module {
    types: Vec<FuncType>,
    imports: Vec<ImportDecl>,
    /// Type index per function (imports first).
    func_types: Vec<u32>,
    defined: Vec<DefinedFunc>,
    imported_funcs: usize,
    tables: Vec<LimitsDecl>,
    imported_tables: usize,
    memories: Vec<LimitsDecl>,
    imported_memories: usize,
    globals: Vec<(ValType, bool, Option<ConstExpr>)>,
    imported_globals: usize,
    exports: HashMap<String, (u8, u32)>,
    start: Option<u32>,
    elems: Vec<ElemSegment>,
    datas: Vec<DataSegment>,
}

// ---- binary reader ----------------------------------------------------

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }
    fn eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }
    fn byte(&mut self) -> Result<u8> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| WasmError::Invalid("unexpected end of module".into()))?;
        self.pos += 1;
        Ok(b)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| WasmError::Invalid("length overflow".into()))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| WasmError::Invalid("unexpected end of module".into()))?;
        self.pos = end;
        Ok(slice)
    }
    fn u32_leb(&mut self) -> Result<u32> {
        // At most 5 bytes; the 5th may carry only the low 4 bits
        // and no continuation. Routing through u64_leb accepted
        // 6-10 byte encodings of small values (malformed modules
        // other engines reject, a parser-differential hole).
        let mut result: u32 = 0;
        for i in 0..5 {
            let b = self.byte()?;
            if i == 4 && b > 0x0f {
                return invalid("u32 LEB overflow");
            }
            result |= ((b & 0x7f) as u32) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(result);
            }
        }
        invalid("u32 LEB too long")
    }
    fn u64_leb(&mut self) -> Result<u64> {
        let mut result: u64 = 0;
        let mut shift = 0;
        loop {
            let b = self.byte()?;
            if shift == 63 && (b & 0x7e) != 0 {
                return invalid("LEB128 overflow");
            }
            result |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift >= 70 {
                return invalid("LEB128 too long");
            }
        }
    }
    fn i64_leb(&mut self) -> Result<i64> {
        self.signed_leb(64).map(|v| v as i64)
    }
    fn i32_leb(&mut self) -> Result<i32> {
        self.signed_leb(32).map(|v| v as i32)
    }
    /// Signed LEB for a `bits`-wide value: at most ceil(bits/7)
    /// bytes, and bits above the value width in the final byte
    /// must be a correct sign extension. The previous decoder
    /// silently dropped overflow bits, wrap-accepting encodings
    /// no conforming engine accepts.
    fn signed_leb(&mut self, bits: u32) -> Result<i128> {
        let max_bytes = bits.div_ceil(7);
        let mut result: i128 = 0;
        let mut shift = 0u32;
        for i in 0..max_bytes {
            let b = self.byte()?;
            let payload = (b & 0x7f) as i128;
            if i == max_bytes - 1 {
                if b & 0x80 != 0 {
                    return invalid("signed LEB128 too long");
                }
                // Payload bits at/above the sign position must all
                // equal the sign bit.
                let sign_pos = bits - shift - 1;
                let above = payload >> sign_pos;
                let want = if above & 1 == 1 {
                    (1i128 << (7 - sign_pos)) - 1
                } else {
                    0
                };
                if above != want {
                    return invalid("signed LEB128 overflow");
                }
            }
            result |= payload << shift;
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 128 && (b & 0x40) != 0 {
                    result |= -1i128 << shift;
                }
                return Ok(result);
            }
        }
        invalid("signed LEB128 too long")
    }
    fn name(&mut self) -> Result<String> {
        let len = self.u32_leb()? as usize;
        if len > 1_000_000 {
            return invalid("name too long");
        }
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| WasmError::Invalid("name is not valid UTF-8".into()))
    }
    fn vec_len(&mut self, what: &str) -> Result<usize> {
        let n = self.u32_leb()? as usize;
        // Every element costs at least one byte in the encoding, so a
        // count larger than the remaining bytes is certainly bogus;
        // this also caps allocation from hostile counts.
        if n > self.remaining() + 1 {
            return invalid(format!("{what} count exceeds module size"));
        }
        Ok(n)
    }
    fn mutability(&mut self) -> Result<bool> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            other => invalid(format!("bad global mutability byte {other}")),
        }
    }
    fn val_type(&mut self) -> Result<ValType> {
        ValType::from_byte(self.byte()?)
    }
    fn limits(&mut self) -> Result<LimitsDecl> {
        self.limits_kind(false)
    }
    fn memory_limits(&mut self) -> Result<LimitsDecl> {
        self.limits_kind(true)
    }
    fn limits_kind(&mut self, is_memory: bool) -> Result<LimitsDecl> {
        let flags = self.u32_leb()?;
        // Only 0 (min) and 1 (min+max) are plain limits. Flag 2
        // (shared without max) is malformed and flag 3 is shared
        // memory: neither may be silently read as plain limits.
        if flags > 1 {
            return Err(WasmError::Unsupported(format!(
                "limits flags {flags:#x} (shared/memory64)"
            )));
        }
        let min = self.u32_leb()?;
        let max = if flags & 1 != 0 {
            Some(self.u32_leb()?)
        } else {
            None
        };
        if is_memory && (min > 65_536 || max.is_some_and(|m| m > 65_536)) {
            return invalid("memory size exceeds 65536 pages");
        }
        if let Some(max) = max {
            if max < min {
                return invalid("limits max below min");
            }
        }
        Ok(LimitsDecl { min, max })
    }
}

// ---- parsing ----------------------------------------------------------

const MAX_MODULE_BYTES: usize = 32 * 1024 * 1024;
const MAX_FUNCS: usize = 100_000;
const MAX_LOCALS: usize = 100_000;

impl Module {
    pub fn parse(bytes: &[u8]) -> Result<Module> {
        if bytes.len() > MAX_MODULE_BYTES {
            return invalid("module too large");
        }
        let mut r = Reader::new(bytes);
        if r.take(4)? != b"\0asm" {
            return invalid("bad magic");
        }
        if r.take(4)? != [1, 0, 0, 0] {
            return Err(WasmError::Unsupported("wasm version".into()));
        }
        let mut m = Module {
            types: Vec::new(),
            imports: Vec::new(),
            func_types: Vec::new(),
            defined: Vec::new(),
            imported_funcs: 0,
            tables: Vec::new(),
            imported_tables: 0,
            memories: Vec::new(),
            imported_memories: 0,
            globals: Vec::new(),
            imported_globals: 0,
            exports: HashMap::new(),
            start: None,
            elems: Vec::new(),
            datas: Vec::new(),
        };
        let mut declared_funcs: Vec<u32> = Vec::new(); // function section type idxs
        let mut data_count: Option<u32> = None;
        let mut last_section = 0u8;
        while !r.eof() {
            let id = r.byte()?;
            let size = r.u32_leb()? as usize;
            let body = r.take(size)?;
            if id == 0 {
                // Custom sections still carry a well-formed name;
                // a truncated/non-UTF8 name is a malformed module,
                // not a section to skip blindly.
                let mut c = Reader::new(body);
                c.name()?;
                continue;
            }
            // Data-count (12) sits between element (9) and code (10).
            let order = if id == 12 { 9 } else { id };
            if order <= last_section && !(id == 12 && last_section == 9) {
                return invalid(format!("section {id} out of order or duplicated"));
            }
            if id != 12 {
                last_section = order;
            }
            let mut s = Reader::new(body);
            match id {
                1 => {
                    for _ in 0..s.vec_len("type")? {
                        if s.byte()? != 0x60 {
                            return Err(WasmError::Unsupported(
                                "non-function type (GC/rec groups)".into(),
                            ));
                        }
                        let params = read_val_types(&mut s)?;
                        let results = read_val_types(&mut s)?;
                        m.types.push(FuncType { params, results });
                    }
                }
                2 => {
                    for _ in 0..s.vec_len("import")? {
                        let module = s.name()?;
                        let name = s.name()?;
                        let kind = match s.byte()? {
                            0 => {
                                let ty = s.u32_leb()?;
                                if ty as usize >= m.types.len() {
                                    return invalid("import type index out of range");
                                }
                                m.func_types.push(ty);
                                m.imported_funcs += 1;
                                ImportDeclKind::Func(ty)
                            }
                            1 => {
                                let elem_ty = s.byte()?;
                                if elem_ty != 0x70 {
                                    return Err(WasmError::Unsupported(
                                        "non-funcref table import".into(),
                                    ));
                                }
                                let lim = s.limits()?;
                                m.tables.push(lim);
                                m.imported_tables += 1;
                                ImportDeclKind::Table
                            }
                            2 => {
                                let lim = s.memory_limits()?;
                                m.memories.push(lim);
                                m.imported_memories += 1;
                                ImportDeclKind::Memory(lim)
                            }
                            3 => {
                                let ty = s.val_type()?;
                                let mutable = s.mutability()?;
                                m.globals.push((ty, mutable, None));
                                m.imported_globals += 1;
                                ImportDeclKind::Global(ty, mutable)
                            }
                            other => return invalid(format!("bad import kind {other}")),
                        };
                        m.imports.push(ImportDecl { module, name, kind });
                    }
                }
                3 => {
                    for _ in 0..s.vec_len("function")? {
                        let ty = s.u32_leb()?;
                        if ty as usize >= m.types.len() {
                            return invalid("function type index out of range");
                        }
                        declared_funcs.push(ty);
                        m.func_types.push(ty);
                    }
                    if m.func_types.len() > MAX_FUNCS {
                        return invalid("too many functions");
                    }
                }
                4 => {
                    for _ in 0..s.vec_len("table")? {
                        let elem_ty = s.byte()?;
                        if elem_ty != 0x70 {
                            return Err(WasmError::Unsupported("non-funcref table".into()));
                        }
                        m.tables.push(s.limits()?);
                    }
                }
                5 => {
                    for _ in 0..s.vec_len("memory")? {
                        m.memories.push(s.memory_limits()?);
                    }
                }
                6 => {
                    for _ in 0..s.vec_len("global")? {
                        let ty = s.val_type()?;
                        let mutable = s.mutability()?;
                        let init = read_const_expr(&mut s)?;
                        m.globals.push((ty, mutable, Some(init)));
                    }
                }
                7 => {
                    for _ in 0..s.vec_len("export")? {
                        let name = s.name()?;
                        let kind = s.byte()?;
                        let idx = s.u32_leb()?;
                        let count = match kind {
                            0 => m.func_types.len(),
                            1 => m.tables.len(),
                            2 => m.memories.len(),
                            3 => m.globals.len(),
                            _ => return invalid("bad export kind"),
                        };
                        if idx as usize >= count {
                            return invalid("export index out of range");
                        }
                        if m.exports.insert(name.clone(), (kind, idx)).is_some() {
                            return invalid(format!("duplicate export {name}"));
                        }
                    }
                }
                8 => {
                    let idx = s.u32_leb()?;
                    if idx as usize >= m.func_types.len() {
                        return invalid("start function out of range");
                    }
                    let ty = &m.types[m.func_types[idx as usize] as usize];
                    if !ty.params.is_empty() || !ty.results.is_empty() {
                        return invalid("start function must be [] -> []");
                    }
                    m.start = Some(idx);
                }
                9 => {
                    for _ in 0..s.vec_len("element segment")? {
                        m.elems.push(read_elem_segment(&mut s)?);
                    }
                }
                12 => {
                    if data_count.is_some() {
                        return invalid("duplicate data count section");
                    }
                    data_count = Some(s.u32_leb()?);
                }
                10 => {
                    let n = s.vec_len("code")?;
                    if n != declared_funcs.len() {
                        return invalid("function and code section sizes differ");
                    }
                    for &ty in &declared_funcs {
                        let body_size = s.u32_leb()? as usize;
                        let body = s.take(body_size)?;
                        let mut b = Reader::new(body);
                        let mut locals = Vec::new();
                        for _ in 0..b.vec_len("local declarations")? {
                            let count = b.u32_leb()? as usize;
                            let lt = b.val_type()?;
                            if locals.len() + count > MAX_LOCALS {
                                return invalid("too many locals");
                            }
                            locals.extend(std::iter::repeat_n(lt, count));
                        }
                        let code = decode_instrs(&mut b, &m, ty, &locals, data_count)?;
                        if !b.eof() {
                            return invalid("trailing bytes in function body");
                        }
                        m.defined.push(DefinedFunc { locals, code });
                    }
                }
                11 => {
                    for _ in 0..s.vec_len("data segment")? {
                        m.datas.push(read_data_segment(&mut s)?);
                    }
                }
                other => return invalid(format!("unknown section {other}")),
            }
            if !s.eof() {
                return invalid(format!("trailing bytes in section {id}"));
            }
        }
        if !declared_funcs.is_empty() && m.defined.len() != declared_funcs.len() {
            return invalid("missing code section");
        }
        if let Some(dc) = data_count {
            if dc as usize != m.datas.len() {
                return invalid("data count mismatch");
            }
        }
        // Cross-checks that need the whole module.
        for (ty, _, init) in &m.globals {
            if let Some(expr) = init {
                check_const_expr(expr, &m, *ty)?;
            }
        }
        for seg in &m.elems {
            if let ElemKind::Active { table, offset } = &seg.kind {
                if *table as usize >= m.tables.len() {
                    return invalid("element segment table out of range");
                }
                check_const_expr(offset, &m, ValType::I32)?;
            }
            for item in seg.items.iter().flatten() {
                if *item as usize >= m.func_types.len() {
                    return invalid("element segment function out of range");
                }
            }
        }
        for seg in &m.datas {
            if let DataKind::Active { mem, offset } = &seg.kind {
                if *mem as usize >= m.memories.len() {
                    return invalid("data segment memory out of range");
                }
                check_const_expr(offset, &m, ValType::I32)?;
            }
        }
        Ok(m)
    }

    pub fn export_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.exports.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
    }

    /// Type of an exported function, if it exists.
    pub fn exported_func_type(&self, name: &str) -> Option<&FuncType> {
        let &(kind, idx) = self.exports.get(name)?;
        if kind != 0 {
            return None;
        }
        Some(&self.types[self.func_types[idx as usize] as usize])
    }
}

fn read_val_types(s: &mut Reader) -> Result<Vec<ValType>> {
    let n = s.vec_len("value types")?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(s.val_type()?);
    }
    Ok(out)
}

fn read_const_expr(s: &mut Reader) -> Result<ConstExpr> {
    let expr = match s.byte()? {
        0x41 => ConstExpr::Value(Value::I32(s.i32_leb()?)),
        0x42 => ConstExpr::Value(Value::I64(s.i64_leb()?)),
        0x43 => ConstExpr::Value(Value::F32(f32::from_bits(u32::from_le_bytes(
            s.take(4)?.try_into().unwrap(),
        )))),
        0x44 => ConstExpr::Value(Value::F64(f64::from_bits(u64::from_le_bytes(
            s.take(8)?.try_into().unwrap(),
        )))),
        0x23 => ConstExpr::GlobalGet(s.u32_leb()?),
        0xd0 => {
            let heap = s.byte()?;
            if heap != 0x70 {
                return Err(WasmError::Unsupported("ref.null of non-funcref".into()));
            }
            ConstExpr::Value(Value::FuncRef(None))
        }
        0xd2 => ConstExpr::RefFunc(s.u32_leb()?),
        other => return invalid(format!("bad constant expression opcode {other:#04x}")),
    };
    if s.byte()? != 0x0b {
        return invalid("constant expression missing end");
    }
    Ok(expr)
}

fn check_const_expr(expr: &ConstExpr, m: &Module, want: ValType) -> Result<()> {
    match expr {
        ConstExpr::Value(v) => {
            if v.ty() != want {
                return invalid("constant expression type mismatch");
            }
        }
        ConstExpr::GlobalGet(idx) => {
            // Only imported immutable globals may be referenced.
            if *idx as usize >= m.imported_globals {
                return invalid("constant expression references non-imported global");
            }
            let (ty, mutable, _) = m.globals[*idx as usize];
            if mutable || ty != want {
                return invalid("constant expression global mismatch");
            }
        }
        ConstExpr::RefFunc(idx) => {
            if want != ValType::FuncRef || *idx as usize >= m.func_types.len() {
                return invalid("constant expression ref.func mismatch");
            }
        }
    }
    Ok(())
}

fn read_elem_segment(s: &mut Reader) -> Result<ElemSegment> {
    let kind = s.u32_leb()?;
    let read_exprs = |s: &mut Reader| -> Result<Vec<Option<u32>>> {
        let mut items = Vec::new();
        for _ in 0..s.vec_len("element items")? {
            match read_const_expr(s)? {
                ConstExpr::RefFunc(f) => items.push(Some(f)),
                ConstExpr::Value(Value::FuncRef(None)) => items.push(None),
                _ => return invalid("element item is not a function reference"),
            }
        }
        Ok(items)
    };
    let read_indices = |s: &mut Reader| -> Result<Vec<Option<u32>>> {
        let mut items = Vec::new();
        for _ in 0..s.vec_len("element items")? {
            items.push(Some(s.u32_leb()?));
        }
        Ok(items)
    };
    let check_funcref = |s: &mut Reader| -> Result<()> {
        if s.byte()? != 0x70 {
            return Err(WasmError::Unsupported("non-funcref element segment".into()));
        }
        Ok(())
    };
    Ok(match kind {
        0 => {
            let offset = read_const_expr(s)?;
            ElemSegment {
                kind: ElemKind::Active { table: 0, offset },
                items: read_indices(s)?,
            }
        }
        1 => ElemSegment {
            kind: ElemKind::Passive,
            items: {
                if s.byte()? != 0 {
                    return invalid("bad element kind byte");
                }
                read_indices(s)?
            },
        },
        2 => {
            let table = s.u32_leb()?;
            let offset = read_const_expr(s)?;
            if s.byte()? != 0 {
                return invalid("bad element kind byte");
            }
            ElemSegment {
                kind: ElemKind::Active { table, offset },
                items: read_indices(s)?,
            }
        }
        3 => ElemSegment {
            kind: ElemKind::Declarative,
            items: {
                if s.byte()? != 0 {
                    return invalid("bad element kind byte");
                }
                read_indices(s)?
            },
        },
        4 => {
            let offset = read_const_expr(s)?;
            ElemSegment {
                kind: ElemKind::Active { table: 0, offset },
                items: read_exprs(s)?,
            }
        }
        5 => {
            check_funcref(s)?;
            ElemSegment {
                kind: ElemKind::Passive,
                items: read_exprs(s)?,
            }
        }
        6 => {
            let table = s.u32_leb()?;
            let offset = read_const_expr(s)?;
            check_funcref(s)?;
            ElemSegment {
                kind: ElemKind::Active { table, offset },
                items: read_exprs(s)?,
            }
        }
        7 => {
            check_funcref(s)?;
            ElemSegment {
                kind: ElemKind::Declarative,
                items: read_exprs(s)?,
            }
        }
        other => return invalid(format!("bad element segment kind {other}")),
    })
}

fn read_data_segment(s: &mut Reader) -> Result<DataSegment> {
    let kind = s.u32_leb()?;
    let (kind, bytes) = match kind {
        0 => {
            let offset = read_const_expr(s)?;
            let len = s.u32_leb()? as usize;
            (DataKind::Active { mem: 0, offset }, s.take(len)?.to_vec())
        }
        1 => {
            let len = s.u32_leb()? as usize;
            (DataKind::Passive, s.take(len)?.to_vec())
        }
        2 => {
            let mem = s.u32_leb()?;
            let offset = read_const_expr(s)?;
            let len = s.u32_leb()? as usize;
            (DataKind::Active { mem, offset }, s.take(len)?.to_vec())
        }
        other => return invalid(format!("bad data segment kind {other}")),
    };
    Ok(DataSegment { kind, bytes })
}

fn mem_natural_align(op: u8) -> u32 {
    // log2 of access width for loads (0x28..=0x35) and stores
    // (0x36..=0x3e).
    match op {
        0x28 | 0x2a | 0x34 | 0x35 | 0x36 | 0x38 => 2,
        0x29 | 0x2b | 0x37 | 0x39 => 3,
        0x2e | 0x2f | 0x32 | 0x33 | 0x3b | 0x3d => 1,
        0x3e => 2,
        _ => 0,
    }
}

fn decode_instrs(
    r: &mut Reader,
    m: &Module,
    func_ty: u32,
    locals: &[ValType],
    data_count: Option<u32>,
) -> Result<Vec<Instr>> {
    let n_locals = m.types[func_ty as usize].params.len() + locals.len();
    let mut code: Vec<Instr> = Vec::new();
    // Open blocks: (instr index, is_if, else index)
    let mut blocks: Vec<(usize, bool, Option<usize>)> = Vec::new();
    let check_local = |idx: u32| -> Result<()> {
        if idx as usize >= n_locals {
            invalid("local index out of range")
        } else {
            Ok(())
        }
    };
    let check_global = |idx: u32| -> Result<()> {
        if idx as usize >= m.globals.len() {
            invalid("global index out of range")
        } else {
            Ok(())
        }
    };
    let check_table = |idx: u32| -> Result<()> {
        if idx as usize >= m.tables.len() {
            invalid("table index out of range")
        } else {
            Ok(())
        }
    };
    let check_memory = |idx: u32| -> Result<()> {
        if idx as usize >= m.memories.len() {
            invalid("memory index out of range")
        } else {
            Ok(())
        }
    };
    let read_block_type = |r: &mut Reader| -> Result<BlockType> {
        let v = r.i32_leb()? as i64;
        Ok(match v {
            -64 => BlockType::Empty,
            -1 => BlockType::Val(ValType::I32),
            -2 => BlockType::Val(ValType::I64),
            -3 => BlockType::Val(ValType::F32),
            -4 => BlockType::Val(ValType::F64),
            -16 => BlockType::Val(ValType::FuncRef),
            v if v >= 0 => {
                if v as usize >= m.types.len() {
                    return invalid("block type index out of range");
                }
                BlockType::Func(v as u32)
            }
            _ => return invalid("bad block type"),
        })
    };
    loop {
        let op = r.byte()?;
        let instr = match op {
            0x00 => Instr::Unreachable,
            0x01 => Instr::Nop,
            0x02 | 0x03 | 0x04 => {
                let ty = read_block_type(r)?;
                blocks.push((code.len(), op == 0x04, None));
                match op {
                    0x02 => Instr::Block {
                        ty,
                        end_pc: usize::MAX,
                    },
                    0x03 => Instr::Loop {
                        ty,
                        end_pc: usize::MAX,
                    },
                    _ => Instr::If {
                        ty,
                        else_pc: None,
                        end_pc: usize::MAX,
                    },
                }
            }
            0x05 => {
                // else
                let Some(&(block_pc, is_if, else_pc)) = blocks.last() else {
                    return invalid("else without if");
                };
                if !is_if || else_pc.is_some() {
                    return invalid("else without matching if");
                }
                let else_idx = code.len();
                blocks.last_mut().unwrap().2 = Some(else_idx);
                if let Instr::If { else_pc, .. } = &mut code[block_pc] {
                    *else_pc = Some(else_idx);
                }
                Instr::Else { end_pc: usize::MAX }
            }
            0x0b => {
                let end_idx = code.len();
                match blocks.pop() {
                    Some((block_pc, _, else_pc)) => {
                        match &mut code[block_pc] {
                            Instr::Block { end_pc, .. }
                            | Instr::Loop { end_pc, .. }
                            | Instr::If { end_pc, .. } => *end_pc = end_idx,
                            _ => unreachable!(),
                        }
                        if let Some(else_idx) = else_pc {
                            if let Instr::Else { end_pc } = &mut code[else_idx] {
                                *end_pc = end_idx;
                            }
                        }
                        Instr::End
                    }
                    None => {
                        // Function-closing end; must be the last byte.
                        code.push(Instr::End);
                        if !r.eof() {
                            return invalid("bytes after function end");
                        }
                        return Ok(code);
                    }
                }
            }
            0x0c | 0x0d => {
                let depth = r.u32_leb()?;
                if depth as usize > blocks.len() {
                    return invalid("branch depth out of range");
                }
                if op == 0x0c {
                    Instr::Br(depth)
                } else {
                    Instr::BrIf(depth)
                }
            }
            0x0e => {
                let n = r.vec_len("br_table targets")?;
                let mut targets = Vec::with_capacity(n);
                for _ in 0..n {
                    let d = r.u32_leb()?;
                    if d as usize > blocks.len() {
                        return invalid("br_table depth out of range");
                    }
                    targets.push(d);
                }
                let default = r.u32_leb()?;
                if default as usize > blocks.len() {
                    return invalid("br_table depth out of range");
                }
                Instr::BrTable(targets, default)
            }
            0x0f => Instr::Return,
            0x10 => {
                let idx = r.u32_leb()?;
                if idx as usize >= m.func_types.len() {
                    return invalid("call target out of range");
                }
                Instr::Call(idx)
            }
            0x11 => {
                let ty = r.u32_leb()?;
                let table = r.u32_leb()?;
                if ty as usize >= m.types.len() {
                    return invalid("call_indirect type out of range");
                }
                check_table(table)?;
                Instr::CallIndirect { ty, table }
            }
            0x1a => Instr::Drop,
            0x1b => Instr::Select,
            0x1c => {
                let types = read_val_types(r)?;
                if types.len() != 1 {
                    return invalid("typed select needs one type");
                }
                Instr::Select
            }
            0x20 => {
                let i = r.u32_leb()?;
                check_local(i)?;
                Instr::LocalGet(i)
            }
            0x21 => {
                let i = r.u32_leb()?;
                check_local(i)?;
                Instr::LocalSet(i)
            }
            0x22 => {
                let i = r.u32_leb()?;
                check_local(i)?;
                Instr::LocalTee(i)
            }
            0x23 => {
                let i = r.u32_leb()?;
                check_global(i)?;
                Instr::GlobalGet(i)
            }
            0x24 => {
                let i = r.u32_leb()?;
                check_global(i)?;
                if !m.globals[i as usize].1 {
                    return invalid("global.set on immutable global");
                }
                Instr::GlobalSet(i)
            }
            0x25 => {
                let i = r.u32_leb()?;
                check_table(i)?;
                Instr::TableGet(i)
            }
            0x26 => {
                let i = r.u32_leb()?;
                check_table(i)?;
                Instr::TableSet(i)
            }
            0x28..=0x3e => {
                check_memory(0)?;
                let align = r.u32_leb()?;
                let offset = r.u64_leb()?;
                let natural = mem_natural_align(op);
                if align > natural {
                    return invalid("memarg alignment exceeds natural alignment");
                }
                if op <= 0x35 {
                    Instr::Load { op, offset }
                } else {
                    Instr::Store { op, offset }
                }
            }
            0x3f => {
                let mem = r.u32_leb()?;
                check_memory(mem)?;
                Instr::MemorySize(mem)
            }
            0x40 => {
                let mem = r.u32_leb()?;
                check_memory(mem)?;
                Instr::MemoryGrow(mem)
            }
            0x41 => Instr::Const(Value::I32(r.i32_leb()?)),
            0x42 => Instr::Const(Value::I64(r.i64_leb()?)),
            0x43 => Instr::Const(Value::F32(f32::from_bits(u32::from_le_bytes(
                r.take(4)?.try_into().unwrap(),
            )))),
            0x44 => Instr::Const(Value::F64(f64::from_bits(u64::from_le_bytes(
                r.take(8)?.try_into().unwrap(),
            )))),
            0xd0 => {
                let heap = r.byte()?;
                if heap != 0x70 {
                    return Err(WasmError::Unsupported("ref.null of non-funcref".into()));
                }
                Instr::RefNull
            }
            0xd1 => Instr::RefIsNull,
            0xd2 => {
                let idx = r.u32_leb()?;
                if idx as usize >= m.func_types.len() {
                    return invalid("ref.func out of range");
                }
                Instr::RefFunc(idx)
            }
            0xfc => {
                let sub = r.u32_leb()?;
                match sub {
                    0..=7 => Instr::Simple(0xfc00 | sub as u16),
                    8 => {
                        let data = r.u32_leb()?;
                        let mem = r.u32_leb()?;
                        check_memory(mem)?;
                        match data_count {
                            Some(dc) if data < dc => {}
                            _ => return invalid("memory.init data index out of range"),
                        }
                        Instr::MemoryInit { data, mem }
                    }
                    9 => {
                        let data = r.u32_leb()?;
                        match data_count {
                            Some(dc) if data < dc => {}
                            _ => return invalid("data.drop index out of range"),
                        }
                        Instr::DataDrop(data)
                    }
                    10 => {
                        let dst = r.u32_leb()?;
                        let src = r.u32_leb()?;
                        check_memory(dst)?;
                        check_memory(src)?;
                        Instr::MemoryCopy { dst, src }
                    }
                    11 => {
                        let mem = r.u32_leb()?;
                        check_memory(mem)?;
                        Instr::MemoryFill(mem)
                    }
                    12 => {
                        let elem = r.u32_leb()?;
                        let table = r.u32_leb()?;
                        check_table(table)?;
                        if elem as usize >= m.elems.len() {
                            return invalid("table.init element index out of range");
                        }
                        Instr::TableInit { elem, table }
                    }
                    13 => {
                        let elem = r.u32_leb()?;
                        if elem as usize >= m.elems.len() {
                            return invalid("elem.drop index out of range");
                        }
                        Instr::ElemDrop(elem)
                    }
                    14 => {
                        let dst = r.u32_leb()?;
                        let src = r.u32_leb()?;
                        check_table(dst)?;
                        check_table(src)?;
                        Instr::TableCopy { dst, src }
                    }
                    15 => {
                        let table = r.u32_leb()?;
                        check_table(table)?;
                        Instr::TableGrow(table)
                    }
                    16 => {
                        let table = r.u32_leb()?;
                        check_table(table)?;
                        Instr::TableSize(table)
                    }
                    17 => {
                        let table = r.u32_leb()?;
                        check_table(table)?;
                        Instr::TableFill(table)
                    }
                    other => {
                        return Err(WasmError::Unsupported(format!("0xfc sub-opcode {other}")))
                    }
                }
            }
            // Numeric ops with no immediates.
            0x45..=0xc4 => Instr::Simple(op as u16),
            other => return Err(WasmError::Unsupported(format!("opcode {other:#04x}"))),
        };
        code.push(instr);
        if code.len() > 10_000_000 {
            return invalid("function body too large");
        }
    }
}

// ---- instantiation ----------------------------------------------------

enum FuncInst {
    Wasm(usize), // index into Module::defined
    Host(Option<HostFunc>),
}

struct Memory {
    data: Vec<u8>,
    max_pages: Option<u32>,
}

struct Table {
    elems: Vec<Option<u32>>,
    max: Option<u32>,
}

struct Global {
    ty: ValType,
    value: Value,
}

pub struct Instance {
    module: Rc<Module>,
    funcs: Vec<FuncInst>,
    memories: Vec<Memory>,
    tables: Vec<Table>,
    globals: Vec<Global>,
    elems: Vec<Option<Vec<Option<u32>>>>,
    datas: Vec<Option<Vec<u8>>>,
    limits: Limits,
}

impl Instance {
    pub fn instantiate(
        module: Rc<Module>,
        imports: Vec<Import>,
        limits: Limits,
    ) -> Result<Instance> {
        let mut provided: HashMap<(String, String), ImportKind> = HashMap::new();
        for imp in imports {
            provided.insert((imp.module, imp.name), imp.kind);
        }
        let mut funcs: Vec<FuncInst> = Vec::new();
        let mut memories: Vec<Memory> = Vec::new();
        let mut tables: Vec<Table> = Vec::new();
        let mut globals: Vec<Global> = Vec::new();
        for decl in &module.imports {
            let key = (decl.module.clone(), decl.name.clone());
            let kind = provided.remove(&key).ok_or_else(|| {
                WasmError::Invalid(format!("missing import {}.{}", decl.module, decl.name))
            })?;
            match (&decl.kind, kind) {
                (ImportDeclKind::Func(ty), ImportKind::Func(host_ty, f)) => {
                    if host_ty != module.types[*ty as usize] {
                        return invalid(format!(
                            "import {}.{} has wrong type",
                            decl.module, decl.name
                        ));
                    }
                    funcs.push(FuncInst::Host(Some(f)));
                }
                (
                    ImportDeclKind::Memory(want),
                    ImportKind::Memory {
                        initial_pages,
                        max_pages,
                    },
                ) => {
                    check_limits_match(*want, initial_pages, max_pages, "memory")?;
                    memories.push(make_memory(initial_pages, max_pages, &limits)?);
                }
                (
                    ImportDeclKind::Global(ty, mutable),
                    ImportKind::Global {
                        ty: gty,
                        mutable: gmut,
                        value,
                    },
                ) => {
                    if gty != *ty || gmut != *mutable || value.ty() != *ty {
                        return invalid("imported global mismatch");
                    }
                    globals.push(Global { ty: *ty, value });
                }
                (ImportDeclKind::Table, _) => {
                    return Err(WasmError::Unsupported("imported tables".into()))
                }
                _ => {
                    return invalid(format!(
                        "import {}.{} kind mismatch",
                        decl.module, decl.name
                    ))
                }
            }
        }
        for i in 0..module.defined.len() {
            funcs.push(FuncInst::Wasm(i));
        }
        for lim in module.tables.iter().skip(module.imported_tables) {
            if lim.min > limits.max_table_elems {
                return invalid("table initial size exceeds limit");
            }
            tables.push(Table {
                elems: vec![None; lim.min as usize],
                max: lim.max,
            });
        }
        // Imported tables are unsupported, so tables vec aligns with
        // module.tables only when imported_tables == 0 (checked above
        // because any table import errors out).
        for lim in module.memories.iter().skip(module.imported_memories) {
            memories.push(make_memory(lim.min, lim.max, &limits)?);
        }
        // Defined globals, in order (init may read imported globals).
        for (ty, _mutable, init) in module.globals.iter().skip(module.imported_globals) {
            let expr = init.as_ref().expect("defined global has init");
            let value = eval_const(expr, &globals)?;
            if value.ty() != *ty {
                return invalid("global init type mismatch");
            }
            globals.push(Global { ty: *ty, value });
        }
        let mut inst = Instance {
            elems: module.elems.iter().map(|s| Some(s.items.clone())).collect(),
            datas: module.datas.iter().map(|s| Some(s.bytes.clone())).collect(),
            module,
            funcs,
            memories,
            tables,
            globals,
            limits,
        };
        // Active element segments.
        let elem_segs: Vec<(u32, ConstExpr, Vec<Option<u32>>)> = inst
            .module
            .elems
            .iter()
            .filter_map(|seg| match &seg.kind {
                ElemKind::Active { table, offset } => {
                    Some((*table, offset.clone(), seg.items.clone()))
                }
                _ => None,
            })
            .collect();
        for (table, offset, items) in elem_segs {
            let at = eval_const(&offset, &inst.globals)?.as_i32()? as u32 as usize;
            let t = &mut inst.tables[table as usize];
            if at + items.len() > t.elems.len() {
                return trap("element segment out of bounds");
            }
            t.elems[at..at + items.len()].copy_from_slice(&items);
        }
        for (i, seg) in inst.module.elems.iter().enumerate() {
            if !matches!(seg.kind, ElemKind::Passive) {
                inst.elems[i] = None;
            }
        }
        // Active data segments.
        let data_segs: Vec<(u32, ConstExpr, Vec<u8>)> = inst
            .module
            .datas
            .iter()
            .filter_map(|seg| match &seg.kind {
                DataKind::Active { mem, offset } => Some((*mem, offset.clone(), seg.bytes.clone())),
                _ => None,
            })
            .collect();
        for (mem, offset, bytes) in data_segs {
            let at = eval_const(&offset, &inst.globals)?.as_i32()? as u32 as usize;
            let data = &mut inst.memories[mem as usize].data;
            if at + bytes.len() > data.len() {
                return trap("data segment out of bounds");
            }
            data[at..at + bytes.len()].copy_from_slice(&bytes);
        }
        for (i, seg) in inst.module.datas.iter().enumerate() {
            if matches!(seg.kind, DataKind::Active { .. }) {
                inst.datas[i] = None;
            }
        }
        if let Some(start) = inst.module.start {
            inst.call_func(start, &[])?;
        }
        Ok(inst)
    }

    pub fn module(&self) -> &Module {
        &self.module
    }

    /// Bytes of the first memory, if any (the plugin ABI memory).
    pub fn memory(&self) -> Option<&[u8]> {
        self.memories.first().map(|m| m.data.as_slice())
    }

    pub fn exported_global(&self, name: &str) -> Option<Value> {
        let &(kind, idx) = self.module.exports.get(name)?;
        if kind != 3 {
            return None;
        }
        Some(self.globals[idx as usize].value)
    }

    pub fn call_export(&mut self, name: &str, args: &[Value]) -> Result<Vec<Value>> {
        let &(kind, idx) = self
            .module
            .exports
            .get(name)
            .ok_or_else(|| WasmError::Invalid(format!("no export named {name}")))?;
        if kind != 0 {
            return invalid(format!("export {name} is not a function"));
        }
        self.call_func(idx, args)
    }

    pub fn call_func(&mut self, func: u32, args: &[Value]) -> Result<Vec<Value>> {
        let mut fuel = self.limits.fuel;
        self.invoke(func, args.to_vec(), &mut fuel)
    }

    fn func_type(&self, func: u32) -> &FuncType {
        &self.module.types[self.module.func_types[func as usize] as usize]
    }
}

fn check_limits_match(
    want: LimitsDecl,
    provided_min: u32,
    provided_max: Option<u32>,
    what: &str,
) -> Result<()> {
    if provided_min < want.min {
        return invalid(format!("imported {what} smaller than declared minimum"));
    }
    if let Some(want_max) = want.max {
        match provided_max {
            Some(pm) if pm <= want_max => {}
            _ => return invalid(format!("imported {what} maximum exceeds declaration")),
        }
    }
    Ok(())
}

fn make_memory(pages: u32, max: Option<u32>, limits: &Limits) -> Result<Memory> {
    if pages > limits.max_memory_pages {
        return invalid("memory initial size exceeds limit");
    }
    Ok(Memory {
        data: vec![0; pages as usize * 65536],
        max_pages: max,
    })
}

fn eval_const(expr: &ConstExpr, globals: &[Global]) -> Result<Value> {
    Ok(match expr {
        ConstExpr::Value(v) => *v,
        ConstExpr::GlobalGet(idx) => globals[*idx as usize].value,
        ConstExpr::RefFunc(idx) => Value::FuncRef(Some(*idx)),
    })
}

// ---- execution --------------------------------------------------------

struct Label {
    arity: usize,
    base: usize,
    target_pc: usize,
    end_pc: usize,
    is_loop: bool,
}

struct Frame {
    func: u32,
    defined: usize,
    pc: usize,
    locals: Vec<Value>,
    stack: Vec<Value>,
    labels: Vec<Label>,
}

impl Frame {
    fn pop(&mut self) -> Result<Value> {
        self.stack
            .pop()
            .ok_or_else(|| WasmError::Trap("operand stack underflow".into()))
    }
    fn pop_i32(&mut self) -> Result<i32> {
        self.pop()?.as_i32()
    }
}

enum Flow {
    Continue,
    /// Frame finished with these results.
    Return(Vec<Value>),
    /// Push a new frame for this function with these args.
    Call(u32, Vec<Value>),
}

impl Instance {
    fn invoke(&mut self, func: u32, args: Vec<Value>, fuel: &mut u64) -> Result<Vec<Value>> {
        if func as usize >= self.funcs.len() {
            return invalid("function index out of range");
        }
        check_args(self.func_type(func), &args)?;
        let mut frames: Vec<Frame> = Vec::new();
        match self.enter(func, args)? {
            Flow::Return(values) => return Ok(values),
            Flow::Call(f, a) => frames.push(self.make_frame(f, a)?),
            Flow::Continue => unreachable!(),
        }
        loop {
            let flow = {
                let frame = frames.last_mut().expect("frame");
                self.step(frame, fuel)?
            };
            match flow {
                Flow::Continue => {}
                Flow::Call(callee, args) => {
                    if frames.len() >= self.limits.max_call_depth {
                        return trap("call stack overflow");
                    }
                    match self.enter(callee, args)? {
                        Flow::Return(values) => {
                            frames
                                .last_mut()
                                .expect("caller frame")
                                .stack
                                .extend(values);
                        }
                        Flow::Call(f, a) => frames.push(self.make_frame(f, a)?),
                        Flow::Continue => unreachable!(),
                    }
                }
                Flow::Return(values) => {
                    frames.pop();
                    match frames.last_mut() {
                        Some(caller) => caller.stack.extend(values),
                        None => return Ok(values),
                    }
                }
            }
            let total_stack: usize = frames.iter().map(|f| f.stack.len()).sum();
            if total_stack > self.limits.max_stack {
                return trap("operand stack overflow");
            }
        }
    }

    /// Prepare a call: host functions run immediately, wasm functions
    /// become a new frame.
    fn enter(&mut self, func: u32, args: Vec<Value>) -> Result<Flow> {
        match &self.funcs[func as usize] {
            FuncInst::Wasm(_) => Ok(Flow::Call(func, args)),
            FuncInst::Host(_) => {
                let mut host = match &mut self.funcs[func as usize] {
                    FuncInst::Host(slot) => slot.take().expect("host function present"),
                    _ => unreachable!(),
                };
                let result = {
                    let mut caller = Caller {
                        memory: self.memories.first_mut().map(|m| &mut m.data),
                    };
                    host(&mut caller, &args)
                };
                if let FuncInst::Host(slot) = &mut self.funcs[func as usize] {
                    *slot = Some(host);
                }
                let values = result?;
                let ty = self.func_type(func).clone();
                if values.len() != ty.results.len()
                    || values.iter().zip(&ty.results).any(|(v, t)| v.ty() != *t)
                {
                    return Err(WasmError::Host(
                        "host function returned wrong results".into(),
                    ));
                }
                Ok(Flow::Return(values))
            }
        }
    }

    fn make_frame(&self, func: u32, args: Vec<Value>) -> Result<Frame> {
        let defined = match self.funcs[func as usize] {
            FuncInst::Wasm(i) => i,
            FuncInst::Host(_) => return invalid("cannot frame a host function"),
        };
        let def = &self.module.defined[defined];
        let mut locals = args;
        locals.extend(def.locals.iter().map(|t| Value::default_for(*t)));
        Ok(Frame {
            func,
            defined,
            pc: 0,
            locals,
            stack: Vec::new(),
            labels: Vec::new(),
        })
    }

    fn block_arity(&self, ty: BlockType) -> (usize, usize) {
        match ty {
            BlockType::Empty => (0, 0),
            BlockType::Val(_ty) => (0, 1),
            BlockType::Func(idx) => {
                let t = &self.module.types[idx as usize];
                (t.params.len(), t.results.len())
            }
        }
    }

    fn finish_frame(&self, frame: &Frame) -> Result<Vec<Value>> {
        let ty = self.func_type(frame.func);
        let n = ty.results.len();
        if frame.stack.len() < n {
            return trap("function returned too few values");
        }
        let values: Vec<Value> = frame.stack[frame.stack.len() - n..].to_vec();
        if values.iter().zip(&ty.results).any(|(v, t)| v.ty() != *t) {
            return trap("function returned wrong types");
        }
        Ok(values)
    }

    fn branch(&self, frame: &mut Frame, depth: u32) -> Result<Option<Flow>> {
        let depth = depth as usize;
        if depth == frame.labels.len() {
            return Ok(Some(Flow::Return(self.finish_frame(frame)?)));
        }
        let label_idx = frame.labels.len() - 1 - depth;
        let (arity, base, target, is_loop) = {
            let l = &frame.labels[label_idx];
            (l.arity, l.base, l.target_pc, l.is_loop)
        };
        if frame.stack.len() < base + arity {
            return trap("branch with too few values");
        }
        let values: Vec<Value> = frame.stack[frame.stack.len() - arity..].to_vec();
        frame.stack.truncate(base);
        frame.stack.extend(values);
        if is_loop {
            frame.labels.truncate(label_idx + 1);
        } else {
            frame.labels.truncate(label_idx);
        }
        frame.pc = target;
        Ok(None)
    }

    fn step(&mut self, frame: &mut Frame, fuel: &mut u64) -> Result<Flow> {
        if *fuel == 0 {
            return trap("out of fuel (instruction budget exceeded)");
        }
        *fuel -= 1;
        let instr = self.module.defined[frame.defined].code[frame.pc].clone();
        frame.pc += 1;
        match instr {
            Instr::Unreachable => trap("unreachable executed"),
            Instr::Nop => Ok(Flow::Continue),
            Instr::Block { ty, end_pc, .. } | Instr::Loop { ty, end_pc } => {
                let is_loop = matches!(
                    self.module.defined[frame.defined].code[frame.pc - 1],
                    Instr::Loop { .. }
                );
                let (params, results) = self.block_arity(ty);
                if frame.stack.len() < params {
                    return trap("block with too few operands");
                }
                frame.labels.push(Label {
                    arity: if is_loop { params } else { results },
                    base: frame.stack.len() - params,
                    target_pc: if is_loop { frame.pc } else { end_pc + 1 },
                    end_pc,
                    is_loop,
                });
                Ok(Flow::Continue)
            }
            Instr::If {
                ty,
                else_pc,
                end_pc,
            } => {
                let cond = frame.pop_i32()?;
                let (params, results) = self.block_arity(ty);
                if frame.stack.len() < params {
                    return trap("if with too few operands");
                }
                if cond != 0 {
                    frame.labels.push(Label {
                        arity: results,
                        base: frame.stack.len() - params,
                        target_pc: end_pc + 1,
                        end_pc,
                        is_loop: false,
                    });
                } else if let Some(else_pc) = else_pc {
                    frame.labels.push(Label {
                        arity: results,
                        base: frame.stack.len() - params,
                        target_pc: end_pc + 1,
                        end_pc,
                        is_loop: false,
                    });
                    frame.pc = else_pc + 1;
                } else {
                    // No else: block params become results only when
                    // params == results (validated modules); keep the
                    // top `results` values.
                    if frame.stack.len() < results {
                        return trap("if without else missing values");
                    }
                    let values: Vec<Value> = frame.stack[frame.stack.len() - results..].to_vec();
                    frame
                        .stack
                        .truncate(frame.stack.len() - params.max(results));
                    frame.stack.extend(values);
                    frame.pc = end_pc + 1;
                }
                Ok(Flow::Continue)
            }
            Instr::Else { end_pc } => {
                // Falling through the then-branch: normalize stack to
                // label base + arity, pop label, jump past end.
                if let Some(label) = frame.labels.pop() {
                    normalize(frame, &label)?;
                }
                frame.pc = end_pc + 1;
                Ok(Flow::Continue)
            }
            Instr::End => {
                let end_pc = frame.pc - 1;
                if frame.labels.last().is_some_and(|l| l.end_pc == end_pc) {
                    let label = frame.labels.pop().unwrap();
                    normalize(frame, &label)?;
                    Ok(Flow::Continue)
                } else {
                    Ok(Flow::Return(self.finish_frame(frame)?))
                }
            }
            Instr::Br(depth) => match self.branch(frame, depth)? {
                Some(flow) => Ok(flow),
                None => Ok(Flow::Continue),
            },
            Instr::BrIf(depth) => {
                if frame.pop_i32()? != 0 {
                    match self.branch(frame, depth)? {
                        Some(flow) => Ok(flow),
                        None => Ok(Flow::Continue),
                    }
                } else {
                    Ok(Flow::Continue)
                }
            }
            Instr::BrTable(targets, default) => {
                let idx = frame.pop_i32()? as u32 as usize;
                let depth = targets.get(idx).copied().unwrap_or(default);
                match self.branch(frame, depth)? {
                    Some(flow) => Ok(flow),
                    None => Ok(Flow::Continue),
                }
            }
            Instr::Return => Ok(Flow::Return(self.finish_frame(frame)?)),
            Instr::Call(callee) => {
                let args = pop_args(frame, self.func_type(callee))?;
                Ok(Flow::Call(callee, args))
            }
            Instr::CallIndirect { ty, table } => {
                let idx = frame.pop_i32()? as u32 as usize;
                let elem = self.tables[table as usize]
                    .elems
                    .get(idx)
                    .copied()
                    .ok_or_else(|| WasmError::Trap("call_indirect out of bounds".into()))?;
                let callee =
                    elem.ok_or_else(|| WasmError::Trap("call_indirect on null element".into()))?;
                if self.module.func_types[callee as usize] != ty
                    && self.func_type(callee) != &self.module.types[ty as usize]
                {
                    return trap("call_indirect type mismatch");
                }
                let args = pop_args(frame, &self.module.types[ty as usize].clone())?;
                Ok(Flow::Call(callee, args))
            }
            Instr::Drop => {
                frame.pop()?;
                Ok(Flow::Continue)
            }
            Instr::Select => {
                let cond = frame.pop_i32()?;
                let b = frame.pop()?;
                let a = frame.pop()?;
                if a.ty() != b.ty() {
                    return trap("select operand type mismatch");
                }
                frame.stack.push(if cond != 0 { a } else { b });
                Ok(Flow::Continue)
            }
            Instr::LocalGet(i) => {
                frame.stack.push(frame.locals[i as usize]);
                Ok(Flow::Continue)
            }
            Instr::LocalSet(i) => {
                let v = frame.pop()?;
                if v.ty() != frame.locals[i as usize].ty() {
                    return trap("local.set type mismatch");
                }
                frame.locals[i as usize] = v;
                Ok(Flow::Continue)
            }
            Instr::LocalTee(i) => {
                let v = *frame
                    .stack
                    .last()
                    .ok_or_else(|| WasmError::Trap("operand stack underflow".into()))?;
                if v.ty() != frame.locals[i as usize].ty() {
                    return trap("local.tee type mismatch");
                }
                frame.locals[i as usize] = v;
                Ok(Flow::Continue)
            }
            Instr::GlobalGet(i) => {
                frame.stack.push(self.globals[i as usize].value);
                Ok(Flow::Continue)
            }
            Instr::GlobalSet(i) => {
                let v = frame.pop()?;
                let g = &mut self.globals[i as usize];
                if v.ty() != g.ty {
                    return trap("global.set type mismatch");
                }
                g.value = v;
                Ok(Flow::Continue)
            }
            Instr::TableGet(t) => {
                let idx = frame.pop_i32()? as u32 as usize;
                let elem = self.tables[t as usize]
                    .elems
                    .get(idx)
                    .copied()
                    .ok_or_else(|| WasmError::Trap("table.get out of bounds".into()))?;
                frame.stack.push(Value::FuncRef(elem));
                Ok(Flow::Continue)
            }
            Instr::TableSet(t) => {
                let v = frame.pop()?;
                let idx = frame.pop_i32()? as u32 as usize;
                let Value::FuncRef(elem) = v else {
                    return trap("table.set expected funcref");
                };
                let table = &mut self.tables[t as usize];
                if idx >= table.elems.len() {
                    return trap("table.set out of bounds");
                }
                table.elems[idx] = elem;
                Ok(Flow::Continue)
            }
            Instr::Load { op, offset } => {
                let addr = frame.pop_i32()? as u32 as u64 + offset;
                let value = self.load(op, addr)?;
                frame.stack.push(value);
                Ok(Flow::Continue)
            }
            Instr::Store { op, offset } => {
                let value = frame.pop()?;
                let addr = frame.pop_i32()? as u32 as u64 + offset;
                self.store(op, addr, value)?;
                Ok(Flow::Continue)
            }
            Instr::MemorySize(mem) => {
                let pages = self.memories[mem as usize].data.len() / 65536;
                frame.stack.push(Value::I32(pages as i32));
                Ok(Flow::Continue)
            }
            Instr::MemoryGrow(mem) => {
                let delta = frame.pop_i32()? as u32;
                let memory = &mut self.memories[mem as usize];
                let old_pages = (memory.data.len() / 65536) as u32;
                let new_pages = old_pages.checked_add(delta);
                let ok = match new_pages {
                    Some(n) => {
                        n <= self.limits.max_memory_pages
                            && memory.max_pages.is_none_or(|max| n <= max)
                    }
                    None => false,
                };
                if ok {
                    memory.data.resize(new_pages.unwrap() as usize * 65536, 0);
                    frame.stack.push(Value::I32(old_pages as i32));
                } else {
                    frame.stack.push(Value::I32(-1));
                }
                Ok(Flow::Continue)
            }
            Instr::Const(v) => {
                frame.stack.push(v);
                Ok(Flow::Continue)
            }
            Instr::RefNull => {
                frame.stack.push(Value::FuncRef(None));
                Ok(Flow::Continue)
            }
            Instr::RefIsNull => {
                let v = frame.pop()?;
                match v {
                    Value::FuncRef(elem) => {
                        frame.stack.push(Value::I32(elem.is_none() as i32));
                        Ok(Flow::Continue)
                    }
                    _ => trap("ref.is_null expected funcref"),
                }
            }
            Instr::RefFunc(idx) => {
                frame.stack.push(Value::FuncRef(Some(idx)));
                Ok(Flow::Continue)
            }
            Instr::Simple(op) => {
                exec_simple(frame, op)?;
                Ok(Flow::Continue)
            }
            Instr::MemoryInit { data, mem } => {
                let n = frame.pop_i32()? as u32 as usize;
                let src = frame.pop_i32()? as u32 as usize;
                let dst = frame.pop_i32()? as u32 as usize;
                charge(fuel, n)?;
                let segment = self.datas[data as usize].clone().unwrap_or_default();
                if src + n > segment.len() {
                    return trap("memory.init source out of bounds");
                }
                let memory = &mut self.memories[mem as usize].data;
                if dst + n > memory.len() {
                    return trap("memory.init destination out of bounds");
                }
                memory[dst..dst + n].copy_from_slice(&segment[src..src + n]);
                Ok(Flow::Continue)
            }
            Instr::DataDrop(data) => {
                self.datas[data as usize] = None;
                Ok(Flow::Continue)
            }
            Instr::MemoryCopy { dst, src } => {
                let n = frame.pop_i32()? as u32 as usize;
                let s = frame.pop_i32()? as u32 as usize;
                let d = frame.pop_i32()? as u32 as usize;
                charge(fuel, n)?;
                if dst == src {
                    let memory = &mut self.memories[dst as usize].data;
                    if s + n > memory.len() || d + n > memory.len() {
                        return trap("memory.copy out of bounds");
                    }
                    memory.copy_within(s..s + n, d);
                } else {
                    let bytes = {
                        let memory = &self.memories[src as usize].data;
                        if s + n > memory.len() {
                            return trap("memory.copy out of bounds");
                        }
                        memory[s..s + n].to_vec()
                    };
                    let memory = &mut self.memories[dst as usize].data;
                    if d + n > memory.len() {
                        return trap("memory.copy out of bounds");
                    }
                    memory[d..d + n].copy_from_slice(&bytes);
                }
                Ok(Flow::Continue)
            }
            Instr::MemoryFill(mem) => {
                let n = frame.pop_i32()? as u32 as usize;
                let byte = frame.pop_i32()? as u8;
                let d = frame.pop_i32()? as u32 as usize;
                charge(fuel, n)?;
                let memory = &mut self.memories[mem as usize].data;
                if d + n > memory.len() {
                    return trap("memory.fill out of bounds");
                }
                memory[d..d + n].fill(byte);
                Ok(Flow::Continue)
            }
            Instr::TableInit { elem, table } => {
                let n = frame.pop_i32()? as u32 as usize;
                let src = frame.pop_i32()? as u32 as usize;
                let dst = frame.pop_i32()? as u32 as usize;
                charge(fuel, n)?;
                let segment = self.elems[elem as usize].clone().unwrap_or_default();
                if src + n > segment.len() {
                    return trap("table.init source out of bounds");
                }
                let t = &mut self.tables[table as usize];
                if dst + n > t.elems.len() {
                    return trap("table.init destination out of bounds");
                }
                t.elems[dst..dst + n].copy_from_slice(&segment[src..src + n]);
                Ok(Flow::Continue)
            }
            Instr::ElemDrop(elem) => {
                self.elems[elem as usize] = None;
                Ok(Flow::Continue)
            }
            Instr::TableCopy { dst, src } => {
                let n = frame.pop_i32()? as u32 as usize;
                let s = frame.pop_i32()? as u32 as usize;
                let d = frame.pop_i32()? as u32 as usize;
                charge(fuel, n)?;
                if dst == src {
                    let t = &mut self.tables[dst as usize];
                    if s + n > t.elems.len() || d + n > t.elems.len() {
                        return trap("table.copy out of bounds");
                    }
                    t.elems.copy_within(s..s + n, d);
                } else {
                    let items = {
                        let t = &self.tables[src as usize];
                        if s + n > t.elems.len() {
                            return trap("table.copy out of bounds");
                        }
                        t.elems[s..s + n].to_vec()
                    };
                    let t = &mut self.tables[dst as usize];
                    if d + n > t.elems.len() {
                        return trap("table.copy out of bounds");
                    }
                    t.elems[d..d + n].copy_from_slice(&items);
                }
                Ok(Flow::Continue)
            }
            Instr::TableGrow(t) => {
                let delta = frame.pop_i32()? as u32;
                let init = frame.pop()?;
                let Value::FuncRef(elem) = init else {
                    return trap("table.grow expected funcref");
                };
                let table = &mut self.tables[t as usize];
                let old = table.elems.len() as u32;
                let new = old.checked_add(delta);
                let ok = match new {
                    Some(n) => {
                        n <= self.limits.max_table_elems && table.max.is_none_or(|max| n <= max)
                    }
                    None => false,
                };
                if ok {
                    table.elems.resize(new.unwrap() as usize, elem);
                    frame.stack.push(Value::I32(old as i32));
                } else {
                    frame.stack.push(Value::I32(-1));
                }
                Ok(Flow::Continue)
            }
            Instr::TableSize(t) => {
                let n = self.tables[t as usize].elems.len();
                frame.stack.push(Value::I32(n as i32));
                Ok(Flow::Continue)
            }
            Instr::TableFill(t) => {
                let n = frame.pop_i32()? as u32 as usize;
                let v = frame.pop()?;
                let d = frame.pop_i32()? as u32 as usize;
                charge(fuel, n)?;
                let Value::FuncRef(elem) = v else {
                    return trap("table.fill expected funcref");
                };
                let table = &mut self.tables[t as usize];
                if d + n > table.elems.len() {
                    return trap("table.fill out of bounds");
                }
                table.elems[d..d + n].fill(elem);
                Ok(Flow::Continue)
            }
        }
    }

    fn load(&self, op: u8, addr: u64) -> Result<Value> {
        let mem = &self.memories[0].data;
        let bytes = |n: usize| -> Result<&[u8]> {
            if addr > mem.len() as u64 {
                return trap("memory access out of bounds");
            }
            let start = addr as usize;
            mem.get(start..start + n)
                .ok_or_else(|| WasmError::Trap("memory access out of bounds".into()))
        };
        let u8v = |b: &[u8]| b[0] as u64;
        let u16v = |b: &[u8]| u16::from_le_bytes(b.try_into().unwrap()) as u64;
        let u32v = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap()) as u64;
        let u64v = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
        Ok(match op {
            0x28 => Value::I32(u32v(bytes(4)?) as i32),
            0x29 => Value::I64(u64v(bytes(8)?) as i64),
            0x2a => Value::F32(f32::from_bits(u32v(bytes(4)?) as u32)),
            0x2b => Value::F64(f64::from_bits(u64v(bytes(8)?))),
            0x2c => Value::I32(u8v(bytes(1)?) as i8 as i32),
            0x2d => Value::I32(u8v(bytes(1)?) as i32),
            0x2e => Value::I32(u16v(bytes(2)?) as i16 as i32),
            0x2f => Value::I32(u16v(bytes(2)?) as i32),
            0x30 => Value::I64(u8v(bytes(1)?) as i8 as i64),
            0x31 => Value::I64(u8v(bytes(1)?) as i64),
            0x32 => Value::I64(u16v(bytes(2)?) as i16 as i64),
            0x33 => Value::I64(u16v(bytes(2)?) as i64),
            0x34 => Value::I64(u32v(bytes(4)?) as i32 as i64),
            0x35 => Value::I64(u32v(bytes(4)?) as i64),
            _ => unreachable!(),
        })
    }

    fn store(&mut self, op: u8, addr: u64, value: Value) -> Result<()> {
        let (bytes, n): ([u8; 8], usize) = match op {
            0x36 => (value.as_i32()?.to_le_bytes().pad(), 4),
            0x37 => (value.as_i64()?.to_le_bytes(), 8),
            0x38 => (value.as_f32()?.to_bits().to_le_bytes().pad(), 4),
            0x39 => (value.as_f64()?.to_bits().to_le_bytes(), 8),
            0x3a => ([value.as_i32()? as u8, 0, 0, 0, 0, 0, 0, 0], 1),
            0x3b => ((value.as_i32()? as u16).to_le_bytes().pad(), 2),
            0x3c => ([value.as_i64()? as u8, 0, 0, 0, 0, 0, 0, 0], 1),
            0x3d => ((value.as_i64()? as u16).to_le_bytes().pad(), 2),
            0x3e => ((value.as_i64()? as u32).to_le_bytes().pad(), 4),
            _ => unreachable!(),
        };
        let mem = &mut self.memories[0].data;
        if addr > mem.len() as u64 {
            return trap("memory access out of bounds");
        }
        let start = addr as usize;
        let slice = mem
            .get_mut(start..start + n)
            .ok_or_else(|| WasmError::Trap("memory access out of bounds".into()))?;
        slice.copy_from_slice(&bytes[..n]);
        Ok(())
    }
}

trait Pad8 {
    fn pad(self) -> [u8; 8];
}
impl Pad8 for [u8; 4] {
    fn pad(self) -> [u8; 8] {
        [self[0], self[1], self[2], self[3], 0, 0, 0, 0]
    }
}
impl Pad8 for [u8; 2] {
    fn pad(self) -> [u8; 8] {
        [self[0], self[1], 0, 0, 0, 0, 0, 0]
    }
}

fn normalize(frame: &mut Frame, label: &Label) -> Result<()> {
    if frame.stack.len() < label.base + label.arity {
        return trap("block produced too few values");
    }
    let values: Vec<Value> = frame.stack[frame.stack.len() - label.arity..].to_vec();
    frame.stack.truncate(label.base);
    frame.stack.extend(values);
    Ok(())
}

fn check_args(ty: &FuncType, args: &[Value]) -> Result<()> {
    if args.len() != ty.params.len() || args.iter().zip(&ty.params).any(|(v, t)| v.ty() != *t) {
        return trap("call argument mismatch");
    }
    Ok(())
}

fn pop_args(frame: &mut Frame, ty: &FuncType) -> Result<Vec<Value>> {
    if frame.stack.len() < ty.params.len() {
        return trap("call with too few operands");
    }
    let args: Vec<Value> = frame.stack.split_off(frame.stack.len() - ty.params.len());
    check_args(ty, &args)?;
    Ok(args)
}

fn charge(fuel: &mut u64, bytes: usize) -> Result<()> {
    let cost = (bytes as u64) / 64 + 1;
    if *fuel < cost {
        return trap("out of fuel (instruction budget exceeded)");
    }
    *fuel -= cost;
    Ok(())
}

// ---- numeric instructions ---------------------------------------------

fn cmp_val(b: bool) -> Value {
    Value::I32(b as i32)
}

fn exec_simple(frame: &mut Frame, op: u16) -> Result<()> {
    macro_rules! i32_un {
        ($f:expr) => {{
            let a = frame.pop()?.as_i32()?;
            let f: fn(i32) -> Value = $f;
            frame.stack.push(f(a));
        }};
    }
    macro_rules! i32_bin {
        ($f:expr) => {{
            let b = frame.pop()?.as_i32()?;
            let a = frame.pop()?.as_i32()?;
            let f: fn(i32, i32) -> Result<Value> = $f;
            frame.stack.push(f(a, b)?);
        }};
    }
    macro_rules! i64_un {
        ($f:expr) => {{
            let a = frame.pop()?.as_i64()?;
            let f: fn(i64) -> Value = $f;
            frame.stack.push(f(a));
        }};
    }
    macro_rules! i64_bin {
        ($f:expr) => {{
            let b = frame.pop()?.as_i64()?;
            let a = frame.pop()?.as_i64()?;
            let f: fn(i64, i64) -> Result<Value> = $f;
            frame.stack.push(f(a, b)?);
        }};
    }
    macro_rules! f32_un {
        ($f:expr) => {{
            let a = frame.pop()?.as_f32()?;
            let f: fn(f32) -> Value = $f;
            frame.stack.push(f(a));
        }};
    }
    macro_rules! f32_bin {
        ($f:expr) => {{
            let b = frame.pop()?.as_f32()?;
            let a = frame.pop()?.as_f32()?;
            let f: fn(f32, f32) -> Value = $f;
            frame.stack.push(f(a, b));
        }};
    }
    macro_rules! f64_un {
        ($f:expr) => {{
            let a = frame.pop()?.as_f64()?;
            let f: fn(f64) -> Value = $f;
            frame.stack.push(f(a));
        }};
    }
    macro_rules! f64_bin {
        ($f:expr) => {{
            let b = frame.pop()?.as_f64()?;
            let a = frame.pop()?.as_f64()?;
            let f: fn(f64, f64) -> Value = $f;
            frame.stack.push(f(a, b));
        }};
    }
    match op {
        // i32 comparisons
        0x45 => i32_un!(|a| cmp_val(a == 0)),
        0x46 => i32_bin!(|a, b| Ok(cmp_val(a == b))),
        0x47 => i32_bin!(|a, b| Ok(cmp_val(a != b))),
        0x48 => i32_bin!(|a, b| Ok(cmp_val(a < b))),
        0x49 => i32_bin!(|a, b| Ok(cmp_val((a as u32) < (b as u32)))),
        0x4a => i32_bin!(|a, b| Ok(cmp_val(a > b))),
        0x4b => i32_bin!(|a, b| Ok(cmp_val((a as u32) > (b as u32)))),
        0x4c => i32_bin!(|a, b| Ok(cmp_val(a <= b))),
        0x4d => i32_bin!(|a, b| Ok(cmp_val((a as u32) <= (b as u32)))),
        0x4e => i32_bin!(|a, b| Ok(cmp_val(a >= b))),
        0x4f => i32_bin!(|a, b| Ok(cmp_val((a as u32) >= (b as u32)))),
        // i64 comparisons
        0x50 => i64_un!(|a| cmp_val(a == 0)),
        0x51 => i64_bin!(|a, b| Ok(cmp_val(a == b))),
        0x52 => i64_bin!(|a, b| Ok(cmp_val(a != b))),
        0x53 => i64_bin!(|a, b| Ok(cmp_val(a < b))),
        0x54 => i64_bin!(|a, b| Ok(cmp_val((a as u64) < (b as u64)))),
        0x55 => i64_bin!(|a, b| Ok(cmp_val(a > b))),
        0x56 => i64_bin!(|a, b| Ok(cmp_val((a as u64) > (b as u64)))),
        0x57 => i64_bin!(|a, b| Ok(cmp_val(a <= b))),
        0x58 => i64_bin!(|a, b| Ok(cmp_val((a as u64) <= (b as u64)))),
        0x59 => i64_bin!(|a, b| Ok(cmp_val(a >= b))),
        0x5a => i64_bin!(|a, b| Ok(cmp_val((a as u64) >= (b as u64)))),
        // f32 comparisons
        0x5b => f32_bin!(|a, b| cmp_val(a == b)),
        0x5c => f32_bin!(|a, b| cmp_val(a != b)),
        0x5d => f32_bin!(|a, b| cmp_val(a < b)),
        0x5e => f32_bin!(|a, b| cmp_val(a > b)),
        0x5f => f32_bin!(|a, b| cmp_val(a <= b)),
        0x60 => f32_bin!(|a, b| cmp_val(a >= b)),
        // f64 comparisons
        0x61 => f64_bin!(|a, b| cmp_val(a == b)),
        0x62 => f64_bin!(|a, b| cmp_val(a != b)),
        0x63 => f64_bin!(|a, b| cmp_val(a < b)),
        0x64 => f64_bin!(|a, b| cmp_val(a > b)),
        0x65 => f64_bin!(|a, b| cmp_val(a <= b)),
        0x66 => f64_bin!(|a, b| cmp_val(a >= b)),
        // i32 arithmetic
        0x67 => i32_un!(|a| Value::I32(a.leading_zeros() as i32)),
        0x68 => i32_un!(|a| Value::I32(a.trailing_zeros() as i32)),
        0x69 => i32_un!(|a| Value::I32(a.count_ones() as i32)),
        0x6a => i32_bin!(|a, b| Ok(Value::I32(a.wrapping_add(b)))),
        0x6b => i32_bin!(|a, b| Ok(Value::I32(a.wrapping_sub(b)))),
        0x6c => i32_bin!(|a, b| Ok(Value::I32(a.wrapping_mul(b)))),
        0x6d => i32_bin!(|a, b| {
            if b == 0 {
                trap("integer divide by zero")
            } else if a == i32::MIN && b == -1 {
                trap("integer overflow")
            } else {
                Ok(Value::I32(a / b))
            }
        }),
        0x6e => i32_bin!(|a, b| {
            if b == 0 {
                trap("integer divide by zero")
            } else {
                Ok(Value::I32(((a as u32) / (b as u32)) as i32))
            }
        }),
        0x6f => i32_bin!(|a, b| {
            if b == 0 {
                trap("integer divide by zero")
            } else if a == i32::MIN && b == -1 {
                Ok(Value::I32(0))
            } else {
                Ok(Value::I32(a % b))
            }
        }),
        0x70 => i32_bin!(|a, b| {
            if b == 0 {
                trap("integer divide by zero")
            } else {
                Ok(Value::I32(((a as u32) % (b as u32)) as i32))
            }
        }),
        0x71 => i32_bin!(|a, b| Ok(Value::I32(a & b))),
        0x72 => i32_bin!(|a, b| Ok(Value::I32(a | b))),
        0x73 => i32_bin!(|a, b| Ok(Value::I32(a ^ b))),
        0x74 => i32_bin!(|a, b| Ok(Value::I32(a.wrapping_shl(b as u32)))),
        0x75 => i32_bin!(|a, b| Ok(Value::I32(a.wrapping_shr(b as u32)))),
        0x76 => i32_bin!(|a, b| Ok(Value::I32(((a as u32).wrapping_shr(b as u32)) as i32))),
        0x77 => i32_bin!(|a, b| Ok(Value::I32(a.rotate_left(b as u32)))),
        0x78 => i32_bin!(|a, b| Ok(Value::I32(a.rotate_right(b as u32)))),
        // i64 arithmetic
        0x79 => i64_un!(|a| Value::I64(a.leading_zeros() as i64)),
        0x7a => i64_un!(|a| Value::I64(a.trailing_zeros() as i64)),
        0x7b => i64_un!(|a| Value::I64(a.count_ones() as i64)),
        0x7c => i64_bin!(|a, b| Ok(Value::I64(a.wrapping_add(b)))),
        0x7d => i64_bin!(|a, b| Ok(Value::I64(a.wrapping_sub(b)))),
        0x7e => i64_bin!(|a, b| Ok(Value::I64(a.wrapping_mul(b)))),
        0x7f => i64_bin!(|a, b| {
            if b == 0 {
                trap("integer divide by zero")
            } else if a == i64::MIN && b == -1 {
                trap("integer overflow")
            } else {
                Ok(Value::I64(a / b))
            }
        }),
        0x80 => i64_bin!(|a, b| {
            if b == 0 {
                trap("integer divide by zero")
            } else {
                Ok(Value::I64(((a as u64) / (b as u64)) as i64))
            }
        }),
        0x81 => i64_bin!(|a, b| {
            if b == 0 {
                trap("integer divide by zero")
            } else if a == i64::MIN && b == -1 {
                Ok(Value::I64(0))
            } else {
                Ok(Value::I64(a % b))
            }
        }),
        0x82 => i64_bin!(|a, b| {
            if b == 0 {
                trap("integer divide by zero")
            } else {
                Ok(Value::I64(((a as u64) % (b as u64)) as i64))
            }
        }),
        0x83 => i64_bin!(|a, b| Ok(Value::I64(a & b))),
        0x84 => i64_bin!(|a, b| Ok(Value::I64(a | b))),
        0x85 => i64_bin!(|a, b| Ok(Value::I64(a ^ b))),
        0x86 => i64_bin!(|a, b| Ok(Value::I64(a.wrapping_shl(b as u32)))),
        0x87 => i64_bin!(|a, b| Ok(Value::I64(a.wrapping_shr(b as u32)))),
        0x88 => i64_bin!(|a, b| Ok(Value::I64(((a as u64).wrapping_shr(b as u32)) as i64))),
        0x89 => i64_bin!(|a, b| Ok(Value::I64(a.rotate_left(b as u32)))),
        0x8a => i64_bin!(|a, b| Ok(Value::I64(a.rotate_right(b as u32)))),
        // f32 arithmetic
        0x8b => f32_un!(|a| Value::F32(a.abs())),
        0x8c => f32_un!(|a| Value::F32(-a)),
        0x8d => f32_un!(|a| Value::F32(a.ceil())),
        0x8e => f32_un!(|a| Value::F32(a.floor())),
        0x8f => f32_un!(|a| Value::F32(a.trunc())),
        0x90 => f32_un!(|a| Value::F32(a.round_ties_even())),
        0x91 => f32_un!(|a| Value::F32(a.sqrt())),
        0x92 => f32_bin!(|a, b| Value::F32(a + b)),
        0x93 => f32_bin!(|a, b| Value::F32(a - b)),
        0x94 => f32_bin!(|a, b| Value::F32(a * b)),
        0x95 => f32_bin!(|a, b| Value::F32(a / b)),
        0x96 => f32_bin!(|a, b| Value::F32(wasm_min_f32(a, b))),
        0x97 => f32_bin!(|a, b| Value::F32(wasm_max_f32(a, b))),
        0x98 => f32_bin!(|a, b| Value::F32(a.copysign(b))),
        // f64 arithmetic
        0x99 => f64_un!(|a| Value::F64(a.abs())),
        0x9a => f64_un!(|a| Value::F64(-a)),
        0x9b => f64_un!(|a| Value::F64(a.ceil())),
        0x9c => f64_un!(|a| Value::F64(a.floor())),
        0x9d => f64_un!(|a| Value::F64(a.trunc())),
        0x9e => f64_un!(|a| Value::F64(a.round_ties_even())),
        0x9f => f64_un!(|a| Value::F64(a.sqrt())),
        0xa0 => f64_bin!(|a, b| Value::F64(a + b)),
        0xa1 => f64_bin!(|a, b| Value::F64(a - b)),
        0xa2 => f64_bin!(|a, b| Value::F64(a * b)),
        0xa3 => f64_bin!(|a, b| Value::F64(a / b)),
        0xa4 => f64_bin!(|a, b| Value::F64(wasm_min_f64(a, b))),
        0xa5 => f64_bin!(|a, b| Value::F64(wasm_max_f64(a, b))),
        0xa6 => f64_bin!(|a, b| Value::F64(a.copysign(b))),
        // conversions
        0xa7 => i64_un!(|a| Value::I32(a as i32)),
        0xa8 => {
            let a = frame.pop()?.as_f32()?;
            frame.stack.push(Value::I32(trunc_f64_i32(a as f64)?));
        }
        0xa9 => {
            let a = frame.pop()?.as_f32()?;
            frame
                .stack
                .push(Value::I32(trunc_f64_u32(a as f64)? as i32));
        }
        0xaa => {
            let a = frame.pop()?.as_f64()?;
            frame.stack.push(Value::I32(trunc_f64_i32(a)?));
        }
        0xab => {
            let a = frame.pop()?.as_f64()?;
            frame.stack.push(Value::I32(trunc_f64_u32(a)? as i32));
        }
        0xac => i32_un!(|a| Value::I64(a as i64)),
        0xad => i32_un!(|a| Value::I64(a as u32 as i64)),
        0xae => {
            let a = frame.pop()?.as_f32()?;
            frame.stack.push(Value::I64(trunc_f64_i64(a as f64)?));
        }
        0xaf => {
            let a = frame.pop()?.as_f32()?;
            frame
                .stack
                .push(Value::I64(trunc_f64_u64(a as f64)? as i64));
        }
        0xb0 => {
            let a = frame.pop()?.as_f64()?;
            frame.stack.push(Value::I64(trunc_f64_i64(a)?));
        }
        0xb1 => {
            let a = frame.pop()?.as_f64()?;
            frame.stack.push(Value::I64(trunc_f64_u64(a)? as i64));
        }
        0xb2 => i32_un!(|a| Value::F32(a as f32)),
        0xb3 => i32_un!(|a| Value::F32(a as u32 as f32)),
        0xb4 => i64_un!(|a| Value::F32(a as f32)),
        0xb5 => i64_un!(|a| Value::F32(a as u64 as f32)),
        0xb6 => f64_un!(|a| Value::F32(a as f32)),
        0xb7 => i32_un!(|a| Value::F64(a as f64)),
        0xb8 => i32_un!(|a| Value::F64(a as u32 as f64)),
        0xb9 => i64_un!(|a| Value::F64(a as f64)),
        0xba => i64_un!(|a| Value::F64(a as u64 as f64)),
        0xbb => f32_un!(|a| Value::F64(a as f64)),
        0xbc => f32_un!(|a| Value::I32(a.to_bits() as i32)),
        0xbd => f64_un!(|a| Value::I64(a.to_bits() as i64)),
        0xbe => i32_un!(|a| Value::F32(f32::from_bits(a as u32))),
        0xbf => i64_un!(|a| Value::F64(f64::from_bits(a as u64))),
        // sign extension
        0xc0 => i32_un!(|a| Value::I32(a as i8 as i32)),
        0xc1 => i32_un!(|a| Value::I32(a as i16 as i32)),
        0xc2 => i64_un!(|a| Value::I64(a as i8 as i64)),
        0xc3 => i64_un!(|a| Value::I64(a as i16 as i64)),
        0xc4 => i64_un!(|a| Value::I64(a as i32 as i64)),
        // saturating truncation
        0xfc00 => {
            let a = frame.pop()?.as_f32()? as f64;
            frame.stack.push(Value::I32(sat_i32(a)));
        }
        0xfc01 => {
            let a = frame.pop()?.as_f32()? as f64;
            frame.stack.push(Value::I32(sat_u32(a) as i32));
        }
        0xfc02 => {
            let a = frame.pop()?.as_f64()?;
            frame.stack.push(Value::I32(sat_i32(a)));
        }
        0xfc03 => {
            let a = frame.pop()?.as_f64()?;
            frame.stack.push(Value::I32(sat_u32(a) as i32));
        }
        0xfc04 => {
            let a = frame.pop()?.as_f32()? as f64;
            frame.stack.push(Value::I64(sat_i64(a)));
        }
        0xfc05 => {
            let a = frame.pop()?.as_f32()? as f64;
            frame.stack.push(Value::I64(sat_u64(a) as i64));
        }
        0xfc06 => {
            let a = frame.pop()?.as_f64()?;
            frame.stack.push(Value::I64(sat_i64(a)));
        }
        0xfc07 => {
            let a = frame.pop()?.as_f64()?;
            frame.stack.push(Value::I64(sat_u64(a) as i64));
        }
        other => return Err(WasmError::Unsupported(format!("opcode {other:#06x}"))),
    }
    Ok(())
}

fn wasm_min_f32(a: f32, b: f32) -> f32 {
    if a.is_nan() || b.is_nan() {
        f32::NAN
    } else if a == b {
        if a.is_sign_negative() || b.is_sign_negative() {
            -0.0
        } else {
            0.0
        }
    } else {
        a.min(b)
    }
}
fn wasm_max_f32(a: f32, b: f32) -> f32 {
    if a.is_nan() || b.is_nan() {
        f32::NAN
    } else if a == b {
        if a.is_sign_positive() || b.is_sign_positive() {
            0.0
        } else {
            -0.0
        }
    } else {
        a.max(b)
    }
}
fn wasm_min_f64(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        f64::NAN
    } else if a == b {
        if a.is_sign_negative() || b.is_sign_negative() {
            -0.0
        } else {
            0.0
        }
    } else {
        a.min(b)
    }
}
fn wasm_max_f64(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        f64::NAN
    } else if a == b {
        if a.is_sign_positive() || b.is_sign_positive() {
            0.0
        } else {
            -0.0
        }
    } else {
        a.max(b)
    }
}

fn trunc_f64_i32(a: f64) -> Result<i32> {
    if a.is_nan() {
        return trap("invalid conversion to integer");
    }
    let t = a.trunc();
    if t < i32::MIN as f64 || t > i32::MAX as f64 {
        return trap("integer overflow in conversion");
    }
    Ok(t as i32)
}
fn trunc_f64_u32(a: f64) -> Result<u32> {
    if a.is_nan() {
        return trap("invalid conversion to integer");
    }
    let t = a.trunc();
    if t <= -1.0 || t > u32::MAX as f64 {
        return trap("integer overflow in conversion");
    }
    Ok(t as u32)
}
fn trunc_f64_i64(a: f64) -> Result<i64> {
    if a.is_nan() {
        return trap("invalid conversion to integer");
    }
    let t = a.trunc();
    if t < i64::MIN as f64 || t >= 9223372036854775808.0 {
        return trap("integer overflow in conversion");
    }
    Ok(t as i64)
}
fn trunc_f64_u64(a: f64) -> Result<u64> {
    if a.is_nan() {
        return trap("invalid conversion to integer");
    }
    let t = a.trunc();
    if t <= -1.0 || t >= 18446744073709551616.0 {
        return trap("integer overflow in conversion");
    }
    Ok(t as u64)
}
fn sat_i32(a: f64) -> i32 {
    if a.is_nan() {
        0
    } else if a >= i32::MAX as f64 {
        i32::MAX
    } else if a <= i32::MIN as f64 {
        i32::MIN
    } else {
        a.trunc() as i32
    }
}
fn sat_u32(a: f64) -> u32 {
    if a.is_nan() || a <= 0.0 {
        0
    } else if a >= u32::MAX as f64 {
        u32::MAX
    } else {
        a.trunc() as u32
    }
}
fn sat_i64(a: f64) -> i64 {
    if a.is_nan() {
        0
    } else if a >= 9223372036854775808.0 {
        i64::MAX
    } else if a <= i64::MIN as f64 {
        i64::MIN
    } else {
        a.trunc() as i64
    }
}
fn sat_u64(a: f64) -> u64 {
    if a.is_nan() || a <= 0.0 {
        0
    } else if a >= 18446744073709551616.0 {
        u64::MAX
    } else {
        a.trunc() as u64
    }
}

/// Tiny hand-assembler for tests (also used by plugin runtime tests).
#[cfg(test)]
#[allow(dead_code)]
pub(crate) mod testkit {
    pub fn leb_u(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                return out;
            }
        }
    }
    pub fn leb_i(mut v: i64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            let done = (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0);
            if !done {
                b |= 0x80;
            }
            out.push(b);
            if done {
                return out;
            }
        }
    }
    pub fn section(id: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![id];
        out.extend(leb_u(body.len() as u64));
        out.extend_from_slice(body);
        out
    }
    pub fn vec_of(items: &[Vec<u8>]) -> Vec<u8> {
        let mut out = leb_u(items.len() as u64);
        for item in items {
            out.extend_from_slice(item);
        }
        out
    }
    pub fn name(s: &str) -> Vec<u8> {
        let mut out = leb_u(s.len() as u64);
        out.extend_from_slice(s.as_bytes());
        out
    }
    pub const I32: u8 = 0x7f;
    pub const I64: u8 = 0x7e;
    pub const F32: u8 = 0x7d;
    pub const F64: u8 = 0x7c;
    pub fn func_type(params: &[u8], results: &[u8]) -> Vec<u8> {
        let mut out = vec![0x60];
        out.extend(leb_u(params.len() as u64));
        out.extend_from_slice(params);
        out.extend(leb_u(results.len() as u64));
        out.extend_from_slice(results);
        out
    }
    pub fn code(locals: &[(u32, u8)], body: &[u8]) -> Vec<u8> {
        let mut inner = leb_u(locals.len() as u64);
        for (count, ty) in locals {
            inner.extend(leb_u(*count as u64));
            inner.push(*ty);
        }
        inner.extend_from_slice(body);
        let mut out = leb_u(inner.len() as u64);
        out.extend(inner);
        out
    }
    pub fn export(name_str: &str, kind: u8, idx: u32) -> Vec<u8> {
        let mut out = name(name_str);
        out.push(kind);
        out.extend(leb_u(idx as u64));
        out
    }
    pub fn module(sections: &[Vec<u8>]) -> Vec<u8> {
        let mut out = b"\0asm\x01\0\0\0".to_vec();
        for s in sections {
            out.extend_from_slice(s);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;

    fn instantiate(bytes: &[u8]) -> Instance {
        let module = Rc::new(Module::parse(bytes).unwrap());
        Instance::instantiate(module, vec![], Limits::default()).unwrap()
    }

    fn basic_module() -> Vec<u8> {
        // types: 0:(i32,i32)->i32 1:(i32)->i32 2:()->(i32,i32) 3:()->i32
        let types = section(
            1,
            &vec_of(&[
                func_type(&[I32, I32], &[I32]),
                func_type(&[I32], &[I32]),
                func_type(&[], &[I32, I32]),
                func_type(&[], &[I32]),
            ]),
        );
        let funcs = section(3, &vec_of(&[vec![0], vec![1], vec![1], vec![1], vec![3]]));
        let exports = section(
            7,
            &vec_of(&[
                export("add", 0, 0),
                export("sum", 0, 1),
                export("classify", 0, 2),
                export("pick", 0, 3),
                export("pair_sum", 0, 4),
            ]),
        );
        let add = code(&[], &[0x20, 0, 0x20, 1, 0x6a, 0x0b]);
        // sum(n): acc=0, i=1; loop { if i>n break; acc+=i; i+=1 }
        let sum = code(
            &[(2, I32)],
            &[
                0x41, 0, 0x21, 1, // acc = 0
                0x41, 1, 0x21, 2, // i = 1
                0x02, 0x40, // block (break target)
                0x03, 0x40, // loop
                0x20, 2, 0x20, 0, 0x4a, // i > n
                0x04, 0x40, 0x0c, 2, 0x0b, // if { br block }
                0x20, 1, 0x20, 2, 0x6a, 0x21, 1, // acc += i
                0x20, 2, 0x41, 1, 0x6a, 0x21, 2, // i += 1
                0x0c, 0,    // br loop
                0x0b, // end loop
                0x0b, // end block
                0x20, 1, 0x0b,
            ],
        );
        let classify = code(
            &[],
            &[
                0x20, 0, 0x04, 0x7f, // if (result i32)
                0x41, 1, 0x05, // 1 else
                0x41, 2, 0x0b, 0x0b,
            ],
        );
        let pick = code(
            &[],
            &[
                0x02, 0x7f, // block out (result i32)
                0x02, 0x40, // block b
                0x02, 0x40, // block a
                0x41, 30, 0x20, 0, 0x0e, 2, 0, 1, 2,    // br_table a b out
                0x0b, // end a
                0x41, 10, 0x0c, 1,    // 10; br out
                0x0b, // end b
                0x41, 20, 0x0b, // 20; end out
                0x0b,
            ],
        );
        let pair_sum = code(
            &[],
            &[0x02, 2, 0x41, 1, 0x41, 2, 0x0b, 0x6a, 0x0b], // block (type 2) {1 2} add
        );
        let codes = section(10, &vec_of(&[add, sum, classify, pick, pair_sum]));
        module(&[types, funcs, exports, codes])
    }

    #[test]
    fn arithmetic_and_control_flow() {
        let mut inst = instantiate(&basic_module());
        assert_eq!(
            inst.call_export("add", &[Value::I32(19), Value::I32(23)])
                .unwrap(),
            vec![Value::I32(42)]
        );
        assert_eq!(
            inst.call_export("sum", &[Value::I32(100)]).unwrap(),
            vec![Value::I32(5050)]
        );
        assert_eq!(
            inst.call_export("classify", &[Value::I32(1)]).unwrap(),
            vec![Value::I32(1)]
        );
        assert_eq!(
            inst.call_export("classify", &[Value::I32(0)]).unwrap(),
            vec![Value::I32(2)]
        );
        for (idx, want) in [(0, 10), (1, 20), (2, 30), (99, 30)] {
            assert_eq!(
                inst.call_export("pick", &[Value::I32(idx)]).unwrap(),
                vec![Value::I32(want)],
                "pick({idx})"
            );
        }
        assert_eq!(
            inst.call_export("pair_sum", &[]).unwrap(),
            vec![Value::I32(3)]
        );
    }

    #[test]
    fn memory_globals_data_and_grow() {
        // types 0:(i32)->i32 1:(i32,i32)->() 2:()->i32 3:()->()
        let types = section(
            1,
            &vec_of(&[
                func_type(&[I32], &[I32]),
                func_type(&[I32, I32], &[]),
                func_type(&[], &[I32]),
                func_type(&[], &[]),
            ]),
        );
        let funcs = section(
            3,
            &vec_of(&[vec![0], vec![1], vec![0], vec![2], vec![3], vec![2]]),
        );
        let mem = section(5, &vec_of(&[vec![0, 1]])); // memory 1 page
        let globals = section(6, &vec_of(&[vec![I32, 1, 0x41, 7, 0x0b]]));
        let exports = section(
            7,
            &vec_of(&[
                export("load8", 0, 0),
                export("store8", 0, 1),
                export("grow", 0, 2),
                export("size", 0, 3),
                export("init_passive", 0, 4),
                export("counter", 0, 5),
                export("memory", 2, 0),
                export("g", 3, 0),
            ]),
        );
        let start = section(8, &[5]); // counter() runs at instantiation... see below
        let datacount = section(12, &[2]);
        let load8 = code(&[], &[0x20, 0, 0x2d, 0, 0, 0x0b]);
        let store8 = code(&[], &[0x20, 0, 0x20, 1, 0x3a, 0, 0, 0x0b]);
        let grow = code(&[], &[0x20, 0, 0x40, 0, 0x0b]);
        let size = code(&[], &[0x3f, 0, 0x0b]);
        // memory.init data=1 mem=0: dst=100 src=0 n=5
        let init_passive = code(
            &[],
            &[0x41, 0xe4, 0x00, 0x41, 0, 0x41, 5, 0xfc, 8, 1, 0, 0x0b],
        );
        // counter: g += 1; return g
        let counter = code(
            &[],
            &[0x23, 0, 0x41, 1, 0x6a, 0x22, 0, 0x24, 0, 0x20, 0, 0x0b],
        );
        // counter has a local; fix locals decl:
        let counter = {
            let _ = counter;
            code(
                &[(1, I32)],
                &[0x23, 0, 0x41, 1, 0x6a, 0x22, 0, 0x24, 0, 0x20, 0, 0x0b],
            )
        };
        let codes = section(
            10,
            &vec_of(&[load8, store8, grow, size, init_passive, counter]),
        );
        // data: active "hello" at 16, passive "world"
        let mut active = vec![0, 0x41, 16, 0x0b];
        active.extend(leb_u(5));
        active.extend_from_slice(b"hello");
        let mut passive = vec![1];
        passive.extend(leb_u(5));
        passive.extend_from_slice(b"world");
        let datas = section(11, &vec_of(&[active, passive]));
        // Start must be []->[]; counter is ()->i32, so use a wrapper
        // instead: drop the start section and check counter manually.
        let _ = start;
        let bytes = module(&[types, funcs, mem, globals, exports, datacount, codes, datas]);
        let mut inst = instantiate(&bytes);
        assert_eq!(&inst.memory().unwrap()[16..21], b"hello");
        assert_eq!(
            inst.call_export("load8", &[Value::I32(16)]).unwrap(),
            vec![Value::I32(b'h' as i32)]
        );
        inst.call_export("store8", &[Value::I32(16), Value::I32(b'H' as i32)])
            .unwrap();
        assert_eq!(&inst.memory().unwrap()[16..21], b"Hello");
        inst.call_export("init_passive", &[]).unwrap();
        assert_eq!(&inst.memory().unwrap()[100..105], b"world");
        assert_eq!(inst.call_export("size", &[]).unwrap(), vec![Value::I32(1)]);
        assert_eq!(
            inst.call_export("grow", &[Value::I32(2)]).unwrap(),
            vec![Value::I32(1)]
        );
        assert_eq!(inst.call_export("size", &[]).unwrap(), vec![Value::I32(3)]);
        // Grow past the limit fails with -1, not a trap.
        assert_eq!(
            inst.call_export("grow", &[Value::I32(100_000)]).unwrap(),
            vec![Value::I32(-1)]
        );
        // Out-of-bounds load traps.
        let err = inst.call_export("load8", &[Value::I32(10_000_000)]);
        assert!(matches!(err, Err(WasmError::Trap(_))), "{err:?}");
        // Global counter.
        assert_eq!(inst.exported_global("g"), Some(Value::I32(7)));
        assert_eq!(
            inst.call_export("counter", &[]).unwrap(),
            vec![Value::I32(8)]
        );
        assert_eq!(
            inst.call_export("counter", &[]).unwrap(),
            vec![Value::I32(9)]
        );
    }

    #[test]
    fn table_call_indirect_and_start() {
        // types 0:(i32)->i32 1:(i32,i32)->i32 2:()->() 3:()->i32
        let types = section(
            1,
            &vec_of(&[
                func_type(&[I32], &[I32]),
                func_type(&[I32, I32], &[I32]),
                func_type(&[], &[]),
                func_type(&[], &[I32]),
            ]),
        );
        let funcs = section(3, &vec_of(&[vec![0], vec![0], vec![1], vec![2], vec![3]]));
        let table = section(4, &vec_of(&[vec![0x70, 0, 2]]));
        let globals = section(6, &vec_of(&[vec![I32, 1, 0x41, 0, 0x0b]]));
        let exports = section(
            7,
            &vec_of(&[export("apply", 0, 2), export("started", 0, 4)]),
        );
        let start = section(8, &[3]);
        // elem active offset 0: [0, 1]
        let elem = section(9, &vec_of(&[vec![0, 0x41, 0, 0x0b, 2, 0, 1]]));
        let inc = code(&[], &[0x20, 0, 0x41, 1, 0x6a, 0x0b]);
        let dec = code(&[], &[0x20, 0, 0x41, 1, 0x6b, 0x0b]);
        // apply(value, index) = table[index](value)
        let apply = code(&[], &[0x20, 0, 0x20, 1, 0x11, 0, 0, 0x0b]);
        // on_start: g = 42
        let on_start = code(&[], &[0x41, 42, 0x24, 0, 0x0b]);
        let started = code(&[], &[0x23, 0, 0x0b]);
        let codes = section(10, &vec_of(&[inc, dec, apply, on_start, started]));
        let bytes = module(&[types, funcs, table, globals, exports, start, elem, codes]);
        let mut inst = instantiate(&bytes);
        assert_eq!(
            inst.call_export("started", &[]).unwrap(),
            vec![Value::I32(42)]
        );
        assert_eq!(
            inst.call_export("apply", &[Value::I32(10), Value::I32(0)])
                .unwrap(),
            vec![Value::I32(11)]
        );
        assert_eq!(
            inst.call_export("apply", &[Value::I32(10), Value::I32(1)])
                .unwrap(),
            vec![Value::I32(9)]
        );
        assert!(matches!(
            inst.call_export("apply", &[Value::I32(10), Value::I32(5)]),
            Err(WasmError::Trap(_))
        ));
    }

    #[test]
    fn host_import_and_float_i64() {
        // types 0:(i32)->i32 1:(f64,f64)->f64 2:(i64,i64)->i64
        let types = section(
            1,
            &vec_of(&[
                func_type(&[I32], &[I32]),
                func_type(&[F64, F64], &[F64]),
                func_type(&[I64, I64], &[I64]),
            ]),
        );
        let mut import = name("env");
        import.extend(name("add_one"));
        import.extend([0, 0]);
        let imports = section(2, &vec_of(&[import]));
        let funcs = section(3, &vec_of(&[vec![0], vec![1], vec![2]]));
        let exports = section(
            7,
            &vec_of(&[
                export("via_host", 0, 1),
                export("fadd", 0, 2),
                export("idiv", 0, 3),
            ]),
        );
        let via_host = code(&[], &[0x20, 0, 0x10, 0, 0x0b]);
        let fadd = code(&[], &[0x20, 0, 0x20, 1, 0xa0, 0x0b]);
        let idiv = code(&[], &[0x20, 0, 0x20, 1, 0x7f, 0x0b]);
        let codes = section(10, &vec_of(&[via_host, fadd, idiv]));
        let bytes = module(&[types, imports, funcs, exports, codes]);
        let module = Rc::new(Module::parse(&bytes).unwrap());
        // Missing import is an error.
        assert!(Instance::instantiate(module.clone(), vec![], Limits::default()).is_err());
        let mut inst = Instance::instantiate(
            module,
            vec![Import::func(
                "env",
                "add_one",
                FuncType::new(vec![ValType::I32], vec![ValType::I32]),
                |_caller, args| Ok(vec![Value::I32(args[0].as_i32()? + 1)]),
            )],
            Limits::default(),
        )
        .unwrap();
        assert_eq!(
            inst.call_export("via_host", &[Value::I32(41)]).unwrap(),
            vec![Value::I32(42)]
        );
        assert_eq!(
            inst.call_export("fadd", &[Value::F64(1.5), Value::F64(2.25)])
                .unwrap(),
            vec![Value::F64(3.75)]
        );
        assert_eq!(
            inst.call_export("idiv", &[Value::I64(-7), Value::I64(2)])
                .unwrap(),
            vec![Value::I64(-3)]
        );
        assert!(matches!(
            inst.call_export("idiv", &[Value::I64(1), Value::I64(0)]),
            Err(WasmError::Trap(_))
        ));
    }

    #[test]
    fn fuel_and_recursion_limits() {
        // types 0:()->()
        let types = section(1, &vec_of(&[func_type(&[], &[])]));
        let funcs = section(3, &vec_of(&[vec![0], vec![0]]));
        let exports = section(7, &vec_of(&[export("spin", 0, 0), export("recurse", 0, 1)]));
        let spin = code(&[], &[0x03, 0x40, 0x0c, 0, 0x0b, 0x0b]);
        let recurse = code(&[], &[0x10, 1, 0x0b]);
        let codes = section(10, &vec_of(&[spin, recurse]));
        let bytes = module(&[types, funcs, exports, codes]);
        let module = Rc::new(Module::parse(&bytes).unwrap());
        let limits = Limits {
            fuel: 10_000,
            ..Limits::default()
        };
        let mut inst = Instance::instantiate(module, vec![], limits).unwrap();
        let err = inst.call_export("spin", &[]);
        assert!(
            matches!(&err, Err(WasmError::Trap(m)) if m.contains("fuel")),
            "{err:?}"
        );
        let err = inst.call_export("recurse", &[]);
        assert!(
            matches!(&err, Err(WasmError::Trap(m)) if m.contains("call stack")),
            "{err:?}"
        );
    }

    #[test]
    fn invalid_modules_rejected() {
        assert!(Module::parse(b"not wasm").is_err());
        assert!(Module::parse(b"\0asm\x01\0\0\0\x01\x05\x01\x60").is_err());
        // Branch depth out of range.
        let types = section(1, &vec_of(&[func_type(&[], &[])]));
        let funcs = section(3, &vec_of(&[vec![0]]));
        let bad_br = code(&[], &[0x0c, 5, 0x0b]);
        let codes = section(10, &vec_of(&[bad_br]));
        assert!(Module::parse(&module(&[types.clone(), funcs.clone(), codes])).is_err());
        // Alignment exceeding natural alignment.
        let types2 = section(1, &vec_of(&[func_type(&[I32], &[I32])]));
        let mem = section(5, &vec_of(&[vec![0, 1]]));
        let bad_align = code(&[], &[0x20, 0, 0x28, 3, 0, 0x0b]);
        let codes2 = section(10, &vec_of(&[bad_align]));
        assert!(Module::parse(&module(&[types2, funcs, mem, codes2])).is_err());
        // Duplicate export.
        let exports = section(7, &vec_of(&[export("x", 0, 0), export("x", 0, 0)]));
        let ok_code = code(&[], &[0x0b]);
        let codes3 = section(10, &vec_of(&[ok_code]));
        assert!(Module::parse(&module(&[
            types,
            section(3, &vec_of(&[vec![0]])),
            exports,
            codes3
        ]))
        .is_err());
    }
    #[test]
    fn proof62_malformed_sections_and_lebs_rejected() {
        // Duplicate data-count section (12) must not last-win.
        let dup_dc = module(&[section(12, &[0]), section(12, &[0])]);
        assert!(Module::parse(&dup_dc).is_err(), "duplicate data-count");
        // Custom section with malformed (non-UTF8 / truncated) name.
        assert!(Module::parse(&module(&[section(0, &[1, 0xff])])).is_err());
        assert!(Module::parse(&module(&[section(0, &[5, b'a'])])).is_err());
        assert!(Module::parse(&module(&[section(0, &[])])).is_err());
        // Global mutability byte is 0/1 only (defined + imported).
        let g = module(&[section(6, &vec_of(&[vec![0x7f, 2, 0x41, 0, 0x0b]]))]);
        assert!(Module::parse(&g).is_err(), "mutability 2");
        // Limits flags: shared-without-max (2) is not a plain memory.
        let mem = module(&[section(5, &vec_of(&[vec![2, 1]]))]);
        assert!(Module::parse(&mem).is_err(), "shared limits flag");
        // Memory min above 65536 pages is invalid for memory32.
        let big = module(&[section(5, &vec_of(&[vec![0, 0x81, 0x80, 0x04]]))]);
        assert!(Module::parse(&big).is_err(), "memory pages >65536");
        // Overlong u32 LEB (6 bytes for section size) is malformed.
        let mut overlong = b"\0asm\x01\0\0\0".to_vec();
        overlong.extend([1, 0x84, 0x80, 0x80, 0x80, 0x80, 0x00, 1, 0x60, 0, 0]);
        assert!(Module::parse(&overlong).is_err(), "overlong u32 leb");
        // Signed LEB with overflow bits beyond i64 must not wrap-accept:
        // i64.const encoding whose 10th byte carries bits above bit 63.
        let types = section(1, &vec_of(&[func_type(&[], &[I64])]));
        let funcs = section(3, &vec_of(&[vec![0]]));
        let mut body = vec![0x42];
        body.extend([0xff; 9]);
        body.extend([0x02, 0x0b]); // bit above i64 sign, not sign extension
        let code = section(10, &vec_of(&[code(&[], &body)]));
        assert!(
            Module::parse(&module(&[types, funcs, code])).is_err(),
            "i64 leb overflow"
        );
    }
}
