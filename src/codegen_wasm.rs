//! Pure-Rust WebAssembly 1.0 binary & WAT compiler backend (`src/codegen_wasm.rs`).
//!
//! Compiles an `ast::Module` directly to:
//! - Valid WebAssembly 1.0 binary bytes (`compile_to_wasm`), starting with `\x00asm\x01\x00\x00\x00`.
//! - Human-readable WebAssembly Text Format (`emit_wat`).
//!
//! Zero external crates (`std` only).

use std::collections::HashMap;

use crate::typegraph::TypeGraph;
use crate::ast::*;

/// Target host ABI for generated WebAssembly modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmTarget {
    /// WASI Preview 1 (`wasi_snapshot_preview1`: `fd_write`, `clock_time_get`, `proc_exit`).
    WasiPreview1,
    /// Browser / Playground / Edge JS host (`env`: `isurus_print`, `isurus_print_i64`, `isurus_print_f64`).
    Browser,
}

/// WebAssembly 1.0 scalar value types used by this backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ValType {
    I32,
    I64,
    F64,
}

impl ValType {
    fn byte(self) -> u8 {
        match self {
            ValType::I32 => 0x7F,
            ValType::I64 => 0x7E,
            ValType::F64 => 0x7C,
        }
    }

    fn wat(self) -> &'static str {
        match self {
            ValType::I32 => "i32",
            ValType::I64 => "i64",
            ValType::F64 => "f64",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FuncSig {
    params: Vec<ValType>,
    results: Vec<ValType>,
}

/// Encodes an unsigned integer as LEB128 into `out`.
pub fn encode_uleb128(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Encodes a signed integer as SLEB128 into `out`.
pub fn encode_sleb128(mut value: i64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        let done = (value == 0 && (byte & 0x40) == 0) || (value == -1 && (byte & 0x40) != 0);
        if !done {
            byte |= 0x80;
        }
        out.push(byte);
        if done {
            break;
        }
    }
}

fn encode_string(s: &str, out: &mut Vec<u8>) {
    encode_uleb128(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

fn emit_section(id: u8, payload: &[u8], out: &mut Vec<u8>) {
    out.push(id);
    encode_uleb128(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn wasm_valtype(ty: &Type) -> ValType {
    match ty {
        Type::F32 | Type::F64 => ValType::F64,
        _ => ValType::I64,
    }
}

fn wasm_ret(ty: &Type) -> Vec<ValType> {
    match ty {
        Type::Unit => Vec::new(),
        other => vec![wasm_valtype(other)],
    }
}

#[derive(Debug, Clone)]
struct LocalInfo {
    index: u32,
    ty: ValType,
    is_float: bool,
    struct_name: Option<String>,
}

#[derive(Debug, Clone)]
struct LoopFrame {
    /// Block depth at the outer `block` (target of `break`).
    break_depth: u32,
    /// Block depth at the `loop` or continue-latch `block` (target of `continue`).
    continue_depth: u32,
}

#[derive(Debug, Clone)]
struct StructLayout {
    fields: HashMap<String, u32>, // field name -> byte offset (8-byte slots)
    size_bytes: u32,
}

/// Dual binary + WAT function body emitter.
struct BodyBuilder {
    code: Vec<u8>,
    wat: Vec<String>,
    indent: usize,
    locals: Vec<(u32, ValType)>, // declared non-param locals (index, type)
    next_local: u32,
    param_count: u32,
    block_depth: u32,
    loops: Vec<LoopFrame>,
}

impl BodyBuilder {
    fn new(param_count: u32) -> Self {
        Self {
            code: Vec::new(),
            wat: Vec::new(),
            indent: 2,
            locals: Vec::new(),
            next_local: param_count,
            param_count,
            block_depth: 0,
            loops: Vec::new(),
        }
    }

    fn alloc_local(&mut self, ty: ValType) -> u32 {
        let idx = self.next_local;
        self.next_local += 1;
        self.locals.push((idx, ty));
        idx
    }

    fn pad(&self) -> String {
        "  ".repeat(self.indent)
    }

    fn w(&mut self, line: impl Into<String>) {
        let p = self.pad();
        self.wat.push(format!("{}{}", p, line.into()));
    }

    fn op(&mut self, byte: u8, wat: &str) {
        self.code.push(byte);
        self.w(wat);
    }

    fn i32_const(&mut self, v: i32) {
        self.code.push(0x41);
        encode_sleb128(v as i64, &mut self.code);
        self.w(format!("i32.const {}", v));
    }

    fn i64_const(&mut self, v: i64) {
        self.code.push(0x42);
        encode_sleb128(v, &mut self.code);
        self.w(format!("i64.const {}", v));
    }

    fn f64_const(&mut self, v: f64) {
        self.code.push(0x44);
        self.code.extend_from_slice(&v.to_le_bytes());
        self.w(format!("f64.const {}", v));
    }

    fn local_get(&mut self, idx: u32) {
        self.code.push(0x20);
        encode_uleb128(idx as u64, &mut self.code);
        self.w(format!("local.get {}", idx));
    }

    fn local_set(&mut self, idx: u32) {
        self.code.push(0x21);
        encode_uleb128(idx as u64, &mut self.code);
        self.w(format!("local.set {}", idx));
    }

    fn global_get(&mut self, idx: u32) {
        self.code.push(0x23);
        encode_uleb128(idx as u64, &mut self.code);
        self.w(format!("global.get {}", idx));
    }

    fn global_set(&mut self, idx: u32) {
        self.code.push(0x24);
        encode_uleb128(idx as u64, &mut self.code);
        self.w(format!("global.set {}", idx));
    }

    fn call(&mut self, fn_idx: u32, label: &str) {
        self.code.push(0x10);
        encode_uleb128(fn_idx as u64, &mut self.code);
        self.w(format!("call ${}", label));
    }

    fn i32_store(&mut self, offset: u32) {
        self.code.push(0x36);
        encode_uleb128(2, &mut self.code); // align=4 (2^2)
        encode_uleb128(offset as u64, &mut self.code);
        self.w(format!("i32.store offset={}", offset));
    }

    fn i32_store8(&mut self, offset: u32) {
        self.code.push(0x3A);
        encode_uleb128(0, &mut self.code); // align=1 (2^0)
        encode_uleb128(offset as u64, &mut self.code);
        self.w(format!("i32.store8 offset={}", offset));
    }

    fn i64_store(&mut self, offset: u32) {
        self.code.push(0x37);
        encode_uleb128(3, &mut self.code); // align=8 (2^3)
        encode_uleb128(offset as u64, &mut self.code);
        self.w(format!("i64.store offset={}", offset));
    }

    fn i64_load(&mut self, offset: u32) {
        self.code.push(0x29);
        encode_uleb128(3, &mut self.code); // align=8 (2^3)
        encode_uleb128(offset as u64, &mut self.code);
        self.w(format!("i64.load offset={}", offset));
    }

    fn block_void(&mut self) {
        self.code.push(0x02);
        self.code.push(0x40); // empty block type
        self.w("block");
        self.indent += 1;
        self.block_depth += 1;
    }

    fn loop_void(&mut self) {
        self.code.push(0x03);
        self.code.push(0x40);
        self.w("loop");
        self.indent += 1;
        self.block_depth += 1;
    }

    fn if_void(&mut self) {
        self.code.push(0x04);
        self.code.push(0x40);
        self.w("if");
        self.indent += 1;
        self.block_depth += 1;
    }

    fn else_(&mut self) {
        self.indent = self.indent.saturating_sub(1);
        self.code.push(0x05);
        self.w("else");
        self.indent += 1;
    }

    fn end_block(&mut self) {
        self.indent = self.indent.saturating_sub(1);
        self.block_depth = self.block_depth.saturating_sub(1);
        self.code.push(0x0B);
        self.w("end");
    }

    fn br(&mut self, rel_depth: u32) {
        self.code.push(0x0C);
        encode_uleb128(rel_depth as u64, &mut self.code);
        self.w(format!("br {}", rel_depth));
    }

    fn br_if(&mut self, rel_depth: u32) {
        self.code.push(0x0D);
        encode_uleb128(rel_depth as u64, &mut self.code);
        self.w(format!("br_if {}", rel_depth));
    }

    fn encode_code_entry(&self) -> Vec<u8> {
        let mut entry = Vec::new();
        // Group consecutive locals of the same ValType.
        let mut groups: Vec<(u32, ValType)> = Vec::new();
        for &(_, ty) in &self.locals {
            if let Some(last) = groups.last_mut() {
                if last.1 == ty {
                    last.0 += 1;
                    continue;
                }
            }
            groups.push((1, ty));
        }
        encode_uleb128(groups.len() as u64, &mut entry);
        for (count, ty) in groups {
            encode_uleb128(count as u64, &mut entry);
            entry.push(ty.byte());
        }
        entry.extend_from_slice(&self.code);
        entry.push(0x0B); // function end
        let mut out = Vec::new();
        encode_uleb128(entry.len() as u64, &mut out);
        out.extend_from_slice(&entry);
        out
    }

    fn wat_locals(&self) -> String {
        let mut out = String::new();
        for (idx, ty) in &self.locals {
            out.push_str(&format!("    (local $l{} {})\n", idx, ty.wat()));
        }
        out
    }
}

struct CompiledFunc {
    name: String,
    type_idx: u32,
    sig: FuncSig,
    is_pub: bool,
    export_name: Option<String>,
    body: BodyBuilder,
}

const DATA_BASE: u32 = 1024;
const SCRATCH_IOVEC: i32 = 0;
const SCRATCH_NWRITTEN: i32 = 8;
const SCRATCH_NL: i32 = 16;
const SCRATCH_BUF_END: i32 = 96; // decimal digits written backwards into [64..96)

struct WasmCompiler {
    target: WasmTarget,
    types: Vec<FuncSig>,
    type_map: HashMap<FuncSig, u32>,
    imports: Vec<(String, String, u32, String)>, // (module, field, type_idx, label)
    funcs: Vec<CompiledFunc>,
    fn_indices: HashMap<String, u32>,
    fn_sigs: HashMap<String, FuncSig>,
    fn_ret_types: HashMap<String, Type>,
    structs: HashMap<String, StructLayout>,
    data: Vec<u8>,
    string_cache: HashMap<String, (u32, u32)>,
    heap_base: u32,

    // Well-known indices
    imp_fd_write: u32,
    imp_proc_exit: u32,
    imp_print: u32,
    imp_print_i64: u32,
    imp_print_f64: u32,
    fn_write_str: u32,
    fn_write_nl: u32,
    fn_write_i64: u32,
}

impl WasmCompiler {
    fn new(target: WasmTarget) -> Self {
        Self {
            target,
            types: Vec::new(),
            type_map: HashMap::new(),
            imports: Vec::new(),
            funcs: Vec::new(),
            fn_indices: HashMap::new(),
            fn_sigs: HashMap::new(),
            fn_ret_types: HashMap::new(),
            structs: HashMap::new(),
            data: Vec::new(),
            string_cache: HashMap::new(),
            heap_base: 65536,
            imp_fd_write: 0,
            imp_proc_exit: 0,
            imp_print: 0,
            imp_print_i64: 0,
            imp_print_f64: 0,
            fn_write_str: 0,
            fn_write_nl: 0,
            fn_write_i64: 0,
        }
    }

    fn intern_type(&mut self, sig: FuncSig) -> u32 {
        if let Some(&idx) = self.type_map.get(&sig) {
            return idx;
        }
        let idx = self.types.len() as u32;
        self.types.push(sig.clone());
        self.type_map.insert(sig, idx);
        idx
    }

    fn intern_string(&mut self, s: &str) -> (u32, u32) {
        if let Some(&pair) = self.string_cache.get(s) {
            return pair;
        }
        let ptr = DATA_BASE + (self.data.len() as u32);
        let len = s.len() as u32;
        self.data.extend_from_slice(s.as_bytes());
        self.string_cache.insert(s.to_string(), (ptr, len));
        (ptr, len)
    }

    fn add_import(&mut self, module: &str, field: &str, sig: FuncSig, label: &str) -> u32 {
        let type_idx = self.intern_type(sig.clone());
        let idx = self.imports.len() as u32;
        self.imports
            .push((module.to_string(), field.to_string(), type_idx, label.to_string()));
        self.fn_indices.insert(label.to_string(), idx);
        self.fn_sigs.insert(label.to_string(), sig);
        idx
    }

    fn setup_imports_and_helpers(&mut self) {
        match self.target {
            WasmTarget::WasiPreview1 => {
                self.imp_fd_write = self.add_import(
                    "wasi_snapshot_preview1",
                    "fd_write",
                    FuncSig {
                        params: vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                        results: vec![ValType::I32],
                    },
                    "fd_write",
                );
                let _clock = self.add_import(
                    "wasi_snapshot_preview1",
                    "clock_time_get",
                    FuncSig {
                        params: vec![ValType::I32, ValType::I64, ValType::I32],
                        results: vec![ValType::I32],
                    },
                    "clock_time_get",
                );
                self.imp_proc_exit = self.add_import(
                    "wasi_snapshot_preview1",
                    "proc_exit",
                    FuncSig {
                        params: vec![ValType::I32],
                        results: vec![],
                    },
                    "proc_exit",
                );
            }
            WasmTarget::Browser => {
                self.imp_print = self.add_import(
                    "env",
                    "isurus_print",
                    FuncSig {
                        params: vec![ValType::I32, ValType::I32],
                        results: vec![],
                    },
                    "isurus_print",
                );
                self.imp_print_i64 = self.add_import(
                    "env",
                    "isurus_print_i64",
                    FuncSig {
                        params: vec![ValType::I64],
                        results: vec![],
                    },
                    "isurus_print_i64",
                );
                self.imp_print_f64 = self.add_import(
                    "env",
                    "isurus_print_f64",
                    FuncSig {
                        params: vec![ValType::F64],
                        results: vec![],
                    },
                    "isurus_print_f64",
                );
            }
        }

        let base = self.imports.len() as u32;
        self.fn_write_str = base;
        self.fn_write_nl = base + 1;
        self.fn_write_i64 = base + 2;

        // $write_str(ptr: i32, len: i32)
        let sig_ws = FuncSig {
            params: vec![ValType::I32, ValType::I32],
            results: vec![],
        };
        let t_ws = self.intern_type(sig_ws.clone());
        let mut b_ws = BodyBuilder::new(2);
        match self.target {
            WasmTarget::WasiPreview1 => {
                b_ws.i32_const(SCRATCH_IOVEC);
                b_ws.local_get(0);
                b_ws.i32_store(0);
                b_ws.i32_const(SCRATCH_IOVEC + 4);
                b_ws.local_get(1);
                b_ws.i32_store(0);
                b_ws.i32_const(1); // stdout fd
                b_ws.i32_const(SCRATCH_IOVEC);
                b_ws.i32_const(1); // iovs_len
                b_ws.i32_const(SCRATCH_NWRITTEN);
                b_ws.call(self.imp_fd_write, "fd_write");
                b_ws.op(0x1A, "drop");
            }
            WasmTarget::Browser => {
                b_ws.local_get(0);
                b_ws.local_get(1);
                b_ws.call(self.imp_print, "isurus_print");
            }
        }
        self.funcs.push(CompiledFunc {
            name: "__write_str".to_string(),
            type_idx: t_ws,
            sig: sig_ws,
            is_pub: false,
            export_name: None,
            body: b_ws,
        });

        // $write_newline()
        let sig_nl = FuncSig {
            params: vec![],
            results: vec![],
        };
        let t_nl = self.intern_type(sig_nl.clone());
        let mut b_nl = BodyBuilder::new(0);
        b_nl.i32_const(SCRATCH_NL);
        b_nl.i32_const(10); // '\n'
        b_nl.i32_store8(0);
        b_nl.i32_const(SCRATCH_NL);
        b_nl.i32_const(1);
        b_nl.call(self.fn_write_str, "__write_str");
        self.funcs.push(CompiledFunc {
            name: "__write_newline".to_string(),
            type_idx: t_nl,
            sig: sig_nl,
            is_pub: false,
            export_name: None,
            body: b_nl,
        });

        // $write_i64(val: i64)
        let sig_i64 = FuncSig {
            params: vec![ValType::I64],
            results: vec![],
        };
        let t_i64 = self.intern_type(sig_i64.clone());
        let mut b_i64 = BodyBuilder::new(1);
        match self.target {
            WasmTarget::WasiPreview1 => {
                let l_pos = b_i64.alloc_local(ValType::I32);
                let l_neg = b_i64.alloc_local(ValType::I32);
                let l_mag = b_i64.alloc_local(ValType::I64);
                let l_digit = b_i64.alloc_local(ValType::I32);

                // pos = SCRATCH_BUF_END
                b_i64.i32_const(SCRATCH_BUF_END);
                b_i64.local_set(l_pos);

                // if val < 0: neg = 1, mag = 0 - val else neg = 0, mag = val
                b_i64.local_get(0);
                b_i64.i64_const(0);
                b_i64.op(0x53, "i64.lt_s");
                b_i64.if_void();
                b_i64.i32_const(1);
                b_i64.local_set(l_neg);
                b_i64.i64_const(0);
                b_i64.local_get(0);
                b_i64.op(0x7D, "i64.sub");
                b_i64.local_set(l_mag);
                b_i64.else_();
                b_i64.i32_const(0);
                b_i64.local_set(l_neg);
                b_i64.local_get(0);
                b_i64.local_set(l_mag);
                b_i64.end_block();

                // if mag == 0: write '0'
                b_i64.local_get(l_mag);
                b_i64.op(0x50, "i64.eqz");
                b_i64.if_void();
                b_i64.local_get(l_pos);
                b_i64.i32_const(1);
                b_i64.op(0x6B, "i32.sub");
                b_i64.local_set(l_pos);
                b_i64.local_get(l_pos);
                b_i64.i32_const(48); // '0'
                b_i64.i32_store8(0);
                b_i64.else_();
                // loop while mag != 0 (unsigned div/rem handles i64::MIN too)
                b_i64.block_void();
                b_i64.loop_void();
                b_i64.local_get(l_mag);
                b_i64.op(0x50, "i64.eqz");
                b_i64.br_if(1);
                b_i64.local_get(l_mag);
                b_i64.i64_const(10);
                b_i64.op(0x82, "i64.rem_u");
                b_i64.op(0xA7, "i32.wrap_i64");
                b_i64.i32_const(48);
                b_i64.op(0x6A, "i32.add");
                b_i64.local_set(l_digit);
                b_i64.local_get(l_pos);
                b_i64.i32_const(1);
                b_i64.op(0x6B, "i32.sub");
                b_i64.local_set(l_pos);
                b_i64.local_get(l_pos);
                b_i64.local_get(l_digit);
                b_i64.i32_store8(0);
                b_i64.local_get(l_mag);
                b_i64.i64_const(10);
                b_i64.op(0x80, "i64.div_u");
                b_i64.local_set(l_mag);
                b_i64.br(0);
                b_i64.end_block();
                b_i64.end_block();
                b_i64.end_block();

                // if neg: prepend '-'
                b_i64.local_get(l_neg);
                b_i64.if_void();
                b_i64.local_get(l_pos);
                b_i64.i32_const(1);
                b_i64.op(0x6B, "i32.sub");
                b_i64.local_set(l_pos);
                b_i64.local_get(l_pos);
                b_i64.i32_const(45); // '-'
                b_i64.i32_store8(0);
                b_i64.end_block();

                // call __write_str(pos, SCRATCH_BUF_END - pos)
                b_i64.local_get(l_pos);
                b_i64.i32_const(SCRATCH_BUF_END);
                b_i64.local_get(l_pos);
                b_i64.op(0x6B, "i32.sub");
                b_i64.call(self.fn_write_str, "__write_str");
            }
            WasmTarget::Browser => {
                b_i64.local_get(0);
                b_i64.call(self.imp_print_i64, "isurus_print_i64");
            }
        }
        self.funcs.push(CompiledFunc {
            name: "__write_i64".to_string(),
            type_idx: t_i64,
            sig: sig_i64,
            is_pub: false,
            export_name: None,
            body: b_i64,
        });
    }

    fn collect_structs(&mut self, module: &Module) {
        for s in &module.structs {
            let mut fields = HashMap::new();
            for (i, f) in s.fields.iter().enumerate() {
                fields.insert(f.name.clone(), (i as u32) * 8);
            }
            self.structs.insert(
                s.name.clone(),
                StructLayout {
                    fields,
                    size_bytes: (s.fields.len() as u32).max(1) * 8,
                },
            );
        }
    }

    fn compile_module(&mut self, module: &Module) -> Result<(), String> {
        if let Some(name) = TypeGraph::new(module).first_recursive() {
            return Err(format!(
                "recursive type '{name}' is not supported by the WebAssembly backend; build with the C99 backend"
            ));
        }
        self.setup_imports_and_helpers();
        self.collect_structs(module);

        // Pre-register user functions so forward calls and recursion resolve cleanly.
        let user_base = self.imports.len() as u32 + self.funcs.len() as u32;
        let user_fns: Vec<&FnDecl> = module
            .functions
            .iter()
            .filter(|f| !f.is_extern)
            .collect();
        for (i, f) in user_fns.iter().enumerate() {
            let sig = FuncSig {
                params: f.params.iter().map(|p| wasm_valtype(&p.ty)).collect(),
                results: wasm_ret(&f.ret_ty),
            };
            let idx = user_base + (i as u32);
            self.fn_indices.insert(f.name.clone(), idx);
            self.fn_sigs.insert(f.name.clone(), sig);
            self.fn_ret_types.insert(f.name.clone(), f.ret_ty.clone());
        }

        for f in &user_fns {
            let sig = self.fn_sigs[&f.name].clone();
            let type_idx = self.intern_type(sig.clone());
            let mut body = BodyBuilder::new(f.params.len() as u32);
            let mut env: HashMap<String, LocalInfo> = HashMap::new();
            for (i, p) in f.params.iter().enumerate() {
                let is_float = matches!(p.ty, Type::F32 | Type::F64);
                let struct_name = match &p.ty {
                    Type::Named(n) if self.structs.contains_key(n) => Some(n.clone()),
                    _ => None,
                };
                env.insert(
                    p.name.clone(),
                    LocalInfo {
                        index: i as u32,
                        ty: wasm_valtype(&p.ty),
                        is_float,
                        struct_name,
                    },
                );
            }

            for stmt in &f.body {
                self.emit_stmt(stmt, &mut body, &mut env, &f.ret_ty)?;
            }

            // Ensure non-void functions always leave a value on stack at fallthrough.
            if !sig.results.is_empty() {
                match sig.results[0] {
                    ValType::F64 => body.f64_const(0.0),
                    ValType::I64 => body.i64_const(0),
                    ValType::I32 => body.i32_const(0),
                }
            }

            let export_name = if f.is_pub || (self.target == WasmTarget::Browser && f.name == "main") {
                Some(f.name.clone())
            } else {
                None
            };

            self.funcs.push(CompiledFunc {
                name: f.name.clone(),
                type_idx,
                sig,
                is_pub: f.is_pub,
                export_name,
                body,
            });
        }

        // For WASI Preview 1, synthesize `_start` calling `main` + `proc_exit(0)`.
        if self.target == WasmTarget::WasiPreview1 {
            if let Some(&main_idx) = self.fn_indices.get("main") {
                let main_sig = self.fn_sigs["main"].clone();
                let sig_start = FuncSig {
                    params: vec![],
                    results: vec![],
                };
                let t_start = self.intern_type(sig_start.clone());
                let mut b = BodyBuilder::new(0);
                b.call(main_idx, "main");
                if !main_sig.results.is_empty() {
                    b.op(0x1A, "drop");
                }
                b.i32_const(0);
                b.call(self.imp_proc_exit, "proc_exit");
                self.funcs.push(CompiledFunc {
                    name: "_start".to_string(),
                    type_idx: t_start,
                    sig: sig_start,
                    is_pub: true,
                    export_name: Some("_start".to_string()),
                    body: b,
                });
            }
        }

        let data_end = DATA_BASE + (self.data.len() as u32);
        if data_end >= self.heap_base {
            self.heap_base = ((data_end + 63) / 64) * 64 + 64;
        }
        Ok(())
    }

    fn emit_stmt(
        &mut self,
        stmt: &Stmt,
        b: &mut BodyBuilder,
        env: &mut HashMap<String, LocalInfo>,
        fn_ret: &Type,
    ) -> Result<(), String> {
        match stmt {
            Stmt::Let {
                name, ty, value, ..
            } => {
                let (val_ty, struct_name) = self.infer_expr_kind(value, env);
                let declared_ty = ty.as_ref().map(wasm_valtype).unwrap_or(val_ty);
                let is_float = declared_ty == ValType::F64;
                let sname = match ty {
                    Some(Type::Named(n)) if self.structs.contains_key(n) => Some(n.clone()),
                    _ => struct_name,
                };
                let idx = b.alloc_local(declared_ty);
                self.emit_expr(value, b, env)?;
                self.coerce(b, val_ty, declared_ty);
                b.local_set(idx);
                env.insert(
                    name.clone(),
                    LocalInfo {
                        index: idx,
                        ty: declared_ty,
                        is_float,
                        struct_name: sname,
                    },
                );
            }
            Stmt::Assign { name, value, .. } => {
                let info = env
                    .get(name)
                    .cloned()
                    .ok_or_else(|| format!("wasm codegen: unknown local '{}'", name))?;
                let (val_ty, _) = self.infer_expr_kind(value, env);
                self.emit_expr(value, b, env)?;
                self.coerce(b, val_ty, info.ty);
                b.local_set(info.index);
            }
            Stmt::IndexAssign { .. } => {
                return Err("wasm codegen: assigning to a vec element is not supported".to_string());
            }
            Stmt::FieldAssign {
                object,
                fields,
                value,
                ..
            } => {
                let info = env
                    .get(object)
                    .cloned()
                    .ok_or_else(|| format!("wasm codegen: unknown struct local '{}'", object))?;
                let sname = info
                    .struct_name
                    .as_deref()
                    .ok_or_else(|| format!("wasm codegen: '{}' is not a known struct", object))?;
                let field_name = fields
                    .last()
                    .ok_or_else(|| "wasm codegen: empty field path".to_string())?;
                let offset = self
                    .structs
                    .get(sname)
                    .and_then(|l| l.fields.get(field_name))
                    .copied()
                    .ok_or_else(|| {
                        format!("wasm codegen: unknown field '{}.{}'", sname, field_name)
                    })?;
                // address = i32.wrap_i64(local)
                b.local_get(info.index);
                b.op(0xA7, "i32.wrap_i64");
                let (val_ty, _) = self.infer_expr_kind(value, env);
                self.emit_expr(value, b, env)?;
                if val_ty == ValType::F64 {
                    b.op(0xBD, "i64.reinterpret_f64");
                }
                b.i64_store(offset);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.emit_cond_i32(cond, b, env)?;
                b.if_void();
                for s in then_body {
                    self.emit_stmt(s, b, env, fn_ret)?;
                }
                if !else_body.is_empty() {
                    b.else_();
                    for s in else_body {
                        self.emit_stmt(s, b, env, fn_ret)?;
                    }
                }
                b.end_block();
            }
            Stmt::While { cond, body, .. } => {
                b.block_void();
                let break_depth = b.block_depth;
                b.loop_void();
                let continue_depth = b.block_depth;
                b.loops.push(LoopFrame {
                    break_depth,
                    continue_depth,
                });

                // Exit if !cond
                self.emit_cond_i32(cond, b, env)?;
                b.op(0x45, "i32.eqz");
                b.br_if(1);

                for s in body {
                    self.emit_stmt(s, b, env, fn_ret)?;
                }
                b.br(0);
                b.loops.pop();
                b.end_block(); // loop
                b.end_block(); // block
            }
            Stmt::For {
                var, iter, body, ..
            } => {
                let (start_e, end_e, inclusive) = match &iter.kind {
                    ExprKind::Range {
                        start,
                        end,
                        inclusive,
                    } => (start.as_ref(), end.as_ref(), *inclusive),
                    _ => return Err("wasm codegen: only range 'for' loops are supported".to_string()),
                };
                let l_var = b.alloc_local(ValType::I64);
                let l_end = b.alloc_local(ValType::I64);
                self.emit_expr(start_e, b, env)?;
                b.local_set(l_var);
                self.emit_expr(end_e, b, env)?;
                b.local_set(l_end);

                let prev = env.insert(
                    var.clone(),
                    LocalInfo {
                        index: l_var,
                        ty: ValType::I64,
                        is_float: false,
                        struct_name: None,
                    },
                );

                b.block_void(); // outer break block
                let break_depth = b.block_depth;
                b.loop_void(); // loop header
                let loop_depth = b.block_depth;

                // Exit condition
                b.local_get(l_var);
                b.local_get(l_end);
                if inclusive {
                    b.op(0x55, "i64.gt_s");
                } else {
                    b.op(0x57, "i64.ge_s");
                }
                b.br_if(1);

                // Inner block so `continue` jumps to the increment latch.
                b.block_void();
                let continue_depth = b.block_depth;
                b.loops.push(LoopFrame {
                    break_depth,
                    continue_depth,
                });
                for s in body {
                    self.emit_stmt(s, b, env, fn_ret)?;
                }
                b.loops.pop();
                b.end_block(); // continue latch

                // var += 1
                b.local_get(l_var);
                b.i64_const(1);
                b.op(0x7C, "i64.add");
                b.local_set(l_var);
                debug_assert_eq!(loop_depth + 1, continue_depth);
                b.br(0); // jump to loop header

                b.end_block(); // loop
                b.end_block(); // outer break block

                if let Some(old) = prev {
                    env.insert(var.clone(), old);
                } else {
                    env.remove(var);
                }
            }
            Stmt::Return { value, .. } => {
                if let Some(expr) = value {
                    let (val_ty, _) = self.infer_expr_kind(expr, env);
                    self.emit_expr(expr, b, env)?;
                    let expected = wasm_ret(fn_ret);
                    if let Some(&ret_vt) = expected.first() {
                        self.coerce(b, val_ty, ret_vt);
                    }
                }
                b.op(0x0F, "return");
            }
            Stmt::Break { .. } => {
                let frame = b
                    .loops
                    .last()
                    .ok_or_else(|| "wasm codegen: 'break' outside loop".to_string())?
                    .clone();
                let rel = b.block_depth - frame.break_depth;
                b.br(rel);
            }
            Stmt::Continue { .. } => {
                let frame = b
                    .loops
                    .last()
                    .ok_or_else(|| "wasm codegen: 'continue' outside loop".to_string())?
                    .clone();
                let rel = b.block_depth - frame.continue_depth;
                b.br(rel);
            }
            Stmt::Scope { body, .. } | Stmt::Mock { body, .. } => {
                for s in body {
                    self.emit_stmt(s, b, env, fn_ret)?;
                }
            }
            Stmt::Expr { expr, .. } => {
                let ret_ty = self.emit_expr_opt(expr, b, env)?;
                if ret_ty.is_some() {
                    b.op(0x1A, "drop");
                }
            }
            Stmt::Match { .. } | Stmt::Spawn { .. } => {
                return Err("wasm codegen: match/spawn statements are not yet lowered".to_string());
            }
        }
        Ok(())
    }

    fn emit_cond_i32(
        &mut self,
        expr: &Expr,
        b: &mut BodyBuilder,
        env: &HashMap<String, LocalInfo>,
    ) -> Result<(), String> {
        self.emit_expr(expr, b, env)?;
        let (ty, _) = self.infer_expr_kind(expr, env);
        match ty {
            ValType::I64 => {
                b.i64_const(0);
                b.op(0x52, "i64.ne"); // yields i32
            }
            ValType::F64 => {
                b.f64_const(0.0);
                b.op(0x62, "f64.ne"); // yields i32
            }
            ValType::I32 => {}
        }
        Ok(())
    }

    fn coerce(&self, b: &mut BodyBuilder, from: ValType, to: ValType) {
        if from == to {
            return;
        }
        match (from, to) {
            (ValType::I32, ValType::I64) => b.op(0xAD, "i64.extend_i32_u"),
            (ValType::I64, ValType::I32) => b.op(0xA7, "i32.wrap_i64"),
            (ValType::I64, ValType::F64) => b.op(0xB9, "f64.convert_i64_s"),
            (ValType::F64, ValType::I64) => b.op(0xAA, "i64.trunc_f64_s"),
            _ => {}
        }
    }

    fn infer_expr_kind(
        &self,
        expr: &Expr,
        env: &HashMap<String, LocalInfo>,
    ) -> (ValType, Option<String>) {
        match &expr.kind {
            ExprKind::Float(_) => (ValType::F64, None),
            ExprKind::Ident(n) => match env.get(n) {
                Some(info) => (info.ty, info.struct_name.clone()),
                None => (ValType::I64, None),
            },
            ExprKind::StructLit { name, .. } => (ValType::I64, Some(name.clone())),
            ExprKind::Unary { expr: inner, op } => match op {
                UnaryOp::Neg => self.infer_expr_kind(inner, env),
                UnaryOp::Not | UnaryOp::BitNot => (ValType::I64, None),
            },
            ExprKind::Binary { op, left, right } => match op {
                BinOp::Eq
                | BinOp::Ne
                | BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge
                | BinOp::And
                | BinOp::Or => (ValType::I64, None),
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => {
                    let (lt, _) = self.infer_expr_kind(left, env);
                    let (rt, _) = self.infer_expr_kind(right, env);
                    if lt == ValType::F64 || rt == ValType::F64 {
                        (ValType::F64, None)
                    } else {
                        (ValType::I64, None)
                    }
                }
                _ => (ValType::I64, None),
            },
            ExprKind::Call { callee, .. } => {
                if let Some(sig) = self.fn_sigs.get(callee) {
                    if let Some(&vt) = sig.results.first() {
                        return (vt, None);
                    }
                }
                (ValType::I64, None)
            }
            _ => (ValType::I64, None),
        }
    }

    fn emit_expr(
        &mut self,
        expr: &Expr,
        b: &mut BodyBuilder,
        env: &HashMap<String, LocalInfo>,
    ) -> Result<(), String> {
        let got = self.emit_expr_opt(expr, b, env)?;
        if got.is_none() {
            b.i64_const(0);
        }
        Ok(())
    }

    fn emit_expr_opt(
        &mut self,
        expr: &Expr,
        b: &mut BodyBuilder,
        env: &HashMap<String, LocalInfo>,
    ) -> Result<Option<ValType>, String> {
        match &expr.kind {
            ExprKind::Int(v) => {
                b.i64_const(*v);
                Ok(Some(ValType::I64))
            }
            ExprKind::UInt(v) => {
                b.i64_const(*v as i64);
                Ok(Some(ValType::I64))
            }
            ExprKind::Float(s) => {
                let v = s.parse::<f64>().unwrap_or(0.0);
                b.f64_const(v);
                Ok(Some(ValType::F64))
            }
            ExprKind::Bool(v) => {
                b.i64_const(if *v { 1 } else { 0 });
                Ok(Some(ValType::I64))
            }
            ExprKind::Str(s) => {
                let (ptr, len) = self.intern_string(s);
                let packed = ((ptr as i64) << 32) | (len as i64);
                b.i64_const(packed);
                Ok(Some(ValType::I64))
            }
            ExprKind::Ident(name) => {
                let info = env
                    .get(name)
                    .ok_or_else(|| format!("wasm codegen: undefined identifier '{}'", name))?;
                b.local_get(info.index);
                Ok(Some(info.ty))
            }
            ExprKind::Unary { op, expr: inner } => {
                let (ty, _) = self.infer_expr_kind(inner, env);
                match op {
                    UnaryOp::Neg => {
                        if ty == ValType::F64 {
                            self.emit_expr(inner, b, env)?;
                            b.op(0x9A, "f64.neg");
                            Ok(Some(ValType::F64))
                        } else {
                            b.i64_const(0);
                            self.emit_expr(inner, b, env)?;
                            b.op(0x7D, "i64.sub");
                            Ok(Some(ValType::I64))
                        }
                    }
                    UnaryOp::Not => {
                        self.emit_expr(inner, b, env)?;
                        b.op(0x50, "i64.eqz");
                        b.op(0xAD, "i64.extend_i32_u");
                        Ok(Some(ValType::I64))
                    }
                    UnaryOp::BitNot => {
                        self.emit_expr(inner, b, env)?;
                        b.i64_const(-1);
                        b.op(0x85, "i64.xor");
                        Ok(Some(ValType::I64))
                    }
                }
            }
            ExprKind::Binary { op, left, right } => {
                let (lt, _) = self.infer_expr_kind(left, env);
                let (rt, _) = self.infer_expr_kind(right, env);
                let use_float = (lt == ValType::F64 || rt == ValType::F64)
                    && matches!(
                        op,
                        BinOp::Add
                            | BinOp::Sub
                            | BinOp::Mul
                            | BinOp::Div
                            | BinOp::Eq
                            | BinOp::Ne
                            | BinOp::Lt
                            | BinOp::Le
                            | BinOp::Gt
                            | BinOp::Ge
                    );
                self.emit_expr(left, b, env)?;
                if use_float {
                    self.coerce(b, lt, ValType::F64);
                }
                self.emit_expr(right, b, env)?;
                if use_float {
                    self.coerce(b, rt, ValType::F64);
                }
                if use_float {
                    match op {
                        BinOp::Add => {
                            b.op(0xA0, "f64.add");
                            return Ok(Some(ValType::F64));
                        }
                        BinOp::Sub => {
                            b.op(0xA1, "f64.sub");
                            return Ok(Some(ValType::F64));
                        }
                        BinOp::Mul => {
                            b.op(0xA2, "f64.mul");
                            return Ok(Some(ValType::F64));
                        }
                        BinOp::Div => {
                            b.op(0xA3, "f64.div");
                            return Ok(Some(ValType::F64));
                        }
                        BinOp::Eq => b.op(0x61, "f64.eq"),
                        BinOp::Ne => b.op(0x62, "f64.ne"),
                        BinOp::Lt => b.op(0x63, "f64.lt"),
                        BinOp::Le => b.op(0x65, "f64.le"),
                        BinOp::Gt => b.op(0x64, "f64.gt"),
                        BinOp::Ge => b.op(0x66, "f64.ge"),
                        _ => unreachable!(),
                    }
                    b.op(0xAD, "i64.extend_i32_u");
                    Ok(Some(ValType::I64))
                } else {
                    match op {
                        BinOp::Add => b.op(0x7C, "i64.add"),
                        BinOp::Sub => b.op(0x7D, "i64.sub"),
                        BinOp::Mul => b.op(0x7E, "i64.mul"),
                        BinOp::Div => b.op(0x7F, "i64.div_s"),
                        BinOp::Mod => b.op(0x81, "i64.rem_s"),
                        BinOp::BitAnd => b.op(0x83, "i64.and"),
                        BinOp::BitOr => b.op(0x84, "i64.or"),
                        BinOp::BitXor => b.op(0x85, "i64.xor"),
                        BinOp::Shl => b.op(0x86, "i64.shl"),
                        BinOp::Shr => b.op(0x87, "i64.shr_s"),
                        BinOp::And => b.op(0x83, "i64.and"),
                        BinOp::Or => b.op(0x84, "i64.or"),
                        BinOp::Eq => {
                            b.op(0x51, "i64.eq");
                            b.op(0xAD, "i64.extend_i32_u");
                        }
                        BinOp::Ne => {
                            b.op(0x52, "i64.ne");
                            b.op(0xAD, "i64.extend_i32_u");
                        }
                        BinOp::Lt => {
                            b.op(0x53, "i64.lt_s");
                            b.op(0xAD, "i64.extend_i32_u");
                        }
                        BinOp::Le => {
                            b.op(0x57, "i64.le_s");
                            b.op(0xAD, "i64.extend_i32_u");
                        }
                        BinOp::Gt => {
                            b.op(0x55, "i64.gt_s");
                            b.op(0xAD, "i64.extend_i32_u");
                        }
                        BinOp::Ge => {
                            b.op(0x59, "i64.ge_s");
                            b.op(0xAD, "i64.extend_i32_u");
                        }
                    }
                    Ok(Some(ValType::I64))
                }
            }
            ExprKind::Call { callee, args } => {
                if matches!(callee.as_str(), "print" | "println" | "print_i64" | "print_f64" | "print_bool" | "print_u64" | "print_u32" | "print_u8") {
                    let newline = true;
                    if let Some(arg) = args.first() {
                        self.emit_print_arg(arg, b, env)?;
                    }
                    if newline {
                        b.call(self.fn_write_nl, "__write_newline");
                    }
                    return Ok(None);
                }
                if callee == "assert" {
                    if let Some(cond) = args.first() {
                        self.emit_cond_i32(cond, b, env)?;
                        b.op(0x45, "i32.eqz");
                        b.if_void();
                        b.op(0x00, "unreachable");
                        b.end_block();
                    }
                    return Ok(None);
                }

                let fn_idx = *self
                    .fn_indices
                    .get(callee)
                    .ok_or_else(|| format!("wasm codegen: unknown function '{}'", callee))?;
                let sig = self.fn_sigs[callee].clone();
                for (arg, &param_ty) in args.iter().zip(sig.params.iter()) {
                    let (at, _) = self.infer_expr_kind(arg, env);
                    self.emit_expr(arg, b, env)?;
                    self.coerce(b, at, param_ty);
                }
                b.call(fn_idx, callee);
                Ok(sig.results.first().copied())
            }
            ExprKind::StructLit { name, fields, .. } => {
                let layout = self
                    .structs
                    .get(name)
                    .cloned()
                    .ok_or_else(|| format!("wasm codegen: unknown struct '{}'", name))?;
                let l_ptr = b.alloc_local(ValType::I32);
                // ptr = heap_ptr; heap_ptr += size_bytes
                b.global_get(0);
                b.local_set(l_ptr);
                b.global_get(0);
                b.i32_const(layout.size_bytes as i32);
                b.op(0x6A, "i32.add");
                b.global_set(0);

                for (fname, fexpr) in fields {
                    if let Some(&off) = layout.fields.get(fname) {
                        b.local_get(l_ptr);
                        let (ft, _) = self.infer_expr_kind(fexpr, env);
                        self.emit_expr(fexpr, b, env)?;
                        if ft == ValType::F64 {
                            b.op(0xBD, "i64.reinterpret_f64");
                        }
                        b.i64_store(off);
                    }
                }
                b.local_get(l_ptr);
                b.op(0xAD, "i64.extend_i32_u");
                Ok(Some(ValType::I64))
            }
            ExprKind::FieldAccess { object, field } => {
                let (_, sname) = self.infer_expr_kind(object, env);
                let offset = sname
                    .as_deref()
                    .and_then(|n| self.structs.get(n))
                    .and_then(|l| l.fields.get(field))
                    .copied()
                    .unwrap_or(0);
                self.emit_expr(object, b, env)?;
                b.op(0xA7, "i32.wrap_i64");
                b.i64_load(offset);
                Ok(Some(ValType::I64))
            }
            _ => Err("wasm codegen: unsupported expression kind".to_string()),
        }
    }

    fn emit_print_arg(
        &mut self,
        arg: &Expr,
        b: &mut BodyBuilder,
        env: &HashMap<String, LocalInfo>,
    ) -> Result<(), String> {
        match &arg.kind {
            ExprKind::Str(s) => {
                let (ptr, len) = self.intern_string(s);
                b.i32_const(ptr as i32);
                b.i32_const(len as i32);
                b.call(self.fn_write_str, "__write_str");
            }
            ExprKind::Bool(v) => {
                let s = if *v { "true" } else { "false" };
                let (ptr, len) = self.intern_string(s);
                b.i32_const(ptr as i32);
                b.i32_const(len as i32);
                b.call(self.fn_write_str, "__write_str");
            }
            ExprKind::Float(s) => match self.target {
                WasmTarget::Browser => {
                    b.f64_const(s.parse::<f64>().unwrap_or(0.0));
                    b.call(self.imp_print_f64, "isurus_print_f64");
                }
                WasmTarget::WasiPreview1 => {
                    let (ptr, len) = self.intern_string(s);
                    b.i32_const(ptr as i32);
                    b.i32_const(len as i32);
                    b.call(self.fn_write_str, "__write_str");
                }
            },
            _ => {
                let (ty, _) = self.infer_expr_kind(arg, env);
                self.emit_expr(arg, b, env)?;
                if ty == ValType::F64 {
                    match self.target {
                        WasmTarget::Browser => {
                            b.call(self.imp_print_f64, "isurus_print_f64");
                        }
                        WasmTarget::WasiPreview1 => {
                            b.op(0xAA, "i64.trunc_f64_s");
                            b.call(self.fn_write_i64, "__write_i64");
                        }
                    }
                } else {
                    b.call(self.fn_write_i64, "__write_i64");
                }
            }
        }
        Ok(())
    }

    fn encode_binary(&self) -> Vec<u8> {
        let mut wasm = Vec::new();
        // WebAssembly 1.0 magic + version
        wasm.extend_from_slice(&[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]);

        // Section 1: Type
        let mut sec_type = Vec::new();
        encode_uleb128(self.types.len() as u64, &mut sec_type);
        for sig in &self.types {
            sec_type.push(0x60);
            encode_uleb128(sig.params.len() as u64, &mut sec_type);
            for p in &sig.params {
                sec_type.push(p.byte());
            }
            encode_uleb128(sig.results.len() as u64, &mut sec_type);
            for r in &sig.results {
                sec_type.push(r.byte());
            }
        }
        emit_section(1, &sec_type, &mut wasm);

        // Section 2: Import
        if !self.imports.is_empty() {
            let mut sec_imp = Vec::new();
            encode_uleb128(self.imports.len() as u64, &mut sec_imp);
            for (mod_name, field_name, type_idx, _) in &self.imports {
                encode_string(mod_name, &mut sec_imp);
                encode_string(field_name, &mut sec_imp);
                sec_imp.push(0x00); // func import
                encode_uleb128(*type_idx as u64, &mut sec_imp);
            }
            emit_section(2, &sec_imp, &mut wasm);
        }

        // Section 3: Function
        let mut sec_fn = Vec::new();
        encode_uleb128(self.funcs.len() as u64, &mut sec_fn);
        for f in &self.funcs {
            encode_uleb128(f.type_idx as u64, &mut sec_fn);
        }
        emit_section(3, &sec_fn, &mut wasm);

        // Section 5: Memory (initial 4 pages = 256 KiB)
        let mut sec_mem = Vec::new();
        encode_uleb128(1, &mut sec_mem);
        sec_mem.push(0x00); // limits: min only
        encode_uleb128(4, &mut sec_mem);
        emit_section(5, &sec_mem, &mut wasm);

        // Section 6: Global ($heap_ptr: mut i32)
        let mut sec_glob = Vec::new();
        encode_uleb128(1, &mut sec_glob);
        sec_glob.push(ValType::I32.byte());
        sec_glob.push(0x01); // mutable
        sec_glob.push(0x41); // i32.const
        encode_sleb128(self.heap_base as i64, &mut sec_glob);
        sec_glob.push(0x0B); // end
        emit_section(6, &sec_glob, &mut wasm);

        // Section 7: Export
        let mut exports: Vec<(String, u8, u32)> = vec![("memory".to_string(), 0x02, 0)];
        let imp_count = self.imports.len() as u32;
        for (i, f) in self.funcs.iter().enumerate() {
            if let Some(ref ex) = f.export_name {
                exports.push((ex.clone(), 0x00, imp_count + (i as u32)));
            }
        }
        let mut sec_exp = Vec::new();
        encode_uleb128(exports.len() as u64, &mut sec_exp);
        for (name, kind, idx) in exports {
            encode_string(&name, &mut sec_exp);
            sec_exp.push(kind);
            encode_uleb128(idx as u64, &mut sec_exp);
        }
        emit_section(7, &sec_exp, &mut wasm);

        // Section 10: Code
        let mut sec_code = Vec::new();
        encode_uleb128(self.funcs.len() as u64, &mut sec_code);
        for f in &self.funcs {
            sec_code.extend_from_slice(&f.body.encode_code_entry());
        }
        emit_section(10, &sec_code, &mut wasm);

        // Section 11: Data
        if !self.data.is_empty() {
            let mut sec_data = Vec::new();
            encode_uleb128(1, &mut sec_data);
            sec_data.push(0x00); // active segment, memory 0
            sec_data.push(0x41); // i32.const DATA_BASE
            encode_sleb128(DATA_BASE as i64, &mut sec_data);
            sec_data.push(0x0B);
            encode_uleb128(self.data.len() as u64, &mut sec_data);
            sec_data.extend_from_slice(&self.data);
            emit_section(11, &sec_data, &mut wasm);
        }

        wasm
    }

    fn format_wat(&self) -> String {
        let mut out = String::new();
        out.push_str("(module\n");
        for (mod_name, field_name, type_idx, label) in &self.imports {
            let sig = &self.types[*type_idx as usize];
            let ps = sig
                .params
                .iter()
                .map(|p| format!("(param {})", p.wat()))
                .collect::<Vec<_>>()
                .join(" ");
            let rs = sig
                .results
                .iter()
                .map(|r| format!("(result {})", r.wat()))
                .collect::<Vec<_>>()
                .join(" ");
            out.push_str(&format!(
                "  (import \"{}\" \"{}\" (func ${} {} {}))\n",
                mod_name, field_name, label, ps, rs
            ));
        }
        out.push_str("  (memory (export \"memory\") 4)\n");
        out.push_str(&format!(
            "  (global $heap_ptr (mut i32) (i32.const {}))\n",
            self.heap_base
        ));
        for f in &self.funcs {
            let exp = match &f.export_name {
                Some(name) => format!(" (export \"{}\")", name),
                None => String::new(),
            };
            let ps = f
                .sig
                .params
                .iter()
                .enumerate()
                .map(|(i, p)| format!("(param $p{} {})", i, p.wat()))
                .collect::<Vec<_>>()
                .join(" ");
            let rs = f
                .sig
                .results
                .iter()
                .map(|r| format!("(result {})", r.wat()))
                .collect::<Vec<_>>()
                .join(" ");
            out.push_str(&format!("  (func ${}{} {} {}\n", f.name, exp, ps, rs));
            out.push_str(&f.body.wat_locals());
            for line in &f.body.wat {
                out.push_str(line);
                out.push('\n');
            }
            out.push_str("  )\n");
        }
        if !self.data.is_empty() {
            let escaped = self
                .data
                .iter()
                .map(|&b| {
                    if b.is_ascii_graphic() && b != b'"' && b != b'\\' {
                        (b as char).to_string()
                    } else if b == b' ' {
                        " ".to_string()
                    } else {
                        format!("\\{:02x}", b)
                    }
                })
                .collect::<String>();
            out.push_str(&format!(
                "  (data (i32.const {}) \"{}\")\n",
                DATA_BASE, escaped
            ));
        }
        out.push_str(")\n");
        out
    }
}

/// Compiles `module` into a valid WebAssembly 1.0 binary for `target`.
pub fn compile_to_wasm(module: &Module, target: WasmTarget) -> Result<Vec<u8>, String> {
    let mut compiler = WasmCompiler::new(target);
    compiler.compile_module(module)?;
    Ok(compiler.encode_binary())
}

/// Compiles `module` into human-readable WebAssembly Text Format (WAT) for `target`.
pub fn emit_wat(module: &Module, target: WasmTarget) -> Result<String, String> {
    let mut compiler = WasmCompiler::new(target);
    compiler.compile_module(module)?;
    Ok(compiler.format_wat())
}

#[cfg(test)]
mod wave16_wasm_tests {
    use super::*;
    use crate::lexer;
    use crate::parser;

    fn parse(src: &str) -> Module {
        let (tokens, _) = lexer::tokenize_with_comments("t.isr", src).expect("lex");
        parser::parse_module("t.isr", &tokens).expect("parse")
    }

    #[test]
    fn leb128_and_sleb128_encoding() {
        let mut u = Vec::new();
        encode_uleb128(624485, &mut u);
        assert_eq!(u, vec![0xE5, 0x8E, 0x26]);

        let mut s = Vec::new();
        encode_sleb128(-123456, &mut s);
        assert_eq!(s, vec![0xC0, 0xBB, 0x78]);
    }

    #[test]
    fn emits_valid_wasi_wasm_and_wat() {
        let src = r#"mod hello

pub fn add(a: i64, b: i64) -> i64 {
    return a + b
}

fn main() -> i64 {
    println("hello")
    println(add(20, 22))
    return 0
}
"#;
        let m = parse(src);
        let bin = compile_to_wasm(&m, WasmTarget::WasiPreview1).expect("compile wasi");
        assert!(bin.len() > 8);
        assert_eq!(&bin[0..8], &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]);
        assert!(bin.windows(8).any(|w| w == b"fd_write"));
        assert!(bin.windows(6).any(|w| w == b"_start"));

        let wat = emit_wat(&m, WasmTarget::WasiPreview1).expect("emit wasi wat");
        assert!(wat.contains("wasi_snapshot_preview1"));
        assert!(wat.contains("(export \"_start\")"));
        assert!(wat.contains("(export \"add\")"));
        assert!(wat.contains("$__write_i64"));
    }

    #[test]
    fn emits_valid_browser_wasm_with_structs_and_recursion() {
        let src = r#"mod app

struct Point {
    x: i64,
    y: i64,
}

pub fn fib(n: i64) -> i64 {
    if n <= 1 {
        return n
    }
    return fib(n - 1) + fib(n - 2)
}

pub fn sum_point() -> i64 {
    let p: Point = Point { x: 10, y: 32 }
    return p.x + p.y
}
"#;
        let m = parse(src);
        let bin = compile_to_wasm(&m, WasmTarget::Browser).expect("compile browser");
        assert_eq!(&bin[0..8], &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]);
        assert!(bin.windows(12).any(|w| w == b"isurus_print"));
        assert!(bin.windows(3).any(|w| w == b"fib"));

        let wat = emit_wat(&m, WasmTarget::Browser).expect("emit browser wat");
        assert!(wat.contains("isurus_print_i64"));
        assert!(wat.contains("(export \"fib\")"));
        assert!(wat.contains("(export \"sum_point\")"));
        assert!(wat.contains("i64.load"));
    }
}
