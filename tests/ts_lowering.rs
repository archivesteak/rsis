//! Focused regression tests for RSIS TypeScript/JavaScript callback lowering:
//! - Short-circuit branch-local preludes (`&&`, `||`, `??`, `&&=`, `||=`, `??=`) and VM `Null` coalescing
//! - Loop conditions with preludes across iterations and `continue` (`while`, `do-while`, `for`)
//! - Lexical scope, shadowing, case-sensitive locals/params, captures, `var` hoisting, and `ctx.vars` isolation
//! - Strict rejection of undeclared explicit `ctx.vars.NAME` writes (allowing spec globals + builtins)
//!
//! Executes the actual compiled [`rsis_core::vm::VmModule`] bytecode in an in-memory test VM
//! (zero installer `.exe` execution).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;

use indexmap::IndexMap;
use oxc_allocator::Allocator;
use oxc_ast::ast::Statement;
use oxc_parser::Parser;
use oxc_span::SourceType;
use rsis::spec::lower_spec_with_base_dir;
use rsis::ts::lower_vm::{lower_function_body, LowerContext};
use rsis::ts::{parse_ts_str, TsError};
use rsis_core::common::CallbackKind;
use rsis_core::vm::{
    BuiltinId, ConstValue, HostOp, VmInstr, VmModule, CMP_EQ, CMP_GE, CMP_GT, CMP_LE, CMP_LT,
    CMP_NE, CMP_STREQ, CMP_STREQ_CI, CMP_STRICT_EQ, CMP_STRICT_NE, CMP_STRNE, CMP_STRNE_CI,
    LIST_CONTAINS, LIST_JOIN, LIST_LEN, LIST_PUSH, STR_CONTAINS, STR_INDEX_OF, STR_LEN, STR_LOWER,
    STR_REPLACE, STR_SLICE,
};

// ============================================================================
// Minimal Pure-Rust In-Memory VM Executor (matches `crates/rsis-stub/src/vm.rs`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum TestVal {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    List(Rc<RefCell<Vec<TestVal>>>),
    Map(IndexMap<String, TestVal>),
}

impl TestVal {
    fn is_truthy(&self) -> bool {
        match self {
            Self::Null => false,
            Self::Bool(b) => *b,
            Self::Int(i) => *i != 0,
            Self::Str(s) => !s.is_empty() && s != "0",
            Self::List(l) => !l.borrow().is_empty(),
            Self::Map(m) => !m.is_empty(),
        }
    }

    fn to_i64(&self) -> i64 {
        match self {
            Self::Null => 0,
            Self::Bool(b) => i64::from(*b),
            Self::Int(i) => *i,
            Self::Str(s) => s.trim().parse::<i64>().unwrap_or(0),
            Self::List(l) => l.borrow().len() as i64,
            Self::Map(m) => m.len() as i64,
        }
    }

    fn to_string_val(&self) -> String {
        match self {
            Self::Null => String::new(),
            Self::Bool(b) => if *b { "1" } else { "0" }.to_string(),
            Self::Int(i) => i.to_string(),
            Self::Str(s) => s.clone(),
            Self::List(l) => l
                .borrow()
                .iter()
                .map(Self::to_string_val)
                .collect::<Vec<_>>()
                .join(","),
            Self::Map(_) => "[object]".to_string(),
        }
    }
}

fn test_value_eq(a: &TestVal, b: &TestVal) -> bool {
    match (a, b) {
        (TestVal::Null, TestVal::Null) => true,
        (TestVal::Bool(x), TestVal::Bool(y)) => x == y,
        (TestVal::Int(x), TestVal::Int(y)) => x == y,
        (TestVal::Str(x), TestVal::Str(y)) => x == y,
        (TestVal::Int(x), TestVal::Str(y)) | (TestVal::Str(y), TestVal::Int(x)) => {
            *x == y.trim().parse::<i64>().unwrap_or(0)
        }
        (TestVal::Bool(x), TestVal::Int(y)) | (TestVal::Int(y), TestVal::Bool(x)) => {
            i64::from(*x) == *y
        }
        _ => false,
    }
}

fn test_value_strict_eq(a: &TestVal, b: &TestVal) -> bool {
    match (a, b) {
        (TestVal::Null, TestVal::Null) => true,
        (TestVal::Bool(x), TestVal::Bool(y)) => x == y,
        (TestVal::Int(x), TestVal::Int(y)) => x == y,
        (TestVal::Str(x), TestVal::Str(y)) => x == y,
        (TestVal::List(x), TestVal::List(y)) => Rc::ptr_eq(x, y),
        (TestVal::Map(x), TestVal::Map(y)) => x == y,
        _ => false,
    }
}

struct MockHost {
    silent: bool,
    inst_dir: String,
    globals: HashMap<u16, TestVal>,
    exec_results: VecDeque<i64>,
    exec_calls: Vec<String>,
    msgbox_calls: Vec<(u32, String, i64)>,
    logs: Vec<String>,
    events: Vec<String>,
}

impl Default for MockHost {
    fn default() -> Self {
        Self {
            silent: false,
            inst_dir: "C:\\DefaultInst".to_string(),
            globals: HashMap::new(),
            exec_results: VecDeque::new(),
            exec_calls: Vec::new(),
            msgbox_calls: Vec::new(),
            logs: Vec::new(),
            events: Vec::new(),
        }
    }
}

struct Frame {
    func_id: u32,
    pc: usize,
    locals: Vec<TestVal>,
    try_handlers: Vec<(usize, usize)>,
}

fn run_vm_func(vm: &VmModule, func_id: u32, args: Vec<TestVal>, host: &mut MockHost) -> TestVal {
    let mut stack: Vec<TestVal> = Vec::new();
    let f0 = &vm.functions[func_id as usize];
    let mut init_locals = vec![
        TestVal::Null;
        (f0.local_count as usize)
            .max(f0.param_count as usize)
            .max(args.len())
    ];
    for (i, a) in args.into_iter().enumerate() {
        init_locals[i] = a;
    }
    let mut frames = vec![Frame {
        func_id,
        pc: 0,
        locals: init_locals,
        try_handlers: Vec::new(),
    }];

    let mut steps = 0usize;
    while let Some(frame) = frames.last_mut() {
        steps += 1;
        assert!(steps < 50_000, "possible infinite loop in compiled VM bytecode");
        let func = &vm.functions[frame.func_id as usize];
        if frame.pc >= func.code.len() {
            frames.pop();
            if frames.is_empty() {
                return TestVal::Null;
            }
            stack.push(TestVal::Null);
            continue;
        }
        let instr = func.code[frame.pc];
        frame.pc += 1;

        match instr {
            VmInstr::Nop => {}
            VmInstr::PushNull => stack.push(TestVal::Null),
            VmInstr::PushBool(b) => stack.push(TestVal::Bool(b)),
            VmInstr::PushConst(idx) => {
                let v = match &vm.const_pool[idx as usize] {
                    ConstValue::Int(i) => TestVal::Int(*i),
                    ConstValue::Str(s) => TestVal::Str(s.clone()),
                };
                stack.push(v);
            }
            VmInstr::Pop => {
                stack.pop();
            }
            VmInstr::Dup => {
                let top = stack.last().cloned().unwrap_or(TestVal::Null);
                stack.push(top);
            }
            VmInstr::Swap => {
                let n = stack.len();
                stack.swap(n - 1, n - 2);
            }
            VmInstr::LoadLocal(slot) => {
                let v = frame
                    .locals
                    .get(slot as usize)
                    .cloned()
                    .unwrap_or(TestVal::Null);
                stack.push(v);
            }
            VmInstr::StoreLocal(slot) => {
                let v = stack.pop().unwrap_or(TestVal::Null);
                let idx = slot as usize;
                if idx >= frame.locals.len() {
                    frame.locals.resize(idx + 1, TestVal::Null);
                }
                frame.locals[idx] = v;
            }
            VmInstr::LoadGlobal(slot) => {
                let v = host.globals.get(&slot).cloned().unwrap_or(TestVal::Null);
                stack.push(v);
            }
            VmInstr::StoreGlobal(slot) => {
                let v = stack.pop().unwrap_or(TestVal::Null);
                host.globals.insert(slot, v);
            }
            VmInstr::LoadBuiltin(id) => {
                let v = match id {
                    BuiltinId::Silent => {
                        host.events.push("read:Silent".to_string());
                        TestVal::Bool(host.silent)
                    }
                    BuiltinId::InstDir => TestVal::Str(host.inst_dir.clone()),
                    other => panic!("unsupported LoadBuiltin({other:?}) in test VM"),
                };
                stack.push(v);
            }
            VmInstr::StoreBuiltin(id) => {
                let v = stack.pop().unwrap_or(TestVal::Null);
                match id {
                    BuiltinId::InstDir => host.inst_dir = v.to_string_val(),
                    BuiltinId::OutDir | BuiltinId::Language | BuiltinId::CmdLine => {}
                    other => panic!("unsupported StoreBuiltin({other:?}) in test VM"),
                }
            }
            VmInstr::Add => {
                let r = stack.pop().unwrap();
                let l = stack.pop().unwrap();
                if matches!(l, TestVal::Str(_)) || matches!(r, TestVal::Str(_)) {
                    stack.push(TestVal::Str(format!(
                        "{}{}",
                        l.to_string_val(),
                        r.to_string_val()
                    )));
                } else {
                    stack.push(TestVal::Int(l.to_i64().wrapping_add(r.to_i64())));
                }
            }
            VmInstr::Sub => {
                let r = stack.pop().unwrap().to_i64();
                let l = stack.pop().unwrap().to_i64();
                stack.push(TestVal::Int(l.wrapping_sub(r)));
            }
            VmInstr::Mul => {
                let r = stack.pop().unwrap().to_i64();
                let l = stack.pop().unwrap().to_i64();
                stack.push(TestVal::Int(l.wrapping_mul(r)));
            }
            VmInstr::Neg => {
                let v = stack.pop().unwrap().to_i64();
                stack.push(TestVal::Int(v.wrapping_neg()));
            }
            VmInstr::Not => {
                let v = stack.pop().unwrap();
                stack.push(TestVal::Bool(!v.is_truthy()));
            }
            VmInstr::Cmp(op) => {
                let r = stack.pop().unwrap();
                let l = stack.pop().unwrap();
                let res = match op {
                    CMP_EQ => test_value_eq(&l, &r),
                    CMP_NE => !test_value_eq(&l, &r),
                    CMP_STRICT_EQ => test_value_strict_eq(&l, &r),
                    CMP_STRICT_NE => !test_value_strict_eq(&l, &r),
                    CMP_LT => l.to_i64() < r.to_i64(),
                    CMP_LE => l.to_i64() <= r.to_i64(),
                    CMP_GT => l.to_i64() > r.to_i64(),
                    CMP_GE => l.to_i64() >= r.to_i64(),
                    CMP_STREQ => l.to_string_val() == r.to_string_val(),
                    CMP_STRNE => l.to_string_val() != r.to_string_val(),
                    CMP_STREQ_CI => l.to_string_val().eq_ignore_ascii_case(&r.to_string_val()),
                    CMP_STRNE_CI => !l.to_string_val().eq_ignore_ascii_case(&r.to_string_val()),
                    other => panic!("unsupported Cmp({other:?}) in test VM"),
                };
                stack.push(TestVal::Bool(res));
            }
            VmInstr::ToInt(_) => {
                let v = stack.pop().unwrap();
                stack.push(TestVal::Int(v.to_i64()));
            }
            VmInstr::ToStr => {
                let v = stack.pop().unwrap();
                stack.push(TestVal::Str(v.to_string_val()));
            }
            VmInstr::StrConcat(n) => {
                let start = stack.len() - n as usize;
                let joined: String = stack
                    .drain(start..)
                    .map(|v| v.to_string_val())
                    .collect();
                stack.push(TestVal::Str(joined));
            }
            VmInstr::StrOp(op) => match op {
                STR_LEN => {
                    let s = stack.pop().unwrap().to_string_val();
                    stack.push(TestVal::Int(s.encode_utf16().count() as i64));
                }
                STR_SLICE => {
                    // Exact pop order matching `crates/rsis-stub/src/vm.rs`: start, len, src.
                    let start_v = stack.pop().unwrap();
                    let len_v = stack.pop().unwrap();
                    let s = stack.pop().unwrap().to_string_val();
                    let units: Vec<u16> = s.encode_utf16().collect();
                    let srclen = units.len() as i64;
                    let mut newlen = match &len_v {
                        TestVal::Null => srclen,
                        TestVal::Str(st) if st.is_empty() => srclen,
                        other => other.to_i64(),
                    };
                    let mut start = start_v.to_i64();
                    let out = if newlen == 0 {
                        String::new()
                    } else {
                        if start < 0 {
                            start += srclen;
                        }
                        if start < 0 {
                            String::new()
                        } else {
                            let start_u = start.min(srclen) as usize;
                            let tail = &units[start_u..];
                            let tail_len = tail.len() as i64;
                            if newlen < 0 {
                                newlen += tail_len;
                            }
                            if newlen <= 0 {
                                String::new()
                            } else {
                                let take_n = (newlen as usize).min(tail.len());
                                String::from_utf16_lossy(&tail[..take_n])
                            }
                        }
                    };
                    stack.push(TestVal::Str(out));
                }
                STR_INDEX_OF => {
                    let needle = stack.pop().unwrap().to_string_val();
                    let hay = stack.pop().unwrap().to_string_val();
                    let idx = hay
                        .find(&needle)
                        .map(|byte_idx| hay[..byte_idx].encode_utf16().count() as i64)
                        .unwrap_or(-1);
                    stack.push(TestVal::Int(idx));
                }
                STR_LOWER => {
                    let s = stack.pop().unwrap().to_string_val();
                    stack.push(TestVal::Str(s.to_lowercase()));
                }
                STR_CONTAINS => {
                    let needle = stack.pop().unwrap().to_string_val();
                    let hay = stack.pop().unwrap().to_string_val();
                    stack.push(TestVal::Bool(hay.contains(&needle)));
                }
                STR_REPLACE => {
                    let to = stack.pop().unwrap().to_string_val();
                    let from = stack.pop().unwrap().to_string_val();
                    let s = stack.pop().unwrap().to_string_val();
                    stack.push(TestVal::Str(s.replace(&from, &to)));
                }
                other => panic!("unsupported StrOp({other:?}) in test VM"),
            },
            VmInstr::NewList(n) => {
                let start = stack.len() - n as usize;
                let items: Vec<TestVal> = stack.drain(start..).collect();
                stack.push(TestVal::List(Rc::new(RefCell::new(items))));
            }
            VmInstr::NewMap(pairs) => {
                let start = stack.len() - (pairs as usize) * 2;
                let raw: Vec<TestVal> = stack.drain(start..).collect();
                let mut map = IndexMap::new();
                let mut it = raw.into_iter();
                while let (Some(k), Some(v)) = (it.next(), it.next()) {
                    map.insert(k.to_string_val(), v);
                }
                stack.push(TestVal::Map(map));
            }
            VmInstr::GetIndex => {
                let key = stack.pop().unwrap();
                let container = stack.pop().unwrap();
                let out = match container {
                    TestVal::List(items) => {
                        let idx = key.to_i64();
                        if idx >= 0 {
                            items
                                .borrow()
                                .get(idx as usize)
                                .cloned()
                                .unwrap_or(TestVal::Null)
                        } else {
                            TestVal::Null
                        }
                    }
                    TestVal::Map(map) => map
                        .get(&key.to_string_val())
                        .cloned()
                        .unwrap_or(TestVal::Null),
                    _ => TestVal::Null,
                };
                stack.push(out);
            }
            VmInstr::ListOp(op) => match op {
                LIST_LEN => {
                    let c = stack.pop().unwrap();
                    let len = match c {
                        TestVal::List(items) => items.borrow().len() as i64,
                        TestVal::Map(map) => map.len() as i64,
                        TestVal::Str(s) => s.encode_utf16().count() as i64,
                        _ => 0,
                    };
                    stack.push(TestVal::Int(len));
                }
                LIST_PUSH => {
                    let val = stack.pop().unwrap();
                    let len = match stack.pop().unwrap() {
                        TestVal::List(items) => {
                            let mut b = items.borrow_mut();
                            b.push(val);
                            b.len() as i64
                        }
                        _ => 0,
                    };
                    stack.push(TestVal::Int(len));
                }
                LIST_JOIN => {
                    let sep = stack.pop().unwrap().to_string_val();
                    let joined = match stack.pop().unwrap() {
                        TestVal::List(items) => items
                            .borrow()
                            .iter()
                            .map(TestVal::to_string_val)
                            .collect::<Vec<_>>()
                            .join(&sep),
                        other => other.to_string_val(),
                    };
                    stack.push(TestVal::Str(joined));
                }
                LIST_CONTAINS => {
                    let needle = stack.pop().unwrap();
                    let found = match stack.pop().unwrap() {
                        TestVal::List(items) => {
                            items.borrow().iter().any(|x| test_value_eq(x, &needle))
                        }
                        TestVal::Str(s) => s.contains(&needle.to_string_val()),
                        _ => false,
                    };
                    stack.push(TestVal::Bool(found));
                }
                other => panic!("unsupported ListOp({other:?}) in test VM"),
            },
            VmInstr::Jump(pc) => frame.pc = pc as usize,
            VmInstr::JumpIfFalse(pc) => {
                let cond = stack.pop().unwrap();
                if !cond.is_truthy() {
                    frame.pc = pc as usize;
                }
            }
            VmInstr::JumpIfTrue(pc) => {
                let cond = stack.pop().unwrap();
                if cond.is_truthy() {
                    frame.pc = pc as usize;
                }
            }
            VmInstr::Call(callee_id, argc) => {
                let start = stack.len() - argc as usize;
                let call_args: Vec<TestVal> = stack.drain(start..).collect();
                let callee = &vm.functions[callee_id as usize];
                let mut locals = vec![
                    TestVal::Null;
                    (callee.local_count as usize)
                        .max(callee.param_count as usize)
                        .max(call_args.len())
                ];
                for (i, a) in call_args.into_iter().enumerate() {
                    locals[i] = a;
                }
                frames.push(Frame {
                    func_id: callee_id,
                    pc: 0,
                    locals,
                    try_handlers: Vec::new(),
                });
            }
            VmInstr::Return => {
                let ret = stack.pop().unwrap_or(TestVal::Null);
                frames.pop();
                if frames.is_empty() {
                    return ret;
                }
                stack.push(ret);
            }
            VmInstr::TryPush(catch_pc) => {
                frame.try_handlers.push((catch_pc as usize, stack.len()));
            }
            VmInstr::TryPop => {
                frame.try_handlers.pop();
            }
            VmInstr::Throw => {
                let err = stack.pop().unwrap_or(TestVal::Null);
                let mut handled = false;
                while let Some(f) = frames.last_mut() {
                    if let Some((catch_pc, depth)) = f.try_handlers.pop() {
                        stack.truncate(depth);
                        stack.push(err.clone());
                        f.pc = catch_pc;
                        handled = true;
                        break;
                    }
                    frames.pop();
                }
                assert!(handled, "uncaught exception in test VM: {err:?}");
            }
            VmInstr::HostCall(op, argc) => {
                let start = stack.len() - argc as usize;
                let call_args: Vec<TestVal> = stack.drain(start..).collect();
                let res = match op {
                    HostOp::DetailPrint => {
                        let text = call_args
                            .first()
                            .map(TestVal::to_string_val)
                            .unwrap_or_default();
                        host.events.push(format!("log:{text}"));
                        host.logs.push(text);
                        TestVal::Null
                    }
                    HostOp::Exec => {
                        let cmd = call_args
                            .first()
                            .map(TestVal::to_string_val)
                            .unwrap_or_default();
                        host.events.push(format!("exec:{cmd}"));
                        host.exec_calls.push(cmd);
                        TestVal::Int(host.exec_results.pop_front().unwrap_or(0))
                    }
                    HostOp::MessageBox => {
                        let flags = call_args.first().map(TestVal::to_i64).unwrap_or(0) as u32;
                        let text = call_args
                            .get(1)
                            .map(TestVal::to_string_val)
                            .unwrap_or_default();
                        let sd_arg = call_args.get(2).map(TestVal::to_i64).unwrap_or(0);
                        host.msgbox_calls.push((flags, text, sd_arg));
                        // Matches `my_message_box` in `crates/rsis-stub/src/win32_util.rs`.
                        let silent_default = (flags >> 21) as i32;
                        let ret = if host.silent && silent_default != 0 {
                            silent_default as i64
                        } else {
                            1
                        };
                        TestVal::Int(ret)
                    }
                    other => panic!("unsupported HostOp::{other:?} in test VM"),
                };
                stack.push(res);
            }
            other => panic!("unsupported VmInstr::{other:?} in test VM"),
        }
    }
    TestVal::Null
}

fn compile_on_init(src: &str, filename: &str) -> (VmModule, u32) {
    let spec = parse_ts_str(src, filename, None)
        .unwrap_or_else(|e| panic!("failed to parse {filename}: {e}"));
    let unit = lower_spec_with_base_dir(&spec, None)
        .unwrap_or_else(|e| panic!("failed to lower {filename} to VM: {e}"));
    let fid = unit.install_manifest.callbacks[CallbackKind::OnInit.as_index()]
        .expect("onInit callback must be compiled");
    (unit.install_manifest.vm, fid)
}

// ============================================================================
// 1. Short-Circuiting (`&&`, `||`, `??`, `&&=`, `||=`, `??=`)
// ============================================================================

#[test]
fn short_circuit_and_or_keeps_rhs_prelude_branch_local_and_preserves_values() {
    let src = r#"
export default defineInstaller({
  name: "ShortCircuitTest",
  callbacks: {
    onInit(ctx) {
      ctx.silent && ctx.log("only when silent");
      ctx.silent || ctx.log("only when interactive");
    },
  },
});
"#;

    let (vm, fid) = compile_on_init(src, "short_circuit.ts");
    let code = &vm.functions[fid as usize].code;

    // Verify bytecode order: LoadBuiltin(Silent) MUST precede JumpIfFalse which MUST precede DetailPrint.
    let silent_pos = code
        .iter()
        .position(|i| matches!(i, VmInstr::LoadBuiltin(BuiltinId::Silent)))
        .expect("expected LoadBuiltin(Silent)");
    let first_detail_pos = code
        .iter()
        .position(|i| matches!(i, VmInstr::HostCall(HostOp::DetailPrint, _)))
        .expect("expected HostCall(DetailPrint)");
    assert!(
        silent_pos < first_detail_pos,
        "Silent must be loaded before DetailPrint:\n{}",
        vm.disassemble()
    );
    assert!(
        code[silent_pos..first_detail_pos]
            .iter()
            .any(|i| matches!(i, VmInstr::JumpIfFalse(_))),
        "DetailPrint must be guarded by a conditional branch after reading Silent:\n{}",
        vm.disassemble()
    );

    // Run interactively (silent = false)
    let mut host_interactive = MockHost {
        silent: false,
        ..Default::default()
    };
    run_vm_func(&vm, fid, vec![], &mut host_interactive);
    assert_eq!(host_interactive.logs, vec!["only when interactive"]);
    assert_eq!(host_interactive.events[0], "read:Silent");

    // Run silently (silent = true)
    let mut host_silent = MockHost {
        silent: true,
        ..Default::default()
    };
    run_vm_func(&vm, fid, vec![], &mut host_silent);
    assert_eq!(host_silent.logs, vec!["only when silent"]);
    assert_eq!(host_silent.events[0], "read:Silent");

    // Verify LHS evaluated once, RHS side effects branch-local, operand values preserved, and &&=/||=
    let src_values = r#"
export default defineInstaller({
  name: "ShortCircuitValues",
  callbacks: {
    onInit(ctx) {
      // LHS exec returns 0 (falsy): && must NOT call RHS and must return 0 (evaluated once)
      const a = ctx.exec("lhs_zero") && ctx.exec("rhs_skipped_1");
      ctx.log(`a=${a}`);

      // LHS exec returns 7 (truthy): && calls RHS and returns RHS value (9)
      const b = ctx.exec("lhs_seven") && ctx.exec("rhs_nine");
      ctx.log(`b=${b}`);

      // LHS exec returns 5 (truthy): || must NOT call RHS and must return 5 (evaluated once)
      const c = ctx.exec("lhs_five") || ctx.exec("rhs_skipped_2");
      ctx.log(`c=${c}`);

      // LHS exec returns 0 (falsy): || calls RHS and returns RHS value (11)
      const d = ctx.exec("lhs_zero_2") || ctx.exec("rhs_eleven");
      ctx.log(`d=${d}`);

      // Compound &&= and ||= with branch-local RHS side effects
      let f = 0;
      f &&= ctx.exec("compound_and_skipped");
      let t = 3;
      t ||= ctx.exec("compound_or_skipped");
      f ||= ctx.exec("compound_or_runs");
      t &&= ctx.exec("compound_and_runs");
      ctx.log(`f=${f},t=${t}`);
    },
  },
});
"#;
    let (vm2, fid2) = compile_on_init(src_values, "sc_values.ts");
    let mut host = MockHost {
        exec_results: VecDeque::from([0, 7, 9, 5, 0, 11, 42, 99]),
        ..Default::default()
    };
    run_vm_func(&vm2, fid2, vec![], &mut host);
    assert_eq!(
        host.exec_calls,
        vec![
            "lhs_zero",
            "lhs_seven",
            "rhs_nine",
            "lhs_five",
            "lhs_zero_2",
            "rhs_eleven",
            "compound_or_runs",
            "compound_and_runs",
        ]
    );
    assert_eq!(host.logs, vec!["a=0", "b=9", "c=5", "d=11", "f=42,t=99"]);
}

#[test]
fn nullish_coalescing_falls_back_only_on_vm_null_and_is_branch_local() {
    let src = r#"
export default defineInstaller({
  name: "CoalesceTest",
  callbacks: {
    onInit(ctx) {
      const zero = 0;
      const empty = "";
      const zeroStr = "0";
      const falsy = false;
      const nothing = null;
      let uninit;

      const rZero = zero ?? (ctx.log("bad-zero"), 99);
      const rEmpty = empty ?? (ctx.log("bad-empty"), "fallback");
      const rZeroStr = zeroStr ?? (ctx.log("bad-zeroStr"), "fallback");
      const rFalse = falsy ?? (ctx.log("bad-false"), true);
      const rNull = nothing ?? (ctx.log("good-null"), "from-null");
      const rUndef = uninit ?? (ctx.log("good-undef"), "from-undef");

      // LHS side effect evaluated ONCE even when returning non-null 0
      const rExec = ctx.exec("once_zero") ?? ctx.exec("must_not_run");

      // ??= only evaluates RHS and assigns when target is VM Null
      let keepZero = 0;
      keepZero ??= ctx.exec("must_not_run_assign_zero");
      let keepEmpty = "";
      keepEmpty ??= (ctx.log("bad-assign-empty"), "nope");
      let fillNull = null;
      fillNull ??= (ctx.log("good-assign-null"), "filled");

      // String equality against null must not coerce Null to ""
      const emptyEqNull = empty === null;
      const nullEqNull = nothing === null;

      ctx.log(`z=${rZero}|e=${rEmpty}|zs=${rZeroStr}|f=${rFalse}|n=${rNull}|u=${rUndef}`);
      ctx.log(`ex=${rExec}|kz=${keepZero}|ke=${keepEmpty}|fn=${fillNull}|eq=${emptyEqNull},${nullEqNull}`);
    },
  },
});
"#;

    let (vm, fid) = compile_on_init(src, "coalesce.ts");
    let mut host = MockHost {
        exec_results: VecDeque::from([0]),
        ..Default::default()
    };
    run_vm_func(&vm, fid, vec![], &mut host);

    assert_eq!(host.exec_calls, vec!["once_zero"]);
    assert_eq!(
        host.logs,
        vec![
            "good-null",
            "good-undef",
            "good-assign-null",
            "z=0|e=|zs=0|f=0|n=from-null|u=from-undef",
            "ex=0|kz=0|ke=|fn=filled|eq=0,1",
        ]
    );
}

// ============================================================================
// 2. Loops with Condition Preludes & `continue`
// ============================================================================

#[test]
fn loop_conditions_with_preludes_evaluate_every_iteration_and_on_continue() {
    let src = r#"
export default defineInstaller({
  name: "LoopPreludeTest",
  callbacks: {
    onInit(ctx) {
      // 1. while with condition prelude (short-circuit + exec) and continue
      let wCount = 0;
      while (ctx.silent && ctx.exec("while_chk") === 0) {
        wCount += 1;
        if (wCount === 2) {
          ctx.log("while:skip2");
          continue;
        }
        ctx.log(`while:${wCount}`);
      }

      // 2. while with postfix update prelude in condition + continue
      let p = 0;
      while (p++ < 3) {
        if (p === 2) {
          continue;
        }
        ctx.log(`post:${p}`);
      }

      // 3. do-while with condition prelude + continue (test MUST NOT run before iteration 1)
      let d = 0;
      do {
        d += 1;
        ctx.log(`do:${d}`);
        if (d === 1) {
          continue;
        }
      } while (ctx.exec("do_chk") === 0);

      // 4. for loop with condition prelude + update + continue
      for (let i = 0; i < 4 && ctx.exec("for_chk") === 0; i += 1) {
        if (i === 1) {
          ctx.log("for:skip1");
          continue;
        }
        ctx.log(`for:${i}`);
      }
    },
  },
});
"#;

    let (vm, fid) = compile_on_init(src, "loops.ts");
    let mut host = MockHost {
        silent: true,
        // while_chk: 0, 0, 0, 1 (3 iterations, stops on 4th check)
        // do_chk: 0 (after iter 1 continue), 1 (after iter 2 -> exits)
        // for_chk: 0 (i=0), 0 (i=1 -> continue -> i=2), 0 (i=2), 1 (i=3 -> exits)
        exec_results: VecDeque::from([0, 0, 0, 1, 0, 1, 0, 0, 0, 1]),
        ..Default::default()
    };
    run_vm_func(&vm, fid, vec![], &mut host);

    assert_eq!(
        host.exec_calls,
        vec![
            "while_chk",
            "while_chk",
            "while_chk",
            "while_chk",
            "do_chk",
            "do_chk",
            "for_chk",
            "for_chk",
            "for_chk",
            "for_chk",
        ]
    );
    assert_eq!(
        host.logs,
        vec![
            "while:1",
            "while:skip2",
            "while:3",
            "post:1",
            "post:3",
            "do:1",
            "do:2",
            "for:0",
            "for:skip1",
            "for:2",
        ]
    );
}

// ============================================================================
// 3. Lexical Scope, Shadowing, Case-Sensitivity, Params, Captures, `var`
// ============================================================================

#[test]
fn lexical_scoping_shadowing_and_case_sensitive_locals_work_accurately() {
    let src = r#"
const CAPTURED = "outer-const";
const CFG = { key: "captured-cfg" };

export default defineInstaller({
  name: "ScopingTest",
  variables: {
    USER_TOKEN: "",
  },
  functions: {
    inspectParams(ctx, procName: string) {
      ctx.log(`param:${procName}`);
      {
        const procName = "shadow-param";
        ctx.log(`inner:${procName}`);
      }
      ctx.log(`after:${procName}`);
    },
    caseParams(ctx, val: string, Val: string) {
      ctx.log(`cp:${val}|${Val}`);
    },
    paramVsGlobal(ctx, USER_TOKEN: string) {
      ctx.log(`pvg:${USER_TOKEN}|${ctx.vars.USER_TOKEN}`);
    },
  },
  callbacks: {
    onInit(ctx) {
      // Exact verified failure: block shadowing
      const label = "outer";
      {
        const label = "inner";
        ctx.log(label);
      }
      ctx.log(label);

      // Case-sensitive locals in the same scope
      const tag = "lower";
      const Tag = "title";
      const TAG = "upper";
      ctx.log(`${tag}|${Tag}|${TAG}`);

      // Sibling blocks & if/else shadowing
      let branch = "root";
      if (ctx.silent) {
        const branch = "then-val";
        ctx.log(branch);
      } else {
        const branch = "else-val";
        ctx.log(branch);
      }
      ctx.log(branch);

      // Shadowing captured compile-time const and captured object inside a block
      ctx.log(`cap1:${CAPTURED}:${CFG.key}`);
      {
        const CAPTURED = "local-cap";
        const CFG = { key: "local-cfg" };
        ctx.log(`cap2:${CAPTURED}:${CFG.key}`);
      }
      ctx.log(`cap3:${CAPTURED}:${CFG.key}`);

      // Shadowing in for, for...of, and catch
      const item = "outer-item";
      for (const item of ["x", "y"]) {
        ctx.log(`of:${item}`);
      }
      ctx.log(`after-of:${item}`);

      let last = "none";
      for (last of ["p", "q"]) {
        // assigns to outer `last`
      }
      ctx.log(`last:${last}`);

      const err = "outer-err";
      try {
        throw new Error("boom");
      } catch (err) {
        ctx.log(`catch:${err}`);
      }
      ctx.log(`after-catch:${err}`);

      // `var` hoisting & redeclaration
      var hoisted = "v1";
      {
        var hoisted = "v2";
      }
      if (false) {
        var neverSet = "nope";
      }
      ctx.log(`var:${hoisted}|${neverSet ?? "is-null"}`);

      // Local colliding case-insensitively with a ctx.vars global, builtin, or leading `$`
      const user_token = "local-token";
      const temp = "local-temp";
      const $dollar = "local-dollar";
      ctx.vars.USER_TOKEN = "global-token";
      ctx.instDir = "C:\\CustomInst";
      ctx.log(`iso:${user_token}|${ctx.vars.USER_TOKEN}|${temp}|${$dollar}|${ctx.instDir}`);

      // Shadowing `ctx` inside a block must not break outer `ctx`
      {
        const ctx = "LOCAL_CTX";
        const lower = ctx.toLowerCase();
        // outer log verified next
        if (lower === "local_ctx") {
          // ok
        }
      }

      inspectParams(ctx, "app.exe");
      caseParams(ctx, "low", "HIGH");
      paramVsGlobal(ctx, "param-token");
    },
  },
});
"#;

    let spec = parse_ts_str(src, "scoping.ts", None).expect("parse scoping.ts");
    // Preserve clean non-colliding parameter names in `SpecFunction.params`
    assert_eq!(spec.functions[0].name, "inspectParams");
    assert_eq!(spec.functions[0].params, vec!["procName"]);
    // Colliding case-distinct params (`val`, `Val`) must get distinct lowercase VM slots
    assert_eq!(spec.functions[1].name, "caseParams");
    assert_eq!(spec.functions[1].params.len(), 2);
    assert_ne!(
        spec.functions[1].params[0].to_ascii_lowercase(),
        spec.functions[1].params[1].to_ascii_lowercase()
    );

    let unit = lower_spec_with_base_dir(&spec, None).expect("lower scoping.ts");
    let vm = &unit.install_manifest.vm;
    let fid = unit.install_manifest.callbacks[CallbackKind::OnInit.as_index()].unwrap();

    let mut host = MockHost {
        silent: false,
        ..Default::default()
    };
    run_vm_func(vm, fid, vec![], &mut host);

    assert_eq!(
        host.logs,
        vec![
            "inner",
            "outer",
            "lower|title|upper",
            "else-val",
            "root",
            "cap1:outer-const:captured-cfg",
            "cap2:local-cap:local-cfg",
            "cap3:outer-const:captured-cfg",
            "of:x",
            "of:y",
            "after-of:outer-item",
            "last:q",
            "catch:boom",
            "after-catch:outer-err",
            "var:v2|is-null",
            "iso:local-token|global-token|local-temp|local-dollar|C:\\CustomInst",
            "param:app.exe",
            "inner:shadow-param",
            "after:app.exe",
            "cp:low|HIGH",
            "pvg:param-token|global-token",
        ]
    );
}

#[test]
fn fallback_lowering_without_oxc_scoping_still_handles_shadowing_and_global_validation() {
    let source = r#"
function cb(ctx) {
  const label = "outer";
  {
    const label = "inner";
    ctx.log(label);
  }
  ctx.log(label);
  ctx.vars.DECLARED_OK = "yes";
}
"#;
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::ts()).parse();
    assert!(parsed.diagnostics.is_empty());
    let Statement::FunctionDeclaration(func) = &parsed.program.body[0] else {
        panic!("expected FunctionDeclaration");
    };

    let mut declared = HashSet::new();
    declared.insert("DECLARED_OK".to_string());
    let lctx = LowerContext {
        file: "direct.ts",
        source,
        ctx_param: Some("ctx".to_string()),
        allow_direct_nsdialogs: false,
        captured_consts: HashMap::new(),
        known_vm_functions: HashMap::new(),
        vm_fn_takes_ctx: HashSet::new(),
        scoping: None,
        declared_globals: declared,
    };

    let (params, stmts) = lower_function_body(func, &lctx, true).expect("lower without scoping");
    assert!(params.is_empty());

    // Two DetailPrint statements must read DIFFERENT variable names (inner vs outer)
    let printed_vars: Vec<&str> = stmts
        .iter()
        .filter_map(|s| match s {
            rsis::spec::Stmt::DetailPrint {
                text: rsis::spec::Expr::Var { name },
            } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(printed_vars.len(), 2);
    assert_ne!(
        printed_vars[0].to_ascii_lowercase(),
        printed_vars[1].to_ascii_lowercase()
    );
}

// ============================================================================
// 4. Explicit `ctx.vars.NAME` Global Validation
// ============================================================================

#[test]
fn rejects_undeclared_ctx_vars_writes_and_reads_in_ts_and_plain_js() {
    let cases = [
        ("typo_prop.ts", r#"ctx.vars.TYPO_VAR = "x";"#),
        ("typo_prop.js", r#"ctx.vars.TYPO_VAR = "x";"#),
        ("typo_index.js", r#"ctx.vars["TYPO_VAR"] = "x";"#),
        ("typo_compound.ts", r#"ctx.vars.TYPO_VAR += "x";"#),
        ("typo_nullish.ts", r#"ctx.vars.TYPO_VAR ??= "x";"#),
        ("typo_setvar.ts", r#"ctx.setVar("TYPO_VAR", "x");"#),
        ("typo_read.js", r#"ctx.log(ctx.vars.TYPO_VAR);"#),
        ("bare_undeclared.js", r#"undeclaredLocal = "x";"#),
        ("const_reassign.ts", r#"const c = 1; c = 2;"#),
    ];

    for (filename, body) in cases {
        let src = format!(
            r#"
export default defineInstaller({{
  name: "RejectUndeclared",
  variables: {{
    REAL_VAR: "",
  }},
  callbacks: {{
    onInit(ctx) {{
      {body}
    }},
  }},
}});
"#
        );
        let err = parse_ts_str(&src, filename, None)
            .expect_err(&format!("expected lowering error for {filename}: {body}"));
        assert!(
            matches!(err, TsError::Lower { .. }),
            "{filename}: expected TsError::Lower, got: {err}"
        );
        let span = err.span().expect("lowering error must carry TsSpan");
        assert_eq!(span.file, filename);
        assert!(span.line >= 8, "{filename}: unexpected span line {}", span.line);
    }
}

#[test]
fn allows_declared_globals_from_variables_start_menu_pages_controls_and_builtins() {
    // Case A: default STARTMENU_FOLDER when ui.startMenu omits varName + variables + pages + controls + builtins
    let src_default_sm = r#"
export default defineInstaller({
  name: "AllowedGlobalsDefaultSm",
  variables: {
    APP_MODE: "default",
  },
  ui: {
    startMenu: {},
    pages: [
      { kind: "directory", dirVar: "DATA_DIR" },
      {
        kind: "nativeCustom",
        controls: [
          { id: "opt1", kind: "checkbox", bindVar: "ENABLE_FEATURE" },
        ],
      },
      { kind: "instFiles" },
    ],
  },
  uninstall: {
    pages: [
      { kind: "directory", dirVar: "UNINST_DATA_DIR" },
      {
        kind: "nativeCustom",
        controls: [
          { id: "uopt", kind: "checkbox", bindVar: "PURGE_CONFIG" },
        ],
      },
      { kind: "instFiles" },
    ],
  },
  callbacks: {
    onInit(ctx) {
      ctx.vars.APP_MODE = "custom";
      ctx.vars.STARTMENU_FOLDER = "MyApp";
      ctx.vars.DATA_DIR = "C:\\Data";
      ctx.vars.ENABLE_FEATURE = "1";
      ctx.vars.UNINST_DATA_DIR = "C:\\UninstData";
      ctx.vars.PURGE_CONFIG = "1";
      ctx.vars.R0 = "reg0";
      ctx.vars["0"] = "arg0";
      ctx.vars.INSTDIR = "C:\\App";
      ctx.vars.OUTDIR = "C:\\Out";
      ctx.setVar("APP_MODE", "updated");
      ctx.log(`${ctx.vars.APP_MODE}|${ctx.vars.STARTMENU_FOLDER}|${ctx.vars.R0}`);
    },
  },
});
"#;

    let (vm, fid) = compile_on_init(src_default_sm, "allowed_globals.ts");
    let on_init_fn = vm
        .functions
        .iter()
        .find(|f| f.name == ".onInit")
        .expect("expected compiled .onInit function");
    let code = &on_init_fn.code;
    // All ctx.vars writes MUST compile to StoreGlobal or StoreBuiltin, NEVER StoreLocal!
    assert_eq!(
        on_init_fn.local_count, 0,
        "explicit ctx.vars writes must not allocate locals:\n{}",
        vm.disassemble()
    );
    assert!(
        code.iter().any(|i| matches!(i, VmInstr::StoreGlobal(_))),
        "expected StoreGlobal instructions:\n{}",
        vm.disassemble()
    );
    assert!(
        code.iter().any(|i| matches!(i, VmInstr::StoreBuiltin(_))),
        "expected StoreBuiltin instructions:\n{}",
        vm.disassemble()
    );
    assert!(
        !code.iter().any(|i| matches!(i, VmInstr::StoreLocal(_))),
        "explicit ctx.vars writes must not silently allocate locals:\n{}",
        vm.disassemble()
    );
    let mut host = MockHost::default();
    run_vm_func(&vm, fid, vec![], &mut host);
    assert_eq!(host.logs, vec!["updated|MyApp|reg0"]);

    // Case B: custom ui.startMenu.varName allows that custom name and rejects default STARTMENU_FOLDER
    let src_custom_sm_ok = r#"
export default defineInstaller({
  name: "CustomSmOk",
  ui: {
    startMenu: { varName: "CUSTOM_SM_VAR" },
  },
  callbacks: {
    onInit(ctx) {
      ctx.vars.CUSTOM_SM_VAR = "CustomFolder";
    },
  },
});
"#;
    let (_vm_ok, _fid_ok) = compile_on_init(src_custom_sm_ok, "custom_sm_ok.ts");

    let src_custom_sm_bad = r#"
export default defineInstaller({
  name: "CustomSmBad",
  ui: {
    startMenu: { varName: "CUSTOM_SM_VAR" },
  },
  callbacks: {
    onInit(ctx) {
      ctx.vars.STARTMENU_FOLDER = "NotDeclaredWhenCustomVarNameSet";
    },
  },
});
"#;
    let err = parse_ts_str(src_custom_sm_bad, "custom_sm_bad.ts", None)
        .expect_err("STARTMENU_FOLDER must be rejected when custom varName overrides it");
    assert!(matches!(err, TsError::Lower { .. }), "got: {err}");
}

// ============================================================================
// 5. String `.slice()` / `.substring()` & `MessageBox` `silentDefault`
// ============================================================================

#[test]
fn string_slice_and_substring_match_js_semantics_and_vm_stack_order() {
    let src = r#"
export default defineInstaller({
  name: "SliceSemantics",
  callbacks: {
    onInit(ctx) {
      const quoted = '"C:\\Program Files\\Prism Demo\\uninstall.exe" /S _?=C:\\Program Files\\Prism Demo';
      const rest = quoted.slice(1);
      const endQuote = rest.indexOf('"');
      const exePath = rest.slice(0, endQuote);
      ctx.log(`exe=${exePath}`);

      const s = "abcdef";
      ctx.log(`tail=${s.slice(2)}`);
      ctx.log(`mid=${s.slice(1, 4)}`);
      ctx.log(`neg1=${s.slice(-2)}`);
      ctx.log(`neg2=${s.slice(-4, -1)}`);
      ctx.log(`empty=${s.slice(4, 2)}`);
      ctx.log(`sub_swap=${s.substring(4, 1)}`);
      ctx.log(`sub_neg=${s.substring(-3, 2)}`);
      ctx.log(`copy=${s.slice()}`);
    },
  },
});
"#;

    let (vm, fid) = compile_on_init(src, "slice_semantics.ts");
    let mut host = MockHost::default();
    run_vm_func(&vm, fid, vec![], &mut host);
    assert_eq!(
        host.logs,
        vec![
            r"exe=C:\Program Files\Prism Demo\uninstall.exe",
            "tail=cdef",
            "mid=bcd",
            "neg1=ef",
            "neg2=cde",
            "empty=",
            "sub_swap=bcd",
            "sub_neg=ab",
            "copy=abcdef",
        ]
    );
}

#[test]
fn message_box_packs_silent_default_into_flags_high_bits() {
    let src = r#"
const MB_YESNO = 0x0004;
const MB_ICONSTOP = 0x0010;
const IDYES = 6;

export default defineInstaller({
  name: "MsgBoxSilentDefault",
  callbacks: {
    onInit(ctx) {
      const ret = ctx.ui.messageBox("Continue anyway?", {
        flags: MB_YESNO | MB_ICONSTOP,
        silentDefault: IDYES,
      });
      ctx.log(`ret=${ret}`);
    },
  },
});
"#;

    let (vm, fid) = compile_on_init(src, "msgbox_silent_default.ts");
    let mut host = MockHost {
        silent: true,
        ..MockHost::default()
    };
    run_vm_func(&vm, fid, vec![], &mut host);

    assert_eq!(host.logs, vec!["ret=6"]);
    assert_eq!(host.msgbox_calls.len(), 1);
    let (packed_flags, ref text, sd_arg) = host.msgbox_calls[0];
    assert_eq!(text, "Continue anyway?");
    assert_eq!(packed_flags & 0x001F_FFFF, 0x0014);
    assert_eq!(packed_flags >> 21, 6);
    assert_eq!(sd_arg, 6);
}

// ============================================================================
// Wave 2 Regression Tests (Lowering correctness, security pinning, eval order)
// ============================================================================

#[test]
fn rejects_try_finally_instead_of_silently_swallowing_or_skipping() {
    let src = r#"
export default defineInstaller({
  name: "TryFinally",
  callbacks: {
    onInit(ctx) {
      try {
        ctx.log("work");
      } finally {
        ctx.log("cleanup");
      }
    },
  },
});
"#;
    let err = parse_ts_str(src, "try_finally.ts", None).expect_err("try...finally must error");
    assert!(matches!(err, TsError::Lower { .. }), "got: {err}");
    assert!(
        err.to_string().to_ascii_lowercase().contains("finally"),
        "expected finally diagnostic, got: {err}"
    );
}

#[test]
fn opt_static_object_arg_resolves_captured_consts_and_rejects_dynamic_or_conflicting_pins() {
    // 1. Captured constant pin object MUST be preserved (never downgraded to unpinned!)
    let pin_src = r#"
const PIN = {
  spkiSha256: ["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
  requireTimestamp: true,
};
const EXEC_OPTS = { wait: false };
const RM_OPTS = { recursive: true, rebootOk: true };
export default defineInstaller({
  name: "CapturedOpts",
  callbacks: {
    onInit(ctx) {
      const ok = ctx.os.verifySignature("C:\\a.exe", PIN);
      ctx.log(String(ok));
      ctx.exec("notepad.exe", EXEC_OPTS);
      ctx.fs.rmDir("C:\\tmp\\dir", RM_OPTS);
    },
  },
});
"#;
    let spec = parse_ts_str(pin_src, "captured_opts.ts", None).expect("captured opts parse");
    let stmts = match spec.callbacks.on_init.as_ref().unwrap() {
        rsis::spec::CallbackAction::Statements(s) => s,
        other => panic!("expected Statements, got {other:?}"),
    };
    let has_pin = stmts.iter().any(|s| match s {
        rsis::spec::Stmt::Let {
            value:
                rsis::spec::Expr::VerifySignature {
                    spki_sha256,
                    require_timestamp,
                    ..
                },
            ..
        } => spki_sha256.len() == 1 && *require_timestamp,
        _ => false,
    });
    assert!(has_pin, "expected captured PIN to populate VerifySignature: {stmts:?}");
    assert!(stmts.iter().any(|s| matches!(
        s,
        rsis::spec::Stmt::Exec { wait: false, .. }
    )));
    assert!(stmts.iter().any(|s| matches!(
        s,
        rsis::spec::Stmt::RmDir { recursive: true, reboot_ok: true, .. }
    )));

    // 2. Dynamic non-constant options object MUST fail instead of silently downgrading
    let dynamic_src = r#"
export default defineInstaller({
  name: "DynamicOpts",
  functions: {
    check(ctx, path: string, opts: any) {
      return ctx.os.verifySignature(path, opts);
    },
  },
});
"#;
    let dyn_err =
        parse_ts_str(dynamic_src, "dyn_opts.ts", None).expect_err("dynamic opts must fail");
    assert!(matches!(dyn_err, TsError::Lower { .. }), "got: {dyn_err}");

    // 3. Mutually exclusive pinning combinations must be rejected
    for conflict in [
        r#"{ matchSelf: true, spkiSha256: ["aa"] }"#,
        r#"{ matchSelf: true, thumbprints: ["bb"] }"#,
        r#"{ spkiSha256: ["aa"], thumbprints: ["bb"] }"#,
    ] {
        let bad = format!(
            r#"
export default defineInstaller({{
  name: "ConflictPin",
  callbacks: {{
    onInit(ctx) {{
      ctx.log(String(ctx.os.verifySignature("C:\\a.exe", {conflict})));
    }},
  }},
}});
"#
        );
        assert!(
            matches!(parse_ts_str(&bad, "conflict_pin.ts", None), Err(TsError::Lower { .. })),
            "expected Lower error for conflicting pin options: {conflict}"
        );
    }
}

#[test]
fn concise_arrow_host_calls_preserve_return_values_and_eval_order_is_left_to_right() {
    let src = r#"
export default defineInstaller({
  name: "ArrowAndOrder",
  functions: {
    runTool: (ctx, cmd: string) => ctx.exec(cmd),
  },
  callbacks: {
    onInit(ctx) {
      const rc = ctx.call("runTool", "tool.exe");
      ctx.log(`rc=${rc}`);

      let i = 0;
      const pair = [i, i++];
      ctx.log(`pair=${pair[0]},${pair[1]}`);

      let j = 0;
      const obj = { a: j, b: j++ };
      ctx.log(`obj=${obj.a},${obj.b}`);

      let k = 0;
      const r = ctx.call("runTool", `${k}:${k++}`);
      ctx.log(`r=${r}`);
    },
  },
});
"#;
    let (vm, fid) = compile_on_init(src, "arrow_and_order.ts");
    let mut host = MockHost::default();
    host.exec_results.push_back(42);
    host.exec_results.push_back(7);
    run_vm_func(&vm, fid, vec![], &mut host);
    assert_eq!(host.exec_calls, vec!["tool.exe", "0:0"]);
    assert_eq!(host.logs, vec!["rc=42", "pair=0,0", "obj=0,0", "r=7"]);
}

#[test]
fn lowerer_fixes_strict_eq_len_replace_push_parse_int_optional_chain_and_readonly_cmdline() {
    // 1. `ctx.cmdLine` is readonly in runtime lowering too
    let readonly_src = r#"
export default defineInstaller({
  name: "ReadonlyCmdLine",
  callbacks: {
    onInit(ctx) {
      (ctx as any).cmdLine = "/S";
    },
  },
});
"#;
    assert!(matches!(
        parse_ts_str(readonly_src, "readonly_cmdline.ts", None),
        Err(TsError::Lower { .. })
    ));

    // 2. Non-10 `parseInt` radix must error instead of silently ignoring
    let radix_src = r#"
export default defineInstaller({
  name: "ParseIntRadix",
  callbacks: {
    onInit(ctx) {
      ctx.log(String(parseInt("ff", 16)));
    },
  },
});
"#;
    assert!(matches!(
        parse_ts_str(radix_src, "parse_int_radix.ts", None),
        Err(TsError::Lower { .. })
    ));

    // 3. Array `.slice()` must error instead of coercing to string slice
    let arr_slice_src = r#"
export default defineInstaller({
  name: "ArrSlice",
  functions: {
    tail(ctx, items: string[]) {
      return items.slice(1);
    },
  },
});
"#;
    assert!(matches!(
        parse_ts_str(arr_slice_src, "arr_slice.ts", None),
        Err(TsError::Lower { .. })
    ));

    // 4. `drawText` unknown options & `eval_static_json` array elisions must error
    let draw_src = r#"
export default defineInstaller({
  name: "DrawTextBad",
  callbacks: {
    onInit(ctx) {
      ctx.ui.canvas.drawText("c", "hi", 0, 0, 10, 10, 0xffffff, { bogus: 1 } as any);
    },
  },
});
"#;
    assert!(matches!(
        parse_ts_str(draw_src, "draw_bad.ts", None),
        Err(TsError::Lower { .. })
    ));

    // 5. Runtime semantics: `.length` on typed `string[]` param, `.replace` (first only),
    //    `.replaceAll` (all), `.push(a, b)`, `===` edge cases, and optional chaining `?.`
    let sem_src = r#"
export default defineInstaller({
  name: "VmSemantics",
  functions: {
    arrLen(ctx, items: string[]) {
      return items.length;
    },
    arrHas(ctx, items: string[], target: string) {
      return items.includes(target);
    },
    strictEq(ctx, a: any, b: any) {
      return a === b;
    },
    readOpt(ctx, obj: any) {
      return obj?.name;
    },
  },
  callbacks: {
    onInit(ctx) {
      const len = ctx.call("arrLen", ["ab", "cd"]);
      const hasComma = ctx.call("arrHas", ["ab", "cd"], "b,c");
      const hasItem = ctx.call("arrHas", ["ab", "cd"], "cd");
      const s = "a-b-a-c";
      const r1 = s.replace("a", "X");
      const rAll = s.replaceAll("a", "X");
      const arr = ["one"];
      const newLen = arr.push("two", "three");
      const eq0Empty = ctx.call("strictEq", 0, "");
      const eq0Abc = ctx.call("strictEq", 0, "abc");
      const eqNullEmpty = ctx.call("strictEq", null, "");
      const eqStrSame = ctx.call("strictEq", "hi", "hi");
      const optNull = ctx.call("readOpt", null);
      const optOk = ctx.call("readOpt", { name: "ok" });
      ctx.log(`len=${len}`);
      ctx.log(`hasComma=${hasComma}`);
      ctx.log(`hasItem=${hasItem}`);
      ctx.log(`r1=${r1}`);
      ctx.log(`rAll=${rAll}`);
      ctx.log(`push=${newLen}:${arr.join(",")}`);
      ctx.log(`eq=${eq0Empty},${eq0Abc},${eqNullEmpty},${eqStrSame}`);
      ctx.log(`opt=${optNull === null ? "null" : optNull},${optOk}`);
    },
  },
});
"#;
    let (vm, fid) = compile_on_init(sem_src, "vm_semantics.ts");
    let mut host = MockHost::default();
    run_vm_func(&vm, fid, vec![], &mut host);
    assert_eq!(
        host.logs,
        vec![
            "len=2",
            "hasComma=0",
            "hasItem=1",
            "r1=X-b-a-c",
            "rAll=X-b-X-c",
            "push=3:one,two,three",
            "eq=0,0,0,1",
            "opt=null,ok",
        ]
    );
}

#[test]
fn set_theme_accent_color_maps_runtime_null_to_minus_one_and_undefined_to_minus_two() {
    let src = r#"
export default defineInstaller({
  name: "ThemeAccentNull",
  functions: {
    apply(ctx, c: any) {
      ctx.ui.setTheme({ accentColor: c });
    },
  },
  callbacks: {
    onInit(ctx) {
      ctx.ui.setTheme({ accentColor: undefined });
      ctx.call("apply", null);
    },
  },
});
"#;
    let spec = parse_ts_str(src, "theme_accent.ts", None).expect("parse theme_accent");
    let fn_body = &spec.functions[0].body;
    // Runtime `accentColor: c` must guard `c === null` -> `-1` before `UiSetTheme`
    assert!(
        fn_body.iter().any(|s| matches!(s, rsis::spec::Stmt::If { .. })),
        "expected null guard before UiSetTheme, got: {fn_body:?}"
    );
    let init_body = match spec.callbacks.on_init.as_ref().unwrap() {
        rsis::spec::CallbackAction::Statements(s) => s,
        other => panic!("expected Statements, got {other:?}"),
    };
    assert!(
        init_body.iter().any(|s| matches!(
            s,
            rsis::spec::Stmt::UiSetTheme {
                accent_color: rsis::spec::Expr::Int { value: -2 },
                ..
            }
        )),
        "expected accentColor: undefined to emit -2 (unchanged), got: {init_body:?}"
    );
}

#[test]
fn review3_ts_lowering_optional_chain_capture_polymorphic_includes_and_validation() {
    // TS-003 (optional chaining short-circuit), TS-006 (polymorphic includes on Unknown str & list),
    // and TS-009 (left-to-right arg eval order)
    let src = r#"
export default defineInstaller({
  name: "Review3Lowering",
  functions: {
    bump(ctx, tag: string) {
      ctx.log(`eval:${tag}`);
      return tag;
    },
    checkOpt(ctx, obj: any) {
      const a = obj?.nested.label;
      const b = obj?.nested[bump(ctx, "idx")];
      const c = obj?.nested.label.toLowerCase();
      return `${a === null ? "null" : a}|${b === null ? "null" : b}|${c === null ? "null" : c}`;
    },
    polyIncludes(ctx, target: any, needle: string) {
      return target.includes(needle);
    },
  },
  callbacks: {
    onInit(ctx) {
      ctx.log("null:" + checkOpt(ctx, null));
      ctx.log("some:" + checkOpt(ctx, { nested: { label: "HI", idx: "VAL" } }));
      const inStr = polyIncludes(ctx, "hello-world", "world");
      const notInStr = polyIncludes(ctx, "hello-world", "xyz");
      const inList = polyIncludes(ctx, ["alpha", "beta"], "beta");
      const notInList = polyIncludes(ctx, ["alpha", "beta"], "ha,be");
      ctx.log(`poly:${inStr},${notInStr},${inList},${notInList}`);
    },
  },
});
"#;
    let (vm, fid) = compile_on_init(src, "review3_lower.ts");
    let mut host = MockHost::default();
    run_vm_func(&vm, fid, vec![], &mut host);
    assert_eq!(
        host.logs,
        vec![
            "null:null|null|null",
            "eval:idx",
            "some:HI|VAL|hi",
            "poly:1,0,1,0",
        ]
    );

    // TS-005: nested inline callback must NOT capture unrelated module-level const shadowed by enclosing runtime local
    let capture_src = r#"
const SECRET = "module-const-should-not-leak";
export default defineInstaller({
  name: "Review3Capture",
  ui: {
    pages: [
      {
        kind: "custom",
        onCreate(ctx) {
          const SECRET = "runtime-local";
          const btn = ctx.nsDialogs.createButton(0, 0, 10, 10, "Go");
          ctx.nsDialogs.onClick(btn, (c) => {
            c.log(SECRET);
          });
        },
      },
      { kind: "instFiles" },
    ],
  },
});
"#;
    assert!(
        parse_ts_str(capture_src, "ts005_capture.ts", None).is_err(),
        "TS-005: nested callback referencing enclosing runtime local must fail instead of silently capturing module const"
    );

    // TS-011: reject writes to read-only built-ins & unknown options keys
    let ro_builtin = r#"
export default defineInstaller({
  name: "RoBuiltin",
  callbacks: {
    onInit(ctx) {
      ctx.vars.EXEDIR = "C:\\evil";
    },
  },
});
"#;
    assert!(
        parse_ts_str(ro_builtin, "ts011_ro.ts", None).is_err(),
        "TS-011: writing to read-only builtin EXEDIR must fail"
    );
}

#[test]
fn pass2_strict_eq_var_opts_canvas_draw_switch_and_nsis_var_diagnostic() {
    // 1. Strict equality `===` / `!==` via Pass 1's `CmpOp::StrictEq` / `StrictNe`
    //    AND runtime `switch` statement!
    let strict_src = r#"
export default defineInstaller({
  name: "StrictEqAndSwitch",
  functions: {
    se(ctx, a: any, b: any) { return a === b; },
    sn(ctx, a: any, b: any) { return a !== b; },
    classify(ctx, v: string) {
      switch (v) {
        case "a":
          return "alpha";
        case "b":
        case "c":
          return "bc";
        default:
          return "other";
      }
    },
  },
  callbacks: {
    onInit(ctx) {
      const f0 = ctx.call("se", false, 0);
      const t1 = ctx.call("se", true, 1);
      const zEmpty = ctx.call("se", 0, "");
      const neF0 = ctx.call("sn", false, 0);
      const eqT = ctx.call("se", true, true);
      const eqN = ctx.call("se", 7, 7);
      const eqNull = ctx.call("se", null, null);
      ctx.log(`eq:${f0},${t1},${zEmpty},${neF0},${eqT},${eqN},${eqNull}`);
      ctx.log(`sw:${ctx.call("classify", "a")},${ctx.call("classify", "b")},${ctx.call("classify", "c")},${ctx.call("classify", "z")}`);
    },
  },
});
"#;
    let (vm, fid) = compile_on_init(strict_src, "strict_eq_switch.ts");
    let mut host = MockHost::default();
    run_vm_func(&vm, fid, vec![], &mut host);
    assert_eq!(
        host.logs,
        vec![
            "eq:0,0,0,1,1,1,1",
            "sw:alpha,bc,bc,other",
        ]
    );

    // 2. `ctx.ui.setTheme(optsVar)`, `ctx.ui.canvas.drawText(..., optsVar)`, `canvas.draw(...)`,
    //    negative float `-0.5`, dynamic `ctx.createShortcut(...)`, and runtime `verifySignature` pins!
    let ui_src = r#"
const DEFAULT_ALPHA = 0.5;
const CONST_THEME = { colorScheme: "dark", backdrop: "mica" } as const;
export default defineInstaller({
  name: "UiVarOptsAndCanvas",
  callbacks: {
    onInit(ctx) {
      ctx.ui.setTheme(CONST_THEME);
      const dynTheme: UiThemeUpdateOptions = { colorScheme: "light", accentColor: 0x3b82f6 };
      ctx.ui.setTheme(dynTheme);

      const dynStyle: CanvasTextOptions = { fontSize: 16, bold: true, align: "center" };
      ctx.ui.canvas.draw("hero", (c) => {
        c.clear(0x111827, DEFAULT_ALPHA);
        c.strokeRect(1, 1, -0.5, -0.5, 0x60a5fa, 1.5, 6, 0.8);
        c.drawText("Hello", 0, 0, 200, 30, 0xffffff, dynStyle);
        c.flush();
      });

      const appName = "Demo";
      ctx.createShortcut(`${ctx.folders.desktop}\\${appName}.lnk`, `${ctx.instDir}\\${appName}.exe`, {
        description: `Launch ${appName}`,
      });

      const pins = ["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"];
      const ok = ctx.os.verifySignature(`${ctx.instDir}\\app.exe`, { spkiSha256: pins });
      ctx.log(String(ok));
    },
  },
});
"#;
    let spec = parse_ts_str(ui_src, "ui_var_opts.ts", None).expect("var opts + canvas.draw + dynamic shortcut lower");
    spec.validate().expect("spec validates");
    let _unit = rsis::spec::lower_spec_with_base_dir(&spec, None)
        .expect("lowers to BuildUnit cleanly");

    // 3. Literal `"$INSTDIR\\..."` in runtime `ctx.fs.*` must emit actionable diagnostic suggesting `${ctx.instDir}`
    let unexpanded_src = r#"
export default defineInstaller({
  name: "UnexpandedNsisVar",
  callbacks: {
    onInit(ctx) {
      ctx.fs.deleteFile("$INSTDIR\\old.txt");
    },
  },
});
"#;
    let err = parse_ts_str(unexpanded_src, "unexpanded.ts", None)
        .expect_err("literal $INSTDIR in runtime ctx.fs must be diagnosed");
    let msg = err.to_string();
    assert!(
        msg.contains("ctx.instDir"),
        "expected diagnostic suggesting ctx.instDir, got: {msg}"
    );
}
