//! Conservative Interval/Range Analysis for i64 Overflow-Check Elision.
//!
//! Zero-dependency Pure Rust pass aligned with `src/codegen_c.rs` and
//! `src/perceus_opt.rs`.
//!
//! Core soundness invariant:
//! An arithmetic operation (`+`, `-`, `*`, `/`, `%`) at a source `Span` is
//! marked elidable ONLY when the analyzer can mathematically prove over closed
//! `i64` intervals (evaluated in `i128` to avoid analyzer overflow) that no
//! runtime overflow or divide-by-zero / `i64::MIN / -1` trap can occur on any
//! reachable execution path. Everything unproved stays checked.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::ast::{BinOp, Expr, ExprKind, FnDecl, Module, Span, Stmt, UnaryOp};


// ---------------------------------------------------------------------------
// Closed Integer Interval Domain [lo, hi] with lo <= hi
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interval {
    pub lo: i64,
    pub hi: i64,
}

impl Interval {
    pub const TOP: Self = Self {
        lo: i64::MIN,
        hi: i64::MAX,
    };

    pub const fn new(lo: i64, hi: i64) -> Self {
        assert!(lo <= hi, "invalid interval: lo > hi");
        Self { lo, hi }
    }

    pub const fn constant(v: i64) -> Self {
        Self { lo: v, hi: v }
    }

    pub fn try_new(lo: i64, hi: i64) -> Option<Self> {
        if lo <= hi {
            Some(Self { lo, hi })
        } else {
            None
        }
    }

    pub fn is_top(self) -> bool {
        self.lo == i64::MIN && self.hi == i64::MAX
    }

    pub fn contains(self, v: i64) -> bool {
        self.lo <= v && v <= self.hi
    }

    /// Least upper bound (hull).
    pub fn join(self, other: Self) -> Self {
        Self {
            lo: self.lo.min(other.lo),
            hi: self.hi.max(other.hi),
        }
    }

    /// Standard widening operator guaranteeing loop fixpoint termination in <= 2 steps per variable.
    pub fn widen(self, next: Self) -> Self {
        let lo = if next.lo < self.lo {
            i64::MIN
        } else {
            self.lo
        };
        let hi = if next.hi > self.hi {
            i64::MAX
        } else {
            self.hi
        };
        Self { lo, hi }
    }

    pub fn add_is_safe(self, rhs: Self) -> bool {
        let lo = (self.lo as i128) + (rhs.lo as i128);
        let hi = (self.hi as i128) + (rhs.hi as i128);
        lo >= (i64::MIN as i128) && hi <= (i64::MAX as i128)
    }

    pub fn sub_is_safe(self, rhs: Self) -> bool {
        let lo = (self.lo as i128) - (rhs.hi as i128);
        let hi = (self.hi as i128) - (rhs.lo as i128);
        lo >= (i64::MIN as i128) && hi <= (i64::MAX as i128)
    }

    pub fn mul_is_safe(self, rhs: Self) -> bool {
        let corners = [
            (self.lo as i128) * (rhs.lo as i128),
            (self.lo as i128) * (rhs.hi as i128),
            (self.hi as i128) * (rhs.lo as i128),
            (self.hi as i128) * (rhs.hi as i128),
        ];
        corners
            .iter()
            .all(|&v| v >= (i64::MIN as i128) && v <= (i64::MAX as i128))
    }

    pub fn div_is_safe(self, rhs: Self) -> bool {
        !rhs.contains(0) && !(self.contains(i64::MIN) && rhs.contains(-1))
    }

    pub fn mod_is_safe(self, rhs: Self) -> bool {
        !rhs.contains(0) && !(self.contains(i64::MIN) && rhs.contains(-1))
    }

    pub fn add_checked(self, rhs: Self) -> Option<Self> {
        if self.add_is_safe(rhs) {
            Some(Self::new(self.lo + rhs.lo, self.hi + rhs.hi))
        } else {
            None
        }
    }

    pub fn sub_checked(self, rhs: Self) -> Option<Self> {
        if self.sub_is_safe(rhs) {
            Some(Self::new(self.lo - rhs.hi, self.hi - rhs.lo))
        } else {
            None
        }
    }

    pub fn mul_checked(self, rhs: Self) -> Option<Self> {
        if self.mul_is_safe(rhs) {
            let p1 = self.lo * rhs.lo;
            let p2 = self.lo * rhs.hi;
            let p3 = self.hi * rhs.lo;
            let p4 = self.hi * rhs.hi;
            let lo = p1.min(p2).min(p3).min(p4);
            let hi = p1.max(p2).max(p3).max(p4);
            Some(Self::new(lo, hi))
        } else {
            None
        }
    }

    /// Sound abstract division interval (returns `None` if division may trap).
    pub fn div_checked(self, rhs: Self) -> Option<Self> {
        if !self.div_is_safe(rhs) {
            return None;
        }
        // Positive/negative divisor split handles intervals crossing 0? Impossible here since !rhs.contains(0).
        let q1 = self.lo / rhs.lo;
        let q2 = self.lo / rhs.hi;
        let q3 = self.hi / rhs.lo;
        let q4 = self.hi / rhs.hi;
        let lo = q1.min(q2).min(q3).min(q4);
        let hi = q1.max(q2).max(q3).max(q4);
        Some(Self::new(lo, hi))
    }

    /// Sound abstract remainder interval (returns `None` if mod may trap).
    pub fn mod_checked(self, rhs: Self) -> Option<Self> {
        if !self.mod_is_safe(rhs) {
            return None;
        }
        let max_abs_d = (rhs.lo as i128).abs().max((rhs.hi as i128).abs()) - 1;
        let lo = if self.lo < 0 {
            (-max_abs_d).max(self.lo as i128)
        } else {
            0
        };
        let hi = if self.hi > 0 {
            max_abs_d.min(self.hi as i128)
        } else {
            0
        };
        Some(Self::new(lo as i64, hi as i64))
    }

    pub fn neg_checked(self) -> Option<Self> {
        if self.lo == i64::MIN {
            None
        } else {
            Some(Self::new(-self.hi, -self.lo))
        }
    }
}

/// Abstract state mapping in-scope local variable names to their proven `Interval`.
pub type RangeEnv = BTreeMap<String, Interval>;

/// Combined numeric interval + symbolic collection-length state.
/// `len_lt[i]` contains collection names `v` such that `i < len(v)` is proven.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SymState {
    env: RangeEnv,
    len_lt: BTreeMap<String, HashSet<String>>,
    /// Names that shadow another binding somewhere in the function. Facts are
    /// keyed by name, so none are trusted for these.
    shadowed: std::rc::Rc<HashSet<String>>,
}

impl SymState {
    fn get_iv(&self, name: &str) -> Interval {
        if self.shadowed.contains(name) {
            return Interval::TOP;
        }
        self.env.get(name).copied().unwrap_or(Interval::TOP)
    }

    fn set_iv(&mut self, name: String, iv: Interval) {
        self.len_lt.remove(&name);
        self.env.insert(name, iv);
    }

    fn invalidate_collection(&mut self, col: &str) {
        for set in self.len_lt.values_mut() {
            set.remove(col);
        }
        self.len_lt.retain(|_, s| !s.is_empty());
    }

    fn add_len_lt(&mut self, idx_var: &str, col_name: &str) {
        self.len_lt
            .entry(idx_var.to_string())
            .or_default()
            .insert(col_name.to_string());
    }

    fn has_len_lt(&self, idx_var: &str, col_name: &str) -> bool {
        !self.shadowed.contains(idx_var)
            && !self.shadowed.contains(col_name)
            && self
                .len_lt
                .get(idx_var)
                .map_or(false, |s| s.contains(col_name))
    }
}

fn join_envs(a: &RangeEnv, b: &RangeEnv) -> RangeEnv {
    let mut out = RangeEnv::new();
    for (k, va) in a {
        if let Some(vb) = b.get(k) {
            out.insert(k.clone(), va.join(*vb));
        } else {
            out.insert(k.clone(), *va);
        }
    }
    for (k, vb) in b {
        out.entry(k.clone()).or_insert(*vb);
    }
    out
}

fn widen_envs(old: &RangeEnv, next: &RangeEnv) -> RangeEnv {
    let mut out = old.clone();
    for (k, vn) in next {
        let updated = match old.get(k) {
            Some(vo) => vo.widen(*vn),
            None => *vn,
        };
        out.insert(k.clone(), updated);
    }
    out
}

fn intersect_len_lt(
    a: &BTreeMap<String, HashSet<String>>,
    b: &BTreeMap<String, HashSet<String>>,
) -> BTreeMap<String, HashSet<String>> {
    let mut out = BTreeMap::new();
    for (k, sa) in a {
        if let Some(sb) = b.get(k) {
            let inter: HashSet<String> = sa.intersection(sb).cloned().collect();
            if !inter.is_empty() {
                out.insert(k.clone(), inter);
            }
        }
    }
    out
}

fn join_states(a: &SymState, b: &SymState) -> SymState {
    SymState {
        env: join_envs(&a.env, &b.env),
        len_lt: intersect_len_lt(&a.len_lt, &b.len_lt),
        shadowed: a.shadowed.clone(),
    }
}

fn widen_states(old: &SymState, next: &SymState) -> SymState {
    SymState {
        env: widen_envs(&old.env, &next.env),
        len_lt: intersect_len_lt(&old.len_lt, &next.len_lt),
        shadowed: old.shadowed.clone(),
    }
}

// ---------------------------------------------------------------------------
// Analysis Output Plan (mirrors `PerceusPlan` in `src/codegen_c.rs`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofReason {
    InBoundsAdd { lhs: Interval, rhs: Interval },
    InBoundsSub { lhs: Interval, rhs: Interval },
    InBoundsMul { lhs: Interval, rhs: Interval },
    SafeDiv { lhs: Interval, rhs: Interval },
    SafeMod { lhs: Interval, rhs: Interval },
    NegSafe { inner: Interval },
    InBoundsIndex { index: Interval, col: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeStats {
    pub elided_ops: usize,
    pub checked_ops: usize,
}

#[derive(Debug, Clone, Default)]
pub struct RangePlan {
    elidable_spans: HashSet<Span>,
    elidable_bounds: HashSet<Span>,
    reasons: HashMap<Span, ProofReason>,
    total_ops: HashSet<Span>,
    total_bounds: HashSet<Span>,
}

impl RangePlan {
    pub fn can_elide_overflow(&self, span: Span) -> bool {
        self.elidable_spans.contains(&span)
    }

    pub fn can_elide_bounds(&self, span: Span) -> bool {
        self.elidable_bounds.contains(&span)
    }

    pub fn reason(&self, span: Span) -> Option<&ProofReason> {
        self.reasons.get(&span)
    }

    pub fn stats(&self) -> RangeStats {
        let elided_ops = self.elidable_spans.len();
        let total = self.total_ops.len();
        RangeStats {
            elided_ops,
            checked_ops: total.saturating_sub(elided_ops),
        }
    }

    pub fn bounds_stats(&self) -> (usize, usize) {
        let elided = self.elidable_bounds.len();
        let total = self.total_bounds.len();
        (elided, total.saturating_sub(elided))
    }

    fn record_op(&mut self, span: Span) {
        self.total_ops.insert(span);
    }

    fn mark_elidable(&mut self, span: Span, reason: ProofReason) {
        self.total_ops.insert(span);
        self.elidable_spans.insert(span);
        self.reasons.insert(span, reason);
    }

    fn record_bounds(&mut self, span: Span) {
        self.total_bounds.insert(span);
    }

    fn mark_bounds_elidable(&mut self, span: Span, reason: ProofReason) {
        self.total_bounds.insert(span);
        self.elidable_bounds.insert(span);
        self.reasons.insert(span, reason);
    }
}

pub fn analyze_module(module: &Module) -> RangePlan {
    let mut plan = RangePlan::default();
    for f in &module.functions {
        analyze_fn(f, &mut plan);
    }
    plan
}

pub fn analyze_fn(func: &FnDecl, plan: &mut RangePlan) {
    let mut visible: Vec<String> = func.params.iter().map(|p| p.name.clone()).collect();
    let mut shadowed = HashSet::new();
    collect_shadowed(&func.body, &mut visible, &mut shadowed);
    let mut state = SymState {
        shadowed: std::rc::Rc::new(shadowed),
        ..SymState::default()
    };
    for p in &func.params {
        state.env.insert(p.name.clone(), Interval::TOP);
    }
    for pre in &func.pre {
        if let Some(refined) = refine_state(&state, &pre.expr, true) {
            for p in &func.params {
                if let Some(iv) = refined.env.get(&p.name) {
                    state.env.insert(p.name.clone(), *iv);
                }
            }
            for (k, s) in refined.len_lt {
                state.len_lt.entry(k).or_default().extend(s);
            }
        }
    }
    let _ = analyze_block(&func.body, state, plan, true);
}

fn extract_len_target(expr: &Expr) -> Option<&str> {
    match &expr.kind {
        ExprKind::MethodCall {
            receiver,
            method,
            args,
        } if method == "len" && args.is_empty() => {
            if let ExprKind::Ident(name) = &receiver.kind {
                return Some(name.as_str());
            }
            None
        }
        ExprKind::Call { callee, args }
            if (callee == "len" || callee == "vec_len") && args.len() == 1 =>
        {
            if let ExprKind::Ident(name) = &args[0].kind {
                return Some(name.as_str());
            }
            None
        }
        _ => None,
    }
}

fn is_index_proven_in_col(state: &SymState, index: &Expr, idx_iv: Interval, col_name: &str) -> bool {
    if idx_iv.lo < 0 {
        return false;
    }
    match &index.kind {
        ExprKind::Ident(name) => state.has_len_lt(name, col_name),
        ExprKind::Binary {
            op: BinOp::Sub,
            left,
            right,
        } => {
            if let ExprKind::Ident(name) = &left.kind {
                if state.has_len_lt(name, col_name) {
                    let mut no_plan = None;
                    let r_iv = eval_expr(right, state, &mut no_plan);
                    return r_iv.lo >= 0;
                }
            }
            false
        }
        _ => false,
    }
}

fn eval_expr(expr: &Expr, state: &SymState, plan: &mut Option<&mut RangePlan>) -> Interval {
    match &expr.kind {
        ExprKind::Int(v) => Interval::constant(*v),
        ExprKind::Bool(b) => Interval::constant(if *b { 1 } else { 0 }),
        ExprKind::Ident(name) => state.get_iv(name),
        ExprKind::Unary { op, expr: inner } => match op {
            UnaryOp::Neg => {
                let iv = eval_expr(inner, state, plan);
                if let Some(p) = plan.as_deref_mut() {
                    p.record_op(expr.span);
                }
                if let Some(res) = iv.neg_checked() {
                    if let Some(p) = plan.as_deref_mut() {
                        p.mark_elidable(expr.span, ProofReason::NegSafe { inner: iv });
                    }
                    res
                } else {
                    Interval::TOP
                }
            }
            UnaryOp::Not => {
                let _ = eval_expr(inner, state, plan);
                Interval::new(0, 1)
            }
            UnaryOp::BitNot => {
                let _ = eval_expr(inner, state, plan);
                Interval::TOP
            }
        },
        ExprKind::Index { object, index } => {
            let _ = eval_expr(object, state, plan);
            let idx_iv = eval_expr(index, state, plan);
            if let Some(p) = plan.as_deref_mut() {
                p.record_bounds(expr.span);
                if let ExprKind::Ident(col_name) = &object.kind {
                    if is_index_proven_in_col(state, index, idx_iv, col_name) {
                        p.mark_bounds_elidable(
                            expr.span,
                            ProofReason::InBoundsIndex {
                                index: idx_iv,
                                col: col_name.clone(),
                            },
                        );
                    }
                }
            }
            Interval::TOP
        }
        ExprKind::Call { args, .. } => {
            for a in args {
                let _ = eval_expr(a, state, plan);
            }
            Interval::TOP
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            let _ = eval_expr(receiver, state, plan);
            for a in args {
                let _ = eval_expr(a, state, plan);
            }
            Interval::TOP
        }
        ExprKind::Binary { op, left, right } => {
            let l = eval_expr(left, state, plan);
            let r = eval_expr(right, state, plan);
            match op {
                BinOp::Add => {
                    if let Some(p) = plan.as_deref_mut() {
                        p.record_op(expr.span);
                    }
                    if let Some(res) = l.add_checked(r) {
                        if let Some(p) = plan.as_deref_mut() {
                            p.mark_elidable(
                                expr.span,
                                ProofReason::InBoundsAdd { lhs: l, rhs: r },
                            );
                        }
                        res
                    } else {
                        Interval::TOP
                    }
                }
                BinOp::Sub => {
                    if let Some(p) = plan.as_deref_mut() {
                        p.record_op(expr.span);
                    }
                    if let Some(res) = l.sub_checked(r) {
                        if let Some(p) = plan.as_deref_mut() {
                            p.mark_elidable(
                                expr.span,
                                ProofReason::InBoundsSub { lhs: l, rhs: r },
                            );
                        }
                        res
                    } else {
                        Interval::TOP
                    }
                }
                BinOp::Mul => {
                    if let Some(p) = plan.as_deref_mut() {
                        p.record_op(expr.span);
                    }
                    if let Some(res) = l.mul_checked(r) {
                        if let Some(p) = plan.as_deref_mut() {
                            p.mark_elidable(
                                expr.span,
                                ProofReason::InBoundsMul { lhs: l, rhs: r },
                            );
                        }
                        res
                    } else {
                        Interval::TOP
                    }
                }
                BinOp::Div => {
                    if let Some(p) = plan.as_deref_mut() {
                        p.record_op(expr.span);
                    }
                    if let Some(res) = l.div_checked(r) {
                        if let Some(p) = plan.as_deref_mut() {
                            p.mark_elidable(
                                expr.span,
                                ProofReason::SafeDiv { lhs: l, rhs: r },
                            );
                        }
                        res
                    } else {
                        Interval::TOP
                    }
                }
                BinOp::Mod => {
                    if let Some(p) = plan.as_deref_mut() {
                        p.record_op(expr.span);
                    }
                    if let Some(res) = l.mod_checked(r) {
                        if let Some(p) = plan.as_deref_mut() {
                            p.mark_elidable(
                                expr.span,
                                ProofReason::SafeMod { lhs: l, rhs: r },
                            );
                        }
                        res
                    } else {
                        Interval::TOP
                    }
                }
                BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge
                | BinOp::Eq
                | BinOp::Ne
                | BinOp::And
                | BinOp::Or => Interval::new(0, 1),
                BinOp::BitAnd => {
                    if r.lo >= 0 && r.hi >= 0 {
                        let hi = if l.lo >= 0 { l.hi.min(r.hi) } else { r.hi };
                        Interval::new(0, hi)
                    } else if l.lo >= 0 && l.hi >= 0 {
                        Interval::new(0, l.hi)
                    } else {
                        Interval::TOP
                    }
                }
                BinOp::Shr => {
                    if l.lo >= 0 && r.lo >= 0 && r.hi < 64 {
                        Interval::new(l.lo >> r.hi, l.hi >> r.lo)
                    } else {
                        Interval::TOP
                    }
                }
                BinOp::BitOr | BinOp::BitXor | BinOp::Shl => {
                    Interval::TOP
                }
            }
        }
        ExprKind::FieldAccess { object, .. } => {
            let _ = eval_expr(object, state, plan);
            Interval::TOP
        }
        _ => Interval::TOP,
    }
}

fn invert_cmp(op: BinOp) -> Option<BinOp> {
    match op {
        BinOp::Lt => Some(BinOp::Ge),
        BinOp::Le => Some(BinOp::Gt),
        BinOp::Gt => Some(BinOp::Le),
        BinOp::Ge => Some(BinOp::Lt),
        BinOp::Eq => Some(BinOp::Ne),
        BinOp::Ne => Some(BinOp::Eq),
        _ => None,
    }
}

fn flip_cmp(op: BinOp) -> Option<BinOp> {
    match op {
        BinOp::Lt => Some(BinOp::Gt),
        BinOp::Le => Some(BinOp::Ge),
        BinOp::Gt => Some(BinOp::Lt),
        BinOp::Ge => Some(BinOp::Le),
        BinOp::Eq => Some(BinOp::Eq),
        BinOp::Ne => Some(BinOp::Ne),
        _ => None,
    }
}

fn refine_interval(lhs: Interval, op: BinOp, rhs: Interval) -> Option<Interval> {
    match op {
        BinOp::Lt => {
            if rhs.hi == i64::MIN {
                return None;
            }
            Interval::try_new(lhs.lo, lhs.hi.min(rhs.hi - 1))
        }
        BinOp::Le => Interval::try_new(lhs.lo, lhs.hi.min(rhs.hi)),
        BinOp::Gt => {
            if rhs.lo == i64::MAX {
                return None;
            }
            Interval::try_new(lhs.lo.max(rhs.lo + 1), lhs.hi)
        }
        BinOp::Ge => Interval::try_new(lhs.lo.max(rhs.lo), lhs.hi),
        BinOp::Eq => Interval::try_new(lhs.lo.max(rhs.lo), lhs.hi.min(rhs.hi)),
        BinOp::Ne => {
            if rhs.lo == rhs.hi {
                let c = rhs.lo;
                if lhs.lo == c && lhs.hi == c {
                    None
                } else if lhs.lo == c {
                    Interval::try_new(lhs.lo + 1, lhs.hi)
                } else if lhs.hi == c {
                    Interval::try_new(lhs.lo, lhs.hi - 1)
                } else {
                    Some(lhs)
                }
            } else {
                Some(lhs)
            }
        }
        _ => Some(lhs),
    }
}

fn refine_state(state: &SymState, cond: &Expr, truth: bool) -> Option<SymState> {
    match &cond.kind {
        ExprKind::Bool(b) => {
            if *b == truth {
                Some(state.clone())
            } else {
                None
            }
        }
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } => refine_state(state, inner, !truth),
        ExprKind::Binary { op, left, right } => {
            if truth && *op == BinOp::And {
                let s1 = refine_state(state, left, true)?;
                return refine_state(&s1, right, true);
            }
            if !truth && *op == BinOp::Or {
                let s1 = refine_state(state, left, false)?;
                return refine_state(&s1, right, false);
            }

            let effective_op = if truth { *op } else { invert_cmp(*op)? };
            let mut no_plan = None;
            let l_iv = eval_expr(left, state, &mut no_plan);
            let r_iv = eval_expr(right, state, &mut no_plan);

            let mut out = state.clone();
            if let ExprKind::Ident(name) = &left.kind {
                let refined = refine_interval(l_iv, effective_op, r_iv)?;
                out.env.insert(name.clone(), refined);
                if effective_op == BinOp::Lt {
                    if let Some(col) = extract_len_target(right) {
                        out.add_len_lt(name, col);
                    }
                }
            }
            if let ExprKind::Ident(name) = &right.kind {
                let flipped = flip_cmp(effective_op)?;
                let refined = refine_interval(r_iv, flipped, l_iv)?;
                out.env.insert(name.clone(), refined);
                if flipped == BinOp::Lt {
                    if let Some(col) = extract_len_target(left) {
                        out.add_len_lt(name, col);
                    }
                }
            }
            Some(out)
        }
        _ => Some(state.clone()),
    }
}

/// Finds names that are bound while the same name is already in scope.
fn collect_shadowed(stmts: &[Stmt], visible: &mut Vec<String>, out: &mut HashSet<String>) {
    fn bind(name: &str, visible: &mut Vec<String>, out: &mut HashSet<String>) {
        if visible.iter().any(|v| v == name) {
            out.insert(name.to_string());
        }
        visible.push(name.to_string());
    }
    let outer = visible.len();
    for stmt in stmts {
        match stmt {
            Stmt::Let { name, .. } => bind(name, visible, out),
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_shadowed(then_body, visible, out);
                collect_shadowed(else_body, visible, out);
            }
            Stmt::For {
                var, val_var, body, ..
            } => {
                let mark = visible.len();
                bind(var, visible, out);
                if let Some(v) = val_var {
                    bind(v, visible, out);
                }
                collect_shadowed(body, visible, out);
                visible.truncate(mark);
            }
            Stmt::Match { arms, .. } => {
                for arm in arms {
                    let mark = visible.len();
                    let mut names = Vec::new();
                    arm.pattern.collect_bindings(&mut names);
                    for n in names {
                        bind(&n, visible, out);
                    }
                    collect_shadowed(&arm.body, visible, out);
                    visible.truncate(mark);
                }
            }
            Stmt::While { body, .. } | Stmt::Scope { body, .. } | Stmt::Mock { body, .. } => {
                collect_shadowed(body, visible, out);
            }
            Stmt::Assign { .. }
            | Stmt::FieldAssign { .. }
            | Stmt::IndexAssign { .. }
            | Stmt::Spawn { .. }
            | Stmt::Return { .. }
            | Stmt::Continue { .. }
            | Stmt::Break { .. }
            | Stmt::Expr { .. } => {}
        }
    }
    visible.truncate(outer);
}

/// The expressions a statement evaluates itself, not those in nested blocks.
fn direct_exprs(stmt: &Stmt) -> Vec<&Expr> {
    match stmt {
        Stmt::Let { value, .. }
        | Stmt::Assign { value, .. }
        | Stmt::FieldAssign { value, .. } => vec![value],
        Stmt::IndexAssign { target, value, .. } => vec![target, value],
        Stmt::If { cond, .. } | Stmt::While { cond, .. } => vec![cond],
        Stmt::For { iter, .. } => vec![iter],
        Stmt::Match {
            scrutinee, arms, ..
        } => std::iter::once(scrutinee)
            .chain(arms.iter().filter_map(|a| a.guard.as_ref()))
            .collect(),
        Stmt::Mock { handlers, .. } => handlers.iter().map(|h| &h.handler).collect(),
        Stmt::Spawn { args, .. } => args.iter().collect(),
        Stmt::Return { value, .. } => value.iter().collect(),
        Stmt::Expr { expr, .. } => vec![expr],
        Stmt::Scope { .. } | Stmt::Continue { .. } | Stmt::Break { .. } => Vec::new(),
    }
}

/// Names every vector that a method call anywhere inside `expr` might resize.
fn mutated_receivers(expr: &Expr, out: &mut HashSet<String>) {
    match &expr.kind {
        ExprKind::MethodCall {
            receiver,
            method,
            args,
        } => {
            if let ExprKind::Ident(name) = &receiver.kind {
                if !matches!(method.as_str(), "len" | "at" | "get" | "push" | "insert" | "[..]" | "swap" | "sort" | "sort_by") {
                    out.insert(name.clone());
                }
            }
            mutated_receivers(receiver, out);
            args.iter().for_each(|a| mutated_receivers(a, out));
        }
        ExprKind::Call { args, .. } => args.iter().for_each(|a| mutated_receivers(a, out)),
        ExprKind::Binary { left, right, .. } => {
            mutated_receivers(left, out);
            mutated_receivers(right, out);
        }
        ExprKind::Unary { expr, .. }
        | ExprKind::Cast { expr, .. }
        | ExprKind::OptSome(expr)
        | ExprKind::ResOk(expr)
        | ExprKind::ResErr(expr)
        | ExprKind::Try(expr)
        | ExprKind::Spawn(expr)
        | ExprKind::Await(expr) => mutated_receivers(expr, out),
        ExprKind::FieldAccess { object, .. } => mutated_receivers(object, out),
        ExprKind::Index { object, index } => {
            mutated_receivers(object, out);
            mutated_receivers(index, out);
        }
        ExprKind::StructLit { fields, .. } => {
            fields.iter().for_each(|(_, v)| mutated_receivers(v, out))
        }
        ExprKind::EnumLit { payload, .. } => {
            if let Some(p) = payload {
                mutated_receivers(p, out);
            }
        }
        ExprKind::VecLit { elems, .. } => elems.iter().for_each(|e| mutated_receivers(e, out)),
        ExprKind::Range { start, end, .. } => {
            mutated_receivers(start, out);
            mutated_receivers(end, out);
        }
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            mutated_receivers(cond, out);
            mutated_receivers(then_expr, out);
            mutated_receivers(else_expr, out);
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            mutated_receivers(scrutinee, out);
            for arm in arms {
                if let Some(g) = &arm.guard {
                    mutated_receivers(g, out);
                }
                mutated_receivers(&arm.expr, out);
            }
        }
        ExprKind::FStr(parts) => {
            for part in parts {
                if let crate::ast::FStrPart::Expr(e) = part {
                    mutated_receivers(e, out);
                }
            }
        }
        // A closure only ever changes its own copies.
        ExprKind::Closure { .. }
        | ExprKind::Int(_)
        | ExprKind::UInt(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Str(_)
        | ExprKind::Ident(_)
        | ExprKind::MapLit { .. }
        | ExprKind::OptNone => {}
    }
}

fn collect_assigned_vars(stmts: &[Stmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        for expr in direct_exprs(stmt) {
            mutated_receivers(expr, out);
        }
        match stmt {
            Stmt::Let { name, .. } | Stmt::Assign { name, .. } => {
                out.insert(name.clone());
            }
            Stmt::FieldAssign { object, .. } => {
                out.insert(object.clone());
            }
            // Writing an element never changes the length of a named vector.
            Stmt::IndexAssign { .. } => {}
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_assigned_vars(then_body, out);
                collect_assigned_vars(else_body, out);
            }
            Stmt::While { body, .. }
            | Stmt::For { body, .. }
            | Stmt::Scope { body, .. }
            | Stmt::Mock { body, .. } => {
                collect_assigned_vars(body, out);
            }
            Stmt::Match { arms, .. } => {
                for arm in arms {
                    collect_assigned_vars(&arm.body, out);
                }
            }
            Stmt::Spawn { .. }
            | Stmt::Return { .. }
            | Stmt::Continue { .. }
            | Stmt::Break { .. }
            | Stmt::Expr { .. } => {}
        }
    }
}

/// Whether a `break` or `continue` can leave the loop body part way through.
fn has_loop_exit(stmts: &[Stmt]) -> bool {
    stmts.iter().any(|s| match s {
        Stmt::Break { .. } | Stmt::Continue { .. } => true,
        Stmt::If {
            then_body,
            else_body,
            ..
        } => has_loop_exit(then_body) || has_loop_exit(else_body),
        Stmt::Match { arms, .. } => arms.iter().any(|a| has_loop_exit(&a.body)),
        Stmt::Scope { body, .. } | Stmt::Mock { body, .. } => has_loop_exit(body),
        _ => false,
    })
}

/// `refine_state` for a condition that may itself resize a vector: whatever it
/// says about that vector's length no longer holds once it has run.
fn refine_after(state: &SymState, cond: &Expr, truth: bool) -> Option<SymState> {
    let mut out = refine_state(state, cond, truth)?;
    let mut resized = HashSet::new();
    mutated_receivers(cond, &mut resized);
    for name in &resized {
        out.invalidate_collection(name);
    }
    Some(out)
}

fn analyze_block(
    stmts: &[Stmt],
    mut state: SymState,
    plan: &mut RangePlan,
    record: bool,
) -> Option<SymState> {
    for stmt in stmts {
        state = analyze_stmt(stmt, state, plan, record)?;
    }
    Some(state)
}

fn analyze_stmt(
    stmt: &Stmt,
    mut state: SymState,
    plan: &mut RangePlan,
    record: bool,
) -> Option<SymState> {
    // A resize anywhere in the statement may run before an index in it, so
    // forget those lengths before looking at any of its expressions.
    let mut resized = HashSet::new();
    for expr in direct_exprs(stmt) {
        mutated_receivers(expr, &mut resized);
    }
    for name in &resized {
        state.invalidate_collection(name);
    }
    match stmt {
        Stmt::Let { name, value, .. } => {
            let iv = if record {
                let mut p = Some(&mut *plan);
                eval_expr(value, &state, &mut p)
            } else {
                let mut p = None;
                eval_expr(value, &state, &mut p)
            };
            state.invalidate_collection(name);
            state.set_iv(name.clone(), iv);
            Some(state)
        }
        Stmt::Assign { name, value, .. } => {
            let iv = if record {
                let mut p = Some(&mut *plan);
                eval_expr(value, &state, &mut p)
            } else {
                let mut p = None;
                eval_expr(value, &state, &mut p)
            };
            state.invalidate_collection(name);
            state.set_iv(name.clone(), iv);
            Some(state)
        }
        Stmt::FieldAssign { object, value, .. } => {
            if record {
                let mut p = Some(&mut *plan);
                let _ = eval_expr(value, &state, &mut p);
            }
            state.invalidate_collection(object);
            state.set_iv(object.clone(), Interval::TOP);
            Some(state)
        }
        Stmt::IndexAssign { target, value, .. } => {
            if record {
                let mut p = Some(&mut *plan);
                let _ = eval_expr(target, &state, &mut p);
                let _ = eval_expr(value, &state, &mut p);
            }
            Some(state)
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            if record {
                let mut p = Some(&mut *plan);
                let _ = eval_expr(cond, &state, &mut p);
            }
            let then_out = match refine_after(&state, cond, true) {
                Some(t_state) => analyze_block(then_body, t_state, plan, record),
                None => None,
            };
            let else_out = match refine_after(&state, cond, false) {
                Some(e_state) => analyze_block(else_body, e_state, plan, record),
                None => None,
            };
            match (then_out, else_out) {
                (Some(a), Some(b)) => Some(join_states(&a, &b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            }
        }
        Stmt::While { cond, body, .. } => {
            let mut header_state = state;
            const MAX_ITERS: usize = 8;
            let mut converged = false;
            for _ in 0..MAX_ITERS {
                let Some(body_entry) = refine_after(&header_state, cond, true) else {
                    converged = true;
                    break;
                };
                let Some(body_exit) = analyze_block(body, body_entry, plan, false) else {
                    converged = true;
                    break;
                };
                let next_header = widen_states(&header_state, &join_states(&header_state, &body_exit));
                if next_header == header_state {
                    converged = true;
                    break;
                }
                header_state = next_header;
            }
            // Facts come from the end of the body, which these can skip.
            if !converged || has_loop_exit(body) {
                let mut mutated = HashSet::new();
                collect_assigned_vars(body, &mut mutated);
                for v in mutated {
                    header_state.invalidate_collection(&v);
                    header_state.set_iv(v, Interval::TOP);
                }
            }

            if record {
                let mut p = Some(&mut *plan);
                let _ = eval_expr(cond, &header_state, &mut p);
            }
            if let Some(body_entry) = refine_after(&header_state, cond, true) {
                let _ = analyze_block(body, body_entry, plan, record);
            }

            refine_after(&header_state, cond, false)
        }
        Stmt::For { var, val_var, iter, body, .. } => {
            if record {
                let mut p = Some(&mut *plan);
                let _ = eval_expr(iter, &state, &mut p);
            }
            let mut no_plan = None;
            let mut range_len_col: Option<&str> = None;
            let elem_iv = match &iter.kind {
                ExprKind::Range {
                    start,
                    end,
                    inclusive,
                } => {
                    let s_iv = eval_expr(start, &state, &mut no_plan);
                    let e_iv = eval_expr(end, &state, &mut no_plan);
                    if !*inclusive {
                        if let Some(col) = extract_len_target(end) {
                            range_len_col = Some(col);
                        }
                    }
                    let hi = if *inclusive {
                        e_iv.hi
                    } else if e_iv.hi > i64::MIN {
                        e_iv.hi - 1
                    } else {
                        i64::MIN
                    };
                    Interval::try_new(s_iv.lo, hi).unwrap_or(Interval::TOP)
                }
                ExprKind::VecLit { elems, .. } => {
                    if elems.is_empty() {
                        Interval::TOP
                    } else {
                        let mut acc = eval_expr(&elems[0], &state, &mut no_plan);
                        for e in &elems[1..] {
                            acc = acc.join(eval_expr(e, &state, &mut no_plan));
                        }
                        acc
                    }
                }
                _ => Interval::TOP,
            };
            let mut mutated = HashSet::new();
            collect_assigned_vars(body, &mut mutated);
            for v in &mutated {
                state.invalidate_collection(v);
                state.set_iv(v.clone(), Interval::TOP);
            }
            state.invalidate_collection(var);
            state.set_iv(var.clone(), elem_iv);
            if let Some(col) = range_len_col {
                if !mutated.contains(col) {
                    state.add_len_lt(var, col);
                }
            }
            if let Some(vv) = val_var {
                state.invalidate_collection(vv);
                state.set_iv(vv.clone(), Interval::TOP);
            }
            let _ = analyze_block(body, state.clone(), plan, record);
            Some(state)
        }
        Stmt::Match { arms, scrutinee, .. } => {
            if record {
                let mut p = Some(&mut *plan);
                let _ = eval_expr(scrutinee, &state, &mut p);
            }
            let mut joined: Option<SymState> = None;
            for arm in arms {
                let mut arm_state = state.clone();
                let mut bound = Vec::new();
                arm.pattern.collect_bindings(&mut bound);
                for name in bound {
                    arm_state.invalidate_collection(&name);
                    arm_state.set_iv(name, Interval::TOP);
                }
                if let Some(out) = analyze_block(&arm.body, arm_state, plan, record) {
                    joined = Some(match joined {
                        Some(acc) => join_states(&acc, &out),
                        None => out,
                    });
                }
            }
            joined
        }
        Stmt::Scope { body, .. } => analyze_block(body, state, plan, record),
        Stmt::Mock { handlers, body, .. } => {
            if record {
                let mut p = Some(&mut *plan);
                for h in handlers {
                    let _ = eval_expr(&h.handler, &state, &mut p);
                }
            }
            analyze_block(body, state, plan, record)
        }
        Stmt::Spawn { args, .. } => {
            if record {
                let mut p = Some(&mut *plan);
                for a in args {
                    let _ = eval_expr(a, &state, &mut p);
                }
            }
            Some(state)
        }
        Stmt::Return { value, .. } => {
            if let Some(v) = value {
                if record {
                    let mut p = Some(&mut *plan);
                    let _ = eval_expr(v, &state, &mut p);
                }
            }
            None
        }
        Stmt::Break { .. } | Stmt::Continue { .. } => {
            // Conservatively keep enclosing loop safe via widening/mutated fallback.
            Some(state)
        }
        Stmt::Expr { expr, .. } => {
            if record {
                let mut p = Some(&mut *plan);
                let _ = eval_expr(expr, &state, &mut p);
            }
            Some(state)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{Param, Type};

    fn s(line: usize, col: usize) -> Span {
        Span {
            file_id: 0,
            line,
            col,
        }
    }

    #[test]
    fn interval_add_sub_mul_overflow_edges() {
        let near_max = Interval::new(0, i64::MAX - 1);
        let one = Interval::constant(1);
        assert!(near_max.add_is_safe(one));
        assert_eq!(near_max.add_checked(one), Some(Interval::new(1, i64::MAX)));

        assert!(!Interval::constant(i64::MAX).add_is_safe(one));
        assert!(!Interval::constant(i64::MIN).sub_is_safe(one));
        assert!(Interval::new(1, 100).sub_is_safe(one));
        assert!(!Interval::constant(i64::MIN).mul_is_safe(Interval::constant(-1)));
        assert!(Interval::new(-100, 100).mul_is_safe(Interval::new(-100, 100)));
    }

    #[test]
    fn interval_div_mod_safety() {
        let pos = Interval::new(2, i64::MAX);
        let two = Interval::constant(2);
        assert!(pos.div_is_safe(two));
        assert!(pos.mod_is_safe(two));
        assert!(!pos.div_is_safe(Interval::new(-1, 5)));
        assert!(!Interval::TOP.div_is_safe(Interval::constant(-1)));
    }

    #[test]
    fn bounded_while_elides_increment_and_unknown_bound_stays_checked() {
        let inc_span = s(3, 5);
        let bounded = FnDecl {
            is_pub: true,
            is_c_abi: false,
            is_variadic: false,
            link: None,
            link_name: None,
            export_name: None,
            is_extern: false,
            is_no_heap: false,
            is_async: false,
            name: "bounded".to_string(),
            type_params: vec![],
            type_param_bounds: vec![],
            required_trait_impls: vec![],
            params: vec![],
            ret_ty: Type::I64,
            uses: vec![],
            pre: vec![],
            post: vec![],
            body: vec![
                Stmt::Let {
                    mutable: true,
                    name: "i".to_string(),
                    ty: Some(Type::I64),
                    value: Expr {
                        kind: ExprKind::Int(1),
                        span: s(1, 1),
                    },
                    span: s(1, 0),
                },
                Stmt::While {
                    cond: Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::Le,
                            left: Box::new(Expr {
                                kind: ExprKind::Ident("i".to_string()),
                                span: s(2, 1),
                            }),
                            right: Box::new(Expr {
                                kind: ExprKind::Int(200_000),
                                span: s(2, 2),
                            }),
                        },
                        span: s(2, 0),
                    },
                    invariants: Vec::new(),
                    body: vec![Stmt::Assign {
                        op: None,
                        name: "i".to_string(),
                        value: Expr {
                            kind: ExprKind::Binary {
                                op: BinOp::Add,
                                left: Box::new(Expr {
                                    kind: ExprKind::Ident("i".to_string()),
                                    span: s(3, 1),
                                }),
                                right: Box::new(Expr {
                                    kind: ExprKind::Int(1),
                                    span: s(3, 2),
                                }),
                            },
                            span: inc_span,
                        },
                        span: s(3, 0),
                    }],
                    span: s(2, 0),
                },
            ],
            span: s(0, 0),
        };

        let inc_span2 = s(13, 5);
        let unbounded = FnDecl {
            is_pub: true,
            is_c_abi: false,
            is_variadic: false,
            link: None,
            link_name: None,
            export_name: None,
            is_extern: false,
            is_no_heap: false,
            is_async: false,
            name: "unbounded".to_string(),
            type_params: vec![],
            type_param_bounds: vec![],
            required_trait_impls: vec![],
            params: vec![Param {
                name: "n".to_string(),
                ty: Type::I64,
                span: s(10, 0),
            }],
            ret_ty: Type::I64,
            uses: vec![],
            pre: vec![],
            post: vec![],
            body: vec![
                Stmt::Let {
                    mutable: true,
                    name: "i".to_string(),
                    ty: Some(Type::I64),
                    value: Expr {
                        kind: ExprKind::Int(0),
                        span: s(11, 1),
                    },
                    span: s(11, 0),
                },
                Stmt::While {
                    cond: Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::Le,
                            left: Box::new(Expr {
                                kind: ExprKind::Ident("i".to_string()),
                                span: s(12, 1),
                            }),
                            right: Box::new(Expr {
                                kind: ExprKind::Ident("n".to_string()),
                                span: s(12, 2),
                            }),
                        },
                        span: s(12, 0),
                    },
                    invariants: Vec::new(),
                    body: vec![Stmt::Assign {
                        op: None,
                        name: "i".to_string(),
                        value: Expr {
                            kind: ExprKind::Binary {
                                op: BinOp::Add,
                                left: Box::new(Expr {
                                    kind: ExprKind::Ident("i".to_string()),
                                    span: s(13, 1),
                                }),
                                right: Box::new(Expr {
                                    kind: ExprKind::Int(1),
                                    span: s(13, 2),
                                }),
                            },
                            span: inc_span2,
                        },
                        span: s(13, 0),
                    }],
                    span: s(12, 0),
                },
            ],
            span: s(10, 0),
        };

        let mut plan = RangePlan::default();
        analyze_fn(&bounded, &mut plan);
        analyze_fn(&unbounded, &mut plan);
        assert!(plan.can_elide_overflow(inc_span));
        assert!(!plan.can_elide_overflow(inc_span2));
    }

    #[test]
    fn pre_seeded_contracts_elide_bounded_loop_and_math_soundly() {
        use crate::ast::PreContract;

        let bin = |op, l, r, sp| Expr {
            kind: ExprKind::Binary {
                op,
                left: Box::new(l),
                right: Box::new(r),
            },
            span: sp,
        };
        let id = |name: &str, sp| Expr {
            kind: ExprKind::Ident(name.to_string()),
            span: sp,
        };
        let lit = |v, sp| Expr {
            kind: ExprKind::Int(v),
            span: sp,
        };

        let inc_span = s(23, 5);
        let bounded_with_pre = FnDecl {
            is_pub: true,
            is_c_abi: false,
            is_variadic: false,
            link: None,
            link_name: None,
            export_name: None,
            is_extern: false,
            is_no_heap: false,
            is_async: false,
            name: "bounded_pre".to_string(),
            type_params: vec![],
            type_param_bounds: vec![],
            required_trait_impls: vec![],
            params: vec![Param {
                name: "n".to_string(),
                ty: Type::I64,
                span: s(20, 0),
            }],
            ret_ty: Type::I64,
            uses: vec![],
            pre: vec![PreContract {
                expr: bin(
                    BinOp::And,
                    bin(BinOp::Ge, id("n", s(20, 1)), lit(0, s(20, 2)), s(20, 3)),
                    bin(BinOp::Le, id("n", s(20, 4)), lit(200_000, s(20, 5)), s(20, 6)),
                    s(20, 7),
                ),
                raw: "n >= 0 && n <= 200000".to_string(),
                span: s(20, 7),
            }],
            post: vec![],
            body: vec![
                Stmt::Let {
                    mutable: true,
                    name: "i".to_string(),
                    ty: Some(Type::I64),
                    value: lit(0, s(21, 1)),
                    span: s(21, 0),
                },
                Stmt::While {
                    cond: bin(BinOp::Le, id("i", s(22, 1)), id("n", s(22, 2)), s(22, 0)),
                    invariants: Vec::new(),
                    body: vec![Stmt::Assign {
                        op: None,
                        name: "i".to_string(),
                        value: bin(BinOp::Add, id("i", s(23, 1)), lit(1, s(23, 2)), inc_span),
                        span: s(23, 0),
                    }],
                    span: s(22, 0),
                },
            ],
            span: s(20, 0),
        };

        let mul_span = s(31, 5);
        let div_span = s(32, 5);
        let math_with_pre = FnDecl {
            is_pub: true,
            is_c_abi: false,
            is_variadic: false,
            link: None,
            link_name: None,
            export_name: None,
            is_extern: false,
            is_no_heap: false,
            is_async: false,
            name: "math_pre".to_string(),
            type_params: vec![],
            type_param_bounds: vec![],
            required_trait_impls: vec![],
            params: vec![Param {
                name: "x".to_string(),
                ty: Type::I64,
                span: s(30, 0),
            }],
            ret_ty: Type::I64,
            uses: vec![],
            pre: vec![
                PreContract {
                    expr: bin(BinOp::Gt, id("x", s(30, 1)), lit(0, s(30, 2)), s(30, 3)),
                    raw: "x > 0".to_string(),
                    span: s(30, 3),
                },
                PreContract {
                    expr: bin(BinOp::Lt, id("x", s(30, 4)), lit(100, s(30, 5)), s(30, 6)),
                    raw: "x < 100".to_string(),
                    span: s(30, 6),
                },
            ],
            post: vec![],
            body: vec![
                Stmt::Let {
                    mutable: false,
                    name: "sq".to_string(),
                    ty: Some(Type::I64),
                    value: bin(BinOp::Mul, id("x", s(31, 1)), id("x", s(31, 2)), mul_span),
                    span: s(31, 0),
                },
                Stmt::Let {
                    mutable: false,
                    name: "q".to_string(),
                    ty: Some(Type::I64),
                    value: bin(BinOp::Div, lit(100, s(32, 1)), id("x", s(32, 2)), div_span),
                    span: s(32, 0),
                },
            ],
            span: s(30, 0),
        };

        let unsafe_mul_span = s(41, 5);
        let contradictory_pre = FnDecl {
            is_pub: true,
            is_c_abi: false,
            is_variadic: false,
            link: None,
            link_name: None,
            export_name: None,
            is_extern: false,
            is_no_heap: false,
            is_async: false,
            name: "contra_pre".to_string(),
            type_params: vec![],
            type_param_bounds: vec![],
            required_trait_impls: vec![],
            params: vec![Param {
                name: "x".to_string(),
                ty: Type::I64,
                span: s(40, 0),
            }],
            ret_ty: Type::I64,
            uses: vec![],
            pre: vec![PreContract {
                expr: bin(
                    BinOp::And,
                    bin(BinOp::Gt, id("x", s(40, 1)), lit(10, s(40, 2)), s(40, 3)),
                    bin(BinOp::Lt, id("x", s(40, 4)), lit(5, s(40, 5)), s(40, 6)),
                    s(40, 7),
                ),
                raw: "x > 10 && x < 5".to_string(),
                span: s(40, 7),
            }],
            post: vec![],
            body: vec![Stmt::Let {
                mutable: false,
                name: "sq".to_string(),
                ty: Some(Type::I64),
                value: bin(BinOp::Mul, id("x", s(41, 1)), id("x", s(41, 2)), unsafe_mul_span),
                span: s(41, 0),
            }],
            span: s(40, 0),
        };

        let mut plan = RangePlan::default();
        analyze_fn(&bounded_with_pre, &mut plan);
        analyze_fn(&math_with_pre, &mut plan);
        analyze_fn(&contradictory_pre, &mut plan);
        assert!(plan.can_elide_overflow(inc_span));
        assert!(plan.can_elide_overflow(mul_span));
        assert!(plan.can_elide_overflow(div_span));
        assert!(!plan.can_elide_overflow(unsafe_mul_span));
    }

    #[test]
    fn symbolic_bounds_elision_and_mutation_invalidation() {
        let lit = |v: i64, span: Span| Expr {
            kind: ExprKind::Int(v),
            span,
        };
        let id = |name: &str, span: Span| Expr {
            kind: ExprKind::Ident(name.to_string()),
            span,
        };
        let bin = |op: BinOp, left: Expr, right: Expr, span: Span| Expr {
            kind: ExprKind::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            },
            span,
        };
        let safe_idx_span = s(50, 5);
        let unsafe_idx_span = s(51, 5);
        let neg_span = s(52, 5);
        let f = FnDecl {
            is_pub: true,
            is_c_abi: false,
            is_variadic: false,
            link: None,
            link_name: None,
            export_name: None,
            is_extern: false,
            is_no_heap: false,
            is_async: false,
            name: "sum_vec".to_string(),
            type_params: vec![],
            type_param_bounds: vec![],
            required_trait_impls: vec![],
            params: vec![Param {
                name: "xs".to_string(),
                ty: Type::Vec(Box::new(Type::I64)),
                span: s(49, 0),
            }],
            ret_ty: Type::I64,
            uses: vec![],
            pre: vec![],
            post: vec![],
            body: vec![
                Stmt::Let {
                    mutable: true,
                    name: "i".to_string(),
                    ty: Some(Type::I64),
                    value: lit(0, s(49, 1)),
                    span: s(49, 1),
                },
                Stmt::While {
                    cond: bin(
                        BinOp::Lt,
                        id("i", s(50, 1)),
                        Expr {
                            kind: ExprKind::MethodCall {
                                receiver: Box::new(id("xs", s(50, 2))),
                                method: "len".to_string(),
                                args: vec![],
                            },
                            span: s(50, 3),
                        },
                        s(50, 4),
                    ),
                    invariants: Vec::new(),
                    body: vec![
                        Stmt::Let {
                            mutable: false,
                            name: "v".to_string(),
                            ty: Some(Type::I64),
                            value: Expr {
                                kind: ExprKind::Index {
                                    object: Box::new(id("xs", s(50, 6))),
                                    index: Box::new(id("i", s(50, 7))),
                                },
                                span: safe_idx_span,
                            },
                            span: s(50, 8),
                        },
                        Stmt::Assign {
                            op: None,
                            name: "i".to_string(),
                            value: bin(BinOp::Add, id("i", s(50, 9)), lit(1, s(50, 10)), s(50, 11)),
                            span: s(50, 12),
                        },
                    ],
                    span: s(50, 0),
                },
                Stmt::Let {
                    mutable: false,
                    name: "bad".to_string(),
                    ty: Some(Type::I64),
                    value: Expr {
                        kind: ExprKind::Index {
                            object: Box::new(id("xs", s(51, 1))),
                            index: Box::new(id("i", s(51, 2))),
                        },
                        span: unsafe_idx_span,
                    },
                    span: s(51, 0),
                },
                Stmt::Let {
                    mutable: false,
                    name: "m".to_string(),
                    ty: Some(Type::I64),
                    value: Expr {
                        kind: ExprKind::Unary {
                            op: UnaryOp::Neg,
                            expr: Box::new(bin(
                                BinOp::BitAnd,
                                id("bad", s(52, 1)),
                                lit(255, s(52, 2)),
                                s(52, 3),
                            )),
                        },
                        span: neg_span,
                    },
                    span: s(52, 0),
                },
            ],
            span: s(49, 0),
        };

        let mut plan = RangePlan::default();
        analyze_fn(&f, &mut plan);
        assert!(plan.can_elide_bounds(safe_idx_span));
        assert!(!plan.can_elide_bounds(unsafe_idx_span));
        assert!(plan.can_elide_overflow(neg_span));
    }
}
