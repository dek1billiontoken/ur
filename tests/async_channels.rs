use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

struct TempIsr {
    path: PathBuf,
}

impl TempIsr {
    fn new(name: &str, src: &str) -> Self {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "isurus_async_chan_{}_{}.isr",
            name,
            std::process::id()
        ));
        fs::write(&p, src).expect("write temp .isr");
        Self { path: p }
    }
}

impl Drop for TempIsr {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn run_isr(name: &str, src: &str) -> String {
    let tmp = TempIsr::new(name, src);
    let out = Command::new(isurus_bin())
        .args(["run", tmp.path.to_str().unwrap()])
        .output()
        .expect("run isurus");
    assert!(
        out.status.success(),
        "isurus run {} failed:\nstdout:\n{}\nstderr:\n{}",
        name,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    stdout_norm(&out).trim().to_string()
}

#[test]
fn chan_i64_producer_consumer_in_scope() {
    let src = r#"
mod chan_i64_prod_cons
fn producer(ch: chan[i64], count: i64) -> unit {
    let mut i: i64 = 1
    while i <= count {
        let ok: bool = chan_send(ch, i)
        if !ok {
            break
        }
        i = i + 1
    }
    chan_close(ch)
}

fn main() -> unit uses [IO] {
    let ch: chan[i64] = chan_new(3)
    let mut sum: i64 = 0
    scope {
        spawn producer(ch, 10)
        while true {
            match chan_recv(ch) {
                Some(v) => {
                    sum = sum + v
                },
                None => {
                    break
                },
            }
        }
    }
    print_i64(sum)
}
"#;
    assert_eq!(run_isr("chan_i64_prod_cons", src), "55");
}

#[test]
fn chan_str_and_struct_rc_across_threads() {
    let src = r#"
mod chan_str_struct
struct Msg {
    id: i64,
    label: str,
}

fn str_producer(ch: chan[str]) -> unit {
    let mut i: i64 = 1
    while i <= 4 {
        let s: str = str_concat("item-", i64_to_str(i))
        let _: bool = chan_send(ch, s)
        i = i + 1
    }
    chan_close(ch)
}

fn struct_producer(ch: chan[Msg]) -> unit {
    let m1: Msg = Msg { id: 10, label: str_concat("alpha-", "1") }
    let m2: Msg = Msg { id: 20, label: str_concat("beta-", "2") }
    let ok1: bool = chan_send(ch, m1)
    let ok2: bool = chan_send(ch, m2)
    chan_close(ch)
}

fn main() -> unit uses [IO] {
    let ch_s: chan[str] = chan_new(2)
    let mut total_len: i64 = 0
    scope {
        spawn str_producer(ch_s)
        while true {
            match chan_recv(ch_s) {
                Some(s) => {
                    total_len = total_len + str_len(s)
                },
                None => {
                    break
                },
            }
        }
    }
    print_i64(total_len)

    let ch_m: chan[Msg] = chan_new(2)
    let mut id_sum: i64 = 0
    scope {
        spawn struct_producer(ch_m)
        while true {
            match chan_recv(ch_m) {
                Some(m) => {
                    id_sum = id_sum + m.id + str_len(m.label)
                },
                None => {
                    break
                },
            }
        }
    }
    print_i64(id_sum)
}
"#;
    // "item-1".."item-4" = 4 * 6 = 24
    // (10 + len("alpha-1")=7) + (20 + len("beta-2")=6) = 17 + 26 = 43
    assert_eq!(run_isr("chan_str_struct", src), "24\n43");
}

#[test]
fn chan_try_send_try_recv_backpressure_and_close_drain() {
    let src = r#"
mod chan_backpressure
fn main() -> unit uses [IO] {
    let ch: chan[i64] = chan_new(2)
    let s1: bool = chan_try_send(ch, 10)
    let s2: bool = chan_try_send(ch, 20)
    let s3: bool = chan_try_send(ch, 30)
    print_bool(s1)
    print_bool(s2)
    print_bool(s3)
    print_i64(chan_len(ch))

    chan_close(ch)
    let s4: bool = chan_try_send(ch, 40)
    let s5: bool = chan_send(ch, 40)
    print_bool(s4)
    print_bool(s5)

    match chan_try_recv(ch) {
        Some(v) => print_i64(v),
        None => print_i64(-1),
    }
    match chan_recv(ch) {
        Some(v) => print_i64(v),
        None => print_i64(-1),
    }
    match chan_try_recv(ch) {
        Some(v) => print_i64(v),
        None => print_i64(-1),
    }
    match chan_recv(ch) {
        Some(v) => print_i64(v),
        None => print_i64(-2),
    }
    print_i64(chan_len(ch))
}
"#;
    assert_eq!(
        run_isr("chan_backpressure", src),
        "true\ntrue\nfalse\n2\nfalse\nfalse\n10\n20\n-1\n-2\n0"
    );
}

#[test]
fn chan_non_send_element_rejected_by_e215() {
    let src = r#"
mod chan_e215
fn worker(ch: chan[ptr]) -> unit {
    chan_close(ch)
}

fn main() -> unit {
    let ch: chan[ptr] = chan_new(2)
    scope {
        spawn worker(ch)
    }
}
"#;
    let tmp = TempIsr::new("chan_e215", src);
    let out = Command::new(isurus_bin())
        .args(["check", "--ai", tmp.path.to_str().unwrap()])
        .output()
        .expect("check --ai");
    assert!(!out.status.success(), "expected E215 failure");
    let stdout = stdout_norm(&out);
    assert!(
        stdout.contains("E215_NON_SEND_SPAWN_ARG"),
        "expected E215_NON_SEND_SPAWN_ARG in:\n{}",
        stdout
    );
}

#[test]
fn cancel_token_trigger_and_deadline() {
    let src = r#"
mod cancel_tok
fn main() -> unit uses [IO, Clock] {
    let t0: i64 = mono_now_ms()
    let tok: i64 = cancel_new(0)
    print_bool(cancel_is_cancelled(tok))
    cancel_trigger(tok)
    print_bool(cancel_is_cancelled(tok))
    cancel_free(tok)

    let timed: i64 = cancel_new(50)
    print_bool(cancel_is_cancelled(timed))
    sleep_ms(80)
    print_bool(cancel_is_cancelled(timed))
    let t1: i64 = mono_now_ms()
    print_bool(t1 >= t0)
    cancel_free(timed)
}
"#;
    assert_eq!(
        run_isr("cancel_tok", src),
        "false\ntrue\nfalse\ntrue\ntrue"
    );
}

#[test]
fn timer_wheel_ordering_and_cancel() {
    let src = r#"
mod timer_wheel
fn main() -> unit uses [IO, Clock] {
    let tw: i64 = timer_new()
    let id_slow: i64 = timer_schedule(tw, 400)
    let id_cancel: i64 = timer_schedule(tw, 200)
    let id_fast: i64 = timer_schedule(tw, 20)

    print_i64(timer_cancel(tw, id_cancel))
    print_i64(timer_cancel(tw, id_cancel))

    let nxt: i64 = timer_next_timeout_ms(tw, 1000)
    print_bool(nxt >= 0 && nxt <= 80)

    sleep_ms(60)
    let p1: i64 = timer_pop_expired(tw)
    let p2: i64 = timer_pop_expired(tw)
    print_bool(p1 == id_fast)
    print_i64(p2)

    sleep_ms(400)
    let p3: i64 = timer_pop_expired(tw)
    let p4: i64 = timer_pop_expired(tw)
    print_bool(p3 == id_slow)
    print_i64(p4)

    timer_close(tw)
}
"#;
    assert_eq!(
        run_isr("timer_wheel", src),
        "1\n0\ntrue\ntrue\n0\ntrue\n0"
    );
}

#[test]
fn chan_timeout_recv_and_send() {
    let src = r#"
mod chan_timeout
fn main() -> unit uses [IO, Clock] {
    let ch: chan[i64] = chan_new(1)
    let t0: i64 = mono_now_ms()
    match chan_recv_timeout(ch, 60) {
        Some(v) => print_i64(v),
        None => print_i64(-1),
    }
    let elapsed: i64 = mono_now_ms() - t0
    print_bool(elapsed >= 40)

    let s1: bool = chan_send_timeout(ch, 7, 50)
    let s2: bool = chan_send_timeout(ch, 8, 50)
    print_bool(s1)
    print_bool(s2)
    match chan_recv_timeout(ch, 0) {
        Some(v) => print_i64(v),
        None => print_i64(-1),
    }
    chan_close(ch)
    match chan_recv_timeout(ch, 100) {
        Some(v) => print_i64(v),
        None => print_i64(-2),
    }
    let s3: bool = chan_send_timeout(ch, 9, 100)
    print_bool(s3)
}
"#;
    assert_eq!(
        run_isr("chan_timeout", src),
        "-1\ntrue\ntrue\nfalse\n7\n-2\nfalse"
    );
}

#[test]
fn chan_timeout_wakes_on_producer_and_consumer() {
    let src = r#"
mod chan_timeout_wake
fn delayed_send(ch: chan[i64]) -> unit uses [Clock] {
    sleep_ms(25)
    let ok: bool = chan_send_timeout(ch, 42, 500)
    chan_close(ch)
}

fn delayed_recv(ch: chan[i64]) -> unit uses [IO, Clock] {
    sleep_ms(25)
    match chan_recv_timeout(ch, 500) {
        Some(v) => print_i64(v),
        None => print_i64(-9),
    }
}

fn main() -> unit uses [IO, Clock] {
    let ch1: chan[i64] = chan_new(1)
    scope {
        spawn delayed_send(ch1)
        match chan_recv_timeout(ch1, 1000) {
            Some(v) => print_i64(v),
            None => print_i64(-1),
        }
    }

    let ch2: chan[i64] = chan_new(1)
    let was: bool = chan_send_timeout(ch2, 10, 50)
    print_bool(was)
    let mut sent: bool = false
    scope {
        spawn delayed_recv(ch2)
        sent = chan_send_timeout(ch2, 11, 1000)
    }
    print_bool(sent)
}
"#;
    assert_eq!(
        run_isr("chan_timeout_wake", src),
        "42\ntrue\n10\ntrue"
    );
}

#[test]
fn chan_cancel_aware_recv_and_send() {
    let src = r#"
mod chan_cancel
fn waiter(ch: chan[i64], tok: i64) -> unit uses [IO] {
    match chan_recv_cancel(ch, tok) {
        Some(v) => print_i64(v),
        None => print_i64(-1),
    }
}

fn delayed_recv(ch: chan[i64]) -> unit uses [IO, Clock] {
    sleep_ms(25)
    match chan_recv_timeout(ch, 500) {
        Some(v) => print_i64(v),
        None => print_i64(-2),
    }
}

fn main() -> unit uses [IO, Clock] {
    let ch: chan[i64] = chan_new(2)
    let tok: i64 = cancel_new(0)
    scope {
        spawn waiter(ch, tok)
        sleep_ms(30)
        cancel_trigger(tok)
    }
    cancel_free(tok)

    let ch2: chan[i64] = chan_new(1)
    let s0: bool = chan_send(ch2, 1)
    let tok_deadline: i64 = cancel_new(40)
    let s1: bool = chan_send_cancel(ch2, 2, tok_deadline)
    let r1: i64 = cancel_remaining_ms(tok_deadline)
    print_bool(s0)
    print_bool(s1)
    print_bool(r1 == 0)
    cancel_free(tok_deadline)

    let tok_already: i64 = cancel_new(0)
    cancel_trigger(tok_already)
    let s2: bool = chan_send_cancel(ch2, 3, tok_already)
    match chan_recv_cancel(ch2, tok_already) {
        Some(v) => print_i64(v),
        None => print_i64(-3),
    }
    print_bool(s2)
    cancel_free(tok_already)

    let ch3: chan[i64] = chan_new(1)
    let was: bool = chan_send(ch3, 10)
    let tok_wait: i64 = cancel_new(0)
    let mut sent: bool = false
    scope {
        spawn delayed_recv(ch3)
        sent = chan_send_cancel(ch3, 11, tok_wait)
    }
    print_bool(was)
    print_bool(sent)
    match chan_recv_timeout(ch3, 0) {
        Some(v) => print_i64(v),
        None => print_i64(-4),
    }
    cancel_free(tok_wait)
}
"#;
    assert_eq!(
        run_isr("chan_cancel", src),
        "-1\ntrue\nfalse\ntrue\n-3\nfalse\n10\ntrue\ntrue\n11"
    );
}
