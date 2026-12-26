//! The `reactor_server_*` built-ins (Linux, where they serve) against clients
//! that stay silent or read slowly.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[test]
fn idle_clients_are_timed_out_and_large_replies_are_whole() {
    let dir = std::env::temp_dir().join(format!("isurus_c10k_idle_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("p.isr");
    std::fs::write(
        &src,
        r#"mod p
fn main() uses [IO, Clock, Net] {
    let h = reactor_server_new(2, 500)
    let mut big: str = "0123456789abcdef"
    let mut n = 16
    while n < 8388608 {
        big = str_concat(big, big)
        n = n * 2
    }
    if !reactor_server_route(h, "/big", 200, "text/plain", big) {
        print("no route")
    }
    print_i64(reactor_server_start(h, "127.0.0.1", 0))
    sleep_ms(8000)
    reactor_server_close(h)
}
"#,
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_isurus"))
        .arg("run")
        .arg(&src)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let port: u16 = line.trim().parse().unwrap();

    // As many silent clients as workers, and then some.
    let idle: Vec<TcpStream> = (0..4).map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap()).collect();
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    c.write_all(b"GET /big HTTP/1.1\r\n\r\n").unwrap();
    // Reading late leaves the send buffer full, so one send() cannot take it all.
    thread::sleep(Duration::from_millis(1200));
    let mut all = Vec::new();
    c.read_to_end(&mut all).expect("the server answers despite the silent clients");
    let body = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(all.len() - body, 8 * 1024 * 1024);
    drop(idle);
    let _ = child.kill();
    let _ = child.wait();
    std::fs::remove_dir_all(dir).unwrap();
}
