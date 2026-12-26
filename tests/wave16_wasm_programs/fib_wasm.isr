mod fib_wasm

pub fn fib(n: i64) -> i64 {
    if n <= 1 {
        return n
    }
    return fib(n - 1) + fib(n - 2)
}

fn main() -> i64 uses [IO] {
    print_i64(fib(10))
    return 0
}
