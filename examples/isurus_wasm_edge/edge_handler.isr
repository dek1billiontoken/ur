//! Isurus Wave 16 Edge Worker compute module.
//! Exports pure WebAssembly-compatible handlers for WinterCG / Cloudflare Workers.
mod edge_handler

/// Check whether a token-bucket request of `cost` can be allowed.
/// Returns `1` when allowed (`tokens >= cost` and `cost >= 0`), otherwise `0`.
pub fn rate_limit_allow(tokens: i64, cost: i64) -> i64 {
    if cost < 0 {
        return 0
    }
    if tokens >= cost {
        return 1
    }
    return 0
}

/// Compute the n-th Fibonacci number iteratively for bounded edge latency.
pub fn compute_fib(n: i64) -> i64 {
    if n <= 1 {
        return n
    }
    let mut a = 0
    let mut b = 1
    let mut i = 2
    while i <= n {
        let next = a + b
        a = b
        b = next
        i = i + 1
    }
    return b
}

/// Microbenchmark exercising edge compute helpers.
pub fn bench_edge_compute() -> i64 {
    let ok = rate_limit_allow(100, 1)
    let f = compute_fib(20)
    return ok + f
}

pub fn main() -> i64 {
    let res = bench_edge_compute()
    return res
}
