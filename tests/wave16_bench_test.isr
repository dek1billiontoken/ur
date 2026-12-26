mod wave16_bench_test

fn bench_sum_loop() -> i64 {
    let mut acc: i64 = 0
    let mut i: i64 = 0
    while i < 200 {
        acc = acc + i
        i = i + 1
    }
    return acc
}

fn bench_fib_iter() -> i64 {
    let mut a: i64 = 0
    let mut b: i64 = 1
    let mut i: i64 = 0
    while i < 40 {
        let next = a + b
        a = b
        b = next
        i = i + 1
    }
    return a
}

fn bench_xor_mix() -> i64 {
    let mut x: i64 = 1234567
    let mut i: i64 = 0
    while i < 128 {
        x = (x * 1103515245 + 12345) & 2147483647
        i = i + 1
    }
    return x
}
