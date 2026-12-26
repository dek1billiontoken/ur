mod loops_math_wasm

pub fn sum_range(n: i64) -> i64 {
    let mut total: i64 = 0
    for i in 1..=n {
        total = total + i
    }
    return total
}

pub fn countdown_even(n: i64) -> i64 {
    let mut i: i64 = n
    let mut count: i64 = 0
    while i > 0 {
        if i % 2 == 0 {
            count = count + 1
        }
        i = i - 1
    }
    return count
}

fn main() -> i64 uses [IO] {
    print_i64(sum_range(10))
    print_i64(countdown_even(10))
    return 0
}
