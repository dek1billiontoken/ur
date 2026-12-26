mod everyday_if

struct P {
    name: str,
    tags: vec[str],
}

fn say(n: i64) -> i64
    uses [IO]
{
    print(f"eval {n}")
    return n
}

fn size(v: vec[str]) -> i64 {
    return v.len()
}

fn pick(c: bool) -> vec[str] {
    let a = ["a"]
    let b = ["b", "bb"]
    return if c { a } else { b }
}

fn label(n: i64) -> str {
    return if n < 0 { "negative" } else if n == 0 { str_concat("ze", "ro") } else { "positive" }
}

fn id[T](x: T) -> T {
    return x
}

pub fn main()
    uses [IO]
{
    let x = if 1 < 2 { say(1) } else { say(2) }
    print_i64(x)
    print_i64(if x > 5 { say(3) } else if x == 1 { say(4) } else { say(5) })
    for n in [0 - 1, 0, 1] {
        print(label(n))
    }
    let shared = ["x", "y"]
    let mut kept = if x == 1 { shared } else { ["z"] }
    kept[0] = "changed"
    print(shared[0])
    print(kept[0])
    print_i64(size(if x == 1 { pick(true) } else { pick(false) }))
    print_i64(size(if x == 0 { shared } else { pick(false) }))
    print_i64((if x == 1 { [7, 8] } else { [9] })[1])
    let p = P { name: if x == 1 { str_concat("na", "me") } else { "" }, tags: if x == 0 { [] } else { shared } }
    print(p.name)
    print_i64(p.tags.len())
    let all = [if x == 1 { str_concat("p", "q") } else { "c" }, if x == 0 { "d" } else { shared[1] }]
    print(all[0])
    print(all[1])
    print(if x == 1 { str_concat("co", "ld") } else { "hot" })
    print(f"f={if x == 1 { 10 } else { 20 }}")
    let mut i = 0
    while i < (if x == 1 { str_len(str_concat("ab", "c")) } else { 0 }) {
        i += 1
    }
    print_i64(i)
    // Only the chosen branch may run, or trap.
    let zero = i - i
    print_i64(if zero == 0 { 0 } else { 10 / zero })
    print_i64(if zero != 0 { shared.len() / zero } else { shared.len() })
    let empty = vec[i64]()
    print_i64(if empty.len() > 0 { empty[0] } else { -1 })
    let found = if x == 1 { Some(str_concat("so", "me")) } else { None }
    match found {
        Some(s) => print(s),
        None => print("none"),
    }
    let nested = if x == 1 { if zero == 0 { id(shared) } else { [] } } else { [] }
    print_i64(nested.len())
    let add = fn(a: i64) -> i64 {
        return if a > 0 { a + x } else { x }
    }
    print_i64(add(2))
}
