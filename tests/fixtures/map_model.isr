mod map_model

// Runs random set, remove, get and copy operations on maps and on plain vectors
// that follow the documented rules, and compares the two after every step.
fn slot(ks: vec[i64], k: i64) -> i64 {
    for i in 0..ks.len() {
        if ks[i] == k {
            return i
        }
    }
    return -1
}

fn run(range: i64, steps: i64, seed: i64) -> i64 {
    let mut ints = map[i64, i64]()
    let mut strs = map[str, vec[i64]]()
    let mut ks: vec[i64] = []
    let mut vs: vec[i64] = []
    let mut saved = ints
    let mut saved_strs = strs
    let mut saved_len = 0
    let mut saved_sum = 0
    let mut r = seed
    let mut bad = 0
    for step in 0..steps {
        r = (r * 1103515245 + 12345) % 2147483648
        let k = r / 65536 % range
        let name = str_concat("key-", i64_to_str(k))
        let at = slot(ks, k)
        let op = r / 256 % 8
        // Mostly inserts in the first half, mostly removals in the second.
        let removing = if step * 2 < steps { op == 0 } else { op < 5 }
        if removing {
            let gone = ints.remove(k)
            let gone_str = strs.remove(name)
            if at >= 0 {
                match gone {
                    Some(v) => {
                        if v != vs[at] {
                            bad += 1
                        }
                    }
                    None => bad += 1,
                }
                match gone_str {
                    Some(v) => {
                        if v[0] != vs[at] {
                            bad += 1
                        }
                    }
                    None => bad += 1,
                }
                let last = ks.len() - 1
                ks.swap(at, last)
                vs.swap(at, last)
                let _k = ks.pop()
                let _v = vs.pop()
            } else {
                match gone {
                    Some(_) => bad += 1,
                    None => {
                    }
                }
                match gone_str {
                    Some(_) => bad += 1,
                    None => {
                    }
                }
            }
        } else {
            ints.set(k, step)
            strs.set(name, [step])
            if at >= 0 {
                vs[at] = step
            } else {
                ks.push(k)
                vs.push(step)
            }
        }
        if ints.len() != ks.len() || strs.len() != ks.len() {
            bad += 1
        }
        if ints.has(k) != slot(ks, k) >= 0 || strs.has(name) != ints.has(k) {
            bad += 1
        }
        if step % 97 == 0 {
            // The copy taken earlier must not have seen the writes since then.
            let mut sum = 0
            for (_a, b) in saved {
                sum += b
            }
            for (_a, b) in saved_strs {
                sum -= b[0]
            }
            if saved.len() != saved_len || sum != 0 {
                bad += 1
            }
            let mut i = 0
            for (a, b) in ints {
                if a != ks[i] || b != vs[i] {
                    bad += 1
                }
                i += 1
            }
            i = 0
            for (a, b) in strs {
                if a != str_concat("key-", i64_to_str(ks[i])) || b[0] != vs[i] {
                    bad += 1
                }
                i += 1
            }
            saved = ints
            saved_strs = strs
            saved_len = saved.len()
            saved_sum += saved_len
        }
    }
    return bad * 1000000 + saved_sum % 1000000
}

fn main() -> i64
    uses [IO]
{
    let mut bad = 0
    for seed in 1..6 {
        bad += run(6, 600, seed) / 1000000
        bad += run(12, 1500, seed) / 1000000
        bad += run(400, 4000, seed) / 1000000
    }
    print(f"mismatches {bad}")
    let mut edge = map[i64, bool]()
    let mut k = 1
    for i in 0..62 {
        edge.set(k, true)
        edge.set(0 - k, false)
        k = k * 2
    }
    let mut hits = 0
    k = 1
    for i in 0..62 {
        if edge.has(k) && edge.has(0 - k) {
            hits += 1
        }
        k = k * 2
    }
    print(f"{edge.len()} {hits}")
    return 0
}
