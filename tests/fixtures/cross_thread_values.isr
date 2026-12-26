mod main

struct Doc { name: str, xs: vec[i64], seen: map[str, i64] }
struct Node { kids: vec[Node], tag: str }
struct Chain { next: opt[Chain], data: vec[i64] }
struct Pair[T] { items: vec[T], n: i64 }
enum Shape { Empty, Many(vec[str]), Keyed(map[str, vec[i64]]) }

fn total(xs: vec[i64]) -> i64 {
    let mut s = 0
    for x in xs {
        s = s + x
    }
    return s
}

fn check(ok: bool, what: str) -> i64
    uses [IO]
{
    if !ok {
        print(f"wrong: {what}")
        return 1
    }
    return 0
}

// The callee writes to everything it was given. The caller must not see it.
fn edit_vec(xs: vec[i64], k: i64) -> vec[i64] {
    let mut own = xs
    own.push(k)
    own[0] = k
    own.sort()
    let top = own.pop()
    own.insert(0, top.unwrap_or(0))
    own.swap(0, 1)
    return own
}

fn edit_grid(g: vec[vec[str]], k: i64) -> i64 {
    let mut own = g
    own[0].push(str_concat("w", i64_to_str(k)))
    own[1][0] = str_concat("t", i64_to_str(k))
    own[1][0] = str_concat(own[1][0], "!")
    let mut s = own[0][0]
    s = str_concat(s, "-suffix")
    return own[0].len() * 100 + str_len(s)
}

fn edit_doc(d: Doc, k: i64) -> Doc {
    let mut own = d
    own.xs.push(k)
    own.seen.set(i64_to_str(k), k)
    own.name = str_concat(own.name, "+")
    return own
}

fn edit_map(m: map[str, i64], k: i64) -> i64 {
    let mut own = m
    for i in 0..10 {
        own.set(str_concat("new", i64_to_str(i)), i + k)
    }
    let gone = own.remove("k3")
    return own.len() * 1000 + gone.unwrap_or(0) + own.get("k7").unwrap_or(0)
}

fn count_nodes(n: Node) -> i64 {
    let mut c = 1
    for k in n.kids {
        c = c + count_nodes(k)
    }
    return c
}

fn grow(n: Node, k: i64) -> i64 {
    let mut own = n
    own.kids.push(Node { kids: [], tag: i64_to_str(k) })
    own.kids[0].kids.push(n)
    return count_nodes(own)
}

fn shape_len(s: Shape) -> i64 {
    match s {
        Shape.Empty => { return 0 }
        Shape.Many(v) => {
            let mut own = v
            own.push("more")
            return own.len()
        }
        Shape.Keyed(m) => {
            let mut own = m
            own.set("z", [1])
            return own.len()
        }
    }
}

fn chain_sum(c: Chain) -> i64 {
    let mut s = total(c.data)
    match c.next {
        Some(n) => { s = s + chain_sum(n) }
        None => {}
    }
    return s
}

fn opt_res(o: opt[vec[i64]], r: res[map[str, i64], vec[str]]) -> i64 {
    let mut a = 0
    match o {
        Some(v) => { a = total(v) }
        None => {}
    }
    match r {
        Ok(m) => { a = a + m.len() }
        Err(e) => { a = a + e.len() }
    }
    return a
}

fn pair_sum(p: Pair[i64]) -> i64 {
    return total(p.items) + p.n
}

fn apply(f: fn(i64) -> i64, k: i64) -> i64 {
    return f(k)
}

fn run(f: fn() -> i64) -> i64 {
    return f()
}

fn len_later(v: vec[i64]) -> fn() -> i64 {
    return fn() -> i64 {
        return v.len()
    }
}

fn words(n: i64) -> vec[str] {
    let mut v: vec[str] = []
    for i in 0..n {
        v.push(i64_to_str(i))
    }
    return v
}

fn keys(n: i64) -> map[str, i64] {
    let mut m = map[str, i64]()
    for i in 0..n {
        m.set(str_concat("k", i64_to_str(i)), i)
    }
    return m
}

// Both spawn forms share values with the caller, which writes while they run.
fn share(round: i64) -> i64
    uses [IO]
{
    let mut bad = 0
    let mut xs: vec[i64] = [5, 4, 3, 2, 1]
    let mut grid: vec[vec[str]] = [[str_concat("a", "0")], ["b"]]
    let mut doc = Doc { name: str_concat("d", "oc"), xs: [1], seen: map[str, i64]() }
    let mut m = keys(30)
    let leaf = Node { kids: [], tag: "leaf" }
    let tree = Node { kids: [leaf], tag: "root" }
    let many = Shape.Many(["p", "q"])
    let mut table = map[str, vec[i64]]()
    table.set("a", [1, 2])
    let keyed = Shape.Keyed(table)
    let chain = Chain { next: Some(Chain { next: None, data: [10] }), data: [1, 2] }
    let some: opt[vec[i64]] = Some([1, 2, 3])
    let fine: res[map[str, i64], vec[str]] = Ok(m)
    let pair = Pair { items: xs, n: 7 }
    let base = [100, 200]
    let add = fn(x: i64) -> i64 {
        return x + total(base)
    }

    let t1 = spawn edit_vec(xs, round)
    let t2 = spawn edit_grid(grid, round)
    let t3 = spawn edit_doc(doc, round)
    let t4 = spawn edit_map(m, round)
    let t5 = spawn grow(tree, round)
    let t6 = spawn shape_len(many)
    let t7 = spawn shape_len(keyed)
    let t8 = spawn chain_sum(chain)
    let t9 = spawn opt_res(some, fine)
    let t10 = spawn apply(add, round)
    let t11 = spawn pair_sum(pair)
    let t12 = spawn run(len_later(xs))
    let t13 = spawn total(grid_row().first().unwrap_or([]))
    xs.push(round)
    xs[1] = 1000
    grid[0].push("main")
    grid[1][0] = "main"
    doc.xs.push(2)
    doc.seen.set("main", round)
    m.set("k7", 0 - 1)
    bad = bad + check(total(await t1) == 10 + 2 * round, "edit_vec")
    bad = bad + check(await t2 == 209, "edit_grid")
    let edited = await t3
    bad = bad + check(edited.xs.len() == 2 && edited.seen.len() == 1 && edited.name == "doc+", "edit_doc")
    bad = bad + check(await t4 == 39000 + 3 + 7, "edit_map")
    bad = bad + check(await t5 == 5, "grow")
    bad = bad + check(await t6 == 3, "many")
    bad = bad + check(await t7 == 2, "keyed")
    bad = bad + check(await t8 == 13, "chain")
    bad = bad + check(await t9 == 36, "opt_res")
    bad = bad + check(await t10 == round + 300, "closure")
    bad = bad + check(await t11 == 22, "generic struct")
    bad = bad + check(await t12 == 5, "returned closure")
    bad = bad + check(await t13 == 3, "element of a temporary")

    scope {
        spawn edit_vec(xs, 1)
        spawn edit_vec(xs, 2)
        spawn edit_grid(grid, 3)
        spawn edit_doc(doc, 4)
        spawn edit_map(m, 5)
        spawn grow(tree, 6)
        spawn shape_len(many)
        spawn shape_len(keyed)
        spawn chain_sum(chain)
        spawn opt_res(some, fine)
        spawn apply(add, 1)
        spawn words(5)
        xs.push(1)
        grid[0].push("s")
        doc.xs.push(3)
        m.set("s", 1)
    }
    bad = bad + check(total(xs) == 15 - 4 + 1000 + round + 1, "xs")
    bad = bad + check(grid[0].len() == 3 && grid[1][0] == "main", "grid")
    bad = bad + check(doc.xs.len() == 3 && doc.name == "doc", "doc")
    bad = bad + check(m.len() == 31 && m.get("k7").unwrap_or(0) == 0 - 1, "map")
    return bad
}

fn grid_row() -> vec[vec[i64]] {
    return [[1, 2]]
}

// A task returns values, including reads it did not make itself.
fn hand_back() -> i64
    uses [IO]
{
    let mut bad = 0
    let mut v = words(20)
    let mut d = Doc { name: "n", xs: [1, 2], seen: keys(12) }
    let a = spawn v
    let b = spawn d.xs
    let c = spawn d
    let w = spawn words(50)
    let k = spawn keys(40)
    v.push("x")
    d.xs.push(3)
    let a1 = await a
    let b1 = await b
    let c1 = await c
    let w1 = await w
    let k1 = await k
    bad = bad + check(a1.len() == 20 && v.len() == 21, "spawned variable")
    bad = bad + check(b1.len() == 2 && d.xs.len() == 3, "spawned field")
    bad = bad + check(c1.xs.len() == 2 && c1.seen.len() == 12, "spawned struct")
    bad = bad + check(w1.len() == 50 && k1.get("k39").unwrap_or(0) == 39, "made by the task")
    return bad
}

// The last reference is dropped by the worker.
fn drop_on_worker() -> i64 {
    let mut v = words(30)
    let mut m = keys(30)
    scope {
        spawn words_len(v)
        spawn map_len(m)
        v = []
        m = map[str, i64]()
    }
    let t = spawn words_len(words(3))
    let u = spawn map_len(keys(3))
    return await t + await u + v.len() + m.len()
}

fn words_len(v: vec[str]) -> i64 {
    return v.len()
}

fn map_len(m: map[str, i64]) -> i64 {
    return m.len()
}

fn produce(c: chan[vec[i64]], n: i64)
    uses [IO]
{
    let mut v: vec[i64] = []
    for i in 0..n {
        v.push(i)
        if !chan_send(c, v) {
            print("closed early")
        }
    }
    chan_close(c)
}

// Each value must arrive as it was when sent, however far the sender has got.
fn consume(c: chan[vec[i64]], out: chan[i64])
    uses [IO]
{
    let mut wrong = 0
    while true {
        match chan_recv(c) {
            Some(v) => {
                let n = v.len()
                if v[n - 1] != n - 1 || total(v) != n * (n - 1) / 2 {
                    wrong = wrong + 1
                }
                let mut own = v
                own[0] = 99
                own.push(1)
            }
            None => { break }
        }
    }
    if !chan_send(out, wrong) {
        print("closed early")
    }
}

fn pipeline() -> i64
    uses [IO]
{
    let c: chan[vec[i64]] = chan_new(3)
    let out: chan[i64] = chan_new(2)
    scope {
        spawn produce(c, 150)
        spawn consume(c, out)
        spawn consume(c, out)
    }
    return chan_recv(out).unwrap_or(1) + chan_recv(out).unwrap_or(1)
}

fn sum_range(xs: vec[i64], lo: i64, hi: i64) -> i64 {
    let mut s = 0
    for i in lo..hi {
        s = s + xs[i]
    }
    return s
}

fn parallel_sum() -> i64
    uses [IO]
{
    let mut xs: vec[i64] = []
    for i in 0..20000 {
        xs.push(i)
    }
    let a = spawn sum_range(xs, 0, 5000)
    let b = spawn sum_range(xs, 5000, 10000)
    let c = spawn sum_range(xs, 10000, 15000)
    let d = spawn sum_range(xs, 15000, 20000)
    let chunk = spawn total(xs[0..100])
    xs[0] = 5
    let sum = await a + await b + await c + await d
    return check(sum == 199990000 && await chunk == 4950, "parallel sum")
}

fn count_words(lines: vec[str], lo: i64, hi: i64, stop: map[str, i64]) -> map[str, i64] {
    let mut counts = map[str, i64]()
    for i in lo..hi {
        for w in str_split(lines[i], " ") {
            if !stop.has(w) {
                counts.set(w, counts.get(w).unwrap_or(0) + 1)
            }
        }
    }
    return counts
}

fn word_count() -> i64
    uses [IO]
{
    let mut lines: vec[str] = []
    for i in 0..400 {
        lines.push(str_concat("the cat sat on the mat w", i64_to_str(i % 20)))
    }
    let mut stop = map[str, i64]()
    for w in str_split("the on a an of to in is it at", " ") {
        stop.set(w, 1)
    }
    let a = spawn count_words(lines, 0, 100, stop)
    let b = spawn count_words(lines, 100, 200, stop)
    let c = spawn count_words(lines, 200, 300, stop)
    let d = spawn count_words(lines, 300, 400, stop)
    stop.set("cat", 1)
    let parts: vec[map[str, i64]] = [await a, await b, await c, await d]
    let mut counts = map[str, i64]()
    for part in parts {
        for (w, n) in part {
            counts.set(w, counts.get(w).unwrap_or(0) + n)
        }
    }
    let ok = counts.len() == 23 && counts.get("cat").unwrap_or(0) == 400 && counts.get("w7").unwrap_or(0) == 20
    return check(ok, "word count")
}

fn all() -> i64
    uses [IO]
{
    let mut bad = 0
    for round in 0..40 {
        bad = bad + share(round)
        bad = bad + hand_back()
        bad = bad + check(drop_on_worker() == 6, "drop on worker")
    }
    for round in 0..5 {
        bad = bad + pipeline()
        bad = bad + parallel_sum()
        bad = bad + word_count()
    }
    return bad
}

fn main() -> i64
    uses [IO]
{
    let bad = all()
    print(f"wrong {bad}, live {rc_live()}")
    return 0
}
