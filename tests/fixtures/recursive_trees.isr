mod main

#[derive(Eq, Debug)]
struct Node { val: i64, name: str, kids: vec[Node] }

fn leaf(v: i64) -> Node {
    return Node { val: v, name: str_concat("n", "x"), kids: [] }
}

fn sum(n: Node) -> i64 {
    let mut t = n.val
    for k in n.kids {
        t += sum(k)
    }
    return t
}

fn leftmost(n: Node) -> Node {
    let mut cur = n
    while cur.kids.len() > 0 {
        cur = cur.kids[0]
    }
    return cur
}

fn first_of(v: vec[Node]) -> Node {
    match v.first() {
        Some(n) => { return n }
        None => { return leaf(0) }
    }
}

fn main() -> unit uses [IO] {
    // build, walk and edit, with an alias that must not change
    let mut root = Node { val: 1, name: "root", kids: [leaf(2), leaf(3)] }
    let alias = root
    root.kids[0].kids.push(leaf(10))
    root.kids[0].kids[0].kids.push(leaf(100))
    root.kids[1].val = 30
    print_i64(sum(root))
    print_i64(sum(alias))
    print_bool(Node_eq(root, alias))
    print_i64(leftmost(root).val)

    // self-stores copy the value as it was
    root.kids.push(root)
    print_i64(sum(root))
    root.kids[0].kids.push(root)
    print_i64(sum(root))
    root.kids[0].kids.insert(0, root)
    print_i64(sum(root))
    root.kids[0] = root
    print_i64(sum(root))
    root.kids[0].kids[0] = root.kids[1]
    print_i64(sum(root))
    root.kids[root.kids.len() - 1].kids.push(root.kids[0])
    print_i64(sum(root))

    // sort, take out, swap
    root.kids.sort_by(fn(a: Node, b: Node) -> bool { return a.val < b.val })
    print_i64(root.kids[0].val)
    match root.kids[0].kids.pop() { Some(n) => { print_i64(n.val) } None => {} }
    match root.kids.pop() { Some(n) => { print_i64(n.val) } None => {} }
    let gone = root.kids.remove(0)
    print_i64(gone.val)
    root.kids.push(leaf(9))
    root.kids.swap(0, 1)
    print_i64(sum(root))
    print_i64(sum(alias))

    // replacing a tree with a part of itself
    let mut t = Node { val: 1, name: "a", kids: [Node { val: 2, name: "b", kids: [Node { val: 3, name: "c", kids: [leaf(4)] }] }] }
    t = t.kids[0]
    print_i64(t.val)
    t.kids = t.kids[0].kids
    print_i64(t.kids[0].val)
    for k in t.kids {
        t = k
    }
    print_i64(t.val)
    match t.kids.get(0) { Some(c) => { t = c } None => {} }
    print_i64(t.val)
    let mut r = Node { val: 7, name: "r", kids: [leaf(8)] }
    r = if r.kids.len() > 0 { r.kids[0] } else { r }
    r.kids.push(r)
    r.kids[0].kids.push(r)
    print(r.name)
    print_i64(sum(r))
    r = first_of(r.kids)
    print(Node_debug(r))

    // first() and last() keep their element alive after the vec is gone
    let mut v = [Node { val: 5, name: str_concat("fi", "ve"), kids: [leaf(6)] }]
    let a = v.first()
    let both = [v.first(), v.last()]
    let mut o = v.first()
    o = v.last()
    v = []
    match a { Some(n) => { print(n.name) } None => {} }
    match o { Some(n) => { print(n.name) } None => {} }
    print_i64(both.len() + v.len())
    let mut s = ["a", str_concat("b", "c")]
    let f = s.first()
    let l = s.last()
    s = []
    print(f.unwrap_or(""))
    print(l.unwrap_or(""))
    print_i64(s.len())

    // a nested vec edited through an index does not reach its copies
    let mut grid = [[1], [2]]
    let grid2 = grid
    grid[0].push(3)
    print_i64(grid[0].len() + grid2[0].len() * 10)
}
