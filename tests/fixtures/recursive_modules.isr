mod main

import recursive_modules_lib

struct Mount { at: str, root: Dir, nested: vec[Mount] }

fn main() -> unit uses [IO] {
    let mut d = Dir { name: "/", entries: [Entry.File("a")] }
    d.entries.push(Entry.Sub(d))
    let mut m = Mount { at: "x", root: d, nested: [] }
    m.nested.push(m)
    m.nested[0].root.entries.push(Entry.Sub(m.root))
    print_i64(count(d))
    print_i64(count(m.nested[0].root))
    print_i64(count(m.root))
}
