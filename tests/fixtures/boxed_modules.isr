mod main

import boxed_modules_lib

struct Holder { chain: Chain, shape: Shape, kids: vec[Holder], parent: opt[Holder] }

fn main() -> unit uses [IO] {
    let mut c = Chain { id: 1, next: None }
    c = push(c, 2)
    c = push(c, 3)
    print_i64(total(c))
    let s = Shape.Both(Two { first: Shape.Scaled(Shape.Dot), second: Shape.Both(Two { first: Shape.Dot, second: Shape.Dot }) })
    print_i64(dots(s))
    let mut h = Holder { chain: c, shape: s, kids: [], parent: None }
    h.kids.push(h)
    h.parent = Some(h)
    h.chain = push(h.chain, 4)
    match h.parent {
        Some(p) => { print_i64(total(p.chain) * 100 + total(h.chain)) }
        None => {}
    }
    print_i64(h.kids.len() + dots(h.shape))
}
