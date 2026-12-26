mod boxed_modules_lib

pub struct Chain { id: i64, next: opt[Chain] }

pub enum Shape { Dot, Scaled(Shape), Both(Two) }

pub struct Two { first: Shape, second: Shape }

pub fn push(c: Chain, id: i64) -> Chain {
    return Chain { id: id, next: Some(c) }
}

pub fn total(c: Chain) -> i64 {
    match c.next {
        Some(n) => { return c.id + total(n) }
        None => { return c.id }
    }
}

pub fn dots(s: Shape) -> i64 {
    match s {
        Shape.Dot => { return 1 }
        Shape.Scaled(inner) => { return dots(inner) }
        Shape.Both(two) => { return dots(two.first) + dots(two.second) }
    }
}
