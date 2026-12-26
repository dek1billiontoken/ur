mod struct_edge_wasm

struct Point {
    x: i64,
    y: i64,
}

pub fn point_sum(a: i64, b: i64) -> i64 {
    let p: Point = Point { x: a, y: b }
    return p.x + p.y
}

fn main() -> i64 uses [IO] {
    print_i64(point_sum(17, 25))
    return 0
}
