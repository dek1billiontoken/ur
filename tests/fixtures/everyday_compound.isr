mod m

struct Acc {
    n: i64,
    items: vec[i64],
}

struct Cell {
    f: i64,
}

fn next(n: i64) -> i64
    uses [IO]
{
    print("index evaluated")
    return n
}

pub fn main()
    uses [IO]
{
    let mut x = 10
    x += 5
    x -= 1
    x *= 3
    x /= 2
    x %= 8
    print_i64(x)
    let mut f = 1.5
    f += 2.25
    print_f64(f)
    let mut acc = Acc { n: 1, items: [1, 2, 3] }
    acc.n += 41
    acc.items[0] += 100
    print_i64(acc.n)
    print_i64(acc.items[0])
    let mut grid = [[1, 2], [3, 4]]
    let alias = grid
    grid[1][0] += 7
    grid[next(0)][next(1)] *= 10
    print_i64(grid[1][0])
    print_i64(grid[0][1])
    print_i64(alias[1][0])
    print_i64(alias[0][1])
    let mut cells = [Cell { f: 5 }]
    cells[next(0)].f -= 9
    print_i64(cells[0].f)
    let mut v = [10, 20]
    v[v.len() - 1] += v[0]
    print_i64(v[1])
    let bump = fn(a: i64) -> i64 {
        let mut b = a
        b += 1
        return b
    }
    print_i64(bump(1))
    let mut i = 0
    while i < 3 {
        i += 1
    }
    print_i64(i)
}
