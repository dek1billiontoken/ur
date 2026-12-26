mod everyday_const
import everyday_const_lib

const N: i64 = 10
const NEG: i64 = -N
const F: f64 = 1.5 * 4.0
const G: f32 = -0.25
const T: bool = MAX > N && NAME == "isurus"
const H: u64 = 18446744073709551615
const W: u32 = 1 << 31 | 5
const S: i64 = -1 >> 3
const L: u8 = ~SMALL
const P: u8 = SMALL / 2 + 1

fn id[T](x: T) -> T {
    return x
}

fn f(x: u8) -> u8 {
    return x
}

pub fn main()
    uses [IO]
{
    print_i64(N)
    print_i64(NEG)
    print_i64(MAX)
    print(NAME)
    print_u8(SMALL)
    print_u8(f(P))
    print_u8(id(SMALL))
    print_u8(L)
    print_i64(MIN + 1)
    print_f64(F)
    print_f32(G)
    if T {
        print("t")
    }
    print_u64(H)
    print_u32(W)
    print_i64(S)
    print_i64(twice())
    let mut v = [N, MAX]
    v[0] += N
    print_i64(v[0])
    print(f"n={N} {NAME}")
    for i in 0..N {
        if i == N - 1 {
            print_i64(i)
        }
    }
    let k = fn(a: i64) -> _ {
        return a + N
    }
    print_i64(k(1))
}
