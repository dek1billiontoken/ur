mod str_len

fn make_str(doublings: i64) -> str {
    let mut s = "abcdefgh"
    let mut i = 0
    while i < doublings {
        s = str_concat(s, s)
        i = i + 1
    }
    return s
}

pub fn main() -> i64
    uses [IO]
{
    let a = make_str(9)
    let b = make_str(8)
    let mut total = 0
    let mut i = 0
    while i < 500000 {
        if i % 2 == 0 {
            total = total + str_len(a)
        } else {
            total = total + str_len(b)
        }
        i = i + 1
    }
    print(i64_to_str(total))
    return 0
}
