mod dot2d

pub fn main() -> i64
    uses [IO]
{
    let mut sum = 0
    let mut i = 0
    while i < 2000 {
        let mut j = 0
        while j < 2000 {
            sum = sum + ((i * 3 + j) % 97) * ((j * 5 + i) % 89)
            j = j + 1
        }
        i = i + 1
    }
    print(i64_to_str(sum))
    return 0
}
