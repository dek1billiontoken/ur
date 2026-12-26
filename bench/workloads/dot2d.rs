fn main() {
    let mut sum: i64 = 0;
    let mut i: i64 = 0;
    while i < 2000 {
        let mut j: i64 = 0;
        while j < 2000 {
            sum += ((i * 3 + j) % 97) * ((j * 5 + i) % 89);
            j += 1;
        }
        i += 1;
    }
    println!("{}", sum);
}
