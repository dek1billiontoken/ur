fn make_str(doublings: usize) -> String {
    let mut s = String::from("abcdefgh");
    for _ in 0..doublings {
        let copy = s.clone();
        s.push_str(&copy);
    }
    s
}

fn main() {
    let a = make_str(9);
    let b = make_str(8);
    let mut total: i64 = 0;
    for i in 0..500000_i64 {
        if i % 2 == 0 {
            total += std::hint::black_box(&a).len() as i64;
        } else {
            total += std::hint::black_box(&b).len() as i64;
        }
    }
    println!("{}", total);
}
