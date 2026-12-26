mod everyday_sort_by

struct P {
    name: str,
    age: i64,
}

struct Team {
    members: vec[P],
}

fn older(a: P, b: P) -> bool {
    return a.age > b.age
}

fn show(v: vec[P])
    uses [IO]
{
    for p in v {
        print(f"{p.name}:{p.age}")
    }
}

fn comparator(limit: i64) -> fn(i64, i64) -> bool {
    return fn(a: i64, b: i64) -> _ {
        return a % limit < b % limit
        // Stable: equal ages keep their order.
        // The comparator reads the vector being sorted through its own reference.
        // An inconsistent comparator gives some order, and every element survives.
    }
}

fn ordered[T](v: vec[T], before: fn(T, T) -> bool) -> vec[T] {
    let mut out = v
    out.sort_by(before)
    return out
}

pub fn main()
    uses [IO]
{
    let mut people = [P { name: str_concat("an", "n"), age: 40 }, P { name: str_concat("bo", "b"), age: 30 }, P { name: "cat", age: 40 }, P { name: "dan", age: 30 }]
    let before = people
    people.sort_by(|a: P, b: P| a.age < b.age)
    show(people)
    show(before)
    people.sort_by(older)
    show(people)
    let mut team = Team { members: before }
    team.members.sort_by(|a: P, b: P| str_len(a.name) < str_len(b.name))
    show(team.members)
    let mut grid = [["bb", str_concat("a", ""), "ccc"], ["z"]]
    let kept = grid
    // The comparator reads the vector being sorted through another alias.
    let snap = grid
    grid[0].sort_by(|a: str, b: str| str_len(a) + snap[0].len() < str_len(b) + kept[0].len())
    print(grid[0][0])
    print(grid[0][2])
    print(kept[0][0])
    let mut own = [3, 1, 2]
    let rank = [0, 9, 5, 1]
    own.sort_by(|a: i64, b: i64| rank[a] < rank[b])
    print_i64(own[0] * 100 + own[1] * 10 + own[2])
    let seen = own
    own.sort_by(|a: i64, b: i64| seen[0] == 1 && a > b)
    print_i64(own[0] * 100 + own[1] * 10 + own[2])
    let by_mod = comparator(10)
    let mut many = vec[i64]()
    for i in 0..1000 {
        many.push(i * 7919 % 1000)
    }
    many.sort_by(by_mod)
    many.sort_by(comparator(100))
    let mut sorted = true
    for i in 1..many.len() {
        let a = many[i - 1]
        let b = many[i]
        if a % 100 > b % 100 || a % 100 == b % 100 && a % 10 > b % 10 {
            sorted = false
        }
    }
    print(if sorted { "stable" } else { "unstable" })
    let mut words = vec[str]()
    for i in 0..500 {
        words.push(f"w{i}")
    }
    words.sort_by(|a: str, b: str| true)
    words.sort_by(|a: str, b: str| (str_len(a) + str_len(b)) % 3 == 0)
    let mut total = 0
    for w in words {
        total += str_len(w)
    }
    print_i64(words.len())
    print_i64(total)
    let mut rows = [[2, 2], [1], [3, 3, 3]]
    rows.sort_by(|a: vec[i64], b: vec[i64]| a.len() < b.len())
    for r in rows {
        print_i64(r.len() * 10 + r[0])
    }
    let mut empty = vec[i64]()
    empty.sort_by(|a: i64, b: i64| a < b)
    print_i64(empty.len())
    let names = ["ccc", str_concat("a", ""), "bb"]
    let short_first = ordered(names, |a: str, b: str| str_len(a) < str_len(b))
    print(short_first[0])
    print(names[0])
    let prefix = str_concat("p", "")
    let mut tagged = [str_concat("x", "y"), str_concat("z", "")]
    tagged.sort_by(|a: str, b: str| str_len(str_concat(prefix, a)) < str_len(str_concat(prefix, b)))
    print(tagged[0])
    let mut maybe = [Some(str_concat("q", "")), None]
    maybe.sort_by(|a: opt[str], b: opt[str]| a.is_none() && b.is_some())
    match maybe[0] {
        Some(s) => print(s),
        None => print("none"),
    }
}
