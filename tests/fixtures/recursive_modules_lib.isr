mod recursive_modules_lib

pub struct Dir { name: str, entries: vec[Entry] }

pub enum Entry { File(str), Sub(Dir) }

pub fn count(d: Dir) -> i64 {
    let mut t = 1
    for e in d.entries {
        match e {
            Entry.File(_) => { t += 1 }
            Entry.Sub(s) => { t += count(s) }
        }
    }
    return t
}
