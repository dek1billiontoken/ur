mod sqlite3_test

use isurus_sqlite3

pub fn main() -> i64
    uses [FFI("sqlite3"), FS.Read, FS.Write]
{
    let ver: str = sqlite_libversion()
    if str_len(ver) == 0 {
        return 1
    }

    let db_res: Result[SqliteDb, SqliteError] = db_open_memory()
    match db_res {
        Err(_) => return 2,
        Ok(db) => {
            if !db_is_open(db) {
                return 3
            }
            let ddl: Result[unit, SqliteError] = db_exec(
                db,
                "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, score INTEGER NOT NULL);"
            )
            match ddl {
                Err(_) => return 4,
                Ok(_) => {}
            }
            let ins: Result[unit, SqliteError] = db_exec(
                db,
                "INSERT INTO items (id, name, score) VALUES (1, 'alpha', 42), (2, 'beta', 100);"
            )
            match ins {
                Err(_) => return 5,
                Ok(_) => {}
            }
            let cnt_res: Result[i64, SqliteError] = db_query_i64(db, "SELECT COUNT(*) FROM items;")
            match cnt_res {
                Err(_) => return 6,
                Ok(n) => {
                    if n != 2 {
                        return 7
                    }
                }
            }
            let sum_res: Result[i64, SqliteError] = db_query_i64(db, "SELECT SUM(score) FROM items;")
            match sum_res {
                Err(_) => return 8,
                Ok(s) => {
                    if s != 142 {
                        return 9
                    }
                }
            }
            let name_res: Result[str, SqliteError] = db_query_text(db, "SELECT name FROM items WHERE id = 1;")
            match name_res {
                Err(_) => return 10,
                Ok(name) => {
                    if name != "alpha" {
                        return 11
                    }
                }
            }
            let close_res: Result[unit, SqliteError] = db_close(db)
            match close_res {
                Err(_) => return 12,
                Ok(_) => {}
            }
        }
    }
    return 0
}
