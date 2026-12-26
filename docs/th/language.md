---
title: ภาษาและไลบรารีมาตรฐาน
lang: th
alt_url: /language
description: คู่มือไวยากรณ์ ชนิดข้อมูล Generics Perceus RC Concurrency Stdlib และรหัส Diagnostic ของภาษา Isurus
---

# ภาษาและไลบรารีมาตรฐาน (Stdlib)

## ชนิดข้อมูลและการควบคุมการทำงาน

- ชนิดข้อมูลพื้นฐาน (Primitives): `i64`, `u8` (`byte`), `u32`, `u64`, `f64`, `bool`, `str`, `()`
- ฟังก์ชัน Generic: `fn id[T](x: T) -> T` แปลงเป็นโค้ดเฉพาะชนิดตั้งแต่ตอนคอมไพล์แบบ zero-cost (monomorphization)
- ข้อมูลเชิงประกอบ: `struct` พร้อมการเข้าถึงฟิลด์ และ tagged `enum` ที่แปลงเป็น C99 tagged union
- ชนิดข้อมูลแบบเรียกซ้ำ: `struct` หรือ `enum` อ้างถึงตัวเองได้ เช่น ต้นไม้และลิงก์ลิสต์ (ดูหัวข้อด้านล่าง)
- `match` แบบครบทุกกรณี (Exhaustive): รองรับทั้งแบบ statement และ expression (`E207_NON_EXHAUSTIVE_MATCH`)
- การจัดการ Error: `opt[T]` (`Some`/`None`), `res[T, E]` (`Ok`/`Err`) และตัวดำเนินการ `?` (`E208_INVALID_TRY_OP`)
- สัญญาเงื่อนไข (Contracts): `pre <cond>` และ `post (r) => <cond>` ตรวจสอบทั้งตอนรันและผ่าน `isurus fuzz`
- เลขคณิต `i64` แบบตรวจสอบ: `+`, `-`, `*`, `/`, `%` และ `-` หนึ่งตัวจะหยุดด้วย exit code `106` เมื่อล้นหรือหารด้วยศูนย์ ใช้ `wrapping_add`, `wrapping_sub`, `wrapping_mul`, `wrapping_neg` เมื่อต้องการ wrap แบบสองส่วนเติมเต็ม
- เลขคณิตจำนวนเต็มไม่มีเครื่องหมายตรวจสอบช่วงค่าเช่นกัน ใช้ `&`, `|`, `^`, `~`, `<<`, `>>` สำหรับการทำงานระดับบิต และ `rotl`/`rotr` สำหรับหมุนบิตตามความกว้างของชนิดข้อมูล ถ้าจำนวนบิตที่เลื่อนหรือหมุนอยู่นอกช่วง ค่าที่เขียนตรง ๆ จะถูกปฏิเสธตอนคอมไพล์ ส่วนค่าที่คำนวณตอนรันจะหยุดด้วย exit code `102`
- `bytes[N]` คัดลอกทั้งค่าตอนกำหนดให้ตัวแปรใหม่ เช่น `let mut buffer: bytes[4] = bytes_zero()` สร้างข้อมูล 4 ไบต์ที่เริ่มต้นด้วยศูนย์ อ่านด้วย `buffer[0]` หรือ `buffer.get(0)` เขียนด้วย `buffer.set(0, 255)` และอ่านความยาวด้วย `buffer.len()`

- `if` ใช้เป็น expression ได้ด้วย: `let x = if a { 1 } else { 2 }` และใช้ `else if` ได้ ต้องมี `else` เสมอ แต่ละกิ่งเป็น expression เดียวที่มีชนิดเดียวกัน และประมวลผลเฉพาะกิ่งที่ถูกเลือก
- การกำหนดค่าแบบประกอบ: `+=`, `-=`, `*=`, `/=`, `%=` ใช้กับตัวแปร ฟิลด์ และสมาชิกของ vector (`grid[r][c] += 1`) ตรวจสอบเหมือน `a = a + b` ทุกประการ
- ค่าคงที่: `const N: i64 = 10` และ `pub const` ที่ระดับบนสุด รองรับจำนวนเต็ม ทศนิยม `bool` และ `str` คำนวณตั้งแต่ตอนคอมไพล์ (`E270_CONST_EVAL`)

## ระบบโมดูลหลายไฟล์แบบ DAG

```isurus
mod app
import v06_math
```

ตัวโหลดโมดูลจะจัดเรียง `<mod>.isr` ตามลำดับ topological order เปิดให้เข้าถึงเฉพาะรายการที่ประกาศ `pub` และปฏิเสธการ import วนซ้ำตั้งแต่ตอนคอมไพล์ (`E211_CIRCULAR_IMPORT`, `E212_IMPORT_NOT_FOUND`)

## คอลเลกชันแบบ Perceus RC

- `vec[T]`: `vec[T]()`, `[1, 2, 3]`, `push`, `pop`, `get`, `len`, `swap(i, j)`, `sort()`, `sort_by(|a: T, b: T| ...)`, `insert(i, x)`, `remove(i)`, การตัดช่วง `v[a..b]` (ได้สำเนาที่เป็นอิสระ), การอ่านและเขียนแบบตรวจขอบเขต `v[i]` และ `v[i] = x`, `for x in v`
- `map[K, V]`: `map[K, V]()` รองรับคีย์ `i64`, `bool` หรือ `str` พร้อม `set`, `get`, `has`, `remove`, `len` ค้นด้วย hash index และวนตามลำดับที่ใส่
- พฤติกรรมหน่วยความจำใน `runtime/isurus_rt.h`: แก้ไขแบบ in-place เมื่อ `rc == 1`, ทำ copy-on-write เมื่อ `rc > 1` และตรวจสอบสถิติได้ผ่าน `rc_live()` และ `rc_reuses()`

### ชนิดข้อมูลแบบเรียกซ้ำ (Recursive types)

`struct` หรือ `enum` อ้างถึงตัวเองได้ ทั้งโดยตรงและผ่านชนิดอื่น ตัวอย่างต้นไม้ค้นหาแบบทวิภาค (binary search tree):

```
struct Tree { v: i64, left: opt[Tree], right: opt[Tree] }

fn insert(t: opt[Tree], v: i64) -> Tree {
    match t {
        None => { return Tree { v: v, left: None, right: None } }
        Some(n) => {
            let mut m = n
            if v < m.v {
                m.left = Some(insert(m.left, v))
            } else {
                m.right = Some(insert(m.right, v))
            }
            return m
        }
    }
}
```

ใช้กับ `vec`, `map` และ enum ได้เช่นกัน:

```
struct Node { val: i64, kids: vec[Node] }
enum Expr { Num(i64), Neg(Expr) }
```

- ชนิดต้องมีค่าขนาดจำกัดอย่างน้อยหนึ่งค่า `struct A { next: A }` และ `enum E { X(E) }` ไม่ผ่านการตรวจ (`E228_CYCLIC_TYPE`) ให้เขียนเป็น `next: opt[A]` หรือเพิ่ม variant ที่เป็นจุดสิ้นสุด วงอ้างอิงที่ผ่าน `chan`, `Task`, ชนิดฟังก์ชัน หรือคีย์ของ map ก็ไม่ผ่านเช่นกัน
- ค่าจะถูกคัดลอกเมื่อมีการเขียน ดังนั้น `n.kids.push(n)` คือการเพิ่มสำเนาของ `n` ณ ตอนนั้น ไม่มีค่าใดบรรจุตัวเองได้
- จะ `push`, `pop`, `set` หรือ `remove` ภายในค่าเหล่านี้ได้ ต้องเก็บค่าไว้ในตัวแปร `let mut` ส่วนพารามิเตอร์ ตัวแปรของลูป และตัวแปรที่ผูกจาก `match` อ่านได้อย่างเดียว
- การกำหนดต้นไม้หรือลิสต์ให้ตัวแปรใหม่จะใช้ข้อมูลร่วมกันโดยไม่คัดลอกทั้งโครงสร้าง และการแก้สำเนาหนึ่งไม่กระทบสำเนาอื่น
- การคืนหน่วยความจำของค่าที่ซ้อนลึกมากไม่ใช้ stack จึงไม่ล้น ส่วน `==` และ `debug` จะหยุดเมื่อลึกเกิน 1000 ชั้น และ `to_json` เมื่อลึกเกิน 64 ชั้น ด้วย exit code `108`
- backend แบบ WebAssembly, WGSL และ Cranelift ยังไม่รองรับชนิดข้อมูลแบบเรียกซ้ำ

## Structured Concurrency และความปลอดภัยจาก Data Race

```isurus
scope {
  spawn worker("a")
  spawn worker("b")
}
```

คำสั่ง `spawn f(x)` ใช้ได้เฉพาะภายในบล็อก `scope { ... }` (`E209_SPAWN_OUTSIDE_SCOPE`) โดยเธรดทั้งหมด (POSIX pthreads / Win32 threads) จะถูก join อัตโนมัติก่อนออกจากบล็อก ส่วน `let t = spawn f(x)` จะรัน `f` บน thread pool และ `await t` จะคืนผลลัพธ์

ทั้งสองรูปแบบรับ `vec`, `map`, `str` รวมถึง struct, enum, `opt`, `res` และ channel ที่บรรจุค่าเหล่านี้ เธรดจะได้ค่าเป็นของตัวเอง การเขียนของฝั่งใดหลัง `spawn` อีกฝั่งจะไม่เห็น และจะไม่มีการคัดลอกข้อมูลจนกว่าจะมีฝั่งหนึ่งเขียน

task หนึ่งตัว `await` ได้ครั้งเดียว `await t` ครั้งแรกจะได้ผลลัพธ์ ครั้งที่สองไม่ว่าผ่าน `t` หรือสำเนาของมัน โปรแกรมจะหยุดพร้อมข้อความ `ISURUS CONCURRENCY FAILURE: task was already awaited` (exit `104`) กรณีสองเธรด await task เดียวกันก็เช่นกัน รวมถึงการ `await t` หลัง `async_timeout_task(t, ms)` หรือ `async_race_2(t, u)` เก็บ task ไว้ใน `vec[Task[T]]` หรือฟิลด์ของ struct ได้ ควร await ทุก task เพราะ task ที่ไม่ถูก await จะเก็บผลลัพธ์ไว้จนโปรแกรมจบ

```isurus
let mut v: vec[i64] = [1, 2, 3]
let t = spawn total(v)
v.push(4)              // total ยังเห็น 3 ตัว
print_i64(await t)     // 6
```

`E215_NON_SEND_SPAWN_ARG` จะปฏิเสธ iterator, ค่า `dyn`, raw pointer, ค่า `linear` ที่อยู่ใน `vec` หรือ `map`, task handle ที่ให้ผลเป็น `vec` หรือ `map` และ closure ที่อาจจับค่าเหล่านี้ไว้

## ไลบรารีมาตรฐานที่ควบคุมด้วย Capability

| ฟังก์ชัน | ซิกเนเจอร์ | Capability |
| --- | --- | --- |
| `print`, `print_i64`, `print_f64`, `print_bool` | `(str \| i64 \| f64 \| bool) -> ()` | `IO` |
| `fs_read`, `fs_exists` | `(str) -> res[str, str]` / `(str) -> bool` | `FS.Read` |
| `fs_write`, `fs_remove` | `(str, str) -> res[i64, str]` / `(str) -> res[i64, str]` | `FS.Write` |
| `env_get`, `args_len`, `args_get` | `(str) -> opt[str]` / `() -> i64` / `(i64) -> opt[str]` | `Env` |
| `clock_now_ms` | `() -> i64` | `Clock` |
| `http_get`, `http_post` (รองรับ HTTP และ HTTPS/TLS) | `(str) -> res[str, str]` / `(str, str) -> res[str, str]` | `Net.Http` |
| `http_serve_once`, `http_serve_n` | `(i64, str) -> res[str, str]` / `(i64, i64, str) -> res[i64, str]` | `Net.Listen` |
| `httpd_listen`, `httpd_port`, `httpd_serve`, `httpd_stop` | concurrent HTTP server | `Net.Listen` |
| `tcp_listen`, `tcp_listen_addr` | `(i64) -> i64` / `(str, i64) -> i64` (ผูก loopback หรือ IPv4 literal เช่น `0.0.0.0` สำหรับรับข้ามเครื่อง) | `Net.Listen` |
| `proc_run`, `proc_status` | `(str) -> res[str, str]` / `(str) -> res[i64, str]` | `Proc` |
| `str_len`, `str_concat`, `str_contains`, `str_trim`, `str_eq`, `str_starts_with`, `str_slice` | ฟังก์ชันจัดการสตริงแบบบริสุทธิ์ | pure |
| `i64_to_str`, `i64_to_f64`, `f64_to_i64`, `f64_to_str`, `f64_abs` | การแปลงชนิดตัวเลขและคณิตศาสตร์ | pure |
| `wrapping_add`, `wrapping_sub`, `wrapping_mul`, `wrapping_neg` | `(i64, i64) -> i64` / `(i64) -> i64` เลขคณิตแบบ wrap แบบสองส่วนเติมเต็ม | pure |
| `print_u8`, `print_u32`, `print_u64` | พิมพ์จำนวนเต็มไม่มีเครื่องหมายของชนิดที่ตรงกันเป็นเลขฐานสิบ | `IO` |
| `json_get` | `(str, str) -> opt[str]` | pure |
| `assert`, `assert_eq`, `assert_str_eq` | ฟังก์ชันยืนยันผลสำหรับยูนิตเทสต์ | pure |
| `str_replace`, `path_join`, `stdin_read_line` | แทนที่สตริง, รวม path ข้าม OS, อ่าน stdin ทีละบรรทัด | pure / `IO` |
| `csprng_u64`, `csprng_bytes` | สุ่มเลขความมั่นคงสูงจาก OS CSPRNG | `Crypto.Rng` |
| `crypto_blake2b`, `crypto_blake2b_keyed`, `crypto_aead_encrypt`, `crypto_aead_decrypt`, `crypto_kdf` | เข้ารหัสมาตรฐาน C99 (RFC 7693 BLAKE2b, XChaCha20-Poly1305 AEAD, KDF) | pure (`secret[bytes[32]]`) |
| `crypto_argon2id(password, salt, memory_kib, passes)` | Argon2id (RFC 9106) สำหรับรหัสผ่าน ค่าขั้นต่ำที่นิยมใช้คือ `memory_kib` 19456 และ `passes` 2 | บริสุทธิ์ (`secret[bytes[32]]`) |
| `honey_encrypt`, `honey_decrypt`, `deception_alert`, `deception_pow_verify` | Honey Encryption, สัญญาณเหยื่อล่อ, และตรวจ PoW ถ่วงเวลา | pure / `Deception.Alert` / `Deception.Tarpit` |
| `ai_infer`, `ai_infer_retry` | เรียกโมเดล AI คืนค่า `res[untrusted[str], str]` พร้อม retry/fallback อัตโนมัติ | `AI.Infer` |
| `ai_embed`, `ml_dot`, `ml_cosine_sim` | สร้าง embedding และคำนวณ ML cosine similarity | `AI.Embed` / pure |
| `human_approve`, `autonomy_budget_check` | ขอการอนุมัติจากมนุษย์เมื่อเกินกรอบ และตรวจโควต้าขั้นตอนอัตโนมัติ | `Human.Approve` / pure |

## PostgreSQL

`examples/pg_backend.isr` เป็นโปรแกรมตัวอย่างครบวงจร: สร้างตาราง ส่งพารามิเตอร์ อ่านแถวเข้า struct และใช้ transaction ส่วน `pg_query` ยังทำงานเหมือนเดิม โค้ดใหม่ควรใช้ pool

| ฟังก์ชัน | ซิกเนเจอร์ | Capability |
| --- | --- | --- |
| `pg_pool` | `(host: str, port: i64, user: str, db: str, password: secret[str], options: str) -> res[i64, str]` | `Net` |
| `pg_pool_close` | `(pool: i64) -> bool` | `Net` |
| `pg_acquire` | `(pool: i64) -> res[i64, str]` | `Net` |
| `pg_release` | `(conn: i64) -> bool` | `Net` |
| `pg_exec` | `(pool_or_conn: i64, sql: str, params: vec[PgParam]) -> res[PgRows, str]` | `Net` |
| `pg_begin`, `pg_commit`, `pg_rollback` | `(conn: i64) -> res[bool, str]` | `Net` |
| `pg_text` | `(str \| untrusted[str]) -> PgParam` | pure |
| `pg_int`, `pg_float`, `pg_bool`, `pg_null` | `(i64)`, `(f64)`, `(bool)`, `()` `-> PgParam` | pure |

```text
struct PgParam { value: untrusted[str], is_null: bool }
struct PgRow   { columns: vec[str], values: vec[opt[str]] }
struct PgRows  { columns: vec[str], rows: vec[PgRow], affected: i64 }
```

**พารามิเตอร์** เขียน `$1`, `$2` ใน SQL แล้วส่งค่าใน `params` ค่าจะถูกส่งแยกจากข้อความ SQL จึงใช้ค่า `untrusted[str]` ได้อย่างปลอดภัย ถ้า SQL เป็น `untrusted[str]` จะคอมไพล์ไม่ผ่าน (`E223_UNTRUSTED_SINK`) การเรียกหนึ่งครั้งรันได้หนึ่งคำสั่ง

**แถว** ค่าทั้งหมดมาเป็นข้อความ `None` คือ NULL และ `Some("")` คือสตริงว่าง `affected` คือจำนวนแถวที่เซิร์ฟเวอร์รายงาน ใส่ `#[derive(Row)]` บน struct จะได้ `<Struct>_from_row(row) -> res[<Struct>, str]` จับคู่ฟิลด์ตามชื่อคอลัมน์ ชนิดฟิลด์ที่ใช้ได้คือ `i64`, `u8`, `u32`, `u64`, `f32`, `f64`, `bool`, `str`, `secret[str]`, `untrusted[str]` และ `opt[...]` ของชนิดเหล่านี้ ข้อความ error จะบอกชื่อคอลัมน์เมื่อไม่มีคอลัมน์ ชนิดไม่ตรง หรือเป็น NULL ในฟิลด์ที่ไม่ใช่ `opt`

**Pool** หลาย thread หรือ task ใช้ handle ของ pool ร่วมกันได้ ส่วน handle ของ connection ใช้ได้ทีละหนึ่งผู้ใช้ ต้องคืน connection จาก `pg_acquire` ด้วย `pg_release` ทุกครั้ง ภาษาไม่มี destructor ถ้าไม่คืน connection จะค้างอยู่ ถ้าคืนขณะที่ transaction ยังเปิดอยู่ จะถูก rollback connection ที่เสียจะถูกทิ้งและสร้างใหม่ ไม่มีการลองซ้ำให้อัตโนมัติ สถานะของ session เช่น `SET` และตารางชั่วคราวไม่ถูกล้างระหว่างผู้ใช้

**Transaction** ต้องใช้ connection จาก `pg_acquire` คำสั่งที่ทิ้ง transaction ค้างไว้บน handle ของ pool จะได้ error และ `pg_commit` บน transaction ที่ล้มเหลวจะ rollback แล้วคืน `Err`

**ตัวเลือก** `options` เป็น `""` หรือคู่ `key=value` คั่นด้วยช่องว่าง คีย์ที่ไม่รู้จักหรือค่าที่ผิดถือเป็น error

| คีย์ | ค่าเริ่มต้น | ความหมาย |
| --- | --- | --- |
| `max` | `4` | จำนวน connection สูงสุด 1 ถึง 256 |
| `wait_ms` | `5000` | เวลารอ connection ว่างนานสุด |
| `connect_ms` | `5000` | เวลาจำกัดในการเชื่อมต่อและยืนยันตัวตน |
| `timeout_ms` | `30000` | เวลาจำกัดต่อหนึ่งคำสั่ง ถ้าเกินจะทิ้ง connection |
| `max_result_bytes` | `16777216` | ผลลัพธ์ที่ใหญ่กว่านี้เป็น error ไม่มีการตัดทอน |
| `tls` | `off` | `off` หรือ `verify-full` |
| `allow_md5` | `0` | ยอมตอบคำขอแบบ MD5 |
| `allow_cleartext` | `0` | ส่งรหัสผ่านแบบข้อความธรรมดา เฉพาะผ่าน TLS หรือไป loopback |
| `allow_no_auth` | `0` | ยอมรับเซิร์ฟเวอร์ที่ไม่ถามรหัสผ่านที่ให้ไว้ |
| `prepare` | `1` | แต่ละ connection เก็บ statement ล่าสุด 64 รายการไว้แบบ prepared เซิร์ฟเวอร์จึงวางแผนครั้งเดียว ตั้งเป็น `0` เมื่ออยู่หลัง proxy ที่ให้หลาย client ใช้ connection เดียวกันสลับกันทีละ transaction |

**การยืนยันตัวตน** ใช้ SCRAM-SHA-256 และเซิร์ฟเวอร์ต้องพิสูจน์ว่ารู้รหัสผ่านด้วย ยังไม่มี channel binding (`SCRAM-SHA-256-PLUS`) และไม่มี SASLprep รหัสผ่านที่ไม่ใช่ ASCII อาจถูกปฏิเสธ

**TLS** ค่าเริ่มต้นของ `tls` คือปิด ให้ตั้ง `tls=verify-full` กับเซิร์ฟเวอร์ที่ไม่ได้อยู่บนเครื่องเดียวกัน จะตรวจทั้งใบรับรองและชื่อโฮสต์ ต้องมี OpenSSL ตอน build: `ISURUS_CC_FLAGS=-DISURUS_TLS_ENABLE_OPENSSL ISURUS_CC_LINK_FLAGS="-lssl -lcrypto"` ถ้าไม่มี การเปิด pool จะล้มเหลว ใช้ `SSL_CERT_FILE` ระบุ CA ส่วนตัว

**Policy** `[policy].allow_hosts` มีผลกับโฮสต์ของ `pg_pool` และตอนนี้มีผลกับ `pg_query` ด้วย

**ข้อจำกัด** ไม่มี Unix socket, `COPY`, `LISTEN`/`NOTIFY` หรือค่าแบบ binary การค้นหาชื่อโฮสต์ไม่อยู่ใน `connect_ms` ถ้าโปรแกรมมีฟังก์ชัน `pg_*` หรือชนิด `Pg*` ชื่อเดียวกัน ของโปรแกรมจะถูกใช้แทน

## เซิร์ฟเวอร์ HTTP

`httpd_serve` รัน handler ที่เขียนด้วย Isurus บนหลาย worker thread พร้อมกัน

```isurus
import http_server

fn api(req: Request) -> Response {
    let mut routes: vec[str] = vec[str]()
    routes.push("GET /users/:id")
    let hit = route(req, routes)
    if hit.index < 0 {
        return route_error(hit)
    }
    match path_param(hit, "id") {
        Some(id) => return text_response(200, trust(id)),
        None => return bad_request("no id"),
    }
}

fn main() uses [IO, Net.Listen] {
    match httpd_listen("127.0.0.1", 8080) {
        Ok(server) => {
            let served = httpd_serve(server, server_config(), api)
            match served {
                Ok(n) => print(f"served {n}"),
                Err(e) => print(e),
            }
        }
        Err(e) => print(e),
    }
}
```

- ข้อมูลทุกอย่างใน `Request` มาจาก client และเป็น `untrusted[str]` ให้ใช้ `trust(...)` หลังตรวจสอบแล้ว
- JSON: ถอดด้วยฟังก์ชันจาก derive และตอบ 400 เมื่อผิด: `match User_from_json(trust(req.body)) { Ok(u) => ..., Err(e) => return bad_request(e) }`
- ฟังก์ชันที่เรียก `httpd_serve` ต้องประกาศ capability ของ handler ด้วย
- closure ที่เป็น handler จับได้เฉพาะค่า `Send` ใช้ `chan[str]` หนึ่งช่องเป็นตัวล็อกข้อมูลร่วมได้
- trap ใน handler จะจบทั้งโปรเซส ไม่ได้กลายเป็น 500
- Ctrl+C, SIGTERM และ `httpd_stop(server)` จะรอให้ request ที่กำลังทำเสร็จก่อนแล้วจึงคืนค่า

ดูตัวอย่างที่ `examples/v34_http_json_api.isr` และดูขีดจำกัดกับค่าเริ่มต้นใน `SPEC.md`

## รหัส Diagnostic

| รหัส | เงื่อนไขที่ตรวจพบ |
| --- | --- |
| `E204_MISSING_CAPABILITY` | เรียกฟังก์ชันที่มีผลข้างเคียงโดยไม่ได้ประกาศใน `uses [...]` |
| `E206_UNKNOWN_CAPABILITY` | ชื่อ Capability ใน `uses [...]` ไม่ถูกต้อง |
| `E207_NON_EXHAUSTIVE_MATCH` | `match` ไม่ครอบคลุมทุก variant ของ `enum` |
| `E208_INVALID_TRY_OP` | ใช้ `?` ในฟังก์ชันที่ return type ไม่รองรับ |
| `E209_SPAWN_OUTSIDE_SCOPE` | ใช้ `spawn` นอกบล็อก `scope { ... }` |
| `E210_POLICY_DENIED_CAPABILITY` | Capability ถูกปฏิเสธโดย `--allow`, `--deny` หรือ `isurus.toml` |
| `E211_CIRCULAR_IMPORT` | พบการ import วนลูปในกราฟโมดูล |
| `E212_IMPORT_NOT_FOUND` | ไม่พบไฟล์โมดูลที่อ้างถึง |
| `E213_INVALID_MANIFEST` | ไม่พบหรือรูปแบบไฟล์ `isurus.toml` ไม่ถูกต้อง |
| `E214_DEPENDENCY_CAP_EXCEEDED` | Dependency ใช้ Capability เกินโควต้าที่กำหนดใน `[dep_caps]` |
| `E215_NON_SEND_SPAWN_ARG` | ส่งค่าที่ข้ามเธรดไม่ได้ (iterator, `dyn`, raw pointer, ค่า `linear` ที่ถูกใช้ร่วม) เข้า `spawn` |
| `E216_SECRET_LEAK` | ส่ง `secret[T]` เข้าฟังก์ชันพิมพ์, เครือข่าย, ไฟล์, โปรเซส หรือ prompt AI |
| `E217_SECRET_IN_CONTROL_FLOW` | ใช้ `secret[T]` ในเงื่อนไข `if`/`while`, การเรียงลำดับ หรือ index |
| `E219_USE_AFTER_MOVE` | ใช้ค่า `linear struct` ซ้ำหลังถูกใช้ไปแล้ว |
| `E220_MISSING_DECLASSIFY` | ผสม `secret[T]` กับ `T` โดยไม่ผ่าน `declassify(...)` |
| `E221_CAPABILITY_SCOPE_EXCEEDED` | เป้าหมายหรือฟังก์ชันที่เรียกเกินขอบเขต scoped capability ใน `uses [...]` |
| `E222_RAW_ENV_SECRET` | ส่งค่าจาก `env_get(...)` เข้า `secret(...)` โดยตรง |
| `E223_UNTRUSTED_SINK` | ส่ง `untrusted[T]` เข้า sink สำคัญโดยไม่ผ่าน `trust(...)` |
| `E224_CANARY_SECRET_MIX` | ผสม `canary[T]` เหยื่อล่อกับ `secret[T]` จริง |
| `E225_REAL_SECRET_IN_LURE` | ฟังก์ชันห้องกับดักรับพารามิเตอร์ `secret[T]` จริง |
| `E226_FORBIDDEN_LURE_CAPABILITY` | ฟังก์ชันห้องกับดักขอสิทธิ์อันตราย (`FS.*`/`Proc`/`KeyStore`/`FFI`) |
| `E227_AI_POLICY_EXCEEDED` | โมเดล AI ใน `AI.Infer`/`AI.Embed` ไม่อยู่ใน `[ai].allow_models` ของ `isurus.toml` |
