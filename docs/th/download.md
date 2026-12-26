---
title: ดาวน์โหลด
lang: th
alt_url: /download
description: ดาวน์โหลด Isurus สำหรับ Windows, macOS และ Linux หรือคอมไพล์จากซอร์สด้วย Cargo
---

# ดาวน์โหลด Isurus

[ดาวน์โหลดเวอร์ชันล่าสุดจาก GitHub Releases](https://github.com/benthica/isurus/releases/latest) หรือ [ทดลองใช้งานบนเบราว์เซอร์ผ่าน Playground](./playground) โดยเลือกไฟล์ให้ตรงกับระบบปฏิบัติการของคุณในหัวข้อ **Assets**

| ระบบปฏิบัติการ | ไฟล์ดาวน์โหลด |
| --- | --- |
| Windows x64 | `isurus-windows-x86_64.zip` |
| macOS Apple Silicon (M1–M4) | `isurus-macos-arm64.tar.gz` |
| macOS Intel | `isurus-macos-x86_64.tar.gz` |
| Linux x64 (glibc) | `isurus-linux-x86_64.tar.gz` |
| Linux ARM64 (glibc) | `isurus-linux-arm64.tar.gz` |

ตรวจสอบค่าแฮช SHA-256 ของไฟล์เทียบกับไฟล์ **SHA256SUMS** ได้ด้วยคำสั่ง `Get-FileHash` (PowerShell บน Windows), `shasum -a 256` (macOS) หรือ `sha256sum` (Linux)

แตกไฟล์แล้วเพิ่มโฟลเดอร์ที่มี `isurus` (หรือ `isurus.exe`) ลงใน `PATH` จากนั้นเปิดเทอร์มินัลใหม่แล้วทดลองรัน:

```sh
isurus --version
isurus check hello.isr
isurus run hello.isr
```

**การคอมไพล์เป็น Native Binary** ต้องมี C compiler ติดตั้งในเครื่อง — เช่น GCC หรือ Clang บน Linux, Xcode Command Line Tools บน macOS และ Clang, GCC, MSVC หรือ Zig (`zig cc`) บน Windows สามารถกำหนดตัวแปร `CC` เพื่อเลือกคอมไพเลอร์ได้ โดย C runtime (`isurus_rt.h`) ฝังมากับตัว `isurus` เรียบร้อยแล้ว

## ตัวติดตั้งบรรทัดเดียว

สคริปต์จาก [`benthica/setup-isurus`](https://github.com/benthica/setup-isurus) จะติดตั้งรีลีสล่าสุด (ขณะที่เขียนคือ 3.3.0) และตรวจไฟล์ที่ดาวน์โหลดกับค่าแฮช SHA-256 ที่เผยแพร่ไว้

macOS และ Linux (ติดตั้งลง `~/.local/bin` หากยังไม่อยู่ใน PATH ให้เพิ่มเอง):

```sh
curl -fsSL https://raw.githubusercontent.com/benthica/setup-isurus/main/install.sh | sh
```

Windows x64 รันใน PowerShell (ติดตั้งลง `%LOCALAPPDATA%\Programs\isurus` และเพิ่มลงใน PATH ของผู้ใช้):

```powershell
irm https://raw.githubusercontent.com/benthica/setup-isurus/main/install.ps1 | iex
```

## คอมไพล์จากซอร์สด้วย Cargo

Isurus ยังไม่ได้เผยแพร่บน crates.io เมื่อติดตั้ง Rust และ Git แล้ว ให้คอมไพล์แท็ก 3.3.0 จาก GitHub:

```sh
cargo install --locked --git https://github.com/benthica/isurus --tag v3.3.0 isurus
```

## GitHub Actions

ให้ปักหมุด action ไว้ที่คอมมิตนี้ เพราะแท็ก `v1` เป็นรุ่นเก่าและติดตั้ง 3.3.0 ไม่ได้

```yaml
- uses: benthica/setup-isurus@2e74ff0d5298aa0c33d4b4d3bab0555cb6389bef
  with:
    version: v3.3.0
```

## Homebrew และ Scoop

[Homebrew tap](https://github.com/benthica/homebrew-tap) ใช้ได้บน macOS และ Linux:

```sh
brew install benthica/tap/isurus
```

[Scoop bucket](https://github.com/benthica/scoop-bucket) ใช้ได้บน Windows x64:

```powershell
scoop bucket add benthica https://github.com/benthica/scoop-bucket
scoop install isurus
```

ทั้งสองวิธีไม่ได้ติดตั้ง C compiler ให้

## WinGet สำหรับ Windows x64

Isurus ยังไม่อยู่ในแค็ตตาล็อกของ WinGet คำสั่ง `winget install` จึงยังหาไม่พบ ไฟล์ manifest สำหรับ `3.3.0` อยู่ที่ `packaging/winget/3.3.0/` และผ่านการตรวจสอบใน CI แล้ว

## Visual Studio Code

ดาวน์โหลด [ส่วนขยาย Isurus](https://github.com/benthica/isurus/releases/download/v3.3.0/isurus-lang-3.3.0.vsix) และตรวจสอบกับ [ค่า SHA-256 ของ VSIX](https://github.com/benthica/isurus/releases/download/v3.3.0/isurus-lang-3.3.0.vsix.sha256) จากนั้นเปิดโฟลเดอร์ดาวน์โหลดแล้วรันคำสั่งนี้ หรือเลือก **Extensions → Install from VSIX** ใน VS Code

```sh
code --install-extension isurus-lang-3.3.0.vsix
```

เปิดไฟล์ `.isr` เพื่อใช้การเน้นสีและโค้ดตัวอย่าง หากต้องการตรวจข้อผิดพลาด ดูข้อมูลเมื่อวางเมาส์ กด F12 หรือจัดรูปแบบ ให้ติดตั้งคอมไพเลอร์แยกด้วย ในพื้นที่ทำงานที่เชื่อถือได้ หาก Isurus อยู่นอก PATH ให้ตั้ง `isurus.executablePath` เป็นพาธเต็มไปยังไฟล์โปรแกรม แล้วเลือก **Isurus: Restart Language Server** จากนั้นลอง **Isurus: Check Current File** หรือ **Isurus: Audit Current File**

[สร้างโปรเจกต์แรกของคุณ →](./getting-started)
