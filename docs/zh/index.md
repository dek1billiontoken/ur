---
lang: zh
alt_url: /
title: 概览
description: Isurus v3.3.1 中文概览 — 面向 AI 的 90/10 系统编程语言，零依赖 Pure Rust 编译器直出 ISO C99。
---

各组件的支持级别不同。只有稳定性政策中明确列为 stable 的包才满足所述晋级条件；其他包和列出的系统组件均为 experimental。

# 90% 由 AI 编写，10% 由人类审计。

<p class="lead"><strong>Isurus</strong>（<code>v3.3.1</code>）是一门面向 AI 的系统编程语言，由零外部依赖的 Pure Rust 编译器直接编译为 Linux、macOS 和 Windows 上的标准 ISO C99 代码。它在编译期静态追踪权限（capabilities）、契约（contracts）与内存所有权，无需手写生命周期标注，也没有垃圾回收停顿。</p>

<div class="lab-row"><a class="primary-link" href="{{ '/download' | relative_url }}">下载 Isurus v3.3.1</a><a href="{{ '/playground' | relative_url }}">在线体验 Playground →</a></div>

<figure class="ratio-figure">
  <div class="ratio-bar" role="img" aria-label="90% 由 AI 编写，10% 由人类审计">
    <div class="ratio-ai">90% 由 AI 通过 isurus mcp 编写</div>
    <div class="ratio-human">10% 审计</div>
  </div>
  <figcaption class="ratio-caption">人类审查者只需通过 <code>isurus audit</code> 检查权限声明、数据模型、公共签名与 <code>pre</code>/<code>post</code> 契约。</figcaption>
</figure>

## 人类需要审查什么

`isurus audit` 和 `isurus audit --diff` 会提取模块的安全边界：声明的权限（`uses [...]`）、`struct`/`enum` 布局以及 `pre`/`post` 契约，而不是逐行审阅 AI 生成的实现细节。

```isurus
mod safe_service

pub fn clamp_non_neg(x: i64) -> i64
  pre x >= -1000
  post (r) => r >= 0
{
  if x < 0 {
    return 0
  }
  return x
}

pub fn fetch_status(url: str) -> res[str, str] uses [Net.Http] {
  let body = http_get(url)?
  return Ok(body)
}

pub fn main() uses [IO] {
  print_i64(clamp_non_neg(-5))
  print_i64(clamp_non_neg(42))
}
```

## 核心保障（`v3.3.1`）

- **编译器级权限隔离**：所有副作用（`IO`、`FS.Read`、`FS.Write`、`Net.Http`、`Net.Https`、`Net.Listen`、`Env`、`Clock`、`Proc`、`FFI`、`Crypto.Rng`、`Crypto.HardwareKey` 等）均通过 `uses [...]` 静态验证，并可在 `isurus.toml` 中按策略拒绝。
- **Perceus 引用计数**：`vec[T]`、`map[K, V]` 与动态 `str` 在唯一引用时原地复用，共享时写时复制，无内存泄漏。
- **后量子密码学与安全加固**：内置 NIST FIPS-203 ML-KEM-768 / X-Wing 混合 KEM 与 FIPS-204 ML-DSA-65 签名、`secret[T]` 污点追踪、`isurus_secret_barrier` 以及 `--hardened` MTD 防御模式。
- **形式化契约证明与自动模糊测试**：通过 `isurus prove --emit-smt2` / Z3 验证契约，并用 `isurus fuzz` 自动生成反例。
- **原生 AI 数值与网络能力**：原生支持 `f32`、静态形状 `tensor[T, ...]`、WebSocket 帧与流式 stdout。
- **内置 12 工具 MCP 服务器**：`isurus mcp` 暴露 `isurus_check`、`isurus_audit`、`isurus_audit_diff`、`isurus_fuzz`、`isurus_test`、`isurus_fmt`、`isurus_emit_c`、`isurus_run`、`isurus_prove`、`isurus_context_pack`、`isurus_replay` 和 `isurus_trace_diff`。

## Benthica 生态系统

| 仓库 | 定位 | 核心特性 |
| :--- | :--- | :--- |
| **[`benthica/isurus`](https://github.com/benthica/isurus)** | 核心系统语言与编译器（`v3.3.1`） | 零依赖 Pure Rust → ISO C99、权限隔离、PQC、12 工具 MCP |
| **[`benthica/seabox`](https://github.com/benthica/seabox)** | 自治 ML 生态系统（`v0.8.0`） | Scout/Healer/Guardian、Dream Mode、多 Pod 海洋、SVG 水族箱与 WebSocket 守护进程 |
| **[`benthica/sonar`](https://github.com/benthica/sonar)** | 私有演进声学密语协议（`v0.2.0`） | X-Wing + ML-DSA-65 信封、Honey Encryption 蜜罐诱饵、前向保密棘轮、10% 罗塞塔翻译器 |
| **[`benthica/showcase`](https://github.com/benthica/showcase)** | 实验性参考应用 | 零信任 AI Agent 沙盒与 Honey Encryption 欺骗保险库 |
| **[`benthica/homebrew-tap`](https://github.com/benthica/homebrew-tap)** | Homebrew 分发 | 尚未更新到 3.3.1，暂时无法安装 |

## 快速开始

安装脚本会安装最新版本（撰写时为 3.3.1），并用发布的 SHA-256 校验和验证下载文件。

macOS / Linux（安装到 `~/.local/bin`；如该目录不在 `PATH` 中，请自行添加）：

```sh
curl -fsSL https://raw.githubusercontent.com/benthica/setup-isurus/main/install.sh | sh
```

Windows x64（PowerShell）：

```powershell
irm https://raw.githubusercontent.com/benthica/setup-isurus/main/install.ps1 | iex
```

也可以用 Cargo 从源码构建 3.3.1（Isurus 尚未发布到 crates.io）：

```sh
cargo install --locked --git https://github.com/benthica/isurus --tag v3.3.1 isurus
```

[Homebrew tap](https://github.com/benthica/homebrew-tap) 和 [Scoop bucket](https://github.com/benthica/scoop-bucket) 尚未更新到 3.3.1，它们指向的 2.7.0 下载文件已无法获取。

```sh
# 检查、测试与审计
isurus check --ai src/main.isr
isurus test --ai src/main.isr
isurus audit src/main.isr
```

更多内容请参阅 [快速入门（英文）](../getting-started)、[语言与标准库（英文）](../language) 或 [更新日志（英文）](../changelog)。
