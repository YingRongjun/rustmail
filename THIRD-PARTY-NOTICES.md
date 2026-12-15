# 第三方组件声明 (Third-Party Notices)

本仓库依赖以下第三方组件，全部经 crates.io 引入（源码不随仓库内置；
精确清单以 `Cargo.lock` 为准——含传递依赖共 130 个 crate）。它们的
版权与许可归各自作者所有。

## 1. 直接依赖（`Cargo.toml` 所列）

| Crate | 版本 | 用途 | 许可 |
|---|---|---|---|
| `ring` | 0.17.14 | SHA-256/RSA 原语（rustls 后端、DKIM 签名、selftest 向量） | Apache-2.0 AND ISC |
| `rustls` | 0.23.49 | TLS 1.2/1.3：隐式端口、STARTTLS/STLS、管理台 HTTPS、出站机会式 TLS | Apache-2.0 OR ISC OR MIT |
| `rustls-pemfile` | 2.2.0 | PEM 解析（证书与私钥） | Apache-2.0 OR ISC OR MIT |
| `webpki-roots` | 0.26.11 | Mozilla 根证书束（客户端校验） | CDLA-Permissive-2.0 |
| `rcgen` | 0.13.2 | 自签证书生成（`rustmailctl gencert` / 管理台重签） | MIT OR Apache-2.0 |
| `x509-parser` | 0.16.0 | 证书解析（管理台证书弹窗：CN/SAN/有效期） | MIT OR Apache-2.0 |
| `asn1-rs` | 0.6.2 | ASN.1/DER 解析（x509-parser 后端） | MIT OR Apache-2.0 |
| `rsa` | 0.9.10 | RSA-2048 密钥生成（DKIM keygen / gencert） | MIT OR Apache-2.0 |
| `serde_json` | 1.0.157 | JSON：config.json 读写、决策模型 API（preserve_order 键序） | MIT OR Apache-2.0 |
| `chrono` | 0.4.46 | RFC 5322 / IMAP 日期、SEARCH 键 | MIT OR Apache-2.0 |
| `encoding_rs` | 0.8.44 | 字符集转换（spamtext，替代 C 原版的 iconv） | (Apache-2.0 OR MIT) AND BSD-3-Clause |
| `base64` | 0.22.1 | Base64（MIME 体、DKIM b=） | MIT OR Apache-2.0 |
| `rand` | 0.8.8 | 随机数（盐、密钥、令牌、tmp 文件名） | MIT OR Apache-2.0 |
| `libc` | 0.2.191 | flock / 信号 / utimensat / gethostname | MIT OR Apache-2.0 |
| `time` | 0.3.55 | 证书有效期（rcgen 后端） | MIT OR Apache-2.0 |

## 2. 值得注意的传递依赖

- `indexmap`（serde_json `preserve_order` 的键序保证）— Apache-2.0 OR MIT
- RustCrypto 家族（`digest`、`block-buffer`、`crypto-common`、`sha2`、
  `subtle`、`zeroize`、`typenum`、`generic-array` 等）— MIT OR Apache-2.0；
  其中 `subtle` 为 BSD-3-Clause
- rustls 家族（`rustls-webpki`、`untrusted` — ISC；`rustls-pki-types` —
  MIT OR Apache-2.0）
- RSA/PEM 家族（`num-bigint-dig`、`num-bigint`、`pem`、`pkcs1`、`pkcs8`、
  `der`、`spki`、`signature`、`const-oid`、`oid-registry` 等）— MIT / Apache-2.0
- `nom` / `der-parser` / `yasna` / `rusticata-macros`（x509-parser 家族）
  — MIT / Apache-2.0
- serde_json 内部（`itoa`、`zmij`、`memchr`、`simdutf8`）— MIT 类
- proc-macro 家族（`syn`、`quote`、`proc-macro2`、`unicode-ident`、
  `thiserror`）— MIT OR Apache-2.0；`unicode-ident` 另含 Unicode-3.0
- `rand` 家族（`rand_core`、`rand_chacha`、`getrandom`、`ppv-lite86`）、
  `chrono` 家族（`iana-time-zone`）、`time` 家族（`deranged`、`powerfmt`、
  `time-core`、`time-macros`）— MIT OR Apache-2.0
- 平台条件编译（Linux 部署不参与）：`windows-*`、`windows-sys/targets`、
  `wasm-bindgen*`、`js-sys`、`bumpalo`、`wasi`（LLVM-exception）、
  `android_system_properties`、`core-foundation-sys`
- 其他：`foldhash`（Zlib）、`log`、`once_cell`、`cfg-if`、`scopeguard`、
  `smallvec`、`lazy_static`、`spin`、`slab`、`data-encoding`、`libm`、
  `zerocopy`（BSD-2-Clause OR Apache-2.0 OR MIT）、构建脚本辅助
  （`cc`、`shlex`、`version_check`、`autocfg`、`find-msvc-tools`）— 均 MIT 类

## 3. 全量清单（130 个 crate，按名排序；由 `cargo metadata` 生成）

| Crate | Version | License |
|---|---|---|
| `android_system_properties` | 0.1.7 | MIT OR Apache-2.0 |
| `asn1-rs` | 0.6.2 | MIT OR Apache-2.0 |
| `asn1-rs-derive` | 0.5.1 | MIT OR Apache-2.0 |
| `asn1-rs-impl` | 0.2.0 | MIT/Apache-2.0 |
| `autocfg` | 1.5.2 | Apache-2.0 OR MIT |
| `base64` | 0.22.1 | MIT OR Apache-2.0 |
| `base64ct` | 1.8.3 | Apache-2.0 OR MIT |
| `block-buffer` | 0.10.4 | MIT OR Apache-2.0 |
| `bumpalo` | 3.20.4 | MIT OR Apache-2.0 |
| `cc` | 1.14.0 | MIT OR Apache-2.0 |
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 |
| `chrono` | 0.4.46 | MIT OR Apache-2.0 |
| `const-oid` | 0.9.6 | Apache-2.0 OR MIT |
| `core-foundation-sys` | 0.8.7 | MIT OR Apache-2.0 |
| `core_detect` | 1.0.0 | MIT/Apache-2.0 |
| `cpufeatures` | 0.2.17 | MIT OR Apache-2.0 |
| `crypto-common` | 0.1.7 | MIT OR Apache-2.0 |
| `data-encoding` | 2.11.1 | MIT |
| `der` | 0.7.10 | Apache-2.0 OR MIT |
| `der-parser` | 9.0.0 | MIT/Apache-2.0 |
| `deranged` | 0.5.9 | MIT OR Apache-2.0 |
| `digest` | 0.10.7 | MIT OR Apache-2.0 |
| `displaydoc` | 0.2.7 | MIT OR Apache-2.0 |
| `encoding_rs` | 0.8.44 | (Apache-2.0 OR MIT) AND BSD-3-Clause |
| `equivalent` | 1.0.3 | Apache-2.0 OR MIT |
| `find-msvc-tools` | 0.1.18 | MIT OR Apache-2.0 |
| `foldhash` | 0.2.0 | Zlib |
| `futures-core` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-task` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-util` | 0.3.34 | MIT OR Apache-2.0 |
| `generic-array` | 0.14.7 | MIT |
| `getrandom` | 0.2.17 | MIT OR Apache-2.0 |
| `hashbrown` | 0.17.2 | MIT OR Apache-2.0 |
| `iana-time-zone` | 0.1.65 | MIT OR Apache-2.0 |
| `iana-time-zone-haiku` | 0.1.2 | MIT OR Apache-2.0 |
| `indexmap` | 2.15.0 | Apache-2.0 OR MIT |
| `itoa` | 1.0.19 | MIT OR Apache-2.0 |
| `js-sys` | 0.3.107 | MIT OR Apache-2.0 |
| `lazy_static` | 1.5.1 | MIT OR Apache-2.0 |
| `libc` | 0.2.191 | MIT OR Apache-2.0 |
| `libm` | 0.2.16 | MIT |
| `log` | 0.4.35 | MIT OR Apache-2.0 |
| `memchr` | 2.8.4 | Unlicense OR MIT |
| `minimal-lexical` | 0.2.1 | MIT/Apache-2.0 |
| `multiversion_no_op` | 1.0.0 | Apache-2.0 OR MIT |
| `nom` | 7.1.3 | MIT |
| `num-bigint` | 0.4.8 | MIT OR Apache-2.0 |
| `num-bigint-dig` | 0.8.6 | MIT/Apache-2.0 |
| `num-conv` | 0.2.2 | MIT OR Apache-2.0 |
| `num-integer` | 0.1.47 | MIT OR Apache-2.0 |
| `num-iter` | 0.1.46 | MIT OR Apache-2.0 |
| `num-traits` | 0.2.19 | MIT OR Apache-2.0 |
| `oid-registry` | 0.7.1 | MIT OR Apache-2.0 |
| `once_cell` | 1.21.4 | MIT OR Apache-2.0 |
| `pem` | 3.0.6 | MIT |
| `pem-rfc7468` | 0.7.0 | Apache-2.0 OR MIT |
| `pin-project-lite` | 0.2.19 | Apache-2.0 OR MIT |
| `pkcs1` | 0.7.5 | Apache-2.0 OR MIT |
| `pkcs8` | 0.10.2 | Apache-2.0 OR MIT |
| `powerfmt` | 0.2.1 | MIT OR Apache-2.0 |
| `ppv-lite86` | 0.2.21 | MIT OR Apache-2.0 |
| `proc-macro2` | 1.0.107 | MIT OR Apache-2.0 |
| `quote` | 1.0.47 | MIT OR Apache-2.0 |
| `rand` | 0.8.8 | MIT OR Apache-2.0 |
| `rand_chacha` | 0.3.1 | MIT OR Apache-2.0 |
| `rand_core` | 0.6.4 | MIT OR Apache-2.0 |
| `rcgen` | 0.13.2 | MIT OR Apache-2.0 |
| `ring` | 0.17.14 | Apache-2.0 AND ISC |
| `rsa` | 0.9.10 | MIT OR Apache-2.0 |
| `rusticata-macros` | 4.1.0 | MIT/Apache-2.0 |
| `rustls` | 0.23.49 | Apache-2.0 OR ISC OR MIT |
| `rustls-pemfile` | 2.2.0 | Apache-2.0 OR ISC OR MIT |
| `rustls-pki-types` | 1.16.0 | MIT OR Apache-2.0 |
| `rustls-webpki` | 0.103.17 | ISC |
| `rustversion` | 1.0.23 | MIT OR Apache-2.0 |
| `scopeguard` | 1.2.0 | MIT OR Apache-2.0 |
| `serde` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_core` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_derive` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_json` | 1.0.157 | MIT OR Apache-2.0 |
| `sha2` | 0.10.9 | MIT OR Apache-2.0 |
| `shlex` | 2.0.1 | MIT OR Apache-2.0 |
| `signature` | 2.2.0 | Apache-2.0 OR MIT |
| `simdutf8` | 0.1.5 | MIT OR Apache-2.0 |
| `slab` | 0.4.12 | MIT |
| `smallvec` | 1.16.6 | MIT OR Apache-2.0 |
| `spin` | 0.9.9 | MIT |
| `spki` | 0.7.3 | Apache-2.0 OR MIT |
| `subtle` | 2.6.1 | BSD-3-Clause |
| `syn` | 2.0.119 | MIT OR Apache-2.0 |
| `syn` | 3.0.10 | MIT OR Apache-2.0 |
| `synstructure` | 0.13.2 | MIT |
| `thiserror` | 1.0.69 | MIT OR Apache-2.0 |
| `thiserror-impl` | 1.0.69 | MIT OR Apache-2.0 |
| `time` | 0.3.55 | MIT OR Apache-2.0 |
| `time-core` | 0.1.9 | MIT OR Apache-2.0 |
| `time-macros` | 0.2.32 | MIT OR Apache-2.0 |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 |
| `unicode-ident` | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `untrusted` | 0.9.0 | ISC |
| `version_check` | 0.9.5 | MIT/Apache-2.0 |
| `wasi` | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wasm-bindgen` | 0.2.130 | MIT OR Apache-2.0 |
| `wasm-bindgen-macro` | 0.2.130 | MIT OR Apache-2.0 |
| `wasm-bindgen-macro-support` | 0.2.130 | MIT OR Apache-2.0 |
| `wasm-bindgen-shared` | 0.2.130 | MIT OR Apache-2.0 |
| `webpki-roots` | 0.26.11 | CDLA-Permissive-2.0 |
| `webpki-roots` | 1.0.12 | CDLA-Permissive-2.0 |
| `windows-core` | 0.62.2 | MIT OR Apache-2.0 |
| `windows-implement` | 0.60.2 | MIT OR Apache-2.0 |
| `windows-interface` | 0.59.3 | MIT OR Apache-2.0 |
| `windows-link` | 0.2.1 | MIT OR Apache-2.0 |
| `windows-result` | 0.4.1 | MIT OR Apache-2.0 |
| `windows-strings` | 0.5.1 | MIT OR Apache-2.0 |
| `windows-sys` | 0.52.0 | MIT OR Apache-2.0 |
| `windows-targets` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_aarch64_gnullvm` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_aarch64_msvc` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_i686_gnu` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_i686_gnullvm` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_i686_msvc` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_x86_64_gnu` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_x86_64_gnullvm` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_x86_64_msvc` | 0.52.6 | MIT OR Apache-2.0 |
| `x509-parser` | 0.16.0 | MIT OR Apache-2.0 |
| `yasna` | 0.5.2 | MIT OR Apache-2.0 |
| `zerocopy` | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zerocopy-derive` | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zeroize` | 1.9.2 | Apache-2.0 OR MIT |
| `zmij` | 1.0.23 | MIT |

## 4. 许可文本

- **MIT** — 与本项目 `LICENSE` 同一文本。
- **ISC**（`ring`、`rustls-webpki`、`untrusted`）：

  ```
  Permission to use, copy, modify, and/or distribute this software for any
  purpose with or without fee is hereby granted, provided that the above
  copyright notice and this permission notice appear in all copies.

  THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
  WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
  MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
  ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
  WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
  ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
  OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
  ```

- **Apache-2.0** — 全文见 <https://www.apache.org/licenses/LICENSE-2.0>
- **BSD-3-Clause**（`subtle`、`encoding_rs` 的组成部分）—
  <https://opensource.org/licenses/BSD-3-Clause>
- **BSD-2-Clause**（`zerocopy` 的可选分支）—
  <https://opensource.org/licenses/BSD-2-Clause>
- **CDLA-Permissive-2.0**（`webpki-roots`）— <https://cdla.dev/permissive-2-0/>
- **Unicode-3.0**（`unicode-ident`）— <https://spdx.org/licenses/Unicode-3.0.html>
- **Zlib**（`foldhash`）— <https://spdx.org/licenses/Zlib.html>
- **LLVM-exception**（`wasi`，仅 wasm 目标）—
  <https://spdx.org/licenses/LLVM-exception.html>

## 5. 兼容性说明

上述组件均为宽松许可（MIT / Apache-2.0 / ISC / BSD / Zlib /
CDLA-Permissive-2.0 / Unicode-3.0 / LLVM-exception），与本项目采用的
**MIT License**（见 `LICENSE`）完全兼容。与 C 原版不同（cJSON 源码
随 cmail 仓库内置），rustmail 的依赖不内置源码——构建时按
`Cargo.lock` 从 crates.io 拉取。

以二进制形式分发本项目的编译产物时，请一并保留本声明文件。
