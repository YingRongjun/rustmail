# rustmail — Rust 实现的 Linux 电子邮件服务器（cmail 的完整移植）

`rustmail` 是 [cmail](../cmail)（纯 C 邮件服务器）的 **Rust 移植**：同样的
**SMTP**、**POP3**、**IMAP4rev1** 三种协议，同样的 **Maildir++** 存储布局、
同样的 `config.json`、同样的出站直投 relay / 灰名单 / 决策模型垃圾分类 /
软删除留痕，以及同样的 **Web 管理台**（配置参数、用户管理、服务控制、
诊断）。线上行为与 cmail 保持一致——协议字符串（`ESMTP cmail ready`、
`IMPLEMENTATION cmail`、`Received: … (cmail)` 等）都按原样保留，cmail 的
Python 端到端测试套件原样通过。

```
外部 MTA ──SMTP:25──▶ ┌────────────────────────────┐
                      │ rustmaild (systemd user)   │
客户端 ◀─IMAPS:993──  │  thread-per-connection     │──▶ Maildir++ 存储
客户端 ◀─POP3S:995── │  灰名单 / 决策模型 / DKIM   │    data/users/<user>/
客户端 ──SMTPS:465──▶ │  TLS(rustls)               │      new/ cur/ tmp/
                      └────────────────────────────┘
                             ▲ systemctl --user
                      ┌──────┴───────────────┐
                      │ rustmailweb (:8090)  │  Web 管理台(HTTPS)
                      └──────────────────────┘
```

与 C 原版的对应关系：

| cmail (C/Go)      | rustmail (Rust)   | 说明 |
|-------------------|-------------------|------|
| `cmaild`          | `rustmaild`       | fork-per-connection → thread-per-connection |
| `cmailctl`        | `rustmailctl`     | 子命令一一对应，另有 `gencert`（替代 gen_cert.sh） |
| `cmailweb` (Go)   | `rustmailweb`     | 手写 HTTP/1.1 + 模板渲染，页面/CSRF/会话逐字段对应 |
| OpenSSL 3         | rustls (ring)     | 隐式 TLS + STARTTLS；证书生成用 rcgen（RSA-2048） |
| cJSON             | serde_json        | config.json 键序/原样保留语义一致 |
| iconv             | encoding_rs       | spamtext 的字符集转换 |
| 手写 SHA-256/RSA  | ring + rsa        | DKIM rsa-sha256 relaxed/relaxed |
| `scripts/gen_cert.sh` | `rustmailctl gencert` | 自签名证书（CN=主机名，SAN 覆盖域名） |

## 功能总览

与 cmail 相同（细节见其 README）：SMTP/POP3/IMAP4rev1 全命令与错误路径、
LITERAL+、UIDPLUS、UID EXPUNGE、modified UTF-7 中文文件夹、RFC 6154
特殊文件夹、DKIM 签名、出站直投 relay（MX 解析/退避重试/自动退信）、
灰名单（严格三元组）、决策模型垃圾分类（OpenAI 兼容 / Jev 兼容两种协议、
fail-open）、认证失败限速、邮箱配额、单封邮件上限、软删除留痕
（`.retention/`）、TLS 证书自动化（管理台改域名自动重签）。

端口策略同 cmail：**客户端端口 TLS-only**（465/995/993，填 0 即关闭）；
25 仅为 MX 收信开放（机会式 STARTTLS）；明文 POP3/IMAP 端口禁止非 0，
守护进程检测到非 0 直接拒绝启动。

## 快速开始

依赖：Rust 工具链（rustc/cargo，1.75+；rj103 上为 1.100）、Python 3
（仅测试）。**不需要 OpenSSL**（rustls 纯 Rust 实现）。

```bash
# 1. 构建（生成 rustmaild + rustmailctl + rustmailweb + spamtext_harness）
cargo build --release
cp target/release/rustmaild target/release/rustmailctl \
   target/release/rustmailweb .

# 2. 自检与用户
./rustmailctl selftest
./rustmailctl -c config.json adduser alice secret1

# 3. TLS 证书（自签名；生产建议 CA 签发）
./rustmailctl gencert certs "$(hostname)"

# 4. 特权端口绑定授权（非 root 用户，每次重build后重跑）
bash scripts/grant_bind.sh

# 5. systemd user 服务
mkdir -p ~/.config/systemd/user
cp systemd/rustmail.service     ~/.config/systemd/user/
cp systemd/rustmail-web.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now rustmail rustmail-web
loginctl enable-linger               # 开机自启的前提

# 6. 验证
ss -tln | grep -E ':(465|995|993|8090) '
journalctl --user -u rustmail -f
```

一键部署到 rj103（构建 + 服务 + 全部测试套件）：

```bash
scripts/deploy.sh            # = scripts/deploy.sh rj103 rustmail
```

## Web 管理台

`rustmailweb` 运行在 `:8090`，默认 HTTPS（复用邮件证书，缺失时回落 HTTP
并告警）。页面与 cmail 的 Go 版一一对应：配置参数（基本 / 端口与 TLS /
安全防护 / 决策模型四个标签页，保存时询问是否重启）、用户管理、诊断
（selftest / journal / 端口指示灯）、TLS 证书管理弹窗、域名解析设置
指南、灰名单帮助、保存确认对话框、CSRF 防护、随机凭据登录
（`rustmailctl webadmin` 生成，仅显示一次）。

## 配置（config.json）

与 cmail 完全同构（所有键可省略；`hostname` 留空自动派生为
`mail.<domain>`；`max_mail_size`/`mailbox_quota` 支持 `5G`/`512M`/字节
等写法并原样保留），**仅多一个键**：`web_session_secret` —— 管理台
会话令牌的独立随机签名密钥，由 `rustmailctl webadmin` 生成，与口令
哈希分离（配置泄露或口令被猜中都推不出令牌）；为空时登录拒绝签发
会话并提示重跑 webadmin。见仓库根部的 `config.json` 与 cmail README。

## 工程结构

```
src/                    Rust 实现（lib + 4 个 bin）
  lib.rs                 模块声明
  config.rs util.rs log.rs     配置/工具/日志（对应 config.c util.c log.c）
  auth.rs authfail.rs greylist.rs  用户库/限速/灰名单
  maildir.rs mime.rs     Maildir++ 存储 / MIME 解析
  tls.rs proto.rs        rustls 封装 / 连接 I/O 抽象（RBuf 替代）
  dns.rs dkim.rs         MX 解析 / DKIM 签名与密钥生成
  smtp.rs pop3.rs imap.rs      三协议服务器
  outbound.rs            出站直投 relay（队列/重试/退信）
  spamtext.rs spam.rs    决策模型文本提取 / API 客户端
  webui.rs               Web 管理台（HTTP + 页面渲染）
  bin/rustmaild.rs       守护进程（监听/连接管理/outbound runner）
  bin/rustmailctl.rs     管理工具
  bin/rustmailweb.rs     Web 管理台入口
  bin/spamtext_harness.rs  test_spamtext.py 用的提取测试 harness
systemd/                 systemd user 单元（rustmail / rustmail-web）
scripts/                 deploy.sh / grant_bind.sh
tests/                   cmail 的端到端测试套件（名称适配后原样运行）
```

## 测试

`tests/` 即 cmail 的测试套件（`test_suite.py` 全协议、`stdlib_clients.py`
Python 标准库客户端交叉验证、`test_tls.py`、`test_webui.py`、
`test_hardening.py`、`test_greylist.py`、`test_quota*.py`、
`test_dkim_verify.py`、`test_relay_regress.py`、`test_spamtext.py`
（harness 改为 cargo 构建）、`test_spam_filter.sh`（决策模型端到端，
Go mock API）、`verify_tabs.py`、`verify_config_ui.sh`、`stress_1000.py`
等）。`scripts/deploy.sh` 在 rj103 上依次运行它们。

```bash
python3 tests/test_suite.py 127.0.0.1 465 995 993 tls   # 全协议套件
python3 tests/test_webui.py 127.0.0.1:8090 995 tls tls  # 管理台
```

## 已知限制

与 cmail 相同：自签名证书仅适合实验；密码哈希为单轮盐化 SHA-256；
配额按用户全部文件夹总字节数计算；不支持 IDLE 推送（NOOP 携带
EXISTS/RECENT/EXPUNGE 更新兜底）、CONDSTORE/QRESYNC；深层嵌套 MIME
解析有限（message/rfc822 一层）；用户名限 `[a-z0-9._-]`；出站直投
relay 为机会式 TLS（不校验对端证书，MTA 惯例——tls.rs 的
`client_webpki()` 可随时换成全链校验）。

Rust 移植特有的两点：

- `rustls` 的 ring provider 不支持后量子 KX（cmail 的 OpenSSL 3 默认
  也没有启用），TLS 1.2/1.3 行为一致；
- 连接为线程而非 fork 进程：`authfail`/`greylist`/`uidlist` 等共享状态
  仍走文件锁，跨实例语义与 C 版一致。

## 开源协议

MIT License（见 `LICENSE`，同 cmail）。第三方组件全部经 crates.io
引入（源码不内置）：rustls、ring、rcgen、x509-parser、asn1-rs、rsa、
encoding_rs、serde_json、chrono、libc、base64、rand、time 等，连同
传递依赖共 130 个 crate——均为宽松许可（MIT / Apache-2.0 / ISC / BSD /
Zlib / CDLA-Permissive-2.0），逐项清单见 `THIRD-PARTY-NOTICES.md`。