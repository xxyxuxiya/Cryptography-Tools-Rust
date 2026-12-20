# Cryptography-Tools-Rust

基于 **GPUI** 桌面界面、**纯 Rust 密码学库（RustCrypto 生态）** 的密码学工具。
功能与 `Cryptography-Tools`（OpenSSL 版）保持一致，但不依赖 OpenSSL / C 库，全部算法由 Rust 实现。

## 功能

- 自定义无边框窗口：拖动、最小化 / 最大化 / 关闭按钮，初始尺寸为当前显示器分辨率的 60%（Linux 为 80% 以补偿分数缩放）
- 深色 / 浅色主题切换（太阳 / 月亮图标）
- 左侧可折叠菜单：摘要算法、对称密钥算法、非对称密钥算法、证书工具
- **摘要算法**：MD5 / SHA-1 / SHA-256 / SHA-384 / SHA-512 / SM3
- **对称加解密**
  - AES：支持 `ECB / CBC / CTR / GCM`，密钥 16/24/32 字节，IV / AAD 随工作模式自动启用或置灰
  - 国密 SM4：支持 `ECB / CBC / CTR`，密钥 16 字节，IV 随工作模式启用或置灰
  - 补位算法：`PKCS7 / PKCS5 / ZerosPadding / NoPadding / ISO9797-m2`（仅 ECB / CBC 可用）
  - 明文 / 密文数据格式：`ASCII / Hex / Base64`，支持实时校验、格式切换时自动编码转换
- **MAC 计算**：HMAC（MD5 / SHA-1 / SHA-256 / SHA-384 / SHA-512 / SM3）、CMAC（AES-128/192/256、SM4）
- **密钥派生**：PBKDF2、HKDF、Scrypt（支持选择摘要算法与参数）
- **RSA**
  - 加密解密：PKCS#1 v1.5、OAEP-SHA256
  - 签名验签：PKCS#1 v1.5、PSS（盐长度等于摘要长度），支持原文或预摘要输入
  - 密钥生成与格式转换：公钥 PEM / DER Base64 / DER Hex；私钥 PKCS#1 / PKCS#8 的 PEM / DER Base64 / DER Hex
- **ECC**
  - 曲线：P-256 / P-384 / P-521 / secp256k1
  - ECIES 加密解密：`HKDF-SHA256 + AES-256-GCM`、Java BC 默认 ECIES（X9.63 KDF + HMAC-SHA1）
  - ECDSA 签名验签：支持任意所选摘要、原文 / 预摘要、ASN.1 DER / 定长 r||s 签名格式
- **国密 SM2**：密钥对生成、签名验签（默认用户标识 `1234567812345678`）、加解密（DER 编码 SM2Ciphertext）、ASN.1 DER / r||s 转换
- **密钥交换**：ECDH（P-256/P-384/P-521/secp256k1）、X25519，密钥为 PKCS#8 / SPKI PEM
- **CSR 生产**：生成 PKCS#10 CSR 与私钥（PEM），参考 myssl 表单
  - 证书类型：SSL 证书 / 代码签名证书
  - Subject：CN / O / OU / S（ST）/ L / C（ISO 2 位码）/ E（emailAddress）
  - 密钥算法：RSA（2048/3072/4096）、ECDSA（P-256/P-384/P-521）、SM2
  - 签名哈希：SHA-256 / SHA-384 / SHA-512 / SHA-1（SM2 固定 SM3）
  - 备用名称 SAN（逗号分隔，支持域名 / IP / 邮箱）、私钥密码（留空不加密，非空输出 PBES2 加密 PKCS#8）
- **证书解析 / CSR 解析**：支持 PEM 格式文件（系统文件选择对话框，自动识别 PEM / DER / Base64 / Hex）、PEM 字符串、DER Base64、DER Hex
  - 证书解析：版本、序列号、签名算法、Subject、Issuer、有效期、公钥（算法与 PEM）、扩展（Basic Constraints / Key Usage / EKU / SAN / SKI / AKI / AIA）、SHA-256 / SHA-1 / MD5 指纹、自签名校验
  - CSR 解析：Subject、公钥、扩展请求（SAN 等）、签名算法与签名校验、指纹
  - 界面为左侧大型输入框 + 右侧大型只读结果文本框，结果按 `【概览】/【主体】/【公钥】/【扩展】/【指纹】/【签名】` 等分节展示，证书没有的属性（如 CSR 的 Issuer、有效期）不展示
- **证书链下载**：输入域名通过 TLS 握手获取服务器证书链，按 root → 中间证书 → 叶子证书顺序排序；支持分 sheet 查看每张证书详情；可导出整合 PEM 或勾选“分文件打包”导出 ZIP（每张证书一个 PEM 文件）
  - 为了查看过期 / 自签名等证书，获取阶段不校验证书有效性，仅提取证书链
  - 服务端通常不下发根证书，此时最左为链顶中间 CA；若服务端下发了自签根证书则标记为 `Root` 并排在最左
- 多行文本框自动折行显示（不向内容插入换行符）、鼠标拖选与双击全选
- 应用图标：窗口标题栏左上角显示盾牌图标；Windows exe / 任务栏图标由 `assets/icon.ico` 通过 `build.rs` 嵌入资源 ID 1；Linux 设置 `app_id` 与 X11 窗口图标（`assets/icon.png`），GNOME 桌面图标通过同名 `.desktop` 文件匹配

## 纯 Rust 依赖一览

| 能力 | 使用的 Rust crate |
| --- | --- |
| 分组密码 | `aes`、`sm4`、`cipher` |
| 工作模式 | `cbc`、`ctr`（ECB 直接基于 `cipher` 块加密接口）、`aes-gcm` |
| 摘要 | `md-5`、`sha1`、`sha2`、`sm3`、`digest` |
| MAC | `hmac`、`cmac` |
| KDF | `pbkdf2`、`hkdf`、`scrypt` |
| RSA | `rsa`（PKCS#1 v1.5 / PSS / OAEP） |
| 椭圆曲线 / ECDSA / ECDH | `p256`、`p384`、`p521`、`k256`、`ecdsa`、`elliptic-curve` |
| SM2 | `sm2` |
| X25519 | `x25519-dalek` |
| 编码 / 密钥格式 | `base64`、`pkcs8`、`pkcs1`、`spki`、`der`、`x509-cert`（PKCS#10 / X.509） |
| 证书链下载 | `rustls`（ring provider，TLS 握手获取证书链）、`zip`（ZIP 打包） |
| 图标 | `image`（加载 `assets/icon.png` 作为窗口图标） |
| 其他 | `getrandom`、`subtle` |

## 项目结构

```
Cryptography-Tools-Rust/
├── Cargo.toml                 # gpui 0.3.0 / gpui_platform 0.3.0 + RustCrypto 纯 Rust 密码学库
├── build.rs                   # 编译并嵌入 Windows 图标资源（embed-resource）
├── assets/
│   ├── icon.svg               # 界面内品牌图标 / 标题栏左上角图标
│   ├── icon.png               # 256×256 应用图标（Linux / X11 窗口图标与桌面图标源）
│   ├── icon.ico               # 多尺寸 exe 图标（16/32/48/64/128/256）
│   └── icon.rc                # Windows 资源脚本（图标资源 ID 1）
├── .cargo/config.toml         # 本机配置（已忽略，不入库）：Linux 字体/链接库环境
├── src/
│   ├── main.rs                # 入口：模块声明并启动 UI
│   ├── crypto/
│   │   ├── mod.rs             # 密码学模块入口与后端描述
│   │   ├── block.rs           # 分组密码公共工具：补位、模式封装、Hex 编解码
│   │   ├── aes.rs             # AES 加解密工具类（含单元测试）
│   │   ├── sm4.rs             # SM4 加解密工具类（含单元测试）
│   │   ├── digest.rs          # 摘要算法
│   │   ├── hmac.rs            # HMAC
│   │   ├── cmac.rs            # CMAC（AES / SM4）
│   │   ├── kdf.rs             # PBKDF2 / HKDF / Scrypt
│   │   ├── keypair.rs         # PEM 密钥对结构
│   │   ├── signature.rs       # ASN.1 DER 与定长 r||s 签名转换
│   │   ├── rsa.rs             # RSA 密钥生成、签名验签、加解密与格式转换
│   │   ├── ecc.rs             # ECC 密钥生成、ECDSA 签名验签
│   │   ├── ecies.rs           # ECIES（HKDF+AES-GCM / Java BC）
│   │   ├── dh.rs              # ECDH / X25519 密钥交换
│   │   ├── csr.rs             # CSR（PKCS#10）生成与私钥加密
│   │   ├── cert.rs            # 证书 / CSR 解析、指纹与签名校验
│   │   ├── cert_chain.rs      # 证书链 TLS 获取、链排序与 PEM / ZIP 导出
│   │   └── sm2.rs             # 国密 SM2 密钥、签名、加解密
│   └── ui/
│       ├── mod.rs             # GPUI 窗口、侧边栏菜单、主题与工作区切换
│       ├── symmetric.rs       # AES / SM4 共用工作页面与输入控件
│       ├── symmetric/view.rs
│       ├── digest.rs          # 摘要页面
│       ├── mac.rs             # MAC 页面
│       ├── kdf.rs             # 密钥派生页面
│       ├── csr.rs             # CSR 生产页面
│       ├── cert_parse.rs      # 证书解析 / CSR 解析页面
│       ├── cert_chain.rs      # 证书链下载页面
│       ├── format.rs          # ASCII / Hex / Base64 数据格式（base64 crate）
│       ├── input/             # 多行文本输入控件
│       │   ├── mod.rs         # 输入状态与输入框元素
│       │   └── handler.rs     # UTF-16 输入事件处理
│       ├── input_target.rs
│       ├── input_view.rs
│       ├── asymmetric/        # RSA / ECC / SM2 / 密钥交换页面
│       │   ├── rsa/           # encrypt.rs / sign.rs
│       │   ├── ecc/           # encrypt.rs / sign.rs
│       │   ├── sm2/           # encrypt.rs / sign.rs
│       │   ├── key_exchange.rs
│       │   └── widgets.rs
│       └── platform/          # Windows / Linux 标题栏与初始窗口尺寸
```

## 环境要求

- Rust stable（edition 2024）
- Linux 下（本机开发环境）需要：
  - `RUST_FONTCONFIG_DLOPEN=1`（未安装 fontconfig 开发包时改用运行时 dlopen）
  - 为 `libxcb` / `libxkbcommon` 提供无版本号符号链接（见 `.cargo/config.toml` 与 `.cargo/syslibs/`）
- Windows 下嵌入图标需要 MSVC 工具链与 `rc.exe`

## 构建、测试与运行

```bash
cargo build
cargo test
cargo clippy --all-targets
cargo run
```

界面默认页显示的密码学后端为 `Crypto Backend: RustCrypto (pure Rust)`。

Linux（GNOME / Wayland）桌面图标：应用以 `app_id = "cryptography-tools-rust"` 运行；将 `assets/icon.png` 按尺寸安装到 `~/.local/share/icons/hicolor/<size>x<size>/apps/cryptography-tools-rust.png`，并创建 `~/.local/share/applications/cryptography-tools-rust.desktop`（`Icon=cryptography-tools-rust`、`StartupWMClass=cryptography-tools-rust`）即可在任务栏 / 应用菜单显示图标。

## 贡献与 PR 流程

- `main` 分支保持可发布状态，功能开发 / 修复请在独立分支进行，通过 Pull Request 提交
- 提交 PR 前请确认 `cargo test` 与 `cargo clippy --all-targets` 通过
- PR 由维护者审核并合并，请勿直接向 `main` 推送

## 与 OpenSSL 版的行为对齐说明

- 密钥编码：私钥默认导出 PKCS#8 PEM，公钥导出 SPKI PEM，与 `openssl` 输出格式兼容。
- AES / SM4 的 ECB / CBC / CTR / GCM 结果与 OpenSSL 一致（含 SM4-CTR 128 位大端计数器）。
- RSA 签名/加密填充、PSS 盐长度（= 摘要长度）、OAEP-SHA256（MGF1-SHA256）与 OpenSSL 一致。
- SM2 签名使用默认用户标识 `1234567812345678`；密文采用 ASN.1 DER 编码的 `SM2Ciphertext`（C1x、C1y、C3、C2），与 OpenSSL 4.1.1 / 3.x 输出布局一致。SM2 CSR 同样使用该默认用户标识，OpenSSL 3.5 `openssl req -verify` 需显式传入 `-vfyopt distid:1234567812345678` 校验。
- Scrypt 在 `maxmem = 0` 时使用与 OpenSSL 相同的 32 MiB 默认内存上限，并按 `128 * r * (N + p + 2)` 校验内存需求。
- Base64 输出为标准单行 Base64，不做自动换行，与 OpenSSL `encode_block` 行为一致。

## 开源协议

本项目基于 [Apache License 2.0](LICENSE) 开源。
