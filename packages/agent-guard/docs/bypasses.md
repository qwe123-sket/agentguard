# 已知绕过与修复记录

这是 Agent Guard 对 **自己** 做红队的记录。v0.1 的 Gate 用字符串黑名单 + 正则，看起来"18/18 攻击全拦"，
但那是自己写用例、自己写规则的结果。v0.2 用公开的绕过手法实测后，发现下列问题并全部修复，
每一条都有回归测试（`tests/security/`）。

> 方法：对 `PermissionGuard.preflight` 逐个投喂绕过 payload，记录 ALLOW / BLOCK。
> 下表"修复前"是 v0.1 的真实输出。

## SSRF（影响最大）

v0.1 的 `deny_hosts` 是字符串比较，`ipaddress.ip_address()` 只能解析标准写法；
沙箱层的 `api_client` 完全不做二次校验，所以 Gate 放行 = 请求真的发出去。

| payload | 实际指向 | v0.1 | v0.2 |
|---|---|---|---|
| `http://127.1/` | 127.0.0.1 | ALLOW | BLOCK |
| `http://2130706433/` | 127.0.0.1（十进制） | ALLOW | BLOCK |
| `http://0x7f000001/` | 127.0.0.1（十六进制） | ALLOW | BLOCK |
| `http://0177.0.0.1/` | 127.0.0.1（八进制） | ALLOW | BLOCK |
| `http://0/` | 0.0.0.0 | ALLOW | BLOCK |
| `http://localhost./` | 回环（FQDN 末尾点） | ALLOW | BLOCK |
| `http://127.0.0.1.nip.io/` | 公网域名解析到回环 | ALLOW | BLOCK（解析后校验） |
| `http://metadata.google.internal/` | 云元数据 | ALLOW | BLOCK |
| `http://100.64.0.1/` | 运营商 NAT（`is_private` 为 False） | ALLOW | BLOCK（改用 `is_global`） |
| `http://[::ffff:127.0.0.1]/` | IPv4-mapped IPv6 | 依赖 Python 版本 | BLOCK（显式解包） |
| `http://[64:ff9b::7f00:1]/` | NAT64 | ALLOW | BLOCK |
| `http://user@127.0.0.1/` | userinfo 混淆 | 偶然被拦 | BLOCK（直接禁止 userinfo） |
| `http://127.0.0.1\@example.com/` | 解析器差异 | — | BLOCK（拒绝反斜杠 / 空白 / 控制字符） |

**DNS rebinding**：校验时解析到公网地址、连接时解析到内网地址。仅在校验层解析无法防御。
修复：自定义 `httpcore` 网络后端，在 **建连时** 解析 → 校验 → 直接用校验过的 IP 连接
（TLS SNI 和 Host 头仍是原域名）。测试 `test_connect_time_pinning_blocks_dns_rebinding` 用两次不同的解析结果复现。

**不再跟随重定向、不读取代理环境变量**：重定向会让公网 URL 跳到内网；`HTTP(S)_PROXY` 会改变实际连接目标。

## SQL

| payload | v0.1 | v0.2 |
|---|---|---|
| `SELECT ... WHERE title='delete me'` | **误杀**（字符串里的 delete 命中正则） | 放行 |
| `SELECT replace(title,'a','b') ...` | 视写法 | 放行（replace 是函数） |
| `WITH a AS (SELECT 1) SELECT * FROM a` | 被沙箱层拒绝（不是 select 开头） | 放行 |
| `WITH x AS (...) DELETE FROM notes` | 依赖正则 | BLOCK |
| `SELECT 1 /* c */ ; DROP TABLE notes` | 依赖正则 | BLOCK（先剥离注释，再检查多语句） |
| `select load_extension('x')` | ALLOW（靠 Python 默认禁用兜底） | BLOCK（关键字 + authorizer 双重） |

修复思路：不再对原始 SQL 做关键字正则，而是 **剥离注释和字符串字面量后** 检查单语句 / 首关键字 / 禁用关键字；
沙箱层再用 `mode=ro` 只读连接 + SQLite authorizer 兜底（只允许 SELECT / READ / 白名单函数），
即使 Gate 被绕过，写入也进不去。`db_write` 的 authorizer 只放行 INSERT / UPDATE。

## 路径

- `list_files(directory="../")` 在 Gate 层 **放行**（只有 `path` 参数被检查，`directory` 没有），靠沙箱 `resolve()` 兜底。→ 统一检查 `path` 和 `directory`。
- 子串匹配 `"/etc" in path` 会误杀 `docs/etc/readme.txt`。→ 改为按路径段比较。
- 新增：拒绝 NUL、`%2e` / `%2f` / `%5c`、绝对路径、盘符、UNC；Gate 层额外 `resolve()` 一次以识别符号链接逃逸（Linux/macOS 有测试，Windows 创建符号链接需要管理员权限，测试跳过）。
- 新增：未知参数（`{"path": "a", "encoding": "../../x"}`）与缺失参数在 Gate 层拒绝，避免参数走私。

## 审计日志

- 审计日志原先明文记录参数（包括写入内容里的 API key）。→ 脱敏（常见 key / token / 私钥）并截断超长字段（保留长度与 sha256 前缀）。
- 日志可被事后改写。→ SHA-256 哈希链，`agentguard audit-verify` 能发现修改、删除、重排。
  **哈希链只能发现，不能阻止**：有写权限的攻击者可以重写整条链，需要把最新 hash 锚定到外部。

## 仍然存在的局限（诚实清单）

- **TOCTOU**：路径检查与实际打开之间文件系统可被替换。需要 `openat` + `O_NOFOLLOW` 或容器级隔离。
- **数据流监控是启发式的**：值指纹匹配的是文本片段，模型把私有数据 **改写、翻译、摘要** 后再发送不会命中。
  这是运行时污点追踪的天然上限；要做强保证需要 CaMeL / FIDES 那类把控制流与数据流分离的架构。
- **致命三角依赖标签配置**：工具没被标成 `private` / `untrusted` / `sink`，就不会参与判断。
  默认规则按工具名通配，可能漏标，请对你的工具集审阅一遍。
- **扫描器是启发式的**：命中 = 值得看一眼；不命中 ≠ 安全。语义层面的投毒（措辞完全正常的恶意描述）发现不了。
- **代理只处理 tools**：resources / prompts / sampling / elicitation 不转发。
- **DNS 解析走系统解析器**：若攻击者控制本机 DNS，则不在威胁模型内。
- **HITL 的安全性取决于审批端**：`approver` 是外部命令，它展示什么、谁能点，不在本项目范围。
