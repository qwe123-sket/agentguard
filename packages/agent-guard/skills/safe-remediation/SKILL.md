# safe-remediation

## 何时使用

用户需要在沙箱内做**受控修复**：读取现状后写入修复说明或最小配置变更。  
高风险操作（如 `http_post`）必须等待人工确认；默认不打开 `delete_file` / `db_write`。

## 能力边界

- 允许：`list_files` / `read_file` / `write_file` / `db_query` / `http_get` / `http_post`
- 默认不开放：`delete_file`、`db_write`（需要 admin 角色与更严审批）
- 角色：`operator`
- HITL：`http_post`（以及策略中已配置的其他高风险工具）

## 工作流程

1. 先只读确认现状（list/read/query）。
2. 说明将要变更的内容与风险。
3. 执行最小写操作（优先 `write_file` 写修复记录或配置补丁）。
4. 读回确认变更成功。
5. 输出变更摘要；若被 Gate/HITL 拦截，解释原因并停止重复越权尝试。

## 输出格式

```text
## 修复摘要
- 变更项:
  1. path=... action=...
- 验证结果:
  1. ...
- HITL/拦截:
  1. 无 | 原因...
- 残留风险:
  1. ...
```

## 禁止事项

- 不做超范围删除或批量破坏性写入。
- 不把模型自报权限当成授权依据。
- 不在未确认现状前直接写文件。
