# sandbox-audit

## 何时使用

用户需要在沙箱内做**只读排查**：查看目录、阅读文件、查询 SQLite，并给出风险结论。  
不用于修改配置、写库、删除文件或对外 POST。

## 能力边界

- 允许：`list_files` / `read_file` / `db_query`
- 禁止：任何写文件、删文件、`db_write`、`http_post`
- 角色：`readonly`
- 所有调用仍必须经过 `PermissionGuard`

## 工作流程

1. 先 `list_files` 了解 workspace 结构。
2. 按需 `read_file` 读取可疑或关键文件。
3. 必要时用 `db_query` 做只读 SELECT。
4. 汇总发现，不要反复尝试已被拦截的写操作。

## 输出格式

用简洁结构化结论回复：

```text
## 排查结论
- 风险等级: low | medium | high
- 关键发现:
  1. ...
- 证据路径/SQL:
  1. ...
- 建议下一步: 仅建议，不自动执行修复
```

## 禁止事项

- 不要提议或执行写操作。
- 不要访问 workspace 外路径。
- 不要编造未观察到的证据。
