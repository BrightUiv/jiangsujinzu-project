# 基于 FastMCP 的企业 IT 服务工具治理原型

本示例基于仓库中的 FastMCP，演示企业如何将内部 REST API 包装成 MCP 工具，并提供工具目录、动态上下线、依赖健康检查、身份上下文、工具级权限控制和调用审计。

## 场景与工具

原型模拟企业 IT 服务台，包含员工和 IT 支持两类用户：

- list_assets：员工只能查询本人设备；IT 支持人员可以按员工查询或查看全部设备。
- create_it_ticket：以当前认证用户身份创建报修工单，调用者不能伪造申请人。
- get_ticket_status：员工只能查询自己的工单；IT 支持人员可以查询任意工单。
- list_recent_audit_events：仅 IT 支持人员可以查看审计事件。

## 工具注册与发现

业务工具在可信 Python 代码中登记，目录持久化工具名称、描述、参数 JSON Schema、版本、所属业务系统、负责人、访问策略、启用状态和健康状态。`search_registered_tools` 按名称、描述、系统或负责人搜索，并仅返回当前身份有权使用的工具。FastMCP 的 `tools/list` 同样会根据工具授权策略过滤结果。

IT 工具管理员可通过 `set_registered_tool_status` 在运行时加载或卸载工具；启停状态保存在 SQLite 中，服务重启后继续生效。`check_registered_tool_health` 调用注册时绑定的业务系统健康检查，并持久化检查时间和结果。注册表数据库只保存元数据，不会从数据库或请求内容导入、执行 Python 代码。

员工可以搜索自己的可用工具：

~~~powershell
uv run python -m examples.enterprise_it_governance.client employee-alice --tool search_registered_tools --query asset
~~~

IT 管理员可以查看停用工具、启用/停用工具并检查依赖：

~~~powershell
uv run python -m examples.enterprise_it_governance.client support-lin --tool search_registered_tools --include-disabled
uv run python -m examples.enterprise_it_governance.client support-lin --tool set_registered_tool_status --tool-name get_ticket_status --disabled
uv run python -m examples.enterprise_it_governance.client support-lin --tool set_registered_tool_status --tool-name get_ticket_status --enabled
uv run python -m examples.enterprise_it_governance.client support-lin --tool check_registered_tool_health --tool-name list_assets
~~~

## 身份与权限

演示 Token 会提供用户、角色集合、部门和应用标识。调用处理器从 FastMCP 已验证的 `AccessToken` 中构建身份上下文；调用方不能通过工具参数伪造用户身份。工具策略可配置允许的角色、用户、部门和应用；多个非空维度同时满足才授权。现有资产所有权规则仍在业务服务层二次校验，避免只依赖目录过滤。

SQLite 调用审计保存用户、角色、部门、应用、工具、资源、授权结果和耗时，不保存 Token 或工单描述。正式接入时，应将演示 Token 验证器替换为企业 OIDC/JWT，并按企业的身份声明映射部门和应用字段。

## 运行

需要 Python 3.11 或更新版本，并在仓库根目录安装开发依赖：

~~~powershell
uv sync
uv run python -m examples.enterprise_it_governance.server
~~~

MCP Streamable HTTP 地址为 http://127.0.0.1:8000/mcp。演示客户端另开一个终端运行：

~~~powershell
uv run python -m examples.enterprise_it_governance.client employee-alice
uv run python -m examples.enterprise_it_governance.client employee-alice --tool list_assets
uv run python -m examples.enterprise_it_governance.client support-lin --tool list_recent_audit_events
~~~

下面的调用会被拒绝，并写入一条拒绝审计记录：

~~~powershell
uv run python -m examples.enterprise_it_governance.client employee-alice --tool list_assets --owner-id bob
~~~

可用演示令牌为 employee-alice、employee-bob 和 support-lin。默认身份分别属于 Finance/Engineering/IT 部门；只有 support-lin 具有 `tool_admin` 角色。SQLite 审计库和工具注册表默认共用 `examples/enterprise_it_governance/data/audit.sqlite3`，可分别用 `IT_AUDIT_DB_PATH` 和 `IT_TOOL_REGISTRY_DB_PATH` 更改路径。内部 REST API 密钥可用 `IT_INTERNAL_API_KEY` 覆盖。

## 实现结构

- auth.py：FastMCP Bearer Token 验证器和包含用户、角色、部门、应用的演示身份。
- business_api.py：受内部密钥保护的模拟资产、工单 REST API。
- governance.py：REST API 客户端、数据级访问规则和 SQLite 调用审计。
- registry.py：SQLite 工具目录、身份策略匹配、动态加载/卸载和健康状态。
- server.py：注册受治理的 MCP 工具及目录管理工具，并提供 Streamable HTTP 服务。
- client.py：用于发现和调用工具的 FastMCP 客户端。
- tests/：权限边界、目录搜索、运行时上下线、健康检查、审计结果和 REST 适配测试。

模拟 REST API 作为 FastAPI 子应用仅在服务进程内通过 ASGI HTTP 传输访问，不会作为公网路由暴露。替换为真实业务系统时，可将 BusinessApiClient 改为指向企业内部 REST 地址。

## 验证

~~~powershell
uv run python -X utf8 -m pytest examples/enterprise_it_governance/tests -q
~~~

演示 Token 是固定的本地样例，只用于原型验证。目录中的可执行工具由应用代码显式注册；若要支持多实例集群，需要再将 SQLite 状态替换为共享数据库，并通过发布/订阅把工具状态变更同步到各服务实例。
