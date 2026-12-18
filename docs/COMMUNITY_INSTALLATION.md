# Community 安装与运行说明

本页补充根目录 [README](../README.md) 的全新本地安装流程。
安装入口只启动 Community，不依赖未随源码包提供的私有启动脚本。

> 远程服务器上的快速安装仍是 loopback-only：命令在服务器执行，API 和开发前端监听
> 服务器自己的 `127.0.0.1`，使用者通过 SSH 隧道访问。本页不会把开发服务器改成公网
> 服务，也不把这条流程表述为生产、高可用或开机自启部署。

## 前置检查

确认 Python、Node.js、npm 与 Docker Compose v2 可用。
数据库初始化使用后端锁定依赖中的 psycopg 驱动，无需安装 PowerShell 或 PostgreSQL 客户端。Python 支持 3.11–3.14；首次配置读取权威版本范围并检查解释器。
`backend/requirements.lock` 是带 hash 的锁定依赖，包含开发验证依赖，首次下载可能较大。
前端使用 `npm ci`；不要为解决安装失败删除锁文件或关闭 hash 校验。

生成配置前运行：

```bash
python3 --version
node --version
npm --version
docker --version
docker compose version
docker info >/dev/null
```

在 Ubuntu 24.04 中，Docker Engine 与 Compose v2 可能是分离的软件包。如果 Docker
已经可用，但 `docker compose version` 提示 `compose` 未知，可安装发行版包：

```bash
sudo apt-get update
sudo apt-get install docker-compose-v2
```

使用 Docker 官方仓库或其他 Linux 发行版时应遵循对应仓库的 Compose v2 安装方式；
不得为绕过检查静默改用旧版 `docker-compose` v1。当前用户还必须能成功运行
`docker info`；调整 Docker 组成员关系后通常需要重新登录。

## 获取并固定源码

从 GitHub 快速获取当前默认分支：

```bash
git clone -c core.autocrlf=false --depth 1 https://github.com/TRUTHWARD/TRUTHWARD.git
cd TRUTHWARD
git rev-parse HEAD
```

`core.autocrlf=false` 仅作用于此仓库。Windows 自动换行转换会改变编号 SQL 的字节，导致迁移校验失败。若遇到该问题，请在新目录按以上命令重新获取源码，勿修改校验清单。

默认分支适合评估，不是不可变发布身份。长期或可审计安装应使用已发布且签名的
Community tag，或下载正式源码归档并校验发布的 SHA-256；记录 commit、归档 hash 和
安装日期。无论使用 clone 还是归档，都必须保留 README 指定的完整源码目录。

## 配置与目录

- `community.env.example` 是无凭据模板；`scripts/community.py configure` 生成 `.env`。
- `DEPLOYMENT_PROFILE=oss`、`AUTO_CREATE_TABLES=false` 是安装入口的强制要求。
- `DATABASE_URL` 指向独立 PostgreSQL；默认数据库名为 `truthward_community`。
- `QUEUE_MODE=inline` 是单实例安装路径，不需要另起 worker；需求库 Pipeline 在 HTTP
  返回 `202` 和运行 ID 后由同一 API 进程继续执行。进程重启可能中断运行，适合本地评估。
- `COMMUNITY_SKILL_MANIFEST_DIR` 默认 `community-skills`；不得放入不可信代码。
- `.tmp/artifacts`、`.tmp/runner-artifacts`、`.tmp/replay-repository` 保存本地运行文件。
- 模型和 Connector 凭据由管理员在运行环境中配置；启动模板不含真实 Provider 配置。

运行命令应在源码根目录执行。启动器固定后端工作目录，确保 `.env`、Manifest 和
`schemas/contracts/` 不受调用位置影响。现有 `.env` 永不自动覆盖。

初始化完成后运行 `python scripts/community.py doctor`。该入口只读检查 `.env`、
Community profile、必需源码目录、Node.js 22.13+ 或 Node.js 24 LTS/npm、迁移 checksum 和数据库 ledger；Docker
Compose 只在使用包内 Compose 时需要，因此 Docker 不可用会显示为 optional
`unavailable`。`doctor --json` 输出 `truthward.community-doctor.v1`，任一 required
检查未通过时退出非零。报告不包含 DSN、密码或 Token，也不会创建目录、修改配置、
应用迁移或修复数据库。

## 需求接入与文档来源

Community 管理员可在“需求接入”中粘贴文本，上传 txt/md/json/csv、Word（DOCX）或
PDF，使用受控 OCR 处理图片和扫描 PDF，读取公共 HTTPS 文本链接，或通过项目范围的
`mock-requirement-docs`、`lark-requirement-docs`、`zentao-requirement-docs`
Binding 导入文档。来源先生成 Draft/Preview，确认后进入既有需求流水线；需求库可按
项目、环境、来源、状态和关键字检索并选入主流程。

每条需求和文档 Binding 都必须绑定授权项目；环境必须属于该项目。连接器只接受
`env://`、`secret://` 等凭据引用，前端和 API 不回显明文凭据。公共链接受协议、地址、
重定向、超时和大小限制，不能用来访问本机或内网地址。Community 不包含 Approval
模块，因此高风险需求不会进入无法处理的待审批状态，接口会要求改用低/中风险或在
包含审批治理的完整版中处理。OSS 工作流页面也不显示审批中心。

测试计划的“计划来源”用于追溯需求编号、文档路径或链接；由需求流程创建时自动带入，
已保存来源不能通过普通计划更新修改。计划状态是后端生命周期结果，不是用户可选择的
“草稿/批准”审批字段。

需求库 Pipeline 的创建请求携带幂等键。相同用户、相同键和相同请求只返回同一个运行；
同键不同请求返回 `409`。页面按运行 ID 查询 `queued/running/completed/failed` 状态，
失败时展示当前阶段与错误。需要让长任务脱离 API 进程时，配置 `QUEUE_MODE=celery`
及可用的 Redis，并启动独立 worker；API 与 worker 必须使用相同源码版本、数据库和
队列配置。部署前先应用 `065_requirement_pipeline_async_idempotency.sql` 迁移。默认
队列配置的 worker 启动示例：

```bash
PYTHONPATH=backend/src python -m celery -A agentic_qa.infra.queue.celery_app worker -l info
```

启用 `CELERY_QUEUE_ROUTING_ENABLED` 时，worker 还需订阅配置的 execution 队列。
worker 不可用时创建请求会快速失败或保持已持久化的 `queued` 运行，可用相同幂等键
重试入队；不得通过新键反复提交来判断任务是否运行。worker 中途退出后，重投递的
运行会标记为 `PIPELINE_INTERRUPTED_REVIEW_REQUIRED`，需要人工确认已有执行副作用
后再启动新运行。

## 真实浏览器执行

功能测试的真实 Playwright 路径需要包内 `tools/playwright/semantic_action_runner.mjs`、
已安装的 `frontend/node_modules` 和锁定版本的 Chromium。运行根目录不能只保留 Python 文件。
在源码根目录安装浏览器：

Linux：

```bash
PLAYWRIGHT_BROWSERS_PATH="$PWD/.ms-playwright" npm exec --prefix frontend -- playwright install chromium
```

Linux 还需满足 Playwright 提示的浏览器原生库依赖。运行用户必须能够读取该目录；
执行器不会用系统中的任意浏览器替代锁定版本，也不会在执行期间隐式下载浏览器。

真实调用需在创建计划 API 的 `domainConfig.functional` 中保存
`community.executable-scenarios.v1` 场景集合；每个场景可包含有序的 `navigate`、`fill`、
`click`、`assert_visible` 和 `assert_text` 动作。只有信息完整且由用户确认的场景可以执行，
执行时还可选择本次运行的场景子集。旧版 `actualExecution=true`、`targetUrl` 与结构化
`semanticAction`/`semanticActions` 会在服务端转换为兼容场景。
工作流表单支持多场景、多动作、环境 URL 建议、来源变化后重新确认和历史定位提示。
只修改名称等字段时，页面保留已有 domainConfig。
缺少真实配置时的模拟执行不能作为业务测试通过证据。
验收必须核对 task 的 `executionMode=actual`、`actualExecution=true`、
`runnerMetadata.namedToolExecuted=true`、`pinnedChromium=true`，以及实际 report、
screenshot、trace 等产物。回归展示扩展只处理执行后的既有推荐，不启动 Playwright。

完整计划、可运行脚本、本地演示目标和界面操作步骤见
[真实浏览器示例](../examples/community-browser/README.md#简体中文)。示例必须在 API
所在机器上执行；`127.0.0.1` 指向执行器所在机器。缺少模型配置不妨碍固定浏览器断言，
但真实模型业务调用必须单独验收，见[模型验证记录](COMMUNITY_PROVIDER_VERIFICATION.md#简体中文)。

## Windows 兼容说明

README 的主安装流程以 Linux / Bash 为准。Windows 使用相同源码包，但完整 Windows
安装链尚未验收。安装受支持的 Python、Node.js 与 Docker Desktop（含 Compose v2），
在源码根目录用 Windows PowerShell 创建并激活虚拟环境：

```powershell
python -m venv backend/.venv
.\backend\.venv\Scripts\Activate.ps1
```

激活后，继续执行 README 中的 `python`、`npm` 和 `docker compose` 命令。
新开终端时重新激活虚拟环境；不要直接复制 Bash 的 `source` 或环境变量赋值语法。
需要真实浏览器执行时，使用：

```powershell
$env:PLAYWRIGHT_BROWSERS_PATH = Join-Path $PWD '.ms-playwright'
npm exec --prefix frontend -- playwright install chromium
```

## 数据库初始化与升级边界

### 从 2026-12-01 社区版升级到 2026.12

适用起点为公开提交 `8c92e99`，迁移台账已到 `065`。本次仅追加
`066_community_failure_review.sql`，用于保存按建议版本记录的人审意见。已有意见禁止更新或删除。

1. 备份数据库、配置和制品存储，并在隔离环境核实能完整恢复。先在该副本演练，确认连接指向副本。
2. 用新源码与对应依赖运行 `python scripts/apply_migrations.py`。已应用的编号迁移应全部跳过，只有 066 显示 PASS。再次运行应全部跳过。
3. 核对旧执行和证据可以读取。若校验值不一致或台账缺项，先查明版本差异，保留原台账和 SQL。
4. 正式切换前先停止写入并重新备份，执行同样的编号迁移后再切换服务。如需回退，停写并用配套备份恢复数据库、配置、制品和旧源码。单独切回旧源码会留下旧版无法识别的迁移记录。

### 空库初始化

`python scripts/community.py init-db` 只用于独立空数据库，复用
`scripts/apply_migrations.py`、`DB_SCHEMA.sql` 和包内编号 SQL 迁移。
因此保留 canonical PostgreSQL 的约束、触发器与 checksum 账本，不以 ORM 自动建表替代。
共用数据库结构不等于开放全部业务入口；后端只注册 Community composition。

Python 先验证 `scripts/migrations/MANIFEST.sha256` 与全部编号 SQL，再连接数据库。
同一连接上的数据库锁覆盖空库检查、历史 checksum 核对和迁移执行；每个迁移及其
账本记录在同一事务提交。SQL 失败时当前事务回滚，已完成迁移保留。
`init-db` 会拒绝已有表、视图、序列或用户定义类型/函数的 public schema。
旧 `scripts/apply-migrations.ps1` 仅为 Windows 兼容入口，使用同一 Python 实现；
Linux 安装和运行无需调用它。维护者预演编号迁移可用
`python scripts/apply_migrations.py`，连接从环境变量或 `.env` 读取，不从示例配置推断。

可使用自行安装的 PostgreSQL 16：先创建独立数据库，再配置 `.env` 中的连接。
初始化账号需要在该数据库创建表、类型、函数、触发器和 pgcrypto 扩展的权限。
不要使用生产业务数据库，也不要直接对旧数据库运行首次安装步骤。

初始化中途失败时，保留错误与 migration ledger，不自动重放或删除数据库。
检查原因后可在另一个新建的隔离空数据库重新验证；不要把重建数据库当作升级策略。
`init-db` 不提供版本升级、降级、数据搬迁或跨已提交迁移的整库回滚。旧版本升级需要对应版本说明、
数据库及制品备份和隔离环境预演；迁移 checksum 不匹配必须停止，不得改账本绕过。

## 停止、备份与服务器部署边界

Compose 只管理本地 PostgreSQL/Redis，数据保存在命名卷中。`stop` 不删除卷；
不要为清理容器删除数据库卷。保留 `.env` 中生成的凭据，已有数据库不会随新配置自动改密码。

至少备份数据库、`.env`、artifact/replay 目录与使用的源码版本，并验证恢复。
备份包含敏感信息，应加密保存并限制访问。首次安装流程不操作已有服务器实例。

默认 API 与前端只绑定 loopback。公网部署需要单独配置 TLS、反向代理、静态前端、
防火墙、允许来源、运行身份与备份；不要直接暴露数据库、Redis 或开发前端。
开放访问前应完成首次管理员创建。启动后的只读检查包括
`/api/v1/health`、`/api/v1/readiness` 和未认证 `/api/v1/auth/me` 返回 401。

远程快速体验的数据路径是：

```text
本机浏览器 127.0.0.1:5173
  -> SSH 隧道
  -> 远程服务器 127.0.0.1:5173
  -> Vite /api/v1 代理
  -> 远程服务器 127.0.0.1:8000
```

因此浏览器中的 loopback 地址不表示应用运行在本机。服务器端 PostgreSQL `55432`、
Redis `56379`、API `8000` 和开发前端 `5173` 都应继续只监听 loopback。

README 的 `serve` 与 Vite 命令是前台进程，包内 Compose 也没有承诺应用层的开机自启。
服务器重启或进程退出后需要人工重新启动。不要把 `nohup`、`screen` 或直接暴露 Vite
当作生产托管方案。

长期运行或公网部署不属于快速安装的完成状态。在开放访问前，部署方至少需要另行评审并验证：

- 以专用非 root 身份运行后端，并用受管进程服务实现失败重启、开机启动和最小权限；
- 使用 `npm --prefix frontend run build:oss` 生成静态前端，由 HTTPS 反向代理提供；
- 只把必要的 HTTPS 入口加入防火墙，数据库、Redis、Vite 和后端源端口继续保持私有；
- 配置可信域名、TLS 证书、允许来源、安全响应头、请求大小和超时；
- 完成首次管理员创建、凭据轮换、日志脱敏、容量限制、监控和告警；
- 加密备份数据库、`.env`、artifact/replay 目录和精确源码版本，并实际验证恢复；
- 记录容器镜像的实际 digest。包内 Compose 使用 PostgreSQL 16 / Redis 7 的大版本 tag，
  方便快速体验，但不能单独作为逐位可重复的生产制品证明。

项目不提供可直接复制即安全的通用 Nginx、systemd 或云防火墙配置；这些配置依赖域名、
证书、主机用户、目录和组织安全策略。部署方必须在隔离环境验证后再应用，且不得因此
宣称外部 Provider、扫描器、SCM 写入或整体平台已经通过验收。

快速安装完成后可执行：

```bash
curl -fsS http://127.0.0.1:8000/api/v1/health
curl -fsS http://127.0.0.1:8000/api/v1/readiness
curl -fsS http://127.0.0.1:8000/api/v1/auth/bootstrap-status
curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8000/api/v1/auth/me
```

预期 health 为 `healthy`，首次 bootstrap status 为 `bootstrapRequired=true`，未认证
`/auth/me` 为 `401`。Readiness 的 deployment-specific 项可以继续保持未验证，但公开
Community 源码包不应因为维护者专用 CI 静态入口未导出而报告 `missing_dependency`。

## 故障排查

| 现象 | 检查方向 |
| --- | --- |
| configure 拒绝覆盖 | 已有 `.env` 被保留；首次安装使用新目录，已有实例按原配置启动 |
| init-db 提示非空 | 当前连接并非新数据库；不要删表或覆盖账本 |
| 缺少 psycopg | 在激活的 Python 环境重新按锁文件安装后端依赖 |
| SQLSTATE 或 checksum 错误 | 保留账本与报错标识；确认源码包及数据库状态，不修改历史 SQL 或账本来绕过 |
| 连接失败 | 检查依赖健康、端口和 `.env`；不要公开完整 DSN 或密码 |
| doctor 返回 blocked | 按 `blockedChecks` 修复配置、依赖或迁移状态；doctor 不会自动修改实例 |
| Python 不支持 | 使用 3.11–3.14，不绕过版本检查 |
| 登录 401 | 使用自己创建的用户名/邮箱；演示 bearer 被拒绝，Token 过期需重新登录 |
| 多个接口 422 | 核对版本和完整 `schemas/contracts/`，不要关闭响应校验 |
| Provider/执行器不可用 | 配置实际依赖后再运行；安装成功不代表外部能力已验证 |
| 审计“未记录” | 展开现有事件详情；不能恢复历史未持久化字段 |
| `docker: unknown command: docker compose` | 安装 Compose v2 插件并重新运行前置检查；不要改用旧版 v1 |
| readiness 报维护者静态入口缺失 | 确认使用完整、匹配版本的 Community 源码包；公开包不要求私有 CI 入口 |

## 验证范围

首次安装验收必须针对同一候选源码包，在空数据库、独立目录与显式资源限制下执行：
配置生成、锁定依赖安装、canonical migrations、API 启动、首次管理员、登录、项目/环境
创建、授权读取、重启持久性和前端 OSS 构建。不得借用已有部署的源码、配置或数据库。

首次安装通过本身不代表真实模型、浏览器/扫描器、SCM 外部写入或全平台验收通过。
证据应记录实际系统、Python 版本、archive hash 和未执行范围，不把未运行标为成功。

已记录的历史候选包曾在 Linux / Python 3.12 上验证独立锁定依赖安装、空 PostgreSQL 16、
原生依赖与 Compose 两条路径、真实 HTTP 首次管理员/项目/计划/执行 API、令牌撤销、
重启持久性以及 Vite 页面和 API 代理。后续 Skill 候选包补验了真实 Playwright 功能
执行、实际工具产物、本地扩展解析、绑定启停、跨项目拒绝及构建后的浏览器 UI。
精确源码包与结果见 [Skill 验收记录](COMMUNITY_SKILL_ENABLEMENT.md#验收)。
2026-09-05 的精确候选包另行补验了本地 Ollama 0.11.10 / `qwen2.5:0.5b` 的真实业务调用、
持久化 live ModelInvocation、官方固定 Chromium 新装与 P21 Semgrep Docker 沙箱。
Windows 全流程、托管/外部模型 Provider、其他扫描器与真实 SCM 写入仍未验证。
上述证据均绑定其记录的精确 commit/archive；更新工作树必须重新生成自己的发行证据。

2026-09-05 的原生 Python 迁移增量已在 Ubuntu / Python 3.12 / PostgreSQL 16.15
隔离环境通过：PATH 中无 `pwsh`、`psql` 时完成空库初始化；64 条账本与旧入口一致，
并逐项核对列、约束、索引、触发器、函数和枚举。SQL 失败与账本原子回滚、历史 checksum
冲突前置拒绝、非空库保护、并发锁、重复执行、API 健康/认证及重启持久性均已验证。
该迁移记录仅覆盖迁移和启动增量；本地 Ollama 模型的后续补验证据见
[模型验证记录](COMMUNITY_PROVIDER_VERIFICATION.md#简体中文)。
