# Community Provider verification / 模型验证记录

## English

**Latest exact candidate verification (2026-11-24): hosted DeepSeek `deepseek-flash` via `openai_compatible`.**

The frozen source commit is `5592eb08af44741a991bef34610375d328244e64`, archive SHA-256
`b458f10df8e7f59ce9c8fba6ac480be59b475b1783dac57d0f3619881e8fa38c`.
An isolated, canonically migrated PostgreSQL deployment passed scoped model configuration,
live health, a business execution with pinned Chromium, two persisted live/completed model
invocations without fallback, RunnerAgent model linkage, unauthorized model-read rejection,
and model/execution/evidence persistence after restarting the API. Only the model configuration
was added to the owner's existing live project; all test executions used disposable databases.
See the [exact acceptance receipt](../release/oss/evidence/5592eb0/provider_core_regression_20261124.json).
This verifies that specific Provider/model path, not model quality, billing, capacity,
other hosted Providers or the full release matrix.

### Historical local Provider verification (2026-09-05)

**Historical exact candidate: local Ollama 0.11.10 with `qwen2.5:0.5b`.**

On 2026-09-05, an isolated Ubuntu 24.04 environment installed the exact clean source
bundle for commit `701bd58112eb7baa3f3ddf383a281dacd2905982` (bundle SHA-256
`1855fad016ecb181e122c6ea37c1da825d305f137012dbf42119d963155832df`).
The Ollama container was pinned to image digest
`sha256:a5409cb903d30f9cd67e9f430dd336ddc9274e16fd78f75b675c42065991b4fd`
and exposed on loopback only. The model required no credential.

This evidence is frozen to the commit and bundle above. A newer working tree or release
candidate must repeat or explicitly scope its own exact-commit acceptance; it cannot call
this historical run current evidence.

| Check | Result |
| --- | --- |
| Project/environment-scoped model configuration | Passed |
| Live Provider health probe | Passed |
| Actual Community business execution | Passed |
| Persisted live ModelInvocation linked to the Execution | Passed; 2 of 2 invocations completed live |
| Agent run bound to the selected model | Passed |
| Real browser tool in the same business execution | Passed with the pinned Playwright Chromium |
| Hosted/external Provider combinations | Not run |

This verifies one local Provider/model combination and the Community Service/model-gateway
business path. It does not establish model quality thresholds, hosted Provider compatibility,
external network reliability, cost behavior, or production capacity. OpenAI-compatible,
Anthropic, Gemini, and other hosted endpoints remain unverified until each exact configuration
completes the same live business-call acceptance.

For another Provider, configure its model ID, base URL and runtime credential reference in
an isolated deployment. Create a scoped model binding, run its connection check, then run a
Community business execution through the existing Service/model gateway. Verify a persisted
live ModelInvocation linked to that execution, including status, model identity and scope.
A stub response, fallback, missing invocation or Provider failure does not qualify.

The acceptance report must identify the exact source commit/archive, date, Provider, model,
workflow, live-call result and limitations. Do not publish credentials, credential references,
raw Provider responses, or private configuration files with the report.

## 简体中文

**最近一次精确候选验证（2026-11-24）：通过 `openai_compatible` 接入托管 DeepSeek `deepseek-flash`。**

源码 commit 为 `5592eb08af44741a991bef34610375d328244e64`，归档 SHA-256 为
`b458f10df8e7f59ce9c8fba6ac480be59b475b1783dac57d0f3619881e8fa38c`。
独立空 PostgreSQL 与正式迁移下，范围配置、live 健康检查、固定 Chromium 业务执行、
两条无 fallback 的持久化 live/completed 模型调用、RunnerAgent 模型关联、越权模型
读取拒绝及 API 重启后的模型/执行/证据持久性均通过。正式项目只增加模型配置，
测试执行均位于可丢弃的隔离数据库。详见
[精确验收记录](../release/oss/evidence/5592eb0/provider_core_regression_20261124.json)。
结果只验证该 Provider/模型业务路径，不代表模型质量、费用、容量、其他托管 Provider
或完整发布矩阵已验证。

### 历史本地 Provider 验证（2026-09-05）

**历史精确候选：本地 Ollama 0.11.10 与 `qwen2.5:0.5b`。**

2026-09-05，在 Ubuntu 24.04 隔离环境中安装并验证了 commit
`701bd58112eb7baa3f3ddf383a281dacd2905982` 的精确 clean source bundle
（bundle SHA-256：`1855fad016ecb181e122c6ea37c1da825d305f137012dbf42119d963155832df`）。
Ollama 容器固定到镜像 digest
`sha256:a5409cb903d30f9cd67e9f430dd336ddc9274e16fd78f75b675c42065991b4fd`，
仅监听 loopback；该本地模型无需凭据。

该证据只绑定到上述 commit 与 bundle。更新的工作树或发行候选必须重新执行或明确限定
自己的 exact-commit 验收，不能把这次历史运行称为当前版本证据。

| 检查项 | 结果 |
| --- | --- |
| 项目/环境作用域模型配置 | 通过 |
| Provider 真实在线健康检查 | 通过 |
| Community 真实业务执行 | 通过 |
| 与 Execution 关联的持久化 live ModelInvocation | 通过，2/2 次调用均为 live completed |
| Agent run 绑定到所选模型 | 通过 |
| 同一业务执行中的真实浏览器工具 | 通过，使用固定版本 Playwright Chromium |
| 托管/外部 Provider 组合 | 未运行 |

这次结果验证了一个本地 Provider/模型组合以及 Community 的
Service/model-gateway 业务路径，不代表模型质量阈值、托管 Provider 兼容性、
外部网络可靠性、成本表现或生产容量已经验证。OpenAI-compatible、Anthropic、
Gemini 等托管端点仍需分别通过同样的真实业务调用验收。

验证其他 Provider 时，需要在隔离部署中配置模型 ID、Base URL 和运行时凭据引用，
创建作用域内模型绑定，先做连接检查，再通过既有 Service/model-gateway 执行
Community 业务任务。需要核对持久化的 live ModelInvocation 与 Execution 关联、
调用状态、模型身份及作用域。stub、fallback、缺失调用和 Provider 失败均不能算通过。

验收报告需要记录精确源码 commit/archive、日期、Provider、模型、业务路径、
真实调用结果与限制。报告不得包含凭据、凭据引用、Provider 原始响应或私有配置文件。
