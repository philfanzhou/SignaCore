# SignaCore 贡献指南

请聚焦本次任务，除非明确要求破坏性变更，否则保持公开契约兼容。项目文档、Issue 和 PR 的标题与正文、评论、评审、讨论和提交说明均用中文。保留代码标识符、命令、协议字段、日志和引用原文。

## 开发流程

1. 从 `main` 创建分支。
2. 还原并构建根目录的解决方案，测试后端和管理端。
3. 行为变化时新增或更新测试，按下文核对文档影响。
4. 在 PR 中说明问题、解决方式、兼容性影响和实际验证结果。

```bash
dotnet restore SignaCore.slnx
dotnet build SignaCore.slnx --configuration Release
dotnet test tests/SignaCore.Tests/SignaCore.Tests.csproj --configuration Release
dotnet test tests/SignaCore.IntegrationTests/SignaCore.IntegrationTests.csproj --configuration Release
npm --prefix src/SignaCore.Admin ci
npm --prefix src/SignaCore.Admin audit --audit-level=high
npm --prefix src/SignaCore.Admin run test:coverage
npm --prefix src/SignaCore.Admin run build
```

完整的数据库契约测试和镜像冒烟检查需要 Docker。PR 标题使用 [Conventional Commits](https://www.conventionalcommits.org/) 格式，例如 `fix: 修复登录回调校验`。

## 文档影响与验证

- **判断影响。** 对照需求、实际改动和测试，沿[模块](docs/modules/README.md)和[接入指南](docs/integrations/README.md)追查客户端契约、配置与迁移影响。行为、契约、数据结构、配置或验证方式变化时，在同一变更中更新对应权威文档和相关示例，其他位置仅引用。纯重构或补测试通常只需检查引用。
- **检查导航。** 按用户操作或调用步骤查找入口。仅当导航遗漏或误导时更新相关索引或已有功能地图。跨仓未同步时指出受影响的仓库和入口。
- **独立复核。** 按文档操作，用对应版本的测试或实际运行结果核实结论。认证授权变更要用客户端分别核对允许与拒绝路径。
- **修复与复验。** 文档过期就修正。实现偏离已批准的约定时保留约定，在任务范围内修复缺陷，超出范围则报告。修复后复查引用并重跑相关验证，交付时简述判断依据、结果和未验证范围。

## 项目边界

下游系统通过 HTTP 使用 Discovery、JWKS 以及文档列出的 API 和 OAuth 端点。托管登录使用标准 OIDC 客户端，参考 [ASP.NET Core 示例](samples/SignaCore.GenericOidc/README.md)。服务端程序集（`SignaCore` 宿主、`SignaCore.Domain`、`SignaCore.Database` 和迁移项目）不对外发布供下游引用。

## 数据库变更

数据结构变更须同时提供经审阅的 PostgreSQL 和 SQLite 迁移。保留现有迁移标识，并验证每种数据库的契约测试。

## 安全

请按[安全政策](SECURITY.md)私下报告漏洞，禁止在公开 Issue 中披露。测试、日志、截图和 PR 中不得出现真实密钥。
