# SignaCore 贡献指南

请聚焦本次任务，除非明确要求破坏性变更，否则保持公开契约兼容。项目文档、Issue 和 PR 的标题与正文、评论、评审、讨论和提交说明均用中文。保留代码标识符、命令、协议字段、日志和引用原文。

## 开发流程

1. 从 `main` 创建分支。
2. 还原并构建根目录的解决方案，测试后端和管理端。
3. 行为变化时，新增或更新测试，同步文档和配置示例。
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

## 项目边界

下游系统通过 HTTP 使用 Discovery、JWKS 以及文档列出的 API 和 OAuth 端点。托管登录使用标准 OIDC 客户端，参考 [ASP.NET Core 示例](samples/SignaCore.GenericOidc/README.md)。服务端程序集（`SignaCore` 宿主、`SignaCore.Domain`、`SignaCore.Database` 和迁移项目）不对外发布供下游引用。

## 数据库变更

数据结构变更须同时提供经审阅的 PostgreSQL 和 SQLite 迁移。保留现有迁移标识，并验证每种数据库的契约测试。

## 安全

请按[安全政策](SECURITY.md)私下报告漏洞，禁止在公开 Issue 中披露。测试、日志、截图和 PR 中不得出现真实密钥。
