# 安全策略

## 报告安全问题

**请不要在公开 issue、讨论或 PR 中披露漏洞细节、凭据或个人数据。**

请使用本仓库的私密漏洞报告：

<https://github.com/yefan-yyf/youdunzi-qianchuan-assistant/security/advisories/new>

报告中请尽量包含：受影响的版本或 commit、复现步骤、影响范围，以及必要的日志。需要附日志时，可以先用 `qc_deploy/diag.sh` 生成脱敏诊断包，并在发送前自行复查内容。**不要发送真实的千川 / 飞书凭据、token、`board.json`、`app.json`、`token.json` 或账户数据。**

## 支持范围

安全修复默认以 `main` 分支最新代码为准。如某个已发布版本有单独的支持周期，会在对应 Release 说明中注明。

## 不在本项目范围内

- 巨量千川、飞书等第三方平台自身的安全问题；
- 使用者主动关闭登录鉴权、公开管理后台、修改品牌校验，或把凭据提交到自己的仓库所导致的问题。
