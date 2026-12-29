# LeaverOps

**开源的企业离职交接与权限回收系统，给 IT、HR 和安全团队用。**

员工离职时，从一个系统里删掉他是最容易的一步。难的是事后能证明——给审计、给保险公司、给半夜惊醒的你自己——他的**每一个**账号都关了、他见过的**每一把**共享密钥都轮换了、**每一件**公司资产都收回了，而且回收顺序没有把公司自己锁在仓库、域名和付款账号外面。

LeaverOps 把这件事变成一条可审计的流水线：

1. **建台账**：把一个人能碰到的所有系统登记进来（邮箱/身份、代码仓库、云、SaaS、财务、VPN、密码管理器……），标风险等级和负责团队。
2. **开案例**：为离职员工建一个案例，系统按安全顺序自动生成任务：盘点 → 转移所有权 → 删除访问 → 轮换共享密钥 → 吊销个人令牌/钥匙 → 共享账号与二次验证 → 资产回收 → 知识交接 → 最终复核。
3. **凭证据关任务**：关键/高风险任务没有证据（工单链接、谁核实的）关不掉；豁免任务必须管理员批准并写明理由。最终核验有依赖门禁：其他任务全部完成或合法豁免前不能关闭；其余任务可并行，紧急回收权限不受阻。
4. **盯风险**：每个任务按风险等级有截止时间，逾期标红，每个案例有 0–100 的风险分。
5. **事后拿得出证明**：所有操作进哈希链审计日志，改过历史能验出来；可导出单个案例的证据包（JSON）或全部案例（CSV），应付 SOC 2 / ISO 27001 审查。

![LeaverOps 仪表盘（模拟演示数据）](docs/assets/dashboard.png)

*操作台界面，模拟演示数据：进行中的案例、逾期关键任务、系统台账、审计链状态。*

## 快速开始

需要 Python 3.11+，不用装任何依赖包。

```bash
git clone https://github.com/garfield2630/leaverops.git
cd leaverops
PYTHONPATH=src python3 -m leaverops demo          # 生成演示数据（仅本地）
PYTHONPATH=src python3 -m leaverops serve         # 打开 http://127.0.0.1:8080
```

演示账号：`demo@leaverops.local` / `demo-password-change-me`
（**这是公开的演示密码，绝不要把演示数据库暴露到网络上**）。

正式使用不要跑 `demo`，直接 `serve` 后在页面上创建工作区和所有者账号。
部署细节见 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)。也可以 `docker compose up -d`。

## v0.1.1 功能

- 多工作区隔离；五种角色：所有者 / 管理员 / 操作员 / 审计员（只读）/ 查看者
- 系统台账：风险等级、负责团队、回收操作说明、「需轮换共享密钥」标记、CSV 批量导入
- 案例自动生成任务，顺序按上面的安全顺序排
- 关键/高风险任务必须留证据；豁免仅管理员且必须写理由
- 按风险定截止时间（关键：最后一天 12:00；高：最后一天 18:00；中：+24 小时；低：+72 小时），逾期检测与风险分
- 哈希链审计日志，`leaverops verify-audit` 可验篡改
- REST API + 分级 API 密钥（只显示一次、哈希存储、可吊销），见 [docs/API.md](docs/API.md)
- 带签名的 Webhook 通知；案例 CSV 与证据包 JSON 导出
- 安全基础：密码 PBKDF2 哈希、会话与密钥哈希存储、HttpOnly Cookie、防 CSRF、登录限速
- 操作台支持中英文切换（浏览器记住选择）
- 零依赖：Python 标准库 + SQLite，备份就是一个文件

## v0.1 故意不做的事

不自动去 GitHub、Google Workspace、AWS 等平台删账号。没有企业授权就自动删，危险且每家接口都不一样。v0.1 先把台账、任务、证据、审计这条主线做成可信的记录系统，自动回收连接器放第二期，见 [ROADMAP.md](ROADMAP.md)。

## 文档与许可

- [产品需求](docs/PRD.md) · [架构](docs/ARCHITECTURE.md) · [API](docs/API.md) · [部署](docs/DEPLOYMENT.md) · [路线图](ROADMAP.md) · [功能清单](FEATURES.md) · [商业化边界](COMMERCIAL.md) · [竞品调查](docs/COMPETITORS.md)
- Apache License 2.0，见 [LICENSE](LICENSE)，选择理由见 [COMMERCIAL.md](COMMERCIAL.md)。

## 支持项目

如果 LeaverOps 帮你的团队告别了「表格加祈祷」式离职交接，欢迎支持项目开发：
https://afdian.com/a/xiaolvgongjupu

支持完全自愿，也不购买路线图话语权，只是让维护时间有保障。社区版无论如何都保持完整可用。
