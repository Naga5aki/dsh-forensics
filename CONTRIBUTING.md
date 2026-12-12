# 贡献和验证 dsh-forensics

使用 Node.js 24.10 及以上的 24.x 版本。在完整源码目录执行下列命令。无需安装运行时 npm 依赖。

```powershell
npm run check
npm test
node tools/doctor.mjs --offline
npm pack --dry-run --ignore-scripts
```

`npm run check` 检查入口、预设、资源摘要、链接、截图格式和发布文件范围。`node test/release-check.mjs --manifest` 还会列出源文件和 TGZ 应包含的运行时文件及摘要。检查结果仍需要人工审阅。测试目录和截图不进入插件运行包。

新增产品操作时，同时检查 `lib/products.js`、供应商允许列表、参数约束和本机集成回执。目录仅作展示，不作为任意命令的调度入口。ZIP 测试通过本机 Python 3.12 构造合成文件，覆盖预览不落盘、文件名、链接、重复路径、解压上限和损坏数据。

## 本机集成测试

在测试机上设置 `DSH_HOST_ROOT`，指向包含 `node_modules/@deepseek-ai` 的 DSH 安装根。测试只用临时 profile。集成工具按配置启动真实本机程序，请先核对路径。若没有相关环境，保留跳过和失败记录。

```powershell
$env:DFIR_TEST_NATIVE='1'
$env:DFIR_TEST_WSL='1'
npm test
npm run test:host
```

- `DFIR_TEST_PROGRAMS` 可指向测试专用 JSON，仅读取 `executables` 和 `vendors.paths`。不要将个人配置提交到仓库。
- `DFIR_SAMPLE_QR`、`DFIR_SAMPLE_EXT` 和 `DFIR_SAMPLE_EWF` 用于人工制备的测试样本。具体断言见 `test/offline-readers.test.mjs` 和 `test/ewf-live.test.mjs`。
- `DFIR_SAMPLE_VM_SCREEN` 只用于已获授权的隔离取证来宾完成画面。该测试检查独立字形识别。它不能代替一次真实仿真。
- 用 `node test/soak.mjs 7200 <空白日志文件的绝对路径>` 运行两小时稳定性测试。使用两个独立合成案件，检查登记、任务取消、复核、压缩重放及恢复。日志应放在仓库之外。

## 更新技能与工具

内置方法卡采用 UTF-8，文件内换行参与 SHA-256。更新正文时同步核对 `resources/skills.lock.json`、`resources/skill-routing.json` 和 `kb/index.json`。内置技能必须是可公开的原创说明或已确认授权的内容，注明适用范围和复核依据。个人技能请直接在应用内维护。

新工具要有固定的输入规则、授权范围、典型结果和失败语义。补充合成输入与预期字段，确认各阶段都保留正确来源。目录发现、接口应答、样本校验和真实案件交叉复核要分开记录。界面变更需用 DSH 真正加载，检查会话切换、窄屏、键盘操作和浅色主题。

## 发布前

1. 核对 `package.json`、`cordis.patch.yml`、当前 DSH 的版本范围和变更记录。通过 [DSH 插件文档](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/user/develop/basic/publish.zh.md) 检查捆绑包格式。
2. 使用 `npm pack --ignore-scripts` 生成 TGZ。逐项比对清单与内容，审阅许可证、第三方来源以及隐私检查。用全新 profile 验证安装、重装、升级、回滚和卸载。
3. [社区收录说明](https://github.com/awesome-dsh-plugin/awesome-dsh-plugin/blob/main/contributing.md) 会更新。提交前重新核对仓库、主题标签、描述、分类、截图与发布资产链接。不要提交真实答案、检材或本机部署配置。
