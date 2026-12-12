# dsh-forensics 第三方说明

## 代码

本仓库新增代码和原创方法正文按 [MIT](LICENSE) 提供。以下四个模块保留与上游代码的关系。

- `lib/case-store.js` 处理案件文件和问题记录。
- `lib/lite-loop.js` 提供单会话工作步骤。
- `lib/route.js` 在现有问题分类基础上增加题型与工具推荐。
- `lib/timeline.js` 处理时间格式和事件记录。

这些文件改写自 dsh-forensics-pro 0.15.0。该版本在 package.json 中声明 MIT，提供的主包未另附作者字段和独立许可文件。保留其来源标识及下方许可条款。dsh-forensics-pro 0.10.0 用于版本对照。

## 方法与标识

- 内置 SKILL.md 正文与搜索摘要面向本插件的只读分析流程。保留上游技术主题和技能标识，便于查找对应方法。未收录原题、历史讲义、上游脚本、安装器、原有漏洞操作流程和个人技能库。
- dsh-reverse-skill 1.2.1 的主题索引涉及原项目、src-hunter 和 CTF-Sandbox-Orchestrator。原项目与 src-hunter 所附的权利声明见 [reverse MIT](resources/licenses/reverse-MIT.txt) 和 [src-hunter MIT](resources/licenses/src-hunter-MIT.txt)。另保留上游 CTF 子项目附的 [GPL 文本](resources/licenses/CTF-GPL-3.0.txt) 供查阅。发行包未包含该子项目的程序或技能正文。
- 依赖清单含产品名和发现标识，供操作者检查本地条件。平台、商业产品、模型、工具二进制、取证启动介质、符号文件均由操作者独立取得并按相应许可使用。
- 本项目是独立开发的社区插件。界面使用 DSH 宿主提供的插槽与组件。dsh-purge-community 仅用作交互参考。未捆绑 DSH 或其他插件的前端包。

## MIT terms for upstream code

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
