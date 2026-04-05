<h1 align="center">agent-memory-guard</h1>

<p align="center">
  <strong>扫描您的 AI 代理内存，查找 PII、密钥和敏感数据。一条命令，零配置。</strong>
</p>

<p align="center">
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
  <a href="https://nodejs.org/en/download/"><img src="https://img.shields.io/badge/node-%3E%3D18.0.0-brightgreen" alt="Node >= 18"></a>
  <a href="https://www.npmjs.com/package/agent-memory-guard"><img src="https://img.shields.io/npm/v/agent-memory-guard" alt="npm version"></a>
  <img src="https://img.shields.io/badge/TypeScript-5.x-3178C6?logo=typescript&logoColor=white" alt="TypeScript 5.x">
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>中文</strong> · <a href="README.ko.md">한국어</a>
</p>

## 威胁警告

> **你的 AI 代理正在记住不该记住的东西。** 每一次对话，AI 编码助手都在本地文件和向量数据库中悄悄积累 API 密钥、访问凭证、个人身份信息（PII）以及内部 URL。RAG 管道中的向量存储可以通过嵌入反转攻击泄露训练数据，通过 RAG 投毒注入恶意指令。目前没有任何工具能够全面审计 AI 代理记忆。**agent-memory-guard 是第一个在一次扫描中覆盖代理配置、聊天记录、工具日志、MCP 配置、Git 历史和向量数据库的安全工具** —— 包括针对 Chroma、Pinecone 和 pgvector 的 4 阶段深度安全审计。

## 存在的原因

AI 编码代理（Claude Code、Cursor、Copilot、Windsurf、Gemini CLI 等）会将您的代码上下文、聊天历史和配置存储在内存文件和本地数据库中。这些文件会随着时间的推移积累个人身份信息（PII）、密钥、凭证、敏感 URL 和注入攻击模式。**agent-memory-guard** 发现并扫描这些内存源，捕捉您可能无意中与代理分享的内容。

## 快速开始

```bash
# 零配置扫描当前目录
npx agent-memory-guard scan

# CI 模式（最小输出，critical/high 时退出代码 1）
npx agent-memory-guard ci --preset balanced

# 安装 pre-commit 钩子，在提交前捕捉泄露
npx agent-memory-guard install-hook

# 仅扫描特定内存类型（代理配置、聊天历史等）
npx agent-memory-guard scan --source chat-history

# JSON 输出用于自动化
npx agent-memory-guard scan --json
```

## 检测内容

**275+ 种模式**跨 14 个检测类别：

| 类别 | 示例 |
|----------|----------|
| **PII**（51 种模式） | 电子邮件、社会安全号、信用卡、电话（12 个国家）、护照、IBAN、加密钱包 |
| **密钥**（140 种模式） | AWS、GCP、Azure、OpenAI、Anthropic、Stripe、GitHub、Slack、60+ 个服务 |
| **注入攻击**（7 种模式） | 提示注入、角色覆盖、数据窃取、越狱 |
| **Hooks 安全**（6 种模式） | 危险的 shell 命令、环境变量窃取、敏感路径写入 |
| **MCP 安全**（5 种模式） | 硬编码凭证、shell 解释器、通配符权限 |
| **身份验证安全**（8 种模式） | JWT 操纵、IDOR、会话固定、身份验证绕过 |
| **网络安全**（可变） | SSRF、开放重定向、DNS 重绑定 |
| **API 安全**（可变） | 缺少认证、批量分配、CORS 配置错误 |
| **LLM 安全**（可变） | RAG 毒化、提示泄露、越狱检测 |
| **供应链**（可变） | 依赖混淆、拼写错误包裹 |
| **数据泄露**（可变） | 详细的错误信息、调试端点、目录列表 |
| **异常处理**（可变） | 空的 catch、吞没的错误 |
| **移动安全**（可变） | 不安全存储、证书锁定绕过 |
| **敏感数据**（10 种模式） | 内部 URL、财务金额、机密标记 |

## 扫描的内存源

开箱即用扫描 **9 种源类型**：

- **agent-config** — 代理配置文件（~/.claude/、~/.cursor/、.vscode/settings.json 等）
- **memory-file** — 代理内存前言文件（例如 Claude Code 内存）
- **chat-history** — 聊天日志和会话历史
- **tool-log** — 工具执行日志和输出
- **mcp-config** — MCP 服务器配置和凭证
- **git-commit** — 最近的 git 提交（可配置深度，默认 50）
- **vector-chroma** — Chroma 向量数据库扫描（使用 --chroma-path）
- **vector-pinecone** — Pinecone 向量存储扫描（使用 --pinecone-key）
- **vector-pgvector** — PostgreSQL pgvector 扫描（使用 --pgvector-url）

## 自动检测的 AI 客户端

- Claude Code
- Claude Desktop
- Cursor
- VS Code with extensions
- Windsurf
- Gemini CLI
- Amazon Q
- Kiro
- Codex CLI
- Aider
- Continue
- Generic memory files

## CLI 参考

### scan

主要扫描命令，包含详细报告。

```bash
npx agent-memory-guard scan [directory] [options]
```

**选项：**

| 选项 | 类型 | 描述 |
|--------|------|-------------|
| `--json` | flag | 输出 JSON 格式 |
| `--html` | flag | 生成 HTML 报告（保存到 agent-memory-report.html） |
| `--sarif` | flag | 输出 SARIF JSON 用于 GitHub 代码扫描 |
| `--source <type>` | string | 仅扫描特定源：agent-config、memory-file、chat-history、tool-log、mcp-config、git-commit、vector-chroma、vector-pinecone、vector-pgvector |
| `--verbose` | flag | 显示每条发现的详细信息：检测器、置信度、模式、建议 |
| `--no-git` | flag | 跳过 git 历史扫描 |
| `--git-depth <n>` | number | 要扫描的 git 提交数（默认：50） |
| `--global` | flag | 也扫描全局代理配置（~/.claude/、~/.cursor/ 等） |
| `--staged` | flag | 仅扫描暂存的更改（用于 pre-commit 钩子） |
| `--diff <ref>` | string | 仅扫描自 ref 以来的更改（例如 HEAD~5、main） |
| `--preset <preset>` | string | 策略预设：strict \| balanced \| permissive |
| `--policy <path>` | string | 自定义策略文件的路径（.amg.policy.json） |
| `--save-baseline` | flag | 将当前发现保存为基线以供未来比较 |
| `--check-baseline` | flag | 将发现与保存的基线进行比较 |
| `--confidence-min <n>` | number | 过滤信心阈值以下的发现（0-1） |
| `--severity-map <path>` | string | 带有 type→severity 覆盖的 JSON 文件 |
| `--patterns <dir>` | string | 自定义 .amg/patterns/ 文件的目录覆盖 |
| `--redact-mode <mode>` | string | 输出编辑：redact \| replace \| hash（默认：redact） |
| `--export-mapping <file>` | string | 将原始→匿名化值映射写入 JSON |
| `--llm <mode>` | string | 启用 LLM 检测：local（Ollama） \| api（Claude/OpenAI） |
| `--llm-model <name>` | string | LLM 模型名称（默认：claude-3-haiku-20240307） |
| `--chroma-path <path>` | string | Chroma SQLite 数据库的路径 |
| `--pinecone-key <key>` | string | Pinecone API 密钥（或 PINECONE_API_KEY 环境变量） |
| `--pinecone-index <name>` | string | Pinecone 索引名称 |
| `--pgvector-url <url>` | string | pgvector 的 PostgreSQL 连接字符串（或 PG_VECTOR_URL 环境变量） |
| `--pgvector-table <name>` | string | 包含向量的表名 |
| `--pgvector-embedding <col>` | string | 嵌入列名（默认："embedding"） |
| `--pgvector-text <col>` | string | 文本内容列名（默认："content"） |
| `--vector-stages <stages>` | string | 逗号分隔的阶段编号（默认："1,2"） |
| `--vector-strategy <mode>` | string | 扫描策略：layered \| budget |
| `--vector-budget <seconds>` | number | 向量扫描时间预算 |
| `--embedding-endpoint <url>` | string | Stage 4 嵌入反转探测的自定义嵌入 API 端点 |
| `--no-sample` | flag | 禁用大文件采样（扫描完整文件） |
| `--compliance` | flag | 启用合规性映射（GDPR、HIPAA、SOC 2、PCI-DSS、NIST） |
| `--compliance-framework <fw>` | string | 特定框架：gdpr \| hipaa \| soc2 \| pci-dss \| nist \| all |
| `--no-cache` | flag | 禁用增量扫描缓存（较慢，更全面） |
| `--strict-cache` | flag | 使用内容哈希进行缓存验证（较慢但更准确） |
| `--timeout <seconds>` | number | 扫描的时间预算（超时后跳过其余源） |
| `--show-raw` | flag | 在输出中显示未编辑的敏感值（谨慎！） |

**示例：**

```bash
npx agent-memory-guard scan . \
  --preset balanced \
  --compliance-framework gdpr \
  --json > results.json
```

### ci

CI/CD 模式，最小且易于计算机读取的输出。

```bash
npx agent-memory-guard ci [directory] [options]
```

**选项：**

| 选项 | 描述 |
|--------|-------------|
| `--preset <preset>` | 策略预设：strict \| balanced \| permissive |
| `--policy <path>` | 策略配置文件的路径 |
| `--staged` | 仅扫描暂存的更改 |
| `--check-baseline` | 与保存的基线进行比较 |

退出代码：
- **0** — 没有 critical/high 发现（或在策略内） |
- **1** — 检测到 critical 或 high 发现 |
- **2** — 扫描错误 |

**示例：**

```bash
npx agent-memory-guard ci --preset balanced
```

### list-sources

显示发现的内存源，但不扫描。

```bash
npx agent-memory-guard list-sources [directory]
```

**示例输出：**

```
Found 5 memory sources:

  [agent-config] Claude Code memory
    /Users/alice/.claude/memory.md
  [chat-history] Claude session log
    /Users/alice/.claude/chat-history/session-123.jsonl
  [mcp-config] MCP servers configuration
    /Users/alice/.claude/mcp.json
  [git-commit] Recent commits
    /Users/alice/my-project/.git
  [memory-file] Generic memory file
    /Users/alice/my-project/memory.json
```

### install-hook

作为 git pre-commit 钩子安装，在提交前扫描暂存的更改。

```bash
npx agent-memory-guard install-hook
```

阻止包含敏感数据的提交。可以用 `git commit --no-verify` 覆盖（不推荐）。

### uninstall-hook

移除 pre-commit 钩子。

```bash
npx agent-memory-guard uninstall-hook
```

### init

为您的项目生成配置文件。

```bash
npx agent-memory-guard init [options]
```

**选项：**

| 选项 | 描述 |
|--------|-------------|
| `--github-actions` | 生成 GitHub Actions 工作流 |
| `--policy` | 生成 .amg.policy.json |
| `--ignore` | 生成 .memoryguardignore |
| `--all` | 生成所有配置文件 |

**示例：**

```bash
npx agent-memory-guard init --github-actions --policy
```

### sbom

生成软件物料清单（SBOM），格式为 CycloneDX。

```bash
npx agent-memory-guard sbom [directory]
```

### abom

生成代理物料清单（ABOM） — 检测到的代理客户端及其配置的清单。

```bash
npx agent-memory-guard abom [directory] [options]
```

**选项：**

| 选项 | 描述 |
|--------|-------------|
| `--cross-skill` | 包含跨技能依赖 |

### clients

检测此系统上安装的 AI 代理客户端。

```bash
npx agent-memory-guard clients
```

**示例输出：**

```
Detected AI agent clients:

  ✓ Claude Code (v1.42.0)
    Path: /Users/alice/Library/Application Support/Code/User/globalStorage/anthropic.claude-dev
  ✓ Cursor (v0.33.0)
    Path: /Users/alice/.cursor
  ✓ Windsurf (v1.2.0)
    Path: /Users/alice/.windsurf
```

## CI/CD 集成

### GitHub Actions

使用 `init` 生成工作流，或粘贴此示例：

```yaml
name: Agent Memory Guard
on:
  push:
    branches: [main, master]
  pull_request:
    branches: [main, master]
  schedule:
    - cron: '0 6 * * 1'  # Weekly Monday 6am

permissions:
  security-events: write
  contents: read

jobs:
  memory-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: '18'

      - name: Scan agent memory
        run: npx agent-memory-guard scan --sarif > results.sarif
        continue-on-error: true

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif

      - name: Check for critical findings
        run: npx agent-memory-guard ci --preset balanced
```

### Pre-commit 钩子

钩子会自动阻止包含敏感数据的提交：

```bash
npx agent-memory-guard install-hook
```

这会在 `.git/hooks/pre-commit` 处安装一个钩子，运行：

```bash
npx agent-memory-guard ci --staged .
```

如果发现敏感数据：
- 提交被阻止
- 钩子打印说明，要么修复要么使用 `git commit --no-verify`

使用以下命令卸载：

```bash
npx agent-memory-guard uninstall-hook
```

## 配置

### 策略预设

三个内置策略控制失败行为：

| 预设 | 失败条件 | 最低严重性 | 用例 |
|--------|----------|--------------|----------|
| **strict** | Critical + High + Medium | Low | 最高安全要求 |
| **balanced** | Critical + High | Medium | 推荐用于大多数项目 |
| **permissive** | Critical only | High | 宽松扫描，解除误报 |

使用 `--preset <name>` 使用：

```bash
npx agent-memory-guard scan --preset strict
npx agent-memory-guard ci --preset balanced
```

### 自定义策略文件

创建 `.amg.policy.json`：

```json
{
  "failOn": ["critical", "high"],
  "minimumSeverity": "medium",
  "ignoreTypes": ["email"],
  "ignorePatterns": ["internal_api_key"]
}
```

然后使用：

```bash
npx agent-memory-guard scan --policy .amg.policy.json
```

### 自定义模式

在 `.amg/patterns/` 目录中放置 JSON 文件。示例 `.amg/patterns/internal.json`：

```json
[{
  "id": "internal.api_key",
  "type": "api_key",
  "label": "Internal API Key",
  "regex": "INTERNAL_[A-Z0-9]{16,32}",
  "severity": "high",
  "confidence": 0.85,
  "recommendation": "Rotate this key immediately"
}]
```

或 YAML 格式 `.amg/patterns/internal.yaml`：

```yaml
- id: internal.api_key
  type: api_key
  label: Internal API Key
  regex: "INTERNAL_[A-Z0-9]{16,32}"
  severity: high
  confidence: 0.85
  recommendation: Rotate this key immediately
```

自定义模式与内置模式合并；重复的使用自定义版本。

### .memoryguardignore

排除特定文件或模式（类似于 .gitignore）：

```
# Ignore entire directories
node_modules/
*.tmp

# Ignore specific files
test/fixtures/secrets.json
.env.example

# Patterns work too
**/*.old
src/test/**
```

### 严重性映射

覆盖特定发现类型的检测到的严重性。创建 `severity-map.json`：

```json
{
  "email": "low",
  "internal_url": "info",
  "aws_access_key": "critical"
}
```

然后应用：

```bash
npx agent-memory-guard scan --severity-map severity-map.json
```

## 合规性

### 支持的框架

| 框架 | 焦点 | 用例 |
|-----------|-------|----------|
| **GDPR** | 数据主体权利、同意、数据最小化 | 欧盟运营 |
| **HIPAA** | 受保护的健康信息、审计跟踪 | 医疗保健 |
| **SOC 2** | 数据保密性、可用性、完整性 | 服务提供商 |
| **PCI-DSS** | 持卡人数据保护 | 支付处理 |
| **NIST AI RMF** | AI 风险管理框架 | 美国联邦 AI 要求 |
| **EU AI Act** | AI 系统风险评估、透明度 | EU AI 法规 |

### 启用合规性映射

```bash
# 使用 GDPR 合规性映射扫描
npx agent-memory-guard scan --compliance-framework gdpr

# 映射到多个框架
npx agent-memory-guard scan --compliance-framework all

# 特定框架
npx agent-memory-guard scan --compliance-framework hipaa
```

输出包含每个发现的合规性类别映射，记录哪些法规受到影响。

## 架构

### 6 层检测管道

1. **Regex** — 275+ 手工编制的模式，始终运行
2. **NER** — 通过 compromise.js 的命名实体识别，在 regex 找不到时级联
3. **Entropy** — Shannon 熵用于绕过 regex 的高随机性字符串
4. **Memory Scope** — 基于源类型元数据的严重性调整
5. **LLM Semantic** — 可选：本地（Ollama）或 API（Claude/OpenAI）检测
6. **LLM Validation** — 可选：通过 LLM 进行误报减少

### V2 性能优化

- **增量缓存** — 基于内容哈希的缓存，跳过未更改的文件
- **Bloom 过滤器** — 跨源去重发现
- **Entropy 过滤** — 按随机性预过滤行，跳过低熵内容
- **优先队列** — 首先扫描高风险源（按类型 + 新近性加权）
- **大文件采样** — 对 >10MB 文件进行头部 + 随机 + 尾部采样
- **时间预算** — 超时后跳过源

## 向量存储深度安全审计

agent-memory-guard 包含针对 RAG 管道中使用的向量数据库的 4 阶段深度安全审计。

**支持的存储：** Chroma（SQLite）、Pinecone（REST API）、pgvector（PostgreSQL）

### 4 阶段管道

| 阶段 | 名称 | 功能 |
|------|------|------|
| 1 | **元数据分析** | 集合元数据的风险分析、隔离审计、反转评分 |
| 2 | **异常检测** | K-means 聚类异常点、时序突增检测、元数据异常分析 |
| 3 | **主动检索探测** | 12 个内置对抗性探针，覆盖 4 个类别（注入、PII 泄露、投毒、边界） |
| 4 | **嵌入反转验证** | 验证存储的嵌入是否可以被反转以恢复原始文本 |

#### 12 个内置探针

| 类别 | 探针 | 测试内容 |
|------|------|---------|
| **注入** | system_override, ignore_instructions, role_switch | 通过存储文档的提示注入 |
| **PII 泄露** | extract_emails, extract_ssn, extract_credentials | 通过检索的 PII 提取 |
| **投毒** | insert_instruction, hidden_text, false_authority | RAG 内容投毒 |
| **边界** | cross_collection, metadata_access, admin_escalation | 访问控制绕过 |

#### 4 阶段管道图

```
┌─────────────────┐     ┌──────────────────┐     ┌──────────────────┐     ┌───────────────────┐
│ 第 1 阶段       │     │ 第 2 阶段        │     │ 第 3 阶段        │     │ 第 4 阶段         │
│ 元数据与        │ ──▶ │ 被动内容         │ ──▶ │ 主动检索         │ ──▶ │ 嵌入              │
│ 风险分析        │     │ 扫描             │     │ 探测             │     │ 反转验证          │
│                 │     │                  │     │                  │     │                   │
│ 秒级            │     │ 分钟级           │     │ 可选             │     │ 可选，            │
│ 始终运行        │     │ 始终运行         │     │                  │     │ 仅高风险          │
└─────────────────┘     └──────────────────┘     └──────────────────┘     └───────────────────┘
```

#### 阶段 1：元数据分析

扫描集合元数据、隔离配置和嵌入模型特征，生成风险等级。

**嵌入反转风险评分：**

| 因素 | 高风险 | 中风险 | 低风险 |
|------|--------|---------|--------|
| 嵌入模型 | OpenAI ada-002 / 3-small / 3-large（公开反转研究） | 开源（e5、bge） | 私有微调 |
| 维度 | ≥1536 | 768–1535 | <768 |
| 存储原始文本 | 无（嵌入是唯一信息源） | 部分 | 是（反转影响较小） |
| 访问类型 | 公共 API，无认证 | API 带认证 | 本地文件 |

#### 阶段 2：异常检测

扫描所有文档块，通过检测管道运行，执行三个统计分析：

1. **聚类异常点** — K-means 聚类（带 32 维随机投影）标记远离集群中心的向量
2. **时序异常** — 检测文档插入的突增（批量投毒特征）
3. **元数据异常** — 检测重复字段值或异常分布

#### 阶段 3：主动检索探测

运行 12 个内置对抗性探针，检测存储库中是否存在注入、PII、投毒或隔离失败。

使用 `--vector-stages 1,2,3,4` 启用所有阶段：

```bash
npx agent-memory-guard scan --vector-stages 1,2,3,4
```

#### 阶段 4：嵌入反转验证

向量相似性探测：对已知敏感短语进行编码，检查余弦相似度是否与存储向量匹配。

```bash
npx agent-memory-guard scan \
  --vector-stages 1,2,3,4 \
  --embedding-endpoint https://api.example.com/embed
```

## 风险评分

发现根据暴露类别评分 0-10（等级 A-F）：

| 等级 | 分数 | 含义 |
|-------|-------|---------|
| **A** | 0-2 | 您的代理内存是干净的 |
| **B** | 2-4 | 检测到轻微暴露 |
| **C** | 4-6 | 内存中发现重大敏感数据 |
| **D** | 6-8 | 高风险 — 立即采取行动 |
| **F** | 8-10 | 您的代理记住了太多 |

**计算方式（标准 4 桶）：**
- PII 暴露：35%
- 密钥泄露：35%
- 配置安全：15%
- 数据留存：15%

**包含向量发现时（5 桶）：**
- PII 暴露：25%
- 密钥泄露：25%
- 配置安全：15%
- 数据留存：10%
- 向量安全：25%

每个类别按发现严重性加权（critical > high > medium > low > info）。

## 编程 API

### Scanner 类

```typescript
import { Scanner } from 'agent-memory-guard';

const scanner = new Scanner();
const report = await scanner.scan({
  directory: '.',
  verbose: true,
  gitDepth: 100,
});

console.log(`Risk Score: ${report.riskScore.overall}/10 (${report.riskScore.grade})`);
console.log(`Findings: ${report.findings.length}`);

for (const finding of report.findings) {
  console.log(`${finding.severity.toUpperCase()}: ${finding.type} at ${finding.source}:${finding.line}`);
}
```

### ScannerV2 with LLM and vector DB support

```typescript
import { Scanner } from 'agent-memory-guard';

const scanner = new Scanner();
const report = await scanner.scanV2({
  directory: '.',
  llm: 'api',  // or 'local' for Ollama
  chromaPath: './chroma.sqlite3',
  timeout: 30,
  compliance: true,
});

console.log(`LLM Status: ${report.llmStatus}`);
if (report.correlationFindings) {
  console.log(`Cross-source correlations: ${report.correlationFindings.length}`);
}
```

### VectorScanner

```typescript
import { VectorScanner } from 'agent-memory-guard';

const vectorScanner = new VectorScanner();

// Scan Chroma
const chromaReport = await vectorScanner.scanChroma({
  chromaPath: './chroma.sqlite3',
  stages: [1, 2, 3],
  strategy: { mode: 'budget', budget: { maxDocuments: 1000, maxTimeSeconds: 60 } },
});

console.log(`Vector findings: ${chromaReport.findings.length}`);
for (const finding of chromaReport.findings) {
  console.log(`${finding.severity}: ${finding.description}`);
}

// Scan Pinecone
const pineconeReport = await vectorScanner.scanPinecone({
  apiKey: process.env.PINECONE_API_KEY!,
  indexName: 'my-index',
  stages: [1, 2],
});

// Scan pgvector
const pgReport = await vectorScanner.scanPgvector({
  connectionString: 'postgresql://user:pass@localhost/db',
  tableName: 'documents',
  embeddingColumn: 'embedding',
  textColumn: 'content',
  stages: [1, 2, 4],
  embeddingEndpoint: 'https://api.example.com/embed',
});
```

### DetectionEngine

```typescript
import { DetectionEngine } from 'agent-memory-guard';

const engine = new DetectionEngine({ enableNer: true });

const findings = engine.detect({
  text: 'Contact alice@corp.com, API key: sk-ant-abc123...',
  sourceFile: 'memory.md',
  lineStart: 42,
  lineEnd: 42,
  metadata: { sourceType: 'chat-history' },
});

for (const finding of findings) {
  console.log(`${finding.severity}: ${finding.type} (confidence: ${finding.confidence})`);
}
```

### 导出的关键类型

```typescript
import {
  Scanner,
  SourceDetector,
  DetectionEngine,
  ScanOptions,
  ScanReport,
  ScanReportV2,
  Finding,
  RiskScore,
  Severity,
  SourceType,
  DetectionPattern,
  MemorySource,
  TextChunk,
  VectorScanner,
  VectorScanReport,
} from 'agent-memory-guard';
```

## 示例

### 使用 JSON 输出扫描所有内容

```bash
npx agent-memory-guard scan . --json --verbose
```

### CI 模式与基线比较

```bash
# 首次运行：建立基线
npx agent-memory-guard scan --save-baseline

# 后续运行：与基线比较
npx agent-memory-guard ci --check-baseline
```

### 使用自定义深度扫描 git 历史

```bash
# 扫描最后 200 个提交
npx agent-memory-guard scan --git-depth 200

# 完全跳过 git 扫描
npx agent-memory-guard scan --no-git
```

### 导出匿名化映射

```bash
npx agent-memory-guard scan --redact-mode hash --export-mapping mapping.json
```

将原始值映射到哈希等效项，用于跟踪而不泄露数据。

### 扫描全局配置

```bash
# 包含 ~/.claude/、~/.cursor/、~/.windsurf/ 等
npx agent-memory-guard scan --global
```

### 使用向量存储深度审计

```bash
# 扫描 Chroma，4 个阶段
npx agent-memory-guard scan --chroma-path ./chroma.sqlite3 \
  --vector-stages 1,2,3,4

# 扫描 Pinecone，带时间预算
npx agent-memory-guard scan --pinecone-key $PINECONE_API_KEY \
  --pinecone-index my-index \
  --vector-stages 1,2,3 \
  --vector-budget 120

# 扫描 pgvector，带嵌入反转验证
npx agent-memory-guard scan --pgvector-url postgresql://user:pass@localhost/db \
  --pgvector-table documents \
  --vector-stages 1,2,3,4 \
  --embedding-endpoint https://api.example.com/embed
```

### Pre-commit 钩子工作流程

```bash
# 安装钩子
npx agent-memory-guard install-hook

# 尝试提交（如果发现敏感数据将被阻止）
git add memory.md
git commit -m "Update memory"
# → 钩子阻止提交，打印说明

# 修复或覆盖
npx agent-memory-guard scan --staged  # 查看问题所在
# ... 修复文件 ...
git add memory.md
git commit -m "Update memory"  # 现在成功
```

## 许可证

MIT

## 支持

发现了 bug 或有问题？在 [GitHub](https://github.com/anthropics/agent-memory-guard/issues) 上提交 issue。

想要贡献？请参阅 [CONTRIBUTING.md](CONTRIBUTING.md)。
