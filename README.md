# RuleSmith

自用网络规则整合与订阅转发工具。

- **极简原则**：一个二进制、一份配置、一个循环。不做复杂服务化，不做运行时状态机。
- **可靠性**：并发抓取、硬校验拦截（空/错误页/坏结构）、体积护栏回退、整树原子发布（symlink swap）。
- **标准契约**：规则标准化归一化，支持 ruleset / clash-provider / domainset / mrs / other-rules / adguard 六类产物及订阅原文直通。

---

## 快速上手

### 1. 编译
```bash
go build -o rulesmith ./cmd/rulesmith
```

### 2. 配置
参考 [`rulesmith.example.toml`](rulesmith.example.toml) 编写 `/data/rulesmith.toml`：
```toml
[general]
data        = "/data"
interval    = "30m"
concurrency = 4
timeout     = "20s"
log_level   = "info"

[[source]]
id     = "ad-list"
url    = "https://raw.githubusercontent.com/GeQ1an/Rules/master/QuantumultX/Filter/AdBlock.list"
expect = "ruleset"

[[target]]
id      = "ad-rules"
kind    = "ruleset"
sources = ["ad-list"]
action  = "REJECT"
out     = "results/rules/AD_RuleSet_Integrated.list"
```

### 3. 执行
* **单次构建**：
  ```bash
  ./rulesmith build --config=rulesmith.toml
  # 遇到体积异常缩减但确认正常时强制更新基线：
  ./rulesmith build --config=rulesmith.toml --force
  ```
* **常驻守护模式**：
  ```bash
  ./rulesmith run --config=rulesmith.toml
  ```

---

## 架构与测试

所有模块均采用严谨的 TDD 驱动开发，覆盖 100% 关键路径：
* `internal/config`：严格模式 TOML 解析、环境变量检查与 Target 引用声明序校验。
* `internal/fetch`：带并发限制、超时控制、解压及逐源 UA 覆盖的 HTTP 抓取与防路径穿透本地读取。
* `internal/check`：空响应、错误页签名、格式合法性三条硬校验。
* `internal/guard`：体积波动护栏（<10% 熔断）与小源底线兜底。
* `internal/normalize`：规则表归一化、修饰符保留、IPv6 支持与每 target 独立去重。
* `internal/render`：6 类产物及订阅直通格式生成。
* `internal/publish`：全量树准备、原子符号链接切换与旧版本保留。
* `test/`：端到端（E2E）集成测试。

详细规范与方案请参考：
- [RuleSmith 实施方案](docs/rulesmith.md)
- [现状审计与功能点](docs/feature-inventory.md)
