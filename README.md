# RuleSmith

自用网络规则整合与订阅转发工具。

- **极简原则**：一个二进制、一份配置、一个循环。不做复杂服务化，不做运行时状态机。
- **可靠性**：并发抓取、硬校验拦截（空/错误页/坏结构）、体积护栏回退、整树原子发布（symlink swap）。
- **标准契约**：规则标准化归一化，支持 ruleset / clash-provider / domainset / mrs / other-rules / adguard 六类产物及订阅原文直通。

详细设计与规范请参考：
- [RuleSmith 实施方案](docs/rulesmith.md)
- [现状审计与功能点](docs/feature-inventory.md)
