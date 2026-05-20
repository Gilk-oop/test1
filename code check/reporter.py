"""
报告生成器 - 统一输出格式: 缺陷扫描报告 + 修复代码 + 测试用例
"""

import os
from typing import List
from datetime import datetime
from scanner import ScanResult, Defect


class Reporter:
    """Markdown格式报告生成器"""

    def generate_full_report(
        self,
        scan_results: List[ScanResult],
        output_path: str = None,
    ) -> str:
        """
        生成完整的缺陷扫描 + 修复 + 测试报告
        返回 Markdown 字符串，同时写入文件
        """
        sections = []

        # 封面
        sections.append(self._build_header(scan_results))

        # 总览
        sections.append(self._build_overview(scan_results))

        # 缺陷详细列表
        sections.append(self._build_defect_list(scan_results))

        # 修复代码
        sections.append(self._build_fix_section(scan_results))

        # 单元测试
        sections.append(self._build_test_section(scan_results))

        # 修复指引
        sections.append(self._build_guide())

        report = "\n\n".join(sections)

        if output_path:
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(report)

        return report

    def _build_header(self, scan_results: List[ScanResult]) -> str:
        total_files = len(scan_results)
        total_defects = sum(len(r.defects) for r in scan_results)
        total_high = sum(r.high_count for r in scan_results)
        total_medium = sum(r.medium_count for r in scan_results)
        total_low = sum(r.low_count for r in scan_results)

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        return f"""# 🔍 代码缺陷自动扫描报告

---

**生成时间**: {now}
**扫描文件数**: {total_files}
**发现缺陷总数**: {total_defects}
**风险分布**: 🔴 高风险 {total_high} | 🟡 中风险 {total_medium} | 🟢 低风险 {total_low}

---

> ⚠️ 本报告由代码缺陷自动巡检+修复Agent自动生成
> 修复代码保持原有业务逻辑不变，可直接替换运行
"""

    def _build_overview(self, scan_results: List[ScanResult]) -> str:
        lines = [
            "## 📊 一、扫描总览",
            "",
            "| 文件 | 语言 | 行数 | 高风险 | 中风险 | 低风险 | 合计 |",
            "|------|------|------|--------|--------|--------|------|",
        ]

        for r in scan_results:
            fname = os.path.basename(r.file_path)
            lines.append(
                f"| [{fname}]({r.file_path}) "
                f"| {r.language} "
                f"| {r.total_lines} "
                f"| {r.high_count} "
                f"| {r.medium_count} "
                f"| {r.low_count} "
                f"| {len(r.defects)} |"
            )

        # 汇总统计
        total_files = len(scan_results)
        total_defects = sum(len(r.defects) for r in scan_results)
        total_high = sum(r.high_count for r in scan_results)
        total_medium = sum(r.medium_count for r in scan_results)
        total_low = sum(r.low_count for r in scan_results)
        lines.append(
            f"| **合计 ({total_files} 文件)** "
            f"| - "
            f"| - "
            f"| **{total_high}** "
            f"| **{total_medium}** "
            f"| **{total_low}** "
            f"| **{total_defects}** |"
        )

        # 按类型统计
        type_stats = {"syntax": 0, "security": 0, "performance": 0, "logic": 0}
        for r in scan_results:
            for d in r.defects:
                if d.defect_type in type_stats:
                    type_stats[d.defect_type] += 1

        lines.extend([
            "",
            "### 缺陷类型分布",
            "",
            "| 类型 | 数量 | 说明 |",
            "|------|------|------|",
            f"| 语法规范 | {type_stats['syntax']} | 缩进、命名、注释、格式等代码规范问题 |",
            f"| 安全漏洞 | {type_stats['security']} | SQL注入、XSS、硬编码密钥、权限漏洞 |",
            f"| 性能隐患 | {type_stats['performance']} | 冗余循环、低效IO、内存泄漏、不优算法 |",
            f"| 逻辑缺陷 | {type_stats['logic']} | 边界条件缺失、异常未捕获、空值风险 |",
        ])

        return "\n".join(lines)

    def _build_defect_list(self, scan_results: List[ScanResult]) -> str:
        lines = [
            "## 📋 二、缺陷详细列表",
            "",
            "| 位置 | 风险 | 类型 | 问题 | 说明 | 修复建议 |",
            "|------|------|------|------|------|----------|",
        ]

        for r in scan_results:
            # 按风险排序
            risk_order = {"high": 0, "medium": 1, "low": 2}
            sorted_defects = sorted(r.defects, key=lambda d: risk_order.get(d.risk_level, 3))

            if sorted_defects:
                lines.append(f"| **--- [{os.path.basename(r.file_path)}]({r.file_path}) ---** | | | | | |")
                for d in sorted_defects:
                    lines.append(d.to_markdown_row())

        return "\n".join(lines)

    def _build_fix_section(self, scan_results: List[ScanResult]) -> str:
        lines = [
            "## 🔧 三、修复代码",
            "",
            "> 以下修复代码保持原有业务逻辑不变，仅修复缺陷点。可直接替换原文件运行。",
            "",
        ]

        has_fixes = False
        for r in scan_results:
            if r.fix_patches:
                has_fixes = True
                fname = os.path.basename(r.file_path)
                lines.append(f"### 📝 {fname}")
                lines.append(f"**文件**: `{r.file_path}`")
                lines.append(f"**修复数量**: {len(r.fix_patches)} 处")
                lines.append("")

                risk_order = {"high": 0, "medium": 1, "low": 2}
                sorted_fixes = sorted(
                    r.fix_patches,
                    key=lambda f: risk_order.get(
                        next(
                            (d.risk_level for d in r.defects if d.line_number == f["line_number"]),
                            "low"
                        ),
                        3
                    )
                )

                for fix in sorted_fixes:
                    lines.append(f"#### 行 {fix['line_number']}: {fix['title']}")
                    lines.append("")
                    lines.append("```diff")
                    lines.append(f"- {fix['original'].strip()}")
                    lines.append(f"+ {fix['fixed'].strip()}")
                    lines.append("```")
                    lines.append(f"**说明**: {fix['description']}")
                    lines.append("")

        if not has_fixes:
            lines.append("*未发现可自动修复的缺陷，或所有缺陷需人工评估。*")

        return "\n".join(lines)

    def _build_test_section(self, scan_results: List[ScanResult]) -> str:
        lines = [
            "## 🧪 四、单元测试用例",
            "",
            "> 以下测试用例针对修复后的代码，验证修复有效性。",
            "",
        ]

        has_tests = False
        for r in scan_results:
            if r.test_cases:
                has_tests = True
                fname = os.path.basename(r.file_path)
                lines.append(f"### 测试: {fname}")
                lines.append(f"**测试用例数**: {len(r.test_cases)}")
                lines.append("")

                for test in r.test_cases:
                    lines.append(f"#### `{test['name']}`")
                    lines.append(f"**目标缺陷**: {test['target']}")
                    lines.append(f"**语言**: {test['language']}")
                    lines.append("")
                    lines.append("```" + test['language'])
                    lines.append(test['code'])
                    lines.append("```")
                    lines.append("")

        if not has_tests:
            lines.append("*当前未生成测试用例（无可自动生成测试的缺陷类型）。*")

        return "\n".join(lines)

    def _build_guide(self) -> str:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return f"""## 🚀 五、修复指引

### 操作方法

1. **查看缺陷列表** → 逐个确认每条缺陷是否为真实问题
2. **应用修复代码** → 将 diff 中的 `+` 行替换对应 `-` 行
3. **运行单元测试** → 验证修复未引入回归
4. **Code Review** → 人工审核自动修复的代码
5. **重扫验证** → 再次运行扫描确认缺陷已消除

### 运行测试

```bash
# Python 项目
cd <项目目录>
python -m pytest test_*.py -v

# JavaScript/TypeScript 项目
npx jest test_*.test.js --verbose

# Kotlin/Java (Android)
./gradlew test

# SQL 验证脚本
# 在数据库管理工具中执行 test_*.sql
```

### 安全修复注意事项

- **环境变量**: 修复硬编码密钥后，需在部署环境设置对应的环境变量
- **SQL注入**: 确保所有用户输入使用参数化查询，不要回退到字符串拼接
- **XSS**: 前端输出始终使用 `textContent` 或安全的模板引擎
- **日志**: 异常处理中添加日志记录，便于问题追踪

---

*报告结束 — 生成时间: {now}*
"""
