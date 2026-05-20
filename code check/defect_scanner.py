#!/usr/bin/env python3
"""
代码缺陷自动巡检 + 修复Agent -- 主入口

用法:
    # 扫描单个文件
    python defect_scanner.py <文件路径>

    # 扫描整个目录
    python defect_scanner.py <目录路径> --recursive

    # 指定输出路径
    python defect_scanner.py <路径> -o report.md

    # 同时生成测试文件
    python defect_scanner.py <路径> --generate-tests

工作流程:
    1. 语法错误 & 代码规范问题
    2. 安全漏洞 (SQL注入、XSS、硬编码密钥等)
    3. 性能隐患 (冗余循环、低效IO、内存泄漏等)
    4. 逻辑缺陷 (边界条件、异常捕获、空值风险)

输出:
    - 缺陷扫描报告 (Markdown)
    - 修复代码 (可直接替换)
    - 单元测试用例
"""

import argparse
import os
import sys
import re as _re
from pathlib import Path

from scanner import scan_file, scan_directory, ScanResult, Defect
from fixer import AutoFixer
from test_gen import TestGenerator
from reporter import Reporter

# 处理 Windows GBK 控制台编码问题
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def _p(text: str = "") -> None:
    """安全打印"""
    try:
        print(text)
    except UnicodeEncodeError:
        cleaned = _re.sub(r'[^\x00-\x7F一-鿿　-〿＀-￯ -⁯]+', '[.]', text)
        try:
            print(cleaned)
        except Exception:
            print(text.encode("ascii", errors="replace").decode("ascii"))


def main():
    parser = argparse.ArgumentParser(
        description="代码缺陷自动巡检 + 修复Agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python defect_scanner.py main.py
  python defect_scanner.py src/ --recursive
  python defect_scanner.py app/ -r -o report.md
  python defect_scanner.py api.py --generate-tests -o full_report.md
        """,
    )

    parser.add_argument("target", help="要扫描的文件或目录路径")
    parser.add_argument("-r", "--recursive", action="store_true", help="递归扫描目录（target为目录时有效）")
    parser.add_argument("-o", "--output", default=None, help="报告输出路径 (默认: 保存到目标目录)")
    parser.add_argument("--generate-tests", action="store_true", help="生成单元测试文件")
    parser.add_argument("--test-dir", default=None, help="测试文件输出目录")
    parser.add_argument("--exclude", nargs="*", default=None, help="排除目录或文件模式")
    parser.add_argument("--only", choices=["syntax", "security", "performance", "logic"], nargs="*", default=None,
                        help="仅运行指定的扫描类型 (默认: 全部4项)")
    parser.add_argument("--json", action="store_true", help="同时输出 JSON 格式报告")

    args = parser.parse_args()
    target = os.path.abspath(args.target)

    if not os.path.exists(target):
        _p(f"[ERROR] 路径不存在: {target}")
        sys.exit(1)

    # ============================================================
    # 扫描阶段
    # ============================================================
    _p("=" * 60)
    _p("  [Scan] 代码缺陷自动巡检 + 修复Agent")
    _p("=" * 60)
    _p()

    results: list = []

    if os.path.isfile(target):
        _p(f"[FILE] 扫描文件: {target}")
        result = scan_file(target)
        if result:
            results.append(result)
        else:
            _p(f"[WARN] 该文件类型暂不支持或有读取错误: {target}")
    elif os.path.isdir(target):
        if args.recursive:
            _p(f"[DIR] 递归扫描目录: {target}")
            exclude = args.exclude or [
                "__pycache__", ".git", "node_modules", ".gradle", "build",
                "dist", ".next", "vendor", "target", "obj", "bin",
            ]
            results = scan_directory(target, exclude)
            _p(f"      已扫描 {len(results)} 个包含缺陷的文件")
        else:
            _p(f"[INFO] 目标为目录，请添加 --recursive/-r 参数进行递归扫描")
            _p(f"      或指定具体文件路径")
            sys.exit(0)

    if not results:
        _p("[OK] 未发现缺陷，代码质量良好！")
        return

    # 应用过滤 (--only)
    if args.only:
        for r in results:
            r.defects = [d for d in r.defects if d.defect_type in args.only]
        results = [r for r in results if r.defects]

    if not results:
        _p("[OK] 指定类型的缺陷扫描完成，未发现问题。")
        return

    total_defects = sum(len(r.defects) for r in results)
    total_high = sum(r.high_count for r in results)
    total_medium = sum(r.medium_count for r in results)
    total_low = sum(r.low_count for r in results)

    _p(f"\n[RESULT] 扫描结果: {len(results)} 个文件, {total_defects} 个缺陷")
    _p(f"  HIGH: {total_high}  MEDIUM: {total_medium}  LOW: {total_low}")

    # ============================================================
    # 修复阶段
    # ============================================================
    _p("\n[FIX] 生成修复代码...")
    fixer = AutoFixer()

    for r in results:
        try:
            with open(r.file_path, "r", encoding="utf-8", errors="replace") as f:
                original_lines = f.read().split("\n")
        except Exception:
            continue

        for defect in r.defects:
            fixes = fixer.generate_fixes([defect], original_lines)
            if fixes:
                r.fix_patches.extend(fixes)

    total_fixes = sum(len(r.fix_patches) for r in results)
    _p(f"      已生成 {total_fixes} 处修复方案")

    # ============================================================
    # 测试生成阶段
    # ============================================================
    if args.generate_tests:
        _p("\n[TEST] 生成单元测试...")
        test_gen = TestGenerator()
        test_dir = args.test_dir or os.path.dirname(target) if os.path.isfile(target) else target

        for r in results:
            test_path = test_gen.generate_test_file(r, test_dir)
            if test_path:
                _p(f"      -> {test_path}")

    # ============================================================
    # 报告生成阶段
    # ============================================================
    _p("\n[REPORT] 生成报告...")

    reporter = Reporter()

    # 确定输出路径
    if args.output:
        output_path = args.output
    else:
        base = os.path.splitext(os.path.basename(target))[0] if os.path.isfile(target) else os.path.basename(target.rstrip("/\\"))
        output_path = os.path.join(os.path.dirname(target) if os.path.isfile(target) else target, f"{base}_缺陷扫描报告.md")

    report = reporter.generate_full_report(results, output_path)
    _p(f"        报告已保存: {output_path}")

    # JSON 报告
    if args.json:
        import json
        from datetime import datetime
        json_path = output_path.replace(".md", ".json")
        json_data = {
            "scan_time": datetime.now().isoformat(),
            "target": target,
            "total_files": len(results),
            "total_defects": total_defects,
            "risk_distribution": {"high": total_high, "medium": total_medium, "low": total_low},
            "files": [
                {
                    "path": r.file_path,
                    "language": r.language,
                    "lines": r.total_lines,
                    "defects": [
                        {
                            "line": d.line_number,
                            "type": d.defect_type,
                            "risk": d.risk_level,
                            "title": d.title,
                            "description": d.description,
                            "suggestion": d.suggestion,
                            "snippet": d.code_snippet,
                        }
                        for d in r.defects
                    ],
                    "fix_count": len(r.fix_patches),
                }
                for r in results
            ],
        }
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(json_data, f, ensure_ascii=False, indent=2)
        _p(f"        JSON报告: {json_path}")

    # ============================================================
    # 打印摘要到控制台
    # ============================================================
    _p("\n" + "=" * 60)
    _p("  [SUMMARY] 缺陷扫描摘要")
    _p("=" * 60)

    risk_label = {"high": "[HIGH]", "medium": "[MED]", "low": "[LOW]"}

    for r in results:
        _p(f"\n  [FILE] {os.path.basename(r.file_path)} ({r.language}, {r.total_lines} 行)")
        if not r.defects:
            _p("     [OK] 无缺陷")
            continue
        for d in r.defects:
            label = risk_label.get(d.risk_level, "[?]")
            _p(f"     {label} L{d.line_number:04d} [{d.defect_type}] {d.title}")
            _p(f"        {d.description[:100]}")

    _p(f"\n  Report: {output_path}")
    _p(f"  Fixes: {total_fixes}")
    _p(f"  Tests: {'generated' if args.generate_tests else 'use --generate-tests to generate'}")
    _p()


if __name__ == "__main__":
    main()
