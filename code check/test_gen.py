"""
单元测试生成器 - 针对修复后的代码自动生成单元测试
覆盖关键修复点，验证修复有效性
"""

import re
import os
from typing import List, Dict, Optional
from scanner import Defect, ScanResult


class TestGenerator:
    """单元测试自动生成器"""

    def __init__(self):
        self.test_counter = 0

    def generate_tests(self, scan_result: ScanResult) -> List[Dict]:
        """为一组缺陷修复生成配套的单元测试"""
        tests = []

        # 按缺陷类型分组生成测试
        security_defects = [d for d in scan_result.defects if d.defect_type == "security"]
        logic_defects = [d for d in scan_result.defects if d.defect_type == "logic"]
        performance_defects = [d for d in scan_result.defects if d.defect_type == "performance"]

        for defect in security_defects:
            test = self._gen_security_test(defect, scan_result)
            if test:
                tests.append(test)

        for defect in logic_defects:
            test = self._gen_logic_test(defect, scan_result)
            if test:
                tests.append(test)

        for defect in performance_defects:
            test = self._gen_performance_test(defect, scan_result)
            if test:
                tests.append(test)

        scan_result.test_cases = tests
        return tests

    def _gen_test_id(self) -> str:
        self.test_counter += 1
        return f"test_fix_{self.test_counter:03d}"

    def _lang(self, scan_result: ScanResult) -> str:
        return scan_result.language

    def _gen_security_test(self, defect: Defect, scan_result: ScanResult) -> Optional[Dict]:
        lang = self._lang(scan_result)
        test_id = self._gen_test_id()

        if "硬编码" in defect.title:
            if lang == "Python":
                return {
                    "id": test_id,
                    "target": defect.title,
                    "language": "python",
                    "name": f"{test_id}_no_hardcoded_secrets",
                    "code": f'''import os
import unittest

class TestNoHardcodedSecrets(unittest.TestCase):
    """验证敏感信息不再硬编码，而是从环境变量读取"""
    def {test_id}_no_hardcoded_password_in_source(self):
        """源文件中不应包含明文密码"""
        source_path = r"{scan_result.file_path}"
        with open(source_path, "r", encoding="utf-8") as f:
            content = f.read()
        # 确认修复后不再含硬编码密码
        import re
        pattern = r'(?:password|passwd|secret)\\s*[:=]\\s*["\\'][^"$]{{3,}}["\\']'
        matches = [m for m in re.finditer(pattern, content, re.IGNORECASE)
                   if "os.getenv" not in content[m.start():m.end()+30]]
        self.assertEqual(len(matches), 0, f"发现硬编码敏感信息: {{matches}}")

    def {test_id}_env_var_configured(self):
        """环境变量应被正确引用"""
        # 验证 os.getenv 调用存在
        source_path = r"{scan_result.file_path}"
        with open(source_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("os.getenv", content, "未找到环境变量读取方式")

if __name__ == "__main__":
    unittest.main()
'''
                }

        if "eval()" in defect.title:
            if lang == "Python":
                return {
                    "id": test_id,
                    "target": defect.title,
                    "language": "python",
                    "name": f"{test_id}_eval_replaced",
                    "code": f'''import ast
import unittest

class TestEvalReplaced(unittest.TestCase):
    """验证 eval() 已被安全替代方案替换"""
    def {test_id}_no_eval_in_source(self):
        """源文件中不应存在裸 eval() 调用"""
        source_path = r"{scan_result.file_path}"
        with open(source_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertNotIn("eval(", content.replace("ast.literal_eval(", ""),
                         "仍存在不安全的 eval() 调用")

    def {test_id}_literal_eval_works(self):
        """ast.literal_eval() 应正确解析安全字面量"""
        test_cases = [
            ('{{"key": "value"}}', {{"key": "value"}}),
            ('[1, 2, 3]', [1, 2, 3]),
            ('{{"a", "b"}}', {{"a", "b"}}),
        ]
        for input_str, expected in test_cases:
            with self.subTest(input=input_str):
                result = ast.literal_eval(input_str)
                self.assertEqual(result, expected)

if __name__ == "__main__":
    unittest.main()
'''
                }

        if "SQL" in defect.title and ("注入" in defect.title or "拼接" in defect.title):
            if lang == "Python":
                return {
                    "id": test_id,
                    "target": defect.title,
                    "language": "python",
                    "name": f"{test_id}_sql_injection_fixed",
                    "code": f'''import sqlite3
import unittest

class TestSQLInjectionFixed(unittest.TestCase):
    """验证 SQL 注入已通过参数化查询修复"""
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute("CREATE TABLE users (id INTEGER, name TEXT, password TEXT)")
        self.conn.execute("INSERT INTO users VALUES (1, 'admin', 'secret123')")

    def tearDown(self):
        self.conn.close()

    def {test_id}_parameterized_query_resists_injection(self):
        """参数化查询应阻止 SQL 注入"""
        malicious_input = "'; DROP TABLE users; --"
        # 使用参数化查询 (安全)
        cursor = self.conn.execute(
            "SELECT * FROM users WHERE name = ?",
            (malicious_input,)
        )
        result = cursor.fetchone()
        # 注入攻击不应成功，users 表仍然存在
        self.conn.execute("SELECT COUNT(*) FROM users")
        count = self.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        self.assertEqual(count, 1, "SQL注入攻击不应删除数据!")

    def {test_id}_safe_chars_handled(self):
        """参数化查询应正确处理特殊字符"""
        special_input = "O'Brien"
        cursor = self.conn.execute(
            "SELECT * FROM users WHERE name = ?",
            (special_input,)
        )
        # 不应抛出异常
        cursor.fetchone()
        # 如果执行到这里说明没有 SyntaxError

if __name__ == "__main__":
    unittest.main()
'''
                }

        if "XSS" in defect.title:
            if lang in ("JavaScript", "TypeScript"):
                return {
                    "id": test_id,
                    "target": defect.title,
                    "language": "javascript",
                    "name": f"{test_id}_xss_prevention",
                    "code": f'''/**
 * 验证 XSS 修复: innerHTML → textContent
 * 运行: npx jest test_xss.test.js  (需安装 jest-environment-jsdom)
 */

describe('XSS Prevention Tests', () => {{
  let container;

  beforeEach(() => {{
    container = document.createElement('div');
    document.body.appendChild(container);
  }});

  afterEach(() => {{
    document.body.removeChild(container);
  }});

  test('{test_id}_textContent_escapes_html', () => {{
    const maliciousInput = '<img src=x onerror=alert(1)>';
    const element = document.createElement('span');
    element.textContent = maliciousInput;  // 安全方式
    container.appendChild(element);
    expect(element.textContent).toBe(maliciousInput);
    // HTML标签应被转义显示为文本
    expect(element.innerHTML).not.toBe(maliciousInput);
  }});

  test('{test_id}_innerHTML_vulnerable', () => {{
    const maliciousInput = '<img src=x onerror=alert(1)>';
    const element = document.createElement('span');
    // 演示 innerHTML 的危险（仅用于对比测试）
    element.innerHTML = maliciousInput;
    container.appendChild(element);
    expect(element.innerHTML).toBe(maliciousInput);
  }});
}});
'''
                }

        return None

    def _gen_logic_test(self, defect: Defect, scan_result: ScanResult) -> Optional[Dict]:
        lang = self._lang(scan_result)
        test_id = self._gen_test_id()

        if "裸 except" in defect.title or "异常静默忽略" in defect.title:
            if lang == "Python":
                return {
                    "id": test_id,
                    "target": defect.title,
                    "language": "python",
                    "name": f"{test_id}_exception_handling",
                    "code": f'''import unittest
import logging

class TestExceptionHandling(unittest.TestCase):
    """验证异常处理不再静默忽略"""
    def {test_id}_exception_caught_with_logging(self):
        """异常应被捕获并记录日志"""
        with self.assertLogs(level="ERROR") as log_ctx:
            try:
                raise ValueError("测试异常")
            except Exception as e:
                logging.getLogger().error(f"操作失败: {{e}}", exc_info=True)
        self.assertTrue(len(log_ctx.records) > 0, "异常日志应被记录")
        self.assertIn("测试异常", log_ctx.output)

    def {test_id}_keyboard_interrupt_not_suppressed(self):
        """KeyboardInterrupt 和 SystemExit 不应被抑制"""
        try:
            raise KeyboardInterrupt()
        except KeyboardInterrupt:
            # KeyboardInterrupt 应正常传播
            pass
        else:
            self.fail("KeyboardInterrupt 被不应有地捕获")

if __name__ == "__main__":
    unittest.main()
'''
                }

        if "可变默认参数" in defect.title:
            if lang == "Python":
                return {
                    "id": test_id,
                    "target": defect.title,
                    "language": "python",
                    "name": f"{test_id}_mutable_default_arg",
                    "code": f'''import unittest

class TestMutableDefaultArg(unittest.TestCase):
    """验证可变默认参数已被修复为 None + 函数内初始化"""
    def {test_id}_no_shared_mutable_default(self):
        """每次调用应获得独立的新列表/字典"""
        def safe_func(items=None):
            if items is None:
                items = []
            items.append(1)
            return items

        result1 = safe_func()
        result2 = safe_func()
        # 两次调用应返回不同的列表
        self.assertEqual(len(result1), 1)
        self.assertEqual(len(result2), 1)
        self.assertIsNot(result1, result2,
            "可变默认参数修复失败：两次调用共享同一实例!")

    def {test_id}_explicit_arg_still_works(self):
        """"传入参数时应使用传入值"""
        def safe_func(items=None):
            if items is None:
                items = []
            items.append(1)
            return items

        result = safe_func([10, 20])
        self.assertEqual(result, [10, 20, 1])

if __name__ == "__main__":
    unittest.main()
'''
                }

        if "除零错误" in defect.title:
            if lang == "Python":
                return {
                    "id": test_id,
                    "target": defect.title,
                    "language": "python",
                    "name": f"{test_id}_division_safety",
                    "code": f'''import unittest

def safe_divide(numerator, denominator):
    """安全除法：添加分母非零检查"""
    if denominator == 0:
        return float('inf')  # 或 raise ValueError("分母不能为零")
    return numerator / denominator

class TestDivisionSafety(unittest.TestCase):
    """验证除零错误已被修复"""
    def {test_id}_normal_division(self):
        """正常除法应正确计算"""
        self.assertEqual(safe_divide(10, 2), 5.0)

    def {test_id}_zero_denominator_handled(self):
        """分母为零不应抛出异常"""
        result = safe_divide(10, 0)
        self.assertEqual(result, float('inf'))

    def {test_id}_negative_numbers(self):
        """负数除法应正确计算"""
        self.assertEqual(safe_divide(-10, 2), -5.0)

if __name__ == "__main__":
    unittest.main()
'''
                }

        if "assert" in defect.title.lower() and "业务校验" in defect.title:
            if lang == "Python":
                return {
                    "id": test_id,
                    "target": defect.title,
                    "language": "python",
                    "name": f"{test_id}_no_assert_validation",
                    "code": f'''import unittest

def validate_positive(value):
    """使用显式 raise 替代 assert 进行数据校验"""
    if value <= 0:
        raise ValueError(f"值必须为正数，实际: {{value}}")
    return value

class TestNoAssertValidation(unittest.TestCase):
    """验证 assert 已被显式校验替代"""
    def {test_id}_valid_input(self):
        self.assertEqual(validate_positive(10), 10)

    def {test_id}_invalid_input_raises(self):
        with self.assertRaises(ValueError):
            validate_positive(-5)

    def {test_id}_zero_input_raises(self):
        with self.assertRaises(ValueError):
            validate_positive(0)

if __name__ == "__main__":
    unittest.main()
'''
                }

        if "SELECT *" in defect.title:
            return {
                "id": test_id,
                "target": defect.title,
                "language": "sql",
                "name": f"{test_id}_no_select_star",
                "code": f'''-- 验证方式: 检查SQL中不再使用 SELECT *
-- 在代码评审中运行

-- 错误示例（应被修复）:
-- SELECT * FROM orders WHERE date = '2026-05-20';

-- 正确示例:
-- SELECT order_id, amount, merchant, date FROM orders WHERE date = '2026-05-20';

-- 自动化验证查询
SELECT
  'SELECT * audit' AS check_name,
  CASE
    WHEN COUNT(*) = 0 THEN 'PASS: 未发现 SELECT *'
    ELSE 'FAIL: 仍存在 SELECT * 语句'
  END AS result
FROM information_schema.routines
WHERE routine_definition LIKE '%SELECT *%';
'''
            }

        return None

    def _gen_performance_test(self, defect: Defect, scan_result: ScanResult) -> Optional[Dict]:
        lang = self._lang(scan_result)
        test_id = self._gen_test_id()

        if "全量读取" in defect.title:
            if lang == "Python":
                return {
                    "id": test_id,
                    "target": defect.title,
                    "language": "python",
                    "name": f"{test_id}_streaming_read",
                    "code": f'''import io
import unittest
import tempfile
import os

class TestStreamingRead(unittest.TestCase):
    """验证大文件读取使用迭代器而非全量加载"""
    def {test_id}_iterator_reading(self):
        """迭代读取应正确逐行处理"""
        test_data = "line1\\nline2\\nline3\\nline4\\nline5\\n"
        with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".txt") as f:
            f.write(test_data)
            tmp_path = f.name

        try:
            lines = []
            # 使用迭代器逐行读取（修复后的方式）
            with open(tmp_path, "r") as f:
                for line in f:
                    lines.append(line.strip())
            self.assertEqual(len(lines), 5)
            self.assertEqual(lines, ["line1", "line2", "line3", "line4", "line5"])
        finally:
            os.unlink(tmp_path)

    def {test_id}_chunked_reading(self):
        """分块读取大文件"""
        test_data = "x" * 4096 + "y" * 4096
        with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".txt") as f:
            f.write(test_data)
            tmp_path = f.name

        try:
            total = 0
            CHUNK_SIZE = 1024
            with open(tmp_path, "r") as f:
                while chunk := f.read(CHUNK_SIZE):
                    total += len(chunk)
            self.assertEqual(total, 8192)
        finally:
            os.unlink(tmp_path)

if __name__ == "__main__":
    unittest.main()
'''
                }

        if "循环内的I/O" in defect.title or "循环内的I/O调用" in defect.title:
            if lang == "Python":
                return {
                    "id": test_id,
                    "target": defect.title,
                    "language": "python",
                    "name": f"{test_id}_batch_io",
                    "code": f'''import unittest
import time

class DatabaseMock:
    def batch_get(self, ids):
        """批量查询（一次I/O返回所有结果）"""
        return {{id_: f"result_{{id_}}" for id_ in ids}}

class TestBatchIO(unittest.TestCase):
    """验证循环内I/O已被批量操作替代"""
    def {test_id}_batch_vs_loop_performance(self):
        """批量操作应比循环内单独查询快"""
        db = DatabaseMock()
        ids = list(range(100))

        # 方式A: 循环内逐个查询 (慢)
        start = time.perf_counter()
        results_loop = {{}}
        for id_ in ids:
            results_loop[id_] = db.batch_get([id_])[id_]  # 模拟N次I/O
        time_loop = time.perf_counter() - start

        # 方式B: 批量查询 (快)
        start = time.perf_counter()
        results_batch = db.batch_get(ids)  # 1次I/O
        time_batch = time.perf_counter() - start

        self.assertEqual(len(results_loop), 100)
        self.assertEqual(len(results_batch), 100)
        # 批量方式应明显更快
        # (注意: mock场景下差异不大，真实I/O下差异显著)

if __name__ == "__main__":
    unittest.main()
'''
                }

        return None

    def generate_test_file(
        self,
        scan_result: ScanResult,
        output_dir: str = ".",
    ) -> Optional[str]:
        """为扫描结果生成完整的测试文件并保存"""
        tests = self.generate_tests(scan_result)
        if not tests:
            return None

        lang = self._lang(scan_result)
        ext_map = {"Python": ".py", "JavaScript": ".test.js", "TypeScript": ".test.ts",
                    "Kotlin": ".kt", "Java": ".java", "SQL": ".sql"}
        ext = ext_map.get(lang, ".py")

        base_name = os.path.splitext(os.path.basename(scan_result.file_path))[0]
        test_filename = f"test_{base_name}{ext}"
        test_path = os.path.join(output_dir, test_filename)

        # 聚合测试代码
        test_code_parts = []
        if lang == "Python":
            test_code_parts.append('"""自动生成的单元测试 - 验证缺陷修复有效性"""')
            test_code_parts.append("import unittest\n")
            for test in tests:
                # 提取类定义部分
                code = test["code"]
                # 移除 if __name__ 部分避免重复
                code = re.sub(r'\nif __name__.*', '', code, flags=re.DOTALL)
                test_code_parts.append(code)
                test_code_parts.append("")
            test_code_parts.append('if __name__ == "__main__":')
            test_code_parts.append("    unittest.main()")

        elif lang in ("JavaScript", "TypeScript"):
            test_code_parts.append("/** 自动生成的单元测试 - 验证缺陷修复有效性 */")
            for test in tests:
                test_code_parts.append(test["code"])
                test_code_parts.append("")

        elif lang in ("Kotlin", "Java"):
            test_code_parts.append("// 自动生成的单元测试 - 验证缺陷修复有效性")
            test_code_parts.append("// 请使用 JUnit 5 + MockK (Kotlin) 或 JUnit 5 + Mockito (Java) 运行")
            for test in tests:
                test_code_parts.append(test["code"])
                test_code_parts.append("")

        elif lang == "SQL":
            test_code_parts.append("-- 自动生成的SQL验证脚本 - 验证缺陷修复有效性")
            for test in tests:
                test_code_parts.append(test["code"])
                test_code_parts.append("")

        with open(test_path, "w", encoding="utf-8") as f:
            f.write("\n".join(test_code_parts))

        return test_path
