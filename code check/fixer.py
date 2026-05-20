"""
自动修复引擎 - 为扫描到的缺陷生成可运行的修复代码
不改变原有业务逻辑，仅做缺陷修复与安全优化
"""

import re
from typing import List, Dict, Optional, Tuple
from scanner import Defect, ScanResult


class AutoFixer:
    """缺陷自动修复器"""

    def generate_fixes(self, defects: List[Defect], original_lines: List[str]) -> List[Dict]:
        """为一组缺陷生成修复补丁列表"""
        fixes = []
        sorted_defects = sorted(defects, key=lambda d: d.line_number, reverse=True)
        seen = set()

        for defect in sorted_defects:
            unique_key = (defect.line_number, defect.defect_type, defect.title)
            if unique_key in seen:
                continue
            seen.add(unique_key)

            fix = self._generate_fix(defect, original_lines)
            if fix:
                fixes.append(fix)

        return sorted(fixes, key=lambda f: f["line_number"])

    def _generate_fix(self, defect: Defect, lines: List[str]) -> Optional[Dict]:
        """根据缺陷类型生成修复"""
        handlers = {
            "security": self._fix_security,
            "logic": self._fix_logic,
            "syntax": self._fix_syntax,
            "performance": self._fix_performance,
        }
        handler = handlers.get(defect.defect_type, self._fix_generic)
        return handler(defect, lines)

    def _fix_syntax(self, defect: Defect, lines: List[str]) -> Optional[Dict]:
        line_no = defect.line_number
        if line_no < 1 or line_no > len(lines):
            return None

        original = lines[line_no - 1]

        if "行尾空白" in defect.title:
            new_line = original.rstrip()
            if new_line != original:
                return {
                    "line_number": line_no,
                    "title": defect.title,
                    "original": original,
                    "fixed": new_line,
                    "description": "移除行尾空白字符",
                }

        if "Tab缩进" in defect.title:
            new_line = original.replace("\t", "    ")
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": new_line,
                "description": "Tab替换为4空格缩进",
            }

        if "待办标记" in defect.title:
            # 保留TODO但在上方加提示注释（不做实质性修改）
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": original,
                "description": "请创建工单跟踪此TODO项",
            }

        if "调试代码残留" in defect.title:
            # 注释掉调试输出
            prefix = original[:len(original) - len(original.lstrip())]
            code = original.lstrip()
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": f"{prefix}// [DEBUG-REMOVED] {code}" if any(code.startswith(kw) for kw in ["console.", "print(", "Log."]) else original,
                "description": "调试输出已注释（生产环境应移除）",
            }

        if "注释掉的代码" in defect.title:
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": original,
                "description": "建议删除注释掉的代码，版本历史可从Git获取",
            }

        if "行过长" in defect.title:
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": original,
                "description": "请手动拆分此行为多行（保持可读性）",
            }

        if "使用 var 声明变量" in defect.title:
            new_line = re.sub(r'\bvar\s+(\w+)', r'const \1', original, count=1)
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": new_line,
                "description": "var → const (若需重新赋值请用 let)",
            }

        if "使用 == 比较" in defect.title and "===" not in original:
            new_line = original.replace("==", "===", 1)
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": new_line,
                "description": "== → === (严格相等比较)",
            }

        return None

    def _fix_security(self, defect: Defect, lines: List[str]) -> Optional[Dict]:
        line_no = defect.line_number
        if line_no < 1 or line_no > len(lines):
            return None

        original = lines[line_no - 1]
        prefix = original[:len(original) - len(original.lstrip())]

        if "硬编码" in defect.title:
            # 替换为环境变量读取模式
            var_match = re.search(r'(?:password|passwd|pwd|secret|token|api_key|apikey|api_secret|private_key|auth_token)\s*[:=]\s*["\']([^"\']+)["\']', original, re.IGNORECASE)
            if var_match:
                var_name = re.search(r'(?:password|passwd|pwd|secret|token|api_key|apikey|api_secret|private_key|auth_token)', original, re.IGNORECASE).group(0).upper()
                if ":" in original or "=" in original:
                    # Python style
                    key_part = original.split(":")[0] if ":" in original else original.split("=")[0]
                    new_line = f'{prefix}{key_part.strip()} = os.getenv("{var_name}", "")  # 从环境变量读取'
                    return {
                        "line_number": line_no,
                        "title": defect.title,
                        "original": original,
                        "fixed": new_line,
                        "description": f"硬编码敏感值已替换为 os.getenv('{var_name}')",
                    }

        if "eval()" in defect.title:
            new_line = original.replace("eval(", "ast.literal_eval(") if "ast" in str(lines) else original.replace("eval(", "# [SECURITY-FIX] eval() removed: use ast.literal_eval() ")
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": new_line,
                "description": "eval() → ast.literal_eval() (仅解析字面量)",
            }

        if "exec()" in defect.title:
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": f"{prefix}# [SECURITY-FIX] exec() 已移除，请寻找替代方案\n{prefix}# {original.strip()}",
                "description": "exec() 已注释，需人工评估替代方案",
            }

        if "os.system" in defect.title.lower() or "os.system" in original:
            new_line = original.replace("os.system(", "# [SECURITY-FIX] 使用 subprocess.run([...], shell=False)\n# " + original.lstrip())
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": new_line,
                "description": "os.system() → subprocess.run([...]) 避免命令注入",
            }

        if "shell=True" in original:
            new_line = original.replace("shell=True", "shell=False  # [SECURITY-FIX] 避免Shell注入")
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": new_line,
                "description": "shell=True → shell=False 防止命令注入",
            }

        if "SQL" in defect.title and ("注入" in defect.title or "拼接" in defect.title):
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": f"{prefix}# [SECURITY-FIX] SQL注入修复: 使用参数化查询 (?) 替代字符串拼接\n{prefix}# {original.strip()}",
                "description": "请使用参数化查询: cursor.execute('SELECT ... WHERE col = ?', (value,))",
            }

        if "XSS" in defect.title and "innerHTML" in original:
            new_line = original.replace("innerHTML", "textContent  // [SECURITY-FIX] innerHTML → textContent 防XSS")
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": new_line,
                "description": "innerHTML → textContent (若需HTML请用 DOMPurify 净化)",
            }

        if "localStorage" in defect.title.lower() or ("localStorage" in original and "token" in original.lower()):
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": f"{prefix}// [SECURITY-FIX] localStorage → httpOnly Cookie 防XSS窃取\n{prefix}// {original.strip()}",
                "description": "敏感Token不应存在localStorage，改用httpOnly Cookie",
            }

        if "日志泄露" in defect.title:
            new_line = re.sub(r'(?:password|token|secret|key)\s*[=:]\s*[^,)]+', '[FILTERED]', original, flags=re.IGNORECASE)
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": new_line,
                "description": "日志中敏感字段已脱敏处理",
            }

        if "Pickle" in defect.title:
            new_line = original.replace("pickle", "json  # [SECURITY-FIX] pickle → json")
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": new_line,
                "description": "pickle.load() → json.load() 避免反序列化攻击",
            }

        return None

    def _fix_performance(self, defect: Defect, lines: List[str]) -> Optional[Dict]:
        line_no = defect.line_number
        if line_no < 1 or line_no > len(lines):
            return None

        original = lines[line_no - 1]
        prefix = original[:len(original) - len(original.lstrip())]

        if "全量读取" in defect.title or "read()" in original or "readlines()" in original:
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": f"{prefix}# [PERF-FIX] 大文件请使用迭代器: for line in file: 或 file.read(CHUNK_SIZE)",
                "description": "使用迭代读取替代全量加载，减少内存占用",
            }

        if "for-in 遍历数组" in defect.title:
            new_line = original.replace(" in ", " of ") if " in " in original else original
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": new_line,
                "description": "for-in → for-of 避免遍历原型链",
            }

        if "LIKE 前置通配符" in defect.title:
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": f"-- [PERF-FIX] LIKE '%x' 无法使用索引，请考虑 FULLTEXT 索引\n{original}",
                "description": "使用全文索引 (FULLTEXT) 或 Elasticsearch 替代",
            }

        if "WHERE中使用函数" in defect.title:
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": f"-- [PERF-FIX] 列上使用函数导致索引失效，请改写\n{original}",
                "description": "将函数移到值一侧或创建表达式索引",
            }

        return None

    def _fix_logic(self, defect: Defect, lines: List[str]) -> Optional[Dict]:
        line_no = defect.line_number
        if line_no < 1 or line_no > len(lines):
            return None

        original = lines[line_no - 1]
        prefix = original[:len(original) - len(original.lstrip())]

        if "裸 except" in defect.title or "裸except" in defect.title:
            new_line = original.replace("except:", "except Exception as e:")
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": new_line,
                "description": "except: → except Exception as e: (避免捕获系统异常)",
            }

        if "异常静默忽略" in defect.title and "pass" in original:
            indent_match = re.match(r'^(\s*)', original)
            indent = indent_match.group(1) if indent_match else ""
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": f"{indent}except Exception as e:\n{indent}    logger.error(f'操作失败: {{e}}', exc_info=True)",
                "description": "pass → 记录异常日志便于排查",
            }

        if "可变默认参数" in defect.title:
            # 需要在函数体内添加 if arg is None: arg = []
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": original.replace("=[]", "=None") if "=[]" in original else original.replace("={}", "=None"),
                "description": "默认参数改为 None，函数体内添加: if x is None: x = []",
            }

        if "SELECT *" in defect.title:
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": f"-- [LOGIC-FIX] SELECT * 请显式指定需要的列名\n{original}",
                "description": "显式列出列名以避免列顺序变化带来的Bug",
            }

        if "DELETE/UPDATE 缺少 WHERE" in defect.title:
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": f"-- [LOGIC-FIX] 危险! 全表操作，请添加 WHERE 条件\n{original}",
                "description": "请添加精确的 WHERE 条件，确认非全表操作",
            }

        if "除零错误" in defect.title:
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": f"{prefix}# [LOGIC-FIX] 添加分母检查\n{prefix}if denominator != 0:\n{prefix}    result = numerator / denominator",
                "description": "添加分母非零检查避免ZeroDivisionError",
            }

        if "!! 非空断言" in defect.title:
            new_line = original.replace("!!", "?.let {") + " }"
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": new_line,
                "description": "!! → ?.let {} 安全调用",
            }

        if "parseInt 未指定进制" in defect.title:
            new_line = re.sub(r'parseInt\s*\(\s*(\w+)\s*\)', r'parseInt(\1, 10)', original)
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": new_line,
                "description": "parseInt(x) → parseInt(x, 10)",
            }

        if "NOT IN 含 NULL" in defect.title:
            return {
                "line_number": line_no,
                "title": defect.title,
                "original": original,
                "fixed": f"-- [LOGIC-FIX] NOT IN + NULL 永远返回空，改用 NOT EXISTS\n{original}",
                "description": "使用 NOT EXISTS (SELECT 1 FROM ... WHERE ...) 替代 NOT IN",
            }

        return None

    def _fix_generic(self, defect: Defect, lines: List[str]) -> Optional[Dict]:
        return None

    def apply_fixes(self, original_lines: List[str], fixes: List[Dict]) -> List[str]:
        """将修复补丁应用到代码行中，返回修复后的代码"""
        result = list(original_lines)
        # 从后往前应用修复，避免行号偏移
        for fix in sorted(fixes, key=lambda f: f["line_number"], reverse=True):
            line_no = fix["line_number"] - 1
            if 0 <= line_no < len(result):
                result[line_no] = fix["fixed"]
        return result

    def generate_fixed_code(self, scan_result: ScanResult, original_lines: List[str]) -> str:
        """生成完整的修复后代码字符串"""
        fixes = self.generate_fixes(scan_result.defects, original_lines)
        fixed_lines = self.apply_fixes(original_lines, fixes)
        scan_result.fix_patches = fixes
        return "\n".join(fixed_lines)
