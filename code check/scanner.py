"""
代码缺陷扫描引擎 - 支持 Python / JavaScript / TypeScript / Kotlin / Java / SQL
4 类缺陷扫描: 语法规范 / 安全漏洞 / 性能隐患 / 逻辑缺陷
"""

import re
import ast
import os
from dataclasses import dataclass, field
from typing import List, Optional, Callable
from pathlib import Path


# ============================================================
# 数据模型
# ============================================================

@dataclass
class Defect:
    """单个缺陷记录"""
    file_path: str
    line_number: int
    defect_type: str  # syntax / security / performance / logic
    risk_level: str  # high / medium / low
    title: str
    description: str
    suggestion: str
    code_snippet: str = ""

    def to_markdown_row(self) -> str:
        emoji = {"high": "🔴", "medium": "🟡", "low": "🟢"}.get(self.risk_level, "⚪")
        return (
            f"| {self.file_path}:{self.line_number} "
            f"| {emoji} {self.risk_level.upper()} "
            f"| {self.defect_type} "
            f"| {self.title} "
            f"| {self.description} "
            f"| {self.suggestion} |"
        )


@dataclass
class ScanResult:
    """扫描结果汇总"""
    file_path: str
    language: str
    total_lines: int
    defects: List[Defect] = field(default_factory=list)
    fix_patches: List[dict] = field(default_factory=list)
    test_cases: List[dict] = field(default_factory=list)

    @property
    def high_count(self) -> int:
        return sum(1 for d in self.defects if d.risk_level == "high")

    @property
    def medium_count(self) -> int:
        return sum(1 for d in self.defects if d.risk_level == "medium")

    @property
    def low_count(self) -> int:
        return sum(1 for d in self.defects if d.risk_level == "low")


# ============================================================
# 语言检测
# ============================================================

LANGUAGE_EXTENSIONS = {
    ".py": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".jsx": "JavaScript",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".java": "Java",
    ".sql": "SQL",
    ".html": "HTML",
    ".css": "CSS",
    ".xml": "XML",
    ".json": "JSON",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".swift": "Swift",
    ".go": "Go",
    ".rs": "Rust",
    ".c": "C",
    ".cpp": "C++",
    ".h": "C/C++ Header",
    ".sh": "Shell",
    ".bash": "Shell",
    ".ps1": "PowerShell",
    ".rb": "Ruby",
    ".php": "PHP",
}


def detect_language(file_path: str) -> str:
    ext = Path(file_path).suffix.lower()
    return LANGUAGE_EXTENSIONS.get(ext, "Generic")


# ============================================================
# 抽象扫描器基类
# ============================================================

class BaseScanner:
    """扫描器基类，子类实现各语言的具体扫描逻辑"""

    def __init__(self, file_path: str, content: str, lines: List[str]):
        self.file_path = file_path
        self.content = content
        self.lines = lines

    def scan_all(self) -> List[Defect]:
        defects = []
        for method in [
            self.scan_syntax,
            self.scan_security,
            self.scan_performance,
            self.scan_logic,
        ]:
            try:
                defects.extend(method())
            except Exception as e:
                # 扫描器自身不因单类检查异常而中断
                pass
        return defects

    def scan_syntax(self) -> List[Defect]:
        return []

    def scan_security(self) -> List[Defect]:
        return []

    def scan_performance(self) -> List[Defect]:
        return []

    def scan_logic(self) -> List[Defect]:
        return []

    def _make_defect(
        self,
        line_no: int,
        defect_type: str,
        risk_level: str,
        title: str,
        description: str,
        suggestion: str,
    ) -> Defect:
        snippet = self.lines[line_no - 1].strip() if 0 < line_no <= len(self.lines) else ""
        return Defect(
            file_path=self.file_path,
            line_number=line_no,
            defect_type=defect_type,
            risk_level=risk_level,
            title=title,
            description=description,
            suggestion=suggestion,
            code_snippet=snippet,
        )


# ============================================================
# 通用扫描器 (跨语言正则匹配)
# ============================================================

class GenericScanner(BaseScanner):
    """适用于所有语言的通用缺陷扫描"""

    # ---- 硬编码密钥/密码 ----
    SECRET_PATTERNS = [
        (re.compile(r'(?:password|passwd|pwd|secret|token|api_key|apikey|api_secret|private_key|auth_token)\s*[:=]\s*["\'][^"\']+["\']', re.IGNORECASE),
         "硬编码敏感信息", "high", "直接赋值明文密码/密钥/Token"),
        (re.compile(r'(?:password|passwd|pwd|secret)\s*[:=]\s*["\']\w{3,}["\']', re.IGNORECASE),
         "硬编码密码", "high", "疑似硬编码密码字符串"),
        (re.compile(r'(?:api[_-]?key|api[_-]?secret|access[_-]?key)\s*[:=]\s*["\'][A-Za-z0-9+/=]{20,}["\']', re.IGNORECASE),
         "硬编码API密钥", "high", "疑似硬编码API访问密钥"),
        (re.compile(r'(?:jdbc|mysql|postgresql|mongodb)://[^/\s]+:[^/\s]+@', re.IGNORECASE),
         "数据库连接字符串含密码", "high", "数据库连接串中包含明文密码"),
        (re.compile(r'-----BEGIN (?:RSA|EC|DSA|OPENSSH) PRIVATE KEY-----'),
         "硬编码私钥", "high", "源代码中包含私钥"),
    ]

    # ---- SQL注入 ----
    SQL_INJECTION_PATTERNS = [
        (re.compile(r'(?:execute|executemany)\s*\(\s*(?:f["\']|["\'].*%.*["\']).*\b(?:SELECT|INSERT|UPDATE|DELETE)\b', re.IGNORECASE),
         "SQL注入风险", "high", "使用f-string/%-format拼接SQL语句"),
        (re.compile(r'["\']\s*SELECT\s+.*\bFROM\b.*["\']\s*\+', re.IGNORECASE),
         "SQL拼接", "high", "使用字符串拼接构造SQL查询"),
        (re.compile(r'(?:\.execute|\.executemany|\.raw)\s*\(\s*["\'][^"\']*\$\{', re.IGNORECASE),
         "SQL注入风险", "high", "SQL中直接嵌入变量"),
    ]

    # ---- XSS ----
    XSS_PATTERNS = [
        (re.compile(r'(?:innerHTML|outerHTML)\s*=', re.IGNORECASE),
         "XSS风险", "high", "使用 innerHTML 直接设置HTML内容"),
        (re.compile(r'dangerouslySetInnerHTML', re.IGNORECASE),
         "XSS风险", "high", "React dangerouslySetInnerHTML 存在XSS风险"),
        (re.compile(r'(?:document\.write)\s*\(', re.IGNORECASE),
         "XSS风险", "medium", "使用 document.write() 存在XSS风险"),
        (re.compile(r'(?:\beval\b|new\s+Function|\bFunction\s*\()\s*\(', re.IGNORECASE),
         "代码注入风险", "high", "使用 eval/new Function 动态执行代码"),
    ]

    # ---- 文件路径遍历 ----
    PATH_TRAVERSAL_PATTERNS = [
        (re.compile(r'(?:open|read|write)\s*\(\s*[^)]*\+[^)]*\+', re.IGNORECASE),
         "路径遍历风险", "medium", "文件路径使用字符串拼接可能被目录遍历攻击"),
        (re.compile(r'\.\./.*\$\{', re.IGNORECASE),
         "路径遍历风险", "medium", "使用 ../ 和变量拼接可能被路径遍历"),
    ]

    # ---- 异常处理 ----
    EXCEPTION_PATTERNS = [
        (re.compile(r'except\s*:', re.IGNORECASE),
         "裸except", "medium", "使用空 except 吞掉所有异常"),
        (re.compile(r'except\s+Exception\s*:\s*\n\s*pass', re.IGNORECASE),
         "异常静默忽略", "medium", "捕获Exception后什么都不做"),
        (re.compile(r'catch\s*\(\s*\)', re.IGNORECASE),
         "空catch块", "medium", "异常被完全忽略"),
        (re.compile(r'catch\s*\(\s*Exception\s+\w+\s*\)\s*\{\s*\}', re.IGNORECASE),
         "空异常处理", "medium", "捕获异常后无任何处理"),
    ]

    # ---- 资源泄漏 ----
    RESOURCE_LEAK_PATTERNS = [
        (re.compile(r'(?:open|FileInputStream|FileReader|BufferedReader|Connection|Socket)\s*\([^)]*\)(?!.*\.close\(\))'),
         "资源泄漏风险", "medium", "文件/连接打开后未显示关闭（可能泄漏）"),
    ]

    # ---- 调试代码 ----
    DEBUG_PATTERNS = [
        (re.compile(r'(?:console\.(?:log|debug|warn|error)|print|printf|echo|var_dump|dd|dump|NSLog|Log\.d|Log\.e)\s*\(', re.IGNORECASE),
         "调试代码残留", "low", "生产代码中可能存在调试输出语句"),
    ]

    # ---- TODO/FIXME ----
    TODO_PATTERN = re.compile(r'(?:TODO|FIXME|HACK|XXX|BUG|WORKAROUND)\b', re.IGNORECASE)

    # ---- 注释掉的代码 ----
    COMMENTED_CODE_PATTERN = re.compile(r'^\s*(?:#|//|/\*)\s*(?:def |function |if |for |while |class |import |from |const |let |var |fun |val )', re.IGNORECASE)

    def scan_security(self) -> List[Defect]:
        defects = []
        for line_no, line in enumerate(self.lines, 1):
            for pattern, title, risk, desc in self.SECRET_PATTERNS:
                if pattern.search(line) and not line.strip().startswith(("#", "//", "/*", "*")):
                    defects.append(self._make_defect(line_no, "security", risk, title,
                        f"{desc}: {line.strip()[:80]}",
                        "将敏感信息移至环境变量或密钥管理服务，使用 os.getenv() / process.env / BuildConfig 读取"))
            for pattern, title, risk, desc in self.SQL_INJECTION_PATTERNS:
                if pattern.search(line):
                    defects.append(self._make_defect(line_no, "security", risk, title,
                        f"{desc}: {line.strip()[:80]}",
                        "使用参数化查询 (SQLite: ? 占位符, JDBC: PreparedStatement, Room DAO 天然防注入)"))
            for pattern, title, risk, desc in self.XSS_PATTERNS:
                if pattern.search(line):
                    defects.append(self._make_defect(line_no, "security", risk, title,
                        f"{desc}: {line.strip()[:80]}",
                        "使用 textContent 替代 innerHTML; React 使用危险的替代方案 (DOMPurify)"))
            for pattern, title, risk, desc in self.PATH_TRAVERSAL_PATTERNS:
                if pattern.search(line):
                    defects.append(self._make_defect(line_no, "security", risk, title,
                        f"{desc}: {line.strip()[:80]}",
                        "使用 os.path.realpath() 校验路径，限制访问目录白名单"))
        return defects

    def scan_syntax(self) -> List[Defect]:
        defects = []
        for line_no, line in enumerate(self.lines, 1):
            # 行尾空白
            if re.search(r'[ \t]+$', line):
                defects.append(self._make_defect(line_no, "syntax", "low", "行尾空白",
                    "行尾包含多余空格或Tab", "删除行尾空白字符"))

            # Tab 缩进 (Python 敏感)
            if "\t" in line and self.file_path.endswith(".py"):
                defects.append(self._make_defect(line_no, "syntax", "low", "Tab缩进",
                    "Python文件使用Tab缩进，推荐4空格", "将Tab替换为4个空格"))

            # 过长行 (> 120)
            if len(line.rstrip()) > 120:
                defects.append(self._make_defect(line_no, "syntax", "low", "行过长",
                    f"该行 {len(line.rstrip())} 字符，超过120字符建议上限", "拆分为多行"))

            # TODO/FIXME
            if self.TODO_PATTERN.search(line) and not line.strip().startswith(("#", "//", "/*", "*", "<!--")):
                defects.append(self._make_defect(line_no, "syntax", "low", "待办标记",
                    f"发现 {self.TODO_PATTERN.search(line).group(0)} 标记",
                    "及时处理或创建工单跟踪"))

            # 注释掉的代码
            if self.COMMENTED_CODE_PATTERN.search(line):
                defects.append(self._make_defect(line_no, "syntax", "low", "注释掉的代码",
                    "疑似被注释掉的代码片段", "删除无用注释代码，使用版本控制回顾历史"))

            # 调试输出
            for pattern, title, risk, desc in self.DEBUG_PATTERNS:
                if pattern.search(line) and not line.strip().startswith(("#", "//", "/*", "*", "<!--")):
                    defects.append(self._make_defect(line_no, "syntax", risk, title,
                        desc, "生产发布前移除或使用日志框架 (loguru/log4j/timber) 替代"))
                    break

        return defects

    def scan_performance(self) -> List[Defect]:
        defects = []

        # 检测嵌套循环
        in_loop = 0
        loop_start_lines = []
        for line_no, line in enumerate(self.lines, 1):
            stripped = line.strip()
            if re.match(r'^\s*(?:for|while)\s*[({]', stripped):
                in_loop += 1
                loop_start_lines.append(line_no)
                if in_loop >= 2:
                    defects.append(self._make_defect(line_no, "performance", "medium",
                        "嵌套循环",
                        f"检测到 {in_loop} 层循环嵌套，可能O(n²)复杂度",
                        "评估是否可用 HashMap/Set 降低复杂度，或使用索引优化"))
            if stripped.startswith(("}", "end", "done")):
                in_loop = max(0, in_loop - 1)

        # 大文件一次性读取
        for line_no, line in enumerate(self.lines, 1):
            if re.search(r'\.(?:read|readlines|readAllBytes)\s*\(\)', line) and "chunk" not in line.lower():
                defects.append(self._make_defect(line_no, "performance", "medium",
                    "大文件全量读取",
                    "read()/readlines() 一次性加载全部内容到内存",
                    "大文件使用迭代器逐行读取或分块(chunk)读取"))

        # 循环内数据库查询
        for line_no, line in enumerate(self.lines, 1):
            if re.search(r'\.(?:execute|query|find|get)\s*\(', line, re.IGNORECASE):
                # 粗略检测: 如果这行在 for/while 内部
                pass  # 需要 AST 级别分析，正则不够精确

        # sleep 轮询
        for line_no, line in enumerate(self.lines, 1):
            if re.search(r'(?:sleep|Thread\.sleep|time\.sleep)\s*\(\s*\d+', line) and "0." not in line:
                defects.append(self._make_defect(line_no, "performance", "low",
                    "Sleep轮询等待",
                    "使用 sleep 进行轮询等待",
                    "考虑使用事件驱动/回调/Channel 替代轮询"))

        return defects

    def scan_logic(self) -> List[Defect]:
        defects = []

        for line_no, line in enumerate(self.lines, 1):
            # 空 except / 异常忽略
            for pattern, title, risk, desc in self.EXCEPTION_PATTERNS:
                if pattern.search(line):
                    defects.append(self._make_defect(line_no, "logic", risk, title,
                        desc, "至少记录异常日志，让用户可以诊断问题"))
                    break

            # 除零风险
            if re.search(r'/\s*\w+\s*$', line) and "zero" not in line.lower() and "denom" not in line.lower():
                # 判定该行是否对除数做了检查
                pass  # 正则精度不够

            # None/null 未检查 (简化)
            if re.search(r'\.\w+\(', line) and "null" in line.lower():
                pass

        return defects


# ============================================================
# Python 专用 AST 扫描器
# ============================================================

class PythonScanner(BaseScanner):

    def scan_syntax(self) -> List[Defect]:
        defects = super().scan_syntax()

        # PEP8 检查: 缺少编码声明
        if not self.content.startswith("#") and not self.content.startswith('"""'):
            pass  # Python 3 默认 UTF-8

        # AST 语法检查
        try:
            tree = ast.parse(self.content)
        except SyntaxError as e:
            defects.append(self._make_defect(
                e.lineno or 1, "syntax", "high", "Python语法错误",
                f"AST解析失败: {e.msg}", f"修正语法: {e.text}" if e.text else "检查该行语法"
            ))
            return defects

        # AST 遍历检查
        for node in ast.walk(tree):
            # 检测裸 except
            if isinstance(node, ast.ExceptHandler):
                if node.type is None:
                    defects.append(self._make_defect(
                        node.lineno, "logic", "medium", "裸 except 语句",
                        "except: 会捕获包括 SystemExit/KeyboardInterrupt 在内的所有异常",
                        "改为 except Exception as e: 并记录日志"
                    ))
                elif len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    defects.append(self._make_defect(
                        node.lineno, "logic", "medium", "异常静默忽略",
                        "except 块中只有 pass，异常被完全忽略",
                        "至少添加日志记录: logger.exception('...') 或 print(f'Error: {e}')"
                    ))

            # 检测 assert 用于业务逻辑
            if isinstance(node, ast.Assert):
                defects.append(self._make_defect(
                    node.lineno, "logic", "medium", "使用assert做业务校验",
                    "assert 在 -O 优化模式下会被跳过，不应用于数据校验",
                    "替换为显式的 if/raise ValueError() 检查"
                ))

            # 检测可变默认参数
            if isinstance(node, ast.FunctionDef):
                for default in node.args.defaults:
                    if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                        defects.append(self._make_defect(
                            node.lineno, "logic", "medium", "可变默认参数",
                            f"函数 '{node.name}' 使用可变对象作为默认参数，所有调用共享同一实例",
                            f"改为 None 默认值: def {node.name}(..., arg=None): if arg is None: arg = []"
                        ))

            # 检测硬编码路径
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if re.search(r'(?:/home/|/Users/|C:\\|D:\\)', node.value):
                    defects.append(self._make_defect(
                        node.lineno, "security", "low", "硬编码文件路径",
                        f"硬编码绝对路径: '{node.value[:60]}'",
                        "使用 os.path.expanduser('~') 或相对路径/配置文件"
                    ))

        code_lines_for_type = self.lines
        # 检测 __init__ 返回值
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "__init__":
                for child in ast.walk(node):
                    if isinstance(child, ast.Return) and child.value is not None:
                        defects.append(self._make_defect(
                            child.lineno, "logic", "medium", "__init__ 返回值",
                            "__init__ 不应返回 None 以外的值",
                            "移除 __init__ 中的 return 语句"
                        ))

        return defects

    def scan_security(self) -> List[Defect]:
        defects = super().scan_security()

        # 检测 eval/exec
        for line_no, line in enumerate(self.lines, 1):
            if re.search(r'\beval\s*\(', line) and not line.strip().startswith("#"):
                defects.append(self._make_defect(line_no, "security", "high", "eval() 代码注入",
                    "eval() 可执行任意Python代码，存在严重安全风险",
                    "使用 ast.literal_eval() 替代（仅解析字面量），或使用 json.loads() 解析数据"))
            if re.search(r'\bexec\s*\(', line) and not line.strip().startswith("#"):
                defects.append(self._make_defect(line_no, "security", "high", "exec() 代码注入",
                    "exec() 可执行任意Python代码",
                    "寻找替代方案，避免动态执行代码"))
            # pickle 反序列化
            if re.search(r'\bpickle\.(?:load|loads)\s*\(', line) and not line.strip().startswith("#"):
                defects.append(self._make_defect(line_no, "security", "high", "Pickle反序列化风险",
                    "pickle.load() 可导致任意代码执行",
                    "使用 json 或 safer 序列化格式替代 pickle"))

        # 检测 os.system / subprocess shell=True
        for line_no, line in enumerate(self.lines, 1):
            if re.search(r'os\.system\s*\(', line) and not line.strip().startswith("#"):
                defects.append(self._make_defect(line_no, "security", "high", "命令注入风险",
                    "os.system() 会将字符串传递给shell，存在命令注入风险",
                    "使用 subprocess.run([...], shell=False) 并提供参数列表"))
            if re.search(r'shell\s*=\s*True', line) and not line.strip().startswith("#"):
                defects.append(self._make_defect(line_no, "security", "high", "Shell注入风险",
                    "subprocess 使用 shell=True 存在命令注入风险",
                    "使用 shell=False 并传参数列表"))

        return defects

    def scan_performance(self) -> List[Defect]:
        defects = super().scan_performance()

        try:
            tree = ast.parse(self.content)
        except SyntaxError:
            return defects

        for node in ast.walk(tree):
            # 循环内的数据库/网络调用
            if isinstance(node, (ast.For, ast.While)):
                for child in ast.walk(node):
                    if isinstance(child, ast.Call):
                        func_name = self._get_func_name(child)
                        if func_name and any(kw in func_name for kw in ["execute", "query", "fetch", "request", "urlopen"]):
                            defects.append(self._make_defect(
                                child.lineno, "performance", "medium", "循环内的I/O调用",
                                f"'{func_name}' 在循环内被调用，可能有N+1问题",
                                "使用批量查询或缓存，减少循环内的I/O操作次数"
                            ))

            # + 号拼接字符串在循环中
            if isinstance(node, (ast.For, ast.While)):
                for child in ast.walk(node):
                    if isinstance(child, ast.BinOp) and isinstance(child.op, ast.Add):
                        if isinstance(child.left, ast.Constant) and isinstance(child.left.value, str):
                            defects.append(self._make_defect(
                                child.lineno, "performance", "low", "循环内字符串拼接",
                                "使用 + 拼接字符串在循环中效率低（每次创建新对象）",
                                "使用 ''.join(list) 或 io.StringIO 收集后一次性拼接"
                            ))

        return defects

    def scan_logic(self) -> List[Defect]:
        defects = super().scan_logic()

        try:
            tree = ast.parse(self.content)
        except SyntaxError:
            return defects

        for node in ast.walk(tree):
            # 字典 get 替代 [key] (KeyError风险)
            if isinstance(node, ast.Subscript):
                if isinstance(node.slice, ast.Constant):
                    # 无法精确判断是否是 dict，做启发式检查
                    pass

            # 未使用的 import
            if isinstance(node, ast.Import):
                for alias in node.names:
                    pass  # 需要作用域分析

            # 除零检查
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                if isinstance(node.right, ast.Constant) and node.right.value == 0:
                    defects.append(self._make_defect(
                        node.lineno, "logic", "high", "除零错误",
                        "分母为常量0，运行时必然抛出 ZeroDivisionError",
                        "添加分母非零检查: if denom != 0: result = num / denom"
                    ))

            # 浮点数等值比较
            if isinstance(node, ast.Compare):
                for op in node.ops:
                    if isinstance(op, ast.Eq):
                        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, float):
                            defects.append(self._make_defect(
                                node.lineno, "logic", "low", "浮点数等值比较",
                                "浮点数直接使用 == 比较可能因精度问题失败",
                                "使用 math.isclose(a, b, rel_tol=1e-9) 或 abs(a-b) < epsilon"
                            ))

        return defects

    def _get_func_name(self, call_node: ast.Call) -> Optional[str]:
        if isinstance(call_node.func, ast.Name):
            return call_node.func.id
        if isinstance(call_node.func, ast.Attribute):
            return call_node.func.attr
        return None


# ============================================================
# JavaScript / TypeScript 专用扫描器
# ============================================================

class JavaScriptScanner(BaseScanner):

    def scan_syntax(self) -> List[Defect]:
        defects = super().scan_syntax()

        for line_no, line in enumerate(self.lines, 1):
            stripped = line.strip()

            # var 声明 (应使用 let/const)
            if re.match(r'\bvar\s+\w+', stripped):
                defects.append(self._make_defect(line_no, "syntax", "low", "使用 var 声明变量",
                    "var 有函数级作用域和变量提升问题",
                    "改用 const (不可变) 或 let (可变)"))

            # == 而非 ===
            if re.search(r'[^!=]==[^=]', stripped) and "===" not in stripped:
                defects.append(self._make_defect(line_no, "syntax", "low", "使用 == 比较",
                    "== 会进行类型强制转换，可能导致意外结果",
                    "使用严格比较 === (或 !==)"))

            # 缺少分号 (宽松检查)
            if re.match(r'^\s*(?:const|let|var|return|throw|import|export)\s+.*\w$', stripped) and ";" not in stripped:
                pass  # JS 中 ASI 是合法的，不做强制要求

            # 回调地狱检测 (多层嵌套)
            if re.search(r'\}\s*\)\s*\)\s*\)', stripped):
                defects.append(self._make_defect(line_no, "syntax", "medium", "回调嵌套过深",
                    "检测到多层回调嵌套 (callback hell)",
                    "使用 async/await 或 Promise chain 扁平化异步代码"))

        return defects

    def scan_security(self) -> List[Defect]:
        defects = super().scan_security()

        for line_no, line in enumerate(self.lines, 1):
            stripped = line.strip()

            # localStorage 存储敏感数据
            if re.search(r'localStorage\.set(?:Item)?\s*\(\s*["\'].*(?:token|password|secret|key)', stripped, re.IGNORECASE):
                defects.append(self._make_defect(line_no, "security", "high", "敏感数据存localStorage",
                    "localStorage 可被任意JS/XSS访问，不适合存储Token等敏感信息",
                    "使用 httpOnly Cookie 或 sessionStorage (配合CSRF防护)"))

            # JSON.parse 未包 try
            if re.search(r'(?:JSON\.parse|JSON\.parse)\s*\(', stripped):
                # 检查该代码块是否有 try
                pass  # 需要块级分析

        return defects

    def scan_performance(self) -> List[Defect]:
        defects = super().scan_performance()

        for line_no, line in enumerate(self.lines, 1):
            stripped = line.strip()

            # DOM 批量操作未用 DocumentFragment
            if re.search(r'appendChild\s*\(', stripped):
                pass  # 单行检测不够精确

            # for-in 用于数组
            if re.search(r'for\s*\(\s*(?:var|let|const)\s+\w+\s+in\s+', stripped):
                defects.append(self._make_defect(line_no, "performance", "medium", "for-in 遍历数组",
                    "for-in 会遍历原型链上的属性，且不保证顺序",
                    "使用 for-of 或 .forEach() / .map()"))

            # 未节流的事件处理
            if re.search(r'(?:scroll|resize|mousemove)\s*[,:]', stripped):
                defects.append(self._make_defect(line_no, "performance", "low", "高频事件未节流",
                    "scroll/resize/mousemove 触发频率极高",
                    "使用 requestAnimationFrame / throttle / debounce 优化"))

        return defects

    def scan_logic(self) -> List[Defect]:
        defects = super().scan_logic()

        for line_no, line in enumerate(self.lines, 1):
            stripped = line.strip()

            # typeof 检查未处理 null
            if re.search(r'if\s*\(\s*typeof\s+\w+\s*===?\s*["\']object["\']', stripped):
                defects.append(self._make_defect(line_no, "logic", "low", "typeof null === 'object'",
                    "typeof null 返回 'object'，条件判断可能意外通过",
                    "添加 && x !== null 或使用 x != null"))

            # 未处理的 Promise rejection
            if re.search(r'\.then\s*\(', stripped) and ".catch" not in stripped:
                # 检查是否同一条链
                pass  # 需要跨行分析

            # parseInt 未指定进制
            if re.search(r'parseInt\s*\(\s*\w+\s*\)', stripped):
                defects.append(self._make_defect(line_no, "logic", "low", "parseInt 未指定进制",
                    "parseInt('08') 在老引擎中可能返回0",
                    "使用 parseInt(x, 10) 或 Number(x)"))

        return defects


# ============================================================
# Kotlin / Java 专用扫描器
# ============================================================

class KotlinJavaScanner(BaseScanner):

    NULL_SAFETY_PATTERNS = [
        (re.compile(r'(\w+)\.(\w+)\s*$'), "可能空指针"),
    ]

    def scan_syntax(self) -> List[Defect]:
        defects = super().scan_syntax()

        for line_no, line in enumerate(self.lines, 1):
            stripped = line.strip()

            # Kotlin: lateinit var 未初始化检查
            if re.search(r'lateinit\s+var', stripped):
                defects.append(self._make_defect(line_no, "syntax", "low", "lateinit var 风险",
                    "lateinit 变量若未初始化即访问会抛出 UninitializedPropertyAccessException",
                    "考虑使用 lazy {} 委托 或 Kotlin 可空类型 (?.)"))

            # Java: 未使用泛型
            if re.search(r'(?:List|Map|Set|ArrayList|HashMap|HashSet)\s+\w+\s*=', stripped) and "<" not in stripped:
                defects.append(self._make_defect(line_no, "syntax", "low", "未使用泛型",
                    "集合类未指定泛型参数，丧失编译期类型检查",
                    "添加泛型: List<String> list = new ArrayList<>()"))

            # Kotlin: !! 非空断言滥用
            if "!!" in stripped and not stripped.strip().startswith("//"):
                if stripped.count("!!") >= 2:
                    defects.append(self._make_defect(line_no, "logic", "medium", "!! 非空断言滥用",
                        "过度使用 !! 可能隐藏空安全问题，应优先使用安全调用",
                        "使用 ?.let {} / ?: 替代 !!，仅在明确保证非空时使用"))

        return defects

    def scan_security(self) -> List[Defect]:
        defects = super().scan_security()

        for line_no, line in enumerate(self.lines, 1):
            stripped = line.strip()

            # Android: WebView setJavaScriptEnabled
            if re.search(r'javaScriptEnabled\s*=\s*true', stripped):
                defects.append(self._make_defect(line_no, "security", "medium", "WebView JS启用",
                    "启用JavaScript且未设置安全策略可能导致XSS",
                    "确保同时设置 setAllowFileAccess(false) 和使用安全URL白名单"))

            # Android: allowBackup
            if re.search(r'allowBackup\s*=\s*true', stripped):
                defects.append(self._make_defect(line_no, "security", "medium", "allowBackup=true",
                    "允许应用备份可能导致敏感数据泄露",
                    "设为 android:allowBackup=\"false\" 或使用加密备份"))

            # Log 输出敏感信息
            if re.search(r'Log\.[dei]\s*\(\s*\w+\s*,\s*["\'].*(?:password|token|secret|key)', stripped, re.IGNORECASE):
                defects.append(self._make_defect(line_no, "security", "high", "日志泄露敏感信息",
                    "敏感信息被写入Log，可能被其他应用通过 logcat 读取",
                    "生产环境关闭Debug日志，敏感字段脱敏后输出"))

        return defects

    def scan_performance(self) -> List[Defect]:
        defects = super().scan_performance()

        for line_no, line in enumerate(self.lines, 1):
            stripped = line.strip()

            # String 拼接在循环中
            if re.search(r'\+\s*=\s*["\']', stripped):
                pass  # 需要循环上下文

            # findViewById 重复调用
            if re.search(r'findViewById\s*\(', stripped):
                defects.append(self._make_defect(line_no, "performance", "low", "findViewById 调用",
                    "重复调用 findViewById 有性能开销",
                    "使用 ViewBinding / DataBinding / Kotlin synthetic 替代"))

        return defects

    def scan_logic(self) -> List[Defect]:
        defects = super().scan_logic()

        for line_no, line in enumerate(self.lines, 1):
            stripped = line.strip()

            # Kotlin: 可空链式调用未使用 ?.
            if re.search(r'\.get\b(?!\?)', stripped) or re.search(r'\.first\b(?!\()', stripped):
                pass

            # Java: null 检查缺失 (方法返回值未判空)
            if re.search(r'(?:get|find)\w+\([^)]*\)\.', stripped) and "null" not in stripped.lower():
                pass  # 无法精确判断

        return defects


# ============================================================
# SQL 专用扫描器
# ============================================================

class SQLScanner(BaseScanner):

    def scan_syntax(self) -> List[Defect]:
        defects = super().scan_syntax()

        for line_no, line in enumerate(self.lines, 1):
            stripped = line.strip().upper()

            # SELECT *
            if re.search(r'SELECT\s+\*', stripped):
                defects.append(self._make_defect(line_no, "syntax", "low", "SELECT *",
                    "SELECT * 可能返回不需要的列，增加传输开销且列顺序变化可能引发Bug",
                    "显式列出需要的列名"))

            # 缺少 WHERE 的 DELETE/UPDATE
            if re.search(r'\b(DELETE\s+FROM|UPDATE)\s+\w+$', stripped) and "WHERE" not in stripped.upper():
                defects.append(self._make_defect(line_no, "logic", "high", "DELETE/UPDATE 缺少 WHERE",
                    "全表DELETE/UPDATE可能造成数据灾难",
                    "确认是否真的要对全表操作，添加精确的 WHERE 条件"))

            # 索引提示
            if re.search(r'WHERE\s+\w+\s*(?:=|LIKE)', stripped):
                pass  # 检查是否有索引对应——需要 schema 信息

        return defects

    def scan_security(self) -> List[Defect]:
        defects = super().scan_security()

        for line_no, line in enumerate(self.lines, 1):
            stripped = line.strip()

            # 拼接SQL
            if re.search(r'(?:\+|\|\|)\s*["\']', stripped) or re.search(r'["\']\s*(?:\+|\|\|)', stripped):
                defects.append(self._make_defect(line_no, "security", "high", "SQL字符串拼接",
                    "SQL语句使用字符串拼接容易导致SQL注入",
                    "使用参数化查询: ? 占位符 (SQLite/MySQL) 或 $1 (PostgreSQL)"))

            # DROP TABLE 等危险操作
            if re.search(r'\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b', stripped, re.IGNORECASE):
                defects.append(self._make_defect(line_no, "security", "high", "危险DDL操作",
                    "发现 DROP 语句，可能导致数据丢失",
                    "确认操作必要性，执行前做好备份"))

            # GRANT ALL
            if re.search(r'GRANT\s+ALL\b', stripped, re.IGNORECASE):
                defects.append(self._make_defect(line_no, "security", "high", "过度授权",
                    "GRANT ALL 赋予所有权限，违反最小权限原则",
                    "仅授予必要的 SELECT/INSERT/UPDATE/DELETE 权限"))

        return defects

    def scan_performance(self) -> List[Defect]:
        defects = super().scan_performance()

        for line_no, line in enumerate(self.lines, 1):
            stripped = line.strip().upper()

            # LIKE 前置通配符
            if re.search(r"LIKE\s+['\"]%", stripped):
                defects.append(self._make_defect(line_no, "performance", "medium", "LIKE 前置通配符",
                    "LIKE '%xxx' 无法使用B-Tree索引，会全表扫描",
                    "考虑使用全文索引 (FULLTEXT) 或搜索引擎 (Elasticsearch)"))

            # WHERE 中使用函数
            if re.search(r'WHERE\s+\w+\(', stripped):
                defects.append(self._make_defect(line_no, "performance", "medium", "WHERE中使用函数",
                    "WHERE 中对列使用函数会导致索引失效",
                    "尽量将函数移到比较值一侧，或使用表达式索引"))

        return defects

    def scan_logic(self) -> List[Defect]:
        defects = super().scan_logic()

        for line_no, line in enumerate(self.lines, 1):
            stripped = line.strip().upper()

            # NOT IN + NULL
            if re.search(r'NOT\s+IN\s*\(', stripped):
                defects.append(self._make_defect(line_no, "logic", "medium", "NOT IN 含 NULL 陷阱",
                    "如果子查询包含 NULL，NOT IN 永远返回空集",
                    "使用 NOT EXISTS 或添加 IS NOT NULL 过滤"))

            # COUNT(*)
            if re.search(r'COUNT\s*\(\s*\*\s*\)', stripped):
                pass  # COUNT(*) 是推荐的

            # 隐式类型转换
            if re.search(r'WHERE\s+\w+\s*=\s*["\']\d+["\']', stripped):
                defects.append(self._make_defect(line_no, "performance", "low", "隐式类型转换",
                    "字符串引号包裹数字可能导致索引失效",
                    "保持比较双方类型一致"))

        return defects


# ============================================================
# 扫描器工厂
# ============================================================

SCANNER_REGISTRY = {
    "Python": PythonScanner,
    "JavaScript": JavaScriptScanner,
    "TypeScript": JavaScriptScanner,
    "Kotlin": KotlinJavaScanner,
    "Java": KotlinJavaScanner,
    "SQL": SQLScanner,
}


def create_scanner(file_path: str) -> Optional[BaseScanner]:
    """根据文件扩展名创建对应的扫描器"""
    language = detect_language(file_path)

    if language in ("JSON", "YAML", "XML", "CSS", "HTML", "Shell",
                     "PowerShell", "Ruby", "PHP", "Swift", "Go", "Rust",
                     "C", "C++", "C/C++ Header"):
        return None  # 暂不支持或只用Generic

    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except Exception:
        return None

    lines = content.split("\n")
    scanner_cls = SCANNER_REGISTRY.get(language, GenericScanner)
    return scanner_cls(file_path, content, lines)


def scan_file(file_path: str) -> Optional[ScanResult]:
    """扫描单个文件并返回结果"""
    language = detect_language(file_path)

    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except Exception as e:
        return None

    lines = content.split("\n")
    scanner_cls = SCANNER_REGISTRY.get(language, GenericScanner)
    scanner = scanner_cls(file_path, content, lines)
    defects = scanner.scan_all()

    return ScanResult(
        file_path=file_path,
        language=language,
        total_lines=len(lines),
        defects=defects,
    )


def scan_directory(
    dir_path: str,
    exclude_patterns: List[str] = None,
) -> List[ScanResult]:
    """递归扫描目录下所有可识别文件"""
    if exclude_patterns is None:
        exclude_patterns = [
            "__pycache__", ".git", "node_modules", ".gradle", "build",
            "dist", ".next", "vendor", "target", "obj", "bin",
            "*.pyc", "*.class", "*.jar", "*.so", "*.dll", "*.exe",
            "*.png", "*.jpg", "*.jpeg", "*.gif", "*.ico", "*.svg",
            "*.woff", "*.woff2", "*.ttf", "*.eot",
            "*.min.js", "*.min.css", "*.bundle.js",
            "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
        ]

    results = []
    for root, dirs, files in os.walk(dir_path):
        # 排除目录
        dirs[:] = [d for d in dirs if d not in exclude_patterns
                   and not any(d == p.replace("*", "") for p in exclude_patterns)]

        for filename in files:
            file_path = os.path.join(root, filename)
            ext = Path(filename).suffix.lower()

            # 跳过明确排除的文件
            skip = False
            for pattern in exclude_patterns:
                if pattern.startswith("*") and filename.endswith(pattern[1:]):
                    skip = True
                    break
            if skip:
                continue

            if ext in LANGUAGE_EXTENSIONS:
                result = scan_file(file_path)
                if result and result.defects:
                    results.append(result)

    return results
