"""Checks applications that use an AI model, such as whether a reply of the model is run as code.

It follows values through the Python code of a project: from a reply of a
model, or from text that comes from outside, to the places where they do harm.
It follows them through functions and into files that import each other, but
not through databases or objects. When it cannot tell, it stays silent.

Runs as a program of its own (`python ai_app_checks.py CODE_FOLDER REPORT_FILE`),
like `codemap.py`, because it parses untrusted code. It must use nothing but
the standard library and its neighbors. It reads the code and never runs it.
"""
import ast
import json
import re
import sys
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING or __package__:
    from app.services import codemap
else:  # as a program
    sys.path.append(str(Path(__file__).parent))  # last, so that nothing here hides the standard library
    import codemap

# --- which AI libraries the project uses ---------------------------------------------

# Python modules, with a dot where only a part of the package is about AI.
_PYTHON = {
    "anthropic": "Anthropic SDK", "claude_agent_sdk": "Claude Agent SDK", "openai": "OpenAI SDK", "litellm": "LiteLLM",
    "google.generativeai": "Google Gemini SDK", "google.genai": "Google Gemini SDK", "vertexai": "Vertex AI SDK",
    "langchain": "LangChain", "langchain_core": "LangChain", "langchain_community": "LangChain",
    "langchain_openai": "LangChain", "langchain_anthropic": "LangChain", "langgraph": "LangGraph",
    "llama_index": "LlamaIndex", "transformers": "Transformers", "huggingface_hub": "Hugging Face Hub",
    "sentence_transformers": "Sentence Transformers", "cohere": "Cohere SDK", "mistralai": "Mistral SDK",
    "ollama": "Ollama", "groq": "Groq SDK", "crewai": "CrewAI", "autogen": "AutoGen", "autogen_agentchat": "AutoGen",
    "pydantic_ai": "Pydantic AI", "semantic_kernel": "Semantic Kernel", "dspy": "DSPy", "haystack": "Haystack",
    "smolagents": "smolagents", "mcp": "MCP SDK", "fastmcp": "FastMCP", "instructor": "Instructor", "vllm": "vLLM",
}
_AGENTS = {"Agent", "Runner", "function_tool"}  # the OpenAI Agents SDK is called just "agents"
_JAVASCRIPT = re.compile(
    r"""(?:from\s*|import\s*\(?\s*|require\(\s*)["'](openai|@openai/agents|@anthropic-ai/[\w-]+|ai|@ai-sdk/[\w-]+|@google/genai|"""
    r"""@google/generative-ai|langchain|@langchain/[\w-]+|llamaindex|ollama|cohere-ai|@mistralai/mistralai|groq-sdk|"""
    r"""@huggingface/inference|@modelcontextprotocol/sdk)(?:/[^"']*)?["']""")
# The files in which other languages name their packages. Python and JavaScript are read from the code itself.
OTHER_MANIFESTS = {"go.mod": "Go", "pom.xml": "Java", "build.gradle": "Java", "build.gradle.kts": "Kotlin", "Gemfile": "Ruby",
                    "Cargo.toml": "Rust", "composer.json": "PHP"}
_OTHER = re.compile(r"anthropic|openai|langchain|generative-ai|google\.golang\.org/genai|semantic-?kernel|ollama|spring-ai", re.IGNORECASE)


def _modules(tree: ast.Module) -> Iterator[str]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            if node.module == "agents":
                if any(a.name in _AGENTS for a in node.names):
                    yield "openai_agents"
                continue
            yield from [node.module, *(f"{node.module}.{a.name}" for a in node.names)]


def _libraries(tree: ast.Module, text: str) -> set[str]:
    found = set()
    for module in _modules(tree):
        parts = module.split(".")
        if name := _PYTHON.get(parts[0]) or _PYTHON.get(".".join(parts[:2])):
            found.add(name)
        elif module == "openai_agents":
            found.add("OpenAI Agents SDK")
        elif parts[0] in ("boto3", "aioboto3") and "bedrock" in text:
            found.add("Amazon Bedrock")
    return found


# --- calls and names -----------------------------------------------------------------

# A call that ends like this asks a model, in a file that uses an AI library.
_ASKS = re.compile(
    r"(^|\.)(messages\.(create|stream|parse)|completions\.(create|parse)|responses\.(create|parse|stream)|"
    r"generate_content(_async|_stream)?|chat\.complete(_async)?|converse(_stream)?|invoke_model\w*|text_generation|chat_completion|"
    r"Runner\.run(_sync|_streamed)?|(litellm|ollama)\.(a?completion|chat|generate))$")
_ASKS_LANGCHAIN = re.compile(r"\.(a?invoke|a?predict|a?stream)$")
_NO_LENGTH = re.compile(r"(^|\.)(completions\.(create|parse)|responses\.(create|parse|stream)|(litellm\.)?a?completion)$")
_LENGTH = {"max_tokens", "max_completion_tokens", "max_output_tokens"}
_PROMPT_ARGS = {"messages", "system", "prompt", "input", "contents", "instructions", "system_instruction"}
_SYSTEM_ARGS = {"system", "instructions", "system_instruction", "system_prompt"}

# Calls whose result carries what went in. The result of any other unknown call is not followed.
_CARRIES = {"str", "repr", "list", "tuple", "dict", "set", "sorted", "reversed", "next", "iter", "enumerate", "zip", "loads", "join", "format",
            "dedent", "literal_eval", "sub", "split", "strip", "search", "match", "findall", "fullmatch", "b64decode", "getattr", "deepcopy"}
# Calls that make a value harmless, or that tell only something about it.
_CLEANS = {"int", "float", "bool", "len", "escape", "quote", "clean", "sanitize", "escape_html", "sanitize_html", "hash", "isinstance"}

_SECRET_NAME = re.compile(r"(^|_)(password|passwd|passphrase|api_?key|secret|secret_?key|access_?token|auth_?token|private_?key|credentials?)$", re.IGNORECASE)
_SECRET_TEXT = re.compile(
    r"\b(password|passphrase|api[ _-]?key|access[ _-]?token|secret[ _-]?key)\b\s*(is|:|=)\s*['\"]?(?=[^\s'\"]*\d)[^\s'\"<{\[(]{8,}", re.IGNORECASE)
_HTML = re.compile(r"</?(html|body|div|span|p|h[1-6]|ul|ol|li|table|tr|td|a|br|b|script|img|article|section|main)\b[^>]*>?", re.IGNORECASE)
_ROUTE = re.compile(r"\.(route|get|post|put|patch|delete|websocket|api_route)$")
_REQUEST = re.compile(r"(^|\.)request\.(args|form|json|data|values|body|query_params|GET|POST|get_json|files|stream)\b")
_FETCH = re.compile(r"^(requests|httpx)\.(get|post|request)$|^(urllib\.request\.)?urlopen$")
_SQL = re.compile(r"\.(execute|executemany|executescript|exec_driver_sql|raw)$")
_SHELL = re.compile(r"^(os\.(system|popen)|(asyncio\.)?create_subprocess_shell|commands\.getoutput|subprocess\.(getoutput|getstatusoutput))$")
_PROGRAM = re.compile(r"^(subprocess\.)?(run|call|Popen|check_output|check_call)$|^(asyncio\.)?create_subprocess_exec$")
_MARKUP = re.compile(r"(^|\.)(Markup|mark_safe|HTMLResponse|render_template_string|SafeString)$")

# What only a person should decide. Text that a model writes, such as a summary, may be saved.
_DECISION = re.compile(r"^(is_)?(status|approved|role|admin|permissions?|active|verdict|decision|amount|price|balance|refund|"
                       r"credit_limit|diagnosis|dose|dosage)$")
_SAVES = re.compile(r"(^|\.)(commit|save|update|asave|bulk_update|execute|update_one|put_item|merge)$")
_PERSON = re.compile(r"approv(al|er|e_|ed_by)|confirm|human|interrupt|reviewer|review_queue|needs_review|pending|consent", re.IGNORECASE)

_TOOL = re.compile(r"(^|\.)(tool|function_tool|beta_tool|beta_async_tool|tool_plain|ai_function|kernel_function)$")
_ACTS = re.compile(
    r"^(os\.(remove|unlink|rmdir|removedirs|system|popen|rename)|shutil\.(rmtree|move)|exec|eval|(subprocess\.)(run|call|Popen|check_output|check_call)|"
    r"(asyncio\.)?create_subprocess_(shell|exec)|(requests|httpx)\.(post|put|patch|delete))$"
    r"|\.(write_text|write_bytes|unlink|rmdir|send_message|sendmail|send_mail|send_email|delete|commit|delete_object|put_object|"
    r"delete_one|delete_many|insert_one|update_one|update_many)$")
_SQL_WRITES = re.compile(r"^\s*(insert|update|delete|drop|alter|truncate|create)\b", re.IGNORECASE)

_DOWNLOADS = re.compile(r"(^|\.)(from_pretrained|load_dataset|hf_hub_download|snapshot_download)$")
_COUNTS = re.compile(r"step|turn|iter|attempt|count|round|budget|max|limit|tries|retries|deadline|cost", re.IGNORECASE)


def _name(node: ast.AST) -> str:
    """`a.b.c` as text, without what is in brackets."""
    parts: list[str] = []
    while True:
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Subscript):
            node = node.value
        else:
            break
    parts.append(node.id if isinstance(node, ast.Name) else "")
    return ".".join(reversed(parts))


def _key(node: ast.expr) -> str:
    """Where a value is kept: `a`, `a.b` or `a['b']`."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_key(node.value)}.{node.attr}"
    return ast.unparse(node)


def _text(node: ast.AST | None) -> str:
    """The fixed text in an expression."""
    return "".join(n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)) if node else ""


def _keywords(call: ast.Call) -> dict[str, ast.expr]:
    return {k.arg: k.value for k in call.keywords if k.arg}


def _is_true(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


# --- following values ------------------------------------------------------------------

# What a value can carry: "reply" of a model, text from "outside", a "secret", "html" markup, or "param:NAME".
Labels = frozenset[str]
_NOTHING: Labels = frozenset()
# A sink takes harm from these.
_HARMFUL = {
    "model-output-code": "reply", "model-output-shell": "reply", "model-output-sql": "reply", "model-output-html": "reply",
    "model-decides": "reply", "text-in-system-prompt": "outside", "secret-in-prompt": "secret",
}


@dataclass
class Function:
    file: str
    name: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    params: list[str]
    returns: Labels = _NOTHING
    sinks: dict[str, set[tuple[str, str, int]]] = field(default_factory=lambda: defaultdict(set))  # of each parameter


Function_ = ast.FunctionDef | ast.AsyncFunctionDef


class _Reader:
    """Reads the code of one function, or of a file outside its functions."""

    def __init__(self, checks: "_Checks", file: str, function: Function | None):
        self.checks, self.file, self.function = checks, file, function
        self.values: dict[str, Labels] = dict(checks.constants[file])
        self.returns: Labels = _NOTHING
        self.is_route = False
        if function:
            self.is_route = any(_ROUTE.search(f".{_name(d)}") and isinstance(d, ast.Call) for d in function.node.decorator_list)
            defaults = _defaults(function.node)
            for p in function.params:
                injected = _name(defaults[p]).rpartition(".")[2] in ("Depends", "Security") if p in defaults else False
                outside = self.is_route and not injected and p not in ("self", "request", "db", "session")
                self.values[p] = frozenset({f"param:{p}"} | ({"outside"} if outside else set()))

    # --- expressions

    def labels(self, node: ast.AST | None) -> Labels:
        if node is None or isinstance(node, ast.Compare | ast.Lambda):
            return _NOTHING
        if isinstance(node, ast.Constant):
            return frozenset({"secret"}) if isinstance(node.value, str) and _SECRET_TEXT.search(node.value) else _NOTHING
        if isinstance(node, ast.Name | ast.Attribute | ast.Subscript):
            return self._place(node)
        if isinstance(node, ast.Call):
            return self._call(node)
        if isinstance(node, ast.NamedExpr):
            self._assign(node.target, self.labels(node.value))
            return self.values[node.target.id]
        if isinstance(node, ast.IfExp):
            return self.labels(node.body) | self.labels(node.orelse)
        if isinstance(node, ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp):
            for g in node.generators:
                self._assign(g.target, self.labels(g.iter))
            parts = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
            return self._all(parts)
        found = self._all(ast.iter_child_nodes(node))
        if isinstance(node, ast.JoinedStr | ast.BinOp) and "reply" in found and _HTML.search(_text(node)):
            found |= {"html"}
        return found

    def _all(self, nodes: Iterable[ast.AST]) -> Labels:
        return frozenset().union(*(self.labels(n) for n in nodes))

    def _place(self, node: ast.expr) -> Labels:
        name = _name(node)
        text = _key(node)
        if text in self.values:
            return self.values[text]
        found = set()
        if _REQUEST.search(name):
            found.add("outside")
        last = name.rpartition(".")[2]
        if _SECRET_NAME.search(last) or name == "os.environ" and _SECRET_NAME.search(_text(node)):
            found.add("secret")
        inner = node.value if isinstance(node, ast.Attribute | ast.Subscript) else None
        return frozenset(found) | (self.labels(inner) if inner else _NOTHING)

    def _call(self, call: ast.Call) -> Labels:
        name = _name(call.func)
        last = name.rpartition(".")[2]
        given = [*call.args, *(k.value for k in call.keywords)]
        if self.checks.asks(self.file, call):
            return frozenset({"reply"})
        if last in _CLEANS:
            return _NOTHING
        if name == "input" or _FETCH.search(name) or _REQUEST.search(name):
            return frozenset({"outside"})
        if name in ("os.getenv", "os.environ.get"):
            return frozenset({"secret"}) if _SECRET_NAME.search(_text(call.args[0] if call.args else None)) else _NOTHING
        if known := self.checks.resolve(self.file, call):
            found: set[str] = set()
            for label in known.returns:
                if label.startswith("param:"):
                    found |= self.labels(_argument(call, known, label[6:]))
                else:
                    found.add(label)
            return frozenset(found)
        of = self.labels(call.func.value) if isinstance(call.func, ast.Attribute) else _NOTHING
        return of | (self._all(given) if last in _CARRIES else _NOTHING)

    # --- statements

    def read(self, body: list[ast.stmt]) -> None:
        for statement in body:
            self._statement(statement)

    def _statement(self, s: ast.stmt) -> None:
        if isinstance(s, Function_ | ast.ClassDef):
            return  # read on their own
        for node in _own(s):
            if isinstance(node, ast.Call):
                self._check_call(node)
            elif isinstance(node, ast.Dict) and self.checks.libraries[self.file]:
                self._check_message(node)
        if isinstance(s, ast.Assign):
            for target in s.targets:
                self._set(target, s.value)
        elif isinstance(s, ast.AnnAssign) and s.value:
            self._set(s.target, s.value)
        elif isinstance(s, ast.AugAssign):
            self.values[_key(s.target)] = self.labels(s.target) | self.labels(s.value)
        elif isinstance(s, ast.Return):
            found = self.labels(s.value)
            self.returns |= found - {"html"}
            if self.is_route and "html" in found:
                self._report("model-output-html", frozenset({"reply"}), s.lineno)
        elif isinstance(s, ast.If):
            self._if(s)
            return
        elif isinstance(s, ast.For | ast.AsyncFor):
            for _ in range(2):  # what the end of a loop sets reaches its start
                self._assign(s.target, self.labels(s.iter))
                self.read(s.body)
        elif isinstance(s, ast.While):
            self.read(s.body)
        elif isinstance(s, ast.With | ast.AsyncWith):
            for item in s.items:
                if item.optional_vars:
                    self._assign(item.optional_vars, self.labels(item.context_expr))
            self.read(s.body)
        elif isinstance(s, ast.Match):
            for case in s.cases:
                self.read(case.body)
        elif isinstance(s, ast.Try):
            self.read(s.body)
            for handler in s.handlers:
                self.read(handler.body)
            self.read(s.finalbody)
        if isinstance(s, ast.For | ast.AsyncFor | ast.While | ast.Try):
            self.read(s.orelse)

    def _if(self, s: ast.If) -> None:
        allowed, refused = _membership(s.test)
        before = dict(self.values)
        for name in allowed:
            self.values[name] = _NOTHING
        # A reply that only decides which way to go still decides.
        decides = frozenset().union(*(self.labels(n) for n in ast.walk(s.test) if isinstance(n, ast.Name | ast.Attribute | ast.Call)))
        if decides & {"reply"}:
            for inner in ast.walk(ast.Module(body=s.body, type_ignores=[])):
                if isinstance(inner, ast.Assign) and isinstance(inner.value, ast.Constant):
                    for target in inner.targets:
                        self._decision(target, frozenset({"reply"}), inner.lineno)
        self.read(s.body)
        after = self.values
        self.values = before
        self.read(s.orelse)
        leaves = bool(s.body) and isinstance(s.body[-1], ast.Raise | ast.Return | ast.Continue | ast.Break)
        if leaves:
            for name in refused:  # if x not in ALLOWED: raise
                self.values[name] = _NOTHING
        else:
            for name, labels in after.items():
                if name not in allowed:
                    self.values[name] = self.values.get(name, _NOTHING) | labels

    def _set(self, target: ast.expr, value: ast.expr) -> None:
        labels = self.labels(value)
        self._decision(target, labels, target.lineno)
        if isinstance(target, ast.Tuple) and isinstance(value, ast.Tuple) and len(target.elts) == len(value.elts):
            for t, v in zip(target.elts, value.elts, strict=True):
                self._assign(t, self.labels(v))
        else:
            self._assign(target, labels)

    def _assign(self, target: ast.expr, labels: Labels) -> None:
        if isinstance(target, ast.Tuple | ast.List):
            for t in target.elts:
                self._assign(t, labels)
        elif isinstance(target, ast.Starred):
            self._assign(target.value, labels)
        else:
            self.values[_key(target)] = labels

    # --- where values do harm

    def _report(self, rule: str, labels: Labels, line: int) -> None:
        if _HARMFUL[rule] in labels:
            self.checks.report(rule, self.file, line)
        if self.function:
            for label in labels:
                if label.startswith("param:"):
                    self.function.sinks[label[6:]].add((rule, self.file, line))

    def _decision(self, target: ast.expr, labels: Labels, line: int) -> None:
        """`loan.status = reply`, in a function that also saves."""
        if isinstance(target, ast.Attribute) and _DECISION.search(target.attr) and self.function:
            node = self.function.node
            if any(_SAVES.search(_name(c.func)) for c in _calls(node)) and not _asks_person(node):
                self._report("model-decides", labels, line)

    def _check_call(self, call: ast.Call) -> None:
        name = _name(call.func)
        last = name.rpartition(".")[2]
        named = _keywords(call)
        first = call.args[0] if call.args else None
        line = call.lineno
        if known := self.checks.resolve(self.file, call):
            for param, sinks in list(known.sinks.items()):
                labels = self.labels(_argument(call, known, param))
                for rule, file, where in sorted(sinks):
                    if _HARMFUL[rule] in labels:
                        self.checks.report(rule, file, where)
                    if self.function:
                        for label in labels:
                            if label.startswith("param:"):
                                self.function.sinks[label[6:]].add((rule, file, where))
        if name in ("exec", "eval", "compile", "builtins.exec", "builtins.eval"):
            self._report("model-output-code", self.labels(first), line)
        elif _SHELL.search(name):
            self._report("model-output-shell", self.labels(first), line)
        elif _PROGRAM.search(name):
            command = first or named.get("args")
            if isinstance(command, ast.List | ast.Tuple) and not _is_true(named.get("shell")):
                command = command.elts[0] if command.elts else None  # the program itself; the rest are its arguments
            self._report("model-output-shell", self.labels(command), line)
        elif _SQL.search(name):
            self._report("model-output-sql", self.labels(first), line)
            if first is not None and re.match(r"\s*update\b", _text(first), re.IGNORECASE) and self.function and not _asks_person(self.function.node):
                fields = re.findall(r"(\w+)\s*=\s*(?:\?|%s|:\w+|\$\d+)", _text(first))
                if any(_DECISION.search(f) for f in fields):
                    self._report("model-decides", self._all(call.args[1:]), line)
        elif _MARKUP.search(name):
            self._report("model-output-html", self.labels(first or named.get("content")), line)
        if last in ("update", "update_one") and self.function and not _asks_person(self.function.node):
            for key, value in named.items():
                if _DECISION.search(key):
                    self._report("model-decides", self.labels(value), line)
        self._check_prompt(call, last, named, first)

    def _check_prompt(self, call: ast.Call, last: str, named: dict[str, ast.expr], first: ast.expr | None) -> None:
        asks = self.checks.asks(self.file, call)
        ai_file = bool(self.checks.libraries[self.file])
        if ai_file and last == "SystemMessage":
            self._report("text-in-system-prompt", self.labels(first or named.get("content")), call.lineno)
        if asks or ai_file and last.endswith("Agent"):
            for key, value in named.items():
                if key in _SYSTEM_ARGS:
                    self._report("text-in-system-prompt", self.labels(value), value.lineno)
                if key in _PROMPT_ARGS | _SYSTEM_ARGS:
                    self._report("secret-in-prompt", self.labels(value), value.lineno)

    def _check_message(self, d: ast.Dict) -> None:
        """{"role": "system", "content": ...}"""
        entries = {k.value: v for k, v in zip(d.keys, d.values, strict=True) if isinstance(k, ast.Constant)}
        role = entries.get("role")
        if isinstance(role, ast.Constant) and role.value in ("system", "developer") and "content" in entries:
            self._report("text-in-system-prompt", self.labels(entries["content"]), entries["content"].lineno)
            self._report("secret-in-prompt", self.labels(entries["content"]), entries["content"].lineno)


def _defaults(node: Function_) -> dict[str, ast.expr]:
    a = node.args
    positional = [*a.posonlyargs, *a.args]
    found = dict(zip([p.arg for p in positional][len(positional) - len(a.defaults):], a.defaults, strict=True))
    found |= {p.arg: d for p, d in zip(a.kwonlyargs, a.kw_defaults, strict=True) if d}
    for p in [*positional, *a.kwonlyargs]:  # Annotated[Session, Depends(...)]
        for call in ast.walk(p.annotation) if p.annotation else ():
            if isinstance(call, ast.Call) and _name(call.func).rpartition(".")[2] in ("Depends", "Security"):
                found[p.arg] = call
    return found


def _argument(call: ast.Call, function: Function, param: str) -> ast.expr | None:
    if param in (named := _keywords(call)):
        return named[param]
    params = function.params
    if params and params[0] in ("self", "cls") and isinstance(call.func, ast.Attribute):
        params = params[1:]
    at = params.index(param) if param in params else -1
    return call.args[at] if 0 <= at < len(call.args) else None


def _membership(test: ast.expr) -> tuple[set[str], set[str]]:
    """The names that are in a list of allowed values when the test holds, and those that are not."""
    allowed: set[str] = set()
    refused: set[str] = set()
    for node in ast.walk(test):
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.left, ast.Name | ast.Attribute):
            if isinstance(node.ops[0], ast.In):
                allowed.add(_key(node.left))
            elif isinstance(node.ops[0], ast.NotIn):
                refused.add(_key(node.left))
    return allowed, refused


def _calls(node: ast.AST) -> Iterator[ast.Call]:
    return (n for n in ast.walk(node) if isinstance(n, ast.Call))


def _own(s: ast.stmt) -> Iterator[ast.AST]:
    """A statement and what is in it, without the statements inside it."""
    waiting: list[ast.AST] = [s]
    while waiting:
        node = waiting.pop()
        yield node
        waiting += [n for n in ast.iter_child_nodes(node) if not isinstance(n, ast.stmt | ast.excepthandler | ast.match_case)]


def _asks_person(node: Function_) -> bool:
    """Whether a name or a text in the function says that a person has a say in it."""
    for n in ast.walk(node):
        words = n.id if isinstance(n, ast.Name) else n.attr if isinstance(n, ast.Attribute) else n.arg if isinstance(n, ast.arg | ast.keyword) else ""
        if words and (_PERSON.search(words) or words in ("destructiveHint", "needs_approval")):
            return True
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and re.search(r"destructiveHint|pending", n.value):
            return True
    return False


# --- all files -------------------------------------------------------------------------


class _Checks:
    def __init__(self, project: codemap.Project):
        self.p = project
        self.found: set[tuple[str, str, int]] = set()
        self.files = [f for f in sorted(project.trees) if not codemap.TEST_CODE.search(f)]
        self.libraries = {f: _libraries(project.trees[f], project.texts[f]) for f in self.files}
        self.functions: dict[str, dict[str, Function]] = {}
        self.constants: dict[str, dict[str, Labels]] = {}
        self.imports: dict[str, dict[str, tuple[str, str]]] = {}
        for file in self.files:
            self.functions[file] = {
                n.name: Function(file, n.name, n, [a.arg for a in (*n.args.posonlyargs, *n.args.args, *n.args.kwonlyargs)])
                for n in ast.walk(project.trees[file]) if isinstance(n, Function_)}
            self.constants[file] = {
                _key(t): frozenset({"secret"}) for s in project.trees[file].body if isinstance(s, ast.Assign)
                for t in s.targets if _SECRET_TEXT.search(_text(s.value))}
            self.imports[file] = {}
        for (source, target), link in project.links.items():
            if source in self.functions and target in self.functions:
                self.imports[source] |= {n: (target, n) for n in self.functions[target]
                                         if n in link.names or Path(target).stem in link.names or self._has_class(target, link.names)}

    def _has_class(self, file: str, names: list[str]) -> bool:
        return any(isinstance(n, ast.ClassDef) and n.name in names for n in self.p.trees[file].body)

    def report(self, rule: str, file: str, line: int) -> None:
        self.found.add((rule, file, line))

    def asks(self, file: str, call: ast.Call) -> bool:
        libraries = self.libraries[file]
        if not libraries:
            return False
        name = _name(call.func)
        if _ASKS.search(name):
            return True
        if name in ("completion", "acompletion"):
            return "LiteLLM" in libraries
        return bool(_ASKS_LANGCHAIN.search(name)) and bool(libraries & {"LangChain", "LangGraph"})

    def resolve(self, file: str, call: ast.Call) -> Function | None:
        """The function of this project that is called, going by its name in this file and in those it imports."""
        name = _name(call.func).rpartition(".")[2]
        if name in _CARRIES or name in _CLEANS:
            return None
        if isinstance(call.func, ast.Name) and name in self.functions[file]:
            return self.functions[file][name]
        if isinstance(call.func, ast.Attribute) and name in self.functions[file] and _name(call.func).startswith(("self.", "cls.")):
            return self.functions[file][name]
        if where := self.imports[file].get(name):
            return self.functions[where[0]][where[1]]
        return None

    def run(self) -> None:
        for _ in range(4):  # until what functions return and do with their parameters is known, a few calls deep
            before = [(f.returns, sum(map(len, f.sinks.values()))) for fs in self.functions.values() for f in fs.values()]
            for file in self.files:
                for f in self.functions[file].values():
                    reader = _Reader(self, file, f)
                    reader.read(f.node.body)
                    f.returns = reader.returns
                _Reader(self, file, None).read(self.p.trees[file].body)
            if before == [(f.returns, sum(map(len, f.sinks.values()))) for fs in self.functions.values() for f in fs.values()]:
                break
        for file in self.files:
            self._tools(file)
            self._limits(file)
            self._models(file)

    def _tools(self, file: str) -> None:
        if not self.libraries[file]:
            return
        given = {n.id for call in _calls(self.p.trees[file]) for k in call.keywords if k.arg in ("tools", "func")
                 for n in ast.walk(k.value) if isinstance(n, ast.Name)}
        for f in self.functions[file].values():
            if f.name not in given and not any(_TOOL.search(_name(d)) for d in f.node.decorator_list):
                continue
            if _asks_person(f.node):
                continue
            for call in sorted(_calls(f.node), key=lambda c: c.lineno):
                name = _name(call.func)
                writes = _SQL.search(name) and call.args and _SQL_WRITES.search(_text(call.args[0]))
                opens = name == "open" and re.match(r"[wax]", _text(call.args[1]) if len(call.args) > 1 else _text(_keywords(call).get("mode")))
                if _ACTS.search(name) or writes or opens:
                    self.found.add(("tool-without-approval", file, f.node.lineno))
                    break

    def _limits(self, file: str) -> None:
        if not self.libraries[file]:
            return
        tree = self.p.trees[file]
        lines = [call.lineno for call in _calls(tree) if self.asks(file, call) and _NO_LENGTH.search(_name(call.func))
                 and not {k.arg for k in call.keywords} & {None, "extra_body", *_LENGTH}]
        if lines:  # once for each file, because they are often all alike
            self.found.add(("unlimited-model-use", file, min(lines)))
        for loop in (n for n in ast.walk(tree) if isinstance(n, ast.While)):
            asks = any(self.asks(file, c) or (r := self.resolve(file, c)) and "reply" in r.returns for c in _calls(loop))
            names = {n.id if isinstance(n, ast.Name) else n.attr for n in ast.walk(loop) if isinstance(n, ast.Name | ast.Attribute)}
            compared = {x for c in ast.walk(loop) if isinstance(c, ast.Compare) for n in ast.walk(c)
                        if isinstance(n, ast.Name | ast.Attribute) for x in [n.id if isinstance(n, ast.Name) else n.attr]}
            paced = "input" in names or any(n.startswith(("receive", "recv")) for n in names)  # by a person who writes
            if asks and not paced and not any(_COUNTS.search(n) for n in compared):
                self.found.add(("endless-model-loop", file, loop.lineno))

    def _models(self, file: str) -> None:
        for call in _calls(self.p.trees[file]):
            name, named = _name(call.func), _keywords(call)
            if _is_true(named.get("trust_remote_code")):
                self.found.add(("model-code-trusted", file, call.lineno))
            elif _DOWNLOADS.search(name):
                source = (call.args[0] if call.args else None) or named.get("repo_id") or named.get("path")
                fixed = isinstance(source, ast.Constant) and isinstance(source.value, str)
                # A name without an owner can also be a model that a cloud service runs under that name.
                if fixed and re.fullmatch(r"\w[\w.-]*/[\w.-]+", source.value) and "revision" not in named:  # type: ignore[union-attr]
                    self.found.add(("unpinned-model", file, call.lineno))


def build(code: Path) -> dict:
    p = codemap.read(code)
    unread, reasons = list(p.unread), dict(p.reasons)
    names: set[str] = set()
    for file, text in p.texts.items():
        if file.endswith(".py") or codemap.TEST_CODE.search(file):
            continue
        if used := {m[1] for m in _JAVASCRIPT.finditer(text)}:
            names |= used
            unread.append(file)
            reasons[file] = "it uses an AI library, and only Python is checked"
    for path in sorted(code.rglob("*")):
        relative = path.relative_to(code).as_posix()
        language = OTHER_MANIFESTS.get(path.name)
        if not language or not path.is_file() or codemap.TEST_CODE.search(relative):
            continue
        if m := _OTHER.search(path.read_text(encoding="utf-8", errors="replace")):
            names.add(f"{m[0].lower()} ({language})")
            unread.append(relative)
            reasons[relative] = f"it names an AI library for {language}, and only Python is checked"
    findings: list[dict] = []
    try:
        checks = _Checks(p)
        names |= set().union(*checks.libraries.values())
        if names:
            checks.run()
            findings = [{"rule": rule, "file": file, "line": line} for rule, file, line in sorted(checks.found, key=lambda f: (f[1], f[2], f[0]))]
    except RecursionError:
        unread += [f for f in p.trees if f not in unread]
    return {"libraries": sorted(names), "findings": findings, "unread": unread if names else [], "reasons": reasons}


if __name__ == "__main__":
    if sys.argv[1:] == ["--version"]:
        print("1.0")
    else:
        Path(sys.argv[2]).write_text(json.dumps(build(Path(sys.argv[1]))), encoding="utf-8")
