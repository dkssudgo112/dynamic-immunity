"""Same-meaning rewriting and exact diagnostics for model-written learners. Applied to every arm alike."""
import ast

from dynamic_immunity.immune.program import ALLOWED, BUILTINS, FUEL, NAMES, Invalid, Program, _Machine


class _Plain(ast.NodeTransformer):
    def visit_AugAssign(self, node):
        """The language has no x[i] += v. Indexes are pure expressions, so x[i] = x[i] + v is identical."""
        if not (isinstance(node.target, ast.Subscript) and isinstance(node.target.value, ast.Name)):
            return node
        read = ast.Subscript(node.target.value, node.target.slice, ast.Load())
        return ast.Assign([node.target], ast.BinOp(read, node.op, node.value))


def plain(code):
    try:
        tree = _Plain().visit(ast.parse(code))
        return ast.unparse(ast.fix_missing_locations(tree)) + "\n"
    except (SyntaxError, ValueError, RecursionError):
        return code


def problems(code):
    """What the bounded interpreter would refuse, in words the author can act on."""
    try:
        body = ast.parse(code).body
    except (SyntaxError, ValueError, RecursionError) as exc:
        return ["syntax: %s" % exc]
    out = []
    if len(code) > 5000:
        out.append("%d characters; the limit is 5000" % len(code))
    if len(body) != 1 or not isinstance(body[0], ast.FunctionDef):
        return out + ["there must be exactly one top-level function"]
    nodes = [n for s in body[0].body for n in ast.walk(s)]
    if len(nodes) > 1100:
        out.append("%d syntax nodes; the limit is 1100" % len(nodes))
    for n in nodes:
        text = (ast.get_source_segment(code, n) or type(n).__name__)[:60]
        if not isinstance(n, ALLOWED):
            out.append("not allowed: %s (%s)" % (type(n).__name__, text))
        elif isinstance(n, ast.Call) and not (isinstance(n.func, ast.Attribute) and n.func.attr == "append" or
                                              isinstance(n.func, ast.Name) and n.func.id in BUILTINS):
            out.append("not allowed: call " + text)
        elif isinstance(n, ast.Constant) and type(n.value) not in (int, bool):
            out.append("not allowed: constant %r" % (n.value,))
        elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id in BUILTINS:
            out.append("a variable may not be named " + n.id)
    return out[:8] or ["outside the allowed language"]


class _Traced(_Machine):
    """The product's machine, remembering the innermost expression that failed."""
    where = None

    def expr(self, node):
        try:
            return super().expr(node)
        except Exception:
            self.where = self.where or node
            raise


def failure(code, *rows, name="learn"):
    """None when the learner finishes on this evidence, otherwise what stopped it."""
    try:
        Program(code, name).run(*rows)
        return None
    except Invalid:
        pass
    vm = _Traced(dict(zip(NAMES[name], map(tuple, rows))), FUEL)
    try:
        action, value = vm.block(Program(code, name).body)
    except Exception as exc:
        if vm.remaining < 0:
            return "more than %d interpreter steps" % FUEL
        text = (ast.unparse(vm.where) if vm.where is not None else "a statement")[:80]
        return "stopped at `%s` (%s)" % (text, "operation or size not allowed" if isinstance(exc, Invalid) else type(exc).__name__)
    if action != "return" or type(value) is not list:
        return "did not return a list"
    return "returned %d items; learn may return 6 integers, study 96 of at most 1000000" % len(value)
