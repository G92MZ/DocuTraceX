"""The JavaScript written after 2017, for ``esprima`` (its Python version stops at ES2017).

One construction it does not know makes the library refuse the whole script, so a loader written today (or passed through a
bundler) was not followed at all. The classes here extend its scanner and its parser with: optional chaining (``a?.b``), ``??``
and the assignments ``||=`` ``&&=`` ``??=``; ``1_000`` and ``0x1n``; ``catch { }`` with no name; class fields, private names
(``#x``) and ``static { }`` blocks; ``await`` outside a function and ``for await``; ``async function*``; ``import.meta``; and the
``#!`` first line. They are only used on a script that the plain parser refuses.
"""
from __future__ import annotations

import re
from typing import Any

from esprima import nodes as N
from esprima.character import Character
from esprima.parser import Context, Marker, Parser
from esprima.scanner import RawToken, Scanner
from esprima.syntax import Syntax
from esprima.token import Token

from .js_modern import Big

_NUMBER = re.compile(r"0[xX][0-9a-fA-F_]+n?|0[bB][01_]+n?|0[oO][0-7_]+n?|\d[\d_]*n(?![\w$])|(?:\d[\d_]*)?\.?\d[\d_]*(?:\.[\d_]*)?(?:[eE][+-]?[\d_]+)?")
_ASSIGN = ("||=", "&&=", "??=")


class _ModernScanner(Scanner):
    def _token(self, kind: Any, value: Any, start: int) -> RawToken:
        return RawToken(type=kind, value=value, lineNumber=self.lineNumber, lineStart=self.lineStart, start=start, end=self.index)

    def scanNumericLiteral(self) -> RawToken:  # noqa: N802
        start = self.index
        m = _NUMBER.match(self.source, start)
        text = m.group(0) if m else ""
        if "_" not in text and not text.endswith("n"):
            return super().scanNumericLiteral()
        self.index = start + len(text)
        big = text.endswith("n")
        digits = text.rstrip("n").replace("_", "")
        base = {"0x": 16, "0b": 2, "0o": 8}.get(digits[:2].lower())
        value: Any = int(digits[2:], base) if base else float(digits) if re.search(r"[.eE]", digits) else int(digits)
        return self._token(Token.NumericLiteral, Big(value) if big else value, start)

    def scanPunctuator(self) -> RawToken:  # noqa: N802
        start = self.index
        three, two = self.source[start:start + 3], self.source[start:start + 2]
        if three in _ASSIGN:
            self.index += 3
            return self._token(Token.Punctuator, three, start)
        if two == "??" or (two == "?." and not self.source[start + 2:start + 3].isdigit()):
            self.index += 2
            return self._token(Token.Punctuator, two, start)
        return super().scanPunctuator()

    def lex(self) -> RawToken:
        if not self.eof() and self.source[self.index] == "#":
            after = self.source[self.index + 1:self.index + 2]
            if after and (Character.isIdentifierStart(after) or after == "\\"):
                start = self.index
                self.index += 1
                name = self.getComplexIdentifier() if after == "\\" else self.getIdentifier()
                return self._token(Token.Identifier, "#" + name, start)
        return super().lex()

    def testRegExp(self, pattern: str, flags: str) -> Any:  # noqa: N802
        return None                                   # the evaluator compiles it: what Python's re refuses is not a syntax error


class _Chain(N.Node):
    """``a?.b.c``: undefined as a whole when ``a`` is null."""

    def __init__(self, expression: Any) -> None:
        self.type = "ChainExpression"
        self.expression = expression


class _Static(N.Node):
    def __init__(self, body: Any) -> None:
        self.type = "StaticBlock"
        self.body = body


class _Field(N.Node):
    def __init__(self, key: Any, computed: bool, value: Any, static: bool) -> None:
        self.type = "FieldDefinition"
        self.key, self.computed, self.value, self.static = key, computed, value, static


class _Context(Context):
    """``await`` is an operator everywhere: at the top of a module, inside ``async function*``."""

    @property
    def allowAwait(self) -> bool:  # noqa: N802
        return True

    @allowAwait.setter
    def allowAwait(self, value: bool) -> None:  # noqa: N802
        pass


class ModernParser(Parser):
    def __init__(self, code: str, options: dict[str, Any]) -> None:
        super().__init__("", options=options)
        self.scanner = _ModernScanner(code, self.errorHandler)
        self.scanner.trackComment = self.config.comment
        self.operatorPrecedence["??"] = 1
        for mark in (self.startMarker, self.lastMarker):
            mark.index, mark.line, mark.column = 0, self.scanner.lineNumber, 0
        self.context.__class__ = _Context
        self.nextToken()
        self.lastMarker = Marker(index=self.scanner.index, line=self.scanner.lineNumber,
                                 column=self.scanner.index - self.scanner.lineStart)

    # -- operators
    def matchAssign(self) -> bool:  # noqa: N802
        return super().matchAssign() or (self.lookahead.type is Token.Punctuator and self.lookahead.value in _ASSIGN)

    def finalize(self, marker: Any, node: Any) -> Any:
        if getattr(node, "operator", None) == "??" and node.type == Syntax.BinaryExpression:
            node.type = Syntax.LogicalExpression
        return super().finalize(marker, node)

    # -- a?.b, a?.[b], a?.(b)
    def _tail(self, parse: Any) -> Any:
        start = self.lookahead
        expr = parse()
        chained = False
        while self.match("?."):
            chained = True
            self.nextToken()
            if self.match("("):
                expr = self.finalize(self.startNode(start), N.CallExpression(expr, self.parseArguments()))
            elif self.match("["):
                self.expect("[")
                prop = self.isolateCoverGrammar(self.parseExpression)
                self.expect("]")
                expr = self.finalize(self.startNode(start), N.ComputedMemberExpression(expr, prop))
            else:
                expr = self.finalize(self.startNode(start), N.StaticMemberExpression(expr, self.parseIdentifierName()))
            expr.optional = True
            expr = self._more(expr, start)
        if chained:
            self.context.isAssignmentTarget = self.context.isBindingElement = False
            expr = self.finalize(self.startNode(start), _Chain(expr))
        return expr

    def _more(self, expr: Any, start: Any) -> Any:
        """What follows in the same chain: ``.c``, ``[d]``, ``(e)``."""
        while True:
            if self.match("."):
                self.expect(".")
                expr = self.finalize(self.startNode(start), N.StaticMemberExpression(expr, self.parseIdentifierName()))
            elif self.match("["):
                self.expect("[")
                prop = self.isolateCoverGrammar(self.parseExpression)
                self.expect("]")
                expr = self.finalize(self.startNode(start), N.ComputedMemberExpression(expr, prop))
            elif self.match("("):
                expr = self.finalize(self.startNode(start), N.CallExpression(expr, self.parseArguments()))
            else:
                return expr

    def parseLeftHandSideExpressionAllowCall(self) -> Any:  # noqa: N802
        return self._tail(super().parseLeftHandSideExpressionAllowCall)

    def parsePrimaryExpression(self) -> Any:  # noqa: N802
        if self.matchKeyword("import") and not self.matchImportCall():         # import.meta
            node = self.createNode()
            self.nextToken()
            return self.finalize(node, N.Identifier("import"))
        return super().parsePrimaryExpression()

    # -- statements
    def parseStatementListItem(self) -> Any:  # noqa: N802
        if self.matchKeyword("import") and self.scanner.source[self.scanner.index:].lstrip()[:1] == ".":
            return self.parseExpressionStatement()
        return super().parseStatementListItem()

    def parseCatchClause(self) -> Any:  # noqa: N802
        node = self.createNode()
        mark = self.scanner.source[self.scanner.index:self.scanner.index + 400].lstrip()
        if not mark.startswith("{"):
            return super().parseCatchClause()
        self.expectKeyword("catch")
        return self.finalize(node, N.CatchClause(None, self.parseBlock()))

    def expectKeyword(self, keyword: str) -> None:  # noqa: N802
        super().expectKeyword(keyword)
        if keyword == "for" and self.matchContextualKeyword("await"):
            self.nextToken()

    def _function(self, parse: Any) -> Any:
        """``async function*``: read as a generator (the evaluator resolves what it awaits)."""
        if self.matchContextualKeyword("async") and re.match(r"\s*function\s*\*", self.scanner.source[self.scanner.index:self.scanner.index + 80]):
            self.nextToken()
        return parse()

    def parseFunctionDeclaration(self, identifierIsOptional: bool = False) -> Any:  # noqa: N802, N803
        return self._function(lambda: Parser.parseFunctionDeclaration(self, identifierIsOptional))

    def parseFunctionExpression(self) -> Any:  # noqa: N802
        return self._function(lambda: Parser.parseFunctionExpression(self))

    # -- classes
    def parseClassElement(self, hasConstructor: Any) -> Any:  # noqa: N802, N803, C901, PLR0912
        node = self.createNode()
        static = False
        if self.matchContextualKeyword("static") or (self.lookahead.type is Token.Keyword and self.lookahead.value == "static"):
            ahead = self.scanner.source[self.scanner.index:self.scanner.index + 400].lstrip()[:1]
            if ahead not in ("=", ";", "(", "}"):
                self.nextToken()
                static = True
                if self.match("{"):
                    was = self.context.inFunctionBody
                    self.context.inFunctionBody = True
                    body = self.parseBlock()
                    self.context.inFunctionBody = was
                    return self.finalize(node, _Static(body))
        kind, is_async, generator = "method", False, False
        word = self.lookahead.value if self.lookahead.type is Token.Identifier else ""
        if word in ("get", "set", "async", "accessor"):
            ahead = self.scanner.source[self.scanner.index:self.scanner.index + 400].lstrip()[:1]
            if ahead not in ("=", ";", "(", "}", ","):
                self.nextToken()
                kind = word if word in ("get", "set") else "method"
                is_async = word == "async"
        if self.match("*"):
            self.nextToken()
            generator = True
        computed = self.match("[")
        key = self.parseObjectPropertyKey()
        if self.match("("):
            if kind == "get":
                value = self.parseGetterMethod()
            elif kind == "set":
                value = self.parseSetterMethod()
            elif generator:
                value = self.parseGeneratorMethod()
            else:
                value = self.parsePropertyMethodAsyncFunction() if is_async else self.parsePropertyMethodFunction()
            if kind == "method" and not static and not computed and self.isPropertyKey(key, "constructor"):
                kind = "constructor"
            return self.finalize(node, N.MethodDefinition(key, computed, value, kind, static))
        value = None
        if self.match("="):
            self.nextToken()
            was = self.context.inFunctionBody
            self.context.inFunctionBody = True
            value = self.isolateCoverGrammar(self.parseAssignmentExpression)
            self.context.inFunctionBody = was
        if self.match(";"):
            self.nextToken()
        elif not self.match("}") and not self.hasLineTerminator:
            self.throwUnexpectedToken(self.lookahead)
        return self.finalize(node, _Field(key, computed, value, static))


def parse(code: str, options: dict[str, Any]) -> Any:
    """The syntax tree of a script; raises what ``esprima`` raises when it is not JavaScript."""
    if code.lstrip("\ufeff \t\r\n").startswith("#!"):
        i = code.index("#!")
        code = code[:i] + "//" + code[i + 2:]
    return ModernParser(code, options).parseScript()

