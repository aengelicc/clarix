"""Pattern shared by the framework scanners for SQL built from strings.

Matches a SQL statement whose text is assembled at runtime: an f-string, a
JS template literal, or a quoted string followed by concatenation, ``%``
formatting or ``.format()``. A parameterized query, where placeholders stay
inside the string and values are passed separately, does not match.

Kept free of ``\\n`` so that the scanner checks it line by line.
"""

_STATEMENT = (
    r"""(?:SELECT\s[^"'`]+?\sFROM\s|INSERT\s+INTO\s|"""
    r"""UPDATE\s[^"'`]+?\sSET\s|DELETE\s+FROM\s)"""
)
_QUOTE = r"""(\"{3}|'{3}|"|')"""

SQL_STRING_BUILDING_PATTERN = (
    r"(?i)(?:"
    # f"SELECT ... {value}"
    + r"\b[rb]?f[rb]?" + _QUOTE + r"\s*" + _STATEMENT + r"(?:(?!\1).)*?\{"
    # "SELECT ..." + value, % value, .format(value), or PHP's . $value
    + r"|" + _QUOTE + r"\s*" + _STATEMENT
    + r"(?:(?!\2).)*\2\s*(?:\+\s*[\w(]|%\s*[\w(]|\.format\s*\(|\.\s*\$)"
    # `SELECT ... ${value}`
    + r"|`\s*" + _STATEMENT + r"[^`]*?\$\{"
    + r")"
)
