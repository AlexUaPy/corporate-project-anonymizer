"""Rewrite local workbook references without treating cell addresses as user data."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from typing import Any

from openpyxl.formula.tokenizer import Tokenizer
from openpyxl.utils.cell import quote_sheetname


def formula_text(formula: str) -> Iterator[str]:
    for token in Tokenizer(formula).items:
        if token.subtype == "TEXT":
            yield token.value[1:-1].replace('""', '"')


def _reference(value: str, names: dict[str, str]) -> str:
    if "!" not in value:
        return value
    raw, _, address = value.rpartition("!")
    quoted = raw.startswith("'") and raw.endswith("'")
    title = raw[1:-1].replace("''", "'") if quoted else raw
    if ":" in title or "[" in title or "]" in title or "!" in title and not quoted:
        raise ValueError("Unsupported multi-sheet or external reference")
    updated = names.get(title.casefold())
    if updated is None:
        raise ValueError("Unresolved worksheet reference")
    if updated.casefold() == title.casefold():
        return value
    if quoted or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", updated):
        updated = quote_sheetname(updated)
    return updated + "!" + address


def _formula(value: str, names: dict[str, str], transform: Callable[[str], str]) -> str:
    prefix = "" if value.startswith("=") else "="
    parts: list[str] = []
    for token in Tokenizer(prefix + value).items:
        item = token.value
        if token.subtype == "TEXT":
            literal = item[1:-1].replace('""', '"')
            if literal.startswith("#") and "!" in literal and names:
                literal = "#" + _reference(literal[1:], names)
            else:
                literal = transform(literal)
            item = '"' + literal.replace('"', '""') + '"'
        elif names and token.subtype == "RANGE":
            item = _reference(item, names)
        elif names and token.type == "FUNC" and item.upper().endswith("INDIRECT("):
            raise ValueError("Dynamic sheet references require manual review")
        parts.append(item)
    return ("" if prefix else "=") + "".join(parts)


def rewrite(book: Any, transform: Callable[[str], str]) -> None:
    old = book.sheetnames
    new = [transform(title) for title in old]
    names: dict[str, str] = {}
    if new != old:
        if len(set(t.casefold() for t in new)) != len(new):
            raise ValueError("Worksheet title collision")
        for before, after in zip(old, new, strict=True):
            if (not after or len(after) > 31 or re.search(r"[\[\]:*?/\\]", after)
                    or after.startswith("'") or after.endswith("'")):
                raise ValueError("Invalid worksheet title")
            if before != after and after.casefold() in {t.casefold() for t in old}:
                raise ValueError("Unsafe worksheet title swap")
            names[before.casefold()] = after
        if book.chartsheets or book._external_links:
            raise ValueError("Unsupported workbook reference type")

    for sheet in book.worksheets:
        if names and (sheet._charts or sheet._pivots or sheet.tables
                      or sheet.conditional_formatting or sheet.data_validations.dataValidation):
            raise ValueError("Complex worksheet references require manual review")
        for row in sheet.iter_rows():
            for cell in row:
                if cell.data_type == "f":
                    if not isinstance(cell.value, str):
                        raise ValueError("Unsupported array formula")
                    cell.value = _formula(cell.value, names, transform)
                elif isinstance(cell.value, str):
                    value = transform(cell.value)
                    if value != cell.value:
                        if len(value) > 32767:
                            raise ValueError("Excel cell would be truncated")
                        cell.value = value
                        cell.data_type = "s"
                link = getattr(cell, "hyperlink", None)
                if link:
                    if names and link.location and not link.target:
                        link.location = _reference(link.location, names)
                    elif link.location:
                        link.location = transform(link.location)
                    if names and link.target and link.target.startswith("#"):
                        link.target = "#" + _reference(link.target[1:], names)
                    elif link.target:
                        link.target = transform(link.target)
                    if link.tooltip:
                        link.tooltip = transform(link.tooltip)
                    if link.display:
                        link.display = transform(link.display)
    if names:
        for scope in [book, *book.worksheets]:
            for defined in scope.defined_names.values():
                if defined.attr_text:
                    defined.attr_text = _formula(defined.attr_text, names, transform)
        for sheet, title in zip(book.worksheets, new, strict=True):
            if sheet.title != title:
                sheet.title = title
        if book.sheetnames != new:
            raise ValueError("Unexpected worksheet rename")
