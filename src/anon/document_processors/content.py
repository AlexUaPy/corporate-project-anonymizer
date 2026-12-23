"""Read document content without writing a scan copy."""
from collections.abc import Iterator
from pathlib import Path
from typing import Any

CORE_FIELDS = ("author", "company", "title", "subject", "comments", "last_modified_by",
               "keywords", "category", "identifier", "content_status")


def paragraphs(doc: Any) -> Iterator[Any]:
    for container in [doc] + [
        part for section in doc.sections
        for part in (section.header, section.footer, section.even_page_header,
                     section.even_page_footer, section.first_page_header, section.first_page_footer)
        if not part.is_linked_to_previous
    ]:
        yield from container.paragraphs
        for table in container.tables:
            for row in table.rows:
                for cell in row.cells:
                    yield from cell.paragraphs


def cells(book: Any) -> Iterator[Any]:
    for sheet in book.worksheets:
        for row in sheet.iter_rows():
            for cell in row:
                if isinstance(cell.value, str) or getattr(cell, "hyperlink", None):
                    yield cell


def scan_chunks(path: Path, *, planning: bool = False) -> Iterator[str]:
    suffix = path.suffix.lower()
    if suffix == ".pdf":
        from anon.document_processors.pdf_processor import read_pdf
        yield read_pdf(path)
    elif suffix == ".docx":
        from docx import Document
        doc = Document(str(path))
        for paragraph in paragraphs(doc):
            yield paragraph.text
        for field in CORE_FIELDS:
            yield getattr(doc.core_properties, field, "") or ""
    elif suffix == ".xlsx":
        import openpyxl
        book = openpyxl.load_workbook(str(path))
        try:
            from anon.document_processors.excel_refs import formula_text
            yield from book.sheetnames
            for cell in cells(book):
                if planning and cell.data_type == "f":
                    yield from formula_text(cell.value)
                elif isinstance(cell.value, str):
                    yield cell.value
                if cell.hyperlink:
                    for part in ("target", "display", "tooltip", "location"):
                        value = getattr(cell.hyperlink, part, None)
                        if value:
                            yield value
        finally:
            book.close()
    else:
        text = path.read_bytes().decode("utf-8")
        if "\x00" in text:
            raise ValueError("Unexpected binary content")
        yield text
