"""Регистрация TTF-шрифта с поддержкой кириллицы для reportlab.

Встроенные шрифты reportlab (Helvetica) не содержат кириллицы, поэтому
берём DejaVuSans, поставляемый вместе с matplotlib (всегда в зависимостях).
"""
from __future__ import annotations

import os

from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

# Имена, под которыми шрифты будут доступны в стилях
FONT_REGULAR = "Body"
FONT_BOLD = "Body-Bold"

_CANDIDATE_DIRS = []


def _mpl_font_dir() -> str | None:
    try:
        import matplotlib
        return os.path.join(os.path.dirname(matplotlib.__file__),
                            "mpl-data", "fonts", "ttf")
    except Exception:
        return None


def register_fonts() -> tuple[str, str]:
    """Регистрирует кириллические шрифты. Возвращает (regular, bold) имена.

    При неудаче откатывается на Helvetica (англоязычный отчёт).
    """
    fdir = _mpl_font_dir()
    candidates = []
    if fdir:
        candidates.append((os.path.join(fdir, "DejaVuSans.ttf"),
                           os.path.join(fdir, "DejaVuSans-Bold.ttf")))
    # системные macOS / linux fallback
    candidates += [
        ("/Library/Fonts/Arial Unicode.ttf", "/Library/Fonts/Arial Unicode.ttf"),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
         "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ]
    for reg, bold in candidates:
        if os.path.exists(reg):
            try:
                pdfmetrics.registerFont(TTFont(FONT_REGULAR, reg))
                pdfmetrics.registerFont(TTFont(FONT_BOLD, bold if os.path.exists(bold) else reg))
                from reportlab.pdfbase.pdfmetrics import registerFontFamily
                registerFontFamily(FONT_REGULAR, normal=FONT_REGULAR,
                                   bold=FONT_BOLD, italic=FONT_REGULAR,
                                   boldItalic=FONT_BOLD)
                return FONT_REGULAR, FONT_BOLD
            except Exception:
                continue
    return "Helvetica", "Helvetica-Bold"
