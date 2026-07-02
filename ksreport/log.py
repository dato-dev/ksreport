"""Настройка логирования ksreport.

Логи идут в stderr. INFO печатается чисто (`[ksreport] сообщение`), как привычный
человекочитаемый вывод; WARNING/ERROR/DEBUG помечаются уровнем (и цветом в терминале).
Библиотечные модули используют `logging.getLogger("ksreport.<модуль>")` и НЕ
настраивают обработчики сами — конфигурацию задаёт CLI через setup_logging().
"""
from __future__ import annotations

import logging
import sys

PREFIX = "[ksreport] "
_RESET = "\033[0m"
_COLORS = {
    "DEBUG": "\033[2m",        # тусклый
    "WARNING": "\033[33m",     # жёлтый
    "ERROR": "\033[31m",       # красный
    "CRITICAL": "\033[1;31m",  # ярко-красный
}


class _Formatter(logging.Formatter):
    def __init__(self, color: bool):
        super().__init__()
        self.color = color

    def format(self, record: logging.LogRecord) -> str:
        msg = record.getMessage()
        if record.levelno == logging.INFO:
            line = PREFIX + msg
        else:
            line = f"{PREFIX}{record.levelname}: {msg}"
        if self.color and record.levelname in _COLORS:
            line = _COLORS[record.levelname] + line + _RESET
        if record.exc_info:
            line += "\n" + self.formatException(record.exc_info)
        return line


def setup_logging(verbose: bool = False, quiet: bool = False) -> logging.Logger:
    """Конфигурирует логгер `ksreport`. verbose→DEBUG, quiet→WARNING, иначе INFO."""
    level = logging.WARNING if quiet else (logging.DEBUG if verbose else logging.INFO)
    root = logging.getLogger("ksreport")
    root.setLevel(level)
    for h in list(root.handlers):       # идемпотентно
        root.removeHandler(h)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_Formatter(color=sys.stderr.isatty()))
    root.addHandler(handler)
    root.propagate = False
    return root
