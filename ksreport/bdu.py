"""Сопоставление CVE с идентификаторами БДУ ФСТЭК России.

Источник — официальный экспорт банка данных угроз ФСТЭК:
    https://bdu.fstec.ru/files/documents/vulxml.zip  (внутри export/vulxml.xml, UTF-8)

Проверено на реальной выгрузке (587 МБ XML, ~80 тыс. связок CVE→БДУ): корневой
элемент <vulnerabilities>, запись <vul> с <identifier>BDU:ГГГГ-NNNNN</identifier>,
CVE в <identifiers><identifier type="CVE">…, severity в <severity>.

Парсер намеренно устойчив к точной структуре XML: для каждого элемента <vul>
он берёт весь текст и извлекает идентификатор БДУ и все ссылки на CVE
(`CVE-ГГГГ-NNNNN`) регулярными выражениями — разбор не ломается от различий
вложенности тегов между версиями. Один BDU может ссылаться на несколько CVE.

Сайт ФСТЭК часто блокирует не-RU IP, поэтому ksreport НЕ качает файл сам —
пользователь скачивает `vulxml.zip` (или распакованный `export.xml`) и передаёт
его через `--bdu`.
"""
from __future__ import annotations

import logging
import re
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass

logger = logging.getLogger("ksreport.bdu")

_RE_BDU = re.compile(r"BDU:(\d{4}-\d+)", re.IGNORECASE)
_RE_CVE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
_RE_SEV = re.compile(r"(Критическ\w*|Высок\w*|Средн\w*|Низк\w*)\s+уровень опасности",
                     re.IGNORECASE)

# текст ФСТЭК -> наша шкала
_SEV_MAP = {"критическ": "Critical", "высок": "High",
            "средн": "Medium", "низк": "Low"}


@dataclass
class BduEntry:
    bdu_id: str            # например "2022-00756"
    severity: str = ""     # Critical/High/Medium/Low (по шкале ФСТЭК), если есть
    cvss: str = ""

    @property
    def full_id(self) -> str:
        return f"BDU:{self.bdu_id}"

    @property
    def url(self) -> str:
        return f"https://bdu.fstec.ru/vul/{self.bdu_id}"


def _open_export_stream(path: str):
    """Возвращает (поток, функция_закрытия) для XML-выгрузки из .zip или .xml.

    Поток читается инкрементально (iterparse), поэтому 500+ МБ XML не грузятся
    в память целиком.
    """
    if zipfile.is_zipfile(path):
        zf = zipfile.ZipFile(path)
        names = zf.namelist()
        target = (next((n for n in names if n.lower().endswith("export.xml")), None)
                  or next((n for n in names if n.lower().endswith(".xml")), None))
        if not target:
            zf.close()
            raise ValueError("В архиве не найден XML-файл выгрузки ФСТЭК")
        stream = zf.open(target)

        def _close():
            stream.close()
            zf.close()
        return stream, _close
    f = open(path, "rb")
    return f, f.close


def _severity_from_text(text: str) -> str:
    m = _RE_SEV.search(text)
    if not m:
        return ""
    word = m.group(1).lower()
    for prefix, val in _SEV_MAP.items():
        if word.startswith(prefix):
            return val
    return ""


def _cvss_from_elem(elem) -> str:
    """Максимальный CVSS-score из элементов <cvss*> (атрибут score или число в тексте).

    Score у ФСТЭК обычно в атрибуте (`<cvss score="9.8"/>`), которого не видно в
    itertext, поэтому читаем сам элемент. Берём максимум (CVSS3 ≥ CVSS2)."""
    best = 0.0
    for e in elem.iter():
        if "cvss" not in e.tag.split("}")[-1].lower():
            continue
        candidates = [e.get("score"), e.get("base_score"), (e.text or "").strip()]
        for c in candidates:
            if not c:
                continue
            m = re.search(r"(\d{1,2}(?:\.\d)?)", str(c))
            if m:
                try:
                    best = max(best, float(m.group(1)))
                except ValueError:
                    pass
    return f"{best:.1f}" if best > 0 else ""


def load_bdu(path: str) -> dict[str, BduEntry]:
    """Строит отображение CVE (upper) -> BduEntry из выгрузки ФСТЭК.

    Кодировка берётся из XML-декларации файла (реальная выгрузка — UTF-8),
    поэтому ElementTree декодирует кириллицу сам.
    """
    logger.info("Чтение выгрузки БДУ ФСТЭК: %s", path)
    stream, close = _open_export_stream(path)
    cve_to_bdu: dict[str, BduEntry] = {}
    n_vul = 0
    try:
        for event, elem in ET.iterparse(stream, events=("end",)):
            tag = elem.tag.split("}")[-1].lower()  # без namespace
            if tag != "vul":
                continue
            n_vul += 1
            if n_vul % 20000 == 0:                 # прогресс на большом файле
                logger.debug("БДУ: обработано записей %d, связок CVE→БДУ %d",
                             n_vul, len(cve_to_bdu))
            text = " ".join(t for t in elem.itertext())
            cvss = _cvss_from_elem(elem)   # до clear(): score в атрибуте itertext не видит
            elem.clear()

            bdu_m = _RE_BDU.search(text)
            cves = {c.upper() for c in _RE_CVE.findall(text)}
            if not bdu_m or not cves:
                continue
            entry = BduEntry(bdu_id=bdu_m.group(1),
                             severity=_severity_from_text(text),
                             cvss=cvss)
            for cve in cves:
                # если CVE встречается в нескольких BDU — оставляем первый встреченный
                cve_to_bdu.setdefault(cve, entry)
    finally:
        close()
    logger.info("БДУ ФСТЭК: загружено %d связок CVE→БДУ (записей в выгрузке: %d)",
                len(cve_to_bdu), n_vul)
    return cve_to_bdu


def enrich(vuln_report, bdu_map: dict[str, BduEntry]) -> int:
    """Проставляет bdu_id/bdu_url в Vuln по совпадению CVE. Возвращает кол-во сопоставленных."""
    matched = 0
    for v in vuln_report.vulns:
        entry = bdu_map.get((v.cve_id or "").upper())
        if entry:
            v.bdu_id = entry.full_id
            v.bdu_url = entry.url
            v.bdu_severity = entry.severity
            v.bdu_cvss = entry.cvss
            matched += 1
    return matched
