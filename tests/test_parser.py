"""The parser must ingest Spanish and English headers identically."""
import textwrap

from tier0 import parser

ES = "Nombre cuenta\tID cuenta\tRegión\tSeveridad\tTítulo\tProducto\tRecurso\tConformidad\tPrimera detección\tActualizado\n"
EN = "Account name\tAccount ID\tRegion\tSeverity\tTitle\tProduct\tResource\tCompliance\tFirst observed\tUpdated\n"
ROW = "SOCIALNET VALIDA PROD\t019419901195\tus-east-1\tCRITICAL\tCVE-2026-118669 - python3-oauthlib\tInspector\tarn:aws:ec2:us-east-1:019419901195:instance/i-0017faa71bf79501e\tFAILED\t2026-08-13T08:31:12Z\t2026-11-30T19:15:31Z\n"


def _write(tmp_path, name, header):
    p = tmp_path / name
    p.write_text(header + ROW, encoding="utf-8")
    return str(p)


def test_spanish_and_english_headers_match(tmp_path):
    es = parser.load_file(_write(tmp_path, "es.tsv", ES))
    en = parser.load_file(_write(tmp_path, "en.tsv", EN))
    assert len(es) == len(en) == 1
    a, b = es[0], en[0]
    for field in ("account", "account_id", "region", "severity", "title",
                  "resource", "compliance", "service", "cve", "environment"):
        assert getattr(a, field) == getattr(b, field), field
    assert a.account == "SOCIALNET VALIDA PROD"
    assert a.severity == "CRITICAL"
    assert a.service == "ec2"
    assert a.cve == "CVE-2026-118669"
    assert a.environment == "PROD"


def test_csv_delimiter_autodetect(tmp_path):
    csv_header = EN.replace("\t", ",")
    csv_row = ROW.replace("\t", ",")
    p = tmp_path / "x.csv"
    p.write_text(csv_header + csv_row, encoding="utf-8")
    rows = parser.load_file(str(p))
    assert len(rows) == 1
    assert rows[0].service == "ec2"


def test_discover_files(tmp_path):
    _write(tmp_path, "a.tsv", EN)
    _write(tmp_path, "b.csv", EN.replace("\t", ","))
    (tmp_path / "ignore.txt").write_text("nope", encoding="utf-8")
    found = parser.discover_files(str(tmp_path))
    assert len(found) == 2
