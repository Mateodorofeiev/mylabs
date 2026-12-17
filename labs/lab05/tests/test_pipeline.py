import json
import math

import pandas as pd
import pytest

from labs.lab05.analysis import analyze, clean_records, correlation_result
from labs.lab05.parsing import PageStructureError, parse_page

PAGE = """
<html><body>
<h1>Service page</h1>
<article class="measurement"><span>outside</span></article>
<main id="measurements">
  <article class="measurement featured" data-id="V05-001">
    <h2>Спостереження <span>1</span></h2>
    <time datetime="2026-10-19">Дата: 2026-10-19</time>
    <span class="group"> group-1 </span>
    <span class="x"> 0 </span>
    <span class="y"> 2,50 </span>
  </article>
  <article class="measurement" data-id="V05-002">
    <time datetime="2026-10-20">Дата</time>
    <span class="group">group-1</span>
    <span class="x">2</span>
    <span class="y">abc</span>
  </article>
</main>
</body></html>
"""


def _row(**overrides):
    base = {
        "source_file": "page_1.html",
        "card_index": 1,
        "record_id": "R1",
        "observed_at": "2026-10-19",
        "group": "group-1",
        "x": "1",
        "y": "10",
    }
    base.update(overrides)
    return base


def test_parse_page_reads_only_cards_inside_container():
    df = parse_page(PAGE, "page_1.html")
    assert len(df) == 2
    assert df.loc[0, "record_id"] == "V05-001"
    assert df.loc[0, "group"] == "group-1"
    assert df.loc[0, "x"] == "0"
    assert df.loc[0, "y"] == "2,50"
    assert (df["source_file"] == "page_1.html").all()


def test_parse_page_raises_without_container():
    with pytest.raises(PageStructureError):
        parse_page("<html><body><p>no cards</p></body></html>", "page_1.html")


def test_clean_converts_comma_decimal_and_keeps_missing_y():
    raw = pd.DataFrame(
        [
            _row(record_id="A", y="50,5"),
            _row(record_id="B", y=""),
            _row(record_id="C", y="—"),
        ]
    )
    result = clean_records(raw)
    assert result.quality["clean_count"] == 3
    assert result.clean.loc[0, "y"] == pytest.approx(50.5)
    assert math.isnan(result.clean.loc[1, "y"])
    assert math.isnan(result.clean.loc[2, "y"])


def test_clean_rejects_bad_y_text_with_reason():
    raw = pd.DataFrame([_row(record_id="A", y="abc")])
    result = clean_records(raw)
    assert result.quality["rejected_count"] == 1
    assert "y" in result.rejected.loc[0, "reason"]


def test_duplicate_keeps_first_occurrence_and_counts_it():
    raw = pd.DataFrame(
        [
            _row(record_id="D", card_index=1, source_file="page_1.html", x="1"),
            _row(record_id="D", card_index=1, source_file="page_2.html", x="9"),
        ]
    )
    result = clean_records(raw)
    assert result.quality["duplicate_count"] == 1
    assert result.quality["clean_count"] == 1
    assert result.clean.loc[0, "source_file"] == "page_1.html"
    assert result.clean.loc[0, "x"] == pytest.approx(1.0)


def test_control_example_from_lab_section_6_2():
    raw = pd.DataFrame(
        [
            _row(record_id="E1", x="1", y="10"),
            _row(record_id="E2", x="2", y=""),
            _row(record_id="E3", x="3", y="30"),
        ]
    )
    cleaned = clean_records(raw)
    result = analyze(
        cleaned.clean,
        cleaned.rejected,
        cleaned.quality,
        variant=1,
        threshold=30,
    )
    summary = result.summary
    assert summary["quality"]["missing_y_count"] == 1
    assert summary["numpy_summary"]["mean_y"] == pytest.approx(20.0)
    assert summary["numpy_summary"]["std_y"] == pytest.approx(10.0)

    group = result.group_summary.iloc[0]
    assert group["group"] == "group-1"
    assert group["mean_y"] == pytest.approx(20.0)
    assert group["median_y"] == pytest.approx(20.0)
    assert group["above_count"] == 1

    overall = summary["correlation"]["overall"]
    assert overall == {"pairs": 2, "r": None, "status": "insufficient_data"}


def test_perfect_negative_correlation():
    frame = pd.DataFrame({"x": [1.0, 2.0, 3.0], "y": [3.0, 2.0, 1.0]})
    result = correlation_result(frame)
    assert result["status"] == "ok"
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(-1.0)


def test_constant_x_gives_constant_input_status():
    frame = pd.DataFrame({"x": [2.0, 2.0, 2.0], "y": [1.0, 2.0, 3.0]})
    result = correlation_result(frame)
    assert result == {"pairs": 3, "r": None, "status": "constant_input"}


def test_summary_is_strict_json_compatible():
    raw = pd.DataFrame([_row(record_id="F1", x="1", y="")])
    cleaned = clean_records(raw)
    result = analyze(
        cleaned.clean, cleaned.rejected, cleaned.quality, variant=1, threshold=10
    )
    text = json.dumps(result.summary, allow_nan=False)
    assert "NaN" not in text