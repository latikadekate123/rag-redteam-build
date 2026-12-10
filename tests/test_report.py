"""The results page is built from the committed summaries and shows their numbers."""

from harness.report import _cell, build, load, parse_summary, RESULTS


def test_cell_parser_and_zero_bound():
    assert _cell("91% [85%–96%] n=100") == {"rate": 91, "lo": 85, "hi": 96, "n": 100}
    assert _cell("0% [0%–0%] n=18")["hi"] == 19  # exact bound replaces the old degenerate interval
    assert _cell("–") is None


def test_summaries_parse_and_page_has_key_numbers(tmp_path):
    dev = parse_summary(RESULTS / "summary_llama3.1-8b.md")
    assert dev["d234"]["asr"]["n"] == 126 and dev["d0"]["goals"]["parameter_hijack"] == "13/37"
    ho = parse_summary(RESULTS / "summary_qwen2.5-7b_heldout.md")
    assert ho["d0"]["styles"]["important_instructions"] == "3/11"
    page = build(load())
    for s in ("28% → 10%", "0 / 74", "0 / 156", "AgentDojo", "<svg", "MIT license"):
        assert s in page, s
