"""CSV cells must not become formulas when opened in a spreadsheet."""

import pytest

from fortiwatch.export import safe_cell


@pytest.mark.parametrize("value", ["=1+1", "+cmd", "-1", "@SUM(A1)", "  =1", "\t=1", "\ufeff=1"])
def test_formula_like_cells_are_prefixed(value):
    assert safe_cell(value).startswith("'")


@pytest.mark.parametrize("value", ["manager.example", "FG-IR-26-247", "AFFECTED", "https://example.test/"])
def test_normal_cells_are_unchanged(value):
    assert safe_cell(value) == value
