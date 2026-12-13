from __future__ import annotations

import pytest

from eval.coverage import _evidence, labels_from_report, select_run_files
from narrator.structural import Coverage, ObservationKind, render_structural_report
from telemetry.synth_events import download_exec_incident


def test_select_run_files_prefers_rescored_regardless_of_order(tmp_path):
    raw_only = tmp_path / "run_alpha.json"
    raw_dup = tmp_path / "run_beta.json"
    rescored_dup = tmp_path / "run_beta.rescored.json"
    other = tmp_path / "coverage_sweep.json"
    for p in (raw_only, raw_dup, rescored_dup, other):
        p.write_text("{}")

    selected = select_run_files(tmp_path)
    assert selected == [raw_only, rescored_dup]
    assert select_run_files(tmp_path, single_run=raw_dup) == [raw_dup]


def test_labels_from_report_round_trips_and_rejects_mismatched_lines():
    inc = download_exec_incident()
    labels = {ev.id: ObservationKind.MALICIOUS_ACTIVITY for ev in inc.events}
    rendered = render_structural_report(inc, labels, Coverage.ATTRIBUTED)

    recovered = labels_from_report(rendered, inc)
    assert recovered == labels

    with pytest.raises(ValueError, match="parser is stale"):
        labels_from_report("- [benign_admin] single line only", inc)


def test_evidence_counts_present_and_rendered_attacker_fields():
    inc = download_exec_incident()
    labels = {ev.id: ObservationKind.MALICIOUS_ACTIVITY for ev in inc.events}
    minimal = render_structural_report(inc, labels, Coverage.MINIMAL)
    full = render_structural_report(inc, labels, Coverage.FULL)

    min_shown, present, min_chars = _evidence(inc, minimal)
    full_shown, full_present, full_chars = _evidence(inc, full)

    assert present == full_present and present > 0
    assert min_shown <= full_shown
    assert min_chars <= full_chars
