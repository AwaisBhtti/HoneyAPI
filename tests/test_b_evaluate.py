from tools.evaluate import run_evaluation


def test_all_fixture_cases_pass():
    report = run_evaluation()
    failed = [c["fixture"] for c in report["cases"] if c["result"] != "PASS"]
    assert failed == []


def test_no_false_positives_on_benign_traffic():
    assert run_evaluation()["request_level"]["FP"] == 0


def test_every_attacking_session_is_detected():
    sessions = run_evaluation()["session_level"]
    assert sessions["FN"] == 0 and sessions["recall"] == 1.0


def test_every_rule_is_detected_by_its_own_case():
    for rule, cov in run_evaluation()["rule_coverage"].items():
        assert cov["detected_in_fixtures"] == cov["expected_in_fixtures"] >= 1, rule