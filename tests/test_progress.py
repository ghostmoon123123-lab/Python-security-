from pyhacklab.progress import Progress


def test_round_trip(home):
    p = Progress()
    p.set_current("1.2")
    p.set_hint_level("1.2", 2)
    p.mark_done("1.2")
    p.record_quiz("1.Q1", 2, 4)
    p.record_quiz("1.Q1", 4, 4)
    p.record_quiz("1.Q1", 1, 4)
    again = Progress()
    assert again.current == "1.2" and again.is_done("1.2")
    assert again.data["done"]["1.2"]["hints_used"] == 2
    assert again.data["quiz"]["1.Q1"] == {**again.data["quiz"]["1.Q1"], "best": 4, "last": 1}


def test_corrupt_file_is_kept_and_replaced(home):
    (home / "progress.json").write_text("{not json")
    p = Progress()
    assert p.warning and not p.data["done"]
    assert (home / "progress.json.broken").read_text() == "{not json"
