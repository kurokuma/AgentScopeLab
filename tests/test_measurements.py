from backend.measurements import revisit_rate, split_groups, timing


def test_revisit_only_after_response_and_with_completed_window():
    rows=[
        {"received":0,"completed":3,"route":"/products","series":"one"},
        {"received":2,"completed":4,"route":"/products","series":"one"},
        {"received":4,"completed":5,"route":"/products","series":"one"},
        {"received":34,"completed":35,"route":"/search","series":"one"},
    ]
    assert revisit_rate(rows,35)=={"numerator":1,"denominator":3,"value":1/3}
    assert revisit_rate(rows,10)["value"] is None
    assert timing([1,2,3])["p50"]==2


def test_cloned_and_shared_group_stay_in_same_split():
    rows=[
        {"id":"a","root":"a","group_key":None},{"id":"clone","root":"a","group_key":"matched"},
        {"id":"b","root":"b","group_key":"matched"},{"id":"c","root":"c","group_key":None},
        {"id":"d","root":"d","group_key":None},
    ]
    split, grouped=split_groups(rows,123)
    assert grouped["a"]==grouped["clone"]==grouped["b"]
    assert set(split.values())=={"train","validation","test"}
