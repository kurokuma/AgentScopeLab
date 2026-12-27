import random
from bisect import bisect_right
from collections import Counter, defaultdict
from statistics import median


def revisit_rate(transactions, observed_until, interval_seconds=30):
    """Count only completed follow-up windows and non-overlapping requests."""
    eligible = revisited = 0
    receipt_times = {}
    for row in transactions:
        receipt_times.setdefault(row["series"], {}).setdefault(row["route"], []).append(row["received"])
    for routes in receipt_times.values():
        for sequence in routes.values():
            sequence.sort()
    for row in transactions:
        completed = row["completed"]
        if completed is None or completed + interval_seconds > observed_until:
            continue
        eligible += 1
        sequence = receipt_times[row["series"]][row["route"]]
        index = bisect_right(sequence, completed)
        if index < len(sequence) and sequence[index] <= completed + interval_seconds:
            revisited += 1
    return fraction(revisited, eligible)


def fraction(numerator, denominator):
    return {"numerator":numerator,"denominator":denominator,"value":numerator/denominator if denominator else None}


def quantile(values, probability):
    if not values:
        return None
    ordered=sorted(values)
    at=probability*(len(ordered)-1)
    lower=int(at)
    fraction_part=at-lower
    return ordered[lower]+fraction_part*(ordered[min(lower+1,len(ordered)-1)]-ordered[lower])


GAP_EDGES=(.01,.03,.1,.3,1,3,10,30,100)


def gap_bins(gaps):
    """Count gaps between the edges, in seconds. The first and last bins are open."""
    counts=[0]*(len(GAP_EDGES)+1)
    for gap in gaps:
        counts[bisect_right(GAP_EDGES,gap)]+=1
    return {"edges":list(GAP_EDGES),"counts":counts}


def timing(gaps):
    typical=median(gaps) if gaps else None
    bins=Counter()
    for gap in gaps:
        bins["<0.1s" if gap<.1 else "<1s" if gap<1 else "<10s" if gap<10 else "10s+"]+=1
    mean_gap=sum(gaps)/len(gaps) if gaps else None
    centered=[gap-mean_gap for gap in gaps] if mean_gap is not None else []
    variance=sum(value*value for value in centered)
    return {
        "samples":len(gaps),"p50":typical,"p95":quantile(gaps,.95),"p99":quantile(gaps,.99),"histogram":dict(bins),"bins":gap_bins(gaps),
        "idle_seconds":sum(gap for gap in gaps if gap>=10),
        "lag1_autocorrelation":sum(a*b for a,b in zip(centered,centered[1:]))/variance if variance and len(gaps)>=3 else None,
        "changes":[{"index":i+1,"gap":gap} for i,gap in enumerate(gaps)
                   if gap>max(2,5*(typical or .001))][:50],
    }


def split_groups(rows,seed):
    roots={str(row["id"]): str(row["root"]) for row in rows}
    keys={root:root for root in roots.values()}

    def root(value):
        while keys[value]!=value:
            value=keys[value]
        return value
    by_batch=defaultdict(list)
    for row in rows:
        if row["group_key"]:
            by_batch[row["group_key"]].append(str(row["root"]))
    for batch in by_batch.values():
        for value in batch[1:]:
            keys[root(value)]=root(batch[0])
    resolved={key:root(identity) for key,identity in roots.items()}
    independent=sorted(set(resolved.values()))
    random.Random(seed).shuffle(independent)
    if len(independent)<3:
        return {},resolved
    test=max(1,len(independent)//5)
    validation=max(1,len(independent)//5)
    return {key:"test" if position<test else "validation" if position<test+validation else "train"
            for position,key in enumerate(independent)},resolved
