"""分层随机网格的离线集合实验。legacy 可复现历史固定步长模型。"""

import argparse
from collections import Counter
import heapq
import json
import math
from pathlib import Path
import random
import sys


SLOTS = 64512
EDM_COUNT = 256
GRID_COUNT = 384
GRID_STEP = 168
TICK_US = 2500
CASES = ("one-hit", "different-mod4", "same-mod4-miss")
ALLOCATIONS = {
    "uniform": "256 个不同的槽位，全域均匀无放回抽样",
    "contiguous": "单池，从均匀随机起点连续分配，端点回绕",
    "mod4-two-pools": "256 个连续本地槽按模 4 的 {0,1} / {2,3} 选取两个不相交的半区；半区各自从独立随机起点连续分配并在区内回绕",
    "step2": "从均匀随机起点按步长 2 分配，端点回绕",
    "step4": "从均匀随机起点按步长 4 分配，端点回绕",
    "old-resonance-control": "旧网格取模 168 余 0；256 个非空桶各占据余 4 的唯一槽，两组模 4 相同",
}
PBA_WIDTHS = {"pba2048": 2048, "pba4096": 4096}
BASELINE_CASES = (
    ("baseline", "uniform", 0),
    ("baseline", "uniform", 2),
    ("baseline", "pba2048", 0),
    ("baseline", "pba4096", 0),
    ("loss-sensitivity", "uniform", 1),
    ("control", "contiguous", 0),
    ("control", "mid-jump", 0),
    ("control", "mod4-two-pools", 0),
    ("control", "step2", 0),
    ("control", "step4", 0),
    ("control", "old-resonance-control", 0),
)


def synthetic_allocation(case, rng):
    """抽取人工外层映射集合。槽位 0..64511 对应包含两端的模型区间。"""
    if case == "uniform":
        return set(rng.sample(range(SLOTS), EDM_COUNT))
    if case in PBA_WIDTHS:
        width = PBA_WIDTHS[case]
        start = rng.randrange(SLOTS - width + 1)
        return set(rng.sample(range(start, start + width), EDM_COUNT))
    if case == "mid-jump":
        origin = rng.randrange(SLOTS)
        # 对照数据只在中点加入一次 +342（相邻值之差）；抽样器不读取分配类型。
        return {(origin + i + (341 if i >= EDM_COUNT // 2 else 0)) % SLOTS
                for i in range(EDM_COUNT)}
    if case == "old-resonance-control":
        return {i * GRID_STEP + 4 for i in range(EDM_COUNT)}
    if case == "mod4-two-pools":
        pool_size = SLOTS // 2
        cursor = [rng.randrange(pool_size), rng.randrange(pool_size)]
        local_phase = rng.randrange(4)
        occupied = set()
        for i in range(EDM_COUNT):
            pool = ((local_phase + i) % 4) // 2
            occupied.add(pool * pool_size + cursor[pool])
            cursor[pool] = (cursor[pool] + 1) % pool_size
        return occupied
    step = {"contiguous": 1, "step2": 2, "step4": 4}[case]
    origin = rng.randrange(SLOTS)
    return {(origin + i * step) % SLOTS for i in range(EDM_COUNT)}


def intersection_count(mapped, rng):
    sampled = [base + rng.randrange(GRID_STEP) for base in range(0, SLOTS, GRID_STEP)]
    rng.shuffle(sampled)
    return len(mapped.intersection(sampled))


def stratified_experiment(case, seed, trials):
    allocation_rng = random.Random(f"{seed}/{case}/allocation")
    grid_rng = random.Random(f"{seed}/{case}/grid")
    histogram = Counter()
    expected_misses = 0.0
    for _ in range(trials):
        mapped = synthetic_allocation(case, allocation_rng)
        assert len(mapped) == EDM_COUNT and min(mapped) >= 0 and max(mapped) < SLOTS
        occupancy = Counter(slot // GRID_STEP for slot in mapped)
        expected_misses += math.prod((GRID_STEP - n) / GRID_STEP for n in occupancy.values())

        # 每个桶独立抽样一次。顺序的置换不改变集合交点。
        histogram[intersection_count(mapped, grid_rng)] += 1

    misses = histogram[0]
    return dict(distribution=case, definition=ALLOCATIONS[case],
                trials=trials, with_intersection=trials - misses, without_intersection=misses,
                observed_zero_fraction=misses / trials, mean_conditional_p_zero=expected_misses / trials,
                mean_intersections=sum(k * n for k, n in histogram.items()) / trials,
                intersection_count_histogram=dict(sorted(histogram.items())))


def paired_baseline(case, loss_directions, seed, trials):
    allocation_rng = random.Random(f"{seed}/{case}/paired/allocation")
    grids = [random.Random(f"{seed}/{case}/paired/grid/{r}") for r in (1, 2)]
    loss_rngs = [random.Random(f"{seed}/{case}/paired/loss/{r}") for r in (1, 2)]
    # 两个独立方向各丢 20% 时，一个抽象交点保留的概率为 0.8²。
    survival = 0.8 ** loss_directions
    outcomes = Counter()
    predicted_first = predicted_either = 0.0
    for _ in range(trials):
        mapped = synthetic_allocation(case, allocation_rng)
        assert len(mapped) == EDM_COUNT and min(mapped) >= 0 and max(mapped) < SLOTS
        occupancy = Counter(s // GRID_STEP for s in mapped)
        miss = math.prod(1 - survival * k / GRID_STEP for k in occupancy.values())
        predicted_first += 1 - miss
        predicted_either += 1 - miss ** 2
        hits = []
        for grid, loss in zip(grids, loss_rngs):
            intersections = intersection_count(mapped, grid)
            # 两轮独立丢失；同一个交点两方向均保留的事件等价为一次 survival 伯努利试验。
            hits.append(any(loss.random() < survival for _ in range(intersections)))
        outcomes[tuple(hits)] += 1

    neither = outcomes[False, False]
    both = outcomes[True, True]
    first = outcomes[True, False] + both
    second = outcomes[False, True] + both
    if case in PBA_WIDTHS:
        definition = f"每次试验选一个可完整容纳的连续 {PBA_WIDTHS[case]} 槽块，块起点均匀；块内无放回均匀取 256 个槽"
    elif case == "mid-jump":
        definition = "随机起点连续分配，第 128 与第 129 个槽相差 +342，之后恢复连续，区间端点回绕"
    else:
        definition = ALLOCATIONS[case]
    return dict(distribution=case, definition=definition, loss_directions=loss_directions,
                loss_probability_per_direction=0.2 if loss_directions else 0.0,
                intersection_survival_probability=survival, trials=trials,
                first_only=outcomes[True, False], second_only=outcomes[False, True],
                both=both, neither=neither, single_hits=first, second_hits=second,
                either_hits=trials - neither, single_rate=first / trials,
                second_rate=second / trials, either_rate=1 - neither / trials,
                conditional_theory_single_rate=predicted_first / trials,
                conditional_theory_either_rate=predicted_either / trials)


def baseline_main(argv):
    parser = argparse.ArgumentParser(description="两轮独立分层抽样的配对蒙特卡洛实验")
    parser.add_argument("--seed", type=int, default=17)
    parser.add_argument("--trials", type=int, default=4096, help="每种情景的成对试验数")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if not 1 <= args.trials <= 100000:
        parser.error("--trials must be in 1..100000")
    assert SLOTS == GRID_STEP * GRID_COUNT == 65535 - 1024 + 1
    report = dict(scope="offline_retained_intersection_only", seed=args.seed,
                  trials_per_scenario=args.trials, slot_interval=[1024, 65535],
                  occupied=EDM_COUNT, buckets=GRID_COUNT, bucket_width=GRID_STEP,
                  rounds_per_trial=2, samples_per_bucket=1, shuffled=True,
                  allocation_across_rounds="同一对试验共享映射集合和 PBA 块。每对试验重新生成集合（固定旧反例除外）。",
                  rng="每种分配的映射、第一/二轮网格、第一/二轮丢失各使用独立的确定性伪随机流；种子命名见模拟器。相同分配的丢包对照复用映射与网格流。",
                  loss_model="按理想化独立随机丢失模拟可用交点。基线为两侧各独立丢失 20%，另给一次机会丢失 20% 的敏感性对照。该模型不含实际握手流程、队列、超时或状态表。",
                  theory="占桶数 k_i，单交点保留率 s。给定映射集合的单轮未命中概率 q=product(1-s*k_i/168)；双轮均未命中概率 q²。理论栏分别对各试验的 1-q 与 1-q² 求均值。",
                  results=[])
    for group, case, loss_directions in BASELINE_CASES:
        row = paired_baseline(case, loss_directions, args.seed, args.trials)
        report["results"].append(dict(group=group, **row))
    output = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    print(output, end="")
    if args.output:
        args.output.write_text(output, encoding="utf-8")


def stratified_main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     epilog="使用 baseline --help 查看双轮及丢包实验，使用 legacy --help 查看旧固定步长实验。")
    parser.add_argument("--seed", type=int, default=17)
    parser.add_argument("--trials", type=int, default=4096, help="每种分布的独立试验数")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if not 1 <= args.trials <= 100000:
        parser.error("--trials must be in 1..100000")
    assert SLOTS == GRID_STEP * GRID_COUNT == 65535 - 1024 + 1
    results = [stratified_experiment(case, args.seed, args.trials) for case in ALLOCATIONS]
    control = synthetic_allocation("old-resonance-control", None)
    report = dict(scope="offline_set_intersection_only", seed=args.seed,
                  slot_interval_inclusive=[1024, 65535], bucket_count=GRID_COUNT, bucket_width=GRID_STEP,
                  occupied_slots=EDM_COUNT, samples_per_bucket=1, grid_shuffled=True,
                  per_slot_selection_probability=1 / GRID_STEP,
                  expected_intersections_for_any_fixed_allocation=EDM_COUNT / GRID_STEP,
                  conditional_p_zero_formula="product_i(1 - occupancy_i / bucket_width)",
                  uniform_unconditional_p_zero=math.prod(1 - GRID_COUNT / (SLOTS - i) for i in range(EDM_COUNT)),
                  control_fixed_grid_intersections=len(control.intersection(range(0, SLOTS, GRID_STEP))),
                  control_stratified_p_zero=(1 - 1 / GRID_STEP) ** EDM_COUNT,
                  results=results)
    output = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    print(output, end="")
    if args.output:
        args.output.write_text(output, encoding="utf-8")


def model(case, seed, local_step):
    rng = random.Random(seed)
    origin = rng.randrange(SLOTS)
    grid = [(origin + i * GRID_STEP) % SLOTS for i in range(GRID_COUNT)]
    rng.shuffle(grid)

    # 人工构造的外层映射。它与本地槽号独立，不拟合任何 NAT 算法。
    shift = 1 if case == "different-mod4" else 4
    mapped = [(origin + shift + i * GRID_STEP) % SLOTS for i in range(EDM_COUNT)]
    if case == "one-hit":
        mapped[3] = grid[20]

    queue = []
    for i, outer in enumerate(mapped):
        heapq.heappush(queue, (i * TICK_US, "edm_open", outer))
        heapq.heappush(queue, (1600000 + i * TICK_US, "edm_pulse", outer))
    for i, outer in enumerate(grid):
        heapq.heappush(queue, (400000 + i * TICK_US, "eim_grid", outer))

    counts = Counter()
    edm_open = set()
    eim_open = set()
    hit = None
    confirmation_us = None
    while queue:
        now, kind, outer = heapq.heappop(queue)
        if kind == "model_confirmed":
            confirmation_us = now
            break
        counts[kind] += 1
        if kind == "eim_grid":
            eim_open.add(outer)
        else:
            edm_open.add(outer)
        if hit is None and outer in edm_open and outer in eim_open:
            # 两侧虚拟槽都已打开。确认延迟是明示的固定模型假设。
            local_index = mapped.index(outer)
            hit = dict(outer_slot=outer, local_slot=local_index * local_step, at_us=now)
            heapq.heappush(queue, (now + 11000, "model_confirmed", outer))
    sent = {kind: counts[kind] for kind in ("edm_open", "eim_grid", "edm_pulse")}
    return dict(scope="in_memory_only", case=case, seed=seed, local_step=local_step,
                grid_residue_mod168=origin % GRID_STEP, synthetic_intersections=len(set(grid) & set(mapped)),
                slot_hit=hit, model_confirmation_us=confirmation_us, model_last_event_us=now,
                virtual_emissions=sent, cancelled_virtual_emissions=len(queue))


def legacy_main(argv):
    parser = argparse.ArgumentParser(description="复现固定步长实验与虚拟时序")
    parser.add_argument("--case", choices=("all",) + CASES, default="all")
    parser.add_argument("--seed", type=int, default=17)
    parser.add_argument("--local-step", type=int, choices=(1, 4), default=4)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    cases = CASES if args.case == "all" else [args.case]
    results = [model(case, args.seed, args.local_step) for case in cases]
    report = json.dumps(results, ensure_ascii=False, indent=2) + "\n"
    print(report, end="")
    if args.output:
        args.output.write_text(report, encoding="utf-8")


if __name__ == "__main__":
    arguments = sys.argv[1:]
    if arguments[:1] == ["legacy"]:
        legacy_main(arguments[1:])
    elif arguments[:1] == ["baseline"]:
        baseline_main(arguments[1:])
    elif arguments[:1] == ["stratified"]:
        stratified_main(arguments[1:])
    elif any(arg.split("=", 1)[0] in ("--case", "--local-step") for arg in arguments):
        legacy_main(arguments)
    else:
        stratified_main(arguments)
