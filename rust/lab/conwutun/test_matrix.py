"""Offline invariants for the M2 allocator, audit and paired analysis."""

import itertools
import json
import math
from pathlib import Path
import random
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import compact
import conditions
import continuous
import leases
import matrix
import model
import rollover
import smoke
import summary
import sustain
import topology as net


class MatrixTest(unittest.TestCase):
    def test_fixed_budget_fits_continuous_load(self):
        spec = continuous.design()
        self.assertEqual(spec["quota"], conditions.RESERVE["moving-equal"])
        self.assertGreaterEqual(spec["headroom_milli"], 4000)
        self.assertLess(spec["next_headroom_milli"], 4000)
        self.assertEqual(len(summary.campaign_keys([spec])), 96)
        self.assertEqual(matrix.BACKGROUND["moving-equal"], 50)
        for a, b in itertools.product(range(17), repeat=2):
            self.assertEqual(
                continuous.significant(a, b),
                a - b >= 8 and summary.block_sign([1] * a + [-1] * b + [0]) < 0.05,
            )

    def test_pretracking_accounts_for_both_admitted_and_reserved_slots(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            smoke.dump(
                folder / "cleanup.json",
                dict(
                    released=5,
                    veth_unchanged=True,
                    named_unchanged=True,
                    rules_unchanged=True,
                    parent_restored=True,
                ),
            )
            row = dict(
                nat=[
                    dict(cap=0, open=256, reserve_pass=248, reserve_drop=8),
                    dict(cap=0, open=13, reserve_pass=13, reserve_drop=0),
                ],
                unreplied_peak=[248, 15],
            )
            self.assertEqual(summary.audit(row, folder), 5)
            row["nat"][0]["translated_open"] = 249
            with self.assertRaisesRegex(RuntimeError, "reserve drift"):
                summary.audit(row, folder)
            row["nat"][0]["translated_open"] = 248
            row.update(case="moving-50", ready=False, elapsed_ms=6100)
            self.assertEqual(
                summary.group([row])["reserve"],
                dict(trials=1, clipped=1, blocked_syns=8, max_unreplied=248),
            )
            row["nat"][0].update(reserve_pass=249, reserve_drop=7)
            with self.assertRaisesRegex(RuntimeError, "reserve drift"):
                summary.audit(row, folder)
            row["nat"][0].update(reserve_pass=248, reserve_drop=7)
            with self.assertRaisesRegex(RuntimeError, "reserve drift"):
                summary.audit(row, folder)

    def test_missing_competing_credit_rejects_invalid_claims(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            smoke.dump(
                folder / "cleanup.json",
                dict(
                    released=5,
                    veth_unchanged=True,
                    named_unchanged=True,
                    rules_unchanged=True,
                    parent_restored=True,
                ),
            )
            row = dict(
                case="moving-50",
                nat=[dict(cap=0), dict(cap=0)],
                unreplied_peak=[256, 2],
                loads=[
                    dict(
                        offered=40,
                        paused=5,
                        min_us=20000,
                        actual_hz=42.0,
                        offered_hz=48.0,
                    )
                ],
            )
            self.assertEqual(summary.audit(row, folder), 5)
            row["loads"][0]["paused"] = 41
            with self.assertRaisesRegex(RuntimeError, "invalid competing"):
                summary.audit(row, folder)
            row["loads"][0]["paused"] = 5
            row["nat"][0]["cap"] = 1
            with self.assertRaisesRegex(RuntimeError, "gateway limit"):
                summary.audit(row, folder)
            row["nat"][0]["cap"] = 0
            row["unreplied_peak"][0] = 257
            with self.assertRaisesRegex(RuntimeError, "gateway limit"):
                summary.audit(row, folder)

    def test_competing_load_expires_and_never_banks_skipped_slots(self):
        gate = matrix.BackgroundGate(0)
        self.assertEqual(gate.deadline(0, 0, 0), 200_000_000)
        self.assertEqual(gate.deadline(100_000_000, 33, 0), 0)
        self.assertEqual(gate.deadline(200_000_000, 37, 0), 400_000_000)
        self.assertEqual(gate.deadline(300_000_000, 37, 216), 0)
        self.assertEqual(gate.deadline(10_000_000_000, 70, 0), 0)
        with self.assertRaisesRegex(RuntimeError, "load counter reset"):
            gate.deadline(10_000_000_001, 69, 0)

    def test_ephemeral_guest_ports_do_not_hit_the_management_acl(self):
        for udp in (False, True):
            sockets = [MagicMock() for _ in range(3)]
            for sock, port in zip(sockets, [47990, 48290, 39100], strict=True):
                sock.__enter__.return_value = sock
                sock.getsockname.return_value = (smoke.VIP[0], port)
            with patch.object(smoke.socket, "socket", side_effect=sockets):
                with smoke.guest_socket(udp) as accepted:
                    self.assertIs(accepted, sockets[2])
                    for sock in sockets:
                        sock.bind.assert_called_once_with((smoke.VIP[0], 0))
                        sock.__exit__.assert_not_called()
                        sock.connect.assert_not_called()
                        sock.sendall.assert_not_called()
                for sock in sockets:
                    sock.__exit__.assert_called_once()

    def test_compact_scope_and_exact_power_calculation(self):
        self.assertEqual(len(summary.campaign_keys(compact.FAMILIES)), 2080)
        for group in compact.FAMILIES:
            self.assertTrue(matrix.valid_compact_comparison(group["cases"], 1))
            for name in group["cases"]:
                self.assertNotIn(name, matrix.UDP)
                self.assertTrue(conditions.use_m1(name, "A"))
                self.assertFalse(conditions.use_m1(name, "B"))
        for cases, rounds in (
            ([], 1),
            (["r256"], 2),
            (["r256", "r512"], 1),
            (["mixed"], 1),
            (["pre"], 1),
        ):
            self.assertFalse(matrix.valid_compact_comparison(cases, rounds))
        a, b, ab = compact.joint(256, 240, 249)
        exact_width = 1 - 2 * math.comb(128, 6) / math.comb(256, 6)
        self.assertAlmostEqual(b - a, exact_width * 9 / 250)
        self.assertTrue(0 < ab < a < b < 249 / 250)
        with self.assertRaisesRegex(RuntimeError, "model scope"):
            compact.joint(256, 240, 250)
        for seq in itertools.product(range(-2, 3), repeat=4):
            w = list(map(abs, seq))
            self.assertEqual(
                compact.probability(w.count(1), w.count(2), abs(sum(seq))),
                summary.block_sign(seq),
            )
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, "no measurements"):
                compact.audit(Path(tmp))

    def test_unreplied_includes_control_and_deduplicates_seq_file(self):
        entry = (
            "ipv4 2 tcp 6 119 SYN_SENT src=192.0.2.1 dst=203.0.113.2 "
            "sport=30000 dport=24443 [UNREPLIED] src=203.0.113.2 "
            "dst=192.0.2.2 sport=24443 dport=49152"
        )
        self.assertEqual(
            matrix.pending_tcp(
                "\n".join(
                    [
                        entry,
                        entry,
                        entry.replace("119", "118"),
                        entry.replace("30000", "30001"),
                        entry.replace("[UNREPLIED]", "[ASSURED]"),
                        entry.replace("tcp", "udp"),
                    ]
                )
            ),
            2,
        )
        with self.assertRaisesRegex(RuntimeError, "partial pending"):
            matrix.pending_tcp(entry.split("dst=192")[0])

    def test_idle_liveness_hypothesis_and_distinct_cases(self):
        plan = sustain.design()
        self.assertEqual(len(plan["pairs"]), 8)
        for pair in plan["pairs"]:
            for arm in sustain.ARM:
                expiry = pair["predicted"][arm]["expired_ms"]
                self.assertEqual(
                    expiry,
                    (
                        None
                        if pair["gap_s"] == 0 or arm == "pre" and pair["gap_s"] == 16
                        else 40000 if arm == "pre" else 14000
                    ),
                )
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, "missing or additional"):
                sustain.audit(Path(tmp))

    def test_uniform_and_without_replacement_are_distinct_models(self):
        p = model.pressure(256, 240)
        self.assertEqual(p["both_unique"], (240 / 256) ** 2)
        self.assertEqual(p["both_unique"], p["union_bound"])
        self.assertLess(p["both_iid"], p["both_unique"])
        self.assertEqual(model.model(2)["prior_same_half"], 1 / 32)
        self.assertEqual(
            model.rendezvous(random.Random(4), 10)["different_backbone"]["half_rtt"], 0
        )

    def test_distinct_destination_probability_by_exhaustive_permutation(self):
        for a, b in ((1, 1), (2, 3), (3, 2), (4, 4), (4, 5)):
            for n, m in itertools.product(range(min(a, b) + 1), repeat=2):
                hit = total = 0
                for x in itertools.permutations(range(a), n):
                    for y in itertools.permutations(range(b), m):
                        hit += any(j < m and y[j] == i for i, j in enumerate(x))
                        total += 1
                exact = model.spread_probability(a, b, n, m)
                self.assertEqual(exact * total, hit)
                self.assertLessEqual(exact * a * b, n * m)
                if min(n, m) > 1:
                    self.assertLess(exact * a * b, n * m)
        for r in model.spread_limits():
            self.assertLess(r["spread_full"], r["spread_excluding_six"])
            self.assertLess(r["spread_excluding_six"], r["fixed_excluding_six"])

    def test_information_bounds_do_not_change_the_round_limit(self):
        self.assertEqual(
            [r["for_95"] for r in model.cold_rounds()], [2, 12, 53, 60, 246, 995]
        )
        for row in model.cold_rounds():
            miss = 1 - row["one"]
            self.assertLessEqual(miss ** row["for_95"], 0.05)
            self.assertGreater(miss ** (row["for_95"] - 1), 0.05)
        for mean in (0.1, 3, 10, 25, 50, 75, 96):
            reference = [math.exp(-mean)]
            for n in range(1, 301):
                reference.append(reference[-1] * mean / n)
            for k in (1, 2, 5, 13):
                row = model.hidden_count(mean, k)
                self.assertEqual(row["last"] - row["first"] + 1, k)
                self.assertGreaterEqual(row["first"], 0)
                self.assertAlmostEqual(
                    row["mass"], sum(sorted(reference, reverse=True)[:k]), places=11
                )

    def test_exact_seed_blocks_do_not_inflate_directional_evidence(self):
        for diff in [[0], [0, 0], [2, 1, -2, 3, 0], [1, 1, 1, 1, 1, 1, 1]]:
            signed = [
                sum(x * s for x, s in zip(diff, signs, strict=True))
                for signs in itertools.product((-1, 1), repeat=len(diff))
            ]
            tail = sum(abs(t) >= abs(sum(diff)) for t in signed)
            self.assertEqual(summary.block_sign(diff), tail / len(signed))
        cases = {
            c: {(a, i): {"ready": a == "B"} for a in "AB" for i in range(4)}
            for c in ("delta", "reverse")
        }
        design = dict(name="stride", rounds=1, start=0, trials=4, cases=list(cases))
        stats = summary.by_seed(cases, [design])["stride"]
        self.assertEqual((stats["A"], stats["B"], stats["seeds"]), (0, 8, 4))
        self.assertEqual(stats["holm_p"], 2 / 16)
        self.assertGreater(stats["holm_p"], 2 / 256)
        cases["delta"]["A", 0]["ready"] = True
        cases["reverse"]["A", 0]["ready"] = True
        self.assertEqual(summary.by_seed(cases, [design])["stride"]["tied"], 1)

    def test_sampler_cannot_expose_external_hosts(self):
        for width in (256, 512, 1024, 2048):
            for side in range(2):
                sample = net.sequence(f"R{width}", 42, side)
                self.assertEqual(len(set(sample)), width)
                self.assertEqual(min(sample) % width, 0)
                self.assertLess(max(sample), 65535)
                self.assertEqual(max(sample) - min(sample), width - 1)
        with self.assertRaises(RuntimeError):
            net.Graph("custom", 0)

    def test_campaign_has_fixed_denominators_and_holm_controls_the_family(self):
        plan = json.loads(Path(__file__).with_name("campaign.json").read_bytes())
        supplement = json.loads(
            Path(__file__).with_name("supplement.json").read_bytes()
        )
        self.assertEqual(
            {c for g in plan for c in g["cases"]},
            set(matrix.SHAPES)
            - set(matrix.ISOLATED_V6)
            - leases.VALIDATION
            - leases.SHORT
            - set(matrix.MOVING)
            - set(leases.STANDBY)
            - matrix.THRESHOLD
            - set(matrix.VARIATIONS)
            - set(matrix.EQUAL_BUDGET)
            - set(matrix.UNEVEN_PRE)
            - set(conditions.LARGE_FILTERS)
            - rollover.CASES,
        )
        self.assertEqual(
            {c for g in supplement for c in g["cases"]},
            set(matrix.ISOLATED_V6)
            | leases.VALIDATION
            | (set(matrix.MOVING) - set(conditions.RESERVE))
            | matrix.THRESHOLD,
        )
        self.assertEqual(len(summary.campaign_keys(supplement)), 268)
        variations = json.loads(Path(__file__).with_name("variation.json").read_bytes())
        self.assertEqual(
            {case for row in variations for case in row["cases"]},
            set(matrix.VARIATIONS) | set(matrix.EQUAL_BUDGET),
        )
        self.assertEqual(len(summary.campaign_keys(variations)), 272)
        stress = json.loads(Path(__file__).with_name("stress.json").read_bytes())
        self.assertEqual(len(summary.campaign_keys(stress)), 376)
        self.assertEqual(
            {c for g in (plan + supplement + variations + stress) for c in g["cases"]},
            set(matrix.SHAPES)
            - set(leases.STANDBY)
            - rollover.CASES
            - leases.SHORT
            - {"moving-equal"},
        )
        summary.campaign_keys(plan + supplement + variations + stress)
        for case in matrix.SHAPES:
            for arm in ("A", "B"):
                expected = case in matrix.UDP and not conditions.use_m1(case, arm)
                self.assertEqual(
                    matrix.udp_observers(case, arm == "A"), expected, (case, arm)
                )
            self.assertEqual(matrix.udp_observers(case, True, True), case in matrix.UDP)
        for case in ("strict", "strict-reverse"):
            self.assertTrue(matrix.udp_observers(case, False, profile="d-stealth"))
        limits = model.paired_limits()
        self.assertEqual(limits[0]["upper"], limits[1]["upper"])
        self.assertGreater(limits[2]["upper"], limits[3]["upper"])
        self.assertEqual(sum(row["isolated"] for row in model.family_isolation()), 1)
        self.assertEqual(len(summary.campaign_keys(plan)), 1672)
        with self.assertRaises(RuntimeError):
            summary.campaign_keys(plan + [plan[0]])
        cases = {k: dict(two_sided_sign_p=p) for k, p in enumerate([0.01, 0.5, 0.011])}
        summary.holm(cases)
        self.assertEqual([row["holm_p"] for row in cases.values()], [0.03, 0.5, 0.03])

    def test_split_target_intersection_includes_crossed_slots(self):
        for a in range(-1, 5):
            for b in range(-1, 5):
                for c in range(-1, 5):
                    for d in range(-1, 5):
                        actual = model.intersects(
                            (2, [-1, a, b]), (2, [-1, c, d]), 2, 1
                        )
                        left = {
                            (target, 1 if k < 2 else 2)
                            for target, k in ((1, a), (2, b))
                            if k >= 0
                        }
                        right = {
                            (1 if k < 2 else 2, target)
                            for target, k in ((1, c), (2, d))
                            if k >= 0
                        }
                        self.assertEqual(actual, bool(left & right))
        for group in model.split_targets(60):
            first = group["rows"][0]
            for variant in group["rows"]:
                self.assertEqual(
                    variant["twice"], first["twice"] + variant["new"] - variant["lost"]
                )

    def test_remeasurement_does_not_assume_independent_load_phases(self):
        for row in model.phase_policy(300):
            self.assertLess(row["once"], row["twice"])
            self.assertEqual(row["twice"] + row["miss_twice"], 300)
            self.assertLessEqual(row["in_window"], 300)

    def test_signed_window_cannot_anticipate_a_step_load(self):
        estimates = {r["mode"]: r for r in model.load_changes(100)}
        self.assertEqual(estimates["periodic"]["covered"], 100)
        for mode in ("surge", "decay"):
            self.assertLess(estimates[mode]["covered"], 5)
            self.assertGreater(estimates[mode]["recoverable"], 95)

    def test_port_intersection_is_independent_of_application_ready(self):
        def pairs(*rows):
            elems = [{"elem": {"val": {"concat": p}}} for p in rows]
            return matrix.postnat_flows({"nftables": [{"set": {"elem": elems}}]})

        a = pairs((1111, 2222), (1113, 2222))
        b = pairs((2222, 1113), (2223, 1113))
        self.assertEqual(
            matrix.intersections([a, b], True),
            dict(unique=[2, 2], inverse=1, allocation=["covered", "covered"]),
        )
        for port, reason in [(1110, "lower"), (1112, "hole"), (1114, "higher")]:
            x = matrix.intersections([a, pairs((2222, port))], True)
            self.assertEqual(x["inverse"], 0)
            self.assertEqual(x["allocation"], [reason, "covered"])
        self.assertEqual(
            matrix.intersections([a, b], False)["allocation"], ["unknown"] * 2
        )
        with self.assertRaises(RuntimeError):
            pairs((0, 3389))

    def test_source_scope_does_not_infer_an_entire_block(self):
        for stats in model.return_path(random.Random(model.SEED), 1000):
            self.assertTrue(900 < stats["covered"] < 1000)
            self.assertEqual(stats["adf_without_prior_contact"], 0)
            self.assertEqual(stats["eif_without_return_binding"], 0)

    def test_time_and_filter_controls_change_only_one_variable(self):
        for arm in ("A", "B"):
            self.assertTrue(conditions.use_m1("clock-access", arm))
            self.assertFalse(conditions.use_m1("eif", arm))
            self.assertEqual(conditions.use_m1("retry-backbone", arm), arm == "A")
        self.assertFalse(conditions.CLOCKS & conditions.RETRIES)

    def test_paired_uncertainty_uses_only_discordant_trials(self):
        self.assertEqual(summary.paired([True] * 7, [True] * 7)["two_sided_sign_p"], 1)
        self.assertEqual(
            summary.paired([False] * 8, [True] * 8)["two_sided_sign_p"], 0.0078125
        )
        self.assertEqual(summary.wilson(10, 20), [0.2993, 0.7007])

    def test_summary_rejects_a_missing_arm_or_relabelled_binary(self):
        design = dict(
            cases=["delta"],
            start=50,
            trials=2,
            arms=["A", "B"],
            rounds=1,
            binary={"delta": {"A": "A", "B": "B"}},
        )
        self.assertEqual(
            summary.expected(design),
            {"delta-50-A", "delta-50-B", "delta-51-A", "delta-51-B"},
        )
        with self.assertRaises(RuntimeError):
            summary.expected({**design, "arms": ["B"]})
        design["binary"]["delta"]["A"] = "B"
        with self.assertRaises(RuntimeError):
            summary.expected(design)

    def test_compressed_or_oversized_flights_are_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            log = Path(root) / "client.log"

            def check(vec):
                log.write_text("BATCH " + json.dumps({"sent_us": vec}) + "\n")
                matrix.verify_pacing([log], {})

            check([17000 * k for k in range(256)])
            for sent in ([0, 16999], [17000 * k for k in range(257)]):
                with self.assertRaises(RuntimeError):
                    check(sent)

    def test_pre_punch_chain_cannot_shorten_the_cooldown_or_reuse_h(self):
        parent = "ab" * 32
        prev = {
            "index": 1,
            "previousH": matrix.base64.urlsafe_b64encode(bytes.fromhex(parent))
            .decode()
            .rstrip("="),
            "mode": "PrePunch",
        }
        first = dict(hash=parent, elapsed_us=60, decision={"batch": None})
        second = dict(
            hash="bc" * 32,
            elapsed_us=130000900,
            decision={
                "batch": dict(
                    maxPending=256,
                    strategy="FixedPair",
                    round=prev,
                    stepMs=41,
                    cooldownMs=130000,
                    maxRounds=6,
                    first={"counts": [112, 112]},
                )
            },
        )
        exhausted = dict(elapsed_us=900, next=prev)
        with tempfile.TemporaryDirectory() as root:
            log = Path(root) / "client.log"

            def verify():
                log.write_text(
                    "OBSERVED {}\nARMED "
                    + json.dumps(first)
                    + "\nEXHAUSTED "
                    + json.dumps(exhausted)
                    + "\nOBSERVED {}\nARMED "
                    + json.dumps(second)
                    + "\n"
                )
                matrix.verify_rounds([log], {"cleared": [120]})

            verify()
            second["elapsed_us"] -= 1
            with self.assertRaises(RuntimeError):
                verify()
            second["elapsed_us"] += 1
            second["hash"] = parent
            with self.assertRaises(RuntimeError):
                verify()

    def test_second_block_only_changes_the_six_new_observations(self):
        for seed in (6030, 6031):
            a, b, c = [
                rollover.pools(name, seed, 0)
                for name in ("spill-same", "spill-parent", "spill-outside")
            ]
            self.assertEqual(a[1], b[1])
            self.assertEqual(a[1], c[1])
            self.assertEqual(a[0][:6], b[0][:6])
            self.assertEqual(a[0][:6], c[0][:6])
            self.assertTrue(all(49152 + 64 <= p < 49152 + 128 for p in b[0][6:]))
            self.assertTrue(all(p >= 49152 + 128 for p in c[0][6:]))
            self.assertTrue(all(p >= 49152 + 64 for p in a[1][:57]))
            self.assertEqual(len(set(a[1][57:])), 122)
            self.assertEqual(len(set(a[1][57:]) & set(b[0][6:])), 0)
            self.assertEqual(
                len(
                    {tuple(rollover.pools(name, seed, 1)[1]) for name in rollover.CASES}
                ),
                1,
            )
        hits = model.parent_recheck()
        self.assertEqual(hits["before"], 0)
        self.assertGreater(hits["same"], 0)
        self.assertGreater(hits["parent"], 2 * hits["same"])
        self.assertEqual(hits["outside"], 0)

    def test_results_require_fresh_cleanup_and_proven_media(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            cleanup = folder / "cleanup.json"
            cleanup.write_text('{"released":5,"parent_restored":false}')
            with self.assertRaises(RuntimeError):
                summary.audit({}, folder)
            cleanup.write_text(
                json.dumps(
                    dict(
                        released=5,
                        parent_restored=True,
                        rules_unchanged=True,
                        named_unchanged=True,
                        veth_unchanged=True,
                    )
                )
            )
            with self.assertRaises(RuntimeError):
                summary.audit({}, folder, formal=True)
            original = json.loads(cleanup.read_bytes())
            original.update(namespace_holders=4, children=3, reaped=3, forced_kills=0)
            for changes in [
                dict(children=4),
                dict(forced_kills=1),
                dict(namespace_holders=3),
            ]:
                cleanup.write_text(json.dumps({**original, **changes}))
                with self.assertRaises(RuntimeError):
                    summary.audit({}, folder, formal=True)
            cleanup.write_text(json.dumps(original))
            self.assertEqual(summary.audit({}, folder, formal=True), 5)
            for case in matrix.UNEVEN_PRE:
                row = dict(
                    case=case,
                    ready=True,
                    arm="B",
                    same_path=True,
                    authorization=[1, 1],
                    media=dict(tcp=3, udp=3, full_inner_bytes=1280),
                    idle_packets=[5, 5],
                    offline_media=True,
                    idle_us=11_200_000,
                )
                self.assertEqual(summary.audit(row, folder, formal=True), 5)
                for invalid in (
                    dict(idle_us=11_199_999),
                    dict(offline_media=False),
                    dict(idle_packets=[0, 5]),
                    dict(idle_packets=[5, 15]),
                ):
                    with self.assertRaisesRegex(RuntimeError, "offline idle proof"):
                        summary.audit({**row, **invalid}, folder, formal=True)
            for record in (
                {"peak": [257]},
                {"new_tuples": [257]},
                {"min_step_us": [16999]},
                {"ready": True, "same_path": False, "media": {}},
            ):
                with self.assertRaises(RuntimeError):
                    summary.audit(record, folder)


if __name__ == "__main__":
    unittest.main()
