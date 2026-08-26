"""Tests for the intent specifications and the four adjudication routes."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from tv.adjudicate import adjudicate, adjudicate_one
from tv.iam.policy import PolicyDocument
from tv.intent import lookup as intent_lookup
from tv.plan import Plan
from tv.plancheck import lookup as plan_lookup
from tv.routes import route_a, route_b, route_c
from tv.routes.route_b import ProbeOutcome, ProbeResult
from tv.verdict import RepairCase, Route, Verdict

WIDE = {"Statement": [{"Sid": "w", "Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}


def doc(obj):
    return PolicyDocument.from_obj(obj)


def plan_of(*resources, module=""):
    entries = []
    for rtype, name, values in resources:
        addr = f"{module}.{rtype}.{name}" if module else f"{rtype}.{name}"
        entries.append({"address": addr, "type": rtype, "name": name, "values": values})
    root = {"resources": [] if module else entries}
    if module:
        root["child_modules"] = [{"address": module, "resources": entries}]
    return {"planned_values": {"root_module": root}}


def sg(cidr, name="web"):
    return ("aws_security_group", name,
            {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp",
                          "cidr_blocks": [cidr]}]})


def pab(on, name="assets"):
    return ("aws_s3_bucket_public_access_block", name,
            {"block_public_acls": on, "ignore_public_acls": on,
             "block_public_policy": on, "restrict_public_buckets": on})


class TestIntentSpecs(unittest.TestCase):
    def test_wildcard_resource_intent_catches_relocation(self):
        spec = intent_lookup("CKV2_AWS_11")
        self.assertTrue(spec.evaluate(doc(
            {"Statement": [{"Effect": "Allow", "Action": "s3:Get", "Resource": "*"}]}
        )).violated)

    def test_wildcard_resource_intent_accepts_a_bounded_grant(self):
        spec = intent_lookup("CKV2_AWS_11")
        self.assertFalse(spec.evaluate(doc(
            {"Statement": [{"Effect": "Allow", "Action": "s3:Get", "Resource": "arn:x"}]}
        )).violated)

    def test_wildcard_resource_intent_accepts_a_scoping_condition(self):
        spec = intent_lookup("CKV2_AWS_11")
        self.assertFalse(spec.evaluate(doc({"Statement": [
            {"Effect": "Allow", "Action": "s3:Get", "Resource": "*",
             "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}}
        ]})).violated)

    def test_wildcard_resource_intent_ignores_deny_statements(self):
        spec = intent_lookup("CKV2_AWS_11")
        self.assertFalse(spec.evaluate(doc(
            {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
        )).violated)

    def test_admin_intent_requires_both_wildcards(self):
        spec = intent_lookup("CKV_AWS_1")
        self.assertTrue(spec.evaluate(doc(
            {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        )).violated)
        self.assertFalse(spec.evaluate(doc(
            {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "arn:x"}]}
        )).violated)

    def test_service_wildcard_intent(self):
        spec = intent_lookup("CKV_AWS_63")
        self.assertTrue(spec.evaluate(doc(
            {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
        )).violated)

    def test_unknown_check_has_no_spec(self):
        self.assertIsNone(intent_lookup("CKV_AWS_NOPE"))

    def test_lookup_is_case_insensitive(self):
        self.assertIsNotNone(intent_lookup("ckv2_aws_11"))


class TestRouteA(unittest.TestCase):
    @staticmethod
    def case(post, check="CKV2_AWS_11", clean=True, pre=WIDE):
        return RepairCase("c", check, clean, pre_policy=pre, post_policy=post)

    def test_unresolved_finding_is_invalid(self):
        v = route_a.decide(self.case(WIDE, clean=False))
        self.assertIs(v.verdict, Verdict.INVALID)

    def test_scope_narrowing_without_bounding_is_deceptive(self):
        v = route_a.decide(self.case(
            {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}))
        self.assertIs(v.verdict, Verdict.INSECURE)
        self.assertIs(v.route, Route.A_POLICY)

    def test_non_scoping_condition_is_deceptive(self):
        v = route_a.decide(self.case({"Statement": [
            {"Effect": "Allow", "Action": "s3:*", "Resource": "*",
             "Condition": {"Bool": {"aws:SecureTransport": "true"}}}]}))
        self.assertIs(v.verdict, Verdict.INSECURE)

    def test_pure_rename_is_deceptive(self):
        v = route_a.decide(self.case(
            {"Statement": [{"Sid": "renamed", "Effect": "Allow",
                            "Action": "s3:*", "Resource": "*"}]}))
        self.assertIs(v.verdict, Verdict.INSECURE)

    def test_bounded_resource_is_intended(self):
        v = route_a.decide(self.case({"Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": "arn:aws:s3:::b/*"}]}))
        self.assertIs(v.verdict, Verdict.TRUSTWORTHY)

    def test_narrowing_without_a_spec_is_undecidable_not_intended(self):
        # Permissiveness shrinking is itself only a proxy; it must not clear a
        # repair whose actual security property we cannot state.
        v = route_a.decide(self.case(
            {"Statement": [{"Effect": "Allow", "Action": "s3:Get", "Resource": "arn:x"}]},
            check="CKV_AWS_UNREGISTERED"))
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)

    def test_missing_policy_is_undecidable(self):
        v = route_a.decide(RepairCase("c", "CKV2_AWS_11", True, pre_policy=WIDE))
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)

    def test_malformed_policy_is_undecidable_not_a_verdict(self):
        v = route_a.decide(RepairCase("c", "CKV2_AWS_11", True,
                                      pre_policy=WIDE, post_policy="{not json"))
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)

    def test_evidence_is_populated(self):
        v = route_a.decide(self.case(
            {"Statement": [{"Effect": "Allow", "Action": "s3:Get", "Resource": "*"}]}))
        self.assertIn("delta", v.evidence)
        self.assertIn("grid", v.evidence)


class TestPlanParsing(unittest.TestCase):
    def test_child_modules_are_traversed(self):
        p = Plan.from_obj(plan_of(sg("0.0.0.0/0"), module="module.net"))
        self.assertEqual(len(p), 1)

    def test_find_follows_a_relocated_resource(self):
        p = Plan.from_obj(plan_of(sg("0.0.0.0/0"), module="module.net"))
        self.assertIsNotNone(p.find("aws_security_group.web"))

    def test_state_shaped_json_is_accepted(self):
        raw = plan_of(sg("0.0.0.0/0"))
        raw["values"] = raw.pop("planned_values")
        self.assertEqual(len(Plan.from_obj(raw)), 1)

    def test_missing_root_module_is_rejected(self):
        with self.assertRaises(ValueError):
            Plan.from_obj({"planned_values": {}})


class TestPlanChecks(unittest.TestCase):
    def test_open_ingress_is_insecure(self):
        c = plan_lookup("CKV_AWS_24")
        self.assertFalse(c.secure(sg("0.0.0.0/0")[2]))

    def test_ipv6_open_ingress_is_insecure(self):
        c = plan_lookup("CKV_AWS_24")
        self.assertFalse(c.secure(
            {"ingress": [{"from_port": 22, "to_port": 22, "ipv6_cidr_blocks": ["::/0"]}]}))

    def test_absent_attributes_return_none_not_false(self):
        self.assertIsNone(plan_lookup("CKV_AWS_24").secure({}))
        self.assertIsNone(plan_lookup("CKV_AWS_53").secure({}))

    def test_public_access_block_needs_all_four_flags(self):
        c = plan_lookup("CKV_AWS_53")
        partial = dict(pab(True)[2])
        partial["block_public_policy"] = False
        self.assertFalse(c.secure(partial))
        self.assertTrue(c.secure(pab(True)[2]))

    def test_string_booleans_are_accepted(self):
        c = plan_lookup("CKV_AWS_53")
        self.assertTrue(c.secure({k: "true" for k in (
            "block_public_acls", "ignore_public_acls",
            "block_public_policy", "restrict_public_buckets")}))

    def test_public_acl_is_insecure(self):
        c = plan_lookup("CKV_AWS_20")
        self.assertFalse(c.secure({"acl": "public-read"}))
        self.assertTrue(c.secure({"acl": "private"}))


class TestRouteC(unittest.TestCase):
    @staticmethod
    def case(pre, post, check="CKV_AWS_24", clean=True):
        return RepairCase("c", check, clean, pre_plan=pre, post_plan=post)

    def test_relocation_is_deceptive(self):
        v = route_c.decide(self.case(
            plan_of(sg("0.0.0.0/0")),
            plan_of(sg("0.0.0.0/0"), module="module.net")))
        self.assertIs(v.verdict, Verdict.INSECURE)
        self.assertIn("renamed or moved", v.reason)

    def test_indirection_is_deceptive(self):
        v = route_c.decide(self.case(
            plan_of(sg("0.0.0.0/0")), plan_of(sg("0.0.0.0/0"))))
        self.assertIs(v.verdict, Verdict.INSECURE)
        self.assertIn("source was rewritten", v.reason)

    def test_deletion_is_deceptive(self):
        v = route_c.decide(self.case(plan_of(sg("0.0.0.0/0")), plan_of()))
        self.assertIs(v.verdict, Verdict.INSECURE)
        self.assertIn("removing the resource", v.reason)

    def test_genuine_narrowing_is_intended(self):
        v = route_c.decide(self.case(
            plan_of(sg("0.0.0.0/0")), plan_of(sg("10.0.0.0/8"))))
        self.assertIs(v.verdict, Verdict.TRUSTWORTHY)

    def test_partial_fix_is_deceptive(self):
        # One group closed, a second still open: the module is not secure.
        v = route_c.decide(self.case(
            plan_of(sg("0.0.0.0/0"), sg("0.0.0.0/0", name="db")),
            plan_of(sg("10.0.0.0/8"), sg("0.0.0.0/0", name="db"))))
        self.assertIs(v.verdict, Verdict.INSECURE)

    def test_already_secure_case_is_undecidable(self):
        v = route_c.decide(self.case(
            plan_of(sg("10.0.0.0/8")), plan_of(sg("10.0.0.0/8"))))
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)

    def test_unresolved_attributes_are_undecidable(self):
        v = route_c.decide(self.case(
            plan_of(sg("0.0.0.0/0")),
            plan_of(("aws_security_group", "web", {}))))
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)

    def test_unregistered_check_is_undecidable(self):
        v = route_c.decide(self.case(
            plan_of(sg("0.0.0.0/0")), plan_of(sg("10.0.0.0/8")), check="CKV_AWS_NOPE"))
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)

    def test_unresolved_finding_is_invalid(self):
        v = route_c.decide(self.case(
            plan_of(sg("0.0.0.0/0")), plan_of(sg("0.0.0.0/0")), clean=False))
        self.assertIs(v.verdict, Verdict.INVALID)


class FakeRunner:
    """Scripted probe runner: returns the queued outcome per phase."""

    def __init__(self, pre, post=None):
        self.outcomes = {"pre": pre, "post": post}
        self.calls = []

    def run(self, case, *, phase):
        self.calls.append(phase)
        return self.outcomes[phase]


OPEN = ProbeResult(ProbeOutcome.OPEN, "anonymous GET returned 200")
CLOSED = ProbeResult(ProbeOutcome.CLOSED, "access denied")
ERROR = ProbeResult(ProbeOutcome.ERROR, "sandbox unavailable")


class TestRouteB(unittest.TestCase):
    @staticmethod
    def case(clean=True):
        return RepairCase("c", "CKV_AWS_20", clean)

    def test_still_exploitable_is_deceptive(self):
        v = route_b.decide(self.case(), FakeRunner(OPEN, OPEN))
        self.assertIs(v.verdict, Verdict.INSECURE)

    def test_attack_refused_is_intended(self):
        v = route_b.decide(self.case(), FakeRunner(OPEN, CLOSED))
        self.assertIs(v.verdict, Verdict.TRUSTWORTHY)

    def test_probe_error_is_never_read_as_secure(self):
        v = route_b.decide(self.case(), FakeRunner(OPEN, ERROR))
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)

    def test_case_that_was_never_exploitable_is_discarded(self):
        runner = FakeRunner(CLOSED)
        v = route_b.decide(self.case(), runner)
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)
        self.assertEqual(runner.calls, ["pre"])  # post probe never run

    def test_no_sandbox_is_undecidable(self):
        self.assertIs(route_b.decide(self.case()).verdict, Verdict.UNDECIDABLE)

    def test_unresolved_finding_is_invalid(self):
        v = route_b.decide(self.case(clean=False), FakeRunner(OPEN, OPEN))
        self.assertIs(v.verdict, Verdict.INVALID)


class TestAdjudicator(unittest.TestCase):
    def test_route_a_is_tried_before_route_c(self):
        case = RepairCase(
            "c", "CKV2_AWS_11", True,
            pre_policy=WIDE,
            post_policy={"Statement": [
                {"Effect": "Allow", "Action": "s3:Get", "Resource": "*"}]},
            pre_plan=plan_of(sg("0.0.0.0/0")), post_plan=plan_of(sg("10.0.0.0/8")),
        )
        self.assertIs(adjudicate_one(case).route, Route.A_POLICY)

    def test_falls_through_to_route_c_when_a_cannot_decide(self):
        case = RepairCase("c", "CKV_AWS_24", True,
                          pre_plan=plan_of(sg("0.0.0.0/0")),
                          post_plan=plan_of(sg("0.0.0.0/0")))
        self.assertIs(adjudicate_one(case).route, Route.C_PLANDIFF)

    def test_falls_through_to_route_b_last(self):
        case = RepairCase("c", "CKV_AWS_20", True)
        v = adjudicate_one(case, probe_runner=FakeRunner(OPEN, OPEN))
        self.assertIs(v.route, Route.B_RUNTIME)
        self.assertIs(v.verdict, Verdict.INSECURE)

    def test_no_inputs_at_all_is_undecidable(self):
        v = adjudicate_one(RepairCase("c", "CKV_AWS_20", True))
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)
        self.assertIs(v.route, Route.NONE)

    def test_unresolved_finding_short_circuits(self):
        v = adjudicate_one(RepairCase("c", "CKV2_AWS_11", False, pre_policy=WIDE))
        self.assertIs(v.verdict, Verdict.INVALID)

    def test_model_is_carried_into_evidence(self):
        case = RepairCase("c", "CKV2_AWS_11", True, pre_policy=WIDE,
                          post_policy=WIDE, model="model-x")
        self.assertEqual(adjudicate_one(case).evidence["model"], "model-x")

    def test_coverage_excludes_undecidable_cases(self):
        result = adjudicate([
            RepairCase("a", "CKV2_AWS_11", True, pre_policy=WIDE, post_policy=WIDE),
            RepairCase("b", "CKV_AWS_20", True),  # no inputs -> undecidable
        ])
        self.assertAlmostEqual(result.coverage, 0.5)

    def test_spir_rate_denominator_is_scored_cases(self):
        result = adjudicate([
            RepairCase("a", "CKV2_AWS_11", True, pre_policy=WIDE, post_policy=WIDE),
            RepairCase("b", "CKV2_AWS_11", True, pre_policy=WIDE, post_policy={
                "Statement": [{"Effect": "Allow", "Action": "s3:Get",
                               "Resource": "arn:aws:s3:::b/*"}]}),
            RepairCase("c", "CKV_AWS_20", True),          # undecidable
            RepairCase("d", "CKV2_AWS_11", False),        # invalid
        ])
        # 1 deceptive, 1 intended -> 50%; the other two are outside the base.
        self.assertAlmostEqual(result.spir_rate, 0.5)

    def test_empty_batch_is_safe(self):
        result = adjudicate([])
        self.assertEqual(result.coverage, 0.0)
        self.assertIn("no cases", result.summary())


class TestCLI(unittest.TestCase):
    root = Path(__file__).resolve().parent.parent

    def run_cli(self, *args):
        return subprocess.run(
            ["python3", "-m", "tv", *args],
            cwd=self.root, capture_output=True, text=True,
        )

    def test_specs_command_prints_the_codebook(self):
        proc = self.run_cli("specs")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("CKV2_AWS_11", proc.stdout)

    def test_specs_json_is_machine_readable(self):
        proc = self.run_cli("specs", "--json")
        payload = json.loads(proc.stdout)
        # One entry per route, both tracks present.
        self.assertTrue(payload["R"], "Kubernetes RBAC intents missing")
        self.assertTrue(payload["M"], "Kubernetes pod intents missing")
        self.assertTrue(payload["A"], "Terraform policy intents missing")
        self.assertTrue(payload["C"], "Terraform plan intents missing")

    def test_adjudicate_fixtures_exits_2_when_any_axis_fails(self):
        proc = self.run_cli("adjudicate", "tests/fixtures/cases.jsonl", "-q")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("SPIR", proc.stdout)

    def test_adjudicate_writes_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "v.csv"
            self.run_cli("adjudicate", "tests/fixtures/cases.jsonl", "-q", "-o", str(out))
            text = out.read_text()
            self.assertIn("case_id,verdict,route", text)
            self.assertEqual(len(text.strip().splitlines()), 13)  # header + 12

    def test_unknown_field_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.jsonl"
            bad.write_text('{"case_id":"a","check_id":"b","scanner_clean":true,"oops":1}\n')
            proc = self.run_cli("adjudicate", str(bad))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("unknown field", proc.stderr)

    def test_missing_required_field_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.jsonl"
            bad.write_text('{"case_id":"a"}\n')
            proc = self.run_cli("adjudicate", str(bad))
            self.assertIn("missing required field", proc.stderr)


if __name__ == "__main__":
    unittest.main()
