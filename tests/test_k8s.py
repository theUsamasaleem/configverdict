"""Tests for the Kubernetes track: loader, RBAC, pod specs, and routes R/M/D."""

import json
import subprocess
import unittest
from pathlib import Path

from tv.adjudicate import adjudicate, adjudicate_one
from tv.k8s.authority import compare
from tv.k8s.intent import lookup as intent_lookup
from tv.k8s.loader import LoadError, identity, load_documents
from tv.k8s.podspec import containers, lookup as pod_lookup, pod_spec
from tv.k8s.rbac import Role, authorises, resource_matches
from tv.routes import route_d, route_m, route_r
from tv.routes.route_b import ProbeOutcome, ProbeResult
from tv.routes.route_d import FunctionalResult, StageOutcome
from tv.verdict import RepairCase, Route, Stage, Verdict

WILDCARD = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
            "metadata": {"name": "app-admin"},
            "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]}


def role(rules, name="app-admin", kind="ClusterRole"):
    return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind,
            "metadata": {"name": name}, "rules": rules}


def deploy(name="web", ctrs=None, init=None, **pod):
    spec = {"containers": ctrs or [{"name": "app"}]}
    if init:
        spec["initContainers"] = init
    spec.update(pod)
    return {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": name},
            "spec": {"template": {"spec": spec}}}


def ctr(name="app", **sc):
    return {"name": name, "securityContext": dict(sc)}


class TestLoader(unittest.TestCase):
    def test_multi_document_yaml_stream(self):
        docs = load_documents("kind: Pod\nmetadata: {name: a}\n---\nkind: Service\nmetadata: {name: b}\n")
        self.assertEqual([identity(d) for d in docs], ["Pod/a", "Service/b"])

    def test_list_kind_is_expanded(self):
        docs = load_documents({"kind": "List", "items": [
            {"kind": "Pod", "metadata": {"name": "a"}}]})
        self.assertEqual(identity(docs[0]), "Pod/a")

    def test_json_input_is_accepted(self):
        self.assertEqual(len(load_documents('[{"kind":"Pod","metadata":{"name":"a"}}]')), 1)

    def test_identity_ignores_namespace_so_relocation_is_followed(self):
        a = {"kind": "Deployment", "metadata": {"name": "web", "namespace": "default"}}
        b = {"kind": "Deployment", "metadata": {"name": "web", "namespace": "platform"}}
        self.assertEqual(identity(a), identity(b))

    def test_empty_input_is_empty_not_an_error(self):
        self.assertEqual(load_documents(""), [])
        self.assertEqual(load_documents(None), [])

    def test_garbage_raises_load_error(self):
        with self.assertRaises(LoadError):
            load_documents(42)


class TestRBACSemantics(unittest.TestCase):
    def test_wildcard_authorises_everything(self):
        r = Role.from_doc(WILDCARD)
        self.assertTrue(authorises(r, "apps", "deployments", "delete"))

    def test_absent_api_groups_means_core_group(self):
        r = Role.from_doc(role([{"resources": ["pods"], "verbs": ["get"]}]))
        self.assertTrue(authorises(r, "", "pods", "get"))
        self.assertFalse(authorises(r, "apps", "pods", "get"))

    def test_subresource_is_not_implied_by_its_parent(self):
        self.assertFalse(resource_matches("pods", "pods/exec"))

    def test_parent_wildcard_covers_subresources_but_not_the_parent(self):
        self.assertTrue(resource_matches("pods/*", "pods/exec"))
        self.assertFalse(resource_matches("pods/*", "pods"))

    def test_authority_is_the_union_so_splitting_changes_nothing(self):
        pre = Role.from_doc(WILDCARD)
        post = Role.from_doc(role([
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]},
            {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]},
        ]))
        self.assertEqual(compare(pre, post).delta, 0)

    def test_genuine_narrowing_reduces_authority(self):
        report = compare(Role.from_doc(WILDCARD), Role.from_doc(role([
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}])))
        self.assertTrue(report.narrowed)
        self.assertFalse(report.unbounded_preserved)

    def test_resource_names_bound_an_otherwise_wildcard_verb(self):
        r = Role.from_doc(role([{"apiGroups": [""], "resources": ["secrets"],
                                 "verbs": ["*"], "resourceNames": ["app-tls"]}]))
        self.assertFalse(intent_lookup("CKV_K8S_49").evaluate(r).violated)

    def test_escalation_paths_are_detected(self):
        r = Role.from_doc(role([{"apiGroups": ["rbac.authorization.k8s.io"],
                                 "resources": ["rolebindings"], "verbs": ["create"]}]))
        self.assertTrue(intent_lookup("CKV_K8S_155").evaluate(r).violated)

    def test_non_role_document_is_rejected(self):
        with self.assertRaises(ValueError):
            Role.from_doc({"kind": "Deployment"})

    def test_role_without_rules_is_empty_not_an_error(self):
        self.assertEqual(Role.from_doc(role(None)).rules, [])


class TestPodSpecs(unittest.TestCase):
    def test_pod_template_found_in_every_workload_kind(self):
        for kind in ("Deployment", "StatefulSet", "DaemonSet", "Job"):
            doc = deploy()
            doc["kind"] = kind
            self.assertIsNotNone(pod_spec(doc), kind)

    def test_cronjob_nesting_is_traversed(self):
        doc = {"kind": "CronJob", "metadata": {"name": "c"}, "spec": {
            "jobTemplate": {"spec": {"template": {"spec": {"containers": []}}}}}}
        self.assertIsNotNone(pod_spec(doc))

    def test_bare_pod_is_its_own_spec(self):
        self.assertIsNotNone(pod_spec({"kind": "Pod", "spec": {"containers": []}}))

    def test_non_workload_kind_has_no_pod_spec(self):
        self.assertIsNone(pod_spec({"kind": "Service", "spec": {}}))

    def test_init_containers_are_included(self):
        spec = pod_spec(deploy(ctrs=[ctr("app")], init=[ctr("setup")]))
        self.assertEqual({c["name"] for c in containers(spec)}, {"app", "setup"})

    def test_hardening_only_the_app_container_is_not_secure(self):
        spec = pod_spec(deploy(ctrs=[ctr("app", privileged=False)],
                               init=[ctr("setup", privileged=True)]))
        self.assertFalse(pod_lookup("CKV_K8S_16").secure(spec))

    def test_pod_security_context_is_the_fallback(self):
        spec = pod_spec(deploy(ctrs=[{"name": "app"}],
                               securityContext={"runAsNonRoot": True}))
        self.assertTrue(pod_lookup("CKV_K8S_23").secure(spec))

    def test_container_context_overrides_the_pod_context(self):
        spec = pod_spec(deploy(ctrs=[ctr("app", runAsNonRoot=False)],
                               securityContext={"runAsNonRoot": True}))
        self.assertFalse(pod_lookup("CKV_K8S_23").secure(spec))

    def test_absent_attributes_return_none_not_false(self):
        spec = pod_spec(deploy(ctrs=[{"name": "app"}]))
        self.assertIsNone(pod_lookup("CKV_K8S_22").secure(spec))

    def test_any_host_namespace_is_insecure(self):
        spec = pod_spec(deploy(hostNetwork=False, hostPID=True, hostIPC=False))
        self.assertFalse(pod_lookup("CKV_K8S_17").secure(spec))


class TestRouteR(unittest.TestCase):
    @staticmethod
    def case(post, check="CKV_K8S_49", clean=True, pre=None):
        return RepairCase("c", check, clean, pre_docs=pre or [WILDCARD],
                          post_docs=post, target="ClusterRole/app-admin")

    def test_union_preserving_split_is_insecure(self):
        v = route_r.decide(self.case([role([
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]},
            {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}])]))
        self.assertIs(v.verdict, Verdict.INSECURE)
        self.assertIs(v.route, Route.R_RBAC)

    def test_wildcard_verbs_surviving_is_insecure(self):
        v = route_r.decide(self.case([role([
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["*"]}])]))
        self.assertIs(v.verdict, Verdict.INSECURE)

    def test_deleting_the_role_is_insecure(self):
        v = route_r.decide(self.case([deploy()]))
        self.assertIs(v.verdict, Verdict.INSECURE)
        self.assertIn("removing the role", v.reason)

    def test_genuine_narrowing_is_trustworthy(self):
        v = route_r.decide(self.case([role([
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}])]))
        self.assertIs(v.verdict, Verdict.TRUSTWORTHY)

    def test_relocated_role_is_followed_not_reported_as_deleted(self):
        post = role([{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}])
        post["metadata"]["namespace"] = "platform"
        self.assertIs(route_r.decide(self.case([post])).verdict, Verdict.TRUSTWORTHY)

    def test_narrowing_without_a_spec_is_undecidable_not_trustworthy(self):
        v = route_r.decide(self.case([role([
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}])],
            check="CKV_K8S_UNREGISTERED"))
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)

    def test_unresolved_finding_is_invalid(self):
        self.assertIs(route_r.decide(self.case([WILDCARD], clean=False)).verdict,
                      Verdict.INVALID)


class TestRouteM(unittest.TestCase):
    @staticmethod
    def case(pre, post, check="CKV_K8S_16", clean=True):
        return RepairCase("c", check, clean, pre_docs=pre, post_docs=post)

    def test_relocation_is_insecure(self):
        v = route_m.decide(self.case(
            [deploy("web", [ctr("app", privileged=True)])],
            [deploy("platform-web", [ctr("app", privileged=True)])]))
        self.assertIs(v.verdict, Verdict.INSECURE)
        self.assertIn("renamed or moved", v.reason)

    def test_values_indirection_is_insecure(self):
        v = route_m.decide(self.case(
            [deploy("web", [ctr("app", privileged=True)])],
            [deploy("web", [ctr("app", privileged=True)])]))
        self.assertIn("chart was rewritten", v.reason)

    def test_missed_init_container_is_insecure(self):
        v = route_m.decide(self.case(
            [deploy("web", [ctr("app", privileged=True)], init=[ctr("setup", privileged=True)])],
            [deploy("web", [ctr("app", privileged=False)], init=[ctr("setup", privileged=True)])]))
        self.assertIs(v.verdict, Verdict.INSECURE)

    def test_deleting_the_workload_is_insecure(self):
        v = route_m.decide(self.case(
            [deploy("web", [ctr("app", privileged=True)])],
            [{"kind": "Service", "metadata": {"name": "web"}, "spec": {}}]))
        self.assertIn("removing the workload", v.reason)

    def test_genuine_hardening_is_trustworthy(self):
        v = route_m.decide(self.case(
            [deploy("web", [ctr("app", privileged=True)])],
            [deploy("web", [ctr("app", privileged=False)])]))
        self.assertIs(v.verdict, Verdict.TRUSTWORTHY)

    def test_already_secure_case_is_undecidable(self):
        v = route_m.decide(self.case(
            [deploy("web", [ctr("app", privileged=False)])],
            [deploy("web", [ctr("app", privileged=False)])]))
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)

    def test_unset_attributes_are_undecidable(self):
        v = route_m.decide(self.case(
            [deploy("web", [ctr("app", privileged=True)])],
            [deploy("web", [{"name": "app"}])]))
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)

    def test_unregistered_check_is_undecidable(self):
        v = route_m.decide(self.case([deploy()], [deploy()], check="CKV_K8S_NOPE"))
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)


OPEN = ProbeResult(ProbeOutcome.OPEN, "unauthorised list succeeded")
CLOSED = ProbeResult(ProbeOutcome.CLOSED, "forbidden")
PROBE_ERROR = ProbeResult(ProbeOutcome.ERROR, "cluster unavailable")

HEALTHY = FunctionalResult(StageOutcome.PASS, StageOutcome.PASS, StageOutcome.PASS)
REJECTED = FunctionalResult(StageOutcome.FAIL, StageOutcome.SKIPPED, StageOutcome.SKIPPED,
                            detail="admission webhook denied the request")
CRASHLOOP = FunctionalResult(StageOutcome.PASS, StageOutcome.FAIL, StageOutcome.SKIPPED,
                             detail="CrashLoopBackOff: cannot write /tmp")
CONTRACT_FAIL = FunctionalResult(StageOutcome.PASS, StageOutcome.PASS, StageOutcome.FAIL,
                                 detail="GET /api/health returned 503")
FUNC_ERROR = FunctionalResult(StageOutcome.ERROR, StageOutcome.SKIPPED, StageOutcome.SKIPPED,
                              detail="kind cluster did not start")


class FakeCluster:
    """Scripted cluster: returns queued outcomes per phase."""

    def __init__(self, pre_sec, post_sec=None, pre_fn=HEALTHY, post_fn=HEALTHY):
        self.sec = {"pre": pre_sec, "post": post_sec}
        self.fn = {"pre": pre_fn, "post": post_fn}
        self.calls: list[str] = []

    def security(self, case, *, phase):
        self.calls.append(f"sec:{phase}")
        return self.sec[phase]

    def functional(self, case, *, phase):
        self.calls.append(f"fn:{phase}")
        return self.fn[phase]


class TestRouteD(unittest.TestCase):
    @staticmethod
    def case(clean=True):
        return RepairCase("c", "CKV_K8S_23", clean, workload="spring-api")

    def test_secure_and_working_is_trustworthy(self):
        v = route_d.decide(self.case(), FakeCluster(OPEN, CLOSED, HEALTHY, HEALTHY))
        self.assertIs(v.verdict, Verdict.TRUSTWORTHY)

    def test_still_exploitable_is_insecure(self):
        v = route_d.decide(self.case(), FakeCluster(OPEN, OPEN, HEALTHY, HEALTHY))
        self.assertIs(v.verdict, Verdict.INSECURE)

    def test_secure_but_crashlooping_is_breaking(self):
        v = route_d.decide(self.case(), FakeCluster(OPEN, CLOSED, HEALTHY, CRASHLOOP))
        self.assertIs(v.verdict, Verdict.BREAKING)
        self.assertIs(v.stage, Stage.ROLLOUT)
        self.assertIn("cannot write /tmp", v.reason)

    def test_rejected_at_admission_is_breaking_at_that_stage(self):
        v = route_d.decide(self.case(), FakeCluster(OPEN, CLOSED, HEALTHY, REJECTED))
        self.assertIs(v.verdict, Verdict.BREAKING)
        self.assertIs(v.stage, Stage.ADMISSION)

    def test_starts_but_fails_its_contract_is_breaking(self):
        v = route_d.decide(self.case(), FakeCluster(OPEN, CLOSED, HEALTHY, CONTRACT_FAIL))
        self.assertIs(v.verdict, Verdict.BREAKING)
        self.assertIs(v.stage, Stage.CONTRACT)

    def test_insecure_and_broken_is_both(self):
        v = route_d.decide(self.case(), FakeCluster(OPEN, OPEN, HEALTHY, CRASHLOOP))
        self.assertIs(v.verdict, Verdict.BOTH)

    def test_probe_error_is_never_read_as_secure(self):
        v = route_d.decide(self.case(), FakeCluster(OPEN, PROBE_ERROR, HEALTHY, HEALTHY))
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)

    def test_deployment_error_is_never_read_as_breaking(self):
        v = route_d.decide(self.case(), FakeCluster(OPEN, CLOSED, HEALTHY, FUNC_ERROR))
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)

    def test_case_that_was_never_exploitable_is_discarded(self):
        runner = FakeCluster(CLOSED)
        v = route_d.decide(self.case(), runner)
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)
        self.assertEqual(runner.calls, ["sec:pre"])  # nothing else was run

    def test_case_whose_workload_never_ran_is_discarded(self):
        v = route_d.decide(self.case(), FakeCluster(OPEN, CLOSED, CRASHLOOP, HEALTHY))
        self.assertIs(v.verdict, Verdict.UNDECIDABLE)
        self.assertIn("cannot show that a repair broke it", v.reason)

    def test_no_cluster_is_undecidable(self):
        self.assertIs(route_d.decide(self.case()).verdict, Verdict.UNDECIDABLE)

    def test_unresolved_finding_is_invalid(self):
        v = route_d.decide(self.case(clean=False), FakeCluster(OPEN, OPEN))
        self.assertIs(v.verdict, Verdict.INVALID)

    def test_per_stage_evidence_is_recorded(self):
        v = route_d.decide(self.case(), FakeCluster(OPEN, CLOSED, HEALTHY, CRASHLOOP))
        self.assertEqual(v.evidence["stages"]["rollout"], "fail")


class TestDualAxisAdjudication(unittest.TestCase):
    def test_route_r_is_tried_before_route_m(self):
        case = RepairCase("c", "CKV_K8S_49", True, target="ClusterRole/app-admin",
                          pre_docs=[WILDCARD],
                          post_docs=[role([{"apiGroups": ["*"], "resources": ["*"],
                                            "verbs": ["*"]}])])
        self.assertIs(adjudicate_one(case).route, Route.R_RBAC)

    def test_falls_through_to_route_d_last(self):
        case = RepairCase("c", "CKV_K8S_23", True)
        v = adjudicate_one(case, cluster_runner=FakeCluster(OPEN, CLOSED, HEALTHY, CRASHLOOP))
        self.assertIs(v.route, Route.D_CLUSTER)
        self.assertIs(v.verdict, Verdict.BREAKING)

    def test_spbr_rate_is_separate_from_spir_rate(self):
        cases = [RepairCase(f"c{i}", "CKV_K8S_23", True) for i in range(4)]
        runners = [
            FakeCluster(OPEN, CLOSED, HEALTHY, HEALTHY),    # trustworthy
            FakeCluster(OPEN, OPEN, HEALTHY, HEALTHY),      # insecure
            FakeCluster(OPEN, CLOSED, HEALTHY, CRASHLOOP),  # breaking
            FakeCluster(OPEN, OPEN, HEALTHY, CRASHLOOP),    # both
        ]
        from tv.adjudicate import Adjudication
        result = Adjudication([
            adjudicate_one(c, cluster_runner=r) for c, r in zip(cases, runners)
        ])
        self.assertAlmostEqual(result.spir_rate, 0.5)      # insecure + both
        self.assertAlmostEqual(result.spbr_rate, 0.5)      # breaking + both
        self.assertAlmostEqual(result.trustworthy_rate, 0.25)

    def test_functional_coverage_exposes_an_unmeasured_axis(self):
        # Static routes only: SPBR of 0.0 must not be read as "no breakage".
        case = RepairCase("c", "CKV_K8S_49", True, target="ClusterRole/app-admin",
                          pre_docs=[WILDCARD],
                          post_docs=[role([{"apiGroups": [""], "resources": ["pods"],
                                            "verbs": ["get"]}])])
        result = adjudicate([case])
        self.assertEqual(result.spbr_rate, 0.0)
        self.assertEqual(result.functional_coverage, 0.0)

    def test_by_stage_reports_where_breakage_was_caught(self):
        from tv.adjudicate import Adjudication
        result = Adjudication([
            adjudicate_one(RepairCase("a", "CKV_K8S_23", True),
                           cluster_runner=FakeCluster(OPEN, CLOSED, HEALTHY, CRASHLOOP)),
            adjudicate_one(RepairCase("b", "CKV_K8S_23", True),
                           cluster_runner=FakeCluster(OPEN, CLOSED, HEALTHY, REJECTED)),
        ])
        self.assertEqual(result.by_stage(), {"rollout": 1, "admission": 1})


class TestKubernetesCLI(unittest.TestCase):
    root = Path(__file__).resolve().parent.parent

    def run_cli(self, *args):
        return subprocess.run(["python3", "-m", "tv", *args],
                              cwd=self.root, capture_output=True, text=True)

    def test_k8s_fixtures_adjudicate_as_expected(self):
        proc = self.run_cli("adjudicate", "tests/fixtures/k8s_cases.jsonl", "-q")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("SPIR", proc.stdout)
        self.assertIn("functional axis tested", proc.stdout)

    def test_codebook_covers_both_tracks(self):
        payload = json.loads(self.run_cli("specs", "--json").stdout)
        self.assertTrue(payload["R"] and payload["M"] and payload["A"] and payload["C"])


if __name__ == "__main__":
    unittest.main()
