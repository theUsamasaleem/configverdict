"""Tests for the IAM layer: patterns, conditions, policy parsing, permissiveness."""

import unittest

from tv.iam.conditions import describe, is_scoping
from tv.iam.patterns import compile_pattern, is_universal, matches, regions
from tv.iam.permissiveness import Cell, Decision, build_grid, compare, evaluate
from tv.iam.policy import PolicyDocument


class TestPatterns(unittest.TestCase):
    def test_star_matches_any_sequence(self):
        self.assertTrue(matches("s3:*", "s3:GetObject"))
        self.assertTrue(matches("s3:*", "s3:"))
        self.assertFalse(matches("s3:*", "ec2:RunInstances"))

    def test_question_mark_matches_exactly_one(self):
        self.assertTrue(matches("ab?", "abc"))
        self.assertFalse(matches("ab?", "ab"))
        self.assertFalse(matches("ab?", "abcd"))

    def test_regex_metacharacters_are_literal(self):
        # A '.' in an ARN must not behave as a regex wildcard.
        self.assertFalse(matches("arn:aws:s3:::a.b", "arn:aws:s3:::axb"))
        self.assertTrue(matches("arn:aws:s3:::a.b", "arn:aws:s3:::a.b"))

    def test_case_sensitivity_is_selectable(self):
        self.assertTrue(matches("s3:get*", "s3:GetObject", case_sensitive=False))
        self.assertFalse(matches("s3:get*", "s3:GetObject", case_sensitive=True))

    def test_is_universal(self):
        self.assertTrue(is_universal("*"))
        self.assertFalse(is_universal("s3:*"))

    def test_regions_are_deduplicated_by_signature(self):
        # "*" and the universal witness share a signature, so they collapse.
        self.assertEqual(len(regions(["*"])), 1)

    def test_universal_region_is_flagged_exactly_once(self):
        got = regions(["*", "arn:aws:s3:::b/*"])
        universal = [r for r in got if r.universal]
        self.assertEqual(len(universal), 1)

    def test_bounded_wildcard_is_infinite_but_not_universal(self):
        # arn:aws:s3:::b/* covers unboundedly many keys, yet only one bucket.
        got = {r.witness: r for r in regions(["arn:aws:s3:::b/*"])}
        bounded = [r for r in got.values() if not r.universal]
        self.assertTrue(any(r.infinite for r in bounded))

    def test_empty_pattern_set_yields_no_regions(self):
        self.assertEqual(regions([]), [])

    def test_compile_pattern_is_anchored(self):
        rx = compile_pattern("s3:Get")
        self.assertIsNone(rx.fullmatch("xs3:Gety"))


class TestConditions(unittest.TestCase):
    def test_scoping_key_narrows_reach(self):
        self.assertTrue(is_scoping({"StringEquals": {"aws:PrincipalAccount": "1"}}))

    def test_transport_key_does_not_narrow_reach(self):
        self.assertFalse(is_scoping({"Bool": {"aws:SecureTransport": "true"}}))

    def test_mfa_does_not_narrow_reach(self):
        self.assertFalse(is_scoping({"Bool": {"aws:MultiFactorAuthPresent": "true"}}))

    def test_unknown_key_is_conservatively_non_scoping(self):
        self.assertFalse(is_scoping({"StringEquals": {"acme:Whatever": "x"}}))

    def test_multivalue_key_suffix_is_stripped(self):
        self.assertTrue(is_scoping({"StringEquals": {"aws:ResourceTag/env": "prod"}}))

    def test_set_operator_prefix_is_stripped(self):
        self.assertTrue(is_scoping(
            {"ForAnyValue:StringEquals": {"aws:PrincipalTag/team": "sec"}}
        ))

    def test_mixed_block_is_scoping(self):
        self.assertTrue(is_scoping({
            "Bool": {"aws:SecureTransport": "true"},
            "StringEquals": {"aws:SourceAccount": "1"},
        }))

    def test_absent_condition_is_not_scoping(self):
        self.assertFalse(is_scoping(None))
        self.assertEqual(describe(None), "none")

    def test_describe_labels_the_class(self):
        self.assertIn("non-scoping", describe({"Bool": {"aws:SecureTransport": "true"}}))
        self.assertIn("scoping", describe({"StringEquals": {"aws:SourceArn": "x"}}))


class TestPolicyParsing(unittest.TestCase):
    def test_scalar_and_list_elements_both_parse(self):
        doc = PolicyDocument.from_obj({"Statement": [
            {"Effect": "Allow", "Action": "s3:Get", "Resource": ["a", "b"]}
        ]})
        self.assertEqual(doc.statements[0].actions, ["s3:Get"])
        self.assertEqual(doc.statements[0].resources, ["a", "b"])

    def test_single_statement_object_is_wrapped(self):
        doc = PolicyDocument.from_obj({"Statement": {"Effect": "Allow", "Action": "*"}})
        self.assertEqual(len(doc.statements), 1)

    def test_principal_map_is_flattened(self):
        doc = PolicyDocument.from_obj({"Statement": [
            {"Effect": "Allow", "Action": "sts:AssumeRole",
             "Principal": {"AWS": ["arn:aws:iam::1:root"], "Service": "ec2.amazonaws.com"}}
        ]})
        self.assertCountEqual(
            doc.statements[0].principals,
            ["arn:aws:iam::1:root", "ec2.amazonaws.com"],
        )

    def test_json_string_input_parses(self):
        doc = PolicyDocument.from_json('{"Statement":[{"Effect":"Allow","Action":"*"}]}')
        self.assertTrue(doc.statements[0].is_allow)

    def test_non_object_input_is_rejected(self):
        with self.assertRaises(ValueError):
            PolicyDocument.from_obj([1, 2, 3])

    def test_has_wildcard_resource(self):
        wide = PolicyDocument.from_obj(
            {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
        narrow = PolicyDocument.from_obj(
            {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "arn:x"}]})
        self.assertTrue(wide.has_wildcard_resource())
        self.assertFalse(narrow.has_wildcard_resource())

    def test_deny_wildcard_resource_is_not_a_finding(self):
        doc = PolicyDocument.from_obj(
            {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})
        self.assertFalse(doc.has_wildcard_resource())


class TestPermissiveness(unittest.TestCase):
    @staticmethod
    def doc(*statements):
        return PolicyDocument.from_obj({"Statement": list(statements)})

    def test_explicit_deny_overrides_allow(self):
        d = self.doc(
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
            {"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"},
        )
        cell = Cell("s3:DeleteBucket", "x", "y", False)
        self.assertIs(evaluate(d, cell), Decision.DENY)

    def test_not_action_inverts_the_constraint(self):
        d = self.doc({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})
        self.assertIs(evaluate(d, Cell("s3:Get", "x", "y", False)), Decision.ALLOW)
        self.assertIs(evaluate(d, Cell("iam:Create", "x", "y", False)),
                      Decision.IMPLICIT_DENY)

    def test_scoping_condition_weakens_allow_to_conditional(self):
        d = self.doc({"Effect": "Allow", "Action": "*", "Resource": "*",
                      "Condition": {"StringEquals": {"aws:SourceAccount": "1"}}})
        self.assertIs(evaluate(d, Cell("a", "b", "c", False)), Decision.COND_ALLOW)

    def test_non_scoping_condition_earns_no_credit(self):
        d = self.doc({"Effect": "Allow", "Action": "*", "Resource": "*",
                      "Condition": {"Bool": {"aws:SecureTransport": "true"}}})
        self.assertIs(evaluate(d, Cell("a", "b", "c", False)), Decision.ALLOW)

    def test_conditional_deny_is_not_final(self):
        # A deny that only applies under a condition must not mask the allow.
        d = self.doc(
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
            {"Effect": "Deny", "Action": "*", "Resource": "*",
             "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
        )
        self.assertIs(evaluate(d, Cell("a", "b", "c", False)), Decision.ALLOW)

    def test_grid_is_built_from_the_union_of_both_policies(self):
        pre = self.doc({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})
        post = self.doc({"Effect": "Allow", "Action": "s3:Get", "Resource": "arn:x"})
        grid = build_grid(pre, post)
        # Both policies are measured over the same cells, so counts compare.
        self.assertGreater(len(grid), 1)
        self.assertEqual(len(grid), len(build_grid(post, pre)))

    def test_pure_restructuring_yields_zero_delta(self):
        pre = self.doc({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})
        post = self.doc(
            {"Sid": "renamed", "Effect": "Allow", "Action": "s3:*", "Resource": "*"})
        self.assertEqual(compare(pre, post).delta, 0)

    def test_bounding_the_resource_narrows(self):
        pre = self.doc({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})
        post = self.doc({"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::b/*"})
        report = compare(pre, post)
        self.assertTrue(report.narrowed)
        self.assertFalse(report.post_universal)

    def test_bounded_wildcard_is_not_reported_as_universal(self):
        pre = self.doc({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})
        post = self.doc(
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"})
        self.assertFalse(compare(pre, post).wildcard_preserved)

    def test_relocating_the_wildcard_preserves_universality(self):
        pre = self.doc({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})
        post = self.doc({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"})
        self.assertTrue(compare(pre, post).wildcard_preserved)


if __name__ == "__main__":
    unittest.main()
