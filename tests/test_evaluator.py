from ztlens.evaluator import Gate, Outcome, PrincipalContext, evaluate
from ztlens.policy import Policy, action_matches, resource_matches


def pol(*statements, name="p"):
    return Policy.from_document({"Version": "2012-10-17", "Statement": list(statements)},
                                name=name, source=name)


ALLOW_ALL = {"Effect": "Allow", "Action": "*", "Resource": "*"}


def test_wildcards_are_case_insensitive_for_actions_only():
    assert action_matches("s3:Get*", "S3:GetObject")
    assert not action_matches("s3:Get*", "s3:PutObject")
    assert resource_matches("arn:aws:s3:::b/*", "arn:aws:s3:::b/key")
    assert not resource_matches("arn:aws:s3:::B/*", "arn:aws:s3:::b/key")
    assert resource_matches("arn:aws:s3:::home/${aws:username}/*", "arn:aws:s3:::home/x/y")


def test_identity_allow_without_guardrails():
    ctx = PrincipalContext("r", [pol({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"})])
    assert evaluate(ctx, "s3:GetObject").outcome == Outcome.ALLOW
    assert evaluate(ctx, "s3:PutObject").outcome == Outcome.IMPLICIT_DENY


def test_explicit_deny_beats_allow():
    ctx = PrincipalContext("r", [pol(ALLOW_ALL, {"Effect": "Deny", "Action": "iam:*", "Resource": "*"})])
    d = evaluate(ctx, "iam:CreateUser")
    assert d.outcome == Outcome.EXPLICIT_DENY


def test_every_scp_layer_must_allow():
    root = Gate("root", [pol(ALLOW_ALL)])
    ou = Gate("ou", [pol({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})])
    ctx = PrincipalContext("r", [pol(ALLOW_ALL)], scp_layers=[root, ou])
    assert evaluate(ctx, "s3:GetObject").outcome == Outcome.ALLOW
    d = evaluate(ctx, "ec2:RunInstances")
    assert d.outcome == Outcome.IMPLICIT_DENY
    assert d.blocking_gate == "SCP layer 'ou'"


def test_permissions_boundary_limits_identity():
    ctx = PrincipalContext("r", [pol(ALLOW_ALL)],
                           boundary=pol({"Effect": "Allow", "Action": "logs:*", "Resource": "*"}))
    assert evaluate(ctx, "logs:PutLogEvents").outcome == Outcome.ALLOW
    assert evaluate(ctx, "s3:GetObject").blocking_gate == "permissions boundary"


def test_condition_makes_result_conditional():
    ctx = PrincipalContext("r", [pol({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
                                      "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}})])
    assert evaluate(ctx, "s3:GetObject").outcome == Outcome.CONDITIONAL


def test_conditional_deny_is_not_definite():
    ctx = PrincipalContext("r", [pol(ALLOW_ALL, {"Effect": "Deny", "Action": "*", "Resource": "*",
                                                 "Condition": {"StringNotEquals": {"aws:RequestedRegion": "us-east-1"}}})])
    assert evaluate(ctx, "s3:GetObject").outcome == Outcome.CONDITIONAL


def test_resource_scoped_deny_does_not_block_any_resource_question():
    ctx = PrincipalContext("r", [pol(ALLOW_ALL, {"Effect": "Deny", "Action": "s3:*",
                                                 "Resource": "arn:aws:s3:::secret/*"})])
    assert evaluate(ctx, "s3:GetObject").outcome == Outcome.CONDITIONAL
    assert evaluate(ctx, "s3:GetObject", "arn:aws:s3:::secret/k").outcome == Outcome.EXPLICIT_DENY
    assert evaluate(ctx, "s3:GetObject", "arn:aws:s3:::public/k").outcome == Outcome.ALLOW


def test_not_action_allow():
    ctx = PrincipalContext("r", [pol({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})])
    assert evaluate(ctx, "s3:GetObject").outcome == Outcome.ALLOW
    assert evaluate(ctx, "iam:PassRole").outcome == Outcome.IMPLICIT_DENY


def test_url_encoded_document():
    p = Policy.from_document("%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22s3%3A%2A%22%2C%22Resource%22%3A%22%2A%22%7D%5D%7D")
    assert p.statements[0].actions == ("s3:*",)
