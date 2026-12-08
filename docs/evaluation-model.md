# Evaluation model

ztlens follows the public "Policy evaluation logic" page of the AWS IAM User Guide for requests
within a single account.

1. Collect every statement that applies: identity (inline, attached, via groups), permissions
   boundary, session policies, each SCP layer, each RCP layer.
2. If any Deny statement matches the action and covers the resource without a Condition, the result
   is `explicit_deny`.
3. Each gate must contain a matching Allow, in this order: every SCP layer, every RCP layer, the
   permissions boundary, session policies, identity policies. The first gate without one gives
   `implicit_deny` and is reported as the blocking gate.
4. If an Allow that was needed, or a Deny that might apply, carries a Condition or is scoped to
   specific resources, the result is `conditional` instead of `allow`.

Matching: action names are case-insensitive with `*` and `?` wildcards; ARNs are case-sensitive;
policy variables such as `${aws:username}` match any value.

Not yet modelled: resource-based policy grants, cross-account access, condition-key evaluation,
service-linked role exemptions from SCPs.
