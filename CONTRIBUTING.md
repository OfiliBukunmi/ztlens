# Contributing

1. `pip install -e .[dev]` then `pytest`.
2. New checks live in `src/ztlens/rules.py`. Each rule needs an id, NIST SP 800-207 tenet
   mapping, NIST SP 800-53 control mapping, remediation text and a fixture-based test.
3. Base evaluation behaviour only on public AWS documentation and cite the page in the PR.
4. Use synthetic account ids (111122223333, 444455556666) in fixtures. Never commit real data.
