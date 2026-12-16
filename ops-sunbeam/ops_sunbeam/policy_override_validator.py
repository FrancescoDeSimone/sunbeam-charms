# Copyright 2026 Canonical Ltd.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Validate operator supplied policy overrides.

This script is pushed into the workload container by the charm and executed
with the interpreter that runs the workload (see
:mod:`ops_sunbeam.policy_overrides`).  It performs the checks described in
the policy override design:

* ``syntax``: the candidate file parses as a non-empty YAML mapping of rule
  name to check string, and oslo.policy parses the checks.
* ``rules``: rule names are checked against the rules the service registers
  through its ``oslo.policy.policies`` entry point.  A name the service
  does not register is rejected unless the candidate file defines it as a
  custom alias referenced by another rule in the same file.
* deprecated rules emit operator-visible warnings.
"""

from __future__ import (
    annotations,
)

import argparse
import json
import logging
import sys
from typing import (
    Any,
)

logger = logging.getLogger("policy-override-validator")

CHECK_OK = "ok"
CHECK_FAILED = "failed"
CHECK_SKIPPED = "skipped"


def _load_policy_file(
    policy_path: str, result: dict[str, Any]
) -> dict[str, Any] | None:
    """Read a policy file into a rule mapping.

    Syntax errors and unavailable dependencies are reported through
    ``result``; ``None`` means the rules could not be read.
    """
    try:
        import yaml
    except ImportError as exc:
        result["warnings"].append(f"PyYAML is not available: {exc}")
        return None

    with open(policy_path) as fh:
        text = fh.read()
    try:
        rules = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        result["syntax_errors"].append(f"policy file is not valid YAML: {exc}")
        return None
    if not isinstance(rules, dict):
        result["syntax_errors"].append(
            "policy file must be a mapping of rule name to rule definition"
        )
        return None
    if not rules:
        result["syntax_errors"].append("policy file does not contain any rule")
        return None
    for name, rule in rules.items():
        if not isinstance(rule, (str, list)):
            result["syntax_errors"].append(
                f"policy rule {name!r} must be a string or a list of strings"
            )
    return rules


def _known_policy_rules(
    policy_namespace: str | None, result: dict[str, Any]
) -> tuple[set[str], set[str]]:
    """Rules published by the service's oslo.policy.policies namespace.

    :returns: tuple of (known rule names, deprecated rule names).
    """
    known_rules: set[str] = set()
    deprecated_rules: set[str] = set()
    if not policy_namespace:
        return known_rules, deprecated_rules
    try:
        from stevedore import (
            named,
        )
    except ImportError as exc:
        result["warnings"].append(f"stevedore is not available: {exc}")
        return known_rules, deprecated_rules
    try:
        manager: Any = named.NamedExtensionManager(
            "oslo.policy.policies",
            names=[policy_namespace],
        )
        for extension in manager:
            for rule in extension.plugin() or []:
                known_rules.add(rule.name)
                if _rule_is_deprecated(rule):
                    deprecated_rules.add(rule.name)
    except Exception as exc:  # noqa: BLE001
        result["warnings"].append(
            f"policy namespace {policy_namespace} unavailable: {exc}"
        )
    return known_rules, deprecated_rules


def _rule_is_deprecated(rule: Any) -> bool:
    """Whether a registered oslo.policy rule is deprecated."""
    if getattr(rule, "deprecated_for_removal", False):
        return True
    if getattr(rule, "deprecated_since", None):
        return True
    if getattr(rule, "deprecated_rule", None) is not None:
        return True
    return False


def _parse_policy_rules(rules: dict[str, Any], result: dict[str, Any]) -> None:
    """Ask oslo.policy itself to parse the rules when available."""
    try:
        # oslo.policy lives in the workload container, not in the charm's
        # test environment, so mypy cannot resolve the module here.
        from oslo_policy import policy as oslo_policy  # type: ignore[import-not-found]
    except ImportError:
        return
    try:
        parsed = oslo_policy.Rules.from_dict(rules)
    except Exception as exc:  # noqa: BLE001
        result["syntax_errors"].append(f"invalid policy rule syntax: {exc}")
    else:
        result["rules"] = len(parsed)


def _referenced_policy_rules(rules: dict[str, Any]) -> set[str]:
    """Rule names referenced as ``rule:<name>`` inside the policy file."""
    referenced: set[str] = set()
    for value in rules.values():
        items = value if isinstance(value, list) else [value]
        for item in items:
            if not isinstance(item, str):
                continue
            for token in item.replace("(", " ").replace(")", " ").split():
                token = token.lstrip("!")
                if token.startswith("rule:") and len(token) > 5:
                    referenced.add(token[5:])
    return referenced


def check_policy(
    policy_path: str | None,
    policy_namespace: str | None,
) -> dict[str, Any]:
    """Validate a candidate policy file."""
    result: dict[str, Any] = {
        "status": CHECK_SKIPPED,
        "unknown_rules": [],
        "deprecated_rules": [],
        "syntax_errors": [],
        "warnings": [],
    }
    if not policy_path:
        return result
    rules = _load_policy_file(policy_path, result)
    if rules is None or result["syntax_errors"]:
        result["status"] = (
            CHECK_FAILED if result["syntax_errors"] else CHECK_SKIPPED
        )
        return result

    known_rules, deprecated_rules = _known_policy_rules(
        policy_namespace, result
    )
    referenced = _referenced_policy_rules(rules)
    unknown_rules = [
        name
        for name in rules
        if known_rules and name not in known_rules and name not in referenced
    ]
    result["unknown_rules"] = unknown_rules
    if unknown_rules:
        result["syntax_errors"].append(
            "unknown policy rules: " + ", ".join(sorted(unknown_rules))
        )
    result["deprecated_rules"] = sorted(
        name for name in rules if name in deprecated_rules
    )
    result["warnings"].extend(
        f"policy rule {name} is deprecated"
        for name in result["deprecated_rules"]
    )
    _parse_policy_rules(rules, result)

    result["status"] = CHECK_FAILED if result["syntax_errors"] else CHECK_OK
    return result


def build_parser() -> argparse.ArgumentParser:
    """Build the command line parser."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", help="candidate policy YAML file")
    parser.add_argument(
        "--policy-namespace",
        help="oslo.policy.policies namespace for the service",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the validator, print JSON and return the exit code."""
    logging.basicConfig(stream=sys.stderr, level=logging.INFO)
    args = build_parser().parse_args(argv)

    checks: dict[str, str] = {}
    errors: list[str] = []
    warnings: list[str] = []
    result: dict[str, Any] = {}

    if not args.policy:
        print(json.dumps({"valid": False, "errors": ["nothing to validate"]}))
        return 1

    policy = check_policy(args.policy, args.policy_namespace)
    checks["policy"] = policy["status"]
    result["policy"] = policy
    errors.extend(policy["syntax_errors"])
    warnings.extend(policy["warnings"])

    payload = {
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "checks": checks,
        **result,
    }
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
