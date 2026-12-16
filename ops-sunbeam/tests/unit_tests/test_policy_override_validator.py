# Copyright 2026 Canonical Ltd.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Tests for ops_sunbeam.policy_override_validator."""

import json
import logging
import sys
import types

import ops_sunbeam.policy_override_validator as validator
import pytest

logger = logging.getLogger(__name__)


class TestRuleIsDeprecated:
    """Detection of the deprecation markers oslo.policy uses."""

    def test_deprecated_for_removal(self):
        """``deprecated_for_removal`` marks a rule as deprecated."""
        rule = types.SimpleNamespace(deprecated_for_removal=True)

        assert validator._rule_is_deprecated(rule) is True

    def test_deprecated_since(self):
        """``deprecated_since`` marks a rule as deprecated."""
        rule = types.SimpleNamespace(deprecated_since="2024.1")

        assert validator._rule_is_deprecated(rule) is True

    def test_deprecated_rule(self):
        """``deprecated_rule`` marks a rule as deprecated."""
        rule = types.SimpleNamespace(deprecated_rule="other:rule")

        assert validator._rule_is_deprecated(rule) is True

    def test_current_rule_is_not_deprecated(self):
        """A rule without any marker is current."""
        rule = types.SimpleNamespace(name="create_subnet")

        assert validator._rule_is_deprecated(rule) is False


class TestLoadPolicyFile:
    """Tests for reading a candidate policy file."""

    def test_valid_mapping(self, tmp_path):
        """A YAML mapping of rule to check is read into a rule mapping."""
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text(
            "get_image: role:admin\nget_all: rule:get_image\n"
        )
        result = {"syntax_errors": []}

        rules = validator._load_policy_file(str(policy_file), result)

        assert rules == {
            "get_image": "role:admin",
            "get_all": "rule:get_image",
        }
        assert result["syntax_errors"] == []

    def test_list_of_checks(self, tmp_path):
        """A rule can be a list of checks."""
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("get_image:\n  - role:admin\n")
        result = {"syntax_errors": []}

        rules = validator._load_policy_file(str(policy_file), result)

        assert rules == {"get_image": ["role:admin"]}

    def test_not_a_mapping(self, tmp_path):
        """A file that is not a mapping is a syntax error."""
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("- role:admin\n")
        result = {"syntax_errors": []}

        rules = validator._load_policy_file(str(policy_file), result)

        assert rules is None
        assert "must be a mapping" in result["syntax_errors"][0]

    def test_empty_mapping(self, tmp_path):
        """A file without any rule is a syntax error."""
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("{}\n")
        result = {"syntax_errors": []}

        rules = validator._load_policy_file(str(policy_file), result)

        assert rules is None
        assert "does not contain any rule" in result["syntax_errors"][0]

    def test_comment_only_file(self, tmp_path):
        """A file that holds no mapping is a syntax error."""
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("# only a comment\n")
        result = {"syntax_errors": []}

        rules = validator._load_policy_file(str(policy_file), result)

        assert rules is None
        assert "must be a mapping" in result["syntax_errors"][0]

    def test_invalid_rule_value(self, tmp_path):
        """A rule that is not a string or a list of strings is an error."""
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("get_image:\n  nested: mapping\n")
        result = {"syntax_errors": []}

        rules = validator._load_policy_file(str(policy_file), result)

        assert rules == {"get_image": {"nested": "mapping"}}
        assert "must be a string or a list of strings" in (
            result["syntax_errors"][0]
        )

    def test_invalid_yaml(self, tmp_path):
        """A file that does not parse as YAML is a syntax error."""
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("get_image: [unclosed\n")
        result = {"syntax_errors": []}

        rules = validator._load_policy_file(str(policy_file), result)

        assert rules is None
        assert "not valid YAML" in result["syntax_errors"][0]


class TestReferencedRules:
    """Rule names referenced as ``rule:<name>`` inside a policy file."""

    def test_references_are_collected(self):
        """Aliases referenced with the rule: prefix are reported."""
        rules = {
            "get_all": "rule:get_image",
            "admin": ["rule:is_admin", "role:member"],
        }

        assert validator._referenced_policy_rules(rules) == {
            "get_image",
            "is_admin",
        }

    def test_negated_and_parenthesised_references(self):
        """Negation and parentheses do not hide a reference."""
        rules = {"get_all": "(rule:get_image) or not rule:is_admin"}

        assert validator._referenced_policy_rules(rules) == {
            "get_image",
            "is_admin",
        }

    def test_no_references(self):
        """Plain role checks reference no rule."""
        assert (
            validator._referenced_policy_rules({"get_image": "role:admin"})
            == set()
        )


def install_fake_stevedore(monkeypatch, namespaces):
    """Install a faithful ``stevedore.named`` double.

    ``plugin`` is the loaded entry point callable and ``obj`` holds its
    result only when the manager is asked to invoke the entry point on
    load, exactly like stevedore behaves.
    """

    class _Extension:
        def __init__(self, name, plugin, invoked):
            self.name = name
            self.plugin = plugin
            self.obj = plugin() if invoked else None

    class _Manager(list):
        def __init__(
            self, namespace, names=None, invoke_on_load=False, **kwargs
        ):
            super().__init__(
                _Extension(name, namespaces[name], invoke_on_load)
                for name in names or []
            )

    named = types.ModuleType("stevedore.named")
    named.NamedExtensionManager = _Manager
    package = types.ModuleType("stevedore")
    package.named = named
    # oslo.policy loads its check extensions through
    # ``stevedore.ExtensionManager`` while parsing rules; the double yields
    # no extension checks so parsing falls back to the built-in checks.
    package.ExtensionManager = _Manager
    monkeypatch.setitem(sys.modules, "stevedore", package)
    monkeypatch.setitem(sys.modules, "stevedore.named", named)


class TestKnownPolicyRules:
    """Collection of the rules a service registers."""

    def test_without_a_namespace(self):
        """No namespace means no known rules."""
        result = {"warnings": []}

        known, deprecated = validator._known_policy_rules(None, result)

        assert known == set()
        assert deprecated == set()
        assert result["warnings"] == []

    def test_rules_are_collected_through_the_plugin(self, monkeypatch):
        """Rule names come from the namespace plugin."""
        install_fake_stevedore(
            monkeypatch,
            {
                "glance": lambda: [
                    types.SimpleNamespace(name="get_image"),
                    types.SimpleNamespace(
                        name="old_rule", deprecated_for_removal=True
                    ),
                ]
            },
        )
        result = {"warnings": []}

        known, deprecated = validator._known_policy_rules("glance", result)

        assert known == {"get_image", "old_rule"}
        assert deprecated == {"old_rule"}

    def test_unavailable_namespace_warns(self, monkeypatch):
        """A namespace that cannot be loaded is reported as a warning."""

        class _Manager:
            def __init__(self, *args, **kwargs):
                raise RuntimeError("boom")

        named = types.ModuleType("stevedore.named")
        named.NamedExtensionManager = _Manager
        package = types.ModuleType("stevedore")
        package.named = named
        monkeypatch.setitem(sys.modules, "stevedore", package)
        monkeypatch.setitem(sys.modules, "stevedore.named", named)
        result = {"warnings": []}

        known, deprecated = validator._known_policy_rules("glance", result)

        assert known == set()
        assert deprecated == set()
        assert "glance" in result["warnings"][0]


class TestCheckPolicy:
    """The full validation of a candidate policy file."""

    def test_without_a_path_is_skipped(self):
        """Nothing to validate reports a skipped check."""
        result = validator.check_policy(None, "glance")

        assert result["status"] == validator.CHECK_SKIPPED

    def test_valid_rules(self, monkeypatch, tmp_path):
        """Rules registered by the service pass validation."""
        install_fake_stevedore(
            monkeypatch,
            {"glance": lambda: [types.SimpleNamespace(name="get_image")]},
        )
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("get_image: role:admin\n")

        result = validator.check_policy(str(policy_file), "glance")

        assert result["status"] == validator.CHECK_OK
        assert result["unknown_rules"] == []
        assert result["syntax_errors"] == []

    def test_unknown_rules_fail(self, monkeypatch, tmp_path):
        """A rule the service does not register is rejected."""
        install_fake_stevedore(
            monkeypatch,
            {"glance": lambda: [types.SimpleNamespace(name="get_image")]},
        )
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("not_a_real_rule: role:admin\n")

        result = validator.check_policy(str(policy_file), "glance")

        assert result["status"] == validator.CHECK_FAILED
        assert result["unknown_rules"] == ["not_a_real_rule"]
        assert "unknown policy rules: not_a_real_rule" in (
            result["syntax_errors"][0]
        )

    def test_custom_alias_referenced_by_known_rule_passes(
        self, monkeypatch, tmp_path
    ):
        """A custom rule alias referenced via rule:<alias> is accepted."""
        install_fake_stevedore(
            monkeypatch,
            {"glance": lambda: [types.SimpleNamespace(name="get_image")]},
        )
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text(
            'is_image_admin: "role:admin"\n'
            'get_image: "rule:is_image_admin"\n'
        )

        result = validator.check_policy(str(policy_file), "glance")

        assert result["unknown_rules"] == []
        assert result["status"] == validator.CHECK_OK

    def test_deprecated_rules_warn(self, monkeypatch, tmp_path):
        """Deprecated rules are applied but reported to the operator."""
        install_fake_stevedore(
            monkeypatch,
            {
                "glance": lambda: [
                    types.SimpleNamespace(
                        name="get_image", deprecated_since="2024.1"
                    )
                ]
            },
        )
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("get_image: role:admin\n")

        result = validator.check_policy(str(policy_file), "glance")

        assert result["status"] == validator.CHECK_OK
        assert result["deprecated_rules"] == ["get_image"]
        assert result["warnings"] == ["policy rule get_image is deprecated"]

    def test_neutron_rule_names_resolve(self, monkeypatch, tmp_path):
        """Neutron rule names (down to attribute specific rules) resolve."""
        install_fake_stevedore(
            monkeypatch,
            {
                "neutron": lambda: [
                    types.SimpleNamespace(name="create_subnet"),
                    types.SimpleNamespace(name="create_port:fixed_ips"),
                ]
            },
        )
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text(
            'create_subnet: "role:admin"\n'
            "create_port:fixed_ips: field:networks:shared=True or "
            "project_id:%(network:project_id)s\n"
        )

        result = validator.check_policy(str(policy_file), "neutron")

        assert result["unknown_rules"] == []
        assert result["status"] == validator.CHECK_OK

    def test_neutron_check_kinds_parse_with_oslo(self, tmp_path):
        """Neutron's field:/project_id: forms are valid oslo policy syntax.

        Runs wherever ``oslo.policy`` is installed, which is the case in the
        workload container the validator runs in; the bare ops-sunbeam test
        environment deliberately does not install service libraries.
        """
        pytest.importorskip("oslo_policy")
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text(
            "create_port:fixed_ips: field:networks:shared=True or "
            "project_id:%(network:project_id)s\n"
        )

        result = validator.check_policy(str(policy_file), None)

        assert result["syntax_errors"] == []
        assert result["rules"] == 1


class TestMain:
    """Tests for the command line interface."""

    def test_nothing_to_validate(self, capsys):
        """Running without a candidate is an error."""
        assert validator.main([]) == 1
        assert json.loads(capsys.readouterr().out) == {
            "valid": False,
            "errors": ["nothing to validate"],
        }

    def test_valid_file_without_service_metadata(self, tmp_path, capsys):
        """Checks that do not need the service metadata still run."""
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("get_image: role:admin\n")

        assert validator.main(["--policy", str(policy_file)]) == 0
        result = json.loads(capsys.readouterr().out)
        assert result["valid"] is True
        assert result["errors"] == []
        assert result["checks"]["policy"] == validator.CHECK_OK

    def test_invalid_yaml_fails(self, tmp_path, capsys):
        """A file that does not parse is reported and fails the run."""
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("get_image: [unclosed\n")

        assert validator.main(["--policy", str(policy_file)]) == 1
        result = json.loads(capsys.readouterr().out)
        assert result["valid"] is False
        assert "not valid YAML" in result["errors"][0]

    def test_unknown_rules_fail_with_namespace(
        self, monkeypatch, tmp_path, capsys
    ):
        """A rule the service does not register fails the run."""
        install_fake_stevedore(
            monkeypatch,
            {"glance": lambda: [types.SimpleNamespace(name="get_image")]},
        )
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("not_a_real_rule: role:admin\n")

        assert (
            validator.main(
                [
                    "--policy",
                    str(policy_file),
                    "--policy-namespace",
                    "glance",
                ]
            )
            == 1
        )
        result = json.loads(capsys.readouterr().out)
        assert result["valid"] is False
        assert result["checks"]["policy"] == validator.CHECK_FAILED
