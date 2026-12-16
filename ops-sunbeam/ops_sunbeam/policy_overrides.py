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
"""Service policy overrides for sunbeam charms.

The overrides are supplied by the user as the juju file resource
``policy-override`` (filename ``override.yaml``), attached with
``juju attach-resource`` by ``sunbeam cluster policy``.  A missing resource
and an empty file both mean "no override".

Charms apply the content by writing it to a drop-in file under the
service's ``policy.d`` directory, which the service reads because its base
configuration renders ``[oslo_policy] policy_dirs`` pointing at it: charm
ownership of the base configuration file is preserved.  Before the content
is written it is validated inside the workload container by
:mod:`ops_sunbeam.policy_override_validator`, which uses the service's own
oslo.policy metadata as the source of truth.  Validation happens both in
the ``config-changed`` flow (content that does not validate is never
applied, and the previously applied drop-in stays in place) and on demand
through the ``validate-policy-overrides`` and ``apply-policy-overrides``
actions.
"""

import hashlib
import json
import logging
import os
import time
from dataclasses import (
    dataclass,
    field,
)
from pathlib import (
    Path,
)
from typing import (
    TYPE_CHECKING,
    Any,
)

import ops
import ops_sunbeam.core as sunbeam_core

if TYPE_CHECKING:
    from ops_sunbeam.charm import (
        OSBaseOperatorCharm,
    )

logger = logging.getLogger(__name__)

#: How long an apply waits for juju to finish writing the attached override
#: resource.  ``juju attach-resource`` replaces the unit and truncates the
#: resource file while the agent copies the new bytes in, so an action that
#: runs in that window reads the attached resource as empty.  Empty attached
#: resources are how a clear is requested, so the apply waits for the write
#: before it decides.
RESOURCE_SETTLE_TIMEOUT = 30.0

#: How often the resource is re-read while waiting for it to settle.
RESOURCE_SETTLE_INTERVAL = 2.0

VALIDATOR_SCRIPT = "policy_override_validator.py"
VALIDATOR_REMOTE_DIR = "/tmp/.sunbeam-policy-override"
VALIDATOR_REMOTE_PATH = f"{VALIDATOR_REMOTE_DIR}/{VALIDATOR_SCRIPT}"
CANDIDATE_POLICY_PATH = f"{VALIDATOR_REMOTE_DIR}/candidate.yaml"

#: Name of the juju file resource carrying the policy override.
DEFAULT_RESOURCE = "policy-override"

DROPIN_HEADER = (
    "# This file is managed by the sunbeam cluster policy commands.\n"
    "# Do not edit: changes to this file are overwritten.\n"
)
POLICY_DIRNAME = "policy.d"
POLICY_DROPIN_NAME = "zz-policy-overrides.yaml"


@dataclass(frozen=True)
class PolicyOverrideSpec:
    """Service specific details about where and how policy overrides apply."""

    #: File the policy override content is written to.  The service reads
    #: it because its base configuration renders ``[oslo_policy]
    #: policy_dirs`` pointing at the directory holding it.
    policy_dropin_path: str
    #: Name of the container holding the service.  When unset the container
    #: is detected from the pebble handlers rendering the service
    #: configuration.
    container: str | None = None
    #: ``oslo.policy.policies`` namespace of the service, used to check rule
    #: names against the rules the service registers.
    policy_namespace: str | None = None
    #: Ownership of the drop-in file.
    file_user: str | None = None
    file_group: str | None = None
    file_permissions: int = 0o644
    #: Name of the juju file resource carrying the policy override.
    resource: str = DEFAULT_RESOURCE
    #: Timeout in seconds for the validation run in the container.
    validation_timeout: int = 180

    def __post_init__(self) -> None:
        """Validate the spec."""
        if not self.policy_dropin_path:
            raise ValueError("PolicyOverrideSpec requires policy_dropin_path")

    @property
    def dropin_dir(self) -> str:
        """Directory the service reads the override drop-in from."""
        return os.path.dirname(self.policy_dropin_path)

    def container_config_file(self) -> sunbeam_core.ContainerConfigFile:
        """Drop-in policy file to write overrides to."""
        return sunbeam_core.ContainerConfigFile(
            self.policy_dropin_path,
            self.file_user,
            self.file_group,
            self.file_permissions,
        )


def spec_from_namespace(
    namespace: str,
    *,
    container: str | None = None,
    file_user: str | None = None,
    file_group: str | None = None,
    dropin_name: str = POLICY_DROPIN_NAME,
) -> PolicyOverrideSpec:
    """Spec implied by the charm naming conventions.

    The service configuration lives in ``/etc/<namespace>`` and the charm
    renders ``[oslo_policy] policy_dirs = /etc/<namespace>/policy.d``, so
    the override drop-in is written there.  oslo.policy merges the rules
    found in ``policy_dirs`` on top of the service's registered defaults.

    :param namespace: service name used for the configuration directory and
        the ``oslo.policy.policies`` entry point of the service.
    """
    return PolicyOverrideSpec(
        policy_dropin_path=f"/etc/{namespace}/{POLICY_DIRNAME}/{dropin_name}",
        container=container,
        policy_namespace=namespace,
        file_user=file_user,
        file_group=file_group,
    )


@dataclass
class ValidationResult:
    """Outcome of validating policy override content."""

    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checks: dict[str, str] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)
    raw: str = ""

    @classmethod
    def from_dict(
        cls, data: dict[str, Any], raw: str = ""
    ) -> "ValidationResult":
        """Build a result from the validator script output."""
        return cls(
            valid=bool(data.get("valid")),
            errors=[str(e) for e in data.get("errors", [])],
            warnings=[str(w) for w in data.get("warnings", [])],
            checks={
                str(k): str(v) for k, v in (data.get("checks") or {}).items()
            },
            details={
                k: v
                for k, v in data.items()
                if k not in ("valid", "errors", "warnings", "checks")
            },
            raw=raw,
        )

    @classmethod
    def from_validator_output(
        cls, output: str, stderr: str = ""
    ) -> "ValidationResult":
        """Build a result from the validator script stdout.

        :raises ValueError: if the output is not the validator JSON.
        """
        try:
            data = json.loads(output)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"validator did not report a result: {exc}: "
                f"{stderr.strip() or output.strip()}"
            ) from exc
        if not isinstance(data, dict) or "valid" not in data:
            raise ValueError(
                f"validator did not report a result: {output.strip()}"
            )
        return cls.from_dict(data, raw=output)

    @classmethod
    def failure(
        cls, message: str, check: str = "content"
    ) -> "ValidationResult":
        """Build a failed result without running the validator."""
        return cls(valid=False, errors=[message], checks={check: "failed"})

    def summary(self) -> str:
        """One line human readable summary."""
        if self.valid:
            if not self.checks:
                return "policy overrides are valid"
            return "policy overrides are valid: " + ", ".join(
                f"{name}={status}"
                for name, status in sorted(self.checks.items())
            )
        if self.errors:
            return self.errors[0]
        return "policy overrides are not valid"

    def to_action_results(self) -> dict[str, str]:
        """Render the result as action results."""
        return {
            "valid": "true" if self.valid else "false",
            "summary": self.summary(),
            "errors": json.dumps(self.errors),
            "warnings": json.dumps(self.warnings),
            "checks": json.dumps(self.checks, sort_keys=True),
            "details": json.dumps(self.details, sort_keys=True),
            "log": self.raw,
        }


class PolicyOverrideManager(ops.Object):
    """Validate and apply the service policy overrides."""

    _stored = ops.StoredState()

    def __init__(
        self,
        charm: "OSBaseOperatorCharm",
        spec: PolicyOverrideSpec,
    ) -> None:
        """Run constructor."""
        super().__init__(charm, key=f"policy-override-{spec.resource}")
        self.charm = charm
        self.spec = spec
        self._stored.set_default(applied_digest=None)
        self._validation_cache: tuple[str | None, ValidationResult] | None = (
            None
        )
        self._validator_pushed: set[str] = set()
        self._removal_requested = False

    def request_removal(self) -> None:
        """Allow an empty payload to clear the applied override.

        Only an explicit apply clears the override: ``juju
        attach-resource`` restarts the unit, juju replaces the resource
        file while the hooks run and a hook can therefore read an attached
        resource as empty.  A hook reading an empty attached resource is
        not the user clearing the override, so the drop-in of the payload
        that is still configured has to stay in place.  An apply that reads
        the resource as empty waits for juju to settle the attached file
        first (:meth:`wait_for_settled_resources`).
        """
        self._removal_requested = True

    # Resource content handling

    def resource_text(self, name: str | None = None) -> str | None:
        """Raw text of the attached override resource.

        A resource the charm does not declare, a missing resource and an
        empty file all mean "no override" and are never an error.
        """
        name = name or self.spec.resource
        if name not in (self.charm.meta.resources or {}):
            logger.debug("resource %s is not declared by the charm", name)
            return None
        try:
            path = self.charm.model.resources.fetch(name)
        except (ops.ModelError, RuntimeError):
            logger.debug("resource %s is not attached", name)
            return None
        text = path.read_text(encoding="utf-8")
        return text if text.strip() else None

    def resource_attached(self, name: str | None = None) -> bool:
        """Whether the override resource is attached and readable.

        Unlike :meth:`resource_text`, an attached *empty* resource counts as
        attached: an empty file is how a user clears an override.  A
        resource juju cannot read right now (it replaces the file while the
        unit restarts) says nothing about what the user wants applied.
        """
        name = name or self.spec.resource
        if name not in (self.charm.meta.resources or {}):
            return False
        try:
            self.charm.model.resources.fetch(name)
        except (ops.ModelError, RuntimeError):
            return False
        return True

    def resources_attached(self) -> bool:
        """Whether the declared override resource is attached and readable."""
        return self.resource_attached()

    def policy_text(self) -> str | None:
        """Content of the policy override resource."""
        return self.resource_text()

    def attached(self) -> bool:
        """Whether override content is attached."""
        return self.policy_text() is not None

    def digest(self) -> str:
        """Stable digest of the override content."""
        digest = hashlib.sha256()
        digest.update((self.policy_text() or "").encode())
        return digest.hexdigest()

    def policy_content(self) -> str | None:
        """Content of the drop-in policy file."""
        text = self.policy_text()
        if text is None:
            return None
        return DROPIN_HEADER + text

    def wait_for_settled_resources(self) -> None:
        """Wait for juju to finish writing the attached override resource.

        ``juju attach-resource`` replaces the unit and truncates the
        resource file while the agent copies the new bytes in, so an action
        that runs in that window reads the attached resource as empty.
        Empty attached resources are how a clear is requested, so an apply
        waits for the write to finish before it decides: content that shows
        up is validated as usual, and a resource that stays empty while it
        is attached is the user clearing the override.

        The wait only covers the ambiguous case, an attached resource that
        reads as empty.  Nothing attached, and content already readable,
        return at once.
        """
        if self.attached() or not self.resources_attached():
            return
        deadline = time.monotonic() + RESOURCE_SETTLE_TIMEOUT
        while time.monotonic() < deadline:
            time.sleep(RESOURCE_SETTLE_INTERVAL)
            if self.attached():
                logger.debug("override resource settled while waiting")
                return
        logger.debug(
            "override resource is attached and stays empty while waiting"
        )

    # Applying the overrides

    def ensure_directories(self, container: ops.Container) -> None:
        """Create the directory holding the override file."""
        parent = self.spec.dropin_dir
        if container.exists(parent):
            return
        logger.debug("creating %s", parent)
        container.make_dir(
            parent,
            user=self.spec.file_user or "root",
            group=self.spec.file_group or "root",
            make_parents=True,
        )

    def extra_configs(
        self,
        container: ops.Container | None = None,
    ) -> list[tuple[sunbeam_core.ContainerConfigFile, str | None]]:
        """Files to write for the overrides.

        Called from the pebble handler while it writes configuration files
        into the container.  ``None`` content means the file is removed.

        Only validated overrides are applied: content the service rejects
        is not written, and whatever was applied before stays in place
        until the resource is fixed or cleared.

        :param container: container the files are written to, defaulting to
            the service container detected from the spec.  The handlers of
            the other containers running the service pass their own
            container, so that every one of them gets the directory the
            override file is written to.
        """
        policy = self.policy_text()
        target = container if container is not None else self.container()
        if target is not None:
            self.ensure_directories(target)
        if policy is None:
            if not self.resources_attached():
                # Nothing is attached, or the resource is not readable
                # right now (juju replaces a resource file while the unit
                # restarts).  That is not a user clearing the override, so
                # whatever was applied stays in place and the drop-in of a
                # unit that never had an override simply does not exist.
                logger.debug(
                    "no override resource attached; keeping the applied "
                    "override"
                )
                return []
            if not self._removal_requested:
                # Attached, but empty: either the user attached an empty
                # file to clear the override, or juju is replacing the
                # resource file right now and the hook reads the half juju
                # has not written yet as empty.  Clearing is done
                # explicitly, by the apply action the CLI runs, so a hook
                # keeps what is applied.
                logger.debug(
                    "empty override resource without an apply; keeping the "
                    "applied override"
                )
                return []
            self._stored.applied_digest = None
            return self._removal_entries()
        if target is None:
            # Nothing can be written without a reachable container, and the
            # override must not be applied before it is validated.
            logger.debug("not applying policy overrides: container not ready")
            return []
        result = self.validation()
        if not result.valid:
            logger.error("not applying policy overrides: %s", result.summary())
            return []
        self._stored.applied_digest = self.digest()
        return self._content_entries()

    def _removal_entries(
        self,
    ) -> list[tuple[sunbeam_core.ContainerConfigFile, str | None]]:
        """Files to remove when no override is configured."""
        return [(self.spec.container_config_file(), None)]

    def _content_entries(
        self,
    ) -> list[tuple[sunbeam_core.ContainerConfigFile, str | None]]:
        """Files carrying the content of the validated override."""
        return [(self.spec.container_config_file(), self.policy_content())]

    # Validating the overrides

    def service_conf_dir(self) -> str:
        """Directory holding the service configuration the drop-in applies to."""
        return os.path.dirname(self.spec.dropin_dir)

    def container_names(self) -> list[str]:
        """Names of the containers holding the service.

        A service can run in several containers (nova-api, nova-scheduler,
        ...): every handler rendering the service configuration under the
        configuration directory gets the override file.  Charms that do not
        render the service configuration through a pebble handler name
        their container themselves
        (``OSBaseOperatorCharmK8S.container_names``).
        """
        if self.spec.container:
            return [self.spec.container]
        service_dir = self.service_conf_dir()
        names: list[str] = []
        handlers = getattr(self.charm, "pebble_handlers", [])
        for handler in handlers:
            paths = [config.path for config in handler.container_configs]
            if (
                any(
                    path == service_dir or path.startswith(service_dir + "/")
                    for path in paths
                )
                and handler.container_name not in names
            ):
                names.append(handler.container_name)
        if not names:
            fallback = getattr(self.charm, "container_names", None)
            if fallback:
                names = list(fallback() if callable(fallback) else fallback)
        return names

    def container_name(self) -> str | None:
        """Name of the container holding the service."""
        names = self.container_names()
        return names[0] if names else None

    def container(self) -> ops.Container | None:
        """Container holding the service, ready to run commands."""
        for name in self.container_names():
            container = self.charm.unit.get_container(name)
            if container.can_connect():
                return container
        return None

    def expected_paths(self) -> list[str]:
        """Paths the override occupies for the attached content."""
        return [self.spec.policy_dropin_path]

    def validation(self) -> ValidationResult:
        """Validation result for the attached override resource.

        The result is cached for the lifetime of the hook so that the
        validator runs at most once for given content, however many callers
        ask for it.
        """
        key = self.policy_text()
        if self._validation_cache is not None:
            cached_key, result = self._validation_cache
            if cached_key == key:
                return result
        result = self.validate()
        self._validation_cache = (key, result)
        return result

    def validate(self, policy: str | None = None) -> ValidationResult:
        """Validate override content inside the workload container.

        Without content the attached ``policy-override`` resource is
        validated.

        :param policy: policy override content, defaulting to the attached
            ``policy-override`` resource.
        """
        if policy is None:
            policy = self.policy_text()
        if policy is None:
            return ValidationResult(
                valid=True,
                warnings=["no policy overrides are configured"],
                checks={"overrides": "not configured"},
            )

        container = self.container()
        if container is None:
            name = self.container_name()
            if name is None:
                return ValidationResult.failure(
                    "cannot determine the container holding the service",
                    check="container",
                )
            return ValidationResult.failure(
                f"container {name} is not ready to validate the overrides",
                check="container",
            )

        return self._run_validator(container, policy)

    def validate_content(self, content: str) -> ValidationResult:
        """Validate raw file text as a policy override file."""
        return self.validate(policy=content)

    def _run_validator(
        self,
        container: ops.Container,
        policy: str,
    ) -> ValidationResult:
        """Run the validator script on the content inside the container."""
        try:
            self._push_validator(container)
            cmd = self._validator_command(policy, container)
        except (ops.pebble.PathError, OSError) as exc:
            return ValidationResult.failure(
                f"cannot prepare the validation run: {exc}",
                check="container",
            )
        logger.info("validating policy overrides with %s", cmd)
        try:
            process = container.exec(
                cmd, encoding="utf-8", timeout=self.spec.validation_timeout
            )
            out, err = process.wait_output()
            stdout, stderr = out or "", err or ""
        except ops.pebble.ExecError as exc:
            stdout = exc.stdout or ""
            stderr = exc.stderr or ""
        except (
            ops.pebble.ChangeError,
            ops.pebble.ConnectionError,
            TimeoutError,
            OSError,
        ) as exc:
            return ValidationResult.failure(
                f"the validation run failed: {exc}", check="container"
            )
        except Exception as exc:  # noqa: BLE001
            # Anything else is still reported as a failed validation run
            # rather than failing the action with a traceback.
            logger.debug("validation run failed", exc_info=True)
            return ValidationResult.failure(
                f"the validation run failed: {exc!r}", check="container"
            )
        try:
            return ValidationResult.from_validator_output(stdout, stderr)
        except ValueError as exc:
            return ValidationResult.failure(str(exc), check="container")

    def _push_validator(self, container: ops.Container) -> None:
        """Copy the validator script into the container once per hook."""
        name = getattr(container, "name", "")
        if name and name in self._validator_pushed:
            return
        source = Path(__file__).with_name(VALIDATOR_SCRIPT)
        container.push(
            VALIDATOR_REMOTE_PATH,
            source.read_bytes(),
            make_dirs=True,
            permissions=0o644,
        )
        if name:
            self._validator_pushed.add(name)

    def _push(
        self,
        container: ops.Container,
        path: str,
        content: str | None,
    ) -> None:
        """Write a candidate file into the container, or remove it."""
        if content is None:
            if container.exists(path):
                container.remove_path(path)
            return
        container.push(
            path,
            content,
            make_dirs=True,
            permissions=0o644,
        )

    def _validator_command(
        self,
        policy: str,
        container: ops.Container,
    ) -> list[str]:
        """Command running the validator on the content."""
        cmd = ["python3", VALIDATOR_REMOTE_PATH]
        self._push(container, CANDIDATE_POLICY_PATH, policy)
        cmd += ["--policy", CANDIDATE_POLICY_PATH]
        if self.spec.policy_namespace:
            cmd += ["--policy-namespace", self.spec.policy_namespace]
        return cmd

    # Reporting

    def reconcile(self) -> dict[str, Any]:
        """Report what is attached and what is applied."""
        policy = self.policy_text()
        attached = policy is not None
        info: dict[str, Any] = {
            "resource": self.spec.resource,
            "enabled": attached,
            "applied": False,
            "override_digest": self.digest() if attached else "",
            "applied_digest": self._stored.applied_digest or "",
            "policy_checksum": (
                hashlib.sha256(policy.encode()).hexdigest()
                if policy is not None
                else ""
            ),
            "files": {},
        }
        container = self.container()
        if container is None:
            info["container_ready"] = False
            return info
        info["container_ready"] = True
        for path in self.expected_paths():
            info["files"][path] = container.exists(path)
        if attached:
            info["applied"] = self._stored.applied_digest == info[
                "override_digest"
            ] and all(
                info["files"].get(p, False) for p in self.expected_paths()
            )
        return info

    def handle_validate_action(self, event: ops.ActionEvent) -> None:
        """Run the validate-policy-overrides action.

        The action accepts a ``content`` parameter holding the raw text of
        a policy file to validate, so the CLI can validate before attaching
        it.  Without it the attached resource is validated.
        """
        content = str(event.params.get("content") or "")
        if content.strip():
            result = self.validate_content(content)
        else:
            result = self.validation()
        event.set_results(result.to_action_results())
        if not result.valid:
            event.fail(result.summary())

    def handle_apply_action(self, event: ops.ActionEvent) -> None:
        """Run the apply-policy-overrides action.

        Validates the attached resource and applies it through the same
        configuration path the ``config-changed`` flow uses, so the drop-in
        file is written now.  Content that does not validate is never
        applied: the previous override stays in place, the unit blocks and
        the errors are reported through the action results.  The action is
        idempotent with a ``config-changed`` that already applied the same
        content.  The action waits for juju to finish writing the attached
        resource before it reads it, so a resource that is still being
        replaced is not taken for a clear.
        """
        self.wait_for_settled_resources()
        result = self.validation()
        # An explicit apply is what clears the override when the attached
        # resource is empty; hooks alone never remove the drop-in.
        self.request_removal()
        self.charm.configure_charm(event)
        event.set_results(result.to_action_results())
        if not result.valid:
            event.fail(result.summary())
        elif not getattr(self.charm, "_configure_charm_completed", True):
            event.fail("Failed to apply the overrides, check logs for details")

    def handle_get_action(self, event: ops.ActionEvent) -> None:
        """Run the get-policy-overrides action.

        Reports the override content in effect on this unit and the file it
        is written to.
        """
        info = self.reconcile()
        applied = [path for path, present in info["files"].items() if present]
        results = {
            "policy": self.policy_text() or "",
            "applied": json.dumps(applied),
            "resource": str(info["resource"]),
            "enabled": str(info["enabled"]).lower(),
            "applied-digest": str(info["applied_digest"]),
            "override-digest": str(info["override_digest"]),
            "policy-checksum": str(info["policy_checksum"]),
            "container-ready": str(info.get("container_ready", False)).lower(),
            "files": json.dumps(info["files"], sort_keys=True),
        }
        event.set_results(results)

    def wire_actions(self) -> None:
        """Observe the override actions when the charm declares them."""
        actions = self.charm.meta.actions or {}
        if "validate-policy-overrides" in actions:
            self.charm.framework.observe(
                self.charm.on["validate-policy-overrides"].action,
                self.handle_validate_action,
            )
        if "apply-policy-overrides" in actions:
            self.charm.framework.observe(
                self.charm.on["apply-policy-overrides"].action,
                self.handle_apply_action,
            )
        if "get-policy-overrides" in actions:
            self.charm.framework.observe(
                self.charm.on["get-policy-overrides"].action,
                self.handle_get_action,
            )
