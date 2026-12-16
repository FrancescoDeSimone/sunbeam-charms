=========================================
How-To Write and Use policy overrides
=========================================

Sunbeam charms let operators inject their own ``oslo.policy`` rules into a
service without giving up charm ownership of the base configuration. The
charm contract is uniform across the control plane API charms:

* one juju file resource, ``policy-override`` (filename ``override.yaml``)
* three actions, ``validate-policy-overrides``, ``apply-policy-overrides``
  and ``get-policy-overrides``
* one drop-in file rendered from the resource,
  ``/etc/<service>/policy.d/zz-policy-overrides.yaml``

Juju resources cannot be detached, so an attached *empty* file means "no
override": attaching an empty file clears the override on the next apply.

Operators normally drive the feature through
``sunbeam cluster policy set|show|clear|list``, which stores the content in
the cluster database (a resource cannot be downloaded back from a unit),
validates it on the unit and attaches it to the charm.  Attaching the
resource directly with ``juju attach-resource`` is supported too: the charm
validates the content in ``config-changed`` and keeps the previously applied
override when the new content does not validate, putting the unit into
blocked status with the validation error summary.

The charm side
~~~~~~~~~~~~~~

A charm derives its policy override spec from its own names.  It names the
``oslo.policy.policies`` entry point of its service:

.. code:: python

    class GlanceOperatorCharm(sunbeam_charm.OSBaseOperatorAPICharm):
        """Charm the Glance service."""

        service_name = "glance-api"
        policy_override_namespace = "glance"

With that, ``policy_override_spec`` is derived by
``ops_sunbeam.policy_overrides.spec_from_namespace`` from the namespace,
``service_user`` and ``service_group``: the drop-in is written to
``/etc/<namespace>/policy.d/zz-policy-overrides.yaml``.

The service reads it because its base configuration renders
``[oslo_policy] policy_dirs = /etc/<namespace>/policy.d``; oslo.policy
merges the files found there on top of the service's registered default
policies.  A charm without ``policy_override_namespace`` does not support
overrides at all: ``policy_override_spec`` is ``None``, no resource is
declared and no actions are wired.

``PolicyOverrideManager`` implements the contract.  ``wire_actions``
registers the three actions, ``extra_configs`` returns the drop-in file for
the pebble handler to render while the content validates, and
``wait_for_settled_resources`` keeps an apply from reading the resource
while juju is still replacing the attached file.

Validating
~~~~~~~~~~

Validation runs inside the workload container so that the installed
OpenStack packages are the reference:

* the candidate file must parse as a non-empty YAML mapping of rule name to
  check string, and oslo.policy must parse the checks;
* rule names are checked against the ``oslo.policy.policies`` entry point of
  the service; a name the service does not register is rejected unless the
  file itself defines it as a custom alias referenced by another rule;
* deprecated rules are reported as warnings.

``validate-policy-overrides`` returns ``valid``, ``errors``, ``warnings``,
``checks`` and ``details`` without touching the live service; the same
validation gates ``apply-policy-overrides`` and every later
``config-changed``.

``get-policy-overrides`` reports what is attached and what is applied:
whether the override is enabled, the container readiness, the content
checksums (``policy-checksum``, empty for an empty file), the applied
digest and the drop-in path with its presence in the container.  A checksum
change with an unchanged applied digest is the signal that the file on the
unit is not the one the charm last applied.
