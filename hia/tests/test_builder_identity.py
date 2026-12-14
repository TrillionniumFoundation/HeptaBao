"""Admission and linked source identities must bind the same ordered bytes."""
from hashlib import sha256
from pathlib import Path
import unittest
from hia.tools.build_cli import SOURCES, _check_policy_time_admission, _function, _require_source_identity


class BuildSourceIdentityTests(unittest.TestCase):
    def setUp(self):
        self.raw = {Path('/synthetic/command.hepta'): b'command-source\n',
                    Path('/synthetic/domain.hepta'): b'domain-source\n'}
        self.identities = [{'path': str(path), 'sha256': sha256(raw).hexdigest(), 'bytes': len(raw)}
                           for path, raw in self.raw.items()]

    def test_matching_ordered_captured_sources_are_admitted(self):
        _require_source_identity(self.raw, self.identities)

    def test_each_binding_dimension_is_required(self):
        for key, value in [('path', '/synthetic/different.hepta'), ('bytes', 0), ('sha256', '0'*64)]:
            changed = [dict(row) for row in self.identities]
            changed[0][key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                _require_source_identity(self.raw, changed)

    def test_missing_extra_and_reordered_inputs_are_refused(self):
        for changed in (self.identities[:1], self.identities + [self.identities[0]],
                        list(reversed(self.identities))):
            with self.assertRaises(ValueError):
                _require_source_identity(self.raw, changed)

    def test_distinct_captured_contents_require_distinct_bindings(self):
        changed = dict(self.raw)
        changed[next(iter(changed))] += b'\n'
        with self.assertRaises(ValueError):
            _require_source_identity(changed, self.identities)


class PolicyTimeAdapterIdentityTests(unittest.TestCase):
    def setUp(self):
        self.command = SOURCES[0].read_text()
        self.owner = SOURCES[5].read_text()

    def test_complete_wire_and_apply_adapters_bind_to_the_current_owner(self):
        _check_policy_time_admission(self.command, self.owner)

    def test_admission_routing_and_business_changes_in_adapter_are_rejected(self):
        cases = [('wire', 'compare.ge(v0,v1)', 'compare.eq(v0,v1)'),
                 ('apply', '{"function":"command_server_policy_time_wire"}',
                  '{"function":"server_policy_time_wire"}'),
                 ('apply', '{"value":253402300799}', '{"value":253402300798}')]
        for name, before, after in cases:
            function = _function(self.command, 'command_server_policy_time_' + name)
            self.assertIn(before, function)
            changed = self.command.replace(function, function.replace(before, after, 1), 1)
            with self.subTest(function=name, changed=before), self.assertRaises(ValueError):
                _check_policy_time_admission(changed, self.owner)

    def test_changed_owner_extent_or_business_body_requires_adapter_review(self):
        cases = [('wire', 'v1:usize = const() {"value":80}', 'v1:usize = const() {"value":81}'),
                 ('apply', 'v2:usize = const() {"value":32}', 'v2:usize = const() {"value":33}'),
                 ('apply', '{"value":253402300799}', '{"value":253402300798}')]
        for name, before, after in cases:
            function = _function(self.owner, 'server_policy_time_' + name)
            self.assertIn(before, function)
            changed = self.owner.replace(function, function.replace(before, after, 1), 1)
            with self.subTest(function=name, changed=before), self.assertRaises(ValueError):
                _check_policy_time_admission(self.command, changed)


if __name__ == '__main__':
    unittest.main()
