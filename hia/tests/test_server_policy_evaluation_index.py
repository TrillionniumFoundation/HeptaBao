"""Regression checks for the once-per-request private identity offset index.

The existing simultaneous maximum-boundary test remains unchanged. These
checks bind both adapted template functions to their complete original bodies
and exercise distinct selectors, lookup edges, empty/Unicode keys, and the
original parse/lookup/value-error order against the unchanged Rust closure.
"""
import time
import unittest

from hia.tests import test_server_policy_evaluation as fixture
from hia.tests.server_policy_evaluation_index_support import expected_adapters, function_text


class ServerPolicyEvaluationIndexTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = fixture.NativeModule(fixture.SOURCES, exports=('server_policy_evaluation_apply',))
        cls.addClassCleanup(cls.native.close)
        cls.rust = fixture.ServerPolicyEvaluationRustOracle()
        cls.addClassCleanup(cls.rust.close)
        cls.native_durations = []
        cls.compared_cases = 0

    def compare(self, cases):
        expected = self.rust.batch(cases)
        started = time.monotonic()
        actual = self.native.call_many([
            {'function': 'server_policy_evaluation_apply', 'arguments': args} for args in cases])
        self.native_durations.append(time.monotonic()-started)
        self.assertEqual(len(actual), len(cases))
        for index, (before, wanted, got) in enumerate(zip(cases, expected, actual)):
            with self.subTest(case=index):
                self.assertEqual(got['abi_status'], 0)
                self.assertEqual((got['result'], got['arguments'][3]), wanted)
                self.assertEqual(got['arguments'][:3], before[:3])
                if got['result']:
                    self.assertEqual(got['arguments'][3], before[3])
                else:
                    self.assertEqual(got['arguments'][3][16:], before[3][16:])
                self.__class__.compared_cases += 1

    def test_complete_template_adapter_source_binding(self):
        source = (fixture.ROOT/'hia/src/server_policy_evaluation.hepta').read_text()
        wanted = expected_adapters()
        self.assertEqual(len(wanted), 2)
        for name, body in wanted.items():
            with self.subTest(function=name):
                self.assertEqual(function_text(source, name), body)
        # The original independent renderer is still present and unchanged;
        # the adapter invokes only the private request-local indexed lookup.
        self.assertIn('"function":"server_policy_evaluation_values_lookup_indexed"',
                      wanted['server_policy_evaluation_render_parts_indexed'])

    def test_complete_linked_function_and_cfg_argument_capacity(self):
        # The owned compiler has a fixed 16-value edge/parameter capacity.
        # Inspect the whole linked five-source program, including private
        # functions, instead of accepting only the entry's narrow byte ABI.
        seen = 0
        for source in fixture.SOURCES:
            function = None
            for line in source.read_text().splitlines():
                if line.startswith('fn '):
                    function = line.split('(', 1)[0][3:]
                if not line.startswith(('fn ', 'block ')):
                    continue
                params = line.split('(', 1)[1].split(')', 1)[0]
                count = len(params.split(',')) if params else 0
                with self.subTest(source=source.name, function=function,
                                  declaration=line.split('(', 1)[0]):
                    self.assertLessEqual(count, 16)
                seen += 1
        self.assertGreater(seen, 800)

    def test_distinct_selectors_lookup_edges_and_original_error_order(self):
        def selector(index):
            return f'identity.entity.metadata.{index:02x}'

        bindings = {selector(index): format(index, 'x') for index in range(128)}
        cases = []
        for indices in (range(64), range(127, 63, -1), (0, 1, 63, 64, 126, 127)):
            names = [selector(index) for index in indices]
            pattern = '/'.join('{{'+name+'}}' for name in names)
            self.assertLessEqual(len(pattern.encode()), 2048)
            path = '/'.join(bindings[name] for name in names)
            for operation in (1, 2):
                state = fixture.snapshot([fixture.policy('p', [fixture.rule(pattern)])])
                query = fixture.request(operation, path=path, ttl=1 if operation == 2 else None)
                cases.append([state, query, fixture.values(bindings), bytes([0xa5])*32])

        for name in (selector(0), selector(127), 'identity.entity.metadata.00a',
                     'identity.entity.metadata.ff', 'identity.entity.metadata.0',
                     'identity.entity.metadata.000'):
            state = fixture.snapshot([fixture.policy('p', [fixture.rule('{{'+name+'}}')])])
            cases.append([state, fixture.request(path=bindings.get(name, 'absent')),
                          fixture.values(bindings), bytes([0xa5])*32])

        unusual = {'': 'empty', '\x00': 'nul', selector(0): 'first', selector(127): 'last',
                   'é': 'accent', '𝄞': 'scalar'}
        for name in (selector(0), selector(127), selector(64)):
            state = fixture.snapshot([fixture.policy('p', [fixture.rule('{{'+name+'}}')])])
            cases.append([state, fixture.request(path=unusual.get(name, 'absent')),
                          fixture.values(unusual), bytes([0xa5])*32])

        first, last = selector(0), selector(127)
        for options in (None, (False, False), (False, True), (True, False), (True, True)):
            for entries in ({first: '*'}, {last: '*'}, {first: '', last: '/'},
                            {first: 'safe', last: 'safe'}, {first: '/', last: '*'}):
                pattern = '{{'+first+'}}/{{'+last+'}}'
                state = fixture.snapshot([fixture.policy('p', [fixture.rule(pattern)], options=options)])
                cases.append([state, fixture.request(path='safe/safe'), fixture.values(entries), bytes([0xa5])*32])
        # A missing early value must not bypass a later invalid selector parse.
        state = fixture.snapshot([fixture.policy('p', [fixture.rule('{{'+first+'}}/{{not.a.selector}}')])])
        cases.append([state, fixture.request(), fixture.values(), bytes([0xa5])*32])
        for start in range(0, len(cases), 16):
            self.compare(cases[start:start+16])


if __name__ == '__main__':
    unittest.main()
