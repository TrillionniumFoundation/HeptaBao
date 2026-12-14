"""Reverse and review the scalar-only mount row-validator extraction.

Run against the candidate checkout with the repository's pinned toolchain.
The compact provenance retains CFG parameters and edges, not duplicate logic.
"""
from hashlib import sha256
from pathlib import Path
import argparse
import json
import re
import sys

NAMES = ('domain', 'token', 'token_store', 'identity', 'namespace', 'policy',
         'policy_store', 'mount', 'mount_store', 'kv', 'telemetry', 'operator',
         'service_request_registry', 'service_core')
PHASES = ('row_header', 'row_values', 'backend', 'kv', 'plugin', 'ordering', 'id_order')


def function(raw, name):
    found = re.search(rb'^fn ' + re.escape(name.encode()) + rb'\([^\n]*\n.*?^end\n',
                      raw, re.M | re.S)
    if found is None:
        raise ValueError('Missing complete function ' + name)
    return found


def blocks(raw):
    text = raw.decode()
    matches = list(re.finditer(r'^block ([a-zA-Z_0-9]+)\([^\n]*\n', text, re.M))
    result = {}
    for i, match in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else text.rindex('end\n')
        result[match[1]] = text[match.start():end].splitlines()
    return result


def reconstruct_before(after, provenance):
    if sha256(after).hexdigest() != provenance['after_sha256']:
        raise ValueError('Refactored source identity changed')
    helper = function(after, 'mount_route_row_validate')
    route = function(after, 'mount_route')
    helper_blocks = blocks(helper.group())
    route_blocks = blocks(route.group())
    original = {}
    for phase in PHASES:
        header, term = provenance['original_validation_cfg'][phase]
        original[phase] = [header, *helper_blocks[phase][1:-1], term]
    prefix = provenance['candidate_recompute_lines']
    candidate = route_blocks['candidate']
    if candidate[1:1 + len(prefix)] != prefix:
        raise ValueError('Immutable metadata recomputation differs')
    original['candidate'] = [provenance['original_candidate_header'], *candidate[1 + len(prefix):]]
    for name, value in route_blocks.items():
        if name not in original:
            original[name] = value
    route_lines = [provenance['public_signature']]
    for name in provenance['original_block_order']:
        route_lines.extend(original[name])
    original_route = ('\n'.join([*route_lines, 'end', ''])).encode()
    if sha256(original_route).hexdigest() != provenance['original_route_sha256']:
        raise ValueError('Original route cannot be reconstructed byte-for-byte')
    if helper.end() != len(after) or after[helper.start() - 1:helper.start()] != b'\n':
        raise ValueError('Unexpected helper placement')
    without_helper = after[:helper.start() - 1]
    before = without_helper[:route.start()] + original_route + without_helper[route.end():]
    if sha256(before).hexdigest() != provenance['before_sha256']:
        raise ValueError('Original complete source cannot be reconstructed')
    return before


def review(repository, provenance):
    from hia.tools.toolchain import verify_toolchain, load_toolchain
    load_toolchain()
    from hepta.hia_agent_assembly import _parse_assembly_document
    from hepta.hia_program import verify_program
    identities, documents = {}, {}
    for name in NAMES:
        relative = 'hia/src/' + name + '.hepta'
        raw = (repository / relative).read_bytes()
        identities[relative] = {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
        documents[name] = _parse_assembly_document(raw)
    after_raw = (repository / 'hia/src/mount.hepta').read_bytes()
    before_raw = reconstruct_before(after_raw, provenance)
    before_mount = _parse_assembly_document(before_raw)
    reports, all_callsites = {}, {}
    for label, mount in [('before', before_mount), ('after', documents['mount'])]:
        functions = [f for name in NAMES for f in (mount if name == 'mount' else documents[name])['functions']]
        program = verify_program({'schema': 'hepta.hia.program.v8', 'module': 'heptabao_linked',
                                  'functions': functions})
        widths = {'function': [], 'block': [], 'edge': [], 'operation': [], 'output': []}
        callsites = []
        for fn in functions:
            widths['function'].append((len(fn['params']), fn['name']))
            for block in fn['blocks']:
                widths['block'].append((len(block['params']), fn['name'], block['id']))
                for index, op in enumerate(block['ops']):
                    widths['operation'].append((len(op['args']), fn['name'], block['id'], index))
                    widths['output'].append((len(op['out']), fn['name'], block['id'], index))
                    if op['op'] == 'call' and op['attrs']['function'] == 'mount_route':
                        callsites.append({'function': fn['name'], 'block': block['id'],
                                          'op_index': index, 'operation': op})
                term = block['term']
                edges = [term] if term['op'] == 'jump' else [term['then'], term['else']] if term['op'] == 'branch' else []
                for edge in edges:
                    widths['edge'].append((len(edge['args']), fn['name'], block['id'], edge['target']))
        reports[label] = {'core_sha256': program.sha256, 'functions': len(functions),
                          'blocks': len(widths['block']), 'operations': len(widths['operation']),
                          'maximum': {key: max((row[0] for row in values), default=0) for key, values in widths.items()},
                          'over_16': {key: [row for row in values if row[0] > 16] for key, values in widths.items()},
                          'mount_route_callsites': callsites}
        all_callsites[label] = callsites
    old_functions = {f['name']: f for f in before_mount['functions']}
    new_functions = {f['name']: f for f in documents['mount']['functions']}
    unchanged = []
    for name, fn in old_functions.items():
        expected = new_functions[name]
        if {k: v for k, v in fn.items() if k != 'blocks'} != {k: v for k, v in expected.items() if k != 'blocks'}:
            raise ValueError('An original function ABI changed: ' + name)
        if name != 'mount_route':
            if function(before_raw, name).group() != function(after_raw, name).group():
                raise ValueError('An unrelated original function changed: ' + name)
            unchanged.append(name)
    if set(new_functions) - set(old_functions) != {'mount_route_row_validate'}:
        raise ValueError('Unexpected helper set')
    if all_callsites['before'] != all_callsites['after'] or len(all_callsites['after']) != 2:
        raise ValueError('The original mount_route callsites changed')
    if any(reports['after']['over_16'].values()):
        raise ValueError('A block/edge/function/operation/output still exceeds 16')
    if any(sha256((repository / path).read_bytes()).hexdigest() != value['sha256']
           for path, value in identities.items()):
        raise ValueError('Source changed during full graph verification')
    return {'schema': 'heptabao.mount-arity.source-bound-graph-review.v1',
            'toolchain': verify_toolchain(), 'sources': identities, 'graphs': reports,
            'original_source_reconstructed_exactly': True,
            'all_original_function_signatures_unchanged': True,
            'other_original_mount_functions_unchanged': unchanged,
            'all_original_mount_route_callsites_unchanged': True,
            'fixed_16_argument_domain_satisfied': True,
            'full_service_selfhost_compilation_claimed': False,
            'unresolved_full_service_constraints': ['function_count', 'instruction_count', 'natural_module_linking'],
            'toolchain_or_application_limit_changed': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', required=True, type=Path)
    parser.add_argument('--provenance', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(args.repository.resolve()))
    report = review(args.repository.resolve(), json.loads(args.provenance.read_bytes()))
    args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'fixed_16_argument_domain_satisfied': True,
                      'graphs': report['graphs']}, sort_keys=True))


if __name__ == '__main__':
    main()
