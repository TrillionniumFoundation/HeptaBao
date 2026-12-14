"""Map the complete checked ServiceCore graph to natural typed HCL1 modules.

This is a syntax/provenance and transport tool. The original Core verifier checks
the complete graph before and after explicit non-escaping read reborrows. Public
render_assembly checks per-module proof documents; their import proof bodies are
removed at exact function boundaries before native producer admission. Only the
native producer creates objects. No application decision is computed here.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from hashlib import sha256
import json
import re
import struct

NAMES = ('domain', 'token', 'token_store', 'identity', 'namespace', 'policy',
         'policy_store', 'mount', 'mount_store', 'kv', 'telemetry', 'operator',
         'service_request_registry', 'service_core')
ENTRY = 'service_core_handle_command'
SCHEMA = 'hepta.hia.program.v8'
TYPES = {'u64': 1, 'usize': 2, 'u32': 3, 'u8': 4, 'bool': 5,
         'readbuf': 6, 'mutbuf': 7, 'u16': 10, 'i64': 11, 'isize': 12,
         'i32': 13, 'i8': 14, 'i16': 15}
SCALARS = frozenset(TYPES) - {'readbuf', 'mutbuf'}
EFFECTS = {'alloc': 1, 'read': 2, 'write': 4, 'trap': 8}
FUNCTION = re.compile(rb'^fn ([A-Za-z_][A-Za-z_0-9]*)\([^\n]*\n.*?^end\n',
                      re.M | re.S)


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, allow_nan=False).encode()


def identity(raw):
    return {'bytes': len(raw), 'sha256': digest(raw)}


def insist(condition, message):
    if not condition:
        raise ValueError(message)


def graph(functions):
    return {'schema': SCHEMA, 'module': 'heptabao_linked', 'functions': functions}


def function_spans(raw):
    result = {}
    for match in FUNCTION.finditer(raw):
        name = match[1].decode('ascii')
        insist(name not in result, 'Duplicate source function ' + name)
        result[name] = match
    return result


def inventory(functions):
    widths = {key: [] for key in ('function', 'block', 'edge', 'operation', 'output')}
    returns = {}
    for fn in functions:
        name = fn['name']
        widths['function'].append([len(fn['params']), name])
        returns[name] = fn['returns']
        for block in fn['blocks']:
            bid = block['id']
            widths['block'].append([len(block['params']), name, bid])
            for index, op in enumerate(block['ops']):
                widths['operation'].append([len(op['args']), name, bid, index])
                widths['output'].append([len(op['out']), name, bid, index])
            term = block['term']
            edges = ([term] if term['op'] == 'jump' else
                     [term['then'], term['else']] if term['op'] == 'branch' else [])
            for edge in edges:
                widths['edge'].append([len(edge['args']), name, bid, edge['target']])
    return {'functions': len(functions), 'blocks': len(widths['block']),
            'operations': len(widths['operation']),
            'maximum': {key: max((r[0] for r in rows), default=0)
                        for key, rows in widths.items()},
            'over_16': {key: [r for r in rows if r[0] > 16]
                        for key, rows in widths.items()},
            'non_scalar_local_returns': {n: t for n, t in returns.items()
                                         if any(x not in SCALARS for x in t)}}


def signature(fn, *, external=False):
    types = [p['type'] for p in fn['params']]
    insist(all(t in TYPES for t in types), 'Unsupported boundary parameter ' + fn['name'])
    insist(len(fn['returns']) <= 1 and all(t in SCALARS for t in fn['returns']),
           'Boundary must return scalar or unit: ' + fn['name'])
    insist(not fn.get('return_loans'), 'Boundary contains returned loans: ' + fn['name'])
    if external:
        insist(len(types) <= 6, 'Cross-module ABI exceeds six parameters: ' + fn['name'])
    insist(all(e in EFFECTS for e in fn['effects']), 'Unknown effect')
    return {'parameter_types': types, 'parameter_codes': [TYPES[t] for t in types],
            'returns': fn['returns'], 'result_code': TYPES[fn['returns'][0]] if fn['returns'] else 0,
            'effects': fn['effects'], 'effect_mask': sum(EFFECTS[e] for e in fn['effects'])}


def typed_symbol(module, name, spec):
    value = ('.hia_core_loan_v1.m' + format(len(module), '04x') + module +
             'f' + format(len(name), '04x') + name +
             'p' + format(len(spec['parameter_codes']), '02x') +
             ''.join(format(t, '02x') for t in spec['parameter_codes']) +
             'r' + format(spec['result_code'], '02x') +
             'e' + format(spec['effect_mask'], '02x')).encode('ascii')
    insist(len(value) <= 128, 'Typed global exceeds unchanged name bound: ' + name)
    return value.decode('ascii')


def explicit_reads(functions, owners):
    """Reborrow only actual mutbuf passed to a readbuf formal; no other rewrite."""
    original = {f['name']: f for f in functions}
    transformed = copy.deepcopy(functions)
    edits, mismatches, serial = [], [], 0
    for fn in transformed:
        used = {p['name'] for p in fn['params']}
        used.update(p['name'] for b in fn['blocks'] for p in b['params'])
        used.update(p['name'] for b in fn['blocks'] for o in b['ops'] for p in o['out'])
        for block in fn['blocks']:
            env = {p['name']: p['type'] for p in block['params']}
            ops = []
            for old_index, op in enumerate(block['ops']):
                before = copy.deepcopy(op)
                if op['op'] == 'call':
                    target = original[op['attrs']['function']]
                    pairs = list(zip(op['args'], target['params'], strict=True))
                    changes = [(i, arg, formal['type']) for i, (arg, formal) in enumerate(pairs)
                               if env[arg] != formal['type']]
                    for i, arg, expected in changes:
                        insist((env[arg], expected) == ('mutbuf', 'readbuf'),
                               'Unsupported existing implicit conversion at ' + fn['name'])
                        mismatches.append({'function': fn['name'], 'block': block['id'],
                                           'op_index': old_index, 'argument_index': i,
                                           'actual': env[arg], 'formal': expected})
                    if changes:
                        insist(len(target['returns']) <= 1 and
                               all(t in SCALARS or t == 'buffer' for t in target['returns']) and
                               not target.get('return_loans'),
                               'Read reborrow would cross a returned loan/unsupported owner: ' + target['name'])
                        loans, begins, ends = {}, [], []
                        for _, arg, _ in changes:
                            if arg not in loans:
                                while True:
                                    name = 'hcl_read_' + format(serial, '05d')
                                    serial += 1
                                    if name not in used:
                                        break
                                used.add(name)
                                loans[arg] = name
                                begins.append({'op': 'borrow.read', 'args': [arg],
                                               'out': [{'name': name, 'type': 'readbuf'}], 'attrs': {}})
                        for i, arg, _ in changes:
                            op['args'][i] = loans[arg]
                        ends = [{'op': 'loan.end', 'args': [name], 'out': [], 'attrs': {}}
                                for name in reversed(list(loans.values()))]
                        replacement = [*begins, copy.deepcopy(op), *ends]
                        edits.append({'source': owners[fn['name']], 'function': fn['name'],
                                      'block': block['id'], 'original_op_index': old_index,
                                      'transformed_op_index': len(ops), 'original': before,
                                      'replacement': replacement,
                                      'callee_signature': {k: copy.deepcopy(v) for k, v in target.items()
                                                           if k != 'blocks'}})
                        ops.extend(replacement)
                    else:
                        ops.append(op)
                else:
                    ops.append(op)
                env.update((p['name'], p['type']) for p in op['out'])
            block['ops'] = ops
    return transformed, edits, mismatches


def reverse_core(functions, edits):
    restored = copy.deepcopy(functions)
    by_name = {f['name']: f for f in restored}
    seen = set()
    for edit in reversed(edits):
        key = edit['function'], edit['block'], edit['transformed_op_index']
        insist(key not in seen, 'Overlapping duplicate Core edit')
        seen.add(key)
        fn = by_name[edit['function']]
        block = next(b for b in fn['blocks'] if b['id'] == edit['block'])
        at, size = edit['transformed_op_index'], len(edit['replacement'])
        insist(block['ops'][at:at + size] == edit['replacement'], 'Core loan provenance mismatch')
        block['ops'][at:at + size] = [copy.deepcopy(edit['original'])]
    return restored


def rewrite_source(raw, document, edits):
    """Keep all original bytes except exact call lines and explicit loan lines."""
    edits_by_key = {(e['function'], e['block'], e['original_op_index']): e for e in edits}
    originals = {f['name']: f for f in document['functions']}
    source_edits, parts = [], []
    function = block = None
    index = original_offset = changed_offset = 0
    for line in raw.splitlines(keepends=True):
        text = line.decode('utf-8')
        stripped = text.strip()
        if stripped.startswith('fn '):
            function = stripped[3:].split('(', 1)[0]
            block = None
        elif stripped.startswith('block '):
            block = stripped[6:].split('(', 1)[0]
            index = 0
        key = function, block, index
        is_op = bool(re.match(r'^\s*[^=]+\s*=\s*[A-Za-z_][A-Za-z_0-9.]*\(', text))
        if is_op and key in edits_by_key:
            edit = edits_by_key.pop(key)
            original_op = next(b for b in originals[function]['blocks'] if b['id'] == block)['ops'][index]
            insist(original_op == edit['original'], 'Source/Core operation index differs')
            match = re.match(r'^(\s*[^=]+\s*=\s*call\()([^()]*)(\).*)$', text.rstrip('\n'))
            insist(match is not None and not line.endswith(b'\r\n'), 'Expected exact LF call line')
            changed_call = next(o for o in edit['replacement'] if o['op'] == 'call')
            changed_line = match[1] + ','.join(changed_call['args']) + match[3] + '\n'
            insert = []
            for op in edit['replacement']:
                if op['op'] == 'call':
                    insert.append(changed_line)
                elif op['op'] == 'borrow.read':
                    insert.append('  ' + op['out'][0]['name'] + ':readbuf = borrow.read(' + op['args'][0] + ')\n')
                elif op['op'] == 'loan.end':
                    insert.append('  _ = loan.end(' + op['args'][0] + ')\n')
                else:
                    raise ValueError('Unexpected source edit operation')
            replacement = ''.join(insert).encode()
            source_edits.append({'original_start': original_offset, 'changed_start': changed_offset,
                                 'original': text, 'replacement': replacement.decode(),
                                 'function': function, 'block': block, 'original_op_index': index})
        else:
            replacement = line
        parts.append(replacement)
        original_offset += len(line)
        changed_offset += len(replacement)
        if is_op:
            index += 1
    insist(not edits_by_key, 'Some Core edits were not applied to exact original source')
    after = b''.join(parts)
    proof = {'before': identity(raw), 'after': identity(after), 'edits': source_edits}
    insist(reverse_source(after, proof) == raw, 'Raw source reverse failed')
    return after, proof


def reverse_source(after, proof):
    insist(identity(after) == proof['after'], 'Transformed source identity changed')
    result = after
    previous = len(after)
    for edit in reversed(proof['edits']):
        at, replacement = edit['changed_start'], edit['replacement'].encode()
        insist(0 <= at <= at + len(replacement) <= previous, 'Overlapping source edit')
        insist(result[at:at + len(replacement)] == replacement, 'Source loan provenance differs')
        result = result[:at] + edit['original'].encode() + result[at + len(replacement):]
        previous = at
    insist(identity(result) == proof['before'], 'Original source cannot be reconstructed exactly')
    return result


def proof_stub(fn):
    """Verifier/render-only body; never included in native producer input."""
    signature(fn, external=True)
    result = copy.deepcopy({k: v for k, v in fn.items() if k != 'blocks'})
    result['entry'] = 'typed_import_proof'
    ops, values = [], []
    if fn['returns']:
        typ = fn['returns'][0]
        used = {p['name'] for p in fn['params']}
        name = 'typed_import_result'
        while name in used:
            name += '_'
        ops = [{'op': 'const', 'args': [], 'out': [{'name': name, 'type': typ}],
                'attrs': {'value': False if typ == 'bool' else 0}}]
        values = [name]
    result['blocks'] = [{'id': result['entry'], 'params': copy.deepcopy(fn['params']),
                         'ops': ops, 'term': {'op': 'ret', 'values': values}}]
    return result


def packet(module, source, imports, exports):
    module_bytes = module.encode('ascii')
    wire = struct.pack('<8Q', int.from_bytes(b'HIACOLN1', 'little'), 1,
                       len(module_bytes), len(imports), len(exports), len(source), 0, 0)
    wire += module_bytes
    for row in imports:
        alias, target, name = (row[k].encode('ascii') for k in ('alias', 'module', 'name'))
        codes = row['parameter_codes']
        insist(len(codes) <= 6, 'Cross-module packet exceeds unchanged six-parameter profile')
        wire += struct.pack('<22Q', len(alias), len(target), len(name), len(codes),
                            row['result_code'], *codes, *([0] * (16 - len(codes))), row['effect_mask'])
        wire += alias + target + name
    for row in exports:
        local, name = row['local'].encode('ascii'), row['name'].encode('ascii')
        wire += struct.pack('<2Q', len(local), len(name)) + local + name
    return wire + source


def topological_order(modules):
    dependencies = {m['module']: sorted({r['module'] for r in m['imports']}) for m in modules}
    ordered, active, done = [], set(), set()
    def visit(name):
        insist(name not in active, 'Natural module imports contain a cycle: ' + name)
        if name in done:
            return
        active.add(name)
        for dep in dependencies[name]:
            visit(dep)
        active.remove(name)
        done.add(name)
        ordered.append(name)
    for name in NAMES:
        visit(name)
    return ordered, dependencies


def render_modules(functions, module_owner, output, verify_program, render_assembly,
                   parse_assembly):
    by_name = {f['name']: f for f in functions}
    imports_for, callsites, export_targets = {}, [], {ENTRY}
    for module in NAMES:
        targets = set()
        for fn in functions:
            if module_owner[fn['name']] != module:
                continue
            for block in fn['blocks']:
                for op_index, op in enumerate(block['ops']):
                    if op['op'] != 'call':
                        continue
                    target = op['attrs']['function']
                    if module_owner[target] != module:
                        spec = signature(by_name[target], external=True)
                        targets.add(target)
                        export_targets.add(target)
                        callsites.append({'module': module, 'function': fn['name'],
                                          'block': block['id'], 'transformed_op_index': op_index,
                                          'operation': op, 'callee_module': module_owner[target],
                                          'callee_signature': spec})
        imports_for[module] = sorted(targets)
    modules = []
    exported_signatures = {}
    for module in NAMES:
        locals_ = [f for f in functions if module_owner[f['name']] == module]
        local_names = [f['name'] for f in locals_]
        targets = imports_for[module]
        insist(len(locals_) + len(targets) <= 128, 'Native local/import table exceeds 128: ' + module)
        counts = inventory(locals_)
        insist(counts['operations'] <= 8192, 'Native module instruction inventory exceeds 8192')
        insist(not any(counts['over_16'].values()), 'Native module arity exceeds unchanged 16')
        imports = []
        for target in targets:
            spec = signature(by_name[target], external=True)
            owner = module_owner[target]
            row = {'alias': target, 'module': owner, 'name': target, **spec}
            row['typed_symbol'] = typed_symbol(owner, target, spec)
            insist(target not in local_names and owner != module, 'Import/local namespace collision')
            imports.append(row)
        exports = []
        for fn in locals_:
            if fn['name'] in export_targets:
                spec = signature(fn, external=True)
                row = {'local': fn['name'], 'name': fn['name'], **spec}
                row['typed_symbol'] = typed_symbol(module, fn['name'], spec)
                exports.append(row)
                insist(row['typed_symbol'] not in exported_signatures, 'Duplicate typed global')
                exported_signatures[row['typed_symbol']] = row
        insist(1 <= len(exports) <= 128, 'Module needs at least one real typed export')
        stubs = [proof_stub(by_name[t]) for t in targets]
        proof_document = {'schema': SCHEMA, 'module': module, 'functions': [*locals_, *stubs]}
        checked = verify_program(proof_document)
        rendered = render_assembly(proof_document).encode()
        insist(parse_assembly(rendered) == proof_document, 'Public renderer changed proof document')
        spans = function_spans(rendered)
        insist(list(spans) == [*local_names, *targets], 'Rendered function order changed')
        stub_start = spans[targets[0]].start() if targets else len(rendered)
        native_source = rendered[:stub_start]
        removed = rendered[stub_start:]
        insist(removed == b''.join(spans[t].group() for t in targets), 'Proof-body strip is not exact')
        expected_local = {'schema': SCHEMA, 'module': module, 'functions': locals_}
        insist(parse_assembly(native_source) == expected_local, 'Producer source contains extra/missing functions')
        insist(b'exports(' not in native_source and b'\n\n' not in native_source,
               'Producer source is not canonical single-newline assembly')
        insist(native_source.startswith(('hia-asm.v1 ' + SCHEMA + ' ' + module + '\nfn ').encode()),
               'Packet/source module identity mismatch')
        wire = packet(module, native_source, imports, exports)
        insist(len(native_source) <= 1048576 and len(wire) <= 1048576,
               'Native module source/packet exceeds unchanged one-MiB profile')
        source_path = 'modules/' + module + '.hepta'
        packet_path = 'packets/' + module + '.bin'
        output[source_path] = native_source
        output[packet_path] = wire
        modules.append({'module': module, 'locals': local_names, 'imports': imports,
                        'exports': exports, 'counts': counts,
                        'local_plus_import_count': len(locals_) + len(imports),
                        'producer_source': {'path': source_path, **identity(native_source)},
                        'producer_packet': {'path': packet_path, **identity(wire)},
                        'public_render_proof': {'core_sha256': checked.sha256,
                                                'rendered': identity(rendered),
                                                'stripped_proof_suffix': identity(removed),
                                                'proof_imports': targets,
                                                'stub_bodies_in_native_source': False}})
    for module in modules:
        for row in module['imports']:
            exported = exported_signatures[row['typed_symbol']]
            for key in ('name', 'parameter_types', 'parameter_codes', 'returns',
                        'result_code', 'effects', 'effect_mask', 'typed_symbol'):
                insist(row[key] == exported[key], 'Import/export contract mismatch at ' + row['name'])
    order, dependencies = topological_order(modules)
    entry_module = module_owner[ENTRY]
    entry_spec = signature(by_name[ENTRY], external=True)
    insist(entry_spec['parameter_types'] == ['readbuf', 'mutbuf', 'mutbuf'] and
           entry_spec['returns'] == ['u32'], 'Framer external ABI changed')
    return {'modules': modules, 'cross_module_callsites': callsites,
            'cross_module_import_declarations': sum(len(m['imports']) for m in modules),
            'distinct_cross_module_callees': len(export_targets - {ENTRY}),
            'dependencies': dependencies, 'dependency_order': order,
            'entry_module': entry_module,
            'typed_entry': typed_symbol(entry_module, ENTRY, entry_spec)}


def verify_reconstruction(artifacts, proof, parse_assembly, verify_program):
    original_functions, transformed_functions = [], []
    for label in ['framer', *NAMES]:
        row = proof['sources'][label]
        after = artifacts[row['transformed_path']]
        before = reverse_source(after, row['source_reverse'])
        original_functions.extend(parse_assembly(before)['functions'])
        transformed_functions.extend(parse_assembly(after)['functions'])
    reversed_functions = reverse_core(transformed_functions, proof['core_loan_edits'])
    insist(reversed_functions == original_functions, 'Reversed Core is not the exact original graph')
    original = verify_program(graph(original_functions))
    transformed = verify_program(graph(transformed_functions))
    insist(original.sha256 == proof['original_core_sha256'] and
           transformed.sha256 == proof['transformed_core_sha256'], 'Graph identity changed in reconstruction')
    return {'raw_sources_reconstructed_exactly': True,
            'original_core_reconstructed_exactly': True,
            'original_core_sha256': original.sha256,
            'transformed_core_sha256': transformed.sha256,
            'core_verifier_runs_on_both_reconstructed_graphs': True}


SOURCE_NAMES = ('service_handle_command', *NAMES)


@dataclass(frozen=True)
class ServiceModulePlan:
    """Checked syntax and explicit object inputs; no executable authority."""
    proof: dict
    artifacts: dict[str, bytes]


def map_service_sources(raw_sources: dict[str, bytes]) -> ServiceModulePlan:
    """Check the whole graph before partitioning; retain every source function.

    The caller loads the repository's selected toolchain first. The supplied
    keys name all fourteen natural modules and the complete handle framer.
    No reachability pruning, import body substitution, capacity increase or
    business transformation is performed. Reborrows are non-escaping; fresh
    module-local buffer results remain owned results of the original call.
    """
    from hepta.hia_agent_assembly import _parse_assembly_document, render_assembly
    from hepta.hia_program import verify_program

    insist(type(raw_sources) is dict and set(raw_sources) == set(SOURCE_NAMES),
           'The framer and all fourteen natural ServiceCore sources are required')
    insist(all(type(value) is bytes for value in raw_sources.values()),
           'Application source snapshots must be immutable exact bytes')
    raw = {'framer': raw_sources['service_handle_command'],
           **{name: raw_sources[name] for name in NAMES}}
    documents = {name: _parse_assembly_document(value) for name, value in raw.items()}
    functions = [fn for name in ['framer', *NAMES] for fn in documents[name]['functions']]
    insist(len({fn['name'] for fn in functions}) == len(functions), 'Duplicate original function')
    # The original complete graph is the first semantic admission. Syntax
    # documents and proof stubs confer no authority on an unverified graph.
    original = verify_program(graph(functions))
    source_owner = {fn['name']: name for name, doc in documents.items() for fn in doc['functions']}
    module_owner = {name: ('service_core' if owner == 'framer' else owner)
                    for name, owner in source_owner.items()}
    insist(source_owner.get(ENTRY) == 'framer', 'The complete framer entry is missing')
    transformed, edits, mismatches = explicit_reads(functions, source_owner)
    checked = verify_program(graph(transformed))
    insist(reverse_core(transformed, edits) == functions, 'Core edits are not precisely reversible')
    insist(not any(inventory(transformed)['over_16'].values()), 'Full graph exceeds fixed arity sixteen')
    signatures_equal = all(
        {key: value for key, value in before.items() if key != 'blocks'} ==
        {key: value for key, value in after.items() if key != 'blocks'}
        for before, after in zip(functions, transformed, strict=True))
    insist(signatures_equal, 'An original function signature or effect declaration changed')
    artifacts, sources = {}, {}
    for label in ['framer', *NAMES]:
        original_document = documents[label]
        changes = [edit for edit in edits if edit['source'] == label]
        changed, reversal = rewrite_source(raw[label], original_document, changes)
        expected = copy.deepcopy(original_document)
        expected['functions'] = [fn for fn in transformed if source_owner[fn['name']] == label]
        insist(_parse_assembly_document(changed) == expected, 'Source edit changed unrelated Core')
        before_spans, after_spans = function_spans(raw[label]), function_spans(changed)
        affected = {edit['function'] for edit in changes}
        unchanged = [fn['name'] for fn in original_document['functions'] if fn['name'] not in affected]
        for name in unchanged:
            insist(before_spans[name].group() == after_spans[name].group(), 'Unchanged function bytes differ')
        path = 'sources/' + ('service_handle_command' if label == 'framer' else label) + '.hepta'
        artifacts[path] = changed
        sources[label] = {'transformed_path': path, 'source_reverse': reversal,
                          'unchanged_functions_preserved_byte_for_byte': unchanged,
                          'changed_functions': sorted(affected)}
    proof = {'schema': 'heptabao.service-core-typed-module-mapping.v1',
             'original_core_sha256': original.sha256,
             'transformed_core_sha256': checked.sha256,
             'original_graph': inventory(functions), 'transformed_graph': inventory(transformed),
             'sources': sources, 'core_loan_edits': edits,
             'original_implicit_read_arguments': mismatches,
             'all_original_function_signatures_unchanged': True,
             'all_original_functions_retained': True,
             'full_original_and_transformed_core_verified_before_partition': True,
             'limits_changed': False, 'native_objects_produced': False,
             'standalone_service_execution_claimed': False}
    proof.update(render_modules(transformed, module_owner, artifacts, verify_program,
                                render_assembly, _parse_assembly_document))
    proof['reconstruction'] = verify_reconstruction(artifacts, proof, _parse_assembly_document, verify_program)
    for label, value in raw.items():
        row = sources[label]
        insist(reverse_source(artifacts[row['transformed_path']], row['source_reverse']) == value,
               'Reconstructed bytes differ from the captured application source')
    return ServiceModulePlan(proof=proof, artifacts=artifacts)

