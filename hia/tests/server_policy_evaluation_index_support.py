"""Exact complete-function binding for policy's private indexed template calls.

The two existing template functions remain unchanged. Their policy-local
adapters add one read-only index argument to every block/edge and replace only
the lookup/render-parts call. All parsing, per-part decisions, error branches,
flags, output checks and copies are copied byte for byte. This binding fails
when an original function changes until the adapted HIA is regenerated.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
ADAPTERS = {
    'server_policy_template_render_parts': (
        'server_policy_evaluation_render_parts_indexed',
        {'server_policy_template_lookup': 'server_policy_evaluation_values_lookup_indexed'}),
    'server_policy_template_render_apply': (
        'server_policy_evaluation_render_apply_indexed',
        {'server_policy_template_render_parts': 'server_policy_evaluation_render_parts_indexed'}),
}


def function_text(source, name):
    matches = re.findall(r'^fn '+re.escape(name)+r'\([^\n]*\n.*?^end\n', source, re.M | re.S)
    if len(matches) != 1:
        raise ValueError('Expected one complete HIA function: '+name)
    return matches[0]


def indexed_adapter(source, name):
    target, redirects = ADAPTERS[name]
    original = function_text(source, name)
    result = []
    current_index = None
    seen = {key: 0 for key in redirects}
    for line in original.splitlines():
        if line.startswith('fn '):
            prefix, suffix = line.split(') -> ', 1)
            line = prefix.replace('fn '+name+'(', 'fn '+target+'(', 1)+',entry_values_index:readbuf) -> '+suffix
        elif line.startswith('block '):
            block, params = line[6:].split('(', 1)
            if not params.endswith(')'):
                raise ValueError('Unsupported HIA block declaration')
            current_index = block+'_values_index'
            params = params[:-1]
            line = 'block '+block+'('+params+(',' if params else '')+current_index+':readbuf)'
        elif line.startswith('  branch ') or line.startswith('  jump '):
            if current_index is None:
                raise ValueError('Control edge before HIA entry')
            line = re.sub(r'(\w+)\(([^()]*)\)', lambda match:
                match[1]+'('+match[2]+(',' if match[2] else '')+current_index+')', line)
        elif ' = call(' in line:
            for before, after in redirects.items():
                marker = '{"function":"'+before+'"}'
                if marker in line:
                    if current_index is None or line.count(marker) != 1:
                        raise ValueError('Unsupported indexed HIA call')
                    start = line.index(' = call(')+len(' = call(')
                    end = line.index(') {"function":', start)
                    line = line[:end]+','+current_index+line[end:]
                    line = line.replace(marker, '{"function":"'+after+'"}', 1)
                    seen[before] += 1
        result.append(line)
    if any(count != 1 for count in seen.values()):
        raise ValueError('Expected one redirected call per complete HIA function')
    return '\n'.join(result)+'\n'


def expected_adapters():
    original = (ROOT/'hia/src/server_policy_template.hepta').read_text()
    return {target: indexed_adapter(original, name) for name, (target, _) in ADAPTERS.items()}
