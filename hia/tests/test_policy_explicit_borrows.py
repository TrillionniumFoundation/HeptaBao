"""Exact reversible callsite spelling for the qualified executable profile.

No original source copies are embedded: reverse the short recorded line changes
from current files, verify both full hashes, and compare every Core operation.
"""
from pathlib import Path
from hashlib import sha256
from copy import deepcopy
import json
import unittest
ROOT=Path(__file__).resolve().parents[2]
PROVENANCE=Path(__file__).with_name('policy_explicit_borrows_provenance.json')
NAMES=('server_acl','server_policy_constraints','server_policy_time','server_policy_template','server_policy_evaluation')
SCALARS={'bool','u8','u16','u32','u64','i8','i16','i32','i64','usize','isize','f32','f64'}

def provenance():return json.loads(PROVENANCE.read_text())

def original_sources(root=ROOT):
    """Reconstruct and hash-check all original bytes from current files."""
    result={}
    for file in provenance()['files']:
        raw=(root/file['path']).read_bytes()
        if len(raw)!=file['after_bytes'] or sha256(raw).hexdigest()!=file['after_sha256']:
            raise ValueError('current source differs: '+file['path'])
        previous=len(raw)
        for change in reversed(file['changes']):
            at=change['candidate_offset'];after=change['after'].encode();before=change['before'].encode()
            if not 0<=at<previous or raw[at:at+len(after)]!=after:
                raise ValueError('reverse preimage differs: '+file['path'])
            raw=raw[:at]+before+raw[at+len(after):];previous=at
        if len(raw)!=file['before_bytes'] or sha256(raw).hexdigest()!=file['before_sha256']:
            raise ValueError('original complete bytes differ: '+file['path'])
        result[file['path']]=raw
    return result

def check_core_scope(root=ROOT):
    from hia.tools.toolchain import load_toolchain
    load_toolchain()
    from hepta.hia_agent_assembly import _parse_assembly_document,render_assembly
    from hepta.hia_program import verify_program
    originals=original_sources(root);meta=provenance();seen=0;arguments=0;all_functions=[]
    for name in NAMES:
        path='hia/src/'+name+'.hepta';current=_parse_assembly_document((root/path).read_bytes())
        all_functions.extend(current['functions'])
        if path not in originals:continue
        before=_parse_assembly_document(originals[path]);changes=next(f['changes'] for f in meta['files'] if f['path']==path)
        edits={(e['function'],e['block'],e['operation_index']):e for e in changes};callees={f['name']:f for f in before['functions']}
        # Every operation with a changed argument is in these two modules; the
        # full graph below supplies exact callee return signatures as well.
        expected=deepcopy(before)
        for fn in expected['functions']:
            for block in fn['blocks']:
                expanded=[]
                for i,op in enumerate(block['ops']):
                    change=edits.get((fn['name'],block['id'],i))
                    if change is None:expanded.append(op);continue
                    if op['op']!='call':raise ValueError('recorded edit is not a call')
                    views={};seen+=1;arguments+=len(change['argument_reborrows'])
                    for row in change['argument_reborrows']:
                        if op['args'][row['argument_index']]!=row['parent']:raise ValueError('original argument differs')
                        if row['parent'] not in views:
                            views[row['parent']]=row['view']
                            expanded.append({'op':'borrow.read','args':[row['parent']],'out':[{'name':row['view'],'type':'readbuf'}],'attrs':{}})
                        elif views[row['parent']]!=row['view']:raise ValueError('duplicate parent has inconsistent view')
                        op['args'][row['argument_index']]=row['view']
                    expanded.append(op)
                    expanded.extend({'op':'loan.end','args':[v],'out':[],'attrs':{}} for v in reversed(list(views.values())))
                block['ops']=expanded
        if expected!=current:raise ValueError('operations, signatures or control flow differ outside reviewed loans')
    callees={f['name']:f for f in all_functions}
    for file in meta['files']:
        current=_parse_assembly_document((root/file['path']).read_bytes())
        for fn in current['functions']:
            for block in fn['blocks']:
                for op in block['ops']:
                    if op['op']=='call' and any(a.startswith('explicit_call_read_') for a in op['args']):
                        if any(t not in SCALARS for t in callees[op['attrs']['function']]['returns']):
                            raise ValueError('a borrowed result escapes the reviewed call')
    if (seen,arguments)!=(meta['callsites'],meta['arguments']):raise ValueError('edit inventory differs')
    entry=_parse_assembly_document((root/'hia/evidence/policy-cli-owned-allocation-blocker/policy-link-probe.hepta').read_bytes())
    checked=verify_program({'schema':'hepta.hia.program.v8','module':'selfhost_exec','functions':entry['functions']+all_functions})
    if checked.sha256!=meta['combined_core_sha256'] or sha256(render_assembly(checked).encode()).hexdigest()!=meta['combined_assembly_sha256']:
        raise ValueError('full graph differs from the native witness')
    return seen,arguments

class PolicyExplicitBorrowProvenanceTests(unittest.TestCase):
    def test_exact_original_bytes_are_reconstructible(self):
        originals=original_sources();self.assertEqual(len(originals),2)
        self.assertEqual(set(originals),{'hia/src/server_policy_template.hepta','hia/src/server_policy_evaluation.hepta'})
    def test_only_reviewed_scalar_call_loans_change_the_core_graph(self):
        self.assertEqual(check_core_scope(),(48,51))

if __name__=='__main__':unittest.main()
