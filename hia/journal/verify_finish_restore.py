"""Real FileBackend::finish_restore / HIA sessions in owned temporary roots.

Python supplies opaque inputs and checks exact resulting files. Only the original
Rust and HIA processes implement backend operations; exchanges remain five seconds.
"""
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import argparse, ast, importlib.util, json, os, re, signal, stat, struct
import subprocess, sys, tempfile, threading, time, traceback, unittest

TIMEOUT, CLEANUP_TIMEOUT, MAXIMUM = 5.0, 3.0, 64 << 20
MALFORMED = 0x80030001
ACTIVE = ('state.hbs', 'ledger.hbl', 'journal.hbj')
TEMPS = ('state.tmp', 'ledger.tmp', 'journal.tmp')
ORDER = (1, 2, 0)
CONFIG = STAGED = PROFILE = CHECKPOINT = FIXTURES = SUPPORT = None
ROWS, TRACES, SELECTED, CLEANUPS = [], [], [], []
PINS, BINDING = {}, {'admission_complete': False, 'source_and_executables_unchanged': None}
SERIAL = 0

def digest(raw): return sha256(raw).hexdigest()
def identity(path): return PROFILE.identity(path)
def roles(): return ('original-rust',) if CONFIG.original_only else ('original-rust', 'hia')
def literal(raw): return SUPPORT.Body(len(raw), raw or b'\0')
def marker(): return literal(b'HBR1\0opaque\xfffinish-marker')
def replacement(): return SUPPORT.bundle(b'new\0snapshot\xff', b'new\x80ledger', b'new\xfejournal\0')
def packet(lengths=(0, 0, 0), op=11, magic=b'HJQ1'): return struct.pack('<4sIQQQ', magic, op, *lengths)

def finish_parts(intent, bodies):
    yield packet(tuple(body.length for body in bodies))
    yield struct.pack('<Q', intent.length)
    for body in (intent, *bodies): yield from body.chunks()

def pin(path):
    path = Path(path).absolute(); raw = STAGED.pin(path); PINS[path] = raw
    return raw

def check_pins():
    STAGED.check_pins()
    unchanged = all(path.read_bytes() == raw for path, raw in PINS.items())
    BINDING['source_and_executables_unchanged'] = unchanged
    if not unchanged: raise RuntimeError('Finish-restore input changed')

def configure_support(staged, profile, checkpoint, shared, initialize):
    global STAGED, PROFILE, CHECKPOINT, FIXTURES, SUPPORT, CLEANUPS
    STAGED, PROFILE, CHECKPOINT, FIXTURES, SUPPORT = staged, profile, checkpoint, shared, initialize
    STAGED.CONFIG = CONFIG; STAGED.configure_support(profile, checkpoint, shared, initialize)
    CLEANUPS = STAGED.CLEANUPS
    for module in (STAGED, PROFILE, CHECKPOINT, FIXTURES, SUPPORT):
        assert module.TIMEOUT == TIMEOUT and module.MAXIMUM == MAXIMUM

def reset():
    global SERIAL
    SERIAL = 0; STAGED.reset()
    ROWS.clear(); TRACES.clear(); SELECTED.clear(); PINS.clear()
    BINDING.clear(); BINDING.update(admission_complete=False, source_and_executables_unchanged=None)

def admit_native(native, native_build, expected_sha):
    build = STAGED.admit_native(native, native_build, expected_sha)
    assert build['restore_profile'] == 'finish' and build['restore_entry'] == 'durable_restore_finish_step'
    assert build['restore_functions_retained'] >= 35
    BINDING.update(native_build=build, native_build_sha256=expected_sha,
        all_native_build_artifacts_verified=STAGED.BINDING['all_native_build_artifacts_verified'])
    return build

def admit_inputs(args):
    STAGED.admit_inputs(SimpleNamespace(**{**vars(args), 'original_only': True}))
    original = PROFILE.BINDING['fresh_original_reference_identity']
    assert 'FileBackend::finish_restore' in original['methods']
    wire = pin(args.rust_wire)
    assert b'backend.finish_restore(&intent, &replacement)' in wire and b'op == 11' in wire
    assert b'std::fs::File::from_raw_fd(1)' in wire and b'io::stdout()' not in wire
    for path in (Path(__file__).absolute(), args.staged_fixtures, args.profile_fixtures,
                 args.checkpoint_fixtures, args.fixtures, args.initialize_fixtures): pin(path)
    if not args.original_only: admit_native(args.native, args.native_build, args.native_build_sha256)
    BINDING.update(admission_complete=True, original_reference=PROFILE.BINDING,
        original_backend_method_modified=False, original_wire_unbuffered=True, runtime_PATH='')
    check_pins()

@contextmanager
def roots(intent):
    with tempfile.TemporaryDirectory(prefix='finish-', dir=CONFIG.output / 'fixtures') as temporary:
        bases = {role: Path(temporary) / ('rust' if role == 'original-rust' else 'native') for role in roles()}
        for base in bases.values():
            base.mkdir(mode=0o700); (base / 'root').mkdir(mode=0o700)
            STAGED.write_bodies(base / 'root', (intent, *SUPPORT.SMALL[1:]), ACTIVE)
            STAGED.write_bodies(base / 'root', STAGED.fixtures())
        yield bases

class Session:
    def __init__(self, executable, root, role, prefix=()):
        self.inner = STAGED.Session(executable, root, role, prefix)
        self.proc, self.role, self.initial = self.inner.proc, role, self.inner.initial
    def finish_restore(self, intent, bodies, status=0):
        assert len(bodies) == 3 and all(0 <= body.length <= MAXIMUM for body in (intent, *bodies))
        length = 40 + intent.length + sum(body.length for body in bodies)
        atomic = length <= os.fpathconf(self.proc.stdin.fileno(), 'PC_PIPE_BUF')
        parts = [b''.join(finish_parts(intent, bodies))] if atomic else finish_parts(intent, bodies)
        self.inner.atomic_frame_bytes = length if atomic else None
        try: answer = CHECKPOINT.Session.exchange(self.inner, parts, status, operation=11)
        finally: self.inner.atomic_frame_bytes = None
        assert answer['request_bytes'] == length
        FIXTURES.OBSERVATIONS[-1].update(intent_length=intent.length,
            replacement_lengths=[body.length for body in bodies], complete_input_body_bytes=length - 40,
            small_frame_single_atomic_write=atomic)
        return answer
    def request(self, *args, **kwargs): return self.inner.request(*args, **kwargs)
    def finish(self, expected=0): return self.inner.finish(expected)
    def __enter__(self): return self
    def __exit__(self, *args): return self.inner.__exit__(*args)

class Trace:
    def __init__(self, path, terminal=False):
        delegate = STAGED.Trace(path, 9, terminal=True) if terminal else CHECKPOINT.LoadTrace(path)
        self.__dict__.update(delegate.__dict__); self.path = Path(path)
    def choose(self, predicate): return CHECKPOINT.LoadTrace.choose(self, predicate)
    def root_metadata(self, row): return CHECKPOINT.LoadTrace.root_metadata(self, row)
    def file_rows(self, leaf, calls):
        return [row for row in self.window if row[1] in calls and '/' + leaf + '>' in row[2]]
    def stage(self, kind, index=0):
        if kind == 'reply':
            return next(row for row in self.calls if row[0] >= self.end and re.match(r'write\(1(?:<|,)', row[2]))
        if kind == 'read_open':
            return self.choose(lambda row: row[1] == 'openat' and ACTIVE[0] in CHECKPOINT.quoted(row[2]))
        if kind in ('method_root', 'read_root', 'read_open_guard'):
            upper = self.stage('read_open')[0]
            rows = [row for row in self.window if row[0] < upper and self.root_metadata(row)]
            assert len(rows) == 3, rows
            return rows[('method_root', 'read_root', 'read_open_guard').index(kind)]
        if kind in ('read_guard_metadata', 'read_metadata'):
            rows = self.file_rows(ACTIVE[0], ('fstat', 'newfstatat', 'statx')); assert len(rows) == 2, rows
            return rows[kind == 'read_metadata']
        if kind == 'read_post_open_guard':
            lo, hi = self.stage('read_guard_metadata')[0], self.stage('read_metadata')[0]
            return self.choose(lambda row: lo < row[0] < hi and self.root_metadata(row))
        if kind in ('read', 'read_eof', 'read_close'):
            rows = self.file_rows(ACTIVE[0], ('close',) if kind == 'read_close' else ('read',))
            if kind == 'read_eof': rows = [row for row in rows if CHECKPOINT.result_value(row) == 0]
            assert rows; return rows[0]
        if kind in ('unlink', 'temp_open', 'rename'):
            names = ('renameat', 'renameat2') if kind == 'rename' else (('unlinkat',) if kind == 'unlink' else ('openat',))
            wanted = [TEMPS[index], ACTIVE[index]] if kind == 'rename' else [TEMPS[index]]
            return self.choose(lambda row: row[1] in names and CHECKPOINT.quoted(row[2]) == wanted)
        if kind in ('commit_root', 'unlink_guard'):
            upper = self.stage('unlink', index)[0]
            lower = self.stage('read_close')[0] if index == ORDER[0] else self.stage('post_sync_guard', ORDER[ORDER.index(index) - 1])[0]
            rows = [row for row in self.window if lower < row[0] < upper and self.root_metadata(row)]
            assert len(rows) == 2, rows
            return rows[kind == 'unlink_guard']
        if kind == 'temp_open_guard':
            upper = self.stage('temp_open', index)[0]
            return [row for row in self.window if row[0] < upper and self.root_metadata(row)][-1]
        if kind in ('temp_metadata', 'write', 'file_sync', 'temp_close'):
            calls = {'temp_metadata': ('fstat', 'newfstatat', 'statx'), 'write': ('write',),
                     'file_sync': ('fsync',), 'temp_close': ('close',)}[kind]
            rows = self.file_rows(TEMPS[index], calls); assert rows
            return rows[0]
        if kind == 'temp_post_open_guard':
            lower = self.stage('temp_metadata', index)[0]
            return next(row for row in self.window if row[0] > lower and self.root_metadata(row))
        if kind in ('second_commit_root', 'rename_guard'):
            lower, upper = self.stage('temp_close', index)[0], self.stage('rename', index)[0]
            rows = [row for row in self.window if lower < row[0] < upper and self.root_metadata(row)]
            assert len(rows) == 2, rows
            return rows[kind == 'rename_guard']
        syncs = [row for row in self.window if row[1] == 'fsync' and row[2].startswith('fsync(' + self.fd + '<')]
        if kind in ('root_sync', 'cleanup_sync'):
            assert len(syncs) == 4, syncs
            return syncs[3 if kind == 'cleanup_sync' else ORDER.index(index)]
        if kind in ('sync_guard', 'post_sync_guard'):
            sync = self.stage('root_sync', index)[0]
            if kind == 'post_sync_guard': return next(row for row in self.window if row[0] > sync and self.root_metadata(row))
            lower = self.stage('rename', index)[0]
            return self.choose(lambda row: lower < row[0] < sync and self.root_metadata(row))
        if kind in ('stage_unlink', 'stage_guard'):
            target = self.choose(lambda row: row[1] == 'unlinkat' and CHECKPOINT.quoted(row[2]) == [STAGED.STAGED[index]])
            if kind == 'stage_unlink': return target
            return [row for row in self.window if row[0] < target[0] and self.root_metadata(row)][-1]
        if kind in ('cleanup_sync_guard', 'cleanup_post_sync_guard'):
            sync = self.stage('cleanup_sync')[0]
            if kind == 'cleanup_sync_guard': return [row for row in self.window if row[0] < sync and self.root_metadata(row)][-1]
            return next(row for row in self.window if row[0] > sync and self.root_metadata(row))
        raise ValueError(kind)
    def inject(self, kind, index, effect):
        row = self.stage(kind, index)
        ordinal = sum(other[1] == row[1] for other in self.calls if other[0] <= row[0])
        return row[1] + ':' + effect + ':when=' + str(ordinal), {
            'stage': kind, 'artifact': index, 'effect': effect, 'syscall': row[1], 'ordinal': ordinal,
            'baseline_trace_sha256': digest(self.raw), 'baseline_line_number': row[0] + 1, 'baseline_line': row[2]}
    def keep(self, label, role, injections, selected, input_lengths=(), complete_capture=True):
        hits = [row for row in self.calls if '(INJECTED)' in row[2] or '(DELAYED)' in row[2]]
        assert len(hits) == len(injections), (label, role, injections, hits)
        for spec, detail in zip(injections, selected):
            syscall, effect, when = spec.split(':')
            hit = [row for row in self.calls if row[1] == syscall][int(when.removeprefix('when=')) - 1]
            assert ('(DELAYED)' if effect.startswith('delay_') else '(INJECTED)') in hit[2]
            if effect.startswith('error='): assert '= -1 ' + effect.removeprefix('error=') + ' ' in hit[2]
            if effect.startswith('retval='): assert CHECKPOINT.result_value(hit) == int(effect.removeprefix('retval='))
            stage, index = detail['stage'], detail['artifact']
            if stage == 'reply': assert re.match(r'write\(1(?:<|,)', hit[2])
            elif stage == 'read_open': assert CHECKPOINT.quoted(hit[2]) == [ACTIVE[0]]
            elif stage in ('read_guard_metadata', 'read_metadata', 'read', 'read_eof', 'read_close'):
                assert '/' + ACTIVE[0] + '>' in hit[2]
            elif stage in ('unlink', 'temp_open'): assert CHECKPOINT.quoted(hit[2]) == [TEMPS[index]]
            elif stage == 'rename': assert CHECKPOINT.quoted(hit[2]) == [TEMPS[index], ACTIVE[index]]
            elif stage in ('write', 'file_sync', 'temp_metadata', 'temp_close'): assert '/' + TEMPS[index] + '>' in hit[2]
            elif stage == 'stage_unlink': assert CHECKPOINT.quoted(hit[2]) == [STAGED.STAGED[index]]
            elif stage in ('root_sync', 'cleanup_sync'): assert hit[2].startswith('fsync(' + self.fd + '<')
            else: assert self.root_metadata(hit), (detail, hit)
        record = {**identity(self.path), 'label': label, 'role': role, 'operation': 11,
            'injections': injections, 'selected_baseline': selected, 'observed_faults': [row[2] for row in hits]}
        if role == 'hia': record['native_mapping_closure'] = CHECKPOINT.native_mapping_closure(self.path, input_lengths, complete_capture)
        TRACES.append(record); return record

class FinishRestoreTests(unittest.TestCase):
    def setUp(self):
        SELECTED.append(self._testMethodName); self.baselines = {}; check_pins()
    def tearDown(self): check_pins()
    def check_fence(self, row, role, fd, held):
        PROFILE.fence(fd, held); row['fence_observations'].append({'role': role, 'held': held})
    def expected_files(self, root, intent, bodies, published=0, temps=None, stages=None):
        temps = {} if temps is None else temps
        stages = STAGED.STAGED if stages is None else tuple(stages)
        self.assertEqual(set(path.name for path in root.iterdir()), set(ACTIVE) | {TEMPS[i] for i in temps} | set(stages))
        old = (intent, *SUPPORT.SMALL[1:]); count = 0
        for index, leaf in enumerate(ACTIVE):
            body = bodies[index] if index in ORDER[:published] else old[index]
            SUPPORT.body_equals(root / leaf, body); count += body.length
            self.assertEqual(stat.S_IMODE((root / leaf).stat().st_mode), 0o600)
        for index, body in temps.items():
            SUPPORT.body_equals(root / TEMPS[index], body); count += body.length
        for leaf, body in zip(STAGED.STAGED, STAGED.fixtures()):
            if leaf in stages: SUPPORT.body_equals(root / leaf, body); count += body.length
        return count
    def run_case(self, label, intent=None, bodies=None, status=0, *, request_intent=None,
                 setup=None, inspect=None, followup=None, unchanged=False, published=None,
                 temps=None, stages=None, traced=False, injections=None, selection=None, mutator=None):
        global SERIAL
        SERIAL += 1; label = f'{SERIAL:04d}-{label}'
        intent = marker() if intent is None else intent
        bodies = replacement() if bodies is None else bodies
        requested = intent if request_intent is None else request_intent
        if status and not (unchanged or inspect or published is not None):
            raise ValueError('Each error requires an exact disk postcondition')
        row = {'label': label, 'method': self._testMethodName, 'operation': 11, 'expected_status': status,
            'intent': requested.describe(), 'replacement': [body.describe() for body in bodies],
            'responses': {}, 'partial': True, 'original_only': CONFIG.original_only,
            'complete_response_equal': False, 'complete_recursive_filesystem_equal': False,
            'fence_observations': [], 'trace_files': {}, 'owner_identities': {}}
        ROWS.append(row); paths, traces = {}, {}
        try:
            with roots(intent) as bases, ExitStack() as stack:
                owners = {role: base / 'root' for role, base in bases.items()}
                sessions, descriptors = {}, {}
                for role in roles():
                    fd = os.open(owners[role], os.O_RDONLY | os.O_DIRECTORY)
                    stack.callback(os.close, fd); descriptors[role] = fd
                    row['owner_identities'][role] = PROFILE.owner_identity(fd)
                    prefix = ()
                    if traced: prefix, paths[role] = CHECKPOINT.trace_prefix(label, role, (injections or {}).get(role, []))
                    executable = CONFIG.rust if role == 'original-rust' else CONFIG.native
                    sessions[role] = stack.enter_context(Session(executable, owners[role], role, prefix))
                if setup:
                    changed = setup(bases, owners, descriptors)
                    if changed is not None: owners = changed
                before = {role: SUPPORT.snapshot(base) for role, base in bases.items()}
                for role, session in sessions.items():
                    mutation, errors = {}, []
                    def worker(role=role):
                        try: mutation.update(mutator(role, paths[role], bases[role], owners[role]))
                        except BaseException as error: errors.append(error)
                    thread = threading.Thread(target=worker, daemon=True) if mutator else None
                    if thread: thread.start()
                    try: answer = session.finish_restore(requested, bodies, status)
                    finally:
                        if thread:
                            thread.join(TIMEOUT); self.assertFalse(thread.is_alive(), 'Owned mutation watcher did not finish')
                    if errors: raise errors[0]
                    if mutation: row.setdefault('physical_mutations', {})[role] = mutation
                    row['responses'][role] = answer
                    self.check_fence(row, role, descriptors[role], True)
                    session.inner.profile(row['owner_identities'][role])
                answers = list(row['responses'].values()); self.assertTrue(all(answer == answers[0] for answer in answers))
                row['complete_response_equal'] = len(roles()) == 2
                after = {role: SUPPORT.snapshot(base) for role, base in bases.items()}
                if unchanged: self.assertEqual(before, after)
                row.update(before=before, after=after, unchanged_disk_asserted=unchanged)
                compared = {}
                if inspect:
                    for role in roles(): compared[role] = inspect(bases[role], owners[role], intent, bodies) or 0
                elif not unchanged:
                    for role in roles():
                        compared[role] = self.expected_files(owners[role], intent, bodies,
                            3 if published is None else published, temps,
                            (() if status == 0 else STAGED.STAGED) if stages is None else stages)
                row['directly_compared_expected_filesystem_bytes'] = compared
                if len(roles()) == 2:
                    tree, count = SUPPORT.compare_trees(bases['original-rust'], bases['hia'])
                    row.update(complete_recursive_filesystem_equal=True, filesystem=tree, directly_compared_filesystem_bytes=count)
                if followup:
                    row['followups'] = followup(sessions, bases, owners, descriptors, intent, bodies, row)
                    if len(roles()) == 2:
                        tree, count = SUPPORT.compare_trees(bases['original-rust'], bases['hia'])
                        row.update(final_filesystem=tree, final_directly_compared_filesystem_bytes=count)
                for role, session in sessions.items():
                    self.assertEqual(session.request(4), (0, 0, b'')); session.finish()
                    self.check_fence(row, role, descriptors[role], False)
                row['partial'] = False
        except BaseException as error:
            row['exception'] = repr(error); raise
        finally:
            pending = sys.exc_info()[0] is not None
            for role, path in paths.items():
                if not path.is_file(): continue
                try:
                    trace = Trace(path); traces[role] = trace
                    row['trace_files'][role] = trace.keep(label, role,
                        (injections or {}).get(role, []), (selection or {}).get(role, []),
                        [body.length for body in (requested, *bodies)], not bool(followup))
                except BaseException as error:
                    record = {**identity(path), 'label': label, 'role': role,
                              'trace_parse_error': repr(error), 'partial': row['partial']}
                    TRACES.append(record); row['trace_files'][role] = record
                    if not pending: raise
        return row, traces
    def baseline(self, label='finish-success'):
        if label not in self.baselines: self.baselines[label] = self.run_case(label + '-baseline', traced=True)[1]
        return self.baselines[label]
    def specs(self, traces, kind, index, effect):
        injections, selected = {}, {}
        for role, trace in traces.items():
            spec, detail = trace.inject(kind, index, effect)
            injections[role], selected[role] = [spec], [detail]
        return injections, selected
    def fault(self, label, traces, kind, index, effect, status, **kwargs):
        injections, selected = self.specs(traces, kind, index, effect)
        return self.run_case(label, status=status, traced=True, injections=injections, selection=selected, **kwargs)

    def test_01_small_empty_mixed_binary_replacements(self):
        for index, bodies in enumerate((replacement(), SUPPORT.bundle(b'', b'', b''),
                SUPPORT.bundle(b'', b'\0\xff\x80\n', b''), SUPPORT.bundle(b'\xff', b'', b'\0'))):
            with self.subTest(case=index): self.run_case('replacement-' + str(index), bodies=bodies)

    def test_02_exact_marker_byte_length_and_semantic_boundaries(self):
        for length in (0, 1, 3, 4, 5, 8191, 8192, 8193):
            intent = SUPPORT.Body(length, b'HBR1\0\xff\n')
            with self.subTest(length=length):
                if 4 <= length <= 8192: self.run_case('marker-length-' + str(length), intent=intent)
                else: self.run_case('invalid-marker-' + str(length), request_intent=intent, status=9, unchanged=True)
        for value in (b'HBQ1', b'HBR1other', b'HBR1\0opaque\xfffinish-marke', b'HBR1\0opaque\xfffinish-marker\0'):
            with self.subTest(value=value): self.run_case('marker-mismatch', request_intent=literal(value), status=9, unchanged=True)

    def test_03_three_actual_maximum_payloads_and_complete_bytes(self):
        CHECKPOINT.capacity_preflight()
        bodies = tuple(SUPPORT.Body(MAXIMUM, bytes([41 + index, 0, 255, 147 + index])) for index in range(3))
        row, _ = self.run_case('three-full-width', bodies=bodies)
        for role in roles():
            self.assertEqual(row['responses'][role]['request_bytes'], 40 + marker().length + 3 * MAXIMUM)
            self.assertEqual(row['directly_compared_expected_filesystem_bytes'][role], 3 * MAXIMUM)
        row.update(complete_input_replacement_bytes_per_role=3 * MAXIMUM,
            complete_replacement_file_bytes_compared_per_role=3 * MAXIMUM, hash_only_comparison=False)

    def test_04_full_captured_semantically_invalid_intent_checks_root_first(self):
        intent = SUPPORT.Body(MAXIMUM, b'HBR1\0\xfflarge-intent')
        row, traces = self.run_case('maximum-captured-invalid-intent', request_intent=intent, status=9, unchanged=True, traced=True)
        for role, trace in traces.items():
            self.assertEqual(row['responses'][role]['request_bytes'], 40 + MAXIMUM + sum(body.length for body in replacement()))
            self.assertEqual(len([entry for entry in trace.window if trace.root_metadata(entry)]), 1)
            self.assertFalse(any(entry[1] in ('openat', 'unlinkat', 'renameat', 'renameat2', 'fsync') for entry in trace.window))
        injections, selected = {}, {}
        for role, trace in traces.items():
            target = next(entry for entry in trace.window if trace.root_metadata(entry))
            ordinal = sum(entry[1] == target[1] for entry in trace.calls if entry[0] <= target[0])
            injections[role] = [target[1] + ':error=EIO:when=' + str(ordinal)]
            selected[role] = [{'stage': 'method_root', 'artifact': 0, 'effect': 'error=EIO',
                'syscall': target[1], 'ordinal': ordinal, 'baseline_trace_sha256': digest(trace.raw),
                'baseline_line_number': target[0] + 1, 'baseline_line': target[2]}]
        self.run_case('large-invalid-intent-root-error-priority', request_intent=intent, status=5,
                      unchanged=True, traced=True, injections=injections, selection=selected)

    def test_05_current_marker_missing_type_links_and_capacity(self):
        for kind, expected in (('missing', 3), ('directory', 5), ('symlink', 5), ('hardlink', 5), ('fifo', 5), ('oversize', 10)):
            def setup(bases, owners, descriptors, kind=kind):
                for role, root in owners.items():
                    path = root / ACTIVE[0]; path.unlink()
                    if kind == 'directory': path.mkdir(mode=0o700)
                    elif kind == 'symlink':
                        (bases[role] / 'sentinel').write_bytes(b'unrelated'); path.symlink_to('../sentinel')
                    elif kind == 'hardlink':
                        target = bases[role] / 'sentinel'; target.write_bytes(b'HBR1outside'); os.link(target, path)
                    elif kind == 'fifo': os.mkfifo(path, 0o600)
                    elif kind == 'oversize':
                        with path.open('xb') as stream: stream.truncate(MAXIMUM + 1)
            with self.subTest(kind=kind): self.run_case('current-' + kind, setup=setup, status=expected, unchanged=True)

    def test_06_descriptor_anchor_survives_root_path_replacement(self):
        def setup(bases, owners, descriptors):
            moved = {}
            for role, root in owners.items():
                destination = bases[role] / 'anchored'; root.rename(destination); moved[role] = destination
                root.mkdir(mode=0o700); (root / 'sentinel').write_bytes(b'unrelated replacement root')
            return moved
        self.run_case('anchored-rename', setup=setup, traced=True)

    def test_07_actual_read_then_ledger_journal_snapshot_and_cleanup_order(self):
        for trace in self.baseline().values():
            previous = trace.stage('read_close')[0]
            self.assertLess(trace.stage('read_metadata')[0], trace.stage('read')[0])
            self.assertLess(trace.stage('read_eof')[0], previous)
            for index in ORDER:
                positions = [trace.stage(kind, index)[0] for kind in
                    ('commit_root', 'unlink_guard', 'unlink', 'temp_open_guard', 'temp_open',
                     'temp_metadata', 'temp_post_open_guard', 'write', 'file_sync', 'temp_close',
                     'second_commit_root', 'rename_guard', 'rename', 'sync_guard', 'root_sync', 'post_sync_guard')]
                self.assertEqual(positions, sorted(positions)); self.assertLess(previous, positions[0]); previous = positions[-1]
            for index in range(6):
                guard, unlink = trace.stage('stage_guard', index)[0], trace.stage('stage_unlink', index)[0]
                self.assertLess(previous, guard); self.assertLess(guard, unlink); previous = unlink
            self.assertLess(previous, trace.stage('cleanup_sync_guard')[0])
            self.assertLess(trace.stage('cleanup_sync')[0], trace.stage('cleanup_post_sync_guard')[0])
            self.assertLess(trace.stage('cleanup_post_sync_guard')[0], trace.stage('reply')[0])

    def test_08_marker_root_open_metadata_errors(self):
        traces = self.baseline()
        for kind in ('method_root', 'read_root', 'read_open_guard', 'read_open', 'read_guard_metadata', 'read_post_open_guard', 'read_metadata'):
            for effect in ('error=EIO', 'error=EINTR'):
                with self.subTest(stage=kind, effect=effect):
                    self.fault('marker-' + kind + '-' + effect, traces, kind, 0, effect, 5, unchanged=True)

    def test_09_marker_read_retry_error_eof_and_close(self):
        traces = self.baseline()
        for kind in ('read', 'read_eof'):
            self.fault(kind + '-interrupted', traces, kind, 0, 'error=EINTR', 0)
            self.fault(kind + '-io', traces, kind, 0, 'error=EIO', 5, unchanged=True)
        self.fault('early-marker-eof', traces, 'read', 0, 'retval=0', 4, unchanged=True)
        for error in ('EIO', 'EINTR'):
            self.fault('marker-drop-' + error, traces, 'read_close', 0, 'error=' + error, 0)

    def test_10_each_commit_preparation_failure_preserves_exact_prefix(self):
        traces = self.baseline(); bodies = replacement()
        for published, index in enumerate(ORDER):
            for kind in ('commit_root', 'unlink_guard', 'unlink', 'temp_open_guard', 'temp_open',
                         'temp_metadata', 'temp_post_open_guard', 'second_commit_root'):
                temps = {index: literal(b'')} if kind in ('temp_metadata', 'temp_post_open_guard') else {}
                if kind == 'second_commit_root': temps = {index: bodies[index]}
                with self.subTest(index=index, stage=kind):
                    self.fault('prepare-' + str(index) + '-' + kind, traces, kind, index, 'error=EIO', 5,
                               published=published, temps=temps)

    def test_11_write_and_file_sync_cleanup_current_temp_only(self):
        traces = self.baseline()
        for published, index in enumerate(ORDER):
            for kind, effect in (('write', 'error=EIO'), ('write', 'retval=0'), ('file_sync', 'error=EIO')):
                with self.subTest(index=index, stage=kind, effect=effect):
                    row, observed = self.fault('write-cleanup-' + str(index) + '-' + kind + '-' + effect,
                        traces, kind, index, effect, 5, published=published)
                    for trace in observed.values():
                        writes = trace.file_rows(TEMPS[index], ('write', 'fsync'))
                        failed = next(entry for entry in writes if '(INJECTED)' in entry[2])
                        cleanup = [entry for entry in trace.window if entry[0] > failed[0]
                            and entry[1] == 'unlinkat' and CHECKPOINT.quoted(entry[2]) == [TEMPS[index]]]
                        closed = trace.file_rows(TEMPS[index], ('close',))
                        self.assertEqual(len(cleanup), 1); self.assertEqual(len(closed), 1)
                        self.assertLess(failed[0], cleanup[0][0]); self.assertLess(cleanup[0][0], closed[0][0])
            self.fault('write-retry-' + str(index), traces, 'write', index, 'error=EINTR', 0)
        stale = {index: literal(('stale-temp-' + str(index)).encode()) for index in range(3)}
        def setup(bases, owners, descriptors):
            for root in owners.values():
                STAGED.write_bodies(root, tuple(stale.values()), TEMPS)
        self.fault('failed-ledger-retains-other-existing-temporaries', traces, 'write', 1, 'error=EIO', 5,
                   setup=setup, published=0, temps={0: stale[0], 2: stale[2]})

    def test_12_file_and_directory_fsync_interruptions_retry(self):
        traces = self.baseline()
        for index in ORDER:
            for kind in ('file_sync', 'root_sync'):
                with self.subTest(index=index, stage=kind):
                    _, observed = self.fault('sync-retry-' + kind + '-' + str(index), traces, kind, index, 'error=EINTR', 0)
                    for trace in observed.values():
                        failures = [row for row in trace.window if row[1] == 'fsync' and '(INJECTED)' in row[2]]
                        self.assertEqual(len(failures), 1)
                        subsequent = next(row for row in trace.window if row[0] > failures[0][0] and row[1] == 'fsync')
                        self.assertEqual(subsequent[2].split(')', 1)[0], failures[0][2].split(')', 1)[0])
                        self.assertEqual(CHECKPOINT.result_value(subsequent), 0)
        _, observed = self.fault('cleanup-sync-retry', traces, 'cleanup_sync', 0, 'error=EINTR', 0)
        for trace in observed.values():
            failed = next(row for row in trace.window if row[1] == 'fsync' and '(INJECTED)' in row[2])
            following = next(row for row in trace.window if row[0] > failed[0])
            self.assertEqual(following[1], 'fsync')
            self.assertEqual(following[2].split(')', 1)[0], failed[2].split(')', 1)[0])
            self.assertEqual(CHECKPOINT.result_value(following), 0)

    def test_13_first_and_later_publication_uncertainty(self):
        traces = self.baseline(); bodies = replacement()
        for prefix, index in enumerate(ORDER):
            for kind in ('rename_guard', 'rename', 'sync_guard', 'root_sync', 'post_sync_guard'):
                already_renamed = kind in ('sync_guard', 'root_sync', 'post_sync_guard')
                with self.subTest(index=index, stage=kind):
                    self.fault('uncertain-' + str(index) + '-' + kind, traces, kind, index, 'error=EIO', 11,
                        published=prefix + int(already_renamed), temps={} if already_renamed else {index: bodies[index]})

    def test_14_all_staging_cleanup_and_final_sync_failures_are_ignored(self):
        traces = self.baseline()
        for index in range(6):
            for kind in ('stage_guard', 'stage_unlink'):
                with self.subTest(stage=kind, index=index):
                    self.fault('ignored-' + kind + '-' + str(index), traces, kind, index, 'error=EIO', 0,
                               stages=(STAGED.STAGED[index],))
        for kind in ('cleanup_sync_guard', 'cleanup_sync', 'cleanup_post_sync_guard'):
            self.fault('ignored-' + kind, traces, kind, 0, 'error=EIO', 0)

    def test_15_partial_retry_and_completed_marker_is_stale(self):
        def followup(sessions, bases, owners, descriptors, intent, bodies, row):
            answers = {}
            for role, session in sessions.items():
                first = session.finish_restore(intent, bodies)
                self.expected_files(owners[role], intent, bodies, 3, stages=())
                second = session.finish_restore(intent, bodies, 9)
                self.expected_files(owners[role], intent, bodies, 3, stages=())
                self.check_fence(row, role, descriptors[role], True)
                answers[role] = [first, second]
            values = list(answers.values()); self.assertTrue(all(value == values[0] for value in values))
            return {'complete_followup_equal': len(roles()) == 2, 'responses': answers}
        traces = self.baseline()
        for prefix, index in enumerate(ORDER):
            self.fault('retry-retained-marker-' + str(index), traces, 'rename', index, 'error=EIO', 11,
                published=prefix, temps={index: replacement()[index]}, followup=followup)

    def framing_case(self, label, raw, status=MALFORMED, clean_eof=False, exit_code=64):
        global SERIAL
        SERIAL += 1; label = f'{SERIAL:04d}-{label}'
        row = {'label': label, 'method': self._testMethodName, 'operation': 11, 'responses': {},
            'partial': True, 'original_only': CONFIG.original_only, 'framing_only': True,
            'complete_response_equal': False, 'complete_recursive_filesystem_equal': False,
            'fence_observations': [], 'trace_files': {},
            'expected_status': status, 'expected_exit': 0 if clean_eof else exit_code,
            'observed_exits': {}}
        ROWS.append(row)
        with roots(marker()) as bases, ExitStack() as stack:
            before = {role: SUPPORT.snapshot(base) for role, base in bases.items()}
            for role in roles():
                root = bases[role] / 'root'; fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                stack.callback(os.close, fd)
                prefix, path = CHECKPOINT.trace_prefix(label, role, [])
                executable = CONFIG.rust if role == 'original-rust' else CONFIG.native
                with Session(executable, root, role, prefix) as session:
                    self.check_fence(row, role, fd, True)
                    if clean_eof:
                        self.assertEqual(raw, b''); session.finish(); answer = {'clean_eof': True, 'exit': 0}
                    else:
                        answer = CHECKPOINT.Session.exchange(session.inner, [raw], status, truncate=True, operation='finish-framing')
                        try: session.finish(exit_code)
                        finally: row['observed_exits'][role] = session.proc.returncode
                    self.check_fence(row, role, fd, False); row['responses'][role] = answer
                window, started = [], False
                for line in path.read_text().splitlines():
                    if re.match(r'write\(1(?:<|,)', line) and '"HJR1' in line:
                        if started: break
                        started = True; continue
                    if started: window.append(line)
                self.assertFalse(any(re.match(r'(?:open|openat|fstat|newfstatat|statx|unlinkat|renameat|renameat2|fsync|ftruncate)\(', line) for line in window))
                item = {**identity(path), 'label': label, 'role': role, 'no_backend_method_observations_after_handshake': True}
                if role == 'hia': item['native_mapping_closure'] = CHECKPOINT.native_mapping_closure(path, (), False)
                TRACES.append(item); row['trace_files'][role] = item
            answers = list(row['responses'].values()); self.assertTrue(all(answer == answers[0] for answer in answers))
            self.assertEqual(before, {role: SUPPORT.snapshot(base) for role, base in bases.items()})
            if len(roles()) == 2:
                tree, count = SUPPORT.compare_trees(bases['original-rust'], bases['hia'])
                row.update(complete_response_equal=True, complete_recursive_filesystem_equal=True,
                           filesystem=tree, directly_compared_filesystem_bytes=count)
            row.update(partial=False, filesystem_unchanged=True)

    def test_16_wire_bounds_magic_unknown_and_all_truncated_fields(self):
        lengths = tuple(body.length for body in replacement())
        fixed = packet(lengths); extra = struct.pack('<Q', marker().length)
        for index in range(3):
            for size in (MAXIMUM + 1, (1 << 64) - 1):
                oversized = list(lengths); oversized[index] = size
                self.framing_case('replacement-wire-cap-' + str(index) + '-' + str(size), packet(oversized), 10, exit_code=0)
        self.framing_case('intent-wire-cap', fixed + struct.pack('<Q', MAXIMUM + 1), 10, exit_code=0)
        self.framing_case('invalid-magic', packet(magic=b'BAD!'))
        self.framing_case('unknown-twelve', packet(op=12))
        for count in range(1, 32): self.framing_case('short-fixed-' + str(count), fixed[:count])
        for count in range(8): self.framing_case('short-intent-size-' + str(count), fixed + extra[:count])
        prefix = fixed + extra
        for index, body in enumerate((marker(), *replacement())):
            raw = b''.join(body.chunks())
            self.framing_case('short-captured-body-' + str(index), prefix + raw[:-1])
            prefix += raw
        self.framing_case('clean-input-eof', b'', clean_eof=True)

    def test_17_stdout_eintr_retries_after_durable_commit(self):
        self.fault('stdout-interrupted', self.baseline(), 'reply', 0, 'error=EINTR', 0)

    def terminal_case(self, label, *, closed_stdout=False, injections=None, selection=None):
        global SERIAL
        SERIAL += 1; label = f'{SERIAL:04d}-{label}'
        intent, bodies = marker(), replacement()
        row = {'label': label, 'method': self._testMethodName, 'operation': 11, 'responses': {},
            'partial': True, 'original_only': CONFIG.original_only, 'expected_exit': 74,
            'complete_response_equal': False, 'complete_recursive_filesystem_equal': False,
            'complete_terminal_output_prefix_equal': False, 'fence_observations': [], 'trace_files': {},
            'actual_closed_stdout': closed_stdout, 'expected_prefix_bytes': 0, 'successful_response_claimed': False}
        ROWS.append(row); paths = {}
        try:
            with roots(intent) as bases, ExitStack() as stack:
                sessions, descriptors = {}, {}
                for role in roles():
                    root = bases[role] / 'root'; fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                    stack.callback(os.close, fd); descriptors[role] = fd
                    prefix, paths[role] = CHECKPOINT.trace_prefix(label, role, (injections or {}).get(role, []))
                    executable = CONFIG.rust if role == 'original-rust' else CONFIG.native
                    sessions[role] = stack.enter_context(Session(executable, root, role, prefix))
                    self.check_fence(row, role, fd, True)
                for role, session in sessions.items():
                    start = time.monotonic(); deadline = start + TIMEOUT
                    if closed_stdout: session.proc.stdout.close(); session.proc.stdout = None
                    sent = session.inner.write_parts(finish_parts(intent, bodies), deadline)
                    session.proc.stdin.close(); session.proc.stdin = None
                    stdout, stderr = session.proc.communicate(timeout=max(0.001, deadline - time.monotonic()))
                    session.inner.closed = True
                    self.assertEqual((session.proc.returncode, stderr), (74, b''))
                    if closed_stdout: self.assertIsNone(stdout)
                    else: self.assertEqual(stdout, b'')
                    self.assertLessEqual(time.monotonic() - start, TIMEOUT)
                    self.check_fence(row, role, descriptors[role], False)
                    compared = self.expected_files(bases[role] / 'root', intent, bodies, 3, stages=())
                    answer = {'exit': 74, 'stdout_hex': (stdout or b'').hex(), 'stderr_hex': stderr.hex(),
                        'committed_file_bytes_compared': compared, **sent}
                    row['responses'][role] = answer
                    FIXTURES.OBSERVATIONS.append({'role': role, 'operation': 'finish-output-failure', **answer,
                        'whole_exchange_seconds': time.monotonic() - start, 'single_whole_exchange_deadline_seconds': TIMEOUT})
                answers = list(row['responses'].values()); self.assertTrue(all(answer == answers[0] for answer in answers))
                if len(roles()) == 2:
                    tree, count = SUPPORT.compare_trees(bases['original-rust'], bases['hia'])
                    row.update(complete_terminal_output_prefix_equal=True, complete_recursive_filesystem_equal=True,
                        filesystem=tree, directly_compared_filesystem_bytes=count)
                row['partial'] = False
        except BaseException as error:
            row['exception'] = repr(error); raise
        finally:
            pending = sys.exc_info()[0] is not None
            for role, path in paths.items():
                if not path.is_file(): continue
                try:
                    trace = Trace(path, terminal=True)
                    record = trace.keep(label, role, (injections or {}).get(role, []),
                        (selection or {}).get(role, []), [body.length for body in (intent, *bodies)])
                    writes = [entry for entry in trace.calls if entry[0] > trace.begin and re.match(r'write\(1(?:<|,)', entry[2])]
                    self.assertEqual(len(writes), 1, 'Terminal receipt failure was retried or flushed at exit')
                    self.assertLessEqual(CHECKPOINT.result_value(writes[0]), 0)
                    if closed_stdout: self.assertIn('EPIPE', writes[0][2])
                    for index in ORDER: self.assertLess(trace.stage('rename', index)[0], writes[0][0])
                    self.assertLess(trace.stage('cleanup_post_sync_guard')[0], writes[0][0])
                    record.update(no_stdout_retry_or_hidden_exit_flush=True, committed_state_preserved=True,
                        exact_trace_bytes_match_observed_pipe_bytes=True, actual_stdout_EPIPE_observed=closed_stdout)
                    row['trace_files'][role] = record
                except BaseException as error:
                    item = {**identity(path), 'label': label, 'role': role, 'trace_parse_error': repr(error)}
                    TRACES.append(item); row['trace_files'][role] = item
                    if not pending: raise

    def test_18_stdout_error_zero_and_actual_epipe_keep_committed_state(self):
        traces = self.baseline()
        for effect in ('error=EIO', 'retval=0'):
            injections, selected = self.specs(traces, 'reply', 0, effect)
            self.terminal_case('terminal-' + effect, injections=injections, selection=selected)
        self.terminal_case('actual-closed-stdout', closed_stdout=True)

def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None: raise ImportError(path)
    module = importlib.util.module_from_spec(spec); sys.modules[name] = module
    spec.loader.exec_module(module); return module

def main():
    global CONFIG
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('rust', 'rust-identity', 'rust-execution', 'rust-wire', 'rustc', 'repository',
                 'fixtures', 'initialize-fixtures', 'checkpoint-fixtures', 'profile-fixtures', 'staged-fixtures', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('rust-identity-sha256', 'rust-execution-sha256'): parser.add_argument('--' + name, required=True)
    for name in ('native', 'native-build'): parser.add_argument('--' + name, type=Path)
    parser.add_argument('--native-build-sha256')
    parser.add_argument('--strace', type=Path, default=Path('/usr/bin/strace'))
    parser.add_argument('--original-only', action='store_true')
    parser.add_argument('--only', action='append', default=[])
    args = parser.parse_args()
    if not args.original_only and not all((args.native, args.native_build, args.native_build_sha256)):
        parser.error('Paired mode requires native ELF, build receipt and external SHA256')
    for key, value in vars(args).items():
        if isinstance(value, Path): setattr(args, key, value.absolute())
    for value in (args.rust_identity_sha256, args.rust_execution_sha256, args.native_build_sha256):
        if value is not None and not re.fullmatch('[0-9a-f]{64}', value): parser.error('Expected exact lowercase SHA256')
    CONFIG = args
    args.output.mkdir(mode=0o700); (args.output / 'fixtures').mkdir(mode=0o700)
    configure_support(load_module('_finish_staged_support', args.staged_fixtures),
        load_module('_finish_profile_support', args.profile_fixtures),
        load_module('_finish_checkpoint_support', args.checkpoint_fixtures),
        load_module('_finish_shared_support', args.fixtures),
        load_module('_finish_initialize_support', args.initialize_fixtures))
    reset()
    report = {'schema': 'heptabao.journal.finish-restore.actual-sessions.v1', 'status': 'RUNNING',
        'original_only': args.original_only, 'native_executed': not args.original_only,
        'runtime_timeout_seconds_per_exchange': TIMEOUT, 'module_deadline_seconds': 180,
        'cleanup_deadline_seconds': CLEANUP_TIMEOUT, 'runtime_PATH': '', 'per_artifact_limit': MAXIMUM,
        'maximum_request_wire_bytes': 40 + 4 * MAXIMUM, 'maximum_reply_wire_bytes': 16,
        'maximum_intent_capture_bytes': MAXIMUM, 'maximum_semantically_valid_intent_bytes': 8192,
        'complete_final_files_compared_directly': True, 'python_implements_backend_policy': False,
        'whole_backend_replaced': False, 'production_server_activated': False,
        'candidate_bound_full_CI': False, 'injected_syscall_failure_is_not_physical_disk_failure': True}
    started = time.monotonic(); result = None; error = None
    try:
        admit_inputs(args)
        available = unittest.defaultTestLoader.getTestCaseNames(FinishRestoreTests)
        selected = args.only or available
        if len(selected) != len(set(selected)) or any(name not in available for name in selected):
            raise ValueError('Unknown or duplicate method')
        complete = selected == available
        report.update(available_methods=available, requested_methods=selected, complete_method_matrix=complete)
        result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(FinishRestoreTests(name) for name in selected))
        check_pins()
        assert time.monotonic() - started < 180, 'Unchanged 180-second module budget exceeded'
        success = result.wasSuccessful() and not result.skipped and all(not row['partial'] for row in ROWS)
        report['status'] = (('ORIGINAL_ONLY_' if args.original_only else '') + ('PASS' if complete else 'PARTIAL_PASS')) if success else 'FAIL'
    except BaseException as exc:
        error = exc; report.update(status='FAIL', exception=repr(exc), traceback=traceback.format_exc())
    finally:
        try: check_pins()
        except BaseException as exc:
            report.update(status='FAIL', final_binding_error=repr(exc)); error = error or exc
        report.update(elapsed_seconds=time.monotonic() - started, tests_run=result.testsRun if result else 0,
            failures=[[str(test), detail] for test, detail in result.failures] if result else [],
            errors=[[str(test), detail] for test, detail in result.errors] if result else [],
            skips=[[str(test), detail] for test, detail in result.skipped] if result else [],
            selected_methods=list(SELECTED), paired_observations=ROWS, syscall_evidence=TRACES,
            raw_session_events=list(FIXTURES.OBSERVATIONS), owned_process_cleanup=list(CLEANUPS),
            paired_observation_count=sum((row.get('complete_response_equal') is True or
                row.get('complete_terminal_output_prefix_equal') is True) and
                row.get('complete_recursive_filesystem_equal') is True for row in ROWS),
            complete_wire_response_pair_count=sum(row.get('complete_response_equal') is True and
                row.get('complete_recursive_filesystem_equal') is True for row in ROWS),
            complete_terminal_pair_count=sum(row.get('complete_terminal_output_prefix_equal') is True and
                row.get('complete_recursive_filesystem_equal') is True for row in ROWS),
            method_fence_check_count=sum(len(row.get('fence_observations', [])) for row in ROWS), binding=BINDING,
            pinned_inputs={str(path): {'bytes': len(raw), 'sha256': digest(raw)} for path, raw in PINS.items()})
        with (args.output / 'verification.json').open('x') as stream:
            json.dump(report, stream, sort_keys=True, indent=2); stream.write('\n')
        print(json.dumps({key: report[key] for key in ('status', 'tests_run', 'paired_observation_count',
              'method_fence_check_count', 'elapsed_seconds')}), flush=True)
    return 0 if report['status'].endswith('PASS') and error is None else 1

if __name__ == '__main__': raise SystemExit(main())
