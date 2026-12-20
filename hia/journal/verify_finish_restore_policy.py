"""Source-bound injected observations for FileBackend::finish_restore.

The complete Core and fixed native image receive identical observations. This
fixture calls local functions; real filesystem and original Rust method sessions
are separate gates. Maximum payload checks here use scalar boundary observations.
"""
from pathlib import Path
import argparse, ctypes, gzip, hashlib, json, os, re, struct, sys, time, traceback, types

MASK, MAXIMUM = (1 << 64) - 1, 64 << 20
OUT, COMPONENT, INTENT_BYTES, REQUEST, REPLY, LEAF, STAT = 262208, 131072, 204800, 262144, 262176, 262192, 256
PHASE, OP, EXPECTED, TARGET, LENGTH, OFFSET, NEXT = range(0, 56, 8)
ROOTDEV, ROOTINO, RESULT, FLAGS, REPLYLEN, END, IO_LENGTH, EXIT, MODE = 72, 80, 96, 104, 112, 120, 128, 136, 160
SIZES, INDEX, PUBLISHED = 216, 240, 248
INTENT_LENGTH, CAPTURE_INDEX, COOKIE, BORROWED, ERROR, CLOSE_CONTINUE, CLEAN_INDEX = range(704, 760, 8)
COOKIE_VALUE, ENTRY = 0x31465248, 'durable_restore_finish_step'
ACTIVE = (b'state.hbs', b'ledger.hbl', b'journal.hbj')
TEMP = (b'state.tmp', b'ledger.tmp', b'journal.tmp')
STAGES = tuple(prefix + leaf for prefix in (b'restore-old-', b'restore-new-') for leaf in ACTIVE)
ORIGINAL = {
 'crates/heptabao-durable-service/src/backend.rs': '5b76115a11625e18142ebbc2a04ca4c21d88f2c73735b354cb8c5e35eda29f87',
 'crates/heptabao-durable-service/src/backend/restore.rs': '74c1276b3178143f415d7a6c94e6079c103999f1f8c882c704aad954fb80b29c',
 'crates/heptabao-filesystem-guard/src/lib.rs': '7de45d9839a55ba9e1f2fc60535840f241f8366c4b8273a3e90e27a0164864fd',
 'crates/heptabao-filesystem-guard/src/relative.rs': 'be660bea286be359f4883615c4982f2ebfc4e021b929e13dc133d5cae3017a91',
}
def sha(raw): return hashlib.sha256(raw).hexdigest()
def get(raw, at): return struct.unpack_from('<Q', raw, at)[0]
def put(raw, at, value): struct.pack_into('<Q', raw, at, value & MASK)
def clone(values): return bytes(values[0]), bytearray(values[1]), bytearray(values[2])
def status(values): return struct.unpack_from('<I', values[1], REPLY + 4)[0]
def name(out, at): return bytes(out[at:at + 32]).split(b'\0', 1)[0]

def root_stat(work, result=0, device=None, inode=None, kind=0x4000):
 put(work, RESULT, result)
 for at, value in ((0, get(work, ROOTDEV) if device is None else device),
                   (8, get(work, ROOTINO) if inode is None else inode), (16, 1), (24, kind)):
  put(work, STAT + at, value)

def file_stat(work, length=0, result=0, kind=0x8000, links=1):
 put(work, RESULT, result)
 for at, value in ((0, 17), (8, 29), (16, links), (24, kind), (48, length)):
  put(work, STAT + at, value)

def state(fields=(3, 5, 7), operation=11, phase=10, result=32, mode=0, magic=b'HJQ1'):
 root = b'/fixture/finish-restore-owned-root'
 out, work = bytearray(b'\xa5' * OUT), bytearray(1024)
 out[:len(root)] = root; out[len(root)] = 0
 out[LEAF:LEAF + 12] = b'journal.hbj\0'
 out[REQUEST:REQUEST + 32] = magic + struct.pack('<IQQQ', operation, *fields)
 for at, value in ((PHASE, phase), (OP, 8), (56, len(root)), (64, 1), (ROOTDEV, 17),
                   (ROOTINO, 19), (RESULT, result), (MODE, mode)):
  put(work, at, value)
 return root, out, work

class Engine:
 def __init__(self, core, legacy_core, native, report, started):
  self.core, self.legacy_core, self.native, self.report, self.started = core, legacy_core, native, report, started
 @staticmethod
 def core_call(core, entry, before):
  from hepta.hia_program_runtime import _Machine, _Owner, _View
  machine = _Machine(core, 8000000, 16 * 1024 * 1024, None, 256)
  owners = [_Owner(-i - 1, bytearray(value)) for i, value in enumerate(before)]
  views = [_View(owner, i != 0) for i, owner in enumerate(owners)]
  returned = machine.invoke(machine.functions[entry], views)
  after = [bytes(owner.data) for owner in owners]
  assert len(returned) == 1 and not machine.owners and not machine.chains
  assert machine.loans_started == machine.loans_ended
  assert all(owner.active and view.active for owner, view in zip(owners, views))
  assert before[0] == after[0]
  resources = machine.report(entry, 'returned', returned, external_roots=tuple(owners))['resources']
  return returned[0], after, resources
 def invoke(self, label, values, expected=None, *, atomic=False, category='method_phase', legacy=False):
  assert time.monotonic() - self.started < 180, 'unchanged 180-second module budget exceeded'
  before = [bytes(value) for value in values]
  result, after, resources = self.core_call(self.core, ENTRY, before)
  if self.native is not None:
   buffers = [ctypes.create_string_buffer(value, max(1, len(value))) for value in before]
   native_result = self.native._entry(*[part for buffer, value in zip(buffers, before) for part in (buffer, len(value))])
   actual = [buffer.raw[:len(value)] for buffer, value in zip(buffers, before)]
   assert native_result == result and actual == after, (label, native_result, result)
  if legacy:
   previous_result, previous_after, _ = self.core_call(self.legacy_core, 'durable_restore_step', before)
   assert result == previous_result and after == previous_after, (label, 'old entry changed')
  if expected is not None: assert result == expected, (label, result, expected)
  if atomic: assert before == after, (label, 'private refusal or borrowed call mutated buffers')
  self.report['cases'].append({'label': label, 'category': category, 'result': result,
   'input_sha256': [sha(value) for value in before], 'output_sha256': [sha(value) for value in after],
   'native_compared': self.native is not None, 'legacy_compared': legacy, 'resources': resources})
  return result, clone(after)

class Driver:
 def __init__(self, engine, intent=b'HBR1\0finish\xffmarker', replacement=(b'S\0N', b'new-ledger', b'new\xffjournal'),
              *, current=None, read_stride=65536, write_stride=65536):
  self.engine, self.intent, self.replacement = engine, intent, tuple(replacement)
  self.current = intent if current is None else current
  self.read_stride, self.write_stride, self.cache = read_stride, write_stride, {}
 def observe(self, action, values):
  out, work = values[1:]; phase, index = get(work, PHASE), get(work, INDEX)
  if action == 41:
   assert phase == 120
   put(out, COMPONENT, len(self.intent)); put(work, RESULT, 8)
  elif action == 42:
   assert phase == 121
   capture_index = get(work, CAPTURE_INDEX); body = (self.intent, *self.replacement)[capture_index]
   assert get(work, LENGTH) == len(body) == get(work, IO_LENGTH)
   if capture_index == 0: out[INTENT_BYTES:INTENT_BYTES + min(len(body), 8192)] = body[:8192]
   put(work, RESULT, len(body))
  elif action == 4: root_stat(work)
  elif action == 7:
   assert name(out, LEAF) == (ACTIVE[0] if phase == 125 else TEMP[index])
   assert get(work, FLAGS) == (0xA0800 if phase == 125 else 0xA08C1)
   put(work, RESULT, 7)
  elif action == 8:
   assert phase in (126, 128, 137)
   file_stat(work, len(self.current) if phase in (126, 128) else 0)
  elif action == 13:
   assert phase == 129 and get(work, IO_LENGTH) == MAXIMUM + 1 - get(work, OFFSET)
   put(work, RESULT, min(self.read_stride, max(0, len(self.current) - get(work, OFFSET))))
  elif action == 43:
   assert phase == 130 and get(work, CLOSE_CONTINUE) == 1 and get(work, OFFSET) == len(self.current)
   put(work, BORROWED, 1)
   result, _ = self.engine.invoke('borrow complete snapshot', (self.current, out, work),
                                  int(self.current == self.intent), atomic=True, category='borrowed_equality')
   put(work, BORROWED, 0); put(work, RESULT, result)
  elif action == 44:
   assert phase == 139 and index == (1, 2, 0)[get(work, PUBLISHED)]
   assert get(work, LENGTH) == len(self.replacement[index])
   assert get(work, IO_LENGTH) == get(work, LENGTH) - get(work, OFFSET)
   put(work, RESULT, min(self.write_stride, get(work, IO_LENGTH)))
  elif action == 19:
   assert name(out, COMPONENT) == (STAGES[index] if phase == 150 else TEMP[index])
   put(work, RESULT, 0)
  elif action == 28:
   assert phase == 145 and name(out, COMPONENT) == TEMP[index] and name(out, LEAF) == ACTIVE[index]
   put(work, RESULT, 0)
  elif action in (12, 20, 29): put(work, RESULT, 0)
  else: raise AssertionError(('unexpected action', action, phase))
 def walk(self, label, values, action, expected_status=0, patch=None, cache=False, terminal=False):
  trace, injections = [], []
  for step in range(512):
   if action in (15, 17): break
   assert action not in (0xFFFFFFFF, 16, 36), (label, 'method escaped', action, get(values[2], PHASE))
   values = clone(values); work = values[2]
   phase, index, published = get(work, PHASE), get(work, INDEX), get(work, PUBLISHED)
   row = {'action': action, 'phase': phase, 'index': index, 'published': published,
    'offset': get(work, OFFSET), 'length': get(work, LENGTH), 'io_length': get(work, IO_LENGTH),
    'capture_index': get(work, CAPTURE_INDEX), 'clean_index': get(work, CLEAN_INDEX),
    'leaf': name(values[1], LEAF).decode('ascii', 'replace'),
    'component': name(values[1], COMPONENT).decode('ascii', 'replace')}
   if cache: self.cache.setdefault((phase, index, published), (action, clone(values)))
   self.observe(action, values)
   if patch is not None and patch(row, values, injections):
    injections.append({'step': step, 'phase': phase, 'index': index, 'result': get(work, RESULT)})
   row['observation'] = get(work, RESULT)
   action, values = self.engine.invoke(label + ' #' + str(step), values)
   row['returned'] = action; trace.append(row)
  else: raise AssertionError((label, 'did not terminate'))
  assert status(values) == expected_status, (label, status(values), expected_status)
  assert values[1][REPLY:REPLY + 4] == b'HJR1'
  assert get(values[1], REPLY + 8) == 0 and get(values[2], REPLYLEN) == 16
  assert get(values[2], PHASE) == (24 if terminal else 9)
  assert get(values[2], END) == int(terminal) and get(values[2], COOKIE) == 0
  assert name(values[1], LEAF) == b'journal.hbj' and action == (17 if terminal else 15)
  if terminal: assert get(values[2], EXIT) == 64
  self.engine.report.setdefault('scenarios', []).append({'label': label, 'status': expected_status, 'terminal': terminal,
   'actions': trace, 'injections': injections, 'final_sha256': [sha(bytes(value)) for value in values]})
  return trace, values
 def start(self, label, *, cache=False, expected_status=0):
  action, values = self.engine.invoke(label + ' header', state(tuple(map(len, self.replacement))), 41)
  return self.walk(label, values, action, expected_status, cache=cache)
 def saved(self, phase, index=None, published=None):
  options = [(key, value) for key, value in self.cache.items()
   if key[0] == phase and (index is None or key[1] == index) and (published is None or key[2] == published)]
  assert len(options) == 1, (phase, index, published, [key for key, _ in options])
  action, values = options[0][1]
  return action, clone(values)
 def fault(self, label, phase, expected_status, *, index=None, published=None, result=-5,
           stat_at=None, stat_value=0, extra=None, cache=False):
  action, values = self.saved(phase, index, published)
  def patch(row, current, injections):
   if injections: return False
   put(current[2], RESULT, result)
   if stat_at is not None: put(current[2], STAT + stat_at, stat_value)
   if extra is not None: extra(current)
   return True
  return self.walk(label, values, action, expected_status, patch, cache)

def observed(driver, phase, index=None, published=None):
 action, values = driver.saved(phase, index, published); driver.observe(action, values)
 return values

def basic_cases(engine):
 driver = Driver(engine)
 trace, _ = driver.start('complete finish publication', cache=True)
 assert [row['index'] for row in trace if row['phase'] == 145] == [1, 2, 0]
 assert [row['component'].encode() for row in trace if row['phase'] == 150] == list(STAGES)
 assert [row['phase'] for row in trace[:13]] == [120, 121, 121, 121, 121, 122, 123, 124, 125, 126, 127, 128, 129]
 assert [row['phase'] for row in trace if row['action'] == 29] == [131] * 4
 assert trace[-3]['phase'] == 151 and trace[-1]['phase'] == 153
 zero = Driver(engine, b'HBR1', (b'', b'', b''))
 ztrace, _ = zero.start('zero replacement bytes')
 assert not any(row['action'] == 44 for row in ztrace)
 Driver(engine, read_stride=3, write_stride=2).start('short reads and writes')
 strace, _ = Driver(engine, current=b'HBR1different').start('different complete marker', expected_status=9)
 assert not any(row['phase'] >= 132 for row in strace)
 return driver

def framing_cases(engine, driver):
 for index in range(3):
  for length in (MAXIMUM, MAXIMUM + 1, MASK):
   fields = [3, 5, 7]; fields[index] = length
   action, values = engine.invoke('replacement capacity ' + str((index, length)), state(fields),
                                  41 if length == MAXIMUM else 17)
   if length != MAXIMUM: assert status(values) == 10 and get(values[2], EXIT) == 0 and get(values[2], END) == 1
 for result in (0, 7, -4, -5):
  current = observed(driver, 120); put(current[2], RESULT, result)
  _, values = engine.invoke('intent length framing ' + str(result), current, 17)
  assert status(values) == 0x80030001 and get(values[2], EXIT) == 64
 for length in (8192, 8193, MAXIMUM, MAXIMUM + 1, MASK):
  current = observed(driver, 120); put(current[1], COMPONENT, length)
  _, values = engine.invoke('intent capture capacity ' + str(length), current, 42 if length <= MAXIMUM else 17)
  assert (get(values[2], INTENT_LENGTH) == length) if length <= MAXIMUM else (
      status(values) == 10 and get(values[2], EXIT) == 0 and get(values[2], END) == 1)
 for capture_index in range(4):
  action, current = engine.invoke('capture seed header', state(tuple(map(len, driver.replacement))), 41)
  while get(current[2], CAPTURE_INDEX) != capture_index or get(current[2], PHASE) != 121:
   driver.observe(action, current); action, current = engine.invoke('capture seed advance', current)
  for result in (-4, -5, get(current[2], LENGTH) - 1):
   attempt = clone(current); driver.observe(42, attempt); put(attempt[2], RESULT, result)
   _, values = engine.invoke('truncated captured field ' + str((capture_index, result)), attempt, 17)
   assert status(values) == 0x80030001
 for length, prefix in ((0, b''), (3, b'HBR'), (4, b'HBQ1'), (8193, b'HBR1'), (MAXIMUM, b'HBR1')):
  for outcome in ('valid_root', 'bad_root', 'io'):
   current = observed(driver, 122); put(current[2], INTENT_LENGTH, length)
   current[1][INTENT_BYTES:INTENT_BYTES + 4] = prefix.ljust(4, b'\0')
   if outcome == 'bad_root': root_stat(current[2], device=18)
   if outcome == 'io': root_stat(current[2], result=-5)
   _, values = engine.invoke('invalid intent root priority ' + str((length, outcome)), current, 15)
   assert status(values) == {'valid_root': 9, 'bad_root': 1, 'io': 5}[outcome]

def equality_cases(engine, driver):
 seed = observed(driver, 130)
 for length in (4, 7, 8, 9, 63, 64, 65, 8192):
  intent = b'HBR1' + bytes((i * 113 + 7) % 256 for i in range(length - 4))
  for unequal_at in (None, 0, length - 1):
   payload = bytearray(intent)
   if unequal_at is not None: payload[unequal_at] ^= 0x80
   current = clone(seed); current[1][INTENT_BYTES:INTENT_BYTES + length] = intent
   for at in (INTENT_LENGTH, LENGTH, NEXT, OFFSET): put(current[2], at, length)
   put(current[2], IO_LENGTH, MAXIMUM + 1 - length); put(current[2], BORROWED, 1)
   engine.invoke('word and tail marker equality ' + str((length, unequal_at)),
                 (bytes(payload), current[1], current[2]), int(unequal_at is None),
                 atomic=True, category='borrowed_equality')
 for length in (0, 3, len(driver.intent) - 1, len(driver.intent) + 1):
  current = clone(seed)
  for at in (LENGTH, NEXT, OFFSET): put(current[2], at, length)
  put(current[2], IO_LENGTH, MAXIMUM + 1 - length); put(current[2], BORROWED, 1)
  engine.invoke('unequal marker length ' + str(length), (b'z' * length, current[1], current[2]),
                0, atomic=True, category='borrowed_equality')
 current = clone(seed); put(current[2], RESULT, 0)
 _, values = engine.invoke('comparison false returns stale before temp creation', current, 15)
 assert status(values) == 9

def descriptor_cases(engine, driver):
 for phase in (122, 123, 132, 143):
  for _, index, published in [key for key in driver.cache if key[0] == phase]:
   for result in (-4, -5):
    trace, _ = driver.fault('direct root errno ' + str((phase, index, result)), phase, 5,
                            index=index, published=published, result=result, stat_at=0, stat_value=18)
    assert len(trace) == 1
   for at, value in ((0, 18), (8, 20), (24, 0x8000)):
    trace, _ = driver.fault('direct root identity ' + str((phase, index, at)), phase, 1,
                            index=index, published=published, result=0, stat_at=at, stat_value=value)
    assert len(trace) == 1
 for phase in (124, 127, 133, 135, 138, 144, 146, 148):
  for _, index, published in [key for key in driver.cache if key[0] == phase]:
   expected = 11 if phase in (144, 146, 148) else 5
   for result, at, value in ((-5, None, 0), (0, 0, 18), (0, 24, 0x8000)):
    trace, _ = driver.fault('guard error mapping ' + str((phase, index, result, at)), phase, expected,
                            index=index, published=published, result=result, stat_at=at, stat_value=value)
    assert [row['phase'] for row in trace] == ([phase, 131] if phase in (127, 138) else [phase])
 for phase in (125, 136):
  for _, index, published in [key for key in driver.cache if key[0] == phase]:
   for error in (-2, -4, -13, -40):
    trace, _ = driver.fault('open error mapping ' + str((phase, index, error)), phase,
                            3 if phase == 125 and error == -2 else 5, index=index, published=published, result=error)
    assert len(trace) == 1
 for phase in (126, 128, 137):
  for _, index, published in [key for key in driver.cache if key[0] == phase]:
   for result, at, value in ((-5, 24, 0), (0, 24, 0x4000), (0, 24, 0xA000)):
    trace, _ = driver.fault('descriptor type and errno ' + str((phase, index, result, value)), phase,
                            4 if phase == 128 and result == 0 else 5, index=index, published=published,
                            result=result, stat_at=at, stat_value=value)
    assert [row['phase'] for row in trace] == [phase, 131]
   if phase != 128:
    for links in (0, 2, MASK):
     driver.fault('guarded descriptor link count ' + str((phase, index, links)), phase, 5,
                  index=index, published=published, result=0, stat_at=16, stat_value=links)
 for length in (MAXIMUM + 1, MASK):
  trace, _ = driver.fault('read metadata capacity ' + str(length), 128, 10, result=0, stat_at=48, stat_value=length)
  assert [row['phase'] for row in trace] == [128, 131]
 for index, published in ((1, 0), (2, 1), (0, 2)):
  trace, _ = driver.fault('temporary unlink failure ' + str(index), 134, 5, index=index, published=published, result=-13)
  assert len(trace) == 1
 current = observed(driver, 134, 1, 0); put(current[2], RESULT, -2)
 _, values = engine.invoke('temporary absent is allowed', current, 4)
 assert get(values[2], PHASE) == 135

def read_write_cases(engine, driver):
 seed = observed(driver, 129)
 for error in (-4, -5):
  current = clone(seed); put(current[2], RESULT, error)
  _, values = engine.invoke('read errno ' + str(error), current, 13 if error == -4 else 29)
  if error == -5:
   put(values[2], RESULT, -4)
   _, closed = engine.invoke('read error survives close errno', values, 15)
   assert status(closed) == 5
 for result in (0, len(driver.intent) - 1, len(driver.intent) + 1):
  current = clone(seed); put(current[2], RESULT, result)
  _, values = engine.invoke('read length progress ' + str(result), current, 29 if result == 0 else 13)
  if result:
   put(values[2], RESULT, -5)
   _, failure = engine.invoke('read error outranks observed length drift ' + str(result), values, 29)
   put(failure[2], RESULT, 0)
   _, failure = engine.invoke('read growth error close ' + str(result), failure, 15)
   assert status(failure) == 5
   put(values[2], RESULT, 0)
   _, values = engine.invoke('read EOF detects exact metadata length ' + str(result), values, 29)
  put(values[2], RESULT, 0)
  _, closed = engine.invoke('length drift close ' + str(result), values, 15)
  assert status(closed) == 4
 current = clone(seed); put(current[2], RESULT, MAXIMUM + 1)
 _, values = engine.invoke('take maximum plus one closes corrupt without extra read', current, 29)
 assert get(values[2], OFFSET) == MAXIMUM + 1 and get(values[2], IO_LENGTH) == 0
 put(values[2], RESULT, 0)
 _, values = engine.invoke('maximum plus one drop and corrupt', values, 15)
 assert status(values) == 4
 for index, published in ((1, 0), (2, 1), (0, 2)):
  for phase in (139, 140):
   for result in ((0, -5) if phase == 139 else (-5,)):
    trace, _ = driver.fault('temp write or sync error cleanup ' + str((phase, index, result)), phase, 5,
                            index=index, published=published, result=result, cache=True)
    assert [row['phase'] for row in trace] == [phase, 141, 142, 131]
  current = observed(driver, 139, index, published); put(current[2], RESULT, -4)
  engine.invoke('write interruption retries same capture ' + str(index), current, 44, atomic=True)
  for phase, action in ((140, 12), (147, 20)):
   current = observed(driver, phase, index, published); put(current[2], RESULT, -4)
   for attempt in range(3):
    action, current = engine.invoke('sync interruption leaves buffers unchanged ' + str((phase, index, attempt)), current, action, atomic=True)
   driver.walk('sync succeeds after consecutive interruptions ' + str((phase, index)), current, action)
 for phase in (141, 142):
  for _, index, published in [key for key in driver.cache if key[0] == phase]:
   for result in (-5, 0):
    trace, _ = driver.fault('failed write cleanup cannot replace error ' + str((phase, index, result)), phase, 5,
                            index=index, published=published, result=result,
                            stat_at=0 if phase == 141 and result == 0 else None, stat_value=18)
    assert trace[-1]['phase'] == 131
 for phase in (145, 147):
  for _, index, published in [key for key in driver.cache if key[0] == phase]:
   for result in ((-4, -5) if phase == 145 else (-5,)):
    trace, _ = driver.fault('publication uncertainty including first rename ' + str((phase, index, result)),
                            phase, 11, index=index, published=published, result=result)
    assert len(trace) == 1

def cleanup_cases(engine, driver):
 current = observed(driver, 152); put(current[2], RESULT, -4)
 for attempt in range(3):
  action, current = engine.invoke('ignored cleanup sync still retries EINTR ' + str(attempt), current, 20, atomic=True)
 driver.walk('cleanup sync succeeds after consecutive interruptions', current, action)
 for phase in (149, 150):
  for _, index, published in [key for key in driver.cache if key[0] == phase]:
   trace, _ = driver.fault('durable publication ignores stage cleanup failure ' + str((phase, index)), phase, 0,
                           index=index, published=published, result=-5)
   if phase == 149: assert not any(row['phase'] == 150 and row['index'] == index for row in trace)
 for phase in (151, 152, 153):
  trace, _ = driver.fault('durable publication ignores final sync failure ' + str(phase), phase, 0, result=-5)
  assert len(trace) == 1
 for _, index, published in [key for key in driver.cache if key[0] == 131 and get(driver.cache[key][1][2], ERROR) == 0]:
  current = observed(driver, 131, index, published); put(current[2], RESULT, -4)
  action, _ = engine.invoke('close interruption remains ignored ' + str((index, published)), current)
  assert action == (43 if get(current[2], CLOSE_CONTINUE) == 1 else 4)

def private_cases(engine, driver):
 all_phases = {key[0] for key in driver.cache}
 assert all_phases == set(range(120, 154)), sorted(all_phases)
 for phase in sorted(all_phases):
  key = next(key for key in driver.cache if key[0] == phase)
  action, seed = driver.cache[key]; seed = clone(seed); driver.observe(action, seed)
  for at, value in ((COOKIE, 0), (OP, 10), (BORROWED, 2), (MODE, 2),
                    (CAPTURE_INDEX, 5), (SIZES + 8, MAXIMUM + 1), (EXPECTED, 1), (544, 1), (640, 1)):
   current = clone(seed); put(current[2], at, value)
   engine.invoke('owned private atomic refusal ' + str((phase, at)), current, 0xFFFFFFFF,
                 atomic=True, category='private_abi')
 seed = observed(driver, 130)
 for phase in (154, 155):
  current = clone(seed); put(current[2], PHASE, phase)
  engine.invoke('reserved private phase ' + str(phase), current, 0xFFFFFFFF, atomic=True, category='private_abi')
 for phase, index, published in ((129, 0, 0), (139, 1, 0)):
  current = observed(driver, phase, index, published)
  put(current[2], RESULT, get(current[2], IO_LENGTH) + 1)
  engine.invoke('impossible syscall count ' + str(phase), current, 0xFFFFFFFF, atomic=True, category='private_abi')
 for phase in (123, 124, 125, 126, 127, 128):
  current = observed(driver, phase); put(current[2], OFFSET, 1)
  engine.invoke('read before metadata cursor ' + str(phase), current, 0xFFFFFFFF, atomic=True, category='private_abi')
 for phase in (132, 133, 134, 135, 136, 137, 138, 139, 140, 143, 144, 145, 146, 147, 148):
  current = observed(driver, phase, 1, 0); put(current[2], INDEX, 2)
  engine.invoke('commit order cannot be skipped ' + str(phase), current, 0xFFFFFFFF, atomic=True, category='private_abi')
 for out_size, work_size in ((OUT - 1, 1024), (OUT, 1023), (0, 1024)):
  current = clone(seed)
  engine.invoke('owned buffer bounds ' + str((out_size, work_size)),
                (current[0], current[1][:out_size], current[2][:work_size]), 0xFFFFFFFF,
                atomic=True, category='private_abi')
 for at, value in ((OFFSET, 0), (NEXT, 0), (IO_LENGTH, 0), (CLOSE_CONTINUE, 0),
                    (PUBLISHED, 1), (INDEX, 1), (ERROR, 5), (INTENT_LENGTH, 8193)):
  current = clone(seed); put(current[2], BORROWED, 1); put(current[2], at, value)
  engine.invoke('borrowed comparison private shape ' + str(at), (driver.current, current[1], current[2]),
                0xFFFFFFFF, atomic=True, category='private_abi')
 current = clone(seed); put(current[2], BORROWED, 1)
 engine.invoke('borrowed actual slice bound', (driver.current[:-1], current[1], current[2]),
               0xFFFFFFFF, atomic=True, category='private_abi')

def legacy_cases(engine):
 for operation in range(13):
  for phase in (0, 9, 10, 102, 114, 115, 116, 156, MASK):
   if operation == 11 and phase == 10: continue
   engine.invoke('unchanged old entry ' + str((operation, phase)), state(operation=operation, phase=phase),
                 category='legacy_gateway', legacy=True)
 for result in (0, 31, -4):
  engine.invoke('non-header op11 old delegation ' + str(result), state(result=result),
                category='legacy_gateway', legacy=True)
 engine.invoke('bad magic old delegation', state(magic=b'BAD!'), category='legacy_gateway', legacy=True)

def main():
 parser = argparse.ArgumentParser(description=__doc__)
 for field in ('repository', 'toolchain', 'source', 'generator', 'legacy-source', 'output'):
  parser.add_argument('--' + field, type=Path, required=True)
 parser.add_argument('--native-build', type=Path)
 parser.add_argument('--suite', choices=('smoke', 'full'), default='full')
 args = parser.parse_args(); args.output = args.output.resolve()
 if args.output.exists(): raise FileExistsError(args.output)
 repo, source, generator = args.repository.resolve(), args.source.resolve(), args.generator.resolve()
 sys.dont_write_bytecode = True; os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
 os.environ['HEPTABAO_HIA_TOOLCHAIN'] = str(args.toolchain.resolve()); sys.path.insert(0, str(repo))
 from hia.tools.toolchain import load_toolchain, verify_toolchain
 selected = load_toolchain(args.toolchain)
 from hepta.hia_agent_assembly import _parse_assembly_document
 from hepta.hia_program import verify_program
 from hepta.hia_json_preflight_native import NativeHiaJsonImage
 paths = [source, generator, args.legacy_source.resolve(), Path(__file__).resolve()]
 paths += [generator.parent / name for name in ('generate_durable_journal.py', 'generate_durable_restore.py', 'durable_restore_policy.hepta')]
 paths += [repo / name for name in ORIGINAL]
 pins = {path: path.read_bytes() for path in paths}
 report = {'schema': 'heptabao.finish-restore-injected-phases.v1', 'status': 'RUNNING', 'suite': args.suite, 'cases': [],
  'scope': {'real_filesystem_operations': False, 'descriptor_read_write_observations': 'injected',
   'real_original_rust_backend_differential': False, 'native_entry': ENTRY,
   'old_query_functions_preserved': 21, 'legacy_image_changed': False,
   'maximum_payload_bytes_qualified': False, 'whole_durable_backend_replaced': False},
  'budgets': {'core_steps_per_call': 8000000, 'core_memory_bytes': 16 * 1024 * 1024,
   'core_call_depth': 256, 'module_runtime_seconds': 180, 'native_session_exchange_seconds': 5}}
 started, native = time.monotonic(), None
 try:
  for name, expected in ORIGINAL.items(): assert sha(pins[repo / name]) == expected, name
  assert sha(pins[args.legacy_source.resolve()]) == 'b79c5ec25f0527231bb242e1dd846911fe92dc2f6d6ef6ad416189a87215dac8'
  author = types.ModuleType('captured_finish_restore_authoring'); author.__file__ = str(generator)
  exec(compile(pins[generator], str(generator), 'exec'), author.__dict__)
  assert '\n'.join(author.code).encode() == pins[source]
  document = _parse_assembly_document(pins[source]); core = verify_program(document)
  previous_source = pins[generator.parent / 'durable_restore_policy.hepta']
  previous_document = _parse_assembly_document(previous_source); previous_core = verify_program(previous_document)
  old_functions = re.findall(rb'^(fn [^(]+.*?^end\n)', previous_source, re.M | re.S)
  assert len(old_functions) == 21 and all(pins[source].count(function) == 1 for function in old_functions)
  assert previous_core.sha256 == '9862de92e97c96805ee495761d642c13af102654f32e064d4e8daf37430e1893'
  legacy_document = _parse_assembly_document(pins[args.legacy_source.resolve()]); legacy_core = verify_program(legacy_document)
  assert len(legacy_document['functions']) == 128
  assert legacy_core.sha256 == '7995a274aaa75b16ea5e19f0b3f37bc49db4af32165a9a38fe76ae31702c6c4f'
  report.update(function_count=len(document['functions']), source_sha256=sha(pins[source]),
   complete_core_sha256=core.sha256, old_query_complete_core_sha256=previous_core.sha256,
   legacy_function_count=128, legacy_complete_core_sha256=legacy_core.sha256)
  if args.native_build:
   build = args.native_build.resolve()
   if (build / 'build.json').is_file():
    receipt_path, input_path, image_path = (build / name for name in ('build.json', 'restore-policy-input.hepta', 'restore-policy.image.bin'))
   else:
    receipt_path, input_path, image_path = (build / name for name in ('component.json', 'policy-input.hepta', 'policy.image.bin'))
   for path in (receipt_path, input_path, image_path): pins[path] = path.read_bytes()
   receipt = json.loads(pins[receipt_path])
   ordered = _parse_assembly_document(pins[input_path]); verify_program(ordered)
   assert ordered['functions'][0]['name'] == ENTRY
   assert sorted(ordered['functions'], key=lambda fn: fn['name']) == sorted(document['functions'], key=lambda fn: fn['name'])
   if receipt_path.name == 'build.json':
    assert receipt['restore_original_core_sha256'] == core.sha256
    assert receipt['original_core_sha256'] == legacy_core.sha256
    assert receipt['restore_profile'] == 'finish' and receipt['restore_entry'] == ENTRY
    assert receipt['restore_policy_image_sha256'] == sha(pins[image_path])
    for path in (input_path, image_path): assert receipt['artifacts'][path.name]['sha256'] == sha(pins[path])
   else:
    assert receipt['status'] == 'NATIVE_POLICY_COMPONENT_PASS'
    assert receipt['complete_core_sha256'] == core.sha256 and receipt['source_sha256'] == sha(pins[source])
    assert receipt['image']['sha256'] == sha(pins[image_path])
   native = NativeHiaJsonImage(pins[image_path], sha(pins[image_path]))
   report['native'] = {'image_sha256': sha(pins[image_path]), 'receipt_sha256': sha(pins[receipt_path]),
    'native_method_sessions_qualified': False}
  engine = Engine(core, previous_core, native, report, started)
  driver = basic_cases(engine)
  if args.suite == 'full':
   framing_cases(engine, driver); equality_cases(engine, driver); descriptor_cases(engine, driver)
   read_write_cases(engine, driver); cleanup_cases(engine, driver); private_cases(engine, driver); legacy_cases(engine)
  assert time.monotonic() - started < 180, 'unchanged 180-second module budget exceeded'
  assert all(path.read_bytes() == raw for path, raw in pins.items()), 'source drift during verification'
  report['toolchain'] = verify_toolchain(selected); report['status'] = 'PASS'
 except BaseException as error:
  report.update(status='FAIL', error=repr(error), traceback=traceback.format_exc()); raise
 finally:
  if native is not None: native._mapping.close()
  report.update(elapsed_seconds=time.monotonic() - started, case_count=len(report['cases']),
   native_comparison_count=sum(row['native_compared'] for row in report['cases']),
   scenario_count=len(report.get('scenarios', [])),
   legacy_delegation_count=sum(row['legacy_compared'] for row in report['cases']),
   private_abi_count=sum(row['category'] == 'private_abi' for row in report['cases']),
   borrowed_equality_count=sum(row['category'] == 'borrowed_equality' for row in report['cases']),
   inputs={str(path): {'bytes': len(raw), 'sha256': sha(raw)} for path, raw in pins.items()})
  raw = (json.dumps(report, sort_keys=True, indent=2) + '\n').encode()
  args.output.parent.mkdir(parents=True, exist_ok=True)
  args.output.write_bytes(gzip.compress(raw, mtime=0) if args.output.suffix == '.gz' else raw)
  print(json.dumps({key: report[key] for key in ('status', 'case_count', 'native_comparison_count',
   'scenario_count', 'private_abi_count', 'borrowed_equality_count', 'legacy_delegation_count', 'elapsed_seconds')}))

if __name__ == '__main__': main()
