"""Source-bound Core/native observations for staged replacement and commitments.

Metadata, reads, and descriptor results are injected. The sibling paired
FileBackend suite owns actual filesystem and maximum-payload qualification.
No maximum-size commitment is claimed from these small-buffer Core cases.
"""
from pathlib import Path
from hashlib import sha256
import argparse,ctypes,gzip,json,os,struct,sys,time,traceback,types

MASK=(1<<64)-1
MAXIMUM=64<<20
OUT,COMPONENT,COMMITMENTS,REQUEST,REPLY,LEAF,STAT=262208,131072,196608,262144,262176,262192,256
PHASE,OP,EXPECTED,TARGET,LENGTH,OFFSET,NEXT=0,8,16,24,32,40,48
ROOTDEV,ROOTINO,RESULT,FLAGS,REPLYLEN,END,IO_LENGTH,EXIT,MODE=72,80,96,104,112,120,128,136,160
SIZES,INDEX,ERROR,BORROWED,COOKIE=216,240,440,544,640
SHA_BASE=197632
TOTAL,USED,ACTIVE=SHA_BASE+32,SHA_BASE+40,SHA_BASE+48
COOKIE_VALUE=0x31535248
DOMAIN=b'heptabao.durable-service.restore-component.v1'
OLD=(b'restore-old-state.hbs',b'restore-old-ledger.hbl',b'restore-old-journal.hbj')
NEW=(b'restore-new-state.hbs',b'restore-new-ledger.hbl',b'restore-new-journal.hbj')
ORIGINAL={
 'crates/heptabao-durable-service/src/backend.rs':'5b76115a11625e18142ebbc2a04ca4c21d88f2c73735b354cb8c5e35eda29f87',
 'crates/heptabao-filesystem-guard/src/lib.rs':'7de45d9839a55ba9e1f2fc60535840f241f8366c4b8273a3e90e27a0164864fd',
 'crates/heptabao-durable-service/src/backend/restore.rs':'74c1276b3178143f415d7a6c94e6079c103999f1f8c882c704aad954fb80b29c',
}
def sha(raw):return sha256(raw).hexdigest()
def get(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)
def clone(values):return bytes(values[0]),bytearray(values[1]),bytearray(values[2])
def status(values):return struct.unpack_from('<I',values[1],REPLY+4)[0]
def leaf(out):return bytes(out[COMPONENT:COMPONENT+32]).split(b'\0',1)[0]
def root_stat(work,result=0,device=None,inode=None,kind=0x4000):
 put(work,RESULT,result)
 for at,value in ((0,get(work,ROOTDEV) if device is None else device),(8,get(work,ROOTINO) if inode is None else inode),(16,1),(24,kind)):
  put(work,STAT+at,value)
def file_stat(work,length,result=0,kind=0x8000,links=1):
 put(work,RESULT,result)
 for at,value in ((0,17),(8,29),(16,links),(24,kind),(48,length)):put(work,STAT+at,value)
def state(operation=9,*,fields=(0,0,0),phase=10,result=32,mode=0,magic=b'HJQ1'):
 root=b'/fixture/anchored-restore-root'
 out,work=bytearray(b'\xa5'*OUT),bytearray(1024)
 out[:len(root)]=root;out[len(root)]=0;out[LEAF:LEAF+12]=b'journal.hbj\0'
 out[REQUEST:REQUEST+32]=magic+struct.pack('<IQQQ',operation,*fields)
 for at,value in ((PHASE,phase),(OP,8),(56,len(root)),(64,1),(ROOTDEV,17),(ROOTINO,19),(RESULT,result),(MODE,mode)):
  put(work,at,value)
 return root,out,work

class Engine:
 def __init__(self,core,document,native,report):
  self.core,self.native,self.report=core,native,report
  self.functions={f['name']:f for f in document['functions']}
 def call(self,label,values,category='method_phase'):
  from hepta.hia_program_runtime import _Machine,_Owner,_View
  machine=_Machine(self.core,8000000,16*1024*1024,None,256)
  before=[bytes(v) for v in values]
  owners=[_Owner(-i-1,bytearray(v)) for i,v in enumerate(before)]
  views=[_View(owner,i!=0) for i,owner in enumerate(owners)]
  returned=machine.invoke(machine.functions['durable_restore_step'],views)
  after=[bytes(owner.data) for owner in owners]
  assert len(returned)==1 and not machine.owners and not machine.chains,label
  assert machine.loans_started==machine.loans_ended and all(o.active and v.active for o,v in zip(owners,views)),label
  assert before[0]==after[0],label
  if self.native is not None:
   buffers=[ctypes.create_string_buffer(value,max(1,len(value))) for value in before]
   result=self.native._entry(*[x for b,v in zip(buffers,before) for x in (b,len(v))])
   actual=[buffer.raw[:len(value)] for buffer,value in zip(buffers,before)]
   assert result==returned[0] and actual==after,(label,result,returned[0])
  resources=machine.report('durable_restore_step','returned',returned,external_roots=tuple(owners))['resources']
  self.report['cases'].append({'label':label,'category':category,'result':returned[0],
   'input_sha256':[sha(v) for v in before],'output_sha256':[sha(v) for v in after],
   'native_compared':self.native is not None,'resources':resources})
  return returned[0],clone(after)
 def invoke(self,label,values,expected=None,*,category='method_phase',atomic=False):
  action,after=self.call(label,values,category)
  if expected is not None:assert action==expected,(label,action,expected)
  if atomic:assert [bytes(v) for v in values]==[bytes(v) for v in after],(label,'non-atomic result')
  return action,after


# Independent scalar observation model. Expected public digests use hashlib.
_K=(
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2)
def compress_reference(words,blocks):
 assert len(blocks)>0 and len(blocks)%64==0
 mask=(1<<32)-1
 rotate=lambda x,n:((x>>n)|(x<<(32-n)))&mask
 state=list(words)
 for offset in range(0,len(blocks),64):
  schedule=list(struct.unpack_from('>16I',blocks,offset))
  for i in range(16,64):
   x,y=schedule[i-15],schedule[i-2]
   lo=rotate(x,7)^rotate(x,18)^(x>>3)
   hi=rotate(y,17)^rotate(y,19)^(y>>10)
   schedule.append((schedule[i-16]+lo+schedule[i-7]+hi)&mask)
  a,b,c,d,e,f,g,h=state
  for constant,word in zip(_K,schedule):
   one=(h+(rotate(e,6)^rotate(e,11)^rotate(e,25))+((e&f)^((~e)&g))+constant+word)&mask
   two=((rotate(a,2)^rotate(a,13)^rotate(a,22))+((a&b)^(a&c)^(b&c)))&mask
   a,b,c,d,e,f,g,h=(one+two)&mask,a,b,c,(d+one)&mask,e,f,g
  state=[(x+y)&mask for x,y in zip(state,(a,b,c,d,e,f,g,h))]
 return state

def compression_observation(engine,values):
 out,work=values[1:]
 selector,offset,count=(get(work,at) for at in (648,656,664))
 assert get(work,PHASE)==114 and get(work,OP)==10 and get(work,COOKIE)==COOKIE_VALUE
 assert get(out,ACTIVE)==1 and 1<=count<=1024
 if selector==0:
  assert offset<=65536 and count*64<=65536-offset
  start=COMPONENT+offset
 else:
  assert selector==1 and offset==0 and count==1
  start=SHA_BASE+64
 data=bytes(out[start:start+count*64]);before=bytes(out[SHA_BASE:SHA_BASE+32])
 after=struct.pack('<8I',*compress_reference(struct.unpack('<8I',before),data))
 out[SHA_BASE:SHA_BASE+32]=after;put(work,RESULT,0)
 engine.report.setdefault('compression_observations',[]).append({
  'index':get(work,INDEX),'selector':selector,'offset':offset,'blocks':count,
  'input_sha256':sha(data),'before_state_hex':before.hex(),'after_state_hex':after.hex(),
  'actual_native_kernel':False})

class Driver:
 def __init__(self,engine,operation,lengths,bodies=None,stride=65536):
  self.engine,self.operation,self.lengths=engine,operation,tuple(lengths)
  self.bodies=tuple(bodies) if bodies is not None else None
  self.stride=stride;self.cache={};self.batch_cache={}
  assert len(self.lengths)==(3 if operation==9 else 6)
  if operation==10:assert self.bodies is not None and tuple(map(len,self.bodies))==self.lengths
 def observe(self,action,values):
  out,work=values[1:];phase,index=get(work,PHASE),get(work,INDEX)
  if action==4:root_stat(work)
  elif action==37:
   expected=(NEW if self.operation==9 else OLD+NEW)[index]
   assert leaf(out)==expected,(phase,index,leaf(out),expected)
   assert get(work,FLAGS)==0xA0800
   put(work,RESULT,3)
  elif action==8:file_stat(work,self.lengths[index])
  elif action==13:
   put(work,RESULT,min(self.stride,max(0,self.lengths[index]-get(work,OFFSET))))
  elif action==38:
   offset=get(work,OFFSET);size=self.stride(index,offset) if callable(self.stride) else self.stride
   piece=self.bodies[index][offset:offset+size]
   out[COMPONENT:COMPONENT+len(piece)]=piece;put(work,RESULT,len(piece))
  elif action==40:compression_observation(self.engine,values)
  elif action in (29,30):put(work,RESULT,0)
  else:raise AssertionError(('unexpected requested action',action,phase))
 def walk(self,label,values,action,expected_status=0,patch=None,cache=False,max_steps=2048):
  trace=[];injections=[]
  for step in range(max_steps):
   if action in (15,31,39):break
   assert action not in (0xffffffff,16,17,36),(label,'method escaped',action,get(values[2],PHASE))
   values=clone(values);work=values[2]
   phase,index=get(work,PHASE),get(work,INDEX)
   row={'action':action,'phase':phase,'index':index,'offset':get(work,OFFSET),
        'length':get(work,LENGTH),'io_length':get(work,IO_LENGTH)}
   if cache:
    self.cache.setdefault((phase,index),(action,clone(values)))
    if phase==114:self.batch_cache.setdefault((index,get(work,648)),(action,clone(values)))
   self.observe(action,values)
   if patch is not None and patch(row,values,injections):
    injections.append({'step':step,'phase':phase,'index':index,'result':get(work,RESULT)})
   row['observation']=get(work,RESULT)
   action,values=self.engine.invoke(label+' #'+str(step),values)
   row['returned']=action;trace.append(row)
  else:raise AssertionError((label,'did not terminate'))
  assert status(values)==expected_status,(label,status(values),expected_status)
  assert values[1][REPLY:REPLY+4]==b'HJR1'
  assert get(values[2],PHASE)==9 and get(values[2],END)==0 and get(values[2],COOKIE)==0
  assert get(values[2],OP)==self.operation
  assert values[1][LEAF:LEAF+12]==b'journal.hbj\0'
  if expected_status:
   assert action==15 and get(values[1],REPLY+8)==0 and get(values[2],REPLYLEN)==16
  elif self.operation==9:
   assert action==31 and get(values[2],INDEX)==2
   assert get(values[1],REPLY+8)==24+sum(self.lengths)
   assert get(values[2],REPLYLEN)==40+sum(self.lengths)
   assert struct.unpack_from('<QQQ',values[1],COMPONENT)==self.lengths
  else:
   assert action==39 and get(values[2],INDEX)==5
   assert get(values[1],REPLY+8)==240 and get(values[2],REPLYLEN)==256
   wanted=b''.join(struct.pack('<Q',len(body))+sha256(struct.pack('<Q',len(DOMAIN))+DOMAIN+
           struct.pack('<Q',len(body))+body).digest() for body in self.bodies)
   assert values[1][COMMITMENTS:COMMITMENTS+240]==wanted,(label,'commitment table mismatch')
  self.engine.report.setdefault('scenarios',[]).append({'label':label,'operation':self.operation,
    'status':expected_status,'actions':trace,'injections':injections,
    'final_sha256':[sha(bytes(v)) for v in values]})
  return trace,values
 def success(self,label,*,cache=False,mode=0):
  action,values=self.engine.invoke(label+' header',state(self.operation,mode=mode),4)
  assert get(values[2],PHASE)==102 and get(values[2],COOKIE)==COOKIE_VALUE
  return self.walk(label,values,action,cache=cache)
 def fault(self,label,phase,index,expected_status,*,result=-5,stat_at=None,stat_value=0,extra=None):
  action,values=self.cache[(phase,index)]
  def patch(row,current,injections):
   if injections:return False
   assert row['phase']==phase and row['index']==index
   put(current[2],RESULT,result)
   if stat_at is not None:put(current[2],STAT+stat_at,stat_value)
   if extra is not None:extra(current)
   return True
  return self.walk(label,values,action,expected_status,patch=patch)


def smoke_cases(engine):
 replacement=Driver(engine,9,(3,4,2),stride=MAXIMUM+1)
 trace,_=replacement.success('replacement three files',cache=True)
 assert [row['action'] for row in trace]==([4,4,37,8,4,8,13,13,30,29]*3)
 assert trace[-1]['phase']==110
 bodies=(b'',b'a',b'abc',bytes(range(55)),bytes(range(56)),bytes(range(65)))
 commitment=Driver(engine,10,tuple(map(len,bodies)),bodies)
 trace,_=commitment.success('commitments framed boundaries',cache=True)
 assert sum(row['phase']==112 for row in trace)==6
 assert [row['index'] for row in trace if row['phase']==104]==list(range(6))
 for operation in range(9):
  for phase in (0,9,10,62,71,81,101,115,MASK):
   current=state(operation,phase=phase)
   engine.invoke('legacy delegates '+str((operation,phase)),current,36,category='legacy_gateway',atomic=True)
 return replacement,commitment


def metadata_cases(engine,drivers):
 errno=(-1,-2,-4,-5,-9,-13,1,1<<63)
 for d in drivers:
  for index in range(len(d.lengths)):
   for phase in (102,103,106):
    for error in errno:
     trace,_=d.fault('root observation errno '+str((d.operation,phase,index,error)),phase,index,5,result=error,
                      stat_at=0,stat_value=18)
     assert len(trace)==(1 if phase in (102,103) else 2)
    for at,values in ((0,(0,18,17^(1<<31),17^(1<<63))),
                      (8,(0,20,19^(1<<32),19^(1<<63))),(24,(0,0x1000,0x8000,0xa000))):
     for value in values:
      trace,_=d.fault('root identity order '+str((d.operation,phase,index,at,value)),phase,index,
                      1 if phase==102 else 5,result=0,stat_at=at,stat_value=value)
      assert len(trace)==(1 if phase in (102,103) else 2)
   for error in (-2,-4,-5,-13,-20,-40):
    trace,_=d.fault('open leaf errno '+str((d.operation,index,error)),104,index,3 if error==-2 else 5,result=error)
    assert len(trace)==1
   for phase in (105,107):
    for error in errno:
     trace,_=d.fault('metadata error precedence '+str((d.operation,phase,index,error)),phase,index,5,
                      result=error,stat_at=24,stat_value=0)
     assert len(trace)==2
    for kind in (0,0x1000,0x2000,0x4000,0x6000,0xa000,0xc000,0xf000):
     trace,_=d.fault('metadata file type '+str((d.operation,phase,index,kind)),phase,index,
                      5 if phase==105 else 4,result=0,stat_at=24,stat_value=kind)
     assert len(trace)==2
   for links in (0,2,3,1<<32,MASK):
    trace,_=d.fault('guard rejects link count '+str((d.operation,index,links)),105,index,5,
                     result=0,stat_at=16,stat_value=links)
    assert len(trace)==2
   for length in (MAXIMUM+1,1<<32,1<<63,MASK):
    trace,_=d.fault('metadata capacity '+str((d.operation,index,length)),107,index,10,
                     result=0,stat_at=48,stat_value=length)
    assert len(trace)==2
   action,seed=d.cache[(104,index)]
   for fd in (0,1,3,(1<<63)-1):
    current=clone(seed);put(current[2],RESULT,fd)
    _,after=engine.invoke('nonnegative open descriptor '+str((d.operation,index,fd)),current,8)
    assert get(after[2],PHASE)==105
  final_phase=110 if d.operation==9 else 113
  for result in (-5,-4,-9,1,MASK):
   trace,_=d.fault('drop close result is ignored '+str((d.operation,result)),final_phase,
                     len(d.lengths)-1,0,result=result)
   assert len(trace)==1
 commitment=drivers[1]
 for index in range(6):
  for error in errno:
   trace,_=commitment.fault('final root errno before digest '+str((index,error)),112,index,5,
                             result=error,stat_at=0,stat_value=18)
   assert len(trace)==2
  for at,value in ((0,18),(8,20),(24,0x8000)):
   trace,_=commitment.fault('final root identity before digest '+str((index,at)),112,index,1,
                             result=0,stat_at=at,stat_value=value)
   assert len(trace)==2


def read_cases(engine,replacement,commitment):
 for index in range(3):
  for error in (-1,-2,-5,-9,-13):
   trace,_=replacement.fault('read_to_end error '+str((index,error)),108,index,5,result=error)
   assert len(trace)==2
  trace,_=replacement.fault('read_to_end retries EINTR '+str(index),108,index,0,result=-4)
  assert trace[0]['phase']==trace[1]['phase']==108
  trace,_=replacement.fault('read_to_end short EOF '+str(index),108,index,4,result=0)
  assert len(trace)==2
  trace,_=replacement.fault('read_to_end bounded overflow '+str(index),108,index,4,result=MAXIMUM+1)
  assert len(trace)==2
  for error in (-5,-4,1,MASK):
   trace,_=replacement.fault('retain owner observation '+str((index,error)),109,index,5,result=error)
   assert len(trace)==2
 for index,length in enumerate(commitment.lengths):
  for error in (-1,-2,-4,-5,-9,-13):
   trace,_=commitment.fault('raw read never retries EINTR '+str((index,error)),111,index,5,result=error)
   assert len(trace)==2
  if length:
   trace,_=commitment.fault('commitment EOF shrank file '+str(index),111,index,4,result=0)
   assert len(trace)==2
  trace,_=commitment.fault('commitment growth precedes hash '+str(index),111,index,4,result=length+1)
  assert len(trace)==2

def success_cases(engine):
 for lengths in ((0,0,0),(0,5,0),(MAXIMUM,)*3,(MAXIMUM,0,0),(0,MAXIMUM,0),(0,0,MAXIMUM)):
  d=Driver(engine,9,lengths,stride=MAXIMUM+1)
  trace,_=d.success('replacement length-only bound '+str(lengths),mode=1)
  assert trace[-1]['phase']==110
  assert sum(row['phase'] in (102,103,106) for row in trace)==9
  assert not any(row['phase']==112 for row in trace)
 d=Driver(engine,9,(3,4,2),stride=1)
 trace,_=d.success('replacement partial reads')
 assert sum(row['phase']==108 for row in trace)==12
 bodies=tuple(bytes((i*131+j*17+7)%256 for i in range(n)) for j,n in enumerate((2,3,58,59,66,67)))
 for stride in (1,7,64,65,65536):
  d=Driver(engine,10,tuple(map(len,bodies)),bodies,stride=stride)
  trace,_=d.success('commitment padding and chunk split '+str(stride),mode=stride%2)
  assert sum(row['phase']==112 for row in trace)==6
  assert [row['index'] for row in trace if row['phase']==112]==list(range(6))


def framing_and_delegation_cases(engine):
 for operation in (9,10):
  for index in range(3):
   for value in (1,63,MAXIMUM,MAXIMUM+1,1<<32,1<<63,MASK):
    fields=[0,0,0];fields[index]=value
    _,after=engine.invoke('reserved wire field '+str((operation,index,value)),
                           state(operation,fields=tuple(fields)),17,category='wire_framing')
    assert status(after)==0x80030001 and get(after[2],EXIT)==64
    assert get(after[2],PHASE)==24 and get(after[2],END)==1 and get(after[2],COOKIE)==0
  for mode in (2,3,MASK):
   engine.invoke('unsupported constructor mode delegates '+str((operation,mode)),
                 state(operation,mode=mode),36,category='legacy_gateway',atomic=True)
  for result in (-5,-4,0,1,15,31,33,1<<63,MASK):
   engine.invoke('incomplete header delegates '+str((operation,result)),
                 state(operation,result=result),36,category='legacy_gateway',atomic=True)
  for magic in (b'\0'*4,b'HJQ2',b'HHQ1'):
   engine.invoke('magic delegates '+str((operation,magic)),
                 state(operation,magic=magic),36,category='legacy_gateway',atomic=True)
 for operation in (*range(9),11,12,0xffffffff):
  for fields in ((0,0,0),(MAXIMUM,)*3,(MASK,)*3):
   engine.invoke('unclaimed header delegates '+str((operation,fields)),
                 state(operation,fields=fields),36,category='legacy_gateway',atomic=True)
 for phase in range(102):
  if phase==10:continue
  current=state(9,phase=phase);put(current[2],OP,10);put(current[2],COOKIE,COOKIE_VALUE)
  engine.invoke('all old continuations delegate '+str(phase),current,36,category='legacy_gateway',atomic=True)
 for phase in (115,116,1<<32,MASK):
  engine.invoke('unclaimed private phase delegates '+str(phase),state(9,phase=phase),36,
                category='legacy_gateway',atomic=True)
 for which,limit in ((1,OUT),(2,1024)):
  for size in (0,1,limit-1):
   current=list(state(9,phase=102));current[which]=bytearray(size)
   engine.invoke('undersized gateway defers original guard '+str((which,size)),current,36,
                 category='legacy_gateway',atomic=True)
 current=state(7,phase=81);put(current[2],BORROWED,1)
 engine.invoke('checkpoint borrowed convention untouched',current,36,category='legacy_gateway',atomic=True)

def observed(d,phase,index=0):
 if phase==114 and (phase,index) not in d.cache:index=next(i for p,i in d.cache if p==phase)
 action,values=d.cache[(phase,index)]
 current=clone(values);d.observe(action,current)
 return current

def private_cases(engine,drivers):
 for d in drivers:
  phases=range(102,111) if d.operation==9 else (*range(102,108),111,112,113,114)
  for phase in phases:
   seed=observed(d,phase)
   mutations=[]
   for at in (EXPECTED,TARGET,END,BORROWED):
    for value in (1,MAXIMUM,MASK):mutations.append((at,value))
   for op in (*range(9),11,MASK):mutations.append((OP,op))
   mutations += [(INDEX,3 if d.operation==9 else 6),(INDEX,MASK),
                  (COOKIE,0),(COOKIE,COOKIE_VALUE^1),(COOKIE,MASK),(MODE,2),(MODE,MASK)]
   for at in (LENGTH,NEXT,SIZES,SIZES+8,SIZES+16):
    for value in (MAXIMUM+1,1<<63,MASK):mutations.append((at,value))
   for at,value in mutations:
    current=clone(seed);put(current[2],at,value)
    engine.invoke('private common state '+str((d.operation,phase,at,value)),current,0xffffffff,
                  category='private_abi',atomic=True)
   forbidden_errors=(1,2,3,6,0xffffffff,MASK) if phase in (110,113) else (1,4,5,10,MASK)
   for value in forbidden_errors:
    if d.operation==10 and phase==113 and value==1:continue
    current=clone(seed);put(current[2],ERROR,value)
    engine.invoke('private error continuation '+str((d.operation,phase,value)),current,0xffffffff,
                  category='private_abi',atomic=True)
  wrong_phases=(111,112,113,114) if d.operation==9 else (108,109,110)
  for phase in wrong_phases:
   current=observed(d,102);put(current[2],PHASE,phase)
   engine.invoke('private cross-method continuation '+str((d.operation,phase)),current,0xffffffff,
                 category='private_abi',atomic=True)
 replacement,commitment=drivers
 for phase in (108,109):
  seed=observed(replacement,phase)
  for at,value in ((IO_LENGTH,0),(IO_LENGTH,MASK),(OFFSET,MAXIMUM+1),(NEXT,get(seed[2],LENGTH)+1)):
   current=clone(seed);put(current[2],at,value)
   engine.invoke('replacement read shape '+str((phase,at,value)),current,0xffffffff,
                 category='private_abi',atomic=True)
 seed=observed(replacement,108)
 put(seed[2],RESULT,get(seed[2],IO_LENGTH)+1)
 engine.invoke('impossible replacement read count',seed,0xffffffff,category='private_abi',atomic=True)
 for phase in (111,112):
  seed=observed(commitment,phase)
  for at,value in ((IO_LENGTH,0),(IO_LENGTH,65535),(OFFSET,get(seed[2],LENGTH)+1),
                   (NEXT,get(seed[2],LENGTH)+1)):
   current=clone(seed);put(current[2],at,value)
   engine.invoke('commitment read shape '+str((phase,at,value)),current,0xffffffff,
                 category='private_abi',atomic=True)
  for at,values in ((TOTAL,(0,60,MAXIMUM+62,MASK)),(USED,(0,64,MASK)),(ACTIVE,(0,2,MASK))):
   for value in values:
    current=clone(seed);put(current[1],at,value)
    engine.invoke('commitment SHA cursor atomic refusal '+str((phase,at,value)),current,0xffffffff,
                  category='private_abi',atomic=True)
 seed=observed(commitment,111);put(seed[2],RESULT,65537)
 engine.invoke('impossible chunk read count',seed,0xffffffff,category='private_abi',atomic=True)


def batch_cases(engine):
 bodies=tuple(bytes((i*131+index*17+9)%256 for i in range(n))
              for index,n in enumerate((3,64,128,255,65536,65539)))
 driver=Driver(engine,10,tuple(map(len,bodies)),bodies,
               stride=lambda index,offset:3 if offset==0 else 65536)
 trace,_=driver.success('complete batches and short first read',cache=True)
 assert any(row['blocks']==1024 and row['selector']==0
            for row in engine.report['compression_observations'])
 assert sum(row['phase']==112 for row in trace)==6
 for selector,index in ((0,5),(1,0)):
  action,before=driver.batch_cache[(index,selector)]
  seed=clone(before);driver.observe(action,seed)
  after=engine.invoke('inclusive completed batch bound '+str(selector),seed,38)[1]
  assert all(get(after[2],at)==0 for at in (648,656,664,672,680,688))
  assert after[1][SHA_BASE:SHA_BASE+32]==seed[1][SHA_BASE:SHA_BASE+32]
  mutations=[(648,2),(648,MASK),(664,0),(664,1025),(664,MASK),
   (672,0),(672,2),(672,MASK),(680,0),(680,65537),(680,MASK),
   (688,65536),(688,MASK),(RESULT,1),(RESULT,-4),(RESULT,MASK)]
  if selector==1:mutations += [(656,1),(656,64),(656,MASK),(664,2)]
  else:mutations += [(656,64),(656,65536),(656,MASK),(680,65535),(688,64)]
  for at,value in mutations:
   current=clone(seed);put(current[2],at,value)
   engine.invoke('batch private work '+str((selector,at,value)),current,0xffffffff,
                 category='private_abi',atomic=True)
  for at,value in ((USED,1),(USED,64),(ACTIVE,0),(ACTIVE,2),(TOTAL,0),(TOTAL,MASK)):
   current=clone(seed);put(current[1],at,value)
   engine.invoke('batch private SHA '+str((selector,at,value)),current,0xffffffff,
                 category='private_abi',atomic=True)
 action,before=driver.batch_cache[(0,1)]
 current=clone(before);driver.observe(action,current)
 put(current[2],680,63)
 # A carry cursor cannot consume more bytes than the accepted payload total.
 engine.invoke('batch cursor exceeds accepted payload',current,0xffffffff,
               category='private_abi',atomic=True)
 for phase in (111,112):
  seed=observed(driver,phase,0)
  for at in (648,656,664,672,680,688):
   for value in (1,MASK):
    current=clone(seed);put(current[2],at,value)
    engine.invoke('completed batch slots must be clear '+str((phase,at,value)),current,0xffffffff,
                  category='private_abi',atomic=True)


def full_cases(engine,replacement,commitment):
 batch_cases(engine)
 drivers=(replacement,commitment)
 metadata_cases(engine,drivers)
 read_cases(engine,replacement,commitment)
 success_cases(engine)
 framing_and_delegation_cases(engine)
 private_cases(engine,drivers)

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 for name in ('repository','toolchain','source','generator','legacy-source','output'):
  parser.add_argument('--'+name,type=Path,required=True)
 parser.add_argument('--native-build',type=Path)
 parser.add_argument('--suite',choices=('smoke','full'),default='full')
 args=parser.parse_args();args.output=args.output.resolve()
 if args.output.exists():raise FileExistsError(args.output)
 repo=args.repository.resolve();source=args.source.resolve();generator=args.generator.resolve()
 sys.dont_write_bytecode=True
 os.environ['PYTHONDONTWRITEBYTECODE']='1';os.environ['HEPTABAO_HIA_TOOLCHAIN']=str(args.toolchain.resolve())
 sys.path.insert(0,str(repo))
 from hia.tools.toolchain import load_toolchain,verify_toolchain
 selected=load_toolchain(args.toolchain)
 from hepta.hia_agent_assembly import _parse_assembly_document
 from hepta.hia_program import verify_program
 from hepta.hia_json_preflight_native import NativeHiaJsonImage
 paths=[source,generator,args.legacy_source.resolve(),generator.parent/'generate_durable_journal.py',Path(__file__).resolve()]
 paths += [repo/name for name in ORIGINAL]
 pins={p:p.read_bytes() for p in paths}
 report={'schema':'heptabao.staged-restore-injected-phases.v1','status':'RUNNING','suite':args.suite,'cases':[],
  'scope':{'real_filesystem_operations':False,'descriptor_metadata_and_read_results':'injected',
   'compression':'independent scalar compression observations injected; actual native kernel qualified separately',
   'real_original_rust_backend_differential':False,'native_entry':'durable_restore_step only',
   'legacy_image_changed':False,'maximum_payload_commitment_qualified':False,
   'whole_durable_backend_replaced':False},
  'budgets':{'core_steps_per_call':8000000,'core_memory_bytes':16*1024*1024,'core_call_depth':256,
             'module_runtime_seconds':180,'native_session_exchange_seconds':5}}
 started=time.monotonic();native=None
 try:
  for name,expected in ORIGINAL.items():assert sha(pins[repo/name])==expected,name
  assert sha(pins[args.legacy_source.resolve()])=='b79c5ec25f0527231bb242e1dd846911fe92dc2f6d6ef6ad416189a87215dac8'
  author=types.ModuleType('captured_staged_restore_authoring');author.__file__=str(generator)
  exec(compile(pins[generator],str(generator),'exec'),author.__dict__)
  assert '\n'.join(author.code).encode()==pins[source]
  document=_parse_assembly_document(pins[source]);core=verify_program(document)
  legacy=_parse_assembly_document(pins[args.legacy_source.resolve()]);legacy_core=verify_program(legacy)
  assert len(legacy['functions'])==128
  assert legacy_core.sha256=='7995a274aaa75b16ea5e19f0b3f37bc49db4af32165a9a38fe76ae31702c6c4f'
  report.update(function_count=len(document['functions']),source_sha256=sha(pins[source]),
   complete_core_sha256=core.sha256,legacy_function_count=128,legacy_complete_core_sha256=legacy_core.sha256)
  if args.native_build:
   build=args.native_build.resolve()
   if (build/'build.json').is_file():
    receipt_path=build/'build.json';input_path=build/'restore-policy-input.hepta';image_path=build/'restore-policy.image.bin'
   else:
    receipt_path=build/'component.json';input_path=build/'policy-input.hepta';image_path=build/'policy.image.bin'
   for path in (receipt_path,input_path,image_path):pins[path]=path.read_bytes()
   receipt=json.loads(pins[receipt_path])
   ordered=_parse_assembly_document(pins[input_path]);verify_program(ordered)
   assert ordered['functions'][0]['name']=='durable_restore_step'
   assert sorted(ordered['functions'],key=lambda f:f['name'])==sorted(document['functions'],key=lambda f:f['name'])
   if receipt_path.name=='build.json':
    assert receipt['restore_original_core_sha256']==core.sha256
    assert receipt['original_core_sha256']==legacy_core.sha256
    for path in (input_path,image_path):
     assert receipt['artifacts'][path.name]['sha256']==sha(pins[path])
    assert receipt['restore_policy_image_sha256']==sha(pins[image_path])
    assert receipt['restore_functions_retained']==len(document['functions'])
   else:
    assert receipt['status']=='NATIVE_POLICY_COMPONENT_PASS'
    assert receipt['complete_core_sha256']==core.sha256
    assert receipt['source_sha256']==sha(pins[source])
    assert receipt['image']['sha256']==sha(pins[image_path])
   native=NativeHiaJsonImage(pins[image_path],sha(pins[image_path]))
   report['native']={'image_sha256':sha(pins[image_path]),'receipt_sha256':sha(pins[receipt_path]),
    'native_method_sessions_qualified':False}
  engine=Engine(core,document,native,report)
  replacement,commitment=smoke_cases(engine)
  if args.suite=='full':full_cases(engine,replacement,commitment)
  assert time.monotonic()-started<180,'staged restore matrix exceeded the unchanged 180-second module budget'
  assert all(path.read_bytes()==raw for path,raw in pins.items()),'source drift during verification'
  report['toolchain']=verify_toolchain(selected);report['status']='PASS'
 except BaseException as exc:
  report.update(status='FAIL',error=repr(exc),traceback=traceback.format_exc());raise
 finally:
  if native is not None:native._mapping.close()
  report.update(elapsed_seconds=time.monotonic()-started,case_count=len(report['cases']),
   native_comparison_count=sum(row['native_compared'] for row in report['cases']),
   scenario_count=len(report.get('scenarios',[])),
   compression_observation_count=len(report.get('compression_observations',[])),
   injection_count=sum(len(row['injections']) for row in report.get('scenarios',[])),
   legacy_delegation_count=sum(row['category']=='legacy_gateway' for row in report['cases']),
   private_abi_count=sum(row['category']=='private_abi' for row in report['cases']),
   inputs={str(p):{'bytes':len(raw),'sha256':sha(raw)} for p,raw in pins.items()})
  opened=gzip.open(args.output,'xt',compresslevel=9) if args.output.suffix=='.gz' else args.output.open('x')
  with opened as stream:json.dump(report,stream,sort_keys=True,indent=2);stream.write('\n')
  print(json.dumps({k:report[k] for k in ('status','case_count','native_comparison_count','scenario_count',
   'injection_count','legacy_delegation_count','private_abi_count','elapsed_seconds')}),flush=True)

if __name__=='__main__':main()


