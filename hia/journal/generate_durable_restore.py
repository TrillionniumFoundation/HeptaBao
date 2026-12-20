"""Author bounded incremental SHA-256 in checked HIA for staged restore.

Normal dispatch handles the two staged read methods and delegates every
legacy method to its unchanged, separately checked journal image.
"""
from pathlib import Path
import hashlib,json,re,types

ROOT=Path(__file__).resolve().parent
LEGACY=ROOT/'generate_durable_journal.py'
AUTHORING_SOURCES=()
LEGACY_SHA='087008684538f6ca961bac9b0d36ad533ef2925234c8bdec5d016926aff058c2'
COMPONENT,DATA_END=131072,196608
COMMITMENTS,SHA_BASE,SHA_BYTES=196608,197632,1024
SHA_END=SHA_BASE+SHA_BYTES
H,TOTAL,USED,ACTIVE,BLOCK,SCHEDULE,ROUND=(SHA_BASE+p for p in (0,32,40,48,64,128,640))
DOMAIN=b'heptabao.durable-service.restore-component.v1'
MAXIMUM=64<<20
MAX_HASH_BYTES=MAXIMUM+len(DOMAIN)+16
IV=(0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19)
K=(0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
   0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
   0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
   0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
   0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
   0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
   0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
   0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2)


def context():
    raw=LEGACY.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=LEGACY_SHA:raise ValueError('Frozen authoring changed')
    m=types.ModuleType('restore_frozen_authoring')
    m.__file__=str(LEGACY)
    exec(compile(raw,str(LEGACY),'exec'),m.__dict__)
    old='\n'.join(m.code)
    selected={name:block for block,name in re.findall(r'^(fn ([^(]+).*?^end\n)',old,re.M|re.S)}
    signatures=dict(m.signatures)
    m.PREFIX='durable_restore_'
    m.code=['hia-asm.v1 hepta.hia.program.v8 heptabao_durable_restore','']
    m.signatures={}
    for helper in ('read32','write32','read64','write64','reply','root_matches'):
        name='durable_journal_'+helper
        m.code.append(selected[name].replace('durable_journal_',m.PREFIX))
        m.signatures[m.PREFIX+helper]=signatures[name]
    return m


def append_kernel(m):
    class F(m.F):
        def b(self,name,params=()):
            self.constant_values={}
            return super().b(name,params)
        def c(self,value,typ='usize'):
            key=(value,typ)
            if key not in self.constant_values:self.constant_values[key]=super().c(value,typ)
            return self.constant_values[key]
        def word(self,out,at,big=False):
            value=None
            for i in range(4):
                byte=self.cast(self.load(out,self.c(at+i)),'u32')
                shift=(3-i)*8 if big else i*8
                if shift:byte=self.v('u32','int.shl.checked',byte,self.c(shift,'u32'))
                value=byte if value is None else self.v('u32','bit.or',value,byte)
            return value
        def word_store(self,out,at,value,big=False):
            for i in range(4):
                shift=(3-i)*8 if big else i*8
                byte=value if not shift else self.v('u32','int.shr.checked',value,self.c(shift,'u32'))
                self.unit('buffer.store',out,self.c(at+i),self.cast(byte,'u8'))

        def word_at(self,out,at):
            value=None
            for i in range(4):
                byte=self.cast(self.load(out,at if i==0 else self.add(at,self.c(i))),'u32')
                if i:byte=self.v('u32','int.shl.checked',byte,self.c(i*8,'u32'))
                value=byte if value is None else self.v('u32','bit.or',value,byte)
            return value
        def word_store_at(self,out,at,value):
            for i in range(4):
                byte=value if i==0 else self.v('u32','int.shr.checked',value,self.c(i*8,'u32'))
                self.unit('buffer.store',out,at if i==0 else self.add(at,self.c(i)),self.cast(byte,'u8'))

        def rotate(self,value,amount):
            lo=self.v('u32','int.shr.checked',value,self.c(amount,'u32'))
            hi=self.v('u32','int.shl.checked',value,self.c(32-amount,'u32'))
            return self.v('u32','bit.or',lo,hi)
        def xor(self,*values):
            value=values[0]
            for other in values[1:]:value=self.v('u32','bit.xor',value,other)
            return value
        def sigma(self,value,rotations,shift=None):
            wide=self.cast(value,'u64')
            repeated=self.v('u64','int.mul.wrap',wide,self.c(0x100000001,'u64'))
            terms=[self.v('u64','int.shr.checked',repeated,self.c(n,'u64')) for n in rotations]
            if shift is not None:terms.append(self.v('u64','int.shr.checked',wide,self.c(shift,'u64')))
            value=terms[0]
            for other in terms[1:]:value=self.v('u64','bit.xor',value,other)
            return self.cast(value,'u32')
        def sum(self,*values):
            value=values[0]
            for other in values[1:]:value=self.add(value,other)
            return value


    f=F('sha256_schedule',[('out','mutbuf')]);out='entry_out'
    words=[f.word(out,BLOCK+4*i,True) for i in range(16)]
    for i,word in enumerate(words):f.word_store(out,SCHEDULE+4*i,word)
    pairs=[]
    for i in range(0,16,2):
        pairs.append(f.v('u64','bit.or',f.cast(words[i],'u64'),
                        f.v('u64','int.shl.checked',f.cast(words[i+1],'u64'),f.c(32,'u64'))))
    ps=[('out','mutbuf'),('at','usize')]+[('p'+str(i),'u64') for i in range(8)]
    f.jump('loop',out,f.c(16),*pairs)
    out,at,*pairs=f.b('loop',ps)
    f.branch(f.cmp('lt',at,f.c(64)),'next',(out,at,*pairs),'done')
    out,at,*pairs=f.b('next',ps)
    low=lambda p:f.cast(p,'u32')
    high=lambda p:f.cast(f.v('u64','int.shr.checked',p,f.c(32,'u64')),'u32')
    a,b,c,d,e,g,h=low(pairs[0]),high(pairs[0]),low(pairs[1]),high(pairs[4]),low(pairs[5]),low(pairs[7]),high(pairs[7])
    n0=f.sum(a,f.sigma(b,(7,18),3),d,f.sigma(g,(17,19),10))
    n1=f.sum(b,f.sigma(c,(7,18),3),e,f.sigma(h,(17,19),10))
    location=f.add(f.c(SCHEDULE),f.v('usize','int.mul.wrap',at,f.c(4)))
    f.word_store_at(out,location,n0);f.word_store_at(out,f.add(location,f.c(4)),n1)
    newest=f.v('u64','bit.or',f.cast(n0,'u64'),f.v('u64','int.shl.checked',f.cast(n1,'u64'),f.c(32,'u64')))
    f.jump('loop',out,f.add(at,f.c(2)),*pairs[1:],newest)
    f.b('done');f.retc(0);f.end()

    f=F('sha256_compress',[('out','mutbuf')]);out='entry_out'
    f.call('sha256_schedule','u32',out)
    state=[f.word(out,H+4*i) for i in range(8)]
    ps=[('out','mutbuf'),('at','usize')]+[(n,'u32') for n in 'abcdefgh']
    f.jump('round',out,f.c(0),*state)
    out,at,*state=f.b('round',ps)
    f.branch(f.cmp('lt',at,f.c(64)),'next',(out,at,*state),'finish',(out,*state))
    out,at,*state=f.b('next',ps)
    a,b,c,d,e,g,h,j=state
    offset=f.v('usize','int.mul.wrap',at,f.c(4))
    word=f.word_at(out,f.add(f.c(SCHEDULE),offset))
    constant=f.word_at(out,f.add(f.c(SHA_BASE+384),offset))
    upper=f.sigma(e,(6,11,25))
    choose=f.xor(f.v('u32','bit.and',e,g),f.v('u32','bit.and',f.v('u32','bit.not',e),h))
    first=f.sum(j,upper,choose,constant,word)
    lower=f.sigma(a,(2,13,22))
    majority=f.v('u32','bit.or',f.v('u32','bit.and',a,b),f.v('u32','bit.and',f.v('u32','bit.or',a,b),c))
    state=[f.add(first,f.add(lower,majority)),a,b,c,f.add(d,first),e,g,h]
    f.jump('round',out,f.add(at,f.c(1)),*state)
    out,*state=f.b('finish',[('out','mutbuf')]+[(n,'u32') for n in 'abcdefgh'])
    for i,value in enumerate(state):f.word_store(out,H+4*i,f.add(f.word(out,H+4*i),value))
    f.retc(0);f.end()

    f=F('sha256_init',[('out','mutbuf')])
    f.branch(f.cmp('ge',f.size('entry_out'),f.c(SHA_END)),'ready',('entry_out',),'bad')
    (out,)=f.b('ready',[('out','mutbuf')])
    for i,value in enumerate(IV):f.word_store(out,H+4*i,f.c(value,'u32'))
    for i,value in enumerate(K):f.call('write32','',out,f.c(SHA_BASE+384+4*i),f.c(value,'u32'))
    for at,value in ((TOTAL,0),(USED,0),(ACTIVE,1)):f.wc(out,at,value)
    f.retc(0);f.b('bad');f.retc(0xffffffff);f.end()

    ps=[('out','mutbuf'),('start','usize'),('length','usize')]
    f=F('sha256_update',ps)
    f.branch(f.cmp('ge',f.size('entry_out'),f.c(SHA_END)),'shape',
             ('entry_out','entry_start','entry_length'),'bad')
    out,start,length=f.b('shape',ps)
    total,used=f.r(out,TOTAL),f.r(out,USED)
    shape=f.both(f.cmp('eq',f.r(out,ACTIVE),f.c(1,'u64')),
                 f.cmp('lt',used,f.c(64,'u64')),
                 f.cmp('eq',used,f.v('u64','bit.and',total,f.c(63,'u64'))),
                 f.cmp('le',total,f.c(MAX_HASH_BYTES,'u64')),
                 f.cmp('le',length,f.c(65536)),f.cmp('ge',start,f.c(COMPONENT)),
                 f.cmp('le',start,f.c(DATA_END)))
    f.branch(shape,'bounds',(out,start,length,total,used),'bad')
    out,start,length,total,used=f.b('bounds',ps+[('total','u64'),('used','u64')])
    new_total=f.add(total,f.cast(length,'u64'))
    valid=f.both(f.cmp('le',length,f.sub(f.c(DATA_END),start)),
                 f.cmp('le',new_total,f.c(MAX_HASH_BYTES,'u64')))
    f.branch(valid,'begin',(out,start,length,new_total,f.cast(used)),'bad')
    out,start,length,total,used=f.b('begin',ps+[('total','u64'),('used','usize')])
    f.w(out,TOTAL,total)
    lp=ps+[('used','usize')]
    f.jump('copy',out,start,length,used)
    out,start,length,used=f.b('copy',lp)
    f.branch(f.cmp('eq',length,f.c(0)),'done',(out,used),'take',(out,start,length,used))
    out,start,length,used=f.b('take',lp)
    room=f.sub(f.c(64),used)
    count=f.v('usize','select',f.cmp('lt',length,room),length,room)
    f.unit('buffer.move_within',out,f.add(f.c(BLOCK),used),start,count)
    start,length,used=f.add(start,count),f.sub(length,count),f.add(used,count)
    f.branch(f.cmp('eq',used,f.c(64)),'compress',(out,start,length),'copy',(out,start,length,used))
    out,start,length=f.b('compress',ps)
    f.call('sha256_compress','u32',out);f.jump('copy',out,start,length,f.c(0))
    out,used=f.b('done',[('out','mutbuf'),('used','usize')])
    f.w(out,USED,f.cast(used,'u64'));f.retc(0)
    f.b('bad');f.retc(0xffffffff);f.end()

    ps=[('out','mutbuf'),('destination','usize')]
    f=F('sha256_final',ps)
    f.branch(f.cmp('ge',f.size('entry_out'),f.c(SHA_END)),'shape',('entry_out','entry_destination'),'bad')
    out,dest=f.b('shape',ps);total,used=f.r(out,TOTAL),f.r(out,USED)
    valid=f.both(f.cmp('eq',f.r(out,ACTIVE),f.c(1,'u64')),
                 f.cmp('lt',used,f.c(64,'u64')),
                 f.cmp('eq',used,f.v('u64','bit.and',total,f.c(63,'u64'))),
                 f.cmp('le',total,f.c(MAX_HASH_BYTES,'u64')),
                 f.cmp('ge',dest,f.c(COMPONENT)),f.cmp('le',dest,f.c(SHA_BASE-32)))
    f.branch(valid,'pad',(out,dest,total,f.cast(used)),'bad')
    out,dest,total,used=f.b('pad',ps+[('total','u64'),('used','usize')])
    f.unit('buffer.store',out,f.add(f.c(BLOCK),used),f.c(128,'u8'))
    f.unit('buffer.fill_range',out,f.add(f.c(BLOCK+1),used),f.sub(f.c(63),used),f.c(0,'u8'))
    f.branch(f.cmp('ge',used,f.c(56)),'extra',(out,dest,total),'length',(out,dest,total))
    out,dest,total=f.b('extra',ps+[('total','u64')])
    f.call('sha256_compress','u32',out)
    f.unit('buffer.fill_range',out,f.c(BLOCK),f.c(64),f.c(0,'u8'))
    f.jump('length',out,dest,total)
    out,dest,total=f.b('length',ps+[('total','u64')])
    bits=f.v('u64','int.shl.checked',total,f.c(3,'u64'))
    for i in range(8):
        value=bits if i==7 else f.v('u64','int.shr.checked',bits,f.c((7-i)*8,'u64'))
        f.unit('buffer.store',out,f.c(BLOCK+56+i),f.cast(value,'u8'))
    f.call('sha256_compress','u32',out)
    for i in range(8):
        word=f.word(out,H+4*i)
        for j in range(4):
            value=word if j==3 else f.v('u32','int.shr.checked',word,f.c((3-j)*8,'u32'))
            f.unit('buffer.store',out,f.add(dest,f.c(4*i+j)),f.cast(value,'u8'))
    f.wc(out,ACTIVE,2);f.retc(32)
    f.b('bad');f.retc(0xffffffff);f.end()
    return F


# New methods use the unchanged journal/output/work ABI.
PHASE,OP,EXPECTED,TARGET,LENGTH,OFFSET,NEXT=range(0,56,8)
ROOTDEV,ROOTINO,RESULT,FLAGS,REPLYLEN,END,IO_LENGTH,EXIT=72,80,96,104,112,120,128,136
MODE,INIT_SNAPSHOT,INIT_LEDGER,INIT_JOURNAL,INDEX,STAT,ERROR,COOKIE=160,216,224,232,240,256,440,640
REQUEST,REPLY,OUT_BYTES,WORK_BYTES=262144,262176,262208,1024
COOKIE_VALUE=0x31535248
BATCH_SELECTOR,BATCH_OFFSET,BATCH_COUNT,BATCH_CONTINUE,BATCH_CURSOR,BATCH_REMAINING=648,656,664,672,680,688
DELEGATE,OPEN_RESTORE,READ_CHUNK,EMIT_COMMITMENTS=36,37,38,39
INVALID_ROOT,MISSING,CORRUPT,IO,CAPACITY=1,3,4,5,10
MALFORMED=0x80030001


def append_batch(m,F):
    """Only complete SHA-256 blocks cross the fixed native compression ABI."""
    ps=[('out','mutbuf'),('work','mutbuf')]
    f=F('sha256_absorb',ps)
    out,work='entry_out','entry_work'
    remaining=f.r(work,BATCH_REMAINING)
    f.branch(f.cmp('eq',remaining,f.c(0,'u64')),'done',(work,),'begin',(out,work))
    out,work=f.b('begin',ps);used=f.r(out,USED)
    f.branch(f.cmp('eq',used,f.c(0,'u64')),'bulk',(out,work),'carry',(out,work,used))
    out,work,used=f.b('carry',ps+[('used','u64')])
    remaining,cursor=f.r(work,BATCH_REMAINING),f.r(work,BATCH_CURSOR)
    room=f.sub(f.c(64,'u64'),used)
    take=f.v('u64','select',f.cmp('lt',remaining,room),remaining,room)
    f.unit('buffer.move_within',out,f.add(f.c(BLOCK),f.cast(used)),
           f.add(f.c(COMPONENT),f.cast(cursor)),f.cast(take))
    used=f.add(used,take)
    f.w(out,USED,used);f.w(work,BATCH_CURSOR,f.add(cursor,take))
    f.w(work,BATCH_REMAINING,f.sub(remaining,take))
    f.branch(f.cmp('eq',used,f.c(64,'u64')),'carry_batch',(out,work),'done',(work,))
    out,work=f.b('carry_batch',ps)
    f.wc(out,USED,0);f.wc(work,BATCH_SELECTOR,1);f.wc(work,BATCH_OFFSET,0)
    f.wc(work,BATCH_COUNT,1);f.go(work,114,40)

    out,work=f.b('bulk',ps);remaining=f.r(work,BATCH_REMAINING)
    f.branch(f.cmp('ge',remaining,f.c(64,'u64')),'bulk_batch',(work,remaining),'remainder',(out,work,remaining))
    work,remaining=f.b('bulk_batch',[('work','mutbuf'),('remaining','u64')])
    count=f.v('u64','int.shr.checked',remaining,f.c(6,'u64'))
    amount=f.v('u64','int.shl.checked',count,f.c(6,'u64'))
    cursor=f.r(work,BATCH_CURSOR)
    f.wc(work,BATCH_SELECTOR,0);f.w(work,BATCH_OFFSET,cursor);f.w(work,BATCH_COUNT,count)
    f.w(work,BATCH_CURSOR,f.add(cursor,amount));f.w(work,BATCH_REMAINING,f.sub(remaining,amount))
    f.go(work,114,40)
    out,work,remaining=f.b('remainder',ps+[('remaining','u64')])
    f.unit('buffer.move_within',out,f.c(BLOCK),
           f.add(f.c(COMPONENT),f.cast(f.r(work,BATCH_CURSOR))),f.cast(remaining))
    f.w(out,USED,remaining);f.jump('done',work)
    (work,)=f.b('done',[('work','mutbuf')])
    for at in (BATCH_SELECTOR,BATCH_OFFSET,BATCH_COUNT,BATCH_CONTINUE,BATCH_CURSOR,BATCH_REMAINING):
        f.wc(work,at,0)
    f.go(work,111,38);f.end()

def append_methods(m,F):
    f=F('method_reply',[('out','mutbuf'),('work','mutbuf'),('status','u32')])
    f.wc('entry_work',COOKIE,0)
    f.reply('entry_out','entry_work','entry_status');f.end()

    f=F('method_close',[('out','mutbuf'),('work','mutbuf'),('status','u32')])
    f.w('entry_work',ERROR,f.cast('entry_status','u64'))
    phase=f.v('u64','select',f.cmp('eq',f.r('entry_work',OP),f.c(9,'u64')),f.c(110,'u64'),f.c(113,'u64'))
    f.w('entry_work',PHASE,phase);f.retc(29);f.end()

    f=F('names',[('out','mutbuf'),('work','readbuf')])
    out,work='entry_out','entry_work';index=f.r(work,INDEX)
    new=f.v('bool','bool.or',f.cmp('eq',f.r(work,OP),f.c(9,'u64')),f.cmp('ge',index,f.c(3,'u64')))
    f.wc(out,COMPONENT,int.from_bytes(b'restore-','little'))
    group=f.v('u32','select',new,f.c(int.from_bytes(b'new-','little'),'u32'),f.c(int.from_bytes(b'old-','little'),'u32'))
    f.call('write32','',out,f.c(COMPONENT+8),group)
    slot=f.v('u64','select',f.cmp('lt',index,f.c(3,'u64')),index,f.sub(index,f.c(3,'u64')))
    f.branch(f.cmp('eq',slot,f.c(0,'u64')),'state',(out,),'other',(out,slot))
    (out,)=f.b('state',[('out','mutbuf')])
    f.wc(out,COMPONENT+12,int.from_bytes(b'state.hb','little'))
    f.unit('buffer.store',out,f.c(COMPONENT+20),f.c(ord('s'),'u8'))
    f.unit('buffer.store',out,f.c(COMPONENT+21),f.c(0,'u8'));f.retc(0)
    out,slot=f.b('other',[('out','mutbuf'),('slot','u64')])
    f.branch(f.cmp('eq',slot,f.c(1,'u64')),'ledger',(out,),'journal',(out,))
    (out,)=f.b('ledger',[('out','mutbuf')]);f.wc(out,COMPONENT+12,int.from_bytes(b'ledger.h','little'))
    f.call('write32','',out,f.c(COMPONENT+20),f.c(int.from_bytes(b'bl\0\0','little'),'u32'));f.retc(0)
    (out,)=f.b('journal',[('out','mutbuf')]);f.wc(out,COMPONENT+12,int.from_bytes(b'journal.','little'))
    f.call('write32','',out,f.c(COMPONENT+20),f.c(int.from_bytes(b'hbj\0','little'),'u32'));f.retc(0);f.end()

    f=F('select',[('out','mutbuf'),('work','mutbuf')])
    f.call('names','u32','entry_out','entry_work')
    for at in (LENGTH,OFFSET,NEXT,IO_LENGTH,ERROR,BATCH_SELECTOR,BATCH_OFFSET,BATCH_COUNT,BATCH_CONTINUE,BATCH_CURSOR,BATCH_REMAINING):f.wc('entry_work',at,0)
    f.go('entry_work',102,4);f.end()

    f=F('finish_bundle',[('out','mutbuf'),('work','mutbuf')]);total=f.c(24,'u64')
    for i,at in enumerate((INIT_SNAPSHOT,INIT_LEDGER,INIT_JOURNAL)):
        value=f.r('entry_work',at);f.w('entry_out',COMPONENT+i*8,value);total=f.add(total,value)
    f.call('write32','','entry_out',f.c(REPLY),f.c(int.from_bytes(b'HJR1','little'),'u32'))
    f.call('write32','','entry_out',f.c(REPLY+4),f.c(0,'u32'))
    f.w('entry_out',REPLY+8,total);f.w('entry_work',REPLYLEN,f.add(total,f.c(16,'u64')))
    for at in (END,COOKIE):f.wc('entry_work',at,0)
    f.go('entry_work',9,31);f.end()

    f=F('finish_commitments',[('out','mutbuf'),('work','mutbuf')])
    f.call('write32','','entry_out',f.c(REPLY),f.c(int.from_bytes(b'HJR1','little'),'u32'))
    f.call('write32','','entry_out',f.c(REPLY+4),f.c(0,'u32'))
    f.wc('entry_out',REPLY+8,240);f.wc('entry_work',REPLYLEN,256)
    for at in (END,COOKIE):f.wc('entry_work',at,0)
    f.go('entry_work',9,39);f.end()

    f=F('request',[('out','mutbuf'),('work','mutbuf'),('operation','u64')])
    out,work,op='entry_out','entry_work','entry_operation'
    valid=f.both(*(f.cmp('eq',f.r(out,REQUEST+i),f.c(0,'u64')) for i in (8,16,24)))
    f.branch(valid,'begin',(out,work,op),'malformed',(out,work))
    out,work,op=f.b('begin',[('out','mutbuf'),('work','mutbuf'),('operation','u64')])
    f.w(work,OP,op)
    for at in (EXPECTED,TARGET,LENGTH,OFFSET,NEXT,END,IO_LENGTH,INIT_SNAPSHOT,INIT_LEDGER,INIT_JOURNAL,INDEX,ERROR,544,BATCH_SELECTOR,BATCH_OFFSET,BATCH_COUNT,BATCH_CONTINUE,BATCH_CURSOR,BATCH_REMAINING):f.wc(work,at,0)
    f.wc(work,COOKIE,COOKIE_VALUE);f.ret(f.call('select','u32',out,work))
    out,work=f.b('malformed',[('out','mutbuf'),('work','mutbuf')])
    f.wc(work,COOKIE,0);f.wc(work,EXIT,64);f.reply(out,work,MALFORMED,end=1);f.end()

    ps=[('out','mutbuf'),('work','mutbuf')]
    f=F('read_step',ps)
    out,work='entry_out','entry_work';phase=f.r(work,PHASE)
    for number in range(102,115):
        f.branch(f.cmp('eq',phase,f.c(number,'u64')),'phase_'+str(number),(out,work),
                 'pick_'+str(number+1),(out,work,phase))
        out,work,phase=f.b('pick_'+str(number+1),ps+[('phase','u64')])
    f.retc(0xffffffff)
    def error(label,status,close=False):
        out,work=f.b(label,ps)
        f.ret(f.call('method_close' if close else 'method_reply','u32',out,work,f.c(status,'u32')))

    out,work=f.b('phase_102',ps)
    f.branch(f.cmp('eq',f.r(work,RESULT),f.c(0,'u64')),'direct_identity',(out,work),'io_reply',(out,work))
    out,work=f.b('direct_identity',ps)
    f.branch(f.call('root_matches','bool',work),'guard', (work,), 'invalid_reply',(out,work))
    (work,)=f.b('guard',[('work','mutbuf')]);f.go(work,103,4)

    out,work=f.b('phase_103',ps)
    ok=f.both(f.cmp('eq',f.r(work,RESULT),f.c(0,'u64')),f.call('root_matches','bool',work))
    f.branch(ok,'open',(work,),'io_reply',(out,work))
    (work,)=f.b('open',[('work','mutbuf')]);f.wc(work,FLAGS,0xA0800);f.go(work,104,37)

    out,work=f.b('phase_104',ps);result=f.r(work,RESULT)
    f.branch(f.cmp('lt',result,f.c(1<<63,'u64')),'opened',(work,),'open_failed',(out,work,result))
    (work,)=f.b('opened',[('work','mutbuf')]);f.go(work,105,8)
    out,work,result=f.b('open_failed',ps+[('result','u64')])
    status=f.v('u32','select',f.cmp('eq',result,f.c((1<<64)-2,'u64')),f.c(MISSING,'u32'),f.c(IO,'u32'))
    f.ret(f.call('method_reply','u32',out,work,status))

    out,work=f.b('phase_105',ps)
    mode=f.v('u64','bit.and',f.r(work,STAT+24),f.c(0xF000,'u64'))
    ok=f.both(f.cmp('eq',f.r(work,RESULT),f.c(0,'u64')),
             f.cmp('eq',mode,f.c(0x8000,'u64')),f.cmp('eq',f.r(work,STAT+16),f.c(1,'u64')))
    f.branch(ok,'after_open',(work,),'io_close',(out,work))
    (work,)=f.b('after_open',[('work','mutbuf')]);f.go(work,106,4)

    out,work=f.b('phase_106',ps)
    ok=f.both(f.cmp('eq',f.r(work,RESULT),f.c(0,'u64')),f.call('root_matches','bool',work))
    f.branch(ok,'metadata',(work,),'io_close',(out,work))
    (work,)=f.b('metadata',[('work','mutbuf')]);f.go(work,107,8)

    out,work=f.b('phase_107',ps)
    f.branch(f.cmp('eq',f.r(work,RESULT),f.c(0,'u64')),'file_type',(out,work),'io_close',(out,work))
    out,work=f.b('file_type',ps)
    mode=f.v('u64','bit.and',f.r(work,STAT+24),f.c(0xF000,'u64'))
    f.branch(f.cmp('eq',mode,f.c(0x8000,'u64')),'capacity',(out,work),'corrupt_close',(out,work))
    out,work=f.b('capacity',ps);length=f.r(work,STAT+48)
    f.branch(f.cmp('le',length,f.c(MAXIMUM,'u64')),'length_ready',(out,work,length),'capacity_close',(out,work))
    out,work,length=f.b('length_ready',ps+[('length','u64')])
    f.w(work,LENGTH,length);f.w(work,NEXT,length);f.wc(work,OFFSET,0)
    f.branch(f.cmp('eq',f.r(work,OP),f.c(9,'u64')),'replacement_read',(work,),'hash_begin',(out,work,length))
    (work,)=f.b('replacement_read',[('work','mutbuf')])
    f.wc(work,IO_LENGTH,MAXIMUM+1);f.go(work,108,13)
    out,work,length=f.b('hash_begin',ps+[('length','u64')])
    f.call('sha256_init','u32',out)
    f.wc(out,COMPONENT,len(DOMAIN))
    for i in range(0,len(DOMAIN),8):
        f.wc(out,COMPONENT+8+i,int.from_bytes(DOMAIN[i:i+8].ljust(8,b'\0'),'little'))
    f.w(out,COMPONENT+8+len(DOMAIN),length)
    status=f.call('sha256_update','u32',out,f.c(COMPONENT),f.c(len(DOMAIN)+16))
    f.branch(f.cmp('eq',status,f.c(0,'u32')),'hash_read',(work,),'bad')
    (work,)=f.b('hash_read',[('work','mutbuf')]);f.wc(work,IO_LENGTH,65536);f.go(work,111,38)

    out,work=f.b('phase_108',ps)
    offset,remaining,length=(f.r(work,at) for at in (OFFSET,IO_LENGTH,NEXT))
    shape=f.both(f.cmp('le',offset,f.c(MAXIMUM,'u64')),
                f.cmp('eq',remaining,f.sub(f.c(MAXIMUM+1,'u64'),offset)),
                f.cmp('eq',f.r(work,LENGTH),length))
    f.branch(shape,'replacement_result',(out,work),'bad')
    out,work=f.b('replacement_result',ps);result=f.r(work,RESULT)
    f.branch(f.cmp('eq',result,f.c((1<<64)-4,'u64')),'replacement_again',(work,),'replacement_sign',(out,work,result))
    (work,)=f.b('replacement_again',[('work','mutbuf')]);f.go(work,108,13)
    out,work,result=f.b('replacement_sign',ps+[('result','u64')])
    f.branch(f.cmp('lt',result,f.c(1<<63,'u64')),'replacement_count',(out,work,result),'io_close',(out,work))
    out,work,result=f.b('replacement_count',ps+[('result','u64')])
    f.branch(f.cmp('le',result,f.r(work,IO_LENGTH)),'replacement_advance',(out,work,result),'bad')
    out,work,result=f.b('replacement_advance',ps+[('result','u64')])
    offset=f.add(f.r(work,OFFSET),result);f.w(work,OFFSET,offset)
    f.w(work,IO_LENGTH,f.sub(f.c(MAXIMUM+1,'u64'),offset))
    ended=f.v('bool','bool.or',f.cmp('eq',result,f.c(0,'u64')),f.cmp('eq',offset,f.c(MAXIMUM+1,'u64')))
    f.branch(ended,'replacement_length',(out,work,offset),'replacement_again',(work,))
    out,work,offset=f.b('replacement_length',ps+[('offset','u64')])
    f.branch(f.cmp('eq',offset,f.r(work,NEXT)),'retain',(work,offset),'corrupt_close',(out,work))
    work,offset=f.b('retain',[('work','mutbuf'),('offset','u64')])
    at=f.add(f.c(INIT_SNAPSHOT),f.v('usize','int.mul.wrap',f.cast(f.r(work,INDEX)),f.c(8)))
    f.call('write64','',work,at,offset);f.go(work,109,30)

    out,work=f.b('phase_109',ps)
    at=f.add(f.c(INIT_SNAPSHOT),f.v('usize','int.mul.wrap',f.cast(f.r(work,INDEX)),f.c(8)))
    length=f.call('read64','u64',work,at)
    shape=f.both(*(f.cmp('eq',f.r(work,at),length) for at in (OFFSET,NEXT,LENGTH)),
                 f.cmp('eq',f.r(work,IO_LENGTH),f.sub(f.c(MAXIMUM+1,'u64'),length)))
    f.branch(shape,'retained',(out,work),'bad')
    out,work=f.b('retained',ps)
    f.branch(f.cmp('eq',f.r(work,RESULT),f.c(0,'u64')),'close_ok',(out,work),'io_close',(out,work))

    out,work=f.b('phase_110',ps)
    f.branch(f.cmp('eq',f.r(work,ERROR),f.c(0,'u64')),'replacement_follow',(out,work),'saved_error',(out,work))
    out,work=f.b('replacement_follow',ps);index=f.r(work,INDEX)
    f.branch(f.cmp('lt',index,f.c(2,'u64')),'next_file',(out,work,index),'replacement_finish',(out,work))
    out,work=f.b('replacement_finish',ps)
    f.ret(f.call('finish_bundle','u32',out,work))

    out,work=f.b('phase_111',ps);offset,length=f.r(work,OFFSET),f.r(work,LENGTH)
    shape=f.both(f.cmp('le',offset,length),f.cmp('eq',f.r(work,NEXT),length),
                 f.cmp('eq',f.r(work,IO_LENGTH),f.c(65536,'u64')),
                 f.cmp('eq',f.r(out,TOTAL),f.add(offset,f.c(len(DOMAIN)+16,'u64'))),
                 f.cmp('eq',f.r(out,ACTIVE),f.c(1,'u64')),
                 f.cmp('lt',f.r(out,USED),f.c(64,'u64')),
                 f.cmp('eq',f.r(out,USED),f.v('u64','bit.and',f.r(out,TOTAL),f.c(63,'u64'))),
                 *(f.cmp('eq',f.r(work,at),f.c(0,'u64')) for at in (BATCH_SELECTOR,BATCH_OFFSET,BATCH_COUNT,BATCH_CONTINUE,BATCH_CURSOR,BATCH_REMAINING)))
    f.branch(shape,'chunk_sign',(out,work),'bad')
    out,work=f.b('chunk_sign',ps);result=f.r(work,RESULT)
    f.branch(f.cmp('lt',result,f.c(1<<63,'u64')),'chunk_bound',(out,work,result),'io_close',(out,work))
    out,work,result=f.b('chunk_bound',ps+[('result','u64')])
    f.branch(f.cmp('le',result,f.c(65536,'u64')),'chunk_kind',(out,work,result),'bad')
    out,work,result=f.b('chunk_kind',ps+[('result','u64')])
    f.branch(f.cmp('eq',result,f.c(0,'u64')),'chunk_eof',(out,work),'chunk_advance',(out,work,result))
    out,work=f.b('chunk_eof',ps)
    f.branch(f.cmp('eq',f.r(work,OFFSET),f.r(work,LENGTH)),'final_verify',(work,),'corrupt_close',(out,work))
    (work,)=f.b('final_verify',[('work','mutbuf')]);f.go(work,112,4)
    out,work,result=f.b('chunk_advance',ps+[('result','u64')])
    offset=f.r(work,OFFSET);total=f.add(offset,result)
    f.branch(f.cmp('ge',total,offset),'chunk_length',(out,work,result,total),'capacity_close',(out,work))
    out,work,result,total=f.b('chunk_length',ps+[('result','u64'),('total','u64')])
    f.branch(f.cmp('le',total,f.r(work,LENGTH)),'chunk_hash',(out,work,result,total),'corrupt_close',(out,work))
    out,work,result,total=f.b('chunk_hash',ps+[('result','u64'),('total','u64')])
    f.w(work,OFFSET,total);f.w(out,TOTAL,f.add(total,f.c(len(DOMAIN)+16,'u64')))
    f.wc(work,BATCH_CONTINUE,1);f.wc(work,BATCH_CURSOR,0);f.w(work,BATCH_REMAINING,result)
    f.ret(f.call('sha256_absorb','u32',out,work))

    out,work=f.b('phase_112',ps)
    shape=f.both(f.cmp('eq',f.r(work,OFFSET),f.r(work,LENGTH)),
                 f.cmp('eq',f.r(work,NEXT),f.r(work,LENGTH)),
                 f.cmp('eq',f.r(work,IO_LENGTH),f.c(65536,'u64')),
                 f.cmp('eq',f.r(out,TOTAL),f.add(f.r(work,LENGTH),f.c(len(DOMAIN)+16,'u64'))),
                 f.cmp('eq',f.r(out,ACTIVE),f.c(1,'u64')),
                 f.cmp('lt',f.r(out,USED),f.c(64,'u64')),
                 f.cmp('eq',f.r(out,USED),f.v('u64','bit.and',f.r(out,TOTAL),f.c(63,'u64'))),
                 *(f.cmp('eq',f.r(work,at),f.c(0,'u64')) for at in (BATCH_SELECTOR,BATCH_OFFSET,BATCH_COUNT,BATCH_CONTINUE,BATCH_CURSOR,BATCH_REMAINING)))
    f.branch(shape,'commit_verify',(out,work),'bad')
    out,work=f.b('commit_verify',ps)
    f.branch(f.cmp('eq',f.r(work,RESULT),f.c(0,'u64')),'commit_identity',(out,work),'io_close',(out,work))
    out,work=f.b('commit_identity',ps)
    f.branch(f.call('root_matches','bool',work),'commit_digest',(out,work),'invalid_close',(out,work))
    out,work=f.b('commit_digest',ps)
    at=f.add(f.c(COMMITMENTS),f.v('usize','int.mul.wrap',f.cast(f.r(work,INDEX)),f.c(40)))
    f.call('write64','',out,at,f.r(work,LENGTH))
    status=f.call('sha256_final','u32',out,f.add(at,f.c(8)))
    f.branch(f.cmp('eq',status,f.c(32,'u32')),'close_ok',(out,work),'bad')


    out,work=f.b('phase_114',ps)
    selector,source,count=(f.r(work,at) for at in (BATCH_SELECTOR,BATCH_OFFSET,BATCH_COUNT))
    cursor,remaining=f.r(work,BATCH_CURSOR),f.r(work,BATCH_REMAINING)
    total=f.r(out,TOTAL)
    carry=f.both(f.cmp('eq',selector,f.c(1,'u64')),f.cmp('eq',source,f.c(0,'u64')),
                 f.cmp('eq',count,f.c(1,'u64')),f.cmp('ge',cursor,f.c(1,'u64')),
                 f.cmp('le',cursor,f.c(63,'u64')))
    bulk=f.both(f.cmp('eq',selector,f.c(0,'u64')),f.cmp('le',source,f.c(63,'u64')),
                f.cmp('ge',count,f.c(1,'u64')),f.cmp('le',count,f.c(1024,'u64')),
                f.cmp('le',count,f.v('u64','int.shr.checked',f.sub(f.c(65536,'u64'),source),f.c(6,'u64'))),
                f.cmp('eq',cursor,f.add(source,f.v('u64','int.shl.checked',count,f.c(6,'u64')))),
                f.cmp('lt',remaining,f.c(64,'u64')))
    shape=f.both(f.cmp('eq',f.r(work,RESULT),f.c(0,'u64')),
                 f.cmp('eq',f.r(work,BATCH_CONTINUE),f.c(1,'u64')),
                 f.cmp('eq',f.r(work,IO_LENGTH),f.c(65536,'u64')),
                 f.cmp('eq',f.r(work,NEXT),f.r(work,LENGTH)),
                 f.cmp('le',f.r(work,OFFSET),f.r(work,LENGTH)),
                 f.cmp('eq',total,f.add(f.r(work,OFFSET),f.c(len(DOMAIN)+16,'u64'))),
                 f.cmp('eq',f.r(out,ACTIVE),f.c(1,'u64')),
                 f.cmp('eq',f.r(out,USED),f.c(0,'u64')),
                 f.cmp('le',cursor,f.c(65536,'u64')),
                 f.cmp('le',remaining,f.sub(f.c(65536,'u64'),cursor)),
                 f.cmp('le',f.add(cursor,remaining),f.r(work,OFFSET)),
                 f.cmp('le',remaining,total),
                 f.cmp('eq',f.v('u64','bit.and',f.sub(total,remaining),f.c(63,'u64')),f.c(0,'u64')),
                 f.v('bool','bool.or',carry,bulk))
    f.branch(shape,'batch_resume',(out,work),'bad')
    out,work=f.b('batch_resume',ps)
    f.ret(f.call('sha256_absorb','u32',out,work))

    out,work=f.b('phase_113',ps)
    f.branch(f.cmp('eq',f.r(work,ERROR),f.c(0,'u64')),'commit_follow',(out,work),'saved_error',(out,work))
    out,work=f.b('commit_follow',ps);index=f.r(work,INDEX)
    f.branch(f.cmp('lt',index,f.c(5,'u64')),'next_file',(out,work,index),'commit_finish',(out,work))
    out,work=f.b('commit_finish',ps)
    f.ret(f.call('finish_commitments','u32',out,work))
    out,work,index=f.b('next_file',ps+[('index','u64')])
    f.w(work,INDEX,f.add(index,f.c(1,'u64')));f.ret(f.call('select','u32',out,work))
    out,work=f.b('saved_error',ps)
    f.ret(f.call('method_reply','u32',out,work,f.cast(f.r(work,ERROR),'u32')))
    for label,status,close in [('io_reply',IO,False),('invalid_reply',INVALID_ROOT,False),
       ('io_close',IO,True),('corrupt_close',CORRUPT,True),('capacity_close',CAPACITY,True),
       ('invalid_close',INVALID_ROOT,True),('close_ok',0,True)]:error(label,status,close)
    f.b('bad');f.retc(0xffffffff);f.end()

    ps=[('input','readbuf'),('out','mutbuf'),('work','mutbuf')]
    f=F('step',ps)
    valid=f.both(f.cmp('ge',f.size('entry_out'),f.c(OUT_BYTES)),
                 f.cmp('ge',f.size('entry_work'),f.c(WORK_BYTES)))
    f.branch(valid,'kind',('entry_input','entry_out','entry_work'),'delegate')
    inp,out,work=f.b('kind',ps);phase=f.r(work,PHASE)
    owned=f.both(f.cmp('ge',phase,f.c(102,'u64')),f.cmp('le',phase,f.c(114,'u64')))
    f.branch(owned,'active',(out,work,phase),'header_kind',(out,work,phase))
    out,work,phase=f.b('header_kind',[('out','mutbuf'),('work','mutbuf'),('phase','u64')])
    header=f.both(f.cmp('eq',phase,f.c(10,'u64')),f.cmp('eq',f.r(work,RESULT),f.c(32,'u64')),
                  f.cmp('le',f.r(work,MODE),f.c(1,'u64')))
    f.branch(header,'header',(out,work),'delegate')
    out,work=f.b('header',[('out','mutbuf'),('work','mutbuf')])
    magic=f.call('read32','u32',out,f.c(REQUEST))
    op=f.cast(f.call('read32','u32',out,f.c(REQUEST+4)),'u64')
    admitted=f.both(f.cmp('eq',magic,f.c(int.from_bytes(b'HJQ1','little'),'u32')),
                    f.cmp('ge',op,f.c(9,'u64')),f.cmp('le',op,f.c(10,'u64')))
    f.branch(admitted,'request',(out,work,op),'delegate')
    out,work,op=f.b('request',[('out','mutbuf'),('work','mutbuf'),('operation','u64')])
    f.ret(f.call('request','u32',out,work,op))
    out,work,phase=f.b('active',[('out','mutbuf'),('work','mutbuf'),('phase','u64')])
    op,index,error=f.r(work,OP),f.r(work,INDEX),f.r(work,ERROR)
    replacement=f.cmp('eq',op,f.c(9,'u64'))
    commitment=f.cmp('eq',op,f.c(10,'u64'))
    index_ok=f.v('bool','bool.or',f.both(replacement,f.cmp('lt',index,f.c(3,'u64'))),
                  f.both(commitment,f.cmp('lt',index,f.c(6,'u64'))))
    phase_ok=f.v('bool','bool.or',f.cmp('le',phase,f.c(107,'u64')),
                 f.v('bool','bool.or',f.both(replacement,f.cmp('le',phase,f.c(110,'u64'))),
                     f.both(commitment,f.cmp('ge',phase,f.c(111,'u64')))))
    closing=f.v('bool','bool.or',f.cmp('eq',phase,f.c(110,'u64')),f.cmp('eq',phase,f.c(113,'u64')))
    close_error=f.v('bool','bool.or',f.cmp('eq',error,f.c(CORRUPT,'u64')),
                 f.v('bool','bool.or',f.cmp('eq',error,f.c(IO,'u64')),f.cmp('eq',error,f.c(CAPACITY,'u64'))))
    close_error=f.v('bool','bool.or',close_error,f.both(f.cmp('eq',phase,f.c(113,'u64')),f.cmp('eq',error,f.c(INVALID_ROOT,'u64'))))
    error_ok=f.v('bool','bool.or',f.cmp('eq',error,f.c(0,'u64')),f.both(closing,close_error))
    shape=f.both(index_ok,phase_ok,error_ok,f.cmp('eq',f.r(work,COOKIE),f.c(COOKIE_VALUE,'u64')),
                 f.cmp('le',f.r(work,MODE),f.c(1,'u64')),
                 *(f.cmp('eq',f.r(work,at),f.c(0,'u64')) for at in (EXPECTED,TARGET,END,544)),
                 *(f.cmp('le',f.r(work,at),f.c(MAXIMUM,'u64')) for at in (LENGTH,NEXT,INIT_SNAPSHOT,INIT_LEDGER,INIT_JOURNAL)))
    f.branch(shape,'run',(out,work),'bad')
    out,work=f.b('run',[('out','mutbuf'),('work','mutbuf')])
    f.ret(f.call('read_step','u32',out,work))
    f.b('bad');f.retc(0xffffffff)
    f.b('delegate');f.retc(DELEGATE);f.end()


_author=context()
_F=append_kernel(_author)
append_batch(_author,_F)
append_methods(_author,_F)
code=_author.code
signatures=_author.signatures


def main():
    text='\n'.join(code)
    path=ROOT/'durable_restore_policy.hepta'
    path.write_text(text)
    print(json.dumps({'path':str(path),'bytes':len(text.encode()),'functions':len(signatures),
                      'instructions':sum(' = ' in line and line.startswith('  ') for line in text.splitlines()),
                      'operations':[9,10],'phases':list(range(102,115)),
                      'performance_qualification_required':True}))


if __name__=='__main__':main()


