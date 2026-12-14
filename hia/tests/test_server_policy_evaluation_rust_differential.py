"""Composed decision comparisons against unmodified original AuthState methods.

The Rust side executes its complete default compiler when fallback is needed.
The Python code below generates typed wire fixtures and compares observations;
it never implements policy lookup, time validity, rendering or allow decisions.
"""
from collections import Counter
import random
import time
import unittest

from hia.tests.test_server_policy_evaluation import (
    SOURCES,MAX_TIMESTAMP,policy,rule,snapshot,request,values,
    ServerPolicyEvaluationRustOracle,NativeModule,
)

CORPUS_CASES={'time_templates':2048,'selection_wrapping':2048,'default':1024,'admission':1024}


class ServerPolicyEvaluationRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=NativeModule(SOURCES,exports=('server_policy_evaluation_apply',))
        cls.addClassCleanup(cls.native.close)
        cls.rust=ServerPolicyEvaluationRustOracle()
        cls.addClassCleanup(cls.rust.close)
        cls.batch_durations=[]

    def differential(self,cases):
        outcomes=Counter()
        for start in range(0,len(cases),32):
            batch=cases[start:start+32]
            expected=self.rust.batch(batch)
            started=time.monotonic()
            actual=self.native.call_many([{'function':'server_policy_evaluation_apply','arguments':args}
                                          for args in batch])
            self.batch_durations.append(time.monotonic()-started)
            for index,(args,want,got) in enumerate(zip(batch,expected,actual),start):
                with self.subTest(case=index):
                    self.assertEqual(got['abi_status'],0)
                    self.assertEqual((got['result'],got['arguments'][3]),want)
                    self.assertEqual(got['arguments'][:3],list(args[:3]))
                    if got['result']:
                        self.assertEqual(got['arguments'][3],bytes(args[3]))
                    else:
                        self.assertEqual(got['arguments'][3][16:],bytes(args[3])[16:])
                    outcomes[got['result']]+=1
        self.assertEqual(sum(outcomes.values()),len(cases))
        return outcomes

    def test_seeded_complete_time_template_chains(self):
        rng=random.Random(0xE7A1001)
        patterns=('secret/item','secret/*','secret/+','other/item','*',
            'secret/{{identity.entity.id}}','secret/{{ identity.entity.name }}',
            'secret/{{\u2003identity.entity.metadata.team\u2003}}/*',
            '{{identity.groups.names.ops.name}}',
            'secret/{{identity.entity.id}}/{{unknown}}')
        contexts=({}, {'identity.entity.id':'item'}, {'identity.entity.id':''},
            {'identity.entity.id':'item','identity.entity.name':'team/alpha'},
            {'identity.entity.id':'+','identity.entity.name':'*'},
            {'identity.entity.id':'team/item','identity.entity.name':'Équipe'},
            {'identity.entity.metadata.team':'研发','identity.groups.names.ops.name':'secret/item'},
            {'identity.entity.id':'a'*2048})
        expires=(None,None,(9,0,0),(10,7,60),(10,8,-60),(11,0,0),(-1,0,0),((1<<63)-1,999999999,0))
        caps=((),('read',),('update',),('deny',),('read','sudo'),('create','read','update','delete','list','scan','patch'))
        cases=[]
        for index in range(CORPUS_CASES['time_templates']):
            records=[]
            for j in range(rng.randrange(1,6)):
                rules=[rule(rng.choice(patterns),rng.choice(caps),expiration=rng.choice(expires))
                       for _ in range(rng.randrange(1,6))]
                records.append(policy(f'p{j}',rules,namespace=rng.choice(('root','root/team')),
                    options=rng.choice((None,(False,False),(True,False),(False,True),(True,True))),
                    expiration=rng.choice(expires),expired_default=rng.randrange(11)==0))
            known=[record[1] for record in records]
            token=rng.sample(known,rng.randrange(len(known)+1))
            identity=rng.sample(known,rng.randrange(len(known)+1))
            op=1+index%2
            q=request(op,namespace=rng.choice(('root','root/team','absent')),path=rng.choice(
                ('secret/item','secret/team/item','secret/Équipe','secret/研发/x','other/item')),
                capability=rng.choice(('read','update','scan','sudo','deny','unknown')),policies=token,
                identity=identity,kind=index%3!=0,now=(rng.choice((9,10,11)),rng.choice((0,7,8)) if index%3!=0 else 0),
                ttl=None if op==1 else rng.choice((None,0,10,30)))
            cases.append((snapshot(records),q,values(rng.choice(contexts)),bytes([index%256])*rng.choice((16,24,40))))
        outcomes=self.differential(cases)
        self.assertGreater(outcomes[0],100)
        self.assertGreater(outcomes[5],100)
        self.assertGreater(sum(outcomes[c] for c in (0x80000008,0x80000009,0x8000000a)),25)

    def test_seeded_specificity_union_and_real_wrapping(self):
        rng=random.Random(0xE7A1002)
        patterns=('secret/item','secret/+','secret/*','secret/it*','+/item','*','secret/+/x',
                  'secret/+/*','secret/team/item','secret/{{identity.entity.id}}')
        capabilities=((),('read',),('deny',),('update','sudo'),('read','deny'),('scan','patch','list'))
        bounds=((0,0),(0,30),(1,0),(10,30),(40,50),(40,0),(0,9223372036),(9223372036,9223372036))
        cases=[]
        for index in range(CORPUS_CASES['selection_wrapping']):
            records=[]
            for j in range(rng.randrange(1,5)):
                rules=[]
                for _ in range(rng.randrange(1,9)):
                    minimum,maximum=rng.choice(bounds)
                    rules.append(rule(rng.choice(patterns),rng.choice(capabilities),minimum=minimum,maximum=maximum))
                records.append(policy(f'p{j}',rules,options=rng.choice((None,(True,True),(False,False)))))
            names=[p[1] for p in records]
            q=request(1 if index%4==0 else 2,path=rng.choice(('secret/item','secret/item/x','secret/team/item','a/item','absent')),
                capability=rng.choice(('read','update','sudo','scan','patch','list')),
                policies=rng.sample(names,rng.randrange(len(names)+1)),identity=rng.sample(names,rng.randrange(len(names)+1)),
                ttl=None if index%4==0 else rng.choice((None,0,1,9,10,20,30,31,40,50,9223372036,(1<<64)-1)))
            cases.append((snapshot(records),q,values({'identity.entity.id':rng.choice(('item','+','other'))}),bytes([0xa5])*32))
        outcomes=self.differential(cases)
        self.assertGreater(outcomes[0],1000)
        self.assertGreater(outcomes[0x80000009],20)

    def test_actual_default_compiler_fallback_and_explicit_owners(self):
        rng=random.Random(0xE7A1003)
        paths=('auth/token/lookup-self','auth/token/renew-self','auth/token/revoke-self','sys/capabilities-self',
               'identity/entity/id/E','identity/entity/name/N','sys/internal/ui/resultant-acl',
               'sys/leases/renew','sys/leases/lookup','cubbyhole/a/b','sys/wrapping/wrap','sys/wrapping/lookup',
               'sys/wrapping/unwrap','sys/tools/hash','sys/tools/hash/a','identity/oidc/provider/p/authorize','absent')
        cases=[]
        for index in range(CORPUS_CASES['default']):
            records=[policy('other',[rule('*',('read',),minimum=20)])]
            if index%4:
                records.append(policy('default',[rule(rng.choice(paths),('deny',))],namespace='root' if index%4==1 else 'team',
                    expiration=(10,7,0) if index%3==0 else None,expired_default=index%5==0))
            ctx=rng.choice(({}, {'identity.entity.id':'E','identity.entity.name':'N'},
                {'identity.entity.id':'*'}, {'identity.entity.name':'a/b'}, {'identity.entity.id':''}))
            op=1+index%2
            q=request(op,namespace=rng.choice(('root','team')),path=rng.choice(paths),capability=rng.choice(('read','update','delete','list')),
                policies=rng.choice((('default',),('other',),('default','other'),())),
                identity=rng.choice((('default',),('other','default'),())),kind=index%3!=0,
                now=(10,8 if index%3!=0 else 0),ttl=None if op==1 else rng.choice((None,0,20,40)))
            cases.append((snapshot(records),q,values(ctx),bytes([0xa5])*48))
        outcomes=self.differential(cases)
        self.assertGreater(outcomes[0],250)
        self.assertGreater(outcomes[0x80000009],25)

    def test_canonical_admission_mutations_preserve_output(self):
        rng=random.Random(0xE7A1004)
        state=snapshot([policy('p',[rule('secret/{{identity.entity.id}}',expiration=(10,8,60),minimum=10,maximum=30)],
                               options=(True,False),expiration=(11,0,0)),
                        policy('unused',[rule('other/item')],namespace='team')])
        q=request(kind=1,now=(10,7),identity=('p',))
        binding=values({'identity.entity.id':'item','identity.entity.name':'E'})
        cases=[]
        for index in range(CORPUS_CASES['admission']):
            args=[state,q,binding,bytes([index%256])*rng.choice((0,15,16,32))]
            field=rng.randrange(3);data=bytearray(args[field]);choice=index%4
            if choice==0:
                at=rng.randrange(len(data));data[at]^=1<<rng.randrange(8)
            elif choice==1:data=data[:rng.randrange(len(data)+1)]
            elif choice==2:data.extend(bytes([rng.randrange(256)]))
            else:
                at=rng.randrange(len(data));data[at]=rng.choice((0,1,127,128,255))
            args[field]=bytes(data);cases.append(tuple(args))
        outcomes=self.differential(cases)
        self.assertGreater(outcomes[256],500)
        self.assertGreater(outcomes[257],10)


if __name__=='__main__':unittest.main()
