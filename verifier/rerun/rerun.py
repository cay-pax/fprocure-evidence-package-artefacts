import sys,json,glob,os,time
import pathlib; R=str(pathlib.Path(__file__).resolve().parents[2]); sys.path.insert(0,R+'/verifier')
import verify_tep as v
mode=sys.argv[1]; out={}
dirs=['round2','coston2-live'] if mode=='offline' else ['coston2-live']
for d in dirs:
    for z in sorted(glob.glob(f'{R}/{d}/packages/*.zip')):
        k=f"{d}/{os.path.basename(z)}"; zb=open(z,'rb').read()
        if mode=='offline': dg,res=v.verify(zb)
        else:
            m=json.load(open(z[:-4]+'.anchor.json'))
            for attempt in range(3):
                try:
                    dg,res=v.verify(zb,m['rpc_url'],114,m['anchor_contract_address'],m['anchor_tx_hash'],procure=m['procure_contract'])
                except Exception as e:
                    if '429' not in str(e) or attempt==2: raise
                    time.sleep(60); continue
                if not any('429' in r['detail'] for r in res): break
                time.sleep(60)
        out[k]={'result':v.overall(res),'steps':{r['step']:r['status'] for r in res},'failed_detail':{r['step']:r['detail'] for r in res if r['status']=='failed'}}
        print(k,out[k]['result'],[s for s,st in out[k]['steps'].items() if st!='passed'],flush=True)
json.dump(out,open(f'{R}/verifier/rerun/rerun_{mode}.json','w'),indent=1)
