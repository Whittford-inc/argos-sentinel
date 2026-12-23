#!/usr/bin/env python3
"""Checks data/tags.json: flags stories whose tags are weak so they can be fixed. Exit 1 on FAIL."""
import json,os,sys,collections
D=os.path.dirname(os.path.abspath(__file__))
d=json.load(open(os.path.join(D,'data','tags.json'),encoding='utf-8'));it=d['items'];T=d['_meta']['types']
st={k:v for k,v in it.items() if k.startswith('story:')}
weak=[k for k,v in st.items() if len(v['t'])<2];none=[k for k,v in st.items() if not v['t']];fb=[k for k,v in st.items() if v['c']=='Cyber security']
bad=[k for k,v in it.items() for t in v['t'] if t[0] not in T]
dup=[k for k,v in it.items() if len({(t[0],t[1].lower()) for t in v['t']})!=len(v['t'])]
cat=collections.Counter(v['c'] for v in st.values())
fails=[]
if len(st)<50:fails.append('too few stories tagged: %d'%len(st))
if len(weak)>0.15*len(st):fails.append('%d of %d stories have fewer than 2 tags (limit 15%%)'%(len(weak),len(st)))
if len(none)>3:fails.append('%d stories have no tags'%len(none))
if len(fb)>0.1*len(st):fails.append('%d stories fell back to the catch-all topic (limit 10%%)'%len(fb))
if bad:fails.append('unknown tag types on %d items'%len(bad))
if dup:fails.append('duplicate tags on %d items'%len(dup))
if max(cat.values())>0.5*len(st):fails.append('one topic holds more than half of the stories')
print('stories',len(st),'weak',len(weak),'none',len(none),'catch-all',len(fb),'topics',dict(cat.most_common(4)))
for k in (none+weak)[:8]:print('  weak:',k)
print('PASS' if not fails else 'FAIL: '+'; '.join(fails));sys.exit(1 if fails else 0)
