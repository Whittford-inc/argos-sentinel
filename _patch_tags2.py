p='stories.html';s=open(p,encoding='utf-8').read()
def rep(a,b):
    global s
    assert s.count(a)==1,a[:70]
    s=s.replace(a,b)
rep('[/authentication bypass|auth(entication)? bypass|without (a )?login|unauthenticated|no login/i,"Auth bypass"]','[/authentication bypass|auth(entication)? bypass/i,"Auth bypass"],[/unauthenticated|without (a )?login|no login|pre-?auth/i,"Pre-auth"]')
rep('[/bank|financ|insur|securities|annuity|payment/i,"Finance"]','[/bank|financ|insur|securities|annuity|payment/i,"Financial services"]')
rep('[/airline|aviation|airport|shipping|port\\b|transport/i,"Transport"]','[/airline|aviation|airport|shipping|\\bports?\\b|transport/i,"Transport"]')
rep('else if(/breach|data leak|','else if(/breach|data on .{0,60}(taken|stolen|exposed)|(taken|stolen|exposed)\\b.{0,40}(customer|member|records|data)|data leak|')
rep('r={cat,kw};TC.set(t,r);return r}','if(kw.length<2){add(top);const w=ti.split(/[:,\\u2014-]| to | as | after | on /)[0].trim();if(w&&w.length<=34)add(w)}r={cat,kw};TC.set(t,r);return r}')
rep('if(sl)sl.scrollIntoView({block:"nearest"})','if(sl&&sl.scrollIntoView)sl.scrollIntoView({block:"nearest"})')
open(p,'w',encoding='utf-8').write(s)
