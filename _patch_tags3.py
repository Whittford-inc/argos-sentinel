p='stories.html';s=open(p,encoding='utf-8').read()
def rep(a,b):
    global s
    assert s.count(a)==1,a[:70]
    s=s.replace(a,b)
rep('[/\\bVietnam/i,"Vietnam"]]','[/\\bVietnam/i,"Vietnam"],[/\\bFranc(e)\\b|\\bFrench\\b/,"France"],[/\\bAustralia/,"Australia"],[/\\bUK\\b|United Kingdom|\\bBritain|\\bBritish/,"UK"],[/\\bGerman(y)?\\b/,"Germany"],[/\\bJapan/,"Japan"],[/South Korea|\\bKorean?\\b/,"South Korea"],[/\\bCanada|\\bCanadian/,"Canada"],[/\\bBrazil/,"Brazil"],[/\\bNetherlands|\\bDutch/,"Netherlands"]]')
rep('CTRY.some(([re,n])=>re.test(tx)&&(add(n),true));','CTRY.filter(([re])=>re.test(tx)).slice(0,2).forEach(([,n])=>add(n));')
rep('if(pre&&pre!==ti&&pre.length<=34)add(pre);','if(pre&&pre!==ti&&pre.length<=34)add(pre);else if(pre===ti){const m=ti.match(/^((?:[A-Z][\\w&.\'-]*)(?:\\s+(?:[A-Z][\\w&.\'-]*|of|and|the)){0,3})\\b/);if(m&&m[1].length>=3&&m[1].length<=34&&!/^(The|A|An|New|Why|How|What)$/.test(m[1]))add(m[1].replace(/\\s+(of|and|the)$/,""))}')
open(p,'w',encoding='utf-8').write(s)
