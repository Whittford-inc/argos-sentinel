"""Copies argos_skin.css into the end of apple.css, between markers, so the look lives in one source file."""
import re
A,B="/* ===== skin:begin ===== */","/* ===== skin:end ===== */"
css=open("apple.css",encoding="utf-8").read()
skin=open("argos_skin.css",encoding="utf-8").read()
block=A+"\n"+skin+"\n"+B
if A in css: css=re.sub(re.escape(A)+".*?"+re.escape(B),lambda m:block,css,flags=re.S)
else: css=css.rstrip()+"\n\n"+block+"\n"
open("apple.css","w",encoding="utf-8").write(css)
print("skin written into apple.css", len(skin), "bytes")
