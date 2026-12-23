"""권한 없는 쿠키 전달 시험 화면."""
import secrets

import streamlit as st
from cookie_probe import inspect_pair

st.set_page_config(page_title="쿠키 연결 시험", initial_sidebar_state="collapsed")


@st.cache_resource
def run_marker():
    return secrets.token_hex(4).upper()


st.title("쿠키 연결 시험")
st.caption("로그인 권한이 없는 시험입니다. 개인정보를 입력하거나 보내지 마세요.")
st.text("연결 시점 · " + inspect_pair(st.context.cookies))
st.caption("WebSocket 연결 시점의 결과입니다. 발급·삭제 후 새로고침하세요. 실행 표시 " + run_marker())
st.html("""
<section id="transport-lab" lang="ko">
<style>
#transport-lab {line-height:1.55; overflow-wrap:anywhere; word-break:keep-all}
#transport-lab .tools {display:grid;gap:8px;grid-template-columns:repeat(auto-fit,minmax(min(100%,136px),1fr))}
#transport-lab button {min-height:48px;padding:8px 6px;border:1px solid #5692ad;
 color:white;background:#164866;border-radius:10px;font:inherit;cursor:pointer}
#transport-lab button:disabled {opacity:.6}
#transport-lab output {display:block;white-space:pre-line;margin:12px 0;font-variant-numeric:tabular-nums}
</style>
<output aria-live="polite">HTTPS 연결 확인 중</output>
<div class="tools">
<button data-op="brief">3초 만료 시험</button>
<button data-op="issue">30일 시험 발급</button>
<button data-op="state">HTTP 재확인</button>
<button data-op="reload">새로고침</button>
<button data-op="delete">시험 쿠키 삭제</button>
</div>
</section>
<script>
(() => {
 const root=document.getElementById("transport-lab"), out=root.querySelector("output");
 const buttons=root.querySelectorAll("button");
 // Community Cloud serves the app below /~/+/ ; local runs serve it at /.
 // No less-than sign in this script: the HTML sanitizer drops scripts containing one.
 const at=location.pathname.indexOf("/~/+/");
 const base=at===-1?"/":location.pathname.slice(0,at+5);
 async function request(op) {
   const res=await fetch(base+"cookie-lab/"+op,{method:"POST",cache:"no-store",
     credentials:"same-origin",mode:"same-origin",redirect:"error",headers:{"Content-Type":"application/json"},body:"{}"});
   if(res.status===409) throw Error("exists");
   const type=res.headers.get("content-type")||"";
   if(!type.startsWith("application/json")) throw Error("HTTP "+res.status+" · JSON 아님");
   const data=await res.json();
   if(!res.ok || data.ok!==true || typeof data.result!=="string")
     throw Error("HTTP "+res.status+(typeof data.why==="string"?" · "+data.why:""));
   return data.result;
 }
 async function check(op) {
   if(op==="reload"){window.location.reload();return;}
   buttons.forEach(x=>x.disabled=true);
   let msg="";
   try {
     if(op==="delete") await request(op);
     if(op==="issue"||op==="brief"){
       msg="최초 발급 · "+await request(op)+"\\n";
       out.textContent=msg;
     }
     out.textContent=msg+"HTTP · "+await request("state")+
       (op==="brief"?"\\n5초 뒤 HTTP 재확인을 누르세요.":"");
   } catch(err) {
     out.textContent=msg+(err.message==="exists"?"이미 시험 쿠키가 있습니다. 덮어쓰지 않았습니다.":
       "요청 실패 · "+(err.message||"연결 오류")+" · HTTPS 주소, 접속 권한 또는 서버 경로를 확인하세요.");
   } finally {buttons.forEach(x=>x.disabled=false);}
 }
 for(const b of buttons) b.onclick=()=>check(b.dataset.op);
 check("state");
})();
</script>""", unsafe_allow_javascript=True)
st.markdown("""
1. **3초 만료 시험** 후 5초 뒤 HTTP 재확인에서 ‘없음’을 확인하세요.
2. **30일 시험 발급** 후 최초 번호를 따로 적어 두세요. 재발급하지 마세요.
3. **새로고침** 후 연결 시점과 HTTP 번호가 모두 처음과 같은지 확인하세요.
4. 같은 브라우저를 완전히 닫고 같은 주소로 다시 열어 번호를 대조하세요.
5. 모든 시험이 끝나면 **시험 쿠키 삭제** 후 새로고침하세요.
""")
st.caption("‘일치’는 두 시험 쿠키가 한 쌍이라는 뜻입니다. 최초 번호까지 같아야 유지된 것입니다.")
