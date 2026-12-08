'use strict';
// HMM Port-to-Port Schedule: 로그인 확인 후 지정된 항구 쌍을 조회합니다.
const HMM_URL = 'https://dev-apigw.hmm21.com/gateway/ptp_Schedule/v1/port-to-port-schedule';
const AUTH_URL='https://backend-beta-lemon.vercel.app/verifyToken';
const {createHash}=require('crypto');
function send(res,status,data){res.setHeader('Cache-Control','no-store');return res.status(status).json(data);}
module.exports=async function(req,res){
 const allowed=(process.env.PASS_ORIGINS||'').split(',').map(s=>s.trim()).filter(Boolean);
 const origin=req.headers.origin;
 if(origin && !allowed.includes(origin)) return send(res,403,{ok:false,error:'허용되지 않은 접속 주소입니다.'});
 if(origin){res.setHeader('Access-Control-Allow-Origin',origin);res.setHeader('Vary','Origin');}
 res.setHeader('Access-Control-Allow-Methods','POST, OPTIONS');res.setHeader('Access-Control-Allow-Headers','Content-Type, Authorization');
 if(req.method==='OPTIONS')return res.status(204).end();
 if(req.method!=='POST')return send(res,405,{ok:false,error:'허용되지 않은 요청입니다.'});
 const auth=req.headers.authorization||'';
 if(!/^Bearer \S+$/.test(auth))return send(res,401,{ok:false,error:'로그인이 필요합니다.'});
 try{
  const response=await fetch(AUTH_URL,{method:'POST',headers:{Authorization:auth,'Content-Type':'application/json'},signal:AbortSignal.timeout(12000)});
  if(response.status===401||response.status===403)return send(res,401,{ok:false,error:'로그인 세션이 만료되었습니다.'});
  if(!response.ok)return send(res,502,{ok:false,error:'로그인 확인 서버에 연결하지 못했습니다.'});
  const session=await response.json();if(!session.success)return send(res,401,{ok:false,error:'로그인 세션을 확인해 주세요.'});
 }catch{return send(res,502,{ok:false,error:'로그인 확인 서버에 연결하지 못했습니다.'});}
 const apiKey=process.env.HMM_API_KEY;if(!apiKey)return send(res,503,{ok:false,error:'HMM API 설정이 필요합니다.'});
 console.error('HMM token SHA-256',createHash('sha256').update(apiKey,'utf8').digest('hex'));
 const {from,to,startDate,weeks}=req.body||{};
 if(!['KRPUS','KRINC'].includes(from)||typeof to!=='string'||!/^[A-Z]{2}[A-Z0-9]{3}$/.test(to)||typeof startDate!=='string'||!/^\d{8}$/.test(startDate)||weeks!=='2')return send(res,400,{ok:false,error:'출항항, 도착항 또는 조회 기간을 확인해 주세요.'});
 const d=new Date(`${startDate.slice(0,4)}-${startDate.slice(4,6)}-${startDate.slice(6,8)}T00:00:00Z`);
 if(!Number.isFinite(d.getTime())||d.toISOString().slice(0,10).replace(/-/g,'')!==startDate)return send(res,400,{ok:false,error:'조회 날짜를 확인해 주세요.'});
 try{
  // HMM API 상세 화면의 query 파라미터 방식 테스트. 인증은 기존과 동일합니다.
  const hmmUrl=new URL(HMM_URL);
  hmmUrl.search=new URLSearchParams({fromLocationCode:from,receiveTermCode:'CY',toLocationCode:to,deliveryTermCode:'CY',periodDate:startDate,weekTerm:weeks,webSort:'D'}).toString();
  const upstream=await fetch(hmmUrl,{method:'POST',headers:{'Content-Type':'application/json','X-Gateway-APIKey':apiKey},body:'{}',signal:AbortSignal.timeout(25000)});
  if(!upstream.ok){
   let reason='';
   try{
    const result=await upstream.json();
    const allowedReasons=['missingCredentials','invalidCredentials','expiredAccessToken','accessDenied','insufficientPermissions'];
    const exception=result?.Exception;
    console.error('HMM exception type',Array.isArray(exception)?'array':typeof exception);
    if(typeof exception==='string'){
     let safe=exception;
     for(const secret of [apiKey,apiKey.trim(),auth,auth.replace(/^Bearer\s+/i,''),encodeURIComponent(apiKey)].filter(Boolean)) safe=safe.split(secret).join('[REDACTED]');
     safe=safe.replace(/(bearer\s+)[^\s,;"']+/gi,'$1[REDACTED]').replace(/((?:api[ _-]?key|access[ _-]?token)\s*[:=]\s*)[^\s,;"']+/gi,'$1[REDACTED]').replace(/[\r\n\t]/g,' ');
     const s=exception.toLowerCase();
     const categories=[['expired',/expir/],['invalid',/invalid/],['missing',/missing|not provided|not found/],['denied',/denied|forbidden|unauthori[sz]ed/],['api_key',/api[ _-]?key/],['token',/token/],['ip',/\bip\b|ip address/],['subscription',/subscri|application|activat/]];
     console.error('HMM exception categories',categories.filter(([,pattern])=>pattern.test(s)).map(([label])=>label).join(',')||'unclassified');
    }
    if(exception && typeof exception==='object' && !Array.isArray(exception)){
     const knownKeys=['code','reason','message','error','errorCode','errorMessage','type','name','details'];
     console.error('HMM exception known fields',knownKeys.filter(key=>Object.hasOwn(exception,key)).join(',')||'none');
    }
    const candidates=[result?.errors?.reason,result?.error?.reason,result?.reason,result?.code,exception?.reason,exception?.code,exception?.errorCode];
    reason=candidates.find(value=>allowedReasons.includes(value))||'';
   }catch{}
   console.error('HMM schedule error',upstream.status,reason);
   return send(res,502,{ok:false,error:`HMM 조회 실패 (${upstream.status})${reason?`: ${reason}`:''}`});
  }
  const data=await upstream.json();
  if(!Array.isArray(data.resultData))return send(res,502,{ok:false,error:'HMM 응답 형식을 확인할 수 없습니다.'});
  const schedules=data.resultData.map(x=>({departureDate:x.departureDate||'',arrivalDate:x.arrivalDate||'',cargoCutOffTime:x.cargoCutOffTime||'',loadingPortName:x.loadingPortName||'',dischargePortName:x.dischargePortName||'',transshipPortName:x.transshipPortName||'',totalTransitDay:x.totalTransitDay??'',vesselOperatorName:x.vesselOperatorName||'',vessels:Array.isArray(x.vessel)?x.vessel.map(v=>({vesselName:v.vesselName||'',voyageNumber:v.voyageNumber||'',loadPort:v.loadPort||'',dischargePort:v.dischargePort||''})):[]}));
  return send(res,200,{ok:true,from,to,startDate,schedules});
 }catch(e){console.error('HMM schedule request failed',e.name);return send(res,502,{ok:false,error:'HMM 스케줄을 불러오지 못했습니다.'});}
};
