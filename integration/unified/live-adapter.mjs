// Fixed operator-configured HTTPS endpoints only. Never forward user tokens.
export function createLiveRead({url,token,allowedUrls,receipts,recipient,purpose,dataCategory,fetcher=fetch}){
 const target=new URL(url);
 if(target.protocol!=="https:"||target.username||target.password||target.hash||target.search||!allowedUrls.includes(target.href))throw Error("Endpoint denied");
 if(typeof receipts?.begin!=="function"||typeof receipts.conclude!=="function")throw Error("Egress receipts required");
 return {effect:"read",async run(input,{principal}={}){
 const body=JSON.stringify({input});
 const id=receipts.begin({principal,recipient,destination:target.href,purpose,dataCategory,body});
 let r;
 try {
  r=await fetcher(target.href,{method:"POST",redirect:"error",headers:{"Content-Type":"application/json",Authorization:"Bearer "+token},body,signal:AbortSignal.timeout(10000)});
 } catch(error) {
  receipts.conclude(id,null);
  throw error;
 }
 receipts.conclude(id,r.status);
 if(!r.ok||!r.body)throw Error("Agent unavailable");
 const reader=r.body.getReader();let size=0,text="";const decoder=new TextDecoder();
 try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>262144)throw Error("Response too large");text+=decoder.decode(value,{stream:true});}text+=decoder.decode();}finally{await reader.cancel();}
 return JSON.parse(text);
 }};
}
