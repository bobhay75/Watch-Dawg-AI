// Fixed operator-configured HTTPS endpoints only. Never forward user tokens.
export function createLiveRead({url,token,allowedUrls,fetcher=fetch}){
 const target=new URL(url);
 if(target.protocol!=="https:"||target.username||target.password||target.hash||!allowedUrls.includes(target.href))throw Error("Endpoint denied");
 return {effect:"read",async run(input){
 const r=await fetcher(target.href,{method:"POST",redirect:"error",headers:{"Content-Type":"application/json",Authorization:"Bearer "+token},body:JSON.stringify({input}),signal:AbortSignal.timeout(10000)});
 if(!r.ok||!r.body)throw Error("Agent unavailable");
 const reader=r.body.getReader();let size=0,text="";const decoder=new TextDecoder();
 try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>262144)throw Error("Response too large");text+=decoder.decode(value,{stream:true});}text+=decoder.decode();}finally{await reader.cancel();}
 return JSON.parse(text);
 }};
}
