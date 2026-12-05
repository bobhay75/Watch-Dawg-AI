// Browser-only JSON subset of MVP 0.3. No remote code or credentials.
export function createPeerLoader({consent,allowedOrigins,fetcher=fetch,maxCalls=8}){
 let calls=0;
 async function read(url,purpose){
 const u=new URL(url); if(u.protocol!=="https:"||u.username||u.password||!allowedOrigins.includes(u.origin)) throw Error("Origin denied");
 if(++calls>maxCalls) throw Error("Budget exceeded");
 if(await consent({origin:u.origin,purpose})!==true) throw Error("Consent denied");
 const r=await fetcher(u.href,{credentials:"omit",redirect:"error",referrerPolicy:"no-referrer",signal:AbortSignal.timeout(10000)});
 if(!r.ok||!r.body) throw Error("Fetch failed");
 const reader=r.body.getReader(); let size=0;const decoder=new TextDecoder();let text="";
 try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>262144)throw Error("Artifact too large");text+=decoder.decode(value,{stream:true});}text+=decoder.decode();}finally{await reader.cancel();}
 return JSON.parse(text);
 }
 return async function load(reference){
 const u=new URL(reference);if(u.search||u.hash||u.pathname.endsWith("/"))throw Error("Invalid reference");
 const name=decodeURIComponent(u.pathname.split("/").pop());const base=new URL("./",u);
 const manifest=await read(new URL("agent-manifest.json",base),"Discover peer network");
 if(!Array.isArray(manifest.networks))throw Error("Invalid manifest");
 const matches=manifest.networks.filter(n=>n.name===name);if(matches.length!==1)throw Error("Network not uniquely identified");
 const entry=matches[0];if(typeof entry.hocon!=="string"||typeof entry.front_man!=="string")throw Error("Invalid entry");
 const network=await read(new URL(entry.hocon,base),"Load peer definition");
 if(!Array.isArray(network.tools)||network.tools.length>64)throw Error("Invalid network");
 const names=new Set();for(const a of network.tools){if(typeof a.name!=="string"||names.has(a.name)||typeof a.instructions!=="string"||!a.function||typeof a.function.description!=="string")throw Error("Invalid agent");names.add(a.name);}
 if(!names.has(entry.front_man))throw Error("Invalid front agent");
 for(const a of network.tools){if(!Array.isArray(a.tools??[])||(a.tools??[]).some(t=>typeof t!=="string"||!names.has(t)))throw Error("Unsupported capability");}
 return {name,front:entry.front_man,network};
 };
}
